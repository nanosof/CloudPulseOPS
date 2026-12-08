"""
DNRD LAPS service — fetch Windows LAPS passwords via Ansible AWX job template,
and poll the winaiops@emaratech.ae mailbox for LAPS request emails.

AWX job template 128 runs the deploy/laps_lookup.yml playbook on the AD host,
outputs a JSON line prefixed with LAPS_RESULT_JSON: in its stdout, which we parse.

Email poll: every 5 min, check for unread messages with subject "LAPS <hostname>",
verify sender is in the approved list, fetch LAPS, reply (Reply-All + CC), mark sensitive.
"""
from __future__ import annotations
import asyncio
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
import msal
from sqlalchemy import text

import app.config as cfg
from app.database import AsyncSessionLocal
from app.services import teams_service

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com/v1.0"

APPROVED_SENDERS = {
    "mohamed.aslam@emaratechg.ae",
    "muhammed.abid@emaratechsol.com",
    "vineesh.edayillam@emaratechg.ae",
    "ilyas.ahmed@emaratechsol.com",
    "promod.viswanathan@emaratechg.ae",
}

CC_EMAIL = "mohamed.aslam@emaratechg.ae"
LAPS_MAILBOX = "winaiops@emaratech.ae"
SUBJECT_PREFIX = "LAPS "

# ─────────────────────────────────────────────────────────────────────────────
# Schema
# ─────────────────────────────────────────────────────────────────────────────

_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS infraguardian_laps_email_log (
        id          SERIAL PRIMARY KEY,
        message_id  TEXT UNIQUE NOT NULL,
        hostname    TEXT NOT NULL,
        sender      TEXT NOT NULL,
        subject     TEXT NOT NULL,
        received_at TIMESTAMPTZ,
        replied_at  TIMESTAMPTZ,
        status      TEXT NOT NULL DEFAULT 'pending',
        error       TEXT
    )
    """,
    """
    INSERT INTO infraguardian_settings (key, value, category, description, is_secret) VALUES
    ('laps.awx_url',      'https://winautomgr.emaratech.ae', 'laps', 'AWX / Ansible Tower base URL', FALSE),
    ('laps.awx_username', '',    'laps', 'AWX username for job template authentication', FALSE),
    ('laps.awx_password', '',    'laps', 'AWX password', TRUE),
    ('laps.job_template', '128', 'laps', 'AWX job template ID for LAPS lookup', FALSE),
    ('laps.ad_server',    '',    'laps', 'AD domain controller FQDN or IP to pass -Server to Get-ADComputer', FALSE),
    ('laps.ad_username',  '',    'laps', 'Domain account with LAPS read permission (e.g. DNRD\\svc-laps or user@dnrd.gov.ae)', FALSE),
    ('laps.ad_password',  '',    'laps', 'Password for the AD/LAPS domain account', TRUE),
    ('laps.mailbox',          'winaiops@emaratech.ae', 'laps', 'O365 mailbox to poll for LAPS requests', FALSE),
    ('laps.mailbox_password', '', 'laps', 'Password for the LAPS mailbox account (ROPC delegated mail access)', TRUE),
    ('laps.enabled',          'true', 'laps', 'Enable LAPS email auto-responder (true/false)', FALSE)
    ON CONFLICT (key) DO NOTHING
    """,
]

_SCHEMA_LOCK = 86941010


async def ensure_schema() -> None:
    async with AsyncSessionLocal() as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _SCHEMA_LOCK})
        for stmt in _SCHEMA:
            await db.execute(text(stmt))
        await db.commit()
    await cfg.invalidate_cache()


# ─────────────────────────────────────────────────────────────────────────────
# AWX helpers
# ─────────────────────────────────────────────────────────────────────────────

async def _awx_auth() -> tuple[str, str, str]:
    """Return (base_url, username, password) from config."""
    base  = (await cfg.get("laps.awx_url", "https://winautomgr.emaratech.ae")).rstrip("/")
    user  = await cfg.get("laps.awx_username", "")
    pwd   = await cfg.get("laps.awx_password", "")
    if not user or not pwd:
        raise RuntimeError("laps.awx_username / laps.awx_password not configured in Admin Settings → LAPS")
    return base, user, pwd


async def _awx_launch(hostname: str) -> int:
    """Launch AWX job template and return job_id."""
    base, user, pwd = await _awx_auth()
    jt          = await cfg.get("laps.job_template", "128")
    ad_server   = await cfg.get("laps.ad_server", "")
    ad_username = await cfg.get("laps.ad_username", "")
    ad_password = await cfg.get("laps.ad_password", "")
    url         = f"{base}/api/v2/job_templates/{jt}/launch/"

    if not ad_username or not ad_password:
        raise RuntimeError("laps.ad_username / laps.ad_password not configured in Admin Settings → LAPS")

    extra = {"hostname": hostname, "ad_username": ad_username, "ad_password": ad_password}
    if ad_server:
        extra["ad_server"] = ad_server
    body = {"extra_vars": extra}

    async with httpx.AsyncClient(verify=False, timeout=30, auth=(user, pwd)) as client:
        resp = await client.post(url, headers={"Content-Type": "application/json"}, json=body)
        if resp.status_code not in (200, 201, 202):
            raise RuntimeError(f"AWX launch failed {resp.status_code}: {resp.text[:200]}")
        return resp.json()["job"]


async def _awx_wait(job_id: int, timeout: int = 120) -> dict:
    """Poll AWX job until terminal state; return final job dict."""
    base, user, pwd = await _awx_auth()
    url = f"{base}/api/v2/jobs/{job_id}/"

    deadline = asyncio.get_event_loop().time() + timeout
    async with httpx.AsyncClient(verify=False, timeout=20, auth=(user, pwd)) as client:
        while asyncio.get_event_loop().time() < deadline:
            resp = await client.get(url)
            resp.raise_for_status()
            data   = resp.json()
            status = data.get("status", "")
            if status in ("successful", "failed", "error", "canceled"):
                return data
            await asyncio.sleep(5)
    raise TimeoutError(f"AWX job {job_id} did not finish within {timeout}s")


async def _awx_stdout(job_id: int) -> str:
    """Fetch plain-text stdout (kept for the debug endpoint only)."""
    base, user, pwd = await _awx_auth()
    url = f"{base}/api/v2/jobs/{job_id}/stdout/?format=txt"
    async with httpx.AsyncClient(verify=False, timeout=30, auth=(user, pwd)) as client:
        resp = await client.get(url)
        resp.raise_for_status()
    return re.sub(r"\x1b\[[0-9;]*[mGKHF]", "", resp.text)


async def _awx_job_events(job_id: int) -> Optional[dict]:
    """
    Parse LAPS result from AWX job events API.

    The /job_events/ endpoint returns properly decoded Python dicts — no extra
    JSON encoding layers. The debug task event carries event_data.res.msg as a
    plain string, so json.loads on the LAPS_RESULT_JSON: tail works directly.
    Root cause of the stdout approach failing: AWX debug module double-encodes
    the msg string in format=txt output, producing literal backslash chars that
    break standard JSON parsing.
    """
    base, user, pwd = await _awx_auth()
    url = f"{base}/api/v2/jobs/{job_id}/job_events/"
    async with httpx.AsyncClient(verify=False, timeout=30, auth=(user, pwd)) as client:
        resp = await client.get(url, params={"page_size": "200"})
        resp.raise_for_status()
        events = resp.json().get("results", [])

    for event in events:
        res = event.get("event_data", {}).get("res", {})
        msg = res.get("msg", "")
        if isinstance(msg, str) and "LAPS_RESULT_JSON:" in msg:
            raw = msg.split("LAPS_RESULT_JSON:", 1)[1].strip()
            try:
                return json.loads(raw)
            except json.JSONDecodeError as e:
                log.warning("LAPS: event msg JSON parse failed: %s — raw: %r", e, raw[:300])
        if isinstance(msg, list):
            for item in msg:
                if isinstance(item, str) and "LAPS_RESULT_JSON:" in item:
                    raw = item.split("LAPS_RESULT_JSON:", 1)[1].strip()
                    try:
                        return json.loads(raw)
                    except json.JSONDecodeError:
                        pass
    return None


async def fetch_laps(hostname: str) -> dict:
    """
    Full LAPS lookup via AWX:
      1. Launch job template
      2. Wait for completion
      3. Extract result from job events API (avoids stdout double-encoding)
    Returns: {hostname, password, expiry, found, job_id, error?}
    """
    hostname = hostname.strip().upper()
    log.info("LAPS lookup: launching AWX job for %s", hostname)
    job_id = await _awx_launch(hostname)
    log.info("LAPS job %d launched for %s", job_id, hostname)

    final = await _awx_wait(job_id)
    if final.get("status") != "successful":
        return {"found": False, "hostname": hostname, "job_id": job_id,
                "error": f"AWX job status: {final.get('status')}"}

    result = await _awx_job_events(job_id)
    if result is None:
        stdout = await _awx_stdout(job_id)
        log.warning("LAPS: job_events returned nothing. Stdout tail: %r", stdout[-500:])
        return {"found": False, "hostname": hostname, "job_id": job_id,
                "error": "LAPS_RESULT_JSON not found in job events"}
    result["job_id"] = job_id
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Graph mail helpers — ROPC delegated token for mailbox access
# ─────────────────────────────────────────────────────────────────────────────

async def _get_mail_token() -> str:
    """Acquire delegated mail token via ROPC (username + password)."""
    tenant_id = await cfg.get("entra.tenant_id", "")
    client_id = await cfg.get("entra.client_id", "")
    mailbox   = await cfg.get("laps.mailbox", LAPS_MAILBOX)
    password  = await cfg.get("laps.mailbox_password", "")

    if not password:
        raise RuntimeError("laps.mailbox_password not configured in Admin Settings → LAPS")

    authority = f"https://login.microsoftonline.com/{tenant_id}"
    app_obj   = msal.PublicClientApplication(client_id, authority=authority)
    result    = app_obj.acquire_token_by_username_password(
        username=mailbox,
        password=password,
        scopes=["https://graph.microsoft.com/Mail.Read",
                "https://graph.microsoft.com/Mail.Send",
                "https://graph.microsoft.com/Mail.ReadWrite"],
    )
    if "access_token" not in result:
        raise RuntimeError(f"Mail token error: {result.get('error_description', result)}")
    return result["access_token"]


async def _mail_headers() -> dict:
    token = await _get_mail_token()
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


async def _poll_laps_emails(mailbox: str) -> list[dict]:
    """Return emails in the mailbox whose subject contains 'LAPS ' (last 7 days)."""
    hdrs   = await _mail_headers()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Use $search to avoid Exchange OData filter limitations on subject
    params = {
        "$search":  f'"subject:{SUBJECT_PREFIX.strip()}"',
        "$top":     "50",
        "$select":  "id,subject,from,receivedDateTime,internetMessageId",
    }
    url  = f"{GRAPH}/users/{mailbox}/messages"
    hdrs["ConsistencyLevel"] = "eventual"
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        resp = await client.get(url, headers=hdrs, params=params)
        resp.raise_for_status()
        msgs = resp.json().get("value", [])
    # Filter in Python: subject must start with LAPS, received within cutoff
    result = []
    for m in msgs:
        subj = (m.get("subject") or "").strip()
        if not subj.upper().startswith(SUBJECT_PREFIX.upper()):
            continue
        recv = m.get("receivedDateTime", "")
        if recv and recv < cutoff:
            continue
        result.append(m)
    return result


async def _already_replied(message_id: str) -> bool:
    async with AsyncSessionLocal() as db:
        row = await db.execute(
            text("SELECT id FROM infraguardian_laps_email_log WHERE message_id = :m AND status = 'replied'"),
            {"m": message_id},
        )
        return row.fetchone() is not None


async def _log_email(message_id: str, hostname: str, sender: str,
                     subject: str, received_at: str, status: str, error: str = "") -> None:
    async with AsyncSessionLocal() as db:
        await db.execute(text("""
            INSERT INTO infraguardian_laps_email_log
                (message_id, hostname, sender, subject, received_at, status, error)
            VALUES (:m, :h, :s, :sub, :r, :st, :e)
            ON CONFLICT (message_id) DO UPDATE
                SET status = EXCLUDED.status,
                    error  = EXCLUDED.error,
                    replied_at = CASE WHEN EXCLUDED.status='replied' THEN NOW() ELSE infraguardian_laps_email_log.replied_at END
        """), {"m": message_id, "h": hostname, "s": sender, "sub": subject,
               "r": received_at or None, "st": status, "e": error})
        await db.commit()


async def _reply_email(mailbox: str, message_id: str, hostname: str, laps: dict) -> None:
    """Reply-All to the message with LAPS details, CC the ops contact, mark sensitive."""
    hdrs = await _mail_headers()

    if laps.get("found") and laps.get("password"):
        expiry_str = laps.get("expiry", "")
        if expiry_str:
            try:
                exp_dt = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
                expiry_display = exp_dt.strftime("%d %b %Y %H:%M UTC")
            except Exception:
                expiry_display = expiry_str
        else:
            expiry_display = "Not set"

        body = f"""
<html><body style="font-family:Arial,sans-serif;background:#f5f5f7;padding:20px">
<div style="max-width:580px;margin:0 auto;background:#fff;border-radius:10px;padding:24px;border:1px solid #e0e0e0">
  <h2 style="color:#1a1a2e;margin:0 0 16px">🔑 LAPS Password — {hostname}</h2>
  <table style="width:100%;border-collapse:collapse;font-size:.95rem">
    <tr style="background:#f0f4ff">
      <td style="padding:10px 14px;font-weight:600;color:#374151;width:160px">Computer Name</td>
      <td style="padding:10px 14px;color:#111">{laps.get("hostname", hostname)}</td>
    </tr>
    <tr>
      <td style="padding:10px 14px;font-weight:600;color:#374151">LAPS Password</td>
      <td style="padding:10px 14px;color:#dc2626;font-family:monospace;font-size:1.05rem;font-weight:700;letter-spacing:.05em">{laps["password"]}</td>
    </tr>
    <tr style="background:#f0f4ff">
      <td style="padding:10px 14px;font-weight:600;color:#374151">Expiry Time</td>
      <td style="padding:10px 14px;color:#374151">{expiry_display}</td>
    </tr>
  </table>
  <p style="color:#9ca3af;font-size:.78rem;margin-top:18px">
    ⚠️ This message contains sensitive credentials. Handle with care and do not forward.
    Fetched by CloudPulse Platform via AWX automation.
  </p>
</div></body></html>"""
    else:
        err = laps.get("error", "Unknown error")
        body = f"""
<html><body style="font-family:Arial,sans-serif;padding:20px">
  <p>❌ Could not retrieve LAPS password for <strong>{hostname}</strong>.</p>
  <p>Reason: {err}</p>
  <p>Please verify the computer name is correct and LAPS is configured for this machine.</p>
  <p style="color:#9ca3af;font-size:.78rem">CloudPulse Platform</p>
</body></html>"""

    reply_url = f"{GRAPH}/users/{mailbox}/messages/{message_id}/createReplyAll"
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        # Create reply draft
        cr = await client.post(reply_url, headers=hdrs, json={})
        cr.raise_for_status()
        draft_id = cr.json()["id"]

        # Patch draft: set body + add CC
        patch_url = f"{GRAPH}/users/{mailbox}/messages/{draft_id}"
        patch_body = {
            "body": {"contentType": "HTML", "content": body},
            "ccRecipients": [{"emailAddress": {"address": CC_EMAIL}}],
        }
        pr = await client.patch(patch_url, headers=hdrs, json=patch_body)
        pr.raise_for_status()

        # Send the draft
        send_url = f"{GRAPH}/users/{mailbox}/messages/{draft_id}/send"
        sr = await client.post(send_url, headers=hdrs)
        sr.raise_for_status()

        # Mark original as confidential/sensitive
        try:
            sens_url = f"{GRAPH}/users/{mailbox}/messages/{message_id}"
            await client.patch(sens_url, headers=hdrs, json={"sensitivity": "confidential"})
        except Exception as e:
            log.warning("Could not mark message as sensitive: %s", e)


# ─────────────────────────────────────────────────────────────────────────────
# Scheduler tick
# ─────────────────────────────────────────────────────────────────────────────

async def scheduled_tick() -> None:
    """Called every 5 minutes by APScheduler. Poll mailbox and auto-reply to LAPS requests."""
    enabled = await cfg.get_bool("laps.enabled", True)
    if not enabled:
        return

    mailbox = await cfg.get("laps.mailbox", LAPS_MAILBOX)
    try:
        messages = await _poll_laps_emails(mailbox)
    except Exception as e:
        log.warning("LAPS email poll failed: %s", e)
        return

    for msg in messages:
        msg_id    = msg["id"]
        subject   = msg.get("subject", "")
        sender    = msg.get("from", {}).get("emailAddress", {}).get("address", "").lower()
        recv_at   = msg.get("receivedDateTime", "")

        # Extract hostname from subject "LAPS <hostname>"
        hostname = subject[len(SUBJECT_PREFIX):].strip().upper() if subject.upper().startswith(SUBJECT_PREFIX.upper()) else ""
        if not hostname:
            continue

        if await _already_replied(msg_id):
            continue

        if sender not in APPROVED_SENDERS:
            log.info("LAPS email from unapproved sender %s — skipping", sender)
            await _log_email(msg_id, hostname, sender, subject, recv_at, "skipped",
                             "Sender not in approved list")
            continue

        log.info("LAPS auto-reply: fetching LAPS for %s (requested by %s)", hostname, sender)
        try:
            laps = await fetch_laps(hostname)
            await _reply_email(mailbox, msg_id, hostname, laps)
            await _log_email(msg_id, hostname, sender, subject, recv_at, "replied")
            log.info("LAPS reply sent for %s to %s", hostname, sender)
        except Exception as e:
            log.exception("LAPS auto-reply failed for %s: %s", hostname, e)
            await _log_email(msg_id, hostname, sender, subject, recv_at, "error", str(e))
