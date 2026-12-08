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
    ('laps.awx_token',    '',  'laps', 'AWX personal access token (Bearer)', TRUE),
    ('laps.job_template', '128', 'laps', 'AWX job template ID for LAPS lookup', FALSE),
    ('laps.mailbox',      'winaiops@emaratech.ae', 'laps', 'O365 mailbox to poll for LAPS requests', FALSE),
    ('laps.enabled',      'true', 'laps', 'Enable LAPS email auto-responder (true/false)', FALSE)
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

async def _awx_launch(hostname: str) -> int:
    """Launch AWX job template and return job_id."""
    base  = (await cfg.get("laps.awx_url", "https://winautomgr.emaratech.ae")).rstrip("/")
    token = await cfg.get("laps.awx_token", "")
    jt    = await cfg.get("laps.job_template", "128")

    if not token:
        raise RuntimeError("laps.awx_token not configured")

    url  = f"{base}/api/v2/job_templates/{jt}/launch/"
    hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = {"extra_vars": {"hostname": hostname}}

    async with httpx.AsyncClient(verify=False, timeout=30) as client:
        resp = await client.post(url, headers=hdrs, json=body)
        if resp.status_code not in (200, 201, 202):
            raise RuntimeError(f"AWX launch failed {resp.status_code}: {resp.text[:200]}")
        return resp.json()["job"]


async def _awx_wait(job_id: int, timeout: int = 120) -> dict:
    """Poll AWX job until terminal state; return final job dict."""
    base  = (await cfg.get("laps.awx_url", "")).rstrip("/")
    token = await cfg.get("laps.awx_token", "")
    hdrs  = {"Authorization": f"Bearer {token}"}
    url   = f"{base}/api/v2/jobs/{job_id}/"

    deadline = asyncio.get_event_loop().time() + timeout
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        while asyncio.get_event_loop().time() < deadline:
            resp = await client.get(url, headers=hdrs)
            resp.raise_for_status()
            data   = resp.json()
            status = data.get("status", "")
            if status in ("successful", "failed", "error", "canceled"):
                return data
            await asyncio.sleep(5)
    raise TimeoutError(f"AWX job {job_id} did not finish within {timeout}s")


async def _awx_stdout(job_id: int) -> str:
    """Fetch plain-text stdout of a completed AWX job."""
    base  = (await cfg.get("laps.awx_url", "")).rstrip("/")
    token = await cfg.get("laps.awx_token", "")
    hdrs  = {"Authorization": f"Bearer {token}"}
    url   = f"{base}/api/v2/jobs/{job_id}/stdout/?format=txt"
    async with httpx.AsyncClient(verify=False, timeout=30) as client:
        resp = await client.get(url, headers=hdrs)
        resp.raise_for_status()
        return resp.text


def _parse_laps_stdout(stdout: str) -> dict:
    """
    Extract LAPS_RESULT_JSON: {...} line from AWX stdout and parse it.
    Returns dict with keys: hostname, password, expiry (ISO str or None), found, error.
    """
    for line in stdout.splitlines():
        if "LAPS_RESULT_JSON:" in line:
            raw = line.split("LAPS_RESULT_JSON:", 1)[1].strip()
            # Strip ANSI escape codes that AWX may inject
            raw = re.sub(r"\x1b\[[0-9;]*m", "", raw)
            return json.loads(raw)
    return {"found": False, "error": "LAPS_RESULT_JSON marker not found in job output"}


async def fetch_laps(hostname: str) -> dict:
    """
    Full LAPS lookup via AWX:
      1. Launch job template
      2. Wait for completion
      3. Parse stdout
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

    stdout = await _awx_stdout(job_id)
    result = _parse_laps_stdout(stdout)
    result["job_id"] = job_id
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Graph mail helpers (app-only token from teams_service)
# ─────────────────────────────────────────────────────────────────────────────

async def _graph_headers() -> dict:
    token = await teams_service._get_token()
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


async def _poll_laps_emails(mailbox: str) -> list[dict]:
    """Return unread emails in the mailbox whose subject starts with 'LAPS '."""
    hdrs   = await _graph_headers()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    params = {
        "$filter": (
            f"receivedDateTime ge {cutoff} "
            f"and startsWith(subject,'{SUBJECT_PREFIX}')"
        ),
        "$orderby": "$select",
        "$top":     "50",
        "$select":  "id,subject,from,receivedDateTime,internetMessageId",
    }
    url = f"{GRAPH}/users/{mailbox}/messages"
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        resp = await client.get(url, headers=hdrs, params=params)
        if resp.status_code == 400:
            # $orderby may be unsupported with $filter on some tenants — retry without
            params.pop("$orderby", None)
            resp = await client.get(url, headers=hdrs, params=params)
        resp.raise_for_status()
        return resp.json().get("value", [])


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
    hdrs = await _graph_headers()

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
