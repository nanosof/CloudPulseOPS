"""DNRD LAPS router — manual lookup and email queue log endpoints."""
from __future__ import annotations
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_current_user, require_admin
from app.database import AsyncSessionLocal
from app.services import laps_service
from app.services import mail_service
from sqlalchemy import text

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/laps", tags=["laps"])


class LookupRequest(BaseModel):
    hostname: str


class EmailRequest(BaseModel):
    hostname: str
    password: str
    expiry: Optional[str] = None
    to: str


@router.post("/lookup")
async def lookup_laps(req: LookupRequest, _=Depends(get_current_user)):
    """Fetch LAPS password for a host via AWX automation."""
    if not req.hostname.strip():
        raise HTTPException(400, "hostname required")
    try:
        result = await laps_service.fetch_laps(req.hostname)
        return result
    except Exception as e:
        log.exception("LAPS lookup error: %s", e)
        raise HTTPException(500, str(e))


@router.post("/send-email")
async def send_laps_email(req: EmailRequest, _=Depends(get_current_user)):
    """Email LAPS credentials to a recipient."""
    expiry_display = req.expiry or "Not set"
    subject = f"LAPS Password — {req.hostname.upper()}"
    body = f"""
<html><body style="font-family:Arial,sans-serif;background:#f5f5f7;padding:20px">
<div style="max-width:580px;margin:0 auto;background:#fff;border-radius:10px;padding:24px;border:1px solid #e0e0e0">
  <h2 style="color:#1a1a2e;margin:0 0 16px">🔑 LAPS Password — {req.hostname.upper()}</h2>
  <table style="width:100%;border-collapse:collapse;font-size:.95rem">
    <tr style="background:#f0f4ff">
      <td style="padding:10px 14px;font-weight:600;color:#374151;width:160px">Computer Name</td>
      <td style="padding:10px 14px;color:#111">{req.hostname.upper()}</td>
    </tr>
    <tr>
      <td style="padding:10px 14px;font-weight:600;color:#374151">LAPS Password</td>
      <td style="padding:10px 14px;color:#dc2626;font-family:monospace;font-size:1.05rem;font-weight:700;letter-spacing:.05em">{req.password}</td>
    </tr>
    <tr style="background:#f0f4ff">
      <td style="padding:10px 14px;font-weight:600;color:#374151">Expiry Time</td>
      <td style="padding:10px 14px;color:#374151">{expiry_display}</td>
    </tr>
  </table>
  <p style="color:#9ca3af;font-size:.78rem;margin-top:18px">
    ⚠️ This message contains sensitive credentials. Handle with care.
    Sent by CloudPulse Platform.
  </p>
</div></body></html>"""
    result = await mail_service.send_alert_email(req.to, subject, body)
    if not result.get("ok"):
        raise HTTPException(500, result.get("error", "Mail send failed"))
    return {"ok": True}


@router.get("/debug-stdout/{job_id}")
async def debug_stdout(job_id: int, _=Depends(require_admin)):
    """Return raw AWX stdout for a job — admin only, for parser diagnostics."""
    try:
        raw = await laps_service._awx_stdout(job_id)
        return {"job_id": job_id, "length": len(raw), "stdout": raw}
    except Exception as e:
        raise HTTPException(500, str(e))


@router.get("/email-log")
async def get_email_log(_=Depends(get_current_user)):
    """Return recent LAPS email log entries."""
    async with AsyncSessionLocal() as db:
        rows = await db.execute(text("""
            SELECT id, message_id, hostname, sender, subject, received_at,
                   replied_at, status, error
            FROM infraguardian_laps_email_log
            ORDER BY id DESC
            LIMIT 100
        """))
        cols = ["id", "message_id", "hostname", "sender", "subject",
                "received_at", "replied_at", "status", "error"]
        return [dict(zip(cols, r)) for r in rows.fetchall()]
