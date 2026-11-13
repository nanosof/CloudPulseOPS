"""
LLM service — any OpenAI-compatible chat completions endpoint.
"""
from __future__ import annotations
import json
from typing import AsyncIterator

import httpx
import app.config as cfg


def _make_client(ssl_verify: bool) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        verify=ssl_verify,
        timeout=httpx.Timeout(120.0, connect=30.0),
        trust_env=False,
    )


async def _get_llm_params() -> dict:
    return {
        "base_url":   await cfg.get("llm.base_url"),
        "model":      await cfg.get("llm.model", "qwen/qwen3.5-122b-a10b"),
        "api_key":    await cfg.get("llm.api_key", "nokey"),
        "ssl_verify": await cfg.get_bool("llm.ssl_verify", False),
        "max_tokens": await cfg.get_int("llm.max_tokens", 4096),
        "temperature":await cfg.get_float("llm.temperature", 0.4),
    }


async def chat_completion(system: str, user: str) -> str:
    """Single-shot completion. Returns full text."""
    p = await _get_llm_params()
    payload = {
        "model": p["model"],
        "messages": [
            {"role": "system", "content": system},
            {"role": "user",   "content": user},
        ],
        "max_tokens":  p["max_tokens"],
        "temperature": p["temperature"],
        "stream": False,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    headers = {
        "Authorization": f"Bearer {p['api_key']}",
        "Content-Type": "application/json",
    }
    async with _make_client(p["ssl_verify"]) as client:
        resp = await client.post(
            f"{p['base_url']}/chat/completions",
            json=payload,
            headers=headers,
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]


async def stream_completion(system: str, user: str) -> AsyncIterator[str]:
    """Streaming completion — yields text chunks."""
    p = await _get_llm_params()
    payload = {
        "model": p["model"],
        "messages": [
            {"role": "system", "content": system},
            {"role": "user",   "content": user},
        ],
        "max_tokens":  p["max_tokens"],
        "temperature": p["temperature"],
        "stream": True,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    headers = {
        "Authorization": f"Bearer {p['api_key']}",
        "Content-Type": "application/json",
    }
    async with _make_client(p["ssl_verify"]) as client:
        async with client.stream(
            "POST",
            f"{p['base_url']}/chat/completions",
            json=payload,
            headers=headers,
        ) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if line.startswith("data: "):
                    chunk = line[6:]
                    if chunk.strip() == "[DONE]":
                        break
                    try:
                        delta = json.loads(chunk)["choices"][0]["delta"].get("content", "")
                        if delta:
                            yield delta
                    except Exception:
                        continue


# ─────────────────────────────────────────────────────────────────
# Capacity alert analysis
# ─────────────────────────────────────────────────────────────────

async def analyze_capacity_alert(server: str, metric: str, value: float, context: dict) -> dict:
    """Analyze a capacity alert and return structured recommendations."""
    system = """You are CloudPulse, an enterprise Windows infrastructure AI assistant.
Analyze capacity alerts and provide actionable, concise remediation advice.
Always respond in valid JSON with keys: summary, root_causes, immediate_actions, long_term_actions, estimated_resolution_hours."""

    user = f"""Server: {server}
Alert: {metric} at {value:.1f}%
Context: {json.dumps(context, indent=2)}

Analyze this Windows infrastructure capacity issue and provide structured remediation advice."""

    try:
        text = await chat_completion(system, user)
        # Extract JSON from response
        start = text.find("{")
        end   = text.rfind("}") + 1
        if start >= 0 and end > start:
            return json.loads(text[start:end])
    except Exception as e:
        pass
    return {
        "summary": f"{metric} critical on {server} at {value:.1f}%",
        "root_causes": ["High resource utilization detected"],
        "immediate_actions": ["Investigate top processes", "Check recent deployments"],
        "long_term_actions": ["Review capacity planning", "Consider scaling"],
        "estimated_resolution_hours": 2,
    }


# ─────────────────────────────────────────────────────────────────
# Jira ticket generation pipeline
# ─────────────────────────────────────────────────────────────────

# Jira customfield option IDs for subsidiary/business unit.
# Replace these with the option IDs from your Jira instance
# (Admin → Custom fields → find the subsidiary field → view options).
SUBSIDIARIES: dict[str, str] = {
    "43502": "emaratech Group",
    "43503": "emaratech G",
    "43504": "emaratech Solutions",
    "43505": "noqodi",
    "43506": "Cybranytech",
    "43507": "Emirates Real Estate Solutions",
    "43508": "emaratech Egypt",
    "43509": "Zajel",
}

SR_TYPES: dict[str, str] = {
    "43720": "Application Deployment & Configuration - Lower environment",
    "38125": "Back-up & Restore",
    "43475": "Centralized Log Management",
    "43725": "DNS Provisioning",
    "43722": "DR / PROD Connectivity & Failover Support",
    "38126": "Dashboards & Reporting",
    "43703": "Database Audit (PCI DSS / PWC / FAA)",
    "43700": "Database BAU & Health check - Non-Prod",
    "43699": "Database BAU & Health check - Prod",
    "43710": "Database Backup and Restoration",
    "43698": "Database Patching - Non-Prod",
    "43697": "Database Patching - Prod",
    "43731": "EDR & Antivirus Tuning & Support",
    "43734": "Email Whitelisting & Moderation",
    "43723": "Environment Provisioning & Maintenance",
    "43707": "GDRFA project support: Data-Lake/Internal/Others",
    "43701": "Goldengate Administration",
    "38124": "IT Helpdesk",
    "43721": "Integration Connectivity & Access",
    "43880": "Middleware - Automation",
    "43876": "Middleware - BAU Support - Prod",
    "43875": "Middleware - Patching/upgrade/migration - Non-prod",
    "43874": "Middleware - Patching/upgrade/migration - Prod",
    "43881": "Middleware - Performance tuning",
    "43879": "Middleware - Application Onboarding",
    "43877": "Middleware - BAU Support - Non-Prod",
    "43474": "Monitoring & Observability",
    "43727": "New Mailbox / SMTP Configuration",
    "43718": "On Call Production Alert & Response",
    "43702": "Oracle Cloud Administration",
    "43730": "Password Reset & Unblock Access",
    "43713": "Patching & Maintenance - Non-Prod",
    "43712": "Patching & Maintenance - Prod",
    "43724": "Performance Testing Support",
    "43729": "SOC Notification & Response",
    "43716": "Security Vulnerability Remediation",
    "43732": "Software Installation",
    "44400": "Unix - BAU & Health Check",
    "43705": "User Access Reviews",
    "43714": "VDI / Remote Access Support",
    "43704": "Vendor Engagement / Meetings",
    "43728": "Vendor Discussion",
    "43715": "Windows / AD Access & Privileged Access (PAM)",
    "43711": "Windows Server Operations (BAU & Health Checks)",
}


async def generate_jira_draft(summary: str) -> AsyncIterator[str]:
    """
    Streaming pipeline. Yields NDJSON events:
      {"stage": "classifying"|"generating"|"draft_ready"|"error", "data": {...}}

    Input: one-line or short summary from the UI.
    Output draft: subsidiary_id, subsidiary_name, sr_type_id, sr_type_name,
                  description (humanized paragraphs), priority, effort_hours.
    """
    import json as _json

    import app.config as _cfg
    org_name = await _cfg.get("org.name", "Your Organisation")

    system = f"""You are a senior IT Service Management engineer at {org_name}.
Your job is to turn a brief issue summary into a Jira Service Request draft.

SUBSIDIARY OPTIONS (id → name):
{_json.dumps(SUBSIDIARIES, indent=2)}

SR TYPE OPTIONS (id → name):
{_json.dumps(SR_TYPES, indent=2)}

SUBSIDIARY DETECTION RULES (apply in order, stop at first match):
1. If the summary contains an email address, extract its domain (e.g. "@noqodi.com" → "noqodi", "@zajel.ae" → "zajel"). Match the domain keyword against subsidiary names (case-insensitive substring).
2. If the summary explicitly names a company or brand, match that name against subsidiary names.
3. If no match from steps 1–2, default to "43502" (emaratech Group).

SR TYPE DETECTION RULES — read the summary carefully and pick the single best match:
- password reset / unlock account / locked out → "43730" (Password Reset & Unblock Access)
- AD access, group policy, privileged access, PAM, domain account → "43715" (Windows / AD Access & Privileged Access)
- VPN, remote desktop, VDI → "43714" (VDI / Remote Access Support)
- new mailbox, email, SMTP → "43727" (New Mailbox / SMTP Configuration)
- antivirus, EDR, defender → "43731" (EDR & Antivirus Tuning & Support)
- patch, patching, windows update → "43712" or "43713" (Patching & Maintenance Prod/Non-Prod)
- backup, restore → "38125" (Back-up & Restore)
- software install, deploy application → "43732" (Software Installation)
- DNS → "43725" (DNS Provisioning)
- monitoring, alert → "43474" (Monitoring & Observability)
- server health, BAU, windows server → "43711" (Windows Server Operations)
- helpdesk, general request → "38124" (IT Helpdesk)
- When in doubt pick the most specific match over a general one.

DESCRIPTION RULES:
- Write 2–3 sentences maximum. Plain, direct, no filler.
- Sentence 1: what is needed and for whom (include the user/email if given).
- Sentence 2: the specific action required (what the engineer must do).
- Sentence 3 (optional): any relevant context (system, environment, urgency) only if genuinely useful.
- Do NOT pad with impact statements, operational background, or authentication error explanations unless the engineer truly needs that context.
- Target: 40–70 words total.

EFFORT HOURS: realistic estimate for the work, e.g. password reset = 0.25, server patching = 2.0.

RESOLUTION NOTES: 3–5 concise bullet points describing what an engineer would do to close this ticket.
Write in past tense, specific, natural. Example: "Reset password via Active Directory Users and Computers, confirmed user can log in successfully."

Respond ONLY with valid JSON — no markdown fences, no explanation:
{{
  "summary": "<concise ticket title, max 80 chars, action-verb style>",
  "subsidiary_id": "<numeric string ID from subsidiaries>",
  "subsidiary_name": "<matching name>",
  "sr_type_id": "<numeric string ID from SR types>",
  "sr_type_name": "<matching name>",
  "description": "<2–3 sentence description, 40–70 words>",
  "effort_hours": <number>,
  "resolution_notes": ["<note 1>", "<note 2>", "<note 3>"]
}}"""

    yield _json.dumps({"stage": "classifying", "data": {"message": "Analysing issue and selecting SR type…"}}) + "\n"
    await asyncio.sleep(0.05)
    yield _json.dumps({"stage": "generating", "data": {"message": "Drafting professional description and resolution notes…"}}) + "\n"

    try:
        full_text = await chat_completion(system, summary)
        start = full_text.find("{")
        end   = full_text.rfind("}") + 1
        if start >= 0 and end > start:
            draft = _json.loads(full_text[start:end])
        else:
            raise ValueError("LLM did not return valid JSON")
        # Ensure resolution_notes is a list
        if "resolution_notes" not in draft or not isinstance(draft["resolution_notes"], list):
            draft["resolution_notes"] = []
    except Exception as e:
        yield _json.dumps({"stage": "error", "data": {"message": str(e)}}) + "\n"
        return

    yield _json.dumps({"stage": "draft_ready", "data": draft}) + "\n"


import asyncio
