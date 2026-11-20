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

# Complete SR type list — verified from Jira on 2026-11-20.
# Nightly job (02:30 AM) refreshes this dict with any new types added in Jira.
SR_TYPES: dict[str, str] = {
    # Application & Deployment
    "43720": "Application Deployment & Configuration - Lower environment",
    "43732": "Software Installation",
    # Audit & Compliance
    "43717": "Audit Evidence Collection & Compliance Support",
    # Backup & Restore
    "38125": "Back-up & Restore",
    # Database
    "43703": "Database Audit (PCI DSS / PWC / FAA)",
    "43709": "Database Automation tasks",
    "43700": "Database BAU & Health check - Non-Prod",
    "43699": "Database BAU & Health check - Prod",
    "43710": "Database Backup and Restoration",
    "43698": "Database Patching - Non-Prod",
    "43697": "Database Patching - Prod",
    "43701": "Goldengate Administration",
    "43702": "Oracle Cloud Administration",
    # DNS & Connectivity
    "43725": "DNS Provisioning",
    "43722": "DR / PROD Connectivity & Failover Support",
    "43721": "Integration Connectivity & Access",
    # Email & Messaging
    "43734": "Email Whitelisting & Moderation",
    "43727": "New Mailbox / SMTP Configuration",
    # Helpdesk & Access
    "38124": "IT Helpdesk",
    "43730": "Password Reset & Unblock Access",
    "43714": "VDI / Remote Access Support",
    "43715": "Windows / AD Access & Privileged Access (PAM)",
    # Middleware
    "43879": "Middleware - Application Onboarding",
    "43880": "Middleware - Automation",
    "43876": "Middleware - BAU Support - Prod",
    "43877": "Middleware - BAU Support - Non-Prod",
    "43875": "Middleware - Patching/upgrade/migration - Non-Prod",
    "43874": "Middleware - Patching/upgrade/migration - Prod",
    "43881": "Middleware - Performance tuning",
    # Monitoring, Logging & Reporting
    "43475": "Centralized Log Management",
    "38126": "Dashboards & Reporting",
    "43474": "Monitoring & Observability",
    # Operations & Maintenance
    "43723": "Environment Provisioning & Maintenance",
    "43707": "GDRFA project support: Data-Lake/Internal/Others",
    "43718": "On Call Production Alert & Response",
    "43713": "Patching & Maintenance - Non-Prod",
    "43712": "Patching & Maintenance - Prod",
    "43724": "Performance Testing Support",
    # Security
    "43731": "EDR & Antivirus Tuning & Support",
    "43729": "SOC Notification & Response",
    "43716": "Security Vulnerability Remediation",
    # Unix
    "44400": "Unix - BAU & Health Check",
    "44715": "Unix - Storage Administration & Troubleshooting",
    "44726": "Unix - Vendor Meeting & Engagements",
    # User & Access Management
    "43705": "User Access Reviews",
    # Vendor & Projects
    "43704": "Vendor Engagement / Meetings",
    "43728": "Vendor Discussion",
    # Windows Server
    "43711": "Windows Server Operations (BAU & Health Checks)",
}

# Ordered keyword rules for SR type detection: (patterns, type_id)
# More specific rules come first; first match wins.
_SR_TYPE_RULES: list[tuple[list[str], str]] = [
    (["password reset", "reset password", "reset.*password", "forgot password",
      "unlock account", "unblock.*account", "account.*unlock", "locked out",
      "cannot.*login", "can't.*login", "unable.*login", "login.*fail"],         "43730"),
    (["privileged access", r"\bpam\b", "domain.*account", "ad.*account",
      "active directory", r"\bad access\b", "group policy", r"\bldap\b",
      "domain password", "domain user", "windows.*access", "ad.*user"],         "43715"),
    (["audit.*evidence", "evidence.*collect", "compliance.*support",
      "audit.*compliance", r"\bpci\b", r"\bgdpr\b", r"\biso.*audit\b",
      "compliance.*report", "audit.*report", "evidence.*audit"],                 "43717"),
    (["new.*mailbox", "mailbox.*setup", "smtp.*config", "email.*config",
      "mail.*setup", "create.*mailbox", "mailbox.*creat"],                       "43727"),
    (["email.*whitelist", "whitelist.*email", "email.*moderat",
      "spam.*whitelist", "mail.*whitelist"],                                      "43734"),
    (["antivirus", r"\bedr\b", r"\bdefender\b", "malware", r"\bvirus\b",
      "endpoint.*protect"],                                                       "43731"),
    ([r"\bvpn\b", "remote desktop", r"\brdp\b", r"\bvdi\b", "remote access",
      "citrix", "anyconnect"],                                                    "43714"),
    (["patch", "patching", "windows update", "os update", "security.*update",
      "kb\\d{6,}"],                                                               "43712"),
    (["backup.*fail", "restore.*fail", "backup.*restor", "restor.*backup",
      r"\bbackup\b", r"\brestore\b"],                                             "38125"),
    (["software install", "install.*software", "install.*application",
      "deploy.*application", "install.*tool", "application.*install"],           "43732"),
    ([r"\bdns\b", "dns.*record", "dns.*resolut", "name.*resolut",
      "dns.*provision"],                                                           "43725"),
    (["monitoring", r"\bsiem\b", "observability", "alert.*config",
      "log.*monitor"],                                                             "43474"),
    (["soc.*notif", "soc.*alert", "security.*incident", "soc.*response"],        "43729"),
    (["security.*vulnerab", "vulnerab.*remediati", "cve-", "pen.*test"],         "43716"),
    (["server.*health", r"\bbau\b", "health.*check", "windows.*server.*ops",
      "server.*ops"],                                                              "43711"),
    (["user.*access.*review", "access.*review", "access.*audit"],                "43705"),
    (["unix.*storage", "storage.*admin", "storage.*troubleshoot",
      "disk.*unix", "lvm", "san.*unix", "nfs.*unix"],                            "44715"),
    (["unix.*vendor", "vendor.*meeting.*unix", "unix.*vendor.*meet"],            "44726"),
    ([r"\bunix\b", r"\blinux\b", "unix.*health", "unix.*bau"],                   "44400"),
    (["database.*automat", "db.*automat", "automat.*database",
      "automat.*db"],                                                              "43709"),
    (["database.*backup", "db.*backup", "goldengate"],                            "43710"),
    (["oracle.*cloud", "oracle.*admin"],                                          "43702"),
    (["middleware.*bau", "middleware.*support", "middleware.*patch",
      "jboss", "weblogic", "websphere"],                                          "43876"),
    (["integration.*connect", "api.*connect", "mq.*connect"],                    "43721"),
    (["helpdesk", "it.*support", "general.*request"],                            "38124"),
]


def _detect_sr_type(summary: str) -> tuple[str, str] | tuple[None, None]:
    """Python keyword matching for SR type — runs before LLM to guarantee accuracy."""
    import re
    s = summary.lower()
    for patterns, type_id in _SR_TYPE_RULES:
        for pat in patterns:
            if re.search(pat, s):
                return type_id, SR_TYPES.get(type_id, "")
    return None, None


def _detect_subsidiary(summary: str) -> tuple[str, str] | tuple[None, None]:
    """Extract subsidiary from email domain or explicit company name in the summary."""
    import re
    # Step 1: email domain keyword
    m = re.search(r"@([\w.-]+)", summary, re.IGNORECASE)
    if m:
        domain = m.group(1).lower()
        keyword = domain.split(".")[0]  # "noqodi" from "noqodi.com"
        for sid, sname in SUBSIDIARIES.items():
            if keyword in sname.lower():
                return sid, sname
    # Step 2: company name mentioned anywhere in summary
    for sid, sname in SUBSIDIARIES.items():
        # Match on significant words (len > 3) from subsidiary name
        words = [w for w in re.split(r"\W+", sname.lower()) if len(w) > 3]
        for word in words:
            if re.search(r"\b" + re.escape(word) + r"\b", summary.lower()):
                return sid, sname
    return None, None


async def generate_jira_draft(summary: str, extra_sr_types: dict | None = None) -> AsyncIterator[str]:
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

    # Merge static SR_TYPES with any live-discovered types passed in from the router
    all_sr_types = {**SR_TYPES, **(extra_sr_types or {})}

    # ── Python-side detection (guaranteed, overrides LLM) ─────────────────────
    detected_sub_id,  detected_sub_name  = _detect_subsidiary(summary)
    detected_sr_id,   detected_sr_name   = _detect_sr_type(summary)

    # Build confirmed-fields note for the prompt so the LLM doesn't waste tokens
    confirmed: list[str] = []
    if detected_sub_id:
        confirmed.append(f'- subsidiary_id is CONFIRMED: "{detected_sub_id}" ({detected_sub_name})')
    if detected_sr_id:
        confirmed.append(f'- sr_type_id is CONFIRMED: "{detected_sr_id}" ({detected_sr_name})')
    confirmed_block = ("\n\nALREADY DETERMINED (do not change these):\n" + "\n".join(confirmed)) if confirmed else ""

    system = f"""You are a senior IT Service Management engineer at {org_name}.
Your job is to turn a brief issue summary into a Jira Service Request draft.{confirmed_block}

STEP 1 — ASSESS COMPLEXITY:
Before writing anything, judge the issue on these four factors:
  a) Investigation depth needed: is the cause obvious or does it require analysis?
  b) Number of systems/users affected: one person vs. a service vs. infrastructure-wide?
  c) Risk and business impact: cosmetic inconvenience vs. productivity loss vs. service outage?
  d) Engineering effort: a single action vs. multi-step troubleshooting vs. change + rollback plan?

Based on those factors, rate it LOW / MEDIUM / HIGH. Do not rely on issue category names — reason from the actual impact and effort the specific issue involves.

STEP 2 — APPLY DEPTH RULES:

LOW complexity (clear cause, single user/system, quick single-step fix, negligible business impact):
- Description: 2–3 sentences, ~40 words. What is needed, for whom, specific action required.
- Resolution Notes: 2–3 bullet points (past tense). Key action taken and confirmation of success.
- Effort: 0.25 h (default); use 0.5 h only if a second person or extra verification step is genuinely required.

MEDIUM complexity (requires investigation or multiple steps, impacts a team or service, moderate risk, some coordination needed):
- Description: 3–5 sentences, ~80 words. Affected system(s), observed symptom/metric, scope of impact, action required.
- Resolution Notes: 4–5 bullet points. Investigation, root cause, fix applied, validation, any follow-up.
- Effort: 1 h (default); go to 1.5–2 h only when multi-system coordination or waiting time is clearly involved.

HIGH complexity (unclear root cause, significant investigation, infrastructure or application-wide impact, risk of data loss/outage, requires coordination or change management):
- Description: 5–7 sentences, ~150 words. Affected systems and users, observed symptoms with metrics/errors, business impact, root cause hypothesis, any immediate actions taken, and what the engineer must do next.
- Resolution Notes: 5–7 bullet points. Initial triage, root cause identified, remediation steps, config/code changes made, testing/verification, stakeholder communication, preventive measures or follow-on tasks.
- Effort: 2 h (default); go to 3–4 h only for truly complex multi-system outages. Never exceed 4 h unless the summary explicitly states a prolonged incident.

EFFORT HOURS RULE: Always bias toward the lower end. The ticket records hands-on work time, not elapsed or waiting time. When in doubt, pick the smaller number.

GENERAL RULES:
- Plain, direct language. No filler, no generic boilerplate.
- Include user/email/server/application name if present in the summary.
- Resolution notes always in past tense (actions the engineer completed).
- Scale strictly to the assessed complexity — do not pad LOW issues or under-describe HIGH ones.

SUMMARY: concise ticket title, max 80 chars, action-verb style.

If subsidiary or sr_type are not already determined above, pick from:
SUBSIDIARIES: {_json.dumps(SUBSIDIARIES)}
SR TYPES: {_json.dumps(all_sr_types)}

Respond ONLY with valid JSON — no markdown fences, no explanation:
{{
  "summary": "<concise ticket title>",
  "subsidiary_id": "<numeric string ID>",
  "subsidiary_name": "<matching name>",
  "sr_type_id": "<numeric string ID>",
  "sr_type_name": "<matching name>",
  "description": "<description scaled to assessed complexity>",
  "effort_hours": <number>,
  "resolution_notes": ["<note 1>", "<note 2>", "...2–7 points based on complexity"]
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
        if "resolution_notes" not in draft or not isinstance(draft["resolution_notes"], list):
            draft["resolution_notes"] = []
    except Exception as e:
        yield _json.dumps({"stage": "error", "data": {"message": str(e)}}) + "\n"
        return

    # ── Override with Python-detected values (always wins over LLM guess) ─────
    if detected_sub_id:
        draft["subsidiary_id"]   = detected_sub_id
        draft["subsidiary_name"] = detected_sub_name
    if detected_sr_id:
        draft["sr_type_id"]   = detected_sr_id
        draft["sr_type_name"] = detected_sr_name

    yield _json.dumps({"stage": "draft_ready", "data": draft}) + "\n"


import asyncio
