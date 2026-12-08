"""
Runtime configuration manager.
All settings stored in PostgreSQL infraguardian_settings table.
Provides in-memory cache with invalidation.

Secret values (is_secret=True) are encrypted at rest using Fernet symmetric
encryption. Set CLOUDPULSE_SECRET_KEY to a valid Fernet key (generate once
with: python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")

If CLOUDPULSE_SECRET_KEY is not set, secrets are stored and returned as-is
(backward-compatible, but unencrypted — set the key in production).

Encrypted values are prefixed with "ENC:" in the DB. Existing plaintext
secrets are read as-is and re-encrypted on the next write.
"""
from __future__ import annotations
import asyncio
import logging
import os
from typing import Dict, Optional, Set
from sqlalchemy import text
from app.database import AsyncSessionLocal

log = logging.getLogger(__name__)

_cache: Dict[str, str] = {}       # decrypted values
_secrets: Set[str] = set()        # keys that are is_secret=True
_loaded = False
_lock = asyncio.Lock()

_ENC_PREFIX = "ENC:"


# ─────────────────────────────────────────────────────────────────────────────
# Fernet helpers
# ─────────────────────────────────────────────────────────────────────────────

def _fernet():
    """Return a Fernet instance if CLOUDPULSE_SECRET_KEY is set, else None."""
    key = os.environ.get("CLOUDPULSE_SECRET_KEY", "").strip()
    if not key:
        return None
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode())
    except Exception as e:
        log.error("CLOUDPULSE_SECRET_KEY is set but invalid — secrets will be stored unencrypted: %s", e)
        return None


def _encrypt(value: str) -> str:
    """Encrypt a secret value. Returns 'ENC:<token>' or plaintext if no key."""
    if not value:
        return value
    f = _fernet()
    if not f:
        return value
    return _ENC_PREFIX + f.encrypt(value.encode()).decode()


def _decrypt(value: str) -> str:
    """Decrypt a secret value. Handles both ENC: prefixed and legacy plaintext."""
    if not value or not value.startswith(_ENC_PREFIX):
        return value  # plaintext — pre-encryption legacy value
    f = _fernet()
    if not f:
        log.warning("CLOUDPULSE_SECRET_KEY not set — cannot decrypt secret value")
        return ""
    try:
        from cryptography.fernet import InvalidToken
        return f.decrypt(value[len(_ENC_PREFIX):].encode()).decode()
    except Exception:
        log.warning("Failed to decrypt secret value — key may have changed")
        return ""


# ─────────────────────────────────────────────────────────────────────────────
# Cache
# ─────────────────────────────────────────────────────────────────────────────

async def _load_all():
    global _cache, _secrets, _loaded
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            text("SELECT key, value, is_secret FROM infraguardian_settings")
        )
        rows = result.fetchall()

    new_cache: Dict[str, str] = {}
    new_secrets: Set[str] = set()
    for key, value, is_secret in rows:
        raw = value or ""
        if is_secret:
            new_secrets.add(key)
            new_cache[key] = _decrypt(raw)
        else:
            new_cache[key] = raw

    _cache   = new_cache
    _secrets = new_secrets
    _loaded  = True


async def get(key: str, default: str = "") -> str:
    global _loaded
    if not _loaded:
        async with _lock:
            if not _loaded:
                await _load_all()
    return _cache.get(key, default)


async def get_int(key: str, default: int = 0) -> int:
    v = await get(key, str(default))
    try:
        return int(v)
    except (ValueError, TypeError):
        return default


async def get_float(key: str, default: float = 0.0) -> float:
    v = await get(key, str(default))
    try:
        return float(v)
    except (ValueError, TypeError):
        return default


async def get_bool(key: str, default: bool = False) -> bool:
    v = await get(key, str(default))
    return v.lower() in ("true", "1", "yes", "on")


async def set_value(key: str, value: str, updated_by: str = "system"):
    global _cache, _secrets
    # Encrypt if this key is a secret
    store_value = _encrypt(value) if key in _secrets else value
    async with AsyncSessionLocal() as db:
        await db.execute(
            text("""
                UPDATE infraguardian_settings
                SET value = :val, updated_at = NOW(), updated_by = :by
                WHERE key = :key
            """),
            {"val": store_value, "key": key, "by": updated_by}
        )
        await db.commit()
    _cache[key] = value  # cache the plaintext


async def get_all_by_category(category: str) -> list[dict]:
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            text("""
                SELECT key, value, description, is_secret
                FROM infraguardian_settings
                WHERE category = :cat
                ORDER BY key
            """),
            {"cat": category}
        )
        rows = result.fetchall()
    return [
        {
            "key":         r[0],
            "value":       "***" if r[3] and r[1] else (r[1] or ""),
            "description": r[2],
            "is_secret":   r[3],
        }
        for r in rows
    ]


async def get_all() -> list[dict]:
    """Return all settings for the admin page. Secrets are masked."""
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            text("""
                SELECT key, value, category, description, is_secret
                FROM infraguardian_settings
                ORDER BY category, key
            """)
        )
        rows = result.fetchall()
    return [
        {
            "key":         r[0],
            "value":       "***" if r[4] and r[1] else (r[1] or ""),
            "category":    r[2],
            "description": r[3],
            "is_secret":   r[4],
        }
        for r in rows
    ]


async def load_all():
    """Public wrapper for cache warm-up on startup."""
    await _load_all()


async def invalidate_cache():
    global _loaded
    _loaded = False


def encryption_status() -> dict:
    """Return whether encryption is active — used by health/admin endpoints."""
    f = _fernet()
    return {
        "enabled":  f is not None,
        "key_set":  bool(os.environ.get("CLOUDPULSE_SECRET_KEY", "").strip()),
    }
