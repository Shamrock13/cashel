"""Global application settings — persisted as JSON.

SMTP passwords and API keys are encrypted at rest using Fernet (see crypto.py).
Legacy plaintext passwords are transparently migrated on next save.
"""

import json
import os
import sqlite3

from .crypto import encrypt, decrypt

_DEFAULT_SETTINGS_DIR = os.path.join(os.path.expanduser("~"), ".config", "cashel")
_DEFAULT_SETTINGS_FILE = os.path.join(_DEFAULT_SETTINGS_DIR, "settings.json")
SETTINGS_FILE = os.environ.get("SETTINGS_FILE", _DEFAULT_SETTINGS_FILE)

# Valid values for enumerated security settings.
VALID_SSH_KEY_POLICIES = ("warn", "strict")
VALID_ERROR_DETAIL = ("sanitized", "full")
VALID_SYSLOG_PROTOCOLS = ("udp", "tcp")
VALID_SYSLOG_FACILITIES = (
    "kernel",
    "user",
    "daemon",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)

DEFAULTS: dict = {
    # ── General ───────────────────────────────────────────────────────────────
    "auto_pdf": False,
    "auto_archive": False,
    "default_compliance": "",
    # ── SMTP (scheduled-audit email alerts) ───────────────────────────────────
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_tls": True,
    # ── Security — SSH ────────────────────────────────────────────────────────
    # Controls how unknown SSH host keys are handled for Live Connect audits.
    # "warn"   → save the first key a host shows, refuse it if the key changes (default)
    # "strict" → reject connections to hosts not in known_hosts (most secure)
    "ssh_host_key_policy": "warn",
    # ── Security — Webhooks ───────────────────────────────────────────────────
    # Comma-separated list of extra hostname suffixes allowed as webhook targets,
    # in addition to the built-in allowlist (hooks.slack.com, webhook.office.com,
    # discord.com).  Example: "webhooks.mycorp.com, hooks.internal.net"
    "webhook_allowlist": "",
    # ── Security — Error detail ───────────────────────────────────────────────
    # "sanitized" → return generic messages to the browser (production default)
    # "full"      → return raw exception text (development only)
    "error_detail": "sanitized",
    # ── Authentication ────────────────────────────────────────────────────────
    # When auth_enabled is True, all web UI and API routes require the API key.
    # The key is stored encrypted (api_key_enc) and never shown after first
    # generation — treat it like a password.  Session lifetime controls how long
    # a browser login is valid (sliding window).
    "auth_enabled": False,
    "session_lifetime_minutes": 480,  # 8 hours default
    # ── Syslog ────────────────────────────────────────────────────────────────
    # Forward application events to a remote syslog server for SIEM integration.
    # Protocol: "udp" (RFC 3164, default) or "tcp" (reliable delivery).
    # Facility: LOCAL0–LOCAL7, DAEMON, USER.
    "syslog_enabled": False,
    "syslog_host": "localhost",
    "syslog_port": 514,
    "syslog_protocol": "udp",
    "syslog_facility": "local0",
}


def _login_expected() -> bool:
    """Whether to ask for a login when the settings do not say.

    The settings file can be lost, for example with a replaced container. Once
    there are user accounts, that must not open Cashel to everyone.
    """
    from .user_store import has_users

    try:
        return has_users()
    except sqlite3.Error:
        return True


def get_settings() -> dict:
    """Return current settings merged with defaults (so new keys always present)."""
    try:
        with open(SETTINGS_FILE) as f:
            data = json.load(f)
        merged = {**DEFAULTS, **{k: data[k] for k in DEFAULTS if k in data}}
        if "auth_enabled" not in data:
            merged["auth_enabled"] = _login_expected()
        # Older versions could save "auto_add", which accepted any host key.
        if merged["ssh_host_key_policy"] not in VALID_SSH_KEY_POLICIES:
            merged["ssh_host_key_policy"] = "warn"
        # Decrypt smtp_password — stored encrypted, exposed in-process as plaintext
        if data.get("smtp_password_enc"):
            merged["smtp_password"] = decrypt(data["smtp_password_enc"])
        return merged
    except (FileNotFoundError, json.JSONDecodeError):
        return {**DEFAULTS, "auth_enabled": _login_expected()}


def save_settings(data: dict) -> dict:
    """Persist settings. Unknown keys are ignored. Returns the saved dict."""
    merged = {}
    for k, default in DEFAULTS.items():
        merged[k] = data.get(k, default)
    if "auth_enabled" not in data:
        merged["auth_enabled"] = get_settings()["auth_enabled"]

    # Validate enumerated fields before persisting.
    if merged["ssh_host_key_policy"] not in VALID_SSH_KEY_POLICIES:
        merged["ssh_host_key_policy"] = "warn"
    if merged["error_detail"] not in VALID_ERROR_DETAIL:
        merged["error_detail"] = "sanitized"
    if merged["syslog_protocol"] not in VALID_SYSLOG_PROTOCOLS:
        merged["syslog_protocol"] = "udp"
    if merged["syslog_facility"] not in VALID_SYSLOG_FACILITIES:
        merged["syslog_facility"] = "local0"
    try:
        merged["syslog_port"] = int(merged["syslog_port"])
        if not 1 <= merged["syslog_port"] <= 65535:
            merged["syslog_port"] = 514
    except (TypeError, ValueError):
        merged["syslog_port"] = 514

    # Encrypt smtp_password before persisting; store under smtp_password_enc
    smtp_pw = merged.pop("smtp_password", "")
    if smtp_pw:
        merged["smtp_password_enc"] = encrypt(smtp_pw)
    elif "smtp_password_enc" not in merged:
        merged["smtp_password_enc"] = ""
    merged.pop("smtp_password", None)

    os.makedirs(os.path.dirname(SETTINGS_FILE), exist_ok=True)
    with open(SETTINGS_FILE, "w") as f:
        json.dump(merged, f, indent=2)

    # Return with decrypted values so callers get the expected keys
    merged["smtp_password"] = smtp_pw
    return merged
