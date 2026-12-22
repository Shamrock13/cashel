"""Gunicorn configuration for Cashel."""

import os
import secrets as _secrets
import subprocess
import sys

# Ensure all workers share the same Flask SECRET_KEY.
# Without this, each worker generates its own random key (web.py fallback),
# causing session cookies signed by one worker to be rejected by another.
if not os.environ.get("CASHEL_SECRET"):
    os.environ["CASHEL_SECRET"] = _secrets.token_hex(32)

# ── Server ────────────────────────────────────────────────────────────────────
bind = f"0.0.0.0:{os.environ.get('PORT', '5000')}"

# WEB_CONCURRENCY is set by Render (and other PaaS) based on available CPUs/RAM.
# GUNICORN_WORKERS is our own override for self-hosted deployments.
# Render's value takes priority so the instance isn't overloaded on zero-downtime deploys.
workers = int(
    os.environ.get("WEB_CONCURRENCY") or os.environ.get("GUNICORN_WORKERS", "2")
)

timeout = 120
preload_app = False  # each worker imports the app independently

# ── Scheduler ─────────────────────────────────────────────────────────────────
# Scheduled audits run in one separate process, started here by the master.
# Web workers never run them, whatever the worker count. Set
# CASHEL_SKIP_SCHEDULER=1 to run `python -m cashel.scheduler_service` yourself.
_scheduler = None


def when_ready(server):
    global _scheduler
    from cashel.scheduler_service import enabled

    if enabled():
        _scheduler = subprocess.Popen(
            [sys.executable, "-m", "cashel.scheduler_service", "--exit-with-parent"]
        )


def on_exit(server):
    if _scheduler and _scheduler.poll() is None:
        _scheduler.terminate()
