"""The process that runs scheduled audits: ``python -m cashel.scheduler_service``.

Web workers never run schedules. Gunicorn starts this service once from its
master process (see ``gunicorn.conf.py``). The service reads schedules from the
database on every pass, so edits, pauses and deletes made in any web worker take
effect without a restart.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

from . import schedule_runs
from .schedule_runs import Run

logger = logging.getLogger(__name__)

POLL_SECONDS = 5
MAX_CONCURRENT_AUDITS = 3
_MAX_RESTART_DELAY = 60


class Scheduler:
    """Starts each due audit once, in a small pool of threads."""

    def __init__(self) -> None:
        self.owner = uuid.uuid4().hex
        self._active: dict[Run, threading.Thread] = {}
        self._slots = threading.Semaphore(MAX_CONCURRENT_AUDITS)
        self._last_prune = 0.0

    def tick(self, now: datetime | None = None) -> None:
        """Run one pass: check in, keep leases alive, and start due audits."""
        from .schedule_store import list_schedules
        from .scheduler_runner import report_interrupted

        now = now or datetime.now(timezone.utc)
        for run, thread in list(self._active.items()):
            if thread.is_alive():
                run.renew()
            else:
                del self._active[run]

        retry, lost = schedule_runs.recover_expired(self.owner)
        for run in retry:
            logger.warning("Repeating interrupted audit for %s", run.schedule_id)
            self._start(run)
        for schedule_id in lost:
            report_interrupted(schedule_id)

        failed = None
        for schedule in list_schedules():
            try:
                self._start_if_due(schedule, now)
            except Exception as exc:  # noqa: BLE001
                # One unreadable schedule must not hold up the others.
                logger.exception("Schedule %s could not be checked", schedule["id"])
                failed = exc

        if time.monotonic() - self._last_prune > 3600 or not self._last_prune:
            self._last_prune = time.monotonic()
            schedule_runs.prune()

        # Checked in last, so a pass that keeps failing shows up as a stopped
        # scheduler in /health/scheduler.
        if failed:
            raise failed
        schedule_runs.beat()

    def _start_if_due(self, schedule: dict, now: datetime) -> None:
        if not schedule["enabled"]:
            return
        due = schedule_runs.last_due(schedule, now)
        if (now - due).total_seconds() > schedule_runs.MISSED_RUN_GRACE:
            return
        if schedule_runs.claim(schedule["id"], due, self.owner):
            self._start(Run(schedule["id"], schedule_runs._key(due), self.owner))

    def _start(self, run: Run) -> None:
        thread = threading.Thread(target=self._execute, args=(run,), daemon=True)
        self._active[run] = thread
        thread.start()

    def _execute(self, run: Run) -> None:
        from .scheduler_runner import _run_scheduled_audit

        with self._slots:
            try:
                _run_scheduled_audit(run.schedule_id, run=run)
            except Exception:  # noqa: BLE001
                logger.exception("Scheduled audit %s failed", run.schedule_id)
            finally:
                run.finish()

    def wait(self, timeout: float = 30) -> None:
        """Wait for audits in progress (used by tests)."""
        for thread in list(self._active.values()):
            thread.join(timeout)


def _loop(stop: threading.Event) -> None:
    from .advisories import store
    from .db import init_db

    init_db()
    scheduler = Scheduler()
    refresh: threading.Thread | None = None
    while not stop.is_set():
        try:
            scheduler.tick()
        except Exception:  # noqa: BLE001
            # A locked database must not end the service. If passes keep
            # failing, the heartbeat goes stale and /health/scheduler reports it.
            logger.exception("Scheduler pass failed")
        try:
            if not (refresh and refresh.is_alive()) and store.refresh_due():
                refresh = store.refresh_in_background()
        except Exception:  # noqa: BLE001
            logger.exception("Advisory refresh could not start")
        stop.wait(POLL_SECONDS)


def _stop_on_signal() -> threading.Event:
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    return stop


def _watch_parent(stop: threading.Event) -> None:
    """Stop when the process that started this one goes away."""
    parent = os.getppid()

    def watch() -> None:
        while os.getppid() == parent and not stop.is_set():
            stop.wait(1)
        stop.set()

    threading.Thread(target=watch, daemon=True).start()


def run_worker(stop: threading.Event) -> None:
    from .settings import get_settings
    from .syslog_handler import configure_syslog

    configure_syslog(get_settings())
    logger.info("Cashel scheduler started")
    _loop(stop)


def supervise(stop: threading.Event) -> None:
    """Keep one scheduler worker running, restarting it if it exits."""
    delay = 1
    while not stop.is_set():
        started = time.monotonic()
        worker = subprocess.Popen(
            [sys.executable, "-m", "cashel.scheduler_service", "--worker"]
        )
        while worker.poll() is None and not stop.is_set():
            stop.wait(0.5)
        if stop.is_set():
            worker.terminate()
            try:
                worker.wait(10)
            except subprocess.TimeoutExpired:
                worker.kill()
            return
        delay = (
            1
            if time.monotonic() - started > _MAX_RESTART_DELAY
            else min(delay * 2, _MAX_RESTART_DELAY)
        )
        logger.error(
            "Scheduler exited with code %s; restarting in %ss", worker.returncode, delay
        )
        stop.wait(delay)


def enabled() -> bool:
    """False in demo mode, or when CASHEL_SKIP_SCHEDULER=1 is set."""
    from .runtime import DEMO_MODE

    return not DEMO_MODE and os.environ.get("CASHEL_SKIP_SCHEDULER") != "1"


def start_in_background() -> None:
    """Run the scheduler inside this process (single-process dev server)."""
    threading.Thread(target=_loop, args=(threading.Event(),), daemon=True).start()


def main(argv: list[str]) -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [scheduler] %(levelname)s %(message)s"
    )
    stop = _stop_on_signal()
    if "--worker" in argv:
        _watch_parent(stop)
        run_worker(stop)
        return
    if "--exit-with-parent" in argv:
        _watch_parent(stop)
    supervise(stop)


if __name__ == "__main__":
    main(sys.argv[1:])
