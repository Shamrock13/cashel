"""Run claims and the scheduler heartbeat, shared through SQLite.

A due run belongs to whichever process inserts its claim first, so overlapping
schedulers (for example during a rolling deployment) still produce one SSH pull,
one archive row and one set of notifications.

Claim states:

* ``running``: the owner is pulling or auditing. If the owner dies its lease
  runs out and another scheduler may take the run over.
* ``saving``: the archive write has begun. A run that dies here is reported
  rather than repeated, because a repeat could archive or notify twice.
* ``done``, ``skipped`` and ``interrupted`` are final.
"""

from __future__ import annotations

import os
import socket
import time
from datetime import datetime, timedelta, timezone

from .db import get_conn

LEASE_SECONDS = 90
MISSED_RUN_GRACE = 300  # a run this late, in seconds, waits for its next slot
MAX_ATTEMPTS = 2
HEARTBEAT_STALE_SECONDS = 60
_KEEP_SECONDS = 30 * 86400
_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def last_due(schedule: dict, now: datetime) -> datetime:
    """Return the most recent UTC time at or before *now* the schedule was due."""
    frequency = schedule.get("frequency", "daily")
    due = now.replace(minute=int(schedule.get("minute", 0)), second=0, microsecond=0)
    if frequency == "hourly":
        return due if due <= now else due - timedelta(hours=1)
    due = due.replace(hour=int(schedule.get("hour", 2)))
    if frequency == "weekly":
        weekday = _WEEKDAYS.index(schedule.get("day_of_week", "mon"))
        due -= timedelta(days=(now.weekday() - weekday) % 7)
        return due if due <= now else due - timedelta(days=7)
    return due if due <= now else due - timedelta(days=1)


def _key(due: datetime) -> str:
    return due.strftime("%Y-%m-%dT%H:%MZ")


def claim(schedule_id: str, due: datetime, owner: str) -> bool:
    """Atomically take a due run. Only one caller ever gets True."""
    now = time.time()
    conn = get_conn()
    cur = conn.execute(
        """
        INSERT OR IGNORE INTO schedule_runs
            (schedule_id, due_at, owner, status, attempts, started_at, lease_until)
        VALUES (?, ?, ?, 'running', 1, ?, ?)
        """,
        (schedule_id, _key(due), owner, now, now + LEASE_SECONDS),
    )
    conn.commit()
    return cur.rowcount == 1


def skip_current(schedule: dict) -> None:
    """Mark the slot that has just passed as handled.

    Without this, saving a 02:00 schedule at 02:03 would run it straight away.
    """
    now = time.time()
    due = last_due(schedule, datetime.now(timezone.utc))
    conn = get_conn()
    conn.execute(
        """
        INSERT OR IGNORE INTO schedule_runs
            (schedule_id, due_at, owner, status, attempts, started_at,
             lease_until, finished_at)
        VALUES (?, ?, '', 'skipped', 0, ?, 0, ?)
        """,
        (schedule["id"], _key(due), now, now),
    )
    conn.commit()


class Run:
    """A claimed run held by one owner."""

    def __init__(self, schedule_id: str, due_at: str, owner: str):
        self.schedule_id = schedule_id
        self.due_at = due_at
        self.owner = owner

    def _update(self, assignments: str, values: tuple, where: str) -> bool:
        conn = get_conn()
        cur = conn.execute(
            f"UPDATE schedule_runs SET {assignments} "
            f"WHERE schedule_id=? AND due_at=? AND owner=? AND {where}",
            (*values, self.schedule_id, self.due_at, self.owner),
        )
        conn.commit()
        return cur.rowcount == 1

    def renew(self) -> bool:
        return self._update(
            "lease_until=?",
            (time.time() + LEASE_SECONDS,),
            "status IN ('running', 'saving')",
        )

    def begin_save(self) -> bool:
        """Return False when another scheduler has taken this run over."""
        return self._update("status='saving'", (), "status='running'")

    def finish(self) -> bool:
        """Close the run. Returns False if it is not ours, or already closed."""
        return self._update(
            "status='done', finished_at=?",
            (time.time(),),
            "status IN ('running', 'saving')",
        )


def recover_expired(owner: str) -> tuple[list[Run], list[str]]:
    """Take over runs whose owner died.

    Returns the runs to repeat and the schedule IDs whose run was lost.
    """
    now = time.time()
    conn = get_conn()
    rows = conn.execute(
        """
        SELECT * FROM schedule_runs
        WHERE status IN ('running', 'saving') AND lease_until < ?
        """,
        (now,),
    ).fetchall()
    retry: list[Run] = []
    lost: list[str] = []
    for row in rows:
        repeat = row["status"] == "running" and row["attempts"] < MAX_ATTEMPTS
        # Matching the old lease makes this safe when two schedulers race.
        cur = conn.execute(
            """
            UPDATE schedule_runs
            SET owner=?, attempts=attempts+?, lease_until=?, status=?, finished_at=?
            WHERE schedule_id=? AND due_at=? AND owner=? AND lease_until=? AND status=?
            """,
            (
                owner,
                1 if repeat else 0,
                now + LEASE_SECONDS,
                "running" if repeat else "interrupted",
                None if repeat else now,
                row["schedule_id"],
                row["due_at"],
                row["owner"],
                row["lease_until"],
                row["status"],
            ),
        )
        conn.commit()
        if cur.rowcount != 1:
            continue
        if repeat:
            retry.append(Run(row["schedule_id"], row["due_at"], owner))
        else:
            lost.append(row["schedule_id"])
    return retry, lost


def prune() -> None:
    conn = get_conn()
    conn.execute(
        "DELETE FROM schedule_runs WHERE finished_at < ?",
        (time.time() - _KEEP_SECONDS,),
    )
    conn.commit()


# ── Heartbeat ─────────────────────────────────────────────────────────────────


def beat() -> None:
    conn = get_conn()
    conn.execute(
        """
        INSERT INTO scheduler_heartbeat (id, beat_at, host, pid) VALUES (1, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            beat_at=excluded.beat_at, host=excluded.host, pid=excluded.pid
        """,
        (time.time(), socket.gethostname(), os.getpid()),
    )
    conn.commit()


def heartbeat_age() -> float | None:
    """Seconds since the scheduler last checked in, or None if it never has."""
    row = get_conn().execute("SELECT beat_at FROM scheduler_heartbeat").fetchone()
    return None if row is None else max(0.0, time.time() - row["beat_at"])


def scheduler_running() -> bool:
    age = heartbeat_age()
    return age is not None and age <= HEARTBEAT_STALE_SECONDS
