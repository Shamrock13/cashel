"""Scheduled audits run once, in one process, whatever the web workers do."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import cashel.db as db_mod
from cashel import schedule_runs, schedule_store
from cashel.scheduler_service import Scheduler

ROOT = Path(__file__).resolve().parents[1]
ASA = (
    "hostname edge\n"
    "access-list OUT extended permit tcp any any eq 23\n"
    "access-group OUT in interface outside\n"
)
NOON = datetime(2026, 1, 7, 12, 0, 2, tzinfo=timezone.utc)  # a Wednesday


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(db_mod, "DB_PATH", str(tmp_path / "cashel.db"))
    monkeypatch.setattr(db_mod, "_local", threading.local())
    monkeypatch.setenv("CASHEL_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.setenv("UPLOAD_FOLDER", str(tmp_path / "uploads"))
    db_mod.init_db()
    return tmp_path


@pytest.fixture
def pulls(db, monkeypatch):
    """Replace the SSH pull and notifications, and count both."""
    import cashel.notify as notify
    import cashel.ssh_connector as ssh

    calls = {"ssh": [], "slack": [], "config": ASA, "hook": lambda: None}

    def pull(vendor, host, *_args, **_kwargs):
        calls["ssh"].append((vendor, host))
        calls["hook"]()
        path = db / f"pull{len(calls['ssh'])}.txt"
        path.write_text(calls["config"])
        return str(path), calls["config"]

    monkeypatch.setattr(ssh, "connect_and_pull", pull)
    monkeypatch.setattr(
        notify, "send_slack", lambda *a, **_k: calls["slack"].append(a[0])
    )
    monkeypatch.setattr(notify, "send_teams", lambda *_a, **_k: None)
    monkeypatch.setattr(notify, "send_email", lambda *_a, **_k: None)
    return calls


def make(**overrides):
    data = {
        "name": "edge",
        "vendor": "asa",
        "host": "10.0.0.1",
        "username": "u",
        "password": "p",
        "tag": "edge",
        "hour": 12,
        "minute": 0,
        "notify_on_finding": True,
        "notify_on_critical": True,
        "notify_slack_webhook": "https://hooks.slack.com/x",
        **overrides,
    }
    return schedule_store.create_schedule(data)["id"]


def archived():
    return db_mod.get_conn().execute("SELECT COUNT(*) FROM audits").fetchone()[0]


# ── Timing ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "schedule, expected",
    [
        ({"frequency": "hourly", "minute": 0}, "2026-01-07T12:00"),
        ({"frequency": "hourly", "minute": 30}, "2026-01-07T11:30"),
        ({"frequency": "daily", "hour": 12, "minute": 0}, "2026-01-07T12:00"),
        ({"frequency": "daily", "hour": 13, "minute": 0}, "2026-01-06T13:00"),
        ({"frequency": "weekly", "day_of_week": "wed", "hour": 12}, "2026-01-07T12:00"),
        ({"frequency": "weekly", "day_of_week": "wed", "hour": 13}, "2025-12-31T13:00"),
        ({"frequency": "weekly", "day_of_week": "sun", "hour": 3}, "2026-01-04T03:00"),
    ],
)
def test_last_due(schedule, expected):
    assert schedule_runs.last_due(schedule, NOON).strftime("%Y-%m-%dT%H:%M") == expected


# ── One run per slot ──────────────────────────────────────────────────────────


def test_overlapping_schedulers_run_a_slot_once(pulls):
    make()
    schedulers = [Scheduler() for _ in range(4)]
    barrier = threading.Barrier(4)

    def race(scheduler):
        barrier.wait()
        scheduler.tick(NOON)
        scheduler.wait()

    threads = [threading.Thread(target=race, args=(s,)) for s in schedulers]
    [t.start() for t in threads]
    [t.join() for t in threads]
    for scheduler in schedulers:
        scheduler.tick(NOON + timedelta(seconds=5))
        scheduler.wait()

    assert len(pulls["ssh"]) == 1
    assert archived() == 1
    assert len(pulls["slack"]) == 1


def test_each_slot_runs(pulls):
    make(frequency="hourly")
    scheduler = Scheduler()
    for hour in range(3):
        scheduler.tick(NOON + timedelta(hours=hour))
        scheduler.wait()
    assert len(pulls["ssh"]) == 3


def test_edit_pause_and_delete_need_no_restart(pulls):
    schedule_id = make()
    scheduler = Scheduler()
    schedule_store.update_schedule(schedule_id, {"hour": 15, "host": "10.0.0.2"})
    scheduler.tick(NOON)
    assert pulls["ssh"] == []

    scheduler.tick(NOON + timedelta(hours=3))
    scheduler.wait()
    assert pulls["ssh"] == [("asa", "10.0.0.2")]

    schedule_store.update_schedule(schedule_id, {"enabled": False})
    scheduler.tick(NOON + timedelta(days=1, hours=3))
    schedule_store.update_schedule(schedule_id, {"enabled": True})
    schedule_store.delete_schedule(schedule_id)
    scheduler.tick(NOON + timedelta(days=2, hours=3))
    scheduler.wait()
    assert len(pulls["ssh"]) == 1


def test_saving_a_schedule_does_not_run_the_slot_that_just_passed(pulls):
    just_now = datetime.now(timezone.utc) - timedelta(minutes=1)
    timing = {"hour": just_now.hour, "minute": just_now.minute}
    make(**timing)
    other = make(hour=(just_now.hour + 5) % 24)
    schedule_store.update_schedule(other, timing)
    scheduler = Scheduler()
    scheduler.tick()
    scheduler.wait()
    assert pulls["ssh"] == []


def test_a_slot_missed_by_a_restart_still_runs_but_an_old_one_does_not(pulls):
    make()
    late = Scheduler()
    late.tick(NOON + timedelta(minutes=30))
    assert pulls["ssh"] == []
    late.tick(NOON + timedelta(minutes=2))
    late.wait()
    assert len(pulls["ssh"]) == 1


# ── Interrupted runs ──────────────────────────────────────────────────────────


def _expire_leases():
    db_mod.get_conn().execute("UPDATE schedule_runs SET lease_until = 0")
    db_mod.get_conn().commit()


def test_a_run_interrupted_before_saving_is_repeated_once(pulls):
    schedule_id = make()
    due = schedule_runs.last_due({"hour": 12}, NOON)
    assert schedule_runs.claim(schedule_id, due, "dead")
    survivor = Scheduler()
    survivor.tick(NOON)
    survivor.wait()
    assert pulls["ssh"] == []  # the lease has not run out yet

    _expire_leases()
    survivor.tick(NOON)
    survivor.wait()
    survivor.tick(NOON)
    survivor.wait()
    assert len(pulls["ssh"]) == 1
    assert archived() == 1


def test_a_run_interrupted_while_saving_is_reported_not_repeated(pulls):
    schedule_id = make()
    due = schedule_runs.last_due({"hour": 12}, NOON)
    schedule_runs.claim(schedule_id, due, "dead")
    run = schedule_runs.Run(schedule_id, schedule_runs._key(due), "dead")
    assert run.begin_save()
    _expire_leases()
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    assert pulls["ssh"] == []
    assert "stopped during" in schedule_store.get_schedule(schedule_id)["last_error"]


def test_a_stalled_owner_does_not_save_after_losing_its_run(pulls):
    make()
    stalled, survivor = Scheduler(), Scheduler()

    def take_over():
        pulls["hook"] = lambda: None
        _expire_leases()
        survivor.tick(NOON)
        survivor.wait()

    pulls["hook"] = take_over
    stalled.tick(NOON)
    stalled.wait()
    assert len(pulls["ssh"]) == 2
    assert archived() == 1
    assert len(pulls["slack"]) == 1


@pytest.mark.parametrize("stage", ["pull", "audit"])
def test_a_replaced_worker_does_not_report_its_failure(pulls, monkeypatch, stage):
    """The worker that took over succeeded, so a late failure says nothing."""
    import cashel.audit_engine as engine

    schedule_id = make(
        notify_on_error=True, notify_on_finding=False, notify_on_critical=False
    )
    stalled, survivor = Scheduler(), Scheduler()
    audit = engine.run_vendor_audit

    def take_over_then_fail(*_):
        pulls["hook"] = lambda: None
        monkeypatch.setattr(engine, "run_vendor_audit", audit)
        _expire_leases()
        survivor.tick(NOON)
        survivor.wait()
        raise RuntimeError("late failure")

    if stage == "pull":
        pulls["hook"] = take_over_then_fail
    else:
        monkeypatch.setattr(engine, "run_vendor_audit", take_over_then_fail)
    stalled.tick(NOON)
    stalled.wait()
    schedule = schedule_store.get_schedule(schedule_id)
    assert len(pulls["ssh"]) == 2
    assert (schedule["last_status"], schedule["last_error"] or "") == ("ok", "")
    assert archived() == 1
    assert pulls["slack"] == []


def test_a_failure_is_still_reported_by_the_worker_that_owns_the_run(pulls):
    def fail():
        raise RuntimeError("no route to host")

    pulls["hook"] = fail
    schedule_id = make(notify_on_error=True)
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    assert "no route" in schedule_store.get_schedule(schedule_id)["last_error"]
    assert len(pulls["slack"]) == 1


# ── Cisco schedules and escalation alerts ─────────────────────────────────────


@pytest.mark.parametrize(
    "extra, vendor", [("", "asa"), ("NGFW Version 7.4.1\n", "ftd")]
)
def test_cisco_schedules_run(pulls, extra, vendor):
    pulls["config"] = extra + ASA
    schedule_id = make(vendor="cisco")
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    schedule = schedule_store.get_schedule(schedule_id)
    assert schedule["last_status"] == "ok", schedule["last_error"]
    assert schedule["last_success"] == schedule["last_run"]
    row = db_mod.get_conn().execute("SELECT vendor FROM audits").fetchone()
    assert row["vendor"] == vendor


def test_scheduled_run_after_a_manual_audit_reports_no_drift(pulls, monkeypatch):
    from cashel import archive, audit_engine, webhooks

    events = []
    monkeypatch.setattr(webhooks, "dispatch_event", lambda *a: events.append(a))
    path = Path(db_mod.DB_PATH).parent / "manual.txt"
    path.write_text(ASA)
    findings, _, _ = audit_engine.run_vendor_audit("asa", str(path))
    archive.save_audit(
        "m", "asa", findings, audit_engine._build_summary(findings), tag="edge"
    )
    make()
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    assert archived() == 2
    assert [e for e in events if e[0] == "audit.regression"] == []


def test_enable_password_is_stored_encrypted_and_never_returned(db):
    schedule_id = make(enable_password="topsecret")
    shown = schedule_store.get_schedule(schedule_id)
    assert shown["has_enable_password"] is True
    assert not [k for k in shown if k.endswith("password_enc")]
    row = db_mod.get_conn().execute("SELECT * FROM schedules").fetchone()
    assert "topsecret" not in row["enable_password_enc"]
    schedule_store.update_schedule(schedule_id, {"name": "renamed"})
    assert schedule_store.get_enable_password(schedule_id) == "topsecret"


def test_upgrade_keeps_escalation_alerts_for_existing_schedules(db):
    make()
    conn = db_mod.get_conn()
    for column in ("notify_on_escalation", "enable_password_enc", "last_success"):
        conn.execute(f"ALTER TABLE schedules DROP COLUMN {column}")
    conn.commit()
    db_mod.init_db()
    make(name="new")
    flags = {
        s["name"]: s["notify_on_escalation"] for s in schedule_store.list_schedules()
    }
    assert flags == {"edge": True, "new": False}


# ── Health ────────────────────────────────────────────────────────────────────


def test_health_follows_the_heartbeat(db, monkeypatch):
    import cashel.web as web

    monkeypatch.setattr(web, "DEMO_MODE", False)
    client = web.app.test_client()
    assert client.get("/health/scheduler").status_code == 503
    schedule_runs.beat()
    assert client.get("/health/scheduler").status_code == 200
    assert client.get("/health").get_json()["scheduler_running"] is True

    db_mod.get_conn().execute("UPDATE scheduler_heartbeat SET beat_at = beat_at - 120")
    db_mod.get_conn().commit()
    stopped = client.get("/health/scheduler")
    assert stopped.status_code == 503
    assert stopped.get_json()["heartbeat_age_seconds"] >= 120
    assert client.get("/health").get_json()["scheduler_running"] is False
    assert client.get("/livez").status_code == 200


def _wait_for(check, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if result := check():
            return result
        time.sleep(0.2)
    raise AssertionError("timed out")


def _children(pid):
    out = subprocess.run(
        ["ps", "-o", "pid=", "--ppid", str(pid)], capture_output=True, text=True
    )
    return [int(p) for p in out.stdout.split()]


def test_gunicorn_starts_one_scheduler_and_restarts_it(db, monkeypatch):
    """Two real web workers, one scheduler, a crash, then a clean stop."""
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src"),
        "CASHEL_DB": str(db / "server.db"),
        "SETTINGS_FILE": str(db / "settings.json"),
        "REPORTS_FOLDER": str(db / "reports"),
        "PORT": str(port),
        "GUNICORN_WORKERS": "2",
    }
    for name in ("WEB_CONCURRENCY", "DEMO_MODE", "CASHEL_DEMO_MODE"):
        env.pop(name, None)
    env.pop("CASHEL_SKIP_SCHEDULER", None)
    env["CASHEL_ADVISORY_REFRESH"] = "0"
    server = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "-c", "gunicorn.conf.py", "cashel.web:app"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    monkeypatch.setattr(db_mod, "DB_PATH", str(db / "server.db"))
    monkeypatch.setattr(db_mod, "_local", threading.local())

    def beating_pid():
        try:
            row = (
                db_mod.get_conn()
                .execute("SELECT pid FROM scheduler_heartbeat")
                .fetchone()
            )
        except Exception:
            return None
        return row and row["pid"]

    try:
        first = _wait_for(beating_pid)
        assert len(_children(server.pid)) == 3  # two workers and one supervisor
        os.kill(first, signal.SIGKILL)
        second = _wait_for(lambda: (p := beating_pid()) != first and p)
        assert server.poll() is None
    finally:
        server.terminate()
        server.wait(20)

    def gone():
        try:
            os.kill(second, 0)
        except ProcessLookupError:
            return True
        return False

    _wait_for(gone)


# ── Recovery and isolation ────────────────────────────────────────────────────


def _until(done, seconds=5):
    end = time.monotonic() + seconds
    while not done() and time.monotonic() < end:
        time.sleep(0.02)
    return done()


def test_an_interrupted_run_sends_the_error_alert_once(pulls):
    schedule_id = make(notify_on_error=True)
    due = schedule_runs.last_due({"hour": 12}, NOON)
    schedule_runs.claim(schedule_id, due, "dead")
    assert schedule_runs.Run(schedule_id, schedule_runs._key(due), "dead").begin_save()
    _expire_leases()
    for scheduler in (Scheduler(), Scheduler()):
        scheduler.tick(NOON)
        scheduler.wait()
    assert _until(lambda: pulls["slack"])
    time.sleep(0.1)
    assert len(pulls["slack"]) == 1
    assert pulls["ssh"] == []


def test_a_crash_while_sending_the_error_alert_does_not_repeat_the_audit(
    pulls, monkeypatch
):
    import cashel.notify as notify

    def unreachable():
        raise RuntimeError("no route to host")

    pulls["hook"] = unreachable
    send = notify.send_slack
    survivor = Scheduler()

    def another_scheduler_looks(*args, **kwargs):
        send(*args, **kwargs)
        _expire_leases()  # what is left behind when the process dies here
        survivor.tick(NOON)
        survivor.wait()

    monkeypatch.setattr(notify, "send_slack", another_scheduler_looks)
    make(notify_on_error=True)
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    assert len(pulls["ssh"]) == 1
    assert len(pulls["slack"]) == 1


def test_one_broken_schedule_does_not_stop_the_others_or_look_healthy(pulls):
    broken = make(name="broken", frequency="weekly", host="10.0.0.9")
    make(name="good")
    conn = db_mod.get_conn()
    conn.execute("UPDATE schedules SET day_of_week='someday' WHERE id=?", (broken,))
    conn.commit()
    scheduler = Scheduler()
    with pytest.raises(ValueError):
        scheduler.tick(NOON)
    scheduler.wait()
    assert pulls["ssh"] == [("asa", "10.0.0.1")]
    assert not schedule_runs.scheduler_running()

    schedule_store.delete_schedule(broken)
    scheduler.tick(NOON)
    assert schedule_runs.scheduler_running()


def test_devices_behind_one_address_have_their_own_history(pulls):
    make(tag="")
    make(tag="", port=2222)
    scheduler = Scheduler()
    scheduler.tick(NOON)
    scheduler.wait()
    rows = db_mod.get_conn().execute("SELECT tag, version FROM audits").fetchall()
    assert {tuple(row) for row in rows} == {
        ("ASA@10.0.0.1", 1),
        ("ASA@10.0.0.1:2222", 1),
    }
