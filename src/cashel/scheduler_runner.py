"""Runs one scheduled SSH audit. ``scheduler_service`` decides when."""

from __future__ import annotations

import logging
import os
import threading

logger = logging.getLogger(__name__)


def _extra_webhook_domains(settings: dict) -> list[str]:
    allowlist = settings.get("webhook_allowlist", "")
    return [d.strip() for d in allowlist.split(",") if d.strip()]


def _device_label(schedule: dict, vendor: str) -> str:
    """Name the device, for example ``ASA@10.0.0.1``. Also the default tag.

    Several firewalls can sit behind one address on different ports, so a
    non-standard port is part of the name.
    """
    port = "" if schedule["port"] == 22 else f":{schedule['port']}"
    return f"{vendor.upper()}@{schedule['host']}{port}"


def _record_failure(schedule: dict, vendor: str, error: str) -> None:
    from .activity_log import log_activity, ACTION_SSH_CONNECT
    from .schedule_store import record_run

    record_run(schedule["id"], "error", error)
    log_activity(
        ACTION_SSH_CONNECT,
        _device_label(schedule, vendor),
        vendor=vendor,
        success=False,
        error=error,
        details={"host": schedule["host"], "scheduled": True},
    )


def _send_failure_alerts(schedule: dict, error: str) -> None:
    from .notify import send_slack, send_teams, send_email
    from .settings import get_settings

    if not schedule.get("notify_on_error"):
        return
    settings = get_settings()
    for send, key in (
        (send_slack, "notify_slack_webhook"),
        (send_teams, "notify_teams_webhook"),
    ):
        send(
            schedule.get(key, ""),
            schedule,
            {},
            [],
            error=error,
            extra_webhook_domains=_extra_webhook_domains(settings),
        )
    send_email(
        schedule.get("notify_email", ""), schedule, {}, [], settings, error=error
    )


def report_interrupted(schedule_id: str) -> None:
    """Report a run that stopped part way and could not be repeated.

    The alerts go out in the background, so slow mail cannot delay the scheduler.
    """
    from .schedule_store import get_schedule

    schedule = get_schedule(schedule_id)
    if schedule is None:
        return
    error = (
        "The scheduler stopped during this audit. Check Audit History, "
        "then use Run now if the result is missing."
    )
    _record_failure(schedule, schedule["vendor"], error)
    threading.Thread(
        target=_send_failure_alerts, args=(schedule, error), daemon=True
    ).start()


# ── Job execution ──────────────────────────────────────────────────────────────


def _run_scheduled_audit(schedule_id: str, run=None):
    """Execute one scheduled SSH audit and persist results.

    *run* is the scheduler's claim on this slot; it is None for "Run now".
    """
    from .schedule_store import (
        get_enable_password,
        get_password,
        get_schedule,
        record_run,
    )
    from ._vendor_helpers import resolve_vendor
    from .ssh_connector import connect_and_pull
    from .advisories.assess import assess_config
    from .archive import save_audit
    from .activity_log import log_activity, ACTION_SSH_CONNECT
    from .audit_engine import (
        run_vendor_audit,
        run_compliance_checks,
        _sort_findings,
        _build_summary,
        _wrap_compliance,
    )
    from .notify import send_slack, send_teams, send_email
    from .settings import get_settings
    from .alert_engine import check_thresholds

    schedule = get_schedule(schedule_id, include_password=True)
    if not schedule or not schedule.get("enabled"):
        return

    vendor = schedule["vendor"]
    if vendor == "cisco":
        vendor = "asa"  # corrected to ftd below if the device says so
    host = schedule["host"]
    port = schedule["port"]
    username = schedule["username"]
    password = get_password(schedule_id)
    compliance = schedule.get("compliance") or None
    label = _device_label(schedule, vendor)

    upload_folder = os.environ.get("UPLOAD_FOLDER", "/tmp/cashel_uploads")
    os.makedirs(upload_folder, exist_ok=True)

    settings = get_settings()
    _extra_domains = _extra_webhook_domains(settings)

    def report_failure(error: str) -> None:
        # Closing the run first means a crash while the alerts are being sent
        # cannot repeat the audit and send them twice. It also fails when
        # another worker took this run over; that one reports its own result.
        if run is not None and not run.finish():
            logger.warning(
                "Schedule %s was taken over; not reporting: %s", schedule_id, error
            )
            return
        _record_failure(schedule, vendor, error)
        _send_failure_alerts(schedule, error)

    # ── SSH pull ──────────────────────────────────────────────────────────────
    temp_path = None
    try:
        temp_path, content = connect_and_pull(
            vendor,
            host,
            port,
            username,
            password,
            timeout=30,
            upload_folder=upload_folder,
            host_key_policy=settings.get("ssh_host_key_policy", "warn"),
            enable_password=get_enable_password(schedule_id),
            max_seconds=600,
        )
        if schedule["vendor"] == "cisco":
            vendor = resolve_vendor("cisco", content, "") or "asa"
            label = _device_label(schedule, vendor)
    except Exception as e:
        report_failure(str(e))
        return

    tag = schedule.get("tag") or label

    # ── Audit + compliance ────────────────────────────────────────────────────
    try:
        findings, parse, extra_data = run_vendor_audit(vendor, temp_path, content)

        if compliance:
            raw = run_compliance_checks(
                vendor, compliance, parse, extra_data, temp_path
            )
            findings += [_wrap_compliance(c) for c in raw]

        findings = _sort_findings(findings)
        summary = _build_summary(findings)
        if summary["status"] == "incomplete":
            # Archiving a partial read would make it the next drift baseline.
            raise RuntimeError(
                "Audit incomplete: " + "; ".join(summary["incomplete_reasons"])
            )
        if run is not None and not run.begin_save():
            logger.warning("Schedule %s was taken over; not saving twice", schedule_id)
            return

        # Drift baseline: the previous archived audit for this tag+vendor,
        # captured before this run is saved. Drift detection must never
        # break the audit itself.
        previous = None
        try:
            from .archive import latest_entry_for_tag

            previous = latest_entry_for_tag(tag, vendor)
        except Exception as _de:  # noqa: BLE001
            logger.warning("drift baseline lookup failed for tag %s: %s", tag, _de)

        audit_id, _ = save_audit(
            label,
            vendor,
            findings,
            summary,
            config_path=temp_path,
            tag=tag,
            advisories=assess_config(vendor, content),
        )
        escalated = _dispatch_regression_event(
            previous,
            findings,
            audit_id=audit_id,
            tag=tag,
            vendor=vendor,
            host=host,
            alert_on_escalation=bool(schedule.get("notify_on_escalation")),
        )
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=True,
            details={
                "host": host,
                "scheduled": True,
                "total": summary.get("total", 0),
                "high": summary.get("high", 0),
            },
        )
        record_run(schedule_id, "ok")

        try:
            check_thresholds(
                summary,
                schedule_id=schedule_id,
                audit_id=None,
                hostname=host,
            )
        except Exception as _ae:  # noqa: BLE001
            logger.warning(
                "check_thresholds failed for schedule %s: %s", schedule_id, _ae
            )

        should_notify_findings = (
            schedule.get("notify_on_critical") and summary.get("critical", 0) > 0
        ) or (schedule.get("notify_on_finding") and summary.get("high", 0) > 0)
        should_notify_findings = should_notify_findings or bool(escalated)
        if should_notify_findings:
            send_slack(
                schedule.get("notify_slack_webhook", ""),
                schedule,
                summary,
                findings,
                extra_webhook_domains=_extra_domains,
            )
            send_teams(
                schedule.get("notify_teams_webhook", ""),
                schedule,
                summary,
                findings,
                extra_webhook_domains=_extra_domains,
            )
            send_email(
                schedule.get("notify_email", ""), schedule, summary, findings, settings
            )

    except Exception as e:
        report_failure(str(e))
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


def _dispatch_regression_event(
    previous, findings, *, audit_id, tag, vendor, host, alert_on_escalation=False
) -> list:
    """Fire audit.regression when a scheduled audit finds NEW HIGH+ findings
    versus the previous archived audit for the same tag+vendor.

    With *alert_on_escalation* it also fires when a known finding rises to HIGH
    or CRITICAL, and returns those escalations. Quiet by design: no previous
    baseline, no new findings, or only medium/low drift => no event. Never raises.
    """
    from .audit_engine import _findings_to_strings
    from .gate import compare_findings, finding_severity

    try:
        if not previous:
            return []
        changes = compare_findings(findings, previous.get("findings", []))
        new = _findings_to_strings(changes["new"])
        severe_new = [
            f for f in changes["new"] if finding_severity(f) in ("critical", "high")
        ]
        escalated = [c for c in changes["escalated"] if c["to"] in ("critical", "high")]
        if not alert_on_escalation:
            escalated = []
        if not severe_new and not escalated:
            return []

        from . import webhooks

        webhooks.dispatch_event(
            "audit.regression",
            {
                "audit_id": audit_id,
                "baseline_audit_id": previous.get("id"),
                "tag": tag,
                "vendor": vendor,
                "host": host,
                "new_count": len(new),
                "resolved_count": len(changes["resolved"]),
                "new_findings": new[:50],
                "truncated": len(new) > 50,
                "escalated_count": len(escalated),
                "escalated_findings": [
                    {
                        "finding": _findings_to_strings([c["finding"]])[0],
                        "from": c["from"],
                        "to": c["to"],
                    }
                    for c in escalated[:50]
                ],
            },
        )
        return escalated
    except Exception as exc:  # noqa: BLE001
        logger.warning("audit.regression dispatch failed for tag %s: %s", tag, exc)
        return []


def run_now(schedule_id: str):
    """Fire the scheduled audit immediately in a daemon thread."""
    t = threading.Thread(target=_run_scheduled_audit, args=(schedule_id,), daemon=True)
    t.start()
