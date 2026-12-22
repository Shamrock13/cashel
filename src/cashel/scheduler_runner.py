"""Runs one scheduled SSH audit. ``scheduler_service`` decides when."""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)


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
    from ._vendor_helpers import read_config_text, resolve_vendor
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
    label = f"{vendor.upper()}@{host}"

    upload_folder = os.environ.get("UPLOAD_FOLDER", "/tmp/cashel_uploads")
    os.makedirs(upload_folder, exist_ok=True)

    settings = get_settings()
    _extra_domains = [
        d.strip() for d in settings.get("webhook_allowlist", "").split(",") if d.strip()
    ]

    # ── SSH pull ──────────────────────────────────────────────────────────────
    temp_path = None
    try:
        temp_path, _ = connect_and_pull(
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
            vendor = resolve_vendor("cisco", read_config_text(temp_path), "") or "asa"
            label = f"{vendor.upper()}@{host}"
    except Exception as e:
        record_run(schedule_id, "error", str(e))
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=False,
            error=str(e),
            details={"host": host, "scheduled": True},
        )
        if schedule.get("notify_on_error"):
            send_slack(
                schedule.get("notify_slack_webhook", ""),
                schedule,
                {},
                [],
                error=str(e),
                extra_webhook_domains=_extra_domains,
            )
            send_teams(
                schedule.get("notify_teams_webhook", ""),
                schedule,
                {},
                [],
                error=str(e),
                extra_webhook_domains=_extra_domains,
            )
            send_email(
                schedule.get("notify_email", ""),
                schedule,
                {},
                [],
                settings,
                error=str(e),
            )
        return

    tag = schedule.get("tag") or label

    # ── Audit + compliance ────────────────────────────────────────────────────
    try:
        findings, parse, extra_data = run_vendor_audit(vendor, temp_path)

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
            advisories=assess_config(vendor, read_config_text(temp_path)),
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
        record_run(schedule_id, "error", str(e))
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=False,
            error=str(e),
            details={"host": host, "scheduled": True},
        )
        if schedule.get("notify_on_error"):
            send_slack(
                schedule.get("notify_slack_webhook", ""),
                schedule,
                {},
                [],
                error=str(e),
                extra_webhook_domains=_extra_domains,
            )
            send_teams(
                schedule.get("notify_teams_webhook", ""),
                schedule,
                {},
                [],
                error=str(e),
                extra_webhook_domains=_extra_domains,
            )
            send_email(
                schedule.get("notify_email", ""),
                schedule,
                {},
                [],
                settings,
                error=str(e),
            )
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
    import threading

    t = threading.Thread(target=_run_scheduled_audit, args=(schedule_id,), daemon=True)
    t.start()
