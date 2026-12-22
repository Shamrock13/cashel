"""Audit blueprint — /audit, /bulk_audit, /diff, /connect, /demo/*."""

import logging
import hashlib
import json
import os
import uuid
from pathlib import Path

from flask import Blueprint, jsonify, request, send_file

from cashel.extensions import limiter
from cashel.advisories.assess import VersionError, assess_config, clean_entered
from cashel._vendor_helpers import (
    ALL_VENDORS,
    VENDOR_DISPLAY,
    extract_hostname,
    read_config_text,
    resolve_vendor,
    validate_vendor_format,
)
from cashel._helpers import (
    _err,
    _make_temp_path,
    _MAX_FILE_BYTES,
    MAX_FILE_LIMIT_MESSAGE,
    _require_role,
    UPLOAD_FOLDER,
)
from cashel.audit_engine import (
    _findings_to_strings,
    _wrap_compliance,
    _sort_findings,
    _build_summary,
    run_vendor_audit,
    run_compliance_checks,
)
from cashel.diff import diff_configs
from cashel.archive import save_audit
from cashel.activity_log import (
    log_activity,
    ACTION_FILE_AUDIT,
    ACTION_SSH_CONNECT,
    ACTION_CONFIG_DIFF,
)
from cashel.runtime import DEMO_MODE
from cashel.reporter import generate_report, write_report_sidecar
from cashel.settings import get_settings
from cashel.ssh_connector import SUPPORTED_VENDORS, connect_and_pull

REPORTS_FOLDER = os.environ.get("REPORTS_FOLDER", "/tmp/cashel_reports")
logger = logging.getLogger(__name__)

audit_bp = Blueprint("audit", __name__)

# ── Demo mode: sample configs ─────────────────────────────────────────────────
_DEMO_SAMPLES_DIR = Path(__file__).parent.parent / "demo_samples"

_DEMO_CONFIGS = {
    "cisco_asa": {
        "label": "Cisco ASA — Enterprise Edge",
        "filename": "cisco_asa.txt",
        "vendor": "asa",
        "compliance": "cis",
        "description": "ASA 5525-X with ACL misconfigurations, SNMPv2, Telnet, and duplicate rules.",
    },
    "palo_alto": {
        "label": "Palo Alto PA-3220 — PAN-OS 11.1",
        "filename": "palo_alto.xml",
        "vendor": "paloalto",
        "description": "Any/any permit policy, missing log-end settings, and shadowed rules.",
    },
    "fortinet": {
        "label": "Fortinet FortiGate — Edge Firewall",
        "filename": "fortinet_fortigate.txt",
        "vendor": "fortinet",
        "description": "Unrestricted any/any policy with logging disabled and a duplicate rule.",
    },
    "aws": {
        "label": "AWS Security Groups — VPC Production",
        "filename": "aws_security_groups.json",
        "vendor": "aws",
        "description": "SSH/RDP open to 0.0.0.0/0 and a wildcard TCP 0-65535 rule.",
    },
}

_DEMO_COMPARISON_PAIRS = {
    "asa_weekly": {
        "label": "Cisco ASA — Week 1 vs Week 2",
        "vendor": "asa",
        "description": "Baseline with Telnet, any/any, and open HTTP management vs. hardened current config.",
        "file_a": "cisco_asa_baseline.txt",
        "file_b": "cisco_asa_current.txt",
        "label_a": "Week 1 — Baseline",
        "label_b": "Week 2 — Current",
    },
    "fortinet_patch": {
        "label": "Fortinet FortiGate — Pre-patch vs Post-patch",
        "vendor": "fortinet",
        "description": "Broad any/any policies and logging disabled vs. tightened rules with full logging.",
        "file_a": "fortinet_baseline.txt",
        "file_b": "fortinet_current.txt",
        "label_a": "Pre-patch — Baseline",
        "label_b": "Post-patch — Current",
    },
}

# Pre-canned demo SSH audit result (Cisco ASA scenario).
_DEMO_SSH_FINDINGS = [
    {
        "id": "CASHEL-ASA-MGMT-001",
        "vendor": "asa",
        "severity": "CRITICAL",
        "category": "exposure",
        "title": "Telnet management enabled",
        "message": "[CRITICAL] Telnet enabled on inside interface — transmits credentials in plaintext",
        "evidence": "telnet 10.0.0.0 255.255.255.0 inside",
        "affected_object": "management access",
        "confidence": "high",
        "impact": "Interactive firewall administration can expose credentials and session content to anyone able to observe the management path.",
        "remediation": "Disable Telnet with 'no telnet' and enforce SSH for all remote management access.",
        "verification": "Run 'show running-config telnet' and confirm no Telnet management entries remain.",
        "rollback": "Restore the prior Telnet line only if emergency console access is unavailable.",
        "suggested_commands": ["no telnet 10.0.0.0 255.255.255.0 inside"],
    },
    {
        "id": "CASHEL-ASA-SNMP-001",
        "vendor": "asa",
        "severity": "HIGH",
        "category": "protocol",
        "title": "SNMPv2 community string in use",
        "message": "[HIGH] SNMPv2 community string 'public' configured — no per-user auth, plaintext on wire",
        "evidence": "snmp-server community public",
        "affected_object": "SNMP service",
        "confidence": "high",
        "impact": "Shared SNMPv2 communities make attribution difficult and can expose monitoring data without strong authentication.",
        "remediation": "Migrate to SNMPv3 with authPriv. Remove all SNMPv2 community strings.",
        "verification": "Run 'show running-config snmp-server' and confirm only approved SNMPv3 users remain.",
        "rollback": "Re-add the prior community only for a time-boxed monitoring rollback.",
        "suggested_commands": ["no snmp-server community public"],
    },
    {
        "id": "CASHEL-ASA-ACL-001",
        "vendor": "asa",
        "severity": "HIGH",
        "category": "exposure",
        "title": "Unrestricted inbound ACL permit",
        "message": "[HIGH] ACL OUTSIDE_IN contains 'permit ip any any' — unrestricted inbound traffic",
        "evidence": "access-list OUTSIDE_IN extended permit ip any any",
        "affected_object": "OUTSIDE_IN",
        "rule_name": "permit ip any any",
        "confidence": "high",
        "impact": "A broad inbound permit can expose internal services and bypass the intended policy boundary.",
        "remediation": "Replace with explicit permit rules scoped to required sources, destinations, and services. Ensure a deny-all terminator exists.",
        "verification": "Run the audit again and confirm the broad permit finding is resolved while approved traffic still passes.",
        "rollback": "Restore the prior ACL from change backup if required services fail unexpectedly.",
        "suggested_commands": ["no access-list OUTSIDE_IN extended permit ip any any"],
    },
    {
        "id": "CASHEL-ASA-MGMT-002",
        "vendor": "asa",
        "severity": "HIGH",
        "category": "exposure",
        "title": "ASDM exposed to the internet",
        "message": "[HIGH] ASDM HTTP server accessible from 0.0.0.0/0 on outside interface",
        "evidence": "http 0.0.0.0 0.0.0.0 outside",
        "affected_object": "ASDM / HTTP management",
        "confidence": "high",
        "impact": "Exposing management UI to all internet sources increases brute-force and vulnerability exposure risk.",
        "remediation": "Restrict HTTP server to management subnets only: 'http <mgmt-subnet> <mask> inside'. Remove the 0.0.0.0/0 outside entry.",
        "verification": "Run 'show running-config http' and confirm outside interface access is limited to approved management subnets.",
        "rollback": "Reapply the prior HTTP rule only during an approved emergency access window.",
        "suggested_commands": ["no http 0.0.0.0 0.0.0.0 outside"],
    },
    {
        "id": "CASHEL-ASA-ACL-002",
        "vendor": "asa",
        "severity": "MEDIUM",
        "category": "hygiene",
        "title": "Duplicate ACL entry",
        "message": "[MEDIUM] Duplicate ACL rule — 'permit tcp any host 172.16.0.10 eq 80' appears twice in OUTSIDE_IN",
        "evidence": "access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 eq 80",
        "affected_object": "OUTSIDE_IN",
        "rule_name": "permit tcp any host 172.16.0.10 eq 80",
        "confidence": "medium",
        "impact": "Duplicate rules increase policy review effort and can obscure which rule actually carries traffic.",
        "remediation": "Remove the duplicate entry. Use 'show access-list' hit counts to identify and consolidate redundant rules.",
        "verification": "Run 'show access-list OUTSIDE_IN' and confirm only one approved HTTP permit remains.",
        "rollback": "Restore the duplicate entry from backup if removal changes hit-count behavior unexpectedly.",
        "suggested_commands": [
            "show access-list OUTSIDE_IN",
            "no access-list OUTSIDE_IN extended permit tcp any host 172.16.0.10 eq 80",
        ],
    },
    {
        "id": "CASHEL-ASA-HYGIENE-001",
        "vendor": "asa",
        "severity": "MEDIUM",
        "category": "hygiene",
        "title": "NTP is not configured",
        "message": "[MEDIUM] NTP not configured — log timestamps will be unreliable",
        "evidence": "No ntp server entries detected",
        "affected_object": "system clock",
        "confidence": "medium",
        "impact": "Unreliable timestamps reduce incident response quality and make audit correlation harder.",
        "remediation": "Configure at least two NTP servers: 'ntp server <ip> prefer'. Ensure NTP traffic is permitted by the management ACL.",
        "verification": "Run 'show ntp status' and confirm the firewall is synchronized to approved time sources.",
        "rollback": "Remove the new NTP servers if they are unreachable or not approved for the environment.",
        "suggested_commands": [
            "ntp server 10.10.10.10 prefer",
            "ntp server 10.10.10.11",
        ],
    },
    {
        "id": "CASHEL-ASA-COMPLIANCE-001",
        "vendor": "asa",
        "severity": "LOW",
        "category": "compliance",
        "title": "Login banner missing",
        "message": "[LOW] No login banner configured — required by CIS and STIG for legal notice",
        "evidence": "No banner login or banner motd statement detected",
        "affected_object": "login banner",
        "confidence": "medium",
        "impact": "Missing legal notice banners can weaken administrative access policy enforcement.",
        "remediation": "Add 'banner login' or 'banner motd' with an authorised-use warning.",
        "verification": "Open a new administrative session and confirm the approved banner is displayed before login.",
        "rollback": "Remove or replace the banner text if legal/compliance teams reject the wording.",
        "suggested_commands": [
            "banner login Authorized access only. Activity may be monitored."
        ],
    },
]

_DEMO_SSH_SUMMARY = {
    "score": 34,
    "total": 7,
    "critical": 1,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_DEMO_SAMPLE_REPORT_VERSION = "modern-audit-pdf-v2"


def _demo_sample_report_cache_key() -> str:
    """Fingerprint demo report inputs and templates so persistent caches refresh."""
    h = hashlib.sha256()
    h.update(_DEMO_SAMPLE_REPORT_VERSION.encode("utf-8"))
    h.update(json.dumps(_DEMO_SSH_FINDINGS, sort_keys=True).encode("utf-8"))
    h.update(json.dumps(_DEMO_SSH_SUMMARY, sort_keys=True).encode("utf-8"))
    for rel in (
        "templates/audit_report_pdf.html",
        "templates/_modern_report_pdf_styles.html",
    ):
        path = Path(__file__).resolve().parent.parent / rel
        try:
            h.update(path.read_bytes())
        except OSError:
            h.update(rel.encode("utf-8"))
    return h.hexdigest()[:12]


def _cleanup_stale_demo_report_cache(current_path: str) -> None:
    """Remove old demo sample PDFs so Render volumes do not keep stale visuals."""
    reports_dir = Path(REPORTS_FOLDER)
    for path in reports_dir.glob("demo_sample_report*.pdf"):
        if str(path) != current_path:
            try:
                path.unlink()
                sidecar = path.with_suffix(".json")
                if sidecar.exists():
                    sidecar.unlink()
            except OSError:
                logger.warning("Could not remove stale demo report cache: %s", path)


def get_demo_index_data() -> tuple[list, list]:
    """Return (demo_configs, demo_comparisons) card lists for the index template."""
    configs = [
        {
            "id": k,
            "label": v["label"],
            "vendor": v["vendor"],
            "compliance": v.get("compliance", ""),
            "description": v["description"],
        }
        for k, v in _DEMO_CONFIGS.items()
    ]
    comparisons = [
        {
            "id": k,
            "label": v["label"],
            "vendor": v["vendor"],
            "description": v["description"],
            "label_a": v["label_a"],
            "label_b": v["label_b"],
        }
        for k, v in _DEMO_COMPARISON_PAIRS.items()
    ]
    return configs, comparisons


def _safe_exception_detail(exc: Exception) -> str:
    """Return a client-safe exception summary for non-fatal warnings."""
    if get_settings().get("error_detail") == "full" or DEMO_MODE:
        return str(exc)
    return exc.__class__.__name__


def _report_warning(exc: Exception) -> str:
    return (
        "Audit completed, but PDF report generation failed: "
        f"{_safe_exception_detail(exc)}"
    )


@audit_bp.route("/demo/configs")
def demo_configs():
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404
    return jsonify(
        [
            {
                "id": k,
                "label": v["label"],
                "vendor": v["vendor"],
                "compliance": v.get("compliance", ""),
                "description": v["description"],
            }
            for k, v in _DEMO_CONFIGS.items()
        ]
    )


@audit_bp.route("/demo/load/<config_id>")
def demo_load(config_id):
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404
    if config_id not in _DEMO_CONFIGS:
        return jsonify({"error": "Unknown demo config."}), 404
    cfg = _DEMO_CONFIGS[config_id]
    file_path = _DEMO_SAMPLES_DIR / cfg["filename"]
    if not file_path.exists():
        return jsonify({"error": "Sample config file not found."}), 500
    return send_file(
        file_path,
        as_attachment=True,
        download_name=cfg["filename"],
        mimetype="text/plain",
    )


@audit_bp.route("/demo/comparisons")
def demo_comparisons():
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404
    return jsonify(
        [
            {
                "id": k,
                "label": v["label"],
                "vendor": v["vendor"],
                "description": v["description"],
                "label_a": v["label_a"],
                "label_b": v["label_b"],
            }
            for k, v in _DEMO_COMPARISON_PAIRS.items()
        ]
    )


@audit_bp.route("/demo/compare/<pair_id>")
def demo_compare(pair_id):
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404
    if pair_id not in _DEMO_COMPARISON_PAIRS:
        return jsonify({"error": "Unknown demo comparison."}), 404
    pair = _DEMO_COMPARISON_PAIRS[pair_id]
    path_a = str(_DEMO_SAMPLES_DIR / pair["file_a"])
    path_b = str(_DEMO_SAMPLES_DIR / pair["file_b"])
    if not Path(path_a).exists() or not Path(path_b).exists():
        return jsonify({"error": "Sample config files not found."}), 500
    try:
        result = diff_configs(pair["vendor"], path_a, path_b)
        result["vendor"] = pair["vendor"]
        result["filename_a"] = pair["label_a"]
        result["filename_b"] = pair["label_b"]
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"Comparison failed: {e}"}), 500


@audit_bp.route("/demo/ssh-audit", methods=["POST"])
def demo_ssh_audit():
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404
    return jsonify(
        {
            "findings": [f["message"] for f in _DEMO_SSH_FINDINGS],
            "enriched_findings": _DEMO_SSH_FINDINGS,
            "summary": _DEMO_SSH_SUMMARY,
            "detected_vendor": "asa",
            "host": "203.0.113.50",
            "archive_id": None,
        }
    )


@audit_bp.route("/demo/sample-report.pdf")
def demo_sample_report():
    """Serve a sample audit report PDF for marketing preview.

    Public — no authentication required (matches other /demo/* routes).
    Renders from pre-canned Cisco ASA findings through the same modern audit
    PDF path as live reports. The cache filename is content/template-versioned
    so persistent Render volumes do not serve stale legacy PDFs after deploys.
    """
    os.makedirs(REPORTS_FOLDER, exist_ok=True)
    cache_key = _demo_sample_report_cache_key()
    cached_path = os.path.join(REPORTS_FOLDER, f"demo_sample_report_{cache_key}.pdf")
    _cleanup_stale_demo_report_cache(cached_path)
    if not os.path.exists(cached_path):
        try:
            generate_report(
                _DEMO_SSH_FINDINGS,
                "cisco_asa_demo_edge.txt",
                "asa",
                compliance="cis",
                output_path=cached_path,
                summary=_DEMO_SSH_SUMMARY,
            )
            write_report_sidecar(
                cached_path,
                findings=_DEMO_SSH_FINDINGS,
                filename="cisco_asa_demo_edge.txt",
                vendor="asa",
                compliance="cis",
                summary=_DEMO_SSH_SUMMARY,
                report_id=f"demo-sample-{cache_key}",
            )
        except Exception as exc:
            return jsonify({"error": f"Could not generate sample report: {exc}"}), 500
    return send_file(
        cached_path,
        mimetype="application/pdf",
        as_attachment=False,
    )


@audit_bp.route("/demo/bulk-audit", methods=["POST"])
def demo_bulk_audit():
    """Run all demo sample configs through the audit engine and return bulk results."""
    if not DEMO_MODE:
        return jsonify({"error": "Not available outside demo mode."}), 404

    results = []
    for _cfg_id, cfg in _DEMO_CONFIGS.items():
        src_path = str(_DEMO_SAMPLES_DIR / cfg["filename"])
        vendor = cfg["vendor"]
        result_entry: dict = {
            "filename": cfg["label"],
            "status": "error",
            "findings": [],
            "enriched_findings": [],
            "summary": {},
            "vendor": vendor,
            "archive_id": None,
            "error": None,
        }
        try:
            findings, _parse, _extra = run_vendor_audit(vendor, src_path)
            findings = _sort_findings(findings)
            summary = _build_summary(findings)
            result_entry.update(
                {
                    "status": "ok",
                    "findings": _findings_to_strings(findings),
                    "enriched_findings": findings,
                    "summary": summary,
                }
            )
        except Exception as exc:  # noqa: BLE001
            result_entry["error"] = str(exc)
        results.append(result_entry)

    return jsonify(results)


@audit_bp.route("/audit", methods=["POST"])
@limiter.limit("30/minute")
@_require_role("admin", "auditor")
def run_audit():
    if "config" not in request.files or request.files["config"].filename == "":
        return jsonify({"error": "No config file uploaded"}), 400

    vendor = request.form.get("vendor", "auto").strip().lower()
    compliance = request.form.get("compliance", "").strip().lower() or None
    generate_pdf = request.form.get("report") == "1"
    archive_it = request.form.get("archive") == "1"
    tag = request.form.get("tag", "").strip() or None

    # Early vendor allowlist check — reject unknown values before touching disk.
    if vendor not in ("auto", *ALL_VENDORS):
        return jsonify({"error": f"Unknown vendor '{vendor}'."}), 400

    # Early compliance allowlist check.
    from cashel.schedule_store import VALID_FRAMEWORKS

    if compliance and compliance not in VALID_FRAMEWORKS:
        return jsonify({"error": f"Unknown compliance framework '{compliance}'."}), 400

    upload = request.files["config"]
    upload.seek(0, 2)
    if upload.tell() > _MAX_FILE_BYTES:
        return jsonify({"error": MAX_FILE_LIMIT_MESSAGE}), 413
    upload.seek(0)
    suffix = Path(upload.filename).suffix or ".txt"
    temp_path = _make_temp_path(suffix)
    upload.save(temp_path)

    try:
        content = read_config_text(temp_path)
    except OSError:
        content = ""

    # Resolves "auto", and routes Cisco configs to the ASA or FTD parser
    vendor = resolve_vendor(vendor, content, upload.filename) or ""

    if vendor not in ALL_VENDORS:
        os.remove(temp_path)
        return jsonify(
            {"error": "Could not determine vendor. Please select one manually."}
        ), 400

    try:
        entered_version = clean_entered(vendor, request.form.get("software_version"))
    except VersionError as exc:
        os.remove(temp_path)
        return jsonify({"error": str(exc)}), 400

    detected_hostname = extract_hostname(vendor, content)

    is_valid, validation_msg = validate_vendor_format(content, upload.filename, vendor)
    if not is_valid:
        os.remove(temp_path)
        return jsonify(
            {
                "error": f"Wrong vendor selected ({VENDOR_DISPLAY.get(vendor, vendor)}): {validation_msg}"
            }
        ), 400

    try:
        findings, parse, extra_data = run_vendor_audit(vendor, temp_path)

        if compliance and vendor not in ("aws", "azure", "gcp", "iptables", "nftables"):
            raw = run_compliance_checks(
                vendor, compliance, parse, extra_data, temp_path
            )
            findings += [_wrap_compliance(c) for c in raw]

        findings = _sort_findings(findings)
        summary = _build_summary(findings)
        advisories = assess_config(vendor, content, entered_version)

        report_filename = None
        report_warning = None
        if generate_pdf:
            report_name = f"cashel_report_{uuid.uuid4().hex[:8]}.pdf"
            report_path = os.path.join(REPORTS_FOLDER, report_name)
            try:
                generate_report(
                    findings,
                    upload.filename,
                    vendor,
                    compliance,
                    output_path=report_path,
                    summary=summary,
                    advisories=advisories,
                )
                write_report_sidecar(
                    report_path,
                    findings=findings,
                    filename=upload.filename,
                    vendor=vendor,
                    compliance=compliance,
                    summary=summary,
                    advisories=advisories,
                )
                report_filename = report_name
            except Exception as exc:
                logger.exception("PDF report generation failed for %s", upload.filename)
                report_warning = _report_warning(exc)

        # Optional archive save — skipped in demo mode
        archive_id = None
        if archive_it and not DEMO_MODE:
            archive_id, _ = save_audit(
                upload.filename,
                vendor,
                findings,
                summary,
                config_path=temp_path,
                tag=tag,
                advisories=advisories,
            )

        # Activity log — skipped in demo mode
        if not DEMO_MODE:
            log_activity(
                ACTION_FILE_AUDIT,
                upload.filename,
                vendor=vendor,
                success=True,
                details={
                    "total": summary.get("total", 0),
                    "high": summary.get("high", 0),
                    "archived": archive_id is not None,
                },
            )

        return jsonify(
            {
                "findings": _findings_to_strings(findings),
                "enriched_findings": findings,
                "summary": summary,
                "report": report_filename,
                "report_warning": report_warning,
                "detected_vendor": vendor,
                "detected_hostname": detected_hostname,
                "archive_id": archive_id,
                "advisories": advisories,
            }
        )

    except Exception as e:
        logger.exception(
            "File audit failed for %s (%s): %s",
            upload.filename,
            e.__class__.__name__,
            e,
        )
        if not DEMO_MODE:
            log_activity(
                ACTION_FILE_AUDIT,
                upload.filename,
                vendor=vendor or "unknown",
                success=False,
                error=str(e),
                details={"exception_type": e.__class__.__name__},
            )
        return jsonify(
            {
                "error": _err(
                    e,
                    "Audit failed. Check your configuration file and vendor selection.",
                )
            }
        ), 500
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@audit_bp.route("/diff", methods=["POST"])
@limiter.limit("30/minute")
def run_diff():
    if "config_a" not in request.files or "config_b" not in request.files:
        return jsonify(
            {"error": "Two config files required (config_a and config_b)"}
        ), 400
    if (
        request.files["config_a"].filename == ""
        or request.files["config_b"].filename == ""
    ):
        return jsonify({"error": "Both config files must be selected"}), 400

    vendor = request.form.get("vendor", "auto").strip().lower()

    # Early vendor allowlist check before touching disk.
    if vendor not in ("auto", *ALL_VENDORS):
        return jsonify({"error": f"Unknown vendor '{vendor}'."}), 400

    upload_a = request.files["config_a"]
    upload_b = request.files["config_b"]
    suffix_a = Path(upload_a.filename).suffix or ".txt"
    suffix_b = Path(upload_b.filename).suffix or ".txt"
    path_a = _make_temp_path(suffix_a)
    path_b = _make_temp_path(suffix_b)
    upload_a.save(path_a)
    upload_b.save(path_b)

    try:
        if any(os.path.getsize(p) > _MAX_FILE_BYTES for p in (path_a, path_b)):
            return jsonify({"error": MAX_FILE_LIMIT_MESSAGE}), 413

        # Auto-detect or resolve cisco from the first file if needed
        if vendor in ("auto", "cisco", "asa"):
            content = read_config_text(path_a)
            vendor = resolve_vendor(vendor, content, upload_a.filename) or ""

        if vendor not in ALL_VENDORS:
            return jsonify(
                {"error": "Could not determine vendor. Please select one manually."}
            ), 400

        result = diff_configs(vendor, path_a, path_b)
        result["vendor"] = vendor
        result["filename_a"] = upload_a.filename
        result["filename_b"] = upload_b.filename

        log_activity(
            ACTION_CONFIG_DIFF,
            f"{upload_a.filename} → {upload_b.filename}",
            vendor=vendor,
            success=True,
            details={
                "added": len(result.get("added", [])),
                "removed": len(result.get("removed", [])),
                "unchanged": len(result.get("unchanged", [])),
            },
        )
        return jsonify(result)

    except Exception as e:
        log_activity(
            ACTION_CONFIG_DIFF,
            f"{upload_a.filename} → {upload_b.filename}",
            vendor=vendor or "unknown",
            success=False,
            error=str(e),
        )
        return jsonify(
            {
                "error": _err(
                    e,
                    "Audit failed. Check your configuration file and vendor selection.",
                )
            }
        ), 500
    finally:
        for p in (path_a, path_b):
            if os.path.exists(p):
                os.remove(p)


@audit_bp.route("/connect", methods=["POST"])
@limiter.limit("10/minute")
@_require_role("admin", "auditor")
def live_connect():
    host = request.form.get("host", "").strip()
    port = request.form.get("port", "22").strip() or "22"
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    vendor = request.form.get("vendor", "").strip().lower()
    compliance = request.form.get("compliance", "").strip().lower() or None
    tag = request.form.get("tag", "").strip() or None

    if not host or not username or not vendor:
        return jsonify({"error": "host, username, and vendor are required"}), 400
    any_cisco = vendor == "cisco"
    if any_cisco:
        vendor = "asa"  # corrected to ftd below if the device says so
    if vendor not in SUPPORTED_VENDORS:
        return jsonify({"error": f"Live SSH not supported for vendor '{vendor}'."}), 400

    # PEM key-based auth (optional)
    pem_key_path = None
    pem_passphrase = request.form.get("pem_passphrase", "") or None
    pem_upload = request.files.get("pem_key")
    if pem_upload and pem_upload.filename:
        pem_path = _make_temp_path(".pem")
        pem_upload.save(pem_path)
        try:
            os.chmod(pem_path, 0o600)
        except OSError:
            pass
        pem_key_path = pem_path

    label = f"{vendor.upper()}@{host}"

    try:
        _settings = get_settings()
        temp_path, _ = connect_and_pull(
            vendor,
            host,
            port,
            username,
            password,
            timeout=30,
            upload_folder=UPLOAD_FOLDER,
            host_key_policy=_settings.get("ssh_host_key_policy", "warn"),
            pem_key_path=pem_key_path,
            pem_passphrase=pem_passphrase,
            enable_password=request.form.get("enable_password", ""),
        )
        if any_cisco:
            vendor = resolve_vendor("cisco", read_config_text(temp_path), "") or "asa"
            label = f"{vendor.upper()}@{host}"
    except Exception as e:
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=False,
            error=str(e),
            details={"host": host, "port": port},
        )
        return jsonify({"error": f"Connection failed: {e}"}), 500
    finally:
        if pem_key_path and os.path.exists(pem_key_path):
            os.remove(pem_key_path)

    try:
        findings, parse, extra_data = run_vendor_audit(vendor, temp_path)

        if compliance and vendor not in ("aws", "azure", "gcp", "iptables", "nftables"):
            raw = run_compliance_checks(
                vendor, compliance, parse, extra_data, temp_path
            )
            findings += [_wrap_compliance(c) for c in raw]

        findings = _sort_findings(findings)
        summary = _build_summary(findings)
        advisories = assess_config(vendor, read_config_text(temp_path))

        # Save successful SSH audits to Audit History (store plain strings)
        archive_id, _ = save_audit(
            label,
            vendor,
            findings,
            summary,
            config_path=temp_path,
            tag=tag,
            advisories=advisories,
        )

        # Log successful activity
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=True,
            details={
                "host": host,
                "port": port,
                "total": summary.get("total", 0),
                "high": summary.get("high", 0),
            },
        )

        return jsonify(
            {
                "findings": _findings_to_strings(findings),
                "enriched_findings": findings,
                "summary": summary,
                "detected_vendor": vendor,
                "host": host,
                "archive_id": archive_id,
                "advisories": advisories,
            }
        )

    except Exception as e:
        log_activity(
            ACTION_SSH_CONNECT,
            label,
            vendor=vendor,
            success=False,
            error=str(e),
            details={"host": host, "port": port},
        )
        return jsonify(
            {
                "error": _err(
                    e,
                    "Audit failed. Check your configuration file and vendor selection.",
                )
            }
        ), 500
    finally:
        if "temp_path" in dir() and os.path.exists(temp_path):
            os.remove(temp_path)


@audit_bp.route("/bulk_audit", methods=["POST"])
@limiter.limit("10/minute")
@_require_role("admin", "auditor")
def bulk_audit():
    """Audit multiple config files in one request.

    Accepts: multipart/form-data with repeated field ``configs[]``.
    Optional shared fields: vendor (default auto), compliance, archive (1/0), tag.
    Returns: JSON list of per-file result objects.
    """
    uploads = request.files.getlist("configs[]")
    if not uploads or all(u.filename == "" for u in uploads):
        return jsonify({"error": "No config files uploaded"}), 400

    vendor_override = request.form.get("vendor", "auto").strip().lower()
    compliance = request.form.get("compliance", "").strip().lower() or None
    archive_it = request.form.get("archive") == "1"
    tag_prefix = request.form.get("tag", "").strip() or None

    # Early allowlist checks before processing any files.
    if vendor_override not in ("auto", *ALL_VENDORS):
        return jsonify({"error": f"Unknown vendor '{vendor_override}'."}), 400
    from cashel.schedule_store import VALID_FRAMEWORKS

    if compliance and compliance not in VALID_FRAMEWORKS:
        return jsonify({"error": f"Unknown compliance framework '{compliance}'."}), 400

    results = []

    for upload in uploads:
        if upload.filename == "":
            continue

        suffix = Path(upload.filename).suffix or ".txt"
        temp_path = _make_temp_path(suffix)
        upload.save(temp_path)

        result_entry = {
            "filename": upload.filename,
            "status": "error",
            "findings": [],
            "summary": {},
            "vendor": None,
            "archive_id": None,
            "error": None,
        }

        try:
            if os.path.getsize(temp_path) > _MAX_FILE_BYTES:
                result_entry["error"] = MAX_FILE_LIMIT_MESSAGE
                results.append(result_entry)
                continue

            content = read_config_text(temp_path)
            vendor = resolve_vendor(vendor_override, content, upload.filename) or ""

            if vendor not in ALL_VENDORS:
                result_entry["error"] = "Could not determine vendor"
                results.append(result_entry)
                continue

            is_valid, validation_msg = validate_vendor_format(
                content, upload.filename, vendor
            )
            if not is_valid:
                result_entry["error"] = validation_msg
                results.append(result_entry)
                continue

            findings, parse, extra_data = run_vendor_audit(vendor, temp_path)

            if compliance and vendor not in (
                "aws",
                "azure",
                "gcp",
                "iptables",
                "nftables",
            ):
                raw = run_compliance_checks(
                    vendor, compliance, parse, extra_data, temp_path
                )
                findings += [_wrap_compliance(c) for c in raw]

            findings = _sort_findings(findings)
            summary = _build_summary(findings)
            advisories = assess_config(vendor, content)

            archive_id = None
            if archive_it:
                tag = (
                    f"{tag_prefix}/{upload.filename}" if tag_prefix else upload.filename
                )
                archive_id, _ = save_audit(
                    upload.filename,
                    vendor,
                    findings,
                    summary,
                    config_path=temp_path,
                    tag=tag,
                    advisories=advisories,
                )

            log_activity(
                ACTION_FILE_AUDIT,
                upload.filename,
                vendor=vendor,
                success=True,
                details={
                    "bulk": True,
                    "total": summary.get("total", 0),
                    "high": summary.get("high", 0),
                    "archived": archive_id is not None,
                },
            )

            result_entry.update(
                {
                    "status": "ok",
                    "vendor": vendor,
                    "findings": _findings_to_strings(findings),
                    "enriched_findings": findings,
                    "summary": summary,
                    "archive_id": archive_id,
                    "advisories": advisories,
                }
            )

        except Exception as e:
            result_entry["error"] = str(e)
            log_activity(
                ACTION_FILE_AUDIT,
                upload.filename,
                vendor=vendor_override,
                success=False,
                error=str(e),
                details={"bulk": True},
            )
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

        results.append(result_entry)

    return jsonify(results)
