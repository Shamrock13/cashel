"""REST API v1 blueprint — /api/v1/*.

CSRF-exempt; authenticated via X-API-Key header.
All responses use the envelope: {"ok": bool, "data": ..., "error": str|null}
"""

import os
from pathlib import Path

from flask import Blueprint, jsonify, request

from cashel.extensions import limiter, csrf
from cashel.advisories import store as advisory_store
from cashel.advisories.assess import (
    VersionError,
    assess_config,
    clean_entered,
    recheck_entry,
)
from cashel.advisories.feeds import FeedError
from cashel._vendor_helpers import (
    ALL_VENDORS,
    extract_hostname,
    read_config_text,
    resolve_vendor,
)
from cashel._helpers import (
    _err,
    _make_temp_path,
    _MAX_FILE_BYTES,
    MAX_FILE_LIMIT_MESSAGE,
    _require_role,
)
from cashel.archive import save_audit, get_entry, list_archive
from cashel.audit_engine import (
    _findings_to_strings,
    _wrap_compliance,
    _sort_findings,
    _build_summary,
    run_vendor_audit,
    run_compliance_checks,
)
from cashel.diff import diff_configs
from cashel.remediation import generate_plan, plan_to_markdown

api_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
csrf.exempt(api_bp)


def _api_ok(data):
    return jsonify({"ok": True, "data": data, "error": None})


def _api_err(message, status=400):
    return jsonify({"ok": False, "data": None, "error": message}), status


@api_bp.route("/audit", methods=["POST"])
@limiter.limit("30/minute")
def api_audit():
    """Audit a firewall config file and return findings with a security score.
    ---
    tags:
      - Audit
    consumes:
      - multipart/form-data
    parameters:
      - name: config
        in: formData
        type: file
        required: true
        description: Firewall configuration file to audit.
      - name: vendor
        in: formData
        type: string
        required: false
        default: auto
        description: "Vendor hint. One of: auto, asa, ftd, fortinet, paloalto, pfsense, juniper, iptables, nftables, aws, azure, gcp."
      - name: compliance
        in: formData
        type: string
        required: false
        description: "Optional compliance framework: cis, nist, pci, hipaa, stig, soc2."
      - name: archive
        in: formData
        type: string
        required: false
        default: "1"
        description: "Set to '0' to skip saving the result to audit history."
      - name: tag
        in: formData
        type: string
        required: false
        description: Optional label for grouping audits (e.g. device hostname).
      - name: software_version
        in: formData
        type: string
        required: false
        description: "Full software release, for example 9.18(4)22. Used for the advisory check when the config does not state it."
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Audit completed successfully.
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: object
              properties:
                archive_id:
                  type: string
                  description: ID of the saved audit entry, or null if not archived.
                vendor:
                  type: string
                summary:
                  type: object
                  properties:
                    critical:
                      type: integer
                      description: Count of CRITICAL-severity findings.
                    high:
                      type: integer
                    medium:
                      type: integer
                    total:
                      type: integer
                    score:
                      type: integer
                      description: Security score 0–100.
                findings:
                  type: array
                  items:
                    type: string
                detected_hostname:
                  type: string
                advisories:
                  type: object
                  description: "Published CVEs for the software version (ASA, FTD, FortiGate and Palo Alto), or null. Never changes the score."
            error:
              type: string
      400:
        description: Missing or invalid parameters.
      401:
        description: Authentication required.
      413:
        description: File exceeds the 25 MB limit.
      429:
        description: Rate limit exceeded (30 requests/minute).
    """
    if "config" not in request.files or not request.files["config"].filename:
        return _api_err("config file is required")

    vendor = request.form.get("vendor", "auto").strip().lower()
    compliance = request.form.get("compliance", "").strip().lower() or None
    archive_it = request.form.get("archive", "1") == "1"
    tag = request.form.get("tag", "").strip() or None

    if vendor not in ("auto", *ALL_VENDORS):
        return _api_err(f"Unknown vendor '{vendor}'.")

    from cashel.schedule_store import VALID_FRAMEWORKS

    if compliance and compliance not in VALID_FRAMEWORKS:
        return _api_err(f"Unknown compliance framework '{compliance}'.")

    upload = request.files["config"]
    upload.seek(0, 2)
    if upload.tell() > _MAX_FILE_BYTES:
        return _api_err(MAX_FILE_LIMIT_MESSAGE, 413)
    upload.seek(0)

    suffix = Path(upload.filename).suffix or ".txt"
    temp_path = _make_temp_path(suffix)
    upload.save(temp_path)

    try:
        content = read_config_text(temp_path)
        vendor = resolve_vendor(vendor, content, upload.filename)
        if not vendor:
            return _api_err("Could not auto-detect vendor. Specify vendor explicitly.")
        try:
            version = clean_entered(vendor, request.form.get("software_version"))
        except VersionError as exc:
            return _api_err(str(exc))

        findings, parse, extra_data = run_vendor_audit(vendor, temp_path)

        if compliance and vendor not in ("aws", "azure", "gcp", "iptables", "nftables"):
            raw = run_compliance_checks(
                vendor, compliance, parse, extra_data, temp_path
            )
            findings += [_wrap_compliance(c) for c in raw]

        findings = _sort_findings(findings)
        summary = _build_summary(findings)
        advisories = assess_config(vendor, content, version)
        archive_id = None
        if archive_it:
            archive_id, _ = save_audit(
                upload.filename,
                vendor,
                findings,
                summary,
                config_path=temp_path,
                tag=tag,
                advisories=advisories,
            )

        return _api_ok(
            {
                "archive_id": archive_id,
                "vendor": vendor,
                "summary": summary,
                "findings": _findings_to_strings(findings),
                "enriched_findings": findings,
                "detected_hostname": extract_hostname(vendor, content),
                "advisories": advisories,
            }
        )
    except Exception as e:
        return _api_err(_err(e, "Audit failed."), 500)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@api_bp.route("/audit/<entry_id>", methods=["GET"])
def api_audit_get(entry_id):
    """Retrieve a specific archived audit result by ID.
    ---
    tags:
      - Audit
    parameters:
      - name: entry_id
        in: path
        type: string
        required: true
        description: Audit entry ID returned by POST /api/v1/audit.
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Audit entry found.
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: object
            error:
              type: string
      404:
        description: Audit entry not found.
    """
    entry = get_entry(entry_id)
    if not entry:
        return _api_err("Audit not found.", 404)
    return _api_ok(entry)


@api_bp.route("/audit/<entry_id>/advisories", methods=["POST"])
@limiter.limit("30/minute")
@_require_role("admin", "auditor")
def api_audit_advisories(entry_id):
    """Check an archived audit against the current advisory data.
    ---
    tags:
      - Advisories
    parameters:
      - name: entry_id
        in: path
        type: string
        required: true
        description: Audit entry ID.
      - name: software_version
        in: formData
        type: string
        required: false
        description: Full software release, when the config did not state it.
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: "Advisory result. 'changes' lists what is new since the audit."
      400:
        description: The vendor is not covered or the version is not a full release.
      404:
        description: Audit entry not found.
    """
    entry = get_entry(entry_id)
    if not entry:
        return _api_err("Audit not found.", 404)
    try:
        return _api_ok(recheck_entry(entry, request.form.get("software_version")))
    except (VersionError, FeedError) as exc:
        return _api_err(str(exc))


@api_bp.route("/advisories/status", methods=["GET"])
def api_advisory_status():
    """Show how old the advisory data is and whether the last refresh worked.
    ---
    tags:
      - Advisories
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Advisory data status.
    """
    return _api_ok(advisory_store.status())


@api_bp.route("/audit/<entry_id>/remediation-plan", methods=["GET"])
def api_remediation_plan(entry_id):
    """Generate a remediation plan from an archived audit.
    ---
    tags:
      - Audit
    parameters:
      - name: entry_id
        in: path
        type: string
        required: true
        description: Audit entry ID.
      - name: fmt
        in: query
        type: string
        required: false
        default: json
        description: "Output format: json or markdown."
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Remediation plan generated.
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: object
              description: Plan object (json) or {markdown string} depending on fmt.
            error:
              type: string
      404:
        description: Audit entry not found.
    """
    entry = get_entry(entry_id)
    if not entry:
        return _api_err("Audit not found.", 404)

    findings = entry.get("findings", [])
    vendor = entry.get("vendor", "unknown")
    filename = entry.get("filename", "")
    summary = entry.get("summary")

    plan = generate_plan(findings, vendor, filename, summary=summary)
    fmt = request.args.get("fmt", "json").lower()

    if fmt == "json":
        return _api_ok(plan)
    elif fmt == "markdown":
        return _api_ok({"markdown": plan_to_markdown(plan)})
    else:
        return _api_err(f"Unknown format '{fmt}'. Use json or markdown.", 400)


@api_bp.route("/vendors", methods=["GET"])
def api_vendors():
    """List supported vendors with parser fidelity (maturity and enrichment).
    ---
    tags:
      - Vendors
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Per-vendor fidelity records.
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: array
              items:
                type: object
                properties:
                  vendor:
                    type: string
                  display:
                    type: string
                  maturity:
                    type: string
                    enum: [mature, partial, experimental]
                  enrichment:
                    type: string
                    enum: [full, partial]
                  notes:
                    type: string
            error:
              type: string
    """
    from cashel.fidelity import vendor_fidelity

    return _api_ok(
        sorted(
            (vendor_fidelity(v) for v in ALL_VENDORS if v != "cisco"),
            key=lambda r: r["vendor"],
        )
    )


@api_bp.route("/history", methods=["GET"])
def api_history():
    """List audit history (metadata only, no findings payload).
    ---
    tags:
      - History
    parameters:
      - name: limit
        in: query
        type: integer
        required: false
        default: 50
        description: Maximum number of entries to return (max 500).
      - name: vendor
        in: query
        type: string
        required: false
        description: Filter by vendor slug (e.g. asa, fortinet, paloalto).
      - name: tag
        in: query
        type: string
        required: false
        description: Filter by tag label.
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: List of audit history entries (slim, no findings).
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: array
              items:
                type: object
            error:
              type: string
    """
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
    except (ValueError, TypeError):
        limit = 50
    vendor_filter = request.args.get("vendor", "").strip().lower() or None
    tag_filter = request.args.get("tag", "").strip() or None

    entries = list_archive()
    if vendor_filter:
        entries = [e for e in entries if e.get("vendor") == vendor_filter]
    if tag_filter:
        entries = [e for e in entries if e.get("tag") == tag_filter]
    entries = entries[:limit]

    # Strip bulky findings list from history response
    slim = [{k: v for k, v in e.items() if k != "findings"} for e in entries]
    return _api_ok(slim)


@api_bp.route("/diff", methods=["POST"])
@limiter.limit("30/minute")
def api_diff():
    """Compare two firewall config files and return a structured diff.
    ---
    tags:
      - Diff
    consumes:
      - multipart/form-data
    parameters:
      - name: config_a
        in: formData
        type: file
        required: true
        description: First (baseline) config file.
      - name: config_b
        in: formData
        type: file
        required: true
        description: Second (current) config file.
      - name: vendor
        in: formData
        type: string
        required: false
        default: auto
        description: "Vendor hint. One of: auto, asa, ftd, fortinet, paloalto, etc."
    security:
      - ApiKeyHeader: []
    responses:
      200:
        description: Diff result.
        schema:
          type: object
          properties:
            ok:
              type: boolean
            data:
              type: object
              description: Structured diff with added/removed/changed sections.
            error:
              type: string
      400:
        description: Missing files or invalid vendor.
      429:
        description: Rate limit exceeded (30 requests/minute).
    """
    if "config_a" not in request.files or "config_b" not in request.files:
        return _api_err("config_a and config_b files are required.")

    vendor = request.form.get("vendor", "auto").strip().lower()
    if vendor not in ("auto", *ALL_VENDORS):
        return _api_err(f"Unknown vendor '{vendor}'.")

    paths = []
    try:
        for field in ("config_a", "config_b"):
            f = request.files[field]
            suffix = Path(f.filename).suffix or ".txt"
            p = _make_temp_path(suffix)
            f.save(p)
            paths.append(p)

        path_a, path_b = paths
        if any(os.path.getsize(p) > _MAX_FILE_BYTES for p in paths):
            return _api_err(MAX_FILE_LIMIT_MESSAGE, 413)

        content_a = read_config_text(path_a)
        filename_a = request.files["config_a"].filename
        vendor = resolve_vendor(vendor, content_a, filename_a) or "asa"

        result = diff_configs(vendor, path_a, path_b)
        return _api_ok(result)
    except Exception as e:
        return _api_err(_err(e, "Diff failed."), 500)
    finally:
        for p in paths:
            if os.path.exists(p):
                os.remove(p)
