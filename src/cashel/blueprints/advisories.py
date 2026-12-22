"""Advisory blueprint — /advisories/*."""

from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request, send_file

from cashel._helpers import _require_role
from cashel.advisories import store
from cashel.advisories.assess import (
    VersionError,
    assess,
    clean_entered,
    recheck_entry,
)
from cashel.advisories.feeds import FeedError
from cashel.advisories.versions import PRODUCTS
from cashel.archive import get_entry
from cashel.auth_audit import AUTH_SETTINGS_CHANGED, log_auth_event
from cashel.extensions import limiter
from cashel.runtime import DEMO_MODE

advisories_bp = Blueprint("advisories", __name__)


def _log(action: str) -> None:
    actor = (getattr(g, "current_user", None) or {}).get("username", "")
    log_auth_event(AUTH_SETTINGS_CHANGED, actor=actor, details={"advisories": action})


@advisories_bp.route("/advisories/status", methods=["GET"])
def advisory_status():
    return jsonify(store.status())


@advisories_bp.route("/advisories/check", methods=["POST"])
@limiter.limit("30/minute")
@_require_role("admin", "auditor")
def advisory_check():
    """Check a version against the current data.

    Send ``audit_id`` for a saved audit. For an audit that was not saved, send
    its ``product``, ``observed_version`` and ``features`` back.
    """
    if DEMO_MODE:
        return jsonify({"error": "Advisories are not checked in demo mode."}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Send a JSON object."}), 400
    typed = str(data.get("version") or "")
    try:
        if data.get("audit_id"):
            entry = get_entry(str(data["audit_id"]))
            if not entry:
                return jsonify({"error": "Audit not found."}), 404
            return jsonify(recheck_entry(entry, typed))
        product = data.get("product")
        if product not in PRODUCTS:
            return jsonify(
                {"error": "Advisories are not checked for this vendor."}
            ), 400
        features = data.get("features")
        known = isinstance(features, dict) and features.get("globalprotect")
        return jsonify(
            assess(
                product,
                clean_entered(product, str(data.get("observed_version") or "")),
                clean_entered(product, typed),
                {"globalprotect": known} if isinstance(known, bool) else {},
            )
        )
    except (VersionError, FeedError) as exc:
        return jsonify({"error": str(exc)}), 400


@advisories_bp.route("/advisories/refresh", methods=["POST"])
@limiter.limit("6/minute")
@_require_role("admin")
def advisory_refresh():
    """Start a download. The page follows it with /advisories/status."""
    if DEMO_MODE:
        return jsonify({"error": "Not available in demo mode."}), 403
    store.refresh_in_background()
    _log("refresh")
    return jsonify({"started": True}), 202


@advisories_bp.route("/advisories/import", methods=["POST"])
@limiter.limit("6/minute")
@_require_role("admin")
def advisory_import():
    if DEMO_MODE:
        return jsonify({"error": "Not available in demo mode."}), 403
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return jsonify({"error": "Choose an advisory file."}), 400
    try:
        store.import_file(upload.read())
    except FeedError as exc:
        return jsonify({"error": str(exc)}), 400
    _log("import")
    return jsonify(store.status())


@advisories_bp.route("/advisories/export", methods=["GET"])
@_require_role("admin")
def advisory_export():
    """Download the data, for a Cashel server that has no internet access."""
    try:
        snapshot = store.load()
    except FeedError as exc:
        return jsonify({"error": str(exc)}), 409
    if snapshot is None:
        return jsonify({"error": "There is no advisory data yet."}), 404
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    return send_file(
        store.snapshot_path(),
        mimetype="application/gzip",
        as_attachment=True,
        download_name=f"cashel_advisories_{day}.json.gz",
    )
