"""Archival review system — persist and compare historical audit results."""

import json
import os
import uuid
import zlib
from datetime import datetime

from .db import get_conn
from .gate import compare_findings, config_provenance


# ── Persistence ───────────────────────────────────────────────────────────────


def save_audit(
    filename, vendor, findings, summary, config_path=None, tag=None, advisories=None
):
    """
    Save an audit result to the archive.
    Returns (entry_id, entry_dict).
    Uses a SQLite transaction to prevent version collisions under concurrent requests.
    """
    entry_id = uuid.uuid4().hex[:12]
    provenance = (
        config_provenance(config_path)
        if config_path and os.path.exists(config_path)
        else {}
    )
    # Legacy short fingerprint, derived from the full provenance hash.
    fingerprint = (
        provenance["config_sha256"][:16] if provenance.get("config_sha256") else None
    )
    timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = get_conn()
    # Auto-version inside a transaction
    with conn:
        version = 1
        if tag:
            row = conn.execute(
                "SELECT MAX(version) FROM audits WHERE tag=? AND vendor=?",
                (tag, vendor),
            ).fetchone()
            if row and row[0] is not None:
                version = row[0] + 1

        conn.execute(
            """
            INSERT INTO audits (id, filename, vendor, timestamp, fingerprint,
                                summary, findings, tag, version, provenance,
                                advisories)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                filename,
                vendor,
                timestamp,
                fingerprint,
                json.dumps(summary),
                json.dumps(findings),
                tag or None,
                version,
                json.dumps(provenance),
                _pack(advisories),
            ),
        )

    entry = {
        "id": entry_id,
        "filename": filename,
        "vendor": vendor,
        "timestamp": timestamp,
        "fingerprint": fingerprint,
        "summary": summary,
        "findings": findings,
        "tag": tag or None,
        "version": version,
        "provenance": provenance,
        "advisories": advisories,
    }

    from cashel import webhooks

    webhooks.dispatch_event(
        "audit.complete",
        {
            "audit_id": entry_id,
            "filename": filename,
            "vendor": vendor,
            "score": summary.get("score"),
            "critical": summary.get("critical", 0),
            "high": summary.get("high", 0),
            "medium": summary.get("medium", 0),
            "low": summary.get("low", 0),
            "total": summary.get("total", 0),
            "tag": tag,
            "timestamp": entry.get("timestamp"),
        },
    )

    return entry_id, entry


def latest_entry_for_tag(tag, vendor):
    """Most recent archived audit for a tag+vendor pair, or None.

    Used as the drift-detection baseline for scheduled audits.
    """
    if not tag:
        return None
    conn = get_conn()
    rows = conn.execute(
        """
        SELECT * FROM audits WHERE tag=? AND vendor=?
        ORDER BY timestamp DESC, version DESC
        """,
        (tag, vendor),
    )
    for row in rows:
        entry = _row_to_dict(row)
        # An incomplete audit is missing findings, so it is not a fair baseline.
        if (entry.get("summary") or {}).get("status") != "incomplete":
            return entry
    return None


def latest_audit_at():
    """Timestamp of the newest archived audit, or None."""
    row = get_conn().execute("SELECT MAX(timestamp) AS ts FROM audits").fetchone()
    return row["ts"]


def list_archive():
    """Return all archived entries sorted newest-first."""
    conn = get_conn()
    rows = conn.execute("SELECT * FROM audits ORDER BY timestamp DESC").fetchall()
    return [_without_advisory_items(_row_to_dict(row)) for row in rows]


def set_advisories(entry_id, advisories):
    """Store the advisory result of an audit whose version was not known."""
    conn = get_conn()
    with conn:
        conn.execute(
            "UPDATE audits SET advisories=? WHERE id=?", (_pack(advisories), entry_id)
        )


def get_entry(entry_id):
    """Return a single archive entry by ID, or None."""
    safe_id = "".join(c for c in entry_id if c.isalnum())
    conn = get_conn()
    row = conn.execute("SELECT * FROM audits WHERE id=?", (safe_id,)).fetchone()
    if row is None:
        return None
    return _row_to_dict(row)


def delete_entry(entry_id):
    """Delete an archive entry. Returns True if deleted."""
    safe_id = "".join(c for c in entry_id if c.isalnum())
    conn = get_conn()
    cur = conn.execute("DELETE FROM audits WHERE id=?", (safe_id,))
    conn.commit()
    return cur.rowcount > 0


# ── Comparison ────────────────────────────────────────────────────────────────


def compare_entries(id_a, id_b):
    """
    Compare two archived audits (A = baseline / older, B = current / newer).

    Returns (result_dict, error_str_or_None).

    result keys:
      entry_a, entry_b       – full entry dicts
      delta                  – {high, medium, total}  (positive = more issues)
      new_findings           – issues in B not in A
      resolved_findings      – issues in A not in B
      escalated_findings     – issues in both that are more severe in B
      improved               – bool (total delta < 0)
    """
    entry_a = get_entry(id_a)
    entry_b = get_entry(id_b)
    if not entry_a or not entry_b:
        return None, "One or both archive entries not found."

    if entry_a.get("vendor") != entry_b.get("vendor"):
        return (
            None,
            "Cannot compare audits from different vendors. Both entries must be the same vendor.",
        )

    s_a, s_b = entry_a["summary"], entry_b["summary"]

    changes = compare_findings(entry_b.get("findings", []), entry_a.get("findings", []))

    def _message(finding):
        if isinstance(finding, dict):
            return finding.get("message") or json.dumps(finding, sort_keys=True)
        return str(finding)

    return {
        "entry_a": entry_a,
        "entry_b": entry_b,
        "delta": {
            "high": s_b.get("high", 0) - s_a.get("high", 0),
            "medium": s_b.get("medium", 0) - s_a.get("medium", 0),
            "total": s_b.get("total", 0) - s_a.get("total", 0),
        },
        "new_findings": sorted(_message(f) for f in changes["new"]),
        "resolved_findings": sorted(_message(f) for f in changes["resolved"]),
        "escalated_findings": sorted(
            f"{_message(c['finding'])} (was {c['from'].upper()})"
            for c in changes["escalated"]
        ),
        "improved": s_b.get("total", 0) < s_a.get("total", 0),
    }, None


# ── Internal helpers ───────────────────────────────────────────────────────────


def _pack(advisories) -> bytes | None:
    return zlib.compress(json.dumps(advisories).encode()) if advisories else None


def _without_advisory_items(entry: dict) -> dict:
    """Lists show only the outcome counts. One result can hold 200 records."""
    advisories = entry["advisories"]
    if advisories:
        entry["advisories"] = {
            k: advisories.get(k) for k in ("status", "product", "version", "counts")
        }
    return entry


def _row_to_dict(row) -> dict:
    d = dict(row)
    d["summary"] = json.loads(d["summary"]) if d.get("summary") else {}
    d["findings"] = json.loads(d["findings"]) if d.get("findings") else []
    d["provenance"] = json.loads(d["provenance"]) if d.get("provenance") else {}
    packed = d.get("advisories")
    d["advisories"] = json.loads(zlib.decompress(packed)) if packed else None
    return d
