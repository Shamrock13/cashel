"""CI policy gate — deterministic pass/fail evaluation of audit findings.

Pure logic, no Flask dependency. Designed for pipeline use:
`cashel gate --file fw.cfg --fail-on high --min-score 70 --json`

Every gate result carries provenance (config SHA256, engine version,
timestamp) so a verdict can be reproduced bit-for-bit from the same input.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from .audit_engine import _build_summary
from .export import TOOL_NAME, TOOL_VERSION
from .fidelity import vendor_fidelity

# Severity ranks: higher number = more severe. "info" never trips a gate.
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Legacy string-finding tags mapped to normalized severities, checked in order.
_LEGACY_TAGS = [
    ("[CRITICAL]", "critical"),
    ("[HIGH]", "high"),
    ("[MEDIUM]", "medium"),
    ("[LOW]", "low"),
    ("STIG-CAT-I]", "high"),
    ("STIG-CAT-II]", "medium"),
    ("STIG-CAT-III]", "low"),
    ("-HIGH]", "high"),
    ("-MEDIUM]", "medium"),
    ("-LOW]", "low"),
]


def finding_severity(finding) -> str:
    """Normalized severity for either enriched dict or legacy string findings."""
    if isinstance(finding, dict):
        sev = str(finding.get("severity") or "").strip().lower()
        if sev in SEVERITY_ORDER:
            return sev
        finding = str(finding.get("message") or "")
    msg = str(finding)
    for tag, sev in _LEGACY_TAGS:
        if tag in msg:
            return sev
    return "info"


def config_provenance(path: str | Path) -> dict:
    """Content hash + size for the audited config — the reproducibility anchor."""
    data = Path(path).read_bytes()
    return {
        "config_sha256": hashlib.sha256(data).hexdigest(),
        "config_bytes": len(data),
        "engine_version": TOOL_VERSION,
    }


# Metadata that names the policy a rule belongs to. Two rules with the same name
# in different scopes are different rules.
_SCOPE_KEYS = (
    "policy_scope",
    "vdom",
    "acl_name",
    "from_zone",
    "to_zone",
    "nsg_name",
    "group_id",
    "table",
    "chain",
)

_LEADING_TAG_RE = re.compile(r"^\s*\[[A-Z0-9-]+\]\s*")
# Older archives hold SNMP communities that findings now redact. Leaving the
# value out keeps an unchanged one from looking like a new finding.
_COMMUNITY_RE = re.compile(
    r"(snmp-server community (?:[08] )?|snmp community |community (?:string )?')[^\s']+"
)


def _message_key(finding) -> str:
    message = finding.get("message") if isinstance(finding, dict) else finding
    return _COMMUNITY_RE.sub(r"\1", _LEADING_TAG_RE.sub("", str(message or "")))


def _rule_key(finding: dict) -> str:
    metadata = finding.get("metadata") or {}
    line = metadata.get("acl_line")
    if line:
        # Line numbers and logging can change without the rule changing.
        line = re.sub(r"\s+line\s+\d+", "", str(line), flags=re.IGNORECASE)
        return re.sub(r"\s+log(?:\s.*)?$", "", line, flags=re.IGNORECASE)
    for key in ("rule_id", "rule_name", "affected_object"):
        if finding.get(key):
            return _COMMUNITY_RE.sub(r"\1", str(finding[key]))
    return _message_key(finding)


def finding_key(finding) -> str:
    """Stable identity for a finding: check ID, policy scope, and rule.

    Severity is left out on purpose, so a finding that gets worse keeps its
    identity and can be reported as an escalation.
    """
    if isinstance(finding, dict) and finding.get("id"):
        metadata = finding.get("metadata") or {}
        scope = [f"{k}={metadata[k]}" for k in _SCOPE_KEYS if metadata.get(k)]
        return "|".join([str(finding["id"]), *scope, _rule_key(finding)])
    return _message_key(finding)


def compare_findings(current: list, baseline: list) -> dict:
    """Compare two audits of the same device.

    Returns ``new``, ``resolved``, ``escalated`` and ``deescalated``. The last
    two hold ``{"finding", "from", "to"}`` records. Archives written before full
    findings were stored hold plain strings, so those are matched by message.
    """
    legacy = any(not isinstance(f, dict) for f in [*current, *baseline])
    key = _message_key if legacy else finding_key

    def rank(finding) -> int:
        return SEVERITY_ORDER[finding_severity(finding)]

    def group(findings) -> dict[str, list]:
        grouped: dict[str, list] = {}
        for finding in findings:
            grouped.setdefault(key(finding), []).append(finding)
        for items in grouped.values():
            items.sort(key=rank, reverse=True)
        return grouped

    before, after = group(baseline), group(current)
    result: dict[str, list] = {
        "new": [],
        "resolved": [],
        "escalated": [],
        "deescalated": [],
    }
    for name, items in after.items():
        old = before.get(name, [])
        result["new"] += items[len(old) :]
        for now, was in zip(items, old):
            if rank(now) != rank(was):
                bucket = "escalated" if rank(now) > rank(was) else "deescalated"
                result[bucket].append(
                    {
                        "finding": now,
                        "from": finding_severity(was),
                        "to": finding_severity(now),
                    }
                )
    for name, items in before.items():
        result["resolved"] += items[len(after.get(name, [])) :]
    return result


def crossed(change: dict, threshold: int) -> bool:
    """True when an escalation moved from below a severity threshold to it."""
    return SEVERITY_ORDER[change["from"]] < threshold <= SEVERITY_ORDER[change["to"]]


def split_against_baseline(
    findings: list, baseline_findings: list
) -> tuple[list, list]:
    """Return (new_findings, resolved_findings) versus a baseline audit."""
    changes = compare_findings(findings, baseline_findings)
    return changes["new"], changes["resolved"]


def evaluate_gate(
    findings: list,
    *,
    fail_on: str = "high",
    min_score: int | None = None,
    baseline_findings: list | None = None,
    fail_on_escalation: bool = False,
) -> dict:
    """Evaluate findings against a gate policy.

    Returns a dict with: passed, score, counts (per severity), violations
    (each with a machine-readable rule and human message), and the policy
    that was applied. Deterministic: same findings + policy => same result.

    With baseline_findings, the severity threshold applies only to findings
    NEW versus the baseline (regression gating for brownfield configs);
    min_score still applies to the full current audit. Known findings that got
    worse are always reported; fail_on_escalation also fails the gate when one
    rises from below the threshold to it.
    """
    fail_on = fail_on.strip().lower()
    if fail_on not in SEVERITY_ORDER or fail_on == "info":
        raise ValueError(
            f"Invalid fail-on severity: {fail_on!r}. Use: critical, high, medium, low"
        )
    if min_score is not None and not 0 <= min_score <= 100:
        raise ValueError(f"min-score must be 0-100, got {min_score}")

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[finding_severity(f)] += 1

    summary = _build_summary(findings)
    score = summary["score"]
    threshold = SEVERITY_ORDER[fail_on]
    violations = []
    baseline = None

    if baseline_findings is None:
        gated = findings
        rule = "fail_on"
        phrasing = "finding(s)"
    else:
        changes = compare_findings(findings, baseline_findings)
        new, resolved = changes["new"], changes["resolved"]
        escalated = changes["escalated"]
        gated = new
        rule = "fail_on_new"
        phrasing = "NEW finding(s) vs baseline"
        baseline = {
            "new_count": len(new),
            "resolved_count": len(resolved),
            "new_findings": new,
            "resolved_findings": resolved,
            "escalated_count": len(escalated),
            "escalated_findings": escalated,
        }
        crossings = [c for c in escalated if crossed(c, threshold)]
        if fail_on_escalation and crossings:
            violations.append(
                {
                    "rule": "fail_on_escalation",
                    "message": (
                        f"{len(crossings)} known finding(s) rose to "
                        f"{fail_on.upper()} severity or above"
                    ),
                }
            )

    tripped: dict[str, int] = {}
    for f in gated:
        sev = finding_severity(f)
        if SEVERITY_ORDER[sev] >= threshold:
            tripped[sev] = tripped.get(sev, 0) + 1
    if tripped:
        breakdown = ", ".join(
            f"{tripped[s]} {s}"
            for s in sorted(tripped, key=lambda s: SEVERITY_ORDER[s], reverse=True)
        )
        violations.append(
            {
                "rule": rule,
                "message": (
                    f"{sum(tripped.values())} {phrasing} at or above "
                    f"{fail_on.upper()} severity ({breakdown})"
                ),
            }
        )
    if summary["incomplete_reasons"]:
        # A partial read cannot prove a config is safe, so it never passes.
        violations.append(
            {
                "rule": "audit_incomplete",
                "message": "; ".join(summary["incomplete_reasons"]),
            }
        )
    if min_score is not None and score is not None and score < min_score:
        violations.append(
            {
                "rule": "min_score",
                "message": f"Score {score} is below required minimum {min_score}",
            }
        )

    result = {
        "passed": not violations,
        "status": summary["status"],
        "score": score,
        "counts": counts,
        "violations": violations,
        "policy": {
            "fail_on": fail_on,
            "min_score": min_score,
            "fail_on_escalation": fail_on_escalation,
        },
    }
    if baseline is not None:
        result["baseline"] = baseline
    return result


def build_gate_document(
    result: dict,
    findings: list,
    *,
    file: str,
    vendor: str,
    compliance: str | None,
    baseline_file: str | None = None,
) -> dict:
    """Full machine-readable gate document for --json output and CI artifacts."""
    doc = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "gate",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "file": file,
        "vendor": vendor,
        "compliance": compliance,
        "provenance": config_provenance(file),
        "fidelity": vendor_fidelity(vendor),
        **result,
        "findings": findings,
    }
    if baseline_file is not None:
        doc["baseline_file"] = baseline_file
        doc["baseline_provenance"] = config_provenance(baseline_file)
    return doc
