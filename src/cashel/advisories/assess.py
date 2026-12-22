"""Build the advisory result that is shown and archived with an audit."""

from __future__ import annotations

import logging
import re

from . import store
from .errors import FeedError, VersionError
from .feeds import now
from .matching import (
    AFFECTED,
    NEEDS_VERIFICATION,
    NOT_LISTED,
    UNKNOWN,
    check_conditions,
    device_features,
    evaluate,
)
from .versions import PRODUCTS, is_full_release, observe, parse

logger = logging.getLogger(__name__)

_SEVERITIES = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_OUTCOMES = {AFFECTED: 1, NEEDS_VERIFICATION: 0}


def clean_version(product: str, text: str) -> str:
    """Check a typed version. Raises VersionError with an example."""
    text = re.sub(r"^v(?=\d)", "", text.strip(), flags=re.IGNORECASE)
    if not is_full_release(product, text):
        item = PRODUCTS[product]
        raise VersionError(
            f"Enter the full {item.label} release, for example {item.example}."
        )
    return text


def clean_entered(vendor: str, text: str | None) -> str | None:
    """Check the optional version field of an audit. Other vendors ignore it."""
    if vendor not in PRODUCTS or not (text or "").strip():
        return None
    return clean_version(vendor, text or "")


def _fix_from_text(product: str, release: tuple, solution: str) -> list[str]:
    """FortiOS records state the fix as 'Upgrade to FortiOS version 7.4.3 or above'."""
    if product != "fortinet":
        return []
    found = re.findall(r"FortiOS version (\d+\.\d+\.\d+) or above", solution)
    return [v for v in found if (parse(product, v) or ())[:2] == release[:2]]


def _run(product: str, version: str, features: dict, snapshot: dict) -> dict:
    """Compare one release with a snapshot. Same input, same output."""
    release = parse(product, version)
    assert release is not None
    kev = snapshot["kev"]["entries"]
    items, unknown, not_listed = [], [], []
    for cve, record in snapshot["records"].items():
        blocks = record["products"].get(product)
        if not blocks:
            continue
        verdict = evaluate(product, release, blocks)
        base = {
            "cve": cve,
            "title": record["title"],
            "severity": record["severity"],
            "score": record["score"],
            "known_exploited": kev.get(cve),
            "advisory_url": record["advisory_url"],
            "sha256": record["sha256"],
        }
        if verdict.status == "unaffected":
            not_listed.append(cve)
            continue
        if verdict.status == "unknown":
            unknown.append({**base, "outcome": UNKNOWN, "evidence": verdict.reason})
            continue
        confirmed, evidence = check_conditions(record["conditions"], features)
        if verdict.platforms:
            confirmed = False
            evidence = f"Only for: {', '.join(verdict.platforms)}. {evidence}"
        items.append(
            {
                **base,
                "outcome": AFFECTED if confirmed else NEEDS_VERIFICATION,
                "affected_range": verdict.ranges,
                "fixed_in": verdict.fixed
                or _fix_from_text(product, release, record["solution"]),
                "conditions": record["conditions"],
                "evidence": evidence,
                "published": record["published"],
                "updated": record["updated"],
                "source_url": record["source_url"],
                "retrieved_at": record["retrieved_at"],
            }
        )

    def order(item: dict) -> tuple:
        return (
            item["known_exploited"] is None,
            -_OUTCOMES.get(item["outcome"], 0),
            -_SEVERITIES.get(item["severity"], 0),
            -(item["score"] or 0),
            item["cve"],
        )

    items.sort(key=order)
    unknown.sort(key=order)
    return {
        "items": items,
        "unknown": unknown,
        "not_listed": sorted(not_listed),
        "counts": {
            AFFECTED: sum(i["outcome"] == AFFECTED for i in items),
            NEEDS_VERIFICATION: sum(i["outcome"] == NEEDS_VERIFICATION for i in items),
            UNKNOWN: len(unknown),
            NOT_LISTED: len(not_listed),
            "known_exploited": sum(i["known_exploited"] is not None for i in items),
        },
    }


def assess(
    product: str,
    observed: str | None,
    entered: str | None,
    features: dict,
    note: str = "",
    snapshot: dict | None = None,
) -> dict:
    """Return the advisory result for one firewall. A typed version wins."""
    version = entered or observed
    result: dict = {
        "product": product,
        "product_label": PRODUCTS[product].label,
        "version": version,
        "version_source": "entered" if entered else "observed" if observed else None,
        "observed_version": observed,
        "features": features,
        "assessed_at": now(),
    }
    if not version:
        example = PRODUCTS[product].example
        return {
            **result,
            "status": "unknown_version",
            "note": note or "The software version is not known.",
            "example": example,
        }
    snapshot = snapshot or store.load()
    if snapshot is None:
        return {
            **result,
            "status": "no_data",
            "note": "No advisory data has been downloaded or imported yet.",
        }
    return {
        **result,
        "status": "checked",
        **_run(product, version, features, snapshot),
        "snapshot": {
            "digest": snapshot["digest"],
            "checked_at": snapshot["checked_at"],
            "stale": store.days_since(snapshot["checked_at"]) > store.STALE_DAYS,
            "cve_as_of": snapshot["cve_as_of"],
            "cve_source": snapshot["cve_source"],
            "kev_version": snapshot["kev"]["version"],
            "kev_released": snapshot["kev"]["released"],
            "kev_sha256": snapshot["kev"]["sha256"],
            "kev_source": snapshot["kev"]["source_url"],
        },
    }


def assess_config(vendor: str, content: str, entered: str | None = None) -> dict | None:
    """Assess a config that was just audited.

    Returns None for vendors that are not covered. A problem with the advisory
    data is reported in the result and never stops the audit.
    """
    from ..runtime import DEMO_MODE

    if vendor not in PRODUCTS or DEMO_MODE:
        return None
    observed, note = observe(vendor, content)
    features = device_features(vendor, content)
    try:
        return assess(vendor, observed, entered, features, note)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Advisory check failed")
        reason = exc.message if isinstance(exc, FeedError) else "See the server log."
        return {
            "product": vendor,
            "product_label": PRODUCTS[vendor].label,
            "version": entered or observed,
            "observed_version": observed,
            "features": features,
            "status": "no_data",
            "note": f"The advisory data could not be read. {reason}",
        }


def reassess(previous: dict, entered: str | None = None) -> dict:
    """Check a saved audit again, against current data or with a typed version.

    ``changes`` compares the two results when the version is the same, so new
    advisories are not confused with a change to the firewall's config.
    """
    if not entered and previous.get("version_source") == "entered":
        entered = previous["version"]
    result = assess(
        previous["product"],
        previous.get("observed_version"),
        entered,
        previous.get("features", {}),
        previous.get("note", ""),
    )
    if previous.get("status") == result["status"] == "checked" and (
        previous["version"] == result["version"]
    ):
        before = {i["cve"]: i for i in previous["items"]}
        after = {i["cve"]: i for i in result["items"]}
        result["changes"] = {
            "since": previous["snapshot"]["checked_at"],
            "new": sorted(after.keys() - before.keys()),
            "no_longer_listed": sorted(before.keys() - after.keys()),
            "revised": sorted(
                cve
                for cve in after.keys() & before.keys()
                if after[cve]["sha256"] != before[cve]["sha256"]
                or bool(after[cve]["known_exploited"])
                != bool(before[cve]["known_exploited"])
            ),
        }
    return result


def recheck_entry(entry: dict, entered: str | None = None) -> dict:
    """Check an archived audit against current data.

    A result that was already checked stays in the archive as it was. An audit
    that had no result, because its version was unknown or no data had been
    downloaded, gets this one.
    """
    from ..archive import set_advisories

    vendor = entry["vendor"]
    if vendor not in PRODUCTS:
        raise VersionError("Advisories are not checked for this vendor.")
    previous = entry.get("advisories") or {"product": vendor}
    result = reassess(previous, clean_entered(vendor, entered))
    if previous.get("status") != "checked" and result["status"] == "checked":
        set_advisories(entry["id"], result)
        result["saved"] = True
    return result
