"""Decide what a CVE record says about one release.

Pure functions: the same release, device features and records always give the
same answer, so a saved result can be replayed offline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .versions import PRODUCTS, Release, parse

AFFECTED = "affected"
NEEDS_VERIFICATION = "needs_verification"
NOT_LISTED = "not_listed"
UNKNOWN = "unknown"

_ANY = {"all", "*", "all versions"}
_NO_START = {"unspecified", "0", "all", "*", ""}
_NO_VERSION = {"n/a", "na", "unknown", "none"}


@dataclass
class _Range:
    status: str
    text: str
    low: Release | None = None  # None: from the first release
    high: Release | None = None  # None: no end, or the end of the train
    inclusive: bool = False
    train_only: bool = False
    # Later status changes inside the range, as (release, status).
    changes: list[tuple[Release, str]] = field(default_factory=list)


@dataclass
class Verdict:
    status: str  # "affected", "unaffected" or "unknown"
    ranges: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    reason: str = ""


def _train(release: Release) -> Release:
    return release[:2]


def _show(product: str, release: Release) -> str:
    if product == "paloalto" and len(release) == 4:
        base = ".".join(map(str, release[:3]))
        return f"{base}-h{release[3]}" if release[3] else base
    return ".".join(map(str, release))


# Panorama and Prisma Access also run PAN-OS, but they are not the firewall.
_NOT_FIREWALLS = {"panorama", "prisma access"}


# ── Reading version entries ───────────────────────────────────────────────────


def _prefix(product: str, text: str) -> Release | None:
    """Parse a release, or a family such as '9.1', '9.1.*' or '9.1 all versions'."""
    text = re.sub(r"(?:\.?[*x]|\s+all(?: versions)?)$", "", text.strip(), flags=re.I)
    if release := parse(product, text):
        return release
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return tuple(int(part) for part in text.split("."))
    return None


def _own_text(product: str, text: str) -> str:
    """Keep the part of a free-text version that is about this product."""
    if product == "fortinet" and re.search(r"Forti(?!OS|Gate|net\b)\w+", text):
        parts = re.findall(
            r"(?:FortiOS|FortiGate)(.*?)(?=Forti\w+|$)", text, flags=re.S
        )
        return ", ".join(part.strip(" ,;.") for part in parts)
    return text


def _read_text(product: str, status: str, text: str) -> list[_Range] | None:
    """Read free text such as '6.0.0 to 6.0.5, 5.6.8 and below'."""
    if text.strip().lower() in _ANY:
        return [_Range(status, "all versions")]
    if text.strip().lower() in _NO_VERSION:
        return None
    cleaned = PRODUCTS[product].names.sub(" ", _own_text(product, text))
    cleaned = re.sub(
        r"PAN-0S|\bCisco\b|\bSoftware\b|\(ASA\)|\bFortinet\b", " ", cleaned
    )
    parts = re.split(r"[,;]|\band\b(?=\s*(?:versions?\s*)?\d)", cleaned)
    ranges = []
    for part in parts:
        part = re.sub(r"^\s*(?:and\s+)?(?:versions?\s+)?", "", part).strip(" .")
        if not part:
            continue
        found = _read_part(product, status, part)
        if found is None:
            return None
        ranges.append(found)
    return ranges or None


_LATER = r"(?:and|or)\s+(?:all\s+)?(?:below|earlier|before|prior)(?:\s+versions?)?"


def _read_part(product: str, status: str, part: str) -> _Range | None:
    if match := re.fullmatch(r"(\S+)\s*(?:-|to|through)\s*(\d\S*)", part):
        low, high = parse(product, match[1]), parse(product, match[2])
        if low and high:
            return _Range(status, part, low, high, True)
        if product == "paloalto" and (single := parse(product, part)):
            return _Range(status, part, single, single, True)
        return None
    if match := re.fullmatch(rf"(\S+)\s+{_LATER}", part):
        high = _prefix(product, match[1])
        return _Range(status, part, None, high, True) if high else None
    if match := re.fullmatch(r"(?:<|before|(?:all )?versions? below)\s*(\S+)", part):
        high = parse(product, match[1])
        return _Range(status, part, None, high) if high else None
    # Old Palo Alto records: "8.1 < 8.1.13" is affected, "8.1 !>= 8.1.13" is not.
    if match := re.fullmatch(r"(\d+\.\d+)\s*(<|!>=)\s*(\S+)", part):
        family, bound = _prefix(product, match[1]), parse(product, match[3])
        if not family or not bound:
            return None
        if match[2] == "<":
            return _Range(status, part, family, bound)
        return _Range("unaffected", part, bound, train_only=True)
    release = _prefix(product, part)
    if not release:
        return None
    if len(release) >= 3 and parse(product, part):
        return _Range(status, part, release, release, True)
    return _Range(status, part, release, train_only=True)


def _read_entry(product: str, entry: dict) -> list[_Range] | None:
    """Turn one CVE ``versions`` entry into ranges; None if it cannot be read."""
    status = entry.get("status", "unknown")
    version = str(entry.get("version", "")).strip()
    limit = entry.get("lessThan", entry.get("lessThanOrEqual"))
    if limit is None:
        return _read_text(product, status, version)
    inclusive = "lessThanOrEqual" in entry
    limits = [part.strip() for part in str(limit).split(",")]
    if any(part.lower() in _NO_VERSION for part in limits):
        return None

    low: Release | None = None
    if version.lower() not in _NO_START:
        low = _prefix(product, version)
        if low is None:
            return None

    changes: list[tuple[Release, str]] = []
    for change in entry.get("changes", []):
        for at in str(change.get("at", "")).split(","):
            release = parse(product, at)
            if release is None:
                return None
            changes.append((release, change.get("status", "unknown")))

    word = "through" if inclusive else "before"
    text = f"{version} {word} {', '.join(limits)}" if low else f"{word} {limits[0]}"
    if len(limits) == 1 and (
        limits[0].lower() in _ANY or re.fullmatch(r"[\d.]*\*", limits[0])
    ):
        return [_Range(status, text, low, train_only=low is not None, changes=changes)]

    highs = [parse(product, part) for part in limits]
    if None in highs or (inclusive and len(highs) > 1):
        return None
    releases = sorted(high for high in highs if high)
    if len(releases) > 1 and status == "affected":
        # "11.1.6, 11.1.4-h33": each release below the last one is a fix as well.
        changes += [(high, "unaffected") for high in releases]
    return [_Range(status, text, low, releases[-1], inclusive, changes=changes)]


# ── Evaluating one release ────────────────────────────────────────────────────


def _within(release: Release, item: _Range) -> bool:
    if item.low is not None:
        if item.train_only and release[: min(2, len(item.low))] != item.low[:2]:
            return False
        if release < item.low:
            return False
    if item.high is None:
        return True
    if len(item.high) < 3:  # "6.2 and below" includes every 6.2 release
        return release[: len(item.high)] <= item.high
    return release <= item.high if item.inclusive else release < item.high


def _status_at(release: Release, item: _Range) -> str:
    """Follow the status changes inside a range up to *release*.

    A fix in an older train says nothing certain about a newer one, so only a
    fix in the release's own train clears it.
    """
    status = item.status
    for at, changed in sorted(item.changes, key=lambda change: change[0]):
        if at > release:
            break
        if changed != "unaffected" or _train(at) == _train(release):
            status = changed
    return status


def _panos_status(release: Release, item: _Range) -> str | None:
    """PAN-OS fixes land in several maintenance releases of one train.

    A fix in 10.2.9-h19 covers later 10.2.9 hotfixes only. 10.2.10 needs its own
    hotfix until the maintenance release that carries the fix from the start.
    """
    assert item.low is not None
    if _train(release) != _train(item.low) or release < item.low:
        return None
    points = dict(item.changes)
    end = item.high
    if end is not None and item.inclusive:
        end = (*end[:3], end[3] + 1)  # "through 11.1.6-h3" ends before 11.1.6-h4
    if end is not None and item.status == "affected":
        points.setdefault(end, "unaffected")
    same_base = [p for p in points if p[:3] == release[:3] and p <= release]
    if same_base:
        return points[max(same_base)]
    last = max(points, default=None)
    if last is not None and release[:3] > last[:3]:
        return points[last]
    whole = [p for p in points if p[3] == 0 and p <= release]
    if whole:
        return points[max(whole)]
    if end is not None and item.status != "affected" and release >= end:
        return None
    return item.status


def _evaluate_block(product: str, release: Release, block: dict) -> Verdict:
    readable: list[_Range] = []
    unread: list[str] = []
    for entry in block.get("versions", []):
        ranges = _read_entry(product, entry)
        if ranges is None:
            unread.append(str(entry.get("version", "")))
        else:
            readable += ranges

    statuses: list[tuple[str, _Range]] = []
    # "Before 6.3.0.3" and "before 6.2.3.12" in one record are per-train limits.
    open_start = [r for r in readable if r.low is None and r.high is not None]
    own_train = [r for r in open_start if r.high and _train(r.high) == _train(release)]
    for item in readable:
        if item in open_start and own_train and item not in own_train:
            continue
        if product == "paloalto" and item.low and len(item.low) >= 2:
            if (item.high and item.high != item.low) or item.changes:
                status = _panos_status(release, item)
                if status:
                    statuses.append((status, item))
                continue
        if _within(release, item):
            statuses.append((_status_at(release, item), item))
        elif (
            item.status == "affected"
            and item.high
            and _train(item.high) == _train(release)
            and (release > item.high or (release == item.high and not item.inclusive))
        ):
            statuses.append(("unaffected", item))  # past the published limit

    platforms = [str(p) for p in block.get("platforms", [])]
    found = {status for status, _ in statuses}
    if "affected" in found:
        hits = [item for status, item in statuses if status == "affected"]
        fixes = {
            point
            for item in hits
            for point in [
                *(at for at, status in item.changes if status == "unaffected"),
                *([item.high] if item.high and not item.inclusive else []),
            ]
            if point > release and _train(point) == _train(release)
        }
        return Verdict(
            "affected",
            list(dict.fromkeys(item.text for item in hits)),
            [_show(product, point) for point in sorted(fixes)],
            platforms,
        )
    if "unknown" in found:
        return Verdict(
            "unknown",
            reason="The vendor lists this release as unknown.",
            platforms=platforms,
        )
    if "unaffected" in found:
        return Verdict("unaffected", platforms=platforms)
    if unread:
        return Verdict(
            "unknown",
            reason=f"The affected versions are not machine-readable: {'; '.join(unread)[:200]}",
            platforms=platforms,
        )
    default = block.get("defaultStatus")
    if default in ("affected", "unaffected"):
        return Verdict(
            default,
            ["every release not listed otherwise"] if default == "affected" else [],
            platforms=platforms,
        )
    return Verdict(
        "unknown",
        reason="The record does not list this release or say what an unlisted one means.",
        platforms=platforms,
    )


def evaluate(product: str, release: Release, blocks: list[dict]) -> Verdict:
    """Combine every matching product block of one CVE record."""
    verdicts = [
        _evaluate_block(product, release, block)
        for block in blocks
        if not block.get("platforms")
        or {str(p).lower() for p in block["platforms"]} - _NOT_FIREWALLS
    ]
    for status in ("affected", "unknown"):
        hits = [v for v in verdicts if v.status == status]
        if hits:
            first = hits[0]
            for other in hits[1:]:
                first.ranges += [r for r in other.ranges if r not in first.ranges]
                first.fixed += [f for f in other.fixed if f not in first.fixed]
            # A block without platforms applies to every firewall.
            first.platforms = (
                sorted({p for v in hits for p in v.platforms})
                if all(v.platforms for v in hits)
                else []
            )
            return first
    return Verdict("unaffected")


# ── Conditions ────────────────────────────────────────────────────────────────

_NONE_REQUIRED = re.compile(
    r"^(?:no special configuration is required"
    r"|there is no specific configuration required"
    # These say when the risk is highest, not when the flaw is present.
    r"|the risk is greatest if)",
    re.IGNORECASE,
)
_GP = r"GlobalProtect (?:gateway|portal)"
_GLOBALPROTECT_ONLY = re.compile(
    r"^This issue (?:is applicable|applies) only to PAN-OS (?:[^.]|\.(?=\d))*?"
    r"(?:configurations|firewalls configured) with (?:an? )?(?:enabled )?"
    rf"(?:{_GP}(?: or (?:{_GP}|gateway|portal))?)(?: \(or both\))?(?: enabled)?\."
    r"(?: Device telemetry does not need to be enabled[^.]*\.)?"
    r"(?: You (?:can|should) verify whether .*)?$",
    re.IGNORECASE | re.DOTALL,
)


def device_features(product: str, content: str) -> dict:
    """Feature evidence that can be read from a config without guessing."""
    if product != "paloalto":
        return {}
    return {
        "globalprotect": bool(
            re.search(r"<global-protect-(?:gateway|portal)>\s*<entry\b", content)
        )
    }


def check_conditions(conditions: str, features: dict) -> tuple[bool, str]:
    """Return (all conditions confirmed, evidence or what to check)."""
    text = re.sub(r"\s+", " ", conditions).strip()
    if not text:
        return False, (
            "The CVE record does not say which features must be enabled. "
            "Check the vendor advisory."
        )
    if _NONE_REQUIRED.match(text):
        return True, "The vendor says no special configuration is needed."
    if _GLOBALPROTECT_ONLY.match(text):
        found = features.get("globalprotect")
        if found:
            return True, "A GlobalProtect portal or gateway is in this config."
        if found is False:
            return False, (
                "No GlobalProtect portal or gateway was found in this config. "
                "Check for one pushed from Panorama."
            )
    return False, "Check whether the conditions below apply to this firewall."
