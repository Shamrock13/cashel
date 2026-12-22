"""Shape checks for AWS, Azure and GCP exports.

The cloud checks skip a rule whose fields they do not recognise, so a malformed
rule would look like a safe one. Rules that cannot be read are taken out here and
reported, and the audit is marked incomplete.
"""

from __future__ import annotations

import ipaddress
import re

from ._vendor_helpers import has_azure_rules

_PORTS_RE = re.compile(r"\d+(-\d+)?")

LABELS = {
    "aws": "AWS security groups",
    "azure": "Azure network security groups",
    "gcp": "GCP firewall rules",
}


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_cidr(value) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return isinstance(value, str)


def _list_of(value, is_valid) -> bool:
    """Whether an optional list is absent, or holds only valid items."""
    return value is None or (
        isinstance(value, list) and all(is_valid(item) for item in value)
    )


# ── AWS ───────────────────────────────────────────────────────────────────────


def _aws_ranges(rule, key, cidr_key) -> bool:
    return _list_of(
        rule.get(key, []),
        lambda item: (
            isinstance(item, dict)
            and _is_cidr(item.get(cidr_key))
            and isinstance(item.get("Description", ""), str)
        ),
    )


def _aws_rule(rule) -> bool:
    if not isinstance(rule, dict) or not _is_text(rule.get("IpProtocol")):
        return False
    if any(key in rule and not _is_int(rule[key]) for key in ("FromPort", "ToPort")):
        return False
    sources = ("IpRanges", "Ipv6Ranges", "UserIdGroupPairs", "PrefixListIds")
    if any(not isinstance(rule.get(key, []), list) for key in sources):
        return False
    return (
        any(rule.get(key) for key in sources)
        and _aws_ranges(rule, "IpRanges", "CidrIp")
        and _aws_ranges(rule, "Ipv6Ranges", "CidrIpv6")
        and _list_of(rule.get("UserIdGroupPairs"), lambda g: isinstance(g, dict))
    )


# ── Azure ─────────────────────────────────────────────────────────────────────


def _azure_rule(rule) -> bool:
    props = rule.get("properties", rule) if isinstance(rule, dict) else None
    if not isinstance(props, dict):
        return False
    if props.get("access") not in ("Allow", "Deny"):
        return False
    if props.get("direction") not in ("Inbound", "Outbound"):
        return False
    if not _is_int(props.get("priority")):
        return False
    source = props.get("sourceAddressPrefix")
    sources = props.get("sourceAddressPrefixes")
    if source and not _is_text(source) or not _list_of(sources, _is_text):
        return False
    if not (source or sources or props.get("sourceApplicationSecurityGroups")):
        return False
    port = props.get("destinationPortRange")
    return (not port or _azure_port(port)) and _list_of(
        props.get("destinationPortRanges"), _azure_port
    )


def _azure_port(value) -> bool:
    return isinstance(value, str) and (value == "*" or bool(_PORTS_RE.fullmatch(value)))


# ── GCP ───────────────────────────────────────────────────────────────────────


def _gcp_protocol(entry) -> bool:
    return (
        isinstance(entry, dict)
        and _is_text(entry.get("IPProtocol"))
        and _list_of(
            entry.get("ports"),
            lambda port: isinstance(port, str) and bool(_PORTS_RE.fullmatch(port)),
        )
    )


def _gcp_rule(rule) -> bool:
    if not isinstance(rule, dict):
        return False
    if rule.get("direction") not in ("INGRESS", "EGRESS"):
        return False
    if not isinstance(rule.get("disabled", False), bool):
        return False
    if not (rule.get("allowed") or rule.get("denied")):
        return False
    peers: tuple[str, ...]
    if rule["direction"] == "INGRESS":
        peers = ("sourceRanges", "sourceTags", "sourceServiceAccounts")
    else:
        peers = ("destinationRanges",)
    return (
        any(rule.get(key) for key in peers)
        and all(_list_of(rule.get(k), _gcp_protocol) for k in ("allowed", "denied"))
        and all(
            _list_of(rule.get(k, []), _is_cidr)
            for k in ("sourceRanges", "destinationRanges")
        )
        and all(
            _list_of(rule.get(k, []), _is_text)
            for k in ("targetTags", "targetServiceAccounts")
        )
    )


# ── Entry point ───────────────────────────────────────────────────────────────

_GROUPS = {
    "aws": (
        lambda group: "IpPermissions" in group,
        ("IpPermissions", "IpPermissionsEgress"),
        _aws_rule,
    ),
    "azure": (has_azure_rules, ("securityRules", "defaultSecurityRules"), _azure_rule),
}


def readable_entries(vendor: str, entries) -> tuple[list[dict], list[str]]:
    """Split a parsed export into what the checks can read and what is wrong with it.

    Returns (entries without the unreadable rules, reasons the read is incomplete).
    """
    label = LABELS[vendor]
    if not isinstance(entries, list):
        return [], [f"no {label} were found in this file"]
    if not entries:
        return [], ["the file contains no firewall rules or groups"]

    bad_rules = 0
    if vendor == "gcp":
        readable = [entry for entry in entries if _gcp_rule(entry)]
    else:
        is_group, rule_keys, is_rule = _GROUPS[vendor]
        readable = []
        for entry in entries:
            if not isinstance(entry, dict) or not is_group(entry):
                continue
            lists = {key: entry[key] for key in rule_keys if key in entry}
            if not all(isinstance(rules, list) for rules in lists.values()):
                continue
            kept = {key: [r for r in lists[key] if is_rule(r)] for key in lists}
            bad_rules += sum(len(lists[key]) - len(kept[key]) for key in lists)
            readable.append({**entry, **kept})

    problems = []
    if not readable:
        problems.append(f"no {label} were found in this file")
    elif len(readable) < len(entries):
        unread = len(entries) - len(readable)
        problems.append(
            f"{unread} of {len(entries)} entries could not be read as {label}"
        )
    if bad_rules:
        noun = "rule" if bad_rules == 1 else "rules"
        problems.append(f"{bad_rules} {noun} in the {label} could not be read")
    return readable, problems
