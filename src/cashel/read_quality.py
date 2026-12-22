"""Completeness checks for vendor files that parse without raising an error.

ASA, FTD, Fortinet and Palo Alto report their own read problems. This covers the
remaining formats, where a cut-off or wrong file would otherwise look clean.
"""

from __future__ import annotations

import re

from ._vendor_helpers import has_azure_rules

_JUNOS_STATEMENT_RE = re.compile(
    r"^\s*(?:set|deactivate)\s+(?:version|system|interfaces|security|groups|applications|"
    r"routing-options|protocols|policy-options|firewall|snmp|logical-systems|vlans)\b"
    r"|^\s*(?:version|system|interfaces|security|groups|applications|policies|"
    r"from-zone|firewall)\b[^;{]*[;{]",
    re.MULTILINE,
)

# FortiOS also uses "set interface ..." lines, which look like Junos statements.
_FORTIOS_RE = re.compile(r"^\s*config (?:system|firewall)\b", re.MULTILINE)


def _is_aws_group(item) -> bool:
    # AWS always lists IpPermissions, even for a group with no inbound rules.
    return isinstance(item, dict) and "IpPermissions" in item


def _is_gcp_rule(item) -> bool:
    """Whether the GCP checks can read this rule. Anything else they skip."""
    if not isinstance(item, dict) or item.get("direction") not in {"INGRESS", "EGRESS"}:
        return False
    return any(
        isinstance(item.get(key), list) and item[key] for key in ("allowed", "denied")
    )


_CLOUD_ENTRIES = {
    "aws": (_is_aws_group, "AWS security groups"),
    "azure": (has_azure_rules, "Azure network security groups"),
    "gcp": (_is_gcp_rule, "GCP firewall rules"),
}


def _open_braces(text: str) -> int:
    """Unclosed braces, ignoring comments and quoted strings."""
    stripped = re.sub(r'/\*.*?\*/|"(?:[^"\\]|\\.)*"|#[^\n]*', "", text, flags=re.DOTALL)
    return stripped.count("{") - stripped.count("}")


def read_problems(vendor: str, text: str, parsed) -> list[str]:
    """Reasons the file is not a complete export for this vendor."""
    if vendor in _CLOUD_ENTRIES:
        if not parsed:
            return ["the file contains no firewall rules or groups"]
        is_entry, label = _CLOUD_ENTRIES[vendor]
        unread = sum(not is_entry(item) for item in parsed)
        if unread == len(parsed):
            return [f"no {label} were found in this file"]
        if unread:
            return [f"{unread} of {len(parsed)} entries could not be read as {label}"]
        return []
    if vendor == "pfsense":
        if re.search(r"<filter[\s/>]", text):
            return []
        return ["no <filter> section was found in this file"]
    if vendor == "juniper":
        if _FORTIOS_RE.search(text) or not _JUNOS_STATEMENT_RE.search(text):
            return ["no Junos configuration statements were found in this file"]
        if _open_braces(text) > 0:
            return ["the config stops in the middle of a section"]
    if vendor == "nftables":
        if text.lstrip().startswith(("{", "[")):
            return [
                "only default policies are checked in an nftables JSON export. "
                "Audit the text from 'nft list ruleset' to check every rule"
            ]
        if not re.search(r"\btable\s+\w+|\bchain\s+\w+\s*\{", text):
            return ["no nftables tables were found in this file"]
        if _open_braces(text) > 0:
            return ["the ruleset stops in the middle of a table"]
    if vendor == "iptables":
        tables = len(re.findall(r"^\*\w+", text, re.MULTILINE))
        commits = len(re.findall(r"^COMMIT\b", text, re.MULTILINE))
        if tables > commits:
            return ["the ruleset stops before the COMMIT line of a table"]
    return []
