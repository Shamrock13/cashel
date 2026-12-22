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
    return isinstance(item, dict) and bool(
        {"GroupId", "GroupName", "IpPermissions"} & item.keys()
    )


def _open_braces(text: str) -> int:
    """Unclosed braces, ignoring comments and quoted strings."""
    stripped = re.sub(r'/\*.*?\*/|"(?:[^"\\]|\\.)*"|#[^\n]*', "", text, flags=re.DOTALL)
    return stripped.count("{") - stripped.count("}")


def read_problems(vendor: str, text: str, parsed) -> list[str]:
    """Reasons the file is not a complete export for this vendor."""
    if vendor in {"aws", "azure", "gcp"}:
        if not parsed:
            return ["the file contains no firewall rules or groups"]
        if vendor == "aws" and not any(_is_aws_group(item) for item in parsed):
            return ["no AWS security groups were found in this file"]
        if vendor == "azure" and not any(has_azure_rules(item) for item in parsed):
            return ["no Azure network security groups were found in this file"]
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
