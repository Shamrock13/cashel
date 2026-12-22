"""Exposure checks shared by the Cisco ASA and FTD audits.

These read the resolved rule model and the management-plane statements that
the access-list checks do not cover.
"""

from __future__ import annotations

import re

from .asa_rules import missing_names
from .models.findings import make_finding
from .models.rules import AddressScope, exposed_management_services

_UNTRUSTED_NAMES = re.compile(r"outside|internet|untrust|(?:^|[-_])wan", re.IGNORECASE)
_DEFAULT_COMMUNITIES = {"public", "private"}
_ROLLBACK = "Restore the previous line from configuration backup if approved access is interrupted."

# Statements that appear in any real ASA or FTD running config.
_CONFIG_STATEMENT_RE = re.compile(
    r"^(?:hostname|interface|access-list|access-group|access-control-policy|object|"
    r"object-group|nameif|names?|enable|passwd|username|ssh|http|telnet|snmp-server|"
    r"logging|route|nat|global|static|crypto|class-map|policy-map|service-policy|"
    r"threat-detection|intrusion-policy|firepower-module|aaa|aaa-server|ntp|mtu|"
    r"tunnel-group|group-policy|(?:ASA|NGFW|PIX) Version)\b",
    re.IGNORECASE,
)


def untrusted_interfaces(parse) -> set[str]:
    """Interface names with security level 0."""
    names = set()
    for obj in parse.find_objects(r"^interface\s"):
        name, level = "", ""
        for child in obj.children:
            tokens = child.text.split()
            if len(tokens) > 1 and tokens[0] == "nameif":
                name = tokens[1]
            elif len(tokens) > 1 and tokens[0] == "security-level":
                level = tokens[1]
        if name and level == "0":
            names.add(name.lower())
    return names


def _rule_finding(entry, vendor, metadata, **kwargs):
    severity = kwargs.pop("severity")
    message = kwargs.pop("message")
    remediation = kwargs.pop("remediation")
    return make_finding(
        severity,
        kwargs.pop("category", "exposure"),
        f"[{severity}] {message}: {entry['acl_line']}",
        remediation,
        vendor=vendor,
        evidence=entry["acl_line"],
        affected_object=entry["acl_name"],
        rule_name=entry["acl_name"],
        confidence="high",
        metadata=metadata(entry),
        **kwargs,
    )


def check_open_services(entries, vendor, metadata):
    """Permit rules that open every TCP/UDP port, or remote administration."""
    findings = []
    prefix = f"CASHEL-{vendor.upper()}-EXPOSURE"
    for entry in entries:
        rule = entry["rule"]
        if rule.action != "allow" or rule.service.all or not rule.source.is_broad:
            continue
        full = [p for p in ("tcp", "udp") if rule.service.is_full(p)]
        if full and rule.any_to_any:
            label = " and ".join(p.upper() for p in full)
            findings.append(
                _rule_finding(
                    entry,
                    vendor,
                    metadata,
                    severity="CRITICAL" if "tcp" in full else "HIGH",
                    message=f"Rule permits every {label} port from any source to any destination",
                    remediation="Limit the rule to the specific sources, destinations, and ports that are needed. "
                    "Permitting a whole protocol is nearly the same as permitting all IP traffic.",
                    id=f"{prefix}-003",
                    title=f"ACL permits every {label} port from any to any",
                    impact="Any host can reach any service on any destination over this protocol.",
                    verification="Review hit counts, replace the rule with scoped entries, then re-run the audit.",
                    rollback=_ROLLBACK,
                    suggested_commands=[
                        "no <BROAD_ACCESS_LIST_LINE>",
                        "access-list <ACL_NAME> extended permit tcp <SRC_NET> <SRC_MASK> <DST_NET> <DST_MASK> eq <PORT> log",
                    ],
                )
            )
            continue
        services = exposed_management_services(rule.service)
        if services:
            names = ", ".join(services)
            findings.append(
                _rule_finding(
                    entry,
                    vendor,
                    metadata,
                    severity="HIGH" if rule.destination.is_broad else "MEDIUM",
                    message=f"Rule opens remote administration ({names}) to any source",
                    remediation="Limit remote administration to a VPN pool or a short list of admin networks.",
                    id=f"{prefix}-004",
                    title="ACL opens remote administration to any source",
                    impact="Remote administration services open to every source are a common target for password guessing and exploits.",
                    verification="Confirm the rule lists only approved admin sources, then re-run the audit.",
                    rollback=_ROLLBACK,
                    suggested_commands=[
                        "no <BROAD_ACCESS_LIST_LINE>",
                        "access-list <ACL_NAME> extended permit tcp <ADMIN_NET> <ADMIN_MASK> <DST_NET> <DST_MASK> eq ssh log",
                    ],
                )
            )
    return findings


def _management_finding(vendor, severity, message, remediation, evidence, **kwargs):
    kwargs.setdefault("affected_object", "management access")
    return make_finding(
        severity,
        kwargs.pop("category", "exposure"),
        f"[{severity}] {message}",
        remediation,
        vendor=vendor,
        evidence=evidence,
        rule_name=evidence,
        confidence="high",
        rollback=_ROLLBACK,
        **kwargs,
    )


def _access_line(text: str):
    """Return (scope, interface) for ``ssh ADDRESS MASK INTERFACE`` style lines."""
    tokens = text.split()[1:]
    if len(tokens) == 2 and ":" in tokens[0]:
        return AddressScope.network(tokens[0]), tokens[1]
    if len(tokens) == 3:
        return AddressScope.network(" ".join(tokens[:2])), tokens[2]
    return None, ""


def check_management_access(parse, vendor):
    """SSH and HTTPS management of the firewall itself, open to every address."""
    findings = []
    zero_trust_level = untrusted_interfaces(parse)
    services = [("ssh", "SSH", "005")]
    if parse.find_objects(r"^http server enable"):
        services.append(("http", "HTTPS/ASDM", "006"))
    for keyword, label, number in services:
        for obj in parse.find_objects(rf"^{keyword}\s"):
            line = obj.text.strip()
            scope, interface = _access_line(line)
            if scope is None or not scope.is_broad:
                continue
            untrusted = (
                interface.lower() in zero_trust_level
                or _UNTRUSTED_NAMES.search(interface) is not None
            )
            findings.append(
                _management_finding(
                    vendor,
                    "HIGH" if untrusted else "MEDIUM",
                    f"{label} management of the firewall is open to every address on '{interface}': {line}",
                    f"Replace this line with the specific admin networks that need {label} access.",
                    line,
                    id=f"CASHEL-{vendor.upper()}-EXPOSURE-{number}",
                    title=f"{label} management open to every address",
                    impact="Anyone who can reach this interface can try to sign in to the firewall or exploit its management service.",
                    verification=f"Confirm {label} works from an approved admin network and is refused elsewhere, then re-run the audit.",
                    suggested_commands=[
                        f"no {line}",
                        f"{keyword} <ADMIN_NET> <ADMIN_MASK> {interface}",
                    ],
                    metadata={"interface": interface, "untrusted_interface": untrusted},
                )
            )
    return findings


def is_default_community(community: str) -> bool:
    return community.strip("\"'").lower() in _DEFAULT_COMMUNITIES


def show_community(community: str) -> str:
    """Default strings are public knowledge. Any other one is a password."""
    return community if is_default_community(community) else "<redacted>"


def read_snmp_line(line: str) -> tuple[str, str] | None:
    """Return (community, the line without a secret), or None if it has none."""
    tokens = line.split()
    if (
        "community" not in tokens
        or tokens[0] != "snmp-server"
        or tokens[1] not in {"community", "host"}
    ):
        return None
    index = tokens.index("community") + 1
    if tokens[1] == "community" and tokens[index : index + 1] in (["0"], ["8"]):
        index += 1
    if index >= len(tokens):
        return None
    community = tokens[index]
    tokens[index] = show_community(community)
    return community, " ".join(tokens)


def snmp_line(line: str) -> str:
    """An snmp-server line that is safe to put in a finding."""
    read = read_snmp_line(line)
    return read[1] if read else line.strip()


def check_snmp_communities(parse, vendor):
    """SNMP v1/v2c community strings, with default strings rated higher."""
    findings = []
    for obj in parse.find_objects(r"^snmp-server\s"):
        read = read_snmp_line(obj.text)
        if read is None:
            continue
        community, line = read
        default = is_default_community(community)
        severity = "HIGH" if default else "MEDIUM"
        findings.append(
            _management_finding(
                vendor,
                severity,
                f"SNMP uses a default community string: {line}"
                if default
                else f"SNMPv1/v2c community string in use: {line}",
                "Move to SNMPv3 with authentication and encryption, and remove community strings.",
                line,
                id=f"CASHEL-{vendor.upper()}-PROTOCOL-{'003' if default else '004'}",
                category="protocol",
                title="Default SNMP community string"
                if default
                else "SNMPv1/v2c community string in use",
                impact="Community strings cross the network in cleartext, and default strings are the first ones attackers try.",
                verification="Confirm monitoring works over SNMPv3 and no community lines remain, then re-run the audit.",
                suggested_commands=[
                    "no <SNMP_COMMUNITY_LINE>",
                    "snmp-server group <GROUP> v3 priv",
                    "snmp-server user <USER> <GROUP> v3 auth sha <AUTH_KEY> priv aes 256 <PRIV_KEY>",
                ],
                metadata={"default_community": default},
            )
        )
    return findings


def acls_needing_deny(parse, entries) -> list[str]:
    """ACL names that filter traffic and have no deny-all entry.

    When access-group lines exist, only the ACLs they apply count: crypto maps
    and split tunnels also use ACLs, and a deny-all means nothing there.
    """
    names = list(dict.fromkeys(e["acl_name"] for e in entries))
    applied = {
        obj.text.split()[1]
        for obj in parse.find_objects(r"^access-group\s+\S+")
        if len(obj.text.split()) > 1
    }
    if applied:
        names = [n for n in names if n in applied]
    denied = {
        e["acl_name"]
        for e in entries
        if e["rule"].action == "deny" and e["rule"].service.all and e["rule"].any_to_any
    }
    return [n for n in names if n not in denied]


def read_problems(parse, unreadable) -> list[str]:
    """Reasons this config cannot be trusted as a complete read."""
    lines = [obj.text for obj in parse.lines]
    problems = []
    if not any(_CONFIG_STATEMENT_RE.match(line) for line in lines):
        problems.append("no Cisco configuration statements were found in this file")
    if any(re.search(r"<-+\s*More\s*-+>", line) for line in lines):
        problems.append("the capture contains '<--- More --->' pager breaks")
    if any(re.match(r"^: Saved\b", line) for line in lines[:20]) and not any(
        re.match(r"^: end\b", line.strip()) for line in lines[-20:]
    ):
        problems.append("the config stops before its ': end' line")
    if unreadable:
        problems.append(
            f"{len(unreadable)} access-list line(s) could not be read, starting with "
            f"'{unreadable[0]}'"
        )
    return problems


def unresolved_reference_findings(entries, vendor, metadata):
    """One low finding when permit rules use names the config never defines."""
    affected = [
        (entry, missing_names(entry["rule"].unresolved))
        for entry in entries
        if entry["rule"].action == "allow"
    ]
    affected = [(entry, names) for entry, names in affected if names]
    if not affected:
        return []
    names = list(dict.fromkeys(n for _, found in affected for n in found))
    shown = ", ".join(names[:5]) + (" and others" if len(names) > 5 else "")
    entry = affected[0][0]
    return [
        make_finding(
            "LOW",
            "coverage",
            f"[LOW] {len(affected)} permit rule(s) use names this config does not define: {shown}",
            "Audit a full running config so every object can be checked. "
            "Until then, treat these rules as not fully reviewed.",
            id=f"CASHEL-{vendor.upper()}-COVERAGE-001",
            vendor=vendor,
            title="Rules refer to undefined objects",
            evidence=entry["acl_line"],
            affected_object="object definitions",
            rule_name="undefined objects",
            confidence="high",
            impact="A rule that uses an undefined object may be broader than the audit can show.",
            verification="Re-run the audit on a complete running config.",
            rollback="Nothing to roll back. This finding does not call for a device change.",
            metadata={**metadata(entry), "undefined_names": names[:50]},
        )
    ]
