import re
import shlex

from .models.findings import incomplete_findings, make_finding
from .models.rules import (
    AddressScope,
    NormalizedRule,
    ServiceScope,
    parse_port_list,
)

# Cleartext services, by the port that identifies them.
_INSECURE_PORTS = (
    ("TELNET", "tcp", 23),
    ("HTTP", "tcp", 80),
    ("FTP", "tcp", 21),
    ("TFTP", "udp", 69),
    ("SNMP", "udp", 161),
)

# FortiOS built-in services, used when the config does not include their definitions.
_BUILTIN_SERVICES = {
    "ALL_TCP": ServiceScope.of("tcp"),
    "ALL_UDP": ServiceScope.of("udp"),
    "ALL_ICMP": ServiceScope.of("icmp"),
    "ALL_ICMP6": ServiceScope.of("icmp6"),
    "PING": ServiceScope.of("icmp"),
    "DNS": ServiceScope.of("tcp-udp", ((53, 53),)),
    "FTP": ServiceScope.of("tcp", ((21, 21),)),
    "FTP_GET": ServiceScope.of("tcp", ((21, 21),)),
    "FTP_PUT": ServiceScope.of("tcp", ((21, 21),)),
    "HTTP": ServiceScope.of("tcp", ((80, 80),)),
    "HTTPS": ServiceScope.of("tcp", ((443, 443),)),
    "IMAP": ServiceScope.of("tcp", ((143, 143),)),
    "IMAPS": ServiceScope.of("tcp", ((993, 993),)),
    "LDAP": ServiceScope.of("tcp", ((389, 389),)),
    "MS-SQL": ServiceScope.of("tcp", ((1433, 1434),)),
    "MYSQL": ServiceScope.of("tcp", ((3306, 3306),)),
    "NTP": ServiceScope.of("tcp-udp", ((123, 123),)),
    "POP3": ServiceScope.of("tcp", ((110, 110),)),
    "RDP": ServiceScope.of("tcp", ((3389, 3389),)),
    "SMB": ServiceScope.of("tcp", ((445, 445),)),
    "SMTP": ServiceScope.of("tcp", ((25, 25),)),
    "SMTPS": ServiceScope.of("tcp", ((465, 465),)),
    "SNMP": ServiceScope.of("tcp-udp", ((161, 162),)),
    "SSH": ServiceScope.of("tcp", ((22, 22),)),
    "SYSLOG": ServiceScope.of("udp", ((514, 514),)),
    "TELNET": ServiceScope.of("tcp", ((23, 23),)),
    "TFTP": ServiceScope.of("udp", ((69, 69),)),
    "VNC": ServiceScope.of("tcp", ((5900, 5900),)),
}

_WAN_INTFS = {"wan", "wan1", "wan2", "internet", "outside", "untrust"}
_BROAD_VALUES = {"all", "any", "*"}


def _dedupe_stable(values):
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _normalize_broad(value):
    if str(value).lower() in _BROAD_VALUES:
        return "ALL"
    return value


def _f(
    severity,
    category,
    message,
    remediation="",
    *,
    id=None,
    vendor="fortinet",
    title=None,
    evidence=None,
    affected_object=None,
    rule_id=None,
    rule_name=None,
    confidence="medium",
    impact=None,
    verification=None,
    rollback=None,
    compliance_refs=None,
    suggested_commands=None,
    metadata=None,
):
    """Build a structured finding dict."""
    return make_finding(
        severity,
        category,
        message,
        remediation,
        id=id,
        vendor=vendor,
        title=title,
        evidence=evidence,
        affected_object=affected_object,
        rule_id=rule_id,
        rule_name=rule_name,
        confidence=confidence,
        impact=impact,
        verification=verification,
        rollback=rollback,
        compliance_refs=compliance_refs,
        suggested_commands=suggested_commands,
        metadata=metadata,
    )


def _policy_name(p):
    return p.get("name") or f"Policy ID {p.get('id')}"


def _policy_id(p):
    value = p.get("id")
    return str(value) if value is not None else None


def _policy_evidence(p):
    expanded_src = ",".join(_expanded_srcaddr(p)) or "unset"
    expanded_dst = ",".join(_expanded_dstaddr(p)) or "unset"
    expanded_service = ",".join(_expanded_service(p)) or "unset"
    fields = [
        f"policy_id={p.get('id')}",
        f"name={_policy_name(p)}",
        f"srcintf={','.join(p.get('srcintf', [])) or 'unset'}",
        f"dstintf={','.join(p.get('dstintf', [])) or 'unset'}",
        f"srcaddr={','.join(p.get('srcaddr', [])) or 'unset'}",
        f"dstaddr={','.join(p.get('dstaddr', [])) or 'unset'}",
        f"service={','.join(p.get('service', [])) or 'unset'}",
        f"expanded_srcaddr={expanded_src}",
        f"expanded_dstaddr={expanded_dst}",
        f"expanded_service={expanded_service}",
        f"action={p.get('action') or 'unset'}",
        f"logtraffic={p.get('logtraffic') or 'unset'}",
        f"status={p.get('status') or 'unset'}",
        f"utm-status={p.get('utm-status') or 'unset'}",
        f"schedule={p.get('schedule') or 'unset'}",
        f"nat={p.get('nat') or 'unset'}",
        f"comments={p.get('comments') or 'unset'}",
        f"av-profile={p.get('av-profile') or 'unset'}",
        f"ips-sensor={p.get('ips-sensor') or 'unset'}",
        f"application-list={p.get('application-list') or 'unset'}",
        f"webfilter-profile={p.get('webfilter-profile') or 'unset'}",
        f"profile-protocol-options={p.get('profile-protocol-options') or 'unset'}",
    ]
    return "; ".join(fields)


def _policy_metadata(p):
    return {
        "policy_id": _policy_id(p),
        "policy_name": _policy_name(p),
        "vdom": p.get("vdom", ""),
        "raw_srcaddr": p.get("srcaddr", []),
        "raw_dstaddr": p.get("dstaddr", []),
        "raw_service": p.get("service", []),
        "expanded_srcaddr": _expanded_srcaddr(p),
        "expanded_dstaddr": _expanded_dstaddr(p),
        "expanded_service": _expanded_service(p),
        "srcintf": p.get("srcintf", []),
        "dstintf": p.get("dstintf", []),
        "srcaddr": p.get("srcaddr", []),
        "dstaddr": p.get("dstaddr", []),
        "service": p.get("service", []),
        "action": p.get("action", ""),
        "logtraffic": p.get("logtraffic", ""),
        "status": p.get("status", ""),
        "utm_status": p.get("utm-status", ""),
        "schedule": p.get("schedule", ""),
        "nat": p.get("nat", ""),
        "comments": p.get("comments", ""),
        "av_profile": p.get("av-profile", ""),
        "ips_sensor": p.get("ips-sensor", ""),
        "application_list": p.get("application-list", ""),
        "webfilter_profile": p.get("webfilter-profile", ""),
        "profile_protocol_options": p.get("profile-protocol-options", ""),
    }


def _address_objects(p):
    return p.get("_address_objects", {})


def _address_groups(p):
    return p.get("_address_groups", {})


def _service_objects(p):
    return p.get("_service_objects", {})


def _service_groups(p):
    return p.get("_service_groups", {})


def _expanded_srcaddr(p):
    return expand_addresses(
        p.get("srcaddr", []), _address_objects(p), _address_groups(p)
    )


def _expanded_dstaddr(p):
    return expand_addresses(
        p.get("dstaddr", []), _address_objects(p), _address_groups(p)
    )


def _expanded_service(p):
    return expand_services(
        p.get("service", []), _service_objects(p), _service_groups(p)
    )


def _address_scope(name, p, seen=frozenset()):
    if str(name).lower() in _BROAD_VALUES:
        return AddressScope.any()
    if str(name).lower() == "none":
        return AddressScope()
    if name in seen:
        return AddressScope()
    seen = seen | {name}
    groups, objects = _address_groups(p), _address_objects(p)
    if name in groups:
        group = groups[name]
        scope = AddressScope.union(
            _address_scope(member, p, seen) for member in group.get("member", [])
        )
        if group.get("exclude") == "enable":
            scope = scope.subtract(
                AddressScope.union(
                    _address_scope(member, p, seen)
                    for member in group.get("exclude-member", [])
                )
            )
        return scope
    if name not in objects:
        return AddressScope.network(name) or AddressScope.unknown(name)
    obj = objects[name]
    kind = obj.get("type") or "ipmask"
    if kind == "iprange":
        scope = AddressScope.range(obj.get("start-ip", ""), obj.get("end-ip", ""))
        return scope or AddressScope.unknown(name)
    if kind in {"ipmask", "subnet", "ipprefix"}:
        # FortiOS leaves default values out of a backup, and the default
        # subnet is 0.0.0.0/0, so an address with no subnet matches everything.
        subnet = obj.get("subnet")
        if not subnet:
            return AddressScope.any()
        return AddressScope.network(subnet) or AddressScope.unknown(name)
    return AddressScope.unknown(f"@{kind} {name}")


def _service_scope(name, p, seen=frozenset()):
    if str(name).lower() in _BROAD_VALUES:
        return ServiceScope.any()
    if name in seen or str(name).upper() == "NONE":
        return ServiceScope()
    seen = seen | {name}
    groups, objects = _service_groups(p), _service_objects(p)
    if name in groups:
        return ServiceScope.union(
            _service_scope(member, p, seen) for member in groups[name].get("member", [])
        )
    if name not in objects:
        text = str(name).upper()
        if text in _BUILTIN_SERVICES:
            return _BUILTIN_SERVICES[text]
        match = re.fullmatch(r"(TCP|UDP)[/_-](\d+(?:-\d+)?)", text)
        ranges = parse_port_list(match[2]) if match else None
        if match and ranges:
            return ServiceScope.of(match[1].lower(), ranges)
        return ServiceScope.unknown(name)
    obj = objects[name]
    protocol = (obj.get("protocol") or "").upper()
    if protocol == "IP":
        return ServiceScope.of(obj.get("protocol-number") or "0")
    if protocol in {"ICMP", "ICMP6"}:
        return ServiceScope.of(protocol.lower())
    scopes = []
    for proto in ("tcp", "udp", "sctp"):
        for item in (obj.get(f"{proto}-portrange") or "").split():
            # DESTINATION[:SOURCE]
            ranges = parse_port_list(item.split(":")[0])
            scopes.append(
                ServiceScope.of(proto, ranges) if ranges else ServiceScope.unknown(name)
            )
    if scopes:
        return ServiceScope.union(scopes)
    return _BUILTIN_SERVICES.get(str(name).upper()) or ServiceScope.unknown(name)


def _side_scope(p, side):
    names = [*p.get(f"{side}addr", []), *p.get(f"{side}addr6", [])]
    scope = AddressScope.union(_address_scope(name, p) for name in names)
    return scope.negate() if p.get(f"{side}addr-negate") == "enable" else scope


def _action(p):
    """FortiOS leaves the default action, deny, out of a backup."""
    return p.get("action") or "deny"


def normalize_policy(p):
    """Translate a parsed FortiGate policy into a NormalizedRule."""
    service = ServiceScope.union(
        _service_scope(name, p) for name in p.get("service", [])
    )
    if p.get("service-negate") == "enable":
        service = service.negate()
    destination = _side_scope(p, "dst")
    if p.get("internet-service") == "enable":
        destination = AddressScope.unknown("@internet-service")
        service = ServiceScope.unknown("@internet-service")
    source = _side_scope(p, "src")
    if p.get("internet-service-src") == "enable":
        source = AddressScope.unknown("@internet-service")
    return NormalizedRule(
        vendor="fortinet",
        policy="firewall policy",
        name=_policy_name(p),
        action="allow" if _action(p) == "accept" else "deny",
        source=source,
        destination=destination,
        service=service,
        enabled=p.get("status") != "disable",
        logged=p.get("logtraffic") in {"all", "utm"},
        raw=_policy_evidence(p),
        source_zones=tuple(p.get("srcintf", [])),
        destination_zones=tuple(p.get("dstintf", [])),
    )


def compliance_view(policies):
    """Policies rewritten so the compliance checks see what each rule matches.

    Those checks look for the literal words "all" and "ALL". Broad scopes are
    spelled that way here, negated ones are not, and disabled policies carry no
    action because they permit nothing.
    """
    view = []
    for p in policies or []:
        rule = normalize_policy(p)
        copy = dict(p)
        copy["action"] = _action(p) if rule.enabled else ""
        for key, scope in (("srcaddr", rule.source), ("dstaddr", rule.destination)):
            if scope.is_broad:
                copy[key] = ["all"]
            else:
                copy[key] = [v for v in p.get(key, []) if v.lower() != "all"]
        if rule.service.all:
            copy["service"] = ["ALL"]
        view.append(copy)
    return view


def _set_values(line, prefix):
    return [x.strip('"') for x in shlex.split(line.replace(prefix, "", 1).strip())]


def _set_value(line, prefix):
    values = _set_values(line, prefix)
    return " ".join(values)


def expand_address(name, objects, groups) -> list[str]:
    return _expand_address(name, objects, groups, set())


def _expand_address(name, objects, groups, seen) -> list[str]:
    normalized = _normalize_broad(name)
    if normalized == "ALL":
        return ["ALL"]
    if name in seen:
        return [name]
    if name in groups:
        seen.add(name)
        values = []
        for member in groups[name].get("member", []):
            values.extend(_expand_address(member, objects, groups, seen.copy()))
        return _dedupe_stable(values)
    if name in objects:
        obj = objects[name]
        if obj.get("subnet"):
            return [obj["subnet"]]
    return [name]


def expand_addresses(names, objects, groups) -> list[str]:
    values = []
    for name in names or []:
        values.extend(expand_address(name, objects, groups))
    return _dedupe_stable(values)


def expand_service(name, services, service_groups) -> list[str]:
    return _expand_service(name, services, service_groups, set())


def _expand_service(name, services, service_groups, seen) -> list[str]:
    normalized = _normalize_broad(name)
    if normalized == "ALL":
        return ["ALL"]
    if name in seen:
        return [name]
    if name in service_groups:
        seen.add(name)
        values = []
        for member in service_groups[name].get("member", []):
            values.extend(
                _expand_service(member, services, service_groups, seen.copy())
            )
        return _dedupe_stable(values)
    if name in services:
        service = services[name]
        values = []
        if service.get("tcp-portrange"):
            values.append(f"tcp/{service['tcp-portrange']}")
        if service.get("udp-portrange"):
            values.append(f"udp/{service['udp-portrange']}")
        if not values and service.get("protocol"):
            values.append(f"protocol/{service['protocol']}")
        return values or [name]
    return [normalized]


def expand_services(names, services, service_groups) -> list[str]:
    values = []
    for name in names or []:
        values.extend(expand_service(name, services, service_groups))
    return _dedupe_stable(values)


def _new_policy(policy_id):
    return {
        "id": policy_id,
        "name": "",
        "srcintf": [],
        "dstintf": [],
        "srcaddr": [],
        "dstaddr": [],
        "service": [],
        "action": "",
        "logtraffic": "",
        "status": "enable",
        "utm-status": "",
        "schedule": "",
        "nat": "",
        "comments": "",
        "av-profile": "",
        "ips-sensor": "",
        "application-list": "",
        "webfilter-profile": "",
        "profile-protocol-options": "",
        "srcaddr6": [],
        "dstaddr6": [],
        "srcaddr-negate": "",
        "dstaddr-negate": "",
        "service-negate": "",
        "internet-service": "",
        "internet-service-src": "",
    }


_SECTIONS = {
    "firewall policy": "policy",
    "firewall policy6": "policy",
    "firewall address": "address",
    "firewall address6": "address",
    "firewall addrgrp": "addrgrp",
    "firewall addrgrp6": "addrgrp",
    "firewall service custom": "service",
    "firewall service group": "service_group",
    "system interface": "interface",
    "system admin": "admin",
    "vdom": "vdom",
}

_OBJECT_KINDS = (
    "address",
    "addrgrp",
    "service",
    "service_group",
    "interface",
    "admin",
)

_LIST_FIELDS = {
    "srcintf",
    "dstintf",
    "srcaddr",
    "dstaddr",
    "srcaddr6",
    "dstaddr6",
    "service",
    "member",
    "exclude-member",
    "allowaccess",
}


def _new_entry(section, name):
    if section == "policy":
        return _new_policy(name)
    entry = {"name": name}
    if section == "address":
        entry["subnet"] = ""
    elif section in {"addrgrp", "service_group"}:
        entry["member"] = []
    elif section == "service":
        entry.update({"tcp-portrange": "", "udp-portrange": "", "protocol": ""})
    return entry


def parse_fortinet_config(filepath):
    """Parse a FortiGate config into policies, objects and management settings.

    Returns (config, error). ``config["problems"]`` lists anything that shows
    the file is not a complete export.
    """
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as e:
        return None, f"Failed to read FortiGate config: {e}"

    policies = []
    # Objects belong to a VDOM, and two VDOMs can reuse a name.
    vdoms = {}
    vdom = ""
    problems = []
    unreadable = 0
    saw_policy_section = False
    # Each open "config" block holds [section, current entry]. Blocks nest, so an
    # "end" inside an interface must not close the interface itself.
    stack = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("config "):
            section = _SECTIONS.get(line[7:].strip())
            inside_entry = bool(stack) and stack[-1][1] is not None
            if inside_entry and stack[-1][0] not in {None, "vdom"}:
                section = None
            stack.append([section, None])
            saw_policy_section = saw_policy_section or section == "policy"
            continue
        if line == "end":
            if stack:
                section, current = stack.pop()
                if section and current is not None:
                    _store_entry(section, current, policies, vdoms, vdom)
                if section == "vdom":
                    vdom = ""
            continue
        if not stack or stack[-1][0] is None:
            continue
        section, current = stack[-1]
        if line == "next":
            if current is not None:
                _store_entry(section, current, policies, vdoms, vdom)
                stack[-1][1] = None
            continue
        try:
            if line.startswith("edit "):
                stack[-1][1] = _new_entry(section, _set_value(line, "edit "))
                if section == "vdom":
                    vdom = stack[-1][1]["name"]
            elif current is not None and line.startswith(("set ", "append ")):
                verb, key, *_ = line.split(None, 2)
                values = _set_values(line, f"{verb} {key}")
                if section == "address" and key == "ip6":
                    key = "subnet"
                if key in _LIST_FIELDS:
                    existing = current.get(key, []) if verb == "append" else []
                    current[key] = existing + values
                else:
                    current[key] = " ".join(values)
        except ValueError:
            # Unbalanced quotes. Comments may legally span lines, so only
            # fields that change what a rule matches count as unreadable.
            if not re.match(r"(?:set|append) (?:comments?|description|name)\b", line):
                unreadable += 1

    if not saw_policy_section:
        problems.append("no 'config firewall policy' section was found in this file")
    if stack:
        problems.append("the config stops in the middle of a section")
    if re.search(r"^\s*--\s*More\s*--", content, re.MULTILINE):
        problems.append("the capture contains '--More--' pager breaks")
    if unreadable:
        problems.append(f"{unreadable} line(s) could not be read")

    for policy in policies:
        named = vdoms[policy["vdom"]]
        policy["_address_objects"] = named["address"]
        policy["_address_groups"] = named["addrgrp"]
        policy["_service_objects"] = named["service"]
        policy["_service_groups"] = named["service_group"]

    return {
        "policies": policies,
        "interfaces": [i for v in vdoms.values() for i in v["interface"].values()],
        "admins": [a for v in vdoms.values() for a in v["admin"].values()],
        "problems": problems,
    }, None


def _store_entry(section, entry, policies, vdoms, vdom):
    if section == "vdom":
        return
    named = vdoms.setdefault(vdom, {kind: {} for kind in _OBJECT_KINDS})
    if section == "policy":
        entry["vdom"] = vdom
        policies.append(entry)
    else:
        named[section][entry["name"]] = entry


def parse_fortinet(filepath):
    """Parse a FortiGate config and return firewall policies."""
    config, error = parse_fortinet_config(filepath)
    if error:
        return None, error
    return config["policies"], None


# ── Core checks ───────────────────────────────────────────────────────────────


def check_any_any_forti(policies):
    findings = []
    for p in policies:
        if p.get("status") == "disable":
            continue
        name = _policy_name(p)
        if p.get("action") == "accept" and normalize_policy(p).any_to_any:
            findings.append(
                _f(
                    "HIGH",
                    "exposure",
                    f"[HIGH] Overly permissive rule '{name}': source=all destination=all",
                    "Restrict source and destination to specific, required address objects. "
                    "Any-to-any accept rules expose every service to every network segment.",
                    id="CASHEL-FORTINET-EXPOSURE-001",
                    title="Fortinet policy allows all sources to all destinations",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="high",
                    impact="Any-to-any accept policies can expose broad network access across segments.",
                    verification="Confirm the policy uses specific source and destination address objects, then re-run the audit.",
                    rollback="Restore the previous source and destination address objects from configuration backup if approved traffic is interrupted.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set srcaddr <SPECIFIC_ADDR_OBJ>",
                        "    set dstaddr <SPECIFIC_ADDR_OBJ>",
                        "  next",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


def check_missing_logging_forti(policies):
    findings = []
    for p in policies:
        if p.get("status") == "disable":
            continue
        name = _policy_name(p)
        action = p.get("action", "")
        logtraffic = p.get("logtraffic", "")
        if action == "accept" and logtraffic not in ["all", "utm"]:
            findings.append(
                _f(
                    "MEDIUM",
                    "logging",
                    f"[MEDIUM] Permit rule '{name}' missing logging",
                    "Set 'set logtraffic all' or 'set logtraffic utm' on all accept policies "
                    "to maintain a complete audit trail for incident response and compliance.",
                    id="CASHEL-FORTINET-LOGGING-001",
                    title="Fortinet accept policy missing traffic logging",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="high",
                    impact="Accepted sessions may not be available in FortiGate traffic logs for investigations or audit review.",
                    verification="Confirm the policy has logtraffic set to all or utm and verify new matching traffic appears in logs.",
                    rollback="Set logtraffic back to the previous value if logging volume causes operational issues.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set logtraffic all",
                        "  next",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


def check_deny_all_forti(policies):
    has_deny_all = any(
        rule.enabled
        and rule.action == "deny"
        and rule.any_to_any
        and (rule.service.all or not p.get("service"))
        for p, rule in ((p, normalize_policy(p)) for p in policies)
    )
    if has_deny_all:
        return []
    return [
        _f(
            "HIGH",
            "hygiene",
            "[HIGH] No explicit deny-all rule found",
            "Add a deny-all policy at the bottom of the policy list. FortiGate's implicit deny "
            "produces no log entries — an explicit deny rule ensures unmatched traffic is logged.",
            id="CASHEL-FORTINET-HYGIENE-001",
            title="Fortinet explicit deny-all policy missing",
            evidence="No policy with action=deny, srcaddr=all, and dstaddr=all was found.",
            affected_object="policy list",
            confidence="medium",
            impact="Traffic denied only by the implicit policy may not have explicit policy logging context.",
            verification="Confirm a final deny-all policy exists at the bottom of the policy list and logs denied traffic.",
            rollback="Remove the explicit deny-all policy if it creates unexpected logging or operational impact.",
            suggested_commands=[
                "config firewall policy",
                "  edit <NEW_POLICY_ID>",
                "    set name explicit-deny-all",
                "    set srcaddr all",
                "    set dstaddr all",
                "    set service ALL",
                "    set action deny",
                "    set logtraffic all",
                "  next",
                "end",
            ],
        )
    ]


def check_redundant_rules_forti(policies):
    findings = []
    seen = set()
    for p in policies:
        if p.get("status") == "disable":
            continue
        name = _policy_name(p)
        sig = (
            p.get("vdom", ""),
            tuple(sorted(p.get("srcintf", []))),
            tuple(sorted(p.get("dstintf", []))),
            tuple(sorted(_expanded_srcaddr(p))),
            tuple(sorted(_expanded_dstaddr(p))),
            tuple(sorted(_expanded_service(p))),
            p.get("action", ""),
            p.get("schedule", ""),
            p.get("nat", ""),
            p.get("srcaddr-negate", ""),
            p.get("dstaddr-negate", ""),
            p.get("service-negate", ""),
            tuple(sorted(p.get("srcaddr6", []))),
            tuple(sorted(p.get("dstaddr6", []))),
        )
        if sig in seen:
            findings.append(
                _f(
                    "MEDIUM",
                    "redundancy",
                    f"[MEDIUM] Redundant rule detected: '{name}'",
                    "Review and remove duplicate policies. Redundant rules create ambiguity, "
                    "complicate audits, and may indicate a configuration drift or error.",
                    id="CASHEL-FORTINET-REDUNDANCY-002",
                    title="Fortinet policy duplicates an earlier policy",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="medium",
                    impact="Duplicate policies add review noise and can hide configuration drift.",
                    verification="Confirm the earlier policy preserves the intended access before removing the duplicate, then re-run the audit.",
                    rollback="Restore the duplicate policy from backup if removal affects an approved workflow.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  delete {_policy_id(p) or '<POLICY_ID>'}",
                        "end",
                    ],
                    metadata={**_policy_metadata(p), "duplicate_signature": sig},
                )
            )
        else:
            seen.add(sig)
    return findings


# ── Enhanced checks ───────────────────────────────────────────────────────────


def check_disabled_policies_forti(policies):
    findings = []
    for p in policies:
        if p.get("status") == "disable":
            name = _policy_name(p)
            findings.append(
                _f(
                    "MEDIUM",
                    "hygiene",
                    f"[MEDIUM] Policy '{name}' is disabled — review and remove if no longer needed",
                    "Remove disabled policies that are no longer required. Stale policies obscure "
                    "the effective policy set and make audits and reviews harder.",
                    id="CASHEL-FORTINET-HYGIENE-002",
                    title="Fortinet policy is disabled",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="high",
                    impact="Disabled policies can obscure review of the effective policy set.",
                    verification="Confirm the disabled policy is no longer needed and re-run the audit after removal.",
                    rollback="Restore the disabled policy from backup if it is required for a pending change window.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  delete {_policy_id(p) or '<POLICY_ID>'}",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


def _matches_nothing(p):
    """True for a policy that negates "all" and so never matches."""
    rule = normalize_policy(p)
    empty = AddressScope()
    return (p.get("srcaddr-negate") == "enable" and rule.source == empty) or (
        p.get("dstaddr-negate") == "enable" and rule.destination == empty
    )


def check_any_service_forti(policies):
    findings = []
    for p in policies:
        if p.get("status") == "disable":
            continue
        name = _policy_name(p)
        action = p.get("action", "")
        service = normalize_policy(p).service
        label = (
            "ALL"
            if service.all
            else "/".join(x.upper() for x in ("tcp", "udp") if service.is_full(x))
        )
        if action == "accept" and label and not _matches_nothing(p):
            src = ",".join(p.get("srcaddr", []))
            dst = ",".join(p.get("dstaddr", []))
            findings.append(
                _f(
                    "HIGH",
                    "protocol",
                    f"[HIGH] Policy '{name}' allows ALL{'' if label == 'ALL' else ' ' + label} services: {src} \u2192 {dst}",
                    "Replace the ALL service with an enumerated list of required services only. "
                    "Allowing all services expands the attack surface to every protocol and port number.",
                    id="CASHEL-FORTINET-PROTOCOL-001",
                    title="Fortinet policy allows all services",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="high",
                    impact="Allowing ALL services expands the policy to every protocol and port.",
                    verification="Confirm the policy lists only required service objects, then re-run the audit.",
                    rollback="Restore the prior service list from backup if required traffic is interrupted.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set service <REQUIRED_SERVICE_OBJECTS>",
                        "  next",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


def check_insecure_services_forti(policies):
    findings = []
    for p in policies:
        if p.get("status") == "disable":
            continue
        name = _policy_name(p)
        action = p.get("action", "")
        service = normalize_policy(p).service
        bad = {
            label
            for label, proto, port in _INSECURE_PORTS
            # A rule opening the whole protocol is reported by the ALL check.
            if service.allows(proto, port) and not service.is_full(proto)
        }
        if action == "accept" and bad:
            findings.append(
                _f(
                    "MEDIUM",
                    "protocol",
                    f"[MEDIUM] Policy '{name}' allows insecure service(s): {', '.join(sorted(bad))}",
                    "Replace cleartext protocols with encrypted alternatives: "
                    "SSH instead of Telnet, HTTPS instead of HTTP, SFTP/SCP instead of FTP.",
                    id="CASHEL-FORTINET-PROTOCOL-002",
                    title="Fortinet policy allows insecure services",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="high",
                    impact="Cleartext or legacy services can expose credentials and sensitive traffic.",
                    verification="Confirm insecure services are removed or replaced with encrypted alternatives, then re-run the audit.",
                    rollback="Restore the previous service list from backup if an approved legacy dependency is disrupted.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set service <SECURE_SERVICE_OBJECTS>",
                        "  next",
                        "end",
                    ],
                    metadata={
                        **_policy_metadata(p),
                        "insecure_services": sorted(bad),
                    },
                )
            )
    return findings


def check_missing_names_forti(policies):
    findings = []
    for p in policies:
        if not p.get("name"):
            findings.append(
                _f(
                    "MEDIUM",
                    "hygiene",
                    f"[MEDIUM] Policy ID {p.get('id')} has no name set",
                    "Add a descriptive name to every policy that documents its purpose, owner, "
                    "and associated change ticket. Unnamed policies are difficult to audit and manage.",
                    id="CASHEL-FORTINET-HYGIENE-003",
                    title="Fortinet policy is missing a name",
                    evidence=_policy_evidence(p),
                    affected_object=_policy_name(p),
                    rule_id=_policy_id(p),
                    rule_name=_policy_name(p),
                    confidence="high",
                    impact="Unnamed policies are harder to review, approve, and map to business intent.",
                    verification="Confirm the policy has a descriptive name and re-run the audit.",
                    rollback="Unset the policy name if a naming change must be reverted.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set name <DESCRIPTIVE_POLICY_NAME>",
                        "  next",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


def check_missing_utm_forti(policies):
    """Flag internet-facing accept policies with no UTM security profile."""
    findings = []
    for p in policies:
        if p.get("status") == "disable" or p.get("action") != "accept":
            continue
        dstintf = {i.lower() for i in p.get("dstintf", [])}
        srcintf = {i.lower() for i in p.get("srcintf", [])}
        is_internet_facing = bool(_WAN_INTFS & dstintf) or bool(_WAN_INTFS & srcintf)
        if not is_internet_facing:
            continue
        if p.get("utm-status") != "enable":
            name = _policy_name(p)
            findings.append(
                _f(
                    "MEDIUM",
                    "hygiene",
                    f"[MEDIUM] Internet-facing policy '{name}' has no UTM/security profile enabled",
                    "Enable UTM features (antivirus, IPS, application control, web filtering) "
                    "on all policies handling internet-facing traffic.",
                    id="CASHEL-FORTINET-HYGIENE-004",
                    title="Fortinet internet-facing policy missing UTM profile",
                    evidence=_policy_evidence(p),
                    affected_object=name,
                    rule_id=_policy_id(p),
                    rule_name=name,
                    confidence="medium",
                    impact="Internet-facing traffic may bypass antivirus, IPS, application control, or web filtering inspection.",
                    verification="Confirm UTM is enabled with approved security profiles and re-run the audit.",
                    rollback="Disable UTM or restore the prior security profile settings if inspection causes approved traffic impact.",
                    suggested_commands=[
                        "config firewall policy",
                        f"  edit {_policy_id(p) or '<POLICY_ID>'}",
                        "    set utm-status enable",
                        "    set av-profile <AV_PROFILE>",
                        "    set ips-sensor <IPS_SENSOR>",
                        "    set application-list <APP_CONTROL_PROFILE>",
                        "    set webfilter-profile <WEBFILTER_PROFILE>",
                        "  next",
                        "end",
                    ],
                    metadata=_policy_metadata(p),
                )
            )
    return findings


_WAN_NAME_RE = re.compile(r"^(?:wan\d*|internet|outside|untrust)$", re.IGNORECASE)


def _is_wan(interface):
    role = interface.get("role", "").lower()
    return role == "wan" or _WAN_NAME_RE.match(interface["name"]) is not None


def _admins_restricted(admins):
    """True when every administrator is limited to specific source addresses."""
    if not admins:
        return False
    for admin in admins:
        hosts = [
            AddressScope.network(value)
            for key, value in admin.items()
            if re.fullmatch(r"(?:ip6-)?trusthost\d+", key)
        ]
        if not hosts or any(h is None or h.is_broad for h in hosts):
            return False
    return True


def check_management_access_forti(interfaces, admins=None):
    """Flag cleartext management anywhere, and any management on a WAN interface."""
    findings = []
    restricted = _admins_restricted(admins or [])
    for interface in interfaces:
        if interface.get("status") == "down":
            continue
        name = interface["name"]
        access = {v.lower() for v in interface.get("allowaccess", [])}
        wan = _is_wan(interface)
        cleartext = sorted(access & {"telnet", "http"})
        encrypted = sorted(access & {"ssh", "https"}) if wan and not restricted else []
        evidence = (
            f"interface={name}; role={interface.get('role') or 'unset'}; "
            f"allowaccess={' '.join(interface.get('allowaccess', []))}"
        )
        kept = " ".join(
            v
            for v in interface.get("allowaccess", [])
            if v.lower() not in {*cleartext, *encrypted}
        )
        common = {
            "evidence": evidence,
            "affected_object": name,
            "rule_name": name,
            "confidence": "high",
            "suggested_commands": [
                "config system interface",
                f'  edit "{name}"',
                f"    set allowaccess {kept}" if kept else "    unset allowaccess",
                "  next",
                "end",
            ],
            "rollback": "Restore the previous allowaccess line if approved management access is interrupted.",
            "metadata": {
                "interface": name,
                "role": interface.get("role", ""),
                "allowaccess": interface.get("allowaccess", []),
                "wan": wan,
                "admins_restricted_by_trusthost": restricted,
            },
        }
        if cleartext:
            severity = (
                "CRITICAL" if wan else "HIGH" if "telnet" in cleartext else "MEDIUM"
            )
            labels = ", ".join(v.upper() for v in cleartext)
            findings.append(
                _f(
                    severity,
                    "protocol",
                    f"[{severity}] Interface '{name}' allows cleartext management: {labels}",
                    "Remove telnet and http from allowaccess. Use SSH and HTTPS from admin networks only.",
                    id="CASHEL-FORTINET-PROTOCOL-003",
                    title="Fortinet interface allows cleartext management",
                    impact="Administrator credentials can be read by anyone on the path to this interface.",
                    verification="Confirm telnet and http are gone from allowaccess, then re-run the audit.",
                    **common,
                )
            )
        if encrypted:
            labels = ", ".join(v.upper() for v in encrypted)
            findings.append(
                _f(
                    "HIGH",
                    "exposure",
                    f"[HIGH] WAN interface '{name}' allows management from any address: {labels}",
                    "Remove management access from the WAN interface. If remote administration is required, "
                    "use a VPN or set trusted hosts on every administrator account.",
                    id="CASHEL-FORTINET-EXPOSURE-002",
                    title="Fortinet management exposed on a WAN interface",
                    impact="FortiGate management services on the internet are a common target for exploits and password guessing.",
                    verification="Confirm management is unreachable from outside, then re-run the audit.",
                    **common,
                )
            )
    return findings


def check_undefined_names_forti(policies):
    """One low finding when accept policies use names the config never defines."""
    affected = []
    for p in policies:
        rule = normalize_policy(p)
        names = [n for n in rule.unresolved if not n.startswith("@")]
        if rule.enabled and rule.action == "allow" and names:
            affected.append((p, names))
    if not affected:
        return []
    names = list(dict.fromkeys(n for _, found in affected for n in found))
    shown = ", ".join(names[:5]) + (" and others" if len(names) > 5 else "")
    return [
        _f(
            "LOW",
            "coverage",
            f"[LOW] {len(affected)} accept policy(ies) use names this config does not define: {shown}",
            "Audit a full configuration backup so every object can be checked. "
            "Until then, treat these policies as not fully reviewed.",
            id="CASHEL-FORTINET-COVERAGE-001",
            title="Policies refer to undefined objects",
            evidence=_policy_evidence(affected[0][0]),
            affected_object="object definitions",
            rule_name="undefined objects",
            confidence="high",
            impact="A policy that uses an undefined object may be broader than the audit can show.",
            verification="Re-run the audit on a full configuration backup.",
            rollback="Nothing to roll back. This finding does not call for a device change.",
            metadata={
                **_policy_metadata(affected[0][0]),
                "undefined_names": names[:50],
            },
        )
    ]


# ── Audit entrypoint ─────────────────────────────────────────────────────────


def audit_fortinet(filepath):
    config, error = parse_fortinet_config(filepath)
    if error:
        return [
            _f(
                "HIGH",
                "hygiene",
                f"[ERROR] {error}",
                "",
                id="CASHEL-FORTINET-HYGIENE-000",
                title="Fortinet configuration could not be read",
                evidence=error,
                affected_object=filepath,
                confidence="high",
                verification="Confirm the file exists, is readable, and contains FortiGate configuration text.",
            )
        ], []

    policies = config["policies"]
    findings = incomplete_findings(config["problems"], "fortinet")
    findings += check_any_any_forti(policies)
    findings += check_missing_logging_forti(policies)
    findings += check_deny_all_forti(policies)
    findings += check_redundant_rules_forti(policies)
    findings += check_disabled_policies_forti(policies)
    findings += check_any_service_forti(policies)
    findings += check_insecure_services_forti(policies)
    findings += check_missing_names_forti(policies)
    findings += check_missing_utm_forti(policies)
    findings += check_management_access_forti(config["interfaces"], config["admins"])
    findings += check_undefined_names_forti(policies)
    return findings, policies
