"""Rules must be judged by what they match, not by how they are spelled."""

import ipaddress
import json
import os
import random
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cashel.audit_engine import (  # noqa: E402
    _build_summary,
    run_compliance_checks,
    run_vendor_audit,
)
from cashel.gate import evaluate_gate  # noqa: E402
from cashel.main import app  # noqa: E402
from cashel.models.rules import (  # noqa: E402
    AddressScope,
    ScopeIndex,
    ServiceScope,
    parse_port_list,
    port_operator_ranges,
)

DENY = "access-list OUT extended deny ip any any log\n"
ZERO = "0.0.0.0 0.0.0.0"


@pytest.fixture
def audit(tmp_path):
    def _audit(vendor, text, compliance=None):
        path = tmp_path / "config.txt"
        path.write_text(text)
        findings, parse, extra = run_vendor_audit(vendor, str(path))
        if compliance:
            return run_compliance_checks(vendor, compliance, parse, extra, str(path))
        return findings

    return _audit


def ids(findings):
    return [f["id"] for f in findings]


# ── Model ─────────────────────────────────────────────────────────────────────


def test_address_scope_spellings_of_any():
    for text in ("0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"):
        assert AddressScope.network(text).is_any
    halves = [AddressScope.network("0.0.0.0/1"), AddressScope.network("128.0.0.0/1")]
    assert AddressScope.union(halves).is_any
    assert AddressScope.network("2000::/3").is_broad
    assert not AddressScope.network("10.0.0.0/8").is_broad
    assert AddressScope.network("not-an-address") is None


def test_address_scope_negate_and_subtract():
    ten = AddressScope.network("10.0.0.0/8")
    assert ten.negate().is_broad and not ten.negate().is_any
    assert AddressScope.any().negate() == AddressScope()
    assert ten.negate().negate() == ten
    assert not AddressScope.any4().subtract(ten).covers(ten)


def test_address_scope_covers_is_never_assumed_for_unknown_names():
    unknown = AddressScope.unknown("HR")
    assert AddressScope.any().covers(unknown)
    assert unknown.covers(unknown)
    assert not AddressScope.network("10.0.0.0/8").covers(unknown)


def test_service_scope_ranges():
    assert ServiceScope.of("tcp", port_operator_ranges("range", ["20", "25"])).allows(
        "tcp", 23
    )
    not_ssh = ServiceScope.of("tcp", port_operator_ranges("neq", ["ssh"]))
    assert not_ssh.allows("tcp", 23) and not not_ssh.allows("tcp", 22)
    assert ServiceScope.of("6").is_full("tcp")
    assert ServiceScope.of("ip").all
    assert not ServiceScope.of("tcp").allows("udp", 53)
    assert parse_port_list("80, 443,8000-8010") == ((80, 80), (443, 443), (8000, 8010))
    assert parse_port_list("90-80") is None


# ── ASA: the false-clean table from the improvement plan ──────────────────────


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (f"access-list OUT extended permit ip {ZERO} {ZERO} log\n", "EXPOSURE-001"),
        (
            "object network ALL\n subnet 0.0.0.0 0.0.0.0\n"
            "access-list OUT extended permit ip object ALL object ALL log\n",
            "EXPOSURE-001",
        ),
        ("access-list OUT extended permit tcp any any log\n", "EXPOSURE-003"),
        ("access-list OUT extended permit tcp any any eq 22 log\n", "EXPOSURE-004"),
        ("access-list OUT extended permit tcp any any eq 3389 log\n", "EXPOSURE-004"),
        (
            "object service ALLIP\n service ip\n"
            "access-list OUT extended permit object ALLIP any any log\n",
            "EXPOSURE-001",
        ),
        (
            "access-list OUT extended permit tcp any host 10.0.0.1 range 20 25 log\n",
            "PROTOCOL-002",
        ),
        (
            "access-list OUT extended permit tcp any host 10.0.0.1 eq telnet log\n",
            "PROTOCOL-002",
        ),
        ("ssh 0.0.0.0 0.0.0.0 outside\n", "EXPOSURE-005"),
        ("http server enable\nhttp 0.0.0.0 0.0.0.0 outside\n", "EXPOSURE-006"),
        ("snmp-server community public\n", "PROTOCOL-003"),
        (
            "access-list IN extended permit tcp host 1.1.1.1 host 2.2.2.2 eq 443 log\n",
            "HYGIENE-001",
        ),
    ],
)
@pytest.mark.parametrize("vendor", ["asa", "ftd"])
def test_cisco_false_clean_table(audit, vendor, config, expected):
    findings = audit(vendor, config + DENY)
    if vendor == "ftd" and expected == "PROTOCOL-003":
        # FTD already reports every community string under its own check.
        assert any("community string" in f["message"] for f in findings)
        return
    assert f"CASHEL-{vendor.upper()}-{expected}" in ids(findings)


@pytest.mark.parametrize(
    "rule",
    [
        # Both halves of IPv4 in one group
        "object-group network HALVES\n network-object 0.0.0.0 128.0.0.0\n"
        " network-object 128.0.0.0 128.0.0.0\n"
        "access-list OUT extended permit ip object-group HALVES any log\n",
        # The object header repeats for its nat statement in a running config
        "object network ALL\n subnet 0.0.0.0 0.0.0.0\n"
        "object network ALL\n nat (inside,outside) dynamic interface\n"
        "access-list OUT extended permit ip object ALL any log\n",
        # IPv6 prefixes are one token, not an address and a mask
        "access-list OUT extended permit ip ::/0 ::/0 log\n",
        "object-group protocol ANYIP\n protocol-object ip\n"
        "access-list OUT extended permit object-group ANYIP any any log\n",
    ],
)
def test_asa_other_spellings_of_any_any(audit, rule):
    assert "CASHEL-ASA-EXPOSURE-001" in ids(audit("asa", rule + DENY))


def test_asa_source_port_is_not_read_as_the_destination(audit):
    findings = audit(
        "asa",
        "access-list OUT extended permit tcp any eq 23 host 10.0.0.1 eq 443 log\n"
        + DENY,
    )
    assert findings == []


def test_asa_inactive_rules_are_not_live_exposure(audit):
    assert audit("asa", "access-list OUT permit ip any any inactive\n" + DENY) == []


def test_asa_telnet_timeout_grants_no_access(audit):
    config = "telnet timeout 5\n" + DENY
    assert audit("asa", config) == []
    assert not any("Telnet" in m for m in audit("asa", config, compliance="cis"))
    assert "CASHEL-ASA-PROTOCOL-001" in ids(
        audit("asa", "telnet 10.0.0.0 255.0.0.0 inside\n" + DENY)
    )


def test_asa_log_keyword_must_be_an_option_not_part_of_a_name(audit):
    config = (
        "object network CATALOG\n host 10.0.0.1\n"
        "access-list OUT extended permit tcp host 10.0.0.2 object CATALOG eq 443{}\n"
    )
    assert "CASHEL-ASA-LOGGING-001" in ids(audit("asa", config.format("") + DENY))
    assert "CASHEL-ASA-LOGGING-001" in ids(
        audit("asa", config.format(" log disable") + DENY)
    )
    assert audit("asa", config.format(" log") + DENY) == []


def test_asa_only_applied_acls_need_a_deny_all(audit):
    findings = audit(
        "asa",
        "access-list VPN extended permit ip 10.1.0.0 255.255.0.0 10.2.0.0 255.255.0.0 log\n"
        + DENY
        + "access-group OUT in interface outside\n",
    )
    assert findings == []


def test_asa_different_ranges_are_not_duplicates(audit):
    line = "access-list OUT extended permit tcp host 1.1.1.1 host 2.2.2.2 range 8000 {} log\n"
    findings = audit("asa", line.format(8010) + line.format(8020) + DENY)
    assert findings == []


def test_asa_custom_snmp_community_is_redacted(audit):
    findings = audit("asa", "snmp-server community s3cretRO\n" + DENY)
    assert ids(findings) == ["CASHEL-ASA-PROTOCOL-004"]
    assert "s3cretRO" not in json.dumps(findings)


def test_ftd_reads_advanced_access_rules(audit):
    findings = audit(
        "ftd",
        "access-list CSM_FW_ACL_ advanced permit tcp ifc outside any ifc inside any eq telnet"
        " rule-id 1 event-log flow-end\n",
    )
    assert "CASHEL-FTD-PROTOCOL-002" in ids(findings)
    assert "CASHEL-FTD-LOGGING-001" not in ids(findings)


@pytest.mark.parametrize("framework", ["cis", "pci", "nist", "hipaa", "soc2", "stig"])
def test_cisco_compliance_uses_the_same_rule_model(audit, framework):
    spelled = audit("asa", "access-list OUT permit ip any any log\n" + DENY, framework)
    masked = audit(
        "asa", f"access-list OUT permit ip {ZERO} {ZERO} log\n" + DENY, framework
    )
    assert spelled == masked


# ── Fortinet ──────────────────────────────────────────────────────────────────


def forti(policy="", *, objects="", interface=""):
    return f"""{objects}{interface}config firewall policy
    edit 1
        set name "p1"
        set srcintf "lan"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        {policy}
    next
    edit 99
        set name "deny"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end
"""


def test_forti_management_on_wan(audit):
    interface = (
        'config system interface\n    edit "wan1"\n'
        "        config ipv6\n            set ip6-allowaccess ping\n        end\n"
        "        set allowaccess ping https telnet http\n    next\nend\n"
    )
    findings = audit("fortinet", forti(interface=interface))
    assert "CASHEL-FORTINET-PROTOCOL-003" in ids(findings)
    assert "CASHEL-FORTINET-EXPOSURE-002" in ids(findings)

    trusted = (
        'config system admin\n    edit "admin"\n'
        "        set trusthost1 10.0.0.0 255.0.0.0\n    next\nend\n"
    )
    findings = audit("fortinet", forti(interface=interface + trusted))
    assert "CASHEL-FORTINET-EXPOSURE-002" not in ids(findings)
    assert "CASHEL-FORTINET-PROTOCOL-003" in ids(findings)


def test_forti_negated_all_is_not_any(audit):
    findings = audit("fortinet", forti("set srcaddr-negate enable"))
    assert "CASHEL-FORTINET-EXPOSURE-001" not in ids(findings)


def test_forti_negating_a_small_network_is_still_open(audit):
    objects = (
        'config firewall address\n    edit "LAN"\n'
        "        set subnet 10.0.0.0 255.0.0.0\n    next\nend\n"
    )
    policy = 'set srcaddr "LAN"\n        set srcaddr-negate enable'
    findings = audit("fortinet", forti(policy, objects=objects))
    assert "CASHEL-FORTINET-EXPOSURE-001" in ids(findings)


@pytest.mark.parametrize(
    "body",
    [
        "set subnet 0.0.0.0 0.0.0.0",
        "set type iprange\n        set start-ip 0.0.0.0\n        set end-ip 255.255.255.255",
        'set comment "FortiOS omits the default subnet, 0.0.0.0/0"',
    ],
)
def test_forti_address_objects_that_mean_everything(audit, body):
    objects = (
        f'config firewall address\n    edit "WIDE"\n        {body}\n    next\nend\n'
    )
    policy = 'set srcaddr "WIDE"\n        set dstaddr "WIDE"'
    findings = audit("fortinet", forti(policy, objects=objects))
    assert "CASHEL-FORTINET-EXPOSURE-001" in ids(findings)


def test_forti_service_ranges_and_whole_protocols(audit):
    objects = (
        'config firewall service custom\n    edit "RANGE"\n'
        "        set tcp-portrange 20-25:1024-65535\n    next\nend\n"
    )
    findings = audit("fortinet", forti('set service "RANGE"', objects=objects))
    insecure = next(f for f in findings if f["id"] == "CASHEL-FORTINET-PROTOCOL-002")
    assert insecure["metadata"]["insecure_services"] == ["FTP", "TELNET"]
    findings = audit("fortinet", forti('set service "ALL_TCP"'))
    assert "CASHEL-FORTINET-PROTOCOL-001" in ids(findings)


def test_forti_default_action_counts_as_deny(audit):
    # Policy 99 has no "set action" line, which is how FortiOS prints a deny.
    assert "CASHEL-FORTINET-HYGIENE-001" not in ids(audit("fortinet", forti()))


def test_forti_policies_on_other_interfaces_are_not_shadowed(audit):
    config = (
        forti()
        .replace('"deny"', '"other"')
        .replace('set srcintf "any"', 'set srcintf "guest"')
    )
    assert "CASHEL-FORTINET-REDUNDANCY-001" not in ids(audit("fortinet", config))


def test_forti_compliance_ignores_disabled_policies(audit):
    def any_any(policy):
        found = audit("fortinet", forti(policy), "cis")
        return any("Control 1" in m for m in found)

    assert any_any("")
    assert not any_any("set status disable")
    assert not any_any("set srcaddr-negate enable")


# ── Palo Alto ─────────────────────────────────────────────────────────────────


def palo(extra="", *, source="any", objects="", service="any"):
    return f"""<config version="11.1.0"><devices><entry name="l"><vsys><entry name="v">
{objects}<rulebase><security><rules>
<entry name="r1">{extra}<from><member>u</member></from><to><member>t</member></to>
<source><member>{source}</member></source><destination><member>any</member></destination>
<application><member>web-browsing</member></application>
<service><member>{service}</member></service><action>allow</action><log-end>yes</log-end>
<description>d</description><profile-setting><group><member>g</member></group></profile-setting>
</entry>
<entry name="last"><from><member>any</member></from><to><member>any</member></to>
<source><member>any</member></source><destination><member>any</member></destination>
<application><member>any</member></application><service><member>any</member></service>
<action>drop</action><log-end>yes</log-end></entry>
</rules></security></rulebase></entry></vsys></entry></devices></config>"""


WIDE = (
    '<address><entry name="WIDE"><ip-netmask>0.0.0.0/0</ip-netmask></entry></address>'
)


def test_palo_disabled_rule_is_not_live_exposure(audit):
    assert audit("paloalto", palo("<disabled>yes</disabled>")) == []
    for framework in ("cis", "pci", "nist", "hipaa", "soc2", "stig"):
        found = audit("paloalto", palo("<disabled>yes</disabled>"), framework)
        assert not any("r1" in m for m in found), framework


def test_palo_object_covering_everything_is_any(audit):
    findings = audit("paloalto", palo(source="WIDE", objects=WIDE))
    assert "CASHEL-PA-EXPOSURE-001" in ids(findings)


def test_palo_negated_source(audit):
    negated = "<negate-source>yes</negate-source>"
    assert "CASHEL-PA-EXPOSURE-001" not in ids(audit("paloalto", palo(negated)))
    assert "CASHEL-PA-EXPOSURE-001" in ids(
        audit("paloalto", palo(negated, source="10.0.0.0/8"))
    )


def test_palo_service_object_covering_every_port(audit):
    objects = (
        '<service><entry name="EVERY"><protocol><tcp><port>0-65535</port></tcp>'
        "</protocol></entry></service>"
    )
    findings = audit("paloalto", palo(service="EVERY", objects=objects))
    assert "CASHEL-PA-EXPOSURE-003" in ids(findings)


def test_palo_hipaa_reads_the_real_rule(audit):
    found = audit("paloalto", palo(), "hipaa")
    assert any("any-to-any" in m for m in found)
    assert not any("deny-all" in m or "missing" in m for m in found)


# ── Incomplete audits ─────────────────────────────────────────────────────────


INCOMPLETE = {
    "asa-refused": ("asa", "ERROR: % Invalid input detected at '^' marker.\n"),
    "asa-cut-line": ("asa", "access-list OUT extended permit ip any\n" + DENY),
    "asa-cut-file": ("asa", ": Saved\n:\nASA Version 9.18(4)\nhostname fw\n" + DENY),
    "asa-pager": ("asa", "hostname fw\n<--- More --->\n" + DENY),
    "ftd-refused": ("ftd", "Permission denied\n"),
    "forti-refused": ("fortinet", "Command fail. Return code -61\n"),
    "forti-cut-file": ("fortinet", forti()[:-40]),
    "palo-brace-format": ("paloalto", "config {\n  devices {\n  }\n}\n"),
    "palo-no-rules": ("paloalto", "<config><mgt-config/></config>"),
    "palo-api-error": ("paloalto", '<response status="error"><msg/></response>'),
    "junos-refused": ("juniper", "error: permission denied\n"),
    "junos-cut-file": ("juniper", "system {\n  host-name srx;\n}\nsecurity {\n"),
    "pfsense-no-filter": ("pfsense", "<pfsense><system/></pfsense>"),
    "aws-empty": ("aws", "[]"),
    "aws-bad-json": ("aws", '{"SecurityGroups": ['),
    "azure-empty": ("azure", '{"value": []}'),
    "gcp-bad-json": ("gcp", "[{"),
    "iptables-refused": ("iptables", "Permission denied\n"),
    "iptables-cut-file": ("iptables", "*filter\n:INPUT DROP [0:0]\n-A INPUT -j LOG\n"),
    "nftables-cut-file": ("nftables", "table inet filter {\n chain input {\n"),
}


@pytest.mark.parametrize("name", INCOMPLETE)
def test_failed_or_partial_read_has_no_score(audit, name):
    findings = audit(*INCOMPLETE[name])
    summary = _build_summary(findings)
    assert summary["status"] == "incomplete"
    assert summary["score"] is None
    assert summary["incomplete_reasons"]

    result = evaluate_gate(findings, fail_on="critical")
    assert not result["passed"]
    assert "audit_incomplete" in [v["rule"] for v in result["violations"]]


def test_complete_asa_capture_keeps_its_score(audit):
    config = f": Saved\n:\nASA Version 9.18(4)\nhostname fw\n{DENY}: end\n"
    summary = _build_summary(audit("asa", config))
    assert (summary["status"], summary["score"]) == ("complete", 100)


def test_undefined_names_are_reported_without_hiding_the_score(audit):
    findings = audit(
        "asa",
        "access-list OUT extended permit ip object GONE host 10.0.0.1 log\n" + DENY,
    )
    assert ids(findings) == ["CASHEL-ASA-COVERAGE-001"]
    assert findings[0]["metadata"]["undefined_names"] == ["GONE"]
    assert _build_summary(findings)["score"] == 100


def test_gate_refuses_an_incomplete_baseline(tmp_path):
    good, bad = tmp_path / "good.txt", tmp_path / "bad.txt"
    good.write_text(DENY)
    bad.write_text("Permission denied\n")
    with pytest.raises(SystemExit) as exc:
        app(["gate", "-f", str(good), "-b", str(bad), "-v", "asa"])
    assert exc.value.code == 2


# ── Large policies ───────────────────────────────────────────────────────────


def _random_scope(rng):
    """Small numbers, so that scopes often overlap or cover each other."""

    def pick():
        kind = rng.randrange(8)
        if kind == 0:
            return rng.choice([AddressScope.any(), AddressScope.any4()])
        if kind == 1:
            return AddressScope.unknown(rng.choice("abc"))
        base = rng.choice(["10.0.0.0", "2001:db8::"])
        lo = int(ipaddress.ip_address(base)) + rng.randrange(40)
        ends = [str(ipaddress.ip_address(n)) for n in (lo, lo + rng.randrange(20))]
        return AddressScope.range(*ends)

    scope = AddressScope.union(pick() for _ in range(rng.randrange(4)))
    return scope.negate() if rng.random() < 0.1 else scope


def test_scope_index_misses_no_covering_scope():
    rng = random.Random(1)
    index, scopes = ScopeIndex(), []
    covered = 0
    for position in range(600):
        scope = _random_scope(rng)
        expected = {i for i, other in enumerate(scopes) if other.covers(scope)}
        found = index.candidates(scope)
        if found is not None:
            assert expected <= {i for positions in found for i in positions}
            covered += bool(expected)
        index.add(position, scope)
        scopes.append(scope)
    assert covered > 100


def test_a_policy_with_thousands_of_rules_is_audited_quickly(tmp_path):
    """Comparing every pair took a minute for this many policies."""
    policies = "".join(
        f"    edit {n}\n        set srcintf lan\n        set dstintf wan1\n"
        f"        set srcaddr h{n}\n        set dstaddr d{n % 97}\n"
        "        set action accept\n        set service HTTPS\n    next\n"
        for n in range(1, 9001)
    )
    last = policies.split("    next\n")[4999].replace("edit 5000", "edit 9001")
    path = tmp_path / "fgt.conf"
    path.write_text(f"config firewall policy\n{policies}{last}    next\nend\n")
    started = time.monotonic()
    findings, _, _ = run_vendor_audit("fortinet", str(path))
    assert time.monotonic() - started < 25
    shadowed = [f for f in findings if f["id"] == "CASHEL-FORTINET-REDUNDANCY-001"]
    assert [f["rule_id"] for f in shadowed] == ["9001"]
    assert shadowed[0]["metadata"]["shadowing_policy_id"] == "5000"


# ── Summary, wrong files and secrets ──────────────────────────────────────────


@pytest.mark.parametrize("word", ["PCI", "CIS", "NIST", "HIPAA", "SOC2", "STIG"])
def test_a_framework_word_in_a_rule_name_does_not_hide_the_finding(audit, word):
    from cashel.audit_engine import _build_summary

    config = (
        "access-list {0} extended permit ip any any\n"
        "access-list {0} extended deny ip any any log\n"
        "access-group {0} in interface outside\n"
    )
    plain = _build_summary(audit("asa", config.format("OUTSIDE")))
    named = _build_summary(audit("asa", config.format(f"{word}-OUTSIDE")))
    assert plain["critical"] and plain["score"] < 100
    assert named == plain


WRONG_FILES = [
    ("nftables", "iptables.txt"),
    ("juniper", "fortinet_fortigate.txt"),
    ("aws", "gcp_vpc_firewall.json"),
    ("aws", "azure_nsg.json"),
    ("azure", "gcp_vpc_firewall.json"),
    ("azure", "aws_security_groups.json"),
    ("gcp", "aws_security_groups.json"),
    ("gcp", "azure_nsg.json"),
]


@pytest.mark.parametrize("vendor, name", WRONG_FILES)
def test_another_vendors_file_is_incomplete(audit, vendor, name):
    from pathlib import Path

    from cashel.audit_engine import _build_summary

    examples = Path(__file__).resolve().parents[1] / "examples"
    text = (examples / name).read_text(encoding="utf-8")
    summary = _build_summary(audit(vendor, text))
    assert (summary["status"], summary["score"]) == ("incomplete", None)


GCP_RULE = {
    "name": "web",
    "direction": "INGRESS",
    "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
    "sourceRanges": ["10.0.0.0/8"],
}
AWS_RULE = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
AZURE_RULE = {
    "name": "rdp",
    "access": "Allow",
    "direction": "Inbound",
    "priority": 100,
    "protocol": "Tcp",
    "sourceAddressPrefix": "*",
    "destinationAddressPrefix": "*",
    "destinationPortRange": "3389",
}
AWS_GROUP = {"GroupId": "sg-1", "GroupName": "web", "IpPermissions": []}
AZURE_NSG = {"name": "nsg", "securityRules": []}


@pytest.mark.parametrize(
    "vendor, entries, complete",
    [
        ("gcp", [GCP_RULE], True),
        (
            "gcp",
            [{**GCP_RULE, "allowed": None, "denied": [{"IPProtocol": "all"}]}],
            True,
        ),
        ("gcp", [{**GCP_RULE, "direction": None}], False),
        ("gcp", [{**GCP_RULE, "allowed": []}], False),
        ("gcp", [AWS_GROUP], False),
        ("gcp", [AZURE_NSG], False),
        ("gcp", [GCP_RULE, AWS_GROUP], False),
        ("aws", [AWS_GROUP], True),
        ("aws", [{"GroupId": "sg-1", "GroupName": "web"}], False),
        ("aws", [AWS_GROUP, GCP_RULE], False),
        ("azure", [AZURE_NSG, AWS_GROUP], False),
    ],
)
def test_cloud_entries_that_are_skipped_make_the_audit_incomplete(
    audit, vendor, entries, complete
):
    import json

    from cashel.audit_engine import _build_summary

    summary = _build_summary(audit(vendor, json.dumps(entries)))
    assert (summary["status"] == "complete") is complete
    assert (summary["score"] is not None) is complete


def _cloud_summary(audit, vendor, entry):
    import json

    from cashel.audit_engine import _build_summary

    findings = audit(vendor, json.dumps([entry]))
    return _build_summary(findings), str(findings)


MALFORMED_LISTS = [None, {}, "", "x", 0, True, ["x"], [None], [{}], [[]]]


@pytest.mark.parametrize("value", MALFORMED_LISTS, ids=repr)
@pytest.mark.parametrize(
    "vendor, entry, key",
    [
        ("aws", AWS_GROUP, "IpPermissions"),
        ("aws", AWS_GROUP, "IpPermissionsEgress"),
        ("azure", AZURE_NSG, "securityRules"),
        ("azure", AZURE_NSG, "defaultSecurityRules"),
        ("gcp", GCP_RULE, "allowed"),
        ("gcp", GCP_RULE, "sourceRanges"),
    ],
)
def test_a_malformed_rule_list_is_incomplete(audit, vendor, entry, key, value):
    summary, _ = _cloud_summary(audit, vendor, {**entry, key: value})
    assert (summary["status"], summary["score"]) == ("incomplete", None)


@pytest.mark.parametrize(
    "vendor, change",
    [
        ("aws", {"IpProtocol": None}),
        ("aws", {"IpRanges": []}),
        ("aws", {"IpRanges": {}}),
        ("aws", {"IpRanges": [{"CidrIp": None}]}),
        ("aws", {"IpRanges": [{"CidrIp": "anywhere"}]}),
        ("aws", {"FromPort": "22"}),
        ("azure", {"access": None}),
        ("azure", {"access": "allow"}),
        ("azure", {"direction": "In"}),
        ("azure", {"priority": "first"}),
        ("azure", {"sourceAddressPrefix": None}),
        ("azure", {"sourceAddressPrefix": ["*"]}),
        ("azure", {"destinationPortRange": 3389}),
        ("gcp", {"disabled": "false"}),
        ("gcp", {"sourceRanges": ["anywhere"]}),
        ("gcp", {"allowed": [{"IPProtocol": "tcp", "ports": [22]}]}),
    ],
)
def test_a_malformed_cloud_rule_is_incomplete(audit, vendor, change):
    entry = {
        "aws": lambda: {**AWS_GROUP, "IpPermissions": [{**AWS_RULE, **change}]},
        "azure": lambda: {**AZURE_NSG, "securityRules": [{**AZURE_RULE, **change}]},
        "gcp": lambda: {**GCP_RULE, **change},
    }[vendor]()
    summary, _ = _cloud_summary(audit, vendor, entry)
    assert (summary["status"], summary["score"]) == ("incomplete", None)


def test_the_readable_rules_of_a_malformed_group_are_still_checked(audit):
    group = {**AWS_GROUP, "IpPermissions": [AWS_RULE, "broken"]}
    summary, findings = _cloud_summary(audit, "aws", group)
    assert summary["status"] == "incomplete"
    assert "1 rule in the AWS security groups could not be read" in findings
    assert "ALL traffic allowed inbound" in findings


# ── Azure export layouts and rule order ───────────────────────────────────────


def _nested(rule):
    return {"name": rule["name"], "properties": rule}


@pytest.mark.parametrize(
    "nsg",
    [
        {"name": "nsg", "securityRules": [AZURE_RULE]},
        {"name": "nsg", "properties": {"securityRules": [_nested(AZURE_RULE)]}},
        {
            "name": "nsg",
            "securityRules": [
                {
                    **AZURE_RULE,
                    "sourceAddressPrefix": None,
                    "sourceAddressPrefixes": ["10.0.0.0/8", "0.0.0.0/0"],
                }
            ],
        },
    ],
    ids=["az cli", "arm", "source list"],
)
def test_open_rdp_is_found_in_every_azure_layout(audit, nsg):
    summary, findings = _cloud_summary(audit, "azure", nsg)
    assert "RDP port 3389 open to Any source" in findings
    assert summary["score"] == 87


@pytest.mark.parametrize(
    "later, shadowed",
    [
        ({"destinationPortRange": "3389"}, True),
        ({"destinationPortRange": "443"}, False),
        ({"destinationPortRange": "3000-4000"}, False),
        ({"protocol": "Udp"}, False),
        ({"sourceAddressPrefix": "10.1.0.0/16"}, True),
        ({"sourceAddressPrefix": "192.168.0.0/16"}, False),
        ({"sourceAddressPrefix": "*"}, False),
        ({"destinationAddressPrefix": "10.2.0.0/16"}, True),
        ({"sourcePortRange": "1024"}, True),
    ],
)
def test_azure_shadowing_compares_the_whole_rule(later, shadowed):
    from cashel.rule_quality import check_shadow_rules_azure

    first = {**AZURE_RULE, "sourceAddressPrefix": "10.0.0.0/8"}
    second = {**first, "name": "later", "priority": 200, **later}
    nsg = {"name": "nsg", "securityRules": [second, first]}
    assert bool(check_shadow_rules_azure([nsg])) is shadowed


@pytest.mark.parametrize(
    "first, second, shadowed",
    [
        ({"destination_port": "443"}, {"destination_port": "80"}, False),
        ({"destination_port": "443"}, {"destination_port": "443"}, True),
        ({}, {"destination_port": "80"}, True),
        ({"destination_port": "443"}, {}, False),
        ({"disabled": True}, {"destination_port": "80"}, False),
    ],
)
def test_pfsense_shadowing_compares_ports(first, second, shadowed):
    from cashel.rule_quality import check_shadow_rules_pfsense

    rule = {"interface": "wan", "source": "1", "destination": "1", "protocol": "tcp"}
    rules = [{**rule, "descr": "a", **first}, {**rule, "descr": "b", **second}]
    assert bool(check_shadow_rules_pfsense(rules)) is shadowed


@pytest.mark.parametrize("framework", [None, "cis", "pci", "nist", "stig"])
@pytest.mark.parametrize(
    "vendor, text",
    [
        ("asa", "snmp-server community {0}\n" + DENY),
        ("ftd", "NGFW Version 7.4.1\nsnmp-server community {0}\n" + DENY),
        (
            "juniper",
            "set version 21.4R1\nset snmp community {0} authorization read-only\n",
        ),
    ],
)
def test_snmp_communities_stay_out_of_findings(audit, vendor, text, framework):
    findings = audit(vendor, text.format("s3cretRO"), framework)
    assert "s3cretRO" not in str(findings)
    if framework is None:
        assert "<redacted>" in str(findings)
        # The default strings are no secret, and worth naming.
        assert "public" in str(audit(vendor, text.format("public"), framework))


@pytest.mark.parametrize(
    "vendor, name",
    [
        ("juniper", "juniper_srx.txt"),
        ("iptables", "iptables.txt"),
        ("nftables", "nftables.txt"),
    ],
)
def test_a_config_with_other_text_encoding_is_read(tmp_path, vendor, name):
    from pathlib import Path

    examples = Path(__file__).resolve().parents[1] / "examples"
    plain = (examples / name).read_bytes()
    path = tmp_path / "config.txt"
    path.write_bytes(plain + "\n# caf\u00e9\n".encode("latin-1"))
    findings, parse, extra = run_vendor_audit(vendor, str(path))
    expected = run_vendor_audit(vendor, str(examples / name))[0]
    assert len(findings) == len(expected)
    run_compliance_checks(vendor, "cis", parse, extra, str(path))
