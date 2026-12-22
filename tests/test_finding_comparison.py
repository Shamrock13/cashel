"""Matching findings between two audits of one device."""

from __future__ import annotations

import pytest

from cashel.audit_engine import _findings_to_strings, run_vendor_audit
from cashel.gate import compare_findings, evaluate_gate


def finding(severity="MEDIUM", rule="web", message=None, **metadata):
    return {
        "id": "CASHEL-X-1",
        "severity": severity,
        "message": message or f"[{severity}] Rule '{rule}' is too open",
        "rule_name": rule,
        "metadata": metadata,
    }


def counts(current, baseline):
    return {k: len(v) for k, v in compare_findings(current, baseline).items() if v}


def test_identical_rerun_is_quiet():
    findings = [finding(), finding(), finding("HIGH", "db")]
    assert counts(findings, list(reversed(findings))) == {}


def test_escalation_and_downgrade_are_separate_from_new():
    assert counts([finding("CRITICAL")], [finding()]) == {"escalated": 1}
    assert counts([finding()], [finding("CRITICAL")]) == {"deescalated": 1}


def test_reused_rule_names_in_other_scopes_are_new():
    a, b = finding(policy_scope="vsys1"), finding(policy_scope="vsys2")
    assert counts([a, b], [a]) == {"new": 1}


def test_duplicates_are_counted():
    assert counts([finding(), finding()], [finding()]) == {"new": 1}
    assert counts([finding()], [finding(), finding()]) == {"resolved": 1}


def test_legacy_strings_match_structured_findings():
    current = [finding(), finding("CRITICAL", "db")]
    baseline = ["[MEDIUM] Rule 'web' is too open", "[HIGH] Rule 'db' is too open"]
    assert counts(current, baseline) == {"escalated": 1}
    assert counts(_findings_to_strings(current), current) == {}


ACL = (
    "access-list OUT extended permit tcp any host 10.0.0.1 eq 23\n"
    "{}access-list OUT extended deny ip any any log\n"
    "access-group OUT in interface outside\n"
)


def _audit(tmp_path, vendor, text, name="c.txt"):
    path = tmp_path / name
    path.write_text(text)
    return run_vendor_audit(vendor, str(path))[0]


def test_second_telnet_rule_in_the_same_acl_is_new(tmp_path):
    before = _audit(tmp_path, "asa", ACL.format(""))
    second = "access-list OUT extended permit tcp any host 10.0.0.2 eq 23\n"
    after = _audit(tmp_path, "asa", ACL.format(second))
    result = evaluate_gate(after, fail_on="high", baseline_findings=before)
    assert result["passed"] is False
    assert result["baseline"]["new_count"] >= 1
    assert result["baseline"]["resolved_count"] == 0


def test_fortinet_policy_ids_are_scoped_by_vdom(tmp_path):
    def vdom(name):
        return (
            f"config vdom\nedit {name}\nconfig firewall policy\nedit 1\n"
            'set srcintf "wan1"\nset dstintf "lan"\nset srcaddr "all"\n'
            'set dstaddr "all"\nset action accept\nset service "ALL"\n'
            "next\nend\nnext\nend\n"
        )

    before = _audit(tmp_path, "fortinet", vdom("root"))
    after = _audit(tmp_path, "fortinet", vdom("root") + vdom("dmz"))
    new = compare_findings(after, before)["new"]
    assert {f["metadata"].get("vdom") for f in new if f.get("rule_id")} == {"dmz"}
    # Policies in separate VDOMs never shadow or duplicate each other.
    assert not [f for f in after if "REDUNDANCY" in f["id"]]


def test_paloalto_rules_are_scoped_by_vsys(tmp_path):
    def vsys(name):
        return (
            f'<entry name="{name}"><rulebase><security><rules><entry name="r1">'
            "<from><member>any</member></from><to><member>any</member></to>"
            "<source><member>any</member></source>"
            "<destination><member>any</member></destination>"
            "<application><member>any</member></application>"
            "<service><member>any</member></service><action>allow</action>"
            "</entry></rules></security></rulebase></entry>"
        )

    def config(*names):
        body = "".join(vsys(n) for n in names)
        return (
            '<config><devices><entry name="localhost"><vsys>'
            f"{body}</vsys></entry></devices></config>"
        )

    before = _audit(tmp_path, "paloalto", config("vsys1"), "a.xml")
    after = _audit(tmp_path, "paloalto", config("vsys1", "vsys2"), "b.xml")
    new = compare_findings(after, before)["new"]
    scopes = {f["metadata"].get("policy_scope") for f in new if f.get("rule_name")}
    assert scopes == {"vsys2"}
    assert not [f for f in after if "REDUNDANCY" in f["id"]]


@pytest.mark.parametrize(
    "was, now, opted_in, passed",
    [
        ("MEDIUM", "CRITICAL", False, True),
        ("MEDIUM", "CRITICAL", True, False),
        ("LOW", "MEDIUM", True, True),
        ("HIGH", "CRITICAL", True, True),  # it was already over the line
        ("CRITICAL", "MEDIUM", True, True),
    ],
)
def test_gate_on_escalation_is_opt_in(was, now, opted_in, passed):
    result = evaluate_gate(
        [finding(now)],
        fail_on="high",
        baseline_findings=[finding(was)],
        fail_on_escalation=opted_in,
    )
    assert result["passed"] is passed


@pytest.mark.parametrize(
    "was, now, opted_in, events",
    [
        ("MEDIUM", "CRITICAL", True, 1),
        ("HIGH", "CRITICAL", True, 1),
        ("MEDIUM", "CRITICAL", False, 0),
        ("CRITICAL", "HIGH", True, 0),
    ],
)
def test_schedule_escalation_alert(monkeypatch, was, now, opted_in, events):
    from cashel import webhooks
    from cashel.scheduler_runner import _dispatch_regression_event

    sent = []
    monkeypatch.setattr(webhooks, "dispatch_event", lambda *a: sent.append(a))
    _dispatch_regression_event(
        {"id": "b", "findings": [finding(was)]},
        [finding(now)],
        audit_id="c",
        tag="t",
        vendor="asa",
        host="h",
        alert_on_escalation=opted_in,
    )
    assert len(sent) == events
    if events:
        assert sent[0][1]["escalated_findings"][0]["to"] == now.lower()
        assert sent[0][1]["new_count"] == 0


def test_history_compare_lists_escalations(monkeypatch):
    from cashel import archive

    entries = {
        "a": {"id": "a", "findings": [finding()], "summary": {}},
        "b": {"id": "b", "findings": [finding("CRITICAL")], "summary": {}},
    }
    monkeypatch.setattr(archive, "get_entry", entries.get)
    result, error = archive.compare_entries("a", "b")
    assert error is None
    assert result["new_findings"] == result["resolved_findings"] == []
    assert result["escalated_findings"] == [
        "[CRITICAL] Rule 'web' is too open (was MEDIUM)"
    ]


def test_redacted_snmp_communities_match_older_archives():
    old = {
        "id": "CASHEL-JUNIPER-PROTOCOL-002",
        "severity": "HIGH",
        "message": "[HIGH] SNMPv1/v2c community string 's3cret' configured.",
        "affected_object": "snmp community s3cret",
    }
    new = {key: value.replace("s3cret", "<redacted>") for key, value in old.items()}
    ftd = "[HIGH] SNMPv1/v2c community string in use: snmp-server community {}"
    for before, after in (
        ([old], [new]),
        ([old["message"]], [new]),
        ([ftd.format("s3cret")], [ftd.format("<redacted>")]),
    ):
        changes = compare_findings(after, before)
        assert not any(changes.values()), changes
        assert compare_findings(after * 2, before)["new"]
