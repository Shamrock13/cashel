"""Real-sized configs: vendor detection must read past the start of the file."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import cashel.db as db_mod
from cashel._vendor_helpers import detect_vendor, resolve_vendor, validate_vendor_format
from cashel.ftd import is_ftd_config

EXAMPLES = Path(__file__).parent.parent / "examples"
MIN_SIZE = 64 * 1024  # comfortably past the old 16 KB, 8 KB, and 4 KB prefixes


def _asa() -> str:
    objects = "".join(
        f"object network H{i}\n host 10.{i // 250}.{i % 250}.1\n" for i in range(2500)
    )
    return f"hostname BIG-ASA\n{objects}access-list OUTSIDE_IN extended permit ip any any\n"


def _ftd() -> str:
    return _asa() + "access-control-policy CORP\nintrusion-policy balanced\n"


def _fortinet() -> str:
    addresses = "".join(
        f'    edit "h{i}"\n        set subnet 10.0.{i % 250}.1 255.255.255.255\n    next\n'
        for i in range(1200)
    )
    return (
        'config system global\n    set hostname "BIG-FGT"\nend\n'
        f"config firewall address\n{addresses}end\n"
        "config firewall policy\n    edit 1\n"
        '        set srcintf "wan1"\n        set dstintf "lan"\n'
        '        set srcaddr "all"\n        set dstaddr "all"\n'
        '        set action accept\n        set service "ALL"\n    next\nend\n'
    )


def _paloalto() -> str:
    # Shared objects, and the <filter> elements PAN-OS log settings use, come first.
    shared = "".join(
        f'<entry name="h{i}"><ip-netmask>10.0.0.{i % 250}</ip-netmask></entry>'
        for i in range(1200)
    )
    text = (EXAMPLES / "palo_alto.xml").read_text()
    return text.replace(
        "<devices>",
        f"<shared><address>{shared}</address><log-settings><filter>All Logs</filter>"
        "<rule>x</rule></log-settings></shared><devices>",
        1,
    )


def _pfsense() -> str:
    aliases = "".join(
        f"<alias><name>h{i}</name><address>10.0.0.{i % 250}</address></alias>"
        for i in range(1200)
    )
    text = (EXAMPLES / "pfsense.xml").read_text()
    return text.replace("<system>", f"<aliases>{aliases}</aliases><system>", 1)


def _juniper() -> str:
    book = "".join(
        f"set security zones security-zone trust address-book address h{i} 10.0.{i % 250}.1/32\n"
        for i in range(1200)
    )
    return book + (
        "set security policies from-zone a to-zone b policy p match source-address any\n"
        "set security policies from-zone a to-zone b policy p match destination-address any\n"
        "set security policies from-zone a to-zone b policy p match application any\n"
        "set security policies from-zone a to-zone b policy p then permit\n"
    )


def _iptables() -> str:
    comments = "# managed by automation, do not edit by hand\n" * 2000
    return comments + (EXAMPLES / "iptables.txt").read_text()


def _nftables() -> str:
    comments = "# managed by automation, do not edit by hand\n" * 2000
    return comments + (EXAMPLES / "nftables.txt").read_text()


def _aws() -> str:
    return json.dumps(
        {
            "SecurityGroups": [
                {
                    "GroupId": f"sg-{i}",
                    "GroupName": "g",
                    "Description": "d",
                    "IpPermissions": [],
                }
                for i in range(1200)
            ]
        }
    )


def _azure() -> str:
    nsg = json.loads((EXAMPLES / "azure_nsg.json").read_text())
    return json.dumps([nsg] * 20)


def _gcp() -> str:
    return json.dumps(
        [
            {
                "name": f"r{i}",
                "direction": "INGRESS",
                "sourceRanges": ["10.0.0.0/8"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
            }
            for i in range(800)
        ]
    )


# parser key -> (builder, filename, vendor as offered in the UI)
CONFIGS = {
    "asa": (_asa, "fw.txt", "cisco"),
    "ftd": (_ftd, "fw.txt", "cisco"),
    "fortinet": (_fortinet, "fw.conf", "fortinet"),
    "paloalto": (_paloalto, "fw.xml", "paloalto"),
    "pfsense": (_pfsense, "fw.xml", "pfsense"),
    "juniper": (_juniper, "fw.txt", "juniper"),
    "iptables": (_iptables, "fw.txt", "iptables"),
    "nftables": (_nftables, "fw.txt", "nftables"),
    "aws": (_aws, "fw.json", "aws"),
    "azure": (_azure, "fw.json", "azure"),
    "gcp": (_gcp, "fw.json", "gcp"),
}
CASES = [
    pytest.param(key, choice, id=f"{key}-{choice}")
    for key, (_, _, ui_choice) in CONFIGS.items()
    for choice in ("auto", ui_choice)
]


@pytest.fixture
def client(tmp_path, monkeypatch):
    import cashel.settings as settings_mod
    import cashel.web as web_mod
    import cashel.webhooks as webhooks_mod
    from cashel.extensions import limiter

    monkeypatch.setattr(db_mod, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(db_mod._local, "conn", None, raising=False)
    monkeypatch.setattr(settings_mod, "SETTINGS_FILE", str(tmp_path / "s.json"))
    monkeypatch.setattr(webhooks_mod, "dispatch_event", lambda *_a, **_k: None)
    monkeypatch.setattr(web_mod, "_require_auth_impl", lambda _demo: None)
    monkeypatch.setattr(limiter, "enabled", False)
    monkeypatch.setitem(web_mod.app.config, "TESTING", True)
    monkeypatch.setitem(web_mod.app.config, "WTF_CSRF_ENABLED", False)
    monkeypatch.setitem(web_mod.app.config, "WTF_CSRF_CHECK_DEFAULT", False)
    db_mod.init_db()
    yield web_mod.app.test_client()
    conn = getattr(db_mod._local, "conn", None)
    if conn:
        conn.close()


def _file(key: str):
    build, filename, _ = CONFIGS[key]
    text = build()
    assert len(text) > MIN_SIZE
    return io.BytesIO(text.encode()), filename


@pytest.mark.parametrize("key,choice", CASES)
def test_web_audit_accepts_large_config(client, key, choice):
    resp = client.post("/audit", data={"config": _file(key), "vendor": choice})
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["detected_vendor"] == key


@pytest.mark.parametrize("key,choice", CASES)
def test_bulk_audit_accepts_large_config(client, key, choice):
    resp = client.post("/bulk_audit", data={"configs[]": _file(key), "vendor": choice})
    (result,) = resp.get_json()
    assert result["status"] == "ok", result["error"]
    assert result["vendor"] == key


@pytest.mark.parametrize("key,choice", CASES)
def test_api_audit_accepts_large_config(client, key, choice):
    resp = client.post(
        "/api/v1/audit", data={"config": _file(key), "vendor": choice, "archive": "0"}
    )
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["data"]["vendor"] == key


def test_web_compare_detects_vendor_in_large_configs(client):
    resp = client.post(
        "/diff", data={"config_a": _file("fortinet"), "config_b": _file("fortinet")}
    )
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()["vendor"] == "fortinet"
    assert len(resp.get_json()["unchanged"]) == 1


def test_api_compare_detects_vendor_in_large_configs(client):
    resp = client.post(
        "/api/v1/diff",
        data={"config_a": _file("fortinet"), "config_b": _file("fortinet")},
    )
    assert resp.status_code == 200, resp.get_json()
    # Falling back to ASA would find no rules at all.
    assert len(resp.get_json()["data"]["unchanged"]) == 1


def test_hostname_is_read_from_large_xml(client):
    resp = client.post("/audit", data={"config": _file("paloalto")})
    assert resp.get_json()["detected_hostname"] == "PA-EDGE-01"


def test_oversized_files_are_refused_everywhere(client, monkeypatch):
    import cashel.blueprints.api_v1 as api_mod
    import cashel.blueprints.audit as audit_mod

    monkeypatch.setattr(audit_mod, "_MAX_FILE_BYTES", MIN_SIZE)
    monkeypatch.setattr(api_mod, "_MAX_FILE_BYTES", MIN_SIZE)
    assert client.post("/audit", data={"config": _file("asa")}).status_code == 413
    pair = lambda: {"config_a": _file("asa"), "config_b": _file("asa")}  # noqa: E731
    assert client.post("/diff", data=pair()).status_code == 413
    assert client.post("/api/v1/diff", data=pair()).status_code == 413
    (result,) = client.post("/bulk_audit", data={"configs[]": _file("asa")}).get_json()
    assert result["status"] == "error"
    assert "limit" in result["error"]


@pytest.mark.parametrize("path", sorted(EXAMPLES.iterdir()), ids=lambda p: p.name)
def test_every_example_is_detected(path):
    content = path.read_text()
    vendor = detect_vendor(content, path.name)
    assert vendor is not None
    assert validate_vendor_format(content, path.name, vendor) == (True, "")


@pytest.mark.parametrize(
    "line",
    [
        "object network SNORT-SENSOR\n host 10.0.0.9",
        "access-list O remark replaced by the new intrusion-policy",
        "object network X\n description Firepower Threat Defense manager",
    ],
)
def test_asa_mentioning_ftd_terms_stays_asa(line):
    content = f"{line}\naccess-list O extended permit ip any any\n"
    assert not is_ftd_config(content)
    assert resolve_vendor("auto", content, "fw.txt") == "asa"
    assert resolve_vendor("cisco", content, "fw.txt") == "asa"


@pytest.mark.parametrize(
    "line",
    [
        "access-control-policy CORP",
        " snort preserve-connection",
        "! Cisco Firepower Threat Defense 7.2.5",
        "Cisco Firepower Threat Defense for VMware",
    ],
)
def test_ftd_markers_are_recognised(line):
    assert is_ftd_config(f"hostname F\n{line}\n")
