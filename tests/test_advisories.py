"""The advisory check: versions, matching, the saved data, and where it shows."""

from __future__ import annotations

import csv
import gzip
import io
import json
import socket
import ssl
import tarfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import pytest

import cashel.db as db_mod
from cashel import archive, export
from cashel.advisories import assess, feeds, matching, store, versions
from cashel.advisories.errors import FeedError, VersionError

ASA = "ASA Version 9.16(4)57\nhostname edge\naccess-list OUT extended permit ip any any\naccess-group OUT in interface outside\n"
PANOS = "<!-- sw-version: 11.1.2-h2 -->"
GATEWAY = (
    '<global-protect-gateway>\n<entry name="gw"/>\n</global-protect-gateway>\n' + PANOS
)
GP_ONLY = (
    "This issue is applicable only to PAN-OS 10.2, PAN-OS 11.0, and PAN-OS 11.1 "
    "firewalls configured with GlobalProtect gateway or GlobalProtect portal (or both)."
)


def cve(number, product, entries, **extra):
    """Build one CVE Program record file."""
    cna = {
        "title": extra.pop("title", f"Flaw {number}"),
        "affected": [
            {"product": product, "versions": entries, **extra.pop("block", {})}
        ],
        "references": [{"url": extra.pop("url", "https://www.cisco.com/a")}],
        "metrics": [
            {
                "cvssV3_1": {
                    "baseSeverity": extra.pop("severity", "HIGH"),
                    "baseScore": 8.0,
                }
            }
        ],
    }
    if conditions := extra.pop("conditions", ""):
        cna["configurations"] = [{"lang": "en", "value": conditions}]
    assert not extra
    return {
        "dataType": "CVE_RECORD",
        "cveMetadata": {
            "cveId": f"CVE-2024-{number}",
            "state": "PUBLISHED",
            "assignerShortName": "cisco",
        },
        "containers": {"cna": cna},
    }


def below(low, high, **extra):
    return {"status": "affected", "version": low, "lessThan": high, **extra}


def exact(*releases, status="affected"):
    return [{"status": status, "version": r} for r in releases]


ASA_NAME = "Cisco Adaptive Security Appliance (ASA) Software"
RECORDS = [
    cve(1001, ASA_NAME, exact("9.16.4.57"), severity="CRITICAL"),
    cve(1002, ASA_NAME, exact("9.16.4.57"), severity="MEDIUM"),
    cve(1003, ASA_NAME, exact("9.18.1"), block={"defaultStatus": "unaffected"}),
    cve(1004, ASA_NAME, exact("9.18.1")),
    cve(1005, "Cisco Firepower Threat Defense Software", exact("7.4.1")),
    cve(
        3400,
        "PAN-OS",
        [below("11.1.0", "11.1.2-h3")],
        conditions=GP_ONLY,
        block={"defaultStatus": "unaffected"},
    ),
    cve(9999, "Some Router", exact("1.0.0")),
]
KEV_ID = "CVE-2024-1002"


@pytest.fixture
def web(monkeypatch):
    """The three feeds, as they come over HTTP."""
    state = {"records": list(RECORDS), "released": "2026-12-21T00:00:00Z", "gets": []}
    now = datetime.now(timezone.utc)
    stamp = lambda days: (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")  # noqa: E731
    state["log"] = [{"fetchTime": stamp(d), "new": [], "updated": []} for d in (0, 30)]
    state["stamp"] = stamp

    class Response(io.BytesIO):
        headers: dict = {}

    def raw(record):
        return json.dumps(record).encode()

    def answer(url, timeout=60):
        state["gets"].append(url)
        if state.get("down"):
            raise FeedError(f"Could not download {url}: offline")
        if url == feeds.CVE_LOG_URL:
            return Response(json.dumps(state["log"]).encode())
        if url == feeds.KEV_URL:
            filler = [
                {"cveID": f"CVE-2000-{n}", "dateAdded": "2022-01-01"}
                for n in range(10000, 11000)
            ]
            entries = [{"cveID": KEV_ID, "dateAdded": "2024-04-12"}, *filler]
            catalog = {
                "catalogVersion": state["released"][:10],
                "dateReleased": state["released"],
                "count": len(entries) + state.get("miscount", 0),
                "vulnerabilities": entries,
            }
            return Response(json.dumps(catalog).encode())
        if url == feeds.CVE_ARCHIVE_URL:
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as tar:
                for record in state["records"]:
                    name = record["cveMetadata"]["cveId"]
                    info = tarfile.TarInfo(f"main/cves/2024/{name}.json")
                    info.size = len(raw(record))
                    tar.addfile(info, io.BytesIO(raw(record)))
            data = out.getvalue()
            return Response(data[: state.get("cut", len(data))])
        for record in state["records"]:
            if url == feeds.record_url(record["cveMetadata"]["cveId"]):
                return Response(raw(record))
        raise AssertionError(url)

    monkeypatch.setattr(feeds, "_open", answer)
    monkeypatch.setattr(feeds, "_MIN_RECORDS", len(RECORDS))
    return state


@pytest.fixture
def data(tmp_path, monkeypatch, web):
    """A server with an empty database and freshly downloaded advisory data."""
    monkeypatch.setattr(db_mod, "DB_PATH", str(tmp_path / "cashel.db"))
    monkeypatch.setattr(db_mod, "_local", threading.local())
    monkeypatch.setenv("CASHEL_KEY_FILE", str(tmp_path / "key"))
    monkeypatch.delenv("CASHEL_ADVISORY_DIR", raising=False)
    monkeypatch.delenv("CASHEL_ADVISORY_REFRESH", raising=False)
    monkeypatch.setattr(store, "_cache", None)
    db_mod.init_db()
    assert store.refresh()
    return web


def ids(result, key="items"):
    return [item["cve"] for item in result[key]]


# ── Versions ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "product, content, expected",
    [
        ("asa", ": Saved\nASA Version 9.16(4)57 \n", "9.16(4)57"),
        (
            "fortinet",
            "#config-version=FGT60F-7.4.2-FW-build2571-2312:opmode=0",
            "7.4.2",
        ),
        ("fortinet", "#Version: FortiGate-60F v7.4.2,build2571 (GA)", "7.4.2"),
        ("paloalto", PANOS, "11.1.2-h2"),
        ("ftd", "ASA Version 9.20(2)\nNGFW Version 7.4.1\n", "7.4.1"),
        # The inner engine's version must not be taken for the FTD release.
        ("ftd", "ASA Version 9.20(2)\n", None),
        ("paloalto", '<config version="11.1.0" urldb="x">', None),
        ("asa", "hostname edge\n", None),
    ],
)
def test_version_is_read_only_where_the_config_states_it(product, content, expected):
    version, note = versions.observe(product, content)
    assert version == expected
    assert bool(note) == (expected is None)


def test_a_release_family_is_not_accepted_as_a_version():
    assert assess.clean_version("paloalto", " v11.1.2-h3 ") == "11.1.2-h3"
    for text in ("11.1", "latest", "11.1.2 or so"):
        with pytest.raises(VersionError, match="11.1.2-h3"):
            assess.clean_version("paloalto", text)


# ── Matching ─────────────────────────────────────────────────────────────────


def status(product, release, *entries, **block):
    parsed = versions.parse(product, release)
    blocks = [{"versions": list(entries), **block}]
    return matching.evaluate(product, parsed, blocks).status


@pytest.mark.parametrize(
    "release, expected",
    [
        ("10.2.9-h18", "affected"),
        ("10.2.9-h19", "unaffected"),
        ("10.2.9-h21", "unaffected"),
        ("10.2.10", "affected"),  # a 10.2.9 hotfix does not fix 10.2.10
        ("10.2.10-h5", "affected"),
        ("10.2.10-h12", "unaffected"),
        ("10.2.14", "unaffected"),
        ("10.2.15", "unaffected"),
        ("11.1.0", "unaffected"),  # another train, and the default applies
    ],
)
def test_panos_hotfix_covers_only_its_own_maintenance_release(release, expected):
    entry = below(
        "10.2.0",
        "10.2.14",
        changes=[
            {"at": at, "status": "unaffected"}
            for at in ("10.2.14", "10.2.10-h12", "10.2.9-h19")
        ],
    )
    assert status("paloalto", release, entry, defaultStatus="unaffected") == expected


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "11.1.0", "lessThanOrEqual": "11.1.6-h3"},
        {"version": "11.1.0 through 11.1.6-h3"},
        {"version": "11.1.6-h3 and earlier"},
        {"version": "unspecified", "lessThanOrEqual": "11.1.6-h3"},
    ],
)
def test_panos_inclusive_end_is_affected(entry):
    entry = {"status": "affected", **entry}
    for release in ("11.1.5", "11.1.5-h9", "11.1.6", "11.1.6-h2", "11.1.6-h3"):
        assert status("paloalto", release, entry) == "affected", release
    for release in ("11.1.6-h4", "11.1.7"):
        assert status("paloalto", release, entry) == "unaffected", release


def test_panos_exclusive_end_is_fixed():
    entry = below("11.1.0", "11.1.6-h3")
    assert status("paloalto", "11.1.6-h2", entry) == "affected"
    assert status("paloalto", "11.1.6-h3", entry) == "unaffected"


def test_panos_inclusive_end_of_an_unaffected_range():
    entry = {
        "status": "unaffected",
        "version": "11.1.0",
        "lessThanOrEqual": "11.1.6-h3",
    }
    block = {"defaultStatus": "affected"}
    assert status("paloalto", "11.1.6-h3", entry, **block) == "unaffected"
    assert status("paloalto", "11.1.6-h4", entry, **block) == "affected"


def test_several_inclusive_limits_are_not_guessed():
    entry = {
        "status": "affected",
        "version": "11.1.0",
        "lessThanOrEqual": "11.1.6-h3, 11.1.4-h33",
    }
    assert status("paloalto", "11.1.4-h34", entry) == "unknown"


@pytest.mark.parametrize(
    "release, expected",
    [
        ("7.2.7", "affected"),
        ("7.2.8", "unaffected"),
        ("7.2.9", "unaffected"),
        ("7.4.1", "affected"),  # a 7.2 fix does not clear 7.4
        ("7.4.4", "unaffected"),
        ("7.4.6", "affected"),  # the flaw came back
    ],
)
def test_fortios_status_changes_inside_a_range(release, expected):
    entry = below(
        "7.2.0",
        "7.4.9",
        changes=[
            {"at": "7.4.6", "status": "affected"},
            {"at": "7.2.8", "status": "unaffected"},
            {"at": "7.4.4", "status": "unaffected"},
        ],
    )
    assert status("fortinet", release, entry) == expected


def test_range_ends():
    before = below("7.4.0", "7.4.3")
    through = {"status": "affected", "version": "7.4.0", "lessThanOrEqual": "7.4.2"}
    for entry in (before, through):
        assert status("fortinet", "7.4.0", entry) == "affected"
        assert status("fortinet", "7.4.2", entry) == "affected"
        assert status("fortinet", "7.4.3", entry) == "unaffected"
    later = below("7.4.5", "7.4.9")
    assert status("fortinet", "7.4.2", later) == "unknown"


def test_unlisted_release_without_a_default_is_unknown_not_clean():
    assert status("asa", "9.16(4)57", *exact("9.18.1")) == "unknown"
    assert (
        status("asa", "9.16(4)57", *exact("9.18.1"), defaultStatus="unaffected")
        == "unaffected"
    )
    assert status("asa", "9.16(4)57", *exact("see advisory")) == "unknown"


# ── The result ───────────────────────────────────────────────────────────────


def test_outcomes_and_order(data):
    result = assess.assess_config("asa", ASA)
    assert result["version_source"] == "observed"
    # Known exploited comes first, ahead of a higher severity.
    assert ids(result) == [KEV_ID, "CVE-2024-1001"]
    assert ids(result, "unknown") == ["CVE-2024-1004"]
    assert result["not_listed"] == ["CVE-2024-1003"]
    # Cisco records state no conditions, so a version match alone is no proof.
    assert {i["outcome"] for i in result["items"]} == {"needs_verification"}
    assert result["counts"]["known_exploited"] == 1


def test_condition_is_confirmed_only_when_the_config_shows_it(data):
    found = assess.assess_config("paloalto", GATEWAY)["items"][0]
    assert found["outcome"] == "affected"
    assert found["fixed_in"] == ["11.1.2-h3"]
    absent = assess.assess_config("paloalto", PANOS)["items"][0]
    assert absent["outcome"] == "needs_verification"
    fixed = assess.assess_config("paloalto", GATEWAY, "11.1.2-h3")
    assert fixed["items"] == [] and fixed["not_listed"] == ["CVE-2024-3400"]


def test_ftd_uses_ftd_records_and_asks_for_its_version(data):
    result = assess.assess_config("ftd", "ASA Version 9.16(4)57\n")
    assert result["status"] == "unknown_version" and "items" not in result
    typed = assess.assess_config("ftd", "ASA Version 9.16(4)57\n", "7.4.1")
    assert ids(typed) == ["CVE-2024-1005"]
    assert (typed["version_source"], typed["observed_version"]) == ("entered", None)


def test_other_vendors_get_no_result(data):
    assert assess.assess_config("pfsense", "<pfsense/>") is None


def test_same_snapshot_gives_the_same_answer_offline(data):
    first = assess.assess_config("asa", ASA)
    data["down"] = True
    second = assess.assess_config("asa", ASA)
    first.pop("assessed_at"), second.pop("assessed_at")
    assert first == second


def test_unreadable_data_does_not_stop_the_audit(data):
    with open(store.snapshot_path(), "wb") as handle:
        handle.write(b"broken")
    result = assess.assess_config("asa", ASA)
    assert result["status"] == "no_data" and "could not be read" in result["note"]


# ── Downloads and files ──────────────────────────────────────────────────────


def test_daily_refresh_fetches_only_what_changed(data):
    before = store.load()
    revised = cve(1001, ASA_NAME, exact("9.18.1"), severity="CRITICAL")
    added = cve(1006, ASA_NAME, exact("9.16.4.57"))
    withdrawn = json.loads(json.dumps(RECORDS[1]))
    withdrawn["cveMetadata"]["state"] = "REJECTED"
    data["records"] = [revised, added, withdrawn]
    data["log"].insert(
        0,
        {
            "fetchTime": data["stamp"](-0.01),
            "new": [{"cveId": "CVE-2024-1006"}],
            "updated": [
                {"cveId": "CVE-2024-1001"},
                {"cveId": "CVE-2024-1002"},
                {"cveId": "CVE-1999-0001"},  # not a firewall vendor's record
            ],
        },
    )
    data["gets"].clear()
    assert store.refresh()
    after = store.load()
    assert feeds.CVE_ARCHIVE_URL not in data["gets"]
    assert after["records"].keys() == (before["records"].keys() - {KEV_ID}) | {
        "CVE-2024-1006"
    }
    assert after["digest"] != before["digest"]


def test_kept_records_from_other_authorities_are_followed(data):
    """A record from, say, a CERT is revised, withdrawn and published again."""
    other = cve(1007, ASA_NAME, exact("9.16.4.57"))
    other["cveMetadata"]["assignerShortName"] = "certcc"
    cve_id = "CVE-2024-1007"

    def publish(day, kind="updated"):
        data["records"] = [other]
        batch = {"fetchTime": data["stamp"](-day), "new": [], "updated": []}
        batch[kind] = [{"cveId": cve_id}]
        data["log"].insert(0, batch)
        assert store.refresh()
        return store.load()["records"].get(cve_id)

    assert publish(0.01, "new")
    other["containers"]["cna"]["title"] = "Revised"
    assert publish(0.02)["title"] == "Revised"
    other["cveMetadata"]["state"] = "REJECTED"
    assert publish(0.03) is None
    other["cveMetadata"]["state"] = "PUBLISHED"
    assert publish(0.04)["title"] == "Revised"
    assert feeds.CVE_ARCHIVE_URL not in data["gets"][-8:]


def test_full_list_also_follows_kept_records(data, monkeypatch):
    monkeypatch.setattr(store, "FULL_DOWNLOAD_DAYS", 0)
    other = cve(1007, ASA_NAME, exact("9.16.4.57"))
    other["cveMetadata"]["assignerShortName"] = "certcc"
    data["records"] = [*RECORDS, other]
    store.refresh()
    assert "CVE-2024-1007" in store.load()["watched"]


@pytest.mark.parametrize("full", [False, True])
def test_an_older_cve_list_is_refused(data, monkeypatch, full):
    if full:
        monkeypatch.setattr(store, "FULL_DOWNLOAD_DAYS", 0)
    good = store.load()
    for batch in data["log"]:
        batch["fetchTime"] = "2020" + batch["fetchTime"][4:]
    data["log"][-1]["fetchTime"] = "2019-01-01T00:00:00.000Z"
    with pytest.raises(FeedError, match="CVE list went back"):
        store.refresh()
    assert store.load()["digest"] == good["digest"]
    assert "went back" in store.status()["last_error"]


@pytest.mark.parametrize(
    "broken, message",
    [
        ({"down": True}, "offline"),
        ({"miscount": 1}, "CISA"),
        ({"released": "2020-01-01T00:00:00Z"}, "went back"),
    ],
)
def test_failed_refresh_keeps_the_last_good_data(data, broken, message):
    good = store.load()["digest"]
    data.update(broken)
    with pytest.raises(FeedError, match=message):
        store.refresh()
    assert store.load()["digest"] == good
    assert message in store.status()["last_error"]
    assert ids(assess.assess_config("asa", ASA))


def test_cut_off_or_short_list_is_not_used(data, monkeypatch):
    monkeypatch.setattr(store, "FULL_DOWNLOAD_DAYS", 0)
    data["cut"] = 400
    with pytest.raises(FeedError, match="download failed"):
        store.refresh()
    del data["cut"]
    data["records"] = RECORDS[:3]
    with pytest.raises(FeedError, match="incomplete"):
        store.refresh()


@pytest.mark.parametrize(
    "error, reason",
    [
        (urllib.error.HTTPError("u", 404, "secret", {}, None), "HTTP 404"),
        (urllib.error.URLError(socket.gaierror(-2, "secret")), "looked up"),
        (urllib.error.URLError(ssl.SSLError("secret")), "secure connection"),
        (urllib.error.URLError(ConnectionRefusedError("secret")), "refused"),
        (TimeoutError("secret"), "timed out"),
        (OSError("secret"), "cut off"),
    ],
)
def test_download_errors_are_explained_without_raw_text(monkeypatch, error, reason):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fail)
    with pytest.raises(FeedError, match=reason) as caught:
        feeds.fetch_kev()
    assert "secret" not in caught.value.message
    assert caught.value.__cause__ is error  # the log still shows it


def test_unexpected_refresh_error_goes_to_the_log_only(data, monkeypatch, caplog):
    def fail(snapshot):
        raise PermissionError(13, "Permission denied", "/srv/private/snapshot")

    monkeypatch.setattr(store, "_save", fail)
    store.refresh_in_background().join()
    assert "server log" in store.status()["last_error"]
    assert "/srv/private" not in json.dumps(store.status())
    assert "/srv/private" in caplog.text


@pytest.mark.parametrize("product", ["asa", "paloalto", "fortinet"])
def test_very_long_numbers_are_not_a_version(product):
    for text in ("9" * 100_000, "9" * 5000 + ".1.2", "9." * 50_000):
        assert versions.parse(product, text) is None


def test_refresh_schedule(data, monkeypatch):
    assert not store.refresh_due()
    later = time.time() + store.RETRY_SECONDS + 1
    monkeypatch.setattr(store.time, "time", lambda: later)
    assert not store.refresh_due()  # the last one worked, so wait for a day
    store._record_attempt("offline")
    monkeypatch.setattr(store.time, "time", lambda: later + store.RETRY_SECONDS)
    assert store.refresh_due()
    monkeypatch.setenv("CASHEL_ADVISORY_REFRESH", "0")
    assert not store.refresh_due()


def test_fortinet_title_drops_the_version_list():
    text = (
        "A out-of-bounds write in Fortinet FortiOS versions 7.4.0 through 7.4.2, "
        "FortiProxy versions 7.4.0 through 7.4.2 allows attacker to execute code."
    )
    title = feeds._title({"descriptions": [{"lang": "en", "value": text}]})
    assert title == "A out-of-bounds write in FortiOS allows attacker to execute code."


def test_only_official_https_hosts():
    for url in ("http://github.com/x", "https://github.com.evil.test/x", "file:///x"):
        with pytest.raises(FeedError, match="Refused"):
            feeds._check_url(url)


def test_import_checks_the_file(data):
    with open(store.snapshot_path(), "rb") as handle:
        exported = handle.read()
    assert store.import_file(exported)["digest"] == store.load()["digest"]

    changed = json.loads(gzip.decompress(exported))
    changed["records"].pop(KEV_ID)
    with pytest.raises(FeedError, match="damaged"):
        store.import_file(gzip.compress(json.dumps(changed).encode()))
    changed["checked_at"] = "2020-01-01T00:00:00Z"
    changed["digest"] = store._digest(changed)
    with pytest.raises(FeedError, match="older"):
        store.import_file(gzip.compress(json.dumps(changed).encode()))
    with pytest.raises(FeedError, match="not a Cashel advisory file"):
        store.import_file(b"PK\x03\x04")


def test_old_data_is_flagged(data):
    snapshot = dict(store.load())
    snapshot["checked_at"] = data["stamp"](8)
    store._save(snapshot)
    assert store.status()["stale"]
    assert assess.assess_config("asa", ASA)["snapshot"]["stale"]


# ── Archive, exports and routes ──────────────────────────────────────────────


def save(advisories, vendor="asa"):
    summary = {"score": 90, "total": 1}
    return archive.save_audit("edge.cfg", vendor, [], summary, advisories=advisories)[0]


def test_recheck_reports_changes_and_keeps_the_archived_result(data):
    audit = save(assess.assess_config("asa", ASA))
    original = archive.get_entry(audit)["advisories"]

    snapshot = json.loads(json.dumps(store.load()))
    snapshot["records"]["CVE-2024-1001"]["sha256"] = "revised"
    snapshot["records"].pop(KEV_ID)
    snapshot["records"]["CVE-2024-1007"] = snapshot["records"]["CVE-2024-1001"]
    store._save(snapshot)

    result = assess.recheck_entry(archive.get_entry(audit))
    changes = result["changes"]
    assert changes["new"] == ["CVE-2024-1007"]
    assert changes["revised"] == ["CVE-2024-1001"]
    assert changes["no_longer_listed"] == [KEV_ID]
    assert archive.get_entry(audit)["advisories"] == original


def test_typed_version_completes_an_audit_that_had_none(data):
    audit = save(assess.assess_config("asa", "hostname edge\n"))
    result = assess.recheck_entry(archive.get_entry(audit), "9.16(4)57")
    assert result["saved"] and "changes" not in result
    assert ids(archive.get_entry(audit)["advisories"]) == ids(result)
    # Audits from before this feature have nothing stored at all.
    old = save(None)
    assert assess.recheck_entry(archive.get_entry(old), "9.16(4)57")["saved"]


def test_archive_list_holds_counts_only(data):
    save(assess.assess_config("asa", ASA))
    listed = archive.list_archive()[0]["advisories"]
    assert listed["counts"]["needs_verification"] == 2 and "items" not in listed


def test_exports(data):
    advisories = assess.assess_config("asa", ASA)
    advisories["items"][0]["title"] = "=HYPERLINK(1)"
    entry = archive.get_entry(save(advisories))
    assert json.loads(export.to_json(entry))["advisories"]["version"] == "9.16(4)57"
    run = json.loads(export.to_sarif(entry))["runs"][0]
    assert run["results"] == [] and run["properties"]["advisories"]["counts"]
    rows = list(csv.DictReader(io.StringIO(export.advisories_to_csv(advisories))))
    assert [r["cve"] for r in rows] == [KEV_ID, "CVE-2024-1001", "CVE-2024-1004"]
    assert rows[0]["title"] == "'=HYPERLINK(1)"


def test_report_page_shows_advisories(data):
    from cashel.reporter import build_audit_report_context
    from cashel.web import app

    template = app.jinja_env.get_template("audit_report_pdf.html")

    def page(content):
        context = build_audit_report_context(
            findings=[],
            filename="edge.cfg",
            vendor="asa",
            advisories=assess.assess_config("asa", content),
        )
        return template.render(report=context)

    assert KEV_ID in page(ASA) and "known exploited" in page(ASA)
    assert "Software version not checked" in page("hostname edge\n")


@pytest.fixture
def client(data, monkeypatch, tmp_path):
    from cashel import user_store
    from cashel.extensions import limiter
    from cashel.web import app

    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", False)
    monkeypatch.setitem(app.config, "WTF_CSRF_CHECK_DEFAULT", False)
    monkeypatch.setattr(limiter, "enabled", False)
    keys = {
        role: user_store.generate_api_key(
            user_store.create_user(f"{role}1", "supersecretpass1", role)["id"]
        )
        for role in ("admin", "auditor", "viewer")
    }
    from cashel.settings import save_settings

    save_settings({"auth_enabled": True})
    http = app.test_client()

    def call(method, url, role="admin", **kwargs):
        headers = {"X-API-Key": keys[role]}
        return http.open(url, method=method, headers=headers, **kwargs)

    return call


def upload(content=ASA, field="config", **form):
    return {**form, field: (io.BytesIO(content.encode()), "edge.cfg")}


def test_audit_routes_return_advisories_and_keep_the_score(client, data):
    page = client("POST", "/audit", data=upload(vendor="asa", archive="1")).get_json()
    assert ids(page["advisories"])[0] == KEV_ID
    saved = client("GET", f"/archive/{page['archive_id']}").get_json()
    assert saved["advisories"] == page["advisories"]

    api = client("POST", "/api/v1/audit", data=upload(vendor="asa")).get_json()["data"]
    assert ids(api["advisories"]) == ids(page["advisories"])
    bulk = client("POST", "/bulk_audit", data=upload(field="configs[]")).get_json()
    assert ids(bulk[0]["advisories"]) == ids(page["advisories"])

    store._save({**store.load(), "records": {"CVE-2024-3400": {"products": {}}}})
    without = client("POST", "/audit", data=upload(vendor="asa")).get_json()
    assert without["advisories"]["items"] == []
    assert without["summary"] == page["summary"]


def test_typed_version_in_requests(client):
    good = upload("hostname edge\n" + ASA.split("\n", 1)[1], vendor="asa")
    good["software_version"] = "9.16(4)57"
    result = client("POST", "/api/v1/audit", data=good).get_json()["data"]
    assert result["advisories"]["version_source"] == "entered"
    for url in ("/audit", "/api/v1/audit"):
        bad = upload(vendor="asa", software_version="9.16")
        answer = client("POST", url, data=bad)
        assert answer.status_code == 400
        assert "9.16(4)57" in answer.get_json()["error"]

    audit = result["archive_id"]
    again = client("POST", f"/api/v1/audit/{audit}/advisories").get_json()["data"]
    assert again["changes"]["new"] == []


def test_check_route_for_an_unsaved_audit(client):
    body = {"product": "paloalto", "version": "11.1.2-h2"}
    answer = client("POST", "/advisories/check", json=body).get_json()
    assert answer["items"][0]["outcome"] == "needs_verification"
    body["features"] = {"globalprotect": True}
    answer = client("POST", "/advisories/check", json=body).get_json()
    assert answer["items"][0]["outcome"] == "affected"
    for bad in ({"product": "x"}, [1], {"audit_id": "nope"}, {**body, "version": "11"}):
        assert client("POST", "/advisories/check", json=bad).status_code in (400, 404)


def test_data_routes_are_for_admins(client, data):
    exported = client("GET", "/advisories/export")
    file = {"file": (io.BytesIO(exported.data), "a.json.gz")}
    assert client("POST", "/advisories/import", data=file).get_json()["available"]
    for role in ("auditor", "viewer"):
        assert client("POST", "/advisories/refresh", role).status_code == 403
        assert client("POST", "/advisories/import", role).status_code == 403
        assert client("GET", "/advisories/export", role).status_code == 403
        assert client("GET", "/advisories/status", role).status_code == 200
    assert client("POST", "/advisories/check", "viewer", json={}).status_code == 403

    before = store.load()["checked_at"]
    snapshot = {**store.load(), "checked_at": data["stamp"](2)}
    store._save(snapshot)
    assert client("POST", "/advisories/refresh").status_code == 202
    deadline = time.monotonic() + 10
    while store.load()["checked_at"] < before and time.monotonic() < deadline:
        time.sleep(0.05)
    assert store.load()["checked_at"] >= before


def test_demo_mode_never_checks(client, monkeypatch):
    from cashel.blueprints import advisories

    monkeypatch.setattr(advisories, "DEMO_MODE", True)
    assert client("POST", "/advisories/check", json={}).status_code == 403
    assert client("POST", "/advisories/refresh").status_code == 403


def test_scheduler_refreshes_without_delaying_audits(data, monkeypatch):
    from cashel import scheduler_service

    started, release = threading.Event(), threading.Event()

    def slow():
        started.set()
        release.wait(10)
        return True

    ticks = []
    stop = threading.Event()

    def tick(_self):
        ticks.append(1)
        if len(ticks) > 5:
            stop.set()

    monkeypatch.setattr(scheduler_service, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(scheduler_service.Scheduler, "tick", tick)
    monkeypatch.setattr(store, "refresh_due", lambda: True)
    monkeypatch.setattr(store, "refresh", slow)
    scheduler_service._loop(stop)
    assert started.wait(5) and len(ticks) > 5
    release.set()
