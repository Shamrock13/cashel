"""The rule that decides whether a container image scan blocks a change."""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / ".github" / "scripts" / "triage_image_scan.py"
spec = importlib.util.spec_from_file_location("triage_image_scan", SCRIPT)
assert spec and spec.loader
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

KEV = {
    "catalogVersion": "2026.12.18",
    "count": 1000,
    "vulnerabilities": [{"cveID": f"CVE-2021-{n}"} for n in range(10000, 11000)],
}
EXPLOITED = "CVE-2021-10001"


def match(vuln, severity="High", fix="", related=()):
    return {
        "vulnerability": {
            "id": vuln,
            "severity": severity,
            "fix": {"state": "fixed" if fix else "not-fixed", "versions": [fix]},
        },
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": "openssl", "version": "3.0"},
    }


def run(tmp_path, capsys, *matches, report=None, kev=KEV):
    paths = [tmp_path / "report.json", tmp_path / "kev.json"]
    report = report or {"source": {"type": "image"}, "matches": list(matches)}
    for path, data in zip(paths, (report, kev)):
        path.write_text(json.dumps(data))
    code = scan.main(*map(str, paths))
    return code, capsys.readouterr().out


@pytest.mark.parametrize(
    "found, code",
    [
        (match("CVE-2025-1", "Critical", fix="3.1"), 1),
        (match("CVE-2025-1", "Critical"), 0),
        (match("CVE-2025-1", "Medium", fix="3.1"), 0),
        (match(EXPLOITED, "Low"), 1),
        (match("GHSA-x", "Low", related=[EXPLOITED]), 1),
    ],
)
def test_blocks_on_fixable_or_known_exploited(tmp_path, capsys, found, code):
    result, text = run(tmp_path, capsys, found)
    assert result == code
    if found["vulnerability"]["severity"] != "Medium":
        assert found["vulnerability"]["id"] in text


def test_clean_image_passes(tmp_path, capsys):
    assert run(tmp_path, capsys)[0] == 0


def test_a_broken_scan_is_not_a_clean_scan(tmp_path, capsys):
    assert run(tmp_path, capsys, report={"error": "no database"})[0] == 2
    assert run(tmp_path, capsys, kev={**KEV, "count": 1001})[0] == 2
    assert run(tmp_path, capsys, kev={"vulnerabilities": [], "count": 0})[0] == 2
