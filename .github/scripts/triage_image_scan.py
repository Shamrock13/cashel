"""Decide whether a Grype image report blocks the build.

Usage: triage_image_scan.py REPORT.json KEV.json

Blocks on packages with a known exploited CVE, and on high or critical ones that
have a fix. The rest is listed only: nobody can act on a package with no fix.
A report or catalog that cannot be trusted also fails, so that a broken scan
never looks like a clean one.
"""

from __future__ import annotations

import json
import sys

SEVERE = {"Critical", "High"}


class ScanError(ValueError):
    pass


def load_kev(catalog: dict) -> set[str]:
    entries = catalog.get("vulnerabilities", [])
    if len(entries) < 1000 or catalog.get("count") != len(entries):
        raise ScanError("the CISA catalog is incomplete")
    return {entry["cveID"] for entry in entries}


def triage(report: dict, kev: set[str]) -> tuple[list[dict], list[dict]]:
    """Return (blocking, listed only), one row per package and vulnerability."""
    if "matches" not in report or not report.get("source"):
        raise ScanError("the Grype report is incomplete")
    rows: dict[tuple, dict] = {}
    for match in report["matches"]:
        found, package = match["vulnerability"], match["artifact"]
        ids = {found["id"], *(r["id"] for r in match.get("relatedVulnerabilities", []))}
        fix = found.get("fix", {})
        rows[(found["id"], package["name"], package["version"])] = {
            "id": found["id"],
            "package": f"{package['name']} {package['version']}",
            "severity": found.get("severity", "Unknown"),
            "fix": ", ".join(fix.get("versions", []))
            if fix.get("state") == "fixed"
            else "",
            "exploited": bool(ids & kev),
        }
    ordered = sorted(
        rows.values(),
        key=lambda r: (not r["exploited"], r["severity"] not in SEVERE, r["package"]),
    )
    blocking = [
        r for r in ordered if r["exploited"] or (r["fix"] and r["severity"] in SEVERE)
    ]
    return blocking, [r for r in ordered if r not in blocking]


def table(title: str, rows: list[dict]) -> str:
    lines = [f"### {title}: {len(rows)}", ""]
    if rows:
        lines += [
            "| ID | Package | Severity | Fixed in | Known exploited |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {r['id']} | {r['package']} | {r['severity']} | {r['fix'] or 'no fix'} "
            f"| {'yes' if r['exploited'] else ''} |"
            for r in rows
        ]
    return "\n".join([*lines, ""])


def main(report_path: str, kev_path: str) -> int:
    try:
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        with open(kev_path, encoding="utf-8") as handle:
            catalog = json.load(handle)
        blocking, listed = triage(report, load_kev(catalog))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"## Image scan could not be assessed\n\n{exc}")
        return 2
    print(f"## Image scan\n\nCISA catalog {catalog.get('catalogVersion')}\n")
    print(table("Must be fixed", blocking))
    severe = [r for r in listed if r["severity"] in SEVERE]
    print(table("High or critical with no fix yet", severe))
    print(f"{len(listed) - len(severe)} lower findings are in the attached report.")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
