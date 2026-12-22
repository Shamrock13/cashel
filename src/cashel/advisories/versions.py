"""Software versions: which release a config came from, and how releases order."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    key: str
    label: str
    example: str
    names: re.Pattern  # matches the product name used in CVE records


PRODUCTS = {
    "asa": Product(
        "asa",
        "Cisco ASA",
        "9.16(4)57",
        re.compile(r"adaptive security appliance", re.IGNORECASE),
    ),
    "ftd": Product(
        "ftd",
        "Cisco FTD",
        "7.4.1",
        re.compile(r"(?:firepower|firewall) threat defense", re.IGNORECASE),
    ),
    "fortinet": Product(
        "fortinet", "FortiOS", "7.4.2", re.compile(r"fortios", re.IGNORECASE)
    ),
    "paloalto": Product(
        "paloalto",
        "PAN-OS",
        "11.1.2-h3",
        re.compile(r"pan-os(?!.*plugin)", re.IGNORECASE),
    ),
}

# Release numbers as tuples. PAN-OS is always (major, feature, maintenance, hotfix).
Release = tuple[int, ...]

_PANOS_RE = re.compile(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-h?(\d{1,9}))?")
_NUMBERS_RE = re.compile(r"\d{1,9}(?:\.\d{1,9}){1,4}")


def parse(product: str, text: str) -> Release | None:
    """Parse one full release number, or return None."""
    text = text.strip()
    if product == "paloalto":
        if match := _PANOS_RE.fullmatch(text):
            return tuple(int(part or 0) for part in match.groups())
        return None
    if product == "asa":  # 9.16(4)57 and 9.16.4.57 are the same release
        text = text.replace("(", ".").replace(")", ".").strip(".")
    if not _NUMBERS_RE.fullmatch(text):
        return None
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 3 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def is_full_release(product: str, text: str) -> bool:
    """True for a release a device can run, rather than a family such as 11.1."""
    release = parse(product, text)
    return release is not None and len(release) >= 3


_OBSERVED = {
    "asa": (r"^(?::\s*)?ASA Version[ \t]+(\S+)",),
    # The "ASA Version" line in an FTD config is its inner engine, not FTD itself.
    "ftd": (r"^(?::\s*)?NGFW Version[ \t]+(\S+)",),
    "fortinet": (
        r"^#config-version=F[GW][^\s:]*?-(\d+\.\d+\.\d+)-",
        r"^#Version: Forti(?:Gate|WiFi)\S*[ \t]+v(\d+\.\d+\.\d+)",
    ),
    "paloalto": (r"^<!-- sw-version: (\S+) -->",),
}

_MISSING = {
    "asa": "The config has no 'ASA Version' line.",
    "ftd": "The config has no 'NGFW Version' line, so the FTD release is not known.",
    "fortinet": "The config has no FortiOS version header. A full backup includes it.",
    "paloalto": "A PAN-OS config file does not state the exact release.",
}


def observe(product: str, content: str) -> tuple[str | None, str]:
    """Return the release stated in a config, and a note when it is not there."""
    for pattern in _OBSERVED[product]:
        match = re.search(pattern, content, re.MULTILINE)
        if match and is_full_release(product, match.group(1)):
            return match.group(1), ""
    note = _MISSING[product]
    if product == "paloalto":
        family = re.search(r'<config\b[^>]*\sversion="(\d+\.\d+)', content)
        if family:
            note += f" The release family is {family.group(1)}."
    return None, note
