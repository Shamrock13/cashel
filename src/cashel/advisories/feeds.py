"""Download and check the public CVE and known-exploited data.

Only three official HTTPS hosts are contacted, and nothing about the audited
firewalls is sent. A download that fails any check raises ``FeedError`` and
leaves the saved snapshot untouched.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import socket
import ssl
import tarfile
import textwrap
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .errors import FeedError
from .versions import PRODUCTS

CVE_REPOSITORY = "https://github.com/CVEProject/cvelistV5"
CVE_ARCHIVE_URL = f"{CVE_REPOSITORY}/archive/refs/heads/main.tar.gz"
CVE_RAW_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
CVE_LOG_URL = f"{CVE_RAW_URL}/deltaLog.json"
KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
_HOSTS = {"github.com", "codeload.github.com", "raw.githubusercontent.com"}
_VENDOR_CNAS = {"cisco", "fortinet", "palo_alto"}

_CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,})")
_MAX_FILE = 200 * 1024 * 1024
_MAX_RECORD = 20 * 1024 * 1024
_MIN_RECORDS = 100_000  # the full list has more than 450,000


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── HTTPS ─────────────────────────────────────────────────────────────────────


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in _HOSTS:
        raise FeedError(f"Refused to download from {url}")


class _OfficialRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _reason(exc: Exception) -> str:
    """Say why a download failed. The full error is in the log."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"the server answered with HTTP {exc.code}"
    cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(cause, ssl.SSLError):
        return "the secure connection was not accepted"
    if isinstance(cause, socket.gaierror):
        return "the host name could not be looked up"
    if isinstance(cause, TimeoutError):
        return "the connection timed out"
    if isinstance(cause, ConnectionRefusedError):
        return "the connection was refused"
    return "the connection failed or was cut off"


def _open(url: str, timeout: int = 60):
    _check_url(url)
    request = urllib.request.Request(
        url, headers={"User-Agent": "cashel", "Accept-Encoding": "gzip"}
    )
    opener = urllib.request.build_opener(_OfficialRedirects)
    try:
        return opener.open(request, timeout=timeout)
    except (OSError, urllib.error.URLError) as exc:
        raise FeedError(f"Could not download {url}: {_reason(exc)}") from exc


def _get(url: str, limit: int = _MAX_FILE) -> bytes:
    try:
        with _open(url) as response:
            packed = response.headers.get("Content-Encoding") == "gzip"
            stream = gzip.GzipFile(fileobj=response) if packed else response
            data = stream.read(limit + 1)
    except (OSError, EOFError) as exc:
        raise FeedError(f"Could not download {url}: {_reason(exc)}") from exc
    if len(data) > limit:
        raise FeedError(f"{url} is larger than expected")
    return data


def _get_json(url: str):
    try:
        return json.loads(_get(url))
    except ValueError as exc:
        raise FeedError(f"{url} is not valid JSON") from exc


# ── CVE records ───────────────────────────────────────────────────────────────


def record_url(cve: str) -> str:
    match = _CVE_ID.fullmatch(cve)
    if not match:
        raise FeedError(f"Not a CVE ID: {cve!r}")
    year, number = match.groups()
    return f"{CVE_RAW_URL}/{year}/{number[:-3]}xxx/{cve}.json"


def _severity(cna: dict, adp: list[dict]) -> tuple[str, float | None]:
    for container in (cna, *adp):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            for metric in container.get("metrics", []):
                if isinstance(score := metric.get(key), dict):
                    return (
                        str(score.get("baseSeverity", "")).upper(),
                        score.get("baseScore"),
                    )
    return "", None


def _advisory_url(references: list[dict]) -> str:
    urls = [r["url"] for r in references if str(r.get("url", "")).startswith("http")]
    official = r"//(?:[\w-]+\.)*(?:cisco|fortinet|fortiguard|paloaltonetworks)\.com/"
    return next((u for u in urls if re.search(official, u)), urls[0] if urls else "")


def _english(items: list[dict]) -> str:
    return "\n".join(
        str(i.get("value", "")).strip()
        for i in items
        if str(i.get("lang", "en")).startswith("en")
    )


def _title(cna: dict) -> str:
    """Fortinet has no titles, and starts descriptions with a long version list."""
    title = cna.get("title") or re.sub(
        r"\bin Forti.*?\s(?=(?:allows?|may allow|could allow)\b)",
        "in FortiOS ",
        _english(cna.get("descriptions", [])).split("\n")[0],
    )
    return textwrap.shorten(str(title), 300, placeholder="\u2026")


def read_record(cve: str, raw: bytes, retrieved_at: str) -> tuple[bool, dict | None]:
    """Check one CVE file. Returns (assigned by a firewall vendor, kept record)."""
    try:
        data = json.loads(raw)
        meta = data["cveMetadata"]
        if data["dataType"] != "CVE_RECORD" or meta["cveId"] != cve:
            raise ValueError("wrong record")
        watched = meta.get("assignerShortName") in _VENDOR_CNAS
        if meta["state"] != "PUBLISHED":
            return watched, None
        cna = data["containers"]["cna"]
        products = {
            key: blocks
            for key, product in PRODUCTS.items()
            if (
                blocks := [
                    {
                        k: block[k]
                        for k in ("product", "platforms", "defaultStatus", "versions")
                        if k in block
                    }
                    for block in cna.get("affected", [])
                    if product.names.search(str(block.get("product", "")))
                ]
            )
        }
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"{cve} is not a valid CVE record") from exc
    if not products:
        return watched, None
    severity, score = _severity(cna, data["containers"].get("adp", []))
    return watched, {
        "title": _title(cna),
        "severity": severity,
        "score": score,
        "published": meta.get("datePublished", ""),
        "updated": meta.get("dateUpdated", ""),
        "advisory_url": _advisory_url(cna.get("references", [])),
        "conditions": _english(cna.get("configurations", [])),
        "solution": _english(cna.get("solutions", []))[:4000],
        "products": products,
        "source_url": record_url(cve),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "retrieved_at": retrieved_at,
    }


def fetch_all_records() -> tuple[dict, list[str], str]:
    """Read the whole CVE list as a stream, keeping only supported firewalls.

    Returns (records, IDs assigned by firewall vendors, time of the list).
    """
    retrieved_at = now()
    # Taken first: a change made during the download is then fetched next time.
    as_of = _read_log()[0]["fetchTime"]
    records: dict[str, dict] = {}
    watched: list[str] = []
    seen = 0
    wanted = re.compile(
        "|".join(
            [p.names.pattern for p in PRODUCTS.values()] + list(_VENDOR_CNAS)
        ).encode(),
        re.IGNORECASE,
    )
    try:
        with (
            _open(CVE_ARCHIVE_URL) as response,
            gzip.GzipFile(fileobj=response) as unpacked,
            tarfile.open(fileobj=unpacked, mode="r|") as archive,
        ):
            for member in archive:
                name = member.name.rsplit("/", 1)[-1].removesuffix(".json")
                if not member.isfile() or not _CVE_ID.fullmatch(name):
                    continue
                seen += 1
                if member.size > _MAX_RECORD:
                    raise FeedError(f"{name} is larger than expected")
                handle = archive.extractfile(member)
                raw = handle.read() if handle else b""
                if not wanted.search(raw):
                    continue
                is_watched, record = read_record(name, raw, retrieved_at)
                if is_watched:
                    watched.append(name)
                if record:
                    records[name] = record
            # gzip checks its length and checksum only at the very end. Without
            # this, a download that was cut off could pass for the whole list.
            while unpacked.read(1 << 20):
                pass
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise FeedError(f"The CVE list download failed: {_reason(exc)}") from exc
    if seen < _MIN_RECORDS:
        raise FeedError(f"The CVE list has only {seen} records, so it is incomplete")
    return records, watched, as_of


def _read_log() -> list[dict]:
    log = _get_json(CVE_LOG_URL)
    if not isinstance(log, list) or not log:
        raise FeedError("The CVE change list is empty or has changed format")
    try:
        return sorted(log, key=lambda batch: batch["fetchTime"], reverse=True)
    except (KeyError, TypeError) as exc:
        raise FeedError("The CVE change list has changed format") from exc


def fetch_changes(as_of: str, watched: set[str]) -> tuple[dict, str] | None:
    """Fetch records changed since *as_of*, or None if the log starts later.

    Returns ({CVE ID: (watched, record or None)}, time of the newest change).
    """
    log = _read_log()
    if log[-1]["fetchTime"] > as_of:
        return None
    wanted: set[str] = set()
    try:
        for batch in log:
            if batch["fetchTime"] <= as_of:
                break
            wanted.update(item["cveId"] for item in batch.get("new", []))
            # Other vendors' records change by the thousand. They are of no use.
            wanted.update(
                item["cveId"]
                for item in batch.get("updated", [])
                if item["cveId"] in watched
            )
    except (KeyError, TypeError) as exc:
        raise FeedError("The CVE change list has changed format") from exc

    def fetch(cve: str):
        retrieved_at = now()
        return cve, read_record(cve, _get(record_url(cve), _MAX_RECORD), retrieved_at)

    with ThreadPoolExecutor(8) as pool:
        return dict(pool.map(fetch, sorted(wanted))), log[0]["fetchTime"]


# ── CISA known exploited vulnerabilities ──────────────────────────────────────


def fetch_kev() -> dict:
    raw = _get(KEV_URL)
    try:
        catalog = json.loads(raw)
        items = catalog["vulnerabilities"]
        if catalog["count"] != len(items) or len(items) < 1000:
            raise ValueError("the entry count is wrong")
        entries = {
            item["cveID"]: {
                "date_added": item["dateAdded"],
                "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
            }
            for item in items
        }
        return {
            "version": catalog["catalogVersion"],
            "released": catalog["dateReleased"],
            "source_url": KEV_URL,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "retrieved_at": now(),
            "entries": entries,
        }
    except (ValueError, KeyError, TypeError) as exc:
        raise FeedError("The CISA catalog failed its checks") from exc
