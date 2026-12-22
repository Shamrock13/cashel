"""The saved advisory snapshot: load, refresh, import and export."""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import io
import json
import logging
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from . import feeds
from .errors import FeedError

logger = logging.getLogger(__name__)

SCHEMA = 1
REFRESH_SECONDS = 24 * 3600
RETRY_SECONDS = 3600
STALE_DAYS = 7
# Catches records that another organization later changes to name a firewall.
FULL_DOWNLOAD_DAYS = 90
MAX_UNPACKED_BYTES = 200 * 1024 * 1024

_cache: tuple[tuple, dict] | None = None


def folder() -> str:
    from .. import db

    path = os.environ.get("CASHEL_ADVISORY_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(db.DB_PATH)), "advisories"
    )
    os.makedirs(path, exist_ok=True)
    return path


def snapshot_path() -> str:
    return os.path.join(folder(), "snapshot.json.gz")


def refresh_enabled() -> bool:
    from ..runtime import DEMO_MODE

    setting = os.environ.get("CASHEL_ADVISORY_REFRESH", "1").strip().lower()
    return not DEMO_MODE and setting not in ("0", "false", "no", "off")


# ── Files ─────────────────────────────────────────────────────────────────────


def _digest(snapshot: dict) -> str:
    body = {k: v for k, v in snapshot.items() if k != "digest"}
    packed = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(packed.encode()).hexdigest()


def _replace(path: str, data: bytes) -> None:
    """Write a file so that readers see the old one or the new one, never half."""
    fd, temp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise


def _read(data: bytes) -> dict:
    """Unpack and check a snapshot."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
            text = packed.read(MAX_UNPACKED_BYTES + 1)
        if len(text) > MAX_UNPACKED_BYTES:
            raise FeedError("The advisory file is larger than expected.")
        snapshot = json.loads(text)
        if snapshot["schema"] != SCHEMA:
            raise FeedError("This advisory file is from a different Cashel version.")
        if snapshot["digest"] != _digest(snapshot):
            raise FeedError("The advisory file is damaged: its SHA-256 does not match.")
        for key in ("cve_as_of", "full_download_at", "checked_at", "watched"):
            snapshot[key]
        snapshot["kev"]["entries"]
        if not snapshot["records"]:
            raise FeedError("The advisory file holds no records.")
    except FeedError:
        raise
    except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
        raise FeedError("This is not a Cashel advisory file.") from exc
    return snapshot


def load() -> dict | None:
    """Return the current snapshot, or None when there is none yet."""
    global _cache
    path = snapshot_path()
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return None
    key = (path, info.st_mtime_ns, info.st_size, info.st_ino)
    if _cache is None or _cache[0] != key:
        with open(path, "rb") as handle:
            _cache = (key, _read(handle.read()))
    return _cache[1]


def _save(snapshot: dict) -> dict:
    snapshot["schema"] = SCHEMA
    snapshot["digest"] = _digest(snapshot)
    _replace(snapshot_path(), gzip.compress(json.dumps(snapshot).encode(), mtime=0))
    return snapshot


def _status_path() -> str:
    return os.path.join(folder(), "status.json")


def _last_attempt() -> dict:
    try:
        with open(_status_path(), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def _record_attempt(error: str) -> None:
    data = {"attempted_at": time.time(), "error": error}
    _replace(_status_path(), json.dumps(data).encode())


# ── Refreshing ────────────────────────────────────────────────────────────────


def days_since(stamp: str) -> float:
    then = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - then).total_seconds() / 86400


def _check_not_older(source: str, new: str, current: str) -> None:
    """Refuse data from before what is already here."""
    if new < current:
        raise FeedError(f"{source} went back from {current} to {new}")


def _download(current: dict | None) -> dict:
    kev = feeds.fetch_kev()
    if current:
        _check_not_older(
            "The CISA catalog", kev["released"], current["kev"]["released"]
        )
    checked_at = feeds.now()
    # Some kept records come from other authorities. Follow those as well, also
    # after a withdrawal, or a revision would be missed until the next full list.
    watched = {*current["watched"], *current["records"]} if current else set()
    changes = None
    if current and days_since(current["full_download_at"]) < FULL_DOWNLOAD_DAYS:
        changes = feeds.fetch_changes(current["cve_as_of"], watched)
    if current is None or changes is None:
        records, vendor_ids, as_of = feeds.fetch_all_records()
        watched |= {*vendor_ids, *records}
        if current and len(records) < len(current["records"]) * 0.9:
            raise FeedError(
                f"The new CVE list has {len(records)} firewall records, down from "
                f"{len(current['records'])}, so it was not used"
            )
        full_download_at = checked_at
    else:
        updates, as_of = changes
        records = dict(current["records"])
        for cve, (is_watched, record) in updates.items():
            if is_watched or record:
                watched.add(cve)
            if record:
                records[cve] = record
            else:
                records.pop(cve, None)
        full_download_at = current["full_download_at"]
    if current:
        _check_not_older("The CVE list", as_of, current["cve_as_of"])
    return {
        "cve_source": feeds.CVE_REPOSITORY,
        "cve_as_of": as_of,
        "full_download_at": full_download_at,
        "checked_at": checked_at,
        "watched": sorted(watched),
        "records": records,
        "kev": kev,
    }


@contextmanager
def _lock(wait: bool):
    """Let one process refresh at a time. Yields False when another one is."""
    with open(os.path.join(folder(), "lock"), "w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


def refresh() -> bool:
    """Download new data now. Returns False if a refresh is already running.

    On failure the last good snapshot stays in use and FeedError is raised.
    """
    with _lock(wait=False) as locked:
        if not locked:
            return False
        try:
            _save(_download(load()))
        except FeedError as exc:
            _record_attempt(exc.message)
            raise
        except Exception as exc:
            message = "The advisory refresh failed. The server log has the details."
            _record_attempt(message)
            raise FeedError(message) from exc
        _record_attempt("")
        return True


def refresh_in_background() -> threading.Thread:
    """Refresh without holding up the caller. Failures go to status()."""

    def work() -> None:
        try:
            if refresh():
                logger.info("Advisory data refreshed")
        except FeedError:
            logger.warning("Advisory refresh failed", exc_info=True)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    return thread


def refresh_due() -> bool:
    if not refresh_enabled():
        return False
    last = _last_attempt()
    wait = RETRY_SECONDS if last.get("error") else REFRESH_SECONDS
    return time.time() - last.get("attempted_at", 0) >= wait


def refreshing() -> bool:
    with _lock(wait=False) as locked:
        return not locked


def import_file(data: bytes) -> dict:
    """Use a snapshot exported from another Cashel server."""
    snapshot = _read(data)
    with _lock(wait=True):
        current = load()
        if current and (
            snapshot["checked_at"] < current["checked_at"]
            or snapshot["cve_as_of"] < current["cve_as_of"]
        ):
            raise FeedError("This file is older than the advisory data already here.")
        _replace(snapshot_path(), data)
    return snapshot


def status() -> dict:
    """Describe the data for operators."""
    last = _last_attempt()
    result = {
        "refresh_enabled": refresh_enabled(),
        "refreshing": refreshing(),
        "last_error": last.get("error", ""),
        "available": False,
    }
    try:
        snapshot = load()
    except FeedError as exc:
        return {**result, "last_error": exc.message}
    if snapshot is None:
        return result
    age = days_since(snapshot["checked_at"])
    return {
        **result,
        "available": True,
        "records": len(snapshot["records"]),
        "checked_at": snapshot["checked_at"],
        "cve_as_of": snapshot["cve_as_of"],
        "kev_version": snapshot["kev"]["version"],
        "kev_released": snapshot["kev"]["released"],
        "digest": snapshot["digest"],
        "age_days": round(age, 1),
        "stale": age > STALE_DAYS,
    }
