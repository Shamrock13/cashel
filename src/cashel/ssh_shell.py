"""Interactive SSH shell that reads until the device prompt comes back.

A pause in the output is never taken as the end of a command. If the prompt does
not return, the read fails, so a partial config is not audited as a whole one.
"""

from __future__ import annotations

import re
import time

_CHUNK = 65536
_POLL = 0.05
MAX_BYTES = 50 * 1024 * 1024  # twice the largest config that can be uploaded
_QUIET = 1.0  # seconds of silence before a line is accepted as the first prompt

_PAGER_RE = re.compile(r"(?:<--- More --->|--More--|---\(more[^)\n]*\)---)[ \r]*$")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[=>]|\][^\x07]*\x07)")
_ERASE_RE = re.compile(r"\r +\r|\x08+ +\x08+")
# "fw/act# ", "FGT (global) # ", "user@host(active)> ", or the bare FTD "> ".
_PROMPT_RE = re.compile(r"^(?:[\w\[][^\r\n]{0,120}?)?[#>$%] ?$")
_PASSWORD_RE = re.compile(r"password: ?$", re.IGNORECASE)
_ACCEPT_RE = re.compile(r"press 'a' to accept|\(yes/no\)", re.IGNORECASE)


class DeviceReadError(RuntimeError):
    """The device did not answer in full."""


class ReadLimit:
    """Ends a read that runs too long or too large, even while data keeps coming."""

    def __init__(self, max_seconds: float):
        self._max_seconds = max_seconds
        self._deadline = time.monotonic() + max_seconds
        self._received = 0

    def check(self, what: str, received: int = 0) -> None:
        self._received += received
        if time.monotonic() > self._deadline:
            raise DeviceReadError(
                f"Timed out {what} after {self._max_seconds:g} seconds. The output "
                "may be incomplete and was not audited."
            )
        if self._received > MAX_BYTES:
            raise DeviceReadError(
                f"The device sent more than {MAX_BYTES // 1024 // 1024} MB {what}, "
                "so the read was stopped and nothing was audited."
            )


def _clean(text: str) -> str:
    text = _ERASE_RE.sub("", _ANSI_RE.sub("", text))
    return text.replace("\r", "")


class DeviceShell:
    def __init__(self, channel, idle_timeout: float = 30, max_seconds: float = 90):
        self._channel = channel
        self._idle_timeout = idle_timeout
        self._limit = ReadLimit(max_seconds)
        self.prompt = ""
        self._base = ""
        self._prompt_re = _PROMPT_RE
        self._login()

    # ── Reading ───────────────────────────────────────────────────────────────

    def _read(self, done, what: str) -> str:
        """Collect output until ``done(last_line, quiet_seconds)`` is true."""
        pages: list[str] = []  # finished pages, already cut at the pager
        parts: list[str] = []
        tail = ""
        pending = b""
        last_data = time.monotonic()
        while True:
            self._limit.check(what)
            now = time.monotonic()
            if self._channel.recv_ready():
                chunk = self._channel.recv(_CHUNK)
                if not chunk:
                    raise DeviceReadError(f"The device closed the session {what}.")
                self._limit.check(what, len(chunk))
                last_data = now
                pending += chunk
                # Keep a character split across two packets for the next read.
                text = pending.decode("utf-8", errors="ignore")
                pending = _incomplete_utf8(pending)
                parts.append(text)
                tail = (tail + text)[-2000:]
                if pager := _PAGER_RE.search(_ANSI_RE.sub("", tail)):
                    joined = _ANSI_RE.sub("", "".join(parts))
                    pages.append(joined[: joined.rindex(pager.group(0))])
                    parts = []
                    tail = ""
                    self._channel.send(" ")
                continue
            last_line = _clean(tail).rsplit("\n", 1)[-1]
            if done(last_line, now - last_data):
                return _clean("".join(pages + parts))
            if self._channel.closed or self._channel.exit_status_ready():
                if not self._channel.recv_ready():
                    raise DeviceReadError(f"The device closed the session {what}.")
            elif now - last_data > self._idle_timeout:
                raise DeviceReadError(
                    f"Timed out {what}. The device prompt did not come back, so "
                    "the output may be incomplete and was not audited."
                )
            time.sleep(_POLL)

    def _find_prompt(self, what: str) -> None:
        output = self._read(
            lambda line, quiet: bool(_PROMPT_RE.match(line)) and quiet >= _QUIET, what
        )
        self._set_prompt(output)

    def _set_prompt(self, output: str) -> None:
        self.prompt = output.rsplit("\n", 1)[-1].strip()
        # The part in brackets changes with the mode or the failover state.
        self._base = re.sub(r"(?: ?\([^)]*\)|/\w+)*[#>$%]$", "", self.prompt)
        self._prompt_re = re.compile(
            re.escape(self._base) + r"(?: ?\([^)\n]*\)|/\w+)* ?[#>$%] ?$"
        )

    def _login(self) -> None:
        def ready(line: str, quiet: float) -> bool:
            return quiet >= _QUIET and bool(
                _PROMPT_RE.match(line) or _ACCEPT_RE.search(line)
            )

        what = "waiting for the device prompt"
        output = self._read(ready, what)
        last = output.rsplit("\n", 1)[-1]
        if _ACCEPT_RE.search(last):
            self._channel.send("a" if "'a'" in last else "yes\n")
            self._find_prompt(what)
            return
        self._set_prompt(output)

    def _at_prompt(self, line: str, quiet: float) -> bool:
        if not self._base:
            return line.strip() == self.prompt and quiet >= 0.3
        return quiet >= 0.3 and bool(self._prompt_re.match(line))

    # ── Commands ──────────────────────────────────────────────────────────────

    def run(self, command: str) -> str:
        """Run a command and return its output without the echo and prompt."""
        self._channel.send(command + "\n")
        output = self._read(self._at_prompt, f"reading '{command}'")
        body, _, prompt = output.rpartition("\n")
        self.prompt = prompt.strip()
        first, newline, rest = body.partition("\n")
        return (
            rest if command in first and newline else ("" if command in first else body)
        )

    def change_mode(self, command: str) -> None:
        """Run a command after which the prompt may look different."""
        self._channel.send(command + "\n")
        self._find_prompt(f"after '{command}'")

    def enable(self, password: str) -> None:
        """Enter ASA privileged mode, or say clearly why it is not possible."""
        self._channel.send("enable\n")

        def answered(line: str, quiet: float) -> bool:
            return bool(_PASSWORD_RE.search(line)) or self._at_prompt(line, quiet)

        output = self._read(answered, "entering enable mode")
        if _PASSWORD_RE.search(output):
            self._channel.send(password + "\n")
            output = self._read(answered, "entering enable mode")
        self.prompt = output.rsplit("\n", 1)[-1].strip()
        if not self.prompt.endswith("#"):
            raise DeviceReadError(
                "The device refused enable mode. Set the enable password for this "
                "connection, or use an account that logs in with privilege 15."
            )


def _incomplete_utf8(data: bytes) -> bytes:
    """Return the start of a multi-byte character cut off at the end of *data*."""
    for size in range(1, min(4, len(data)) + 1):
        byte = data[-size]
        if byte & 0xC0 == 0x80:
            continue
        needed = 4 if byte >= 0xF0 else 3 if byte >= 0xE0 else 2 if byte >= 0xC0 else 1
        return data[-size:] if needed > size else b""
    return b""
