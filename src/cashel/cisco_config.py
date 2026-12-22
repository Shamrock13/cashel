"""Cisco running configs (ASA and FTD) as lines with their indented children."""

from __future__ import annotations

import re

from ._vendor_helpers import read_config_text


class ConfigLine:
    """One config line. ``children`` are the lines indented directly below it."""

    __slots__ = ("text", "children")

    def __init__(self, text: str) -> None:
        self.text = text
        self.children: list[ConfigLine] = []


class CiscoConfig:
    def __init__(self, path: str) -> None:
        self.lines: list[ConfigLine] = []
        self.acl_read: tuple[list, list] | None = None  # kept by audit_engine
        parents: list[tuple[int, ConfigLine]] = []
        for text in read_config_text(path).splitlines():
            line = ConfigLine(text.rstrip())
            self.lines.append(line)
            stripped = line.text.lstrip()
            if not stripped:
                continue
            indent = len(line.text) - len(stripped)
            if stripped.startswith("!"):
                continue  # a comment neither starts nor ends a block
            while parents and parents[-1][0] >= indent:
                parents.pop()
            if parents:
                parents[-1][1].children.append(line)
            parents.append((indent, line))

    def find_objects(self, pattern: str | re.Pattern) -> list[ConfigLine]:
        """Return the lines that contain a match for *pattern*."""
        search = re.compile(pattern).search
        return [line for line in self.lines if search(line.text)]
