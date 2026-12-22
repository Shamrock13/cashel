"""Cisco ASA / FTD access-list reading.

Splits each access-list entry into its fields and resolves names, objects,
object-groups, masks and port operators into the shared rule model.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from .models.rules import (
    AddressScope,
    NormalizedRule,
    ServiceScope,
    normalize_protocol,
    port_operator_ranges,
)

PORT_OPERATORS = {"eq", "neq", "lt", "gt", "range"}

ACE_RE = re.compile(
    r"^access-list\s+\S+\s+(?:line\s+\d+\s+)?(?:(?:extended|advanced)\s+)?"
    r"(?:permit|deny|trust)\b",
    re.IGNORECASE,
)

# Qualifiers that narrow the source by identity rather than by address.
_IDENTITY_QUALIFIERS = {
    "user": 2,
    "user-group": 2,
    "object-group-user": 2,
    "security-group": 3,
    "object-group-security": 2,
}


class MalformedEntry(ValueError):
    """An access-list line that is cut off or cannot be read."""


def _known_gap(name: str) -> str:
    """Mark a scope that is understood but has no fixed address (not an error)."""
    return f"@{name}"


def missing_names(names: Iterable[str]) -> list[str]:
    """Unresolved names that point at something absent from the config."""
    return [n for n in names if not n.startswith("@")]


class AsaResolver:
    """Resolves ASA names to address and service scopes, with caching."""

    def __init__(self, context: dict[str, Any] | None):
        ctx = context or {}
        self.network_objects = ctx.get("network_objects", {})
        self.network_groups = ctx.get("network_groups", {})
        self.service_objects = ctx.get("service_objects", {})
        self.service_groups = ctx.get("service_groups", {})
        self.protocol_groups = ctx.get("protocol_groups", {})
        self.names = ctx.get("names", {})
        self._addresses: dict[str, AddressScope] = {}
        self._services: dict[str, ServiceScope] = {}

    # ── Addresses ──────────────────────────────────────────────────────────

    def _ip(self, text: str) -> str:
        return self.names.get(text, text)

    def literal(self, tokens: list[str]) -> AddressScope:
        """Resolve ``any``, ``host X``, ``ip mask`` or an IPv6 prefix."""
        head = tokens[0].lower()
        if head in {"any", "*"}:
            return AddressScope.any()
        if head == "any4":
            return AddressScope.any4()
        if head == "any6":
            return AddressScope.any6()
        parts = tokens[1:2] if head == "host" else tokens[:2]
        text = " ".join(self._ip(p) for p in parts)
        return AddressScope.network(text) or AddressScope.unknown(" ".join(tokens))

    def _object_scope(self, name: str) -> AddressScope:
        for line in self.network_objects[name]["raw_lines"][1:]:
            tokens = line.split()
            if len(tokens) >= 2 and tokens[0] in {"host", "subnet"}:
                return self.literal(tokens if tokens[0] == "host" else tokens[1:])
            if len(tokens) >= 3 and tokens[0] == "range":
                scope = AddressScope.range(self._ip(tokens[1]), self._ip(tokens[2]))
                return scope or AddressScope.unknown(name)
            if tokens and tokens[0] == "fqdn":
                return AddressScope.unknown(_known_gap(f"fqdn {tokens[-1]}"))
        return AddressScope.unknown(name)

    def address(self, name: str, _seen: frozenset[str] = frozenset()) -> AddressScope:
        if name in self._addresses:
            return self._addresses[name]
        if name in _seen:
            return AddressScope()
        seen = _seen | {name}
        if name in self.network_objects:
            scope = self._object_scope(name)
        elif name in self.network_groups:
            scopes = []
            for line in self.network_groups[name]["raw_lines"][1:]:
                tokens = line.split()
                if len(tokens) < 2:
                    continue
                if tokens[0] == "group-object":
                    scopes.append(self.address(tokens[1], seen))
                elif tokens[0] == "network-object":
                    if tokens[1] == "object" and len(tokens) > 2:
                        scopes.append(self.address(tokens[2], seen))
                    else:
                        scopes.append(self.literal(tokens[1:]))
            scope = AddressScope.union(scopes)
        else:
            return AddressScope.unknown(name)
        if not _seen:
            self._addresses[name] = scope
        return scope

    # ── Services ───────────────────────────────────────────────────────────

    @staticmethod
    def service_tokens(tokens: list[str]) -> ServiceScope:
        """Resolve ``tcp destination eq 23``, ``tcp eq 23``, ``ip`` and similar."""
        if not tokens:
            return ServiceScope()
        proto = normalize_protocol(tokens[0])
        rest = [t.lower() for t in tokens[1:]]
        if "destination" in rest:
            rest = rest[rest.index("destination") + 1 :]
        elif "source" in rest:
            rest = []
        if not rest or rest[0] not in PORT_OPERATORS:
            return ServiceScope.of(proto)
        ranges = port_operator_ranges(rest[0], rest[1:3])
        if ranges is None:
            return ServiceScope.unknown(" ".join(tokens))
        return ServiceScope.of(proto, ranges)

    def service(self, name: str, _seen: frozenset[str] = frozenset()) -> ServiceScope:
        if name in self._services:
            return self._services[name]
        if name in _seen:
            return ServiceScope()
        seen = _seen | {name}
        scopes = []
        if name in self.service_objects:
            for line in self.service_objects[name]["raw_lines"][1:]:
                tokens = line.split()
                if tokens and tokens[0] == "service":
                    scopes.append(self.service_tokens(tokens[1:]))
            if not scopes:
                scopes.append(ServiceScope.unknown(name))
        elif name in self.service_groups:
            group = self.service_groups[name]
            proto = group.get("protocol") or "tcp-udp"
            for line in group["raw_lines"][1:]:
                tokens = line.split()
                if len(tokens) < 2:
                    continue
                if tokens[0] == "group-object":
                    scopes.append(self.service(tokens[1], seen))
                elif tokens[0] == "port-object":
                    scopes.append(self.service_tokens([proto, *tokens[1:]]))
                elif tokens[0] == "service-object":
                    if tokens[1] == "object" and len(tokens) > 2:
                        scopes.append(self.service(tokens[2], seen))
                    else:
                        scopes.append(self.service_tokens(tokens[1:]))
        elif name in self.protocol_groups:
            for line in self.protocol_groups[name][1:]:
                tokens = line.split()
                if len(tokens) < 2:
                    continue
                if tokens[0] == "group-object":
                    scopes.append(self.service(tokens[1], seen))
                elif tokens[0] == "protocol-object":
                    scopes.append(ServiceScope.of(tokens[1]))
        else:
            return ServiceScope.unknown(name)
        scope = ServiceScope.union(scopes)
        if not _seen:
            self._services[name] = scope
        return scope


class _Reader:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.tokens[index].lower() if index < len(self.tokens) else ""

    def take(self, count: int = 1) -> list[str]:
        taken = self.tokens[self.pos : self.pos + count]
        if len(taken) < count:
            raise MalformedEntry(" ".join(self.tokens))
        self.pos += count
        return taken


def _read_endpoint(reader: _Reader, resolver: AsaResolver):
    """Return (tokens, scope, interface) for a source or destination."""
    zone = ""
    if reader.peek() == "ifc":
        zone = reader.take(2)[1]
    head = reader.peek()
    if not head:
        raise MalformedEntry(" ".join(reader.tokens))
    if head in {"any", "any4", "any6", "*"}:
        tokens = reader.take()
        return tokens, resolver.literal(tokens), zone
    if head in {"object", "object-group", "object-group-network-service"}:
        tokens = reader.take(2)
        return tokens, resolver.address(tokens[1]), zone
    if head == "interface":
        tokens = reader.take(2)
        return tokens, AddressScope.unknown(_known_gap(f"interface {tokens[1]}")), zone
    if head == "host" or ":" not in head:
        tokens = reader.take(2)
    else:
        tokens = reader.take()  # IPv6 prefix/length is a single token
    return tokens, resolver.literal(tokens), zone


def _read_ports(reader: _Reader, resolver: AsaResolver) -> list[str]:
    head = reader.peek()
    if head in PORT_OPERATORS:
        return reader.take(3 if head == "range" else 2)
    if head in {"object-group", "object"} and reader.pos + 1 < len(reader.tokens):
        name = reader.tokens[reader.pos + 1]
        is_service = name in resolver.service_groups or name in resolver.service_objects
        is_network = name in resolver.network_groups or name in resolver.network_objects
        if is_service and not is_network:
            return reader.take(2)
    return []


def _port_scope(
    protocol: ServiceScope, tokens: list[str], resolver: AsaResolver
) -> ServiceScope:
    """Limit a port-based protocol scope to the given port expression."""
    if not tokens:
        return protocol
    if tokens[0].lower() in PORT_OPERATORS:
        ranges = port_operator_ranges(tokens[0], tokens[1:])
        if ranges is None:
            return ServiceScope.unknown(" ".join(tokens))
        return ServiceScope.union(
            ServiceScope.of(proto, ranges) for proto, _ in protocol.ports
        )
    group = resolver.service(tokens[1])
    limited = [
        ServiceScope.of(proto, group.port_ranges(proto))
        for proto, _ in protocol.ports
        if group.port_ranges(proto)
    ]
    return ServiceScope.union([*limited, ServiceScope(unresolved=group.unresolved)])


def read_ace(line: str, resolver: AsaResolver, vendor: str = "asa") -> dict[str, Any]:
    """Split one access-list entry and build its NormalizedRule.

    Raises MalformedEntry when the line ends before the rule is complete.
    """
    reader = _Reader(line.split())
    reader.take()
    acl_name = reader.take()[0]
    if reader.peek() == "line":
        reader.take(2)
    if reader.peek() in {"extended", "advanced"}:
        reader.take()
    action = reader.take()[0].lower()
    if action == "trust":
        action = "permit"

    protocol = reader.take()
    if protocol[0].lower() in {"object", "object-group"}:
        protocol += reader.take()
        service = resolver.service(protocol[1])
    else:
        service = ServiceScope.of(protocol[0])

    identity = []
    while reader.peek() in _IDENTITY_QUALIFIERS:
        identity += reader.take(_IDENTITY_QUALIFIERS[reader.peek()])

    src_tokens, source, src_zone = _read_endpoint(reader, resolver)
    src_ports = _read_ports(reader, resolver)
    if identity:
        source = AddressScope.unknown(_known_gap(" ".join(identity)))
    while reader.peek() in _IDENTITY_QUALIFIERS:
        reader.take(_IDENTITY_QUALIFIERS[reader.peek()])
    dst_tokens, destination, dst_zone = _read_endpoint(reader, resolver)
    dst_start = reader.pos
    dst_ports = _read_ports(reader, resolver)
    service = _port_scope(service, dst_ports, resolver)

    options = [t.lower() for t in reader.tokens[reader.pos :]]
    logged = "event-log" in options
    if "log" in options:
        after = options[options.index("log") + 1 : options.index("log") + 2]
        logged = after != ["disable"]

    return {
        "acl_name": acl_name,
        "action": action,
        "protocol_tokens": protocol,
        "source_tokens": src_tokens,
        "source_port_tokens": src_ports,
        "destination_tokens": dst_tokens,
        "destination_port_tokens": dst_ports,
        "trailing": " ".join(reader.tokens[dst_start:]),
        "rule": NormalizedRule(
            vendor=vendor,
            policy=acl_name,
            name=line.strip(),
            action="allow" if action == "permit" else "deny",
            source=source,
            destination=destination,
            service=service,
            enabled="inactive" not in options,
            logged=logged,
            raw=line.strip(),
            source_zones=(src_zone,) if src_zone else (),
            destination_zones=(dst_zone,) if dst_zone else (),
        ),
    }
