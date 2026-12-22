"""Shared firewall rule model: real address ranges and real port ranges.

Vendor parsers translate their own syntax into these types so that checks ask
"does this rule reach every address?" or "does this rule allow tcp/23?" instead
of comparing spellings such as ``any``, ``0.0.0.0 0.0.0.0`` or ``eq telnet``.

Names that cannot be resolved are kept in ``unresolved``. A scope never claims
coverage it cannot prove, and the caller can report the gap.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

Range = tuple[int, int]

_V4_MAX = 2**32 - 1
_V6_MAX = 2**128 - 1
PORT_MAX = 65535

# A scope this large is open in practice: half of IPv4, or an IPv6 /3 (2000::/3
# is the whole public IPv6 internet). This also catches 0.0.0.0/1 + 128.0.0.0/1.
_V4_BROAD = 2**31
_V6_BROAD = 2**125


def _merge(ranges: Iterable[Range]) -> tuple[Range, ...]:
    merged: list[Range] = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def _invert(ranges: Iterable[Range], maximum: int) -> tuple[Range, ...]:
    out: list[Range] = []
    cursor = 0
    for lo, hi in _merge(ranges):
        if lo > cursor:
            out.append((cursor, lo - 1))
        cursor = hi + 1
    if cursor <= maximum:
        out.append((cursor, maximum))
    return tuple(out)


def _contains(outer: tuple[Range, ...], inner: tuple[Range, ...]) -> bool:
    return all(any(lo >= a and hi <= b for a, b in outer) for lo, hi in inner)


def _size(ranges: tuple[Range, ...]) -> int:
    return sum(hi - lo + 1 for lo, hi in ranges)


@dataclass(frozen=True)
class AddressScope:
    """A set of IPv4 and IPv6 addresses."""

    v4: tuple[Range, ...] = ()
    v6: tuple[Range, ...] = ()
    unresolved: tuple[str, ...] = ()

    @classmethod
    def any(cls) -> AddressScope:
        return cls(((0, _V4_MAX),), ((0, _V6_MAX),))

    @classmethod
    def any4(cls) -> AddressScope:
        return cls(v4=((0, _V4_MAX),))

    @classmethod
    def any6(cls) -> AddressScope:
        return cls(v6=((0, _V6_MAX),))

    @classmethod
    def unknown(cls, name: str) -> AddressScope:
        return cls(unresolved=(name,))

    @classmethod
    def network(cls, text: str) -> AddressScope | None:
        """Parse ``ip``, ``ip/len``, ``ip/mask`` or ``ip mask``."""
        value = "/".join(str(text).split())
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        pair = ((int(net.network_address), int(net.broadcast_address)),)
        return cls(v4=pair) if net.version == 4 else cls(v6=pair)

    @classmethod
    def range(cls, start: str, end: str) -> AddressScope | None:
        try:
            lo, hi = ipaddress.ip_address(start), ipaddress.ip_address(end)
        except ValueError:
            return None
        if lo.version != hi.version or int(lo) > int(hi):
            return None
        pair = ((int(lo), int(hi)),)
        return cls(v4=pair) if lo.version == 4 else cls(v6=pair)

    @classmethod
    def union(cls, scopes: Iterable[AddressScope]) -> AddressScope:
        items = list(scopes)
        return cls(
            _merge(r for s in items for r in s.v4),
            _merge(r for s in items for r in s.v6),
            tuple(dict.fromkeys(n for s in items for n in s.unresolved)),
        )

    def negate(self) -> AddressScope:
        """Every address outside this scope.

        A rule negating only IPv4 objects is read as an IPv4 rule, so excluding
        10.0.0.0/8 does not become "all of IPv6".
        """
        if self.v6 and not self.v4:
            return AddressScope(
                v6=_invert(self.v6, _V6_MAX), unresolved=self.unresolved
            )
        return AddressScope(
            _invert(self.v4, _V4_MAX),
            _invert(self.v6, _V6_MAX) if self.v6 else (),
            self.unresolved,
        )

    def subtract(self, other: AddressScope) -> AddressScope:
        return AddressScope(
            _invert((*_invert(self.v4, _V4_MAX), *other.v4), _V4_MAX),
            _invert((*_invert(self.v6, _V6_MAX), *other.v6), _V6_MAX),
            tuple(dict.fromkeys(self.unresolved + other.unresolved)),
        )

    @property
    def is_any(self) -> bool:
        """True when the scope covers all of IPv4 or all of IPv6."""
        return self.v4 == ((0, _V4_MAX),) or self.v6 == ((0, _V6_MAX),)

    @property
    def is_broad(self) -> bool:
        """True when the scope is open in practice, even if not literally any."""
        return _size(self.v4) >= _V4_BROAD or _size(self.v6) >= _V6_BROAD

    def covers(self, other: AddressScope) -> bool:
        """True only when every address in ``other`` is provably in this scope."""
        if not _contains(self.v4, other.v4) or not _contains(self.v6, other.v6):
            return False
        everything = self == AddressScope.any()
        return everything or set(other.unresolved) <= set(self.unresolved)


def _blocks(lo: int, hi: int, bits: int) -> Iterable[tuple[int, int]]:
    """Split a range into aligned blocks, as (host bits, block number)."""
    while lo <= hi:
        size = min((lo & -lo).bit_length() - 1 if lo else bits, bits)
        while (1 << size) > hi - lo + 1:
            size -= 1
        yield size, lo >> size
        lo += 1 << size


class ScopeIndex:
    """Finds the scopes that could cover another one.

    Comparing every pair of rules takes minutes for a policy with thousands of
    them. A scope that covers another one holds its first address, or one of its
    unresolved names, so only those need the full ``covers`` test.
    """

    def __init__(self) -> None:
        self._found: dict[tuple, list[int]] = {}
        self._sizes: dict[str, set[int]] = {"v4": set(), "v6": set()}

    def add(self, position: int, scope: AddressScope) -> None:
        for family, ranges, bits in (("v4", scope.v4, 32), ("v6", scope.v6, 128)):
            for lo, hi in ranges:
                for size, number in _blocks(lo, hi, bits):
                    self._sizes[family].add(size)
                    key = (family, size, number)
                    self._found.setdefault(key, []).append(position)
        names = ("*",) if scope == AddressScope.any() else scope.unresolved
        for name in dict.fromkeys(names):
            self._found.setdefault(("name", name), []).append(position)

    def candidates(self, scope: AddressScope) -> list[list[int]] | None:
        """Positions that may cover *scope*, or None when all of them may."""
        keys: list[tuple]
        if scope.v4 or scope.v6:
            family, ranges = ("v4", scope.v4) if scope.v4 else ("v6", scope.v6)
            first = ranges[0][0]
            keys = [(family, size, first >> size) for size in self._sizes[family]]
        elif scope.unresolved:
            keys = [("name", scope.unresolved[0]), ("name", "*")]
        else:
            return None
        return [self._found[key] for key in keys if key in self._found]


# Port names shared by the vendor CLIs.
PORT_NAMES: dict[str, int] = {
    "aol": 5190,
    "bgp": 179,
    "biff": 512,
    "bootpc": 68,
    "bootps": 67,
    "chargen": 19,
    "cifs": 3020,
    "citrix-ica": 1494,
    "cmd": 514,
    "ctiqbe": 2748,
    "daytime": 13,
    "discard": 9,
    "dnsix": 195,
    "domain": 53,
    "echo": 7,
    "exec": 512,
    "finger": 79,
    "ftp": 21,
    "ftp-data": 20,
    "gopher": 70,
    "h323": 1720,
    "hostname": 101,
    "http": 80,
    "https": 443,
    "ident": 113,
    "imap4": 143,
    "irc": 194,
    "isakmp": 500,
    "kerberos": 88,
    "klogin": 543,
    "kshell": 544,
    "ldap": 389,
    "ldaps": 636,
    "login": 513,
    "lotusnotes": 1352,
    "lpd": 515,
    "mobile-ip": 434,
    "nameserver": 42,
    "netbios-dgm": 138,
    "netbios-ns": 137,
    "netbios-ssn": 139,
    "nfs": 2049,
    "nntp": 119,
    "ntp": 123,
    "pcanywhere-data": 5631,
    "pcanywhere-status": 5632,
    "pim-auto-rp": 496,
    "pop2": 109,
    "pop3": 110,
    "pptp": 1723,
    "radius": 1645,
    "radius-acct": 1646,
    "rip": 520,
    "rsh": 514,
    "rtsp": 554,
    "secureid-udp": 5510,
    "sip": 5060,
    "smtp": 25,
    "snmp": 161,
    "snmptrap": 162,
    "sqlnet": 1521,
    "ssh": 22,
    "sunrpc": 111,
    "syslog": 514,
    "tacacs": 49,
    "talk": 517,
    "telnet": 23,
    "tftp": 69,
    "time": 37,
    "uucp": 540,
    "vxlan": 4789,
    "who": 513,
    "whois": 43,
    "www": 80,
    "xdmcp": 177,
}

_PROTOCOL_NUMBERS = {
    "0": "ip",
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmp6",
    "132": "sctp",
}


def normalize_protocol(value: str) -> str:
    text = str(value).strip().lower()
    return _PROTOCOL_NUMBERS.get(text, text)


def parse_port(value: str) -> int | None:
    text = str(value).strip().lower()
    port = int(text) if text.isdigit() else PORT_NAMES.get(text)
    return port if port is not None and 0 <= port <= PORT_MAX else None


def parse_port_list(text: str) -> tuple[Range, ...] | None:
    """Parse ``80``, ``20-25`` or a comma/space separated list of either."""
    ranges: list[Range] = []
    for part in filter(None, re.split(r"[,\s]+", str(text).strip())):
        lo_text, _, hi_text = part.partition("-")
        lo = parse_port(lo_text)
        hi = parse_port(hi_text) if hi_text else lo
        if lo is None or hi is None or lo > hi:
            return None
        ranges.append((lo, hi))
    return _merge(ranges) if ranges else None


def port_operator_ranges(operator: str, ports: list[str]) -> tuple[Range, ...] | None:
    """Resolve a Cisco port operator (eq, neq, lt, gt, range) to port ranges."""
    values = [parse_port(p) for p in ports]
    if not values or any(v is None for v in values):
        return None
    first = values[0]
    assert first is not None
    op = operator.lower()
    if op == "eq":
        return ((first, first),)
    if op == "neq":
        return _invert(((first, first),), PORT_MAX)
    if op == "lt":
        return ((0, first - 1),) if first > 0 else ()
    if op == "gt":
        return ((first + 1, PORT_MAX),) if first < PORT_MAX else ()
    if op == "range" and len(values) > 1 and values[1] is not None:
        return ((min(first, values[1]), max(first, values[1])),)
    return None


_ALL_PORTS: tuple[Range, ...] = ((0, PORT_MAX),)


@dataclass(frozen=True)
class ServiceScope:
    """Protocols and destination ports a rule matches.

    ``ports`` maps a port-based protocol to its ranges. ``protocols`` holds
    protocols matched as a whole, such as icmp or esp.
    """

    all: bool = False
    ports: tuple[tuple[str, tuple[Range, ...]], ...] = ()
    protocols: tuple[str, ...] = ()
    unresolved: tuple[str, ...] = ()

    @classmethod
    def any(cls) -> ServiceScope:
        return cls(all=True)

    @classmethod
    def unknown(cls, name: str) -> ServiceScope:
        return cls(unresolved=(name,))

    @classmethod
    def of(cls, protocol: str, ranges: Iterable[Range] | None = None) -> ServiceScope:
        proto = normalize_protocol(protocol)
        if proto in {"ip", "any", "*"}:
            return cls.any()
        if proto == "tcp-udp":
            return cls.union([cls.of("tcp", ranges), cls.of("udp", ranges)])
        if proto in {"tcp", "udp", "sctp"}:
            merged = _ALL_PORTS if ranges is None else _merge(ranges)
            return cls(ports=((proto, merged),)) if merged else cls()
        return cls(protocols=(proto,))

    @classmethod
    def union(cls, scopes: Iterable[ServiceScope]) -> ServiceScope:
        items = list(scopes)
        ports: dict[str, list[Range]] = {}
        for scope in items:
            for proto, ranges in scope.ports:
                ports.setdefault(proto, []).extend(ranges)
        return cls(
            any(s.all for s in items),
            tuple((p, _merge(r)) for p, r in sorted(ports.items())),
            tuple(sorted({p for s in items for p in s.protocols})),
            tuple(dict.fromkeys(n for s in items for n in s.unresolved)),
        )

    def negate(self) -> ServiceScope:
        if self.all:
            return ServiceScope()
        mine = dict(self.ports)
        inverted = {
            proto: _invert(mine.get(proto, ()), PORT_MAX) for proto in ("tcp", "udp")
        }
        return ServiceScope(
            ports=tuple((p, r) for p, r in inverted.items() if r),
            unresolved=self.unresolved,
        )

    def port_ranges(self, protocol: str) -> tuple[Range, ...]:
        return _ALL_PORTS if self.all else dict(self.ports).get(protocol, ())

    def allows(self, protocol: str, port: int) -> bool:
        return any(lo <= port <= hi for lo, hi in self.port_ranges(protocol))

    def is_full(self, protocol: str) -> bool:
        """True when every port of the protocol is matched (port 0 is ignored)."""
        return _contains(self.port_ranges(protocol), ((1, PORT_MAX),))

    def covers(self, other: ServiceScope) -> bool:
        if self.all:
            return True
        if other.all or not set(other.unresolved) <= set(self.unresolved):
            return False
        return set(other.protocols) <= set(self.protocols) and all(
            _contains(self.port_ranges(proto), ranges) for proto, ranges in other.ports
        )


@dataclass(frozen=True)
class NormalizedRule:
    """One firewall rule in vendor-neutral terms."""

    vendor: str
    policy: str
    name: str
    action: str  # "allow" or "deny"
    source: AddressScope
    destination: AddressScope
    service: ServiceScope
    enabled: bool = True
    logged: bool = False
    raw: str = ""
    # Zones or interfaces. Empty means the vendor or rule does not restrict them.
    source_zones: tuple[str, ...] = field(default=())
    destination_zones: tuple[str, ...] = field(default=())

    @property
    def any_to_any(self) -> bool:
        return self.source.is_broad and self.destination.is_broad

    @property
    def unresolved(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                self.source.unresolved
                + self.destination.unresolved
                + self.service.unresolved
            )
        )


# Remote administration services that should never be open to every source.
MANAGEMENT_PORTS: tuple[tuple[str, int, str], ...] = (
    ("tcp", 22, "SSH"),
    ("tcp", 3389, "RDP"),
    ("tcp", 5900, "VNC"),
    ("tcp", 5985, "WinRM"),
    ("tcp", 5986, "WinRM"),
    ("udp", 161, "SNMP"),
)


def exposed_management_services(service: ServiceScope) -> list[str]:
    """Names of remote administration services matched by a service scope."""
    return list(
        dict.fromkeys(
            label
            for proto, port, label in MANAGEMENT_PORTS
            if service.allows(proto, port)
        )
    )
