"""Result types shared by the analyzer API (interface 3.2).

Every result has `to_json()`; the server sends exactly that. A value that cannot be
produced is a `Missing`, not an exception.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict, is_dataclass
from typing import Any, List, Optional


def to_json(x):
    """Plain JSON-able structure from results (dataclasses, Missing, bytes, tuples)."""
    if hasattr(x, "to_json") and not isinstance(x, type):
        return x.to_json()
    if is_dataclass(x):
        return {k: to_json(v) for k, v in asdict(x).items()}
    if isinstance(x, dict):
        return {str(k): to_json(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set)):
        return [to_json(v) for v in x]
    if isinstance(x, (bytes, bytearray)):
        return x.hex()
    return x


@dataclass
class Missing:
    """No value: kind = unknown (not in the record) | unavailable (file/symbol missing) |
    broken (no rule / flow cut) | unsupported."""
    kind: str
    reason: str

    def __bool__(self):
        return False

    def to_json(self):
        return {"missing": self.kind, "reason": self.reason}


class Bytes:
    """Memory bytes with a known-mask (known[k] == 1 when byte k is known)."""
    __slots__ = ("addr", "data", "known")

    def __init__(self, addr, data, known):
        self.addr = addr
        self.data = bytes(data)
        self.known = bytes(known)

    @property
    def complete(self):
        return all(self.known)

    def value(self):
        """The bytes if all are known, else Missing."""
        if self.complete:
            return self.data
        return Missing("unknown", "some bytes at %#x are not in the record" % self.addr)

    def __len__(self):
        return len(self.data)

    def __repr__(self):
        s = "".join("%02x" % b if k else "??" for b, k in zip(self.data, self.known))
        return "Bytes(%#x, %s)" % (self.addr, s)

    def to_json(self):
        return {"addr": self.addr, "hex": self.data.hex(), "known": self.known.hex()
                if not self.complete else None}


@dataclass
class Map:
    lo: int
    hi: int
    perm: str
    offset: int
    path: str
    kind: str          # stack|heap|binary|libc|ld|vdso|vvar|anon|file

    def to_json(self):
        return asdict(self)


@dataclass
class Writer:
    """Who produced a byte's value at a time: tick (int) or initial/file/unknown."""
    addr: int
    tick: Optional[int]
    source: str        # step|call|syscall|kernel|map|initial|file|unknown
    old: Optional[str] = None
    new: Optional[str] = None
    name: Optional[str] = None

    def to_json(self):
        return asdict(self)


@dataclass
class Tick:
    i: int
    kind: str          # step|call|syscall
    pc: int
    mode: str
    text: str          # instruction text or "name(args) = ret"
    name: Optional[str] = None
    args: Optional[list] = None
    ret: Optional[int] = None
    regs: dict = field(default_factory=dict)       # registers changed by this tick
    writes: list = field(default_factory=list)     # [[addr, old_hex, new_hex]]
    bytes: Optional[str] = None
    sym: Optional[str] = None
    sys: Optional[list] = None
    extra: dict = field(default_factory=dict)

    def to_json(self):
        return asdict(self)


@dataclass
class ValueKind:
    value: int
    region: str                 # stack|heap|binary|libc|ld|vdso|vvar|anon|file|none
    path: Optional[str] = None
    perm: Optional[str] = None
    offset: Optional[int] = None
    sym: Optional[str] = None
    string: Optional[str] = None

    def to_json(self):
        return asdict(self)
