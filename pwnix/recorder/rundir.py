"""Read and verify a recorder run directory.

This is the Recorder's own contract check (is the data complete and exact?),
not the Analyzer: it only replays memory writes and compares with the hashes
the agent took from the real process.

    r = RunDir("runs/20261212-...")
    r.summary["reason"], r.meta["arch"]
    r.calls("read")                    # call events by name
    r.verify()                         # {"final": "identical"|"differs"|"n/a", ...}
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from typing import Iterator, Optional


class RunDir:
    def __init__(self, path: str):
        self.path = path
        self.meta = self._json("meta.json", {})
        self.summary = self._json("summary.json", {})
        self.events = list(self._events())
        self.ticks = [e for e in self.events if e["t"] in ("step", "call", "syscall")]
        self.end = next((e for e in reversed(self.events) if e["t"] == "end"), None)
        # no end event: the recorder itself was killed (e.g. the ssh session was
        # closed and the server killed everything). Events up to then are valid.
        self.truncated = self.end is None

    def _json(self, name, default):
        try:
            with open(os.path.join(self.path, name)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _events(self) -> Iterator[dict]:
        """Events in order; a torn last line (killed mid-write) is dropped."""
        p = os.path.join(self.path, "events.jsonl")
        opener = open
        if not os.path.exists(p) and os.path.exists(p + ".gz"):
            p, opener = p + ".gz", gzip.open
        with opener(p, "rt") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        return

    # ------------------------------------------------------------ query --
    def of(self, t: str) -> list:
        return [e for e in self.events if e["t"] == t]

    def calls(self, name: Optional[str] = None) -> list:
        cs = self.of("call")
        if name is None:
            return cs
        return [c for c in cs if c["name"].split("@")[0].split(" ")[0] == name]

    def steps(self, mode: Optional[str] = None) -> list:
        ss = self.of("step")
        return ss if mode is None else [s for s in ss if s.get("mode") == mode]

    def io(self) -> list:
        """Every syscall that moved bytes, in order: (tick, name, fd, data bytes)."""
        out = []
        for e in self.ticks:
            subs = e.get("sys", []) if e["t"] == "call" else ([e] if e["t"] == "syscall" else [])
            for s in subs:
                if "data" in s:
                    out.append((e["i"], s["name"], s["args"][0], bytes.fromhex(s["data"])))
        return out

    def stdin_bytes(self) -> bytes:
        return b"".join(d for _, n, fd, d in self.io() if fd == 0 and n.startswith(("read", "recv")))

    def stdout_bytes(self) -> bytes:
        return b"".join(d for _, n, fd, d in self.io() if fd == 1 and n.startswith(("write", "send")))

    # ----------------------------------------------------------- memory --
    def initial_memory(self) -> "Memory":
        mem = Memory()
        for e in self.events:
            if e["t"] == "region":
                mem.write(e["base"], bytes.fromhex(e["hex"]))
        return mem

    def replay(self, upto: Optional[int] = None) -> "Memory":
        """Writable memory after applying ticks < upto (all if None)."""
        mem = self.initial_memory()
        for e in self.ticks:
            if upto is not None and e["i"] >= upto:
                break
            mem.apply(e, forward=True)
        return mem

    def verify(self) -> dict:
        res = {"unexplained_bytes": self.summary.get("unexplained_bytes"),
               "reason": self.summary.get("reason")}
        mem = self.replay()
        init = self.initial_memory()
        back = mem.copy()
        for e in reversed(self.ticks):
            back.apply(e, forward=False)
        res["rewind"] = "identical" if back.covers_equal(init) else "differs"
        sha = (self.end or {}).get("final_sha1")
        if not sha:
            res["final"] = "n/a"
            return res
        bad = []
        for key, h in sha.items():
            lo, hi = (int(x) for x in key.split("-"))
            got = mem.read(lo, hi - lo)
            if got is None or hashlib.sha1(got).hexdigest() != h:
                bad.append(hex(lo))
        res["final"] = "identical" if not bad else "differs"
        if bad:
            res["final_bad_regions"] = bad
        return res


class Memory:
    """Sparse byte-addressed memory (4 KiB pages): regions may grow, split or appear."""
    P = 4096

    def __init__(self):
        self.pages = {}

    def copy(self):
        m = Memory()
        m.pages = {k: bytearray(v) for k, v in self.pages.items()}
        return m

    def write(self, addr, data):
        off = 0
        while off < len(data):
            a = addr + off
            pg, po = a - a % self.P, a % self.P
            n = min(self.P - po, len(data) - off)
            page = self.pages.get(pg)
            if page is None:
                page = self.pages[pg] = bytearray(self.P)
            page[po:po + n] = data[off:off + n]
            off += n

    def read(self, addr, size):
        out = bytearray()
        off = 0
        while off < size:
            a = addr + off
            pg, po = a - a % self.P, a % self.P
            page = self.pages.get(pg)
            if page is None:
                return None
            n = min(self.P - po, size - off)
            out += page[po:po + n]
            off += n
        return bytes(out)

    def apply(self, ev, forward=True):
        if forward:
            for lo, hexd in ev.get("add", []):
                self.write(lo, bytes.fromhex(hexd))
        writes = ev.get("pre", []) + ev.get("m", [])
        for a, old, new in (writes if forward else reversed(writes)):
            self.write(a, bytes.fromhex(new if forward else old))

    def covers_equal(self, other):
        """Every byte present in `other` has the same value here."""
        for pg, data in other.pages.items():
            mine = self.pages.get(pg)
            if mine is None or mine != data:
                return False
        return True
