"""Read side of analysis.db: ticks, registers, memory pages, write index (interface 2)."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict

from .ingest import PAGE, PAGE_SHIFT, LINE_SHIFT, REG_CKPT


class LRU(OrderedDict):
    def __init__(self, cap):
        super().__init__()
        self.cap = cap

    def get(self, k, default=None):
        if k in self:
            self.move_to_end(k)
            return self[k]
        return default

    def put(self, k, v):
        self[k] = v
        self.move_to_end(k)
        if len(self) > self.cap:
            self.popitem(last=False)


class Store:
    def __init__(self, path):
        self.path = path
        self._local = threading.local()
        self.info = {k: json.loads(v) for k, v in self.q("SELECT key, value FROM info")}
        self.n = self.info["n"]
        self._reg_blocks = LRU(512)           # a frame's stack map reads ~150 blocks; 64 thrashed
        self._pages = LRU(512)
        self._maps = [(i, m) for i, m in self.q("SELECT i, maps FROM maps ORDER BY i")]
        self._maps_i = [i for i, _ in self._maps]
        self._maps_parsed = {}
        self._lock = threading.RLock()

    # one connection per thread (the UI server is threaded)
    @property
    def con(self):
        c = getattr(self._local, "con", None)
        if c is None:
            from .ingest import ro_uri
            # immutable: analysis.db never changes once built (a rebuild replaces the file and
            # opens a new Run), so SQLite skips locking and re-checking the file on every query,
            # which costs most of a query on a slow file system (a Windows folder from WSL)
            c = sqlite3.connect(ro_uri(self.path) + "&immutable=1", uri=True, check_same_thread=False)
            c.execute("PRAGMA cache_size=-65536")
            c.execute("PRAGMA mmap_size=268435456")
            self._local.con = c
        return c

    def q(self, sql, args=()):
        return self.con.execute(sql, _clamp(args)).fetchall()

    def iter(self, sql, args=()):
        """Rows one at a time (a big result is not held in memory at once)."""
        return self.con.execute(sql, _clamp(args))

    def q1(self, sql, args=()):
        return self.con.execute(sql, _clamp(args)).fetchone()

    # ---------------------------------------------------------------- ticks --
    def tick_rows(self, t0, t1):
        return self.q("SELECT i, kind, pc, mode, name, r, ev FROM ticks WHERE i >= ? AND i < ? ORDER BY i",
                      (t0, t1))

    def event(self, i):
        row = self.q1("SELECT ev FROM ticks WHERE i = ?", (i,))
        if row is None:
            return None
        return json.loads(row[0])

    def events(self, t0, t1):
        return [json.loads(r[0])
                for r in self.q("SELECT ev FROM ticks WHERE i >= ? AND i < ? ORDER BY i", (t0, t1))]

    # ------------------------------------------------------------ registers --
    def _reg_block(self, b):
        with self._lock:
            blk = self._reg_blocks.get(b)
            if blk is not None:
                return blk
        start = b * REG_CKPT
        row = self.q1("SELECT regs FROM regs_ckpt WHERE i = ?", (start,))
        if row is None:
            # before the first tick or after the end
            if start == 0:
                base = {}
            else:
                return None
        else:
            base = json.loads(row[0])
        deltas = [json.loads(r) for (r,) in
                  self.q("SELECT r FROM ticks WHERE i >= ? AND i < ? ORDER BY i", (start, start + REG_CKPT))]
        blk = (base, deltas)
        with self._lock:
            self._reg_blocks.put(b, blk)
        return blk

    def regs_at(self, t):
        """Registers at time t (before tick t)."""
        if t >= self.n:
            return dict(self.info.get("final_regs") or {})
        b = t // REG_CKPT
        blk = self._reg_block(b)
        if blk is None:
            return dict(self.info.get("final_regs") or {})
        base, deltas = blk
        regs = dict(base)
        for d in deltas[:t - b * REG_CKPT]:
            regs.update(d)
        return regs

    def regs_many(self, ticks):
        """{t: registers before tick t} for many ticks: each checkpoint block is replayed once
        (regs_at replays from the block start for every call)."""
        out = {}
        cur_b = None
        regs = None
        pos = 0
        for t in sorted(set(ticks)):
            if t >= self.n:
                out[t] = dict(self.info.get("final_regs") or {})
                continue
            b = t // REG_CKPT
            if b != cur_b:
                blk = self._reg_block(b)
                if blk is None:
                    out[t] = dict(self.info.get("final_regs") or {})
                    continue
                cur_b, (base, deltas) = b, blk
                regs = dict(base)
                pos = b * REG_CKPT
            while pos < t:
                regs.update(deltas[pos - cur_b * REG_CKPT])
                pos += 1
            out[t] = dict(regs)
        return out

    def regs_iter(self, t0, t1):
        """Yield (i, regs before tick i) for i in [t0, t1). The dict is reused: copy if kept."""
        regs = self.regs_at(t0)
        i = t0
        while i < t1 and i < self.n:
            b = i // REG_CKPT
            base, deltas = self._reg_block(b)
            end = min(t1, (b + 1) * REG_CKPT, self.n)
            while i < end:
                yield i, regs
                regs.update(deltas[i - b * REG_CKPT])
                i += 1

    # ---------------------------------------------------------------- maps --
    def maps_raw(self, t):
        import bisect
        k = bisect.bisect_right(self._maps_i, t) - 1
        if k < 0:
            k = 0
        if not self._maps:
            return []
        i = self._maps_i[k]
        m = self._maps_parsed.get(i)
        if m is None:
            m = self._maps_parsed[i] = json.loads(self._maps[k][1])
        return m

    def maps_changes(self):
        return list(self._maps_i)

    def all_maps_paths(self):
        out = []
        for i, _ in self._maps:
            for m in self.maps_raw(i):
                p = m.get("path") or ""
                if p not in out:
                    out.append(p)
        return out

    # --------------------------------------------------------------- memory --
    def page_at(self, pg, t):
        """(data, mask or None) of page pg at time t, or None if the record never had it."""
        key = (pg, t)
        with self._lock:
            hit = self._pages.get(key)
        if hit is not None:
            return hit
        row = self.q1("SELECT i, data, mask FROM page_ckpt WHERE page = ? AND i <= ? ORDER BY i DESC LIMIT 1",
                      (pg, t))
        if row is None:
            # the page may first appear through writes after t: unknown at t
            return None
        ci, data, mask = row
        if ci == t:
            res = (bytes(data), None if mask is None else bytes(mask))
        else:
            buf = bytearray(data)
            mk = bytearray(mask) if mask is not None else None
            for a, new in self.q("SELECT addr, new FROM writes WHERE page = ? AND i >= ? AND i < ? "
                                 "ORDER BY i, seq", (pg, ci, t)):
                o = a & (PAGE - 1)
                buf[o:o + len(new)] = new
                if mk is not None:
                    mk[o:o + len(new)] = b"\x01" * len(new)
            if mk is not None and all(mk):
                mk = None
            res = (bytes(buf), None if mk is None else bytes(mk))
        with self._lock:
            self._pages.put(key, res)
        return res

    def first_page_time(self, pg):
        row = self.q1("SELECT MIN(i) FROM page_ckpt WHERE page = ?", (pg,))
        return row[0] if row else None

    def last_write(self, addr, t):
        """Latest (i, seq, src, old_byte, new_byte) writing byte `addr` before time t."""
        line = addr >> LINE_SHIFT
        pg = addr >> PAGE_SHIFT
        # walk the line index backwards in growing batches; one indexed IN lookup per batch
        hi = t
        batch = 32
        rows = None
        while True:
            ticks = [i for (i,) in self.q("SELECT i FROM wline WHERE line = ? AND i < ? ORDER BY i DESC LIMIT ?",
                                          (line, hi, batch))]
            if not ticks:
                return None
            top = self.q1("SELECT MAX(i) FROM writes WHERE page = ? AND i IN (%s) "
                          "AND addr <= ? AND addr + length(new) > ?" % ",".join(map(str, ticks)), (pg, addr, addr))
            if top and top[0] is not None:
                # every write of that tick to the byte, last first
                rows = self.q("SELECT i, seq, src, old, new, addr FROM writes WHERE page = ? AND i = ? "
                              "AND addr <= ? AND addr + length(new) > ? ORDER BY seq DESC", (pg, top[0], addr, addr))
                break
            hi = ticks[-1]
            batch = min(batch * 4, 8192)
        # the last write of the tick decides the value; prefer the last one that changed it
        # (a same-value write from semantics may come after the recorded change)
        best = None
        for i, seq, src, old, new, a in rows:
            o = addr - a
            cand = (i, seq, src, None if old is None else old[o], new[o])
            if best is None:
                best = cand
            if cand[3] != cand[4]:
                return cand
        return best

    def writes_in(self, lo, hi, t0, t1, limit=10000, changed_only=False):
        """Writes overlapping [lo, hi) with t0 <= i < t1, in order. Small ranges go through the
        16-byte line index; large ones scan their pages with the address test in SQL."""
        out = []
        cond = " AND (old IS NULL OR old != new)" if changed_only else ""
        small = hi - lo <= 4096
        if not small:
            # one query over the page range (a loop over pages would be one query per page of
            # a range that can span the whole address space)
            sql = ("SELECT i, seq, addr, old, new, src FROM writes WHERE page BETWEEN ? AND ? AND i >= ? AND i < ? "
                   "AND addr < ? AND addr + length(new) > ?%s ORDER BY i, seq LIMIT ?" % cond)
            return list(self.q(sql, (lo >> PAGE_SHIFT, (hi - 1) >> PAGE_SHIFT, t0, t1, hi, lo, limit)))
        for pg in range(lo >> PAGE_SHIFT, ((hi - 1) >> PAGE_SHIFT) + 1):
            if small:
                sql = ("SELECT i, seq, addr, old, new, src FROM writes WHERE page = ? AND i IN "
                       "(SELECT DISTINCT i FROM wline WHERE line BETWEEN ? AND ? AND i >= ? AND i < ?) "
                       "AND addr < ? AND addr + length(new) > ?%s ORDER BY i, seq LIMIT ?" % cond)
                args = (pg, lo >> LINE_SHIFT, (hi - 1) >> LINE_SHIFT, t0, t1, hi, lo, limit)
            else:
                sql = ("SELECT i, seq, addr, old, new, src FROM writes WHERE page = ? AND i >= ? AND i < ? "
                       "AND addr < ? AND addr + length(new) > ?%s ORDER BY i, seq LIMIT ?" % cond)
                args = (pg, t0, t1, hi, lo, limit)
            out.extend(self.q(sql, args))
        out.sort()
        return out[:limit]

    def last_writers_in(self, lo, hi, t0, t1, k=8):
        """The last k distinct ticks in [t0, t1) that wrote inside [lo, hi) (line granularity
        first, then checked)."""
        pages = ",".join(str(p) for p in range(lo >> PAGE_SHIFT, ((hi - 1) >> PAGE_SHIFT) + 1))
        out = []
        top = t1
        batch = 64
        while len(out) < k:
            cand = [i for (i,) in self.q("SELECT DISTINCT i FROM wline WHERE line BETWEEN ? AND ? AND i >= ? "
                                         "AND i < ? ORDER BY i DESC LIMIT ?",
                                         (lo >> LINE_SHIFT, (hi - 1) >> LINE_SHIFT, t0, top, batch))]
            if not cand:
                break
            for (i,) in self.q("SELECT DISTINCT i FROM writes WHERE page IN (%s) AND i IN (%s) AND addr < ? "
                               "AND addr + length(new) > ? ORDER BY i DESC LIMIT ?"
                               % (pages, ",".join(map(str, cand))), (hi, lo, k - len(out))):
                out.append(i)
            top = cand[-1]
            batch = min(batch * 4, 8192)
        return out

    def written_pages(self, t0, t1):
        return [pg for (pg,) in self.q("SELECT DISTINCT page FROM writes WHERE i >= ? AND i < ?", (t0, t1))]


_I64 = (1 << 63) - 1


def _clamp(args):
    """SQLite integers are signed 64-bit and no recorded address reaches 2^63; a query bound
    above that (kernel/vsyscall addresses) is clamped, which keeps every comparison's result."""
    if any(isinstance(a, int) and a > _I64 for a in args):
        return tuple(_I64 if isinstance(a, int) and a > _I64 else a for a in args)
    return args
