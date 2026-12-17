"""Comparisons (spec 2.2, 4.x): two times of one run, two runs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from .ingest import PAGE, PAGE_SHIFT
from .types import Missing
from .workspace import io_log


@dataclass
class MemChange:
    addr: int
    size: int
    region: str
    path: Optional[str]
    before: str
    after: str
    writers: List[int] = field(default_factory=list)

    def to_json(self):
        return asdict(self)


def diff_mem(run, t1, t2, regions=None, lo=None, hi=None, limit=5000):
    """Byte ranges whose value differs between times t1 < t2 (spec 4.1).
    regions: iterable of map kinds to keep (stack, heap, binary, libc, ld, anon, file)."""
    if t1 > t2:
        t1, t2 = t2, t1
    st = run.store
    pages = st.written_pages(t1, t2)
    maps2 = run.maps(t2)
    maps1 = run.maps(t1)
    out = []
    for pg in sorted(pages):
        base = pg << PAGE_SHIFT
        if lo is not None and base + PAGE <= lo or hi is not None and base >= hi:
            continue
        m = _map_at(maps2, base) or _map_at(maps1, base)
        kind = m.kind if m else "none"
        if regions and kind not in regions:
            continue
        a = st.page_at(pg, t1)
        b = st.page_at(pg, t2)
        if b is None:
            continue
        da, ma = a if a is not None else (bytes(PAGE), bytes(PAGE))
        db, mb = b
        ka = (lambda k: True) if ma is None else (lambda k: ma[k] != 0)
        kb = (lambda k: True) if mb is None else (lambda k: mb[k] != 0)
        # compare 64-byte chunks in C first; only differing chunks are walked byte by byte
        k = 0
        while k < PAGE:
            e = k + 64
            if da[k:e] == db[k:e] and (ma is None) == (mb is None) and (ma is None or ma[k:e] == mb[k:e]):
                k = e
                continue
            while k < e:
                if da[k] != db[k] or ka(k) != kb(k):
                    j = k
                    while j < PAGE and (da[j] != db[j] or ka(j) != kb(j)):
                        j += 1
                    addr = base + k
                    if (lo is None or addr + (j - k) > lo) and (hi is None or addr < hi):
                        out.append(MemChange(addr=addr, size=j - k, region=kind, path=m.path if m else None,
                                             before=da[k:j].hex() if a is not None else "",
                                             after=db[k:j].hex()))
                    k = j
                    e = min(max(e, j), PAGE)
                else:
                    k += 1
        if len(out) >= limit:
            break
    # merge across page boundaries
    merged = []
    for c in out:
        if merged and merged[-1].addr + merged[-1].size == c.addr and merged[-1].region == c.region:
            p = merged[-1]
            p.size += c.size
            p.before += c.before
            p.after += c.after
        else:
            merged.append(c)
    # writers: ticks in [t1, t2) that wrote inside each range (last few)
    for c in merged[:limit]:
        c.writers = st.last_writers_in(c.addr, c.addr + c.size, t1, t2, 8)
    added = [m.to_json() for m in maps2 if not any(x.lo == m.lo and x.hi == m.hi and x.perm == m.perm for x in maps1)]
    removed = [m.to_json() for m in maps1 if not any(x.lo == m.lo and x.hi == m.hi and x.perm == m.perm for x in maps2)]
    return {"t1": t1, "t2": t2, "changes": merged[:limit], "maps_added": added, "maps_removed": removed,
            "truncated": len(merged) > limit}


def _map_at(maps, a):
    for m in maps:
        if m.lo <= a < m.hi:
            return m
    return None


def diff_regs(run, t1, t2):
    """Registers that differ between t1 and t2 (spec 4.2), with the last tick that wrote each."""
    if t1 > t2:
        t1, t2 = t2, t1
    a, b = run.regs(t1), run.regs(t2)
    out = []
    for k in b:
        if a.get(k) != b.get(k):
            row = run.store.q1("SELECT MAX(i) FROM reg_writes WHERE reg = ? AND i >= ? AND i < ?", (k, t1, t2))
            out.append({"reg": k, "before": a.get(k), "after": b.get(k), "last_write": row[0] if row else None})
    return out


# ------------------------------------------------------------- two runs --
def _sp0(run):
    return run.analysis("sp0", lambda: run.regs(0).get(run.sp, 0))


def _norm_addr(run, a, t):
    """Address as (region identity, offset) for ASLR-independent comparison."""
    m = run.map_of(a, t)
    if m is None:
        return ("abs", a)
    if m.path.startswith("/"):
        b = run.symbols.bias(m.path, t)
        return ("file:" + m.path.rsplit("/", 1)[-1], a - (b or 0))
    if m.kind == "stack":
        # against the first sp: the kernel starts the stack at a random offset below its end
        return ("stack", a - _sp0(run))
    if m.kind in ("heap", "vdso", "vvar"):
        return (m.kind, a - m.lo)
    return ("abs", a)


def _norm_regs(run, regs, t):
    out = {}
    for k, v in regs.items():
        if isinstance(v, int) and run.map_of(v, t) is not None:
            out[k] = _norm_addr(run, v, t)
        else:
            out[k] = v
    return out


def compare_runs(a, b, max_ticks=None):
    """Two runs of the same program (spec 2.2): input diff, result diff, first divergent tick."""
    sa, ra = io_log(a.path)
    sb, rb = io_log(b.path)
    res = {
        "a": a.id, "b": b.id,
        "input": _bytes_diff(sa, sb),
        "output": _bytes_diff(ra, rb),
        "end": {"a": _end(a), "b": _end(b)},
        "aslr_differs": _bases(a) != _bases(b),
    }
    if res["aslr_differs"]:
        res["note"] = "ASLR differs: addresses compared as region+offset"
    res["divergence"] = first_divergence(a, b, max_ticks=max_ticks)
    return res


def _end(r):
    s = r.summary
    return {"reason": s.get("reason"), "code": s.get("code"), "sig": s.get("sig"), "ticks": r.n}


def _bases(r):
    out = {}
    for m in r.maps(0):
        if m.offset == 0 and m.path and m.path not in out:
            out[m.path.rsplit("/", 1)[-1]] = m.lo
    return out


def _bytes_diff(x, y):
    n = min(len(x), len(y))
    k = 0
    while k < n and x[k] == y[k]:
        k += 1
    first = None if k == n and len(x) == len(y) else k
    return {"a_len": len(x), "b_len": len(y), "first_diff": first,
            "a_at": x[first:first + 32].hex() if first is not None else None,
            "b_at": y[first:first + 32].hex() if first is not None else None}


def first_divergence(a, b, max_ticks=None):
    """First ticks where two records differ (spec 2.2), in two senses:
    control: event kind, pc (normalized when ASLR differs) or called function differ;
    data: anything else in the tick differs (changed registers, memory writes, syscall data).
    Random values given by the kernel (AT_RANDOM -> stack canary, pointer guard) make data
    differ early in every pair of runs, so control divergence is reported separately and the
    scan stops there."""
    n = min(a.n, b.n)
    if max_ticks:
        n = min(n, max_ticks)
    norm = _bases(a) != _bases(b)
    step = 4096
    data = None
    for t0 in range(0, n, step):
        ra = a.store.tick_rows(t0, min(n, t0 + step))
        rb = b.store.tick_rows(t0, min(n, t0 + step))
        for x, y in zip(ra, rb):
            if x[6] == y[6]:
                continue                     # identical raw event
            ea = json.loads(x[6])
            eb = json.loads(y[6])
            ctl = _control_diff(a, b, ea, eb, norm)
            if ctl:
                return {"control": {"tick": x[0], "reason": ctl, "a": a.tick(x[0]).text,
                                    "b": b.tick(y[0]).text}, "data": data}
            if data is None:
                why = _tick_diff(a, b, ea, eb, norm)
                if why:
                    data = {"tick": x[0], "reason": why, "a": a.tick(x[0]).text, "b": b.tick(y[0]).text}
    ctl = None
    if a.n != b.n:
        ctl = {"tick": n, "reason": "one run ends here (%d vs %d ticks)" % (a.n, b.n), "a": None, "b": None}
    return {"control": ctl, "data": data}


def _control_diff(a, b, ea, eb, norm):
    i = ea["i"]
    if ea["t"] != eb["t"]:
        return "event kind: %s vs %s" % (ea["t"], eb["t"])
    pa, pb = ea.get("pc"), eb.get("pc")
    if norm:
        pa, pb = _norm_addr(a, pa, i), _norm_addr(b, pb, i)
    if pa != pb:
        return "pc: %#x vs %#x" % (ea.get("pc", 0), eb.get("pc", 0))
    if ea.get("name") != eb.get("name"):
        return "call: %s vs %s" % (ea.get("name"), eb.get("name"))
    return None


def _tick_diff(a, b, ea, eb, norm):
    i = ea["i"]
    if ea["t"] != eb["t"]:
        return "event kind: %s vs %s" % (ea["t"], eb["t"])

    def na(run, v):
        return _norm_addr(run, v, i) if norm and isinstance(v, int) else v
    if na(a, ea.get("pc")) != na(b, eb.get("pc")):
        return "pc: %#x vs %#x" % (ea.get("pc", 0), eb.get("pc", 0))
    if ea.get("name") != eb.get("name"):
        return "call: %s vs %s" % (ea.get("name"), eb.get("name"))
    ra, rb = ea.get("r") or {}, eb.get("r") or {}
    if norm:
        ra, rb = _norm_regs(a, ra, i + 1), _norm_regs(b, rb, i + 1)
    if ra != rb:
        keys = sorted(set(ra) | set(rb))
        diff = [k for k in keys if ra.get(k) != rb.get(k)]
        return "registers: %s" % ", ".join(diff[:6])
    if not norm:
        ma = [(x[0], x[2]) for x in (ea.get("m") or [])]
        mb = [(x[0], x[2]) for x in (eb.get("m") or [])]
        if ma != mb:
            if [x[0] for x in ma] != [x[0] for x in mb]:
                return "memory written at different places"
            return "memory values differ"
    else:
        # ASLR differs: the recorded runs of changed bytes can differ in length, so compare
        # whole words written by either run, address and value normalized
        why = _words_differ(a, b, ea, i) or _words_differ(b, a, eb, i)
        if why:
            return why
    if ea.get("ret") != eb.get("ret") or ea.get("data") != eb.get("data"):
        return "syscall result or data differs"
    if ea.get("sys") != eb.get("sys") and not norm:
        return "syscalls inside the call differ"
    return None


def _denorm(run, key, t):
    kind, off = key
    if kind == "abs":
        return off
    if kind.startswith("file:"):
        name = kind[5:]
        for m in run.maps(t):
            if m.path.rsplit("/", 1)[-1] == name:
                return off + (run.symbols.bias(m.path, t) or 0)
        return None
    if kind == "stack":
        return _sp0(run) + off
    for m in run.maps(t):
        if m.kind == kind:
            return m.lo + off
    return None


def _words_differ(x, y, ex, i):
    w = x.w
    words = set()
    for a0, _old, new in (ex.get("m") or []):
        n = len(new) // 2
        for wa in range((a0 // w) * w, a0 + n, w):
            words.add(wa)
    if len(words) > 4096:
        return None
    sx, sy = x.at(i + 1), y.at(i + 1)
    for wa in sorted(words):
        key = _norm_addr(x, wa, i + 1)
        wb = _denorm(y, key, i + 1)
        if wb is None:
            return "memory written at a place the other run does not have"
        vx, vy = sx.word(wa), sy.word(wb)
        if isinstance(vx, Missing) or isinstance(vy, Missing):
            continue
        if vx == vy:
            continue
        mx, my = x.map_of(vx, i + 1), y.map_of(vy, i + 1)
        if mx is not None and my is not None and _norm_addr(x, vx, i + 1) == _norm_addr(y, vy, i + 1):
            continue
        return "memory value at %s%+#x" % key
    return None


def compare_points(a, ta, b, tb):
    """Spec 4.3: two runs at chosen points: registers and written memory, addresses normalized."""
    ra, rb = a.regs(ta), b.regs(tb)
    regs = []
    for k in ra:
        va, vb = ra.get(k), rb.get(k)
        na = _norm_addr(a, va, ta) if isinstance(va, int) and a.map_of(va, ta) else va
        nb = _norm_addr(b, vb, tb) if isinstance(vb, int) and b.map_of(vb, tb) else vb
        if na != nb:
            regs.append({"reg": k, "a": va, "b": vb})
    # memory: every page either run wrote before its point, compared through normalized addresses
    mem = []
    for m in a.maps(ta):
        if m.kind not in ("stack", "heap", "binary", "anon"):
            continue
        if "w" not in m.perm:
            continue
        if len(mem) > 2000:
            break
        lo = m.lo
        if m.kind == "stack":
            # the two stacks line up at their first sp, not at their ends: compare the part both have
            sb = next((x for x in b.maps(tb) if x.kind == "stack"), None)
            if sb is None:
                continue
            off = max(m.lo - _sp0(a), sb.lo - _sp0(b))
            lo, lob = _sp0(a) + off, _sp0(b) + off
            if lo >= m.hi:
                continue
        else:
            lob = _denorm(b, _norm_addr(a, m.lo, ta), tb)
            if lob is None:
                continue
        n = min(m.hi - lo, 1 << 20)
        mb = b.map_of(lob, tb)
        if mb is None or mb.kind != m.kind:
            continue                                    # e.g. an anonymous mapping whose address is libc in b
        n = min(n, mb.hi - lob)                         # b's region may be smaller (stack, heap)
        x = a.at(ta).mem(lo, n)
        y = b.at(tb).mem(lob, n)

        def differs(k):
            # bytes unknown in either record are not a difference
            return x.known[k] and y.known[k] and x.data[k] != y.data[k]

        k = 0
        while k < n:
            if differs(k):
                j = k
                while j < n and differs(j):
                    j += 1
                mem.append({"region": m.kind, "a_addr": lo + k, "b_addr": lob + k, "size": j - k,
                            "a": x.data[k:j][:64].hex(), "b": y.data[k:j][:64].hex()})
                k = j
                if len(mem) > 2000:
                    break
            else:
                k += 1
    return {"a": a.id, "ta": ta, "b": b.id, "tb": tb, "regs": regs, "mem": mem}
