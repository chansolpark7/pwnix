"""Search (spec 3.x): reaching a point, register / memory conditions, syscalls, signals,
byte strings over time."""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, asdict
from typing import Optional

from .flow import semantics as S
from .ingest import LINE_SHIFT
from .types import Missing


@dataclass
class Hit:
    i: int
    kind: str
    pc: int
    text: str
    nth: int
    detail: Optional[dict] = None

    def to_json(self):
        return asdict(self)


def _kind(k):
    return {0: "step", 1: "call", 2: "syscall"}[k]


def find(run, at=None, call=None, syscall=None, signal=None, where=None, nth=None, t0=0, t1=None,
         limit=10000, last=False):
    """Ticks matching one query. Returns a list of Hit, or Missing (bad query)."""
    t1 = run.n if t1 is None else t1
    st = run.store
    hits = []
    if at is not None:
        a = run.addr(at) if isinstance(at, str) else at
        if isinstance(a, Missing):
            return a
        # last: only the latest hit (Previous Execution), not the first `limit` ones
        rows = st.q("SELECT i, kind, pc, name FROM ticks WHERE pc = ? AND i >= ? AND i < ? ORDER BY i %s LIMIT ?"
                    % ("DESC" if last else ""), (a, t0, t1, 1 if last else limit))
        if not rows:
            m = run.map_of(a, t0) or run.map_of(a, min(t1, run.n)) or run.map_of(a, run.n)
            if m is not None and m.kind in ("libc", "ld", "file") and not _has_steps(run, a):
                return Missing("unsupported", "%#x is inside %s: library code is recorded per call, "
                                              "search by function name instead" % (a, m.path))
        for k, (i, kind, pc, name) in enumerate(rows):
            hits.append(Hit(i=i, kind=_kind(kind), pc=pc, text="", nth=k + 1))
    elif call is not None:
        name = call.split("@")[0]
        rows = st.q("SELECT i, kind, pc FROM ticks WHERE name = ? AND kind = 1 AND i >= ? AND i < ? "
                    "ORDER BY i LIMIT ?", (name, t0, t1, limit))
        for k, (i, kind, pc) in enumerate(rows):
            hits.append(Hit(i=i, kind="call", pc=pc, text="", nth=k + 1))
    elif syscall is not None:
        cond = _compile(where, ("fd", "ret", "arg0", "arg1", "arg2", "arg3", "arg4", "arg5", "inner")) \
            if where else None
        if isinstance(cond, Missing):
            return cond
        rows = st.q("SELECT i, seq, inner, nr, name, args, ret FROM sys WHERE name = ? AND i >= ? AND i < ? "
                    "ORDER BY i, seq", (syscall, t0, t1))
        k = 0
        for i, seq, inner, nr, name, args, ret in rows:
            args = json.loads(args)
            env = {"ret": ret, "inner": inner, "fd": args[0] if args else None}
            for j in range(6):
                env["arg%d" % j] = args[j] if j < len(args) else 0
            if cond is not None and not cond(env):
                continue
            k += 1
            hits.append(Hit(i=i, kind="syscall" if not inner else "call", pc=0, text="", nth=k,
                            detail={"name": name, "args": args, "ret": ret, "inner": bool(inner)}))
            if len(hits) >= limit:
                break
    elif signal is not None:
        rows = st.q("SELECT i, sig, action FROM signals WHERE i >= ? AND i < ? ORDER BY i", (t0, t1))
        k = 0
        for i, sig, action in rows:
            if signal not in ("*", "any") and sig != signal:
                continue
            k += 1
            hits.append(Hit(i=i, kind="signal", pc=0, text="%s (%s)" % (sig, action), nth=k,
                            detail={"sig": sig, "action": action}))
    else:
        return Missing("broken", "empty query")
    if nth is not None:
        hits = [h for h in hits if h.nth == nth]
    # fill text for display (bounded)
    if hits and len(hits) <= 2000:
        for h in hits:
            if h.kind in ("step", "call", "syscall") and not h.text:
                tk = run.tick(h.i)
                if tk is not None:
                    h.text = tk.text
                    h.pc = tk.pc
    return hits


def _has_steps(run, a):
    return run.store.q1("SELECT 1 FROM ticks WHERE pc = ? LIMIT 1", (a,)) is not None


# ------------------------------------------------------------- expressions --
_ALLOWED = (ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.Invert,
            ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
            ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift,
            ast.RShift, ast.Mod, ast.FloorDiv, ast.Name, ast.Load, ast.Constant)


def _compile(expr, names, ranges=None):
    """Compile a small expression to f(env) -> bool. Names: registers/fields; `x in sym`
    tests a symbol's address range (ranges: name -> (lo, hi))."""
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as ex:
        return Missing("broken", "bad expression: %s" % ex)
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED):
            return Missing("broken", "not allowed in expressions: %s" % type(node).__name__)
    rng = ranges or {}

    def ev(n, env):
        if isinstance(n, ast.Expression):
            return ev(n.body, env)
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id in env:
                return env[n.id]
            if n.id in rng:
                return rng[n.id]
            raise NameError(n.id)
        if isinstance(n, ast.BoolOp):
            if isinstance(n.op, ast.And):
                return all(ev(v, env) for v in n.values)
            return any(ev(v, env) for v in n.values)
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand, env)
            return (not v) if isinstance(n.op, ast.Not) else (-v if isinstance(n.op, ast.USub) else ~v)
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left, env), ev(n.right, env)
            return {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b,
                    ast.BitAnd: lambda: a & b, ast.BitOr: lambda: a | b, ast.BitXor: lambda: a ^ b,
                    ast.LShift: lambda: a << b, ast.RShift: lambda: a >> b, ast.Mod: lambda: a % b,
                    ast.FloorDiv: lambda: a // b}[type(n.op)]()
        if isinstance(n, ast.Compare):
            left = ev(n.left, env)
            for op, right in zip(n.ops, n.comparators):
                r = ev(right, env)
                if isinstance(op, (ast.In, ast.NotIn)):
                    lo, hi = r
                    ok = lo <= left < hi
                    if isinstance(op, ast.NotIn):
                        ok = not ok
                else:
                    ok = {ast.Eq: left == r, ast.NotEq: left != r, ast.Lt: left < r, ast.LtE: left <= r,
                          ast.Gt: left > r, ast.GtE: left >= r}[type(op)]
                if not ok:
                    return False
                left = r
            return True
        raise ValueError(type(n).__name__)

    def f(env):
        try:
            return bool(ev(tree, env))
        except (NameError, KeyError, TypeError, ValueError, ZeroDivisionError):
            return False
    f.names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    return f


def where(run, expr, t0=0, t1=None, limit=10000):
    """Times where a register expression holds (spec 3.2), as [t_from, t_to) intervals.
    Evaluated only where a referenced register was written (the value is constant between)."""
    t1 = run.n if t1 is None else t1
    names = set()
    try:
        tree = ast.parse(expr, mode="eval")
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    except SyntaxError as ex:
        return Missing("broken", "bad expression: %s" % ex)
    regnames = set(run.regs(0).keys())
    alias = S.ALIAS[run.is64]
    ranges = {}
    used = set()
    for n in names:
        if n in regnames or n in alias:
            used.add(alias[n][0] if n in alias else n)
        elif n not in ("pc",):
            r = symbol_range(run, n)
            if r is None:
                return Missing("unavailable", "unknown name %s (not a register or symbol)" % n)
            ranges[n] = r
    if "pc" in names:
        used.add(run.ip)
    f = _compile(expr, None, ranges)
    if isinstance(f, Missing):
        return f
    st = run.store
    if run.ip not in used and all(alias.get(n, (n,))[0] in used for n in names if n not in ranges):
        return _where_regs(run, f, names, used, t0, t1, limit)
    if run.ip in used:
        cand = range(t0, t1 + 1)
    else:
        pts = {t0}
        for reg in used:
            for (i,) in st.q("SELECT i FROM reg_writes WHERE reg = ? AND i >= ? AND i < ?", (reg, t0, t1)):
                pts.add(i + 1)
        cand = sorted(p for p in pts if p <= t1)
    out = []
    cur = None
    is64 = run.is64
    # walk registers once, evaluate at candidate times
    cand = list(cand)
    ci = 0
    for t, regs in _regs_at_points(run, cand):
        env = dict(regs)
        for n in names:
            if n in alias and n not in env:
                env[n] = S.reg_value(regs, n, is64)
        env["pc"] = regs.get(run.ip, 0)
        ok = f(env)
        if ok and cur is None:
            cur = t
        elif not ok and cur is not None:
            out.append([cur, t])
            cur = None
            if len(out) >= limit:
                break
    if cur is not None:
        out.append([cur, t1 + 1])
    return out


def _where_regs(run, f, names, used, t0, t1, limit):
    """Register-only expressions: merge the value streams of the used registers
    (reg_writes keeps the value after each write) and evaluate at each change."""
    import heapq
    is64 = run.is64
    alias = S.ALIAS[is64]
    regs = {k: v for k, v in run.store.regs_at(t0).items() if k in used}
    streams = []
    for reg in used:
        rows = run.store.q("SELECT i, v FROM reg_writes WHERE reg = ? AND i >= ? AND i < ? ORDER BY i",
                           (reg, t0, t1))
        streams.append([(i, reg, v) for i, v in rows])
    out = []
    cur = None

    def ok():
        env = dict(regs)
        for n in names:
            if n in alias and n not in env:
                env[n] = S.reg_value(regs, n, is64)
        return f(env)
    if ok():
        cur = t0
    last = None
    for i, reg, v in heapq.merge(*streams):
        if last is not None and i != last:
            good = ok()
            if good and cur is None:
                cur = last + 1
            elif not good and cur is not None:
                out.append([cur, last + 1])
                cur = None
                if len(out) >= limit:
                    return out
        last = i
        if v is not None:
            regs[reg] = v & 0xffffffffffffffff
    if last is not None:
        good = ok()
        if good and cur is None:
            cur = last + 1
        elif not good and cur is not None:
            out.append([cur, last + 1])
            cur = None
    if cur is not None:
        out.append([cur, t1 + 1])
    return out


def _regs_at_points(run, points):
    """Yield (t, regs) for sorted time points: streams registers when points are dense."""
    if not points:
        return
    st = run.store
    inside = [t for t in points if t < run.n]
    if inside and len(inside) * 32 > (inside[-1] - inside[0] + 1):
        want = set(inside)
        for t, regs in st.regs_iter(inside[0], inside[-1] + 1):
            if t in want:
                yield t, regs
    else:
        for t in inside:
            yield t, st.regs_at(t)
    for t in points:
        if t >= run.n:
            yield t, st.regs_at(run.n)


def symbol_range(run, name):
    a = run.addr(name)
    if isinstance(a, Missing):
        return None
    m = run.map_of(a, run.n) or run.map_of(a, 0)
    size = None
    if m is not None and m.path.startswith("/"):
        e = run.symbols.elf(m.path)
        if not isinstance(e, Missing):
            b = run.symbols.bias(m.path, run.n) or 0
            for sa, sz, sn in e.syms:
                if sa + b == a and sz:
                    size = sz
                    break
    if size is None and run.meta_funcs:
        addrs, _ = run.meta_funcs
        import bisect
        k = bisect.bisect_right(addrs, a)
        size = (addrs[k] - a) if k < len(addrs) else 0x100
    return (a, a + (size or 1))


def when_value(run, addr, size, value, t0=0, t1=None):
    """Times (tick + 1) at which [addr, addr+size) became `value` (spec 3.2).
    The bytes are rebuilt once at t0 and then follow the recorded writes in order."""
    t1 = run.n if t1 is None else t1
    if not 1 <= size <= 64:
        return Missing("unsupported", "size must be 1..64 bytes")
    if isinstance(value, int):
        if not 0 <= value < 1 << (8 * size):
            return Missing("unsupported", "the value does not fit in %d bytes" % size)
        value = value.to_bytes(size, "little")
    cur = run.at(t0).mem(addr, size)
    data = bytearray(cur.data)
    known = bytearray(1 if k else 0 for k in cur.known)
    out = []
    was = all(known) and bytes(data) == value
    if was:
        out.append(t0)
    hi = addr + size
    last = None
    for i, seq, a, old, new, src in run.store.writes_in(addr, hi, t0, t1, limit=1 << 30, changed_only=True):
        if last is not None and i != last:
            if not all(known):
                # part of the range was not mapped yet: its first page checkpoint may fill it
                b = run.at(last + 1).mem(addr, size)
                data[:] = b.data
                known[:] = bytes(1 if k else 0 for k in b.known)
            now = all(known) and bytes(data) == value
            if now and not was:
                out.append(last + 1)
            was = now
        last = i
        for k in range(max(a, addr), min(a + len(new), hi)):
            data[k - addr] = new[k - a]
            known[k - addr] = 1
    if last is not None:
        now = all(known) and bytes(data) == value
        if now and not was:
            out.append(last + 1)
    return out


class _Pages:
    """Memory pages at a moving time: page_at(t0) once, then recorded writes applied in order."""

    def __init__(self, run, t0):
        self.run = run
        self.t = t0            # pages first used now are read as of this time
        self.p = {}

    def get(self, pg):
        from .ingest import PAGE
        if pg not in self.p:
            r = self.run.store.page_at(pg, self.t)
            if r is None:
                self.p[pg] = (bytearray(PAGE), bytearray(PAGE))
            else:
                d, m = r
                self.p[pg] = (bytearray(d), bytearray(m) if m is not None else bytearray(b"\x01" * PAGE))
        return self.p[pg]

    def write(self, a, new):
        from .ingest import PAGE_SHIFT, PAGE
        k = 0
        while k < len(new):
            pg = (a + k) >> PAGE_SHIFT
            off = (a + k) & (PAGE - 1)
            n = min(len(new) - k, PAGE - off)
            d, m = self.get(pg)
            d[off:off + n] = new[k:k + n]
            m[off:off + n] = b"\x01" * n
            k += n

    def window(self, lo, hi):
        """(bytes, known) of [lo, hi)."""
        from .ingest import PAGE_SHIFT, PAGE
        data = bytearray()
        known = bytearray()
        a = lo
        while a < hi:
            pg = a >> PAGE_SHIFT
            off = a & (PAGE - 1)
            n = min(hi - a, PAGE - off)
            d, m = self.get(pg)
            data += d[off:off + n]
            known += m[off:off + n]
            a += n
        return data, known


def search_bytes(run, needle, t0=0, t1=None, limit=1000):
    """Where and when a byte string was in memory (spec 3.4): list of
    {addr, from, to} with [from, to) the time interval it stayed there.
    Every page is scanned once at t0; after that only the bytes around each recorded write."""
    t1 = run.n if t1 is None else t1
    if isinstance(needle, str):
        needle = needle.encode("latin-1")
    n = len(needle)
    if n == 0:
        return Missing("broken", "empty needle")
    from .ingest import PAGE_SHIFT, PAGE
    st = run.store
    results = {}
    live = {}
    mem = _Pages(run, t0)

    def scan(lo, hi):
        """Matches starting in [lo, hi)."""
        data, known = mem.window(lo, hi + n - 1)
        found = set()
        k = data.find(needle)
        while k != -1 and k < hi - lo:
            if all(known[k:k + n]):
                found.add(lo + k)
            k = data.find(needle, k + 1)
        return found

    pages0 = sorted(pg for (pg,) in st.q("SELECT DISTINCT page FROM page_ckpt WHERE i <= ?", (t0,)))
    for pg in pages0:
        for a in scan(pg << PAGE_SHIFT, (pg + 1) << PAGE_SHIFT):
            live[a] = t0
    needle_set = set(needle)
    cur_i = None
    touched = []
    live_pages = set()

    def note_pages():
        live_pages.clear()
        for x in live:
            live_pages.add(x >> PAGE_SHIFT)
            live_pages.add((x + n - 1) >> PAGE_SHIFT)
    note_pages()
    # pages that first appear after t0 (new mappings): scanned whole when they appear
    new_pages = st.q("SELECT page, MIN(i) m FROM page_ckpt GROUP BY page HAVING m > ? AND m < ? ORDER BY m",
                     (t0, t1))
    np_k = 0

    def settle(i):
        # matches can only start in [a - n + 1, a + len) of a written range
        for a, ln in touched:
            lo, hi = a - n + 1, a + ln
            now = scan(lo, hi)
            for x in [x for x in live if lo <= x < hi and x not in now]:
                results.setdefault(x, []).append([live.pop(x), i + 1])
            for x in now:
                if x not in live:
                    live[x] = i + 1
        touched.clear()
        note_pages()

    def appear_until(i):
        nonlocal np_k
        while np_k < len(new_pages) and new_pages[np_k][1] <= i:
            pg, m = new_pages[np_k]
            np_k += 1
            # the page's content at its first checkpoint (includes the writes of the tick
            # before); a copy made earlier from writes alone would miss mapped bytes
            mem.p.pop(pg, None)
            mem.t = m
            lo, hi = (pg << PAGE_SHIFT) - n + 1, (pg + 1) << PAGE_SHIFT
            now = scan(lo, hi)
            for x in [x for x in live if lo <= x < hi and x not in now]:
                results.setdefault(x, []).append([live.pop(x), m])
            for x in now:
                live.setdefault(x, m)
        note_pages()

    # rows one at a time (kernel writes are inserted after their tick's own, so the order is
    # (i, seq), not insertion order)
    for i, a, new in st.iter("SELECT i, addr, new FROM writes WHERE i >= ? AND i < ? AND (old IS NULL OR old != new) "
                             "ORDER BY i, seq", (t0, t1)):
        if i != cur_i:
            if touched:
                settle(cur_i)
                if len(results) + len(live) > limit:
                    break
            if np_k < len(new_pages) and new_pages[np_k][1] <= i:
                appear_until(i)
            mem.t = i
        cur_i = i
        mem.write(a, new)
        # a write can create a match only with needle bytes; it can end one only where one lives
        if not needle_set.isdisjoint(new) or (a >> PAGE_SHIFT) in live_pages or \
                ((a + len(new) - 1) >> PAGE_SHIFT) in live_pages:
            touched.append((a, len(new)))
    if touched:
        settle(cur_i)
    if len(results) + len(live) <= limit:
        appear_until(t1 - 1)
    for a, f in live.items():
        results.setdefault(a, []).append([f, t1])
    # file-backed memory the record has no pages of (.rodata, library code and constants): read
    # from the files themselves; it does not change while mapped read-only
    if len(results) <= limit:
        _search_file_maps(run, needle, t0, t1, results, limit)
    out = []
    for a, spans in sorted(results.items()):
        for f, to in spans:
            out.append({"addr": a, "from": f, "to": to})
    return out[:limit]


def _search_file_maps(run, needle, t0, t1, results, limit):
    from .ingest import PAGE_SHIFT
    st = run.store
    n = len(needle)
    first_ckpt = dict(st.q("SELECT page, MIN(i) FROM page_ckpt GROUP BY page"))
    # every maps change in [t0, t1): (time it starts, maps)
    times = [t0] + [i for (i,) in st.q("SELECT i FROM maps WHERE i > ? AND i < ? ORDER BY i", (t0, t1))]
    spans = {}                                   # (lo, hi, path) -> [from, to)
    prev = set()
    for k, t in enumerate(times):
        end = times[k + 1] if k + 1 < len(times) else t1
        cur = set()
        for m in run.maps(t):
            if m.path.startswith("/") and "w" not in m.perm and "r" in m.perm:
                cur.add((m.lo, m.hi, m.path))
        for key in cur:
            if key in prev:
                spans[key][1] = end
            else:
                spans[key] = [t, end]
        prev = cur
    for (lo, hi, _path), (f, to) in sorted(spans.items()):
        b = run.at(f).mem(lo, hi - lo)
        k = b.data.find(needle)
        while k != -1:
            a = lo + k
            if all(b.known[k:k + n]):
                # pages the record does have (made writable later) are searched above from then on
                stop = min([to] + [first_ckpt[pg] for pg in range(a >> PAGE_SHIFT, ((a + n - 1) >> PAGE_SHIFT) + 1)
                                   if pg in first_ckpt and first_ckpt[pg] > f])
                if not any(pg in first_ckpt and first_ckpt[pg] <= f
                           for pg in range(a >> PAGE_SHIFT, ((a + n - 1) >> PAGE_SHIFT) + 1)):
                    results.setdefault(a, []).append([f, stop])
                    if len(results) > limit:
                        return
            k = b.data.find(needle, k + 1)


def symbol_search(run, q, per=50, groups=30):
    """Where code named like q ran: calls of recorded functions (their entry ticks), library
    calls and syscalls, grouped by name; an exact name first, then a prefix, then a part.
    [{name, kind: func|call|syscall, count, hits: [{t, from}]}] (from: the calling function)."""
    from .stack import shadow, frame_name
    low = q.strip().lower()
    if not low:
        return []
    sh = shadow(run)
    names = {}

    def fname(f):
        if f is None:
            return None
        if f.func not in names:
            names[f.func] = frame_name(run, f)
        return names[f.func]

    def stub(nm):
        return nm is not None and "@plt" in nm

    def caller_at(t):
        fr, _ = sh.at(t)
        for x in reversed(fr):
            nm = fname(sh.by_entered.get(x.entered))
            if nm is not None and not stub(nm):
                return nm
        return None

    found = {}                                   # (kind, name) -> [count, hits]

    def add(kind, name, t, frm):
        g = found.setdefault((kind, name), [0, []])
        g[0] += 1
        if len(g[1]) < per:
            g[1].append({"t": t, "from": frm})

    for f in sh.all:
        nm = fname(f)
        if nm and not stub(nm) and low in nm.lower():          # a plt stub shows as its library call
            add("func", nm, f.entered, caller_at(f.entered - 1) if f.entered else None)
    st = run.store
    for (nm,) in st.q("SELECT DISTINCT name FROM ticks WHERE kind = 1 AND name IS NOT NULL"):
        if low in nm.lower():
            n = st.q1("SELECT COUNT(*) FROM ticks WHERE kind = 1 AND name = ?", (nm,))[0]
            for (i,) in st.q("SELECT i FROM ticks WHERE kind = 1 AND name = ? ORDER BY i LIMIT ?", (nm, per)):
                add("call", nm, i, caller_at(i))
            found[("call", nm)][0] = n
    for (nm,) in st.q("SELECT DISTINCT name FROM sys WHERE name IS NOT NULL"):
        if low in nm.lower():
            n = st.q1("SELECT COUNT(*) FROM sys WHERE name = ?", (nm,))[0]
            for (i,) in st.q("SELECT i FROM sys WHERE name = ? ORDER BY i, seq LIMIT ?", (nm, per)):
                add("syscall", nm, i, caller_at(i))
            found[("syscall", nm)][0] = n

    def rank(item):
        (kind, nm), (n, hits) = item
        l = nm.lower()
        return (0 if l == low else 1 if l.startswith(low) else 2, ("func", "call", "syscall").index(kind),
                hits[0]["t"] if hits else 0)
    out = []
    for (kind, nm), (n, hits) in sorted(found.items(), key=rank)[:groups]:
        out.append({"name": nm, "kind": kind, "count": n, "hits": hits})
    return out
