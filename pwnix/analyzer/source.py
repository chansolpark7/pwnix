"""Source view: DWARF line tables (address <-> file:line), finding the source files on this
machine, and moving the time cursor by source lines (gdb's next / step / until).

Source files are looked up by the path the compiler recorded (DW_AT_comp_dir + file): a file
chosen by the user for that path first (remembered in <cache>/sources.json), then that exact
path, then files of the same name in the folders around the run (the runs folder and its parent,
plus folders the user added), the best match winning: most of the program's function names
in its text, then most trailing directory names in common with the recorded path."""

from __future__ import annotations

import bisect
import json
import os
import re
import threading

from . import dwarf as D
from .files import cache_root
from .types import Missing

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".files", ".venv", "venv", "build", "dist"}
_MAX_FILES = 60000
_lock = threading.Lock()
_index_cache = {}            # search root -> {basename: [paths]}
_extra_dirs = []             # folders added by the user (PUT /api/sources)


# ------------------------------------------------------------- line tables --
class LineTable:
    """The line table of one mapped file, at runtime addresses (bias applied)."""

    def __init__(self, path, data, bias):
        self.path = path                     # mapped file
        self.files = data["files"]
        rows = data["lines"]
        self.addrs = [r[0] + bias for r in rows]
        self.rows = rows
        self.bias = bias
        self.funcs = sorted((f["lo"] + bias, f["hi"] + bias, f["name"]) for f in data["funcs"] if f.get("name"))

    def at(self, pc):
        """(file index, line) of the row covering pc, or None."""
        k = bisect.bisect_right(self.addrs, pc) - 1
        if k < 0:
            return None
        r = self.rows[k]
        if r[2] == 0:
            return None
        # rows past the last real one of a sequence would be covered by the end marker
        return r[1], r[2]

    def ranges(self, fidx, line):
        """[lo, hi) address ranges of a line."""
        out = []
        for k, r in enumerate(self.rows):
            if r[1] == fidx and r[2] == line and k + 1 < len(self.rows):
                lo, hi = self.addrs[k], self.addrs[k + 1]
                if hi > lo:
                    out.append((lo, hi))
        return out

    def bp_addrs(self, fidx, line):
        """Where gdb puts a breakpoint on a source line: in each function, the lowest address
        of an is_stmt row of that line (a `for` header: its initialisation, so once per loop)."""
        if not hasattr(self, "_stmt"):
            st = {}
            for k, r in enumerate(self.rows):
                if r[2] and (len(r) < 4 or r[3]) and k + 1 < len(self.rows) and self.addrs[k + 1] > self.addrs[k]:
                    st.setdefault((r[1], r[2]), []).append(self.addrs[k])
            self._stmt = st
        best = {}
        for a in self._stmt.get((fidx, line), ()):
            f = self.func_range(a)
            if f not in best or a < best[f]:
                best[f] = a
        return sorted(best.values())

    def func_range(self, pc):
        k = bisect.bisect_right([f[0] for f in self.funcs], pc) - 1
        return (self.funcs[k][0], self.funcs[k][1]) if k >= 0 and pc < self.funcs[k][1] else None

    def code_lines(self, fidx):
        return sorted({r[2] for r in self.rows if r[1] == fidx and r[2]})

    def file_index(self, dpath):
        for k, f in enumerate(self.files):
            if f["path"] == dpath:
                return k
        return None

    def func_at(self, pc):
        k = bisect.bisect_right([f[0] for f in self.funcs], pc) - 1
        if k >= 0 and pc < self.funcs[k][1]:
            return self.funcs[k][2]
        return None


def table_for(run, mpath):
    """LineTable of a mapped file, or None (no local copy, no DWARF lines)."""
    def make():
        loc = run.files.local(mpath)
        if isinstance(loc, Missing):
            return None
        e = run.symbols.elf(mpath)
        if isinstance(e, Missing) or not e.has_debug:
            return None
        ref = run.files.ref(mpath)
        data = run.analysis("dwarf:" + mpath, lambda: D.load(loc, ref.sha256 if ref and ref.sha256 else None))
        if not data.get("lines"):
            return None
        return LineTable(mpath, data, run.symbols.bias(mpath, run.n) or 0)
    return run.analysis("lines:" + mpath, lambda: make() or False) or None


def tables(run):
    """Line tables of every mapped file that has one (the program first)."""
    out = []
    paths = []
    for m in run.maps(run.n):
        if m.path.startswith("/") and m.path not in paths:
            paths.append(m.path)
    paths.sort(key=lambda p: p != run.main_path)
    for p in paths:
        lt = table_for(run, p)
        if lt is not None:
            out.append(lt)
    return out


def line_of(run, pc):
    """(LineTable, file index, line) for a code address, or None."""
    m = run.map_of(pc, run.n) or run.map_of(pc, 0)
    if m is None or not m.path.startswith("/"):
        return None
    lt = table_for(run, m.path)
    if lt is None:
        return None
    hit = lt.at(pc)
    return (lt, hit[0], hit[1]) if hit else None


def pcs(run, t0, t1):
    """{tick: pc} for ticks in [t0, t1)."""
    return dict(run.store.q("SELECT i, pc FROM ticks WHERE i >= ? AND i < ?", (max(0, t0), min(run.n, t1))))


# ------------------------------------------------------------- source files --
def _prefs_path():
    return os.path.join(cache_root(), "sources.json")


def _prefs():
    try:
        with open(_prefs_path(), encoding="utf-8") as f:
            v = json.load(f)
            return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def provide(dpath, local):
    """Remember a local file for a recorded source path."""
    if not os.path.isfile(local):
        raise ValueError("not a file: %s" % local)
    with _lock:
        p = _prefs()
        p.setdefault("files", {})[dpath] = os.path.abspath(local)
        os.makedirs(os.path.dirname(_prefs_path()), exist_ok=True)
        with open(_prefs_path(), "w", encoding="utf-8") as f:
            json.dump(p, f, indent=1)
    _locate_cache.clear()


def set_dirs(dirs):
    _extra_dirs[:] = [os.path.abspath(d) for d in dirs if os.path.isdir(d)]
    _locate_cache.clear()
    return list(_extra_dirs)


def get_dirs():
    return list(_extra_dirs)


def _index(root):
    """basename -> paths under root (cached; dropped when a miss expires, see locate)."""
    with _lock:
        idx = _index_cache.get(root)
    if idx is not None:
        return idx
    from .workspace import is_run_dir
    idx = {}
    count = 0
    base_depth = root.rstrip("\\/").count(os.sep)
    for d, dirs, files in os.walk(root):
        if d.count(os.sep) - base_depth >= 6:
            dirs[:] = []
        dirs[:] = [x for x in dirs if x not in _SKIP_DIRS and not x.startswith(".")
                   and not is_run_dir(os.path.join(d, x))]
        for fn in files:
            idx.setdefault(fn, []).append(os.path.join(d, fn))
            count += 1
        if count > _MAX_FILES:
            break
    with _lock:
        _index_cache[root] = idx
    return idx


def _search_roots(run):
    runs_root = os.path.dirname(os.path.abspath(run.path))
    roots = list(_extra_dirs) + [runs_root, os.path.dirname(runs_root)]
    out = []
    for r in roots:
        if r and os.path.isdir(r) and r not in out and os.path.dirname(r) != r:   # never a drive root
            out.append(r)
    return out


_locate_cache = {}


_MISS_TTL = 10.0              # seconds a "not on this machine" answer is kept


def forget():
    """Files changed (a file provided, a folder added): look again from scratch."""
    with _lock:
        _index_cache.clear()
    _locate_cache.clear()


def locate(run, lt, fidx):
    """Local path of a source file of a line table, or Missing. A miss is kept for a few
    seconds only; then the folder indexes are rebuilt, so a file copied in later is found."""
    import time
    f = lt.files[fidx]
    key = (run.id, f["path"])
    hit = _locate_cache.get(key)
    if hit is not None:
        res, when = hit
        if not isinstance(res, Missing) or time.monotonic() - when < _MISS_TTL:
            return res
        with _lock:
            for r in _search_roots(run):
                _index_cache.pop(r, None)
    res = _locate(run, lt, f)
    _locate_cache[key] = (res, time.monotonic())
    return res


def _locate(run, lt, f):
    chosen = _prefs().get("files", {}).get(f["path"])
    if chosen and os.path.isfile(chosen):
        return chosen
    if os.path.isfile(f["path"]):
        return f["path"]
    names = {n for _lo, _hi, n in lt.funcs}
    want = [x for x in f["path"].replace("\\", "/").split("/") if x][:-1]
    best, best_score = None, None
    maxline = max([r[2] for r in lt.rows if r[1] == lt.files.index(f)] or [0])
    for root in _search_roots(run):
        for cand in _index(root).get(f["name"], []):
            try:
                with open(cand, encoding="utf-8", errors="replace") as fh:
                    text = fh.read(2_000_000)
            except OSError:
                continue
            nlines = text.count("\n") + 1
            if nlines < maxline:
                continue                                       # too short to be this file
            words = set(re.findall(r"[A-Za-z_]\w*", text))
            hits = len(names & words)
            have = [x for x in os.path.dirname(cand).replace("\\", "/").split("/") if x]
            common = 0
            while common < min(len(have), len(want)) and have[-1 - common] == want[-1 - common]:
                common += 1
            score = (hits, common)
            if best_score is None or score > best_score:
                best, best_score = cand, score
    if best is None:
        return Missing("source", "%s is not on this machine (looked in %s); choose the file" %
                       (f["name"], ", ".join(_search_roots(run)) or "no folder"))
    return best


def read_lines(path):
    with open(path, "rb") as fh:
        data = fh.read(8_000_000)
    for enc in ("utf-8", "cp949", "latin-1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


# --------------------------------------------------------------- queries --
def where(run, t):
    """The source position of the instruction at tick t."""
    p = pcs(run, t, t + 1).get(t) if t < run.n else None
    if p is None:
        return {"pc": None, "file": None, "line": None, "func": None, "reason": "no instruction at this tick"}
    hit = line_of(run, p)
    if hit is None:
        m = run.map_of(p, run.n)
        why = ("no line information for %s" % os.path.basename(m.path)) if m and m.path else "code outside any file"
        return {"pc": p, "file": None, "line": None, "func": run.symbols.lookup(p, t), "reason": why}
    lt, fi, line = hit
    f = lt.files[fi]
    return {"pc": p, "file": f["path"], "name": f["name"], "line": line, "func": lt.func_at(p) or run.symbols.lookup(p, t),
            "binary": os.path.basename(lt.path), "reason": None}


def file_view(run, dpath):
    """Text of a source file, its lines that have code, and how often each line ran."""
    for lt in tables(run):
        fi = lt.file_index(dpath)
        if fi is None:
            continue
        loc = locate(run, lt, fi)
        out = {"file": dpath, "name": lt.files[fi]["name"], "binary": os.path.basename(lt.path),
               "local": None if isinstance(loc, Missing) else loc,
               "reason": loc.reason if isinstance(loc, Missing) else None,
               "lines": None, "code": lt.code_lines(fi), "hits": _hits(run, lt, fi)}
        if not isinstance(loc, Missing):
            try:
                out["lines"] = read_lines(loc)
            except OSError as e:
                out["reason"] = str(e)
        return out
    return None


def files_list(run):
    out = []
    for lt in tables(run):
        for fi, f in enumerate(lt.files):
            loc = locate(run, lt, fi)
            out.append({"file": f["path"], "name": f["name"], "binary": os.path.basename(lt.path),
                        "local": None if isinstance(loc, Missing) else loc,
                        "lines": len(lt.code_lines(fi))})
    return out


def _hits(run, lt, fi):
    def count():
        lo, hi = lt.addrs[0], lt.addrs[-1] + 1
        rows = run.store.q("SELECT pc, COUNT(*) FROM ticks WHERE kind = 0 AND pc >= ? AND pc < ? GROUP BY pc", (lo, hi))
        per = {}
        for p, c in rows:
            h = lt.at(p)
            if h:
                per[h] = per.get(h, 0) + c
        return per
    per = run.analysis("linehits:" + lt.path, count)
    return {str(line): c for (f, line), c in per.items() if f == fi}


def goto_line(run, dpath, line, t, d=1):
    """Next (d=1) / previous (d=-1) tick after / before t that runs the line, or None."""
    for lt in tables(run):
        fi = lt.file_index(dpath)
        if fi is None:
            continue
        rngs = lt.ranges(fi, line)
        if not rngs:
            return None
        best = None
        t_from = t
        if d > 0:
            # already on the line: the next time it starts, not the next instruction of this run
            pc = run.store.q1("SELECT pc FROM ticks WHERE i = ?", (t,))
            if pc and any(lo <= pc[0] < hi for lo, hi in rngs):
                e = _line_end(run, t)          # first tick after this run of the line
                if e is None:
                    return None
                t_from = e - 1
        for lo, hi in rngs:
            if d > 0:
                r = run.store.q1("SELECT MIN(i) FROM ticks WHERE pc >= ? AND pc < ? AND i > ?", (lo, hi, t_from))
                if r and r[0] is not None and (best is None or r[0] < best):
                    best = r[0]
            else:
                r = run.store.q1("SELECT MAX(i) FROM ticks WHERE pc >= ? AND pc < ? AND i < ?", (lo, hi, t))
                if r and r[0] is not None and (best is None or r[0] > best):
                    best = r[0]
        if best is not None and d < 0:
            best = _line_start(run, best)
        return best
    return None


def bp_addrs(run, dpath, line):
    """Addresses of a breakpoint on a source line (LineTable.bp_addrs), [] without line info."""
    for lt in tables(run):
        fi = lt.file_index(dpath)
        if fi is not None:
            return lt.bp_addrs(fi, line)
    return []


def _line_ranges(run, dpath, line):
    for lt in tables(run):
        fi = lt.file_index(dpath)
        if fi is not None:
            return lt.ranges(fi, line)
    return []


def pick_line(run, dpath, line, t, d=1):
    """The run of a source line that a click on it means, in the flow of the call at t.

    The line's runs are looked for in the current call (its whole tick range, calls it makes
    included), then in its caller's call and so on out to the whole recording; the first of
    those with any run is the line's call. d=1 goes to the line's first run in that call, or,
    when t is already on the line, to its next run (a loop's next iteration; past the last
    one in the call, the next run in a caller's flow, such as the function's next call; after
    the last of all, back to the first in the call). d=-1 goes to the run before the one at t
    the same way (wrapping to the last). Returns {t, wrapped, call} or None."""
    rngs = _line_ranges(run, dpath, line)
    if not rngs:
        return None
    from .stack import scope_at, frame_name
    _sc, chain = scope_at(run, t)
    where = " OR ".join("(pc >= ? AND pc < ?)" for _ in rngs)
    args = [v for r in rngs for v in r]

    def q(fn, lo, hi):
        if hi <= lo:
            return None
        r = run.store.q1("SELECT %s(i) FROM ticks WHERE i >= ? AND i < ? AND (%s)" % (fn, where), (lo, hi, *args))
        return r[0] if r and r[0] is not None else None

    spans = [(f.entered, min(run.n, f.exit if f.exit is not None else run.n), frame_name(run, f))
             for f in reversed(chain)] + [(0, run.n, None)]
    k0 = next((k for k, (lo, hi, _n) in enumerate(spans) if q("MIN", lo, hi) is not None), None)
    if k0 is None:
        return None
    lo0, hi0, name0 = spans[k0]
    pc = pcs(run, t, t + 1).get(t)
    here = pc is not None and any(a <= pc < b for a, b in rngs)
    cur = _line_start(run, t) if here else None
    if d > 0 and not here:
        return {"t": q("MIN", lo0, hi0), "wrapped": False, "call": name0}
    for lo, hi, name in spans[k0:]:
        if d > 0:
            x = _next_run(run, where, args, cur, t, hi)
        else:
            x = q("MAX", lo, cur if here else t)
            x = _line_start(run, x) if x is not None else None
        if x is not None:
            return {"t": x, "wrapped": False, "call": name}
    if d > 0:
        return {"t": q("MIN", lo0, hi0), "wrapped": True, "call": name0}
    return {"t": _line_start(run, q("MAX", lo0, hi0)), "wrapped": True, "call": name0}


def _next_run(run, where, args, cur, t, hi):
    """First tick after t, before hi, that starts a run of the line other than the one that
    started at cur. A run is skipped as a whole (a one-line loop is one long run)."""
    i = t
    for _k in range(10000):
        r = run.store.q1("SELECT MIN(i) FROM ticks WHERE i > ? AND i < ? AND (%s)" % where, (i, hi, *args))
        if not r or r[0] is None:
            return None
        i = r[0]
        s = _line_start(run, i)
        if s != cur:
            return s
        e = _line_end(run, i)
        if e is None:
            return None
        i = max(i, e - 1)
    return None


def _scope_walk(run, sc, t0, dd, n):
    """Up to n ticks of the call sc from t0 in direction dd (its calls are stepped over);
    the last one may be outside the call (where it was left)."""
    out = []
    x = t0
    while len(out) < n:
        nx = max(0, min(run.n, sc.step(x, dd)))
        if nx == x:
            break
        out.append(nx)
        x = nx
        if not (sc.lo <= x < sc.hi) or sc.index_of(x) is None:
            break
    return out


def _same_line_walk(run, t, dd, limit=1000000):
    """Walk from t in direction dd through the call running at t while the source line stays
    the one of t. Returns (last tick on the line, first tick off it or None at the end)."""
    from .stack import scope_at
    sc, _ = scope_at(run, t)
    posc = {}

    def pos(pc):
        if pc not in posc:
            posc[pc] = _pos(run, pc)
        return posc[pc]

    want = pos(pcs(run, t, t + 1).get(t))
    last = t
    steps = 0
    while steps < limit:
        seq = _scope_walk(run, sc, last, dd, 2048)
        if not seq:
            return last, None
        m = pcs(run, min(seq), max(seq) + 1)
        for nx in seq:
            steps += 1
            if not (sc.lo <= nx < sc.hi) or sc.index_of(nx) is None or pos(m.get(nx)) != want:
                return last, nx
            last = nx
    return last, None


def _line_start(run, t):
    """First tick of the run of the source line that tick t belongs to (calls inside the line
    are stepped over)."""
    return _same_line_walk(run, t, -1)[0]


def _line_end(run, t):
    """First tick after the run of the source line that tick t belongs to (None: the record
    ends on it)."""
    return _same_line_walk(run, t, 1)[1]


def _pos(run, pc):
    h = line_of(run, pc) if pc is not None else None
    return (h[0].path, h[1], h[2]) if h else None


def step_line(run, t, d=1, into=False, limit=200000):
    """Move by one source line from t.
    over (into=False): the next / previous line of the same function call; calls are run
    through; leaving the function stops in the caller.
    into: the next tick that starts another source line anywhere (into a called function
    that has line information; code without it, like libc, is run through)."""
    from .stack import scope_at
    here = pcs(run, t, t + 1).get(t)
    cur = _pos(run, here)
    if into and d > 0:
        a = t + 1
        while a < run.n and a - t < limit:
            chunk = pcs(run, a, a + 4096)
            for i in range(a, min(run.n, a + 4096)):
                p = _pos(run, chunk.get(i))
                if p is not None and p != cur:
                    return i
            a += 4096
        return min(run.n, a)
    sc, _ = scope_at(run, t)

    def walk(t0, dd, n):
        return _scope_walk(run, sc, t0, dd, n)

    x = t
    steps = 0
    if d > 0:
        while steps < limit:
            seq = walk(x, 1, 2048)
            if not seq:
                return x
            m = pcs(run, min(seq), max(seq) + 1)
            for nx in seq:
                steps += 1
                if not (sc.lo <= nx < sc.hi) or sc.index_of(nx) is None:
                    return nx                                   # returned to the caller
                p = _pos(run, m.get(nx))
                if p is not None and p != cur:
                    return nx
            x = seq[-1]
        return x
    # backward: the start of the previous line (reverse-next)
    prev = None
    start = None
    while steps < limit:
        seq = walk(x, -1, 2048)
        if not seq:
            return start if start is not None else x
        m = pcs(run, min(seq), max(seq) + 1)
        for nx in seq:
            steps += 1
            if not (sc.lo <= nx < sc.hi) or sc.index_of(nx) is None:
                return start if start is not None else nx       # before the entry: the call
            p = _pos(run, m.get(nx))
            if p is None:
                continue
            if prev is None:
                if p != cur:
                    prev, start = p, nx
            elif p == prev:
                start = nx
            else:
                return start
        x = seq[-1]
    return start if start is not None else x
