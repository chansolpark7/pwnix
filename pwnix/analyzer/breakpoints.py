"""Breakpoints over a recording (ANALYZER_SPEC 1.5): the next / previous tick where one of a
set of breakpoints is hit. Nothing is stopped: it is a search over the recorded ticks.

A breakpoint is {"addr": int or "0x..."} (every tick that runs that instruction) or {"file": path,
"line": n}, which is hit where gdb's `break file:line` stops: every tick that runs the line's
first instruction in a function (the lowest is_stmt address of the line in each function).
So a `for` header is hit once per loop (its initialisation), not on every iteration.
"""

from __future__ import annotations

from . import source as SRC

MAX_BPS = 200


def _addr_hit(run, addr, t, d):
    if d > 0:
        r = run.store.q1("SELECT MIN(i) FROM ticks WHERE pc = ? AND kind = 0 AND i > ?", (addr, t))
    else:
        r = run.store.q1("SELECT MAX(i) FROM ticks WHERE pc = ? AND kind = 0 AND i < ?", (addr, t))
    return r[0] if r and r[0] is not None else None


def _line_hit(run, dpath, line, t, d):
    hits = [_addr_hit(run, a, t, d) for a in SRC.bp_addrs(run, dpath, line)]
    hits = [x for x in hits if x is not None]
    if not hits:
        return None
    return min(hits) if d > 0 else max(hits)


def hit(run, bp, t, d):
    """Next (d=1, after t) / previous (d=-1, before t) tick that hits one breakpoint, or None."""
    a = bp.get("addr")
    if a is not None:
        return _addr_hit(run, int(a, 0) if isinstance(a, str) else int(a), t, d)     # "0x..." from the UI
    if bp.get("file") and bp.get("line"):
        return _line_hit(run, bp["file"], int(bp["line"]), t, d)
    return None


def nearest(run, bps, t, d):
    """{"t": tick, "id": the breakpoint's id} of the nearest hit after (d=1) / before (d=-1) t
    among bps, or {"t": None}. t may be -1 with d=1 (search from the first tick on)."""
    best = None
    for bp in bps[:MAX_BPS]:
        try:
            x = hit(run, bp, t, d)
        except (ValueError, TypeError):
            continue                                  # a malformed breakpoint is never hit
        if x is None or not 0 <= x <= run.n:
            continue
        line = bool(bp.get("file"))
        # the same tick hit by a line and by one of its instructions: name the line
        if best is None or (x < best[0] if d > 0 else x > best[0]) or (x == best[0] and line and not best[2]):
            best = (x, bp.get("id"), line)
    return {"t": best[0], "id": best[1]} if best else {"t": None}
