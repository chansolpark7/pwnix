"""Listing: the function running at t as static disassembly in address order (IDA's view),
with how often each instruction ran, which way each branch went (over the whole run and in
this call), and branch targets for drawing arrows."""

from __future__ import annotations

import os

from .types import Missing

MAX_BYTES = 0x8000


def _jcc(d):
    return d.is_jump and d.mnemonic.split()[-1] not in ("jmp", "ljmp")          # "bnd jmp" is not


def listing(run, t):
    from .flow import semantics as S
    from .stack import func_range, scope_at, frame_name
    from . import source as SRC
    sc, _ = scope_at(run, t)
    here = SRC.pcs(run, t, t + 1).get(t)
    f = sc.frame
    base = f.func if f is not None else here
    if base is None:
        return Missing("unavailable", "no instruction at this tick")
    rng = func_range(run, base)
    if here is not None and base != here and (rng is None or not rng[0] <= here < rng[1]):
        # pc left the frame's function (tail call, PLT, an overwritten return): show where it is
        rng = func_range(run, here) or rng
    if rng is None:
        return Missing("unavailable", "no symbol gives the extent of the function at %#x" % base)
    lo, hi, name = rng
    truncated = hi - lo > MAX_BYTES
    if truncated:
        hi = lo + MAX_BYTES
    b = run.at(t).mem(lo, hi - lo)
    insns = []
    off = 0
    while off < len(b.data):
        if not b.known[off]:
            insns.append({"addr": lo + off, "size": 1, "text": "??", "known": False})
            off += 1
            continue
        end = off
        while end < len(b.data) and b.known[end] and end - off < 15:
            end += 1
        d = S.decode(b.data[off:end], lo + off, run.is64)
        row = {"addr": lo + off, "size": max(d.size, 1), "mnemonic": d.mnemonic, "op_str": d.op_str, "known": True}
        if d.is_call or d.is_jump:
            imm = d.operands[0].get("imm") if d.operands and d.operands[0].get("kind") == "imm" else None
            row["kind"] = "call" if d.is_call else ("jcc" if _jcc(d) else "jmp")
            if imm is not None:
                row["target"] = imm
                ts = run.symbols.lookup(imm, t)
                if ts:
                    row["target_sym"] = ts
        elif d.mnemonic in ("ret", "retn", "retf", "leave") or d.mnemonic.startswith("ret"):
            row["kind"] = "ret" if d.mnemonic.startswith("ret") else None
        insns.append(row)
        off += max(d.size, 1)

    by_addr = {r["addr"]: r for r in insns}
    # run counts (whole run, this call) and branch directions do not change with t: worked out
    # once per function and once per call, so stepping through a function costs nothing here
    whole, taken = run.analysis("listing_counts:%d:%d" % (lo, hi), lambda: _run_counts(run, lo, hi, insns))
    for p, c in whole.items():
        if p in by_addr:
            by_addr[p]["count"] = c
    for p, (tk, fl) in taken.items():
        r = by_addr.get(p)
        if r is not None:
            if tk:
                r["taken"] = tk
            if fl:
                r["fall"] = fl
    counts = _call_counts(run, sc, lo, hi)
    if counts is not None:
        for p, c in counts.items():
            if p in by_addr:
                by_addr[p]["here"] = c
    # source lines; line_bp: a breakpoint on the line stops here (gdb's address for it)
    locs = {}
    for r in insns:
        h = SRC.line_of(run, r["addr"]) if r.get("known") else None
        if h:
            r["line"] = h[2]
            r["file"] = h[0].files[h[1]]["name"]
            r["src"] = h[0].files[h[1]]["path"]
            key = (h[0].path, h[1], h[2])
            if key not in locs:
                locs[key] = set(h[0].bp_addrs(h[1], h[2]))
            if r["addr"] in locs[key]:
                r["line_bp"] = True
    nxt = SRC.pcs(run, t + 1, t + 2).get(t + 1) if t + 1 <= run.n else None
    return {"name": name or frame_name(run, f), "lo": lo, "hi": hi, "truncated": truncated, "pc": here,
            "next_pc": nxt, "uid": sc.uid, "insns": insns,
            "binary": os.path.basename(run.map_of(lo, t).path) if run.map_of(lo, t) else None}


def _run_counts(run, lo, hi, insns):
    """{pc: times run} over the whole run, and {jcc pc: (taken, fell through)}."""
    whole = dict(run.store.q("SELECT pc, COUNT(*) FROM ticks WHERE kind = 0 AND pc >= ? AND pc < ? GROUP BY pc", (lo, hi)))
    size = {r["addr"]: r["size"] for r in insns}
    target = {r["addr"]: r.get("target") for r in insns}
    jccs = [r["addr"] for r in insns if r.get("kind") == "jcc" and whole.get(r["addr"])]
    taken = {}
    for k in range(0, len(jccs), 400):
        part = jccs[k:k + 400]
        q = ("SELECT a.pc, b.pc, COUNT(*) FROM ticks a JOIN ticks b ON b.i = a.i + 1 WHERE a.pc IN (%s) GROUP BY a.pc, b.pc"
             % ",".join("?" * len(part)))
        for p, nx, c in run.store.q(q, part):
            tk, fl = taken.get(p, (0, 0))
            if nx == target.get(p):
                tk += c
            elif nx == p + size[p]:
                fl += c
            taken[p] = (tk, fl)
    return whole, taken


_CALLS = {}           # (run, call uid, lo, hi) -> {pc: times run in that call}; a few calls are kept


def _call_counts(run, sc, lo, hi):
    """{pc: times run} in the call running at t (its own ticks, not its callees'), or None
    when the call is split into too many pieces to count."""
    if len(sc.segs) > 4000:
        return None
    key = (id(run), run.path, sc.uid, lo, hi)
    got = _CALLS.get(key)
    if got is not None:
        return got
    import bisect
    out = {}
    if sc.segs:
        starts = [a for a, _e, _i in sc.segs]
        rows = run.store.q("SELECT i, pc FROM ticks WHERE i >= ? AND i < ? AND pc >= ? AND pc < ? AND kind = 0",
                           (sc.segs[0][0], sc.segs[-1][1], lo, hi))
        for i, p in rows:
            k = bisect.bisect_right(starts, i) - 1
            if k >= 0 and i < sc.segs[k][1]:            # not a tick of a callee (recursion runs the same code)
                out[p] = out.get(p, 0) + 1
    _CALLS[key] = out
    while len(_CALLS) > 32:
        _CALLS.pop(next(iter(_CALLS)))
    return out
