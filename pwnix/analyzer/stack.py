"""Shadow stack, stack map and stack events (spec 5.4, 6.2).

Frames come from control events recorded at ingest (call / ret instructions, callbacks
from library code, calls that return). A `ret` that does not pop the top frame's return
address is an event and marks the frame list broken from that tick; frames whose return
slot is below the stack pointer are dropped (they are no longer on the stack).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from . import dwarf as D
from .flow import semantics as S
from .ingest import (CTL_CALL, CTL_RET, CTL_CALLBACK, CTL_PUSH_BP, CTL_SP_LEAVE, CTL_SP_BACK, CTL_CANARY,
                     CTL_PRUNE)
from .types import Missing

SNAP_EVERY = 512


class _Frame:
    __slots__ = ("func", "slot", "ret", "entered", "via", "bp_slot", "canary_tick", "canary_reg", "exit",
                 "uid", "parent_ret", "depth", "parent")

    def copy(self):
        f = _Frame()
        for k in self.__slots__:
            setattr(f, k, getattr(self, k))
        return f


class Shadow:
    """Replays control events once; keeps snapshots for seeking and all frames ever."""

    def __init__(self, run):
        self.run = run
        w = run.w
        rows = run.store.q("SELECT i, op, sp, slot, value, target, extra FROM ctl ORDER BY rowid")
        # a crash on the last tick's own instruction (ret to a non-canonical address, call to an
        # unmapped one): it did not complete, so its call/return did not happen
        sm = run.summary or {}
        if sm.get("reason") == "crash" and run.n > 0:
            tk = run.tick(run.n - 1)
            if tk is not None and tk.pc is not None and tk.pc == sm.get("pc"):
                rows = [r for r in rows if not (r[0] == run.n - 1 and r[1] in (CTL_CALL, CTL_RET))]
        self.rows = rows
        self.row_i = [r[0] for r in rows]
        self.snaps = []                 # (row index, frames tuple, broken)
        self.events = []                # spec 6.2 events from control flow
        self.all = []                   # every frame ever pushed
        frames = []
        broken = None
        uid = 0
        for k, (i, op, sp, slot, value, target, extra) in enumerate(rows):
            if k % SNAP_EVERY == 0:
                self.snaps.append((k, [f.copy() for f in frames], broken))
            if op in (CTL_CALL, CTL_CALLBACK):
                f = _Frame()
                f.func, f.slot, f.ret, f.entered = target, slot, value, i + 1
                f.via = "call" if op == CTL_CALL else "callback"
                f.bp_slot = f.canary_tick = f.canary_reg = f.exit = None
                f.uid = uid
                f.parent_ret = None
                f.depth = len(frames)
                f.parent = frames[-1].uid if frames else -1
                uid += 1
                frames.append(f)
                self.all.append(f)
            elif op == CTL_RET:
                top = frames[-1] if frames else None
                if top is not None and top.slot == slot and top.ret == value:
                    top.exit = i + 1
                    frames.pop()
                else:
                    ev = {"i": i, "type": "ret_mismatch", "slot": slot, "to": value,
                          "expected": top.ret if top else None, "expected_slot": top.slot if top else None}
                    self.events.append(ev)
                    if broken is None:
                        broken = i
                    while frames and frames[-1].slot < slot + w:
                        frames[-1].exit = i + 1
                        frames.pop()
            elif op == CTL_PRUNE:
                while frames and frames[-1].slot < sp:
                    frames[-1].exit = i + 1
                    frames.pop()
            elif op == CTL_PUSH_BP:
                if frames and frames[-1].bp_slot is None and frames[-1].slot > slot:
                    frames[-1].bp_slot = slot
            elif op == CTL_CANARY:
                if frames and frames[-1].canary_tick is None:
                    frames[-1].canary_tick = i
                    frames[-1].canary_reg = extra
            elif op in (CTL_SP_LEAVE, CTL_SP_BACK):
                self.events.append({"i": i, "type": "sp_leaves_stack" if op == CTL_SP_LEAVE else "sp_back_on_stack",
                                    "sp": sp, "insn": extra})
        self.final = frames
        self.final_broken = broken
        self.by_entered = {f.entered: f for f in self.all}
        self.children = {}
        for f in self.all:
            self.children.setdefault(f.parent, []).append(f)

    def at(self, t):
        """(frames at time t, broken-from tick or None)."""
        k = bisect.bisect_left(self.row_i, t)          # rows with i < t
        s = (k // SNAP_EVERY)
        if s >= len(self.snaps):
            s = len(self.snaps) - 1
        if s < 0:
            return [], None
        start, frames, broken = self.snaps[s]
        frames = [f.copy() for f in frames]
        w = self.run.w
        for (i, op, sp, slot, value, target, extra) in self.rows[start:k]:
            if op in (CTL_CALL, CTL_CALLBACK):
                f = _Frame()
                f.func, f.slot, f.ret, f.entered = target, slot, value, i + 1
                f.via = "call" if op == CTL_CALL else "callback"
                f.bp_slot = f.canary_tick = f.canary_reg = f.exit = None
                f.uid = -1
                f.parent_ret = None
                f.depth = len(frames)
                f.parent = None
                frames.append(f)
            elif op == CTL_RET:
                top = frames[-1] if frames else None
                if top is not None and top.slot == slot and top.ret == value:
                    frames.pop()
                else:
                    if broken is None:
                        broken = i
                    while frames and frames[-1].slot < slot + w:
                        frames.pop()
            elif op == CTL_PRUNE:
                while frames and frames[-1].slot < sp:
                    frames.pop()
            elif op == CTL_PUSH_BP:
                if frames and frames[-1].bp_slot is None and frames[-1].slot > slot:
                    frames[-1].bp_slot = slot
            elif op == CTL_CANARY:
                if frames and frames[-1].canary_tick is None:
                    frames[-1].canary_tick = i
                    frames[-1].canary_reg = extra
        return frames, broken

    def depths(self, start, end):
        """{tick: call depth} for ticks in [start, end)."""
        frames, _ = self.at(start)
        d = len(frames)
        k = bisect.bisect_left(self.row_i, start)
        out = {}
        rows = self.rows
        w = self.run.w
        stack_slots = [f.slot for f in frames]
        rets = [f.ret for f in frames]
        for i in range(start, end):
            out[i] = len(stack_slots)
            while k < len(rows) and rows[k][0] == i:
                _, op, sp, slot, value, target, extra = rows[k]
                if op in (CTL_CALL, CTL_CALLBACK):
                    stack_slots.append(slot)
                    rets.append(value)
                elif op == CTL_RET:
                    if stack_slots and stack_slots[-1] == slot and rets[-1] == value:
                        stack_slots.pop()
                        rets.pop()
                    else:
                        while stack_slots and stack_slots[-1] < slot + w:
                            stack_slots.pop()
                            rets.pop()
                elif op == CTL_PRUNE:
                    while stack_slots and stack_slots[-1] < sp:
                        stack_slots.pop()
                        rets.pop()
                k += 1
        return out


def shadow(run):
    return run.analysis("shadow", lambda: Shadow(run))


# ------------------------------------------------------- function scopes --
class Scope:
    """The ticks of one function call, its own instructions only: the ticks of the calls it
    makes are left out (each shows on the tick that made the call, as `child`).
    uid -1 is the top level (the program outside any recorded frame)."""

    def __init__(self, run, sh, f):
        self.run = run
        self.frame = f
        n = run.n
        self.uid = f.uid if f is not None else -1
        self.lo = f.entered if f is not None else 0
        self.hi = min(n, f.exit if f is not None and f.exit is not None else n)
        self.segs = []                    # (first tick, end tick, index of the first tick)
        self.child_at = {}                # tick that made the call -> child frame
        cur = self.lo
        idx = 0
        for c in sh.children.get(self.uid, []):
            a = max(cur, min(c.entered, self.hi))
            if a > cur:
                self.segs.append((cur, a, idx))
                idx += a - cur
            self.child_at[c.entered - 1] = c
            cur = max(cur, min(self.hi, c.exit if c.exit is not None else self.hi))
        if self.hi > cur:
            self.segs.append((cur, self.hi, idx))
            idx += self.hi - cur
        self.count = idx
        self.starts = [s[0] for s in self.segs]

    def index_of(self, t):
        k = bisect.bisect_right(self.starts, t) - 1
        if k < 0:
            return None
        a, b, idx = self.segs[k]
        return idx + (t - a) if t < b else None

    def ticks(self, offset, limit):
        idxs = [s[2] for s in self.segs]
        k = max(0, bisect.bisect_right(idxs, offset) - 1)
        out = []
        while k < len(self.segs) and len(out) < limit:
            a, b, idx = self.segs[k]
            t = a + max(0, offset - idx)
            while t < b and len(out) < limit:
                out.append(t)
                t += 1
            k += 1
        return out

    def step(self, t, d):
        """Next (d=1) or previous (d=-1) tick of this function from t; leaving the function
        goes to the caller (the tick after its return, or the tick that made the call)."""
        k = bisect.bisect_right(self.starts, t) - 1           # last segment starting at or before t
        inside = k >= 0 and t < self.segs[k][1]
        if d > 0:
            if inside and t + 1 < self.segs[k][1]:
                return t + 1
            if k + 1 < len(self.segs):
                return self.segs[k + 1][0]
            return self.hi                                     # past the return: in the caller
        if inside:
            if t - 1 >= self.segs[k][0]:
                return t - 1
            k -= 1
        if k >= 0:
            return self.segs[k][1] - 1
        return max(0, self.lo - 1)                             # before the entry: the call


def scope_at(run, t):
    """Scope of the innermost function call running at tick t, and the chain of callers."""
    sh = shadow(run)
    fr, _ = sh.at(t)
    chain = [sh.by_entered.get(f.entered) for f in fr]
    chain = [f for f in chain if f is not None]
    f = chain[-1] if chain else None
    return _scope(run, sh, f), chain


def scope_of(run, uid):
    sh = shadow(run)
    f = sh.all[uid] if 0 <= uid < len(sh.all) else None
    return _scope(run, sh, f)


def _scope(run, sh, f):
    uid = f.uid if f is not None else -1
    cache = run.analysis("scopes", dict)
    sc = cache.get(uid)
    if sc is None:
        sc = cache[uid] = Scope(run, sh, f)
    return sc


def frame_name(run, f):
    if f is None:
        return "(top level)"
    rng = func_range(run, f.func)
    return (rng[2] if rng else None) or run.symbols.lookup(f.func, f.entered) or "%#x" % f.func


def call_depths(run, start, end):
    return shadow(run).depths(max(0, start), min(end, run.n))


# ------------------------------------------------------------- stack map --
@dataclass
class Slot:
    lo: int
    size: int
    kind: str                    # ret | saved_bp | canary | var | param | access | lib_write | user
    name: Optional[str] = None
    type: Optional[str] = None
    cfa_off: Optional[int] = None
    value: Optional[str] = None
    value_kind: Optional[str] = None
    sym: Optional[str] = None
    writer: Optional[int] = None
    detail: Optional[dict] = None

    def to_json(self):
        return asdict(self)


@dataclass
class Frame:
    index: int
    func: Optional[int]
    name: Optional[str]
    entered: Optional[int]
    via: str
    cfa: Optional[int]
    lo: int
    hi: int
    ret_slot: Optional[int]
    ret_expected: Optional[int]
    ret_now: Optional[int]
    ret_overwritten: bool
    slots: List[Slot] = field(default_factory=list)
    source: str = "none"         # dwarf | access | library | none
    note: Optional[str] = None

    def to_json(self):
        d = asdict(self)
        d["slots"] = [s.to_json() for s in self.slots]
        return d


def func_range(run, addr):
    """(lo, hi, name) of the function containing/starting at addr, from symbols."""
    m = run.map_of(addr, run.n) or run.map_of(addr, 0)
    if m is not None and m.path.startswith("/"):
        e = run.symbols.elf(m.path)
        if not isinstance(e, Missing):
            b = run.symbols.bias(m.path, run.n) or 0
            hit = e.lookup(addr - b)
            if hit:
                n, off = hit
                for sa, sz, sn in e.syms:
                    if sn == n and sa == addr - b - off:
                        if sz <= 0:                    # asm labels, _start: up to the next symbol
                            nxt = [x for x, _s, _n in e.syms if x > sa]
                            sz = min(min(nxt) - sa, 0x1000) if nxt else 1
                        return (sa + b, sa + b + max(sz, 1), n)
    # the recorder's function list covers the main binary only: an address elsewhere (shellcode
    # on the stack or heap, a library) is not in the nearest function below it
    if run.meta_funcs and (m is None or m.kind == "binary"):
        addrs, names = run.meta_funcs
        k = bisect.bisect_right(addrs, addr) - 1
        if k >= 0:
            hi = addrs[k + 1] if k + 1 < len(addrs) else addrs[k] + 0x1000
            pe = run.plt_end(addrs[k])
            if pe is not None:
                hi = min(hi, pe)
            if addrs[k] <= addr < hi:
                return (addrs[k], hi, names[k])
    return None


def _dwarf_for(run, addr):
    m = run.map_of(addr, run.n) or run.map_of(addr, 0)
    if m is None or not m.path.startswith("/"):
        return None, 0
    e = run.symbols.elf(m.path)
    if isinstance(e, Missing) or not e.has_debug:
        return None, 0
    ref = run.files.ref(m.path)
    loc = run.files.local(m.path)
    if isinstance(loc, Missing):
        return None, 0
    key = run.analysis("dwarf:" + m.path, lambda: D.load(loc, (ref.sha256 if ref and ref.sha256 else None)))
    b = run.symbols.bias(m.path, run.n) or 0
    for fn in key["funcs"]:
        if fn["lo"] + b == addr:
            return fn, b
    return None, b


def frames(run, t):
    """Stack map at time t (spec 5.4), innermost frame last."""
    sh = shadow(run)
    fr, broken = sh.at(t)
    st = run.at(t)
    sp = st.reg(run.sp)
    w = run.w
    maps = st.maps
    stack = next((m for m in maps if m.kind == "stack"), None)
    out = []
    names = _user_names(run)
    for k, f in enumerate(fr):
        cfa = f.slot + w
        hi = cfa
        lo = (fr[k + 1].slot + w) if k + 1 < len(fr) else sp
        if lo > hi:
            lo = hi
        rng = func_range(run, f.func)
        name = rng[2] if rng else run.symbols.lookup(f.func, t)
        ret_now = st.word(f.slot)
        ret_now = None if isinstance(ret_now, Missing) else ret_now
        F = Frame(index=k, func=f.func, name=name, entered=f.entered, via=f.via, cfa=cfa, lo=lo, hi=hi,
                  ret_slot=f.slot, ret_expected=f.ret, ret_now=ret_now,
                  ret_overwritten=ret_now is not None and ret_now != f.ret)
        F.slots.append(_slot(run, st, t, f.slot, w, "ret", "return address", None, cfa))
        if f.bp_slot is not None:
            F.slots.append(_slot(run, st, t, f.bp_slot, w, "saved_bp", "saved " + run.bp, None, cfa))
        if f.canary_tick is not None:
            cs = canary_slot(run, f)
            if cs is not None:
                F.slots.append(_slot(run, st, t, cs, w, "canary", "canary", None, cfa))
        fm = run.map_of(f.func, t)
        is_lib = (fm is not None and fm.kind in ("libc", "ld", "file", "vdso")) or (name or "").endswith("@plt")
        fn, _b = (None, 0) if is_lib else _dwarf_for(run, f.func)
        if fn is not None:
            fn = dict(fn, _bias=_b)
        if is_lib:
            F.source = "library"
            F.note = "library function: recorded per call, its locals are not tracked"
        elif fn is not None:
            F.source = "dwarf"
            for v in fn["vars"]:
                a = _var_addr(run, v, fn, f, cfa)
                if a is None:
                    continue
                if not (lo <= a < hi or v.get("param")):
                    pass
                F.slots.append(_slot(run, st, t, a, max(v["size"] or 1, 1), "param" if v.get("param") else "var",
                                     v["name"], v["type"], cfa))
        else:
            acc = accesses(run, f, t, lo, hi)
            if acc is not None:
                F.source = "access"
                for a in acc:
                    s = _slot(run, st, t, cfa + a["cfa_off"], a["size"], a["kind"], a.get("name"), None, cfa)
                    s.detail = a
                    F.slots.append(s)
        # user names (project-wide, by function and CFA offset)
        for u in names.get(name or "", []):
            F.slots.append(_slot(run, st, t, cfa + u["cfa_off"], u["size"], "user", u["name"], u.get("type"), cfa))
        F.slots.sort(key=lambda s: (-s.lo, s.kind != "ret"))
        if broken is not None:
            F.note = "frame list broken from tick %d (a ret did not return to its caller)" % broken
        out.append(F)
    return out


def _slot(run, st, t, a, size, kind, name, typ, cfa):
    b = st.mem(a, min(size, 64))
    val = b.data.hex() if b.complete else None
    vk = sym = None
    if b.complete and size == run.w:
        v = int.from_bytes(b.data, "little")
        m = run.map_of(v, t)
        if m is not None:
            vk = m.kind
            sym = run.symbols.lookup(v, t)
    lw = run.last_writer(a, t)
    return Slot(lo=a, size=size, kind=kind, name=name, type=typ, cfa_off=a - cfa if cfa is not None else None,
                value=val, value_kind=vk, sym=sym, writer=lw.tick)


def _var_addr(run, v, fn, f, cfa):
    loc = v.get("loc")
    if not loc:
        return None
    if loc[0] == "addr":
        return loc[1] + (fn.get("_bias") or 0)                  # link-time address (PIE: + load bias)
    if loc[0] == "fbreg":
        fb = fn.get("frame_base")
        if fb and fb[0] == "cfa":
            return cfa + loc[1]
        bpno = 6 if run.is64 else 5
        if fb and fb[0] == "breg":
            if fb[1] == bpno and f.bp_slot is not None:
                return f.bp_slot + fb[2] + loc[1]
        if fb and fb[0] == "reg" and fb[1] == bpno and f.bp_slot is not None:
            return f.bp_slot + loc[1]                           # clang: the frame base is rbp itself
        return None
    if loc[0] == "breg":
        bpno = 6 if run.is64 else 5
        if loc[1] == bpno and f.bp_slot is not None:
            return f.bp_slot + loc[2]
    return None


def canary_slot(run, f):
    """Stack address where the canary loaded at f.canary_tick was stored: the first copy of
    the loaded register into memory within the next 16 ticks (instruction semantics)."""
    reg = f.canary_reg
    if not reg:
        return None
    canon = S.canon_reg(run.is64, reg)
    for i, regs in run.store.regs_iter(f.canary_tick + 1, min(run.n, f.canary_tick + 17)):
        d = run.insn(i)
        if d is None:
            continue
        for dst, srcs, kind, bm in d.assigns:
            if kind == "copy" and dst[0] in ("M", "S") and any(s[0] == "R" and s[1] == canon for s in srcs):
                b = S.slot_bytes(dst, regs, d, run.is64)
                if b:
                    return b[0][1]
    return None


def accesses(run, f, t, lo, hi):
    """Program memory accesses inside this frame's range, by instructions of the frame's function
    executed while it was live (until t). One entry per (CFA offset, size, read/write)."""
    rng = func_range(run, f.func)
    if rng is None:
        return None
    flo, fhi, _ = rng
    end = min(t, f.exit if f.exit is not None else t)
    cfa = f.slot + run.w
    st = run.store
    rows = st.q("SELECT pc, COUNT(*), MIN(i) FROM ticks WHERE kind = 0 AND i >= ? AND i < ? AND pc >= ? AND pc < ? "
                "GROUP BY pc", (f.entered, end, flo, fhi))
    # decode first, then fetch every register set needed in one ordered pass
    todo = []
    need = []
    for pc, cnt, first in rows:
        d = run.insn(first)
        if d is None:
            continue
        mems = [op for op in d.operands if op.get("kind") == "mem" and op["mem"][0] not in ("fs", "gs")]
        if not mems:
            continue
        moving = cnt > 1 and any(not (op["mem"][2] is None and op["mem"][1] in (run.sp, run.bp, None)) for op in mems)
        runs = [k for (k,) in st.q("SELECT i FROM ticks WHERE pc = ? AND i >= ? AND i < ? ORDER BY i LIMIT 256",
                                   (pc, f.entered, end))] if moving else []
        todo.append((pc, cnt, first, d, mems, runs))
        need.append(first)
        need.extend(runs)
    regs_of = st.regs_many(need)
    acc = {}
    for pc, cnt, first, d, mems, runs in todo:
        regs = regs_of[first]
        for op in mems:
            seg, base, index, scale, disp = op["mem"]
            slot = ("M", seg, base, index, scale, disp, op["size"])
            a = S.mem_addr(slot, regs, d, run.is64)
            a_hi = a + (op["size"] or 1)
            fixed = index is None and base in (run.sp, run.bp, None)
            if cnt > 1 and not fixed:
                # the address can move between executions (buf[i] in a loop): the extent over
                # the executions (up to 256 of them)
                for k in runs:
                    x = S.mem_addr(slot, regs_of[k], d, run.is64)
                    if cfa - 0x100000 < x < cfa + 0x1000:
                        a, a_hi = min(a, x), max(a_hi, x + (op["size"] or 1))
            if d.mnemonic == "lea":
                kind = "addr_taken"
            elif op["write"]:
                kind = "write"
            else:
                kind = "read"
            if not (cfa - 0x100000 < a < cfa + 0x1000):
                continue
            key = (a - cfa, a_hi - a, kind)
            e = acc.get(key)
            if e is None:
                acc[key] = {"cfa_off": a - cfa, "size": a_hi - a, "kind": "access", "access": kind,
                            "count": cnt, "first": first, "pcs": [pc]}
                if cnt > 1 and not fixed:
                    acc[key]["varies"] = True
            else:
                e["count"] += cnt
                e["first"] = min(e["first"], first)
                if len(e["pcs"]) < 8:
                    e["pcs"].append(pc)
    out = sorted(acc.values(), key=lambda e: e["cfa_off"])
    # library calls / syscalls that wrote into the frame
    for i, seq, a, old, new, src in st.writes_in(lo, hi, f.entered, end, limit=5000):
        if src not in (1, 2):
            continue
        row = st.q1("SELECT name FROM ticks WHERE i = ?", (i,))
        nm = row[0] if row else "?"
        last = out[-1] if out and out[-1].get("access") == "lib_write" and out[-1]["first"] == i else None
        if last is not None and last["cfa_off"] + last["size"] == a - cfa:
            last["size"] += len(new)
        else:
            out.append({"cfa_off": a - cfa, "size": len(new), "kind": "lib_write", "access": "lib_write",
                        "count": 1, "first": i, "name": "%s()" % nm})
    return out


def _user_names(run):
    from .workspace import project_data
    pd = run.analysis("project_data", lambda: project_data(run))
    return pd.get("stack_names", {})


def set_slot_name(run, func, cfa_off, size, name, typ=None):
    from .workspace import project_data
    pd = run.analysis("project_data", lambda: project_data(run))
    names = pd.get("stack_names", {})
    lst = [u for u in names.get(func, []) if not (u["cfa_off"] == cfa_off and u["size"] == size)]
    if name:
        lst.append({"cfa_off": cfa_off, "size": size, "name": name, "type": typ})
    names[func] = lst
    pd.set("stack_names", names)
    run.forget_frames()
    return lst


# ---------------------------------------------------------- stack events --
def stack_events(run):
    """Spec 6.2: writes to live return-address / saved-bp / canary slots, rets that do not
    return to their caller, stack pivots, __stack_chk_fail calls."""
    def build():
        sh = shadow(run)
        out = list(sh.events)
        st = run.store
        w = run.w
        for f in sh.all:
            end = f.exit if f.exit is not None else run.n
            slots = [("ret", f.slot)]
            if f.bp_slot is not None:
                slots.append(("saved_bp", f.bp_slot))
            if f.canary_tick is not None:
                cs = canary_slot(run, f)
                if cs is not None:
                    slots.append(("canary", cs))
            for kind, a in slots:
                start = f.entered if kind == "ret" else f.entered + 1
                for i, seq, wa, old, new, src in st.writes_in(a, a + w, start, end, limit=50):
                    if old is not None and bytes(old) == bytes(new):
                        continue
                    if kind == "saved_bp" and i <= (f.entered + 8) and src == 0:
                        # the push that created the slot
                        d = run.insn(i)
                        if d is not None and d.mnemonic == "push":
                            continue
                    if kind == "canary" and i <= f.canary_tick + 17:
                        continue                        # the store that placed the canary
                    out.append({"i": i, "type": kind + "_overwritten", "slot": a, "frame_func": f.func,
                                "frame_entered": f.entered, "addr": wa,
                                "old": bytes(old).hex() if old is not None else None, "new": bytes(new).hex()})
        for (i,) in st.q("SELECT i FROM ticks WHERE kind = 1 AND name IN ('__stack_chk_fail', '__stack_chk_fail_local')"):
            out.append({"i": i, "type": "stack_chk_fail"})
        out.sort(key=lambda e: (e["i"], e.get("slot") or 0))
        for e in out:
            for key in ("to", "frame_func"):
                if e.get(key) is not None:
                    e[key + "_sym"] = run.symbols.lookup(e[key], e["i"])
        return out
    return run.analysis("stack_events", build)
