"""Value flow queries (spec 6.9, 7.2a): where a value came from (back) and where it went (fwd).

Locations are bytes: ("r", canon, k) and ("m", addr). A node is a group of contiguous bytes
produced by one tick. Edges: copy (unchanged), compute (mixed), const, and roots: input
stream bytes, the initial state (argv/env/auxv, initial registers, data), file bytes,
malloc results, or broken (no rule; the reason is given).
"""

from __future__ import annotations

import re
import threading
import json
from typing import Optional

from . import semantics as S
from .libsum import summary as lib_summary, IN_STREAM
from ..types import Missing

MAX_NODES = 400


def parse_loc(run, loc):
    """'rax' | 'al' | '[0x7ffd1000:8]' | '0x7ffd1000:8' | dict -> list of byte locations."""
    if isinstance(loc, (list, tuple)):
        return list(loc)
    if isinstance(loc, dict):
        if loc.get("kind") == "reg":
            b = S.reg_bytes(run.is64, loc["reg"])
            if b is None:
                return Missing("broken", "unknown register %s" % loc["reg"])
            off, size = loc.get("off"), loc.get("size")
            if off is not None:
                b = [x for x in b if off <= x[2] < off + (size or 1)]
            return b
        return _mem_bytes(loc["addr"], loc.get("size", 1))
    s = str(loc).strip()
    m = re.match(r"^\[?\s*(0x[0-9a-fA-F]+|\d+)\s*(?::\s*(\d+|0x[0-9a-fA-F]+))?\s*\]?$", s)
    if m:
        a = int(m.group(1), 0)
        n = int(m.group(2), 0) if m.group(2) else run.w
        return _mem_bytes(a, n)
    b = S.reg_bytes(run.is64, s)
    if b is None:
        return Missing("broken", "not a location: %s" % s)
    return b


MAX_LOC = 4096          # bytes a memory location may span (each one is followed separately)


def _mem_bytes(a, n):
    if n < 1:
        return Missing("broken", "empty location (size 0)")
    if n > MAX_LOC:
        return Missing("unsupported", "location too large: %d bytes (at most %d)" % (n, MAX_LOC))
    return [("m", a + k) for k in range(n)]


def loc_json(run, group):
    """Contiguous byte group -> {kind, reg/addr, off, size}."""
    first = group[0]
    if first[0] == "r":
        offs = sorted(x[2] for x in group)
        return {"kind": "reg", "reg": _reg_name(run, first[1], offs[0], len(offs)), "canon": first[1],
                "off": offs[0], "size": len(offs)}
    if first[0] == IN_STREAM:
        offs = sorted(x[2] for x in group)
        return {"kind": "input", "fd": first[1], "off": offs[0], "size": len(offs)}
    addrs = sorted(x[1] for x in group)
    return {"kind": "mem", "addr": addrs[0], "size": len(addrs)}


def _reg_name(run, canon, off, size):
    for name, (c, o, sz) in S.ALIAS[run.is64].items():
        if c == canon and o == off and sz == size:
            return name
    if size == 1 and off == 0:
        return canon
    return "%s[%d:%d]" % (canon, off, off + size)


def _groups(locs):
    """Split byte locations into contiguous groups of the same kind."""
    regs, mems, ins = {}, [], {}
    for x in locs:
        if x[0] == "r":
            regs.setdefault(x[1], []).append(x)
        elif x[0] == "m":
            mems.append(x)
        else:
            ins.setdefault(x[1], []).append(x)
    out = []
    for c, lst in regs.items():
        lst = sorted(set(lst), key=lambda x: x[2])
        cur = [lst[0]]
        for x in lst[1:]:
            if x[2] == cur[-1][2] + 1:
                cur.append(x)
            else:
                out.append(cur)
                cur = [x]
        out.append(cur)
    if mems:
        lst = sorted(set(mems), key=lambda x: x[1])
        cur = [lst[0]]
        for x in lst[1:]:
            if x[1] == cur[-1][1] + 1:
                cur.append(x)
            else:
                out.append(cur)
                cur = [x]
        out.append(cur)
    for fd, lst in ins.items():
        lst = sorted(set(lst), key=lambda x: x[2])
        cur = [lst[0]]
        for x in lst[1:]:
            if x[2] == cur[-1][2] + 1:
                cur.append(x)
            else:
                out.append(cur)
                cur = [x]
        out.append(cur)
    return out


class Flow:
    def __init__(self, run):
        self.run = run
        self._ev = {}
        # the node count of the origin tree being built: per thread, since the server answers
        # requests for one run in parallel
        self._tl = threading.local()

    # ------------------------------------------------------------ helpers --
    def event(self, i):
        e = self._ev.get(i)
        if e is None:
            e = self.run.store.event(i)
            if len(self._ev) > 4096:
                self._ev.clear()
            self._ev[i] = e
        return e

    def effect(self, i):
        """Byte effects of tick i: {dst_loc: (srcs, kind)} or Missing. Kinds: copy, compute,
        const, broken, malloc; sources may be input stream bytes."""
        run = self.run
        e = self.event(i)
        if e is None:
            return Missing("unknown", "no tick %d" % i)
        out = {}
        if e["t"] == "step":
            d = S.decode(bytes.fromhex(e["bytes"]), e["pc"], run.is64)
            regs = run.store.regs_at(i)
            for db, per, kind in S.effects(d, regs, run.is64):
                for k, x in enumerate(db):
                    out[x] = (per[k] if k < len(per) else [], kind)
            if d.broken and not out:
                return Missing("broken", d.broken)
            return out
        if e["t"] == "call":
            st = run.at(i)
            summ = lib_summary(run, e, st)
            name = (e.get("name") or "?").split("@")[0]
            if summ is not None:
                for dst, srcs, kind in summ:
                    out[dst] = (srcs, kind)
            # anything else the call changed has no rule
            for a, old, new in (e.get("pre") or []) + (e.get("m") or []):
                for k in range(len(new) // 2):
                    x = ("m", a + k)
                    if x not in out:
                        out[x] = ([], "broken:" + name)
            for rn in (e.get("r") or {}):
                c = S.canon_reg(run.is64, rn) or rn
                for k in range(run.w):
                    x = ("r", c, k)
                    if x not in out:
                        out[x] = ([], "broken:" + name)
            return out
        if e["t"] == "syscall":
            name = e.get("name", "?")
            if name in ("read", "pread64") and e.get("ret", 0) > 0:
                from .libsum import stream_offset
                off = stream_offset(run, i, e)
                buf = e["args"][1]
                for k in range(e["ret"]):
                    out[("m", buf + k)] = ([(IN_STREAM, e["args"][0], off + k)] if off is not None else [],
                                           "copy" if off is not None else "broken:read")
            for a, old, new in (e.get("pre") or []) + (e.get("m") or []):
                for k in range(len(new) // 2):
                    x = ("m", a + k)
                    if x not in out:
                        out[x] = ([], "broken:syscall " + name)
            for rn in (e.get("r") or {}):
                c = S.canon_reg(run.is64, rn) or rn
                for k in range(run.w):
                    x = ("r", c, k)
                    if x not in out:
                        out[x] = ([], "broken:syscall " + name)
            return out
        return Missing("unknown", "tick %d has no effect" % i)

    def def_tick(self, loc, t):
        """Tick (< t) that produced byte `loc` at time t, or None (initial state)."""
        run = self.run
        if loc[0] == "m":
            hit = run.store.last_write(loc[1], t)
            return None if hit is None else hit[0]
        if loc[0] == "r":
            canon, k = loc[1], loc[2]
            hi = t
            while True:
                rows = run.store.q("SELECT i FROM reg_writes WHERE reg = ? AND i < ? ORDER BY i DESC LIMIT 32",
                                   (canon, hi))
                if not rows:
                    return None
                for (i,) in rows:
                    eff = self.effect(i)
                    if isinstance(eff, Missing):
                        return i
                    if loc in eff:
                        return i
                    e = self.event(i)
                    if e["t"] != "step" and canon in (e.get("r") or {}):
                        return i
                hi = rows[-1][0]
        return None

    def _root_initial(self, group):
        run = self.run
        x = group[0]
        if x[0] == "r":
            return {"kind": "initial", "what": "register at process start"}
        a = x[1]
        l = run.launch or {}
        m = run.map_of(a, 0)
        what = "initial memory"
        if m is not None and m.kind == "stack":
            what = "stack at process start (argv/env/auxv area)" if a >= (l.get("sp") or 0) else "stack at start"
            for k, p in enumerate(l.get("argv") or []):
                s = run.at(0).cstr(p, 4096)
                if not isinstance(s, Missing) and p <= a <= p + len(s):
                    return {"kind": "argv", "index": k, "offset": a - p}
            for k, p in enumerate(l.get("envp") or []):
                s = run.at(0).cstr(p, 4096)
                if not isinstance(s, Missing) and p <= a <= p + len(s):
                    return {"kind": "env", "index": k, "offset": a - p}
        elif m is not None and m.path.startswith("/"):
            what = "initial data of %s" % m.path.rsplit("/", 1)[-1]
        return {"kind": "initial", "what": what}

    def _value(self, group, t):
        run = self.run
        x = group[0]
        if x[0] == "m":
            addrs = sorted(y[1] for y in group)
            b = run.at(t).mem(addrs[0], len(addrs))
            return b.data.hex() if b.complete else None
        if x[0] == "r":
            regs = run.store.regs_at(t)
            v = regs.get(x[1])
            if v is None:
                return None
            offs = sorted(y[2] for y in group)
            return bytes(((v >> (8 * o)) & 0xff) for o in offs).hex()
        if x[0] == IN_STREAM:
            from ..io import streams
            _, data = streams(run)
            d = data.get((x[1], "in"), b"")
            offs = sorted(y[2] for y in group)
            return bytes(d[o] for o in offs if o < len(d)).hex()
        return None

    # --------------------------------------------------------------- back --
    def back(self, t, loc, follow="copy", depth=64):
        """Where the value at (time t, loc) came from: a tree."""
        run = self.run
        locs = parse_loc(run, loc)
        if isinstance(locs, Missing):
            return locs
        t = max(0, min(t, run.n))
        self._tl.count = 0
        root = {"t": t, "loc": loc_json(run, locs) if locs else None, "value": self._value(_groups(locs)[0], t)
                if locs else None, "children": self._back(locs, t, follow, depth)}
        root["nodes"] = self._tl.count
        return root

    def _back(self, locs, t, follow, depth):
        run = self.run
        out = []
        by_tick = {}
        for x in locs:
            if x[0] == IN_STREAM:
                by_tick.setdefault(("in",), []).append(x)
                continue
            d = self.def_tick(x, t)
            by_tick.setdefault(d, []).append(x)
        for d, xs in sorted(by_tick.items(), key=lambda kv: (-1 if kv[0] is None else (kv[0] if isinstance(kv[0], int) else -2))):
            for g in _groups(xs):
                self._tl.count += 1
                if self._tl.count > MAX_NODES:
                    out.append({"truncated": True})
                    return out
                if d == ("in",):
                    out.append({"t": None, "loc": loc_json(run, g), "value": self._value(g, 0), "edge": "input",
                                "root": {"kind": "input", "fd": g[0][1], "off": min(y[2] for y in g),
                                         "size": len(g)}, "children": []})
                    continue
                if d is None:
                    out.append({"t": None, "loc": loc_json(run, g), "value": self._value(g, 0), "edge": "initial",
                                "root": self._root_initial(g), "children": []})
                    continue
                node = {"t": d, "loc": loc_json(run, g), "value": self._value(g, d + 1)}
                e = self.event(d)
                node["pc"] = e.get("pc")
                node["text"] = (e.get("asm") or "").strip() if e["t"] == "step" else \
                    ("%s()" % e.get("name") if e["t"] == "call" else "syscall %s" % e.get("name"))
                eff = self.effect(d)
                if isinstance(eff, Missing):
                    node.update(edge="broken", root={"kind": "broken", "reason": eff.reason}, children=[])
                    out.append(node)
                    continue
                kinds = set()
                srcs = []
                for x in g:
                    s, k = eff.get(x, ([], "broken:not written by this tick"))
                    kinds.add(k)
                    srcs.extend(s)
                if "copy" in kinds and kinds <= {"copy", "const"} and "const" in kinds:
                    # e.g. mov eax, [m] / movzx: low bytes copied, upper bytes zeroed
                    node["const_bytes"] = sum(1 for x in g if eff.get(x, ([], ""))[1] == "const")
                    kinds = {"copy"}
                kind = "copy" if kinds == {"copy"} else (
                    "const" if kinds == {"const"} else ("malloc" if kinds == {"malloc"} else (
                        sorted(k for k in kinds if k.startswith("broken"))[0] if any(k.startswith("broken") for k in kinds)
                        else "compute")))
                node["edge"] = kind.split(":")[0]
                if kind.startswith("broken"):
                    node["root"] = {"kind": "broken", "reason": kind.split(":", 1)[1] if ":" in kind else "no rule"}
                    node["children"] = []
                elif kind == "const":
                    node["root"] = {"kind": "const"}
                    node["children"] = []
                elif kind == "malloc":
                    node["root"] = {"kind": "malloc", "tick": d}
                    node["children"] = []
                elif kind == "compute" and follow == "copy":
                    node["sources"] = [loc_json(run, sg) for sg in _groups(srcs)] if srcs else []
                    node["children"] = []
                    node["stopped"] = "compute"
                elif depth <= 0:
                    node["children"] = []
                    node["stopped"] = "depth"
                else:
                    node["children"] = self._back(list(dict.fromkeys(srcs)), d, follow, depth - 1) if srcs else []
                out.append(node)
        return out

    def roots(self, tree):
        """Leaves of a back tree."""
        out = []

        def walk(n):
            ch = n.get("children") or []
            if not ch and "root" in n:
                out.append(n)
            for c in ch:
                walk(c)
        walk(tree)
        return out

    # ---------------------------------------------------------------- fwd --
    def fwd(self, t, loc, follow="copy", limit=200000, max_events=500):
        """Where the value at (time t, loc) went: events in tick order until every tracked
        byte is overwritten or `limit` ticks were scanned."""
        run = self.run
        locs = parse_loc(run, loc)
        if isinstance(locs, Missing):
            return locs
        if not locs:
            return Missing("broken", "empty location")
        tracked = set(locs)
        events = []
        st = run.store
        end = min(run.n, t + limit)
        i = t
        rows_cache = None
        is64 = run.is64
        stop = "end of record"
        for i, regs in st.regs_iter(t, end):
            if not tracked:
                stop = "all tracked bytes overwritten"
                break
            e = self.event(i)
            kind = e["t"]
            if kind == "step":
                d = S.decode(bytes.fromhex(e["bytes"]), e["pc"], is64)
                effs = S.effects(d, regs, is64)
                used = False
                newly = set()
                killed = set()
                for db, per, k in effs:
                    for j, x in enumerate(db):
                        srcs = per[j] if j < len(per) else []
                        hit = any(s in tracked for s in srcs)
                        if hit and (k == "copy" or follow == "all"):
                            newly.add(x)
                            used = True
                        elif hit:
                            used = True
                            killed.add(x)
                        else:
                            killed.add(x)
                # pure reads (cmp/test/...): explicit read operands
                if not used:
                    for op in d.operands:
                        if not op.get("read"):
                            continue
                        if op.get("kind") == "reg":
                            b = S.reg_bytes(is64, op["reg"]) or []
                        elif op.get("kind") == "mem":
                            sl = ("M",) + tuple(op["mem"]) + (op["size"],)
                            b = S.slot_bytes(sl, regs, d, is64) or []
                        else:
                            b = []
                        if any(x in tracked for x in b):
                            used = True
                            break
                if used:
                    to = [loc_json(run, g) for g in _groups(list(newly))] if newly else []
                    events.append({"t": i, "pc": e["pc"], "text": d.text, "kind": "copy" if newly else "use",
                                   "to": to})
                tracked -= killed - newly
                tracked |= newly
            elif kind == "call":
                stt = run.at(i)
                summ = lib_summary(run, e, stt)
                name = (e.get("name") or "?").split("@")[0]
                newly = set()
                if summ is not None:
                    for dst, srcs, k in summ:
                        if any(s in tracked for s in srcs) and (k == "copy" or follow == "all"):
                            newly.add(dst)
                # arguments / pointers into tracked memory
                args = e.get("args") or []
                argregs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] if is64 else []
                info = []
                from ..run import _nargs
                for k, a in enumerate(args[:_nargs(name)]):
                    if is64 and any(("r", argregs[k], j) in tracked for j in range(8)):
                        info.append("arg%d (register)" % k)
                    if any(("m", a + j) in tracked for j in range(16)):
                        info.append("arg%d points to tracked bytes" % k)
                if not is64:
                    sp = regs.get("esp", 0)
                    for k in range(6):
                        if any(("m", sp + 4 + 4 * k + j) in tracked for j in range(4)):
                            info.append("arg%d (stack)" % k)
                if newly or info:
                    events.append({"t": i, "pc": e["pc"], "text": "%s()" % name, "kind": "call",
                                   "to": [loc_json(run, g) for g in _groups(list(newly))] if newly else [],
                                   "detail": info})
                written = set()
                for a, old, new in (e.get("pre") or []) + (e.get("m") or []):
                    for j in range(len(new) // 2):
                        written.add(("m", a + j))
                for rn in (e.get("r") or {}):
                    c = S.canon_reg(is64, rn) or rn
                    for j in range(run.w):
                        written.add(("r", c, j))
                tracked -= written - newly
                tracked |= newly
            elif kind == "syscall":
                name = e.get("name", "?")
                args = e.get("args") or []
                if name in ("write", "sendto") and len(args) > 2:
                    if any(("m", args[1] + j) in tracked for j in range(min(args[2], 1 << 16))):
                        events.append({"t": i, "pc": e["pc"], "text": "syscall %s(fd=%d)" % (name, args[0]),
                                       "kind": "output", "to": []})
                written = set()
                for a, old, new in (e.get("pre") or []) + (e.get("m") or []):
                    for j in range(len(new) // 2):
                        written.add(("m", a + j))
                for rn in (e.get("r") or {}):
                    c = S.canon_reg(is64, rn) or rn
                    for j in range(run.w):
                        written.add(("r", c, j))
                tracked -= written
            if len(events) >= max_events:
                stop = "event limit"
                break
        else:
            if not tracked:
                stop = "all tracked bytes overwritten"      # by the last tick scanned
            elif end < run.n:
                stop = "tick limit (%d)" % limit
        return {"t": t, "loc": loc_json(run, locs), "events": events, "stopped": stop,
                "scanned_to": i, "alive": [loc_json(run, g) for g in _groups(list(tracked))][:32]}

    # ----------------------------------------------------------- operand --
    def operand(self, i, k):
        """Spec 7.2a: operand k of step tick i: value before/after, origin chain, next uses."""
        run = self.run
        d = run.insn(i)
        if d is None:
            return Missing("unsupported", "tick %d is not an instruction" % i)
        if k < 0 or k >= len(d.operands):
            return Missing("broken", "no operand %d" % k)
        op = d.operands[k]
        regs = run.store.regs_at(i)
        res = {"i": i, "operand": op, "text": d.text}
        if op["kind"] == "reg":
            locs = S.reg_bytes(run.is64, op["reg"])
            if locs is None:
                return Missing("unsupported", "register %s is not tracked" % op["reg"])
            res["loc"] = {"kind": "reg", "reg": op["reg"]}
        elif op["kind"] == "mem":
            sl = ("M",) + tuple(op["mem"]) + (op["size"],)
            a = S.mem_addr(sl, regs, d, run.is64)
            locs = [("m", a + j) for j in range(op["size"] or run.w)]
            res["loc"] = {"kind": "mem", "addr": a, "size": op["size"]}
            res["addr_regs"] = [r for r in (op["mem"][1], op["mem"][2]) if r]
            if d.mnemonic == "lea":
                res["note"] = "lea computes the address only"
        else:
            res["loc"] = {"kind": "imm"}
            res["value_before"] = op.get("imm")
            return res
        g = _groups(locs)[0]
        res["value_before"] = self._value(g, i)
        res["value_after"] = self._value(g, i + 1)
        res["reads"] = bool(op.get("read"))
        res["writes"] = bool(op.get("write"))
        if op.get("read") or not op.get("write"):
            tree = self.back(i, locs, follow="copy", depth=64)
            res["origin"] = tree
            res["roots"] = self.roots(tree)
            res["chain"] = _chain(tree)
        if op.get("write"):
            res["uses"] = self.fwd(i + 1, locs, follow="copy", limit=50000, max_events=30)
        else:
            res["uses"] = self.fwd(i + 1, locs, follow="copy", limit=50000, max_events=30) if op.get("read") else None
        return res


def _chain(tree):
    """Ticks on the copy path (first child at each level) for highlighting."""
    out = []
    n = tree
    while n.get("children"):
        n = n["children"][0]
        if n.get("t") is not None:
            out.append(n["t"])
    return out
