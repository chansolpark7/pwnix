"""Attack-oriented views: crash (6.4), ROP chain (6.6), format strings (6.7), protections (6.8),
shellcode (6.10), notable events, Markdown report (7.3)."""

from __future__ import annotations

import json

from .flow import semantics as S
from .types import Missing


# ------------------------------------------------------------------ crash --
def crash(run):
    """Spec 6.4: the faulting instruction, signal, the address it touched, and the origin of
    the registers that formed it."""
    s = run.summary
    if s.get("reason") != "crash":
        return None
    last = run.n - 1
    tk = run.tick(last)
    pc = s.get("pc")
    res = {"signal": s.get("sig"), "signo": s.get("signo"), "pc": pc, "pc_sym": run.symbols.lookup(pc, run.n) if pc else None,
           "last_tick": last, "last_text": tk.text if tk else None}
    regs = run.regs(run.n)
    res["regs"] = regs
    # the instruction at the faulting pc (it did not complete, so it is not a tick)
    st = run.at(run.n)
    pcm = run.map_of(pc, run.n) if pc is not None else None
    res["pc_region"] = pcm.kind if pcm else "unmapped"
    if pcm is None or "x" not in (pcm.perm or ""):
        res["cause"] = "pc %#x is %s" % (pc or 0, "not mapped" if pcm is None else "not executable (%s)" % pcm.perm)
        # how did pc get there: the last completed instruction's control transfer (a tick
        # recorded at the bad pc itself has no instruction)
        k = last
        while k >= 0 and run.tick(k) is not None and run.tick(k).pc == pc:
            k -= 1
        tk = run.tick(k) if k >= 0 else None
        res["transfer_tick"] = k if tk is not None else None
        if tk is not None and tk.kind == "step":
            last = k
            d = run.insn(last)
            if d is not None and d.is_ret:
                res["via"] = "ret"
                res["origin"] = run.flow.back(last, "[%#x:%d]" % (run.regs(last)[run.sp], run.w), depth=32)
            elif d is not None and (d.is_jump or d.is_call):
                res["via"] = d.mnemonic
        return res
    code = st.mem(pc, 16)
    if code.complete:
        d = S.decode(code.data, pc, run.is64)
        res["insn"] = d.text
        if d.is_ret:
            # ret faults on the popped target (e.g. a non-canonical address on amd64)
            sp = regs[run.sp]
            tgt = st.word(sp)
            res["via"] = "ret"
            res["target"] = None if isinstance(tgt, Missing) else tgt
            if res["target"] is not None and run.map_of(res["target"], run.n) is None:
                res["cause"] = "return target %#x is not mapped" % res["target"]
            res["origin"] = run.flow.back(run.n, "[%#x:%d]" % (sp, run.w), depth=32)
        accesses = []
        for k, op in enumerate(d.operands):
            if op.get("kind") == "mem":
                sl = ("M",) + tuple(op["mem"]) + (op["size"],)
                a = S.mem_addr(sl, regs, d, run.is64)
                m = run.map_of(a, run.n)
                acc = {"operand": k, "addr": a, "size": op["size"], "read": op["read"], "write": op["write"],
                       "region": m.kind if m else "unmapped", "perm": m.perm if m else None}
                if m is None or (op["write"] and "w" not in m.perm) or (op["read"] and "r" not in m.perm):
                    acc["faults"] = True
                acc["origin"] = {}
                for r in (op["mem"][1], op["mem"][2]):
                    if r and r not in ("rip", "eip"):
                        acc["origin"][r] = run.flow.back(run.n, r, depth=32)
                accesses.append(acc)
        # implicit stack accesses: leave reads [bp], pop/ret read [sp], push/call write [sp-w]
        mn = d.mnemonic.split()[-1] if d.mnemonic else ""
        bpn = "rbp" if run.is64 else "ebp"
        imp = None
        if mn == "leave":
            imp = (bpn, regs.get(bpn, 0), True, False)
        elif mn in ("pop", "ret", "retf", "popf", "popfq", "popfd"):
            imp = (run.sp, regs.get(run.sp, 0), True, False)
        elif mn in ("push", "call", "pushf", "pushfq", "pushfd"):
            imp = (run.sp, (regs.get(run.sp, 0) - run.w) & ((1 << (8 * run.w)) - 1), False, True)
        if imp is not None and not any(x.get("faults") for x in accesses):
            r, a, rd, wr = imp
            m = run.map_of(a, run.n)
            acc = {"operand": None, "implicit": True, "addr": a, "size": run.w, "read": rd, "write": wr,
                   "region": m.kind if m else "unmapped", "perm": m.perm if m else None}
            if m is None or (wr and "w" not in m.perm) or (rd and "r" not in m.perm):
                acc["faults"] = True
                res.setdefault("cause", "%s %s %#x (%s = %#x)" % (
                    mn, "reads" if rd else "writes", a,
                    "unmapped" if m is None else "not %s" % ("writable" if wr else "readable"), r, regs.get(r, 0)))
            acc["origin"] = {r: run.flow.back(run.n, r, depth=32)}
            accesses.append(acc)
        res["accesses"] = accesses
    return res


# -------------------------------------------------------------------- rop --
def rop(run):
    """Spec 6.6: ticks executed in ROP mode, grouped into gadgets (runs ending in ret)."""
    rows = run.store.q("SELECT i, kind, pc FROM ticks WHERE mode = 2 ORDER BY i")
    gadgets = []
    cur = None
    for i, kind, pc in rows:
        tk = run.tick(i)
        if cur is None or (cur["end"] != i - 1):
            cur = None
        if cur is None:
            regs = run.regs(i)
            cur = {"start": i, "end": i, "addr": pc, "sym": run.symbols.lookup(pc, i), "insns": [],
                   "sp": regs.get(run.sp)}
            gadgets.append(cur)
        cur["end"] = i
        cur["insns"].append({"i": i, "text": tk.text, "kind": tk.kind, "regs": tk.regs})
        if tk.kind == "call" or (tk.kind == "step" and tk.text.startswith("ret")):
            cur = None
    for g in gadgets:
        g["regs_after"] = {k: v for k, v in run.regs(g["end"] + 1).items() if k not in (run.ip,)}
    return gadgets


# -------------------------------------------------------------------- fsb --
PRINTF = {"printf": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1, "snprintf": 2, "__printf_chk": 1,
          "__fprintf_chk": 2, "__sprintf_chk": 3, "__snprintf_chk": 4}


def fsb_calls(run):
    names = ",".join("'%s'" % n for n in PRINTF)
    return [{"i": i, "name": n} for i, n in run.store.q(
        "SELECT i, name FROM ticks WHERE kind = 1 AND name IN (%s) ORDER BY i" % names)]


MAX_POS = 4096


def fsb(run, i):
    """Spec 6.7: conversions of the format string of printf-family call i and where each
    argument is read from (ABI), with the value."""
    e = run.store.event(i)
    if e is None or e.get("t") != "call":
        return Missing("broken", "tick %d is not a call" % i)
    name = (e.get("name") or "").split("@")[0]
    if name not in PRINTF:
        return Missing("unsupported", "%s is not a printf-family function" % name)
    fi = PRINTF[name]
    st = run.at(i)
    regs = st.regs
    w = run.w

    # the return address slot: [sp] at a direct entry; deeper when entered through the lazy
    # binding resolver (its PLT pushes); found by the recorded return address
    sp = regs[run.sp]
    ret_slot = sp
    ret_to = e.get("ret_to") or e.get("at")
    if ret_to is not None:
        for k in range(8):
            if st.word(sp + k * w) == ret_to:
                ret_slot = sp + k * w
                break

    def fixed_loc(k):
        """Location of fixed (integer/pointer) argument k (0-based) before the variadic ones."""
        if run.is64:
            order = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            return {"reg": order[k]}, regs.get(order[k])
        a = ret_slot + w + k * w
        v = st.word(a)
        return {"addr": a}, (None if isinstance(v, Missing) else v)

    loc, fmt_ptr = fixed_loc(fi)
    fmt = st.cstr(fmt_ptr, 4096) if fmt_ptr is not None else Missing("unknown", "no format pointer")
    if isinstance(fmt, Missing):
        return fmt
    specs = _parse_format(fmt)
    # the class of each variadic argument (1-based position): from the conversions that use it
    types = {}
    seq = 1
    positional = any(sp["pos"] is not None for sp in specs)
    for sp in specs:
        for part in ("width", "prec"):
            star = sp[part]
            if star is None:
                continue
            if star:
                p = star
            else:
                p = seq
                seq += 1
            types.setdefault(p, "int")
            sp[part + "_arg"] = p
        if sp["conv"] == "%":
            continue
        # numbered conversions name their argument; unnumbered ones (also when mixed in, as
        # in "%7$p%n") take the next argument in order
        if sp["pos"] is not None:
            p = sp["pos"]
        else:
            p = seq
            seq += 1
        types.setdefault(p, _arg_class(sp, run.is64))
        sp["arg"] = p
    # glibc takes positions 1..NL_ARGMAX (4096); others (%0$x, %999999999$p) name no argument
    nargs = min(max(types), MAX_POS) if types else 0
    locs = {}
    if run.is64:
        gp, fp, slot = fi + 1, 0, 0
        for p in range(1, nargs + 1):
            c = types.get(p, "int")
            if c == "ldouble":
                slot += slot & 1                                   # 16-byte aligned
                locs[p] = ("stack", ret_slot + w + slot * 8, 16)
                slot += 2
            elif c == "double" and fp < 8:
                locs[p] = ("xmm", "xmm%d" % fp, 8)
                fp += 1
            elif c != "double" and gp < 6:
                locs[p] = ("reg", ["rdi", "rsi", "rdx", "rcx", "r8", "r9"][gp], 8)
                gp += 1
            else:
                locs[p] = ("stack", ret_slot + w + slot * 8, 8)
                slot += 1
    else:
        off = ret_slot + w + (fi + 1) * 4
        for p in range(1, nargs + 1):
            n = {"int": 4, "int64": 8, "double": 8, "ldouble": 12}[types.get(p, "int")]
            locs[p] = ("stack", off, n)
            off += n

    def value(p):
        if p not in locs:
            return {"note": "position %s is out of range" % p}, None
        kind, where, n = locs[p]
        if kind == "reg":
            return {"reg": where}, regs.get(where)
        if kind == "xmm":
            return {"reg": where}, None                            # vector registers are not recorded
        b = st.mem(where, n)
        return {"addr": where, "size": n}, (int.from_bytes(b.data, "little") if b.complete else None)

    convs = []
    for sp in specs:
        if sp["conv"] == "%":
            continue
        p = sp["arg"]
        where, val = value(p)
        ent = {"text": sp["text"], "conv": sp["conv"], "length": sp["length"], "arg": p, "loc": where,
               "value": val, "class": types.get(p, "int")}
        for part in ("width", "prec"):
            if part + "_arg" in sp:
                ent[part + "_arg"] = sp[part + "_arg"]
        if positional and 1 <= p <= MAX_POS and any(q not in types for q in range(1, p)):
            ent["note"] = "positions before %d are not used by the format: their classes are taken as int" % p
        if isinstance(val, int) and ent["class"] in ("int", "int64"):
            m = run.map_of(val, i)
            if m is not None:
                ent["kind"] = m.kind
        if sp["conv"] == "n" and val is not None:
            ws = [x for x in (e.get("m") or []) if x[0] == val]
            ent["write"] = {"addr": val, "wrote": ws[0][2] if ws else None}
        convs.append(ent)
    return {"i": i, "name": name, "fmt_addr": fmt_ptr, "fmt": fmt.decode("latin-1"), "fmt_loc": loc,
            "conversions": convs, "ret": e.get("retval")}


def _parse_format(b):
    """printf conversions: text, %N$, flags, width (*, *N$), precision (.*, .*N$), length, conv."""
    out = []
    k = 0

    def num(k):
        j = k
        while j < len(b) and 48 <= b[j] <= 57:
            j += 1
        return (int(b[k:j]) if j > k else None), j

    def star(k):
        """At k: no star -> (None, k after digits); '*' -> (0, ..); '*N$' -> (N, ..)."""
        if k < len(b) and b[k] == 0x2a:
            n, j = num(k + 1)
            if n is not None and j < len(b) and b[j] == 0x24:
                return n, j + 1
            return 0, k + 1
        _, j = num(k)
        return None, j
    while k < len(b):
        if b[k] != 0x25:
            k += 1
            continue
        start = k
        k += 1
        if k < len(b) and b[k] == 0x25:
            out.append({"text": "%%", "conv": "%", "pos": None, "width": None, "prec": None, "length": ""})
            k += 1
            continue
        pos = None
        n, j = num(k)
        if n is not None and j < len(b) and b[j] == 0x24:
            pos, k = n, j + 1
        while k < len(b) and b[k] in b"-+ #0'I":
            k += 1
        width, k = star(k)
        prec = None
        if k < len(b) and b[k] == 0x2e:
            prec, k = star(k + 1)
        length = b""
        while k < len(b) and b[k] in b"hlLqjzt":
            length += bytes([b[k]])
            k += 1
        if k >= len(b):
            break
        conv = chr(b[k])
        k += 1
        # width/prec: None (no argument), 0 (next sequential argument), N (argument N)
        out.append({"text": b[start:k].decode("latin-1"), "conv": conv, "pos": pos, "width": width,
                    "prec": prec, "length": length.decode()})
    return out


def _arg_class(sp, is64):
    """ABI class of a conversion's argument: int (word), int64 (8 bytes on i386), double, ldouble."""
    c, ln = sp["conv"], sp["length"]
    if c in "fFeEgGaA":
        return "ldouble" if "L" in ln else "double"
    if c in "diouxXc" and (ln in ("ll", "q", "j", "L") or (is64 and ln in ("l", "z", "t"))):
        return "int64" if not is64 else "int"
    return "int"


# --------------------------------------------------------------- checksec --
def checksec(run):
    """Spec 6.8: protections of the main binary and the base address of each mapped file."""
    out = {"files": []}
    if run.main_path:
        e = run.symbols.elf(run.main_path)
        out["main"] = e.checksec if not isinstance(e, Missing) else e.to_json()
    seen = set()
    for m in run.maps(run.n):
        if m.path.startswith("/") and m.path not in seen:
            seen.add(m.path)
            out["files"].append({"path": m.path, "base": m.lo - m.offset, "kind": m.kind})
    for m in run.maps(run.n):
        if m.kind in ("stack", "heap", "vdso"):
            out["files"].append({"path": "[%s]" % m.kind, "base": m.lo, "kind": m.kind})
    out["aslr"] = run.meta.get("aslr")
    return out


# -------------------------------------------------------------- shellcode --
def shellcode(run):
    # a jump to an unmapped address (ret to 0x41414141) faults there: no code ran, not shellcode
    rows = [(i, pc) for i, pc in run.store.q("SELECT i, pc FROM ticks WHERE mode = 3 ORDER BY i")
            if run.map_of(pc, i) is not None]
    if not rows:
        return {"ticks": [], "regions": []}
    ticks = []
    regions = {}
    for i, pc in rows[:5000]:
        tk = run.tick(i)
        ticks.append({"i": i, "pc": pc, "text": tk.text, "kind": tk.kind})
        m = run.map_of(pc, i)
        if m is not None:
            regions[(m.lo, m.hi)] = m.to_json()
    # syscall ticks are made by the instruction of the tick before (in shellcode mode)
    sc_ticks = {i for i, pc in rows}
    sysc = [{"i": i, "name": n, "args": json.loads(a) if isinstance(a, str) else a, "ret": r}
            for i, n, a, r in run.store.q("SELECT i, name, args, ret FROM sys WHERE inner = 0 ORDER BY i")
            if i in sc_ticks or (i - 1) in sc_ticks]
    return {"ticks": ticks, "regions": list(regions.values()), "syscalls": sysc, "count": len(rows)}


# ----------------------------------------------------------------- events --
def notable(run):
    """Events worth jumping to: stack events, signals, crash, exec, writes to stdout, mode changes."""
    from .stack import stack_events
    out = []
    for e in stack_events(run):
        out.append(dict(e, group="stack"))
    for i, sig, action in run.store.q("SELECT i, sig, action FROM signals ORDER BY i"):
        out.append({"i": i, "type": "signal", "sig": sig, "action": action, "group": "signal"})
    prev = None
    for i, mode, pc in run.store.q("SELECT i, mode, pc FROM ticks WHERE kind = 0 ORDER BY i"):
        if mode == 3 and run.map_of(pc, i) is None:
            continue                                   # the fault at an unmapped pc (see shellcode)
        if prev is not None and mode != prev and mode in (2, 3):
            out.append({"i": i, "type": "enter_" + {2: "rop", 3: "shellcode"}[mode], "group": "mode"})
        prev = mode
    for i, name, args, ret in run.store.q(
            "SELECT i, name, args, ret FROM sys WHERE name IN ('execve', 'execveat', 'mprotect', 'mmap', 'mmap2') "
            "AND i > 0 ORDER BY i"):
        a = json.loads(args) if isinstance(args, str) else (args or [])
        # program-made executable mappings and exec only (the loader's work at t=0 is not listed)
        if name.startswith("exec") or (name == "mprotect" and len(a) > 2 and a[2] & 4) or \
                (name.startswith("mmap") and len(a) > 2 and a[2] & 4):
            out.append({"i": i, "type": "syscall", "name": name, "args": a, "ret": ret, "group": "syscall"})
    if run.summary.get("reason") == "crash":
        out.append({"i": run.n - 1, "type": "crash", "sig": run.summary.get("sig"), "group": "end"})
    th = run.summary.get("threads_at")
    if isinstance(th, int):
        # the recorder follows one thread: what the others do is not in the run
        out.append({"i": max(0, min(th, run.n - 1)), "type": "threads", "group": "warning"})
    out.sort(key=lambda e: e["i"])
    return out


# ----------------------------------------------------------------- report --
def markdown(run):
    """Spec 7.3: one run as Markdown (for a write-up)."""
    from .workspace import run_info, io_log
    info = run_info(run.path)
    lines = ["# Run %s" % run.id, ""]
    lines.append("- Program: `%s` (%s)" % (run.main_path, run.arch))
    lines.append("- argv: `%s`" % " ".join(info.argv))
    lines.append("- End: %s%s%s, %d ticks" % (info.reason, " code %s" % info.code if info.code is not None else "",
                                             " signal %s" % info.sig if info.sig else "", run.n))
    if info.notes.get("name") or info.notes.get("memo"):
        lines.append("- Notes: %s %s" % (info.notes.get("name", ""), info.notes.get("memo", "")))
    cs = checksec(run).get("main") or {}
    if isinstance(cs, dict) and "nx" in cs:
        lines.append("- Protections: NX %s, PIE %s, canary %s, RELRO %s" % (cs["nx"], cs["pie"], cs["canary"], cs["relro"]))
    sent, recv = io_log(run.path)
    if sent:
        lines += ["", "## Input", "", "```", _hexdump(sent[:1024]), "```"]
    from .io import streams
    _, data = streams(run)
    out1 = data.get((1, "out"), b"")
    if out1:
        lines += ["", "## Output (fd 1)", "", "```", out1[:2048].decode("latin-1"), "```"]
    ev = notable(run)
    if ev:
        lines += ["", "## Events", "", "| tick | event | detail |", "|---|---|---|"]
        for e in ev[:200]:
            detail = ", ".join("%s=%s" % (k, _fmt(v)) for k, v in e.items() if k not in ("i", "type", "group"))
            lines.append("| %d | %s | %s |" % (e["i"], e["type"], detail.replace("|", "\\|")))
    c = crash(run)
    if c:
        lines += ["", "## Crash", "", "- %s at `%s` (%s)" % (c.get("signal"), c.get("pc_sym") or hex(c.get("pc") or 0),
                                                            c.get("insn") or c.get("cause", ""))]
    calls = run.store.q("SELECT name, COUNT(*) FROM ticks WHERE kind = 1 GROUP BY name ORDER BY COUNT(*) DESC LIMIT 20")
    if calls:
        lines += ["", "## Library calls", "", "| function | calls |", "|---|---|"]
        for n, c2 in calls:
            lines.append("| %s | %d |" % (n, c2))
    return "\n".join(lines) + "\n"


def _fmt(v):
    if isinstance(v, int) and v > 9:
        return hex(v)
    return str(v)


def _hexdump(b):
    out = []
    for k in range(0, len(b), 16):
        chunk = b[k:k + 16]
        out.append("%04x  %-47s  %s" % (k, " ".join("%02x" % c for c in chunk),
                                        "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)))
    return "\n".join(out)
