"""Instruction semantics for value flow (spec 6.9): what each instruction writes and
where the written bytes come from.

Decoding is static and cached per (arch, bytes). `decode()` returns an `Insn` whose
`assigns` describe the instruction with symbolic memory operands; `resolve()` turns
them into concrete byte locations using the registers at that tick.

Locations
    ("r", canon, off)   one byte of a register (canon = full register: rax, eax on i386, v0 for xmm0/ymm0)
    ("m", addr)         one byte of memory

Kinds: copy (value moved unchanged), compute (mixed), const (from the instruction itself),
broken (no rule: the source is unknown). Address registers are reported separately.
"""

from __future__ import annotations

from functools import lru_cache

import capstone as cs
from capstone import x86 as X

OP_REG, OP_IMM, OP_MEM = X.X86_OP_REG, X.X86_OP_IMM, X.X86_OP_MEM
AC_R, AC_W = cs.CS_AC_READ, cs.CS_AC_WRITE

# ------------------------------------------------------------------ registers --
GPR64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + ["r%d" % k for k in range(8, 16)]
GPR32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]


def _alias_table(is64):
    """capstone register name -> (canonical register, byte offset, size)."""
    t = {}
    full = GPR64 if is64 else GPR32
    w = 8 if is64 else 4
    legacy = ["a", "b", "c", "d"]
    for k, l in enumerate(legacy):
        f = full[k]
        t[f] = (f, 0, w)
        if is64:
            t["e%sx" % l] = (f, 0, 4)
        t["%sx" % l] = (f, 0, 2)
        t["%sl" % l] = (f, 0, 1)
        t["%sh" % l] = (f, 1, 1)
    for k, base in enumerate(["si", "di", "bp", "sp"]):
        f = full[4 + k]
        t[f] = (f, 0, w)
        if is64:
            t["e" + base] = (f, 0, 4)
            t[base + "l"] = (f, 0, 1)
        t[base] = (f, 0, 2)
    if is64:
        for n in range(8, 16):
            f = "r%d" % n
            t[f] = (f, 0, 8)
            t[f + "d"] = (f, 0, 4)
            t[f + "w"] = (f, 0, 2)
            t[f + "b"] = (f, 0, 1)
    for n in range(32):
        t["xmm%d" % n] = ("v%d" % n, 0, 16)
        t["ymm%d" % n] = ("v%d" % n, 0, 32)
        t["zmm%d" % n] = ("v%d" % n, 0, 64)
    ip = "rip" if is64 else "eip"
    t[ip] = (ip, 0, w)
    t["rflags" if is64 else "eflags"] = ("eflags", 0, w)
    t["eflags"] = ("eflags", 0, w)
    t["rflags"] = ("eflags", 0, w)
    return t


ALIAS = {True: _alias_table(True), False: _alias_table(False)}
IGNORED_REGS = {"ss", "cs", "ds", "es", "fs", "gs", "fpsw", "fpcw", "fptag", "mxcsr", "ssp"}


def reg_bytes(is64, name):
    """Register name (any width) -> list of byte locations, or None if not tracked."""
    a = ALIAS[is64].get(name)
    if a is None:
        return None
    canon, off, size = a
    return [("r", canon, off + k) for k in range(size)]


def canon_reg(is64, name):
    a = ALIAS[is64].get(name)
    return a[0] if a else None


# --------------------------------------------------------------------- slots --
# A slot is a symbolic operand:
#   ("R", canon, off, size)
#   ("M", seg, base, index, scale, disp, size)        memory operand
#   ("S", delta, size)                                 stack slot at [sp + delta] (implicit)
#   ("C",)                                             constant from the instruction
#   ("X", rep_unit, which)                             string op range (which: "src" | "dst")
# An assign: (dst_slot, [src_slots], kind, bytemap)
#   bytemap: "same" (dst byte k <- src byte k), "all" (every dst byte <- every src byte),
#            "zext" handled by separate const assigns, "bcast" (src element repeated)

COPY_MOV = {"mov", "movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "lddqu",
            "vmovaps", "vmovups", "vmovdqa", "vmovdqu", "vmovapd", "vmovupd", "movq", "movd",
            "vmovq", "vmovd", "movnti", "movntdq", "movntps", "vmovdqa64", "vmovdqu64",
            "vmovdqa32", "vmovdqu32", "vmovdqu8", "vmovdqu16"}
# movbe swaps bytes and movlps/movhps/... move half a register: they go the generic (compute) way
ZERO_IDIOM = {"xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps", "vxorpd"}
# prefixes that do not change what a non-string instruction does (repz ret, bnd jmp, notrack call)
NEUTRAL_PREFIX = {"rep", "repz", "repe", "repnz", "repne", "bnd", "notrack", "lock"}
STRING_BASES = ("movs", "stos", "lods", "scas", "cmps")
EXTERNAL = {"rdtsc", "rdtscp", "cpuid", "rdrand", "rdseed", "xgetbv", "rdpid", "rdpkru"}
NO_EFFECT = {"nop", "endbr64", "endbr32", "cmp", "test", "bt", "ucomiss", "ucomisd", "comiss",
             "comisd", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw",
             "lfence", "mfence", "sfence", "pause", "hlt", "ud2", "int3", "clc", "stc", "cld",
             "std", "cmc", "vzeroupper", "fldcw", "wait", "fwait", "ptest", "vptest"}
JCC_PREFIX = "j"
CMOV_PREFIX = "cmov"
SET_PREFIX = "set"


class Insn:
    __slots__ = ("addr", "size", "mnemonic", "op_str", "text", "assigns", "addr_regs", "broken",
                 "operands", "is_call", "is_ret", "is_jump", "cond", "regs_written", "mem_written",
                 "string_op", "rep", "unit")

    def to_json(self):
        return {"addr": self.addr, "size": self.size, "mnemonic": self.mnemonic,
                "op_str": self.op_str, "text": self.text, "operands": self.operands,
                "broken": self.broken}


def _md(is64):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if is64 else cs.CS_MODE_32)
    md.detail = True
    return md


_MD = {}


def _get_md(is64):
    m = _MD.get(is64)
    if m is None:
        m = _MD[is64] = _md(is64)
    return m


def _slot_of_operand(ins, op, is64):
    if op.type == OP_REG:
        name = ins.reg_name(op.reg)
        a = ALIAS[is64].get(name)
        if a is None:
            return None
        return ("R", a[0], a[1], a[2])
    if op.type == OP_MEM:
        m = op.mem
        seg = ins.reg_name(m.segment) if m.segment else None
        base = ins.reg_name(m.base) if m.base else None
        index = ins.reg_name(m.index) if m.index else None
        return ("M", seg, base, index, m.scale, m.disp, op.size)
    if op.type == OP_IMM:
        return ("C",)
    return None


def _operand_spans(ins):
    """Split op_str into operand text spans (for clickable operands in the UI)."""
    s = ins.op_str
    out, depth, start = [], 0, 0
    for k, ch in enumerate(s):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((start, k))
            start = k + 1
    if s:
        out.append((start, len(s)))
    spans = []
    for a, b in out:
        while a < b and s[a] == " ":
            a += 1
        spans.append((a, b))
    return spans


@lru_cache(maxsize=1 << 16)
def decode(code: bytes, addr: int, is64: bool):
    """Decode one instruction. Never raises: unknown bytes give a broken Insn, and so does a
    form the rules below do not handle (it is shown, with no data flow)."""
    try:
        return _decode(code, addr, is64)
    except Exception as e:                       # a rule hit an operand it does not model
        d = Insn()
        d.addr, d.assigns, d.addr_regs = addr, [], []
        d.is_call = d.is_ret = d.is_jump = False
        d.cond = None
        d.string_op = None
        d.rep = False
        d.unit = 0
        d.operands = []
        d.regs_written, d.mem_written = [], []
        try:
            ins = next(_get_md(is64).disasm(code, addr, 1))
            d.size, d.mnemonic, d.op_str = ins.size, ins.mnemonic, ins.op_str
            d.text = (ins.mnemonic + " " + ins.op_str).strip()
        except StopIteration:
            d.size, d.mnemonic, d.op_str, d.text = len(code), "(bad)", "", "(bad)"
        d.broken = "no rule (%s)" % type(e).__name__
        return d


def _decode(code: bytes, addr: int, is64: bool):
    md = _get_md(is64)
    w = 8 if is64 else 4
    sp = "rsp" if is64 else "esp"
    ip = "rip" if is64 else "eip"
    d = Insn()
    d.addr, d.assigns, d.addr_regs, d.broken = addr, [], [], None
    d.is_call = d.is_ret = d.is_jump = False
    d.cond = None
    d.string_op = None
    d.rep = False
    d.unit = 0
    d.operands = []
    try:
        ins = next(md.disasm(code, addr, 1))
    except StopIteration:
        d.size, d.mnemonic, d.op_str = len(code), "(bad)", ""
        d.text = "(bad)"
        d.broken = "undecodable"
        d.regs_written, d.mem_written = [], []
        return d
    d.size, d.mnemonic, d.op_str = ins.size, ins.mnemonic, ins.op_str
    d.text = (ins.mnemonic + " " + ins.op_str).strip()
    mn = ins.mnemonic
    parts = mn.split()
    if len(parts) > 1 and parts[0] in NEUTRAL_PREFIX and not _is_string(parts[-1]):
        mn = parts[-1]
    ops = list(ins.operands)
    slots = [_slot_of_operand(ins, o, is64) for o in ops]
    spans = _operand_spans(ins)
    for k, o in enumerate(ops):
        sl = slots[k]
        acc = o.access if hasattr(o, "access") else 0
        info = {"text": ins.op_str[spans[k][0]:spans[k][1]] if k < len(spans) else "",
                "span": list(spans[k]) if k < len(spans) else None,
                "read": bool(acc & AC_R), "write": bool(acc & AC_W),
                "size": o.size}
        if sl and sl[0] == "R":
            info["kind"] = "reg"
            info["reg"] = ins.reg_name(o.reg)
        elif sl and sl[0] == "M":
            info["kind"] = "mem"
            info["mem"] = list(sl[1:6])
        elif sl and sl[0] == "C":
            info["kind"] = "imm"
            info["imm"] = o.imm
        d.operands.append(info)
    # address registers of explicit memory operands
    for sl in slots:
        if sl and sl[0] == "M":
            for r in (sl[2], sl[3]):
                if r and r != ip:
                    d.addr_regs.append(r)
    regs_r, regs_w = ins.regs_access()
    regs_r = [ins.reg_name(x) for x in regs_r]
    regs_w = [ins.reg_name(x) for x in regs_w]
    reads = [(k, s) for k, (o, s) in enumerate(zip(ops, slots)) if s and (o.access & AC_R)]
    writes = [(k, s) for k, (o, s) in enumerate(zip(ops, slots)) if s and (o.access & AC_W)]
    A = d.assigns

    def zext_upper(dst):
        # 32-bit GPR writes on amd64 zero bits 32..63
        if is64 and dst[0] == "R" and dst[3] == 4 and dst[2] == 0 and not dst[1].startswith("v"):
            A.append((("R", dst[1], 4, 4), [], "const", "all"))

    def rsp_adjust():
        A.append((("R", sp, 0, w), [("R", sp, 0, w)], "compute", "all"))

    if mn in NO_EFFECT or mn.startswith(JCC_PREFIX) and mn not in ("jmp",) and ins.group(cs.CS_GRP_JUMP):
        if mn.startswith(JCC_PREFIX) and mn != "jmp":
            d.is_jump = True
            d.cond = mn[1:]
        pass
    elif mn in COPY_MOV or mn.startswith(CMOV_PREFIX):
        if mn.startswith(CMOV_PREFIX):
            d.cond = mn[4:]
        if len(ops) >= 2 and slots[0] is not None and slots[1] is not None:
            dst = slots[0]
            src = slots[1]
            if mn in ("movq", "movd") and src[0] == "R" and _slot_size(src) > (8 if mn == "movq" else 4):
                src = _sub(src, 0, 8 if mn == "movq" else 4)   # movq xmm, xmm: the low 8 bytes
            if src[0] == "C":
                A.append((dst, [], "const", "all"))
            else:
                A.append((dst, [src], "copy", "same"))
            dsz = _slot_size(dst)
            ssz = _slot_size(src)
            if dst[0] == "R" and ssz < dsz and src[0] != "C":
                # movq/movd into xmm zero the rest
                A.append((_sub(dst, ssz, dsz - ssz), [], "const", "all"))
            zext_upper(dst)
        else:
            d.broken = "unsupported form of " + mn
    elif mn in ("cwd", "cdq", "cqo"):
        # rdx <- the sign of rax; rax itself is not written (capstone lists it)
        n = {"cwd": 2, "cdq": 4, "cqo": 8}[mn]
        dst = ("R", "rdx" if is64 else "edx", 0, n)
        A.append((dst, [("R", "rax" if is64 else "eax", n - 1, 1)], "compute", "all"))
        zext_upper(dst)
    elif mn in ("fnstcw", "fstcw", "fnstsw", "fstsw", "stmxcsr", "vstmxcsr", "fnstenv", "fstenv",
                "fnsave", "fsave", "fxsave", "fxsave64") and slots and slots[0] is not None:
        # FPU / SSE control state is not tracked: the bytes written have no known source
        A.append((slots[0], [], "broken", "all"))
    elif mn in ("cmpxchg", "xadd") and len(slots) >= 2 and slots[0] is not None and slots[1] is not None:
        a, b = slots[0], slots[1]
        sz = _slot_size(a)
        acc = ("R", "rax" if is64 else "eax", 0, sz)
        if mn == "cmpxchg":
            A.append((a, [a, b, acc], "compute", "all"))
            A.append((acc, [acc, a], "compute", "all"))
            zext_upper(acc)
        else:
            A.append((a, [a, b], "compute", "all"))
            A.append((b, [a], "copy", "same"))
            zext_upper(b)
        zext_upper(a)
    elif mn in ("cmpxchg8b", "cmpxchg16b") and slots and slots[0] is not None:
        a = slots[0]
        n = _slot_size(a) // 2 or w
        ax, dx = ("rax", "rdx") if is64 else ("eax", "edx")
        bx, cx = ("rbx", "rcx") if is64 else ("ebx", "ecx")
        srcs = [a, ("R", ax, 0, n), ("R", dx, 0, n), ("R", bx, 0, n), ("R", cx, 0, n)]
        A.append((a, srcs, "compute", "all"))
        A.append((("R", ax, 0, n), [("R", ax, 0, n), a], "compute", "all"))
        A.append((("R", dx, 0, n), [("R", dx, 0, n), a], "compute", "all"))
        zext_upper(("R", ax, 0, n))
        zext_upper(("R", dx, 0, n))
    elif mn in ("enter", "pusha", "pushal", "pushad", "popa", "popal", "popad"):
        d.broken = "not modelled (" + mn + ")"
        rsp_adjust()
    elif mn in ("movzx", "movsx", "movsxd", "cbw", "cwde", "cdqe"):
        if mn in ("cbw", "cwde", "cdqe"):
            canon = "rax" if is64 else "eax"
            n = {"cbw": 1, "cwde": 2, "cdqe": 4}[mn]
            src = ("R", canon, 0, n)
            dst = ("R", canon, 0, 2 * n)
        else:
            dst, src = slots[0], slots[1]
        ssz = _slot_size(src)
        dsz = _slot_size(dst)
        A.append((_sub(dst, 0, ssz), [src], "copy", "same"))
        if mn == "movzx":
            A.append((_sub(dst, ssz, dsz - ssz), [], "const", "all"))
        else:
            A.append((_sub(dst, ssz, dsz - ssz), [_sub(src, ssz - 1, 1)], "compute", "all"))
        zext_upper(dst)
    elif mn == "xchg":
        a, b = slots[0], slots[1]
        A.append((a, [b], "copy", "same"))
        A.append((b, [a], "copy", "same"))
        zext_upper(a)
        zext_upper(b)
    elif mn == "push":
        src = slots[0]
        size = (ops[0].size or w) if src is not None else w   # a segment register takes a full stack word
        if src is None:                                   # push fs / push es: segment registers are not tracked
            A.append((("S", -size, size), [], "broken", "all"))
        else:
            A.append((("S", -size, size), [] if src[0] == "C" else [src], "const" if src[0] == "C" else "copy", "same"))
        rsp_adjust()
    elif mn == "pop" and slots[0] is None:                # pop fs / pop ds: segment registers are not tracked
        rsp_adjust()
    elif mn == "pop":
        dst = slots[0]
        size = ops[0].size or w
        if dst[0] == "M" and dst[2] == sp:
            # pop [rsp+x]: the address is formed with rsp after the increment
            dst = dst[:5] + (dst[5] + size,) + dst[6:]
            for k, sl in enumerate(slots):
                if sl is not None and sl[0] == "M" and sl[2] == sp:
                    slots[k] = dst
        A.append((dst, [("S", 0, size)], "copy", "same"))
        if not (dst[0] == "R" and dst[1] == sp):
            rsp_adjust()                                  # pop rsp: rsp is the popped value
    elif mn in ("pushfq", "pushfd", "pushf"):
        A.append((("S", -w, w), [("R", "eflags", 0, w)], "copy", "same"))
        rsp_adjust()
    elif mn in ("popfq", "popfd", "popf"):
        A.append((("R", "eflags", 0, w), [("S", 0, w)], "copy", "same"))
        rsp_adjust()
    elif mn == "call":
        d.is_call = True
        A.append((("S", -w, w), [], "const", "all"))           # return address
        tgt = slots[0] if slots else None
        if tgt and tgt[0] != "C":
            A.append((("R", ip, 0, w), [tgt], "copy", "same"))
        rsp_adjust()
    elif mn in ("ret", "retf"):
        d.is_ret = True
        A.append((("R", ip, 0, w), [("S", 0, w)], "copy", "same"))
        rsp_adjust()
    elif mn == "jmp":
        d.is_jump = True
        tgt = slots[0] if slots else None
        if tgt and tgt[0] != "C":
            A.append((("R", ip, 0, w), [tgt], "copy", "same"))
    elif mn == "leave":
        bp = "rbp" if is64 else "ebp"
        # mov rsp, rbp ; pop rbp
        A.append((("R", bp, 0, w), [("M", None, bp, None, 1, 0, w)], "copy", "same"))
        A.append((("R", sp, 0, w), [("R", bp, 0, w)], "compute", "all"))
    elif mn == "lea":
        dst = slots[0]
        m = slots[1]
        srcs = [("R",) + ALIAS[is64][r] for r in (m[2], m[3]) if r and r != ip and r in ALIAS[is64]]
        A.append((dst, srcs, "compute" if srcs else "const", "all"))
        zext_upper(dst)
        d.addr_regs = []
    elif mn in ZERO_IDIOM and len(ops) in (2, 3) and all(x == slots[0] for x in slots) and slots[0] and \
            slots[0][0] == "R":
        A.append((slots[0], [], "const", "all"))
        zext_upper(slots[0])
    elif mn.startswith(SET_PREFIX):
        A.append((slots[0], [("R", "eflags", 0, w)], "compute", "all"))
    elif mn in EXTERNAL:
        for r in regs_w:
            a = ALIAS[is64].get(r)
            if a and a[0] != "eflags":
                A.append((("R",) + a, [], "broken", "all"))
        d.broken = "external value (" + mn + ")"
    elif _is_string(mn) and not any(sl and sl[0] == "R" and sl[1].startswith("v") for sl in slots):
        # (movsd/cmpsd with an xmm operand are SSE scalar instructions, not string ops)
        _string_op(d, ins, mn, is64)
    elif mn in ("syscall", "int", "sysenter", "int80"):
        pass                                              # recorded as a syscall tick
    elif mn in ("fld", "fstp", "fst", "fild", "fistp", "fisttp") or mn.startswith("f"):
        mem_out = mn in ("fstp", "fst", "fistp", "fist", "fisttp", "fbstp") and slots and \
            slots[0] is not None and slots[0][0] == "M"
        if mem_out:                    # capstone marks the operand as read: it is written
            A.append((slots[0], [], "broken", "all"))   # from the x87 stack (not tracked)
        elif writes:
            for k, dst in writes:
                srcs = [s for kk, s in reads if s[0] != "C"]
                A.append((dst, srcs, "compute", "all"))
        else:
            d.broken = "x87 state not tracked (" + mn + ")"
    else:
        # generic: every written operand / implicit register <- every read operand / register
        srcs = [s for k, s in reads if s[0] != "C"]
        imp_r = [r for r in regs_r if r not in IGNORED_REGS and r != ip and r not in d.addr_regs]
        for r in imp_r:
            a = ALIAS[is64].get(r)
            if a and not any(s[0] == "R" and s[1] == a[0] for s in srcs) and a[0] != "eflags":
                srcs.append(("R",) + a)
        dsts = [s for k, s in writes]
        for r in regs_w:
            a = ALIAS[is64].get(r)
            if a and a[0] != "eflags" and r not in IGNORED_REGS and r != ip:
                sl = ("R",) + a
                old = next((x for x in dsts if x[0] == "R" and x[1] == a[0]), None)
                if old is None:
                    dsts.append(sl)
                else:                  # al + ah (div r8), al + ax (mul r8): the union of the bytes
                    lo = min(old[2], a[1])
                    hi = max(old[2] + old[3], a[1] + a[2])
                    dsts[dsts.index(old)] = ("R", a[0], lo, hi - lo)
        for dst in dsts:
            A.append((dst, srcs, "compute" if srcs else "const", "all"))
            zext_upper(dst)
        if not dsts and not ins.group(cs.CS_GRP_JUMP):
            pass
    # summary for indexes
    rw = set()
    mw = []
    for dst, _s, _k, _b in A:
        if dst[0] == "R":
            rw.add(dst[1])
        elif dst[0] in ("M", "S", "X"):
            mw.append(dst)
    if mn in ("push", "pop", "call", "ret", "leave", "pushfq", "popfq", "pushfd", "popfd"):
        rw.add(sp)
    if d.is_call or d.is_ret or d.is_jump:
        rw.add(ip)
    d.regs_written = sorted(rw)
    d.mem_written = mw
    return d


def _is_string(mn):
    base = mn.split()[-1] if " " in mn else mn
    return base[:4] in STRING_BASES and len(base) <= 5 and base not in ("movsx", "movss")


def _string_op(d, ins, mn, is64):
    parts = mn.split()
    rep = len(parts) > 1 and parts[0].startswith("rep")
    base = parts[-1]
    unit = {"b": 1, "w": 2, "d": 4, "q": 8}.get(base[-1], 1)
    if base in ("movsd",) and not ins.operands:
        unit = 4
    d.rep = rep
    d.unit = unit
    d.string_op = base[:4]
    acc = "rax" if is64 else "eax"
    si, di, cx = ("rsi", "rdi", "rcx") if is64 else ("esi", "edi", "ecx")
    w = 8 if is64 else 4
    A = d.assigns
    if d.string_op == "movs":
        A.append((("X", unit, "dst"), [("X", unit, "src")], "copy", "same"))
    elif d.string_op == "stos":
        A.append((("X", unit, "dst"), [("R", acc, 0, unit)], "copy", "bcast"))
    elif d.string_op == "lods":
        A.append((("R", acc, 0, unit), [("X", unit, "src")], "copy", "last"))
        if is64 and unit == 4:
            A.append((("R", acc, 4, 4), [], "const", "all"))      # lodsd zero-extends rax
    # scas/cmps: flags only
    for r in (si, di):
        if d.string_op in ("movs", "lods", "cmps") and r == si or d.string_op in ("movs", "stos", "scas", "cmps") and r == di:
            A.append((("R", r, 0, w), [("R", r, 0, w)], "compute", "all"))
    if rep:
        # the count left after the tick (single-stepping may stop a rep in the middle;
        # repe/repne stop on a comparison): computed from the count before
        A.append((("R", cx, 0, w), [("R", cx, 0, w)], "compute", "all"))


def _slot_size(s):
    if s[0] == "R":
        return s[3]
    if s[0] == "M":
        return s[6]
    if s[0] == "S":
        return s[2]
    return 0


def _sub(s, off, size):
    """Part of a slot: bytes [off, off+size)."""
    if s[0] == "R":
        return ("R", s[1], s[2] + off, size)
    if s[0] == "M":
        return ("M", s[1], s[2], s[3], s[4], s[5] + off, size)
    if s[0] == "S":
        return ("S", s[1] + off, size)
    return s


# ------------------------------------------------------------------ resolve --
def mem_addr(slot, regs, d, is64):
    """Concrete address of an M slot given registers at the tick (before execution)."""
    _, seg, base, index, scale, disp, _size = slot
    mask = (1 << 64) - 1 if is64 else (1 << 32) - 1
    a = disp
    ip = "rip" if is64 else "eip"
    if base:
        if base == ip:
            a += d.addr + d.size
        else:
            a += reg_value(regs, base, is64)
    if index:
        a += reg_value(regs, index, is64) * scale
    if seg in ("fs", "gs"):
        a += regs.get(seg + "_base", 0)
    return a & mask


def reg_value(regs, name, is64):
    a = ALIAS[is64].get(name)
    if a is None:
        return 0
    canon, off, size = a
    v = regs.get(canon, 0)
    return (v >> (8 * off)) & ((1 << (8 * size)) - 1)


def string_count(d, regs, is64):
    """Iterations done by the tick: single-stepping stops a rep string instruction after each
    iteration, so a tick is one iteration (none when the count is already 0)."""
    cx = "rcx" if is64 else "ecx"
    return min(regs.get(cx, 0), 1) if d.rep else 1


def slot_bytes(slot, regs, d, is64, which_count=None):
    """Concrete byte locations of a slot (list), or None for constants."""
    t = slot[0]
    if t == "R":
        return [("r", slot[1], slot[2] + k) for k in range(slot[3])]
    if t == "M":
        a = mem_addr(slot, regs, d, is64)
        return [("m", a + k) for k in range(slot[6])]
    if t == "S":
        sp = regs.get("rsp" if is64 else "esp", 0)
        a = sp + slot[1]
        return [("m", a + k) for k in range(slot[2])]
    if t == "X":
        unit, which = slot[1], slot[2]
        n = string_count(d, regs, is64) * unit
        n = min(n, 1 << 20)
        reg = ("rsi" if is64 else "esi") if which == "src" else ("rdi" if is64 else "edi")
        a = regs.get(reg, 0)
        down = regs.get("eflags", 0) & 0x400
        if down:
            a = a - n + unit
        return [("m", a + k) for k in range(n)]
    return None


CONDS = {
    "o": lambda f: f & 0x800, "no": lambda f: not f & 0x800,
    "b": lambda f: f & 1, "c": lambda f: f & 1, "nae": lambda f: f & 1,
    "ae": lambda f: not f & 1, "nb": lambda f: not f & 1, "nc": lambda f: not f & 1,
    "e": lambda f: f & 0x40, "z": lambda f: f & 0x40,
    "ne": lambda f: not f & 0x40, "nz": lambda f: not f & 0x40,
    "be": lambda f: f & 1 or f & 0x40, "na": lambda f: f & 1 or f & 0x40,
    "a": lambda f: not (f & 1 or f & 0x40), "nbe": lambda f: not (f & 1 or f & 0x40),
    "s": lambda f: f & 0x80, "ns": lambda f: not f & 0x80,
    "p": lambda f: f & 4, "pe": lambda f: f & 4, "np": lambda f: not f & 4, "po": lambda f: not f & 4,
    "l": lambda f: bool(f & 0x80) != bool(f & 0x800), "nge": lambda f: bool(f & 0x80) != bool(f & 0x800),
    "ge": lambda f: bool(f & 0x80) == bool(f & 0x800), "nl": lambda f: bool(f & 0x80) == bool(f & 0x800),
    "le": lambda f: f & 0x40 or bool(f & 0x80) != bool(f & 0x800),
    "ng": lambda f: f & 0x40 or bool(f & 0x80) != bool(f & 0x800),
    "g": lambda f: not f & 0x40 and bool(f & 0x80) == bool(f & 0x800),
    "nle": lambda f: not f & 0x40 and bool(f & 0x80) == bool(f & 0x800),
}


def effects(d, regs, is64):
    """Concrete effect of an instruction executed with `regs` (registers before it):
    list of (dst_bytes, src_bytes_per_dst_byte or None, kind). Byte k of dst depends on
    srcs[k] (a list of locations). Conditional moves that were not taken give nothing."""
    if d.cond is not None and not d.is_jump:
        f = regs.get("eflags", 0)
        fn = CONDS.get(d.cond)
        if fn is not None and not fn(f):
            # not taken; a 32-bit cmov on amd64 still zero-extends
            return [(slot_bytes(dst, regs, d, is64), [[]] * _slot_size(dst), "const")
                    for dst, srcs, kind, bm in d.assigns if kind == "const"]
    out = []
    for dst, srcs, kind, bm in d.assigns:
        db = slot_bytes(dst, regs, d, is64)
        if db is None:
            continue
        if kind in ("const", "broken") or not srcs:
            out.append((db, [[] for _ in db], kind if srcs or kind == "broken" else "const"))
            continue
        sbs = [slot_bytes(s, regs, d, is64) or [] for s in srcs]
        if bm == "same":
            sb = sbs[0]
            per = [[sb[k]] if k < len(sb) else [] for k in range(len(db))]
        elif bm == "bcast":
            sb = sbs[0]
            u = len(sb) or 1
            per = [[sb[k % u]] for k in range(len(db))]
        elif bm == "last":
            sb = sbs[0]
            u = len(db)
            tail = sb[-u:] if len(sb) >= u else sb
            per = [[tail[k]] if k < len(tail) else [] for k in range(u)]
        else:
            allsrc = [x for sb in sbs for x in sb]
            per = [allsrc for _ in db]
        out.append((db, per, kind))
    return out


def reads(d, regs, is64, with_addr=False):
    """All byte locations an instruction reads (for forward flow)."""
    out = set()
    for dst, srcs, kind, bm in d.assigns:
        if d.cond is not None and not d.is_jump and kind != "const":
            fn = CONDS.get(d.cond)
            if fn is not None and not fn(regs.get("eflags", 0)):
                continue
        for s in srcs:
            b = slot_bytes(s, regs, d, is64)
            if b:
                out.update(b)
    if with_addr:
        for r in d.addr_regs:
            b = reg_bytes(is64, r)
            if b:
                out.update(b)
    return out


def mem_writes(d, regs, is64):
    """Concrete memory ranges written: list of (addr, size)."""
    out = []
    for dst in d.mem_written:
        if d.cond is not None and not d.is_jump:
            fn = CONDS.get(d.cond)
            if fn is not None and not fn(regs.get("eflags", 0)):
                continue
        b = slot_bytes(dst, regs, d, is64)
        if b:
            out.append((b[0][1], len(b)))
    return out
