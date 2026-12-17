"""Which memory an x86 instruction may touch, from its Intel-syntax text.

The recorder reads every candidate range before and after a single step and
keeps only bytes that changed, so over-approximating is harmless (a read-only
operand just shows no change). Missing a write is not silent either: the
recorder's shadow-memory check catches it at the next library call.
"""

import re

PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "bnd", "notrack",
            "data16", "addr32", "data32"}
SIZES = {"BYTE": 1, "WORD": 2, "DWORD": 4, "FWORD": 6, "QWORD": 8, "TBYTE": 10,
         "MMWORD": 8, "XMMWORD": 16, "OWORD": 16, "YMMWORD": 32, "ZMMWORD": 64}
UNSIZED = 64                      # e.g. fxsave [esp] has no PTR size: read a window
MEMOP = re.compile(r"(?:([A-Z]+) PTR )?(?:([a-z]s):)?\[([^\]]+)\]")
# seg:imm without brackets; gdb leaves out "SIZE PTR" when a register operand
# gives the size (i386 TLS: `mov gs:0x18c,eax`) -> unsized window
ABSOP = re.compile(r"(?:([A-Z]+) PTR )?\b([a-z]s):(0x[0-9a-f]+)\b")
SAFE = re.compile(r"^[0-9a-fx+*\- ]+$")
NO_ACCESS = ("lea", "nop", "prefetch", "endbr")
STACK_PUSH = ("push", "call", "enter")
SYSCALL = ("syscall", "sysenter")

REG32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"]
REG64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
# sub-registers that can appear in addressing (32-bit addressing in 64-bit code)
SUB64 = {"e" + r[1:]: r for r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp")}
SUB64.update({"r%dd" % n: "r%d" % n for n in range(8, 16)})


def mnemonic(asm):
    toks = asm.split()
    while toks and toks[0] in PREFIXES:
        toks = toks[1:]
    return toks[0] if toks else ""


def is_syscall(asm):
    m = mnemonic(asm)
    return m in SYSCALL or (m == "int" and "0x80" in asm)


class Memops:
    def __init__(self, is64, segbase):
        self.is64 = is64
        self.mask = (1 << (64 if is64 else 32)) - 1
        self.word = 8 if is64 else 4
        self.segbase = segbase      # callable("fs"|"gs") -> int or None
        names = REG64 + list(SUB64) if is64 else REG32
        self.reg_re = re.compile(r"\b(%s)\b" % "|".join(sorted(names, key=len, reverse=True)))

    def _value(self, name, regs):
        if self.is64 and name in SUB64:
            return regs.get(SUB64[name], 0) & 0xFFFFFFFF
        return regs.get(name, 0)

    def candidates(self, asm, regs, next_pc, sp):
        mn = mnemonic(asm)
        if mn.startswith(NO_ACCESS):
            return []
        out = []
        for size, seg, expr in MEMOP.findall(asm):
            e = expr.replace("rip", str(next_pc)) if self.is64 else expr
            e = self.reg_re.sub(lambda m: str(self._value(m.group(1), regs)), e)
            if not SAFE.match(e):
                continue
            try:
                a = eval(e, {"__builtins__": {}}) & self.mask      # digits/operators only
            except Exception:
                continue
            if seg in ("fs", "gs"):
                b = self.segbase(seg)
                if b is None:
                    continue
                a = (a + b) & self.mask
            out.append((a, SIZES.get(size, UNSIZED)))
        for size, seg, imm in ABSOP.findall(asm):
            a = int(imm, 16)
            if seg in ("fs", "gs"):
                b = self.segbase(seg)
                if b is None:
                    continue
                a = (a + b) & self.mask
            out.append((a, SIZES.get(size, UNSIZED)))
        if mn.startswith(STACK_PUSH):
            out.append(((sp - 64) & self.mask, 64))
        return out

    def template(self, asm):
        """The candidates() of this instruction as a register-independent template for
        fastloop.py: [(seg, size, terms)] in the same order, or None when some operand
        is not a plain sum of products (then only Python handles the instruction)."""
        from fastloop import PUSH_WINDOW, R_CONST, SEG, U64, terms
        mn = mnemonic(asm)
        if mn.startswith(NO_ACCESS):
            return []
        out = []
        for size, seg, expr in MEMOP.findall(asm):
            ts = terms(expr, self.is64)
            if ts is None:
                return None
            out.append((SEG.get(seg, 0), SIZES.get(size, UNSIZED), ts))
        for size, seg, imm in ABSOP.findall(asm):
            out.append((SEG.get(seg, 0), SIZES.get(size, UNSIZED), [(R_CONST, 0, int(imm, 16) & U64)]))
        if mn.startswith(STACK_PUSH):
            out.append((PUSH_WINDOW, 64, []))
        return out
