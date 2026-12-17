"""Registers straight through ptrace(PTRACE_GETREGS/SETREGS), from inside gdb.

gdb's Python runs on gdb's main thread, which is the tracer, so it may call
ptrace on the stopped inferior itself. One GETREGS is ~5 us; gdb takes ~25-70 us
to build a frame and hand out 20 register values, and ~50 us per `set $reg`.
After writing, gdb's register cache must be flushed (see Agent.set_regs).

The tracer is 64-bit, so a 32-bit inferior is read in the 64-bit layout too
(the kernel converts): eax is the low half of rax, and so on."""
import ctypes
import os

PTRACE_GETREGS, PTRACE_SETREGS = 12, 13

FIELDS64 = ("r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
            "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
            "gs_base", "ds", "es", "fs", "gs")
# i386 names -> slot in the 64-bit layout
NAMES32 = {"eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx", "esp": "rsp", "ebp": "rbp",
           "esi": "rsi", "edi": "rdi", "eip": "rip", "eflags": "eflags", "orig_eax": "orig_rax"}


class UserRegs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in FIELDS64]


class RawRegs:
    def __init__(self, is64):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.restype = ctypes.c_long
        self.libc.ptrace.argtypes = (ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        self.buf = UserRegs()
        self.ptr = ctypes.byref(self.buf)
        self.slot = (lambda n: n) if is64 else (lambda n: NAMES32.get(n))
        self.mask = (1 << 64) - 1 if is64 else 0xffffffff

    def get(self, tid, names):
        if self.libc.ptrace(PTRACE_GETREGS, tid, None, self.ptr) != 0:
            raise OSError(ctypes.get_errno(), "PTRACE_GETREGS")
        b, m = self.buf, self.mask
        return {n: getattr(b, self.slot(n)) & m for n in names}

    def set(self, tid, vals):
        if self.libc.ptrace(PTRACE_GETREGS, tid, None, self.ptr) != 0:
            raise OSError(ctypes.get_errno(), "PTRACE_GETREGS")
        b = self.buf
        for n, v in vals.items():
            s = self.slot(n)
            if self.mask == 0xffffffff:
                v &= 0xffffffff
                if s == "orig_rax" and v & 0x80000000:
                    v |= 0xffffffff00000000       # -1 = "no syscall" must stay -1
            setattr(b, s, v)
        if self.libc.ptrace(PTRACE_SETREGS, tid, None, self.ptr) != 0:
            raise OSError(ctypes.get_errno(), "PTRACE_SETREGS")

    def seg_base(self, tid, seg):
        """fs/gs base. For a 32-bit inferior gdb has no $gs_base, but the kernel
        fills these slots from the TLS descriptor (same as GET_THREAD_AREA)."""
        if self.libc.ptrace(PTRACE_GETREGS, tid, None, self.ptr) != 0:
            raise OSError(ctypes.get_errno(), "PTRACE_GETREGS")
        return getattr(self.buf, seg + "_base") & self.mask

    def add_name(self, name):
        """Expose another 64-bit-layout slot under its own name (i386 gs_base)."""
        if self.slot(name) is None:
            NAMES32[name] = name

    def usable(self, name):
        return self.slot(name) is not None


# ---------------------------------------------------------------------------
# Single step straight through ptrace (PWNREC_RAWSTEP, on by default).
#
# gdb's `stepi` costs 130-240 us; PTRACE_SINGLESTEP + wait is 12-80 us
# (measured on WSL). gdb keeps believing the thread is stopped where it
# last saw it, which is true between our steps; what it cached (registers,
# memory) is flushed before gdb is used again (Agent.sync_gdb).

PTRACE_SINGLESTEP, PTRACE_GETSIGINFO = 9, 0x4202
WALL = 0x40000000                 # __WALL
CLD_TRAPPED = 4
SIGTRAP, TRAP_BRKPT, TRAP_TRACE = 5, 1, 2

STEPPED, FALLBACK = "stepped", "fallback"


def sig_name(n):
    """gdb's name for a Linux signal number."""
    if n >= 32:
        return "SIG%d" % n                         # gdb: SIG32 .. SIG64
    import signal
    try:
        return signal.Signals(n).name              # SIGABRT (not SIGIOT), SIGIO, SIGCHLD
    except ValueError:
        return "SIG%d" % n


class RawStep:
    def __init__(self, raw, pid):
        self.libc = raw.libc
        self.pid = pid
        self.mem = os.open("/proc/%d/mem" % pid, os.O_RDONLY)
        self.si = ctypes.create_string_buffer(128)

    def code(self, addr, n):
        """Bytes as they really are in memory (with gdb's int3s, which
        gdb's own memory reads hide)."""
        return os.pread(self.mem, n, addr)

    def step(self, tid, issued=False):
        """One instruction (issued: PTRACE_SINGLESTEP was already done, by fastloop). Returns (STEPPED, None), (STEPPED, signo) when a
        signal stopped the thread instead (it is now in signal-delivery-stop,
        the signal not yet delivered), or (FALLBACK, None): nothing happened
        that gdb needs to know about, or the event (the thread exited) was
        left for gdb to collect -- let gdb do the step."""
        if not issued and self.libc.ptrace(PTRACE_SINGLESTEP, tid, None, None) != 0:
            return FALLBACK, None                  # gone (SIGKILL): gdb's stepi finds out
        # look first, without collecting: an exit must stay for gdb's waitpid
        r = os.waitid(os.P_PID, tid, os.WEXITED | os.WSTOPPED | os.WNOWAIT | WALL)
        if r is None or r.si_code != CLD_TRAPPED:
            return FALLBACK, None
        sig = r.si_status
        if sig == SIGTRAP:
            self.libc.ptrace(PTRACE_GETSIGINFO, tid, None, self.si)
            code = int.from_bytes(self.si.raw[8:12], "little", signed=True)
            # TRAP_TRACE: the step. TRAP_BRKPT: stepping out of a syscall/exec
            # event stop, reported on the way back to user mode (pc unchanged,
            # as gdb's stepi from there). Anything else (kill(SIGTRAP)) is a signal.
            if code not in (TRAP_TRACE, TRAP_BRKPT):
                os.write(2, b"[agent] raw step: SIGTRAP si_code %d\n" % code)
                sig = -SIGTRAP
        _, st = os.waitpid(tid, WALL)
        if st >> 16:
            # a PTRACE_EVENT stop: not possible for a non-syscall instruction
            # with gdb's ptrace options; gdb never sees it
            raise OSError("unexpected ptrace event stop %#x after a raw single step" % st)
        if sig == SIGTRAP:
            return STEPPED, None
        return STEPPED, abs(sig)
