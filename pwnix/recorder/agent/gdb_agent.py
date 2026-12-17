# gdb_agent.py -- the recorder. Runs INSIDE gdb (-batch -x), started by pwnrec.py.
#
#   gdb -q -nx -batch -ex "python PWNREC_SPEC='<run>/spec.json'" -x gdb_agent.py
#
# Launch: gdb runs `python3 exec_helper.py spec.json`; the helper rebuilds the
# caller's exact context and execve()s the target. `catch exec` stops at the
# target's first instruction (the kernel-built initial state, before ld.so).
#
# Recording policy (SPEC 1.3):
#   outside the libraries (program, shellcode, anything else) .. one tick per instruction
#   inside the libraries (ld.so, libc, vdso, ...) ............... one tick per "return
#       unit", cut at returns that do not go back into a skipped frame (librun.py)
#   syscall instruction ......................................... one tick, full memory diff
#   inside library ticks, read/write-family syscalls are caught and their data
#   recorded, so every byte that crossed the process boundary is logged.
#
# Output: <run>/meta.json, events.jsonl, summary.json (schema.py).

import gdb
import hashlib
import json
import os
import struct
import sys
import time
import traceback

try:
    _HERE = os.path.dirname(os.path.abspath(__file__))
except NameError:
    _HERE = os.path.dirname(json.load(open(PWNREC_SPEC))["helper"])  # noqa: F821
sys.path.insert(0, _HERE)

from elfinfo import file_identity, parse_elf  # noqa: E402
from gdb_agent_maps import raw_maps as read_maps  # noqa: E402
from librun import WATCH, LibRunner, branch_kind  # noqa: E402
from memops import Memops, mnemonic, is_syscall   # noqa: E402
from rawregs import RawStep, sig_name    # noqa: E402
import schema                            # noqa: E402

FATAL = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGTRAP", "SIGSYS"}
QUIET_PASS = ("SIGCHLD", "SIGWINCH", "SIGURG", "SIGIO", "SIGPROF", "SIGVTALRM")
LOGGED_PASS = ("SIGPIPE", "SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR1",
               "SIGUSR2", "SIGXCPU", "SIGXFSZ")
SIGNO = {"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGILL": 4, "SIGTRAP": 5, "SIGABRT": 6,
         "SIGBUS": 7, "SIGFPE": 8, "SIGKILL": 9, "SIGUSR1": 10, "SIGSEGV": 11,
         "SIGUSR2": 12, "SIGPIPE": 13, "SIGALRM": 14, "SIGTERM": 15, "SIGXCPU": 24,
         "SIGXFSZ": 25, "SIGSYS": 31}

# syscalls whose data is recorded: name -> (amd64 nr, i386 nr, direction)
IO_SYSCALLS = {
    "read": (0, 3, "in"), "write": (1, 4, "out"), "pread64": (17, 180, "in"),
    "pwrite64": (18, 181, "out"), "readv": (19, 145, "inv"), "writev": (20, 146, "outv"),
    "sendto": (44, 369, "out"), "recvfrom": (45, 371, "in"),
}
SYSCALL_NAMES64 = {0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect",
                   11: "munmap", 12: "brk", 17: "pread64", 18: "pwrite64", 19: "readv",
                   20: "writev", 33: "dup2", 39: "getpid", 56: "clone", 57: "fork",
                   59: "execve", 60: "exit", 231: "exit_group", 257: "openat", 322: "execveat"}
SYSCALL_NAMES32 = {1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close",
                   11: "execve", 45: "brk", 63: "dup2", 90: "mmap", 91: "munmap",
                   120: "clone", 125: "mprotect", 145: "readv", 146: "writev",
                   180: "pread64", 181: "pwrite64", 192: "mmap2", 252: "exit_group",
                   295: "openat"}
EXIT_SYSCALLS = {"exit": (60, 1), "exit_group": (231, 252)}
# fd table changes (the I/O panel's redirections: dup2(sock, 0) ...), caught in libraries too
FD_SYSCALLS = {"close": (3, 6), "dup": (32, 41), "dup2": (33, 63), "dup3": (292, 330),
               "fcntl": (72, 55)}
# named only (their data is not decoded): the analyzer shows them by name
OTHER_NAMES = {"sendmsg": (46, 370), "recvmsg": (47, 372), "socketcall": (None, 102),
               "sendfile": (40, 187), "preadv": (295, 333), "pwritev": (296, 334)}
for _tab in (WATCH, {k: v[:2] for k, v in IO_SYSCALLS.items()}, EXIT_SYSCALLS, FD_SYSCALLS, OTHER_NAMES):
    for _name, (_n64, _n32) in _tab.items():          # every syscall we know by name
        if _n64 is not None:
            SYSCALL_NAMES64.setdefault(_n64, _name)
        if _n32 is not None:
            SYSCALL_NAMES32.setdefault(_n32, _name)
ENOSYS = -38


DEBUG = bool(os.environ.get("PWNREC_DEBUG"))


def log(*a):
    # straight to fd 2 (agent.log): gdb's own stderr stream is captured while
    # the agent runs inside a to_string command (see in_command)
    os.write(2, ("[agent] " + " ".join(str(x) for x in a) + "\n").encode("utf-8", "replace"))


def diff_bytes(a, b, base):
    """[[addr, old hex, new hex]] for the differing bytes of a and b (gaps of
    up to 4 equal bytes are merged). Equal 4 KiB blocks are skipped by a
    memcmp (bytes/bytearray ==; memoryview == is element-wise and slow), so
    the cost follows the changes, not the size."""
    n = min(len(a), len(b))
    if len(a) == len(b) and a == b:
        return []
    spans, C, P = [], 64, 4096
    for p in range(0, n, P):
        if a[p:p + P] == b[p:p + P]:
            continue
        for c in range(p, min(p + P, n), C):
            if a[c:c + C] == b[c:c + C]:
                continue
            for j in range(c, min(c + C, n)):
                if a[j] != b[j]:
                    if spans and j - spans[-1][1] <= 4:
                        spans[-1][1] = j + 1
                    else:
                        spans.append([j, j + 1])
    return [[base + s, a[s:e].hex(), b[s:e].hex()] for s, e in spans]


# instructions that exit to a hypervisor; single-stepping over them under one
# can lose the trap (seen with static binaries on WSL2)
VMEXIT_INSNS = {"cpuid", "rdtsc", "rdtscp", "rdpmc", "xgetbv"}
# never single-stepped behind gdb's back (rawregs.RawStep): traps and faults
# by design (int3/int/into, ud2, hlt), kernel entries (syscall/sysenter/sysret),
# instructions that can set TF (popf, iret)
RAWSTEP_NEVER = ("int", "ud", "hlt", "sys", "popf", "iret")


class Ended(Exception):
    pass


# gdb puts every value it creates for Python (each register read, each cast)
# on a global list that is only freed when the CLI command running Python
# returns -- and the whole agent runs inside one command (-x). Releasing a
# value searches that list, so without this every register read gets slower
# as a recording goes on (86 -> 404 us after 60k steps).
# Work is therefore done in batches, each inside a command of its own.
BATCH = 500


class _InCommand(gdb.Command):
    def __init__(self):
        super().__init__("pwnrec-batch", gdb.COMMAND_USER)
        self.job = None

    def invoke(self, arg, from_tty):
        fn, args, box = self.job
        try:
            box["ret"] = fn(*args)
        except BaseException as e:          # carried out of gdb unchanged
            box["exc"] = e


_IN_COMMAND = _InCommand()


def in_command(fn, *args):
    box = {}
    _IN_COMMAND.job = (fn, args, box)
    try:
        gdb.execute("pwnrec-batch", to_string=True)
    finally:
        _IN_COMMAND.job = None
    if "exc" in box:
        raise box["exc"]
    return box.get("ret")


class Agent(LibRunner):
    def __init__(self, spec):
        self.spec = spec
        self.run_dir = spec["run_dir"]
        self.out = open(os.path.join(self.run_dir, "events.jsonl"), "w")
        self.tick = 0
        self.steps = 0
        self.calls = 0
        self.unexplained = 0
        self.bench_report = None
        if os.environ.get("PWNREC_BENCH") == "memcheck":
            from benchhooks import memcheck
            memcheck(self)
        elif os.environ.get("PWNREC_BENCH"):      # timing hooks for benchmarks only
            from benchhooks import install
            self.bench_report = install(self)
        self.nresume = {}
        self.kernel_areas = []            # [(lo, hi)] memory the kernel updates (rseq)
        self.maps_key = None              # maps as last recorded
        self.raw = None                   # rawregs.RawRegs once checked (start)
        self.rawstep = None               # rawregs.RawStep: single steps without gdb (start)
        self.fast = None                  # fastloop.FastLoop: runs of plain instructions in C (start)
        self.gdb_stale = False            # gdb's register cache is out of date (raw steps)
        self.dcache_stale = False         # ... and its memory cache
        self.raw_since_stop = False       # raw steps since gdb last stopped the target
        self.sig_queued = False           # a signal queued in gdb for its next resume
        self.stop_seq = 0                 # counts resumes (cache key for per-stop data)
        self.maps_seen = (-1, None)
        self.insn_cache = {}              # pc -> (asm, length, bytes, hex): do_step disassembly
        self.t0 = time.time()
        self.prev_mn = ""
        self.catch_enabled = False
        self.guards = []
        self.skip_bps = {}
        self.special_bps = {}
        self.cb_frames = []
        self.stop = {}
        self.exec_seen = 0
        self.catch_sys = None
        self.summary = {}
        self.ended = False
        self.exit_snap = None
        self.exit_regs = None
        self.flushed = 0.0
        self.last_snap = None

    # ------------------------------------------------------------ io ----
    def emit(self, **ev):
        self.out.write(json.dumps(ev, separators=(",", ":")) + "\n")
        # flush often: on some servers a closed ssh session SIGKILLs everything
        # (per-session PID namespace), and what is on disk is all that survives
        now = time.monotonic()
        if ev["t"] != "step" or now - self.flushed > 0.2:
            self.out.flush()
            self.flushed = now

    def write_json(self, name, obj):
        with open(os.path.join(self.run_dir, name), "w") as f:
            json.dump(obj, f, indent=1)

    # ------------------------------------------------------- gdb glue ----
    def on_stop(self, ev):
        if isinstance(ev, gdb.SignalEvent):
            self.stop["sig"] = ev.stop_signal
        if isinstance(ev, gdb.BreakpointEvent):
            self.stop["bps"] = [b.number for b in ev.breakpoints]

    def on_exit(self, ev):
        self.stop["exited"] = True
        self.stop["code"] = getattr(ev, "exit_code", None)

    def sync_gdb(self):
        """After raw single steps gdb's register and frame caches describe the
        last stop gdb saw: drop them before gdb is used for anything that
        reads registers (it is not told about raw steps at all)."""
        if self.gdb_stale:
            self.gdb_stale = False
            try:
                self.raw.get(gdb.selected_thread().ptid[1], [self.pcn])
            except OSError:
                # killed (SIGKILL) since: gdb could not fetch registers any
                # more, and its old ones do to resume the thread and collect the exit
                return
            gdb.execute("maint flush register-cache", to_string=True)

    def flush_dcache(self):
        """gdb's code/stack cache, kept until gdb resumes the target: stale once
        raw steps wrote memory (self-modifying shellcode, then disassembly)."""
        if self.dcache_stale:
            gdb.execute("maint flush dcache", to_string=True)
            self.dcache_stale = False

    def resume(self, cmd):
        self.sync_gdb()
        self.stop = {}
        self.stop_seq += 1
        self.nresume[cmd] = self.nresume.get(cmd, 0) + 1
        if DEBUG and cmd != "run":
            log("  before %s: pc %s sp %s eflags %s bps %s" % (
                cmd, gdb.parse_and_eval("$pc"), gdb.parse_and_eval("$sp"), gdb.parse_and_eval("$eflags"),
                [b.location for b in (gdb.breakpoints() or ()) if b.enabled][:6]))
        try:
            gdb.execute(cmd, to_string=True)
        except gdb.error:
            self.sig_queued = self.raw_since_stop = self.dcache_stale = False
            # breakpoints that cannot be re-inserted after an exec make the
            # resume command fail; anything else is a real error
            if self.exe_name is None or not self.exec_happened():
                raise
            self.stop["exec"] = gdb.current_progspace().filename or "?"
            return
        self.sig_queued = self.raw_since_stop = self.dcache_stale = False
        if self.stop.get("exited"):
            return
        if DEBUG:
            log("resume %s -> pc %#x stop %r" % (cmd, int(gdb.parse_and_eval("$pc")) & 0xffffffffffffffff, self.stop))
        fn = gdb.current_progspace().filename
        if fn != self.exe_name and self.exe_name is not None:
            self.stop["exec"] = fn

    def raw_step(self, tid, issued=False):
        """One instruction by PTRACE_SINGLESTEP (rawregs.RawStep), gdb not
        involved. True = done, self.stop set as gdb's stepi would have set it;
        False = do this step with gdb's stepi (nothing gdb needs was taken
        from it, or the signal that stopped the thread is queued in gdb)."""
        try:
            kind, signo = self.rawstep.step(tid, issued)
        except OSError as e:
            log("raw single step disabled:", e)
            self.summary["rawstep_error"] = str(e)
            self.rawstep = None
            self.gdb_stale = self.dcache_stale = self.raw_since_stop = True
            return False
        if kind == "fallback":
            return False                    # the thread is gone: gdb's stepi collects the exit
        self.stop = {}
        self.stop_seq += 1
        self.nresume["rawstep"] = self.nresume.get("rawstep", 0) + 1
        self.gdb_stale = self.dcache_stale = self.raw_since_stop = True
        if signo is None:
            return True
        # A signal stopped the thread before the instruction ran; we collected
        # the stop gdb would have. Do what gdb does with it: by `handle`, stop
        # and report it, and pass it on the next resume -- queued in gdb, so the
        # thread (still in signal-delivery-stop, siginfo intact) gets it then.
        name = sig_name(signo)
        stop, passes = self.sig_policy(name)
        if passes:
            gdb.execute("queue-signal %s" % name, to_string=True)
            self.sig_queued = True
        if not stop:
            return False                    # gdb steps on (delivering it), as in its stepi
        self.stop = {"sig": name}
        return True

    def sig_policy(self, name):
        """(stop, pass) of gdb's `handle` table for a signal."""
        try:
            row = gdb.execute("info signals %s" % name, to_string=True).splitlines()[1].split()
            return row[1] == "Yes", row[3] == "Yes"
        except (gdb.error, IndexError):
            return True, True

    def exec_happened(self):
        try:
            return os.path.realpath("/proc/%d/exe" % self.pid) != self.exe_real
        except OSError:
            return False

    def drop_breakpoints(self, everything=True):
        """Remove our address breakpoints (before exec / detach): the new image
        would not have them mapped. Returns a token for restore_breakpoints
        (a failed execve). Skipped frames of pending callbacks are forgotten."""
        for e in list(self.skip_bps.values()):
            try:
                e[0].delete()
            except Exception:
                pass
        self.skip_bps = {}
        self.cb_frames = []
        had_special = bool(self.special_bps)
        for _what, b in self.special_bps.values():
            try:
                b.delete()
            except Exception:
                pass
        self.special_bps = {}
        if everything:
            try:
                gdb.execute("delete", to_string=True)
            except gdb.error:
                pass
        return had_special

    def restore_breakpoints(self, saved):
        if saved:
            self.install_special_bps()

    def alive(self):
        return not self.stop.get("exited") and gdb.selected_inferior().pid != 0

    def regs(self):
        if self.raw is not None:
            return self.raw.get(gdb.selected_thread().ptid[1], self.regnames)
        return self.gdb_regs(self.regnames)

    def gdb_regs(self, names):
        fr = gdb.newest_frame()           # never an outer frame gdb happens to have selected
        m = self.mask
        return {n: int(fr.read_register(n)) & m for n in names}   # no .cast(): it doubles the cost

    def reg_get(self, names):
        """Any registers (also orig_rax/orig_eax) of the stopped thread."""
        if self.raw is not None:
            return self.raw.get(gdb.selected_thread().ptid[1], names)
        return {n: int(gdb.parse_and_eval("$" + n)) & self.mask for n in names}

    def raw_regs_check(self):
        """Registers through ptrace directly (rawregs.py) when they agree with
        gdb's at this stop; otherwise (or if ptrace refuses) through gdb."""
        try:
            from rawregs import RawRegs
            raw = RawRegs(self.is64)
            names = [n for n in self.regnames if raw.usable(n)]
            if names != self.regnames:
                return None
            tid = gdb.selected_thread().ptid[1]
            if raw.get(tid, names) != self.gdb_regs(names):
                return None
            return raw
        except Exception as e:
            log("raw registers unavailable:", e)
            return None

    def read(self, addr, n):
        return bytes(self.inf.read_memory(addr, n))

    def word(self, addr, w=None):
        w = w or self.w
        return struct.unpack("<Q" if w == 8 else "<I", self.read(addr, w))[0]

    def segbase(self, seg):
        if self.raw is not None:
            try:
                return self.raw.seg_base(gdb.selected_thread().ptid[1], seg)
            except OSError:
                pass
        try:
            return int(gdb.parse_and_eval("(unsigned long)$%s_base" % seg)) & self.mask
        except gdb.error:
            return None

    def symbol(self, pc):
        try:
            s = gdb.execute("info symbol 0x%x" % pc, to_string=True)
            if not s.startswith("No symbol"):
                return s.split(" in section")[0].strip()
        except gdb.error:
            pass
        return "0x%x" % pc

    # ------------------------------------------------------- memory ----
    def raw_maps_now(self):
        """/proc/pid/maps, read at most once per stop (only running the target
        changes it; a lib tick asks 3-4 times at the same stop)."""
        if self.maps_seen[0] != self.stop_seq:
            self.maps_seen = (self.stop_seq, read_maps(self.pid))
        return list(self.maps_seen[1])

    def read_maps(self):
        """/proc/pid/maps with the permissions the PROGRAM set: ranges whose
        execute permission the recorder removed are shown as they really are."""
        maps = self.raw_maps_now()
        if not self.guards:
            return maps
        out = []
        for m in maps:
            g = next((g for g in self.guards if g[0] <= m["lo"] and m["hi"] <= g[1]), None)
            if g is not None:
                m = dict(m, perm=("r" if g[2] & 1 else "-") + ("w" if g[2] & 2 else "-") +
                         ("x" if g[2] & 4 else "-") + m["perm"][3:])
            out.append(m)
        return out

    def snapshot(self):
        """Every writable range, plus the read-only ranges relocations were written into:
        RELRO (ld.so fills the GOT, then makes it r--: the file bytes are not what the program
        reads) and anything that was writable in an earlier snapshot (mprotect)."""
        snap = {}
        maps = self.read_maps()
        ever = getattr(self, "ever_w", None)
        if ever is None:
            ever = self.ever_w = []
        for k, m in enumerate(maps):
            if m["path"] in ("[vvar]", "[vsyscall]"):
                continue
            if "w" in m["perm"]:
                if (m["lo"], m["hi"]) not in ever:
                    ever.append((m["lo"], m["hi"]))
            else:
                nxt = maps[k + 1] if k + 1 < len(maps) else None
                relro = (m["perm"].startswith("r") and m["path"] and nxt is not None and
                         nxt["path"] == m["path"] and nxt["lo"] == m["hi"] and "w" in nxt["perm"])
                if not relro and not any(lo < m["hi"] and m["lo"] < hi for lo, hi in ever):
                    continue
            try:
                snap[m["lo"]] = (m["hi"], self.read(m["lo"], m["hi"] - m["lo"]))
            except gdb.MemoryError:
                pass
        return snap

    def snap_diff(self, old, new):
        """Diff two snapshots by ADDRESS (regions can grow, split or move).
        Bytes present in both -> writes [addr, old, new]; bytes only in `new` ->
        add [addr, data]; old region starts with no new bytes at all -> del."""
        olds = sorted((lo, hi, d) for lo, (hi, d) in old.items())
        m, add = [], []
        for lo, (hi, data) in sorted(new.items()):
            a = lo
            while a < hi:
                src = next(((olo, ohi, od) for olo, ohi, od in olds if olo <= a < ohi), None)
                if src is not None:
                    olo, ohi, od = src
                    end = min(hi, ohi)
                    m += diff_bytes(od[a - olo:end - olo], data[a - lo:end - lo], a)
                else:
                    nxt = min([olo for olo, _, _ in olds if a < olo < hi] or [hi])
                    end = nxt
                    add.append([a, data[a - lo:end - lo].hex()])
                a = end
        newr = sorted((lo, hi) for lo, (hi, _) in new.items())
        rm = [olo for olo, ohi, _ in olds
              if not any(nlo < ohi and olo < nhi for nlo, nhi in newr)]
        return m, add, rm

    def set_shadow(self, snap):
        self.shadow = {lo: (hi, bytearray(d)) for lo, (hi, d) in snap.items()}

    def patch_shadow(self, writes):
        for addr, _old, new in writes:
            nb = bytes.fromhex(new)
            for lo, (hi, buf) in self.shadow.items():
                if lo <= addr < hi:
                    buf[addr - lo:addr - lo + len(nb)] = nb
                    break

    def checkpoint(self):
        """Full snapshot + shadow check. Returns (snapshot, unexplained writes)."""
        snap = self.snapshot()
        shadow = {lo: (hi, bytes(buf)) for lo, (hi, buf) in self.shadow.items()}
        pre, _add, _rm = self.snap_diff(shadow, snap)
        if pre:
            kern = [x for x in pre if any(lo <= x[0] < hi for lo, hi in self.kernel_areas)]
            missed = [x for x in pre if x not in kern]
            if missed:
                self.unexplained += sum(len(x[1]) // 2 for x in missed)
                self.emit(t="verify", i=self.tick, missed=missed[:16])
            if kern:
                self.emit(t="kernel", i=self.tick, what="rseq", m=kern)
        return snap, pre

    def maps_changed(self):
        maps = self.read_maps()
        key = [(m["lo"], m["hi"], m["perm"]) for m in maps]
        if key != self.maps_key:
            # compared with what was last RECORDED (self.maps may have been
            # refreshed in the middle of a library stretch, for the layout)
            self.maps_key = key
            self.maps = maps
            self.layout()
            self.emit(t="maps", i=self.tick, maps=maps)
            self.note_files(maps)

    def note_files(self, maps):
        """A `file` event for each file newly mapped: its identity (hash,
        build-id), so the Analyzer can fetch the binary/libc later and check it is
        the same one. Never fails the recording."""
        for m in maps:
            path = m["path"]
            if not path.startswith("/") or path in self.files_seen:
                continue
            self.files_seen.add(path)
            try:
                ident = file_identity(path.replace(" (deleted)", ""),
                                      "/proc/%d/map_files/%x-%x" % (self.pid, m["lo"], m["hi"]))
            except Exception as e:                    # never stop the recording for this
                ident = {"path": path, "error": repr(e)}
            self.emit(t="file", i=self.tick, **ident)

    def layout(self):
        """lib = executable mappings of other files (shared libraries, ld.so) and
        [vdso]/[vsyscall]; user = the program's own code; anything else that runs
        (stack, heap, anonymous memory) is shellcode."""
        lib = []
        user = []
        for m in self.maps:
            if "x" not in m["perm"]:
                continue
            if self.is_lib_map(m):
                lib.append((m["lo"], m["hi"]))
            elif m["path"] and self.realpath(m["path"]) == self.exe_real:
                user.append((m["lo"], m["hi"]))
        self.user_ranges = user
        self.lib_ranges = lib

    def classify(self, pc):
        for lo, hi in self.lib_ranges:
            if lo <= pc < hi:
                return "lib"
        for lo, hi in self.user_ranges:
            if lo <= pc < hi:
                return "user"
        return "shellcode"

    def stdin_pending(self):
        if self.stdin_file is None:
            try:
                self.stdin_file = int(gdb.parse_and_eval("(unsigned long)&_IO_2_1_stdin_")) & self.mask
            except gdb.error:
                return None
        try:
            # struct _IO_FILE: int _flags (padded to a word), _IO_read_ptr, _IO_read_end
            ptr = self.word(self.stdin_file + self.w)
            end = self.word(self.stdin_file + 2 * self.w)
            if ptr and 0 <= end - ptr <= 65536:
                return self.read(ptr, end - ptr).hex() if end > ptr else ""
        except gdb.MemoryError:
            pass
        return None

    # ------------------------------------------------------ syscalls ----
    def sys_args(self, regs, compat=False):
        if self.is64 and compat:                  # int 0x80 in a 64-bit process: the i386 ABI
            return [regs.get(n, 0) & 0xffffffff for n in ("rbx", "rcx", "rdx", "rsi", "rdi", "rbp")]
        names = ("rdi", "rsi", "rdx", "r10", "r8", "r9") if self.is64 else \
                ("ebx", "ecx", "edx", "esi", "edi", "ebp")
        return [regs.get(n, 0) for n in names]

    def compat_sys(self, asm):
        """int 0x80 in a 64-bit process: the 32-bit syscall table and registers."""
        return self.is64 and mnemonic(asm) == "int" and "0x80" in asm

    def sys_nr(self):
        try:
            n = "orig_rax" if self.is64 else "orig_eax"
            return self.reg_get([n])[n]
        except (gdb.error, OSError):
            return None

    def sys_name(self, nr, compat=False):
        tab = SYSCALL_NAMES64 if self.is64 and not compat else SYSCALL_NAMES32
        return tab.get(nr, "sys_%d" % nr)

    def signed(self, v):
        return v - (1 << (8 * self.w)) if v >> (8 * self.w - 1) else v

    def io_data(self, name, args, ret, w=None):
        """Bytes moved by a read/write-family syscall (ret > 0). Large transfers are cut; the
        event's ret still gives the real length (the analyzer counts stream offsets by it)."""
        w = w or self.w
        if ret <= 0:
            return None
        kind = None
        for n, (_a, _b, k) in IO_SYSCALLS.items():
            if n == name:
                kind = k
        try:
            if kind in ("in", "out"):
                return self.read(args[1], min(ret, 1 << 20)).hex()
            if kind in ("inv", "outv"):
                out, left = b"", ret
                for k in range(min(args[2], 1024)):
                    base = self.word(args[1] + k * 2 * w, w)
                    ln = self.word(args[1] + k * 2 * w + w, w)
                    if out and len(out) >= 1 << 20:
                        break
                    take = min(ln, left)
                    out += self.read(base, take)
                    left -= take
                    if left <= 0:
                        break
                return out.hex()
        except gdb.MemoryError:
            return None
        return None

    # ---------------------------------------------------------- run -----
    def handle_signal(self, sig):
        """True = keep going (non-fatal), False = recording ends."""
        if sig == "SIGALRM":
            act = "suppressed" if self.spec.get("alarm", "suppress") == "suppress" else "passed"
            self.emit(t="signal", i=self.tick, sig=sig, action=act)
            return True
        if sig in FATAL:
            return False
        self.emit(t="signal", i=self.tick, sig=sig, action="passed")
        return True

    def do_step(self, pc, regs, mode, issued=False):
        """One instruction. issued: fastloop already started its single step and
        left the outcome (a signal, an exit) uncollected for this step to finish."""
        try:
            c = self.insn_cache.get(pc)
            if c is not None and self.read(pc, c[1]) == c[2]:
                asm, ln, code, gview = c[0], c[1], c[3], c[2]   # same bytes as last time at this pc
            else:
                self.flush_dcache()               # gdb disassembles from its code cache
                ins = self.arch.disassemble(pc)[0]
                asm, ln = ins["asm"], ins["length"]
                gview = self.read(pc, ln)
                code = gview.hex()
                self.insn_cache[pc] = (asm, ln, gview, code)
                if self.fast is not None:
                    self.fast_add(pc, asm, ln, gview, code)
        except gdb.MemoryError:
            asm, ln, code, gview = "(unmapped)", 0, "", b""
        sysc = is_syscall(asm)
        sp = regs[self.spn]
        compat = sysc and self.compat_sys(asm)
        if sysc:
            dropped = None
            nr = regs["rax" if self.is64 else "eax"] & (0xffffffff if compat else -1)
            if self.sys_name(nr, compat) in ("execve", "execveat"):
                # the new image would not have our breakpoint addresses mapped;
                # the exec stop itself still comes from `catch exec`
                dropped = self.drop_breakpoints(everything=False)
            before, pre = self.checkpoint()
            self.exit_snap = before          # if this syscall ends the process (cleared on return)
            self.exit_regs = regs
            sargs = self.sys_args(regs, compat)
            cands = []
        else:
            cands = self.memops.candidates(asm, regs, pc + ln, sp)
        olds = []
        for a, n in cands:
            try:
                olds.append(self.read(a, n))
            except gdb.MemoryError:
                olds.append(None)

        trap_lost = ln and mnemonic(asm) in VMEXIT_INSNS
        tid = None
        if self.rawstep is not None and ln and not sysc and not trap_lost \
                and not mnemonic(asm).startswith(RAWSTEP_NEVER) and len(self.inf.threads()) == 1:
            # gdb keeps its breakpoints inserted (always-inserted) and hides them
            # from its memory reads: an int3 of gdb's inside this instruction
            # shows as a difference -- gdb has to step over it itself
            try:
                if self.rawstep.code(pc, ln) == gview:
                    tid = gdb.selected_thread().ptid[1]
            except OSError:
                pass
        if issued and tid is None:
            raise RuntimeError("fast step issued at %#x, but no raw step possible here" % pc)
        while True:
            # gdb's idea of where it stopped is stale after raw steps; resumed at
            # a breakpoint address it does not know it left, it reports that
            # breakpoint without running the instruction (retried below)
            stale = self.raw_since_stop
            if tid is not None and not self.sig_queued and self.rawstep is not None \
                    and self.raw_step(tid, issued):
                issued = False
            elif trap_lost:
                # under a hypervisor (WSL2) the single-step trap after these is
                # lost and the next instruction runs too: stop there with a bp
                bp = gdb.Breakpoint("*0x%x" % (pc + ln), internal=True, temporary=True)
                try:
                    self.resume("continue")
                finally:
                    self.delete_bp(bp)
            else:
                self.resume("stepi")
            new = None
            if self.raw_since_stop and self.alive():
                try:
                    new = self.regs()
                except OSError:                 # killed meanwhile: gdb collects the exit
                    self.resume("stepi")
            if self.stop.get("exec") or not self.alive():
                ev = dict(t="syscall" if sysc else "step", i=self.tick, pc=pc, bytes=code, asm=asm)
                if sysc:
                    ev.update(nr=nr, name=self.sys_name(nr, compat), args=sargs)
                    if pre:
                        # changes found by the checkpoint (rseq cpu id after a
                        # migration): final_sha1 is that checkpoint's snapshot
                        ev["pre"] = pre
                self.emit(**ev)
                self.tick += 1
                self.finish_stopped()
            sig = self.stop.get("sig")
            if new is None:
                new = self.regs()
            if stale and not sig and new[self.pcn] == pc and self.stop.get("bps"):
                self.summary["rawstep_bp_retries"] = self.summary.get("rawstep_bp_retries", 0) + 1
                continue
            if sig and new[self.pcn] == pc and sig not in FATAL:
                # a signal arrived before the instruction ran: log it, retry
                if self.handle_signal(sig):
                    continue
            break

        if not sig and not sysc and ln and new[self.pcn] not in (pc, pc + ln) \
                and not branch_kind(asm) and not mnemonic(asm).startswith(("int", "ud", "hlt")):
            # more than one instruction ran in this step: their writes may be missing
            lost = self.summary.setdefault("lost_traps", [])
            if len(lost) < 20:
                lost.append([pc, asm])
        writes = []
        ev = dict(t="step", i=self.tick, pc=pc, bytes=code, asm=asm, mode=mode,
                  r={k: v for k, v in new.items() if regs.get(k) != v})
        if sysc:
            after = self.snapshot()
            writes, add, rm = self.snap_diff(before, after)
            rv = new["rax" if self.is64 else "eax"]
            if compat:
                rv &= 0xffffffff
                ret = rv - (1 << 32) if rv >> 31 else rv
            else:
                ret = self.signed(rv)
            name = self.sys_name(nr, compat)
            ev.update(t="syscall", nr=nr, name=name, args=sargs, ret=ret)
            if compat:
                ev["abi"] = "i386"
            self.note_rseq({"name": name, "ret": ret, "args": sargs})   # static binaries: from program code
            d = self.io_data(name, sargs, ret, 4 if compat else None)
            if d is not None:
                ev["data"] = d
            if pre:
                ev["pre"] = pre
            if add:
                ev["add"] = add
            if rm:
                ev["del"] = rm
            self.set_shadow(after)
            # it returned: a later death inside a library must not use this snapshot
            self.exit_snap = self.exit_regs = None
            if dropped is not None:            # execve failed: we are still here
                self.restore_breakpoints(dropped)
        else:
            for (a, n), old in zip(cands, olds):
                if old is None:
                    continue
                try:
                    cur = self.read(a, n)
                except gdb.MemoryError:
                    continue
                if cur != old:
                    writes += diff_bytes(old, cur, a)
            if writes:
                self.patch_shadow(writes)
        if writes:
            ev["m"] = writes
        self.emit(**ev)
        self.tick += 1
        self.steps += 1
        if sysc:
            self.maps_changed()
        if sig and sig in FATAL:
            self.finish_stopped()
        elif sig:
            self.handle_signal(sig)
        self.prev_mn = mnemonic(asm)
        in_plt = any(lo <= pc < hi for lo, hi in self.plt_ranges)
        if in_plt and not (self.last_pc is not None and self.plt_entry is not None
                           and any(lo <= self.last_pc < hi for lo, hi in self.plt_ranges)):
            self.plt_entry = pc            # first PLT instruction: names the stub
        elif not in_plt:
            self.plt_entry = None
        self.last_pc = pc
        if self.prev_mn.startswith("call") and new[self.pcn] != pc + ln:
            self.last_call = (pc + ln, new[self.spn], new[self.pcn])
        elif not any(lo <= pc < hi for lo, hi in self.plt_ranges):
            # a call counts for the library entry only if nothing but its PLT
            # stub ran in between
            self.last_call = None
        return new

    # ------------------------------------------------------ fast path --
    def fast_init(self):
        """fastloop.FastLoop when raw single steps work and the C part builds."""
        if self.rawstep is None or os.environ.get("PWNREC_FASTSTEP", "1") == "0" \
                or os.environ.get("PWNREC_BENCH") == "memcheck" or self.spec.get("step_libs"):
            self.summary["fast_step"] = False
            return
        try:
            from fastloop import FastLoop, load
            self.fast = FastLoop(load(), self.rawstep.mem, self.is64, self.regnames)
            self.summary["fast_step"] = True
            self.fast_pcs = set()             # pcs with a template on the C side
            self.fast_sent = [None, None, None]
            self.fast_bps = None              # breakpoint addresses as last sent (None: re-read)

            def bps_changed(*_):
                self.fast_bps = None
            for ev in (gdb.events.breakpoint_created, gdb.events.breakpoint_modified,
                       gdb.events.breakpoint_deleted):
                ev.connect(bps_changed)
        except Exception as e:
            log("fast steps unavailable:", e)
            self.summary["fast_step"] = "unavailable: %s" % e

    def fast_add(self, pc, asm, ln, gview, code):
        """Tell the C side about an instruction it may step by itself."""
        mn = mnemonic(asm)
        if not ln or is_syscall(asm) or mn in VMEXIT_INSNS or mn.startswith(RAWSTEP_NEVER) \
                or asm == "(unmapped)" or ln > 16:
            self.fast_pcs.discard(pc)
            return
        ops = self.memops.template(asm)
        if ops is not None and self.fast.add(pc, ln, gview, code, asm, bool(branch_kind(asm)), ops):
            self.fast_pcs.add(pc)
        else:
            self.fast_pcs.discard(pc)        # changed bytes: the old template no longer applies

    def fast_steps(self, regs, n):
        """Plain instructions in C, as many as it can (up to n). Returns (regs, done):
        done False = nothing was stepped, record the next instruction in Python."""
        if n <= 0 or regs[self.pcn] not in self.fast_pcs or self.sig_queued or self.rawstep is None \
                or len(self.inf.threads()) != 1:
            return regs, False
        f = self.fast
        for k, rs in enumerate((self.user_ranges, self.lib_ranges, self.plt_ranges)):
            flat = [x for r in rs for x in r]
            if flat != self.fast_sent[k]:
                f.set(k, flat)
                self.fast_sent[k] = flat
        if self.fast_bps is None:
            self.fast_bps = []
            for b in gdb.breakpoints() or ():
                loc = b.location or ""
                if b.enabled and loc.startswith("*0x"):
                    self.fast_bps.append(int(loc[1:], 16))
            f.set(3, self.fast_bps)
        pins = f.set_shadow(self.shadow)
        tid = gdb.selected_thread().ptid[1]
        try:
            status, k, out, last, newv = f.run(tid, [regs[r] for r in self.regnames], self.tick, n)
        finally:
            f.set_shadow({})
            del pins
        if k:
            self.out.write(out)
            now = time.monotonic()
            if now - self.flushed > 0.2:
                self.out.flush()
                self.flushed = now
            self.tick += k
            self.steps += k
            self.nresume["rawstep"] = self.nresume.get("rawstep", 0) + k
            self.summary["fast_calls"] = self.summary.get("fast_calls", 0) + 1
            self.stop = {}
            self.stop_seq += k
            self.gdb_stale = self.dcache_stale = self.raw_since_stop = True
            regs = dict(zip(self.regnames, newv))
            asm, ln = self.insn_cache[last][:2]
            # what do_step keeps about the last instruction (never a PLT stub here)
            self.prev_mn = mnemonic(asm)
            self.plt_entry = None
            self.last_pc = last
            if self.prev_mn.startswith("call") and regs[self.pcn] != last + ln:
                self.last_call = (last + ln, regs[self.spn], regs[self.pcn])
            else:
                self.last_call = None
            if status == 2:                  # more than one instruction ran (lost trap)
                lost = self.summary.setdefault("lost_traps", [])
                if len(lost) < 20:
                    lost.append([last, asm])
        if status == 1:
            # the single step was issued; its outcome (a signal, an exit) is for do_step
            pc = regs[self.pcn]
            return self.do_step(pc, regs, self.classify(pc), issued=True), True
        return regs, k > 0

    # --------------------------------------------------------- endings --
    def final_hashes(self):
        try:
            snap = self.snapshot()
        except Exception:
            return None
        return {"%d-%d" % (lo, hi): hashlib.sha1(d).hexdigest() for lo, (hi, d) in snap.items()}

    def finish_stopped(self):
        """The inferior just stopped for good (exit / exec / fatal signal)."""
        self.sync_gdb()
        self.flush_dcache()
        if self.stop.get("exec"):
            self.end("exec", detach=True, what=self.stop["exec"])
        if not self.alive():
            code = self.stop.get("code")
            if code is None:
                try:
                    signo = int(gdb.parse_and_eval("$_exitsignal"))
                    self.end("killed", signo=signo)
                except (gdb.error, ValueError):
                    self.end("exit", code=None)
            fin = None
            if self.exit_snap is not None:
                fin = {"%d-%d" % (lo, hi): hashlib.sha1(d).hexdigest()
                       for lo, (hi, d) in self.exit_snap.items()}
            self.end("exit", code=code, final_sha1=fin)
        sig = self.stop.get("sig") or "SIGSEGV"
        regs = self.regs()
        pc = regs[self.pcn]
        try:
            asm = self.arch.disassemble(pc)[0]["asm"]
        except gdb.MemoryError:
            asm = "(unmapped)"
        self.end("crash", sig=sig, signo=SIGNO.get(sig), pc=pc, asm=asm, regs=regs,
                 final_sha1=self.final_hashes(), kill=True)

    def end(self, reason, detach=False, kill=False, **info):
        self.sync_gdb()
        ev = dict(t="end", i=self.tick, reason=reason)
        ev.update(info)
        self.emit(**ev)
        self.summary.update(reason=reason, **{k: v for k, v in info.items()
                                               if k in ("code", "sig", "signo", "pc", "what")})
        self.summary["detached"] = bool(detach and self.alive())
        if detach and self.alive():
            if self.guards:
                self.guard_off()
            self.drop_breakpoints()
            gdb.execute("detach", to_string=True)
        elif kill and self.alive():
            gdb.execute("kill", to_string=True)
        raise Ended()

    # ----------------------------------------------------------- start --
    def setup(self):
        s = self.spec
        for cmd in ("set pagination off", "set confirm off", "set width 0",
                    "set disassembly-flavor intel", "set startup-with-shell off",
                    "set print inferior-events off", "set print thread-events off",
                    "set follow-fork-mode parent", "set detach-on-fork on",
                    "set breakpoint always-inserted on",
                    # separate debug info (libc6-dbg) only makes every stop slower:
                    # the recorder needs symbols, not DWARF
                    "set debug-file-directory /nonexistent-pwnrec",
                    # gdb steps over breakpoints by copying the instruction to the
                    # program's entry point and running it there -- that page is
                    # not executable while librun guards the program's code
                    "set displaced-stepping off",
                    "set disable-randomization %s" % ("on" if s.get("aslr") == "off" else "off"),
                    "handle %s nostop noprint pass" % " ".join(QUIET_PASS),
                    "handle %s stop print pass" % " ".join(LOGGED_PASS),
                    # our own guard faults must never reach the program; a real
                    # SIGSEGV ends the recording (crash) and the target is killed
                    "handle SIGSEGV stop print nopass",
                    "handle SIGALRM stop print %s" % ("nopass" if s.get("alarm", "suppress") == "suppress" else "pass")):
            gdb.execute(cmd, to_string=True)
        try:
            gdb.execute("set suppress-cli-notifications on", to_string=True)
        except gdb.error:
            pass
        gdb.events.stop.connect(self.on_stop)
        gdb.events.exited.connect(self.on_exit)
        py = s.get("python") or "python3"
        gdb.execute("file %s" % py, to_string=True)
        # startup-with-shell is off, so gdb splits args on blanks and keeps quotes:
        # pass the spec path through the environment (the helper rebuilds the
        # target's environment from the spec anyway).
        if " " in s["helper"]:
            raise RuntimeError("agent directory must not contain spaces: %r" % s["helper"])
        gdb.execute("set args -I %s" % s["helper"], to_string=True)
        gdb.execute("set environment PWNREC_SPEC=%s" % os.path.join(self.run_dir, "spec.json"),
                    to_string=True)
        gdb.execute("catch exec", to_string=True)
        self.exe_name = None
        self.resume("run")
        if not self.alive():
            raise RuntimeError("target did not start (execve failed?) -- see agent.log")
        self.exe_name = gdb.current_progspace().filename

    def start(self):
        s = self.spec
        self.inf = gdb.selected_inferior()
        self.pid = self.inf.pid
        self.summary["pid"] = self.pid
        self.arch = gdb.selected_frame().architecture()
        self.exe_real = os.path.realpath("/proc/%d/exe" % self.pid)
        elf = parse_elf(self.exe_real)
        self.is64 = elf["is64"]
        self.w = 8 if self.is64 else 4
        self.mask = (1 << (8 * self.w)) - 1
        self.ulong = gdb.lookup_type("unsigned long")
        self.uint = gdb.lookup_type("unsigned int")
        if self.is64:
            self.regnames = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9",
                             "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"]
            self.pcn, self.spn = "rip", "rsp"
        else:
            self.regnames = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags"]
            self.pcn, self.spn = "eip", "esp"
        for extra in ("fs_base", "gs_base"):
            try:
                gdb.selected_frame().read_register(extra)
                self.regnames.append(extra)
            except (gdb.error, ValueError):
                pass
        self.raw = self.raw_regs_check()
        self.summary["regs_via"] = "ptrace" if self.raw else "gdb"
        if self.raw is not None and os.environ.get("PWNREC_RAWSTEP", "1") != "0":
            try:
                self.rawstep = RawStep(self.raw, self.pid)
            except OSError as e:
                log("raw single step unavailable:", e)
        self.summary["step_via"] = "ptrace" if self.rawstep else "gdb"
        if self.raw is not None and not self.is64 and "gs_base" not in self.regnames:
            # i386: gdb has no $gs_base; the TLS base (where glibc keeps the
            # tcache pointer, the canary, ...) comes from the ptrace slot. Best effort.
            self.raw.add_name("gs_base")
            self.regnames.append("gs_base")
        self.memops = Memops(self.is64, self.segbase)
        self.fast_init()
        self.stdin_file = None

        self.maps = read_maps(self.pid)
        exe_maps = [m for m in self.maps if m["path"] and os.path.realpath(m["path"]) == self.exe_real]
        base = min(m["lo"] for m in exe_maps) if elf["pie"] else 0
        self.plt_ranges = [(base + x["addr"], base + x["addr"] + x["size"]) for x in elf["sections"]
                           if x["name"] in (".plt", ".plt.got", ".plt.sec") and x["size"]]
        self.realpath_cache = {}
        self.layout()
        entry = base + elf["entry"]

        # ASLR as it really is for this process
        try:
            pers = int(open("/proc/%d/personality" % self.pid).read(), 16)
            sysaslr = int(open("/proc/sys/kernel/randomize_va_space").read())
            aslr_eff = sysaslr != 0 and not (pers & 0x0040000)
        except (OSError, ValueError):
            aslr_eff = None
        stdin_kind = "?"
        try:
            st = os.stat("/proc/%d/fd/0" % self.pid)
            import stat as _st
            stdin_kind = ("tty" if os.isatty(os.open("/proc/%d/fd/0" % self.pid, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK))
                          else "pipe" if _st.S_ISFIFO(st.st_mode) else "socket" if _st.S_ISSOCK(st.st_mode)
                          else "file" if _st.S_ISREG(st.st_mode) else "other")
        except OSError:
            pass
        path = bytes.fromhex(s["path"])
        try:
            inode = os.stat(path if path.startswith(b"/") else os.path.join(bytes.fromhex(s["cwd"]), path)).st_ino
        except OSError:
            inode = None
        meta = dict(schema=schema.SCHEMA_VERSION, agent_version=s.get("agent_version"),
                    mode=s.get("mode", "run"), path=s["path"], path_real=self.exe_real,
                    inode=inode, argv=s["argv"], env=s["env"], cwd=s["cwd"],
                    arch="amd64" if self.is64 else "i386", pie=elf["pie"], static=elf["static"],
                    base=base, entry=entry, aslr={"requested": s.get("aslr"), "effective": aslr_eff},
                    stdin=stdin_kind, fds=s["fds"], pid=self.pid, started=time.time(),
                    alarm=s.get("alarm"), step_libs=s.get("step_libs"), max_steps=s.get("max_steps"),
                    privileges="setuid/setgid not applied under ptrace",
                    funcs={"%d" % (a + base): n for a, n in elf["funcs"].items()},
                    plt=self.plt_ranges, regs=self.regnames)
        self.write_json("meta.json", meta)

        # initial state: the process exactly as the kernel built it
        regs = self.regs()
        self.emit(t="maps", i=0, maps=self.maps)
        self.maps_key = [(m["lo"], m["hi"], m["perm"]) for m in self.maps]
        self.files_seen = set()
        self.note_files(self.maps)
        snap = self.snapshot()
        for lo, (hi, d) in snap.items():
            self.emit(t="region", base=lo, hex=d.hex())
        self.set_shadow(snap)
        self.emit(t="regs0", regs=regs)
        self.emit(t="launch", **self.launch_info(regs[self.spn]))

        # syscall catchpoint used inside library ticks (enabled on demand)
        self.lib_init()
        idx = 0 if self.is64 else 1
        nums = {v[idx] for v in list(IO_SYSCALLS.values()) + list(EXIT_SYSCALLS.values())
                + list(FD_SYSCALLS.values())}
        nums |= set(self.watch_numbers())
        self.exit_nrs = {v[idx] for v in EXIT_SYSCALLS.values()}
        txt = gdb.execute("catch syscall %s" % " ".join(str(n) for n in sorted(nums)), to_string=True)
        self.catch_sys = int(txt.split()[1])
        gdb.execute("disable %d" % self.catch_sys, to_string=True)
        self.catch_enabled = False

        # the loader (ld.so) is the first library stretch: it ends where the
        # program's own code starts running
        if self.classify(regs[self.pcn]) == "lib":
            regs = self.lib_run(regs, hint="loader", name="ld.so")
            self.install_special_bps()
        return regs

    def launch_info(self, sp):
        try:
            argc = self.word(sp)
            p = sp + self.w
            argv = [self.word(p + k * self.w) for k in range(argc)]
            p += (argc + 1) * self.w
            envp = []
            while True:
                v = self.word(p)
                p += self.w
                if not v:
                    break
                envp.append(v)
            auxv = []
            while True:
                k, v = self.word(p), self.word(p + self.w)
                p += 2 * self.w
                auxv.append([k, v])
                if k == 0:
                    break
            return dict(argc=argc, argv=argv, envp=envp, auxv=auxv, sp=sp)
        except gdb.MemoryError:
            return dict(argc=None, argv=[], envp=[], auxv=[], sp=sp)

    def loop(self, regs):
        while True:
            regs = in_command(self.loop_batch, regs, BATCH)

    def loop_batch(self, regs, n):
        """Up to n ticks (run inside a gdb command, see in_command)."""
        limit = int(self.spec.get("max_steps") or 2000000)
        step_libs = bool(self.spec.get("step_libs"))
        stop_at = self.tick + n
        while self.tick < stop_at:
            if self.tick >= limit:
                self.end("limit", detach=True, final_sha1=self.final_hashes())
            pc = regs[self.pcn]
            kind = self.classify(pc)
            if kind == "lib" and not step_libs:
                self.sync_gdb()
                self.flush_dcache()
                regs = self.lib_run(regs)
                if not self.special_installed and self.lib_ranges:
                    self.install_special_bps()
            else:
                if self.fast is not None and kind != "lib":
                    regs, done = self.fast_steps(regs, min(stop_at, limit) - self.tick)
                    if done:
                        continue
                regs = self.do_step(pc, regs, "lib" if kind == "lib" else kind)
        return regs

    def main(self):
        try:
            self.setup()
            regs = in_command(self.start)
            if os.environ.get("PWNREC_BENCH") == "probe":
                from benchhooks import probe
                self.summary["probe"] = probe(self)
                regs = self.regs()
            self.loop(regs)
        except Ended:
            pass
        except (Exception, KeyboardInterrupt) as e:      # Ctrl+C reaches gdb as KeyboardInterrupt
            log("ERROR", e)
            log(traceback.format_exc())
            why = "interrupted" if isinstance(e, KeyboardInterrupt) else "error"
            self.summary.update(reason=why, detail="%s: %s" % (type(e).__name__, e))
            self.emit(t="end", i=self.tick, reason=why, detail=self.summary["detail"])
            try:
                self.sync_gdb()
                if self.alive():
                    if self.guards:
                        self.guard_off()
                    self.drop_breakpoints()
                    gdb.execute("detach", to_string=True)
                    self.summary["detached"] = True
            except Exception:
                pass
        dt = time.time() - self.t0
        self.summary.update(ticks=self.tick, steps=self.steps, calls=self.calls,
                            seconds=round(dt, 3), unexplained_bytes=self.unexplained, resumes=self.nresume,
                            run_dir=self.run_dir)
        if self.bench_report is not None:
            self.summary["bench"] = self.bench_report()
        self.out.close()
        self.write_json("summary.json", self.summary)
        log("done:", json.dumps(self.summary))


if os.environ.get("PWNREC_PROFILE"):                 # developer aid: cProfile the agent
    import cProfile
    cProfile.run("Agent(json.load(open(PWNREC_SPEC))).main()", os.environ["PWNREC_PROFILE"])
else:
    Agent(json.load(open(PWNREC_SPEC))).main()  # noqa: F821
