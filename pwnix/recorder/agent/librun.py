# librun.py -- how the recorder passes through library code (mixin for Agent).
#
# Rule: every instruction outside the library whitelist is recorded one by one.
# Inside the whitelist (shared libraries, ld.so, vdso) only "return units" are
# recorded: one tick per stretch of library code, cut at every `ret` that does
# not return into a frame we skipped (a ROP gadget is one tick; a normal printf
# call is one tick).
#
# How it stays exact without single-stepping the library:
#   * walk ........ from the current pc, run to the next branch instruction
#                   (temporary breakpoint), then step that branch to see where
#                   it really goes (like pwndbg `nextret`, but nothing assumed)
#   * skip ........ a `call` into library code is not followed: a breakpoint at
#                   its return address, accepted only with the matching sp
#   * guard ....... while inside the library, every executable mapping OUTSIDE
#                   it (the program, an executable stack, rwx memory) has its
#                   execute permission removed. Whatever way control leaves the
#                   library -- normal return, callback, hijacked return address,
#                   longjmp, signal handler, SROP -- the first instruction it
#                   tries to run outside faults, and recording resumes there.
#   * fallback .... when the guard would change what the program sees or does
#                   (seccomp, it reads /proc/self/maps, threads, READ_IMPLIES_EXEC)
#                   the library is single-stepped instead (slow, same output).
#
# Syscalls made inside a library stretch are caught (data of read/write family
# recorded), so every byte crossing the process boundary is still on record.

import os
import re

import gdb

PROT_R, PROT_W, PROT_X = 1, 2, 4
PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "bnd", "notrack",
            "data16", "addr32", "data32", "cs", "ds", "ss", "es", "fs", "gs"}
MAPS_FILE = re.compile(r"^/proc/(self|\d+)(/task/\d+)?/(maps|smaps|smaps_rollup|numa_maps)$")
PERS_READ_IMPLIES_EXEC = 0x0400000

# syscalls watched while inside a library stretch: name -> (amd64, i386)
WATCH = {
    "mmap": (9, 90), "mmap2": (None, 192), "mprotect": (10, 125), "munmap": (11, 91),
    "mremap": (25, 163), "pkey_mprotect": (329, 380),
    "open": (2, 5), "openat": (257, 295),
    "prctl": (157, 172), "seccomp": (317, 354),
    "rt_sigreturn": (15, 173), "sigreturn": (None, 119),
    "execve": (59, 11), "execveat": (322, 358),
    "fork": (57, 2), "vfork": (58, 190), "clone": (56, 120), "clone3": (435, 435),
    "rseq": (334, 386),
}
MAP_CHANGERS = ("mmap", "mmap2", "mprotect", "munmap", "mremap", "pkey_mprotect")
FORKERS = ("fork", "vfork", "clone", "clone3")
CLONE_VM = 0x100
# libc entry points that must run unguarded (the child would inherit the guard)
FORK_FUNCS = ("fork", "__libc_fork", "_Fork", "vfork", "__vfork")
THREAD_FUNCS = ("pthread_create", "pthread_create@@GLIBC_2.34", "pthread_create@GLIBC_2.1")


def branch_kind(asm):
    """'call' | 'ret' | 'jmp' | None for an instruction text (Intel syntax)."""
    toks = asm.split()
    while toks and toks[0] in PREFIXES:
        toks = toks[1:]
    if not toks:
        return None
    m = toks[0]
    if m.startswith("call"):
        return "call"
    if m.startswith("ret") or m.startswith("iret"):
        return "ret"
    if m.startswith("j") or m.startswith("loop"):
        return "jmp"
    return None


def jump_target(asm):
    """(mnemonic, direct target or None) of a jump instruction text."""
    toks = asm.split()
    while toks and toks[0] in PREFIXES:
        toks = toks[1:]
    if len(toks) >= 2 and toks[1].startswith("0x") and "[" not in asm:
        try:
            return toks[0], int(toks[1], 16)
        except ValueError:
            pass
    return (toks[0] if toks else ""), None


WALK_MAX_INSNS = 3000     # static exploration budget per start pc
WALK_MAX_BPS = 48         # more exits than this: walk branch by branch instead


def perm_prot(perm):
    return (PROT_R if perm[0] == "r" else 0) | (PROT_W if perm[1] == "w" else 0) | \
           (PROT_X if perm[2] == "x" else 0)


class Segment:
    """One library tick being built."""
    __slots__ = ("pc", "name", "args", "entry", "mode", "regs0", "before", "pre",
                 "sys", "cur", "sp", "ret", "bench")


class LibRunner:
    # ---------------------------------------------------------- setup ----
    def lib_init(self):
        self.guard_mode = "perm"          # perm | step (permanent fallback)
        self.guard_reason = None
        self.guards = []                  # [lo, hi, original prot] with X removed
        self.gadget = None                # address of a syscall instruction (lib)
        self.branch_cache = {}
        self.exits_cache = {}
        self.retjump_cache = {}
        self.skip_bps = {}                # addr -> [gdb.Breakpoint, refcount]
        # callbacks out of a library stretch, innermost last: dict(ret = return
        # address into the library, sp = sp after that return, frames = calls
        # still open inside the stretch [(ret, sp)], seg = (return address, sp,
        # name) of the call that started the stretch)
        self.cb_frames = []
        self.special_bps = {}             # bp number -> ("fork" | "thread", Breakpoint)
        self.special_installed = False
        self.last_call = None             # (return address, sp) of the last stepped call
        self.last_pc = None
        self.plt_entry = None             # first PLT instruction of the stub being run
        self.realpath_cache = {}
        idx = 0 if self.is64 else 1
        self.watch_nr = {}
        for name, nrs in WATCH.items():
            if nrs[idx] is not None:
                self.watch_nr[nrs[idx]] = name
        try:
            pers = int(open("/proc/%d/personality" % self.pid).read(), 16)
        except (OSError, ValueError):
            pers = 0
        if pers & PERS_READ_IMPLIES_EXEC:
            self.fallback("READ_IMPLIES_EXEC personality: execute permission cannot be removed")

    def watch_numbers(self):
        return sorted(self.watch_nr)

    def install_special_bps(self):
        """Breakpoints on fork / thread creation in the libraries (after ld.so)."""
        for _what, b in self.special_bps.values():
            try:
                b.delete()
            except Exception:
                pass
        self.special_bps = {}
        self.special_installed = True
        for names, what in ((FORK_FUNCS, "fork"), (THREAD_FUNCS, "thread")):
            seen = set()
            for nm in names:
                addr = self.sym_addr(nm)
                if addr is None or addr in seen or self.classify(addr) != "lib":
                    continue
                seen.add(addr)
                bp = gdb.Breakpoint("*0x%x" % addr, internal=True)
                self.special_bps[bp.number] = (what, bp)

    def sym_addr(self, name):
        try:
            v = gdb.parse_and_eval("(unsigned long)&'%s'" % name)
            return int(v) & self.mask
        except gdb.error:
            return None

    def fallback(self, reason):
        if self.guard_mode != "step":
            self.guard_mode = "step"
            self.guard_reason = reason
            self.emit(t="mode", i=self.tick, lib="step", reason=reason)
            self.summary["lib_mode"] = "step: " + reason

    # ------------------------------------------------------ mappings ----
    def realpath(self, p):
        r = self.realpath_cache.get(p)
        if r is None:
            r = self.realpath_cache[p] = os.path.realpath(p)
        return r

    def is_lib_map(self, m):
        p = m["path"]
        if p in ("[vdso]", "[vsyscall]"):
            return True
        return p.startswith("/") and self.realpath(p) != self.exe_real

    def guard_targets(self):
        """Executable mappings outside the libraries, with their CURRENT (real)
        permissions: already guarded ranges are not executable and not listed."""
        return [(m["lo"], m["hi"], perm_prot(m["perm"])) for m in self.raw_maps_now()
                if "x" in m["perm"] and not self.is_lib_map(m)]

    def find_gadget(self):
        g = self.gadget
        pat = b"\x0f\x05" if self.is64 else b"\xcd\x80"
        if g is not None:
            try:
                if self.read(g, 2) == pat:
                    return g
            except gdb.MemoryError:
                pass
        for m in self.read_maps():
            # not the vdso: on i386 the kernel treats `int 0x80` inside
            # __kernel_vsyscall specially (it rewinds into its prologue)
            if "x" in m["perm"] and "r" in m["perm"] and self.is_lib_map(m) \
                    and m["path"].startswith("/"):
                try:
                    data = self.read(m["lo"], m["hi"] - m["lo"])
                except gdb.MemoryError:
                    continue
                k = data.find(pat)
                if k >= 0:
                    self.gadget = m["lo"] + k
                    return self.gadget
        return None

    # ------------------------------------------------------ injection ---
    def set_regs(self, vals):
        """Write registers of the innermost frame, pc last. One frame selection
        for the batch: every write invalidates gdb's frame cache, and selecting
        a frame again means unwinding (slow in libraries with debug info)."""
        if self.raw is not None:
            # one PTRACE_SETREGS, then make gdb drop what it cached (~10 us
            # instead of ~50 us per `set $reg`)
            self.raw.set(gdb.selected_thread().ptid[1], vals)
            gdb.execute("maint flush register-cache", to_string=True)
            return
        gdb.newest_frame().select()
        order = sorted(vals, key=lambda r: r == self.pcn)
        gdb.execute("\n".join("set $%s = %d" % (n, vals[n]) for n in order), to_string=True)
        # writing pc makes gdb re-find the previously selected frame by its id,
        # which can match an outer frame of the new stack (copycopy: the caller's
        # registers were saved and restored, skipping the rest of the function)
        gdb.newest_frame().select()

    def inject_mprotect(self, addr, size, prot):
        """Run mprotect(addr, size, prot) inside the target, leaving every register
        as it was. Works at any stop (also a syscall-exit stop)."""
        g = self.find_gadget()
        if g is None:
            raise RuntimeError("no syscall instruction found in the libraries")
        if self.is64:
            names = ("rax", "rdi", "rsi", "rdx", "rcx", "r11", "rsp", "rip", "eflags")
            setv = {"rax": 10, "rdi": addr, "rsi": size, "rdx": prot, "rip": g}
        else:
            names = ("eax", "ebx", "ecx", "edx", "esp", "eip", "eflags")
            setv = {"eax": 125, "ebx": addr, "ecx": size, "edx": prot, "eip": g}
        saved = self.reg_get(names)
        keep_stop = self.stop
        catch_was = self.catch_enabled
        self.set_catch(False)
        held = []
        want = setv[names[0]]
        try:
            for attempt in range(3):
                self.set_regs(setv)
                for _ in range(8):
                    self.resume("stepi")
                    if not self.alive():
                        raise RuntimeError("target died during guard injection")
                    pc = self.reg_get([self.pcn])[self.pcn]
                    if pc == g + 2:
                        break
                    if pc != g:
                        raise RuntimeError("guard injection stepped to %#x instead of %#x (%s)"
                                           % (pc, g + 2, self.stop))
                    sig = self.stop.get("sig")
                    if sig:
                        # a signal arrived before the syscall ran: hold it, retry
                        gdb.execute("handle %s nopass" % sig, to_string=True)
                        held.append(sig)
                    else:
                        # at an exec stop the first resume only completes execve
                        # (which also clobbers our registers): set them again
                        break
                else:
                    raise RuntimeError("guard injection did not complete")
                if pc != g + 2:
                    continue
                # right after an exec stop the kernel finishes execve on resume and
                # overwrites the syscall number register with its return value (0):
                # check which syscall actually ran, and run ours again if needed
                ran = self.reg_get(["orig_" + names[0]])["orig_" + names[0]]
                if ran == want:
                    break
            else:
                raise RuntimeError("guard injection ran syscall %d instead of %d" % (ran, want))
            ret = self.signed(self.reg_get([names[0]])[names[0]])
            if os.environ.get("PWNREC_DEBUG"):
                os.write(2, b"[inject] mprotect(%#x,%#x,%d) via %#x -> %d (attempt %d)\n" % (
                    addr, size, prot, g, ret, attempt))
        finally:
            # registers only in the innermost frame; pc last (setting it reselects frames)
            self.set_regs(saved)
            for sig in held:
                gdb.execute("handle %s pass" % sig, to_string=True)
                if sig != "SIGALRM" or self.spec.get("alarm") == "pass":
                    gdb.execute("queue-signal %s" % sig, to_string=True)
            self.set_catch(catch_was)
            self.stop = keep_stop
        return ret

    def set_catch(self, on):
        if on != self.catch_enabled and self.alive():
            gdb.execute("%s %d" % ("enable" if on else "disable", self.catch_sys), to_string=True)
            self.catch_enabled = on

    def guard_on(self):
        if self.guard_mode != "perm":
            return
        if self.find_gadget() is None:
            # statically linked: the only library is the vdso, whose int 0x80
            # cannot be used (see find_gadget) -- step it instead (a few insns)
            self.fallback("no syscall instruction in the libraries")
            return
        for lo, hi, prot in self.guard_targets():
            r = self.inject_mprotect(lo, hi - lo, prot & ~PROT_X)
            if r != 0:
                self.guard_off()
                self.fallback("mprotect refused (%d)" % r)
                return
            self.guards.append([lo, hi, prot])

    def guard_off(self):
        while self.guards:
            lo, hi, prot = self.guards.pop()
            if self.alive():
                self.inject_mprotect(lo, hi - lo, prot)

    def guarded_x(self, pc):
        """Original execute permission of a guarded page, None if not guarded."""
        for lo, hi, prot in self.guards:
            if lo <= pc < hi:
                return bool(prot & PROT_X)
        return None

    def target_changed_maps(self, name, args, ret):
        """The program itself mprotect/mmap/munmap/mremap'ed while guarded:
        keep the permissions it asked for as the originals, re-guard new code.
        Called only for calls that succeeded."""
        page = 4096
        if name in ("mprotect", "pkey_mprotect"):
            lo, hi, prot = args[0], args[0] + ((args[1] + page - 1) & ~(page - 1)), args[2]
            self._reset_range(lo, hi, prot)
        elif name in ("mmap", "mmap2"):
            lo = ret & self.mask
            hi = lo + ((args[1] + page - 1) & ~(page - 1))
            self._reset_range(lo, hi, None)
        elif name == "munmap":
            lo, hi = args[0], args[0] + ((args[1] + page - 1) & ~(page - 1))
            self._reset_range(lo, hi, None)
        elif name == "mremap":
            lo, hi = args[0], args[0] + ((args[1] + page - 1) & ~(page - 1))
            for g in self.guards:
                if g[0] < hi and lo < g[1]:
                    self.emit(t="warn", i=self.tick, what="mremap of guarded code; "
                              "original permissions of the moved range assumed r-x")
            self._reset_range(lo, hi, None)
        self.maps = self.read_maps()
        self.layout()
        # anything executable outside the libraries now must be guarded too
        for lo, hi, prot in self.guard_targets():
            r = self.inject_mprotect(lo, hi - lo, prot & ~PROT_X)
            if r == 0:
                self.guards.append([lo, hi, prot])

    def _reset_range(self, lo, hi, prot):
        """Cut [lo, hi) out of the guard records; if prot is given and has X, the
        range becomes a guard record with that original prot (re-guarded by the
        caller through guard_targets, since it is now executable)."""
        out = []
        for g in self.guards:
            glo, ghi, gp = g
            if ghi <= lo or hi <= glo:
                out.append(g)
                continue
            if glo < lo:
                out.append([glo, lo, gp])
            if hi < ghi:
                out.append([hi, ghi, gp])
        self.guards = out

    # --------------------------------------------------- disassembly ----
    def next_branch(self, pc):
        """(address, kind, length) of the first branch instruction at or after pc,
        following the straight-line code."""
        r = self.branch_cache.get(pc)
        if r is not None:
            return r
        addr, n = pc, 0
        while n < 4096:
            ins = self.arch.disassemble(addr, count=16)
            for d in ins:
                k = branch_kind(d["asm"])
                if k or d["length"] == 0:
                    r = (d["addr"], k or "jmp", d["length"], d["asm"])
                    break
                n += 1
            if r:
                break
            addr = ins[-1]["addr"] + ins[-1]["length"]
        self.branch_cache[pc] = r
        return r

    def walk_exits(self, pc):
        """Every place control can leave the straight-line/jump graph that starts
        at pc: calls, returns, indirect jumps (and xbegin, whose abort path is a
        jump). Direct jumps and conditional branches are followed statically, so
        loops inside a library function run without stopping. None when the
        graph leaves pc's mapping, is too big, or has too many exits."""
        if pc in self.exits_cache:
            return self.exits_cache[pc]
        r = self._walk_exits(pc)
        self.exits_cache[pc] = r
        return r

    def _walk_exits(self, pc):
        m = self.map_at(pc)
        if m is None:
            return None
        lo, hi = m["lo"], m["hi"]
        seen, exits, todo, n = set(), set(), [pc], 0
        while todo:
            a = todo.pop()
            ins = []
            while True:
                if a in seen:
                    break
                if not lo <= a < hi:
                    return None
                if not ins:
                    try:
                        ins = list(reversed(self.arch.disassemble(a, count=16)))
                    except gdb.MemoryError:
                        return None
                d = ins.pop()
                if d["addr"] != a or d["length"] == 0:
                    return None
                seen.add(a)
                n += 1
                if n > WALK_MAX_INSNS:
                    return None
                nxt = a + d["length"]
                k = branch_kind(d["asm"])
                if k is None:
                    if d["asm"].split()[:1] == ["xbegin"]:
                        exits.add(a)
                        break
                    a = nxt
                    continue
                if k != "jmp":
                    exits.add(a)
                    break
                mn, t = jump_target(d["asm"])
                if t is None:
                    exits.add(a)                       # indirect jump
                    break
                if mn == "jmp":
                    todo.append(t)
                    break
                todo.append(t)                         # conditional: both ways
                a = nxt
        if len(exits) > WALK_MAX_BPS:
            return None
        return sorted(exits)

    # ------------------------------------------------------ skip bps ----
    def skip_push(self, skip, ret, sp):
        skip.append((ret, sp))
        e = self.skip_bps.get(ret)
        if e is None:
            try:
                self.skip_bps[ret] = [gdb.Breakpoint("*0x%x" % ret, internal=True), 1]
            except gdb.error:
                skip.pop()
                return False
        else:
            e[1] += 1
        return True

    def skip_release(self, ret):
        e = self.skip_bps.get(ret)
        if e is None:
            return
        e[1] -= 1
        if e[1] <= 0:
            try:
                e[0].delete()
            except Exception:
                pass
            del self.skip_bps[ret]

    def skip_drop(self, skip):
        while skip:
            self.skip_release(skip.pop()[0])

    # ------------------------------------------------------ segments ----
    def seg_begin(self, regs, entry, mode, name=None, frame=None):
        """frame = (return address, sp at entry) of the call that started this
        stretch when it went through a PLT stub (which pushes more)."""
        s = Segment()
        s.bench = None
        s.pc = regs[self.pcn]
        if frame is not None:
            s.ret, s.sp = frame
        else:
            s.sp = regs[self.spn]
            try:
                s.ret = self.word(s.sp)
            except gdb.MemoryError:
                s.ret = None
        s.name = name or self.symbol(s.pc)
        if self.is64:
            s.args = [regs[r] for r in ("rdi", "rsi", "rdx", "rcx", "r8", "r9")]
        else:
            s.args = []
            for k in range(6):
                try:
                    s.args.append(self.word(s.sp + self.w * (k + 1)))
                except gdb.MemoryError:
                    break
        s.entry, s.mode, s.regs0 = entry, mode, regs
        s.before, s.pre = self.checkpoint()
        s.sys, s.cur = [], None
        return s

    def seg_end(self, s, kind, regs=None, after=None):
        if regs is None:
            regs = self.regs()
        if after is None:
            after = self.snapshot()
        m, add, rm = self.snap_diff(s.before, after)
        self.set_shadow(after)
        ev = dict(t="call", i=self.tick, pc=s.pc, name=s.name, args=s.args, entry=s.entry,
                  kind=kind, at=regs[self.pcn], ret_to=s.ret,
                  retval=regs["rax" if self.is64 else "eax"],
                  r={k: v for k, v in regs.items() if s.regs0.get(k) != v})
        for k, v in (("m", m), ("pre", s.pre), ("add", add), ("del", rm), ("sys", s.sys)):
            if v:
                ev[k] = v
        if s.mode:
            ev["mode"] = s.mode
        st = self.stdin_pending()
        if st is not None:
            ev["stdin"] = st
        self.emit(**ev)
        self.tick += 1
        self.calls += 1
        if self.alive() and not self.stop.get("exec"):
            self.maps_changed()

    def seg_noreturn(self, s):
        """The process exec'd / exited / died inside a library stretch."""
        regs, after = None, None
        if self.alive() and not self.stop.get("exec"):
            regs, after = self.regs(), self.snapshot()
        elif self.exit_snap is not None:
            regs, after = self.exit_regs, self.exit_snap
        if after is not None:
            self.seg_end(s, "noreturn", regs, after)
        else:
            ev = dict(t="call", i=self.tick, pc=s.pc, name=s.name, args=s.args,
                      entry=s.entry, kind="noreturn")
            if s.sys:
                ev["sys"] = s.sys
            if s.mode:
                ev["mode"] = s.mode
            self.emit(**ev)
            self.tick += 1
            self.calls += 1
        self.guards = []          # the old image is gone or dying
        self.finish_stopped()

    def exit_kind(self, s, regs):
        pc, sp = regs[self.pcn], regs[self.spn]
        if s.ret is not None and pc == s.ret and sp == s.sp + self.w:
            return "return"
        try:
            back = self.word(sp)
        except gdb.MemoryError:
            back = None
        if back is not None and self.classify(back) == "lib" and self.called_from(back):
            return "callback"
        return "jump"

    def called_from(self, ret):
        """Is there a call instruction ending right before `ret`?"""
        for n in (5, 2, 3, 6, 7):
            try:
                d = self.arch.disassemble(ret - n, count=1)[0]
            except (gdb.MemoryError, gdb.error, IndexError):
                continue
            if d["addr"] + d["length"] == ret and branch_kind(d["asm"]) == "call":
                return True
        return False

    # --------------------------------------------------------- entry ----
    def lib_entry(self, regs, hint=None):
        pc, sp = regs[self.pcn], regs[self.spn]
        name = None
        try:
            top = self.word(sp)
        except gdb.MemoryError:
            top = None
        frames = []
        # stack unwound past remembered callback frames: they are dead
        self.cb_frames = [f for f in self.cb_frames if f["sp"] >= sp]
        frame = None
        lc = self.last_call
        via_plt = self.last_pc is not None and any(lo <= self.last_pc < hi for lo, hi in self.plt_ranges)
        if hint:
            entry, mode = hint, None
        elif self.cb_frames and self.cb_frames[-1]["ret"] == pc and self.cb_frames[-1]["sp"] == sp:
            # back from a callback: the stretch it left goes on as the same call
            entry, mode = "callback_return", None
            f = self.cb_frames.pop()
            frames = f["frames"]
            frame, name = f["seg"][:2], f["seg"][2]
        elif lc and ((top, sp) == lc[:2] or (via_plt and sp <= lc[1])):
            # a call from the program, directly or through its PLT stub (the lazy
            # binding path pushes two more words before jumping into ld.so)
            entry, mode = "call", None
            frame = lc[:2]
            if via_plt or self.classify(lc[2]) != "lib":
                name = self.symbol(self.plt_entry if via_plt and self.plt_entry else lc[2]).split(" + ")[0]
        elif self.is_sigreturn(pc):
            entry, mode = "sigreturn", None
        else:
            entry, mode = (self.prev_mn or "jump"), "rop"
            if via_plt:                        # jumped (not called) through a PLT stub
                name = self.symbol(self.plt_entry or self.last_pc).split(" + ")[0]
        self.last_call = None
        return entry, mode, name, frames, frame

    # ----------------------------------------------------------- run ----
    def lib_run(self, regs, hint=None, name=None):
        entry, mode, nm, frames, frame = self.lib_entry(regs, hint)
        s = self.seg_begin(regs, entry, mode, name or nm, frame)
        if self.guard_mode == "perm":
            self.guard_on()
        if self.guard_mode != "perm":
            return self.lib_step_run(s, regs, frames)
        skip = []
        for r, sp in frames:
            self.skip_push(skip, r, sp)
        walk_bps = []
        self.set_catch(True)
        try:
            while True:
                pc = regs[self.pcn]
                for bp in walk_bps:
                    self.delete_bp(bp)
                walk_bps = []
                if skip:
                    self.resume("continue")
                else:
                    b = self.next_branch(pc)
                    if b is None:
                        raise RuntimeError("cannot disassemble at 0x%x" % pc)
                    baddr, kind, blen, basm = b
                    exits = self.walk_exits(pc) if baddr != pc or kind == "jmp" else None
                    if exits is not None and pc in exits:
                        exits = None
                    if exits is None and baddr == pc:
                        regs, s, done = self.take_branch(s, regs, kind, blen, skip)
                        if done:
                            return regs
                        continue
                    for a in (exits if exits is not None else [baddr]):
                        if a not in self.skip_bps:
                            walk_bps.append(gdb.Breakpoint("*0x%x" % a, internal=True, temporary=True))
                    self.resume("continue")
                out = self.after_stop(s, skip)
                if out == "noreturn":
                    self.seg_noreturn(s)
                if out == "exit":
                    return self.lib_exit(s, skip)
                if out == "step":
                    self.guard_off()
                    self.set_catch(False)
                    frames = list(skip)
                    self.skip_drop(skip)
                    return self.lib_step_run(s, self.regs(), frames)
                regs = self.regs()
        finally:
            for bp in walk_bps:
                self.delete_bp(bp)

    def delete_bp(self, bp):
        try:
            if bp.is_valid():
                bp.delete()
        except Exception:
            pass

    def take_branch(self, s, regs, kind, blen, skip):
        """Step the branch at pc. Returns (regs, segment, finished)."""
        pc, sp = regs[self.pcn], regs[self.spn]
        self.resume("stepi")
        out = self.after_stop(s, skip, stepping=True)
        if out == "noreturn":
            self.seg_noreturn(s)
        if out == "exit":
            return self.lib_exit(s, skip), s, True
        if out == "step":
            self.guard_off()
            self.set_catch(False)
            self.skip_drop(skip)
            return self.lib_step_run(s, self.regs()), s, True
        new = self.regs()
        npc = new[self.pcn]
        if npc == pc:                 # a signal was handled before the branch ran
            return new, s, False
        if self.classify(npc) != "lib":
            # left without a fault (guard off for this range / not executable)
            return self.lib_exit(s, skip, new), s, True
        if kind == "call" and npc != pc + blen:
            if not self.skip_push(skip, pc + blen, sp):
                pass                  # cannot break there: walk into the callee
        elif kind == "ret" and not skip and not self.ret_as_jump(pc) \
                and not self.back_at_entry_frame(s, new):
            # a return that lands in library code but not in a frame we skipped:
            # this is where return units are cut (ROP gadgets, ret2libc)
            self.seg_end(s, "ret", new)
            s = self.seg_begin(new, "ret", "rop")
        return new, s, False

    def back_at_entry_frame(self, s, regs):
        """After a `ret`, is the stack exactly as when this tick was entered (same
        sp, same return address on top)? Then that `ret` was a tail-jump into
        another function on behalf of the same caller (i386 lazy binding:
        `ret $0xc` into the resolved function), not a return."""
        if s.ret is None or regs[self.spn] != s.sp:
            return False
        try:
            return self.word(s.sp) == s.ret
        except gdb.MemoryError:
            return False

    def ret_as_jump(self, pc):
        """Library code that enters a function with `ret` by design: ld.so's lazy
        binding resolver on i386 ends with `ret $0xc` into the resolved function."""
        r = self.retjump_cache.get(pc)
        if r is None:
            r = self.symbol(pc).startswith(("_dl_runtime_resolve", "_dl_runtime_profile"))
            if not r and not self.is64:
                # stripped i386 ld.so: the resolver's `ret 0xc` (ld.so has no other `ret N`
                # that ends up in another function)
                try:
                    asm = self.arch.disassemble(pc)[0]["asm"].split()
                    m = self.map_at(pc)
                    r = asm[:1] == ["ret"] and len(asm) > 1 and m is not None \
                        and os.path.basename(m["path"]).startswith("ld-")
                except gdb.MemoryError:
                    r = False
            self.retjump_cache[pc] = r
        return r

    def map_at(self, addr):
        for m in self.maps:
            if m["lo"] <= addr < m["hi"]:
                return m
        return None

    def is_sigreturn(self, pc):
        """The signal trampoline (glibc __restore_rt, or the i386 vdso's
        __kernel_rt_sigreturn / __kernel_sigreturn): code that calls (rt_)sigreturn."""
        if self.symbol(pc).startswith(("__restore_rt", "__kernel_rt_sigreturn", "__kernel_sigreturn")):
            return True
        try:
            code = self.read(pc, 9)
        except gdb.MemoryError:
            return False
        if self.is64:
            return code == bytes.fromhex("48c7c00f0000000f05")
        return code[:7] == bytes.fromhex("b8ad000000cd80") or code[:8] == bytes.fromhex("58b877000000cd80")

    def after_stop(self, s, skip, stepping=False):
        """Interpret the last stop inside a library stretch.
        -> None (keep going) | 'exit' (now outside) | 'noreturn' | 'step'."""
        st = self.stop
        if st.get("exec") or not self.alive():
            return "noreturn"
        sig = st.get("sig")
        if sig == "SIGSEGV":
            pc = self.regs()[self.pcn]
            if self.guarded_x(pc):
                return "exit"
            return "noreturn"            # a real crash inside the library
        if sig:
            if not self.handle_signal(sig):
                return "noreturn"
            return None
        bps = st.get("bps", [])
        if self.catch_sys in bps:
            return self.on_syscall(s)
        for n in bps:
            what = self.special_bps.get(n, (None,))[0]
            if what == "fork":
                return "step"
            if what == "thread":
                self.fallback("the program creates threads")
                # only the thread being stepped is recorded: say from when (the analyzer warns)
                self.summary.setdefault("threads_at", self.tick)
                return "step"
        if skip:
            regs = self.regs()
            pc, sp = regs[self.pcn], regs[self.spn]
            for k in range(len(skip) - 1, -1, -1):
                if skip[k] == (pc, sp):
                    while len(skip) > k:
                        self.skip_release(skip.pop()[0])
                    break
        return None

    def on_syscall(self, s):
        regs = self.regs()
        ax = self.signed(regs["rax" if self.is64 else "eax"])
        nr = self.sys_nr()
        name = self.sys_name(nr)
        if ax == -38 and s.cur is None:                     # entry
            s.cur = {"nr": nr, "name": name, "args": self.sys_args(regs)}
            if nr in self.exit_nrs:
                self.exit_snap, self.exit_regs = self.snapshot(), regs
                s.sys.append(s.cur)
                s.cur = None
            elif self.watch_nr.get(nr) in ("execve", "execveat"):
                self.exec_saved = self.drop_breakpoints(everything=False)
            elif self.watch_nr.get(nr) in FORKERS and self.guards:
                # the new process / thread would start with the program's code
                # not executable: undo the syscall (as the kernel does to restart
                # one), take the guard off and step this stretch from here
                s.cur = None
                self.cancel_syscall(nr, regs)
                return "step"
            return None
        cur = s.cur or {"nr": nr, "name": name, "args": self.sys_args(regs)}
        s.cur = None
        cur["ret"] = ax
        d = self.io_data(cur["name"], cur["args"], ax)
        if d is not None:
            cur["data"] = d
        s.sys.append(cur)
        w = self.watch_nr.get(nr)
        if w in ("execve", "execveat") and getattr(self, "exec_saved", None) is not None:
            self.restore_breakpoints(self.exec_saved)
            self.exec_saved = None
        self.note_rseq(cur)
        if w in MAP_CHANGERS and not -4096 < ax < 0:
            self.target_changed_maps(w, cur["args"], ax)
        elif w in ("open", "openat") and ax >= 0:
            try:
                path = os.readlink("/proc/%d/fd/%d" % (self.pid, ax))
            except OSError:
                path = ""
            if MAPS_FILE.match(path):
                self.fallback("the program opened %s" % path)
                return "step"
        elif w in ("prctl", "seccomp"):
            if self.seccomp_on():
                self.fallback("seccomp filter installed")
                return "step"
        elif w in ("rt_sigreturn", "sigreturn"):
            if self.classify(self.regs()[self.pcn]) != "lib":
                return "exit"
        return None

    def cancel_syscall(self, nr, regs):
        """At a syscall-entry stop: skip the syscall and put pc back on the
        syscall instruction with its number, so that it runs again later."""
        ax = "rax" if self.is64 else "eax"
        pc = regs[self.pcn]
        self.set_regs({"orig_" + ax: self.mask})
        self.resume("stepi")                        # -> the syscall-exit stop
        now = self.regs()
        if now[self.pcn] != pc or self.signed(now[ax]) != -38:     # -ENOSYS: skipped
            raise RuntimeError("cancelling syscall %d at %#x: stopped at %#x (%s) ax=%d %s" % (nr, pc, now[self.pcn], self.stop, self.signed(now["rax" if self.is64 else "eax"]), gdb.execute("x/2i %d" % (pc - 2), to_string=True)))
        gdb.execute("set $%s = %d" % (ax, nr), to_string=True)
        gdb.execute("set $%s = %d" % (self.pcn, pc - 2), to_string=True)

    def note_rseq(self, cur):
        """rseq(area, len, 0, sig) registered an area the kernel itself writes
        (the current CPU number, on every migration): not the program's doing."""
        if cur.get("name") == "rseq" and cur.get("ret") == 0 and not cur["args"][2] & 1:
            self.kernel_areas.append((cur["args"][0], cur["args"][0] + cur["args"][1]))

    def seccomp_on(self):
        try:
            for line in open("/proc/%d/status" % self.pid):
                if line.startswith("Seccomp:"):
                    return line.split()[1] != "0"
        except OSError:
            pass
        return False

    def lib_exit(self, s, skip, regs=None):
        """Execution reached code outside the libraries: close the tick."""
        self.guard_off()
        self.set_catch(False)
        if regs is None:
            regs = self.regs()
        kind = self.exit_kind(s, regs)
        if kind == "callback":
            self.push_cb_frame(s, regs, list(skip))
        self.skip_drop(skip)
        self.seg_end(s, kind, regs)
        self.prev_mn = "ret" if kind == "return" else ""
        return regs

    # ------------------------------------------------------ fallback ----
    def push_cb_frame(self, s, regs, frames):
        """The stretch left through a call into program code: remember where
        that call returns, to resume the same tick there."""
        self.cb_frames.append(dict(ret=self.word(regs[self.spn]), sp=regs[self.spn] + self.w,
                                   frames=frames, seg=(s.ret, s.sp, s.name)))

    def lib_step_run(self, s, regs, frames=()):
        """Single-step the library (no guard), folding instructions into ticks
        with the same cut rule (a return not matching a call seen here)."""
        shadow = list(frames)
        while True:
            pc, sp = regs[self.pcn], regs[self.spn]
            if self.classify(pc) != "lib":
                kind = self.exit_kind(s, regs)
                if kind == "callback":
                    self.push_cb_frame(s, regs, shadow)
                self.seg_end(s, kind, regs)
                self.prev_mn = "ret" if kind == "return" else ""
                return regs
            try:
                d = self.arch.disassemble(pc)[0]
                asm, ln = d["asm"], d["length"]
            except gdb.MemoryError:
                asm, ln = "", 0
            kind = branch_kind(asm)
            sysc = asm.split()[0:1] in (["syscall"], ["sysenter"]) or asm.startswith("int    0x80")
            if sysc:
                cur = {"nr": regs["rax" if self.is64 else "eax"],
                       "args": self.sys_args(regs)}
                cur["name"] = self.sys_name(cur["nr"])
                if cur["nr"] in self.exit_nrs:
                    self.exit_snap, self.exit_regs = self.snapshot(), regs
                    s.sys.append(cur)
            while True:
                self.resume("stepi")
                if self.stop.get("exec") or not self.alive():
                    self.seg_noreturn(s)
                sig = self.stop.get("sig")
                if sig and sig in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGTRAP", "SIGSYS"):
                    self.seg_noreturn(s)
                new = self.regs()
                if sig and new[self.pcn] == pc:
                    if self.handle_signal(sig):
                        continue
                elif sig:
                    self.handle_signal(sig)             # arrived after the instruction: logged too
                break
            if sysc and cur["nr"] not in self.exit_nrs:
                cur["ret"] = self.signed(new["rax" if self.is64 else "eax"])
                self.note_rseq(cur)
                dd = self.io_data(cur["name"], cur["args"], cur["ret"])
                if dd is not None:
                    cur["data"] = dd
                s.sys.append(cur)
            npc = new[self.pcn]
            if kind == "call" and npc != pc + ln:
                shadow.append((pc + ln, sp))
            elif kind == "ret":
                if shadow and shadow[-1] == (npc, new[self.spn]):
                    shadow.pop()
                elif self.classify(npc) == "lib" and not self.ret_as_jump(pc) \
                        and not self.back_at_entry_frame(s, new):
                    shadow = [f for f in shadow if f[1] > new[self.spn]]
                    if not shadow:
                        self.seg_end(s, "ret", new)
                        s = self.seg_begin(new, "ret", "rop")
            regs = new
