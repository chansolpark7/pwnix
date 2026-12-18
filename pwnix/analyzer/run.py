"""Run and State: the Timeline (spec 1.1) and last writer (spec 1.2)."""

from __future__ import annotations

import bisect
import json
import os
import re
import struct
import threading
from functools import cached_property

from . import ingest as _ingest
from .files import FileSet
from .flow import semantics as S
from .ingest import PAGE, PAGE_SHIFT, SRC_NAMES
from .store import Store
from .symbols import Symbols, region_kind
from .types import Bytes, Map, Missing, Tick, Writer

KIND_NAMES = {0: "step", 1: "call", 2: "syscall"}
MODE_NAMES = {0: "user", 1: "lib", 2: "rop", 3: "shellcode"}


def open_run(path, progress=None, rebuild=False):
    """Open a run directory, building analysis.db first if needed."""
    if rebuild or _ingest.needs_ingest(path):
        _ingest.ingest(path, progress=progress)
    return Run(path)


class Run:
    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.id = os.path.basename(self.path.rstrip("/\\"))
        self.store = Store(_ingest.db_path(self.path))
        self.n = self.store.n
        self.meta = _load(os.path.join(self.path, "meta.json"))
        self.summary = _load(os.path.join(self.path, "summary.json"))
        self.arch = self.store.info.get("arch", "amd64")
        self.is64 = self.arch != "i386"
        self.w = 8 if self.is64 else 4
        self.sp = "rsp" if self.is64 else "esp"
        self.ip = "rip" if self.is64 else "eip"
        self.bp = "rbp" if self.is64 else "ebp"
        self.end = self.store.info.get("end")
        self.launch = self.store.info.get("launch")
        self.main_path = self.meta.get("path_real")
        fm = {int(a): n for a, n in (self.meta.get("funcs") or {}).items()}
        for a, n in self._plt_names().items():
            fm.setdefault(a, n)
        funcs = sorted(fm.items())
        self.meta_funcs = ([a for a, _ in funcs], [n for _, n in funcs]) if funcs else None
        self.meta_funcs_by_name = {n: a for a, n in funcs}
        self.files = FileSet(self)
        self.symbols = Symbols(self)
        self._state_cache = {}
        self._maps_cache = {}
        self._analyses = {}
        self._frames = {}             # t -> frames: Stack, Locals and names in expressions ask at once
        self._frames_lock = threading.Lock()

    def plt_end(self, a):
        """End of the PLT section holding a (None: a is not in a PLT). A stub name must not
        cover the code after the PLT in a stripped binary."""
        for lo, hi in (tuple(x) for x in (self.meta.get("plt") or [])):
            if lo <= a < hi:
                return hi
        return None

    def _plt_names(self):
        """PLT stub address -> 'name@plt', learned from the recording itself (for when the
        program file is not available): a library call entered through a stub names it; its first instruction is the first PLT pc before the call
        tick, or else the direct target of the call/jmp right before it."""
        plt = [tuple(x) for x in (self.meta.get("plt") or [])]
        if not plt:
            return {}

        def in_plt(a):
            return any(lo <= a < hi for lo, hi in plt)
        plt0 = min(lo for lo, _hi in plt)                 # .plt starts with PLT0
        out = {}
        st = self.store
        seen = set()
        tries = {}           # a call that never goes through a stub (callback, -fno-plt) is tried a few times only
        for i, name in st.q("SELECT i, name FROM ticks WHERE kind = 1 AND name IS NOT NULL"):
            name = name if name.endswith("@plt") else name + "@plt"
            if name in seen or tries.get(name, 0) >= 4:
                continue
            tries[name] = tries.get(name, 0) + 1
            chain = []                                     # PLT steps right before the call
            k = i - 1
            while k >= 0 and i - k <= 12:
                row = st.q1("SELECT kind, pc FROM ticks WHERE i = ?", (k,))
                if row is None or row[0] != 0 or not in_plt(row[1]):
                    break
                chain.append((k, row[1]))
                k -= 1
            chain.reverse()
            stubs = []
            if chain:
                # a new stub starts at the first PLT step and after each jmp inside the PLT
                stubs.append(chain[0][1])
                for (k, pc), (_k2, nxt) in zip(chain, chain[1:]):
                    d = self.insn(k)
                    if d is not None and d.is_jump and d.cond is None:
                        stubs.append(nxt)
            elif k >= 0:
                d = self.insn(k)
                if d is not None and (d.is_call or d.is_jump) and d.operands and \
                        d.operands[0].get("kind") == "imm" and in_plt(d.operands[0]["imm"]):
                    stubs.append(d.operands[0]["imm"])
            if not stubs or stubs[0] in out:
                continue
            out[stubs[0]] = name
            seen.add(name)
            # lazy binding: .plt.sec stub -> its .plt slot -> PLT0 (the resolver trampoline)
            for a in stubs[1:]:
                out.setdefault(a, "PLT0" if a == plt0 else name.replace("@plt", "@plt.lazy"))
        return out

    def __repr__(self):
        return "Run(%s, %d ticks, %s)" % (self.id, self.n, self.arch)

    # ------------------------------------------------------------- ticks --
    def tick(self, i):
        rows = self.store.tick_rows(i, i + 1)
        if not rows:
            return None
        return self._tick(rows[0], full=True)

    def ticks(self, t0, t1, full=False):
        t0 = max(0, t0)
        t1 = min(self.n, t1)
        return [self._tick(r, full=full) for r in self.store.tick_rows(t0, t1)]

    def _tick(self, row, full=False):
        i, kind, pc, mode, name, r, ev = row
        e = json.loads(ev)
        k = KIND_NAMES[kind]
        regs = e.get("r") or {}
        if k == "step":
            text = e.get("asm", "").strip()
        elif k == "call":
            args = e.get("args") or []
            na = _nargs(e.get("name", ""))
            text = "%s(%s) = %s" % (e.get("name", "?"), ", ".join(_h(a) for a in args[:na]),
                                    _h(e.get("retval")))
        else:
            text = "syscall %s(%s) = %s" % (e.get("name", "?"), ", ".join(_h(a) for a in (e.get("args") or [])[:4]),
                                            _sret(e.get("ret")))
        tk = Tick(i=i, kind=k, pc=pc, mode=MODE_NAMES.get(mode, "user"), text=text, name=e.get("name"),
                  args=e.get("args"), ret=e.get("retval", e.get("ret")), regs=regs,
                  bytes=e.get("bytes"))
        if full:
            tk.writes = (e.get("pre") or []) + (e.get("m") or [])
            tk.sys = e.get("sys")
            for key in ("kind", "entry", "ret_to", "add", "del", "data", "at"):
                if key in e:
                    tk.extra[key] = e[key]
        tk.sym = self.symbols.lookup(pc, i) if full else None
        return tk

    def insn(self, i):
        """Decoded instruction of a step tick (semantics.Insn) or None."""
        e = self.store.event(i)
        if e is None or e.get("t") != "step":
            return None
        return S.decode(bytes.fromhex(e["bytes"]), e["pc"], self.is64)

    # ------------------------------------------------------------- state --
    def at(self, t):
        t = max(0, min(int(t), self.n))
        st = self._state_cache.get(t)
        if st is None:
            if len(self._state_cache) > 64:
                self._state_cache.clear()
            st = self._state_cache[t] = State(self, t)
        return st

    def regs(self, t):
        return self.store.regs_at(max(0, min(t, self.n)))

    def maps(self, t):
        raw = self.store.maps_raw(t)           # one parsed list per maps change, kept by the store
        hit = self._maps_cache.get(id(raw))
        if hit is None or hit[0] is not raw:
            main = self.main_path
            hit = self._maps_cache[id(raw)] = (raw, [
                Map(lo=m["lo"], hi=m["hi"], perm=m["perm"], offset=m.get("offset", 0),
                    path=m.get("path") or "", kind=region_kind(m.get("path") or "", main))
                for m in raw])
        return list(hit[1])

    def map_of(self, addr, t):
        for m in self.maps(t):
            if m.lo <= addr < m.hi:
                return m
        return None

    # --------------------------------------------------------- navigation --
    def next(self, t, kind=None, name=None):
        return self._nav(t, kind, name, forward=True)

    def prev(self, t, kind=None, name=None):
        return self._nav(t, kind, name, forward=False)

    def _nav(self, t, kind, name, forward):
        conds, args = [], []
        if kind in ("step", "call", "syscall"):
            conds.append("kind = ?")
            args.append({"step": 0, "call": 1, "syscall": 2}[kind])
        elif kind == "user":
            conds.append("kind = 0 AND mode = 0")
        elif kind == "signal":
            q = "SELECT i FROM signals WHERE i %s ? ORDER BY i %s LIMIT 1" % (
                (">", "ASC") if forward else ("<", "DESC"))
            row = self.store.q1(q, (t,))
            return row[0] if row else None
        if name:
            conds.append("name = ?")
            args.append(name.split("@")[0])
        conds.append("i > ?" if forward else "i < ?")
        args.append(t)
        q = "SELECT i FROM ticks WHERE %s ORDER BY i %s LIMIT 1" % (" AND ".join(conds),
                                                                    "ASC" if forward else "DESC")
        row = self.store.q1(q, args)
        return row[0] if row else None

    # ------------------------------------------------------- last writer --
    def last_writer(self, addr, t):
        """Who made the value of byte `addr` at time t (spec 1.2)."""
        t = max(0, min(t, self.n))
        hit = self.store.last_write(addr, t)
        if hit is not None:
            i, seq, src, old, new = hit
            ev = self.store.q1("SELECT name FROM ticks WHERE i = ?", (i,))
            return Writer(addr=addr, tick=i, source=SRC_NAMES.get(src, "?"),
                          old=None if old is None else "%02x" % old, new="%02x" % new,
                          name=ev[0] if ev else None)
        pg = addr >> PAGE_SHIFT
        first = self.store.first_page_time(pg)
        if first is not None and first <= t:
            return Writer(addr=addr, tick=None, source="initial")
        m = self.map_of(addr, t)
        if m is not None and m.path.startswith("/"):
            return Writer(addr=addr, tick=None, source="file", name=m.path)
        return Writer(addr=addr, tick=None, source="unknown")

    def writers(self, lo, hi, t0=0, t1=None):
        t1 = self.n if t1 is None else t1
        out = []
        names = {}
        for i, seq, a, old, new, src in self.store.writes_in(lo, hi, t0, t1):
            if i not in names:
                row = self.store.q1("SELECT name FROM ticks WHERE i = ?", (i,))
                names[i] = row[0] if row else None
            out.append(Writer(addr=a, tick=i, source=SRC_NAMES.get(src, "?"),
                              old=None if old is None else bytes(old).hex(), new=bytes(new).hex(),
                              name=names[i]))
        return out

    # -------------------------------------------------- lazy analyses --
    def analysis(self, key, factory):
        a = self._analyses.get(key)
        if a is None:
            a = self._analyses[key] = factory()
        return a

    def forget_files(self):
        """A file of the run became available (or changed): drop what was worked out without it
        (symbols, debug info, line tables, struct types, ...). Project data is kept."""
        self.files._refs = None
        self.symbols._elfs.clear()
        keep = {k: v for k, v in self._analyses.items() if k == "project_data"}
        self._analyses.clear()
        self._analyses.update(keep)
        self.forget_frames()

    def forget_frames(self):
        with self._frames_lock:
            self._frames.clear()

    def sym(self, addr, t=None):
        r = self.symbols.lookup(addr, t)
        return r if r is not None else Missing("unavailable", "no symbol for %#x" % addr)

    def addr(self, name, t=None):
        """Address of a name at time t: a local variable of a running call ('buf', 'main::buf',
        innermost call first, as gdb does), else a symbol ('main', 'libc:system', '0x401000').
        '*name' is the pointer stored there ('*buf': where buf points)."""
        t = self.n if t is None else t
        s = name.strip()
        if s.startswith("*"):
            a = self.addr(s[1:], t)
            if isinstance(a, Missing):
                return a
            v = self.at(t).word(a)
            return v if not isinstance(v, Missing) else Missing("unknown", "%s: value unknown at t=%d" % (s[1:], t))
        loc = self.local_addr(s, t)
        if loc is not None:
            return loc
        regs = self.regs(t)
        if s.lower() in regs:                              # '*rsp': the word on top of the stack
            return regs[s.lower()]
        return self.symbols.resolve(name, t)

    def locals(self, t):
        """Local variables and parameters of the calls running at t, innermost call first:
        [{name, func, frame, addr, size, type, kind}] (DWARF names, or the stack map's)."""
        out = []
        fr = self.stack(t)
        for k, f in enumerate(reversed(fr)):
            for s in f.slots:
                if s.kind in ("var", "param") and s.name:
                    out.append({"name": s.name, "func": f.name, "frame": k, "addr": s.lo, "size": s.size,
                                "type": s.type, "kind": s.kind})
        return out

    def local_addr(self, name, t):
        s = name.strip()
        off = 0
        mo = re.match(r"^(.*?)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)$", s)
        if mo:
            s, off = mo.group(1), int(mo.group(3), 0) * (1 if mo.group(2) == "+" else -1)
        mo = re.match(r"^(?:([A-Za-z_.$@][\w.$@]*)::)?([A-Za-z_]\w*)$", s)
        if not mo:
            return None
        func, var = mo.group(1), mo.group(2)
        for v in self.locals(t):
            if v["name"] == var and (func is None or v["func"] == func):
                return v["addr"] + off
        return None

    def classify(self, value, t):
        return self.symbols.classify(value, t)

    def disasm(self, i):
        """Instruction of step tick i with operands (for the trace view), or Missing."""
        d = self.insn(i)
        if d is None:
            return Missing("unsupported", "tick %d is not an instruction" % i)
        return d

    # ------------------------------------------------- analyses (API 3.x) --
    @property
    def notes(self):
        from .workspace import Notes
        n = self.__dict__.get("_notes")
        if n is None:
            n = self.__dict__["_notes"] = Notes(self.path)
        return n

    def find(self, **kw):
        from .search import find
        return find(self, **kw)

    def where(self, expr, t0=0, t1=None):
        from .search import where
        return where(self, expr, t0, t1)

    def when_value(self, addr, size, value, t0=0, t1=None):
        from .search import when_value
        return when_value(self, addr, size, value, t0, t1)

    def search_bytes(self, needle, t0=0, t1=None, limit=1000):
        from .search import search_bytes
        return search_bytes(self, needle, t0, t1, limit)

    def diff_mem(self, t1, t2, regions=None, lo=None, hi=None):
        from .compare import diff_mem
        return diff_mem(self, t1, t2, regions, lo, hi)

    def diff_regs(self, t1, t2):
        from .compare import diff_regs
        return diff_regs(self, t1, t2)

    def io(self, t):
        from .io import io_state
        return io_state(self, t)

    def input_map(self, fd=0):
        from .io import input_map
        return input_map(self, fd)

    def input_origin(self, addr, t):
        """Which input stream bytes the byte at addr (time t) was copied from (spec 6.1)."""
        tree = self.flow.back(t, [("m", addr)], follow="copy")
        if isinstance(tree, Missing):
            return tree
        for r in self.flow.roots(tree):
            root = r.get("root") or {}
            if root.get("kind") == "input":
                return root
        return Missing("broken", "not copied from input (roots: %s)" %
                       ", ".join(sorted({(r.get("root") or {}).get("kind", "?") for r in self.flow.roots(tree)})))

    @property
    def flow(self):
        from .flow.query import Flow
        return self.analysis("flow", lambda: Flow(self))

    def stack(self, t):
        """The calls running at t (stack.frames), kept for the last few t asked."""
        from .stack import frames
        with self._frames_lock:
            got = self._frames.get(t)
        if got is not None:
            return got
        fr = frames(self, t)
        with self._frames_lock:
            self._frames[t] = fr
            while len(self._frames) > 16:
                self._frames.pop(next(iter(self._frames)))
        return fr

    def stack_events(self):
        from .stack import stack_events
        return stack_events(self)

    def heap(self, t):
        from .heap import heap_state
        return heap_state(self, t)

    def chunk_history(self, addr=None):
        from .heap import chunk_history
        return chunk_history(self, addr)

    def struct(self, name, addr, t):
        from .structs import view
        return view(self, name, addr, t)

    def crash(self):
        from .attack import crash
        return crash(self)

    def rop(self):
        from .attack import rop
        return rop(self)

    def fsb_calls(self):
        from .attack import fsb_calls
        return fsb_calls(self)

    def fsb(self, i):
        from .attack import fsb
        return fsb(self, i)

    def checksec(self):
        from .attack import checksec
        return checksec(self)

    def shellcode(self):
        from .attack import shellcode
        return shellcode(self)

    def notable(self):
        from .attack import notable
        return notable(self)

    def report(self):
        from .attack import markdown
        return markdown(self)


class State:
    """Registers and memory at time t (before tick t)."""

    def __init__(self, run, t):
        self.run = run
        self.t = t

    @cached_property
    def regs(self):
        return self.run.store.regs_at(self.t)

    def reg(self, name):
        a = S.ALIAS[self.run.is64].get(name)
        if a is None:
            v = self.regs.get(name)
            return v if v is not None else Missing("unknown", "register %s not recorded" % name)
        return S.reg_value(self.regs, name, self.run.is64)

    @cached_property
    def maps(self):
        return self.run.maps(self.t)

    def mem(self, addr, n):
        """Bytes at [addr, addr+n) with a known-mask."""
        n = max(0, min(int(n), 1 << 24))
        data = bytearray(n)
        known = bytearray(n)
        off = 0
        st = self.run.store
        while off < n:
            a = addr + off
            pg = a >> PAGE_SHIFT
            po = a & (PAGE - 1)
            k = min(PAGE - po, n - off)
            m = self._map(a)
            if m is not None:
                page = st.page_at(pg, self.t)
                if page is not None:
                    pdata, pmask = page
                    data[off:off + k] = pdata[po:po + k]
                    if pmask is None:
                        known[off:off + k] = b"\x01" * k
                    else:
                        known[off:off + k] = pmask[po:po + k]
                elif m.path.startswith("/"):
                    fb = self._file_bytes(m, a, k)
                    if fb is not None:
                        data[off:off + len(fb)] = fb
                        known[off:off + len(fb)] = b"\x01" * len(fb)
            off += k
        return Bytes(addr, data, known)

    def _map(self, a):
        for m in self.maps:
            if m.lo <= a < m.hi:
                return m
        return None

    def _file_bytes(self, m, a, k):
        loc = self.run.files.local(m.path)
        if isinstance(loc, Missing):
            return None
        off = m.offset + (a - m.lo)
        try:
            with open(loc, "rb") as f:
                f.seek(off)
                return f.read(k)
        except OSError:
            return None

    def read(self, addr, n):
        """Bytes if all known, else Missing."""
        return self.mem(addr, n).value()

    def _int(self, addr, size, signed=False):
        b = self.mem(addr, size)
        if not b.complete:
            return Missing("unknown", "memory at %#x not known at t=%d" % (addr, self.t))
        return int.from_bytes(b.data, "little", signed=signed)

    def u8(self, addr):
        return self._int(addr, 1)

    def u16(self, addr):
        return self._int(addr, 2)

    def u32(self, addr):
        return self._int(addr, 4)

    def u64(self, addr):
        return self._int(addr, 8)

    def word(self, addr):
        return self._int(addr, self.run.w)

    def cstr(self, addr, limit=256):
        """Bytes up to (not including) NUL within `limit`, or Missing."""
        b = self.mem(addr, limit)
        out = bytearray()
        for k in range(len(b.data)):
            if not b.known[k]:
                return Missing("unknown", "string at %#x runs into unknown memory" % addr)
            if b.data[k] == 0:
                return bytes(out)
            out.append(b.data[k])
        return Missing("unknown", "no NUL within %d bytes at %#x" % (limit, addr))


def _load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _h(v):
    if v is None:
        return "?"
    if isinstance(v, int):
        if v < 0:
            return str(v)
        return hex(v) if v > 9 else str(v)
    return str(v)


def _sret(v):
    if isinstance(v, int) and v < 0:
        return str(v)
    return _h(v)


# number of arguments to show for well-known functions (the record has 6 raw values)
_NARGS = {"puts": 1, "printf": 2, "free": 1, "malloc": 1, "calloc": 2, "realloc": 2, "read": 3,
          "write": 3, "memcpy": 3, "memmove": 3, "memset": 3, "strcpy": 2, "strncpy": 3, "strlen": 1,
          "strcmp": 2, "strncmp": 3, "gets": 1, "fgets": 3, "scanf": 2, "__isoc99_scanf": 2,
          "__isoc23_scanf": 2, "system": 1, "exit": 1, "setvbuf": 4, "getchar": 0, "atoi": 1,
          "strtol": 3, "open": 2, "close": 1, "fflush": 1, "putchar": 1, "sprintf": 3, "snprintf": 4,
          "fprintf": 3, "fread": 4, "fwrite": 4, "alarm": 1, "sleep": 1, "mmap": 6, "mprotect": 3,
          "__libc_start_main": 3, "execve": 3, "fputs": 2, "strcat": 2, "strdup": 1, "__stack_chk_fail": 0,
          "abort": 0, "ld.so": 0, "fopen": 2, "fclose": 1, "rand": 0, "srand": 1, "time": 1}


def _nargs(name):
    n = name.split("@")[0].split(" ")[0]
    return _NARGS.get(n, 3)
