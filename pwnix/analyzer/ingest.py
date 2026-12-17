"""events.jsonl -> analysis.db (spec 0.x, interface 2).

One pass over the events. The database is derived data: it is rebuilt when the
ingest version or the source events change, and can be deleted at any time.
"""

from __future__ import annotations

import gzip
import json
import os
import threading
import sqlite3
import time
import zlib

from .flow import semantics as S

try:                                    # orjson: ingest ~1.3x faster; the tables come out the same
    import orjson

    def _loads(b):
        try:
            return orjson.loads(b)
        except orjson.JSONDecodeError:
            return json.loads(b)        # what orjson refuses (integers past 64 bits); a torn line still raises

    def _dumps(o):
        try:
            return orjson.dumps(o).decode()
        except TypeError:
            return json.dumps(o, separators=(",", ":"))
except ImportError:
    _loads = json.loads

    def _dumps(o):
        return json.dumps(o, separators=(",", ":"))

INGEST_VERSION = 11
PAGE = 4096
PAGE_SHIFT = 12
LINE_SHIFT = 4                      # last-writer index granularity: 16 bytes
REG_CKPT = 256                      # full registers every N ticks
PAGE_CKPT_WRITES = 64               # page snapshot after this many writes to it

KIND = {"step": 0, "call": 1, "syscall": 2}
MODES = {"user": 0, "lib": 1, "rop": 2, "shellcode": 3}
SRC_STEP, SRC_CALL, SRC_SYSCALL, SRC_KERNEL, SRC_ADD = 0, 1, 2, 3, 4
SRC_NAMES = {0: "step", 1: "call", 2: "syscall", 3: "kernel", 4: "map"}
# control events (stack frames, spec 5.4 / 6.2)
CTL_CALL, CTL_RET, CTL_CALLBACK, CTL_PUSH_BP, CTL_SP_LEAVE, CTL_SP_BACK, CTL_CANARY, CTL_PRUNE = 1, 2, 3, 4, 5, 6, 7, 9

IN_SYSCALLS = {"read", "pread64", "readv", "recvfrom", "recv", "recvmsg"}
OUT_SYSCALLS = {"write", "pwrite64", "writev", "sendto", "send", "sendmsg"}
FD_SYSCALLS = {"dup", "dup2", "dup3", "close", "fcntl"}

SCHEMA = """
CREATE TABLE info(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE ticks(i INTEGER PRIMARY KEY, kind INTEGER, pc INTEGER, mode INTEGER, name TEXT,
                   r TEXT, ev BLOB);
CREATE TABLE regs_ckpt(i INTEGER PRIMARY KEY, regs TEXT);
CREATE TABLE reg_writes(reg TEXT, i INTEGER, v INTEGER, PRIMARY KEY(reg, i)) WITHOUT ROWID;
CREATE TABLE writes(page INTEGER, i INTEGER, seq INTEGER, addr INTEGER, old BLOB, new BLOB,
                    src INTEGER);
CREATE TABLE wline(line INTEGER, i INTEGER, PRIMARY KEY(line, i)) WITHOUT ROWID;
CREATE TABLE page_ckpt(page INTEGER, i INTEGER, data BLOB, mask BLOB, PRIMARY KEY(page, i))
    WITHOUT ROWID;
CREATE TABLE maps(i INTEGER PRIMARY KEY, maps TEXT);
CREATE TABLE files(i INTEGER, path TEXT, info TEXT);
CREATE TABLE io(i INTEGER, seq INTEGER, fd INTEGER, name TEXT, dir TEXT, inner INTEGER,
                addr INTEGER, req INTEGER, ret INTEGER, off INTEGER, data BLOB);
CREATE TABLE fdops(i INTEGER, name TEXT, args TEXT, ret INTEGER);
CREATE TABLE signals(i INTEGER, sig TEXT, action TEXT);
CREATE TABLE ctl(i INTEGER, op INTEGER, sp INTEGER, slot INTEGER, value INTEGER, target INTEGER, extra TEXT);
CREATE TABLE sys(i INTEGER, seq INTEGER, inner INTEGER, nr INTEGER, name TEXT, args TEXT, ret INTEGER);
"""
INDEXES = """
CREATE INDEX ticks_pc ON ticks(pc, i);
CREATE INDEX ticks_name ON ticks(name, i);
CREATE INDEX writes_page ON writes(page, i);
CREATE INDEX io_fd ON io(fd, dir, i);
CREATE INDEX ctl_i ON ctl(i);
CREATE INDEX sys_name ON sys(name, i);
"""


def events_path(run_dir):
    p = os.path.join(run_dir, "events.jsonl")
    if not os.path.exists(p) and os.path.exists(p + ".gz"):
        return p + ".gz"
    return p


def source_stamp(run_dir):
    p = events_path(run_dir)
    st = os.stat(p)
    return {"size": st.st_size, "mtime": int(st.st_mtime)}


def db_path(run_dir):
    """analysis.db next to the run, or, for a run on a network share (a WSL folder opened from
    Windows: \\\\wsl.localhost\\...), in the local cache: SQLite's locking does not work there
    ("database is locked")."""
    if _on_share(run_dir):
        import hashlib
        a = os.path.abspath(run_dir)
        d = os.path.join(_cache_root(), "db")
        os.makedirs(d, exist_ok=True)
        tag = hashlib.sha256(a.lower().encode("utf-8", "surrogatepass")).hexdigest()[:16]
        return os.path.join(d, "%s-%s.db" % (os.path.basename(a.rstrip("\\/")) or "run", tag))
    return os.path.join(run_dir, "analysis.db")


def _on_share(path):
    return os.name == "nt" and os.path.abspath(path).startswith(("\\\\", "//"))


def _cache_root():
    from .files import cache_root
    return cache_root()


def needs_ingest(run_dir):
    p = db_path(run_dir)
    if not os.path.exists(p):
        return True
    try:
        con = sqlite3.connect(ro_uri(p), uri=True)
        try:
            rows = dict(con.execute("SELECT key, value FROM info WHERE key IN ('version','source','complete')"))
        finally:
            con.close()
    except sqlite3.Error:
        return True
    if rows.get("complete") != "1":
        return True
    if json.loads(rows.get("version", "0")) != INGEST_VERSION:
        return True
    return json.loads(rows.get("source", "{}")) != source_stamp(run_dir)


class _Mem:
    """Current memory during ingest: pages with a known-mask (None = all known)."""

    def __init__(self):
        self.pages = {}
        self.masks = {}

    def write(self, addr, data, known=True):
        off = 0
        n = len(data)
        while off < n:
            a = addr + off
            pg = a >> PAGE_SHIFT
            po = a & (PAGE - 1)
            k = min(PAGE - po, n - off)
            page = self.pages.get(pg)
            if page is None:
                page = self.pages[pg] = bytearray(PAGE)
                self.masks[pg] = bytearray(PAGE)
            page[po:po + k] = data[off:off + k]
            m = self.masks.get(pg)
            if m is not None:
                m[po:po + k] = b"\x01" * k
                if all(m):  # noqa: fully known now
                    self.masks[pg] = None
            off += k

    def read(self, addr, n):
        out = bytearray()
        off = 0
        while off < n:
            a = addr + off
            pg = a >> PAGE_SHIFT
            po = a & (PAGE - 1)
            k = min(PAGE - po, n - off)
            page = self.pages.get(pg)
            out += page[po:po + k] if page is not None else bytes(k)
            off += k
        return bytes(out)


def ro_uri(path):
    """A read-only sqlite URI for a file path ('#', '?' or '%' in a folder name are escaped)."""
    from urllib.parse import quote
    p = os.path.abspath(path).replace(os.sep, "/")
    if not p.startswith("/"):
        p = "/" + p                                   # C:/x -> /C:/x
    return "file:%s?mode=ro" % quote(p, safe="/:")


def _safe_lines(f):
    """Lines of the event file; a cut-off file (copy or download interrupted) just ends."""
    it = iter(f)
    while True:
        try:
            raw = next(it)
        except StopIteration:
            return
        except (EOFError, zlib.error, OSError):
            return
        yield raw


def ingest(run_dir, progress=None):
    """Build analysis.db for a run directory. Returns the path."""
    final = db_path(run_dir)
    # a unique temporary file: two ingests of one run never share (or delete) each other's file
    tmp = "%s.%d.%d.tmp" % (final, os.getpid(), threading.get_ident())
    stamp = source_stamp(run_dir)          # before reading: a file still growing is read again later
    try:
        _ingest(run_dir, progress, tmp, stamp)
        for k in range(20):
            try:
                os.replace(tmp, final)
                break
            except PermissionError:
                # Windows: another program still has the old analysis.db open
                if k == 19:
                    raise RuntimeError("%s is in use by another program: close it and open the run again" % final)
                time.sleep(0.1)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return final


def _ingest(run_dir, progress, tmp, stamp):
    t0 = time.time()
    meta = _load_json(os.path.join(run_dir, "meta.json"), {})
    summary = _load_json(os.path.join(run_dir, "summary.json"), {})
    is64 = meta.get("arch", "amd64") != "i386"
    w = 8 if is64 else 4
    sp_name = "rsp" if is64 else "esp"
    ip_name = "rip" if is64 else "eip"
    if os.path.exists(tmp):
        os.remove(tmp)
    con = sqlite3.connect(tmp)
    try:
        _fill(con, run_dir, progress, meta, summary, is64, w, sp_name, ip_name, stamp, t0)
    finally:
        con.close()


def _fill(con, run_dir, progress, meta, summary, is64, w, sp_name, ip_name, stamp, t0):
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.executescript(SCHEMA)

    mem = _Mem()
    regs = {}
    pending = {}                # page -> writes since last checkpoint
    started = False
    end = None
    launch = None
    n_ticks = 0
    stream_off = {}
    reg_ckpt_rows, tick_rows, regw_rows, write_rows, line_rows = [], [], [], [], []
    ckpt_rows, maps_rows, file_rows, io_rows, fd_rows, sig_rows = [], [], [], [], [], []
    sys_rows = []
    ctl_rows = []
    stack_rng = [0, 0]
    sp_inside = [None]
    regions = []
    decode = S.decode
    mem_writes = S.mem_writes
    line_set = set()
    new_pages = set()

    def flush(force=False):
        if force or len(write_rows) > 50000 or len(tick_rows) > 20000:
            con.executemany("INSERT INTO ticks VALUES (?,?,?,?,?,?,?)", tick_rows)
            con.executemany("INSERT INTO writes VALUES (?,?,?,?,?,?,?)", write_rows)
            con.executemany("INSERT OR IGNORE INTO wline VALUES (?,?)", line_rows)
            con.executemany("INSERT OR IGNORE INTO reg_writes VALUES (?,?,?)", regw_rows)
            con.executemany("INSERT INTO regs_ckpt VALUES (?,?)", reg_ckpt_rows)
            con.executemany("INSERT OR REPLACE INTO page_ckpt VALUES (?,?,?,?)", ckpt_rows)
            for lst in (tick_rows, write_rows, line_rows, regw_rows, reg_ckpt_rows, ckpt_rows):
                lst.clear()
            line_set.clear()

    def add_write(i, seq, addr, old, new, src):
        """Record one write (may span pages); returns next seq."""
        n = len(new)
        off = 0
        while off < n:
            a = addr + off
            pg = a >> PAGE_SHIFT
            k = min(PAGE - (a & (PAGE - 1)), n - off)
            if pg not in mem.pages:
                new_pages.add(pg)
            write_rows.append((pg, i, seq, a, None if old is None else old[off:off + k],
                               new[off:off + k], src))
            seq += 1
            pending[pg] = pending.get(pg, 0) + 1
            for ln in range(a >> LINE_SHIFT, ((a + k - 1) >> LINE_SHIFT) + 1):
                key = (ln, i)
                if key not in line_set:
                    line_set.add(key)
                    line_rows.append(key)
            off += k
        mem.write(addr, new)
        return seq

    def checkpoint_pages(at, pages=None):
        for pg in (pages if pages is not None else list(pending)):
            page = mem.pages.get(pg)
            if page is None:
                continue
            mask = mem.masks.get(pg)
            ckpt_rows.append((pg, at, bytes(page), None if mask is None else bytes(mask)))
            pending.pop(pg, None)

    def start():
        # time 0: every page known so far
        checkpoint_pages(0, list(mem.pages))
        pending.clear()

    def io_entry(i, seq, s, inner):
        name = s.get("name", "")
        args = s.get("args") or []
        ret = s.get("ret", -1)
        sys_rows.append((i, seq, inner, s.get("nr"), name, _dumps(args), ret))
        if name in IN_SYSCALLS or name in OUT_SYSCALLS:
            d = "in" if name in IN_SYSCALLS else "out"
            data = bytes.fromhex(s["data"]) if s.get("data") else b""
            fd = args[0] if args else -1
            key = (fd, d)
            off = stream_off.get(key, 0)
            # the stream moved by ret bytes even when the recorder kept only part of them
            stream_off[key] = off + max(len(data), ret if isinstance(ret, int) and ret > 0 else 0)
            addr = args[1] if len(args) > 1 and name not in ("readv", "writev") else None
            req = args[2] if len(args) > 2 else None
            io_rows.append((i, seq, fd, name, d, inner, addr, req, ret, off, data))
        elif name in FD_SYSCALLS:
            fd_rows.append((i, name, _dumps(args[:3]), ret))

    p = events_path(run_dir)
    opener = gzip.open if p.endswith(".gz") else open
    size = os.path.getsize(p)
    loads = _loads
    last_prog = time.time()
    with opener(p, "rb") as f:
        for raw in _safe_lines(f):
            raw = raw.strip()
            if not raw:
                continue
            try:
                e = loads(raw)
            except ValueError:
                break                                   # torn last line
            t = e.get("t")
            if t in KIND:
                i = e["i"]
                if not started:
                    started = True
                    start()
                if i % REG_CKPT == 0:
                    reg_ckpt_rows.append((i, _dumps(regs)))
                kind = KIND[t]
                r = e.get("r") or {}
                pc = e.get("pc", 0)
                name = e.get("name")
                tick_rows.append((i, kind, pc, MODES.get(e.get("mode"), 1 if kind == 1 else 0),
                                  name.split("@")[0] if name else None,
                                  _dumps(r), raw))
                seq = 0
                # memory
                for lo, hexd in e.get("add", ()):
                    seq = add_write(i, seq, lo, None, bytes.fromhex(hexd), SRC_ADD)
                src = SRC_STEP if kind == 0 else (SRC_CALL if kind == 1 else SRC_SYSCALL)
                covered = []
                for lst in (e.get("pre", ()), e.get("m", ())):
                    for a, old, new in lst:
                        nb = bytes.fromhex(new)
                        seq = add_write(i, seq, a, bytes.fromhex(old), nb, src)
                        covered.append((a, a + len(nb)))
                # registers written
                sp_before = regs.get(sp_name, 0)
                d = None
                wrote = []
                if kind == 0:
                    code = bytes.fromhex(e.get("bytes", ""))
                    d = decode(code, pc, is64)
                    wrote.extend(d.regs_written)
                    # writes of an unchanged value are not in "m": add them from semantics
                    for a, n in mem_writes(d, regs, is64):
                        if n > 1 << 16:
                            continue
                        if any(lo <= a and a + n <= hi for lo, hi in covered):
                            continue
                        cur = mem.read(a, n)
                        seq = add_write(i, seq, a, cur, cur, SRC_STEP)
                else:
                    # summarized library calls / read syscalls: their whole destination counts as
                    # written even where the value did not change (value flow, last writer)
                    for a, n in _summary_ranges(e, mem, w):
                        if n <= 0 or n > 1 << 20 or any(lo <= a and a + n <= hi for lo, hi in covered):
                            continue
                        cur = mem.read(a, n)
                        seq = add_write(i, seq, a, cur, cur, src)
                    wrote.extend(r)
                    wrote.append("rip" if is64 else "eip")
                    if sp_name not in r:
                        wrote.append(sp_name)
                # io
                if kind == 2:
                    io_entry(i, 0, e, 0)
                elif kind == 1:
                    for k, s in enumerate(e.get("sys", ())):
                        io_entry(i, k, s, 1)
                regs.update(r)
                # value after the tick (signed 64-bit for SQLite)
                # registers whose recorded value changed count as written even where the
                # decoder does not name them (eflags, rip on straight-line steps)
                wrote = list(dict.fromkeys(list(wrote) + list(r)))
                for rn in wrote:
                    v = regs.get(rn)
                    if isinstance(v, int) and v >= 1 << 63:
                        v -= 1 << 64
                    regw_rows.append((rn, i, v if isinstance(v, int) else None))
                n_ticks = i + 1
                # control events
                sp_after = regs.get(sp_name, 0)
                if d is not None:
                    if d.is_call:
                        ctl_rows.append((i, CTL_CALL, sp_before, sp_before - w, pc + d.size,
                                         regs.get(ip_name, 0), None))
                    elif d.is_ret:
                        ctl_rows.append((i, CTL_RET, sp_before, sp_before, regs.get(ip_name, 0), 0, None))
                    elif d.mnemonic == "push" and d.op_str in ("rbp", "ebp"):
                        ctl_rows.append((i, CTL_PUSH_BP, sp_before, sp_before - w, 0, 0, None))
                    for op in d.operands:
                        mm = op.get("mem")
                        if mm and op.get("read") and ((is64 and mm[0] == "fs" and mm[4] == 0x28 and not mm[1])
                                                      or (not is64 and mm[0] == "gs" and mm[4] == 0x14 and not mm[1])):
                            dst = d.operands[0].get("reg") if d.operands and d.operands[0].get("kind") == "reg" else None
                            ctl_rows.append((i, CTL_CANARY, sp_before, 0, 0, 0, dst))
                elif kind == 1:
                    if e.get("kind") == "callback":
                        ctl_rows.append((i, CTL_CALLBACK, sp_after, sp_after,
                                         int.from_bytes(mem.read(sp_after, w), "little"), regs.get(ip_name, 0), None))
                    else:
                        ctl_rows.append((i, CTL_PRUNE, sp_after, 0, 0, regs.get(ip_name, 0), e.get("kind")))
                if stack_rng[1]:
                    inside = stack_rng[0] <= sp_after < stack_rng[1]
                    if sp_inside[0] is not None and inside != sp_inside[0]:
                        ctl_rows.append((i, CTL_SP_BACK if inside else CTL_SP_LEAVE, sp_after, sp_before, 0, 0,
                                         d.text if d is not None else e.get("name")))
                    sp_inside[0] = inside
                # page checkpoints at time i+1
                hot = [pg for pg, c in pending.items() if c >= PAGE_CKPT_WRITES]
                if new_pages:
                    hot = list(set(hot) | new_pages)
                    new_pages.clear()
                if hot:
                    checkpoint_pages(i + 1, hot)
                if len(write_rows) > 50000 or len(tick_rows) > 20000:
                    flush(True)
                    if progress and time.time() - last_prog > 0.5:
                        last_prog = time.time()
                        try:
                            progress(f.tell() / size if not p.endswith(".gz") else None)
                        except (OSError, ValueError):
                            pass
            elif t == "region":
                mem.write(e["base"], bytes.fromhex(e["hex"]))
                regions.append([e["base"], len(e["hex"]) // 2])
            elif t == "regs0":
                regs = dict(e["regs"])
            elif t == "maps":
                maps_rows.append((e["i"], _dumps(e["maps"])))
                for mm in e["maps"]:
                    if mm.get("path") == "[stack]":
                        stack_rng[0], stack_rng[1] = mm["lo"], mm["hi"]
            elif t == "file":
                file_rows.append((e.get("i", 0), e.get("path"), _dumps(e)))
            elif t == "kernel":
                # kernel updates (rseq) seen at a checkpoint: they happened before tick i, and the
                # tick's own "pre" carries them too; ordered first so the tick's writes win
                seq = -1000000
                for a, old, new in e.get("m", ()):
                    seq = add_write(e["i"], seq, a, bytes.fromhex(old), bytes.fromhex(new), SRC_KERNEL)
            elif t == "signal":
                sig_rows.append((e.get("i"), e.get("sig"), e.get("action")))
            elif t == "launch":
                launch = e
            elif t == "end":
                end = e
    if not started:
        start()
    flush(True)
    # keep maps rows unique per tick (last wins)
    con.executemany("INSERT OR REPLACE INTO maps VALUES (?,?)", maps_rows)
    con.executemany("INSERT INTO files VALUES (?,?,?)", file_rows)
    con.executemany("INSERT INTO io VALUES (?,?,?,?,?,?,?,?,?,?,?)", io_rows)
    con.executemany("INSERT INTO fdops VALUES (?,?,?,?)", fd_rows)
    con.executemany("INSERT INTO signals VALUES (?,?,?)", sig_rows)
    con.executemany("INSERT INTO sys VALUES (?,?,?,?,?,?,?)", sys_rows)
    con.executemany("INSERT INTO ctl VALUES (?,?,?,?,?,?,?)", ctl_rows)
    con.executescript(INDEXES)
    info = {
        "version": INGEST_VERSION, "source": stamp, "n": n_ticks,
        "arch": meta.get("arch", "amd64"), "end": end, "launch": launch,
        "final_regs": regs, "regions": regions, "seconds": round(time.time() - t0, 3),
    }
    con.executemany("INSERT INTO info VALUES (?,?)", [(k, json.dumps(v)) for k, v in info.items()])
    con.execute("INSERT INTO info VALUES ('complete', '1')")
    con.commit()


def _load_json(p, default):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


_COPY_N = {"memcpy", "memmove", "mempcpy", "__memcpy_chk", "__memmove_chk", "memset", "__memset_chk",
           "strncpy"}
_STR_DST = {"strcpy", "stpcpy", "__strcpy_chk", "fgets", "gets"}


def _cstrlen(mem, a, limit=1 << 16):
    k = 0
    while k < limit:
        chunk = mem.read(a + k, 256)
        z = chunk.find(b"\0")
        if z != -1:
            return k + z
        k += 256
    return None


def _summary_ranges(e, mem, w):
    """Destination ranges of summarized calls / read syscalls (memory is the state after)."""
    out = []
    if e.get("t") == "syscall":
        if e.get("name") in ("read", "pread64") and e.get("ret", 0) > 0:
            out.append((e["args"][1], e["ret"]))
        return out
    name = (e.get("name") or "").split("@")[0]
    args = e.get("args") or []
    for sc in e.get("sys") or []:
        if sc.get("name") in ("read", "pread64") and sc.get("ret", 0) > 0:
            out.append((sc["args"][1], sc["ret"]))
    if name in _COPY_N and len(args) > 2:
        out.append((args[0], args[2]))
    elif name in _STR_DST and args:
        if name in ("fgets", "gets") and not e.get("retval"):
            return out
        n = _cstrlen(mem, args[0])
        if n is not None:
            out.append((args[0], n + 1))
    return out
