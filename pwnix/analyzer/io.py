"""stdin / stdout state at a time (spec 6.0) and input -> memory placement (spec 6.1, kernel level).

Kernel level: fd streams = data of read/write-family syscalls in tick order.
libc level: the FILE buffers (_IO_2_1_stdin_ / stdout / stderr) read from memory at t.
Exploit side: io.log (no ticks: matched by stream offset only, pipes only).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from .types import Missing
from .workspace import io_log

_IO_UNBUFFERED = 0x2
_IO_LINE_BUF = 0x200


@dataclass
class Read:
    i: int
    name: str
    fd: int
    inner: bool
    addr: Optional[int]
    req: Optional[int]
    ret: int
    off: int           # stream offset of the first byte
    size: int

    def to_json(self):
        return asdict(self)


def streams(run):
    """All read/write data per (fd, dir): {(fd, dir): [Read...]} and the concatenated bytes."""
    cache = run.analysis("io_streams", lambda: _load_streams(run))
    return cache


def _load_streams(run):
    out = {}
    data = {}
    for i, seq, fd, name, d, inner, addr, req, ret, off, blob in run.store.q(
            "SELECT i, seq, fd, name, dir, inner, addr, req, ret, off, data FROM io ORDER BY i, seq"):
        b = bytes(blob or b"")
        out.setdefault((fd, d), []).append(Read(i=i, name=name, fd=fd, inner=bool(inner), addr=addr,
                                                req=req, ret=ret, off=off, size=len(b)))
        data.setdefault((fd, d), bytearray()).extend(b)
    return out, {k: bytes(v) for k, v in data.items()}


def consumed(run, fd, d, t):
    """Bytes of the (fd, dir) stream moved by syscalls before time t."""
    reads, _ = streams(run)
    n = 0
    for r in reads.get((fd, d), []):
        if r.i < t:
            n = r.off + r.size
        else:
            break
    return n


FILE_NAMES = {0: "_IO_2_1_stdin_", 1: "_IO_2_1_stdout_", 2: "_IO_2_1_stderr_"}


def file_struct_addr(run, fd, t):
    """Address of libc's FILE for fd 0/1/2 (from libc symbols, or the static binary)."""
    name = FILE_NAMES[fd]
    for cand in ("libc:" + name, name):
        a = run.addr(cand, t)
        if not isinstance(a, Missing):
            return a
    return Missing("unavailable", "%s not found (libc symbols needed)" % name)


def file_buffer(run, fd, t):
    """FILE buffer state of stdin/stdout/stderr at time t."""
    a = file_struct_addr(run, fd, t)
    if isinstance(a, Missing):
        return a
    s = run.at(t)
    w = run.w
    flags = s.u32(a)
    f = [s.word(a + w * (k + 1)) for k in range(8)]
    if isinstance(flags, Missing) or any(isinstance(x, Missing) for x in f):
        return Missing("unknown", "FILE at %#x not readable at t=%d" % (a, t))
    read_ptr, read_end, read_base, write_base, write_ptr, write_end, buf_base, buf_end = f
    mode = "unbuffered" if flags & _IO_UNBUFFERED else ("line" if flags & _IO_LINE_BUF else "full")
    out = {"addr": a, "flags": flags, "mode": mode, "buf_base": buf_base, "buf_end": buf_end,
           "allocated": bool(buf_base)}
    if fd == 0:
        n = read_end - read_ptr
        if buf_base and 0 <= n <= 1 << 20:
            pending = s.mem(read_ptr, n)
            out["pending"] = pending.data.hex() if pending.complete else None
            out["pending_len"] = n
        else:
            out["pending"] = ""
            out["pending_len"] = 0
        out["read_ptr"], out["read_end"], out["read_base"] = read_ptr, read_end, read_base
    else:
        n = write_ptr - write_base
        if buf_base and 0 <= n <= 1 << 20:
            pend = s.mem(write_base, n)
            out["pending"] = pend.data.hex() if pend.complete else None
            out["pending_len"] = n
        else:
            out["pending"] = ""
            out["pending_len"] = 0
        out["write_base"], out["write_ptr"] = write_base, write_ptr
    return out


def io_state(run, t):
    """Spec 6.0 at time t."""
    reads, data = streams(run)
    res = {"t": t, "streams": [], "stdin_kind": run.meta.get("stdin")}
    for (fd, d), lst in sorted(reads.items()):
        done = [r for r in lst if r.i < t]
        cur = done[-1].off + done[-1].size if done else 0
        res["streams"].append({
            "fd": fd, "dir": d, "total": len(data[(fd, d)]), "done": cur,
            "ops": [r.to_json() for r in lst],
            "data": data[(fd, d)].hex() if len(data[(fd, d)]) <= 1 << 20 else None,
        })
    fds = run.store.q("SELECT i, name, args, ret FROM fdops ORDER BY i")
    res["fd_changes"] = []
    for i, n, a, r in fds:
        args = json.loads(a)
        touched = args[1:2] if n in ("dup2", "dup3") else args[:1]
        if any(x in (0, 1, 2) for x in touched):
            res["fd_changes"].append({"i": i, "name": n, "args": args, "ret": r})
    # libc buffers
    res["files"] = {}
    for fd in (0, 1, 2):
        fb = file_buffer(run, fd, t)
        res["files"][fd] = fb.to_json() if isinstance(fb, Missing) else fb
    st0 = res["files"][0]
    if isinstance(st0, dict) and "pending_len" in st0:
        kin = consumed(run, 0, "in", t)
        pend = st0["pending_len"]
        stream = data.get((0, "in"), b"")
        res["stdin_program_consumed"] = kin - pend if kin >= pend else None
        if st0.get("pending") is not None and pend:
            tail = stream[kin - pend:kin] if kin >= pend else b""
            res["stdin_buffer_matches_stream"] = tail.hex() == st0["pending"]
        else:
            res["stdin_buffer_matches_stream"] = True if pend == 0 else None
    # exploit side
    sent, recv = io_log(run.path)
    ex = {"sent": len(sent), "received": len(recv), "sent_hex": sent[:1 << 16].hex(),
          "received_hex": recv[:1 << 16].hex(), "matched": None}
    if run.meta.get("stdin") == "pipe" or run.meta.get("stdin") is None:
        kin = data.get((0, "in"), b"")
        if sent and kin and sent.startswith(kin[:len(sent)]) or (sent and kin and kin.startswith(sent)):
            ex["matched"] = True
            ex["read_by_program"] = consumed(run, 0, "in", t)
        elif sent:
            ex["matched"] = False
        out1 = data.get((1, "out"), b"") + b""
        if recv and out1:
            ex["output_received_prefix"] = out1.startswith(recv) or recv.startswith(out1)
    else:
        ex["note"] = "stdin is a tty: bytes can change in the line discipline; shown side by side only"
    res["exploit"] = ex
    return res


@dataclass
class InputPiece:
    off: int           # stream offset
    size: int
    i: int             # read tick
    addr: Optional[int]
    name: str
    inner: bool

    def to_json(self):
        return asdict(self)


def input_map(run, fd=0):
    """Kernel-level placement of each input stream byte range (spec 6.1)."""
    reads, _ = streams(run)
    return [InputPiece(off=r.off, size=r.size, i=r.i, addr=r.addr, name=r.name, inner=r.inner)
            for r in reads.get((fd, "in"), []) if r.size]


def stream_byte(run, fd, off):
    """(tick, address) where stream byte `off` was placed by the kernel, or None."""
    for p in input_map(run, fd):
        if p.off <= off < p.off + p.size:
            return p.i, (p.addr + (off - p.off)) if p.addr is not None else None
    return None
