"""Analyzer tests: record test targets once per session (pwnrec, wrapper mode), then analyze.

Recording runs in WSL/Linux like the recorder tests. Each scenario is a function that drives
the target through a pwntools tube; results are cached per session.
"""
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from pwn import context, process, p32, p64  # noqa: E402

context.log_level = "error"

PWNREC = ROOT / "pwnix" / "recorder" / "agent" / "pwnrec.py"
RBINS = ROOT / "tests" / "recorder" / "bins"
ABINS = ROOT / "tests" / "analyzer" / "bins"


def build():
    subprocess.run(["make", "-s"], cwd=RBINS, check=True, capture_output=True)
    subprocess.run(["make", "-s"], cwd=ABINS, check=True, capture_output=True)


def binpath(name):
    """'flow.64' -> analyzer bins, 'stdin_mix.64' -> recorder bins."""
    for d in (ABINS, RBINS):
        p = d / "out" / name
        if p.exists():
            return str(p)
    raise FileNotFoundError(name)


def record(runs_dir, binary, drive, args=(), opts=(), timeout=120):
    rid = uuid.uuid4().hex[:8]
    argv = [sys.executable, str(PWNREC), "run", "--runs", str(runs_dir), "--id", rid, *opts, "--",
            binpath(binary), *args]
    io = process(argv)
    try:
        drive(io)
    finally:
        t0 = time.time()
        while io.poll() is None and time.time() - t0 < timeout:
            time.sleep(0.05)
        out = b""
        try:
            out = io.recvall(timeout=1)
        except EOFError:
            pass
        io.close()
    return os.path.join(str(runs_dir), rid), out


def _send(data):
    def drive(io):
        io.send(data)
    return drive


class Recordings:
    """Session cache: name -> run directory."""

    def __init__(self, root):
        self.root = root
        self.cache = {}

    def get(self, key, binary, drive, args=(), opts=()):
        if key not in self.cache:
            self.cache[key] = record(self.root, binary, drive, args, opts)
        return self.cache[key][0]

    # the scenarios used across tests
    def stdin_mix(self, arch):
        return self.get("stdin_mix" + arch, "stdin_mix." + arch, _send(b"42\nbob\n"))

    def flow(self, arch, dbg=True):
        name = ("flow." if dbg else "flow.nodbg") + arch
        return self.get(name, name, _send(b"AAAABBBBCCCCDDDD"))

    def frames(self, arch, variant="", loops=False):
        name = "frames." + (variant or "") + arch
        return self.get(name + ("L" if loops else ""), name, _send(b"hello frames\n"),
                        args=("x",) if loops else ())

    def heap(self, arch):
        return self.get("heap" + arch, "heap." + arch, _send(b"\0" * 8))

    def fsb(self, arch):
        return self.get("fsb" + arch, "fsb." + arch, _send(b"AAAA%7$p.%n\n"))

    def loops(self, arch):
        return self.get("loops" + arch, "loops." + arch, _send(b""))

    def sysabi(self, arch):
        return self.get("sysabi" + arch, "sysabi." + arch, _send(b""))

    def heapbins(self, arch):
        return self.get("heapbins" + arch, "heapbins." + arch, _send(b""))

    def pivot(self, arch):
        def drive(io):
            io.recvuntil(b"len=")
            n = int(io.recvline())
            io.send(b"B" * n + b"\0" * (8 if arch == "64" else 4))
        return self.get("pivot" + arch, "pivot." + arch, drive)

    def bof(self, arch):
        w = 8 if arch == "64" else 4
        def drive(io):
            io.sendline(b"A" * 200)
        return self.get("bof" + arch, "bof_ret." + arch, drive)

    def shellcode(self, arch):
        code = b"\x90" * 8 + (b"\x31\xc0\x40\xcd\x80" if arch == "32" else b"\x48\x31\xff\x6a\x3c\x58\x0f\x05")
        return self.get("sc" + arch, "shellcode." + arch, _send(code.ljust(256, b"\x90")))


@pytest.fixture(scope="session")
def recs(tmp_path_factory):
    build()
    cache = Path(os.environ.get("PWNIX_TEST_RUNS", "")) if os.environ.get("PWNIX_TEST_RUNS") else None
    root = cache or tmp_path_factory.mktemp("aruns")
    os.environ.setdefault("PWNIX_CACHE", str(tmp_path_factory.mktemp("pwnixcache")))
    return Recordings(root)


@pytest.fixture(params=["32", "64"])
def arch(request):
    return request.param
