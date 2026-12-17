"""Test harness: run test targets under `pwnrec run` (wrapper mode, W) locally."""
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from pwn import context, process  # noqa: E402

from pwnix.recorder import RunDir  # noqa: E402

PWNREC = ROOT / "pwnix" / "recorder" / "agent" / "pwnrec.py"
BINS = ROOT / "tests" / "recorder" / "bins"

context.log_level = "error"


@pytest.fixture(scope="session", autouse=True)
def built_bins():
    subprocess.run(["make", "-s"], cwd=BINS, check=True, capture_output=True)
    return BINS / "out"


def binpath(name, arch):
    return str(BINS / "out" / ("%s.%s" % (name, arch)))


class Rec:
    def __init__(self, io, run_dir):
        self.io = io
        self.run_dir = run_dir

    def finish(self, timeout=120):
        """Wait until the recorded program (and pwnrec) is gone; return RunDir."""
        t0 = time.time()
        while self.io.poll() is None and time.time() - t0 < timeout:
            time.sleep(0.05)
        assert self.io.poll() is not None, "pwnrec did not finish in %ss" % timeout
        return RunDir(str(self.run_dir))


@pytest.fixture
def rec(tmp_path):
    def start(binary, args=(), opts=(), **kw):
        rid = uuid.uuid4().hex[:8]
        argv = [sys.executable, str(PWNREC), "run", "--runs", str(tmp_path), "--id", rid,
                *opts, "--", binary, *args]
        io = process(argv, **kw)
        return Rec(io, tmp_path / rid)
    return start


def assert_exact(r):
    """The recording must replay to the real process's final memory, and rewind cleanly."""
    v = r.verify()
    assert v["rewind"] == "identical", v
    assert v["final"] in ("identical", "n/a"), v
    return v
