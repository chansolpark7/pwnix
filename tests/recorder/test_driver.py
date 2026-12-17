"""Mode L: the local driver (Recorder.process / fetch) over the local transport.
The server transports differ only in how bytes move (transport.py)."""
import json
import os
import subprocess

import pytest
from pwn import process

from pwnix.recorder import Recorder

from .conftest import assert_exact, binpath

ARCHS = ["32", "64"]


@pytest.fixture
def recorder(tmp_path):
    return Recorder(None, runs=str(tmp_path / "runs"), base=str(tmp_path / "far"))


@pytest.mark.parametrize("arch", ARCHS)
def test_process_fetch_same_as_plain(recorder, tmp_path, arch):
    b = binpath("stdin_mix", arch)
    native = subprocess.run([b], input=b"42\nbob\n", capture_output=True)
    p = recorder.process([b])
    p.send(b"42\nbob\n")
    out = p.recvall(timeout=60)
    run = p.fetch()
    assert out == native.stdout
    assert run.summary["reason"] == "exit" and run.summary["code"] == 0
    assert_exact(run)
    io_log = [json.loads(line) for line in open(os.path.join(run.path, "io.log"))]
    assert b"".join(bytes.fromhex(e["hex"]) for e in io_log if e["d"] == "send") == b"42\nbob\n"
    assert b"".join(bytes.fromhex(e["hex"]) for e in io_log if e["d"] == "recv") == out
    fetched = json.load(open(os.path.join(run.path, "fetch.json")))
    assert fetched["bytes_compressed"] < fetched["bytes"]
    assert os.listdir(tmp_path / "far" / "runs") == []          # removed after fetch


@pytest.mark.parametrize("arch", ARCHS)
def test_process_argv_env_executable_exact(recorder, tmp_path, arch):
    """sh.process-style arguments reach the target byte for byte: same addresses
    as a plain execve with ASLR off."""
    link = tmp_path / ("ln_%s" % arch)
    os.symlink(binpath("argv_payload", arch), link)
    argv = [str(link).encode(), bytes(range(1, 256))[:120], b"two words", b""]
    env = {b"A": b"1", b"B": b"\xff\xfe\x20x"}
    plain = process(argv, executable=str(link), env=env, aslr=False, cwd=str(tmp_path))
    want = plain.recvall(timeout=10)
    p = recorder.process(argv, executable=str(link), env=env, aslr=False, cwd=str(tmp_path))
    got = p.recvall(timeout=60)
    run = p.fetch()
    assert got == want, (got, want)
    assert_exact(run)


def test_modified_agent_is_refused_then_redeployed(recorder):
    b = binpath("stdin_mix", "64")
    recorder.deploy()
    with open(os.path.join(recorder.agent_dir, "schema.py"), "a") as f:
        f.write("# changed by someone else\n")
    p = recorder.process([b])
    assert b"was modified" in p.recvall(timeout=30)
    assert p.poll(block=True) == 125
    with pytest.raises(RuntimeError, match="nothing recorded"):
        recorder.fetch(p, wait=1)
    recorder.deploy()                     # hash differs -> uploaded again
    p = recorder.process([b])
    p.send(b"1\nx\n")
    p.recvall(timeout=60)
    assert p.fetch().summary["reason"] == "exit"


def test_keep_remote_and_fetch_by_id(recorder, tmp_path):
    p = recorder.process([binpath("stdin_mix", "64")])
    p.send(b"7\ny\n")
    p.recvall(timeout=60)
    run = recorder.fetch(p.run_id, keep_remote=True)
    assert run.summary["reason"] == "exit"
    assert os.listdir(tmp_path / "far" / "runs") == [p.run_id]


def _ctrl_c_after(seconds):
    import signal
    import threading
    threading.Timer(seconds, lambda: os.kill(os.getpid(), signal.SIGINT)).start()


def test_ctrl_c_while_reading_stops_target_and_script_goes_on(recorder):
    """The target waits for input, the script waits in recvall: Ctrl-C ends the
    remote program, the recording finishes (killed by SIGHUP), recvall returns
    what came so far and the script continues. Nothing is fetched by itself."""
    p = recorder.process([binpath("stdin_mix", "64")])
    _ctrl_c_after(3)
    out = p.recvall(timeout=60)            # would block until timeout without Ctrl-C
    assert out.startswith(b"number?")
    assert os.path.exists(os.path.join(recorder.base, "runs", p.run_id))   # not fetched
    run = p.fetch()
    assert run.summary["reason"] == "killed" and run.summary["signo"] == 1
    assert run.summary["stop_requested"] is True
    assert not run.truncated
    assert_exact(run)
    io_log = [json.loads(line) for line in open(p.io_log)]
    assert any(e["d"] == "stop" for e in io_log)


def test_ctrl_c_with_interrupt_raise_is_plain_pwntools(tmp_path):
    rec = Recorder(None, runs=str(tmp_path / "runs"), base=str(tmp_path / "far"), interrupt="raise")
    p = rec.process([binpath("stdin_mix", "64")])
    _ctrl_c_after(3)
    with pytest.raises(KeyboardInterrupt):
        p.recvall(timeout=60)
    p.close()
