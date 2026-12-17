"""Recorder scenarios (SPEC section 3), each on i386 and amd64 where it applies."""
import os
import re
import subprocess

import pytest
from pwn import ELF, PTY, ROP, context, cyclic, cyclic_find, fmtstr_payload, p32, p64, process, shellcraft, asm

from .conftest import BINS, PWNREC, assert_exact, binpath

ARCHS = ["32", "64"]


def ctx(arch):
    context.clear(arch="i386" if arch == "32" else "amd64")
    context.log_level = "error"
    return p32 if arch == "32" else p64


# ------------------------------------------------------------------ stdin --
@pytest.mark.parametrize("arch", ARCHS)
def test_stdin_mix_newline_left_in_buffer(rec, arch):
    """scanf("%d") leaves '\\n' buffered; the following fgets eats it."""
    r = rec(binpath("stdin_mix", arch))
    r.io.send(b"42\nbob\n")
    out = r.io.recvall(timeout=30)
    assert b"n=42 name=[\n]" in out
    run = r.finish()
    assert run.summary["reason"] == "exit" and run.summary["code"] == 0
    scanf = [c for c in run.calls() if "scanf" in c["name"]]
    assert scanf and bytes.fromhex(scanf[0]["stdin"]).startswith(b"\n")
    fgets = run.calls("fgets")
    assert fgets and bytes.fromhex(fgets[0]["stdin"]) == bytes.fromhex(scanf[0]["stdin"])[1:]
    assert run.stdin_bytes() == b"42\nbob\n"
    assert b"n=42" in run.stdout_bytes()
    v = assert_exact(run)
    assert v["final"] == "identical"


@pytest.mark.parametrize("variant", ["pie32", "pie64", "static32", "static64"])
def test_link_variants_behave_as_native(rec, variant):
    """PIE + exec stack: the guard covers code and stack, so guard_off makes two
    injections in a row; writing pc in the first left gdb on an outer frame and
    the second saved/restored the caller's registers (i386: crash in _dl_fini).
    static: no library holds a syscall instruction for the guard -> stepping."""
    b = binpath("stdin_mix", variant)
    native = subprocess.run([b], input=b"42\nbob\n", capture_output=True)
    r = rec(b)
    r.io.send(b"42\nbob\n")
    out = r.io.recvall(timeout=60)
    assert out == native.stdout
    run = r.finish()
    assert run.summary["reason"] == "exit" and run.summary["code"] == native.returncode == 0
    if variant == "static32":           # amd64 static code never enters the vdso
        assert run.summary["lib_mode"].startswith("step: no syscall")
    assert_exact(run)


@pytest.mark.parametrize("arch", ARCHS)
def test_mapped_files_identified_and_tls_base_recorded(rec, arch):
    """`file` events name every mapped file with its sha256/build-id, so the
    Analyzer can fetch the program and libc later and check they are the ones
    that ran. The TLS base (tcache pointer, canary) is in the registers: amd64
    fs_base through gdb, i386 gs_base through the ptrace slot."""
    import hashlib
    b = binpath("stdin_mix", arch)
    r = rec(b)
    r.io.send(b"42\nbob\n")
    r.io.recvall(timeout=60)
    run = r.finish()
    files = {e["path"]: e for e in run.of("file")}
    libc = _libc(run)
    for p in (os.path.realpath(b), libc):
        e = next(v for k, v in files.items() if os.path.realpath(k) == p)
        with open(p, "rb") as f:
            assert e["sha256"] == hashlib.sha256(f.read()).hexdigest()
        assert len(e.get("build_id", "")) == 40
    tls = "fs_base" if arch == "64" else "gs_base"
    bases = {e["r"][tls] for e in run.of("call") + run.of("step") if tls in e.get("r", {})}
    assert any(bases), "TLS base never recorded"


@pytest.mark.parametrize("variant", ["static32", "static64"])
def test_every_step_write_recorded(rec, variant):
    """PWNREC_BENCH=memcheck diffs all memory around every step. Static libc
    runs as program code: cpuid under a hypervisor (lost single-step trap),
    rseq registered from program code, i386 `mov gs:imm,reg` were all missed."""
    r = rec(binpath("stdin_mix", variant), env=dict(os.environ, PWNREC_BENCH="memcheck"))
    r.io.send(b"42\nbob\n")
    r.io.recvall(timeout=120)
    run = r.finish(timeout=300)
    log = open(os.path.join(str(r.run_dir), "agent.log")).read()
    assert "MEMCHECK" not in log, log[log.find("MEMCHECK"):][:600]
    assert "lost_traps" not in run.summary


def test_detached_target_exit_status_passed_through(rec):
    """Past --max-steps gdb detaches; pwnrec still exits with the program's status."""
    r = rec("/bin/sh", args=("-c", "echo hi; exit 3"), opts=("--max-steps", "50"))
    assert r.io.recvall(timeout=60) == b"hi\n"
    run = r.finish()
    assert run.summary["reason"] == "limit"
    assert r.io.poll() == 3


# --------------------------------------------------------------- bof/ret --
@pytest.mark.parametrize("arch", ARCHS)
def test_bof_ret_crash_then_win(rec, arch):
    pk = ctx(arch)
    w = 4 if arch == "32" else 8
    # 1) crash with a cyclic pattern; read the faulting return address from the recording
    r = rec(binpath("bof_ret", arch))
    r.io.sendline(cyclic(200, n=w))
    r.io.recvall(timeout=30)
    run = r.finish()
    assert run.summary["reason"] == "crash" and run.summary["sig"] == "SIGSEGV"
    assert r.io.poll() == -11                      # pwnrec dies like the target
    end = run.end
    if arch == "32":
        off = cyclic_find(end["regs"]["eip"], n=4)
    else:   # non-canonical address: `ret` faults with the value still at [rsp]
        val = run.replay().read(end["regs"]["rsp"], 8)
        off = cyclic_find(val, n=8)
    assert 0 < off < 200
    # the bytes that hijacked control were written by gets()
    writers = [c for c in run.calls("gets") if c.get("m")]
    assert writers
    assert_exact(run)
    # 2) real exploit
    win = ELF(binpath("bof_ret", arch), checksec=False).symbols["win"]
    r = rec(binpath("bof_ret", arch))
    r.io.sendline(b"A" * off + pk(win))
    assert b"WIN" in r.io.recvall(timeout=30)
    run = r.finish()
    assert run.summary["reason"] == "exit" and run.summary["code"] == 0
    assert any(s["pc"] == win for s in run.steps())
    assert_exact(run)


# ------------------------------------------------------------------ pivot --
@pytest.mark.parametrize("arch", ARCHS)
def test_pivot_saved_frame_pointer_two_leave_ret(rec, arch):
    """Midterm pattern: overwrite only saved ebp/rbp; two leave;ret move sp into buf."""
    pk = ctx(arch)
    w = 4 if arch == "32" else 8
    win = ELF(binpath("pivot", arch), checksec=False).symbols["win"]
    r = rec(binpath("pivot", arch))
    line = r.io.recvline().split()
    buf, n = int(line[0].split(b"=")[1], 16), int(line[1].split(b"=")[1])
    payload = (pk(0xdeadbeef) + pk(win)).ljust(n, b"P") + pk(buf)
    r.io.send(payload)
    assert b"WIN" in r.io.recvall(timeout=30)
    run = r.finish()
    assert run.summary["reason"] == "exit"
    sp = "esp" if arch == "32" else "rsp"
    leaves = [s for s in run.steps("user") if s["asm"].startswith("leave")]
    assert len(leaves) >= 2
    # after the second leave, sp sits inside buf (pivoted)
    second = leaves[1]
    assert buf <= second["r"][sp] < buf + n
    rets = [s for s in run.steps("user") if s["asm"].startswith("ret") and s["i"] > second["i"]]
    assert rets and rets[0]["r"]["eip" if arch == "32" else "rip"] == win
    # the read() that planted the fake frame is on record with exact bytes
    rd = run.calls("read")[0]
    assert any(bytes.fromhex(s["data"]) == payload for s in rd["sys"] if "data" in s)
    assert_exact(run)


# --------------------------------------------------------------- rop/libc --
def _libc(run):
    m = next(m for m in run.of("maps")[-1]["maps"] if "libc" in m["path"])
    return m["path"]


@pytest.mark.parametrize("arch", ARCHS)
def test_rop_through_libc_gadgets_is_stepped(rec, arch):
    pk = ctx(arch)
    exe = ELF(binpath("rop_libc", arch), checksec=False)
    r = rec(binpath("rop_libc", arch))
    line = r.io.recvline().split()
    leak, off = int(line[0].split(b"=")[1], 16), int(line[1].split(b"=")[1])
    libc = ELF(exe.libc.path, checksec=False)
    libc.address = leak - libc.symbols["puts"]
    binsh = next(libc.search(b"/bin/sh\x00"))
    if arch == "64":
        # a fresh gadget cache: pwntools cannot read back its own cache of libc (safeeval refuses
        # the big dict literal with "opcode EXTENDED_ARG not allowed"), so a second run would fail
        import tempfile
        with tempfile.TemporaryDirectory() as d, context.local(cache_dir=d):
            rop = ROP(libc)
        pop_rdi = rop.find_gadget(["pop rdi", "ret"]).address
        ret = rop.find_gadget(["ret"]).address
        chain = [pop_rdi, binsh, ret, libc.symbols["system"], pop_rdi, 7, libc.symbols["exit"]]
    else:
        chain = [libc.symbols["system"], libc.symbols["exit"], binsh, 7]
    payload = b"A" * off + b"".join(pk(x) for x in chain)
    r.io.send(payload)
    r.io.sendline(b"echo PWNED; exit")
    out = r.io.recvall(timeout=60)
    assert b"PWNED" in out
    run = r.finish()
    assert run.summary["reason"] == "exit" and run.summary["code"] == 7
    # every return unit inside libc is its own tick: gadgets, system, exit
    rop_calls = [c for c in run.calls() if c.get("mode") == "rop"]
    assert any(c["name"].startswith("system") for c in rop_calls)
    assert any(c["name"].startswith("exit") for c in rop_calls)
    if arch == "64":
        chain_pcs = [c["pc"] for c in rop_calls]
        assert pop_rdi in chain_pcs and ret in chain_pcs
        # in chain order: pop rdi -> ret -> system -> pop rdi -> exit
        k = chain_pcs.index(pop_rdi)
        assert chain_pcs[k:k + 5] == [pop_rdi, ret, libc.symbols["system"], pop_rdi,
                                      libc.symbols["exit"]], [hex(x) for x in chain_pcs]
        # the gadget tick shows what it did: rdi = "/bin/sh"
        g = next(c for c in rop_calls if c["pc"] == pop_rdi)
        assert g["r"]["rdi"] == binsh
    assert_exact(run)


# -------------------------------------------------------------------- fsb --
@pytest.mark.parametrize("arch", ARCHS)
def test_fsb_percent_n_write_recorded(rec, arch):
    ctx(arch)
    w = 4 if arch == "32" else 8
    # find the format offset from a probe run's output
    r = rec(binpath("fsb", arch))
    target = int(r.io.recvline().split(b"=")[1], 16)
    marker = b"AAAA" if w == 4 else b"AAAAAAAA"
    r.io.sendline(marker + b"|%p" * 30)
    out = r.io.recvall(timeout=30)
    vals = out.split(b"\n")[0].split(b"|")[1:]
    pat = "0x" + marker.hex()
    off = 1 + [v.decode() for v in vals].index(pat)
    r.finish()
    r = rec(binpath("fsb", arch))
    target = int(r.io.recvline().split(b"=")[1], 16)
    r.io.sendline(fmtstr_payload(off, {target: 1337}, write_size="short"))
    out = r.io.recvall(timeout=30)
    assert b"target=1337" in out
    run = r.finish()
    pf = [c for c in run.calls("printf") if any(m[0] <= target < m[0] + len(m[2]) // 2 for m in c.get("m", []))]
    assert pf, "the %n write into target must be on record"
    assert_exact(run)


# ------------------------------------------------------------------- heap --
@pytest.mark.parametrize("arch", ARCHS)
def test_heap_calls_and_uaf_write(rec, arch):
    pk = ctx(arch)
    r = rec(binpath("heap", arch))
    r.io.send(pk(0)[:8].ljust(8, b"\0"))
    r.io.recvall(timeout=30)
    run = r.finish()
    mallocs = run.calls("malloc")
    frees = run.calls("free")
    assert len(mallocs) >= 2 and len(frees) == 2
    b = mallocs[1]["retval"]
    rd = run.calls("read")[0]
    assert rd["args"][1] == b
    assert any(m[0] == b for m in rd.get("m", [])) or rd.get("sys")
    assert run.summary["reason"] in ("exit", "crash")
    assert_exact(run)


# ------------------------------------------------------------ argv layout --
@pytest.mark.parametrize("arch", ARCHS)
def test_launch_layout_identical_to_plain_run(rec, arch, tmp_path):
    """Binary argv bytes, a symlinked path, an exact env: the recorded process must
    see argv/env at exactly the addresses a plain execve gives (ASLR off)."""
    link = tmp_path / ("ln_%s" % arch)
    os.symlink(binpath("argv_payload", arch), link)
    arg1 = bytes(range(1, 256))[:120]
    argv = [str(link).encode(), arg1, b"two words", b""]
    env = {b"A": b"1", b"B": b"\xff\xfe\x20x"}
    plain = process(argv, executable=str(link), env=env, aslr=False, cwd=str(tmp_path))
    want = plain.recvall(timeout=10)
    plain.wait()
    opts = ["--aslr", "off", "--argv-hex", ",".join(a.hex() for a in argv),
            "--env-hex", ",".join((k + b"=" + v).hex() for k, v in env.items()),
            "--exe", str(link)]
    r = rec(str(link), opts=opts, cwd=str(tmp_path))
    got = r.io.recvall(timeout=30)
    run = r.finish()
    assert got == want, (got, want)
    assert bytes.fromhex(run.meta["path"]) == str(link).encode()     # symlink kept
    launch = run.of("launch")[0]
    assert launch["argc"] == 4
    assert_exact(run)


# ------------------------------------------------------------------ alarm --
def test_alarm_suppressed_while_recording(rec):
    r = rec(binpath("alarm", "64"))
    out = r.io.recvall(timeout=120)
    run = r.finish(timeout=120)
    assert b"done" in out, out
    assert any(s["sig"] == "SIGALRM" and s["action"] == "suppressed" for s in run.of("signal"))
    assert_exact(run)


# ------------------------------------------------------------------- fork --
@pytest.mark.parametrize("arch", ARCHS)
def test_fork_parent_recorded_child_runs(rec, arch):
    r = rec(binpath("fork", arch))
    out = r.io.recvall(timeout=30)
    run = r.finish()
    assert b"child" in out and b"child exit 3" in out
    assert run.calls("fork") and run.calls("fork")[0]["retval"] > 0
    assert_exact(run)


# -------------------------------------------------------------- shellcode --
@pytest.mark.parametrize("arch", ARCHS)
def test_shellcode_exec_shell_then_interactive(rec, arch):
    ctx(arch)
    r = rec(binpath("shellcode", arch))
    r.io.recvline()
    r.io.send(asm(shellcraft.sh()).ljust(256, b"\x90"))
    r.io.sendline(b"echo SHELL_OK; exit")
    out = r.io.recvall(timeout=30)
    assert b"SHELL_OK" in out
    run = r.finish()
    assert run.summary["reason"] == "exec"
    assert run.steps("shellcode")
    assert any(e["t"] == "syscall" and e["name"] == "execve" for e in run.ticks)
    assert_exact(run)


# -------------------------------------------------------------------- tty --
@pytest.mark.parametrize("arch", ARCHS)
def test_tty_stdin_raw_mode_like_ssh_process(rec, arch):
    """ssh.process() gives the target a pty in raw mode: the recorder must hand the
    terminal over (foreground) so the target can read it, and see the same bytes."""
    r = rec(binpath("stdin_mix", arch), stdin=PTY, stdout=PTY, raw=True)
    r.io.send(b"42\nbob\n")
    out = r.io.recvall(timeout=30)
    assert b"n=42 name=[\n]" in out, out
    run = r.finish()
    assert run.summary["reason"] == "exit"
    assert run.meta["stdin"] == "tty"
    assert run.stdin_bytes().startswith(b"42\n")
    assert_exact(run)


def test_speed_user_code_steps_per_second(rec):
    r = rec(binpath("alarm", "64"))
    r.io.recvall(timeout=120)
    run = r.finish(timeout=120)
    rate = run.summary["steps"] / max(run.summary["seconds"], 1e-6)
    print("steps=%d seconds=%.2f rate=%.0f/s" % (run.summary["steps"], run.summary["seconds"], rate))
    assert run.summary["steps"] > 2000
    assert rate > 300


def test_tty_hangup_while_waiting_still_finishes_recording(rec):
    """ssh closed mid-run: the target gets SIGHUP, the recording must still end
    cleanly (summary + end event), not vanish with gdb."""
    import json
    import time
    r = rec(binpath("stdin_mix", "64"), stdin=PTY, stdout=PTY, raw=True)
    r.io.recvuntil(b"number?")
    time.sleep(0.5)                     # target is blocked in read()
    r.io.close()                        # pty master closed = hangup
    summ = r.run_dir / "summary.json"
    t0 = time.time()
    while not summ.exists() and time.time() - t0 < 30:
        time.sleep(0.1)
    s = json.loads(summ.read_text())
    assert s["reason"] == "killed" and s["signo"] == 1, s
    from pwnix.recorder import RunDir
    run = RunDir(str(r.run_dir))
    assert run.end["reason"] == "killed"
    assert any(e["sig"] == "SIGHUP" for e in run.of("signal"))


@pytest.mark.parametrize("signo", [9, 15])
def test_recorder_killed_ends_target_and_gdb(rec, signo):
    """pwnrec killed (a pwntools script's close() sends SIGKILL; kill sends SIGTERM) while the
    target waits: the target and gdb must not run on, and the run still gets its summary."""
    import json
    import signal
    import time
    r = rec(binpath("stdin_mix", "64"))
    r.io.recvuntil(b"number?")
    time.sleep(0.5)                     # target is blocked in read()
    tpid = json.loads((r.run_dir / "meta.json").read_text())["pid"]
    gdbs = [p for p in os.listdir("/proc") if p.isdigit() and _cmdline(p).find(str(r.run_dir)) >= 0
            and "gdb" in _cmdline(p)]
    os.kill(r.io.pid, signo)
    summ = r.run_dir / "summary.json"
    t0 = time.time()
    while (not summ.exists() or os.path.exists("/proc/%d" % tpid)
           or any(os.path.exists("/proc/" + g) and _state(g) != "Z" for g in gdbs)) and time.time() - t0 < 20:
        time.sleep(0.1)
    assert summ.exists(), "no summary"
    assert not os.path.exists("/proc/%d" % tpid) or _state(str(tpid)) == "Z", "target still running"
    assert gdbs and all(not os.path.exists("/proc/" + g) or _state(g) == "Z" for g in gdbs), "gdb still running"
    assert json.loads(summ.read_text())["reason"] == "killed"
    r.io.close()


def _cmdline(pid):
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            return f.read().replace(b"\0", b" ").decode("latin-1")
    except OSError:
        return ""


def _state(pid):
    try:
        with open("/proc/%s/stat" % pid) as f:
            return f.read().split(") ", 1)[1][:1]
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Library code leaving to program code other than by returning to its caller.
# Library stretches run unrecorded (one tick per return unit), so each of these
# must hand control back to instruction-level recording at the right place.

def _escape(rec, arch, mode):
    r = rec(binpath("escape", arch), [mode])
    out = r.io.recvall(timeout=60)
    run = r.finish()
    addrs = {k: int(v, 16) for k, v in re.findall(rb"(\w+)=(0x[0-9a-f]+)", out)
             for k in [k.decode()]}
    assert run.end["reason"] in ("exit", "crash"), run.end
    assert run.summary.get("unexplained_bytes", 0) == 0
    assert_exact(run)
    return run, out, addrs


def _stepped(run, pc):
    return [s for s in run.steps() if s["pc"] == pc]


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_lib_return_address_overwritten(rec, arch):
    """memcpy overwrites its own return address (as an FSB on printf's would):
    the 'return' goes to win, which must be recorded instruction by instruction."""
    run, out, a = _escape(rec, arch, "ret")
    assert b"WIN" in out and run.end["code"] == 7
    assert _stepped(run, a["win"])
    mc = [c for c in run.calls() if c["name"].startswith("memcpy")]
    assert mc and mc[-1]["kind"] == "jump"


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_qsort_callback(rec, arch):
    run, out, a = _escape(rec, arch, "qsort")
    assert b"calls=7" in out
    assert len(_stepped(run, a["cmp"])) == 7          # every comparator call recorded
    q = [c for c in run.calls() if c["name"].startswith("qsort")]
    assert q[0]["entry"] == "call" and q[-1]["kind"] == "return"
    assert all(c["entry"] == "callback_return" for c in q[1:])


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_atexit_handler(rec, arch):
    run, out, a = _escape(rec, arch, "atexit")
    assert b"HANDLER" in out
    assert _stepped(run, a["handler"])


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_longjmp(rec, arch):
    run, out, a = _escape(rec, arch, "longjmp")
    assert b"setjmp=5" in out and run.end["code"] == 5
    lj = [c for c in run.calls() if c["name"].startswith("longjmp")]
    assert lj and lj[0]["kind"] == "jump"
    # main's code after setjmp ran twice, both recorded
    printf_calls = [c for c in run.calls() if c["name"].startswith("printf")]
    assert len(printf_calls) == 3


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_signal_handler_during_libc(rec, arch):
    run, out, a = _escape(rec, arch, "signal")
    assert b"SIG\nafter" in out
    assert _stepped(run, a["on_sig"])
    assert any(c["entry"] == "sigreturn" for c in run.calls())


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_mprotect_then_shellcode(rec, arch):
    """mprotect 'returns' into the page it just made executable."""
    run, out, a = _escape(rec, arch, "mprotect")
    assert run.end["code"] == 42
    sc = [s for s in run.steps() if a["sc"] <= s["pc"] < a["sc"] + 12]
    assert len(sc) == 2 and all(s["mode"] == "shellcode" for s in sc)
    last = [e for e in run.events if e["t"] == "syscall"][-1]
    assert last["pc"] == a["sc"] + 10 and last["name"] == "exit" and last["args"][0] == 42
    mp = [c for c in run.calls() if c["name"].startswith("mprotect")]
    assert mp and mp[-1]["mode"] == "rop" and mp[-1]["entry"] == "jmp"


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_raw_fork_child_not_guarded(rec, arch):
    """syscall(SYS_fork) from inside libc: the child must not inherit the guard."""
    run, out, a = _escape(rec, arch, "rawfork")
    assert b"child\n" in out and b"child exit 3" in out


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_program_reads_its_maps(rec, arch):
    """The program must see its real permissions: the recorder steps libraries
    from then on instead of guarding."""
    run, out, a = _escape(rec, arch, "maps")
    assert b"r-xp" in out
    assert any(e["t"] == "mode" and e["lib"] == "step" for e in run.events)
    # cut rule in step mode: ordinary returns are not mistaken for ROP
    assert not [c for c in run.calls() if c.get("mode") == "rop"]


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_seccomp_falls_back_to_stepping(rec, arch):
    run, out, a = _escape(rec, arch, "seccomp")
    assert b"after seccomp 1 2" in out
    assert any(e["t"] == "mode" and e["lib"] == "step" for e in run.events)
    assert len(_stepped(run, a["cmp"])) >= 1


@pytest.mark.parametrize("arch", ["32", "64"])
def test_escape_program_mprotects_its_own_code(rec, arch):
    """mprotect(text, RWX) while the recorder has text non-executable: the
    program's permissions are kept (and recorded), and code is still caught."""
    run, out, a = _escape(rec, arch, "mprotect_text")
    assert b"mprotect=0" in out and b"WIN" in out
    assert _stepped(run, a["win"])
    page = a["win"] & ~0xfff
    after = [e for e in run.events if e["t"] == "maps" and e["i"] > 0]
    assert after and any(m["lo"] <= page < m["hi"] and m["perm"].startswith("rwx")
                         for m in after[-1]["maps"])
