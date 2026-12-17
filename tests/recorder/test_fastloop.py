"""The C fast path (agent/fastloop.py) must record what the Python path records."""
import json
import os
import random
import shutil
import subprocess
import sys

import pytest

from .conftest import PWNREC, ROOT, binpath

sys.path.insert(0, str(ROOT / "pwnix" / "recorder" / "agent"))

import fastloop  # noqa: E402
from fastloop import FIELDS64, NAMES32, R_CONST, R_NEXTPC, U64  # noqa: E402
from memops import Memops  # noqa: E402

ASMS = [
    "mov DWORD PTR [rbp-0x14],eax", "mov rax,QWORD PTR [rip+0x2edc]", "mov BYTE PTR [rax+rdx*1-0x20],cl",
    "push rbp", "call 0x401136", "mov rax,QWORD PTR fs:0x28", "lea rax,[rbp-0x20]", "movzx eax,BYTE PTR [rax]",
    "mov DWORD PTR [rbx+rax*4+0x10],0x1", "mov eax,DWORD PTR [esp+eax*2]", "fxsave [rsp]", "mov eax,gs:0x14",
    "mov DWORD PTR [ebp-0xc],eax", "mov eax,DWORD PTR [ebx+eax*4-0x1f00]", "rep stos QWORD PTR es:[rdi],rax",
    "mov DWORD PTR [0x804a020],eax", "enter 0x10,0x0", "mov eax,DWORD PTR [r8d+0x4]", "movaps XMMWORD PTR [rsp+0x10],xmm0",
]


def test_committed_library_matches_source(tmp_path):
    """fastloop-x86_64.so is committed: it must be built from the current SRC
    (python3 pwnix/recorder/agent/fastloop.py; load() checks the source hash), and a rebuild
    here loads with the same hash. Bytes are not compared: another gcc makes other code."""
    fastloop.load()
    if shutil.which("gcc"):
        out = tmp_path / "again.so"
        fastloop.build(str(out))
        fastloop.load(str(out))


def evaluate(tpl, regs, next_pc, sp, is64, seg):
    """What fl_run computes from a template (same arithmetic, in Python)."""
    mask = U64 if is64 else 0xffffffff
    names = {v: k for k, v in NAMES32.items()}
    out = []
    for s, size, ts in tpl:
        if s == -1:
            out.append(((sp - 64) & mask, 64))
            continue
        a = 0
        for reg, sub, mul in ts:
            if reg == R_CONST:
                v = 1
            elif reg == R_NEXTPC:
                v = next_pc
            else:
                name = FIELDS64[reg] if is64 else names[FIELDS64[reg]]
                v = regs[name] & mask
                if sub:
                    v &= 0xffffffff
            a = (a + v * mul) & U64
        a &= mask
        if s in (1, 2):
            a = (a + seg[s]) & mask
        out.append((a, size))
    return out


@pytest.mark.parametrize("is64", [True, False])
def test_templates_give_the_same_candidates(is64):
    rnd = random.Random(1)
    names = (["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
              "r14", "r15", "rip"] if is64 else ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"])
    seg = {1: 0x7f0000001000 if is64 else 0xf7f00000, 2: 0x5000}
    m = Memops(is64, lambda s: seg[1] if s == "fs" else seg[2])
    n = 0
    for a in ASMS:
        tpl = m.template(a)
        if tpl is None:
            continue
        n += 1
        for _ in range(50):
            regs = {r: rnd.getrandbits(64 if is64 else 32) for r in names}
            sp, npc = regs["rsp" if is64 else "esp"], rnd.getrandbits(47)
            assert evaluate(tpl, regs, npc, sp, is64, seg) == m.candidates(a, regs, npc, sp), a
    assert n >= 8


def record(tmp_path, rid, binary, fast):
    env = dict(os.environ, PWNREC_FASTSTEP=fast)
    d = tmp_path / rid
    shutil.rmtree(d, ignore_errors=True)
    # ASLR off for both, so addresses match
    subprocess.run(["setarch", "-R", sys.executable, str(PWNREC), "run", "--runs", str(tmp_path), "--id", rid,
                    "--", binary], input=b"hello\n42\nworld\n" * 3, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env=env, timeout=600, check=False)
    with open(d / "summary.json") as f:
        summary = json.load(f)
    with open(d / "events.jsonl") as f:
        events = [e for e in map(json.loads, f) if e.get("t") != "kernel"]   # rseq: timing dependent
    return summary, events


@pytest.mark.parametrize("variant", ["static32", "static64"])
def test_fast_path_records_like_python(tmp_path, variant):
    """Same instructions, modes and events with the fast path on and off. Values may
    differ where the program reads random data (AT_RANDOM: canary, pointer guard)."""
    b = binpath("stdin_mix", variant)
    s0, e0 = record(tmp_path, "py", b, "0")
    s1, e1 = record(tmp_path, "c", b, "1")
    assert s1.get("fast_step") is True and s1.get("fast_calls", 0) > 10, s1
    assert s0.get("fast_step") is False
    assert s0["ticks"] == s1["ticks"] and len(e0) == len(e1)
    key = lambda e: (e.get("t"), e.get("i"), e.get("pc"), e.get("asm"), e.get("mode"))  # noqa: E731
    assert [key(e) for e in e0] == [key(e) for e in e1]
    same = sum(1 for x, y in zip(e0, e1) if x == y)
    assert same > 0.99 * len(e0)
    assert s1["unexplained_bytes"] == 0 and not any(e.get("t") == "verify" for e in e1)
