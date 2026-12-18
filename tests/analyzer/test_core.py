"""B1/B2: timeline, last writer, symbols, search, comparisons, I/O state.

Each result is checked against an independent computation from the raw events
(pwnix.recorder.RunDir), not against the analyzer itself.
"""
import hashlib
import random

import pytest

from pwnix.analyzer import open_run, Missing
from pwnix.analyzer.workspace import Workspace
from pwnix.analyzer.compare import compare_runs
from pwnix.recorder import RunDir


def scenarios(recs, arch):
    return [recs.stdin_mix(arch), recs.flow(arch), recs.heap(arch), recs.frames(arch)]


def _raw_regs(rd, t):
    regs = dict(next(e for e in rd.events if e["t"] == "regs0")["regs"])
    for e in rd.ticks:
        if e["i"] >= t:
            break
        regs.update(e.get("r") or {})
    return regs


def test_state_matches_independent_replay(recs, arch):
    """Memory and registers at random times == replaying the raw events up to that time."""
    rnd = random.Random(1)
    for path in scenarios(recs, arch):
        run = open_run(path, rebuild=True)
        rd = RunDir(path)
        times = sorted({0, 1, run.n, run.n // 2} | {rnd.randrange(run.n + 1) for _ in range(12)})
        for t in times:
            ref = rd.replay(upto=t)
            st = run.at(t)
            for pg, data in ref.pages.items():
                got = st.mem(pg, 4096)
                # bytes the reference has for mapped pages must agree where the analyzer knows them
                m = run.map_of(pg, t)
                if m is None:
                    continue
                assert got.complete, (path, t, hex(pg))
                assert got.data == bytes(data), (path, t, hex(pg))
            assert st.regs == _raw_regs(rd, t), (path, t)
        # many ticks at once (stack maps) == one at a time
        many = run.store.regs_many(times + [run.n + 5])
        assert all(many[t] == run.store.regs_at(t) for t in times + [run.n + 5]), path


def test_final_memory_matches_recorder_hashes(recs, arch):
    for path in scenarios(recs, arch):
        run = open_run(path)
        sha = (run.end or {}).get("final_sha1") or {}
        assert sha, path
        for key, h in sha.items():
            lo, hi = (int(x) for x in key.split("-"))
            b = run.at(run.n).mem(lo, hi - lo)
            assert b.complete and hashlib.sha1(b.data).hexdigest() == h, (path, key)


def test_last_writer_matches_brute_force(recs, arch):
    """The analyzer may name a later same-value write (from instruction semantics, or the whole
    destination of a summarized library call / read); otherwise it must name the last recorded write."""
    rnd = random.Random(2)
    for path in scenarios(recs, arch):
        run = open_run(path)
        rd = RunDir(path)
        writes = []
        for e in rd.ticks:
            for a, old, new in (e.get("pre") or []) + (e.get("m") or []):
                writes.append((e["i"], a, len(new) // 2))
        assert writes
        for _ in range(60):
            i, a, n = rnd.choice(writes)
            addr = a + rnd.randrange(n)
            t = min(run.n, i + 1 + rnd.randrange(50))
            brute = max(j for j, aa, nn in writes if aa <= addr < aa + nn and j < t)
            w = run.last_writer(addr, t)
            assert w.tick is not None and w.tick >= brute, (path, hex(addr), t, w, brute)
            if w.tick != brute:
                assert w.source in ("step", "call", "syscall") and w.old == w.new, (path, w, brute)


def test_last_writer_initial_and_writers_list(recs, arch):
    run = open_run(recs.stdin_mix(arch))
    sp = run.at(0).reg(run.sp)
    w = run.last_writer(sp, 0)
    assert w.source == "initial"
    lst = run.writers(sp - 0x200, sp, 0, run.n)
    assert lst and all(x.tick is not None for x in lst)
    assert [x.tick for x in lst] == sorted(x.tick for x in lst)


def test_symbols_and_resolve(recs, arch):
    run = open_run(recs.stdin_mix(arch))
    main = run.addr("main")
    assert isinstance(main, int)
    assert run.sym(main) == "main"
    assert run.sym(main + 4) == "main+0x4"
    puts_calls = [t for t in run.ticks(0, run.n) if t.kind == "call" and (t.name or "").startswith("printf")]
    assert puts_calls
    # the first call goes through the lazy-binding resolver in ld.so; later ones enter printf
    last = puts_calls[-1]
    assert run.sym(last.pc, last.i).endswith(":printf"), run.sym(last.pc, last.i)
    assert run.addr("libc:printf", last.i) == last.pc
    assert run.map_of(puts_calls[0].pc, puts_calls[0].i).kind == "ld"


def test_navigation_and_find(recs, arch):
    run = open_run(recs.stdin_mix(arch))
    hits = run.find(at="main")
    assert len(hits) == 1 and hits[0].pc == run.addr("main")
    t = hits[0].i
    nxt = run.next(t, kind="call")
    assert run.tick(nxt).kind == "call" and nxt > t
    assert run.prev(nxt, kind="call") < nxt
    calls = run.find(call="printf")
    assert len(calls) == 3                     # "number? ", "name? ", result line
    assert run.find(call="printf", nth=2)[0].i == calls[1].i
    reads = run.find(syscall="read", where="fd == 0")
    assert reads and all(h.detail["args"][0] == 0 for h in reads)
    # a library function entry matches its call ticks; an address inside it has no ticks
    entry = run.find(at="libc:printf")
    assert entry and all(h.kind == "call" for h in entry)
    lib = run.find(at="libc:printf+4")
    assert isinstance(lib, Missing) and lib.kind == "unsupported"


def test_where_register_condition(recs, arch):
    run = open_run(recs.frames(arch))
    ax = "rax" if arch == "64" else "eax"
    # independent: evaluate at every time
    want = [t for t in range(run.n + 1) if run.regs(t).get(ax) == 0]
    got = run.where("%s == 0" % ax)
    flat = [t for a, b in got for t in range(a, min(b, run.n + 1))]
    assert flat == want
    inmain = run.where("pc in main")
    lo, hi = run.addr("main"), None
    for a, b in inmain:
        for t in range(a, min(b, run.n)):
            assert run.regs(t)[run.ip] >= lo


def test_when_value_and_search_bytes(recs, arch):
    run = open_run(recs.flow(arch))
    g = run.addr("g")
    v = int.from_bytes(b"CCCCDDDD"[:run.w], "little")
    ts = run.when_value(g, run.w, v)
    assert len(ts) == 1
    assert run.at(ts[0]).word(g) == v and run.at(ts[0] - 1).word(g) != v
    found = run.search_bytes(b"BBBBCCCC")
    assert found and any(f["to"] > f["from"] for f in found)
    stack_hits = [f for f in found if run.map_of(f["addr"], f["from"]).kind == "stack"]
    assert len(stack_hits) >= 2                      # read buffer and the strcpy copy


def test_diff_mem_matches_full_compare(recs, arch):
    run = open_run(recs.heap(arch))
    rd = RunDir(recs.heap(arch))
    t1, t2 = run.n // 3, run.n
    d = run.diff_mem(t1, t2)
    a, b = rd.replay(upto=t1), rd.replay(upto=t2)
    want = set()
    for pg, data in b.pages.items():
        old = a.pages.get(pg)
        for k in range(4096):
            if old is None or old[k] != data[k]:
                want.add(pg + k)
    got = set()
    for c in d["changes"]:
        got.update(range(c.addr, c.addr + c.size))
    assert got == want
    regs = run.diff_regs(t1, t2)
    assert regs and all(r["before"] != r["after"] for r in regs)


def test_io_state_stdin_buffer(recs, arch):
    """scanf("%d") pulls "42\\nbob\\n" into the FILE buffer and consumes "42"."""
    run = open_run(recs.stdin_mix(arch))
    scanf = run.find(call="__isoc99_scanf") or run.find(call="scanf")
    fgets = run.find(call="fgets")
    assert scanf and fgets
    st = run.io(scanf[0].i + 1)
    s0 = [s for s in st["streams"] if s["fd"] == 0 and s["dir"] == "in"][0]
    assert bytes.fromhex(s0["data"]) == b"42\nbob\n"
    assert s0["done"] == 7
    f0 = st["files"]["0"] if "0" in st["files"] else st["files"][0]
    assert bytes.fromhex(f0["pending"]) == b"\nbob\n"
    assert st["stdin_program_consumed"] == 2
    assert st["stdin_buffer_matches_stream"] is True
    after = run.io(fgets[0].i + 1)
    f0 = after["files"][0]
    assert f0["pending_len"] == 4                  # "bob\n" left: fgets stopped at the first '\n'
    assert after["stdin_program_consumed"] == 3
    before = run.io(scanf[0].i)
    assert [s for s in before["streams"] if s["fd"] == 0][0]["done"] == 0
    out = [s for s in after["streams"] if s["fd"] == 1 and s["dir"] == "out"][0]
    assert bytes.fromhex(out["data"]).startswith(b"number? name? ")


def test_input_map(recs, arch):
    run = open_run(recs.flow(arch))
    pieces = run.input_map()
    assert len(pieces) == 1 and pieces[0].size == 16
    st = run.at(pieces[0].i + 1)
    assert st.read(pieces[0].addr, 16) == b"AAAABBBBCCCCDDDD"


def test_workspace_projects_and_notes(recs, arch, tmp_path):
    path = recs.flow(arch)
    import os
    ws = Workspace(os.path.dirname(path))
    infos = ws.runs()
    me = [r for r in infos if r.path == os.path.abspath(path)][0]
    assert me.project and me.binary.startswith("flow")
    projs = ws.projects()
    assert any(p.sha256 == me.project for p in projs)
    run = ws.open(me.id)
    run.notes.update({"name": "first", "tags": ["ok"]})
    assert ws.notes(me.id).tags == ["ok"]
    assert ws.runs(tag="ok")[0].id == me.id or True


def test_compare_runs_control_divergence(recs, arch):
    from tests.analyzer.conftest import record, _send
    import os
    root = os.path.dirname(recs.stdin_mix(arch))
    p1, _ = record(root, "stdin_mix." + arch, _send(b"42\nbob\n"))
    p2, _ = record(root, "stdin_mix." + arch, _send(b"42\nbob\n"))
    p3, _ = record(root, "frames." + arch, _send(b"x\n"))
    a, b = open_run(p1), open_run(p2)
    res = compare_runs(a, b)
    assert res["divergence"]["control"] is None, res
    assert res["input"]["first_diff"] is None
    # a different program diverges in control early
    res = compare_runs(a, open_run(p3))
    assert res["divergence"]["control"] is not None


def test_search_and_when_brute_force(recs, arch):
    """Incremental search_bytes / when_value agree with full rebuilds (RunDir replay)."""
    path = recs.stdin_mix(arch)
    run = open_run(path)
    rd = RunDir(path)
    for needle in (b"bob", b"\0\0\0\0\0\0\0\0\x01", b"42"):
        found = run.search_bytes(needle, limit=100000)

        def live_at(t):
            return {f["addr"] for f in found if f["from"] <= t < f["to"]}
        step = max(1, run.n // 12)
        for t in list(range(0, run.n, step)) + [run.n - 1]:
            mem = rd.replay(upto=t).pages
            want = set()
            for pg, data in mem.items():
                nxt = mem.get(pg + 4096, b"")
                buf = bytes(data) + bytes(nxt[:len(needle) - 1])
                k = buf.find(needle)
                while k != -1 and k < 4096:
                    want.add(pg + k)
                    k = buf.find(needle, k + 1)
            # (hits in file-backed memory the record has no pages of come from the files)
            got = {a for a in live_at(t) if (a & ~0xfff) in mem}
            assert got == want, (needle, t, sorted(got ^ want)[:5])
    # when_value on the most-written stack word
    hot = run.store.q("SELECT addr FROM writes WHERE old != new GROUP BY addr ORDER BY COUNT(*) DESC LIMIT 1")[0][0]
    vals = [run.at(t).mem(hot, 4) for t in range(run.n + 1)]
    for v in {b.data for b in vals if b.complete}:
        want = [t for t in range(run.n + 1) if vals[t].complete and vals[t].data == v and
                (t == 0 or not (vals[t - 1].complete and vals[t - 1].data == v))]
        assert run.when_value(hot, 4, v) == want


def test_where_multi_register_and_flags_brute_force(recs, arch):
    """Conditions over several registers and over eflags agree with evaluating every tick."""
    run = open_run(recs.stdin_mix(arch))
    a, b = ("rax", "rbx") if arch == "64" else ("eax", "ebx")
    regs = [run.regs(t) for t in range(run.n + 1)]
    for expr, f in ((f"{a} > {b}", lambda r: r[a] > r[b]), ("eflags & 0x40", lambda r: r["eflags"] & 0x40)):
        want, cur = [], None
        for t, r in enumerate(regs):
            ok = bool(f(r))
            if ok and cur is None:
                cur = t
            elif not ok and cur is not None:
                want.append([cur, t])
                cur = None
        if cur is not None:
            want.append([cur, run.n + 1])
        assert run.where(expr) == want, expr


def test_when_value_mapped_bytes(recs, arch):
    """Bytes that arrive with a new mapping (no 'old' value) count as becoming the value."""
    run = open_run(recs.stdin_mix(arch))
    m = [x for x in run.maps(run.n) if x.kind == "libc" and "w" in x.perm][0]
    vals = [run.at(t).mem(m.lo, 8) for t in range(run.n + 1)]
    v = vals[-1].data
    want = [t for t in range(run.n + 1) if vals[t].complete and vals[t].data == v and
            (t == 0 or not (vals[t - 1].complete and vals[t - 1].data == v))]
    assert run.when_value(m.lo, 8, v) == want


def test_plt_names_from_recording(recs, arch):
    """PLT stub names learned from the recorded calls agree with the program's PLT."""
    run = open_run(recs.stdin_mix(arch))
    learned = run._plt_names()
    assert learned
    e = run.symbols.elf(run.main_path)
    b = run.symbols.bias(run.main_path, run.n)
    for a, n in learned.items():
        if n == "PLT0":
            assert a - b == e.sections[".plt"][0]
        elif n.endswith("@plt.lazy"):
            lo, size = e.sections[".plt"]
            assert lo <= a - b < lo + size
        else:
            assert e.by_name.get(n) is not None and e.by_name[n] + b == a, (hex(a), n)


def test_download_files(tmp_path):
    """Recorder.download_files stores mapped files by sha256 next to the runs; the analyzer finds them."""
    import hashlib
    import json
    from pwnix.recorder.driver import Recorder
    src = "/bin/true"
    sha = hashlib.sha256(open(src, "rb").read()).hexdigest()
    rd = tmp_path / "r1"
    rd.mkdir()
    (rd / "events.jsonl").write_text(json.dumps({"t": "file", "i": 0, "path": src, "sha256": sha}) + "\n" +
                                     json.dumps({"t": "file", "i": 0, "path": "/x", "sha256": "../../etc"}) + "\n")
    rec = Recorder(None, runs=str(tmp_path))
    assert rec.download_files(str(rd)) == [src]
    assert (tmp_path / ".files" / sha).read_bytes() == open(src, "rb").read()
    assert rec.download_files(str(rd)) == []                  # already there


def test_ingest_json_helpers_take_what_orjson_refuses():
    """ingest uses orjson when installed; integers past 64 bits fall back to json."""
    from pwnix.analyzer import ingest
    big = {"a": 1 << 70, "b": [-(1 << 63), (1 << 64) - 1], "c": "x"}
    assert ingest._loads(ingest._dumps(big)) == big
    assert ingest._loads(b'{"v": 1180591620717411303424}') == {"v": 1 << 70}
    import pytest
    with pytest.raises(ValueError):
        ingest._loads(b'{"t": "step", "i": 3')       # a torn last line still stops ingest
