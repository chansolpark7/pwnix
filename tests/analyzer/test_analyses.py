"""B3/B5 analyses on recorded runs: value flow, stack map, heap, structs, crash, fsb, shellcode,
events, report, point comparison. Every expectation is a fact checked against the program."""

import json
import os

import pytest

from pwnix.analyzer import open_run, Missing
from pwnix.analyzer.types import to_json


def W(arch):
    return 8 if arch == "64" else 4


# ------------------------------------------------------------- value flow --
def test_flow_back_to_input(recs, arch):
    """flow.c: g = *(long *)(copy + 8); copy = strcpy(in); in = read(0) -> stdin bytes 8.."""
    run = open_run(recs.flow(arch))
    g = run.addr("g")
    tree = run.flow.back(run.n, "[%#x:%d]" % (g, W(arch)))
    roots = run.flow.roots(tree)
    assert roots and all(r["root"]["kind"] == "input" for r in roots), roots
    offs = sorted(o for r in roots for o in range(r["root"]["off"], r["root"]["off"] + r["root"]["size"]))
    assert offs == list(range(8, 8 + W(arch)))
    # the path passes through strcpy and read
    texts = []
    n = tree
    while n.get("children"):
        n = n["children"][0]
        texts.append(n.get("text") or "")
    assert any("strcpy" in t for t in texts) and any("read" in t for t in texts)
    assert run.input_origin(g + 2, run.n) == {"kind": "input", "fd": 0, "off": 10, "size": 1}


def test_flow_compute_stops(recs, arch):
    """g2 = compute(v): with follow=copy the chain stops at the arithmetic; follow=all goes on."""
    run = open_run(recs.flow(arch))
    g2 = run.addr("g2")
    t = run.flow.back(run.n, "[%#x:%d]" % (g2, W(arch)), follow="copy")

    def stops(n):
        out = []
        if n.get("stopped") == "compute":
            out.append(n)
        for c in n.get("children") or []:
            out += stops(c)
        return out
    assert stops(t), t
    t2 = run.flow.back(run.n, "[%#x:%d]" % (g2, W(arch)), follow="all")
    kinds = {r["root"]["kind"] for r in run.flow.roots(t2)}
    assert "input" in kinds


def test_flow_fwd(recs, arch):
    """stdin bytes 8.. read into `in` reach g by copies."""
    run = open_run(recs.flow(arch))
    piece = run.input_map()[0]
    f = run.flow.fwd(piece.i + 1, "[%#x:%d]" % (piece.addr + 8, W(arch)))
    g = run.addr("g")
    hit = [e for e in f["events"] for to in e["to"] if to["kind"] == "mem" and to["addr"] == g]
    assert hit, f["events"]
    assert any(e["kind"] == "call" and "strcpy" in e["text"] for e in f["events"])


def test_operand(recs, arch):
    """Clicking the source register of the store to g shows the value and its input origin."""
    run = open_run(recs.flow(arch))
    g = run.addr("g")
    i = run.last_writer(g, run.n).tick
    d = run.insn(i)
    k = [n for n, op in enumerate(d.operands) if op.get("read") and op["kind"] == "reg"][0]
    res = run.flow.operand(i, k)
    assert res["value_before"] == run.at(run.n).mem(g, W(arch)).data.hex()
    assert {r["root"]["kind"] for r in res["roots"]} == {"input"}
    assert res["chain"] and res["chain"][0] < i
    # destination operand: where the stored value goes next
    res2 = run.flow.operand(i, [n for n, op in enumerate(d.operands) if op["kind"] == "mem"][0])
    assert res2["writes"] and res2["uses"] is not None


# ------------------------------------------------------------------ stack --
def _frame(frames, name):
    return [f for f in frames if f.name == name][0]


def test_stack_dwarf(recs, arch):
    run = open_run(recs.frames(arch))
    t = run.find(call="strlen")[0].i
    frames = run.stack(t)
    mid = _frame(frames, "mid")
    assert mid.source == "dwarf"
    names = {s.name: s for s in mid.slots}
    assert {"buf", "p", "s", "return address"} <= set(names)
    assert names["buf"].size == 40
    # p.a was stored: the bytes at its slot are the constant
    p = names["p"]
    if arch == "64":
        assert run.at(t).u64(p.lo) == 0x1122334455667788
    else:                                                # long is 4 bytes on i386
        assert run.at(t).u32(p.lo) == 0x55667788
    ret = names["return address"]
    assert ret.lo == mid.ret_slot and run.at(t).word(ret.lo) == mid.ret_expected
    assert not mid.ret_overwritten
    lib = [f for f in frames if f.source == "library"]
    assert lib and lib[-1].name.startswith("strlen")


def test_stack_nodbg_and_canary(recs, arch):
    run = open_run(recs.flow(arch, dbg=False))
    t = run.find(call="strcpy")[0].i
    main = _frame(run.stack(t), "main")
    assert main.source == "access"
    assert any(s.kind == "access" for s in main.slots)
    run = open_run(recs.frames(arch, variant="canary"))
    t = run.find(call="strlen")[0].i
    mid = _frame(run.stack(t), "mid")
    can = [s for s in mid.slots if s.kind == "canary"]
    assert len(can) == 1
    # the canary slot holds the value of the TLS guard (same in every frame)
    main = _frame(run.stack(t), "main")
    can2 = [s for s in main.slots if s.kind == "canary"]
    assert can2 and run.at(t).word(can[0].lo) == run.at(t).word(can2[0].lo)


def test_stack_events(recs, arch):
    run = open_run(recs.bof(arch))
    ev = [e for e in run.stack_events() if e["type"] == "ret_overwritten"]
    # 200 bytes from gets() reach vuln's return address and main's
    assert [e["frame_func_sym"] for e in ev] == ["vuln", "main"]
    assert len({e["i"] for e in ev}) == 1
    e = ev[0]
    assert run.store.event(e["i"])["name"].startswith("gets")
    assert run.at(e["i"] + 1).word(e["slot"]) == int.from_bytes(b"A" * W(arch), "little")
    run = open_run(recs.pivot(arch))
    ev = run.stack_events()
    assert [e["type"] for e in ev if e["type"].endswith("overwritten")] == ["saved_bp_overwritten"]


# ------------------------------------------------------------------- heap --
def _marks(run):
    return [h.i for h in run.find(syscall="write")]


def test_heap_tcache_and_arena(recs, arch):
    run = open_run(recs.heapbins(arch))
    from pwnix.analyzer.workspace import project_data
    run.analysis("project_data", lambda: project_data(run)).set("main_arena_offset", None)
    t = _marks(run)[0]                                   # after the frees, before the sort
    hs = run.heap(t)
    tc = hs["tcache"]
    b20 = [b for b in tc["bins"] if b["size"] == 0x20]
    assert b20 and b20[0]["count"] == 7 and len(b20[0]["entries"]) == 7 and b20[0]["stopped"] is None
    # every tcache entry is a chunk of the walk
    addrs = {c["addr"] for c in hs["chunks"]}
    assert all(p - 2 * W(arch) in addrs for p in b20[0]["entries"])
    # the walk covers the heap up to top
    assert hs["walk_stopped"] is None and hs["chunks"][-1].get("top")
    ar = hs["arena"]
    if arch == "32" and "missing" in ar:
        # no i386 libc symbols here: give the offset as a user would, from the unsorted chunk
        # (its fd is bin_at(1) = &main_arena.top) and check it against the walk
        big = [c for c in hs["chunks"] if c["size"] >= 0x500 and not c.get("top")][0]
        fd = run.at(t).word(big["addr"] + 2 * W(arch))
        libc = [m for m in run.maps(t) if m.kind == "libc"][0]
        from pwnix.analyzer.heap import _layout
        L = _layout(run, (2, 35))
        off = fd - L["top"] - (libc.lo - libc.offset)
        run.analysis("project_data", lambda: project_data(run)).set("main_arena_offset", off)
        ar = run.heap(t)["arena"]
    assert "missing" not in ar, ar
    assert ar["top"] == hs["chunks"][-1]["addr"]
    fast = [b for b in ar["fastbins"] if b["size"] == 0x20]
    assert fast and len(fast[0]["entries"]) == 2
    un = [b for b in ar["bins"] if b["kind"] == "unsorted"]
    assert un and len(un[0]["entries"]) == 1
    # after malloc(0x700) the unsorted chunks were sorted into bins
    ar2 = run.heap(_marks(run)[1])["arena"]
    assert not [b for b in ar2["bins"] if b["kind"] == "unsorted"]
    assert [b for b in ar2["bins"] if b["kind"] != "unsorted"]


def test_heap_uaf_and_history(recs, arch):
    run = open_run(recs.heap(arch))
    rd = run.find(call="read")[0].i
    tc = run.heap(rd + 1)["tcache"]
    b = [x for x in tc["bins"] if x["size"] == 0x30][0]
    # 8 zero bytes over b's next: the decoded pointer (b >> 12) is not mapped -> the walk says so
    assert b["count"] == 2 and "not mapped" in (b["stopped"] or "")
    hist = run.chunk_history()
    names = [c["name"] for c in hist["calls"]]
    assert names[:4] == ["malloc", "malloc", "free", "free"]
    a = hist["calls"][0]["ptr"]
    assert [c["name"] for c in run.chunk_history(a)] == ["malloc", "free"]


# ---------------------------------------------------------------- structs --
def test_structs(recs, arch):
    from pwnix.analyzer.structs import parse, define, list_structs
    is64 = arch == "64"
    d = parse("struct s { char a; int b; long c; char *p; short arr[3]; };", is64)["s"]
    if is64:
        assert [f.offset for f in d.fields] == [0, 4, 8, 16, 24] and d.size == 32
    else:
        assert [f.offset for f in d.fields] == [0, 4, 8, 12, 16] and d.size == 24
    run = open_run(recs.heap(arch))
    rd = run.find(call="read")[0].i
    b = run.store.event(rd)["args"][1]
    v = run.struct("malloc_chunk", b - 2 * W(arch), rd)
    f = {x["name"]: x for x in v["fields"]}
    assert f["size"]["value"] == 0x31
    run2 = open_run(recs.frames(arch))
    t = run2.find(call="strlen")[0].i
    p = [s for s in _frame(run2.stack(t), "mid").slots if s.name == "p"][0]
    define(run2, "struct pair { long a; int b; char name[12]; };")
    assert "pair" in [s["name"] for s in list_structs(run2)]
    v = run2.struct("pair", p.lo, t)
    f = {x["name"]: x for x in v["fields"]}
    assert f["b"]["value"] == 7 and f["name"]["string"] == "pairname"
    if is64:
        assert f["a"]["value"] == 0x1122334455667788
    # plain types are read as one field named value
    v = run2.struct("int", p.lo + W(arch), t)
    assert v["plain"] and v["fields"][0]["value"] == 7
    assert run2.struct("char[12]", p.lo + W(arch) + 4, t)["fields"][0]["string"] == "pairname"


def test_struct_definitions_one_per_name(recs, arch, tmp_path, monkeypatch):
    """Each struct is kept on its own: redefining one leaves the others defined in the same
    input, a struct that embeds it follows its new layout, removing it breaks only that one."""
    from pwnix.analyzer import structs as ST
    run = open_run(recs.frames(arch))

    class PD(dict):
        def get(self, k, d=None):
            return dict.get(self, k, d)

        def set(self, k, v):
            self[k] = v
    pd = PD(structs=["struct old1 { int a; }; struct old2 { int b; int c; };"])   # the older format
    monkeypatch.setattr(ST, "_project", lambda r: pd)
    byname = lambda: {s["name"]: s for s in ST.list_structs(run)}
    assert byname()["old2"]["size"] == 8
    ST.define(run, "struct a { int x; }; struct b { struct a in; int y; }; struct c { int z; };")
    assert byname()["b"]["size"] == 8
    ST.define(run, "struct a { char x[16]; };")                 # only a is replaced
    s = byname()
    assert s["a"]["size"] == 16 and s["b"]["size"] == 20 and s["c"]["size"] == 4 and "old1" in s
    assert ST.define(run, "struct malloc_chunk { int x; };").reason.endswith("is built in")
    ST.remove(run, "a")
    s = byname()
    assert "a" not in s and s["b"]["error"] and s["c"]["size"] == 4


def test_structs_from_debug_info(recs, arch, tmp_path, monkeypatch):
    """The program's own types come from DWARF with the compiler's layout: bit-fields, an
    anonymous union, a typedef'd struct, an enum; the same declaration parsed by pycparser
    lays out the same; user declarations may use typedefs, enums and #define constants."""
    from pwnix.analyzer import structs as ST
    from pwnix.analyzer.cdecl import parse as cparse

    class PD(dict):
        def get(self, k, d=None):
            return dict.get(self, k, d)

        def set(self, k, v):
            self[k] = v
    pd = PD()
    monkeypatch.setattr(ST, "_project", lambda r: pd)
    run = open_run(recs.frames(arch))
    s = {x["name"]: x for x in ST.list_structs(run)}
    assert s["rec"]["origin"] == "dwarf" and s["pair"]["origin"] == "dwarf" and not s["rec"]["system"]
    assert s["span_t"]["typedef"] and s["span_t"]["size"] == 4
    src = """enum mode { M_OFF, M_ON = 3 };
             typedef struct { short lo; short hi; } span_t;
             struct rec { unsigned char tag : 3, live : 1; signed char delta : 4;
                          union { int i; char c[4]; }; span_t spans[2]; enum mode mode; struct pair *self; };"""
    mine = cparse(src, arch == "64").structs["rec"]
    lay = lambda fs: [(f["name"], f["offset"], f["size"], f["bits"], f["bit"]) for f in fs]
    assert lay(s["rec"]["fields"]) == lay([f.to_json() for f in mine.fields]) and s["rec"]["size"] == mine.size
    t = run.n - 1
    v = run.struct("struct rec", run.addr("g_rec"), t)
    f = {x["name"]: x for x in v["fields"]}
    assert (f["tag"]["value"], f["live"]["value"], f["delta"]["value"]) == (5, 1, -3)
    u = {x["name"]: x for x in f["(anon)"]["fields"]}
    assert u["i"]["value"] == 0x41424344 and u["c"]["string"] == "DCBA"
    assert f["spans"]["fields"][1]["fields"][1]["value"] == -4 and f["mode"]["value"] == 3
    assert run.struct("span_t", run.addr("g_rec") + f["spans"]["offset"], t)["fields"][0]["value"] == 1
    assert run.struct("enum mode", run.addr("g_rec") + f["mode"]["offset"], t)["fields"][0]["value"] == 3
    # user declarations: #define, typedef and enum are kept one per name, and follow each other
    r = ST.define(run, "#define N 3\ntypedef unsigned short u16;\nstruct q { u16 a[N]; enum e2 { NEG = -1 } k; };")
    assert not isinstance(r, Missing), r
    assert set(pd["struct_defs"]) == {"typedef u16", "q"}
    assert {x["name"]: x for x in ST.list_structs(run)}["q"]["size"] == 12
    ST.define(run, "typedef unsigned int u16;")
    assert {x["name"]: x for x in ST.list_structs(run)}["q"]["size"] == 16
    assert "__attribute__" in ST.define(run, "struct z { int a; } __attribute__((packed));").reason
    assert "line 2" in ST.define(run, "struct z {\n int a b; };").reason
    # the linked-list idioms: a typedef before its struct, and a typedef named like its struct
    ST.define(run, "typedef struct node node_t; struct node { long v; node_t *next; }; struct list { node_t head; };")
    s = {(x["name"], x["kind"]): x for x in ST.list_structs(run)}
    assert s[("list", "struct")]["size"] == s[("node", "struct")]["size"] and not s[("list", "struct")].get("error")
    ST.define(run, "typedef struct cell { int x; } cell;")
    s = {(x["name"], x["kind"]): x for x in ST.list_structs(run)}
    assert s[("cell", "struct")]["size"] == 4 and s[("cell", "typedef")]["key"] == "typedef cell"
    assert run.struct("cell", run.addr("g_rec"), t)["name"] == "struct cell"
    # constants: an unnamed enum, octal characters, no work for a huge shift
    ST.define(run, "enum { K = 3 }; struct k { char a[K]; char b['\\101' - 64]; };")
    assert {x["name"]: x for x in ST.list_structs(run)}["k"]["size"] == 4
    assert "shift" in ST.define(run, "struct big { char a[1 << 4000]; };").reason
    ST.remove(run, "cell")
    assert ("cell", "struct") not in {(x["name"], x["kind"]) for x in ST.list_structs(run)}


# ------------------------------------------------------- crash / fsb / sc --
def test_crash(recs, arch):
    run = open_run(recs.bof(arch))
    c = run.crash()
    assert c["signal"] == "SIGSEGV"
    assert c["via"] == "ret"
    roots = run.flow.roots(c["origin"])
    assert roots and all(r["root"]["kind"] == "input" for r in roots), roots
    assert run.crash() is not None and open_run(recs.flow(arch)).crash() is None


def test_fsb(recs, arch):
    run = open_run(recs.fsb(arch))
    calls = run.fsb_calls()
    assert len(calls) >= 2
    first = run.fsb(calls[0]["i"])
    assert first["fmt"] == "target=%p\n"
    assert first["conversions"][0]["value"] == run.addr("target")
    user = run.fsb(calls[1]["i"])
    assert user["fmt"] == "AAAA%7$p.%n\n"
    c7, cn = user["conversions"]
    assert c7["arg"] == 7 and cn["conv"] == "n" and cn["arg"] == 1
    # argument 7: a register on amd64 is impossible -> a stack slot, read from memory
    assert "addr" in c7["loc"]
    assert run.at(calls[1]["i"]).word(c7["loc"]["addr"]) == c7["value"]


def test_shellcode_and_events(recs, arch):
    run = open_run(recs.shellcode(arch))
    s = run.shellcode()
    assert s["count"] >= 3 and s["regions"][0]["kind"] == "stack"
    assert [x["name"] for x in s["syscalls"]] == ["exit"]
    ev = run.notable()
    assert any(e["type"] == "enter_shellcode" for e in ev)
    run = open_run(recs.bof(arch))
    from pwnix.analyzer.attack import notable
    types = [e["type"] for e in notable(run)]
    assert "ret_overwritten" in types and types[-1] == "crash"


def test_report_and_checksec(recs, arch):
    run = open_run(recs.bof(arch))
    md = run.report()
    assert md.startswith("# Run ") and "## Crash" in md and "gets" in md
    cs = run.checksec()
    assert cs["main"]["pie"] is False and cs["main"]["canary"] is False
    assert any(f["kind"] == "libc" for f in cs["files"])


def test_compare_points(recs, arch):
    from pwnix.analyzer.compare import compare_points
    a = open_run(recs.flow(arch))
    b = open_run(recs.get("flow2" + arch, "flow." + arch, lambda io: io.send(b"AAAABBBBXXXXDDDD")))
    ta = a.last_writer(a.addr("g"), a.n).tick + 1
    tb = b.last_writer(b.addr("g"), b.n).tick + 1
    res = compare_points(a, ta, b, tb)
    g = a.addr("g")
    diffs = [m for m in res["mem"] if m["region"] == "binary" and m["a_addr"] <= g < m["a_addr"] + m["size"]]
    assert diffs, res["mem"][:5]
    # same program, same input except bytes 8..11: the stack copies differ too
    assert any(m["region"] == "stack" for m in res["mem"])


def test_review_fixes_misc(recs, arch):
    """Inputs the server must answer without crashing or scanning forever."""
    from pwnix.analyzer.flow import semantics as S
    from pwnix.analyzer.flow.query import parse_loc
    from pwnix.analyzer.search import when_value
    from pwnix.analyzer.types import Missing
    # push / pop of a segment register: decoded (no data flow), not an exception
    for hx, is64 in (("0fa0", True), ("0fa1", True), ("06", False), ("07", False), ("1f", False)):
        d = S.decode(bytes.fromhex(hx) + b"\0" * 8, 0x1000, is64)
        assert d.mnemonic in ("push", "pop")
    run = open_run(recs.flow(arch))
    assert isinstance(parse_loc(run, "[0x1000:0]"), Missing)
    assert isinstance(parse_loc(run, "[0x1000:0x10000000]"), Missing)
    assert isinstance(run.flow.fwd(0, "[0x1000:0]"), Missing)
    assert isinstance(when_value(run, 0x1000, 4, 1 << 40), Missing)
    assert isinstance(when_value(run, 0x1000, 0, 1), Missing)
    # a huge range of writes is one query, not one per page
    assert run.store.writes_in(0, 1 << 62, 0, run.n, limit=5) is not None


def test_recorder_syscall_abi_and_fd_ops(recs, arch):
    """int 0x80 in a 64-bit process is a 32-bit syscall (write, with its bytes); dup / dup2 /
    close made inside libc are recorded as fd table changes."""
    run = open_run(recs.sysabi(arch))
    rows = run.store.q("SELECT name, fd, data FROM io WHERE dir = 'out'")
    assert any(n == "write" and fd == 1 and bytes(d) == b"hi\n" for n, fd, d in rows), rows
    ops = [r[0] for r in run.store.q("SELECT name FROM fdops ORDER BY i")]
    assert "dup" in ops and "dup2" in ops and ops.count("close") >= 2, ops


def test_semantics_reviewed_forms():
    from pwnix.analyzer.flow import semantics as S

    def dec(hx, is64=True):
        return S.decode(bytes.fromhex(hx) + b"\0" * 8, 0x1000, is64)
    assert dec("f3c3").is_ret and dec("f2c3").is_ret               # repz ret, bnd ret
    assert dec("3effe0").is_jump                                   # notrack jmp rax
    pop_rsp = dec("5c")
    assert [(a[0][1], a[2]) for a in pop_rsp.assigns] == [("rsp", "copy")]
    pm = dec("8f442408").assigns[0][0]                             # pop [rsp+8]: address after the pop
    assert pm[2] == "rsp" and pm[5] == 16
    rcx = [a for a in dec("f2ae").assigns if a[0][1] == "rcx"]      # repne scasb
    assert rcx and rcx[0][2] == "compute"
    assert all(a[2] != "copy" for a in dec("0f38f007").assigns)    # movbe swaps bytes
    assert dec("c5f9efc0").assigns[0][2] == "const"                # vpxor x, x, x


def test_printf_abi_classes():
    from pwnix.analyzer.attack import _parse_format, _arg_class
    specs = _parse_format(b"%f %d %.*s %1$*2$d %lld %Lf %%")
    assert [s["conv"] for s in specs] == ["f", "d", "s", "d", "d", "f", "%"]
    assert specs[2]["prec"] == 0 and specs[3]["width"] == 2 and specs[3]["pos"] == 1
    assert [_arg_class(s, True) for s in specs[:6]] == ["double", "int", "int", "int", "int", "ldouble"]
    assert _arg_class(specs[4], False) == "int64"


def test_function_scopes(recs, arch):
    """A function scope lists exactly its own ticks (call depth of the frame), calls hang on the
    calling tick, and stepping over walks those ticks in order and leaves to the caller."""
    from pwnix.analyzer.stack import call_depths, scope_at, scope_of, shadow
    run = open_run(recs.frames(arch))
    depths = call_depths(run, 0, run.n)
    sh = shadow(run)
    checked = 0
    for f in [None] + sh.all[:40]:
        sc = scope_of(run, f.uid if f is not None else -1)
        d = f.depth + 1 if f is not None else 0
        want = [i for i in range(sc.lo, sc.hi) if depths[i] == d]
        got = sc.ticks(0, 10 ** 9)
        assert got == want, (f and f.uid)
        assert sc.count == len(want)
        for k, i in enumerate(got[:50]):
            assert sc.index_of(i) == k
            assert scope_at(run, i)[0] is sc
        # step over: forward through every tick, back the same way
        if got:
            t, seen = got[0], [got[0]]
            while True:
                t = sc.step(t, 1)
                if t >= sc.hi or sc.index_of(t) is None:
                    break
                seen.append(t)
            assert seen == got
            assert t == sc.hi
            back = [got[-1]]
            t = got[-1]
            while True:
                nt = sc.step(t, -1)
                if nt == t or nt < sc.lo or sc.index_of(nt) is None:
                    break                                  # (top level: stays at tick 0)
                t = nt
                back.append(t)
            assert back == got[::-1]
        for c in sh.children.get(sc.uid, []):
            assert sc.child_at[c.entered - 1] is c
            assert depths[c.entered - 1] == d
        checked += 1
    assert checked > 3


def test_local_variable_names(recs, arch):
    """Names of locals resolve to their stack slots at t (innermost call first); *name derefs."""
    run = open_run(recs.frames(arch))
    hit = None
    for t in range(0, run.n, max(1, run.n // 400)):
        ls = run.locals(t)
        if ls:
            hit = (t, ls)
            break
    assert hit, "no locals found"
    t, ls = hit
    v = ls[0]
    assert run.addr(v["name"], t) == v["addr"]
    assert run.addr("%s::%s" % (v["func"], v["name"]), t) == v["addr"]
    assert run.addr(v["name"] + "+4", t) == v["addr"] + 4
    w = run.at(t).word(v["addr"])
    if not isinstance(w, Missing):
        assert run.addr("*" + v["name"], t) == w
    assert run.addr("*" + run.sp, t) == run.at(t).word(run.regs(t)[run.sp])
    assert isinstance(run.addr("nosuchvar_xyz", t), Missing)
    assert run.addr("main", t) == run.symbols.resolve("main", t)


def test_source_lines(recs, arch):
    """DWARF line tables: the line at t, the file's text, run counts, moving by lines, line -> tick."""
    from pwnix.analyzer import source as S
    run = open_run(recs.frames(arch))
    assert S.tables(run), "no line table for a -g build"
    lines = open(os.path.join(os.path.dirname(__file__), "bins", "frames.c")).read().split("\n")
    loop_line = next(k + 1 for k, l in enumerate(lines) if l.strip().startswith("for (int k"))
    fgets_line = next(k + 1 for k, l in enumerate(lines) if "fgets(" in l)
    t = S.goto_line(run, S.where(run, _first_main_tick(run))["file"], fgets_line, 0, 1)
    assert t is not None
    w = S.where(run, t)
    assert w["name"] == "frames.c" and w["line"] == fgets_line and w["func"] == "main"
    v = S.file_view(run, w["file"])
    assert v["local"] and v["lines"][fgets_line - 1] == lines[fgets_line - 1]
    assert int(v["hits"][str(loop_line)]) > 10                # the loop line ran every iteration
    assert fgets_line in v["code"] and 1 not in v["code"]
    # next line runs fgets (a call) through and stops on the following line of main
    t2 = S.step_line(run, t, 1)
    w2 = S.where(run, t2)
    assert w2["func"] == "main" and w2["line"] > fgets_line
    assert S.step_line(run, t2, -1) == t                     # back: the start of the previous line
    # into: from the line that calls mid(), the next line is inside mid
    call_line = next(k + 1 for k, l in enumerate(lines) if "mid(line)" in l)
    tc = S.goto_line(run, w["file"], call_line, 0, 1)
    ti = S.step_line(run, tc, 1, into=True)
    assert S.where(run, ti)["func"] in ("mid", "main")
    assert any(S.where(run, x)["func"] == "mid" for x in [ti, S.step_line(run, ti, 1, into=True)])
    # previous time a line ran: its first tick
    last = S.goto_line(run, w["file"], loop_line, run.n, -1)
    assert S.where(run, last)["line"] == loop_line
    prev = S.where(run, last - 1)
    assert prev["line"] != loop_line or prev["func"] != "main"


def test_source_pick_in_call(recs, arch):
    """A click on a line goes to its run in the flow of the current call: inside the call, else
    in a caller's; clicking again on the line goes to its next run, wrapping to the first."""
    from pwnix.analyzer import source as S
    run = open_run(recs.frames(arch))
    lines = open(os.path.join(os.path.dirname(__file__), "bins", "frames.c")).read().split("\n")
    no = lambda pat: next(k + 1 for k, l in enumerate(lines) if pat in l)
    f = S.where(run, _first_main_tick(run))["file"]
    t0 = _first_main_tick(run)
    # from main: a line of mid runs inside this call of main (in the call it makes)
    r = S.pick_line(run, f, no("strncpy(buf"), t0, 1)
    assert r and S.where(run, r["t"])["func"] == "mid" and r["call"] == "main" and not r["wrapped"]
    tin = r["t"]
    # from inside mid: a line of main is not in mid's call, so main's call is searched: the
    # loop line ran before the call to mid
    r2 = S.pick_line(run, f, no("for (int k"), tin, 1)
    assert r2 and r2["t"] < tin and r2["call"] == "main"
    assert S.where(run, r2["t"])["line"] == no("for (int k")
    assert S.where(run, r2["t"] - 1)["line"] != no("for (int k")       # the start of that run
    # again on the line: the one-line loop is a single run, so it wraps to itself
    r3 = S.pick_line(run, f, no("for (int k"), r2["t"] + 3, 1)
    assert r3["t"] == r2["t"] and r3["wrapped"]
    # previous from the start of the only run wraps to it as well
    assert S.pick_line(run, f, no("for (int k"), r2["t"], -1)["t"] == r2["t"]
    assert S.pick_line(run, f, 1, t0, 1) is None


def test_source_pick_loops_and_calls(recs, arch):
    """Clicking a loop body line again steps through the iterations and wraps; a line of a
    function called twice goes to its run in the call the time cursor is in."""
    from pwnix.analyzer import source as S
    run = open_run(recs.loops(arch))
    lines = open(os.path.join(os.path.dirname(__file__), "bins", "loops.c")).read().split("\n")
    no = lambda pat: next(k + 1 for k, l in enumerate(lines) if pat in l)
    t0 = _first_main_tick(run)
    f = S.where(run, t0)["file"]
    body = no("acc += k;")
    r = S.pick_line(run, f, body, t0, 1)
    its = [r["t"]]
    for _ in range(6):
        r = S.pick_line(run, f, body, its[-1], 1)
        if r["wrapped"]:
            break
        its.append(r["t"])
    assert len(its) == 4 and its == sorted(its)                # four iterations, in order
    assert r["wrapped"] and r["t"] == its[0]                   # then back to the first
    assert S.pick_line(run, f, body, its[2], -1)["t"] == its[1]
    assert S.pick_line(run, f, body, its[0], -1)["t"] == its[3]  # before the first: the last
    # sq: from main its line means the first call; again on it, the next call (main's flow)
    inner = no("int r = x * x;")
    first = S.pick_line(run, f, inner, t0, 1)
    assert first["call"] == "main" and S.where(run, first["t"])["func"] == "sq"
    second = S.pick_line(run, f, inner, first["t"], 1)
    assert second["t"] > first["t"] and S.where(run, second["t"])["func"] == "sq" and not second["wrapped"]
    w = S.pick_line(run, f, inner, second["t"], 1)               # no later run: wraps, in this call
    assert w["wrapped"] and w["call"] == "sq" and w["t"] == second["t"]
    # another line of sq while in its second call: the run in this call, not in the first
    ret = no("return r;")
    in2 = S.pick_line(run, f, ret, second["t"], 1)
    assert in2["call"] == "sq" and second["t"] < in2["t"]
    in1 = S.pick_line(run, f, ret, first["t"], 1)
    assert first["t"] < in1["t"] < second["t"]
    # a loop line from inside sq: main's call is searched
    assert S.pick_line(run, f, body, second["t"], 1)["t"] == its[0]
    # a loop on one line is one long run of it: a second click wraps at once (this used to
    # walk the run tick by tick, quadratic in its length)
    import time
    one = no("acc ^= j;")
    a = S.pick_line(run, f, one, t0, 1)
    assert a and not a["wrapped"]
    t_start = time.time()
    again = S.pick_line(run, f, one, a["t"] + 50, 1)
    assert again["wrapped"] and again["t"] == a["t"]
    assert S.pick_line(run, f, one, a["t"] + 50, -1)["t"] == a["t"]
    assert time.time() - t_start < 10


def test_symbol_search(recs, arch):
    """G: where code named like the query ran: a function's calls, library calls (not their plt
    stubs), syscalls, with the calling function."""
    from pwnix.analyzer.search import symbol_search
    run = open_run(recs.loops(arch))
    g = symbol_search(run, "sq")
    assert g[0]["name"] == "sq" and g[0]["kind"] == "func" and g[0]["count"] == 2
    assert [h["from"] for h in g[0]["hits"]] == ["main", "main"]
    assert g[0]["hits"][0]["t"] < g[0]["hits"][1]["t"]
    pf = [x for x in symbol_search(run, "printf") if x["kind"] == "call"]
    assert pf and pf[0]["hits"][0]["from"] == "main"
    assert not any("@plt" in x["name"] for x in symbol_search(run, "printf"))
    assert any(x["kind"] == "syscall" and x["name"] == "write" for x in symbol_search(run, "write"))
    assert symbol_search(run, "no_such_function_xyz") == []


def _first_main_tick(run):
    from pwnix.analyzer import source as S
    for t in range(run.n):
        w = S.where(run, t)
        if w.get("func") == "main" and w.get("line"):
            return t
    raise AssertionError("main never runs")


def test_source_missing_and_provided(recs, arch, tmp_path, monkeypatch):
    """Without debug info there is no line table; a source moved elsewhere can be provided."""
    import shutil
    from pwnix.analyzer import source as S
    monkeypatch.setenv("PWNIX_CACHE", str(tmp_path / "cache"))
    nod = open_run(recs.flow(arch, dbg=False))
    assert S.tables(nod) == []
    w = S.where(nod, 5)
    assert w["line"] is None and "no line information" in w["reason"]
    run = open_run(recs.frames(arch))
    f = S.where(run, _first_main_tick(run))["file"]
    copy = tmp_path / "elsewhere.c"
    shutil.copy(os.path.join(os.path.dirname(__file__), "bins", "frames.c"), copy)
    S.provide(f, str(copy))
    assert S.file_view(run, f)["local"] == str(copy)
    with pytest.raises(ValueError):
        S.provide(f, str(tmp_path / "missing.c"))


def test_listing_branches(recs, arch):
    """Listing: the function at t in address order; the loop's branch went both ways."""
    from pwnix.analyzer.listing import listing
    run = open_run(recs.frames(arch))
    t = _first_main_tick(run)
    L = listing(run, t)
    assert not isinstance(L, Missing) and L["name"] == "main"
    addrs = [r["addr"] for r in L["insns"]]
    assert addrs == sorted(addrs) and L["lo"] <= L["pc"] < L["hi"] and L["pc"] in addrs
    jcc = [r for r in L["insns"] if r.get("kind") == "jcc" and r.get("count")]
    assert jcc
    loop = max(jcc, key=lambda r: r["count"])
    assert loop.get("taken", 0) + loop.get("fall", 0) == loop["count"] and loop.get("taken") and loop.get("fall")
    assert any(r.get("line") for r in L["insns"])
    assert all(r.get("here", 0) <= r.get("count", 0) for r in L["insns"])
    calls = [r for r in L["insns"] if r.get("kind") == "call" and r.get("target_sym")]
    assert any(r["target_sym"].startswith("mid") for r in calls)


def test_second_review_semantics():
    """Rules added after the second review (checked against the CPU by hand)."""
    from pwnix.analyzer.flow import semantics as S
    cdq = S.decode(b"\x99", 0x1000, True)                 # edx <- sign of eax; rax untouched
    assert all(a[0][1] == "rdx" for a in cdq.assigns), cdq.assigns
    mul = S.decode(b"\xf6\xe3", 0x1000, True)             # mul bl writes al AND ah
    assert any(a[0] == ("R", "rax", 0, 2) for a in mul.assigns), mul.assigns
    st = S.decode(b"\xd9\x7d\xfe", 0x1000, True)          # fnstcw [rbp-2] writes memory
    assert st.mem_written, st.assigns
    mq = S.decode(b"\xf3\x0f\x7e\xc1", 0x1000, True)      # movq xmm0, xmm1: low 8 bytes only
    assert ("R", "v1", 0, 8) in mq.assigns[0][1]
    lods = S.decode(b"\xad", 0x1000, True)                # lodsd zero-extends rax
    assert any(a[0] == ("R", "rax", 4, 4) for a in lods.assigns)
    rep = S.decode(b"\xf3\xa4", 0x1000, True)             # rep movsb: one iteration per tick
    assert S.string_count(rep, {"rcx": 5}, True) == 1 and S.string_count(rep, {"rcx": 0}, True) == 0


def test_ro_uri_escapes_folder_names(tmp_path):
    import sqlite3
    from pwnix.analyzer.ingest import ro_uri
    d = tmp_path / "a#b%41 c"
    d.mkdir()
    p = d / "x.db"
    con = sqlite3.connect(str(p))
    con.execute("CREATE TABLE t (v)")
    con.commit()
    con.close()
    c = sqlite3.connect(ro_uri(str(p)), uri=True)
    assert c.execute("SELECT name FROM sqlite_master").fetchall() == [("t",)]
    c.close()


def test_search_bytes_finds_file_backed_memory(recs, arch):
    """.rodata (and library constants) are searched from the files: printf's format string is
    found in the read-only copy the program actually used."""
    from pwnix.analyzer.search import search_bytes
    run = open_run(recs.fsb(arch))
    hits = search_bytes(run, b"target=%p")
    ro = [h for h in hits if "w" not in run.map_of(h["addr"], h["from"]).perm]
    assert ro, hits


def run_listing(run, t):
    from pwnix.analyzer.listing import listing
    return listing(run, t)


def test_breakpoints_continue(recs, arch):
    """Breakpoints: a source line is hit where gdb stops for it, its first instruction in each
    function (a loop body each iteration, a `for` header once, a one-line loop once), an
    address every time it runs; going back finds the same hits in reverse order."""
    from pwnix.analyzer import breakpoints as B
    from pwnix.analyzer import source as S
    run = open_run(recs.loops(arch))
    lines = open(os.path.join(os.path.dirname(__file__), "bins", "loops.c")).read().split("\n")
    no = lambda pat: next(k + 1 for k, l in enumerate(lines) if pat in l)
    f = S.where(run, _first_main_tick(run))["file"]

    def hits(bps):
        out, t = [], -1
        while True:
            r = B.nearest(run, bps, t, 1)
            if r["t"] is None:
                return out
            assert r["t"] > t
            out.append((r["t"], r["id"]))
            t = r["t"]

    def back(bps):
        out, t = [], run.n
        while True:
            r = B.nearest(run, bps, t, -1)
            if r["t"] is None:
                return out[::-1]
            assert r["t"] < t
            out.append((r["t"], r["id"]))
            t = r["t"]

    body = {"id": "body", "file": f, "line": no("acc += k;")}
    head = {"id": "head", "file": f, "line": no("for (int k")}
    one = {"id": "one", "file": f, "line": no("acc ^= j")}
    sq = {"id": "sq", "file": f, "line": no("int r = x * x")}
    for bp, n in ((body, 4), (head, 1), (one, 1), (sq, 2)):
        h = hits([bp])
        assert len(h) == n, (bp, h)
        assert back([bp]) == h
        for t, _ in h:                                # each hit is on the line, at the same address
            assert S.where(run, t)["line"] == bp["line"]
        assert len({S.where(run, t)["pc"] for t, _ in h}) == 1
    L = run_listing(run, hits([sq])[0][0])
    assert [x["addr"] for x in L["insns"] if x.get("line_bp") and x["line"] == sq["line"]] == \
        [S.where(run, hits([sq])[0][0])["pc"]]
    pc = S.pcs(run, hits([sq])[0][0], hits([sq])[0][0] + 1)
    addr = {"id": "addr", "addr": list(pc.values())[0]}
    assert len(hits([addr])) == 2
    both = hits([body, sq])
    assert [x for _, x in both] == ["body"] * 4 + ["sq"] * 2
    assert both == sorted(hits([body]) + hits([sq]))
    assert B.nearest(run, [], 0, 1) == {"t": None}
    # an instruction of a line hit on the same tick as the line: the line is named
    t0 = hits([body])[0][0]
    first = {"id": "first", "addr": list(S.pcs(run, t0, t0 + 1).values())[0]}
    assert B.nearest(run, [first, body], -1, 1) == {"t": t0, "id": "body"}
    assert B.nearest(run, [body, first], -1, 1) == {"t": t0, "id": "body"}
