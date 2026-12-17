"""Server (interface 4): guards, the ingest job, and every endpoint answering for real runs."""

import time

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                     # noqa: E402

from pwnix.analyzer.server import create_app                 # noqa: E402
from pwnix.analyzer.workspace import is_run_dir              # noqa: E402

TOKEN = "t0ken"


@pytest.fixture(scope="module")
def client(recs):
    for a in ("32", "64"):
        recs.flow(a), recs.bof(a), recs.heapbins(a), recs.fsb(a)
    app = create_app([str(recs.root)], TOKEN)
    return TestClient(app, headers={"X-Pwnix-Token": TOKEN})


def _rid(recs, path):
    import os
    return os.path.basename(path)


def test_guards(recs):
    app = create_app([str(recs.root)], TOKEN)
    c = TestClient(app)
    assert c.get("/api/runs").status_code == 401
    assert c.get("/api/runs?token=bad").status_code == 401
    assert c.get("/api/runs?token=" + TOKEN).status_code == 200
    assert c.get("/api/runs", headers={"X-Pwnix-Token": TOKEN, "Host": "evil.example"}).status_code == 403
    big = c.post("/api/runs/x/expr", headers={"X-Pwnix-Token": TOKEN}, content=b"x" * (2 << 20))
    assert big.status_code == 413


def _open(client, rid):
    r = client.post("/api/runs/%s/open" % rid).json()
    if not r["ready"]:
        for _ in range(600):
            j = client.get("/api/jobs/" + r["job"]).json()
            if j["state"] != "running":
                assert j["state"] == "done", j
                break
            time.sleep(0.05)
    return rid


def test_runs_and_open(client, recs):
    runs = client.get("/api/runs").json()
    ids = {r["id"] for r in runs}
    rid = _rid(recs, recs.flow("64"))
    assert rid in ids
    projects = client.get("/api/projects").json()
    assert projects
    _open(client, rid)
    s = client.get("/api/runs/%s/summary" % rid).json()
    assert s["arch"] == "amd64" and s["n"] > 0 and s["checksec"]["main"]["nx"] is True
    n = client.put("/api/runs/%s/notes" % rid, json={"name": "flow run", "tags": ["t1"]}).json()
    assert n["name"] == "flow run"
    assert [r for r in client.get("/api/runs?tag=t1").json() if r["id"] == rid]


@pytest.mark.parametrize("a", ["32", "64"])
def test_endpoints(client, recs, a):
    rid = _open(client, _rid(recs, recs.flow(a)))
    base = "/api/runs/" + rid
    s = client.get(base + "/summary").json()
    n = s["n"]
    ticks = client.get(base + "/ticks", params={"start": 0, "end": 50}).json()
    assert len(ticks) == 50 and all("depth" in t for t in ticks)
    steps = [t for t in ticks if t["kind"] == "step"]
    assert steps and "operands" in steps[0]
    assert client.get(base + "/tick/3").json()["i"] == 3
    st = client.get(base + "/state", params={"t": n}).json()
    assert st["regs"] and st["maps"]
    g = client.get(base + "/resolve", params={"name": "g"}).json()["addr"]
    m = client.get(base + "/mem", params={"t": n, "addr": hex(g), "n": 32}).json()
    assert len(m["hex"]) == 64
    w = client.get(base + "/writer", params={"t": n, "addr": hex(g)}).json()
    assert w["source"] == "step"
    assert client.get(base + "/writers", params={"lo": hex(g), "hi": hex(g + 8)}).json()
    assert client.get(base + "/nav", params={"t": 0, "kind": "call"}).json()["t"] is not None
    assert client.get(base + "/sym", params={"addr": hex(g)}).json()["sym"] == "g"
    main = client.get(base + "/resolve", params={"name": "main"}).json()["addr"]
    dis = client.get(base + "/disasm", params={"addr": hex(main), "n": 4}).json()
    assert len(dis) == 4 and dis[0]["sym"] == "main"
    assert client.get(base + "/find", params={"call": "strcpy"}).json()
    assert client.get(base + "/where", params={"expr": "%s == 0" % ("rax" if a == "64" else "eax")}).json()
    assert client.get(base + "/bytes", params={"text": "BBBB"}).json()
    assert client.get(base + "/diff/regs", params={"t1": 0, "t2": n}).json()
    assert "changes" in client.get(base + "/diff/mem", params={"t1": 0, "t2": n}).json()
    io = client.get(base + "/io", params={"t": n}).json()
    assert io["streams"]
    assert client.get(base + "/inputs").json()
    fr = client.get(base + "/stack", params={"t": n - 5}).json()
    assert fr and fr[0]["slots"]
    assert isinstance(client.get(base + "/stack/events").json(), list)
    back = client.get(base + "/flow/back", params={"t": n, "loc": "[%#x:4]" % g}).json()
    assert back["children"]
    fwd = client.get(base + "/flow/fwd", params={"t": 0, "loc": "[%#x:4]" % g}).json()
    assert "events" in fwd
    tick = [t for t in ticks if t["kind"] == "step" and t["operands"]][0]
    op = client.get(base + "/operand", params={"i": tick["i"], "k": 0}).json()
    assert "value_before" in op or "missing" in op
    assert client.get(base + "/crash").json() is None
    assert isinstance(client.get(base + "/events").json(), list)
    assert isinstance(client.get(base + "/rop").json(), list)
    assert client.get(base + "/fsb").json()
    assert client.get(base + "/shellcode").json()["ticks"] == []
    assert client.get(base + "/files").json()
    r = client.get(base + "/report")
    assert r.status_code == 200 and r.text.startswith("# Run")
    hs = client.get(base + "/heap", params={"t": n}).json()
    assert "chunks" in hs or "missing" in hs
    assert isinstance(client.get(base + "/heap/history").json(), dict)
    assert any(s["name"] == "malloc_chunk" for s in client.get(base + "/structs").json())


def test_struct_and_compare(client, recs):
    rid = _open(client, _rid(recs, recs.heapbins("64")))
    base = "/api/runs/" + rid
    d = client.post(base + "/structs", json={"source": "struct two { long x; long y; };"}).json()
    assert d[0]["size"] == 16
    assert client.delete(base + "/structs/two").json() == {"removed": "two"}
    assert "two" not in [s["name"] for s in client.get(base + "/structs").json()]
    hs = client.get(base + "/heap", params={"t": 300}).json()
    c = hs["chunks"][1]
    v = client.get(base + "/struct", params={"type": "malloc_chunk", "addr": hex(c["addr"]), "t": 300}).json()
    assert {f["name"]: f for f in v["fields"]}["size"]["value"] & ~7 == c["size"]
    ra, rb = _rid(recs, recs.flow("64")), _rid(recs, recs.flow("32"))
    _open(client, rb)
    cmp = client.get("/api/compare", params={"a": ra, "b": ra}).json()
    assert cmp["divergence"]["control"] is None
    p = client.get("/api/compare/point", params={"a": ra, "b": ra, "ta": 10, "tb": 10}).json()
    assert p["regs"] == [] and p["mem"] == []
    assert client.get("/api/runs/nope/summary").status_code == 404


def test_timing_header(client, recs):
    rid = _open(client, _rid(recs, recs.flow("64")))
    r = client.get("/api/runs/%s/state" % rid, params={"t": 5})
    assert float(r.headers["X-Elapsed-Ms"]) >= 0


def test_bad_params(client, recs):
    rid = _open(client, _rid(recs, recs.flow("64")))
    base = "/api/runs/" + rid
    n = client.get(base + "/summary").json()["n"]
    for path, params in [("/mem", {"t": 1, "addr": "zzz"}), ("/state", {"t": -1}), ("/state", {"t": n + 1}),
                         ("/bytes", {"hex": "zz"}), ("/mem", {"t": 1, "addr": "-0x10"})]:
        assert client.get(base + path, params=params).status_code == 400, (path, params)
    # kernel addresses: answered, not a server error
    r = client.get(base + "/mem", params={"t": n, "addr": "0xffffffffff600000", "n": 16})
    assert r.status_code == 200
    assert client.get(base + "/writer", params={"t": n, "addr": "0xffffffffff600000"}).status_code == 200
    assert client.get(base + "/bytes", params={"text": "한글"}).status_code == 200
    assert client.get("/api/runs/nope/notes").status_code == 404
    assert client.put(base + "/notes", json={"tags": 5}).status_code == 400
    assert client.get("/api/runs").status_code == 200
    assert client.get("/api/runs?token=%C3%A9", headers={"X-Pwnix-Token": ""}).status_code == 401


def test_concurrent_open(recs, tmp_path):
    """Two opens of a run that needs ingest share one job; requests during it wait, not fail."""
    import shutil
    import threading
    src = recs.stdin_mix("64")
    root = tmp_path / "runs"
    root.mkdir()
    dst = root / "copy"
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("analysis.db*"))
    c = TestClient(create_app([str(root)], TOKEN), headers={"X-Pwnix-Token": TOKEN})
    a = c.post("/api/runs/copy/open").json()
    b = c.post("/api/runs/copy/open").json()
    if not a["ready"] and not b["ready"]:
        assert a["job"] == b["job"]
    out = []
    th = [threading.Thread(target=lambda: out.append(c.get("/api/runs/copy/summary").status_code)) for _ in range(3)]
    [x.start() for x in th]
    [x.join() for x in th]
    assert out == [200, 200, 200]


def test_folders_open_and_close(recs, tmp_path):
    """File > Open Folder / Close Folder: the server starts with no folder and changes them at runtime."""
    recs.flow("64")
    c = TestClient(create_app([], TOKEN), headers={"X-Pwnix-Token": TOKEN})
    assert c.get("/api/folders").json() == {"roots": []}
    assert c.get("/api/runs").json() == []
    r = c.put("/api/folders", json={"roots": [str(recs.root)]})
    assert r.status_code == 200 and r.json()["runs"] > 0
    assert len(c.get("/api/runs").json()) == r.json()["runs"]
    assert c.put("/api/folders", json={"roots": [str(tmp_path / "missing")]}).status_code == 400
    assert c.put("/api/folders", json={"roots": "x"}).status_code == 400
    assert c.get("/api/folders").json()["roots"] == [str(recs.root)]      # a bad request changes nothing
    assert c.put("/api/folders", json={"roots": []}).json()["runs"] == 0
    assert c.get("/api/runs").json() == []


def test_strings(client, recs):
    """Shift+F12: printable strings of the program's loaded data, at runtime addresses."""
    rid = _rid(recs, recs.fsb("64"))
    _open(client, rid)
    r = client.get("/api/runs/%s/strings" % rid).json()
    assert r["missing"] == [] and r["strings"]
    s = r["strings"][0]
    assert {"addr", "file", "section", "len", "text"} <= set(s)
    assert all(x["len"] >= 4 and len(x["text"]) == x["len"] for x in r["strings"])
    assert any(x["section"] == ".rodata" for x in r["strings"])
    # each address is mapped and holds the string's bytes
    t = client.get("/api/runs/%s/summary" % rid).json()["n"]
    for x in [x for x in r["strings"] if x["section"] == ".rodata"][:3]:
        m = client.get("/api/runs/%s/mem" % rid, params={"t": t, "addr": hex(x["addr"]), "n": x["len"]}).json()
        assert bytes.fromhex(m["hex"]).decode("latin-1") == x["text"]
    longer = client.get("/api/runs/%s/strings" % rid, params={"min": 10}).json()["strings"]
    assert len(longer) < len(r["strings"]) and all(x["len"] >= 10 for x in longer)
    every = client.get("/api/runs/%s/strings" % rid, params={"scope": "all"}).json()
    assert len(every["strings"]) >= len(r["strings"])


def test_source_endpoints(recs):
    rid = _rid(recs, recs.frames("64"))
    app = create_app([str(recs.root)], TOKEN)
    c = TestClient(app, headers={"X-Pwnix-Token": TOKEN})
    _open(c, rid)
    files = c.get("/api/runs/%s/source/files" % rid).json()
    fr = [f for f in files if f["name"] == "frames.c"]
    assert fr and fr[0]["local"]
    n = c.get("/api/runs/%s/summary" % rid).json()["n"]
    hit = None
    for t in range(0, n, 7):
        w = c.get("/api/runs/%s/source/at" % rid, params={"t": t}).json()
        if w["line"] and w["func"] == "main":
            hit = (t, w)
            break
    assert hit
    t, w = hit
    v = c.get("/api/runs/%s/source/file" % rid, params={"file": w["file"]}).json()
    assert v["lines"] and v["code"] and v["hits"]
    nt = c.get("/api/runs/%s/source/step" % rid, params={"t": t, "d": 1}).json()["t"]
    assert nt > t
    assert c.get("/api/runs/%s/source/goto" % rid, params={"file": w["file"], "line": w["line"], "t": 0}).json()["t"] is not None
    assert c.get("/api/runs/%s/source/file" % rid, params={"file": "/no/such.c"}).status_code == 404
    L = c.get("/api/runs/%s/listing" % rid, params={"t": t}).json()
    assert L["name"] == "main" and L["insns"]
    sc = c.get("/api/runs/%s/scope" % rid, params={"t": t}).json()
    rows = c.get("/api/runs/%s/scope/%d/rows" % (rid, sc["uid"]), params={"offset": 0, "limit": 2000}).json()
    br = [r for r in rows if r.get("branch")]
    assert br and any(r["branch"]["cond"] for r in br)
    assert c.put("/api/sources", json={"dirs": [str(recs.root)]}).json()["dirs"] == [str(recs.root)]
    assert c.put("/api/sources", json={"dirs": []}).json()["dirs"] == []


def test_symsearch_and_pick_endpoints(recs):
    rid = _rid(recs, recs.loops("64"))
    app = create_app([str(recs.root)], TOKEN)
    c = TestClient(app, headers={"X-Pwnix-Token": TOKEN})
    _open(c, rid)
    g = c.get("/api/runs/%s/symsearch" % rid, params={"q": "sq"}).json()
    assert g[0]["name"] == "sq" and g[0]["count"] == 2 and len(g[0]["hits"]) == 2
    t = g[0]["hits"][0]["t"]
    w = c.get("/api/runs/%s/source/at" % rid, params={"t": t}).json()
    r = c.get("/api/runs/%s/source/pick" % rid, params={"file": w["file"], "line": w["line"], "t": 0}).json()
    assert r["t"] is not None and "wrapped" in r


def test_breakpoints_endpoint(recs):
    rid = _rid(recs, recs.loops("64"))
    app = create_app([str(recs.root)], TOKEN)
    c = TestClient(app, headers={"X-Pwnix-Token": TOKEN})
    _open(c, rid)
    g = c.get("/api/runs/%s/symsearch" % rid, params={"q": "sq"}).json()
    t = g[0]["hits"][0]["t"]
    w = c.get("/api/runs/%s/source/at" % rid, params={"t": t}).json()
    url = "/api/runs/%s/breakpoints/next" % rid
    bps = [{"id": "a", "addr": hex(w["pc"])}]
    first = c.post(url, json={"t": -1, "d": 1, "bps": bps}).json()
    assert first == {"t": t, "id": "a"}
    second = c.post(url, json={"t": t, "d": 1, "bps": bps}).json()
    assert second["t"] == g[0]["hits"][1]["t"] and second["id"] == "a"
    assert c.post(url, json={"t": second["t"], "d": 1, "bps": bps}).json() == {"t": None}
    assert c.post(url, json={"t": second["t"], "d": -1, "bps": bps}).json() == first
    assert c.post(url, json={"t": 0, "d": 1, "bps": "x"}).status_code == 400
    of = c.get("/api/runs/%s/source/of" % rid, params={"addr": hex(w["pc"])}).json()
    assert of == {"file": w["file"], "name": w["name"], "line": w["line"]}
    assert c.get("/api/runs/%s/source/of" % rid, params={"addr": "0x10"}).json()["file"] is None
    assert c.post(url, json={"t": 10 ** 9, "d": 1, "bps": bps}).status_code == 400
