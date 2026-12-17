"""Local analysis server (interface 4): the Python API as JSON over HTTP.

Only 127.0.0.1, a per-start token (header X-Pwnix-Token or ?token=), and Host checks.
Long operations (ingest) are jobs polled at /api/jobs/{id}.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
import traceback
import uuid
from typing import Optional

from ..types import Missing, to_json
from ..workspace import Workspace

WEB_DIST = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web", "dist")


class Jobs:
    def __init__(self):
        self.jobs = {}
        self.lock = threading.Lock()

    def start(self, fn, label):
        jid = uuid.uuid4().hex[:12]
        job = {"id": jid, "label": label, "state": "running", "progress": None, "result": None,
               "error": None, "started": time.time()}
        with self.lock:
            self.jobs[jid] = job

        def progress(p):
            job["progress"] = p

        def runner():
            try:
                job["result"] = to_json(fn(progress))
                job["state"] = "done"
            except Exception as ex:                     # noqa: BLE001 — reported to the UI
                job["state"] = "error"
                job["error"] = "%s: %s" % (type(ex).__name__, ex)
                job["trace"] = traceback.format_exc()
        threading.Thread(target=runner, daemon=True).start()
        return job

    def get(self, jid):
        return self.jobs.get(jid)


min_ = min


def create_app(roots, token=None):
    from fastapi import FastAPI, HTTPException, Request, Body
    from fastapi.responses import JSONResponse, FileResponse, PlainTextResponse, Response

    token = token or secrets.token_urlsafe(24)
    ws = Workspace(*roots, default=False)
    jobs = Jobs()
    app = FastAPI(title="pwnix analyzer", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.state.workspace = ws

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost", "testserver"):
            return PlainTextResponse("bad host", status_code=403)
        if request.url.path.startswith("/api/"):
            got = request.headers.get("x-pwnix-token") or request.query_params.get("token")
            if not got or not secrets.compare_digest(got.encode("utf-8", "replace"), token.encode()):
                return PlainTextResponse("bad token", status_code=401)
            # requests carry expressions, notes, C declarations: nothing near a megabyte
            try:
                big = int(request.headers.get("content-length") or 0) > (1 << 20)
            except ValueError:
                big = True
            if big or request.headers.get("transfer-encoding"):
                return PlainTextResponse("request too large", status_code=413)
        t0 = time.perf_counter()
        resp = await call_next(request)
        resp.headers["X-Elapsed-Ms"] = "%.1f" % ((time.perf_counter() - t0) * 1000)
        return resp

    @app.exception_handler(ValueError)
    @app.exception_handler(OverflowError)
    @app.exception_handler(TypeError)
    @app.exception_handler(KeyError)             # a field missing from a request body
    @app.exception_handler(RecursionError)       # an expression nested too deeply
    async def bad_request(request: Request, ex: Exception):
        return JSONResponse({"detail": "%s: %s" % (type(ex).__name__, ex)}, status_code=400)

    @app.exception_handler(Exception)
    async def server_error(request: Request, ex: Exception):
        # any other failure still answers in JSON, so the page can show what went wrong
        import traceback
        traceback.print_exc()
        return JSONResponse({"detail": "internal error: %s: %s" % (type(ex).__name__, ex)}, status_code=500)

    def J(x):
        return JSONResponse(to_json(x))

    def run_of(rid):
        if ws.info(rid) is None:
            raise HTTPException(404, "no run %s" % rid)
        return ws.open(rid)

    def num(v, default=None):
        """An address or integer parameter (decimal or 0x hex) in [0, 2^64)."""
        if v is None or v == "":
            return default
        try:
            x = int(str(v).strip(), 0)
        except ValueError:
            raise HTTPException(400, "not a number: %r" % v)
        if not 0 <= x < 1 << 64:
            raise HTTPException(400, "out of range: %r" % v)
        return x

    def span(run, t0, t1):
        """A time range clamped to [0, n] (t1 None = the end)."""
        t1 = run.n if t1 is None else t1
        t0 = min(max(t0, 0), run.n)
        return t0, min(max(t1, t0), run.n)

    def tt(run, t):
        """A time in [0, n]."""
        if t is None:
            return run.n
        if not 0 <= t <= run.n:
            raise HTTPException(400, "t=%d is outside 0..%d" % (t, run.n))
        return t

    # ---------------------------------------------------------- folders --
    @app.get("/api/folders")
    def folders():
        return J({"roots": ws.roots})

    @app.put("/api/folders")
    def folders_set(body: dict = Body(...)):
        """Folders to look for runs in (File > Open Folder / Close Folder): {"roots": [path, ...]}."""
        roots = body.get("roots")
        if not isinstance(roots, list) or not all(isinstance(r, str) and r for r in roots):
            raise HTTPException(400, "roots must be a list of paths")
        bad = [r for r in roots if not os.path.isdir(r)]
        if bad:
            raise HTTPException(400, "not a folder: %s" % bad[0])
        ws.set_roots(roots)
        return J({"roots": ws.roots, "runs": len(ws.scan())})

    # ------------------------------------------------------------- runs --
    @app.get("/api/projects")
    def projects():
        ws.scan()
        return J(ws.projects())

    @app.get("/api/runs")
    def runs(project: Optional[str] = None, tag: Optional[str] = None, reason: Optional[str] = None):
        return J(ws.runs(project=project, tag=tag, reason=reason))

    @app.post("/api/runs/{rid}/open")
    def open_(rid: str):
        info = ws.info(rid)
        if info is None:
            raise HTTPException(404, "no run %s" % rid)
        from .. import ingest
        if rid in ws._open or not ingest.needs_ingest(info.path):
            ws.open(rid)
            return J({"ready": True})
        with jobs.lock:
            running = [j for j in jobs.jobs.values() if j["label"] == "ingest " + rid and j["state"] == "running"]
        if running:
            return J({"ready": False, "job": running[0]["id"]})
        job = jobs.start(lambda progress: (ws.open(rid, progress=progress), {"ready": True})[1],
                         "ingest " + rid)
        return J({"ready": False, "job": job["id"]})

    @app.get("/api/jobs/{jid}")
    def job(jid: str):
        j = jobs.get(jid)
        if j is None:
            raise HTTPException(404, "no job")
        return J({k: v for k, v in j.items() if k != "trace"})

    @app.get("/api/runs/{rid}/notes")
    def notes_get(rid: str):
        if ws.info(rid) is None:
            raise HTTPException(404, "no run %s" % rid)
        return J(ws.notes(rid).to_json())

    @app.put("/api/runs/{rid}/notes")
    def notes_put(rid: str, body: dict = Body(...)):
        if ws.info(rid) is None:
            raise HTTPException(404, "no run %s" % rid)
        n = ws.notes(rid)
        n.update(body)
        return J(n.to_json())

    @app.get("/api/runs/{rid}/summary")
    def summary(rid: str):
        run = run_of(rid)
        from ..attack import checksec
        info = ws.info(rid)
        return J({
            "id": run.id, "n": run.n, "arch": run.arch, "w": run.w, "end": run.end,
            "summary": run.summary, "main": run.main_path, "regs": list(run.regs(0).keys()),
            "ip": run.ip, "sp": run.sp, "bp": run.bp, "info": info,
            "files": run.files.list(), "checksec": checksec(run),
            "entry": run.addr("main") if not isinstance(run.addr("main"), Missing) else None,
        })

    # ----------------------------------------------------------- ticks --
    def tick_rows(run, idx, depths=None, scope=None):
        from ..symbols import target_sym
        from ..stack import frame_name
        out = []
        if not idx:
            return out
        lo, hi = idx[0], idx[-1] + 1
        by_i = {tk.i: tk for tk in run.ticks(lo, hi)} if hi - lo <= 4 * len(idx) + 64 else \
            {i: run.tick(i) for i in idx}
        from ..source import pcs as _pcs
        nxt = _pcs(run, lo + 1, hi + 1) if hi - lo <= 4 * len(idx) + 64 else \
            {i + 1: p for i in idx for p in [_pcs(run, i + 1, i + 2).get(i + 1)] if p is not None}
        for i in idx:
            tk = by_i.get(i)
            if tk is None:
                continue
            row = {"i": tk.i, "kind": tk.kind, "pc": tk.pc, "mode": tk.mode, "text": tk.text,
                   "sym": run.symbols.lookup(tk.pc, tk.i)}
            if depths is not None:
                row["depth"] = depths.get(tk.i, 0)
            if tk.kind == "step":
                d = run.insn(tk.i)
                if d is not None:
                    row["mnemonic"], row["op_str"] = d.mnemonic, d.op_str
                    row["operands"] = d.operands
                    if d.is_jump and tk.i + 1 in nxt:
                        # which way it went: the next tick's pc
                        to = nxt[tk.i + 1]
                        imm = d.operands[0].get("imm") if d.operands and d.operands[0].get("kind") == "imm" else None
                        cond = d.mnemonic.split()[-1] not in ("jmp", "ljmp")      # "bnd jmp" too
                        row["branch"] = {"cond": cond, "taken": to != tk.pc + d.size or (imm is not None and to == imm),
                                         "to": to, "back": to < tk.pc}
                        if imm is None:
                            row["branch"]["sym"] = run.symbols.lookup(to, tk.i)
                    ts = target_sym(run, d, tk.i)
                    if ts:
                        row["target_sym"] = ts
                        if "<" not in (row["text"] or ""):         # gdb's text may already name it
                            row["text"] = "%s <%s>" % (row["text"], ts)
            else:
                row["name"] = tk.name
            c = scope.child_at.get(tk.i) if scope is not None else None
            if c is not None:
                end = c.exit if c.exit is not None else run.n
                ch = {"uid": c.uid, "name": frame_name(run, c), "entered": c.entered, "exit": c.exit,
                      "ticks": end - c.entered, "via": c.via}
                m = run.map_of(c.func, c.entered)
                if ch["name"].endswith("@plt") or (m is not None and m.kind in ("libc", "ld", "file", "vdso")):
                    # a library call: show what it did on the calling line
                    lib = run.store.q("SELECT i FROM ticks WHERE i >= ? AND i < ? AND kind != 0 LIMIT 2",
                                      (c.entered, end))
                    if len(lib) == 1:
                        lt = run.tick(lib[0][0])
                        ch["lib"] = {"i": lt.i, "kind": lt.kind, "text": lt.text}
                row["child"] = ch
            out.append(row)
        return out

    @app.get("/api/runs/{rid}/ticks")
    def ticks(rid: str, start: int = 0, end: int = 200):
        run = run_of(rid)
        start = max(0, start)
        end = min(end, start + 2000, run.n)
        from ..stack import call_depths
        return J(tick_rows(run, list(range(start, end)), call_depths(run, start, end)))

    # ---------------------------------------------------- function scopes --
    @app.get("/api/runs/{rid}/scope")
    def scope(rid: str, t: int):
        """The function call running at t: its own ticks, callers (breadcrumb)."""
        run = run_of(rid)
        from ..stack import scope_at, frame_name
        t = tt(run, t)
        sc, chain = scope_at(run, t)
        c = sc.child_at.get(t)
        crumbs = [{"uid": -1, "name": "(top level)", "entered": 0, "call_t": None}]
        for f in chain:
            crumbs.append({"uid": f.uid, "name": frame_name(run, f), "entered": f.entered,
                           "call_t": f.entered - 1, "via": f.via})
        return J({"uid": sc.uid, "name": crumbs[-1]["name"], "lo": sc.lo, "hi": sc.hi, "count": sc.count,
                  "index": sc.index_of(t), "crumbs": crumbs,
                  "child": {"uid": c.uid, "entered": c.entered, "name": frame_name(run, c)} if c is not None else None,
                  "parent_t": (sc.lo - 1) if sc.frame is not None else None,
                  "return_t": sc.frame.exit if sc.frame is not None else None})

    @app.get("/api/runs/{rid}/scope/{uid}/rows")
    def scope_rows(rid: str, uid: int, offset: int = 0, limit: int = 200):
        run = run_of(rid)
        from ..stack import scope_of
        from ..stack import shadow
        if uid != -1 and not 0 <= uid < len(shadow(run).all):
            raise HTTPException(404, "no call %d (the run was re-read?)" % uid)
        sc = scope_of(run, uid)
        idx = sc.ticks(max(0, offset), min(max(limit, 1), 2000))
        return J(tick_rows(run, idx, scope=sc))

    @app.get("/api/runs/{rid}/scope_step")
    def scope_step(rid: str, t: int, d: int = 1, n: int = 1):
        """Step over: the next/previous tick of the function running at t (n times)."""
        run = run_of(rid)
        from ..stack import scope_at
        t = tt(run, t)
        sc, _ = scope_at(run, t)
        for _k in range(min(max(n, 1), 10000)):
            nt = sc.step(t, 1 if d > 0 else -1)
            nt = max(0, min(run.n, nt))
            if nt == t:
                break
            t = nt
            if not (sc.lo <= t < sc.hi) or sc.index_of(t) is None:
                break                                          # left the function
        return J({"t": t})

    @app.get("/api/runs/{rid}/tick/{i}")
    def tick(rid: str, i: int):
        run = run_of(rid)
        tk = run.tick(i)
        if tk is None:
            raise HTTPException(404, "no tick")
        return J(tk)

    @app.get("/api/runs/{rid}/state")
    def state(rid: str, t: int):
        run = run_of(rid)
        t = tt(run, t)
        st = run.at(t)
        regs = st.regs
        prev = run.regs(t - 1) if t > 0 else regs
        out = []
        for k, v in regs.items():
            vk = run.classify(v, t) if isinstance(v, int) else None
            out.append({"reg": k, "value": v, "changed": prev.get(k) != v,
                        "kind": vk.region if vk else None, "sym": vk.sym if vk else None,
                        "string": vk.string if vk else None})
        return J({"t": t, "regs": out, "maps": st.maps})

    @app.get("/api/runs/{rid}/mem")
    def mem(rid: str, t: int, addr: str, n: int = 256):
        run = run_of(rid)
        t = tt(run, t)
        a = num(addr)
        n = max(1, min(n, 1 << 16))
        b = run.at(t).mem(a, n)
        # bytes written by the previous tick (highlight)
        changed = []
        if t > 0:
            for i, seq, wa, old, new, src in run.store.writes_in(a, a + n, t - 1, t):
                changed.append([wa, len(new)])
        # value kinds of aligned words
        w = run.w
        kinds = []
        first = (a + w - 1) // w * w
        for wa in range(first, a + n - w + 1, w):
            o = wa - a
            if all(b.known[o:o + w]):
                v = int.from_bytes(b.data[o:o + w], "little")
                m = run.map_of(v, t)
                if m is not None:
                    kinds.append([wa, m.kind])
        return J({"addr": a, "hex": b.data.hex(), "known": None if b.complete else b.known.hex(),
                  "changed": changed, "kinds": kinds})

    @app.get("/api/runs/{rid}/writer")
    def writer(rid: str, t: int, addr: str):
        run = run_of(rid)
        t = tt(run, t)
        return J(run.last_writer(num(addr), t))

    @app.get("/api/runs/{rid}/writers")
    def writers(rid: str, lo: str, hi: str, t0: int = 0, t1: Optional[int] = None):
        run = run_of(rid)
        t0, t1 = span(run, t0, t1)
        return J(run.writers(num(lo), num(hi), t0, t1)[:2000])

    @app.get("/api/runs/{rid}/nav")
    def nav(rid: str, t: int, dir: str = "next", kind: Optional[str] = None, name: Optional[str] = None):
        run = run_of(rid)
        t = tt(run, t)
        r = run.next(t, kind, name) if dir == "next" else run.prev(t, kind, name)
        return J({"t": r})

    @app.get("/api/runs/{rid}/sym")
    def sym(rid: str, addr: str, t: Optional[int] = None):
        run = run_of(rid)
        t = tt(run, t)
        return J({"sym": run.sym(num(addr), t), "kind": run.classify(num(addr), t)})

    @app.get("/api/runs/{rid}/resolve")
    def resolve(rid: str, name: str, t: Optional[int] = None):
        run = run_of(rid)
        return J({"addr": run.addr(name, None if t is None else tt(run, t))})

    @app.get("/api/runs/{rid}/strings")
    def strings(rid: str, min: int = 4, scope: str = "main", limit: int = 20000):
        """Printable strings in the mapped files (IDA's Strings window): main binary or all files."""
        run = run_of(rid)
        from ..symbols import file_strings
        return J(file_strings(run, min_len=max(2, min), scope=scope, limit=min_(limit, 100000)))

    # ----------------------------------------------------------- source --
    @app.get("/api/sources")
    def sources_get():
        from .. import source as S
        return J({"dirs": S.get_dirs()})

    @app.put("/api/sources")
    def sources_set(body: dict = Body(...)):
        """Extra folders to look for source files in: {"dirs": [path, ...]}."""
        from .. import source as S
        dirs = body.get("dirs")
        if not isinstance(dirs, list) or not all(isinstance(d, str) for d in dirs):
            raise HTTPException(400, "dirs must be a list of paths")
        return J({"dirs": S.set_dirs(dirs)})

    @app.get("/api/runs/{rid}/source/at")
    def source_at(rid: str, t: int):
        """Source file and line of the instruction at tick t."""
        run = run_of(rid)
        from .. import source as S
        return J(S.where(run, tt(run, t)))

    @app.get("/api/runs/{rid}/source/of")
    def source_of(rid: str, addr: str):
        """Source file and line of a code address ({file: null} without line information)."""
        run = run_of(rid)
        from .. import source as S
        h = S.line_of(run, num(addr))
        if h is None:
            return J({"file": None, "name": None, "line": None})
        lt, fi, line = h
        return J({"file": lt.files[fi]["path"], "name": lt.files[fi]["name"], "line": line})

    @app.get("/api/runs/{rid}/source/files")
    def source_files(rid: str):
        run = run_of(rid)
        from .. import source as S
        return J(S.files_list(run))

    @app.get("/api/runs/{rid}/source/file")
    def source_file(rid: str, file: str):
        """Text of a source file (by the path the compiler recorded), its lines with code, run counts."""
        run = run_of(rid)
        from .. import source as S
        v = S.file_view(run, file)
        if v is None:
            raise HTTPException(404, "no line information for %s" % file)
        return J(v)

    @app.post("/api/runs/{rid}/source/provide")
    def source_provide(rid: str, body: dict = Body(...)):
        """Use a local file for a recorded source path: {"file": recorded path, "path": local file}."""
        run_of(rid)
        from .. import source as S
        try:
            S.provide(str(body.get("file") or ""), str(body.get("path") or ""))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return J({"ok": True})

    @app.get("/api/runs/{rid}/source/goto")
    def source_goto(rid: str, file: str, line: int, t: int, d: int = 1):
        """Next (d=1) / previous (d=-1) tick that runs a source line."""
        run = run_of(rid)
        from .. import source as S
        return J({"t": S.goto_line(run, file, line, tt(run, t), 1 if d > 0 else -1)})

    @app.get("/api/runs/{rid}/source/pick")
    def source_pick(rid: str, file: str, line: int, t: int, d: int = 1):
        """The run of a line a click means: first in the current call (else a caller's), the
        next one when t is already on the line; d=-1 the one before."""
        run = run_of(rid)
        from .. import source as S
        return J(S.pick_line(run, file, line, tt(run, t), 1 if d > 0 else -1) or {"t": None})

    @app.post("/api/runs/{rid}/breakpoints/next")
    def breakpoints_next(rid: str, body: dict = Body(...)):
        """Nearest breakpoint hit after (d=1) / before (d=-1) t: {"t", "d", "bps": [{"id", "addr"} |
        {"id", "file", "line"}]}. t=-1 with d=1 searches from the first tick (run from the start)."""
        run = run_of(rid)
        from .. import breakpoints as B
        bps = body.get("bps")
        if not isinstance(bps, list) or not all(isinstance(b, dict) for b in bps):
            raise HTTPException(400, "bps must be a list of breakpoints")
        if len(bps) > B.MAX_BPS:
            raise HTTPException(400, "at most %d breakpoints" % B.MAX_BPS)
        d = 1 if (body.get("d") or 1) > 0 else -1
        t = body.get("t")
        if not isinstance(t, int):
            raise HTTPException(400, "t must be a tick")
        t = -1 if (t == -1 and d > 0) else tt(run, t)
        return J(B.nearest(run, bps, t, d))

    @app.get("/api/runs/{rid}/source/step")
    def source_step(rid: str, t: int, d: int = 1, into: bool = False):
        """One source line: over calls (into=false) or into them; d=-1 goes back (over only)."""
        run = run_of(rid)
        from .. import source as S
        return J({"t": S.step_line(run, tt(run, t), 1 if d > 0 else -1, into=into)})

    @app.get("/api/runs/{rid}/listing")
    def listing_(rid: str, t: int):
        """The function running at t in address order: run counts, branch directions, source lines."""
        run = run_of(rid)
        from ..listing import listing
        return J(listing(run, tt(run, t)))

    @app.get("/api/runs/{rid}/locals")
    def locals_(rid: str, t: int):
        """Local variables of the calls running at t (innermost first) — names for the Memory panel."""
        run = run_of(rid)
        return J(run.locals(tt(run, t)))

    @app.get("/api/runs/{rid}/disasm")
    def disasm(rid: str, addr: str, n: int = 32, t: Optional[int] = None):
        run = run_of(rid)
        from ..symbols import disasm_range
        return J(disasm_range(run, num(addr), min(max(n, 1), 512), tt(run, t)))

    # ----------------------------------------------------------- search --
    @app.get("/api/runs/{rid}/find")
    def find(rid: str, at: Optional[str] = None, call: Optional[str] = None, syscall: Optional[str] = None,
             signal: Optional[str] = None, where: Optional[str] = None, nth: Optional[int] = None,
             t0: int = 0, t1: Optional[int] = None, last: bool = False):
        run = run_of(rid)
        if max(len(at or ""), len(where or ""), len(call or ""), len(syscall or "")) > 2000:
            raise HTTPException(400, "query too long")
        t0, t1 = span(run, t0, t1)
        return J(run.find(at=at, call=call, syscall=syscall, signal=signal, where=where, nth=nth,
                          t0=t0, t1=t1, last=last))

    @app.get("/api/runs/{rid}/symsearch")
    def symsearch(rid: str, q: str):
        """Where code named like q ran: function calls, library calls, syscalls (G in the UI)."""
        run = run_of(rid)
        from ..search import symbol_search
        return J(symbol_search(run, q))

    @app.get("/api/runs/{rid}/where")
    def where(rid: str, expr: str, t0: int = 0, t1: Optional[int] = None):
        run = run_of(rid)
        if len(expr) > 2000:
            raise HTTPException(400, "expression too long")
        t0, t1 = span(run, t0, t1)
        return J(run.where(expr, t0, t1))

    @app.get("/api/runs/{rid}/when")
    def when(rid: str, addr: str, size: int, value: str):
        run = run_of(rid)
        return J(run.when_value(num(addr), size, num(value)))

    @app.get("/api/runs/{rid}/bytes")
    def search_bytes(rid: str, hex: Optional[str] = None, text: Optional[str] = None):
        run = run_of(rid)
        try:
            needle = bytes.fromhex(hex) if hex else (text or "").encode("utf-8")
        except ValueError:
            raise HTTPException(400, "bad hex string")
        return J(run.search_bytes(needle))

    # ---------------------------------------------------------- compare --
    @app.get("/api/runs/{rid}/diff/mem")
    def diff_mem(rid: str, t1: int, t2: int, regions: Optional[str] = None):
        run = run_of(rid)
        t1, t2 = tt(run, t1), tt(run, t2)
        return J(run.diff_mem(t1, t2, regions.split(",") if regions else None))

    @app.get("/api/runs/{rid}/diff/regs")
    def diff_regs(rid: str, t1: int, t2: int):
        run = run_of(rid)
        return J(run.diff_regs(tt(run, t1), tt(run, t2)))

    @app.get("/api/compare")
    def compare(a: str, b: str):
        from ..compare import compare_runs
        return J(compare_runs(run_of(a), run_of(b)))

    @app.get("/api/compare/point")
    def compare_point(a: str, b: str, ta: int, tb: int):
        from ..compare import compare_points
        ra, rb = run_of(a), run_of(b)
        return J(compare_points(ra, tt(ra, ta), rb, tt(rb, tb)))

    # ---------------------------------------------------------- analyses --
    @app.get("/api/runs/{rid}/io")
    def io(rid: str, t: int):
        run = run_of(rid)
        return J(run.io(tt(run, t)))

    @app.get("/api/runs/{rid}/inputs")
    def inputs(rid: str):
        return J(run_of(rid).input_map())

    @app.get("/api/runs/{rid}/stack")
    def stack(rid: str, t: int):
        run = run_of(rid)
        return J(run.stack(tt(run, t)))

    @app.get("/api/runs/{rid}/stack/events")
    def stack_events(rid: str):
        return J(run_of(rid).stack_events())

    @app.post("/api/runs/{rid}/stack/names")
    def stack_names(rid: str, body: dict = Body(...)):
        run = run_of(rid)
        from ..stack import set_slot_name
        if not isinstance(body.get("func"), (int, str)) or body.get("cfa_off") is None or body.get("size") is None:
            raise HTTPException(400, "func, cfa_off and size are required")
        return J(set_slot_name(run, body["func"], int(body["cfa_off"]), int(body["size"]), str(body.get("name") or ""),
                               body.get("type")))

    @app.get("/api/runs/{rid}/heap")
    def heap(rid: str, t: int):
        run = run_of(rid)
        return J(run.heap(tt(run, t)))

    @app.get("/api/runs/{rid}/heap/history")
    def heap_history(rid: str, addr: Optional[str] = None):
        run = run_of(rid)
        return J(run.chunk_history(num(addr) if addr else None))

    @app.get("/api/runs/{rid}/structs")
    def structs(rid: str):
        from ..structs import list_structs
        return J(list_structs(run_of(rid)))

    @app.post("/api/runs/{rid}/structs")
    def struct_define(rid: str, body: dict = Body(...)):
        from ..structs import define
        return J(define(run_of(rid), body["source"]))

    @app.delete("/api/runs/{rid}/structs/{name}")
    def struct_remove(rid: str, name: str):
        from ..structs import remove
        return J(remove(run_of(rid), name))

    @app.get("/api/runs/{rid}/struct")
    def struct(rid: str, type: str, addr: str, t: int):
        run = run_of(rid)
        return J(run.struct(type, num(addr), tt(run, t)))

    @app.get("/api/runs/{rid}/flow/back")
    def flow_back(rid: str, t: int, loc: str, follow: str = "copy", depth: int = 64):
        run = run_of(rid)
        return J(run.flow.back(tt(run, t), loc, follow=follow, depth=min(max(depth, 0), 256)))

    @app.get("/api/runs/{rid}/flow/fwd")
    def flow_fwd(rid: str, t: int, loc: str, follow: str = "copy", limit: int = 200000):
        run = run_of(rid)
        return J(run.flow.fwd(tt(run, t), loc, follow=follow, limit=min(max(limit, 0), 5_000_000)))

    @app.get("/api/runs/{rid}/operand")
    def operand(rid: str, i: int, k: int):
        return J(run_of(rid).flow.operand(i, k))

    @app.get("/api/runs/{rid}/crash")
    def crash(rid: str):
        return J(run_of(rid).crash())

    @app.get("/api/runs/{rid}/events")
    def events(rid: str):
        """Notable events: stack events, signals, crash, exec, syscalls summary."""
        run = run_of(rid)
        from ..attack import notable
        return J(notable(run))

    @app.get("/api/runs/{rid}/rop")
    def rop(rid: str):
        return J(run_of(rid).rop())

    @app.get("/api/runs/{rid}/fsb")
    def fsb(rid: str, i: Optional[int] = None):
        run = run_of(rid)
        if i is None:
            return J(run.fsb_calls())
        return J(run.fsb(i))

    @app.get("/api/runs/{rid}/shellcode")
    def shellcode(rid: str):
        return J(run_of(rid).shellcode())

    @app.get("/api/runs/{rid}/files")
    def files(rid: str):
        return J(run_of(rid).files.list())

    @app.post("/api/runs/{rid}/files/provide")
    def files_provide(rid: str, body: dict = Body(...)):
        run = run_of(rid)
        p = body["path"]
        if not isinstance(p, str) or not p.strip() or not os.path.exists(p):
            raise HTTPException(400, "no such file or folder: %r" % (p,))
        res = run.files.provide(p)
        from .. import source as _src
        _src.forget()
        for r in list(ws._open.values()):        # other open runs may use the same files
            r.forget_files()
        return J(res)

    @app.get("/api/runs/{rid}/report")
    def report(rid: str):
        from ..attack import markdown
        return PlainTextResponse(markdown(run_of(rid)), media_type="text/markdown; charset=utf-8")

    # ------------------------------------------------------------ static --
    @app.get("/")
    def index():
        p = os.path.join(WEB_DIST, "index.html")
        if not os.path.exists(p):
            return PlainTextResponse("UI not built: run `npm run build` in web/", status_code=500)
        return FileResponse(p, headers={"Cache-Control": "no-store"})

    @app.get("/favicon.svg")
    def favicon():
        p = os.path.join(WEB_DIST, "favicon.svg")
        if not os.path.isfile(p):
            raise HTTPException(404)
        return FileResponse(p, media_type="image/svg+xml", headers={"Cache-Control": "max-age=86400"})

    @app.get("/assets/{name}")
    def assets(name: str):
        p = os.path.normpath(os.path.join(WEB_DIST, "assets", name))
        if not p.startswith(os.path.join(WEB_DIST, "assets")) or not os.path.isfile(p):
            raise HTTPException(404)
        return FileResponse(p, headers={"Cache-Control": "max-age=31536000, immutable"})

    return app


def serve(roots, port=0, open_browser=True, host="127.0.0.1"):
    import socket
    import uvicorn
    token = secrets.token_urlsafe(24)
    app = create_app(roots, token)
    if not port:
        s = socket.socket()
        s.bind((host, 0))
        port = s.getsockname()[1]
        s.close()
    url = "http://%s:%d/?token=%s" % (host, port, token)
    print("pwnix analyzer: %s" % url, flush=True)
    if open_browser:
        try:
            import webbrowser
            threading.Timer(0.8, lambda: webbrowser.open(url)).start()
        except Exception:                                  # noqa: BLE001
            pass
    uvicorn.run(app, host=host, port=port, log_level="warning")
