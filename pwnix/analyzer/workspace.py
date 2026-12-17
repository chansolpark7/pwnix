"""Runs grouped by program, notes (spec 2.1).

A project is the sha256 of the main binary. Project-wide user data (stack slot names,
struct definitions) lives in `<runs dir>/.pwnix/projects/<sha256>.json`; per-run notes
in `<run>/notes.json`. Recorder files are never modified.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from .run import open_run


def is_run_dir(p):
    return os.path.isfile(os.path.join(p, "meta.json")) and (
        os.path.isfile(os.path.join(p, "events.jsonl")) or os.path.isfile(os.path.join(p, "events.jsonl.gz")))


def main_file_event(run_dir, meta=None):
    """The `file` event of the main binary, read from the head of events.jsonl."""
    meta = meta if meta is not None else _load(os.path.join(run_dir, "meta.json"))
    want = meta.get("path_real")
    p = os.path.join(run_dir, "events.jsonl")
    opener = open
    if not os.path.exists(p):
        p, opener = p + ".gz", gzip.open
    try:
        with opener(p, "rt") as f:
            for k, line in enumerate(f):
                if k > 200:
                    break
                if '"t":"file"' in line or '"t": "file"' in line:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if want is None or e.get("path") == want:
                        return e
    except OSError:
        pass
    return None


_FILE_LOCKS = {}
_FILE_LOCKS_LOCK = threading.Lock()


def _file_lock(path):
    """One lock per file: a read-modify-write of it is not interleaved with another."""
    with _FILE_LOCKS_LOCK:
        return _FILE_LOCKS.setdefault(os.path.abspath(path), threading.RLock())


def _write_json(path, obj, indent=1):
    """Atomic write: a unique temp file next to it, then replace (retried: on Windows a reader
    holding the file open makes the replace fail for a moment)."""
    import tempfile
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=indent)
        for k in range(20):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if k == 19:
                    raise
                time.sleep(0.05)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _text_ok(s):
    """A string that can be stored and sent as UTF-8 (no lone surrogates)."""
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


class Notes:
    """User notes of one run: name, memo, tags."""

    def __init__(self, run_dir):
        self.path = os.path.join(run_dir, "notes.json")
        self._read()

    def _read(self):
        d = _load(self.path)
        if not isinstance(d, dict):
            d = {}
        ok = lambda x: isinstance(x, str) and _text_ok(x)      # noqa: E731
        self.name = d.get("name") if ok(d.get("name")) else ""
        self.memo = d.get("memo") if ok(d.get("memo")) else ""
        self.tags = [x for x in d.get("tags", []) if ok(x)] if isinstance(d.get("tags"), list) else []
        self.bookmarks = list(d.get("bookmarks", [])) if isinstance(d.get("bookmarks"), list) else []

    def save(self):
        _write_json(self.path, self.to_json())

    def to_json(self):
        return {"name": self.name, "memo": self.memo, "tags": self.tags, "bookmarks": self.bookmarks}

    def update(self, d):
        """Set fields; raises ValueError on a wrong type (nothing is saved then)."""
        for k in ("name", "memo"):
            if k in d and not isinstance(d[k], str):
                raise ValueError("%s must be a string" % k)
        for k in ("tags", "bookmarks"):
            if k in d and not isinstance(d[k], list):
                raise ValueError("%s must be a list" % k)
        if "tags" in d and not all(isinstance(x, str) for x in d["tags"]):
            raise ValueError("tags must be strings")
        texts = [d.get("name"), d.get("memo")] + list(d.get("tags") or [])
        if not all(_text_ok(x) for x in texts if isinstance(x, str)) or \
                not _text_ok(json.dumps(d.get("bookmarks", []), ensure_ascii=False)):
            raise ValueError("text that is not valid Unicode")
        with _file_lock(self.path):
            self._read()                       # another request may have changed it meanwhile
            for k in ("name", "memo", "tags", "bookmarks"):
                if k in d:
                    setattr(self, k, d[k])
            self.save()


class ProjectData:
    """Project-wide user data (stack slot names, struct definitions). Shared by every open run
    of the program (see project_data): a change made through one run is seen by the others and
    is not overwritten by their older copy."""

    def __init__(self, path):
        self.path = path
        self.data = _load(self.path)

    def get(self, key, default=None):
        with _file_lock(self.path):
            return self.data.get(key, default)

    def set(self, key, value):
        with _file_lock(self.path):
            d = _load(self.path)               # the file may have been changed by another process
            self.data = d if isinstance(d, dict) else {}
            self.data[key] = value
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            _write_json(self.path, self.data)


@dataclass
class RunInfo:
    id: str
    path: str
    project: Optional[str]
    binary: str
    started: Optional[float]
    argv: List[str]
    reason: Optional[str]
    code: Optional[int]
    sig: Optional[str]
    ticks: Optional[int]
    sent: int
    received: int
    sent_preview: str
    exec_path: Optional[str]
    stopped: bool
    arch: Optional[str]
    notes: dict = field(default_factory=dict)

    def to_json(self):
        return asdict(self)


def run_info(run_dir):
    meta = _load(os.path.join(run_dir, "meta.json"))
    summ = _load(os.path.join(run_dir, "summary.json"))
    fe = main_file_event(run_dir, meta) or {}
    sent, recv = io_log(run_dir)
    argv = []
    for a in meta.get("argv", []):
        try:
            argv.append(bytes.fromhex(a).decode("utf-8", "replace"))
        except ValueError:
            argv.append(str(a))
    path = meta.get("path_real") or ""
    return RunInfo(
        id=os.path.basename(os.path.abspath(run_dir)), path=os.path.abspath(run_dir),
        project=fe.get("sha256"), binary=os.path.basename(path), started=meta.get("started"),
        argv=argv, reason=summ.get("reason"), code=summ.get("code"), sig=summ.get("sig"),
        ticks=summ.get("ticks"), sent=len(sent), received=len(recv),
        sent_preview=_preview(sent), exec_path=summ.get("exec_path") or summ.get("exec"),
        stopped=bool(summ.get("stop_requested")), arch=meta.get("arch"),
        notes=Notes(run_dir).to_json())


def io_log(run_dir):
    """(all bytes sent, all bytes received) by the exploit, from io.log."""
    sent, recv = bytearray(), bytearray()
    try:
        with open(os.path.join(run_dir, "io.log")) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("d") == "send":
                    sent += bytes.fromhex(e.get("hex", ""))
                elif e.get("d") == "recv":
                    recv += bytes.fromhex(e.get("hex", ""))
    except OSError:
        pass
    return bytes(sent), bytes(recv)


def _preview(b, n=48):
    s = b[:n]
    out = "".join(chr(c) if 32 <= c < 127 else "\\x%02x" % c for c in s)
    return out + ("…" if len(b) > n else "")


@dataclass
class Project:
    sha256: Optional[str]
    binary: str
    runs: int
    last: Optional[float]

    def to_json(self):
        return asdict(self)


class Workspace:
    """Run directories under one or more roots."""

    def __init__(self, *roots, default=True):
        self.roots = [os.path.abspath(r) for r in (roots or (("runs",) if default else ()))]
        self._infos = None
        self._open = {}
        self._lock = threading.Lock()
        self._locks = {}

    def set_roots(self, roots):
        """Open other folders (File > Open Folder); runs already opened stay cached."""
        with self._lock:
            self.roots = [os.path.abspath(r) for r in roots]
            self._infos = None

    def scan(self):
        infos = []
        for root in self.roots:
            if is_run_dir(root):
                infos.append(run_info(root))
                continue
            try:
                names = sorted(os.listdir(root))
            except OSError:
                continue
            for n in names:
                p = os.path.join(root, n)
                if is_run_dir(p):
                    infos.append(run_info(p))
        infos.sort(key=lambda r: r.started or 0, reverse=True)
        self._infos = infos
        return infos

    def runs(self, project=None, tag=None, reason=None):
        infos = self._infos if self._infos is not None else self.scan()
        out = []
        for r in infos:
            r.notes = Notes(r.path).to_json()          # notes change while the workspace is open
            if project and r.project != project:
                continue
            if tag and tag not in r.notes.get("tags", []):
                continue
            if reason and r.reason != reason:
                continue
            out.append(r)
        return out

    def projects(self):
        by = {}
        for r in (self._infos if self._infos is not None else self.scan()):
            p = by.get(r.project)
            if p is None:
                p = by[r.project] = Project(sha256=r.project, binary=r.binary, runs=0, last=None)
            p.runs += 1
            p.last = max(p.last or 0, r.started or 0)
        return sorted(by.values(), key=lambda p: p.last or 0, reverse=True)

    def info(self, run_id):
        for r in (self._infos if self._infos is not None else self.scan()):
            if r.id == run_id:
                return r
        self.scan()
        for r in self._infos:
            if r.id == run_id:
                return r
        return None

    def open(self, run_id, progress=None):
        """Open (ingesting if needed) a run; concurrent callers for one run wait for one ingest."""
        run = self._open.get(run_id)
        if run is not None:
            return run
        with self._lock:
            lock = self._locks.setdefault(run_id, threading.Lock())
        with lock:
            run = self._open.get(run_id)
            if run is None:
                info = self.info(run_id)
                if info is None:
                    raise KeyError("no run %s" % run_id)
                run = open_run(info.path, progress=progress)
                self._open[run_id] = run
        return run

    def notes(self, run_id):
        info = self.info(run_id)
        if info is None:
            raise KeyError("no run %s" % run_id)
        return Notes(info.path)


_PROJECTS = {}


def project_data(run):
    """ProjectData for a run (stored next to the runs directory): one object per file."""
    fe = main_file_event(run.path, run.meta) or {}
    root = os.path.dirname(run.path)
    sha = fe.get("sha256")
    # the sha comes from the run's events.jsonl: only a real hex digest names a file
    ok = isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)
    path = os.path.abspath(os.path.join(root, ".pwnix", "projects", "%s.json" % (sha if ok else "unknown")))
    with _FILE_LOCKS_LOCK:
        pd = _PROJECTS.get(path)
        if pd is None:
            pd = _PROJECTS[path] = ProjectData(path)
        return pd


def _load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}
