"""Binaries and libraries a run mapped (spec 1.3).

The recorder only writes each file's identity (`file` events). Content is found here,
by sha256: cache -> files the user provided -> the original path on this machine
(when its hash matches) -> an explicit download through a transport. Nothing is
downloaded implicitly.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, asdict
from typing import Optional

from .types import Missing


def cache_root():
    root = os.environ.get("PWNIX_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "pwnix")
    return root


def files_dir():
    d = os.path.join(cache_root(), "files")
    os.makedirs(d, exist_ok=True)
    return d


_HASHES = {}        # (path, size, mtime) -> sha256


def sha256_of(path):
    st = os.stat(path)
    key = (os.path.abspath(path), st.st_size, int(st.st_mtime))
    h = _HASHES.get(key)
    if h is None:
        d = hashlib.sha256()
        with open(path, "rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""):
                d.update(blk)
        h = _HASHES[key] = d.hexdigest()
    return h


@dataclass
class FileRef:
    path: str                       # path in the target
    sha256: Optional[str]
    build_id: Optional[str]
    size: Optional[int]
    first_tick: int
    local: Optional[str] = None     # resolved local copy
    status: str = "missing"         # cached | local | missing | unverified
    reason: Optional[str] = None

    def to_json(self):
        return asdict(self)


class FileSet:
    """Files of one run. Resolution is lazy and memoized."""

    def __init__(self, run):
        self.run = run
        self._refs = None
        self._provided = []

    def list(self):
        if self._refs is None:
            refs = {}
            for i, path, info in self.run.store.q("SELECT i, path, info FROM files ORDER BY i"):
                e = json.loads(info)
                if path in refs:
                    continue
                sha = e.get("sha256")
                if not (isinstance(sha, str) and len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)):
                    sha = None                            # never used as a path otherwise
                refs[path] = FileRef(path=path, sha256=sha, build_id=e.get("build_id"),
                                     size=e.get("size"), first_tick=i,
                                     reason=e.get("error"))
            # paths seen only in maps (no file event): still listed
            for m in self.run.store.all_maps_paths():
                if m.startswith("/") and m not in refs:
                    refs[m] = FileRef(path=m, sha256=None, build_id=None, size=None, first_tick=0,
                                      reason="no file event")
            self._refs = refs
            for r in refs.values():
                self._resolve(r)
        return list(self._refs.values())

    def ref(self, path):
        self.list()
        return self._refs.get(path)

    def local(self, path):
        """Local path holding the content of target file `path`, or Missing."""
        r = self.ref(path)
        if r is None:
            return Missing("unavailable", "%s is not a mapped file" % path)
        if r.local:
            return r.local
        return Missing("unavailable", "%s: %s" % (path, r.reason or "not found locally"))

    def _resolve(self, r):
        if r.sha256:
            # downloaded with the recording (<runs>/.files/), then the user cache
            for c in (os.path.join(os.path.dirname(self.run.path), ".files", r.sha256),
                      os.path.join(self.run.path, "files", r.sha256),
                      os.path.join(files_dir(), r.sha256)):
                if os.path.isfile(c):
                    r.local, r.status, r.reason = c, "cached", None
                    return
            for cand in self._candidates(r):
                try:
                    if os.path.isfile(cand) and sha256_of(cand) == r.sha256:
                        r.local, r.status, r.reason = self._store(cand, r.sha256), "local", None
                        return
                except OSError:
                    continue
            r.status = "missing"
            r.reason = r.reason or "no local file with sha256 %s… (provide it or fetch)" % r.sha256[:12]
        else:
            # no hash recorded: only an explicitly provided file or the same path
            for cand in self._candidates(r):
                if os.path.isfile(cand):
                    r.local, r.status = cand, "unverified"
                    r.reason = "content not verified (no hash in the record)"
                    return

    def _candidates(self, r):
        base = os.path.basename(r.path)
        for p in self._provided + _global_provided():
            if os.path.isdir(p):
                yield os.path.join(p, base)
            elif os.path.basename(p) == base and os.path.isfile(p):
                yield p
        yield r.path

    def _store(self, src, sha):
        dst = os.path.join(files_dir(), sha)
        if not os.path.exists(dst):
            fd, tmp = tempfile.mkstemp(dir=files_dir())
            os.close(fd)
            shutil.copyfile(src, tmp)
            os.replace(tmp, dst)
        return dst

    def provide(self, path):
        """A local file or directory that may hold some of the run's files (verified by hash)."""
        self._provided.append(os.path.abspath(path))
        _remember_provided(os.path.abspath(path))
        self._refs = None
        return self.list()

    def fetch(self, transport, paths=None):
        """Download missing files through a recorder transport (explicit only)."""
        from ..recorder.transport import as_transport
        tr = as_transport(transport)
        got = []
        for r in self.list():
            if r.local or (paths and r.path not in paths) or not r.path.startswith("/"):
                continue
            try:
                data = tr.get(r.path)
            except Exception as ex:                       # noqa: BLE001 — report, don't raise
                r.reason = "download failed: %s" % ex
                continue
            sha = hashlib.sha256(data).hexdigest()
            if r.sha256 and sha != r.sha256:
                r.reason = "downloaded file has a different sha256 (changed on the server?)"
                continue
            dst = os.path.join(files_dir(), sha)
            with open(dst, "wb") as f:
                f.write(data)
            r.local, r.status, r.reason = dst, "cached" if r.sha256 else "unverified", None
            got.append(r.path)
        return got


def _provided_file():
    return os.path.join(cache_root(), "provided.json")


def _global_provided():
    try:
        with open(_provided_file()) as f:
            return [p for p in json.load(f) if os.path.exists(p)]
    except (OSError, ValueError):
        return []


def _remember_provided(p):
    lst = _global_provided()
    if p not in lst:
        lst.append(p)
        os.makedirs(cache_root(), exist_ok=True)
        tmp = "%s.%d.tmp" % (_provided_file(), os.getpid())
        with open(tmp, "w") as f:
            json.dump(lst[-50:], f)
        os.replace(tmp, _provided_file())
