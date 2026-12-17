"""Local driver (mode L): record a remote target from a local exploit script.

    from pwnix.recorder import Recorder
    rec = Recorder(sh)                         # pwntools ssh object, a Transport, or None (local)
    p = rec.process(["/home/user/x/target"], env={"PATH": "/bin"})   # same args as sh.process
    p.sendline(payload); p.interactive()
    run = rec.fetch(p)                         # -> RunDir, copied into ./runs/<id>/

`rec.process` runs `pwnrec run` (mode W) on the far side, so the target sees the
argv, env, cwd and terminal it would see from `sh.process`. Everything the
exploit sends and receives is also written locally to runs/<id>/io.log.

On the far side everything lives in one directory per user (default
/tmp/pwnrec-<local user>-<remote account>, mode 700; lab accounts each get their own):
    agent-<hash>/   the uploaded agent; <hash> = sha256 of its files. Uploaded once,
                    re-hashed before every run: a modified copy is not executed.
    runs/<id>/      one run; removed after fetch unless keep_remote=True
                    (it holds the target's memory, flags included).
On a shared lab account other students can still write there between the check
and the run; the check only stops a copy changed earlier.
"""

from __future__ import annotations

import getpass
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
from typing import Dict, List, Optional, Sequence, Union

from .rundir import RunDir
from .transport import Arg, Transport, _q, as_transport

AGENT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent")

# the agent's hash, computed on the far side (same rule as agent_hash)
HASH = r"""
import hashlib, os, sys
d = sys.argv[1]
m = hashlib.sha256()
for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
    if n.endswith(('.py', '.so')):
        with open(os.path.join(d, n), 'rb') as f:
            m.update(n.encode() + b'\0' + f.read() + b'\0')
""".strip()

# runs on the far side before pwnrec: refuse an agent whose files changed
BOOT = HASH + "\n" + r"""
h = sys.argv[2]
if m.hexdigest()[:16] != h:
    sys.stderr.write('pwnrec: agent in %s was modified; not running it\n' % d)
    sys.exit(125)
os.execv(sys.executable, [sys.executable, os.path.join(d, 'pwnrec.py')] + sys.argv[3:])
""".strip()


def agent_files() -> Dict[str, bytes]:
    out = {}
    for n in sorted(os.listdir(AGENT_DIR)):
        if n.endswith((".py", ".so")):      # .so: fastloop's prebuilt library
            with open(os.path.join(AGENT_DIR, n), "rb") as f:
                out[n] = f.read()
    return out


def agent_hash(files: Dict[str, bytes]) -> str:
    m = hashlib.sha256()
    for n in sorted(files):
        m.update(n.encode() + b"\0" + files[n] + b"\0")
    return m.hexdigest()[:16]


def _hexlist(items: Sequence[Arg]) -> str:
    return ",".join((a if isinstance(a, bytes) else os.fsencode(a)).hex() for a in items)


class Recorder:
    def __init__(self, target=None, *, runs: str = "runs", base: Optional[str] = None,
                 python: str = "python3", gdb: Optional[str] = None, keep_remote: bool = False,
                 max_steps: Optional[int] = None, alarm: Optional[str] = None,
                 step_libs: bool = False, interrupt: str = "stop", fetch_files: bool = True):
        self.t: Transport = as_transport(target)
        self.runs = runs
        self.base = base           # None: /tmp/pwnrec-<local user>-<remote account>, set by deploy()
        self.python = python
        self.keep_remote = keep_remote
        # also download the program and the libraries it mapped (once per content, by sha256)
        # into <runs>/.files/, so the analyzer has symbols, PLT names, DWARF and checksec
        self.fetch_files = fetch_files
        # Ctrl-C while blocked reading a recorded tube: "stop" ends the remote
        # program (the recording finishes, the read sees EOF); "raise" = plain pwntools
        self.interrupt = interrupt
        self.opts = []
        if gdb:
            self.opts += ["--gdb", gdb]
        if max_steps is not None:
            self.opts += ["--max-steps", str(max_steps)]
        if alarm:
            self.opts += ["--alarm", alarm]
        if step_libs:
            self.opts += ["--step-libs"]
        self.hash: Optional[str] = None
        self.compress: Optional[str] = None
        self.tubes = []

    # ---------------------------------------------------------- deploy --
    @property
    def agent_dir(self) -> str:
        return "%s/agent-%s" % (self.base, self.hash)

    def deploy(self) -> str:
        """Upload the agent unless this exact version is already there."""
        files = agent_files()
        self.hash = agent_hash(files)
        if self.base is None:
            # one directory per remote account: the lab accounts differ
            # and one account cannot write into another's 700 directory
            who = self.t.check("id -un").strip().decode(errors="replace") or "x"
            self.base = "/tmp/pwnrec-%s-%s" % (getpass.getuser(), who)
        b, d = _q(self.base), _q(self.agent_dir)
        rc, out = self.t.run("mkdir -p %s/runs 2>/dev/null; test -O %s && chmod 700 %s && echo ok"
                             % (b, b, b))
        if out.strip() != b"ok":
            raise RuntimeError("%s: cannot use %s (owned by another account?); pass "
                               "Recorder(..., base='/tmp/some-other-dir')" % (self.t.name, self.base))
        code = HASH + "\nprint(m.hexdigest()[:16])"
        out = self.t.run("%s -c %s %s" % (_q(self.python), _q(code), d))[1]
        if out.strip().decode(errors="replace") != self.hash:     # missing or modified
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                for n, data in files.items():
                    ti = tarfile.TarInfo(n)
                    ti.size, ti.mode, ti.mtime = len(data), 0o644, int(time.time())
                    tf.addfile(ti, io.BytesIO(data))
            tmp = "%s/upload-%s.tar" % (self.base, uuid.uuid4().hex[:8])
            self.t.put(buf.getvalue(), tmp)
            self.t.check("set -e; rm -rf {d}.new; mkdir {d}.new; tar xf {t} -C {d}.new; rm -f {t};"
                         " rm -rf {d}; mv {d}.new {d}".format(d=d, t=_q(tmp)))
        if self.compress is None:
            far = self.t.run("command -v zstd >/dev/null && echo zstd")[1].strip()
            self.compress = "zstd" if far == b"zstd" and shutil.which("zstd") else "gzip"
        return self.agent_dir

    # --------------------------------------------------------- process --
    def process(self, argv: Union[Arg, Sequence[Arg]], executable: Optional[Arg] = None,
                env: Optional[Dict[Arg, Arg]] = None, cwd: Optional[str] = None,
                tty: Optional[bool] = None, aslr: Optional[bool] = None,
                run_id: Optional[str] = None):
        """Like pwntools `process` / `ssh.process`, recorded. Returns its tube, with
        .run_id and .fetch(); everything sent/received is logged to io.log."""
        if self.hash is None:
            self.deploy()
        if isinstance(argv, (str, bytes)):
            argv = [argv]
        rid = run_id or time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        args = [self.python, "-c", BOOT, self.agent_dir, self.hash, "run",
                "--runs", "%s/runs" % self.base, "--id", rid] + self.opts
        if aslr is False:
            args += ["--aslr", "off"]
        if executable is not None:
            args += ["--exe", os.fsdecode(executable)]
        args += ["--argv-hex", _hexlist(argv)]
        if env is not None:
            args += ["--env-hex", _hexlist([(k if isinstance(k, bytes) else os.fsencode(k)) + b"=" +
                                            (v if isinstance(v, bytes) else os.fsencode(v))
                                            for k, v in env.items()])]
        args += ["--"]
        local = os.path.join(self.runs, rid)
        os.makedirs(local, exist_ok=True)
        tube = self.t.spawn(args, cwd, self.t.tty_default if tty is None else tty)
        _log_io(tube, os.path.join(local, "io.log"),
                (lambda: self.stop(rid)) if self.interrupt == "stop" else None)
        tube.run_id = rid
        tube.fetch = lambda **kw: self.fetch(tube, **kw)
        self.tubes.append(tube)
        return tube

    # ------------------------------------------------------------ stop --
    def stop(self, run_id: str) -> None:
        """End a recorded program from outside: creates runs/<id>/stop, and pwnrec
        (in the target's own ssh session -- sessions may have separate PID
        namespaces) sends it SIGHUP, then SIGKILL after 2 s. The recorder records
        the signal and finishes the run normally (summary.stop_requested)."""
        print("[pwnix] stopping the recorded program (run %s); Ctrl-C again to abort" % run_id,
              file=sys.stderr)
        self.t.run("touch %s/runs/%s/stop" % (_q(self.base), _q(run_id)))

    # ----------------------------------------------------------- fetch --
    def fetch(self, tube_or_id, wait: float = 30.0, keep_remote: Optional[bool] = None) -> RunDir:
        """Copy runs/<id>/ from the far side (compressed in transit) and return it.
        Waits up to `wait` seconds for the recording to finish first; a run still
        going (a shell after exec) is fetched as it is."""
        tube = None if isinstance(tube_or_id, str) else tube_or_id
        rid = tube_or_id if tube is None else tube.run_id
        if self.hash is None:
            self.deploy()
        rdir = "%s/runs/%s" % (self.base, rid)
        end = time.time() + wait
        while time.time() < end:
            if tube is not None and tube.poll() is None and not _closed(tube):
                time.sleep(0.1)
                continue
            if self.t.run("test -f %s/summary.json" % _q(rdir))[0] == 0:
                break
            time.sleep(0.2)
        if self.t.run("test -f %s/summary.json -o -f %s/events.jsonl" % (_q(rdir), _q(rdir)))[0]:
            hint = ""
            if tube is not None:
                try:
                    hint = tube.recvall(timeout=1).decode(errors="replace")[-500:]
                except Exception:
                    pass
            raise RuntimeError("run %s: nothing recorded on %s (pwnrec did not start?) %s"
                               % (rid, self.t.name, hint))
        z = "zstd -1 -q -c" if self.compress == "zstd" else "gzip -1 -c"
        arc = "%s/fetch-%s.tar" % (self.base, rid)
        self.t.check("cd %s/runs && tar cf - %s | %s > %s" % (_q(self.base), _q(rid), z, _q(arc)))
        try:
            data = self.t.get(arc)
        finally:
            self.t.run("rm -f %s" % _q(arc))
        unz = ["zstd", "-d", "-q", "-c"] if self.compress == "zstd" else ["gzip", "-d", "-c"]
        raw = subprocess.run(unz, input=data, stdout=subprocess.PIPE, check=True).stdout
        os.makedirs(self.runs, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            for m in tf.getmembers():
                if m.name != rid and not m.name.startswith(rid + "/") or ".." in m.name.split("/"):
                    raise RuntimeError("unexpected path in run archive: %r" % m.name)
                if m.isfile() or m.isdir():
                    tf.extract(m, self.runs)
        keep = self.keep_remote if keep_remote is None else keep_remote
        if not keep:
            self.t.run("rm -rf %s" % _q(rdir))
        local = os.path.join(self.runs, rid)
        with open(os.path.join(local, "fetch.json"), "w") as f:
            json.dump({"transport": self.t.name, "remote": rdir, "bytes_compressed": len(data),
                       "bytes": len(raw), "compress": self.compress, "agent": self.hash,
                       "fetched": time.time()}, f)
        if self.fetch_files:
            try:
                self.download_files(local)
            except Exception as ex:                        # the recording itself is fine
                print("[pwnrec] mapped files not downloaded: %s" % ex)
        return RunDir(local)

    def download_files(self, run_path: str) -> List[str]:
        """Download the files a run mapped (its "file" events) into <runs>/.files/<sha256>,
        skipping content already there. Works for runs fetched earlier, while the files are
        still unchanged on the far side. Returns the paths downloaded."""
        store = os.path.join(os.path.dirname(os.path.abspath(run_path)), ".files")
        os.makedirs(store, exist_ok=True)
        got = []
        with open(os.path.join(run_path, "events.jsonl"), "rb") as f:
            for line in f:
                if b'"t":"file"' not in line and b'"t": "file"' not in line:
                    continue
                e = json.loads(line)
                sha, path = e.get("sha256"), e.get("path")
                if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) and path):
                    continue
                dst = os.path.join(store, sha)
                if os.path.exists(dst):
                    continue
                try:
                    data = self.t.get(path)
                except Exception:
                    continue                                   # not readable there: skip
                if hashlib.sha256(data).hexdigest() != sha:
                    continue                                   # changed since the recording
                tmp = dst + ".tmp%d" % os.getpid()
                with open(tmp, "wb") as g:
                    g.write(data)
                os.replace(tmp, dst)
                got.append(path)
        return got

    def fetch_all(self, **kw):
        return [self.fetch(t, **kw) for t in self.tubes]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for t in self.tubes:
            try:
                t.close()
            except Exception:
                pass
        self.fetch_all()


def _closed(tube) -> bool:
    try:
        return not tube.connected()
    except Exception:
        return True


def _log_io(tube, path, on_interrupt=None):
    """Wrap the tube's raw send/recv: every chunk to io.log as JSON lines
    {"t": seconds since start, "d": "send"|"recv"|"stop", "hex": ...}.

    on_interrupt: called when Ctrl-C arrives while the script is blocked reading
    from the target (e.g. the target waits in scanf, the script in recvall). It
    ends the recorded program; the read then goes on and sees EOF, so the script
    carries on as if the program had ended. A second Ctrl-C raises as usual."""
    f = open(path, "w")
    t0 = time.time()
    state = {"stopping": False}

    def note(d, data, force=False):
        if data or force:
            f.write(json.dumps({"t": round(time.time() - t0, 6), "d": d, "hex": data.hex()}) + "\n")
            f.flush()

    send, recv = tube.send_raw, tube.recv_raw

    def send_raw(data):
        note("send", data)
        return send(data)

    def recv_raw(numb, *a, **kw):
        try:
            data = recv(numb, *a, **kw)
        except KeyboardInterrupt:
            if on_interrupt is None or state["stopping"]:
                raise
            state["stopping"] = True
            note("stop", b"", force=True)
            on_interrupt()
            data = recv(numb, *a, **kw)
        note("recv", data)
        return data

    tube.send_raw, tube.recv_raw = send_raw, recv_raw
    tube.io_log = path
