#!/usr/bin/env python3
"""pwnrec -- run one program under the recorder, transparently to its caller.

    pwnrec.py run [options] -- PROGRAM [ARGS...]

Drop it in front of any command line: the program receives exactly the argv,
environment, open file descriptors, cwd, signal mask and terminal the caller
gave pwnrec, so its memory layout and I/O behave as in a plain run. pwnrec
exits like the program did (same exit code, or killed by the same signal).

Everything recorded lands in a run directory (printed on stderr only with -v):
    <runs>/<id>/{meta.json, events.jsonl, summary.json, agent.log}

Options
    --runs DIR          parent of run directories        (default /tmp/pwnrec/runs)
    --id ID             run id                           (default: timestamp-pid)
    --exe PATH          file to execute when argv[0] is not the path (like execve)
    --argv-hex H,H,..   argv as hex (exact bytes; overrides PROGRAM ARGS)
    --env-hex H,H,..    environment as hex "K=V" entries (replaces the inherited one)
    --env-clear         start from an empty environment
    --aslr inherit|off  inherit = whatever the system does (default)
    --alarm suppress|pass   SIGALRM during recording (default suppress)
    --max-steps N       stop recording after N ticks, detach, let it run (default 2000000)
    --step-libs         step library code instruction by instruction
    --gdb PATH          gdb binary (default gdb)
    -v                  print the run directory on stderr when done

stdlib only; runs on the lab server as uploaded (Python 3.8+).
"""

import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FD_BASE = 300            # caller fds are parked at FD_BASE + n while gdb runs
AGENT_VERSION = "0.1.0"


def die(msg, code=125):
    sys.stderr.write("pwnrec: %s\n" % msg)
    sys.exit(code)


def say(msg):
    """stderr may be a hung-up terminal by now: never die writing to it."""
    try:
        sys.stderr.write(msg)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def set_subreaper():
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(36, 1, 0, 0, 0) == 0          # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        return False


def caller_fds():
    """fds the caller handed us (before we open anything ourselves)."""
    out = []
    for name in os.listdir("/proc/self/fd"):
        n = int(name)
        try:
            os.fstat(n)
        except OSError:
            continue                    # the listdir fd itself, already closed
        out.append(n)
    return sorted(out)


def sigset(field):
    """Signal numbers set in a /proc/self/status bitmap field (SigBlk, SigIgn)."""
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith(field + ":"):
                bits = int(line.split()[1], 16)
                return [s for s in range(1, 65) if bits & (1 << (s - 1))]
    return []


def parse_args(argv):
    o = {"runs": "/tmp/pwnrec/runs", "id": None, "exe": None, "argv_hex": None,
         "env_hex": None, "env_clear": False, "aslr": "inherit", "alarm": "suppress",
         "max_steps": 2000000, "step_libs": False, "gdb": "gdb", "verbose": False}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            break
        if not a.startswith("-"):
            break
        if a in ("-h", "--help"):
            sys.stdout.write(__doc__)
            sys.exit(0)
        if a in ("--step-libs", "--env-clear", "-v"):
            o[{"--step-libs": "step_libs", "--env-clear": "env_clear", "-v": "verbose"}[a]] = True
            i += 1
            continue
        if i + 1 >= len(argv):
            die("option %s needs a value" % a)
        key = a.lstrip("-").replace("-", "_")
        if key not in o:
            die("unknown option %s" % a)
        o[key] = argv[i + 1]
        i += 2
    o["program"] = [os.fsencode(x) for x in argv[i:]]
    o["max_steps"] = int(o["max_steps"])
    return o


def build_spec(o, fds):
    if o["argv_hex"] is not None:
        args = [bytes.fromhex(h) for h in o["argv_hex"].split(",")] if o["argv_hex"] else []
    else:
        args = o["program"]
    if not args and not o["exe"]:
        die("no program given")
    path = os.fsencode(o["exe"]) if o["exe"] else args[0]
    if o["env_hex"] is not None:
        env = [bytes.fromhex(h) for h in o["env_hex"].split(",")] if o["env_hex"] else []
    elif o["env_clear"]:
        env = []
    else:
        env = [k + b"=" + v for k, v in os.environb.items()]
    # Python itself ignores SIGPIPE/SIGXFSZ at startup; the caller's real
    # dispositions for those two are unknowable, so they go back to default.
    ign = [s for s in sigset("SigIgn") if s not in (signal.SIGPIPE, signal.SIGXFSZ)]
    return {
        "schema": 1, "agent_version": AGENT_VERSION,
        "path": path.hex(), "argv": [a.hex() for a in args], "env": [e.hex() for e in env],
        "cwd": os.getcwdb().hex(), "fds": fds, "fd_base": FD_BASE,
        "sig_ign": ign, "sig_mask": sigset("SigBlk"),
        "aslr": o["aslr"], "alarm": o["alarm"], "max_steps": o["max_steps"],
        "step_libs": o["step_libs"], "python": sys.executable,
        "helper": os.path.join(HERE, "exec_helper.py"),
    }


def start_guard(stopper):
    """A small process that ends the target if pwnrec dies before it (SIGKILL from a pwntools
    script's close(), an OOM kill): without it gdb and the target would run on unwatched. It
    waits on a pipe whose write end only pwnrec holds; EOF without the 'done' byte means pwnrec
    is gone, and it stops the target like a stop request (SIGHUP, SIGKILL after the grace), so
    gdb records the death and writes the summary. Returns the write end."""
    r, w = os.pipe()
    if os.fork() == 0:
        try:
            os.close(w)
            null = os.open(os.devnull, os.O_RDWR)
            os.dup2(null, 2)                  # hold none of the caller's streams open
            for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP, signal.SIGHUP, signal.SIGTERM):
                signal.signal(s, signal.SIG_IGN)
            while True:
                try:
                    data = os.read(r, 1)
                    break
                except InterruptedError:
                    continue
            if not data:
                tpid = stopper.recorded_pid()
                Stopper.kill(tpid, signal.SIGHUP)
                end = time.time() + Stopper.GRACE
                while tpid and time.time() < end and os.path.exists("/proc/%d" % tpid):
                    time.sleep(0.05)
                Stopper.kill(tpid, signal.SIGKILL)
        finally:
            os._exit(0)
    os.close(r)
    return w


class Stopper:
    """Stop request from outside: the file <run_dir>/stop. On some servers every
    ssh session has its own PID namespace, so another session (the local driver
    reacting to Ctrl-C) cannot signal the target; it can create this file, and we
    -- in the target's session -- send the target SIGHUP (what a closed terminal
    sends), then SIGKILL after GRACE seconds. The recorder sees the signal and
    finishes the run normally."""
    GRACE = 2.0

    def __init__(self, run_dir):
        self.run_dir = run_dir
        self.path = os.path.join(run_dir, "stop")
        self.requested = False
        self.deadline = None

    def recorded_pid(self):
        try:
            with open(os.path.join(self.run_dir, "meta.json")) as f:
                return int(json.load(f)["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def wait(self, child, target_pid):
        """waitpid(child) while watching for a stop request; returns the status."""
        while True:
            r, status = os.waitpid(child, os.WNOHANG)
            if r:
                return status
            if not self.requested and os.path.exists(self.path):
                self.requested = True
                self.deadline = time.time() + self.GRACE
                self.kill(target_pid(), signal.SIGHUP)
            elif self.deadline and time.time() > self.deadline:
                self.deadline = None
                self.kill(target_pid(), signal.SIGKILL)
            time.sleep(0.05)

    @staticmethod
    def kill(tpid, sig):
        if tpid:
            try:
                os.kill(tpid, sig)
            except OSError:
                pass


def cmd_run(argv):
    fds = caller_fds()                  # first thing: before Python opens anything
    o = parse_args(argv)
    spec = build_spec(o, fds)
    run_id = o["id"] or time.strftime("%Y%m%d-%H%M%S") + "-%d" % os.getpid()
    run_dir = os.path.join(o["runs"], run_id)
    os.makedirs(run_dir, exist_ok=True)
    spec["run_dir"] = run_dir
    spec_path = os.path.join(run_dir, "spec.json")
    with open(spec_path, "w") as f:
        json.dump(spec, f)

    # park the caller's fds out of gdb's way; gdb gets /dev/null + its log
    for n in fds:
        os.dup2(n, FD_BASE + n, inheritable=True)
    log = os.open(os.path.join(run_dir, "agent.log"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    null = os.open(os.devnull, os.O_RDONLY)
    # a target that gdb detaches from (step limit, exec of a shell) is orphaned
    # when gdb exits: as a subreaper we inherit it and can report its real status
    subreaper = set_subreaper()
    pid = os.fork()
    if pid == 0:
        os.dup2(null, 0)
        os.dup2(log, 1)
        os.dup2(log, 2)
        for n in fds:
            if n > 2:
                os.close(n)
        # a terminal hangup (ssh closed) must reach only the target -- gdb
        # inherits the ignore, so it records the SIGHUP and the target's death
        # instead of quitting (exec_helper restores the caller's dispositions)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        gdb = o["gdb"]
        agent = os.path.join(HERE, "gdb_agent.py")
        try:
            os.execvp(gdb, [gdb, "-q", "-nx", "-batch",
                            "-ex", "python PWNREC_SPEC=%r" % spec_path, "-x", agent])
        except OSError as e:
            os.write(2, ("exec %s failed: %s\n" % (gdb, e)).encode())
            os._exit(125)
    # parent: keep nothing of the caller's open except what we must
    for n in fds:
        try:
            os.close(FD_BASE + n)
        except OSError:
            pass
    # only the target should hold the caller's stdin/stdout from now on
    # (stderr stays for our own messages; we exit right after the target)
    os.dup2(null, 0)
    os.dup2(null, 1)
    os.close(null)
    os.close(log)
    # Ctrl-C etc. aimed at us go to the target (gdb forwards), not to pwnrec
    for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    stopper = Stopper(run_dir)
    # SIGTERM (a script closing us, kill) is a stop request: the run still ends with a summary
    def on_term(signo, frame):
        try:
            open(stopper.path, "a").close()
        except OSError:
            pass
    signal.signal(signal.SIGTERM, on_term)
    guard = start_guard(stopper)
    status = stopper.wait(pid, stopper.recorded_pid)
    summary = {}
    try:
        with open(os.path.join(run_dir, "summary.json")) as f:
            summary = json.load(f)
    except (OSError, ValueError):
        summary = {"reason": "error", "detail": "agent wrote no summary (see agent.log)"}
    # target still running (exec'd a shell / step limit): wait for it to finish
    tpid = summary.get("pid")
    if summary.get("detached") and tpid and subreaper:
        try:
            st = stopper.wait(tpid, lambda: tpid)
        except ChildProcessError:
            st = None
        if st is not None:
            if os.WIFSIGNALED(st):
                summary = dict(summary, reason="killed", signo=os.WTERMSIG(st))
            elif os.WIFEXITED(st):
                summary = dict(summary, reason="exit", code=os.WEXITSTATUS(st))
    elif summary.get("detached") and tpid:
        while os.path.exists("/proc/%d" % tpid):
            try:
                with open("/proc/%d/stat" % tpid) as f:
                    if f.read().split(") ", 1)[1].startswith("Z"):
                        break
            except OSError:
                break
            time.sleep(0.05)
    try:
        os.write(guard, b"x")             # finished: the guard leaves the target alone
        os.close(guard)
    except OSError:
        pass
    if stopper.requested:
        summary = dict(summary, stop_requested=True)
        try:
            with open(os.path.join(run_dir, "summary.json")) as f:
                on_disk = json.load(f)
            on_disk["stop_requested"] = True
            with open(os.path.join(run_dir, "summary.json"), "w") as f:
                json.dump(on_disk, f, indent=1)
        except (OSError, ValueError):
            pass
    if o["verbose"]:
        say("pwnrec: %s -> %s\n" % (summary.get("reason"), run_dir))
    reason = summary.get("reason")
    if reason in ("crash", "killed") and summary.get("signo"):
        sig = int(summary["signo"])
        if sig not in (signal.SIGKILL, signal.SIGSTOP):   # these cannot be caught anyway
            signal.signal(sig, signal.SIG_DFL)
        os.kill(os.getpid(), sig)       # die like the target did
        time.sleep(1)
    if reason == "exit":
        sys.exit(int(summary.get("code") or 0) & 0xFF)
    if reason == "error":
        say("pwnrec: recorder error: %s (run dir %s)\n" % (summary.get("detail"), run_dir))
        sys.exit(125)
    sys.exit(0)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        sys.stdout.write(__doc__)
        return 0
    if argv[0] == "version":
        print(AGENT_VERSION)
        return 0
    if argv[0] == "run":
        return cmd_run(argv[1:])
    die("unknown command %r (run | version)" % argv[0])


if __name__ == "__main__":
    main()
