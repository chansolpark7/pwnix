"""Launch helper: gdb starts this (as its exec-wrapper) and it becomes the target.

gdb runs `python3 -I exec_helper.py` with PWNREC_SPEC=<spec.json> in its environment.
This process then rebuilds the exact execution context the caller of pwnrec
gave, and execve()s the target in place -- so gdb's first stop is the target's
first instruction, with a kernel-built stack identical to a plain run:

  * argv (argv[0] included) and envp: exact bytes, exact order
  * the path executed: exactly as given (a symlink stays a symlink)
  * fds: the caller's fds, same numbers; nothing else open
  * signal mask and ignored signals: the caller's
  * cwd: the caller's
  * terminal: if stdin is a terminal, this process group becomes its foreground
    group (gdb put us in our own group; a plain child would be in the foreground)
"""

import json
import os
import signal
import sys


def main():
    with open(os.environ["PWNREC_SPEC"]) as f:
        spec = json.load(f)
    base = spec["fd_base"]
    want = set(spec["fds"])
    for n in spec["fds"]:
        os.dup2(base + n, n, inheritable=True)
    for name in os.listdir("/proc/self/fd"):
        n = int(name)
        if n not in want:
            try:
                os.close(n)
            except OSError:
                pass

    os.chdir(bytes.fromhex(spec["cwd"]))

    try:
        if os.isatty(0) and os.tcgetpgrp(0) != os.getpgrp():
            old = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            os.tcsetpgrp(0, os.getpgrp())
            signal.signal(signal.SIGTTOU, old)
    except OSError:
        pass                            # not our controlling terminal: no job control

    ign = set(spec["sig_ign"])
    for s in range(1, signal.NSIG):
        if s in (signal.SIGKILL, signal.SIGSTOP):
            continue
        try:
            signal.signal(s, signal.SIG_IGN if s in ign else signal.SIG_DFL)
        except (OSError, ValueError, RuntimeError):
            pass
    signal.pthread_sigmask(signal.SIG_SETMASK, spec["sig_mask"])

    path = bytes.fromhex(spec["path"])
    argv = [bytes.fromhex(a) for a in spec["argv"]]
    env = {}
    for e in (bytes.fromhex(x) for x in spec["env"]):
        k, _, v = e.partition(b"=")
        env[k] = v
    try:
        os.execve(path, argv, env)
    except OSError as e:
        os.write(2, b"pwnrec: execve failed: " + str(e).encode() + b"\n")
        os._exit(127)


main()
