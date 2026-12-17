"""How the local side reaches the machine the target runs on.

Three ways, one small interface (run a command, upload/download a file, start a
process whose stdio is a pwntools tube):

    LocalTransport()                     this machine (WSL); tests
    PwnSSHTransport(sh)                  a pwntools `ssh` object the user opened
                                         (their own login, e.g. a password from .env)
    SharedTransport(socket, host, port, user)
                                         an ssh ControlMaster socket the user opened;
                                         no credentials pass through here

Nothing here knows about the recorder: driver.py builds the commands.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from typing import List, Optional, Sequence, Tuple, Union

Arg = Union[str, bytes]


class Transport:
    """name: shown in messages. tty_default: what `process()` uses when the
    caller does not say (pwntools ssh.process defaults to a pty)."""
    name = "?"
    tty_default = False

    def run(self, cmd: str) -> Tuple[int, bytes]:
        """Run a shell command remotely; (exit status, stdout). stderr is not mixed in."""
        raise NotImplementedError

    def put(self, data: bytes, path: str) -> None:
        raise NotImplementedError

    def get(self, path: str) -> bytes:
        raise NotImplementedError

    def spawn(self, argv: Sequence[Arg], cwd: Optional[str], tty: bool):
        """Start argv (no shell in between when possible); return a pwntools tube."""
        raise NotImplementedError

    def check(self, cmd: str) -> bytes:
        rc, out = self.run(cmd)
        if rc != 0:
            raise RuntimeError("%s: command failed (%d): %s" % (self.name, rc, cmd[:200]))
        return out


def _own_group():
    """In a forked child: leave the terminal's foreground process group, so a
    Ctrl-C reaches only the script. Already a group/session leader: fine."""
    try:
        os.setpgid(0, 0)
    except OSError:
        pass


def _q(a: Arg) -> str:
    return shlex.quote(os.fsdecode(a) if isinstance(a, bytes) else a)


class LocalTransport(Transport):
    name = "local"

    def run(self, cmd):
        r = subprocess.run(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return r.returncode, r.stdout

    def put(self, data, path):
        with open(path, "wb") as f:
            f.write(data)

    def get(self, path):
        with open(path, "rb") as f:
            return f.read()

    def spawn(self, argv, cwd, tty):
        from pwn import PTY, process
        # own process group: a Ctrl-C at the terminal goes to the script only
        # (the driver decides what it means); a PTY child gets its own session anyway
        kw = dict(stdin=PTY, stdout=PTY) if tty else dict(preexec_fn=_own_group)
        return process(list(argv), cwd=cwd, **kw)


class SharedTransport(Transport):
    """ssh through a ControlMaster socket somebody already authenticated."""
    name = "shared"

    def __init__(self, socket: str, host: str, port: int = 22, user: Optional[str] = None,
                 ssh: str = "ssh"):
        self.base = [ssh, "-S", socket, "-o", "ControlMaster=no", "-o", "BatchMode=yes",
                     "-o", "LogLevel=QUIET", "-p", str(port),
                     ("%s@%s" % (user, host)) if user else host]
        self.name = "shared:%s" % host

    def run(self, cmd):
        r = subprocess.run(self.base + [cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, start_new_session=True)
        return r.returncode, r.stdout

    def put(self, data, path):
        r = subprocess.run(self.base + ["cat > %s" % _q(path)], input=data,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode:
            raise RuntimeError("%s: upload to %s failed" % (self.name, path))

    def get(self, path):
        rc, out = self.run("cat %s" % _q(path))
        if rc:
            raise RuntimeError("%s: download of %s failed" % (self.name, path))
        return out

    def spawn(self, argv, cwd, tty):
        from pwn import process
        cmd = "exec " + " ".join(_q(a) for a in argv)
        if cwd:
            cmd = "cd %s && %s" % (_q(cwd), cmd)
        # own process group: a Ctrl-C at the terminal must not kill this ssh
        # (that would end the remote session and everything in it)
        return process(self.base[:1] + (["-tt"] if tty else ["-T"]) + self.base[1:] + [cmd],
                       preexec_fn=_own_group)


class PwnSSHTransport(Transport):
    """A pwntools ssh object: whatever login the user set up for it."""
    tty_default = True

    def __init__(self, sh):
        self.sh = sh
        self.name = "ssh:%s" % getattr(sh, "host", "?")

    def run(self, cmd):
        out, rc = self.sh.run_to_end(cmd, tty=False)
        return rc, out if isinstance(out, bytes) else out.encode()

    def put(self, data, path):
        self.sh.upload_data(data, path)

    def get(self, path):
        return self.sh.download_data(path)

    def spawn(self, argv, cwd, tty):
        kw = {"cwd": cwd} if cwd else {}
        return self.sh.process(list(argv), tty=tty, **kw)


def as_transport(target) -> Transport:
    """None -> local; a Transport -> itself; a pwntools ssh object -> PwnSSHTransport."""
    if target is None:
        return LocalTransport()
    if isinstance(target, Transport):
        return target
    if hasattr(target, "process") and hasattr(target, "upload_data"):
        return PwnSSHTransport(target)
    raise TypeError("expected None, a Transport or a pwntools ssh object, got %r" % (target,))


__all__: List[str] = ["Transport", "LocalTransport", "SharedTransport", "PwnSSHTransport",
                      "as_transport"]
