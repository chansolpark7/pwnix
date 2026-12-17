"""Pwnix Analyzer (B): analyze recorder runs locally.

    from pwnix.analyzer import open_run
    run = open_run("runs/<id>")
    s = run.at(1234); s.regs; s.mem(addr, 16)
"""
from .run import open_run, Run, State  # noqa: F401
from .types import Missing, Bytes  # noqa: F401


def __getattr__(name):
    if name == "Workspace":
        from .workspace import Workspace
        return Workspace
    if name == "compare_runs":
        from .compare import compare_runs
        return compare_runs
    raise AttributeError(name)
