"""Recorder (system A): run a target under observation and collect everything it did.

The part that runs on the target machine lives in `pwnix.recorder.agent`
(stdlib only, uploaded as-is). Everything else here runs locally.
"""
from .rundir import RunDir  # noqa: F401


def __getattr__(name):
    # driver/transport import pwntools lazily: RunDir alone must not need it
    if name == "Recorder":
        from .driver import Recorder
        return Recorder
    if name in ("LocalTransport", "SharedTransport", "PwnSSHTransport"):
        from . import transport
        return getattr(transport, name)
    raise AttributeError(name)
