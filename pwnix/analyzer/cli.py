"""pwnix-analyze: open the analyzer UI, or print a run summary / comparison / report.

  pwnix-analyze ui [RUNS_DIR ...] [--port N] [--no-browser]
  pwnix-analyze show RUN_DIR [-t TICK]
  pwnix-analyze diff RUN_A RUN_B
  pwnix-analyze report RUN_DIR
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def _progress(p):
    if isinstance(p, float):
        sys.stderr.write("\ringest %3d%%" % int(p * 100))
        sys.stderr.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pwnix-analyze", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ui", help="start the local analysis server and open the UI")
    p.add_argument("roots", nargs="*",
                   help="folders with runs (default: ./runs if it exists; none: open one from the UI)")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--stdin-lifeline", action="store_true",
                   help="exit when stdin closes (for an app that starts the server as its child)")
    p = sub.add_parser("show", help="summary of a run (and the state at a tick)")
    p.add_argument("run")
    p.add_argument("-t", "--tick", type=int)
    p = sub.add_parser("diff", help="compare two runs")
    p.add_argument("a")
    p.add_argument("b")
    p = sub.add_parser("report", help="Markdown report of a run")
    p.add_argument("run")
    a = ap.parse_args(argv)

    from .types import to_json
    if a.cmd == "ui":
        from .server import serve
        roots = a.roots or ([] if a.stdin_lifeline or not os.path.isdir("runs") else ["runs"])
        roots = [os.path.abspath(r) for r in roots]
        if a.stdin_lifeline:
            import threading

            def watch():
                try:
                    while sys.stdin.buffer.read(1):
                        pass
                finally:
                    os._exit(0)                            # the parent app is gone
            threading.Thread(target=watch, daemon=True).start()
        serve(roots, port=a.port, open_browser=not a.no_browser)
        return 0
    from . import open_run
    if a.cmd == "show":
        run = open_run(a.run, progress=_progress)
        out = {"id": run.id, "arch": run.arch, "ticks": run.n, "end": run.end, "main": run.main_path}
        if a.tick is not None:
            t = a.tick
            out["tick"] = to_json(run.tick(t)) if t < run.n else None
            out["regs"] = {k: hex(v) if isinstance(v, int) else v for k, v in run.regs(t).items()}
        print(json.dumps(to_json(out), indent=2))
    elif a.cmd == "diff":
        from .compare import compare_runs
        print(json.dumps(to_json(compare_runs(open_run(a.a), open_run(a.b))), indent=2))
    elif a.cmd == "report":
        sys.stdout.write(open_run(a.run, progress=_progress).report())
    return 0


if __name__ == "__main__":
    sys.exit(main())
