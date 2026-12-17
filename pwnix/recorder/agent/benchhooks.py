"""Timing hooks for benchmarks (PWNREC_BENCH=1). Not used in normal runs.

Wraps agent methods with inclusive timers (time and count per method), and
times every library tick by function name. The result goes to summary.json
under "bench"."""
import os
import time
from collections import defaultdict

# methods timed (inclusive: a method's time includes what it calls)
METHODS = (
    # one recorded instruction of program code, and its parts
    "do_step", "fast_steps", "fast_init", "fast_add", "resume", "raw_step", "sync_gdb", "flush_dcache", "regs", "read", "emit",
    "checkpoint", "snapshot",
    "snap_diff", "patch_shadow", "set_shadow", "maps_changed", "read_maps",
    "handle_signal", "stdin_pending",
    # library stretches
    "lib_run", "lib_step_run", "lib_entry", "seg_begin", "seg_end", "guard_on", "guard_off",
    "inject_mprotect", "set_regs", "guard_targets", "find_gadget", "next_branch",
    "take_branch", "after_stop", "on_syscall", "skip_push", "skip_release",
    "lib_exit", "symbol", "called_from", "exit_kind",
)


def base_name(name):
    n = (name or "?").split(" + ")[0]
    return n.split("@")[0]


def install(agent):
    import gc
    import os
    if os.environ.get("PWNREC_BENCH_GC") == "off":
        gc.disable()
    elif os.environ.get("PWNREC_BENCH_GC") == "freeze":
        gc.freeze()
    gcstat = {"collections": 0, "s": 0.0}
    gct = [0.0]

    def gccb(phase, info):
        if phase == "start":
            gct[0] = time.perf_counter()
        else:
            gcstat["collections"] += 1
            gcstat["s"] += time.perf_counter() - gct[0]
    gc.callbacks.append(gccb)
    t = defaultdict(float)
    n = defaultdict(int)
    stops = {}

    # time series: average per call over each block of SERIES calls, for the
    # per-instruction methods (shows costs that grow during a run)
    SERIES = 1000
    series = defaultdict(list)
    acc = defaultdict(float)

    def wrap(name, f):
        tracked = name in ("do_step", "resume", "regs")

        def w(*a, **k):
            t0 = time.perf_counter()
            try:
                return f(*a, **k)
            finally:
                d = time.perf_counter() - t0
                t[name] += d
                n[name] += 1
                if name == "resume" and a:          # split by command: stepi / continue / run
                    t["resume." + str(a[0])] += d
                    n["resume." + str(a[0])] += 1
                if tracked:
                    acc[name] += d
                    if n[name] % SERIES == 0:
                        series[name].append(round(acc[name] * 1e6 / SERIES, 1))
                        acc[name] = 0.0
        return w

    import gdb

    def regs_split():
        # same as Agent.regs, with its two parts timed separately
        t0 = time.perf_counter()
        if agent.raw is not None:
            t1 = time.perf_counter()
            out = agent.raw.get(gdb.selected_thread().ptid[1], agent.regnames)
        else:
            fr = gdb.newest_frame()
            t1 = time.perf_counter()
            out = {r: int(fr.read_register(r)) & agent.mask for r in agent.regnames}
        t2 = time.perf_counter()
        for name, d in (("regs.frame", t1 - t0), ("regs.read", t2 - t1)):
            t[name] += d
            n[name] += 1
            acc[name] += d
            if n[name] % SERIES == 0:
                series[name].append(round(acc[name] * 1e6 / SERIES, 1))
                acc[name] = 0.0
        return out
    agent.regs = regs_split

    for m in METHODS:
        f = getattr(agent, m, None)
        if f is not None:
            setattr(agent, m, wrap(m, f))

    # per library function: time from seg_begin (before its checkpoint) to the
    # end of seg_end, and how many resumes (stepi/continue) it took
    lib = defaultdict(lambda: [0, 0.0, 0])
    seg_begin, seg_end = agent.seg_begin, agent.seg_end

    def resumes():
        return sum(agent.nresume.values())

    def sb(*a, **k):
        t0, r0 = time.perf_counter(), resumes()
        s = seg_begin(*a, **k)
        s.bench = (t0, r0)
        return s

    def se(s, *a, **k):
        try:
            return seg_end(s, *a, **k)
        finally:
            b = getattr(s, "bench", None)
            if b is not None:
                e = lib[base_name(s.name)]
                e[0] += 1
                e[1] += time.perf_counter() - b[0]
                e[2] += resumes() - b[1]
                s.bench = None

    agent.seg_begin, agent.seg_end = sb, se
    agent.bench_counters = (t, n)

    def report():
        return {
            "gc": {"collections": gcstat["collections"], "s": round(gcstat["s"], 4)},
            "series_us_per_1000": dict(series),
            "methods": {k: {"n": n[k], "s": round(t[k], 4)} for k in sorted(t, key=lambda x: -t[x])},
            "lib": {k: {"n": v[0], "s": round(v[1], 4), "resumes": v[2]}
                    for k, v in sorted(lib.items(), key=lambda kv: -kv[1][1])},
        }
    return report


def probe(agent, n=200):
    """PWNREC_BENCH=probe: time gdb primitives in the agent's own gdb session
    (its settings, catchpoints and breakpoints), at the first stop in main."""
    import gdb
    out = {}

    def tm(label, fn, k=n):
        t0 = time.perf_counter()
        for _ in range(k):
            fn()
        out[label] = round((time.perf_counter() - t0) * 1e6 / k, 1)

    names = agent.regnames
    b = gdb.Breakpoint("main", internal=True, temporary=True)
    agent.resume("continue")
    k = 0
    while k < 3000 and not (k > 600 and agent.classify(agent.regs()[agent.pcn]) == "user"):
        agent.resume("stepi")                # past main's strcmp calls, into the loop
        k += 1
    out["at"] = agent.symbol(agent.regs()[agent.pcn])
    tm("regs() as used", agent.regs)
    tm("stepi + regs() (as in do_step)", lambda: (agent.resume("stepi"), agent.regs()))
    tm("stepi + selected_frame()", lambda: (agent.resume("stepi"), gdb.selected_frame()))
    tm("stepi + frame + read rip only", lambda: (agent.resume("stepi"), int(gdb.selected_frame().read_register("rip"))))
    tm("stepi + frame + read rax only", lambda: (agent.resume("stepi"), int(gdb.selected_frame().read_register("rax"))))
    tm("stepi + frame + read fs_base only", lambda: (agent.resume("stepi"), int(gdb.selected_frame().read_register("fs_base"))))
    tm("stepi + parse_and_eval($rax)", lambda: (agent.resume("stepi"), int(gdb.parse_and_eval("$rax"))))
    fr = gdb.selected_frame()
    tm("read regs, cached frame, no cast", lambda: [int(fr.read_register(r)) for r in names])
    tm("read regs, cached frame, cast", lambda: [int(fr.read_register(r).cast(
        agent.uint if r == "eflags" else agent.ulong)) for r in names])
    tm("selected_frame()", gdb.selected_frame)
    tm("flush + selected_frame()", lambda: (gdb.execute("maint flush register-cache", to_string=True),
                                             gdb.selected_frame()))
    tm("stepi only", lambda: gdb.execute("stepi", to_string=True))
    tm("agent.resume('stepi')", lambda: agent.resume("stepi"))
    tm("agent.resume + regs()", lambda: (agent.resume("stepi"), agent.regs()))
    tm("disassemble", lambda: agent.arch.disassemble(agent.regs()[agent.pcn]))
    # the real thing: do_step, with the method timers of install()
    t, cnt = agent.bench_counters
    t0 = dict(t)
    n0 = dict(cnt)
    r = agent.regs()
    k = 0
    while k < n and agent.classify(r[agent.pcn]) == "user":
        r = agent.do_step(r[agent.pcn], r, "user")
        k += 1
    out["do_step loop: steps"] = k
    for m in ("do_step", "resume", "regs", "read", "emit", "alive"):
        if cnt.get(m, 0) - n0.get(m, 0):
            out["do_step loop: " + m] = round(1e6 * (t[m] - t0.get(m, 0)) / k, 1)
    return out


def memcheck(agent):
    """PWNREC_BENCH=memcheck (debugging): after every recorded step, compare
    all writable memory with the step's recorded writes and log the steps
    whose real writes were not recorded. Slow (a full snapshot per step)."""
    emitted = []
    real_emit, real_step = agent.emit, agent.do_step

    def emit(**e):
        emitted.append(e)
        return real_emit(**e)

    def do_step(pc, regs, mode):
        before = agent.snapshot()
        del emitted[:]
        out = real_step(pc, regs, mode)
        if not agent.alive():
            return out
        after = agent.snapshot()
        m, _add, _rm = agent.snap_diff(before, after)
        rec = set()
        for e in emitted:
            for w in e.get("m") or ():
                rec.update(range(w[0], w[0] + len(w[2]) // 2))
            if e.get("t") == "syscall":       # kernel writes are checked elsewhere
                return out
        miss = [w for w in m if not set(range(w[0], w[0] + len(w[2]) // 2)) <= rec
                and not any(lo <= w[0] < hi for lo, hi in agent.kernel_areas)]
        if miss:
            os.write(2, b"MEMCHECK %s\n" % ("pc %#x %s missed %s" % (pc, emitted[0].get("asm") if emitted else "?",
                                                 [[hex(a), o, n] for a, o, n in miss][:4])).encode())
        return out
    agent.emit, agent.do_step = emit, do_step
