"""glibc heap state at a time (spec 6.3): chunks, tcache, arena bins, per-chunk history.

Everything is read from the reconstructed memory with glibc's struct layouts. Walks stop
(and say so) at a size or pointer that leaves the heap or loops; nothing is judged.
"""

from __future__ import annotations

from .types import Missing

# libc build-id -> main_arena link-time offset, for libcs without symbols at hand.
# Verified with tests/analyzer (arena.top == last chunk of the heap walk).
KNOWN_ARENA = {
}

MALLOC_ALIGNMENT = 16


def _libc_path(run, t):
    for m in run.maps(t):
        if m.kind == "libc":
            return m.path
    return None


def glibc_version(run, t):
    p = _libc_path(run, t) or (run.main_path if run.meta.get("static") else None)
    if p is None:
        return None
    e = run.symbols.elf(p)
    if isinstance(e, Missing):
        return None
    return tuple(e.version) if e.version else None


def arena_addr(run, t):
    """main_arena address: libc symbols (incl. detached debug file) -> known libc table ->
    project setting 'main_arena_offset'. Static binaries: the binary's own symbol."""
    p = _libc_path(run, t)
    if p is None:
        a = run.addr("main_arena", t)
        return a if not isinstance(a, Missing) else Missing("unavailable", "no libc mapped and no main_arena symbol")
    e = run.symbols.elf(p)
    if isinstance(e, Missing):
        return e
    b = run.symbols.bias(p, t) or 0
    if "main_arena" in e.by_name:
        return e.by_name["main_arena"] + b
    if e.build_id in KNOWN_ARENA:
        return KNOWN_ARENA[e.build_id] + b
    from .workspace import project_data
    pd = run.analysis("project_data", lambda: project_data(run))
    off = pd.get("main_arena_offset")
    if off is not None:
        return int(off) + b
    return Missing("unavailable", "main_arena not found: no libc symbols (build-id %s); install the libc debug "
                                  "file or set the project's main_arena_offset" % e.build_id)


def _layout(run, ver):
    w = run.w
    nfast = 10 if run.is64 else 11      # NFASTBINS: fastbin_index(request2size(80 * SIZE_SZ / 4)) + 1
    if ver is not None and ver < (2, 27):
        # no have_fastchunks field before 2.27
        fast = 8
    else:
        fast = 12
    if run.is64:
        fast = (fast + 7) // 8 * 8
    top = fast + nfast * w
    return {"fastbins": fast, "nfast": nfast, "top": top, "last_remainder": top + w, "bins": top + 2 * w}


def heap_region(run, t):
    for m in run.maps(t):
        if m.kind == "heap":
            return m
    return None


def chunks(run, t, limit=20000):
    """Walk the main heap from its first chunk by size fields."""
    m = heap_region(run, t)
    if m is None:
        return Missing("unknown", "no [heap] mapping at t=%d" % t)
    w = run.w
    st = run.at(t)
    a = m.lo
    while (a + 2 * w) % MALLOC_ALIGNMENT:
        a += w
    out = []
    stop = None
    while a < m.hi and len(out) < limit:
        sz = st.word(a + w)
        if isinstance(sz, Missing):
            stop = "unknown memory at %#x" % (a + w)
            break
        size = sz & ~7
        flags = sz & 7
        if size == 0:
            stop = "size 0 at %#x" % a
            break
        if a + size > m.hi:
            stop = "size %#x at %#x runs past the heap end %#x" % (size, a, m.hi)
            out.append({"addr": a, "size": size, "flags": flags, "user": a + 2 * w, "past_end": True})
            break
        out.append({"addr": a, "size": size, "flags": flags, "user": a + 2 * w,
                    "prev_inuse": bool(flags & 1), "mmapped": bool(flags & 2), "non_main": bool(flags & 4)})
        a += size
    for k, c in enumerate(out[:-1]):
        c["next_prev_inuse"] = out[k + 1]["prev_inuse"]
    if out and stop is None and out[-1]["addr"] + out[-1]["size"] == m.hi:
        out[-1]["top"] = True
    return {"heap": [m.lo, m.hi], "chunks": out, "stopped": stop}


def _ptr_ok(run, t, p):
    m = run.map_of(p, t)
    return m is not None and "r" in m.perm


def tcache(run, t, walk):
    ver = glibc_version(run, t)
    if ver is not None and ver < (2, 26):
        return Missing("unsupported", "glibc %d.%d has no tcache" % ver)
    if not walk["chunks"]:
        return Missing("unknown", "empty heap")
    first = walk["chunks"][0]
    w = run.w
    st = run.at(t)
    new_counts = ver is None or ver >= (2, 30)
    csz = 2 if new_counts else 1
    want = (64 * csz + 64 * w + 2 * w + MALLOC_ALIGNMENT - 1) // MALLOC_ALIGNMENT * MALLOC_ALIGNMENT
    if run.is64 is False:
        want = (64 * csz + 64 * w + w + MALLOC_ALIGNMENT - 1) // MALLOC_ALIGNMENT * MALLOC_ALIGNMENT
    if first["size"] != want:
        return Missing("unknown", "first chunk size %#x is not tcache_perthread_struct (%#x)" % (first["size"], want))
    base = first["user"]
    entries = base + 64 * csz
    safe = ver is None or ver >= (2, 32)
    bins = []
    for k in range(64):
        cnt = st.u16(base + 2 * k) if new_counts else st.u8(base + k)
        head = st.word(entries + k * w)
        if isinstance(cnt, Missing) or isinstance(head, Missing):
            continue
        if cnt == 0 and head == 0:
            continue
        size = (k + 1) * MALLOC_ALIGNMENT + (MALLOC_ALIGNMENT if run.is64 else 0) if False else _tc_size(run, k)
        lst = []
        p = head
        seen = set()
        stop = None
        while p and len(lst) < cnt + 8:
            if p in seen:
                stop = "loop at %#x" % p
                break
            if not _ptr_ok(run, t, p):
                stop = "pointer %#x is not mapped" % p
                lst.append(p)
                break
            seen.add(p)
            lst.append(p)
            nxt = st.word(p)
            if isinstance(nxt, Missing):
                stop = "unknown memory at %#x" % p
                break
            p = ((p >> 12) ^ nxt) if safe else nxt
        bins.append({"index": k, "size": size, "count": cnt, "entries": lst, "stopped": stop})
    out = {"addr": base, "bins": bins, "safe_linking": safe}
    if ver is None:
        out["assumed"] = "glibc version unknown: 2-byte counts (>= 2.30) and safe-linking (>= 2.32) assumed"
    return out


def _tc_size(run, k):
    # tidx2usize: chunk size of tcache bin k
    w = run.w
    minsize = 32 if run.is64 else 16
    return minsize + k * MALLOC_ALIGNMENT


def arena(run, t):
    a = arena_addr(run, t)
    if isinstance(a, Missing):
        return a
    ver = glibc_version(run, t)
    L = _layout(run, ver)
    w = run.w
    st = run.at(t)
    res = {"addr": a, "layout": L, "version": list(ver) if ver else None}
    if ver is None:
        res["assumed"] = "glibc version unknown: layout of glibc >= 2.27 assumed"
    fb = []
    for k in range(L["nfast"]):
        head = st.word(a + L["fastbins"] + k * w)
        if isinstance(head, Missing):
            continue
        lst, stop = _walk_single(run, t, head, ver, max_len=64)
        if lst or stop:
            fb.append({"index": k, "size": (k + 2) * (2 * w) if run.is64 else (k + 2) * 8, "entries": lst,
                       "stopped": stop})
    res["fastbins"] = fb
    top = st.word(a + L["top"])
    res["top"] = None if isinstance(top, Missing) else top
    lr = st.word(a + L["last_remainder"])
    res["last_remainder"] = None if isinstance(lr, Missing) else lr
    bins = []
    for k in range(1, 128):
        # bin_at(k) = &bins[2(k-1)] - 2*SIZE_SZ  (a fake chunk whose fd/bk are the bin heads)
        binp = a + L["bins"] + 2 * (k - 1) * w - 2 * w
        fd = st.word(binp + 2 * w)
        bk = st.word(binp + 3 * w)
        if isinstance(fd, Missing) or isinstance(bk, Missing):
            continue
        if fd == binp and bk == binp:
            continue
        lst, stop = _walk_double(run, t, binp, fd)
        bins.append({"index": k, "kind": "unsorted" if k == 1 else ("small" if k < 64 else "large"),
                     "entries": lst, "stopped": stop, "head": binp})
    res["bins"] = bins
    return res


def _walk_single(run, t, head, ver, max_len=64):
    st = run.at(t)
    safe = ver is None or ver >= (2, 32)
    w = run.w
    out = []
    seen = set()
    p = head
    while p:
        if p in seen:
            return out, "loop at %#x" % p
        if not _ptr_ok(run, t, p):
            out.append(p)
            return out, "pointer %#x is not mapped" % p
        seen.add(p)
        out.append(p)
        if len(out) > max_len:
            return out, "longer than %d" % max_len
        nxt = st.word(p + 2 * w)
        if isinstance(nxt, Missing):
            return out, "unknown memory"
        p = ((p + 2 * w) >> 12 ^ nxt) if safe else nxt
    return out, None


def _walk_double(run, t, binp, fd, max_len=4096):
    st = run.at(t)
    w = run.w
    out = []
    seen = set()
    p = fd
    while p != binp:
        if p in seen:
            return out, "loop at %#x" % p
        if not _ptr_ok(run, t, p):
            out.append(p)
            return out, "pointer %#x is not mapped" % p
        seen.add(p)
        out.append(p)
        if len(out) > max_len:
            return out, "longer than %d" % max_len
        nxt = st.word(p + 2 * w)
        if isinstance(nxt, Missing):
            return out, "unknown memory"
        p = nxt
    return out, None


def heap_state(run, t):
    """Spec 6.3 at time t."""
    walk = chunks(run, t)
    if isinstance(walk, Missing):
        return walk
    tc = tcache(run, t, walk)
    ar = arena(run, t)
    # where each chunk appears (facts: membership in lists)
    where = {}
    if not isinstance(tc, Missing):
        for b in tc["bins"]:
            for p in b["entries"]:
                where.setdefault(p - 2 * run.w, []).append("tcache[%#x]" % b["size"])
    if not isinstance(ar, Missing):
        for b in ar["fastbins"]:
            for p in b["entries"]:
                where.setdefault(p, []).append("fastbin[%#x]" % b["size"])
        for b in ar["bins"]:
            for p in b["entries"]:
                where.setdefault(p, []).append("%s bin %d" % (b["kind"], b["index"]))
    for c in walk["chunks"]:
        c["in"] = where.get(c["addr"], [])
    ver = glibc_version(run, t)
    return {"t": t, "version": list(ver) if ver else None, "heap": walk["heap"], "chunks": walk["chunks"],
            "walk_stopped": walk["stopped"], "tcache": tc.to_json() if isinstance(tc, Missing) else tc,
            "arena": ar.to_json() if isinstance(ar, Missing) else ar}


ALLOC = {"malloc", "calloc", "realloc", "free", "reallocarray", "memalign", "posix_memalign",
         "aligned_alloc", "valloc", "pvalloc"}


def chunk_history(run, addr=None):
    """malloc-family calls, grouped by user pointer (spec 6.3). addr=None: every call."""
    rows = run.store.q("SELECT i FROM ticks WHERE kind = 1 AND name IN (%s) ORDER BY i" %
                       ",".join("'%s'" % n for n in ALLOC))
    out = []
    for (i,) in rows:
        e = run.store.event(i)
        name = (e.get("name") or "").split("@")[0]
        args = e.get("args") or []
        ret = e.get("retval")
        ent = {"i": i, "name": name}
        if name == "free":
            ent["ptr"] = args[0] if args else None
        elif name == "calloc":
            ent.update(size=(args[0] * args[1]) if len(args) > 1 else None, ptr=ret)
        elif name == "realloc":
            ent.update(old=args[0] if args else None, size=args[1] if len(args) > 1 else None, ptr=ret)
        else:
            ent.update(size=args[0] if args else None, ptr=ret)
        if addr is None or addr in (ent.get("ptr"), ent.get("old")):
            out.append(ent)
    if addr is not None:
        return out
    by = {}
    for ent in out:
        for key in ("ptr", "old"):
            p = ent.get(key)
            if p:
                by.setdefault(p, []).append(ent["i"])
    return {"calls": out, "by_pointer": {hex(k): v for k, v in by.items()}}
