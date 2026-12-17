"""Library function summaries for value flow (spec 6.9).

A summary says, for one call tick, which destination bytes come from which source bytes.
Only functions listed here are connected; others cut the flow ("broken").

Each summary gets (run, tick event, args, regs before, state before) and returns a list of
(dst_location, [src_locations], kind) per byte, or None when its rule does not apply.
Source locations may be memory/register bytes or ("in", fd, offset) = input stream byte.
"""

from __future__ import annotations

from ..types import Missing

IN_STREAM = "in"


def _ret_reg(run):
    return "rax" if run.is64 else "eax"


def _const_ret(run, kind="compute"):
    return [(("r", _ret_reg(run), k), [], kind) for k in range(run.w)]


def _copy(dst, src, n):
    return [(("m", dst + k), [("m", src + k)], "copy") for k in range(n)]


def _strlen_at(st, a, limit=1 << 16):
    s = st.cstr(a, limit)
    return None if isinstance(s, Missing) else len(s)


def s_memcpy(run, e, args, st):
    dst, src, n = args[0], args[1], args[2]
    if n > 1 << 20:
        return None
    out = _copy(dst, src, n)
    out += [(("r", _ret_reg(run), k), [("r", "rdi" if run.is64 else "eax", k)], "copy") for k in range(0)]
    return out + _ret_ptr(run, dst)


def _ret_ptr(run, value_src_reg=None):
    # return value is a pointer argument (dst); mark as computed from nothing specific
    return [(("r", _ret_reg(run), k), [], "const") for k in range(run.w)]


def s_strcpy(run, e, args, st):
    dst, src = args[0], args[1]
    n = _strlen_at(st, src)
    if n is None:
        return None
    return _copy(dst, src, n + 1) + _ret_ptr(run)


def s_stpcpy(run, e, args, st):
    return s_strcpy(run, e, args, st)


def s_strncpy(run, e, args, st):
    dst, src, n = args[0], args[1], args[2]
    if n > 1 << 20:
        return None
    ln = _strlen_at(st, src, max(n, 1) + 1)
    if ln is None and not st.mem(src, n).complete:
        return None                                       # source bytes unknown: no rule
    k = n if ln is None else min(ln, n)
    out = _copy(dst, src, k)
    out += [(("m", dst + j), [], "const") for j in range(k, min(n, 1 << 20))]
    return out + _ret_ptr(run)


def s_strcat(run, e, args, st):
    dst, src = args[0], args[1]
    a = _strlen_at(st, dst)
    b = _strlen_at(st, src)
    if a is None or b is None:
        return None
    return _copy(dst + a, src, b + 1) + _ret_ptr(run)


def s_strncat(run, e, args, st):
    dst, src, n = args[0], args[1], args[2]
    a = _strlen_at(st, dst)
    b = _strlen_at(st, src, n + 1)
    if a is None:
        return None
    k = min(b if b is not None else n, n)
    return _copy(dst + a, src, k) + [(("m", dst + a + k), [], "const")] + _ret_ptr(run)


def s_memset(run, e, args, st):
    dst, n = args[0], args[2]
    if n > 1 << 20:
        return None
    return [(("m", dst + k), [], "const") for k in range(n)] + _ret_ptr(run)


def s_malloc(run, e, args, st):
    return [(("r", _ret_reg(run), k), [], "malloc") for k in range(run.w)]


def s_retonly(run, e, args, st):
    return _const_ret(run)


def s_read(run, e, args, st):
    """read(fd, buf, n): buf[0:ret] <- input stream of fd."""
    sysd = [s for s in (e.get("sys") or []) if s.get("name") in ("read", "pread64") and s.get("ret", 0) > 0]
    if not sysd:
        return _const_ret(run)
    out = []
    for n, s in enumerate(sysd):
        fd, buf = s["args"][0], s["args"][1]
        off = stream_offset(run, e["i"], s, sysd[:n])
        for k in range(s["ret"]):
            out.append((("m", buf + k), [(IN_STREAM, fd, off + k)] if off is not None else [], "copy" if off is not None else "broken"))
    return out + _const_ret(run)


def stream_offset(run, i, s, prior=()):
    """Input stream offset of the first byte read by syscall s inside tick i. prior: the read
    syscalls of the same tick before s (a call like fread can make several reads of the same
    size; each has its own row, in order)."""
    fd = s["args"][0]
    skip = sum(1 for p in prior if p["args"][0] == fd and p.get("ret") == s.get("ret"))
    rows = run.store.q("SELECT off, seq, ret FROM io WHERE i = ? AND fd = ? AND dir = 'in' ORDER BY seq", (i, fd))
    for off, seq, ret in rows:
        if ret == s.get("ret"):
            if skip == 0:
                return off
            skip -= 1
    return rows[0][0] if rows else None


def _buffered_source(run, e, st, stdin_addr):
    """Bytes a stdio input call consumed, in order, as source locations: what was buffered in
    the FILE at the call, then each read() the call made (input stream bytes)."""
    w = run.w
    ptr = st.word(stdin_addr + w)
    end = st.word(stdin_addr + 2 * w)
    seq = []
    if not isinstance(ptr, Missing) and not isinstance(end, Missing) and 0 <= end - ptr <= 1 << 20:
        seq += [("m", ptr + k) for k in range(end - ptr)]
    done = []
    for s in e.get("sys") or []:
        if s.get("name") == "read" and s["args"][0] == 0 and s.get("ret", 0) > 0:
            off = stream_offset(run, e["i"], s, done)
            done.append(s)
            if off is None:
                return None
            seq += [(IN_STREAM, 0, off + k) for k in range(s["ret"])]
    return seq


def _stdin_file(run, t):
    from ..io import file_struct_addr
    a = file_struct_addr(run, 0, t)
    return None if isinstance(a, Missing) else a


def s_fgets(run, e, args, st):
    """fgets(dst, n, stream=stdin): dst <- consumed bytes up to and including '\\n'."""
    dst = args[0]
    fa = _stdin_file(run, e["i"])
    if fa is None or args[2] != fa:
        return None
    after = run.at(e["i"] + 1)
    s = after.cstr(dst, max(args[1], 1))
    if isinstance(s, Missing) or e.get("retval", 0) == 0:
        return _ret_ptr(run)
    src = _buffered_source(run, e, st, fa)
    if src is None or len(src) < len(s):
        return None
    out = [(("m", dst + k), [src[k]], "copy") for k in range(len(s))]
    out.append((("m", dst + len(s)), [], "const"))
    return out + _ret_ptr(run)


def s_gets(run, e, args, st):
    dst = args[0]
    fa = _stdin_file(run, e["i"])
    if fa is None:
        return None
    after = run.at(e["i"] + 1)
    s = after.cstr(dst, 1 << 16)
    if isinstance(s, Missing):
        return None
    src = _buffered_source(run, e, st, fa)
    if src is None or len(src) < len(s):
        return None
    out = [(("m", dst + k), [src[k]], "copy") for k in range(len(s))]
    out.append((("m", dst + len(s)), [], "const"))
    return out + _ret_ptr(run)


def s_fread(run, e, args, st):
    dst, size, nmemb, fp = args[0], args[1], args[2], args[3]
    fa = _stdin_file(run, e["i"])
    if fa is None or fp != fa:
        return None
    n = (e.get("retval") or 0) * size
    src = _buffered_source(run, e, st, fa)
    if src is None or len(src) < n:
        return None
    return [(("m", dst + k), [src[k]], "copy") for k in range(n)] + _const_ret(run)


def s_scanf(run, e, args, st):
    """scanf family with only %s / %c / %[ conversions copying from stdin: each destination
    string is matched in the consumed bytes in order (whitespace rules of %s)."""
    fmt = st.cstr(args[0], 512)
    if isinstance(fmt, Missing):
        return None
    convs = _scanf_convs(fmt)
    if convs is None:
        return None
    fa = _stdin_file(run, e["i"])
    if fa is None:
        return None
    src = _buffered_source(run, e, st, fa)
    if src is None:
        return None
    srcvals = []
    for loc in src:
        if loc[0] == "m":
            v = st.mem(loc[1], 1)
            srcvals.append(v.data[0] if v.complete else None)
        else:
            srcvals.append(_stream_byte(run, loc[1], loc[2]))
    after = run.at(e["i"] + 1)
    out = []
    pos = 0
    argk = 1
    nconv = e.get("retval", 0)
    for k, c in enumerate(convs):
        if k >= nconv:
            break
        dst = args[argk] if argk < len(args) else None
        argk += 1
        if dst is None:
            return out or None
        if c == "s":
            while pos < len(srcvals) and srcvals[pos] in (9, 10, 11, 12, 13, 32):
                pos += 1
            s = after.cstr(dst, 1 << 16)
            if isinstance(s, Missing):
                return None
            for j in range(len(s)):
                if pos + j >= len(src) or srcvals[pos + j] != s[j]:
                    return None
                out.append((("m", dst + j), [src[pos + j]], "copy"))
            out.append((("m", dst + len(s)), [], "const"))
            pos += len(s)
        elif c == "c":
            if pos >= len(src):
                return None
            out.append((("m", dst), [src[pos]], "copy"))
            pos += 1
        else:
            return out or None
    return out + _const_ret(run)


def _stream_byte(run, fd, off):
    from ..io import streams
    _, data = streams(run)
    d = data.get((fd, "in"), b"")
    return d[off] if off < len(d) else None


def _scanf_convs(fmt):
    out = []
    k = 0
    b = fmt
    while k < len(b):
        if b[k] == 0x25:                         # %
            k += 1
            if k < len(b) and b[k] == 0x25:
                k += 1
                continue
            while k < len(b) and chr(b[k]).isdigit():
                k += 1
            if k < len(b) and b[k] in (ord("s"), ord("c")):
                out.append(chr(b[k]))
                k += 1
                continue
            return None
        k += 1
    return out


SUMMARIES = {
    "memcpy": s_memcpy, "memmove": s_memcpy, "mempcpy": s_memcpy, "__memcpy_chk": s_memcpy,
    "__memmove_chk": s_memcpy, "strcpy": s_strcpy, "stpcpy": s_stpcpy, "__strcpy_chk": s_strcpy,
    "strncpy": s_strncpy, "strcat": s_strcat, "strncat": s_strncat, "memset": s_memset,
    "__memset_chk": s_memset, "read": s_read, "fgets": s_fgets, "gets": s_gets, "fread": s_fread,
    "__isoc99_scanf": s_scanf, "scanf": s_scanf, "__isoc23_scanf": s_scanf,
    "malloc": s_malloc, "calloc": s_malloc, "realloc": s_malloc,
    "strlen": s_retonly, "strcmp": s_retonly, "strncmp": s_retonly, "memcmp": s_retonly,
    "atoi": s_retonly, "atol": s_retonly, "strtol": s_retonly, "strtoul": s_retonly, "puts": s_retonly,
    "printf": s_retonly, "write": s_retonly, "free": lambda run, e, a, st: [],
    "setvbuf": s_retonly, "alarm": s_retonly, "sleep": s_retonly, "putchar": s_retonly, "fflush": s_retonly,
}


def summary(run, e, st):
    """Byte effects of call tick e, or None when there is no applicable summary."""
    name = (e.get("name") or "").split("@")[0]
    fn = SUMMARIES.get(name)
    if fn is None:
        return None
    args = e.get("args") or []
    try:
        return fn(run, e, args, st)
    except (IndexError, TypeError, ValueError):
        return None
