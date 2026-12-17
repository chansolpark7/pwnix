"""Minimal ELF reader (stdlib only): entry, type, sections, function symbols."""

import struct


def parse_elf(path):
    with open(path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF":
        raise ValueError("not an ELF file: %r" % path)
    is64 = d[4] == 2
    e_type = struct.unpack_from("<H", d, 16)[0]
    if is64:
        e_entry, _, e_shoff = struct.unpack_from("<QQQ", d, 24)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 58)
        sfmt = "<IIQQQQIIQQ"
    else:
        e_entry, _, e_shoff = struct.unpack_from("<III", d, 24)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 46)
        sfmt = "<IIIIIIIIII"
    secs = []
    for k in range(e_shnum if e_shoff else 0):
        f = struct.unpack_from(sfmt, d, e_shoff + k * e_shentsize)
        secs.append(dict(name=f[0], type=f[1], flags=f[2], addr=f[3], offset=f[4],
                         size=f[5], link=f[6], entsize=f[9]))

    def cstr(off):
        return d[off:d.index(b"\0", off)].decode("latin1")

    if secs and e_shstrndx < len(secs):
        stro = secs[e_shstrndx]["offset"]
        for s in secs:
            s["name"] = cstr(stro + s["name"])
    funcs = {}
    for s in secs:
        if s["type"] not in (2, 11) or not s["entsize"]:     # SYMTAB / DYNSYM
            continue
        stro = secs[s["link"]]["offset"]
        for k in range(s["size"] // s["entsize"]):
            o = s["offset"] + k * s["entsize"]
            if is64:
                nm, info, _, shndx, val, size = struct.unpack_from("<IBBHQQ", d, o)
            else:
                nm, val, size, info, _, shndx = struct.unpack_from("<IIIBBH", d, o)
            if (info & 0xF) == 2 and val and shndx != 0:
                name = cstr(stro + nm)
                if val not in funcs or s["type"] == 2:
                    funcs[val] = name
    return dict(is64=is64, pie=(e_type == 3), entry=e_entry, sections=secs, funcs=funcs,
                static=not any(s["name"] == ".interp" for s in secs))


def build_id(d):
    """GNU build-id (hex) from an ELF image's PT_NOTE segments, or None."""
    if d[:4] != b"\x7fELF":
        return None
    is64 = d[4] == 2
    if is64:
        phoff, = struct.unpack_from("<Q", d, 32)
        phentsize, phnum = struct.unpack_from("<HH", d, 54)
    else:
        phoff, = struct.unpack_from("<I", d, 28)
        phentsize, phnum = struct.unpack_from("<HH", d, 42)
    for k in range(phnum):
        o = phoff + k * phentsize
        if struct.unpack_from("<I", d, o)[0] != 4:          # PT_NOTE
            continue
        if is64:
            off, = struct.unpack_from("<Q", d, o + 8)
            size, = struct.unpack_from("<Q", d, o + 32)
        else:
            off, = struct.unpack_from("<I", d, o + 4)
            size, = struct.unpack_from("<I", d, o + 16)
        p, end = off, off + size
        while p + 12 <= end:
            namesz, descsz, typ = struct.unpack_from("<III", d, p)
            name = d[p + 12:p + 12 + namesz]
            desc = p + 12 + ((namesz + 3) & ~3)
            if typ == 3 and name[:3] == b"GNU":
                return d[desc:desc + descsz].hex()
            p = desc + ((descsz + 3) & ~3)
    return None


def file_identity(path, alt=None, limit=256 << 20):
    """Who a mapped file is, for the Analyzer to fetch and check it later:
    size, mtime, sha256, build-id. Best effort: errors are returned, not raised.
    alt = another path to the same file (e.g. /proc/pid/map_files/lo-hi)."""
    import hashlib
    import os
    out = {"path": path}
    last = None
    for p in (path, alt):
        if not p:
            continue
        try:
            st = os.stat(p)
            if st.st_size > limit:
                out.update(size=st.st_size, error="larger than %d bytes, not hashed" % limit)
                return out
            with open(p, "rb") as f:
                d = f.read()
            out.update(size=len(d), mtime=int(st.st_mtime), sha256=hashlib.sha256(d).hexdigest())
            try:
                bid = build_id(d)
            except (struct.error, IndexError):
                bid = None
            if bid:
                out["build_id"] = bid
            if p != path:
                out["via"] = "map_files"
            return out
        except OSError as e:
            last = "%s: %s" % (type(e).__name__, e.strerror or e)
    out["error"] = last or "no path"
    return out
