"""Symbols of mapped ELF files (spec 1.4) and value classification (spec 5.1).

Per file (keyed by sha256 or path): .symtab, .dynsym and PLT entries with their
link-time addresses; load bias comes from the run's maps. Parsed tables are cached
on disk (JSON) because parsing libc with pyelftools takes ~0.2 s.
"""

from __future__ import annotations

import bisect
import json
import os
import re

from .files import cache_root
from .types import Missing, ValueKind


def _sym_cache_dir():
    d = os.path.join(cache_root(), "syms")
    os.makedirs(d, exist_ok=True)
    return d


SYM_CACHE_VERSION = 5


class ElfInfo:
    """Static facts of one ELF file."""

    def __init__(self, path, key=None):
        self.path = path
        cached = None
        cpath = os.path.join(_sym_cache_dir(), key + ".json") if key else None
        if cpath and os.path.exists(cpath):
            try:
                with open(cpath) as f:
                    cached = json.load(f)
                if cached.get("v") != SYM_CACHE_VERSION:
                    cached = None
            except (OSError, ValueError):
                cached = None
        if cached is None:
            cached = _parse(path)
            if cpath:
                tmp = cpath + ".tmp%d" % os.getpid()
                with open(tmp, "w") as f:
                    json.dump(cached, f)
                os.replace(tmp, cpath)
        self.type = cached["type"]
        self.min_vaddr = cached["min_vaddr"]
        self.syms = cached["syms"]                      # [[addr, size, name]] sorted
        self.addrs = [s[0] for s in self.syms]
        self.by_name = {}
        for a, sz, n in self.syms:
            self.by_name.setdefault(n, a)
        self.segments = cached["segments"]               # [[vaddr, memsz, offset, filesz, flags]]
        self.sections = cached.get("sections", {})
        self.checksec = cached.get("checksec", {})
        self.version = cached.get("glibc_version")
        self.has_debug = cached.get("has_debug", False)
        self.build_id = cached.get("build_id")
        self.arch = cached.get("arch")

    def lookup(self, vaddr):
        """Link-time address -> (name, offset) or None."""
        k = bisect.bisect_right(self.addrs, vaddr) - 1
        if k >= 0:
            k = bisect.bisect_left(self.addrs, self.addrs[k])     # preferred name at this address
        while k >= 0:
            a, sz, n = self.syms[k]
            if vaddr < a + max(sz, 1) or (sz == 0 and vaddr - a < 0x1000):
                return n, vaddr - a
            # a sized symbol that ends before vaddr: try the previous one only if it covers
            if sz and vaddr >= a + sz:
                return None
            k -= 1
        return None

    def file_offset(self, vaddr):
        for va, memsz, off, filesz, _fl in self.segments:
            if va <= vaddr < va + filesz:
                return off + (vaddr - va)
        return None


def _parse(path):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    out = {"v": SYM_CACHE_VERSION, "syms": [], "segments": [], "sections": {}}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        out["type"] = elf.header["e_type"]
        out["arch"] = elf.get_machine_arch()
        loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        out["min_vaddr"] = min((s["p_vaddr"] for s in loads), default=0) & ~0xfff
        out["segments"] = [[s["p_vaddr"], s["p_memsz"], s["p_offset"], s["p_filesz"], s["p_flags"]]
                           for s in loads]
        syms = {}
        for sec in elf.iter_sections():
            out["sections"][sec.name] = [sec["sh_addr"], sec["sh_size"]]
            if isinstance(sec, SymbolTableSection):
                for s in sec.iter_symbols():
                    if not s.name or s["st_value"] == 0 or s["st_shndx"] == "SHN_UNDEF":
                        continue
                    if s["st_info"]["type"] in ("STT_SECTION", "STT_FILE", "STT_TLS"):
                        continue
                    name = s.name.split("@")[0]
                    key = (s["st_value"], name)
                    if key not in syms:
                        syms[key] = [s["st_value"], s["st_size"], name]
        # PLT entries: name@plt
        for a, n in _plt_entries(elf):
            syms[(a, n)] = [a, 16 if out["arch"] == "x64" else 16, n]
        out["syms"] = sorted(syms.values(), key=lambda x: (x[0], -x[1], x[2].startswith("_"), len(x[2])))
        out["has_debug"] = elf.get_section_by_name(".debug_info") is not None
        # build id
        sec = elf.get_section_by_name(".note.gnu.build-id")
        if sec is not None:
            for note in sec.iter_notes():
                if note["n_type"] == "NT_GNU_BUILD_ID":
                    d = note["n_desc"]
                    out["build_id"] = d.hex() if isinstance(d, (bytes, bytearray)) else str(d)
                    break
        out["checksec"] = _checksec(elf, syms)
    out["glibc_version"] = _glibc_version(path)
    return out


def _plt_entries(elf):
    """(address, 'name@plt') for each PLT slot, the way the linker lays them out."""
    from elftools.elf.relocation import RelocationSection
    rel = elf.get_section_by_name(".rela.plt") or elf.get_section_by_name(".rel.plt")
    if not isinstance(rel, RelocationSection):
        return []
    symtab = elf.get_section(rel["sh_link"])
    names = []
    for r in rel.iter_relocations():
        idx = r["r_info_sym"]
        if idx:
            names.append(symtab.get_symbol(idx).name)
        else:
            names.append(None)
    out = []
    plt = elf.get_section_by_name(".plt")
    sec = elf.get_section_by_name(".plt.sec")
    if plt is not None and plt["sh_size"]:
        out.append((plt["sh_addr"], "PLT0"))           # the resolver trampoline
    for k, n in enumerate(names):
        if not n:
            continue
        n = n.split("@")[0]
        if sec is not None:
            # IBT layout: the stub called is in .plt.sec, its lazy-binding slot in .plt
            out.append((sec["sh_addr"] + k * 16, n + "@plt"))
            if plt is not None:
                out.append((plt["sh_addr"] + (k + 1) * 16, n + "@plt.lazy"))
        elif plt is not None:
            out.append((plt["sh_addr"] + (k + 1) * 16, n + "@plt"))
    return out


def _checksec(elf, syms):
    names = {k[1] for k in syms}
    dyn_names = set()
    ds = elf.get_section_by_name(".dynsym")
    if ds is not None and hasattr(ds, "iter_symbols"):
        for s in ds.iter_symbols():
            dyn_names.add(s.name.split("@")[0])
    nx = True
    relro = "none"
    for s in elf.iter_segments():
        if s["p_type"] == "PT_GNU_STACK":
            nx = not (s["p_flags"] & 1)
        if s["p_type"] == "PT_GNU_RELRO":
            relro = "partial"
    dynamic = elf.get_section_by_name(".dynamic")
    if dynamic is not None and relro == "partial" and hasattr(dynamic, "iter_tags"):
        for tag in dynamic.iter_tags():
            if tag.entry.d_tag == "DT_BIND_NOW" or (tag.entry.d_tag == "DT_FLAGS" and tag.entry.d_val & 8) \
                    or (tag.entry.d_tag == "DT_FLAGS_1" and tag.entry.d_val & 1):
                relro = "full"
    all_names = names | dyn_names
    return {
        "nx": nx,
        "pie": elf.header["e_type"] == "ET_DYN",
        "canary": "__stack_chk_fail" in all_names or "__stack_chk_fail_local" in all_names,
        "relro": relro,
        "fortify": any(n.endswith("_chk") and n != "__stack_chk_fail" for n in all_names),
        "static": elf.get_section_by_name(".interp") is None,
    }


_VER_RE = re.compile(rb"GNU C Library [^\n]*?version (\d+)\.(\d+)")


def _glibc_version(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    m = _VER_RE.search(data)
    if m:
        return [int(m.group(1)), int(m.group(2))]
    return None


def region_kind(path, main_path):
    if path == "[stack]":
        return "stack"
    if path == "[heap]":
        return "heap"
    if path in ("[vdso]", "[vvar]", "[vsyscall]"):
        return path.strip("[]")
    if not path:
        return "anon"
    if main_path and path == main_path:
        return "binary"
    base = os.path.basename(path)
    if base.startswith("libc.so") or base.startswith("libc-"):
        return "libc"
    if base.startswith("ld-linux") or base.startswith("ld-") or base == "ld.so":
        return "ld"
    if path.startswith("["):
        return "anon"
    return "file"


class Symbols:
    """Symbols for one run (all mapped files)."""

    def __init__(self, run):
        self.run = run
        self._elfs = {}

    def elf(self, path):
        """ElfInfo for a mapped file, or Missing."""
        if path in self._elfs:
            return self._elfs[path]
        loc = self.run.files.local(path)
        if isinstance(loc, Missing):
            res = loc
        else:
            ref = self.run.files.ref(path)
            key = ref.sha256 if ref and ref.sha256 else None
            try:
                res = ElfInfo(loc, key)
                _merge_debug(res, key)
            except Exception as ex:                       # noqa: BLE001
                res = Missing("unavailable", "%s: not a readable ELF (%s)" % (path, ex))
        self._elfs[path] = res
        return res

    def bias(self, path, t):
        """Load bias of `path` at time t: runtime address = link address + bias."""
        maps = self.run.maps(t)
        lo = None
        for m in maps:
            if m.path == path and m.offset == 0:
                lo = m.lo
                break
        if lo is None:
            for m in maps:
                if m.path == path:
                    lo = m.lo - m.offset
                    break
        if lo is None:
            return None
        e = self.elf(path)
        if isinstance(e, Missing):
            return lo if self.run.main_path != path or self.run.meta.get("pie") else 0
        return lo - e.min_vaddr if e.type == "ET_DYN" else 0

    def lookup(self, addr, t=None):
        """Runtime address -> 'name+0x..' (with 'lib:' prefix outside the main binary)."""
        t = self.run.n if t is None else t
        m = self.run.map_of(addr, t)
        if m is None:
            return None
        if not m.path.startswith("/"):
            return None
        b = self.bias(m.path, t)
        e = self.elf(m.path)
        name = None
        if not isinstance(e, Missing) and b is not None:
            hit = e.lookup(addr - b)
            if hit:
                n, off = hit
                name = n if off == 0 else "%s+%#x" % (n, off)
        if name is None and m.path == self.run.main_path:
            # recorder's own function list (no file needed)
            funcs = self.run.meta_funcs
            if funcs:
                k = bisect.bisect_right(funcs[0], addr) - 1
                if k >= 0:
                    off = addr - funcs[0][k]
                    pe = self.run.plt_end(funcs[0][k])
                    if off < 0x10000 and (pe is None or addr < pe):
                        name = funcs[1][k] if off == 0 else "%s+%#x" % (funcs[1][k], off)
        if name is None:
            return None
        if m.path != self.run.main_path:
            lib = os.path.basename(m.path)
            return "%s:%s" % (lib, name)
        return name

    def resolve(self, name, t=None):
        """'main', 'main+0x10', 'libc:system', 'libc.so.6:printf+4', '0x401000' -> address."""
        t = self.run.n if t is None else t
        s = name.strip()
        try:
            return int(s, 0)
        except ValueError:
            pass
        off = 0
        mo = re.match(r"^(.*?)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)$", s)
        if mo:
            s, sign, o = mo.group(1), mo.group(2), int(mo.group(3), 0)
            off = o if sign == "+" else -o
        lib = None
        if ":" in s:
            lib, s = s.split(":", 1)
        paths = []
        for m in self.run.maps(t):
            if m.path.startswith("/") and m.path not in paths:
                paths.append(m.path)
        if lib is None:
            paths.sort(key=lambda p: p != self.run.main_path)
        for p in paths:
            if lib is not None and not os.path.basename(p).startswith(lib):
                continue
            e = self.elf(p)
            if isinstance(e, Missing):
                if p == self.run.main_path and self.run.meta_funcs_by_name.get(s) is not None:
                    return self.run.meta_funcs_by_name[s] + off
                continue
            a = e.by_name.get(s)
            if a is None:
                a = e.by_name.get(s + "@plt") if not s.endswith("@plt") else None
            if a is not None:
                b = self.bias(p, t)
                if b is not None:
                    return a + b + off
        return Missing("unavailable", "symbol %s not found" % name)

    def classify(self, v, t):
        m = self.run.map_of(v, t)
        if m is None:
            return ValueKind(value=v, region="none")
        vk = ValueKind(value=v, region=m.kind, path=m.path or None, perm=m.perm, offset=v - m.lo)
        if m.path.startswith("/"):
            vk.sym = self.lookup(v, t)
        if "r" in m.perm:
            s = self.run.at(t).cstr(v, 64)
            if isinstance(s, bytes) and len(s) >= 1 and all(32 <= c < 127 or c in (9, 10, 13) for c in s):
                vk.string = s.decode("latin-1")
        return vk


def debug_file(build_id):
    """Detached debug file for a build-id (distribution path, debuginfod cache, pwnix cache)."""
    if not build_id or len(build_id) < 3:
        return None
    cands = [
        os.path.join("/usr/lib/debug/.build-id", build_id[:2], build_id[2:] + ".debug"),
        os.path.join(os.path.expanduser("~"), ".cache", "debuginfod_client", build_id, "debuginfo"),
        os.path.join(cache_root(), "debug", build_id + ".debug"),
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def _merge_debug(e, key):
    """Add .symtab symbols of a detached debug file (same link-time addresses)."""
    if e.has_debug or not e.build_id:
        return
    p = debug_file(e.build_id)
    if p is None:
        return
    try:
        d = ElfInfo(p, (key + "-dbg") if key else None)
    except Exception:                                   # noqa: BLE001
        return
    seen = {(a, n) for a, sz, n in e.syms}
    extra = [x for x in d.syms if (x[0], x[2]) not in seen]
    if not extra:
        return
    e.syms = sorted(e.syms + extra, key=lambda x: (x[0], -x[1], x[2].startswith("_"), len(x[2])))
    e.addrs = [x[0] for x in e.syms]
    for a, sz, n in extra:
        e.by_name.setdefault(n, a)
    e.debug_file = p


def target_sym(run, d, t):
    """Symbol of a direct call/jmp target, as gdb prints it: call 0x4011d0 <strcmp@plt>."""
    if not (d.is_call or d.is_jump) or not d.operands or d.operands[0].get("kind") != "imm":
        return None
    return run.symbols.lookup(d.operands[0]["imm"], t)


def disasm_range(run, addr, n, t):
    """Disassemble n instructions from memory/file bytes at time t (code not necessarily executed)."""
    from .flow import semantics as S
    b = run.at(t).mem(addr, n * 15)
    out = []
    off = 0
    while len(out) < n and off < len(b.data):
        if not b.known[off]:
            out.append({"addr": addr + off, "text": "??", "size": 1, "known": False})
            off += 1
            continue
        end = off
        while end < len(b.data) and b.known[end] and end - off < 15:
            end += 1
        d = S.decode(b.data[off:end], addr + off, run.is64)
        ts = target_sym(run, d, t)
        out.append({"addr": addr + off, "text": d.text + (" <%s>" % ts if ts else ""), "size": d.size,
                    "bytes": b.data[off:off + d.size].hex(), "sym": run.symbols.lookup(addr + off, t),
                    "known": True})
        off += max(d.size, 1)
    return out


_STRINGS_CACHE = {}


def file_strings(run, min_len=4, scope="main", limit=20000):
    """Printable ASCII strings of at least min_len bytes in the loadable, non-code sections of
    the mapped files (scope "main": the program; "all": every mapped file), with runtime
    addresses. Files without a local copy are listed in "missing"."""
    import re as _re
    from elftools.elf.elffile import ELFFile
    paths = []
    for m in run.maps(run.n):
        if m.path.startswith("/") and m.path not in paths:
            paths.append(m.path)
    if scope == "main":
        paths = [p for p in paths if p == run.main_path]
    pat = _re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    out, missing, truncated = [], [], False
    for p in paths:
        loc = run.files.local(p)
        b = run.symbols.bias(p, run.n)
        if isinstance(loc, Missing) or b is None:
            missing.append(p)
            continue
        key = (loc, os.path.getsize(loc), min_len)
        found = _STRINGS_CACHE.get(key)
        if found is None:
            found = []
            with open(loc, "rb") as f:
                elf = ELFFile(f)
                for sec in elf.iter_sections():
                    if not sec["sh_flags"] & 0x2 or sec["sh_flags"] & 0x4 or sec["sh_type"] != "SHT_PROGBITS":
                        continue                       # loaded, not code, has file bytes
                    data = sec.data()
                    for mo in pat.finditer(data):
                        found.append((sec["sh_addr"] + mo.start(), sec.name, mo.group().decode("latin-1")))
            _STRINGS_CACHE[key] = found
        name = os.path.basename(p)
        for a, sec, text in found:
            if len(out) >= limit:
                truncated = True
                break
            out.append({"addr": a + b, "file": name, "section": sec, "len": len(text), "text": text})
    return {"strings": out, "truncated": truncated, "missing": missing}
