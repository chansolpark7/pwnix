"""Struct overlays (spec 5.2): the struct types of the program, read at an address and time.
Three sources, later ones winning a name: built-in glibc structs, the program's debug info
(DWARF, the compiler's own layout) and the user's C declarations (parsed by pycparser, laid out
by the target ABI in cdecl.py)."""

from __future__ import annotations

import re

from .cdecl import DeclError, Env, Field, StructDef, parse as _cparse
from .types import Missing

BUILTIN = r"""
struct malloc_chunk { size_t prev_size; size_t size; struct malloc_chunk *fd; struct malloc_chunk *bk;
                      struct malloc_chunk *fd_nextsize; struct malloc_chunk *bk_nextsize; };
struct tcache_entry { struct tcache_entry *next; uintptr_t key; };
struct tcache_perthread_struct { uint16_t counts[64]; struct tcache_entry *entries[64]; };
struct tcache_perthread_struct_old { char counts[64]; struct tcache_entry *entries[64]; };
struct _IO_FILE { int _flags; char *_IO_read_ptr; char *_IO_read_end; char *_IO_read_base;
  char *_IO_write_base; char *_IO_write_ptr; char *_IO_write_end; char *_IO_buf_base; char *_IO_buf_end;
  char *_IO_save_base; char *_IO_backup_base; char *_IO_save_end; void *_markers; struct _IO_FILE *_chain;
  int _fileno; int _flags2; long _old_offset; unsigned short _cur_column; signed char _vtable_offset;
  char _shortbuf[1]; void *_lock; int64_t _offset; void *_codecvt; void *_wide_data;
  struct _IO_FILE *_freeres_list; void *_freeres_buf; size_t __pad5; int _mode; char _unused2[__UNUSED2__]; };
struct _IO_FILE_plus { struct _IO_FILE file; void *vtable; };
struct malloc_state { int mutex; int flags; int have_fastchunks; struct malloc_chunk *fastbinsY[__NFAST__];
  struct malloc_chunk *top; struct malloc_chunk *last_remainder; struct malloc_chunk *bins[254];
  unsigned int binmap[4]; struct malloc_state *next; struct malloc_state *next_free;
  size_t attached_threads; size_t system_mem; size_t max_system_mem; };
"""


def parse(src, is64, known=None):
    """{name: StructDef} for the struct declarations in src, or Missing (the reason)."""
    try:
        return _cparse(src, is64, Env(defs=dict(known or {}))).structs
    except DeclError as e:
        return Missing("broken", str(e))


def builtin(run):
    def build():
        w = run.w
        unused2 = 15 * 4 - 4 * w - w
        nfast = 10 if run.is64 else 11
        src = BUILTIN.replace("__UNUSED2__", str(unused2)).replace("__NFAST__", str(nfast))
        p = _cparse(src, run.is64)
        for sd in p.structs.values():
            sd.origin = "builtin"
        return p.structs
    return run.analysis("builtin_structs", build)


def dwarf_types(run):
    """The program's own types from its debug info: Env (structs, typedefs, enumerators)."""
    def build():
        from . import dwarf as D
        env = Env()
        path = run.main_path
        if not path:
            return env
        e = run.symbols.elf(path)
        loc = run.files.local(path)
        if isinstance(e, Missing) or not e.has_debug or isinstance(loc, Missing):
            return env
        ref = run.files.ref(path)
        data = run.analysis("dwarf:" + path, lambda: D.load(loc, ref.sha256 if ref and ref.sha256 else None))
        for n, j in (data.get("structs") or {}).items():
            sd = StructDef.from_json(j)
            sd.name, sd.origin = n, "dwarf"
            env.defs[n] = sd
        for n, j in (data.get("typedefs") or {}).items():
            env.typedefs[n] = Field.from_json(j)
            if j.get("decl"):
                env.decls[n] = j["decl"]
        env.consts.update(data.get("consts") or {})
        return env
    return run.analysis("dwarf_types", build)


def _system(path):
    return bool(path) and path.startswith(("/usr/", "/lib/", "<"))


def _project(run):
    from .workspace import project_data
    return run.analysis("project_data", lambda: project_data(run))


def _user_decls(run):
    """User declarations, one per name: {name: source} (a struct, union or typedef name, or
    'enum X'). Older projects kept whole Define inputs in "structs"; they are split here."""
    pd = _project(run)
    d = pd.get("struct_defs")
    if isinstance(d, dict):
        return {k: v for k, v in d.items() if isinstance(k, str) and isinstance(v, str)}
    out = {}
    for src in pd.get("structs", []) or []:
        if isinstance(src, str):
            try:
                out.update(dict(_cparse(src, run.is64, _base_env(run)).items))
            except DeclError:
                pass
    return out


def _base_env(run):
    dw = dwarf_types(run)
    defs = dict(builtin(run))
    defs.update(dw.defs)
    return Env(defs=defs, typedefs=dict(dw.typedefs), consts=dict(dw.consts))


def _resolve(run):
    """_resolve_now, kept until the user's declarations change (every struct view asks)."""
    decls = _user_decls(run)
    key = tuple(sorted(decls.items()))
    got = run._analyses.get("structs_resolved")
    if got is not None and got[0] == key:
        return got[1]
    res = _resolve_now(run)
    run._analyses["structs_resolved"] = (key, res)
    run._analyses["structs_types"] = (key, {})
    return res


def _resolve_now(run):
    """(env, user, errors): every type known (built-in, then debug info, then the user's),
    the user's own names with what each is ({name: 'struct' | 'typedef' | 'enum'}), and the
    user declarations that do not lay out, with the reason. A declaration is laid out after the
    ones it uses, whatever order they were written in."""
    env = _base_env(run)
    pending = dict(_user_decls(run))
    user = {}
    errors = {}
    while pending:
        progress = False
        for name, src in list(pending.items()):
            try:
                p = _cparse(src, run.is64, env)
            except DeclError as e:
                errors[name] = str(e)
                continue
            for n, sd in p.structs.items():
                sd.origin = "user"
                sd.source = src if n == name else sd.source
                env.defs[n] = sd
                user[n] = "struct"
            for n, f in p.typedefs.items():
                env.typedefs[n] = f
                user[n] = "typedef"
            env.consts.update(p.consts)
            if name.startswith("enum "):
                user[name] = "enum"
            del pending[name]
            errors.pop(name, None)
            progress = True
        if not progress:
            break
    return env, user, errors


def all_structs(run):
    return _resolve(run)[0].defs


def list_structs(run):
    """Every definition: struct entries (with their layout), typedefs and enums, and the
    user declarations that fail with the reason. origin: builtin | dwarf | user; system: a
    debug-info type from a system header."""
    env, user, errors = _resolve(run)
    src = _user_decls(run)
    dw = dwarf_types(run)
    out = []
    for n, sd in env.defs.items():
        ent = sd.to_json()
        ent.update(name=n, key=n, builtin=sd.origin == "builtin", kind="union" if sd.union else "struct",
                   source=src.get(n, sd.source), system=sd.origin == "dwarf" and _system(sd.decl))
        out.append(ent)
    for n, f in env.typedefs.items():
        origin = "user" if user.get(n) == "typedef" else "dwarf"
        decl = dw.decls.get(n) if origin == "dwarf" else None
        key = "typedef " + n if "typedef " + n in src else n
        out.append({"name": n, "key": key, "kind": "typedef", "builtin": False, "origin": origin, "size": f.size,
                    "align": f.align, "target": _target(f), "fields": [], "source": src.get(key, ""),
                    "decl": decl, "system": origin == "dwarf" and _system(decl)})
    for n, kind in user.items():
        if kind == "enum":
            out.append({"name": n, "key": n, "kind": "enum", "builtin": False, "origin": "user", "size": 4,
                        "fields": [], "source": src.get(n, "")})
    for n, why in errors.items():
        kind = "typedef" if n.startswith("typedef ") else "enum" if n.startswith("enum ") else "struct"
        out.append({"name": n[len("typedef "):] if kind == "typedef" else n, "key": n, "kind": kind,
                    "builtin": False, "origin": "user", "size": None, "source": src.get(n, ""), "error": why,
                    "fields": []})
    return out


def _target(f):
    """What a typedef names, as C writes it ('unsigned long', 'struct node *', 'char[16]')."""
    if f.kind == "ptr" and "(*)" in f.type:
        return f.type
    return f.type + (" " + "*" * f.ptr if f.ptr else "") + "".join("[%d]" % d for d in f.dims)


def define(run, source):
    """Add or replace user declarations. Each top-level declaration is kept on its own, so
    redefining one leaves the others alone; structs that use it follow the new layout.
    A debug-info type may be redefined (the user's wins); a built-in one may not."""
    env, _user, _errors = _resolve(run)
    try:
        p = _cparse(source, run.is64, env)
    except DeclError as e:
        return Missing("broken", str(e))
    if not p.items:
        return Missing("broken", "no struct, union, enum or typedef declaration found")
    b = builtin(run)
    clash = [k for k, _ in p.items if k in b]
    if clash:
        return Missing("broken", "%s is built in" % ", ".join(clash))
    pd = _project(run)
    user = _user_decls(run)
    for k, src in p.items:
        user[k] = src
    pd.set("struct_defs", user)
    out = [sd.to_json() for sd in p.structs.values()]
    out += [{"name": n, "kind": "typedef", "target": _target(f), "size": f.size} for n, f in p.typedefs.items()]
    return out


def remove(run, name):
    """Remove a user declaration; ones that use it are kept but show an error."""
    user = _user_decls(run)
    if name not in user and "typedef " + name in user:
        name = "typedef " + name
    if name not in user:
        return Missing("unsupported", "no user declaration %s" % name)
    del user[name]
    _project(run).set("struct_defs", user)
    return {"removed": name}


def _type_of(run, env, type_text):
    """The Field a C type names: `int`, `char[16]`, `struct note *`, `node_t`."""
    cache = run._analyses.get("structs_types")
    memo = cache[1] if cache is not None and cache[1] is not None and run._analyses.get("structs_resolved") \
        and run._analyses["structs_resolved"][1][0] is env else None
    if memo is not None and type_text in memo:
        return memo[type_text]
    res = _type_of_now(run, env, type_text)
    if memo is not None:
        memo[type_text] = res
    return res


def _type_of_now(run, env, type_text):
    t = " ".join(type_text.split())
    m = re.match(r"^(.*?)\s*((?:\[[^\]]*\])*)$", t)
    base, dims = (m.group(1), m.group(2)) if m else (t, "")
    try:
        p = _cparse("struct __pwnix_var { %s value%s; };" % (base, dims), run.is64, env)
    except DeclError as e:
        return Missing("unsupported", "%s: %s" % (type_text, e))
    return p.structs["__pwnix_var"].fields[0]


def view(run, name, addr, t, depth=0):
    """Overlay a type at addr, time t (spec 5.2). A struct (`struct note`, `note`, `node_t`)
    gives its fields; any other C type (`int`, `char[16]`, `struct note *`) is read as one field
    named value (plain)."""
    env = _resolve(run)[0]
    defs = env.defs
    text = " ".join(name.split())
    key = re.sub(r"^(struct|union)\s+", "", text)
    sd = defs.get(key) if re.fullmatch(r"\w+", key) else None
    if sd is None:
        f = _type_of(run, env, text)
        if isinstance(f, Missing):
            return f
        if f.kind == "struct" and not f.dims:
            sd = f.sub or defs.get(f.ref)
        if sd is None:
            f.name = "value"
            sd = StructDef(name=text, union=False, fields=[f], size=f.size, align=f.align)
            st = run.at(t)
            raw = st.mem(addr, f.size)
            return {"name": text, "plain": True, "addr": addr, "size": f.size, "t": t,
                    "fields": _fields(run, defs, sd, addr, raw, t, depth)}
    st = run.at(t)
    raw = st.mem(addr, sd.size)
    fields = _fields(run, defs, sd, addr, raw, t, depth)
    if sd.origin == "builtin" and sd.name == "tcache_entry":
        _safe_linking(run, t, fields)
    return {"name": sd.cname, "plain": False, "addr": addr, "size": sd.size, "t": t, "fields": fields}


def _safe_linking(run, t, fields):
    """tcache_entry.next is stored mangled on glibc 2.32+ ((&next >> 12) ^ ptr): add the pointer."""
    from .heap import glibc_version
    ver = glibc_version(run, t)
    if ver is not None and ver < (2, 32):
        return
    for f in fields:
        if f["name"] == "next" and isinstance(f.get("value"), int):
            f["decoded"] = (f["addr"] >> 12) ^ f["value"]
            f["decoded_note"] = "safe-linking" + ("" if ver else " (glibc version unknown: assumed)")


def _fields(run, defs, sd, base, raw, t, depth):
    out = []
    for f in sd.fields:
        o = f.offset
        b = raw.data[o:o + f.size]
        kn = raw.known[o:o + f.size]
        ent = {"name": f.name or "(anon)", "offset": o, "size": f.size, "addr": base + o, "type": f.ctype or f.type,
               "known": all(kn)}
        if f.bits:
            ent.update(bits=f.bits, bit=f.bit)
        if f.dims:
            ent.update(_array(run, defs, f, base + o, b, kn, t, depth))
        else:
            ent.update(_value(run, defs, f, base + o, b, kn, t, depth))
        out.append(ent)
    return out


def _value(run, defs, f, addr, b, kn, t, depth):
    """How one value of f's type reads from bytes b (kn: which are known)."""
    w = run.w
    if f.kind == "struct":
        inner = f.sub or defs.get(f.ref)
        if inner is not None and depth < 4:
            from .types import Bytes
            return {"fields": _fields(run, defs, inner, addr, Bytes(addr, b, kn), t, depth + 1)}
        return {"hex": bytes(b).hex()} if all(kn) else {"value": None}
    if not all(kn) or len(b) < max(1, f.size):
        return {"value": None}
    if f.bits:
        v = (int.from_bytes(b, "little") >> f.bit) & ((1 << f.bits) - 1)
        if f.signed and v >> (f.bits - 1):
            v -= 1 << f.bits
        return {"value": v}
    if f.kind == "float" and f.size in (4, 8):
        import struct as _st
        fv = _st.unpack("<f" if f.size == 4 else "<d", bytes(b))[0]
        return {"value": int.from_bytes(b, "little"), "float": fv if fv == fv and abs(fv) != float("inf") else repr(fv)}
    if f.kind in ("int", "char", "ptr") and f.size in (1, 2, 4, 8):
        v = int.from_bytes(b, "little", signed=f.signed and f.kind != "ptr")
        ent = {"value": v}
        if f.kind == "ptr" or f.size == w:
            vk = run.classify(v & ((1 << (8 * w)) - 1), t)
            if vk.region != "none":
                ent.update(kind=vk.region, sym=vk.sym, str=vk.string)
        return ent
    return {"hex": bytes(b).hex()}


def _array(run, defs, f, addr, b, kn, t, depth):
    n = _count(f.dims)
    if n == 0:
        return {"elements": []}
    esz = f.size // n
    el = Field(**{**f.__dict__, "dims": [], "size": esz, "ctype": _elem_ctype(f.ctype)})
    if f.kind == "char":
        if not all(kn):
            return {"value": None}
        s = bytes(b).split(b"\0")[0]
        return {"hex": bytes(b).hex(), "string": s.decode("latin-1")}
    if f.kind == "struct":
        rows = []
        for k in range(min(n, 64)):
            o = k * esz
            ent = {"name": "[%d]" % k, "offset": o, "size": esz,           # like nested fields: from its parent "addr": addr + o, "type": el.ctype,
                   "known": all(kn[o:o + esz])}
            ent.update(_value(run, defs, el, addr + o, b[o:o + esz], kn[o:o + esz], t, depth))
            rows.append(ent)
        return {"fields": rows}
    elems = []
    for k in range(min(n, 256)):
        o = k * esz
        if not all(kn[o:o + esz]):
            elems.append({"index": k, "value": None})
            continue
        v = _value(run, defs, el, addr + o, b[o:o + esz], kn[o:o + esz], t, depth)
        item = {"index": k}
        if "value" in v:
            item["value"] = v["value"]
            if "kind" in v:
                item["kind"] = v["kind"]
            if "float" in v:
                item["float"] = v["float"]
        else:
            item["hex"] = v.get("hex", "")
        elems.append(item)
    return {"elements": elems}


def _elem_ctype(ctype):
    """'struct x[4]' -> 'struct x'; 'int[2][3]' -> 'int' (arrays read flat)."""
    return re.sub(r"(\[\d*\])+(?=( : \d+)?$)", "", ctype)


def _count(dims):
    n = 1
    for d in dims:
        n *= d
    return n
