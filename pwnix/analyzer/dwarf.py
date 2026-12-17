"""Debug information (DWARF) for the stack map (spec 5.4): functions, their frame base,
and locals/parameters at fixed frame offsets; and the line table (address -> source file and
line) for the Source panel. Cached per file as JSON."""

from __future__ import annotations

import json
import os

from .files import cache_root

DWARF_CACHE_VERSION = 6


def load(path, key):
    """{'funcs': [{name, lo, hi, frame_base, vars:[{name, type, size, loc}]}],
        'files': [{name, path, comp_dir}], 'lines': [[addr, file index, line, is_stmt], ...],
        'structs': {name: struct}, 'typedefs': {name: field}, 'consts': {enumerator: value}}
    (lines sorted by address; line 0 ends a sequence; structs and fields in cdecl's JSON form)."""
    d = os.path.join(cache_root(), "dwarf")
    os.makedirs(d, exist_ok=True)
    cp = os.path.join(d, (key or os.path.basename(path)) + ".json")
    if key and os.path.exists(cp):
        try:
            with open(cp) as f:
                data = json.load(f)
            if data.get("v") == DWARF_CACHE_VERSION:
                return data
        except (OSError, ValueError):
            pass
    data = _parse(path)
    if key:
        # a temp file of its own: server threads may parse the same file at once
        import tempfile
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".dwarf-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
            os.replace(tmp, cp)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return data


def _parse(path):
    from elftools.elf.elffile import ELFFile
    out = {"v": DWARF_CACHE_VERSION, "funcs": [], "types": {}, "files": [], "lines": [],
           "structs": {}, "typedefs": {}, "consts": {}}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info():
            return out
        di = elf.get_dwarf_info()
        cu_files = {}
        _lines(di, out, cu_files)
        try:
            _types(di, out, elf.elfclass == 64, cu_files)
        except Exception:                                  # noqa: BLE001 — types are extra: never lose the rest
            out["structs"], out["typedefs"], out["consts"] = {}, {}, {}
        for cu in di.iter_CUs():
            for die in cu.get_top_DIE().iter_children():
                if die.tag != "DW_TAG_subprogram":
                    continue
                lo = die.attributes.get("DW_AT_low_pc")
                hi = die.attributes.get("DW_AT_high_pc")
                if lo is None or hi is None:
                    continue
                lo = lo.value
                hiv = hi.value if hi.form == "DW_FORM_addr" else lo + hi.value
                name = _name(die)
                fb = die.attributes.get("DW_AT_frame_base")
                fbase = _frame_base(fb.value) if fb is not None and fb.form == "DW_FORM_exprloc" else None
                vars_ = []
                _collect_vars(die, vars_, out["types"])
                out["funcs"].append({"name": name, "lo": lo, "hi": hiv, "frame_base": fbase, "vars": vars_})
    return out


def _s(v):
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else (v or "")


def _lines(di, out, cu_files=None):
    """Line programs of every CU, flattened: file names joined with their directories.
    cu_files gets each CU's file list (as DW_AT_decl_file counts it): CU offset -> [path]."""
    import posixpath
    fidx = {}
    rows = []
    for cu in di.iter_CUs():
        try:
            lp = di.line_program_for_CU(cu)
        except Exception:                                  # noqa: BLE001 — broken line program
            continue
        if lp is None:
            continue
        top = cu.get_top_DIE()
        cd = _s(top.attributes["DW_AT_comp_dir"].value) if "DW_AT_comp_dir" in top.attributes else ""
        v5 = lp.header.version >= 5
        dirs = [_s(d) for d in lp.header.include_directory]
        names = []
        for fe in lp.header.file_entry:
            name = _s(fe.name)
            di_ = fe.dir_index
            if v5:
                d = dirs[di_] if di_ < len(dirs) else ""
            else:
                d = cd if di_ == 0 else (dirs[di_ - 1] if di_ - 1 < len(dirs) else "")
            full = posixpath.join(cd, d, name) if not name.startswith("/") else name
            names.append((name, posixpath.normpath(full)))
        if cu_files is not None:
            cu_files[cu.cu_offset] = ([None] if not v5 else []) + [n[1] for n in names]
        for e in lp.get_entries():
            st = e.state
            if st is None:
                continue
            k = st.file if v5 else st.file - 1
            if not 0 <= k < len(names):
                continue
            key = names[k][1]
            if key not in fidx:
                fidx[key] = len(out["files"])
                out["files"].append({"name": posixpath.basename(names[k][0]), "path": key, "comp_dir": cd})
            rows.append([st.address, fidx[key], 0 if st.end_sequence else st.line, 1 if st.is_stmt else 0])
    rows.sort(key=lambda r: (r[0], r[2] != 0))              # an end at A sorts before a start at A
    out["lines"] = rows


def _name(die):
    a = die.attributes.get("DW_AT_name")
    if a is None:
        return None
    v = a.value
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def _frame_base(expr):
    """Frame base expression -> ('cfa',) | ('breg', regno, off) | ('reg', regno) | None."""
    if not expr:
        return None
    op = expr[0]
    if op == 0x9c:                                    # DW_OP_call_frame_cfa
        return ["cfa"]
    if 0x70 <= op <= 0x8f:                            # DW_OP_bregN
        off, _ = _sleb(expr, 1)
        return ["breg", op - 0x70, off]
    if 0x50 <= op <= 0x6f:                            # DW_OP_regN
        return ["reg", op - 0x50]
    return None


def _sleb(b, k):
    result = shift = 0
    while True:
        byte = b[k]
        k += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, k


def _collect_vars(die, out, types):
    for ch in die.iter_children():
        if ch.tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
            loc = ch.attributes.get("DW_AT_location")
            ent = {"name": _name(ch), "param": ch.tag == "DW_TAG_formal_parameter", "loc": None}
            t = _type_info(ch, types)
            ent["type"], ent["size"] = t
            if loc is not None and loc.form == "DW_FORM_exprloc" and loc.value:
                e = list(loc.value)
                ent["loc"] = ["expr", e]              # anything longer than one operation
                # one operation only: "fbreg -48; deref" (a VLA's pointer slot) is not the variable
                if e[0] == 0x91:                      # DW_OP_fbreg
                    off, k = _sleb(e, 1)
                    if k == len(e):
                        ent["loc"] = ["fbreg", off]
                elif 0x70 <= e[0] <= 0x8f:
                    off, k = _sleb(e, 1)
                    if k == len(e):
                        ent["loc"] = ["breg", e[0] - 0x70, off]
                elif e[0] == 0x03 and len(e) in (5, 9):  # DW_OP_addr (static local)
                    ent["loc"] = ["addr", int.from_bytes(bytes(e[1:]), "little")]
            out.append(ent)
        elif ch.tag == "DW_TAG_lexical_block":
            _collect_vars(ch, out, types)


def _type_info(die, types, depth=0):
    """(type name, size) following DW_AT_type."""
    t = die.attributes.get("DW_AT_type")
    if t is None or depth > 12:
        return ("void", 0)
    try:
        td = die.get_DIE_from_attribute("DW_AT_type")
    except Exception:                                   # noqa: BLE001
        return ("?", 0)
    key = str(td.offset)
    if key in types:
        return tuple(types[key])
    tag = td.tag
    size = td.attributes.get("DW_AT_byte_size")
    size = size.value if size is not None else 0
    if tag in ("DW_TAG_base_type", "DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
        n = _name(td) or "(anon)"
        prefix = {"DW_TAG_structure_type": "struct ", "DW_TAG_union_type": "union ",
                  "DW_TAG_enumeration_type": "enum "}.get(tag, "")
        res = (prefix + n, size)
    elif tag == "DW_TAG_pointer_type":
        inner, _ = _type_info(td, types, depth + 1)
        res = (inner + " *", size or 8)
    elif tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type"):
        inner, isz = _type_info(td, types, depth + 1)
        if tag == "DW_TAG_typedef":
            res = (_name(td) or inner, isz)
        else:
            res = (("const " if tag == "DW_TAG_const_type" else "volatile ") + inner, isz)
    elif tag == "DW_TAG_array_type":
        inner, isz = _type_info(td, types, depth + 1)
        count = 1
        dims = []
        for sub in td.iter_children():
            if sub.tag == "DW_TAG_subrange_type":
                ub = sub.attributes.get("DW_AT_upper_bound")
                cnt = sub.attributes.get("DW_AT_count")
                # a variable-length array's bound is an expression or a variable: size unknown (0)
                v = cnt.value if cnt is not None else (ub.value + 1 if ub is not None and isinstance(ub.value, int) else 0)
                n = v if isinstance(v, int) and v >= 0 else 0
                dims.append(n)
                count *= n
        res = (inner + "".join("[%d]" % n for n in dims), size or isz * count)
    else:
        res = (_name(td) or tag.replace("DW_TAG_", ""), size)
    types[key] = list(res)
    return res


DWARF_REGS64 = {0: "rax", 1: "rdx", 2: "rcx", 3: "rbx", 4: "rsi", 5: "rdi", 6: "rbp", 7: "rsp"}
DWARF_REGS32 = {0: "eax", 1: "ecx", 2: "edx", 3: "ebx", 4: "esp", 5: "ebp", 6: "esi", 7: "edi"}


# ---------------------------------------------------------------- types --
_CV = ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type")


def _types(di, out, is64, cu_files):
    """Struct / union definitions, typedefs and enumerators of the program, with the
    compiler's offsets: the first complete definition of each name wins. Types declared in
    system headers carry their file (decl) so they can be told apart."""
    from .cdecl import canon, prim, Field, StructDef
    w = 8 if is64 else 4
    structs = out["structs"]
    typedefs = out["typedefs"]
    consts = out["consts"]
    memo = {}

    def attr(d, k):
        a = d.attributes.get(k)
        return a.value if a is not None else None

    def target(d):
        if "DW_AT_type" not in d.attributes:
            return None
        try:
            return d.get_DIE_from_attribute("DW_AT_type")
        except Exception:                                  # noqa: BLE001
            return None

    def decl_of(d):
        k = attr(d, "DW_AT_decl_file")
        files = cu_files.get(d.cu.cu_offset, [])
        return files[k] if isinstance(k, int) and 0 <= k < len(files) else None

    def tname(d, depth=0):
        """A type's name as C writes it, without laying anything out."""
        if d is None:
            return "void"
        if depth > 8:
            return "?"
        tag = d.tag
        if tag in _CV:
            return tname(target(d), depth + 1)
        if tag in ("DW_TAG_typedef", "DW_TAG_base_type"):
            n = _name(d) or "?"
            return (canon(n.split()) or n) if tag == "DW_TAG_base_type" else n
        if tag == "DW_TAG_pointer_type":
            inner = target(d)
            while inner is not None and inner.tag in _CV:
                inner = target(inner)
            if inner is not None and inner.tag == "DW_TAG_subroutine_type":
                return fn_text(inner, depth)
            t = tname(inner, depth + 1)
            if inner is not None and inner.tag == "DW_TAG_array_type":
                from .cdecl import _ptr_to_array
                return _ptr_to_array(t)
            return t + ("*" if t.endswith("*") else " *")
        if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
            kw = {"DW_TAG_structure_type": "struct", "DW_TAG_union_type": "union"}.get(tag, "enum")
            return "%s %s" % (kw, _name(d) or "{…}")
        if tag == "DW_TAG_array_type":
            return tname(target(d), depth + 1) + "".join("[%d]" % n for n in dims_of(d))
        if tag == "DW_TAG_subroutine_type":
            return fn_text(d, depth)
        return _name(d) or tag.replace("DW_TAG_", "")

    def fn_text(d, depth):
        args = [tname(target(c), depth + 1) for c in d.iter_children() if c.tag == "DW_TAG_formal_parameter"]
        if any(c.tag == "DW_TAG_unspecified_parameters" for c in d.iter_children()):
            args.append("...")
        return "%s (*)(%s)" % (tname(target(d), depth + 1), ", ".join(args))

    def dims_of(d):
        dims = []
        for sub in d.iter_children():
            if sub.tag == "DW_TAG_subrange_type":
                cnt = attr(sub, "DW_AT_count")
                ub = attr(sub, "DW_AT_upper_bound")
                v = cnt if isinstance(cnt, int) else (ub + 1 if isinstance(ub, int) else 0)
                dims.append(v if v > 0 else 0)
        return dims

    def spec(d, depth=0):
        """The Field (kind, size, align, ...) a value of type d is read as."""
        if d is None:
            return Field(type="void", kind="void", ctype="void")
        key = d.offset
        if key in memo:
            return memo[key]
        r = None
        tag = d.tag
        size = attr(d, "DW_AT_byte_size")
        if depth > 16:
            r = Field(type="?", kind="bytes", size=size or 0, ctype="?")
        elif tag in _CV:
            r = spec(target(d), depth + 1)
        elif tag == "DW_TAG_typedef":
            n = _name(d) or "?"
            inner = spec(target(d), depth + 1)
            if inner.kind == "struct" and inner.sub is not None and not inner.dims:
                # typedef struct {...} n;  the struct is known by this name: refer to it
                if n not in structs:
                    j = inner.sub.to_json()
                    j.update(name=n, typedef=True, decl=decl_of(d) or j.get("decl"))
                    structs[n] = j
                r = Field(**{**inner.__dict__, "type": n, "ref": n, "sub": None, "ctype": n})
            else:
                r = Field(**{**inner.__dict__, "ctype": n})
        elif tag == "DW_TAG_base_type":
            n = _name(d) or "?"
            c = canon(n.split())
            if c is not None:
                r = prim(c, is64)
            else:
                enc = attr(d, "DW_AT_encoding")
                kind = "float" if enc in (4, 3) else "char" if enc in (6, 8) else "int" if enc in (2, 5, 7) else "bytes"
                r = Field(type=n, kind=kind, signed=enc in (5, 6), size=size or 0,
                          align=min(size or 1, w if not is64 else 16), ctype=n)
        elif tag == "DW_TAG_pointer_type":
            inner = target(d)
            t = tname(d)
            ptr = 1
            base = inner
            while base is not None and base.tag == "DW_TAG_pointer_type":
                ptr += 1
                base = target(base)
            r = Field(type=tname(base) if base is not None and base.tag != "DW_TAG_subroutine_type" else t,
                      kind="ptr", ptr=ptr, size=size or w, align=size or w, ctype=t)
        elif tag == "DW_TAG_array_type":
            el = spec(target(d), depth + 1)
            dims = dims_of(d)
            n = 1
            for x in dims:
                n *= x
            r = Field(**{**el.__dict__, "dims": dims + el.dims, "size": size if size else el.size * n,
                         "ctype": tname(d)})
        elif tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            n = _name(d)
            kw = "union" if tag == "DW_TAG_union_type" else "struct"
            if attr(d, "DW_AT_declaration"):
                sd = structs.get(n)
                r = Field(type="%s %s" % (kw, n), kind="struct", ref=n, size=sd["size"] if sd else 0,
                          align=sd["align"] if sd else 1, ctype="%s %s" % (kw, n))
            else:
                sd = struct_of(d, depth)
                if n:
                    if n not in structs:
                        structs[n] = sd.to_json()
                    r = Field(type="%s %s" % (kw, n), kind="struct", ref=n, size=sd.size, align=sd.align,
                              ctype="%s %s" % (kw, n))
                else:
                    r = Field(type=kw + " {…}", kind="struct", sub=sd, size=sd.size, align=sd.align,
                              ctype=kw + " {…}")
        elif tag == "DW_TAG_enumeration_type":
            vals = []
            for e in d.iter_children():
                if e.tag == "DW_TAG_enumerator" and _name(e):
                    v = attr(e, "DW_AT_const_value")
                    if isinstance(v, int):
                        consts.setdefault(_name(e), v)
                        vals.append(v)
            n = "enum " + (_name(d) or "{…}")
            r = Field(type=n, kind="int", signed=any(v < 0 for v in vals), size=size or 4,
                      align=min(size or 4, w), ctype=n)
        elif tag == "DW_TAG_subroutine_type":
            r = Field(type=fn_text(d, depth), kind="fn", ctype=fn_text(d, depth))
        else:
            r = Field(type=_name(d) or "?", kind="bytes", size=size or 0, ctype=tname(d))
        memo[key] = r
        return r

    def struct_of(d, depth):
        union = d.tag == "DW_TAG_union_type"
        fields = []
        al = 1
        for m in d.iter_children():
            if m.tag != "DW_TAG_member":
                continue
            t = spec(target(m), depth + 1)
            loc = attr(m, "DW_AT_data_member_location")
            if isinstance(loc, list):                    # DW_OP_plus_uconst n (older DWARF)
                loc = _uleb(loc, 1)[0] if loc and loc[0] == 0x23 else 0
            off = loc if isinstance(loc, int) else 0
            bits = attr(m, "DW_AT_bit_size")
            f = Field(**{**t.__dict__, "name": _name(m) or "", "offset": off})
            if isinstance(bits, int) and bits:
                dbo = attr(m, "DW_AT_data_bit_offset")
                if not isinstance(dbo, int):           # DWARF 2/3: counted from the top of the unit
                    bo = attr(m, "DW_AT_bit_offset") or 0
                    unit = attr(m, "DW_AT_byte_size") or t.size
                    dbo = off * 8 + unit * 8 - bo - bits
                f.offset, f.bit, f.bits = dbo // 8, dbo % 8, bits
                f.size = (f.bit + bits + 7) // 8
                f.ctype = "%s : %d" % (t.ctype, bits)
            al = max(al, t.align or 1)
            fields.append(f)
        a = attr(d, "DW_AT_alignment")
        return StructDef(name=_name(d) or "", union=union, fields=fields, size=attr(d, "DW_AT_byte_size") or 0,
                         align=a if isinstance(a, int) and a > 0 else al, origin="dwarf", decl=decl_of(d))

    for cu in di.iter_CUs():
        for die in cu.get_top_DIE().iter_children():
            tag = die.tag
            if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
                if not attr(die, "DW_AT_declaration"):
                    spec(die)
            elif tag == "DW_TAG_typedef":
                n = _name(die)
                if not n or n in typedefs or n in structs:
                    continue
                t = target(die)
                while t is not None and t.tag in _CV:
                    t = target(t)
                if t is not None and t.tag in ("DW_TAG_structure_type", "DW_TAG_union_type") and not _name(t) \
                        and not attr(t, "DW_AT_declaration"):
                    spec(die)                                 # registers it under the typedef name
                else:
                    f = spec(die)
                    if f.kind not in ("void", "fn"):
                        j = f.to_json()
                        j["decl"] = decl_of(die)
                        typedefs[n] = j


def _uleb(b, k):
    result = shift = 0
    while True:
        byte = b[k]
        k += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            return result, k
