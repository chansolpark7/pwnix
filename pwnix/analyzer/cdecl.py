"""C type declarations -> struct layouts (spec 5.2). Declarations are parsed with pycparser
and laid out here by the target ABI (amd64 / i386 SysV); the debug info (DWARF) of the
program gives the same model with the compiler's own offsets (dwarf.py)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict, replace
from typing import Dict, List, Optional

PRIMS64 = {"char": (1, 1), "signed char": (1, 1), "unsigned char": (1, 1), "short": (2, 2),
           "unsigned short": (2, 2), "int": (4, 4), "unsigned int": (4, 4),
           "long": (8, 8), "unsigned long": (8, 8), "long long": (8, 8), "unsigned long long": (8, 8),
           "float": (4, 4), "double": (8, 8), "long double": (16, 16), "_Bool": (1, 1), "bool": (1, 1),
           "int8_t": (1, 1), "uint8_t": (1, 1), "int16_t": (2, 2), "uint16_t": (2, 2), "int32_t": (4, 4),
           "uint32_t": (4, 4), "int64_t": (8, 8), "uint64_t": (8, 8), "size_t": (8, 8), "ssize_t": (8, 8),
           "uintptr_t": (8, 8), "intptr_t": (8, 8), "off_t": (8, 8), "ptrdiff_t": (8, 8),
           "pid_t": (4, 4), "uid_t": (4, 4), "gid_t": (4, 4), "time_t": (8, 8)}
PRIMS32 = dict(PRIMS64, **{"long": (4, 4), "unsigned long": (4, 4), "long long": (8, 4),
                           "unsigned long long": (8, 4), "double": (8, 4), "long double": (12, 4),
                           "int64_t": (8, 4), "uint64_t": (8, 4), "size_t": (4, 4), "ssize_t": (4, 4),
                           "uintptr_t": (4, 4), "intptr_t": (4, 4), "off_t": (4, 4), "ptrdiff_t": (4, 4),
                           "time_t": (4, 4)})
SIGNED = {"char", "signed char", "short", "int", "long", "long long", "int8_t", "int16_t", "int32_t",
          "int64_t", "ssize_t", "intptr_t", "off_t", "ptrdiff_t", "pid_t", "time_t"}
FLOATS = {"float", "double", "long double"}
CHARS = {"char", "signed char", "unsigned char"}
# the names above that are typedefs in C, not keywords: the parser is told they name types
TYPEDEF_NAMES = sorted(n for n in PRIMS64 if " " not in n and n not in
                       {"char", "short", "int", "long", "float", "double", "_Bool"})


@dataclass
class Field:
    """A type as a field holds it, and (in a struct) where. kind says how to read it:
    int | char | float | ptr | struct | bytes (void and fn only appear under a pointer)."""
    name: str = ""
    type: str = ""           # base type, without the pointer and array parts
    ptr: int = 0             # pointer depth (kind ptr)
    dims: List[int] = field(default_factory=list)
    kind: str = "int"
    signed: bool = False
    size: int = 0            # bytes; a bit-field: the bytes its bits touch
    align: int = 1
    offset: int = 0
    bits: int = 0            # bit-field width (0: not a bit-field)
    bit: int = 0             # bit-field: first bit, counted from the byte at offset
    ctype: str = ""          # the type as C writes it, for display
    ref: Optional[str] = None             # the struct this field holds (a name in the definitions)
    sub: Optional["StructDef"] = None     # or an anonymous struct/union defined in place

    def to_json(self):
        d = asdict(self)
        d["sub"] = self.sub.to_json() if self.sub is not None else None
        return d

    @staticmethod
    def from_json(d):
        d = dict(d)
        sub = d.pop("sub", None)
        f = Field(**{k: v for k, v in d.items() if k in _FIELD_KEYS})
        f.sub = StructDef.from_json(sub) if sub else None
        return f


_FIELD_KEYS = set(Field.__dataclass_fields__)


@dataclass
class StructDef:
    name: str
    union: bool
    fields: List[Field]
    size: int = 0
    align: int = 1
    source: str = ""
    typedef: bool = False    # named by a typedef (`typedef struct {...} pt;`): written without `struct`
    origin: str = "user"     # builtin | dwarf | user
    decl: Optional[str] = None   # dwarf: the file it was declared in

    def to_json(self):
        return {"name": self.name, "union": self.union, "size": self.size, "align": self.align,
                "typedef": self.typedef, "origin": self.origin, "decl": self.decl,
                "fields": [f.to_json() for f in self.fields]}

    @staticmethod
    def from_json(d):
        return StructDef(name=d.get("name") or "", union=bool(d.get("union")),
                         fields=[Field.from_json(f) for f in d.get("fields", [])],
                         size=d.get("size") or 0, align=d.get("align") or 1, typedef=bool(d.get("typedef")),
                         origin=d.get("origin") or "user", decl=d.get("decl"))

    @property
    def cname(self):
        return self.name if self.typedef else ("union " if self.union else "struct ") + self.name


class DeclError(Exception):
    pass


@dataclass
class Env:
    """What is already known: struct definitions, typedefs and named constants (enumerators)."""
    defs: Dict[str, StructDef] = field(default_factory=dict)
    typedefs: Dict[str, Field] = field(default_factory=dict)
    consts: Dict[str, int] = field(default_factory=dict)
    decls: Dict[str, str] = field(default_factory=dict)     # debug info: typedef -> its file


@dataclass
class Parsed:
    structs: Dict[str, StructDef]
    typedefs: Dict[str, Field]
    consts: Dict[str, int]
    items: List[tuple]       # (key, source): each top-level declaration on its own


def canon(words):
    """A basic C type written any way ('long unsigned int', 'signed') -> the PRIMS key, or None."""
    w = [x for x in words if x not in ("const", "volatile")]
    if len(w) == 1 and w[0] in PRIMS64:
        return w[0]
    if not w or any(x not in ("signed", "unsigned", "char", "short", "int", "long", "float", "double", "_Bool")
                    for x in w):
        return None
    uns, sig, nl = "unsigned" in w, "signed" in w, w.count("long")
    if "_Bool" in w:
        return "_Bool"
    if "char" in w:
        return "unsigned char" if uns else "signed char" if sig else "char"
    if "float" in w:
        return "float"
    if "double" in w:
        return "long double" if nl else "double"
    if "short" in w:
        return "unsigned short" if uns else "short"
    base = "long long" if nl >= 2 else "long" if nl == 1 else "int"
    return "unsigned " + base if uns else base


def prim(name, is64):
    p = (PRIMS64 if is64 else PRIMS32)[name]
    kind = "float" if name in FLOATS else "char" if name in CHARS else "int"
    return Field(type=name, kind=kind, signed=name in SIGNED, size=p[0], align=p[1], ctype=name)


# ------------------------------------------------------------- preprocessing --
_COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_GNU = [(r"\b__extension__\b", ""), (r"\b__restrict(__)?\b", ""), (r"\brestrict\b", ""),
        (r"\b__inline(__)?\b", ""), (r"\b__const(__)?\b", "const"), (r"\b__volatile(__)?\b", "volatile"),
        (r"\b__signed(__)?\b", "signed")]
_NUMERIC = re.compile(r"[0-9xXa-fA-FuUlL\s+\-*/()<>%&|^~!?:]+")


def preprocess(src):
    """Comments out, object-like #define expanded, #include dropped. Anything else that the
    preprocessor would do is refused, not guessed at."""
    src = _COMMENTS.sub(" ", src).replace("\\\n", " ")
    defines = {}

    def expand(text):
        def one(m):
            v = defines.get(m.group(0))
            if v is None:
                return m.group(0)
            return "(%s)" % v if _NUMERIC.fullmatch(v) else v
        for _ in range(8):                        # a define may use another one
            new = re.sub(r"\b[A-Za-z_]\w*\b", one, text)
            if new == text:
                break
            text = new
        return text

    out = []
    for line in src.split("\n"):
        s = line.strip()
        if s.startswith("#"):
            m = re.match(r"#\s*define\s+(\w+)(\()?\s*(.*)$", s)
            if m:
                if m.group(2):
                    raise DeclError("function-like macros are not supported: %s" % s)
                defines[m.group(1)] = m.group(3).strip()
                out.append("")
                continue
            if re.match(r"#\s*(include|pragma\s+once)\b", s):
                out.append("")
                continue
            raise DeclError("preprocessor line not supported: %s" % s)
        out.append(expand(line))
    text = "\n".join(out)
    for pat, rep in _GNU:
        text = re.sub(pat, rep, text)
    if re.search(r"\b__attribute__\b|\b__declspec\b|#\s*pragma", text):
        raise DeclError("__attribute__ (packed, aligned) is not supported: write the layout without it")
    return text


# ---------------------------------------------------------------- the parser --
def parse(src, is64, env=None):
    """Parse C declarations: struct / union / enum definitions and typedefs. Returns Parsed;
    raises DeclError with the reason."""
    from pycparser import c_parser
    from pycparser.c_parser import ParseError
    env = env or Env()
    text = preprocess(src)
    names = set(TYPEDEF_NAMES) | set(env.typedefs) | {n for n, d in env.defs.items() if d.typedef}
    names = sorted(n for n in names if re.fullmatch(r"[A-Za-z_]\w*", n))
    prelude = "".join("typedef int %s;" % n for n in names)
    try:
        ast = c_parser.CParser().parse(prelude + "\n#line 1\n" + text, "input")
    except ParseError as e:
        raise DeclError("syntax: %s" % str(e).replace("input:", "line ", 1))
    except Exception as e:                       # noqa: BLE001 — the lexer's own errors
        raise DeclError("syntax: %s" % e)
    return _Layout(is64, env).walk(ast.ext[len(names):])


def _gen(node):
    from pycparser import c_generator
    return c_generator.CGenerator().visit(node)


class _Layout:
    def __init__(self, is64, env):
        self.is64 = is64
        self.w = 8 if is64 else 4
        self.env = env
        self.structs: Dict[str, StructDef] = {}
        self.typedefs: Dict[str, Field] = {}
        self.consts: Dict[str, int] = dict(env.consts)

    # -- top level
    def walk(self, exts):
        from pycparser import c_ast as A
        items = []
        for ext in exts:
            if isinstance(ext, A.Typedef):
                inner = ext.type.type if isinstance(ext.type, A.TypeDecl) else None
                if isinstance(inner, (A.Struct, A.Union)) and inner.decls is not None and inner.name:
                    # typedef struct node {...} node_t;  -> struct node, and node_t naming it
                    t = self.ty(ext.type, need=False)
                    items.append((inner.name, _gen(inner) + ";"))
                    decls, inner.decls = inner.decls, None
                    items.append(("typedef " + ext.name, _gen(ext) + ";"))
                    inner.decls = decls
                    self.typedefs[ext.name] = replace(t, ctype=ext.name)
                    continue
                t = self.ty(ext.type, need=False)
                if t.kind == "struct" and t.sub is not None and not t.dims:
                    sd = t.sub
                    sd.name, sd.typedef = ext.name, True
                    self.structs[ext.name] = sd
                    items.append((ext.name, _gen(ext) + ";"))
                else:
                    self.typedefs[ext.name] = replace(t, ctype=ext.name)
                    # a typedef is kept apart from a struct of the same name (typedef struct node node;)
                    items.append(("typedef " + ext.name, _gen(ext) + ";"))
            elif isinstance(ext, A.Decl) and ext.name is None and isinstance(ext.type, (A.Struct, A.Union, A.Enum)):
                t = ext.type
                body = t.values if isinstance(t, A.Enum) else t.decls
                if body is None:
                    continue                                   # struct x;  a forward declaration
                if not t.name and not isinstance(t, A.Enum):
                    raise DeclError("an unnamed struct needs a typedef name")
                self.base(t, need=False)
                if isinstance(t, A.Enum):           # enum { N = 4 };  constants, kept by their first name
                    key = "enum " + (t.name or "{%s}" % t.values.enumerators[0].name)
                else:
                    key = t.name
                items.append((key, _gen(ext) + ";"))
            else:
                what = getattr(ext, "name", None) or type(ext).__name__
                raise DeclError("only struct, union, enum and typedef declarations are kept (not %s)" % what)
        new_consts = {k: v for k, v in self.consts.items() if self.env.consts.get(k) != v}
        return Parsed(self.structs, self.typedefs, new_consts, items)

    # -- lookups
    def struct_named(self, name):
        return self.structs.get(name) or self.env.defs.get(name)

    def typedef_named(self, name):
        return self.typedefs.get(name) or self.env.typedefs.get(name)

    # -- types
    def ty(self, node, need=True):
        """The Field (without name and offset) a declarator gives."""
        from pycparser import c_ast as A
        if isinstance(node, A.ArrayDecl):
            inner = self.ty(node.type, need=True)
            n = self.const(node.dim) if node.dim is not None else 0      # x[]: a flexible array member
            if n < 0:
                raise DeclError("negative array size")
            if inner.size * n >= 1 << (8 * self.w):
                raise DeclError("array larger than the address space")
            return replace(inner, dims=[n] + inner.dims, size=inner.size * n,
                           ctype=_with_dims(inner.ctype, n))
        if isinstance(node, A.PtrDecl):
            inner = self.ty(node.type, need=False)
            if inner.kind == "fn":
                return Field(type=inner.type, kind="ptr", ptr=1, size=self.w, align=self.w, ctype=inner.ctype)
            if inner.dims:                                   # a pointer to an array
                return Field(type=inner.ctype, kind="ptr", ptr=1, size=self.w, align=self.w,
                             ctype=_ptr_to_array(inner.ctype))
            return Field(type=inner.type, kind="ptr", ptr=inner.ptr + 1, size=self.w, align=self.w,
                         ctype=inner.ctype + " *" if not inner.ctype.endswith("*") else inner.ctype + "*")
        if isinstance(node, A.FuncDecl):
            ret = self.ty(node.type, need=False)
            args = []
            for p in (node.args.params if node.args else []):
                if isinstance(p, A.EllipsisParam):
                    args.append("...")
                else:
                    args.append(self.ty(p.type, need=False).ctype)
            return Field(type=ret.ctype, kind="fn", ctype="%s (*)(%s)" % (ret.ctype, ", ".join(args)))
        if isinstance(node, A.TypeDecl):
            return self.base(node.type, need)
        if isinstance(node, (A.Struct, A.Union, A.Enum)):          # an anonymous member: union { ... };
            return self.base(node, need)
        raise DeclError("unsupported type %s" % type(node).__name__)

    def base(self, t, need):
        from pycparser import c_ast as A
        if isinstance(t, A.IdentifierType):
            names = t.names
            c = canon(names)
            one = names[0] if len(names) == 1 else None
            td = self.typedef_named(one) if one is not None else None
            # a typedef of the program (debug info) or of the input wins over the fixed table:
            # off_t is 8 bytes on i386 with _FILE_OFFSET_BITS=64
            if td is not None and (one not in PRIMS64 or one in self.typedefs or one in self.env.typedefs):
                if td.kind == "struct" and td.sub is None and td.ref and not td.ptr:
                    # typedef struct node node_t;  written before struct node was: look it up now
                    sd = self.struct_named(td.ref)
                    if sd is not None:
                        return replace(self._struct_field(sd, td.ref), dims=list(td.dims),
                                       size=sd.size * _count(td.dims), ctype=one)
                return replace(td, ctype=one)
            if c is not None:
                return prim(c, self.is64)
            if one == "void":
                if need:
                    raise DeclError("a field cannot be void")
                return Field(type="void", kind="void", ctype="void")
            if one is not None:
                sd = self.struct_named(one)
                if sd is not None and sd.typedef:
                    return self._struct_field(sd, one)
            raise DeclError("unknown type %s" % " ".join(names))
        if isinstance(t, (A.Struct, A.Union)):
            kw = "union" if isinstance(t, A.Union) else "struct"
            if t.decls is not None:
                sd = self.define(t)
                if t.name:
                    return self._struct_field(sd, t.name)
                return Field(type=kw + " {…}", kind="struct", size=sd.size, align=sd.align, sub=sd,
                             ctype=kw + " {…}")
            sd = self.struct_named(t.name)
            if sd is None:
                if need:
                    raise DeclError("unknown type %s %s" % (kw, t.name))
                return Field(type=kw + " " + t.name, kind="struct", ref=t.name, ctype=kw + " " + t.name)
            return self._struct_field(sd, t.name)
        if isinstance(t, A.Enum):
            neg = False
            if t.values is not None:
                k = -1
                for e in t.values.enumerators:
                    k = self.const(e.value) if e.value is not None else k + 1
                    self.consts[e.name] = k
                    neg = neg or k < 0
            n = "enum " + (t.name or "{…}")
            # gcc makes an enum unsigned int unless a value is negative
            return Field(type=n, kind="int", signed=neg, size=4, align=4, ctype=n)
        raise DeclError("unsupported type %s" % type(t).__name__)

    @staticmethod
    def _struct_field(sd, name):
        return Field(type=sd.cname, kind="struct", size=sd.size, align=sd.align, ref=name, ctype=sd.cname)

    def define(self, node):
        from pycparser import c_ast as A
        union = isinstance(node, A.Union)
        fields = []
        pos = 0                       # bits
        top = 0                       # a union: its widest member, in bits
        al = 1
        for d in node.decls:
            if d.bitsize is not None:
                width = self.const(d.bitsize)
                t = self.ty(d.type)
                if t.kind not in ("int", "char") or t.dims:
                    raise DeclError("bit-field %s must have an integer type" % (d.name or ""))
                unit = t.size * 8
                if width > unit or width < 0:
                    raise DeclError("bit-field %s is wider than its type" % (d.name or ""))
                if width == 0:        # `int :0`: the next field starts in a new unit
                    if not union:
                        pos = _up(pos, t.align * 8)
                    continue
                p = 0 if union else pos
                if p // unit != (p + width - 1) // unit:  # it would straddle a unit of its type
                    p = _up(p, unit)
                if d.name:
                    al = max(al, t.align)
                    fields.append(replace(t, name=d.name, offset=p // 8, bit=p % 8, bits=width,
                                          size=(p % 8 + width + 7) // 8,
                                          ctype="%s : %d" % (t.ctype, width)))
                if union:
                    top = max(top, width)
                else:
                    pos = p + width
                continue
            t = self.ty(d.type)
            if t.kind in ("void", "fn"):
                raise DeclError("field %s has no size" % d.name)
            if t.kind == "struct" and t.sub is None and t.size == 0 and t.ref:
                raise DeclError("unknown type %s" % t.type)
            a = t.align
            for x in d.align or []:                      # _Alignas(N) / _Alignas(type)
                v = x.alignment
                a = max(a, self.ty(v.type).align if hasattr(v, "type") and not hasattr(v, "value") else self.const(v))
            if union:
                off = 0
                top = max(top, t.size * 8)
            else:
                off = _up(pos, a * 8) // 8
                pos = off * 8 + t.size * 8
            al = max(al, a)
            fields.append(replace(t, name=d.name or "", offset=off, align=a))
        total = top if union else pos
        size = _up((total + 7) // 8, al)
        sd = StructDef(name=node.name or "", union=union, fields=fields, size=size, align=al)
        if node.name:
            if node.name in self.structs:
                raise DeclError("%s is defined twice" % node.name)
            sd.source = _gen(node) + ";"
            self.structs[node.name] = sd
        return sd

    def const(self, e):
        """A constant expression: numbers, characters, enumerators, sizeof, arithmetic."""
        from pycparser import c_ast as A
        if isinstance(e, A.Constant):
            v = e.value
            if e.type == "char":
                body = v[1:-1]
                if body.startswith("\\"):
                    esc = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39}
                    if body[1:2] == "x":
                        return int(body[2:], 16)
                    if re.fullmatch(r"\\[0-7]{1,3}", body):
                        return int(body[1:], 8)
                    return esc.get(body[1:2], ord(body[1:2] or "\0"))
                return ord(body)
            v = v.rstrip("uUlL")
            try:
                if re.fullmatch(r"0[0-7]+", v):
                    return int(v, 8)
                return int(v, 0)
            except ValueError:
                raise DeclError("not an integer constant: %s" % e.value)
        if isinstance(e, A.ID):
            if e.name in self.consts:
                return self.consts[e.name]
            raise DeclError("unknown constant %s" % e.name)
        if isinstance(e, A.UnaryOp):
            if e.op == "sizeof":
                if isinstance(e.expr, A.Typename):
                    return self.ty(e.expr.type).size
                raise DeclError("sizeof needs a type here")
            v = self.const(e.expr)
            return {"-": -v, "+": v, "~": ~v, "!": int(not v)}.get(e.op, None) if e.op in "-+~!" else _bad(e.op)
        if isinstance(e, A.BinaryOp):
            a, b = self.const(e.left), self.const(e.right)
            if e.op in ("<<", ">>") and not 0 <= b < 128:
                raise DeclError("shift by %d" % b)
            ops = {"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "<<": lambda: a << b,
                   ">>": lambda: a >> b, "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
                   "<": lambda: int(a < b), ">": lambda: int(a > b), "<=": lambda: int(a <= b),
                   ">=": lambda: int(a >= b), "==": lambda: int(a == b), "!=": lambda: int(a != b),
                   "&&": lambda: int(bool(a and b)), "||": lambda: int(bool(a or b))}
            if e.op in ("/", "%"):
                if b == 0:
                    raise DeclError("division by zero")
                q = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
                return q if e.op == "/" else a - q * b
            if e.op not in ops:
                _bad(e.op)
            return ops[e.op]()
        if isinstance(e, A.TernaryOp):
            return self.const(e.iftrue) if self.const(e.cond) else self.const(e.iffalse)
        if isinstance(e, A.Cast):
            return self.const(e.expr)
        raise DeclError("not a constant: %s" % _gen(e))


def _bad(op):
    raise DeclError("operator %s is not allowed in a constant" % op)


def _up(x, a):
    return (x + a - 1) // a * a if a > 1 else x


def _with_dims(ctype, n):
    """'char' + 16 -> 'char[16]'; 'int[3]' + 2 -> 'int[2][3]' (the new dimension is the outer one)."""
    m = re.match(r"^(.*?)((?:\[\d*\])*)$", ctype)
    return "%s[%d]%s" % (m.group(1), n, m.group(2))


def _ptr_to_array(ctype):
    m = re.match(r"^(.*?)((?:\[\d*\])+)$", ctype)
    return "%s (*)%s" % (m.group(1), m.group(2)) if m else ctype + " *"


def _count(dims):
    n = 1
    for d in dims:
        n *= d
    return n
