"""Fast path for runs of plain program instructions (PWNREC_FASTSTEP, on by default).

Agent.do_step records one instruction in Python: ~80 us of Python work around a
~55 us single-step trap (WSL). Most instructions of program
code are plain ones seen many times (loops). For those, one call into the C code
below steps and records many of them: single step, registers, the memory the
instruction may touch (the same candidates as memops.Memops.candidates, from a
template Python builds once per instruction), the event line, the shadow memory.

C only handles what it was told about and hands everything else back to Python
before doing it: an instruction without a template (first time, syscall,
int/ud/hlt/popf/iret, cpuid & co, an operand it cannot express), library code,
PLT stubs, bytes at pc that differ from the template (gdb's int3, self-modifying
code), a candidate range touching a gdb breakpoint. After a step it hands back
anything but a plain single-step trap (a signal, an exit) without collecting it:
Python finishes that step (Agent.do_step with issued=True) exactly as before.

The library is built from SRC once, here (`python3 fastloop.py`, needs gcc), and the
result fastloop-x86_64.so is committed: it travels with the agent's other files and is
covered by the agent hash, so the server needs no compiler. It needs glibc 2.14 or
newer on x86-64. A library built from another SRC (fl_src_hash) is not used; without
it the recorder records in Python, as before (about half as fast)."""
import ctypes
import hashlib
import json
import os
import re
import sys

STOP, PENDING, LOST, FULL = 0, 1, 2, 3
F_BRANCH = 1
MAXT, MAXOPS = 6, 8
OPW = 3 + 3 * MAXT                # uint64 per operand in fl_add
SEG = {"fs": 1, "gs": 2}
PUSH_WINDOW = -1                  # seg value: the (sp - 64, 64) window of push/call/enter
R_CONST, R_NEXTPC = -1, -2

FIELDS64 = ("r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
            "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
            "gs_base", "ds", "es", "fs", "gs")
SLOT = {n: k for k, n in enumerate(FIELDS64)}
NAMES32 = {"eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx", "esp": "rsp", "ebp": "rbp",
           "esi": "rsi", "edi": "rdi", "eip": "rip", "eflags": "eflags", "orig_eax": "orig_rax",
           "fs_base": "fs_base", "gs_base": "gs_base"}
SUB64 = {"e" + r[1:]: r for r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp")}
SUB64.update({"r%dd" % n: "r%d" % n for n in range(8, 16)})
REG64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"}
TOKEN = re.compile(r"\s*(?:([a-z][a-z0-9]*)|(0x[0-9a-fA-F]+|[0-9]+)|([+\-*]))")
U64 = (1 << 64) - 1

SRC = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

const char *fl_src_hash(void) { return SRC_HASH; }      /* set by build(): sha256(SRC)[:16] */

#define MAXT 6
#define MAXOPS 8
#define OPW (3 + 3 * MAXT)
#define MAXWIN 64
enum { STOP, PENDING, LOST, FULL };
#define F_BRANCH 1

typedef struct { int64_t seg, size, nterm; struct { int64_t reg, sub32; uint64_t mul; } t[MAXT]; } op_t;
typedef struct { uint64_t pc; int used, len, flags, nops; uint8_t bytes[16]; op_t ops[MAXOPS];
                 char *frag; int fraglen; } tmpl_t;
typedef struct { uint64_t lo, hi; uint8_t *buf; } shadow_t;
typedef struct { uint64_t *v; int n; } set_t;          /* pairs (ranges) or singles (bps) */
typedef struct {
    int memfd, is64, nreg, slots[32];
    uint64_t mask;
    char names[32][24];
    int namelen[32];
    tmpl_t *tab;
    size_t cap, n;
    set_t sets[4];                                     /* 0 user, 1 lib, 2 plt (pairs), 3 bps */
    shadow_t *sh;
    int nsh;
} ctx_t;

static uint64_t slotv(const struct user_regs_struct *r, int s) { return ((const uint64_t *)r)[s]; }
static size_t hsh(uint64_t pc, size_t cap) { return (size_t)((pc * 0x9E3779B97F4A7C15ULL) >> 20) & (cap - 1); }

static tmpl_t *find(ctx_t *c, uint64_t pc) {
    size_t i = hsh(pc, c->cap);
    while (c->tab[i].used) {
        if (c->tab[i].pc == pc) return &c->tab[i];
        i = (i + 1) & (c->cap - 1);
    }
    return NULL;
}

static tmpl_t *slot_for(ctx_t *c, uint64_t pc) {
    if ((c->n + 1) * 2 > c->cap) {
        tmpl_t *old = c->tab;
        size_t ocap = c->cap;
        c->cap *= 2;
        c->tab = calloc(c->cap, sizeof(tmpl_t));
        for (size_t k = 0; k < ocap; k++)
            if (old[k].used) {
                size_t i = hsh(old[k].pc, c->cap);
                while (c->tab[i].used) i = (i + 1) & (c->cap - 1);
                c->tab[i] = old[k];
            }
        free(old);
    }
    size_t i = hsh(pc, c->cap);
    while (c->tab[i].used && c->tab[i].pc != pc) i = (i + 1) & (c->cap - 1);
    return &c->tab[i];
}

void *fl_new(int memfd, int is64, int nreg, const int *slots, const char *names) {
    ctx_t *c = calloc(1, sizeof(ctx_t));
    c->memfd = memfd;
    c->is64 = is64;
    c->mask = is64 ? ~0ULL : 0xffffffffULL;
    c->nreg = nreg;
    const char *p = names;
    for (int k = 0; k < nreg; k++) {
        c->slots[k] = slots[k];
        const char *e = strchr(p, ',');
        int l = e ? (int)(e - p) : (int)strlen(p);
        c->namelen[k] = snprintf(c->names[k], sizeof c->names[k], "\"%.*s\":", l, p);
        p = e ? e + 1 : p + l;
    }
    c->cap = 1024;
    c->tab = calloc(c->cap, sizeof(tmpl_t));
    return c;
}

int fl_add(ctx_t *c, uint64_t pc, int len, const uint8_t *bytes, int flags, const char *frag, int fraglen,
           int nops, const uint64_t *od) {
    if (len <= 0 || len > 16 || nops > MAXOPS) return -1;
    tmpl_t *t = slot_for(c, pc);
    if (!t->used) c->n++;
    else free(t->frag);
    memset(t, 0, sizeof *t);
    t->used = 1;
    t->pc = pc;
    t->len = len;
    t->flags = flags;
    memcpy(t->bytes, bytes, len);
    t->frag = malloc(fraglen);
    memcpy(t->frag, frag, fraglen);
    t->fraglen = fraglen;
    t->nops = nops;
    for (int k = 0; k < nops; k++) {
        const uint64_t *o = od + k * OPW;
        t->ops[k].seg = (int64_t)o[0];
        t->ops[k].size = (int64_t)o[1];
        t->ops[k].nterm = (int64_t)o[2];
        if (t->ops[k].nterm > MAXT || t->ops[k].size <= 0 || t->ops[k].size > MAXWIN) return -1;
        for (int j = 0; j < t->ops[k].nterm; j++) {
            t->ops[k].t[j].reg = (int64_t)o[3 + 3 * j];
            t->ops[k].t[j].sub32 = (int64_t)o[4 + 3 * j];
            t->ops[k].t[j].mul = o[5 + 3 * j];
        }
    }
    return 0;
}

void fl_set(ctx_t *c, int which, int n, const uint64_t *v) {
    int w = which == 3 ? n : 2 * n;
    free(c->sets[which].v);
    c->sets[which].v = malloc(sizeof(uint64_t) * (w ? w : 1));
    memcpy(c->sets[which].v, v, sizeof(uint64_t) * w);
    c->sets[which].n = n;
}

void fl_set_shadow(ctx_t *c, int n, const uint64_t *lohi, uint8_t **bufs) {
    free(c->sh);
    c->sh = malloc(sizeof(shadow_t) * (n ? n : 1));
    for (int k = 0; k < n; k++) {
        c->sh[k].lo = lohi[2 * k];
        c->sh[k].hi = lohi[2 * k + 1];
        c->sh[k].buf = bufs[k];
    }
    c->nsh = n;
}

static int in_ranges(const set_t *s, uint64_t a) {
    for (int k = 0; k < s->n; k++)
        if (s->v[2 * k] <= a && a < s->v[2 * k + 1]) return 1;
    return 0;
}

/* the whole range readable, as gdb's read_memory (all or nothing) */
static int readmem(ctx_t *c, uint64_t a, uint8_t *b, size_t n) {
    if (a > (uint64_t)INT64_MAX) return 0;
    ssize_t r = pread(c->memfd, b, n, (off_t)a);
    return r == (ssize_t)n;
}

static char HEX[] = "0123456789abcdef";
static char *hexs(char *o, const uint8_t *b, size_t n) {
    for (size_t k = 0; k < n; k++) { *o++ = HEX[b[k] >> 4]; *o++ = HEX[b[k] & 15]; }
    return o;
}

static void patch_shadow(ctx_t *c, uint64_t a, const uint8_t *b, size_t n) {
    for (int k = 0; k < c->nsh; k++)
        if (c->sh[k].lo <= a && a < c->sh[k].hi) {
            size_t m = c->sh[k].hi - a < n ? c->sh[k].hi - a : n;
            memcpy(c->sh[k].buf + (a - c->sh[k].lo), b, m);
            return;
        }
}

/* Steps plain instructions from the current state.
   prev: values of the register names as Python has them (checked against the thread).
   res: [status, steps, outlen, last pc]; newv: the register values after the last step. */
int fl_run(ctx_t *c, int tid, const uint64_t *prev, uint64_t tick, int maxsteps,
           char *out, size_t cap, uint64_t *res, uint64_t *newv) {
    struct user_regs_struct cur, nw;
    char *o = out;
    int steps = 0, status = STOP;
    uint64_t last = 0;
    res[0] = STOP; res[1] = 0; res[2] = 0; res[3] = 0;
    if (ptrace(PTRACE_GETREGS, tid, 0, &cur) != 0) return -1;
    for (int k = 0; k < c->nreg; k++)
        if ((slotv(&cur, c->slots[k]) & c->mask) != prev[k]) return 0;   /* not what Python saw */
    while (steps < maxsteps) {
        if ((size_t)(o - out) + 32768 > cap) { status = FULL; break; }
        uint64_t pc = cur.rip & c->mask;
        if (in_ranges(&c->sets[1], pc) || in_ranges(&c->sets[2], pc)) break;
        tmpl_t *t = find(c, pc);
        if (!t) break;
        uint8_t code[16];
        if (!readmem(c, pc, code, t->len) || memcmp(code, t->bytes, t->len)) break;
        uint64_t next = (pc + t->len) & c->mask, sp = cur.rsp & c->mask;
        uint64_t wa[MAXOPS], wn[MAXOPS];
        uint8_t old[MAXOPS][MAXWIN];
        int ok[MAXOPS], bp = 0;
        for (int k = 0; k < t->nops; k++) {
            op_t *op = &t->ops[k];
            uint64_t a = 0;
            if (op->seg == -1) a = (sp - 64) & c->mask;
            else {
                for (int j = 0; j < op->nterm; j++) {
                    uint64_t v;
                    if (op->t[j].reg == -1) v = 1;
                    else if (op->t[j].reg == -2) v = next;
                    else {
                        v = slotv(&cur, (int)op->t[j].reg) & c->mask;
                        if (op->t[j].sub32) v &= 0xffffffffULL;
                    }
                    a += v * op->t[j].mul;
                }
                a &= c->mask;
                if (op->seg == 1) a = (a + (cur.fs_base & c->mask)) & c->mask;
                else if (op->seg == 2) a = (a + (cur.gs_base & c->mask)) & c->mask;
            }
            wa[k] = a;
            wn[k] = (uint64_t)op->size;
            for (int j = 0; j < c->sets[3].n; j++)
                if (c->sets[3].v[j] >= a && c->sets[3].v[j] - a < wn[k]) bp = 1;
            ok[k] = readmem(c, a, old[k], wn[k]);
        }
        if (bp) break;

        if (ptrace(PTRACE_SINGLESTEP, tid, 0, 0) != 0) break;       /* gone: Python's step finds out */
        siginfo_t si;
        memset(&si, 0, sizeof si);
        if (waitid(P_PID, tid, &si, WEXITED | WSTOPPED | WNOWAIT | __WALL) != 0 ||
            si.si_code != CLD_TRAPPED || si.si_status != SIGTRAP) { status = PENDING; last = pc; break; }
        siginfo_t ti;
        if (ptrace(PTRACE_GETSIGINFO, tid, 0, &ti) != 0 || (ti.si_code != 2 && ti.si_code != 1)) {
            status = PENDING; last = pc; break;
        }
        int st;
        if (waitpid(tid, &st, __WALL) != tid || (st >> 16)) { res[0] = 99; return -2; }
        if (ptrace(PTRACE_GETREGS, tid, 0, &nw) != 0) return -1;

        o += sprintf(o, "{\"t\":\"step\",\"i\":%llu,\"pc\":%llu,", (unsigned long long)(tick + steps),
                     (unsigned long long)pc);
        memcpy(o, t->frag, t->fraglen);
        o += t->fraglen;
        o += sprintf(o, ",\"mode\":\"%s\",\"r\":{", in_ranges(&c->sets[0], pc) ? "user" : "shellcode");
        int first = 1;
        for (int k = 0; k < c->nreg; k++) {
            uint64_t a = slotv(&cur, c->slots[k]) & c->mask, b = slotv(&nw, c->slots[k]) & c->mask;
            if (a == b) continue;
            if (!first) *o++ = ',';
            first = 0;
            memcpy(o, c->names[k], c->namelen[k]);
            o += c->namelen[k];
            o += sprintf(o, "%llu", (unsigned long long)b);
        }
        *o++ = '}';
        int nm = 0;
        for (int k = 0; k < t->nops; k++) {
            if (!ok[k]) continue;
            uint8_t now[MAXWIN];
            if (!readmem(c, wa[k], now, wn[k])) continue;
            int n = (int)wn[k], j = 0;
            while (j < n) {                      /* spans of changed bytes, gaps <= 4 merged */
                if (old[k][j] == now[j]) { j++; continue; }
                int s = j, e = j + 1;
                j++;
                while (j < n) {
                    if (old[k][j] != now[j]) { if (j - e <= 4) { e = j + 1; j++; continue; } break; }
                    j++;
                }
                o += sprintf(o, nm ? ",[%llu,\"" : ",\"m\":[[%llu,\"", (unsigned long long)(wa[k] + s));
                o = hexs(o, old[k] + s, e - s);
                o += sprintf(o, "\",\"");
                o = hexs(o, now + s, e - s);
                *o++ = '"';
                *o++ = ']';
                nm++;
                patch_shadow(c, wa[k] + s, now + s, e - s);
                j = e;
            }
        }
        if (nm) *o++ = ']';
        *o++ = '}';
        *o++ = '\n';
        steps++;
        last = pc;
        uint64_t np = nw.rip & c->mask;
        cur = nw;
        if (!(t->flags & F_BRANCH) && np != pc && np != next) { status = LOST; break; }
    }
    for (int k = 0; k < c->nreg; k++) newv[k] = slotv(&cur, c->slots[k]) & c->mask;
    res[0] = status; res[1] = steps; res[2] = o - out; res[3] = last;
    return 0;
}
"""


HERE = os.path.dirname(os.path.abspath(__file__))
SO = os.path.join(HERE, "fastloop-x86_64.so")   # not "fastloop.so": import would take it for the module


def src_hash():
    return hashlib.sha256(SRC.encode()).hexdigest()[:16]


def build(out=SO, cc="gcc"):
    """Compile SRC into out (developer step; the result is committed)."""
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        c = os.path.join(d, "fastloop.c")
        with open(c, "w") as f:
            f.write(SRC)
        subprocess.run([cc, "-O2", "-shared", "-fPIC", "-s", "-Wl,--build-id=none",
                        '-DSRC_HASH="%s"' % src_hash(), "-o", out, c], check=True)


def load(path=SO):
    """The library next to this file, or raises (missing, or built from another SRC)."""
    lib = ctypes.CDLL(path)
    lib.fl_src_hash.restype = ctypes.c_char_p
    got = lib.fl_src_hash().decode()
    if got != src_hash():
        raise OSError("%s was built from another source (%s, want %s): run python3 %s"
                      % (path, got, src_hash(), os.path.abspath(__file__)))
    P, I, U, S = ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64, ctypes.c_size_t
    lib.fl_new.restype = P
    lib.fl_new.argtypes = (I, I, I, ctypes.POINTER(I), ctypes.c_char_p)
    lib.fl_add.argtypes = (P, U, I, ctypes.c_char_p, I, ctypes.c_char_p, I, I, ctypes.POINTER(U))
    lib.fl_set.argtypes = (P, I, I, ctypes.POINTER(U))
    lib.fl_set_shadow.argtypes = (P, I, ctypes.POINTER(U), ctypes.POINTER(ctypes.c_void_p))
    lib.fl_run.argtypes = (P, I, ctypes.POINTER(U), U, I, ctypes.c_char_p, S, ctypes.POINTER(U), ctypes.POINTER(U))
    return lib


def terms(expr, is64):
    """An address expression as [(reg slot | R_CONST | R_NEXTPC, sub32, multiplier)],
    or None if it is not a plain sum of products (then Python handles the instruction)."""
    toks, p = [], 0
    while p < len(expr):
        m = TOKEN.match(expr, p)
        if not m or m.end() == p:
            if expr[p:].strip() == "":
                break
            return None
        toks.append(m.groups())
        p = m.end()
    out, sign, factors = [], 1, []

    def close():
        reg, mul = None, sign
        for f in factors:
            if isinstance(f, int):
                mul *= f
            elif reg is None:
                reg = f
            else:
                return False
        if not factors:
            return False
        out.append((R_CONST, 0, mul & U64) if reg is None else (reg[0], reg[1], mul & U64))
        return True

    want_factor = True
    for name, num, opr in toks:
        if want_factor:
            if opr == "-" and not factors and not out and sign == 1:
                sign = -1
                continue
            if num is not None:
                factors.append(int(num, 0))
            elif name is not None:
                if is64 and name == "rip":
                    factors.append((R_NEXTPC, 0))
                elif is64 and name in REG64:
                    factors.append((SLOT[name], 0))
                elif is64 and name in SUB64:
                    factors.append((SLOT[SUB64[name]], 1))
                elif not is64 and name in REG32:
                    factors.append((SLOT[NAMES32[name]], 0))
                else:
                    return None
            else:
                return None
            want_factor = False
        else:
            if opr == "*":
                want_factor = True
            elif opr in ("+", "-"):
                if not close():
                    return None
                sign, factors, want_factor = (1 if opr == "+" else -1), [], True
            else:
                return None
    if want_factor or not close() or len(out) > MAXT:
        return None
    return out


class FastLoop:
    def __init__(self, lib, memfd, is64, regnames):
        self.lib = lib
        self.is64 = is64
        slot = (lambda n: SLOT.get(n)) if is64 else (lambda n: SLOT.get(NAMES32.get(n, "")))
        slots = [slot(n) for n in regnames]
        if None in slots or len(slots) > 32:
            raise ValueError("register without a ptrace slot")
        self.n = len(regnames)
        self.ctx = lib.fl_new(memfd, int(is64), self.n, (ctypes.c_int * self.n)(*slots),
                              ",".join(regnames).encode())
        self.cap = 1 << 20
        self.out = ctypes.create_string_buffer(self.cap)
        self.res = (ctypes.c_uint64 * 4)()
        self.newv = (ctypes.c_uint64 * self.n)()
        self.prev = (ctypes.c_uint64 * self.n)()

    def add(self, pc, ln, gview, code, asm, branch, ops):
        """ops: memops.Memops.template() result (a list) for this instruction."""
        frag = ('"bytes":%s,"asm":%s' % (json.dumps(code), json.dumps(asm))).encode()
        flat = []
        for seg, size, ts in ops:
            flat += [seg & U64, size, len(ts)]
            for reg, sub, mul in ts:
                flat += [reg & U64, sub, mul]
            flat += [0] * (OPW - 3 - 3 * len(ts))
        arr = (ctypes.c_uint64 * max(len(flat), 1))(*flat)
        return self.lib.fl_add(self.ctx, pc, ln, bytes(gview), F_BRANCH if branch else 0,
                               frag, len(frag), len(ops), arr) == 0

    def set(self, which, values):
        arr = (ctypes.c_uint64 * max(len(values), 1))(*values)
        n = len(values) if which == 3 else len(values) // 2
        self.lib.fl_set(self.ctx, which, n, arr)

    def set_shadow(self, shadow):
        lohi, views = [], []
        for lo, (hi, buf) in shadow.items():
            if hi - lo != len(buf) or not len(buf):
                continue
            lohi += [lo, hi]
            views.append((ctypes.c_char * len(buf)).from_buffer(buf))
        n = len(views)
        bufs = (ctypes.c_void_p * max(n, 1))(*[ctypes.addressof(v) for v in views])
        self.lib.fl_set_shadow(self.ctx, n, (ctypes.c_uint64 * max(2 * n, 1))(*lohi), bufs)
        return views          # keep the buffers exported (pinned) while C may write them

    def run(self, tid, prev, tick, n):
        for k, v in enumerate(prev):
            self.prev[k] = v
        r = self.lib.fl_run(self.ctx, tid, self.prev, tick, n, self.out, self.cap, self.res, self.newv)
        if r != 0:
            raise OSError("fast step failed (%d)" % r)
        status, steps, olen, last = self.res
        return status, steps, self.out.raw[:olen].decode(), last, list(self.newv)


if __name__ == "__main__":
    build(*sys.argv[1:2])
    print("built", sys.argv[1] if len(sys.argv) > 1 else SO, src_hash())
