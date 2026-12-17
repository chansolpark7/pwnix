"""Recorder event schema: the contract between the Recorder (A) and the Analyzer (B).

This file is the single definition. It ships to the server with the agent, so it
must stay stdlib-only and Python 3.8 compatible.

A run directory contains:
    meta.json        launch facts (see META_KEYS)
    events.jsonl     one JSON object per line, field "t" = event type
    summary.json     how it ended + verification results
    agent.log        gdb / agent diagnostics

Every execution event carries a tick "i" (0, 1, 2, ...). Memory bytes are hex.
A memory write is [addr, old_hex, new_hex]; old and new have equal length, so a
reader can apply writes forwards (new) and backwards (old).
"""

SCHEMA_VERSION = 1

EVENT_FIELDS = {
    # initial state, before tick 0 (the kernel-provided process at its first instruction)
    "maps":    ("i", "maps"),                       # maps: [{lo, hi, perm, offset, path}]
    "region":  ("base", "hex"),                     # initial bytes of one writable mapping
    "regs0":   ("regs",),
    "launch":  ("argc", "argv", "envp", "auxv", "sp"),  # pointers as the kernel laid them out
    "file":    ("i", "path"),                       # identity of a newly mapped file (best effort)
    # one tick each
    "step":    ("i", "pc", "bytes", "asm", "r", "m", "mode"),   # mode: user|shellcode|rop|lib
    "call":    ("i", "pc", "name", "args", "ret_to", "retval", "r", "m", "kind"),
    "syscall": ("i", "pc", "nr", "name", "args", "ret", "r", "m"),
    # not ticks
    "signal":  ("i", "sig", "action"),              # action: suppressed|passed|fatal
    "verify":  ("i", "missed"),                     # changes no recorded event explains
    "kernel":  ("i", "what", "m"),                  # memory the kernel itself updated (rseq)
    "end":     ("i", "reason"),                     # reason: exit|crash|exec|limit|killed|error
}

# optional fields
#   step.m           [[addr, old, new], ...]
#   call.kind        return | callback | noreturn | loader
#   call.m/pre/add/del   memory writes / unexplained writes / regions added / region bases removed
#   call.sys         syscalls made inside the call: [{nr, name, args, ret, data?}]
#                    data = bytes moved by read/write-family calls (hex)
#   call.stdin       bytes still buffered in stdin's FILE after the call (hex)
#   call.mode        "rop" when the call was reached without a call instruction
#   file.size/mtime/sha256/build_id   (any may be missing); file.error why it could not be read;
#                    file.via = "map_files" when read through /proc/pid/map_files (path gone)
#   regs.gs_base     i386 TLS base, when registers are read through ptrace (else absent)
#   end.code / end.sig / end.regs / end.final_sha1 {"lo-hi": sha1 of that writable range}
#   memory is a flat address space: regions can grow, split (mprotect) or appear;
#   readers should store it by address (e.g. pages), not by region identity

META_KEYS = (
    "schema", "agent_version", "mode", "path", "path_real", "inode", "argv", "env",
    "cwd", "arch", "pie", "base", "entry", "aslr", "stdin", "fds", "pid", "started",
    "alarm", "step_libs", "max_steps", "privileges",
)

END_REASONS = ("exit", "crash", "exec", "limit", "killed", "error")
