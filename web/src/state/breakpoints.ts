// Breakpoints (ANALYZER_SPEC 1.5): source lines and instructions to stop at. Nothing is stopped:
// R / C / Shift+C ask the server for the nearest tick where one of them runs and jump there.
// Kept per program (the binary's sha256), so every run of the same program shares them;
// an instruction is stored as file + offset from the file's load base (ASLR, PIE).
import { useSyncExternalStore } from 'react';
import { api } from '../api';
import { big, hex, type Int } from '../fmt';
import { getState, jumpT, subscribe, toast } from './store';

export interface Bp {
  id: string;
  on: boolean;
  label: string;          // "loops.c:11", "main+0x1a": where it is, short
  file?: string;          // source line: recorded (DWARF) path + line
  line?: number;
  mod?: string;           // instruction: mapped file path and offset from its base ("0x..")
  off?: string;           //   (no mod: off is the address itself)
  at?: { file: string; line: number };   // instruction: its source line, when known (shown in Source)
}

export interface LastHit { id: string; t: number }
type BpQuery = { id: string; addr: string } | { id: string; file: string; line: number };

let key: string | null = null;
let list: Bp[] = [];
let last: LastHit | null = null;
let version = 0;
const listeners = new Set<() => void>();

function storageKey(): string | null {
  const s = getState();
  if (!s.runId || !s.summary) return null;
  return 'pwnix.bps.' + (s.summary.info.project ?? 'run:' + s.runId);
}

function changed(): void { version++; listeners.forEach((l) => l()); }

/** Follow the open run: load its program's breakpoints. */
function sync(): void {
  const k = storageKey();
  if (k === key) return;
  key = k;
  last = null;
  list = [];
  if (k) {
    try {
      const v = JSON.parse(localStorage.getItem(k) || '[]');
      if (Array.isArray(v)) list = v.filter((b) => b && typeof b.id === 'string' && typeof b.label === 'string');
    } catch { /* keep none */ }
  }
  changed();
}
subscribe(sync);

function save(): void {
  if (key) localStorage.setItem(key, JSON.stringify(list));
  changed();
}

export function getBps(): Bp[] { sync(); return list; }
export function lastHit(): LastHit | null { return last; }

export function useBps(): { list: Bp[]; last: LastHit | null } {
  useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => version);
  sync();
  return { list, last };
}

// ------------------------------------------------------------ addresses --
const MAX_IMAGE = 0x10000000n;

/** The mapped file an address belongs to (by load base), for storing it ASLR-free. */
function modOf(addr: bigint): { mod: string; base: bigint } | null {
  const files = getState().summary?.checksec.files ?? [];
  let best: { mod: string; base: bigint } | null = null;
  for (const f of files) {
    if (!f.path.startsWith('/')) continue;
    const b = big(f.base);
    if (b <= addr && addr - b < MAX_IMAGE && (!best || b > best.base)) best = { mod: f.path, base: b };
  }
  return best;
}

/** The address of an instruction breakpoint in the open run, or null (its file is not mapped). */
export function addrOf(b: Bp): bigint | null {
  if (b.off === undefined) return null;
  const off = BigInt(b.off);
  if (!b.mod) return off;
  const f = (getState().summary?.checksec.files ?? []).find((x) => x.path === b.mod);
  return f ? big(f.base) + off : null;
}

export function findLine(file: string, line: number): Bp | undefined {
  return getBps().find((b) => b.file === file && b.line === line);
}

/** Instruction breakpoints whose instruction belongs to a source line. */
export function addrBpsOnLine(file: string, line: number): Bp[] {
  return getBps().filter((b) => b.off !== undefined && b.at?.file === file && b.at.line === line);
}

export function findAddr(addr: Int): Bp | undefined {
  const a = big(addr);
  return getBps().find((b) => b.off !== undefined && addrOf(b) === a);
}

function newId(): string { return Math.random().toString(36).slice(2, 10); }

// --------------------------------------------------------------- editing --
/** Set or remove the breakpoint on a source line. name: the file's short name for the label. */
export function toggleLine(file: string, line: number, name?: string): void {
  const b = findLine(file, line);
  if (b) { removeBp(b.id); return; }
  list = [...getBps(), { id: newId(), on: true, label: `${name ?? file.split('/').pop()}:${line}`, file, line }];
  save();
}

/** Set or remove the breakpoint on an instruction. label: "func+0x1a" when known; at: its source line. */
export function toggleAddr(addr: Int, label?: string, at?: { file: string; line: number }): void {
  const a = big(addr);
  const b = findAddr(a);
  if (b) { removeBp(b.id); return; }
  const m = modOf(a);
  list = [...getBps(), {
    id: newId(), on: true, label: label ?? hex(a),
    ...(m ? { mod: m.mod, off: hex(a - m.base) } : { off: hex(a) }),
    ...(at ? { at } : {}),
  }];
  save();
}

export function removeBp(id: string): void {
  list = getBps().filter((b) => b.id !== id);
  if (last?.id === id) last = null;
  save();
}

export function setEnabled(id: string, on: boolean): void {
  list = getBps().map((b) => (b.id === id ? { ...b, on } : b));
  save();
}

export function setAllEnabled(on: boolean): void {
  list = getBps().map((b) => ({ ...b, on }));
  save();
}

export function removeAll(): void {
  list = [];
  last = null;
  save();
}

// ------------------------------------------------------------ continuing --
/** Jump to the nearest breakpoint hit: from the start (R), after t (C), before t (Shift+C).
 *  only: just that breakpoint (enabled or not; the Breakpoints panel). */
export async function continueTo(how: 'start' | 'next' | 'prev', only?: string): Promise<void> {
  const st = getState();
  const run = st.runId;
  if (!run || !st.summary) return;
  const on = getBps().filter((b) => (only ? b.id === only : b.on));
  if (!on.length) {
    toast(getBps().length ? 'every breakpoint is disabled' : 'no breakpoints: set one in Source or Assembly (F9)');
    return;
  }
  const bps = on.flatMap((b): BpQuery[] => {
    if (b.file && b.line) return [{ id: b.id, file: b.file, line: b.line }];
    const a = addrOf(b);
    return a === null ? [] : [{ id: b.id, addr: hex(a) }];
  });
  if (!bps.length) { toast(`${on.length > 1 ? 'these breakpoints are' : 'this breakpoint is'} not in this run's files`); return; }
  const d = how === 'prev' ? -1 : 1;
  const t = how === 'start' ? -1 : st.t;
  const r = await api.breakpointsNext(run, t, d, bps);
  if (getState().runId !== run) return;
  if (r.t === null || r.t === undefined) {
    last = null;
    changed();
    const what = only ? `${on[0].label} is not hit` : 'no breakpoint is hit';
    if (only) toast(`${what} ${d > 0 ? 'after' : 'before'} t=${st.t}`);
    else if (d > 0) { toast(`${what} after this: end of the record`); jumpT(st.summary.n); }
    else { toast(`${what} before this: start of the record`); jumpT(0); }
    return;
  }
  const b = getBps().find((x) => x.id === r.id);
  last = { id: r.id!, t: r.t };
  changed();
  toast(`breakpoint ${b?.label ?? ''} · t=${r.t}`);
  jumpT(r.t);
}
