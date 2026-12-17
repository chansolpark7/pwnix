// Variables: a list of (name, type, address) the user watches; each is read at the current tick.
// The address is an expression (a symbol, a local such as main::buf, *ptr, rsp+0x10, a number),
// worked out again at every tick, so a variable keeps following a stack local or a pointer.
// Kept per program (the binary's sha256), as breakpoints are; struct types come from Structs.
import { useSyncExternalStore } from 'react';
import { getState, subscribe } from './store';

export interface Var { id: string; name: string; type: string; expr: string }
export interface Draft { name?: string; type?: string; expr?: string; editing?: string }

let key: string | null = null;
let list: Var[] = [];
let draft: Draft | null = null;
let version = 0;
const listeners = new Set<() => void>();

function storageKey(): string | null {
  const s = getState();
  if (!s.runId || !s.summary) return null;
  return 'pwnix.vars.' + (s.summary.info.project ?? 'run:' + s.runId);
}

function changed(): void { version++; listeners.forEach((l) => l()); }

function sync(): void {
  const k = storageKey();
  if (k === key) return;
  key = k;
  list = [];
  if (k) {
    try {
      const v = JSON.parse(localStorage.getItem(k) || '[]');
      if (Array.isArray(v)) list = v.filter((x) => x && typeof x.id === 'string' && typeof x.type === 'string' && typeof x.expr === 'string');
    } catch { /* keep none */ }
  }
  changed();
}
subscribe(sync);

function save(): void {
  if (key) localStorage.setItem(key, JSON.stringify(list));
  changed();
}

export function useVars(): { list: Var[]; draft: Draft | null } {
  useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => version);
  sync();
  return { list, draft };
}

/** Put values in the Variables panel's form (from a Memory byte, a struct definition…). */
export function addVariable(d: Draft): void { sync(); draft = { ...d }; changed(); }
export function takeDraft(): void { draft = null; }

export function saveVar(v: Omit<Var, 'id'>, id?: string): void {
  sync();
  const name = v.name.trim() || v.expr.trim();
  if (id && list.some((x) => x.id === id)) list = list.map((x) => (x.id === id ? { ...x, ...v, name } : x));
  else list = [...list, { ...v, name, id: Math.random().toString(36).slice(2, 10) }];
  save();
}
export function removeVar(id: string): void { sync(); list = list.filter((x) => x.id !== id); save(); }
export function moveVar(id: string, d: -1 | 1): void {
  sync();
  const k = list.findIndex((x) => x.id === id);
  const j = k + d;
  if (k < 0 || j < 0 || j >= list.length) return;
  const l = list.slice();
  [l[k], l[j]] = [l[j], l[k]];
  list = l;
  save();
}
