// Global UI state: the open run and its time cursor t, selections shared by panels.
import { useSyncExternalStore } from 'react';
import { api, type RunInfo, type ScopeInfo, type Summary, type Timing } from '../api';

export type FlowRequest =
  | { type: 'operand'; i: number; k: number; label: string }
  | { type: 'back' | 'fwd'; t: number; loc: string };

export interface State {
  runs: RunInfo[];
  runId: string | null;
  summary: Summary | null;
  opening: { id: string; progress: number | null; error: string | null } | null;
  t: number;
  memAddr: bigint | null;      // address shown by the Memory panel
  selAddr: bigint | null;      // selected byte (Memory panel)
  flow: FlowRequest | null;    // what the Value Flow panel shows
  marks: number[];             // ticks highlighted in the trace (current flow chain)
  timing: Timing | null;
  pending: number;             // in-flight requests (status bar)
  theme: 'dark' | 'light';
  back: number[];              // time-cursor history (jumps only)
  fwd: number[];
  scope: ScopeInfo | null;     // the function call running at t (Trace panel, Enter / Esc)
  scopeT: number | null;       // the t that scope belongs to (it lags t by one request)
  scopeError: string | null;   // the last scope request failed
  roots: string[] | null;      // open folders (null: not known yet; []: welcome screen)
  palette: { q: string } | null;   // command palette open, with its starting text
  toast: string | null;            // short message (status bar)
}

const savedTheme = (localStorage.getItem('pwnix.theme') as 'dark' | 'light' | null) || 'dark';

let state: State = {
  runs: [], runId: null, summary: null, opening: null, t: 0, memAddr: null, selAddr: null,
  flow: null, marks: [], timing: null, pending: 0, theme: savedTheme, back: [], fwd: [], scope: null, scopeT: null, scopeError: null,
  roots: null, palette: null, toast: null,
};
const listeners = new Set<() => void>();
const tByRun = new Map<string, number>();

export function getState(): State { return state; }

export function setState(p: Partial<State> | ((s: State) => Partial<State>)): void {
  const patch = typeof p === 'function' ? p(state) : p;
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

export function subscribe(l: () => void): () => void {
  listeners.add(l);
  return () => { listeners.delete(l); };
}

export function useStore<T>(sel: (s: State) => T): T {
  return useSyncExternalStore(subscribe, () => sel(state));
}

// --------------------------------------------------------------- actions --
function clampT(t: number): number {
  const n = state.summary?.n ?? 0;
  return Math.max(0, Math.min(n, Math.floor(t)));
}

/** Step the cursor (no history entry). */
export function setT(t: number): void {
  const nt = clampT(t);
  if (nt === state.t) return;
  if (state.runId) tByRun.set(state.runId, nt);
  setState({ t: nt });
  syncHash();
  refreshScope();
}

// ------------------------------------------------------- function scope --
let scopeBusy: { id: string; t: number } | null = null;
let scopeTimer: number | undefined;
/** Load the function scope of the current t. One request at a time: a request in flight is
 *  never dropped for a newer t (a held arrow key would drop every one and the Trace would only
 *  follow once the key is let go); its answer is shown, then the latest t is asked for. */
export function refreshScope(): void {
  clearTimeout(scopeTimer);
  scopeTimer = window.setTimeout(loadScope, 15);
}

function loadScope(): void {
  const id = state.runId;
  if (!id || scopeBusy) return;                    // the request in flight asks again when it ends
  if (state.scope && state.scopeT === state.t) return;
  const t = state.t;
  const req = { id, t };
  scopeBusy = req;
  api.scope(id, t).then((sc) => {
    if (state.runId === id && state.scopeT !== state.t) setState({ scope: sc, scopeT: t, scopeError: null });
  }, (e: unknown) => {
    if (state.runId === id && state.t === t) setState({ scopeError: String((e as Error)?.message || e) });
  }).finally(() => {
    if (scopeBusy === req) scopeBusy = null;
    if (state.runId && (state.runId !== id || state.t !== t)) loadScope();
  });
}

/** The scope of the current t: the loaded one if it is for this t, else fetched now
 *  (a key pressed right after a step must not act on the previous line's call). */
export async function currentScope(): Promise<ScopeInfo | null> {
  const id = state.runId;
  if (!id) return null;
  if (state.scope && state.scopeT === state.t) return state.scope;
  const t = state.t;
  const sc = await api.scope(id, t);
  if (state.runId === id && state.t === t) setState({ scope: sc, scopeT: t, scopeError: null });
  return sc;
}

let stepQueue = 0;
let stepping = false;
/** Step over: next/previous line of the function running at t (calls are one line).
 *  Key repeats while a step is in flight are batched into one request. */
export async function stepOver(d: 1 | -1): Promise<void> {
  stepQueue += d;
  if (stepping) return;
  stepping = true;
  try {
    while (stepQueue !== 0) {
      const id = state.runId;
      if (!id) break;
      const q = stepQueue;
      stepQueue = 0;
      const r = await api.scopeStep(id, state.t, q > 0 ? 1 : -1, Math.abs(q));
      if (state.runId !== id) break;
      setT(r.t);
    }
  } finally {
    stepping = false;
    stepQueue = 0;
  }
}

/** Enter the call made on the current line (Enter). */
export async function enterCall(): Promise<boolean> {
  const t = state.t;
  const sc = await currentScope();
  if (state.t !== t || !sc || !sc.child || sc.index === null) return false;
  jumpT(sc.child.entered);
  return true;
}

/** Back to the line that called the current function (Esc). */
export async function leaveCall(): Promise<boolean> {
  const t = state.t;
  const sc = await currentScope();
  if (state.t !== t || !sc || sc.parent_t === null) return false;
  jumpT(sc.parent_t);
  return true;
}

/** To the tick where the current function returns (Shift+F11). */
export async function stepOut(): Promise<boolean> {
  const t = state.t;
  const sc = await currentScope();
  if (state.t !== t || !sc || sc.return_t === null) return false;
  jumpT(sc.return_t);
  return true;
}

let hashTimer: number | undefined;
/** Keep #run=<id>&t=<t> in the address bar (deep link; no token in it). */
function syncHash(): void {
  clearTimeout(hashTimer);
  hashTimer = window.setTimeout(() => {
    if (!state.runId) return;
    history.replaceState(null, '', location.pathname + location.search + `#run=${state.runId}&t=${state.t}`);
  }, 150);
}

/** Jump the cursor (recorded in back/forward history). */
export function jumpT(t: number): void {
  const nt = clampT(t);
  if (nt === state.t) return;
  setState((s) => ({ back: [...s.back.slice(-99), s.t], fwd: [] }));
  setT(nt);
}

export function historyBack(): void {
  const b = state.back;
  if (!b.length) return;
  const t = b[b.length - 1];
  setState((s) => ({ back: b.slice(0, -1), fwd: [s.t, ...s.fwd] }));
  setT(t);
}

export function historyFwd(): void {
  const f = state.fwd;
  if (!f.length) return;
  setState((s) => ({ fwd: f.slice(1), back: [...s.back, s.t] }));
  setT(f[0]);
}

export async function navTo(dir: 'next' | 'prev', kind?: string): Promise<void> {
  const id = state.runId;
  if (!id) return;
  const r = await api.nav(id, state.t, dir, kind);
  if (r.t !== null && r.t !== undefined && state.runId === id) jumpT(r.t);
}

export function showMem(addr: bigint, select = true): void {
  const base = addr & ~0xfn;
  let a = base - 0x40n >= 0n ? base - 0x40n : base;
  if (a > (1n << 64n) - 0x400n) a = (1n << 64n) - 0x400n;     // keep the view below 2^64
  setState({ memAddr: a, selAddr: select ? addr : state.selAddr });
}

export function setTheme(theme: 'dark' | 'light'): void {
  localStorage.setItem('pwnix.theme', theme);
  setState({ theme });
}

let runsSeq = 0;
let runsFilter: { tag?: string; reason?: string } = {};
/** Load the run list (filtered) and return it; only the latest call updates state.runs, so an
 *  answer to an older filter that arrives late does not replace the newer one. Without a
 *  filter, the Runs panel's current one is kept. */
export async function loadRuns(filter?: { tag?: string; reason?: string }): Promise<RunInfo[]> {
  if (filter) runsFilter = filter;
  const seq = ++runsSeq;
  const runs = await api.runs(runsFilter);
  if (seq === runsSeq) setState({ runs });
  return runs;
}

/** Open a run: ingest job polling, then load its summary. */
export async function openRun(id: string, atT?: number): Promise<void> {
  if (state.runId === id && state.summary) {
    if (state.opening) setState({ opening: null });   // back to the open run: drop the other one
    return;
  }
  if (state.opening?.id === id && !state.opening.error) return;     // already opening
  setState({ opening: { id, progress: null, error: null } });
  try {
    const r = await api.open(id);
    if (!r.ready && r.job) {
      for (;;) {
        await new Promise((res) => setTimeout(res, 250));
        if (state.opening?.id !== id) return;          // superseded
        const j = await api.job(r.job);
        if (j.state === 'running') { setState({ opening: { id, progress: j.progress, error: null } }); continue; }
        if (j.state === 'error') throw new Error(j.error || 'ingest failed');
        break;
      }
    }
    const summary = await api.summary(id);
    if (state.opening?.id !== id) return;
    const t = atT ?? tByRun.get(id) ?? 0;
    setState({ runId: id, summary, t: Math.min(t, summary.n), opening: null, back: [], fwd: [], flow: null,
               marks: [], memAddr: null, selAddr: null, scope: null, scopeT: null, scopeError: null });
    localStorage.setItem('pwnix.lastRun', id);
    syncHash();
    refreshScope();
  } catch (e) {
    if (state.opening?.id !== id) return;          // superseded by another run
    setState({ opening: { id, progress: null, error: String((e as Error).message || e) } });
  }
}

export function openFlow(f: FlowRequest): void {
  setState({ flow: f });
}

// --------------------------------------------------------------- folders --
const RECENT_KEY = 'pwnix.recentFolders';

export function recentFolders(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(RECENT_KEY) || '[]');
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch { return []; }
}

export function forgetRecent(path: string): void {
  localStorage.setItem(RECENT_KEY, JSON.stringify(recentFolders().filter((p) => p !== path)));
  setState({});
}

export function rememberRecent(path: string): void {
  localStorage.setItem(RECENT_KEY, JSON.stringify([path, ...recentFolders().filter((p) => p !== path)].slice(0, 10)));
}

/** Open folders of runs (File > Open Folder); [] closes them (welcome screen). */
export async function setFolders(roots: string[]): Promise<void> {
  const r = await api.setFolders(roots);
  if (roots.length) rememberRecent(roots[0]);
  const keep = state.runId;
  setState({ roots: r.roots });
  window.pwnixHost?.setRoots(r.roots);
  await loadRuns();
  const all = await api.runs({});               // is the open run still in an open folder?
  if (keep && !all.some((x) => x.id === keep)) {
    setState({ runId: null, summary: null, scope: null, scopeT: null, scopeError: null, opening: null, flow: null, marks: [], t: 0 });
  }
}

export function openPalette(q = ''): void { setState({ palette: { q } }); }
export function closePalette(): void { setState({ palette: null }); }

let toastTimer: number | undefined;
export function toast(msg: string): void {
  clearTimeout(toastTimer);
  setState({ toast: msg });
  toastTimer = window.setTimeout(() => setState({ toast: null }), 4000);
}
