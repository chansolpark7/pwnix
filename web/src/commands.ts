// Commands: every action of the UI is one command with a title, a menu, default keys and the
// right-click targets it applies to. Menus, context menus, the palette and the keyboard all
// read this one list; users can rebind keys (Keyboard Shortcuts panel, stored in localStorage).
import { useSyncExternalStore } from 'react';
import { api } from './api';
import { hex, hexToBytes, isMissing } from './fmt';
import { host, isApp } from './host';
import {
  closePalette, enterCall, getState, historyBack, historyFwd, jumpT, leaveCall, navTo, openFlow, openPalette, stepOut,
  setFolders, setT, setTheme, showMem, stepOver, toast,
} from './state/store';
import { activePanelId, closeActiveTab, cycleTab, focusInput, hasDock, openPanel, PANEL_META, resetLayout, type PanelId } from './dock';
import { addVariable } from './state/variables';
import { continueTo, findAddr, findLine, toggleAddr, toggleLine } from './state/breakpoints';

// --------------------------------------------------------------- targets --
/** What a right-click (or a key) acts on. */
export interface Ctx {
  kind?: 'tick' | 'addr' | 'reg' | 'line' | 'code';
  file?: string;           // source line (recorded path)
  line?: number;
  tick?: number;           // trace line
  pc?: bigint;
  child?: number | null;   // tick a call on that line enters
  addr?: bigint;           // memory byte / stack slot / string
  size?: number;
  reg?: string;
  value?: bigint | null;   // register value
  text?: string;           // something to copy (instruction, string)
}

export type MenuName = 'File' | 'Edit' | 'View' | 'Go' | 'Run' | 'Help';
export const MENUS: MenuName[] = ['File', 'Edit', 'View', 'Go', 'Run', 'Help'];

export interface Command {
  id: string;
  title: string;
  menu?: MenuName;
  group?: string;                       // menu section (a separator between sections)
  keys?: string[];                      // default key bindings, e.g. "Shift+F12"
  targets?: NonNullable<Ctx['kind']>[]; // shown in the context menu of these targets
  needsRun?: boolean;                   // only with a run open
  appOnly?: boolean;                    // only in the desktop app
  when?: (c: Ctx) => boolean;           // also needed for the command to apply
  label?: (c: Ctx) => string;           // title in a context menu
  run: (c: Ctx) => unknown;
}

// ------------------------------------------------------------- helpers --
async function copy(text: string): Promise<void> {
  try { await navigator.clipboard.writeText(text); toast(`copied ${text.length > 40 ? text.slice(0, 40) + '…' : text}`); }
  catch { toast('clipboard not available'); }
}

function curAddr(c: Ctx): bigint | null {
  if (c.addr !== undefined) return c.addr;
  if (c.kind === 'reg' && c.value !== undefined) return c.value;
  if (c.pc !== undefined) return c.pc;
  return getState().selAddr;
}

async function openFolderDialog(): Promise<void> {
  let p: string | null;
  if (host) p = await host.openFolder();
  else p = window.prompt('Folder with runs (full path on the machine running the analyzer):', getState().roots?.[0] ?? '');
  if (!p) return;
  try { await setFolders([p]); } catch (e) { toast(String((e as Error).message || e)); }
}

async function readPtr(addr: bigint): Promise<bigint | null> {
  const st = getState();
  if (!st.runId || !st.summary) return null;
  const w = st.summary.w;
  const m = await api.mem(st.runId, st.t, addr, w);
  const bytes = hexToBytes(m.hex);
  if (bytes.length < w) return null;
  if (m.known !== null && !hexToBytes(m.known).slice(0, w).every((x) => x)) return null;   // some byte unknown
  let v = 0n;
  for (let j = w - 1; j >= 0; j--) v = (v << 8n) | BigInt(bytes[j]);
  return v;
}

async function lineStep(d: 1 | -1, into: boolean): Promise<void> {
  const st = getState();
  const r = await api.sourceStep(st.runId!, st.t, d, into);
  if (r.t === st.t) toast('no other source line this way');
  else jumpT(r.t);
}

async function lineGoto(c: Ctx, d: 1 | -1): Promise<void> {
  const st = getState();
  const r = await api.sourceGoto(st.runId!, c.file!, c.line!, st.t, d);
  if (r.t == null) toast(`line ${c.line} does not run ${d > 0 ? 'again after' : 'before'} t=${st.t}`);
  else jumpT(r.t);
}

/** "main+0x1a" for an instruction, or its address when no symbol covers it. */
async function codeLabel(pc: bigint): Promise<string> {
  const st = getState();
  try {
    const r = await api.sym(st.runId!, pc, st.t);
    if (typeof r.sym === 'string' && r.sym) return r.sym;
  } catch { /* plain address */ }
  return hex(pc);
}

/** F9 / right-click: the breakpoint on a source line or an instruction. With no target (a key
 *  press) it is the current position: the instruction when the Assembly tab is in front,
 *  else the source line at t (the instruction when the code has no line information). */
async function toggleBp(c: Ctx): Promise<void> {
  if (c.kind === 'line' && c.file && c.line) { toggleLine(c.file, c.line); return; }
  const st = getState();
  if (c.pc !== undefined) {
    if (findAddr(c.pc)) { toggleAddr(c.pc); return; }
    const of = await api.sourceOf(st.runId!, c.pc).catch(() => null);
    toggleAddr(c.pc, await codeLabel(c.pc), of?.file && of.line ? { file: of.file, line: of.line } : undefined);
    return;
  }
  const pos = await api.sourceAt(st.runId!, st.t);
  if (activePanelId() !== 'asm' && pos.file && pos.line) { toggleLine(pos.file, pos.line, pos.name); return; }
  if (pos.pc == null) { toast('no instruction at this tick'); return; }
  const pc = BigInt(pos.pc);
  if (findAddr(pc)) { toggleAddr(pc); return; }
  toggleAddr(pc, await codeLabel(pc), pos.file && pos.line ? { file: pos.file, line: pos.line } : undefined);
}

/** The loaded scope is not (yet) the one of t: a command using it fetches it first. */
function scopeLags(): boolean {
  const st = getState();
  return st.scopeT !== st.t;
}

function flowLoc(c: Ctx): string | null {
  if (c.kind === 'reg' && c.reg) return c.reg;
  const a = curAddr(c);
  if (a === null) return null;
  return `[${hex(a)}:${c.size ?? getState().summary?.w ?? 8}]`;
}

// ------------------------------------------------------------ commands --
function build(): Command[] {
  const C: Command[] = [
    // File
    { id: 'file.openFolder', title: 'Open Folder…', menu: 'File', group: 'open', keys: ['Ctrl+O'], run: openFolderDialog },
    { id: 'file.openRun', title: 'Open Run…', menu: 'File', group: 'open', keys: ['Ctrl+P'],
      when: () => !!getState().roots?.length, run: () => openPalette('run ') },
    { id: 'file.closeFolder', title: 'Close Folder', menu: 'File', group: 'close', when: () => !!getState().roots?.length,
      run: () => setFolders([]).catch((e) => toast(String(e.message || e))) },
    { id: 'file.restartServer', title: 'Restart Server', menu: 'File', group: 'app', appOnly: true, run: () => host!.restartServer() },
    { id: 'file.showLog', title: 'Show Server Log', menu: 'File', group: 'app', appOnly: true, run: () => host!.showLog() },
    { id: 'file.exit', title: 'Exit', menu: 'File', group: 'exit', appOnly: true, run: () => host!.quit() },

    // Edit
    { id: 'edit.copyAddress', title: 'Copy Address', menu: 'Edit', group: 'copy', keys: ['Ctrl+Shift+C'], targets: ['tick', 'addr', 'reg', 'code'],
      when: (c) => curAddr(c) !== null, label: (c) => `Copy Address ${hex(curAddr(c)!)}`, run: (c) => copy(hex(curAddr(c)!)) },
    { id: 'edit.copyText', title: 'Copy Text', menu: 'Edit', group: 'copy', targets: ['tick', 'addr', 'code'], when: (c) => !!c.text,
      run: (c) => copy(c.text!) },
    { id: 'edit.copyTick', title: 'Copy Tick Number', menu: 'Edit', group: 'copy', targets: ['tick'], needsRun: true,
      run: (c) => copy(String(c.tick ?? getState().t)) },
    { id: 'edit.palette', title: 'Command Palette…', menu: 'Edit', group: 'find', keys: ['Ctrl+K', 'Ctrl+Shift+P', 'F1'],
      run: () => (getState().palette ? closePalette() : openPalette('')) },
    { id: 'edit.find', title: 'Search Memory Data…', menu: 'Edit', group: 'find', keys: ['Ctrl+F'], needsRun: true,
      run: () => { openPanel('search'); focusInput('search'); } },
    { id: 'edit.keys', title: 'Keyboard Shortcuts', menu: 'Edit', group: 'prefs', keys: ['Ctrl+Alt+K'], run: () => openPanel('keys') },
    { id: 'edit.theme', title: 'Toggle Light / Dark Theme', menu: 'Edit', group: 'prefs',
      run: () => setTheme(getState().theme === 'dark' ? 'light' : 'dark') },

    // View
    { id: 'view.strings', title: 'Strings', menu: 'View', group: 'windows', keys: ['Shift+F12'], needsRun: true, run: () => openPanel('strings') },
    ...PANEL_META.filter((p) => p.id !== 'strings' && p.id !== 'keys').map((p, k): Command => ({
      id: 'view.panel.' + p.id, title: p.title, menu: 'View', group: 'panels', keys: k < 9 ? [`Alt+${k + 1}`] : undefined,
      run: () => openPanel(p.id as PanelId),
    })),
    { id: 'view.openTab', title: 'Open Tab…', menu: 'View', group: 'tabs', keys: ['Ctrl+T'], when: () => hasDock(),
      run: () => openPalette('tab ') },
    { id: 'view.closeTab', title: 'Close Tab', menu: 'View', group: 'tabs', keys: ['Ctrl+W'], when: () => hasDock(),
      run: () => closeActiveTab() },
    { id: 'view.nextTab', title: 'Next Tab', menu: 'View', group: 'tabs', keys: ['Ctrl+Tab'], when: () => hasDock(),
      run: () => cycleTab(1) },
    { id: 'view.prevTab', title: 'Previous Tab', menu: 'View', group: 'tabs', keys: ['Ctrl+Shift+Tab'], when: () => hasDock(),
      run: () => cycleTab(-1) },
    { id: 'view.resetLayout', title: 'Reset Layout', menu: 'View', group: 'layout', run: () => resetLayout() },
    { id: 'view.zoomIn', title: 'Zoom In', menu: 'View', group: 'zoom', appOnly: true, keys: ['Ctrl+='], run: () => host!.zoom(0.5) },
    { id: 'view.zoomOut', title: 'Zoom Out', menu: 'View', group: 'zoom', appOnly: true, keys: ['Ctrl+-'], run: () => host!.zoom(-0.5) },
    { id: 'view.zoomReset', title: 'Actual Size', menu: 'View', group: 'zoom', appOnly: true, keys: ['Ctrl+0'], run: () => host!.zoom(null) },
    { id: 'view.reload', title: 'Reload Window', menu: 'View', group: 'dev', appOnly: true, keys: ['Ctrl+R'], run: () => host!.reload() },
    { id: 'view.devtools', title: 'Developer Tools', menu: 'View', group: 'dev', appOnly: true, keys: ['Ctrl+Shift+I'], run: () => host!.toggleDevTools() },

    // Go
    { id: 'go.tickBox', title: 'Go to Tick…', menu: 'Go', group: 'jump', keys: ['T'], needsRun: true, run: () => focusInput('tick') },
    { id: 'go.goto', title: 'Go to Symbol…', menu: 'Go', group: 'jump', keys: ['G'], needsRun: true, run: () => openPalette(':') },
    { id: 'go.memBox', title: 'Go to Address in Memory…', menu: 'Go', group: 'jump', keys: ['M'], needsRun: true,
      run: () => { openPanel('memory'); focusInput('memory'); } },
    { id: 'go.back', title: 'Back', menu: 'Go', group: 'history', keys: ['Alt+Left'], needsRun: true, run: historyBack },
    { id: 'go.forward', title: 'Forward', menu: 'Go', group: 'history', keys: ['Alt+Right'], needsRun: true, run: historyFwd },
    { id: 'go.start', title: 'Start of Record', menu: 'Go', group: 'ends', keys: ['Home'], needsRun: true, run: () => jumpT(0) },
    { id: 'go.end', title: 'End of Record', menu: 'Go', group: 'ends', keys: ['End'], needsRun: true, run: () => jumpT(getState().summary?.n ?? 0) },
    { id: 'go.nextCall', title: 'Next Call', menu: 'Go', group: 'calls', keys: ['N', 'Shift+Right'], needsRun: true, run: () => navTo('next', 'call') },
    { id: 'go.prevCall', title: 'Previous Call', menu: 'Go', group: 'calls', keys: ['P', 'Shift+Left'], needsRun: true, run: () => navTo('prev', 'call') },
    { id: 'go.nextSyscall', title: 'Next Syscall', menu: 'Go', group: 'calls', keys: ['Ctrl+Right'], needsRun: true, run: () => navTo('next', 'syscall') },
    { id: 'go.prevSyscall', title: 'Previous Syscall', menu: 'Go', group: 'calls', keys: ['Ctrl+Left'], needsRun: true, run: () => navTo('prev', 'syscall') },
    { id: 'go.tick', title: 'Go to This Tick', group: 'jump', targets: ['tick'], needsRun: true, when: (c) => c.tick !== undefined,
      run: (c) => jumpT(c.tick!) },
    { id: 'go.memory', title: 'Show in Memory', menu: 'Go', group: 'where', targets: ['tick', 'addr', 'reg', 'code'], needsRun: true,
      when: (c) => curAddr(c) !== null, label: (c) => `Show ${hex(curAddr(c)!)} in Memory`,
      run: (c) => { showMem(curAddr(c)!); openPanel('memory'); } },
    { id: 'view.addVariable', title: 'Add to Variables', menu: 'Go', group: 'where', targets: ['addr'], needsRun: true,
      when: (c) => curAddr(c) !== null, label: (c) => `Add ${hex(curAddr(c)!)} to Variables`,
      run: (c) => { addVariable({ expr: hex(curAddr(c)!) }); openPanel('variables'); } },
    { id: 'go.followPointer', title: 'Follow Pointer', menu: 'Go', group: 'where', keys: ['F'], targets: ['addr'], needsRun: true,
      when: (c) => curAddr(c) !== null,
      run: async (c) => {
        const v = await readPtr(curAddr(c)!);
        if (v === null) { toast('pointer value unknown'); return; }
        showMem(v); openPanel('memory');
      } },
    { id: 'go.writer', title: 'Go to Last Writer', menu: 'Go', group: 'where', keys: ['W'], targets: ['addr'], needsRun: true,
      when: (c) => curAddr(c) !== null,
      run: async (c) => {
        const st = getState();
        const w = await api.writer(st.runId!, st.t, curAddr(c)!);
        if (w.tick === null || w.tick === undefined) { toast(`no writer: ${w.source}`); return; }
        jumpT(w.tick);
      } },
    { id: 'go.nextExec', title: 'Next Execution of This Address', group: 'where', targets: ['tick', 'code'], needsRun: true,
      when: (c) => c.pc !== undefined,
      run: async (c) => {
        const st = getState();
        const r = await api.find(st.runId!, { at: hex(c.pc!), t0: (c.tick ?? st.t) + 1 });
        if (isMissing(r) || !r.length) { toast('not executed again'); return; }
        jumpT(r[0].i);
      } },
    { id: 'go.prevExec', title: 'Previous Execution of This Address', group: 'where', targets: ['tick', 'code'], needsRun: true,
      when: (c) => c.pc !== undefined,
      run: async (c) => {
        const st = getState();
        const r = await api.find(st.runId!, { at: hex(c.pc!), t0: 0, t1: c.tick ?? st.t, last: true });
        if (isMissing(r) || !r.length) { toast('not executed before'); return; }
        jumpT(r[r.length - 1].i);
      } },
    { id: 'go.origin', title: 'Value Origin', menu: 'Go', group: 'flow', keys: ['O'], targets: ['addr', 'reg'], needsRun: true,
      when: (c) => flowLoc(c) !== null,
      run: (c) => { openFlow({ type: 'back', t: getState().t, loc: flowLoc(c)! }); openPanel('flow'); } },
    { id: 'go.uses', title: 'Value Uses', menu: 'Go', group: 'flow', keys: ['U'], targets: ['addr', 'reg'], needsRun: true,
      when: (c) => flowLoc(c) !== null,
      run: (c) => { openFlow({ type: 'fwd', t: getState().t, loc: flowLoc(c)! }); openPanel('flow'); } },

    // Run (moving the time cursor)
    { id: 'run.stepOver', title: 'Next Line (Step Over)', menu: 'Run', group: 'line', keys: ['J', 'Down', 'F10'], needsRun: true, run: () => stepOver(1) },
    { id: 'run.stepOverBack', title: 'Previous Line', menu: 'Run', group: 'line', keys: ['K', 'Up', 'Shift+F10'], needsRun: true, run: () => stepOver(-1) },
    { id: 'run.stepInto', title: 'Next Tick (Step Into)', menu: 'Run', group: 'tick', keys: ['L', 'Right', 'F11'], needsRun: true, run: () => setT(getState().t + 1) },
    { id: 'run.stepBack', title: 'Previous Tick', menu: 'Run', group: 'tick', keys: ['H', 'Left'], needsRun: true, run: () => setT(getState().t - 1) },
    { id: 'run.enterCall', title: 'Enter Call on This Line', menu: 'Run', group: 'call', keys: ['Enter'], targets: ['tick'], needsRun: true,
      when: (c) => c.kind === 'tick' ? c.child != null : scopeLags() || !!getState().scope?.child,
      run: (c) => (c.kind === 'tick' && c.child != null ? jumpT(c.child) : enterCall()) },
    { id: 'run.leaveCall', title: 'Back to Caller', menu: 'Run', group: 'call', keys: ['Escape'], needsRun: true,
      when: () => scopeLags() || getState().scope?.parent_t != null, run: () => leaveCall() },
    { id: 'run.stepOut', title: 'Run to Return (Step Out)', menu: 'Run', group: 'call', keys: ['Shift+F11'], needsRun: true,
      when: () => scopeLags() || getState().scope?.return_t != null, run: () => stepOut() },

    // source lines
    { id: 'run.lineNext', title: 'Next Source Line', menu: 'Run', group: 'source', keys: ['F8', 'Ctrl+Down'], needsRun: true,
      run: () => lineStep(1, false) },
    { id: 'run.linePrev', title: 'Previous Source Line', menu: 'Run', group: 'source', keys: ['Shift+F8', 'Ctrl+Up'], needsRun: true,
      run: () => lineStep(-1, false) },
    { id: 'run.lineInto', title: 'Next Source Line, Into Calls', menu: 'Run', group: 'source', keys: ['F7'], needsRun: true,
      run: () => lineStep(1, true) },
    { id: 'go.lineNext', title: 'Run to This Line (Next Time It Runs)', group: 'jump', targets: ['line'], needsRun: true,
      when: (c) => !!c.file && !!c.line, run: (c) => lineGoto(c, 1) },
    { id: 'go.linePrev', title: 'Previous Time This Line Ran', group: 'jump', targets: ['line'], needsRun: true,
      when: (c) => !!c.file && !!c.line, run: (c) => lineGoto(c, -1) },
    // breakpoints
    { id: 'run.fromStart', title: 'Run from Start (to the First Breakpoint)', menu: 'Run', group: 'bp', keys: ['R'], needsRun: true,
      run: () => continueTo('start') },
    { id: 'run.continue', title: 'Continue (Next Breakpoint)', menu: 'Run', group: 'bp', keys: ['C'], needsRun: true,
      run: () => continueTo('next') },
    { id: 'run.continueBack', title: 'Reverse Continue (Previous Breakpoint)', menu: 'Run', group: 'bp', keys: ['Shift+C'], needsRun: true,
      run: () => continueTo('prev') },
    { id: 'run.toggleBreakpoint', title: 'Toggle Breakpoint', menu: 'Run', group: 'bp', keys: ['F9'], targets: ['line', 'code'], needsRun: true,
      when: (c) => c.kind !== 'line' || (!!c.file && !!c.line),
      label: (c) => ((c.kind === 'line' && c.file && c.line && findLine(c.file, c.line)) || (c.kind === 'code' && c.pc !== undefined && findAddr(c.pc))
        ? 'Remove Breakpoint' : 'Set Breakpoint'),
      run: (c) => toggleBp(c) },
    { id: 'view.breakpoints', title: 'Breakpoints', menu: 'Run', group: 'bp', needsRun: true, run: () => openPanel('breakpoints') },

    { id: 'edit.copyLine', title: 'Copy Line', group: 'copy', targets: ['line'], when: (c) => c.text !== undefined,
      run: (c) => copy(c.text!.trim()) },

    // Help
    { id: 'help.keys', title: 'Keyboard Shortcuts', menu: 'Help', group: 'help', run: () => openPanel('keys') },
    { id: 'help.about', title: 'About Pwnix Analyzer', menu: 'Help', group: 'about',
      run: () => toast('Pwnix Analyzer — record once, analyze offline. POSTECH software vulnerability course') },
  ];
  return C;
}

export const COMMANDS: Command[] = build();
const byId = new Map(COMMANDS.map((c) => [c.id, c]));
export function command(id: string): Command | undefined { return byId.get(id); }

/** Can the command run now (with this target)? */
export function applies(c: Command, ctx: Ctx = {}): boolean {
  if (c.appOnly && !isApp) return false;
  if (c.needsRun && !getState().runId) return false;
  if (c.when && !c.when(ctx)) return false;
  return true;
}

export async function runCommand(c: Command, ctx: Ctx = {}): Promise<void> {
  if (!applies(c, ctx)) return;
  try { await c.run(ctx); } catch (e) { toast(String((e as Error).message || e)); }
}

// ------------------------------------------------------------ key names --
const KEY_NAMES: Record<string, string> = {
  ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right', ' ': 'Space', Esc: 'Escape',
  '+': '=', Del: 'Delete',
};

/** "Ctrl+Shift+F12" for a key event, or null for a lone modifier. Letters and digits come from
 *  the physical key, so bindings work with a Korean (or any) input method active. */
export function keyOf(e: KeyboardEvent): string | null {
  if (['Control', 'Shift', 'Alt', 'Meta', 'Process', 'Dead', 'HangulMode', 'HanjaMode'].includes(e.key)) return null;
  let k: string;
  if (/^Key[A-Z]$/.test(e.code)) k = e.code.slice(3);
  else if (/^Digit\d$/.test(e.code)) k = e.code.slice(5);
  else if (e.code === 'Equal') k = '=';
  else if (e.code === 'Minus') k = '-';
  else k = KEY_NAMES[e.key] ?? (e.key.length === 1 ? e.key.toUpperCase() : e.key);
  return (e.ctrlKey ? 'Ctrl+' : '') + (e.altKey ? 'Alt+' : '') + (e.shiftKey ? 'Shift+' : '') + (e.metaKey ? 'Meta+' : '') + k;
}

// --------------------------------------------------------------- keymap --
const KEYS_KEY = 'pwnix.keys.v1';
type Overrides = Record<string, string[]>;
let overrides: Overrides = load();
const keyListeners = new Set<() => void>();
let keymap = compute();

function load(): Overrides {
  try {
    const v = JSON.parse(localStorage.getItem(KEYS_KEY) || '{}');
    if (!v || typeof v !== 'object' || Array.isArray(v)) return {};
    // keep only well-formed entries: an old or hand-edited value must not break every start
    const out: Record<string, string[]> = {};
    for (const [id, ks] of Object.entries(v)) {
      if (Array.isArray(ks)) out[id] = ks.filter((k): k is string => typeof k === 'string');
    }
    return out;
  } catch { return {}; }
}

function compute(): Map<string, string[]> {
  const m = new Map<string, string[]>();
  for (const c of COMMANDS) m.set(c.id, overrides[c.id] ?? c.keys ?? []);
  return m;
}

export function keysOf(id: string): string[] { return keymap.get(id) ?? []; }
export function isCustom(id: string): boolean { return id in overrides; }

/** Set a command's keys ([] = none), or null for its defaults. */
export function setKeys(id: string, keys: string[] | null): void {
  if (keys === null) delete overrides[id]; else overrides[id] = keys;
  localStorage.setItem(KEYS_KEY, JSON.stringify(overrides));
  keymap = compute();
  keyListeners.forEach((l) => l());
}

export function resetAllKeys(): void {
  overrides = {};
  localStorage.removeItem(KEYS_KEY);
  keymap = compute();
  keyListeners.forEach((l) => l());
}

/** Commands bound to a key (more than one: they conflict; the first that applies runs). */
export function commandsForKey(key: string): Command[] {
  return COMMANDS.filter((c) => keysOf(c.id).includes(key));
}

let version = 0;
keyListeners.add(() => { version++; });
export function useKeymap(): number {
  return useSyncExternalStore((l) => { keyListeners.add(l); return () => keyListeners.delete(l); }, () => version);
}

// ------------------------------------------------------------- dispatch --
const TEXT_KEYS = new Set(['C', 'V', 'X', 'A', 'Z', 'Y', 'Left', 'Right', 'Up', 'Down', 'Home', 'End', 'Backspace', 'Delete']);

/** Global keydown: run the command bound to the key. In a text field only Ctrl/Alt/F-key
 *  bindings fire (and not the editing ones), so typing works. */
export function onKeyDown(e: KeyboardEvent): void {
  if (recording) return;
  const k = keyOf(e);
  if (!k) return;
  const el = e.target as HTMLElement | null;
  // checkboxes, radios and buttons take no text: the shortcut keys keep working after clicking one
  const NOT_TEXT = ['checkbox', 'radio', 'button', 'submit', 'reset', 'range', 'color', 'file'];
  const typing = !!el && ((el.tagName === 'INPUT' && !NOT_TEXT.includes((el as HTMLInputElement).type))
    || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);
  // Enter or Space on a button or link reached with Tab presses it; it is not a shortcut. A
  // button clicked with the mouse keeps focus without :focus-visible, and Enter stays a shortcut
  const pressable = !!el && el.matches(':focus-visible') && (el.tagName === 'BUTTON' || (el.tagName === 'A' && el.hasAttribute('href'))
    || el.getAttribute('role') === 'button' || (el.tagName === 'INPUT' && NOT_TEXT.includes((el as HTMLInputElement).type)));
  if (pressable && (e.key === 'Enter' || e.key === ' ') && !(e.ctrlKey || e.altKey || e.metaKey)) return;
  if (typing) {
    const base = k.split('+').pop()!;
    const fkey = /^F\d+$/.test(base);
    if (!fkey && !(e.ctrlKey || e.altKey || e.metaKey)) return;
    if (!fkey && TEXT_KEYS.has(base) && !e.altKey) return;
  }
  if (getState().palette && k !== 'Ctrl+K' && k !== 'F1' && k !== 'Ctrl+Shift+P') return;   // the palette has the keys
  for (const c of commandsForKey(k)) {
    if (applies(c, {})) {
      e.preventDefault();
      e.stopPropagation();
      runCommand(c, {});
      return;
    }
  }
}

// the Keyboard Shortcuts panel records the next key without running anything
let recording = false;
export function setRecording(on: boolean): void { recording = on; }

// ---------------------------------------------------------- context menu --
export interface MenuState { x: number; y: number; ctx: Ctx }
let menuState: MenuState | null = null;
const menuListeners = new Set<() => void>();

export function showContextMenu(e: { clientX: number; clientY: number; preventDefault: () => void; stopPropagation: () => void }, ctx: Ctx): void {
  e.preventDefault();
  e.stopPropagation();
  menuState = { x: e.clientX, y: e.clientY, ctx };
  menuListeners.forEach((l) => l());
}

export function closeContextMenu(): void {
  if (!menuState) return;
  menuState = null;
  menuListeners.forEach((l) => l());
}

export function useContextMenu(): MenuState | null {
  return useSyncExternalStore((l) => { menuListeners.add(l); return () => menuListeners.delete(l); }, () => menuState);
}

/** Commands for a right-click target, in menu sections. */
export function contextCommands(ctx: Ctx): Command[][] {
  const out: Command[][] = [];
  let cur: Command[] = [];
  let group: string | undefined;
  for (const c of COMMANDS) {
    if (!ctx.kind || !c.targets?.includes(ctx.kind) || !applies(c, ctx)) continue;
    if (cur.length && c.group !== group) { out.push(cur); cur = []; }
    group = c.group;
    cur.push(c);
  }
  if (cur.length) out.push(cur);
  // the jump/where/flow sections first, then editing
  return out.sort((a, b) => rank(a[0]) - rank(b[0]));
}

function rank(c: Command): number {
  const order = ['bp', 'call', 'jump', 'where', 'flow', 'copy'];
  const k = order.indexOf(c.group ?? '');
  return k < 0 ? 99 : k;
}

/** Commands of a top menu, in sections. */
export function menuCommands(menu: MenuName): Command[][] {
  const out: Command[][] = [];
  let cur: Command[] = [];
  let group: string | undefined;
  for (const c of COMMANDS) {
    if (c.menu !== menu || (c.appOnly && !isApp)) continue;
    if (cur.length && c.group !== group) { out.push(cur); cur = []; }
    group = c.group;
    cur.push(c);
  }
  if (cur.length) out.push(cur);
  return out;
}

