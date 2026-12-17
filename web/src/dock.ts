// Panel catalogue and the dockview handle (open/focus panels from anywhere).
import type { DockviewApi } from 'dockview-react';

export const PANEL_META = [
  { id: 'runs', title: 'Runs' },
  { id: 'events', title: 'Events' },
  { id: 'trace', title: 'Trace' },
  { id: 'source', title: 'Source' },
  { id: 'registers', title: 'Registers' },
  { id: 'stack', title: 'Stack' },
  { id: 'memory', title: 'Memory' },
  { id: 'io', title: 'I/O' },
  { id: 'flow', title: 'Value Flow' },
  { id: 'search', title: 'Search' },
  { id: 'heap', title: 'Heap' },
  { id: 'structs', title: 'Structs' },
  { id: 'compare', title: 'Compare' },
  { id: 'files', title: 'Files' },
  { id: 'strings', title: 'Strings' },
  { id: 'asm', title: 'Assembly' },             // after the first nine: Alt+1..9 stay as they were
  { id: 'breakpoints', title: 'Breakpoints' },
  { id: 'variables', title: 'Variables' },
  { id: 'keys', title: 'Keyboard Shortcuts' },
] as const;

export type PanelId = (typeof PANEL_META)[number]['id'];

const LAYOUT_KEY = 'pwnix.layout.v2.3';
let dock: DockviewApi | null = null;

export function setDock(api: DockviewApi | null): void { dock = api; }

/** Where a newly opened panel goes when no tab group is active: next to a sibling in its usual column. */
const HOME: Record<PanelId, { ref: PanelId[]; dir: 'within' | 'right' | 'below' | 'left' }> = {
  runs: { ref: ['events'], dir: 'within' },
  events: { ref: ['runs'], dir: 'within' },
  trace: { ref: [], dir: 'right' },
  source: { ref: ['trace'], dir: 'right' },
  asm: { ref: ['source', 'trace'], dir: 'within' },
  breakpoints: { ref: ['events', 'runs'], dir: 'within' },
  variables: { ref: ['stack', 'registers'], dir: 'within' },
  registers: { ref: ['stack'], dir: 'within' },
  stack: { ref: ['registers'], dir: 'within' },
  memory: { ref: ['io', 'flow'], dir: 'within' },
  io: { ref: ['memory', 'flow'], dir: 'within' },
  flow: { ref: ['memory', 'io'], dir: 'within' },
  search: { ref: ['runs', 'events'], dir: 'within' },
  heap: { ref: ['stack', 'registers'], dir: 'within' },
  structs: { ref: ['memory', 'io'], dir: 'within' },
  compare: { ref: ['memory', 'io'], dir: 'within' },
  files: { ref: ['runs', 'events'], dir: 'within' },
  strings: { ref: ['runs', 'events'], dir: 'within' },
  keys: { ref: ['trace'], dir: 'within' },
};

export function hasDock(): boolean { return !!dock; }

export function openPanel(id: PanelId): void {
  if (!dock) { window.dispatchEvent(new CustomEvent('pwnix:panel', { detail: id })); return; }
  const p = dock.getPanel(id);
  if (p) { p.api.setActive(); return; }
  const title = PANEL_META.find((m) => m.id === id)!.title;
  // A new tab joins the tab group you are working in, like a browser; with no active group
  // (an empty layout) it goes to its usual column instead.
  const g = dock.activeGroup;
  if (g) { dock.addPanel({ id, component: id, title, position: { referenceGroup: g, direction: 'within' } }); return; }
  const home = HOME[id];
  const ref = home.ref.find((r) => dock!.getPanel(r));
  if (ref) dock.addPanel({ id, component: id, title, position: { referencePanel: ref, direction: home.dir } });
  else dock.addPanel({ id, component: id, title });
}

/** Focus a text box marked data-focus="name" (the tick box, the Memory address box…), waiting
 *  a few frames for a panel that is just being opened; its text is selected, so typing replaces it. */
export function focusInput(name: string): void {
  let tries = 0;
  const find = () => {
    const el = document.querySelector<HTMLInputElement>(`[data-focus="${name}"]`);
    if (el && !el.disabled) { el.focus(); el.select(); return; }
    if (++tries < 20) requestAnimationFrame(find);
  };
  find();
}

// ---------------------------------------------------------------- tabs --
/** Close the active tab (Ctrl+W). */
export function closeActiveTab(): void {
  dock?.activePanel?.api.close();
}

/** Next / previous tab of the active tab group (Ctrl+Tab, Ctrl+Shift+Tab), wrapping. */
export function cycleTab(d: 1 | -1): void {
  const g = dock?.activeGroup;
  if (!g || g.panels.length < 2) return;
  const k = g.panels.findIndex((p) => p.id === g.activePanel?.id);
  g.panels[(k + d + g.panels.length) % g.panels.length].api.setActive();
}

/** The panel of the active tab (the one the keyboard works in), or null. */
export function activePanelId(): string | null { return dock?.activePanel?.id ?? null; }

export function isOpen(id: PanelId): boolean { return !!dock?.getPanel(id); }

export function defaultLayout(api: DockviewApi): void {
  api.clear();
  api.addPanel({ id: 'trace', component: 'trace', title: 'Trace' });
  api.addPanel({ id: 'runs', component: 'runs', title: 'Runs', position: { referencePanel: 'trace', direction: 'left' }, initialWidth: 240 });
  api.addPanel({ id: 'events', component: 'events', title: 'Events', position: { referencePanel: 'runs', direction: 'below' } });
  api.addPanel({ id: 'search', component: 'search', title: 'Search', position: { referencePanel: 'events', direction: 'within' }, inactive: true });
  api.addPanel({ id: 'registers', component: 'registers', title: 'Registers', position: { referencePanel: 'trace', direction: 'right' }, initialWidth: 440 });
  api.addPanel({ id: 'stack', component: 'stack', title: 'Stack', position: { referencePanel: 'registers', direction: 'below' } });
  api.addPanel({ id: 'heap', component: 'heap', title: 'Heap', position: { referencePanel: 'stack', direction: 'within' }, inactive: true });
  api.addPanel({ id: 'memory', component: 'memory', title: 'Memory', position: { referencePanel: 'trace', direction: 'below' }, initialHeight: 300 });
  api.addPanel({ id: 'io', component: 'io', title: 'I/O', position: { referencePanel: 'memory', direction: 'within' }, inactive: true });
  api.addPanel({ id: 'flow', component: 'flow', title: 'Value Flow', position: { referencePanel: 'memory', direction: 'right' }, initialWidth: 340 });
  api.addPanel({ id: 'source', component: 'source', title: 'Source', position: { referencePanel: 'trace', direction: 'right' } });
  api.addPanel({ id: 'asm', component: 'asm', title: 'Assembly', position: { referencePanel: 'source', direction: 'within' }, inactive: true });
  api.addPanel({ id: 'breakpoints', component: 'breakpoints', title: 'Breakpoints', position: { referencePanel: 'events', direction: 'within' }, inactive: true });
  api.addPanel({ id: 'variables', component: 'variables', title: 'Variables', position: { referencePanel: 'stack', direction: 'within' }, inactive: true });
  api.getPanel('runs')?.api.setActive();
  api.getPanel('trace')?.api.setActive();
}

export function saveLayout(api: DockviewApi): void {
  try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(api.toJSON())); } catch { /* quota */ }
}

export function restoreLayout(api: DockviewApi): boolean {
  const s = localStorage.getItem(LAYOUT_KEY);
  if (!s) return false;
  try { api.fromJSON(JSON.parse(s)); return api.panels.length > 0; } catch { return false; }
}

export function resetLayout(): void {
  if (!dock) return;
  localStorage.removeItem(LAYOUT_KEY);
  defaultLayout(dock);
}
