// Shell: title bar (menus), tool bar (run picker, time cursor), dockview workspace or the welcome
// screen, status bar; command palette and context menu on top.
import { useEffect, useRef, useState } from 'react';
import { DockviewReact, themeDark, themeLight, type DockviewReadyEvent } from 'dockview-react';
import { api, hasToken, onTiming } from './api';
import { hex, REGIONS } from './fmt';
import {
  getState, rememberRecent, historyBack, historyFwd, jumpT, loadRuns, openFlow, openRun, setState,
  toast, useStore,
} from './state/store';
import { useQuery } from './state/query';
import { defaultLayout, restoreLayout, saveLayout, setDock } from './dock';
import { PANELS } from './panels';
import { CommandPalette } from './components/Palette';
import { ContextMenu } from './components/ContextMenu';
import { TitleBar } from './components/TitleBar';
import { Welcome } from './components/Welcome';
import { command, keysOf, onKeyDown, runCommand, useKeymap } from './commands';
import { host } from './host';
import { sourceDirs } from './panels/Source';

export default function App() {
  const theme = useStore((s) => s.theme);
  const roots = useStore((s) => s.roots);

  useEffect(() => onTiming((timing) => setState({ timing })), []);
  useEffect(() => { host?.setTheme(theme); }, [theme]);
  useEffect(() => {
    if (!hasToken()) return;
    const dirs = sourceDirs();
    if (dirs.length) api.setSourceDirs(dirs).catch(() => undefined);
    api.folders().then(async (f) => {
      setState({ roots: f.roots });
      if (!f.roots.length) return;                        // welcome screen: File > Open Folder
      rememberRecent(f.roots[0]);
      await loadRuns();
      const runs = await api.runs({});
      const fromHash = /run=([\w.-]+)/.exec(location.hash)?.[1];
      const tHash = /[#&]t=(\d+)/.exec(location.hash)?.[1];
      const id = fromHash || localStorage.getItem('pwnix.lastRun');
      if (id && runs.some((r) => r.id === id)) {
        openRun(id, fromHash && tHash ? parseInt(tHash, 10) : undefined).then(() => {
          // optional deep link to an operand's value flow: #run=<id>&t=<t>&op=<tick>:<operand index>
          const op = /[#&]op=(\d+):(\d+)/.exec(location.hash);
          if (op && getState().runId === id) openFlow({ type: 'operand', i: +op[1], k: +op[2], label: '' });
        });
      }
    }).catch((e) => toast(String(e.message || e)));
  }, []);

  // every key goes through the command registry (rebindable)
  useEffect(() => {
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);
  // the browser's own menu only where text is edited
  useEffect(() => {
    const f = (e: MouseEvent) => {
      const el = e.target as HTMLElement;
      if (!(el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)) e.preventDefault();
    };
    window.addEventListener('contextmenu', f);
    return () => window.removeEventListener('contextmenu', f);
  }, []);

  const onReady = (e: DockviewReadyEvent) => {
    setDock(e.api);
    if (!restoreLayout(e.api)) defaultLayout(e.api);
    let timer: number | undefined;
    e.api.onDidLayoutChange(() => { clearTimeout(timer); timer = window.setTimeout(() => saveLayout(e.api), 300); });
  };

  if (!hasToken()) {
    return (
      <div className={'app ' + theme}>
        <div className="no-token">
          <h1>pwnix analyzer</h1>
          <p>No access token. Open the URL printed by <code>pwnix ui</code> (it ends with <code>?token=…</code>).</p>
        </div>
      </div>);
  }

  return (
    <div className={'app ' + theme}>
      <TitleBar />
      {roots === null ? <div className="dock" /> : roots.length === 0 ? <Welcome /> : <>
        <TopBar />
        <Dock onReady={onReady} theme={theme} />
      </>}
      <StatusBar />
      <CommandPalette />
      <ContextMenu />
    </div>
  );
}

function Dock({ onReady, theme }: { onReady: (e: DockviewReadyEvent) => void; theme: 'dark' | 'light' }) {
  useEffect(() => () => setDock(null), []);      // closing the folder unmounts the panels
  return (
    <div className="dock">
      <DockviewReact components={PANELS} onReady={onReady} theme={theme === 'dark' ? themeDark : themeLight} />
    </div>);
}

function tip(what: string, id: string): string {
  const k = keysOf(id);
  return k.length ? `${what} (${k.join(', ')})` : what;
}

// the buttons go through the commands, like their keys: an error shows as a toast
function run(id: string) {
  const c = command(id);
  if (c) void runCommand(c);
}

function TopBar() {
  useKeymap();
  const runs = useStore((s) => s.runs);
  const runId = useStore((s) => s.runId);
  const opening = useStore((s) => s.opening);
  const t = useStore((s) => s.t);
  const n = useStore((s) => s.summary?.n ?? 0);
  const back = useStore((s) => s.back.length);
  const fwd = useStore((s) => s.fwd.length);
  const [tIn, setTIn] = useState(String(t));
  const tRef = useRef<HTMLInputElement>(null);
  useEffect(() => setTIn(String(t)), [t]);
  const dis = !runId;
  return (
    <div className="topbar">
      <select className="run-picker" value={opening?.id ?? runId ?? ''} onChange={(e) => e.target.value && openRun(e.target.value)}>
        <option value="">open a run…</option>
        {runs.map((r) => <option key={r.id} value={r.id}>{r.id} · {r.binary} · {r.reason ?? '?'}{r.sig ? ' ' + r.sig : ''}{r.notes.name ? ' · ' + r.notes.name : ''}</option>)}
      </select>
      <span className="tb-group">
        <button disabled={dis} onClick={() => jumpT(0)} title={tip("start", "go.start")}>|◀</button>
        <button disabled={dis} onClick={() => run('go.prevCall')} title={tip("previous call", "go.prevCall")}>◀◀</button>
        <button disabled={dis} onClick={() => run('run.stepOverBack')} title={tip("previous line of this function", "run.stepOverBack")}>◀</button>
        <form onSubmit={(e) => { e.preventDefault(); const s = tIn.trim(); if (/^\d+$/.test(s)) jumpT(parseInt(s, 10)); else if (s) toast(`not a tick: ${s}`); tRef.current?.blur(); }}>
          <span className="tlabel">t</span>
          <input ref={tRef} data-focus="tick" className="mono t-input" value={tIn} disabled={dis} onChange={(e) => setTIn(e.target.value)}
                 onBlur={() => setTIn(String(getState().t))} title={tip("time cursor: state before tick t", "go.tickBox")} />
          <span className="muted mono">/ {n}</span>
        </form>
        <button disabled={dis} onClick={() => run('run.stepOver')} title={tip("next line of this function, over calls", "run.stepOver")}>▶</button>
        <button disabled={dis} onClick={() => run('go.nextCall')} title={tip("next call", "go.nextCall")}>▶▶</button>
        <button disabled={dis} onClick={() => jumpT(n)} title={tip("end", "go.end")}>▶|</button>
      </span>
      <span className="tb-group">
        <button disabled={dis} onClick={() => run('run.enterCall')} title={tip("into the call on this line", "run.enterCall")}>⤵</button>
        <button disabled={dis} onClick={() => run('run.leaveCall')} title={tip("back to the caller", "run.leaveCall")}>⤴</button>
      </span>
      <span className="tb-group">
        <button disabled={!back} onClick={historyBack} title={tip("back in jump history", "go.back")}>↶</button>
        <button disabled={!fwd} onClick={historyFwd} title={tip("forward in jump history", "go.forward")}>↷</button>
      </span>
    </div>
  );
}

function StatusBar() {
  const sum = useStore((s) => s.summary);
  const runId = useStore((s) => s.runId);
  const t = useStore((s) => s.t);
  const timing = useStore((s) => s.timing);
  const pending = useStore((s) => s.pending);
  const msg = useStore((s) => s.toast);
  const n = sum?.n ?? 0;
  const tick = useQuery(runId && t < n ? `tick1:${runId}:${t}` : null, (sig) => api.ticks(runId!, t, t + 1, sig), { delay: 40 });
  const row = tick.data?.[0];
  return (
    <div className="statusbar">
      {sum ? <>
        <span className="sb-item mono">{sum.id}</span>
        <span className="sb-item">{sum.info.binary}</span>
        <span className="sb-item">{sum.arch}</span>
        <span className="sb-item mono">t {t} / {n}</span>
        <span className="sb-item mono sb-tick">{t >= n ? 'end of record' : row ? `${hex(row.pc)}  ${row.sym ?? ''}  ${row.text}` : ''}</span>
      </> : <span className="sb-item">no run open</span>}
      <span className="grow" />
      {msg && <span className="sb-item sb-toast">{msg}</span>}
      {pending > 0 && <span className="sb-item busy">loading {pending}</span>}
      {timing && <span className="sb-item mono" title={timing.path}>server {timing.server?.toFixed(1) ?? '?'} ms · total {timing.total.toFixed(0)} ms</span>}
      <span className="sb-item legend">{REGIONS.map((r) => <span key={r} className={'lg r-' + r}><i />{r}</span>)}
        <span className="lg chg-lg"><i />changed</span><span className="lg unk-lg">??</span></span>
    </div>
  );
}
