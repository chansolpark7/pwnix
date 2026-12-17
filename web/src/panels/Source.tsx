// Source (DWARF line tables): the C source of the instruction at the time cursor, the line
// highlighted (lines that never ran are dimmed), and moving by lines. Click a line number: next time it
// runs (Shift: the previous time); click the margin left of it (or F9): a breakpoint (a small ring:
// breakpoints on instructions of the line, set in Assembly); right-click for more.
import { useEffect, useMemo, useRef, useState } from 'react';
import { api, type SourceFile } from '../api';
import { hex } from '../fmt';
import { getState, jumpT, toast, useStore } from '../state/store';
import { invalidate, useQuery } from '../state/query';
import { runCommand, command, keysOf, showContextMenu, useKeymap } from '../commands';
import { host } from '../host';
import { Empty, NoRun, Panel } from '../components/common';
import { highlightC } from '../highlight';
import { addrBpsOnLine, findLine, toggleLine, useBps } from '../state/breakpoints';

export default function SourcePanel() {
  const run = useStore((s) => s.runId);
  if (!run) return <Panel><NoRun /></Panel>;
  return <SourceView key={run} run={run} />;
}

function SourceView({ run }: { run: string }) {
  const t = useStore((s) => s.t);
  useKeymap();
  const pos = useQuery(`srcat:${run}:${t}`, (sig) => api.sourceAt(run, t, sig), { delay: 10 });
  const files = useQuery(`srcfiles:${run}`, (sig) => api.sourceFiles(run, sig));
  const [pinned, setPinned] = useState<string | null>(null);   // a file picked by hand (not following t)
  const [last, setLast] = useState<string | null>(null);       // last file the cursor was in
  useEffect(() => { if (pos.data?.file) setLast(pos.data.file); }, [pos.data?.file]);
  const file = pinned ?? pos.data?.file ?? last ?? files.data?.find((f) => f.local)?.file ?? null;
  const src = useQuery(file ? `srcfile:${run}:${file}` : null, (sig) => api.sourceFile(run, file!, sig));
  const curLine = pos.data && pos.data.file === file ? pos.data.line : null;

  const tip = (what: string, id: string) => { const k = keysOf(id); return k.length ? `${what} (${k.join(', ')})` : what; };
  const btn = (id: string, label: string, what: string) => (
    <button className="ghost" title={tip(what, id)} onClick={() => runCommand(command(id)!)}>{label}</button>);

  return (
    <Panel loading={pos.loading || src.loading} error={pos.error || src.error} className="source" toolbar={<>
      <select value={file ?? ''} onChange={(e) => setPinned(e.target.value || null)} title="source file" style={{ maxWidth: 220 }}>
        {!file && <option value="">no source</option>}
        {(files.data ?? []).map((f) => (
          <option key={f.file} value={f.file}>{f.name}{f.local ? '' : ' (not found)'} · {f.binary}</option>))}
      </select>
      {pinned && <button className="ghost" onClick={() => setPinned(null)} title="follow the time cursor again">follow</button>}
      <span className="seg">
        {btn('run.continueBack', '◀◀', 'previous breakpoint')}
        {btn('run.continue', '▶▶', 'next breakpoint')}
      </span>
      <span className="seg">
        {btn('run.linePrev', '◀', 'previous source line')}
        {btn('run.lineNext', '▶', 'next source line, over calls')}
        {btn('run.lineInto', '⤵', 'next source line, into calls')}
      </span>
      <span className="muted src-where">
        {pos.data?.line ? <>{pos.data.func} · {pos.data.name}:{pos.data.line}</>
          : pos.data ? <>{pos.data.func ?? (pos.data.pc != null ? hex(pos.data.pc) : '')} · {pos.data.reason}</> : null}
      </span>
    </>}>
      {files.data && files.data.length === 0 && <Empty>No line information: the program was built without -g (debug info).</Empty>}
      {src.data && <SourceText run={run} f={src.data} cur={curLine} onProvided={() => { invalidate(`srcfile:${run}:`); invalidate(`srcfiles:${run}`); src.reload(); files.reload(); }} />}
    </Panel>
  );
}

function SourceText({ run, f, cur, onProvided }: { run: string; f: SourceFile; cur: number | null; onProvided: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  useBps();
  const code = useMemo(() => new Set(f.code), [f.code]);
  const plain = useMemo(() => (f.lines ? f.lines.map(esc) : null), [f.lines]);
  const [colored, setColored] = useState<{ of: string[]; html: string[] } | null>(null);
  useEffect(() => {
    const lines = f.lines;
    if (!lines) return;
    let live = true;
    highlightC(lines).then((h) => { if (live) setColored({ of: lines, html: h }); }, () => {});
    return () => { live = false; };
  }, [f.lines]);
  const html = colored && colored.of === f.lines ? colored.html : plain;

  useEffect(() => {
    if (cur == null || !box.current) return;
    const el = box.current.querySelector(`[data-line="${cur}"]`) as HTMLElement | null;
    if (!el) return;
    const b = box.current.getBoundingClientRect(), r = el.getBoundingClientRect();
    if (r.top < b.top + 20 || r.bottom > b.bottom - 20) box.current.scrollTop += r.top - b.top - b.height / 3;
  }, [cur, f.file]);

  const pick = async (line: number, d: 1 | -1) => {
    const st = getState();
    const r = await api.sourcePick(run, f.file, line, st.t, d);
    if (r.t == null) { toast(`line ${line} never runs`); return; }
    if (r.wrapped) toast(d > 0 ? `line ${line}: back to its first run in ${r.call ?? 'the recording'}`
                               : `line ${line}: to its last run in ${r.call ?? 'the recording'}`);
    jumpT(r.t);
  };

  if (!f.lines) {
    return (
      <div className="pad src-missing">
        <p>{f.reason}</p>
        <p className="muted mono">{f.file}</p>
        <button onClick={async () => {
          const p = host ? await host.openFile(`Source file for ${f.name}`) : window.prompt(`Local path of ${f.name}:`, '');
          if (!p) return;
          try { await api.sourceProvide(run, f.file, p); onProvided(); } catch (e) { toast(String((e as Error).message || e)); }
        }}>Choose {f.name}…</button>
        {' '}
        <button onClick={async () => {
          const p = host ? await host.openFolder() : window.prompt('Folder with the sources:', '');
          if (!p) return;
          const dirs = [p, ...sourceDirs().filter((d) => d !== p)];
          localStorage.setItem('pwnix.sourceDirs', JSON.stringify(dirs));
          try { await api.setSourceDirs(dirs); onProvided(); } catch (e) { toast(String((e as Error).message || e)); }
        }}>Add source folder…</button>
        <p className="muted">{f.code.length} lines of this file have code.</p>
      </div>);
  }
  return (
    <div className="src-box mono" ref={box}>
      {html!.map((h, k) => {
        const n = k + 1;
        const hits = f.hits[String(n)] ?? 0;
        const has = code.has(n);
        const bp = has ? findLine(f.file, n) : undefined;
        const ins = has && !bp ? addrBpsOnLine(f.file, n) : [];
        return (
          <div key={n} data-line={n}
               className={'src-line' + (n === cur ? ' cur' : '') + (has ? ' code' : '') + (has && !hits ? ' cold' : '')}
               onDoubleClick={() => has && pick(n, 1)}
               onContextMenu={(e) => showContextMenu(e, { kind: 'line', file: f.file, line: n, text: f.lines![k] })}>
            <span className={'bp-gutter' + (bp ? (bp.on ? ' on' : ' off') : ins.length ? ' insn' : '') + (has ? '' : ' none')}
                  title={bp ? `breakpoint ${bp.label} (click: remove)`
                    : ins.length ? `breakpoints on instructions of this line: ${ins.map((b) => b.label).join(', ')}\nclick: a breakpoint on the whole line`
                    : has ? 'set a breakpoint' : undefined}
                  onClick={() => has && toggleLine(f.file, n, f.name)}>
              {ins.length > 1 && <span className="bp-n">{ins.length}</span>}
            </span>
            <span className={'src-no' + (has ? ' link' : '')} title={has ? 'first run of this line in the current call; again: its next run (Shift: previous)' : undefined}
                  onClick={(e) => has && pick(n, e.shiftKey ? -1 : 1)}>{n}</span>
            <span className="src-text" dangerouslySetInnerHTML={{ __html: h || ' ' }} />
          </div>);
      })}
    </div>
  );
}

export function sourceDirs(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem('pwnix.sourceDirs') || '[]');
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch { return []; }
}

function esc(s: string): string { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
