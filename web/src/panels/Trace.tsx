// Trace: one function call at a time (the call running at t). Calls made on a line are one
// row; Enter goes into the call, Esc back to the caller. "All ticks" shows the run flat. The same
// function as static code in address order is the Assembly panel.
import { useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { api, type ScopeInfo, type TickRow } from '../api';
import { hex } from '../fmt';
import { jumpT, openFlow, refreshScope, setState, useStore } from '../state/store';
import { openPanel } from '../dock';
import { Empty, NoRun, Panel } from '../components/common';
import { showContextMenu, type Ctx } from '../commands';

const PAGE = 500;
const ROW_H = 18;

// pages per run, kept across panel re-mounts
const pageCache = new Map<string, Map<number, TickRow[]>>();

function pagesOf(run: string) {
  let m = pageCache.get(run);
  if (!m) { m = new Map(); pageCache.set(run, m); }
  return m;
}

type Mode = 'scope' | 'flat';
let modePref: Mode = localStorage.getItem('pwnix.traceMode') === 'flat' ||
  localStorage.getItem('pwnix.traceFlat') === '1' ? 'flat' : 'scope';      // 'listing' moved to the Assembly panel

export default function TracePanel() {
  const run = useStore((s) => s.runId);
  const n = useStore((s) => s.summary?.n ?? 0);
  const sc = useStore((s) => s.scope);
  const scErr = useStore((s) => s.scopeError);
  const [mode, setMode] = useState<Mode>(modePref);
  const pick = (m: Mode) => { modePref = m; localStorage.setItem('pwnix.traceMode', m); setMode(m); };
  if (!run) return <Panel><NoRun /></Panel>;
  const sw = <ModeSwitch mode={mode} pick={pick} />;
  if (mode === 'flat') return <TraceList key={run} run={run} n={n} sw={sw} />;
  if (!sc) return <Panel error={scErr}>{scErr ? <button onClick={refreshScope}>Retry</button> : <Empty>Loading…</Empty>}</Panel>;
  return <ScopeList key={run + ':' + sc.uid} run={run} sc={sc} sw={sw} />;
}

function ModeSwitch({ mode, pick }: { mode: Mode; pick: (m: Mode) => void }) {
  const b = (m: Mode, label: string, title: string) =>
    <button className={'small' + (mode === m ? ' on' : '')} onClick={() => pick(m)} title={title}>{label}</button>;
  return (
    <span className="seg">
      {b('scope', 'Executed', 'the lines this call ran, in order (Enter / Esc: into / out of calls)')}
      {b('flat', 'All ticks', 'every tick of the run in order')}
    </span>);
}

// ------------------------------------------------------------- one function --
const scopeCache = new Map<string, Map<number, TickRow[]>>();
const SPAGE = 300;

function ScopeList({ run, sc, sw }: { run: string; sc: ScopeInfo; sw: JSX.Element }) {
  const t = useStore((s) => s.t);
  const marks = useStore((s) => s.marks);
  const markSet = useMemo(() => new Set(marks), [marks]);
  const parent = useRef<HTMLDivElement>(null);
  const head = useRef<HTMLDivElement>(null);
  const [, force] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const inflight = useRef(new Map<number, AbortController>());
  const key = run + ':' + sc.uid;
  let pages = scopeCache.get(key);
  if (!pages) { pages = new Map(); scopeCache.set(key, pages); if (scopeCache.size > 64) scopeCache.delete(scopeCache.keys().next().value!); }
  const pg = pages;

  const v = useVirtualizer({ count: sc.count, getScrollElement: () => parent.current, estimateSize: () => ROW_H, overscan: 30 });
  const items = v.getVirtualItems();
  const first = items.length ? Math.floor(items[0].index / SPAGE) : 0;
  const last = items.length ? Math.floor(items[items.length - 1].index / SPAGE) : 0;

  useEffect(() => {
    for (let p = first; p <= last; p++) {
      if (pg.has(p) || inflight.current.has(p)) continue;
      const c = new AbortController();
      inflight.current.set(p, c);
      api.scopeRows(run, sc.uid, p * SPAGE, SPAGE, c.signal).then((rows) => {
        pg.set(p, rows);
        inflight.current.delete(p);
        force((x) => x + 1);
      }, (e) => {
        inflight.current.delete(p);
        if (!c.signal.aborted) setErr(String(e.message || e));
      });
    }
  }, [first, last, run, sc.uid]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => { inflight.current.forEach((c) => c.abort()); }, []);

  // keep the cursor line in view
  const cur = sc.index;
  useEffect(() => {
    const el = parent.current;
    if (!el || cur === null) return;
    const top = cur * ROW_H;
    if (top < el.scrollTop || top + ROW_H > el.scrollTop + el.clientHeight) v.scrollToIndex(cur, { align: 'center' });
  }, [cur, sc.uid]); // eslint-disable-line react-hooks/exhaustive-deps

  const crumbs = sc.crumbs;
  return (
    <Panel error={err} className="trace">
      <div className="scope-bar">
        <span className="crumbs">
          {crumbs.map((c, k) => {
            const lastC = k === crumbs.length - 1;
            const into = crumbs[k + 1];
            return (
              <span key={c.uid + ':' + k} className="crumb-wrap">
                {k > 0 && <span className="crumb-sep">›</span>}
                <span className={'crumb' + (lastC ? ' cur' : '')}
                      title={lastC ? `ticks ${sc.lo}–${sc.hi}` : `back to the line of ${c.name} that called ${into?.name}`}
                      onClick={() => { if (!lastC && into && into.call_t !== null) jumpT(into.call_t); }}>
                  {c.name}{c.via === 'callback' ? <span className="muted"> (callback)</span> : null}
                </span>
              </span>
            );
          })}
        </span>
        <span className="grow" />
        <span className="muted scope-keys" title="↑/↓ (j/k): lines of this function · Enter: into the call · Esc: back to the caller · ←/→: one tick">
          {sc.count} lines · ↑↓ Enter Esc
        </span>
        {sw}
      </div>
      <div className="trace-head" ref={head}>
        <span className="c-i">tick</span><span className="c-pc">pc</span><span className="c-sym c-off">offset</span><span className="c-insn">instruction</span>
      </div>
      <div ref={parent} className="trace-scroll" onScroll={(e) => { if (head.current) head.current.scrollLeft = e.currentTarget.scrollLeft; }}>
        {sc.count === 0 && <Empty>No ticks of this function were recorded.</Empty>}
        <div style={{ height: v.getTotalSize(), position: 'relative' }}>
          {items.map((it) => {
            const row = pg.get(Math.floor(it.index / SPAGE))?.[it.index % SPAGE];
            return (
              <div key={it.index} className={'trow' + ((row ? row.i === t : it.index === cur) ? ' cur' : '') + (row && markSet.has(row.i) ? ' marked' : '') +
                       (row ? ' k-' + row.kind + ' m-' + row.mode : '') + (row?.child ? ' has-child' : '')}
                   style={{ transform: `translateY(${it.start}px)` }}
                   onClick={() => row && jumpT(row.i)}
                   onDoubleClick={() => row?.child && jumpT(row.child.entered)}
                   onContextMenu={(e) => row && showContextMenu(e, rowCtx(row))}>
                {row ? <Row r={row} flat={false} fn={sc.name} /> : <><span className="c-i">…</span><span className="muted">…</span></>}
              </div>
            );
          })}
        </div>
        {cur === null && t >= sc.hi && sc.return_t !== null && <div className="trace-end">returned at tick {sc.return_t} (Esc: back to the caller)</div>}
        {cur === null && sc.return_t === null && t >= sc.hi && <div className="trace-end">t = {t}: end of record (state after the last tick)</div>}
      </div>
    </Panel>
  );
}

// --------------------------------------------------------------- all ticks --
function TraceList({ run, n, sw }: { run: string; n: number; sw: JSX.Element }) {
  const t = useStore((s) => s.t);
  const marks = useStore((s) => s.marks);
  const markSet = useMemo(() => new Set(marks), [marks]);
  const parent = useRef<HTMLDivElement>(null);
  const head = useRef<HTMLDivElement>(null);
  const [, force] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const inflight = useRef(new Map<number, AbortController>());
  const pages = pagesOf(run);

  const v = useVirtualizer({ count: n, getScrollElement: () => parent.current, estimateSize: () => ROW_H, overscan: 30 });
  const items = v.getVirtualItems();
  const first = items.length ? Math.floor(items[0].index / PAGE) : 0;
  const last = items.length ? Math.floor(items[items.length - 1].index / PAGE) : 0;

  // fetch visible pages (debounced while flinging); abort pages scrolled away
  useEffect(() => {
    const want = new Set<number>();
    for (let p = first; p <= last; p++) if (!pages.has(p)) want.add(p);
    for (const [p, c] of inflight.current) if (!want.has(p) && (p < first - 1 || p > last + 1)) { c.abort(); inflight.current.delete(p); }
    if (!want.size) return;
    const timer = setTimeout(() => {
      for (const p of want) {
        if (inflight.current.has(p)) continue;
        const c = new AbortController();
        inflight.current.set(p, c);
        api.ticks(run, p * PAGE, Math.min(n, (p + 1) * PAGE), c.signal).then((rows) => {
          pages.set(p, rows);
          inflight.current.delete(p);
          force((x) => x + 1);
        }, (e) => {
          inflight.current.delete(p);
          if (!c.signal.aborted) setErr(String(e.message || e));
        });
      }
    }, 40);
    return () => clearTimeout(timer);
  }, [first, last, run, n]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => { inflight.current.forEach((c) => c.abort()); }, []);

  // keep the cursor row in view
  useEffect(() => {
    const el = parent.current;
    if (!el || n === 0) return;
    const row = Math.min(t, n - 1);
    const top = row * ROW_H;
    if (top < el.scrollTop || top + ROW_H > el.scrollTop + el.clientHeight) v.scrollToIndex(row, { align: 'center' });
  }, [t, n]); // eslint-disable-line react-hooks/exhaustive-deps

  if (n === 0) return <Panel><Empty>This run has no ticks.</Empty></Panel>;

  return (
    <Panel error={err} className="trace">
      <div className="scope-bar">
        <span className="muted">every tick of the run, in order</span>
        <span className="grow" />
        {sw}
      </div>
      <div className="trace-head" ref={head}>
        <span className="c-i">tick</span><span className="c-pc">pc</span><span className="c-sym">function</span><span className="c-insn">instruction</span>
      </div>
      <div ref={parent} className="trace-scroll" onScroll={(e) => { if (head.current) head.current.scrollLeft = e.currentTarget.scrollLeft; }}>
        <div style={{ height: v.getTotalSize(), position: 'relative' }}>
          {items.map((it) => {
            const row = pages.get(Math.floor(it.index / PAGE))?.[it.index % PAGE];
            return (
              <div key={it.index} className={'trow' + (it.index === t ? ' cur' : '') + (markSet.has(it.index) ? ' marked' : '') +
                       (row ? ' k-' + row.kind + ' m-' + row.mode : '')}
                   style={{ transform: `translateY(${it.start}px)` }} onClick={() => jumpT(it.index)}
                   onContextMenu={(e) => row && showContextMenu(e, rowCtx(row))}>
                {row ? <Row r={row} flat /> : <><span className="c-i">{it.index}</span><span className="muted">…</span></>}
              </div>
            );
          })}
        </div>
        {t >= n && <div className="trace-end">t = {n}: end of record (state after the last tick)</div>}
      </div>
    </Panel>
  );
}

function rowCtx(r: TickRow): Ctx {
  return { kind: 'tick', tick: r.i, pc: BigInt(r.pc), child: r.child?.entered ?? null,
           text: `${hex(r.pc)}  ${r.sym ?? ''}  ${r.text}` };
}

/** 'main+0x87' -> '+0x87' inside main (the function is in the breadcrumb). */
function shortSym(sym: string | null, fn?: string): string {
  if (!sym) return '';
  if (fn && sym === fn) return '+0';
  if (fn && sym.startsWith(fn + '+')) return sym.slice(fn.length);
  return sym;
}

function Row({ r, flat, fn }: { r: TickRow; flat: boolean; fn?: string }) {
  const depth = flat ? Math.min(r.depth || 0, 16) : 0;
  const ch = r.child;
  const sym = flat ? (r.sym ?? '') : shortSym(r.sym, fn);
  return (
    <>
      <span className="c-i">{r.i}</span>
      <span className="c-pc">{hex(r.pc)}</span>
      <span className={flat ? 'c-sym' : 'c-sym c-off'} style={{ paddingLeft: 4 + depth * 8 }} title={r.sym ?? ''}>{sym}</span>
      <span className="c-insn">
        {r.kind === 'step' ? <Insn r={r} /> : <CallText r={r} />}
        {r.branch && (r.branch.cond || r.branch.sym !== undefined) && (
          <span className={'br-chip' + (r.branch.taken ? ' taken' : '')}
                title={r.branch.cond ? (r.branch.taken ? `taken: to ${hex(r.branch.to)}` : 'not taken: falls through') : `to ${hex(r.branch.to)}`}>
            {r.branch.cond ? (r.branch.taken ? (r.branch.back ? '↺ taken' : '↷ taken') : '↓ not taken')
              : <>→ {r.branch.sym ?? hex(r.branch.to)}</>}
          </span>)}
        {ch && (
          <span className="child-chip" title={`Enter / double-click: into ${ch.name} (ticks ${ch.entered}–${ch.exit ?? 'end'})`}
                onClick={(e) => { e.stopPropagation(); jumpT(ch.entered); }}>
            ▸ {ch.lib ? <span className="calltext call">{ch.lib.text.replace('@plt(', '(')}</span> : <>{ch.name} <span className="muted">· {ch.ticks} ticks</span></>}
          </span>
        )}
      </span>
    </>
  );
}

function CallText({ r }: { r: TickRow }) {
  return (
    <>
      <span className={'kind-tag ' + r.kind}>{r.kind === 'syscall' ? 'sys' : r.kind}</span>
      <span className={'calltext ' + r.kind}>{r.text}</span>
    </>
  );
}

function Insn({ r }: { r: TickRow }) {
  const ops = r.operands ?? [];
  const s = r.op_str ?? '';
  const parts: JSX.Element[] = [];
  let pos = 0;
  ops.forEach((o, k) => {
    const [a, b] = o.span;
    if (a < pos || b > s.length) return;
    if (a > pos) parts.push(<span key={'g' + k}>{s.slice(pos, a)}</span>);
    parts.push(
      <span key={'o' + k} className={'operand op-' + o.kind + (o.write ? ' w' : '')}
            title={`${o.kind} operand${o.read ? ' · read' : ''}${o.write ? ' · write' : ''} — click for value flow`}
            onClick={(e) => {
              e.stopPropagation();
              jumpT(r.i);
              setState({ marks: [] });
              openFlow({ type: 'operand', i: r.i, k, label: `${r.mnemonic} ${s}` });
              openPanel('flow');
            }}>
        {s.slice(a, b)}
      </span>);
    pos = b;
  });
  if (pos < s.length) parts.push(<span key="tail">{s.slice(pos)}</span>);
  return (
    <>
      <span className="mnem">{(r.mnemonic ?? r.text).padEnd(7)}</span>
      {ops.length || s ? parts : null}
    </>
  );
}
