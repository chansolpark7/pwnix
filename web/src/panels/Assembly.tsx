// Assembly: the function running at t as static code in address order (from the binary), with
// branch arrows, how often each instruction ran (in this call / in the whole run) and source
// lines. Click an instruction: the next time it runs (Shift: the previous); click the margin
// (or F9) for a breakpoint there, the margin of a source row for a breakpoint on that line (a small
// dot marks the instruction it stops at, as gdb places it); C / Shift+C: next / previous hit.
import { useEffect, useMemo, useRef } from 'react';
import { api, type Listing, type ListingInsn } from '../api';
import { big, hex, isMissing } from '../fmt';
import { useQuery } from '../state/query';
import { getState, jumpT, toast, useStore } from '../state/store';
import { findAddr, findLine, toggleAddr, toggleLine, type Bp } from '../state/breakpoints';
import { useBps } from '../state/breakpoints';
import { MissingView, NoRun, Panel } from '../components/common';
import { command, keysOf, runCommand, showContextMenu, useKeymap } from '../commands';

const ROW_H = 18;
const BP_W = 14;

function tip(what: string, id: string): string { const k = keysOf(id); return k.length ? `${what} (${k.join(', ')})` : what; }

type LRow = { kind: 'src'; file: string; src?: string; line: number; stops: boolean } | { kind: 'insn'; x: ListingInsn };   // stops: a line breakpoint stops in this part
const LANE_W = 9;

export default function AssemblyPanel() {
  const run = useStore((s) => s.runId);
  if (!run) return <Panel><NoRun /></Panel>;
  return <ListingView key={run} run={run} />;
}

function ListingView({ run }: { run: string }) {
  const t = useStore((s) => s.t);
  useBps();                       // re-render when breakpoints change
  useKeymap();
  const q = useQuery(`listing:${run}:${t}`, (sig) => api.listing(run, t, sig), { delay: 15 });
  const box = useRef<HTMLDivElement>(null);
  const L = q.data && !isMissing(q.data) ? q.data as Listing : null;
  const srcPath = L?.insns.find((x) => x.src)?.src ?? null;
  const src = useQuery(srcPath ? `srcfile:${run}:${srcPath}` : null, (sig) => api.sourceFile(run, srcPath!, sig));

  const rows = useMemo<LRow[]>(() => {
    if (!L) return [];
    const out: LRow[] = [];
    let last = '';
    let head: Extract<LRow, { kind: 'src' }> | null = null;
    for (const x of L.insns) {
      const k = x.line ? `${x.file}:${x.line}` : '';
      if (k && k !== last) { head = { kind: 'src', file: x.file!, src: x.src, line: x.line!, stops: false }; out.push(head); }
      if (k) last = k;
      if (x.line_bp && head) head.stops = true;
      out.push({ kind: 'insn', x });
    }
    return out;
  }, [L]);

  // branch arrows: rows of source and target, lanes assigned shortest first
  const arrows = useMemo(() => {
    if (!L) return { list: [] as Arrow[], lanes: 0 };
    const rowOf = new Map<string, number>();
    rows.forEach((r, k) => { if (r.kind === 'insn') rowOf.set(String(r.x.addr), k); });
    const list: Arrow[] = [];
    rows.forEach((r, k) => {
      if (r.kind !== 'insn' || (r.x.kind !== 'jcc' && r.x.kind !== 'jmp') || r.x.target === undefined) return;
      const to = rowOf.get(String(r.x.target));
      if (to === undefined) return;
      list.push({ from: k, to, x: r.x, lane: 0 });
    });
    list.sort((a, b) => Math.abs(a.to - a.from) - Math.abs(b.to - b.from));
    const used: [number, number][][] = [];
    for (const a of list) {
      const lo = Math.min(a.from, a.to), hi = Math.max(a.from, a.to);
      let lane = 0;
      while (used[lane]?.some(([x, y]) => !(hi < x || lo > y))) lane++;
      (used[lane] ??= []).push([lo, hi]);
      a.lane = lane;
    }
    return { list, lanes: Math.min(used.length, 10) };
  }, [rows, L]);

  const pc = L?.pc != null ? String(L.pc) : null;
  const curRow = rows.findIndex((r) => r.kind === 'insn' && String(r.x.addr) === pc);
  useEffect(() => {
    const el = box.current;
    if (!el || curRow < 0) return;
    const top = curRow * ROW_H;
    if (top < el.scrollTop + ROW_H || top > el.scrollTop + el.clientHeight - 2 * ROW_H) el.scrollTop = top - el.clientHeight / 3;
  }, [curRow, L?.lo]);

  const go = async (x: ListingInsn, d: 1 | -1) => {
    const st = getState();
    const r = d > 0 ? await api.find(run, { at: hex(x.addr), t0: st.t + 1 })
      : await api.find(run, { at: hex(x.addr), t0: 0, t1: st.t, last: true });
    if (isMissing(r) || !r.length) { toast(`${hex(x.addr)} does not run ${d > 0 ? 'again after' : 'before'} t=${st.t}`); return; }
    jumpT(d > 0 ? r[0].i : r[r.length - 1].i);
  };

  const gw = arrows.lanes * LANE_W + 12 + BP_W;
  const bpAt = (x: ListingInsn) => findAddr(x.addr);
  const label = (x: ListingInsn) => L ? (big(x.addr) === big(L.lo) ? L.name : `${L.name}+${hex(big(x.addr) - big(L.lo))}`) : hex(x.addr);
  const nextPc = L?.next_pc != null ? String(L.next_pc) : null;
  return (
    <Panel loading={q.loading} error={q.error} className="trace asm">
      <div className="scope-bar">
        <span className="crumbs" title="count column: times run in this call / in the whole run · click a line: next time it runs (Shift: previous) · click the margin: breakpoint"><span className="crumb cur">{L?.name ?? ''}</span>
          {L && <span className="muted mono"> {hex(L.lo)}–{hex(L.hi)}{L.truncated ? ' (first 32 KiB)' : ''}</span>}</span>
        <span className="grow" />
        <span className="seg">
          <button className="ghost" title={tip('previous breakpoint', 'run.continueBack')} onClick={() => runCommand(command('run.continueBack')!)}>◀◀</button>
          <button className="ghost" title={tip('next breakpoint', 'run.continue')} onClick={() => runCommand(command('run.continue')!)}>▶▶</button>
        </span>
      </div>
      {q.data && isMissing(q.data) ? <div className="pad"><MissingView m={q.data} /></div> : (
        <div ref={box} className="trace-scroll listing">
          <div style={{ position: 'relative', height: rows.length * ROW_H }}>
            <svg className="arrows" width={gw} height={rows.length * ROW_H}>
              {arrows.list.filter((a) => a.lane < 10).map((a, k) => {
                const y1 = a.from * ROW_H + ROW_H / 2, y2 = a.to * ROW_H + ROW_H / 2;
                const x = gw - 6 - (a.lane + 1) * LANE_W;
                const hot = String(a.x.addr) === pc;
                const willTake = hot && nextPc === String(a.x.target);
                const ran = (a.x.taken ?? 0) > 0 || (a.x.kind === 'jmp' && (a.x.count ?? 0) > 0);
                const cls = 'arrow' + (ran ? ' ran' : '') + (hot ? (willTake || a.x.kind === 'jmp' ? ' hot' : ' hot-not') : '') +
                  (a.to < a.from ? ' back' : '');
                return (
                  <g key={k} className={cls}>
                    <path d={`M ${gw - 2} ${y1} H ${x} V ${y2} H ${gw - 4}`} />
                    <path className="head" d={`M ${gw - 7} ${y2 - 3} L ${gw - 2} ${y2} L ${gw - 7} ${y2 + 3} Z`} />
                  </g>);
              })}
            </svg>
            {rows.map((r, k) => r.kind === 'src' ? (
              <div key={k} className="lrow lsrc" style={{ top: k * ROW_H, paddingLeft: gw + 4 }}
                   onContextMenu={(e) => r.src && showContextMenu(e, { kind: 'line', file: r.src, line: r.line })}>
                {r.src && (() => {
                  const lb = findLine(r.src, r.line);
                  // a line in several parts (a for header): the dot is full only where it stops
                  return <span className={'bp-gutter' + gutterCls(lb) + (lb && !r.stops ? ' elsewhere' : '')} style={{ left: 0 }}
                               title={lb ? `breakpoint ${lb.label}${r.stops ? '' : ' (stops in another part of this line)'} (click: remove)`
                                 : `set a breakpoint on line ${r.line}`}
                               onClick={(e) => { e.stopPropagation(); toggleLine(r.src!, r.line, r.file); }} />;
                })()}
                <span className="muted">{r.file}:{r.line}</span>
                <span className="lsrc-text">{r.src === srcPath ? src.data?.lines?.[r.line - 1]?.trim() ?? '' : ''}</span>
              </div>
            ) : (
              <div key={k} className={'lrow' + (String(r.x.addr) === pc ? ' cur' : '') + (r.x.count ? '' : ' cold')}
                   style={{ top: k * ROW_H, paddingLeft: gw }}
                   onClick={(e) => go(r.x, e.shiftKey ? -1 : 1)}
                   onContextMenu={(e) => showContextMenu(e, { kind: 'code', pc: BigInt(r.x.addr), addr: BigInt(r.x.addr),
                     text: `${hex(r.x.addr)}  ${r.x.mnemonic ?? ''} ${r.x.op_str ?? ''}` })}>
                {(() => {
                  const own = bpAt(r.x);
                  const lb = !own && r.x.line_bp && r.x.src && r.x.line ? findLine(r.x.src, r.x.line) : undefined;
                  return <span className={'bp-gutter' + (own ? gutterCls(own) : lb ? ' line' + (lb.on ? '' : ' line-off') : '')} style={{ left: 0 }}
                               title={own ? `breakpoint ${own.label} (click: remove)`
                                 : lb ? `line breakpoint ${lb.label} stops here · click: a breakpoint on this instruction too` : 'set a breakpoint'}
                               onClick={(e) => {
                                 e.stopPropagation();
                                 toggleAddr(r.x.addr, own ? undefined : label(r.x), r.x.src && r.x.line ? { file: r.x.src, line: r.x.line } : undefined);
                               }} />;
                })()}
                <span className="l-addr">{hex(r.x.addr)}</span>
                <span className="l-cnt" title={`${r.x.here ?? 0} times in this call, ${r.x.count ?? 0} in the whole run`}>
                  {r.x.count ? `${r.x.here ?? 0}/${r.x.count}` : ''}
                </span>
                <span className="l-insn">
                  <span className={'mnem' + (r.x.kind === 'call' ? ' l-call' : r.x.kind === 'jcc' || r.x.kind === 'jmp' ? ' l-jmp' : '')}>
                    {(r.x.mnemonic ?? r.x.text ?? '').padEnd(7)}</span>
                  {r.x.op_str}
                  {r.x.target_sym && <span className="sym"> &lt;{r.x.target_sym}&gt;</span>}
                </span>
                {r.x.kind === 'jcc' && r.x.count ? (
                  <span className="l-br" title={`taken ${r.x.taken ?? 0} times, fell through ${r.x.fall ?? 0} times (whole run)`}>
                    <span className={r.x.taken ? 'taken' : ''}>T{r.x.taken ?? 0}</span> <span>F{r.x.fall ?? 0}</span>
                  </span>) : null}
              </div>
            ))}
          </div>
        </div>)}
    </Panel>
  );
}

interface Arrow { from: number; to: number; x: ListingInsn; lane: number }

function gutterCls(b: Bp | undefined): string { return b ? (b.on ? ' on' : ' off') : ''; }
