// I/O at t: per stream what was consumed / produced so far vs still pending, FILE buffers.
// Hover a byte: the read / write that moved it; double-click: go to that tick. Drag over bytes
// (hex or text column; Shift+click extends) to select: Ctrl+C copies as shown where the drag
// started, the bar under the stream has more formats (as in Memory).
import { api, type FileBuf, type IoStream } from '../api';
import { useEffect, useRef, useState } from 'react';
import { asciiOf, formatBytes, hex, hexToBytes, isMissing, type CopyFmt } from '../fmt';
import { jumpT, toast, useStore } from '../state/store';
import { activePanelId } from '../dock';
import { useQuery } from '../state/query';
import { Badge, Empty, KV, MissingView, NoRun, Panel, Section, Val } from '../components/common';

const STREAM_NAME: Record<number, string> = { 0: 'stdin', 1: 'stdout', 2: 'stderr' };

export default function IOPanel() {
  const run = useStore((s) => s.runId);
  const t = useStore((s) => s.t);
  const q = useQuery(run ? `io:${run}:${t}` : null, (sig) => api.io(run!, t, sig), { delay: 30 });
  // one drag selection for the whole panel: which stream, anchor and focus offsets, start column
  const [sel, setSel] = useState<Sel | null>(null);
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => { setSel(null); }, [run]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!sel || !(e.ctrlKey || e.metaKey) || e.code !== 'KeyC' || e.shiftKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)) return;
      if (activePanelId() !== 'io' && !body.current?.matches(':hover')) return;
      const s = q.data?.streams.find((x) => streamKey(x) === sel.key);
      if (!s) return;
      e.preventDefault();
      copyBytes(s, sel, sel.side === 'text' ? 'text' : 'spaced');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });
  if (!run) return <Panel><NoRun /></Panel>;
  const d = q.data;
  return (
    <Panel loading={q.loading} error={q.error} toolbar={<>
      <span className="title">I/O at t = {t}</span>
      <span className="legend-inline"><span className="io-done">done</span><span className="io-pending">pending</span></span>
      {d?.stdin_kind && <span className="muted">stdin is a {d.stdin_kind}</span>}
    </>}>
      {!d ? null : (
        <div ref={body} className={q.stale ? 'stale' : ''}>
          {d.streams.length === 0 && <Empty>No reads or writes recorded.</Empty>}
          {d.streams.map((s) => <StreamView key={streamKey(s)} s={s} sel={sel?.key === streamKey(s) ? sel : null} setSel={setSel} />)}
          {d.files && Object.keys(d.files).length > 0 && (
            <Section title="FILE buffers (stdio)">
              <table className="grid">
                <thead><tr><th>fd</th><th>FILE</th><th>mode</th><th>buffer</th><th>pending</th><th>pointers</th></tr></thead>
                <tbody>{Object.entries(d.files).map(([fd, f]) => <FileRow key={fd} fd={fd} f={f} />)}</tbody>
              </table>
              {d.stdin_program_consumed != null && (
                <div className="foot muted">
                  program consumed {d.stdin_program_consumed} byte(s) of stdin through stdio
                  {d.stdin_buffer_matches_stream === false ? ' · buffer does NOT match the stream' : ''}
                </div>)}
            </Section>)}
          {d.exploit && (d.exploit.sent > 0 || d.exploit.received > 0) && (
            <Section title="exploit side (io.log)">
              <KV k="sent">{d.exploit.sent} B <span className="mono muted">{d.exploit.sent_hex.slice(0, 96)}</span></KV>
              <KV k="received">{d.exploit.received} B <span className="mono muted">{d.exploit.received_hex.slice(0, 96)}</span></KV>
            </Section>)}
        </div>
      )}
    </Panel>
  );
}

type Sel = { key: string; a: number; b: number; side: 'hex' | 'text' };
const streamKey = (s: IoStream) => `${s.fd}:${s.dir}`;
const MAX_ROWS = 64;

async function copyBytes(s: IoStream, sel: Sel, fmt: CopyFmt) {
  const lo = Math.min(sel.a, sel.b), hi = Math.max(sel.a, sel.b);
  const text = formatBytes(hexToBytes(s.data).slice(lo, hi + 1), fmt);
  try { await navigator.clipboard.writeText(text); toast(`copied ${hi - lo + 1} byte${hi > lo ? 's' : ''}`); }
  catch { toast('clipboard not available'); }
}

function StreamView({ s, sel, setSel }: { s: IoStream; sel: Sel | null; setSel: (f: (p: Sel | null) => Sel | null) => void }) {
  const bytes = hexToBytes(s.data);
  const rows = Math.ceil(bytes.length / 16);
  const name = STREAM_NAME[s.fd] ?? `fd ${s.fd}`;
  const key = streamKey(s);
  const dragging = useRef(false);
  useEffect(() => {
    const up = () => { dragging.current = false; };
    window.addEventListener('mouseup', up);
    return () => window.removeEventListener('mouseup', up);
  }, []);
  const opAt = (o: number) => s.ops.find((x) => x.off <= o && o < x.off + x.size);
  const tipOf = (o: number) => {
    const x = opAt(o);
    return x ? `offset ${o}: ${x.name}(${x.fd}, ${hex(x.addr)}, ${x.req}) = ${x.ret} at t=${x.i} (double-click: go there)` : `offset ${o}`;
  };
  const go = (o: number) => { const x = opAt(o); if (x) jumpT(x.i); };
  const lo = sel ? Math.min(sel.a, sel.b) : -1, hi = sel ? Math.max(sel.a, sel.b) : -2;
  const down = (o: number, side: 'hex' | 'text') => (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    e.preventDefault();
    dragging.current = true;
    setSel((p) => (e.shiftKey && p && p.key === key ? { ...p, b: o } : { key, a: o, b: o, side }));
  };
  const enter = (o: number) => () => { if (dragging.current) setSel((p) => (p && p.key === key ? { ...p, b: o } : p)); };
  const hand = (o: number, side: 'hex' | 'text') => ({
    title: tipOf(o), onMouseDown: down(o, side), onMouseEnter: enter(o), onDoubleClick: () => go(o),
  });
  return (
    <Section title={<>{name} <Badge kind={s.dir === 'in' ? 'in' : 'out'}>{s.dir}</Badge> <span className="muted">{s.dir === 'in' ? 'read' : 'written'} {s.done} / {s.total} B by t</span></>}>
      <div className="hex small">
        {Array.from({ length: Math.min(rows, MAX_ROWS) }, (_, r) => {
          const cells: JSX.Element[] = [];
          const asc: JSX.Element[] = [];
          for (let j = 0; j < 16 && r * 16 + j < bytes.length; j++) {
            const o = r * 16 + j;
            const cls = (o < s.done ? 'io-done' : 'io-pending') + (o >= lo && o <= hi ? ' rsel' : '');
            cells.push(<span key={j} className={'b ' + cls + (j === 8 ? ' gap' : '')} {...hand(o, 'hex')}>{bytes[o].toString(16).padStart(2, '0')}</span>);
            asc.push(<span key={j} className={'a ' + cls} {...hand(o, 'text')}>{asciiOf(bytes[o])}</span>);
          }
          return <div className="hrow" key={r}><span className="haddr">{(r * 16).toString(16).padStart(6, '0')}</span><span className="hbytes">{cells}</span><span className="hascii">{asc}</span></div>;
        })}
        {rows > MAX_ROWS && <div className="muted">… {bytes.length - MAX_ROWS * 16} more bytes not shown (clear the selection to copy the whole stream)</div>}
      </div>
      <div className="byte-info range-bar">
        {sel ? <>
          <span className="mono">[{lo}:{hi + 1})</span>
          <span className="muted">{hi - lo + 1} bytes</span>
        </> : <span className="muted">drag over bytes to select</span>}
        <span className="sep" />
        <span className="muted">copy{sel ? '' : ' all'}:</span>
        {(['spaced', 'hex', 'text', 'py'] as CopyFmt[]).map((f) => (
          <button key={f} onClick={() => copyBytes(s, sel ?? { key, a: 0, b: bytes.length - 1, side: 'hex' }, f)}
                  disabled={!bytes.length}>{{ spaced: 'hex bytes', hex: 'hex', text: 'text', py: 'python bytes' }[f]}</button>))}
        <span className="grow" />
        {sel && <button className="ghost" onClick={() => setSel(() => null)} title="clear the selection">×</button>}
      </div>
    </Section>
  );
}

function FileRow({ fd, f }: { fd: string; f: FileBuf | { missing: string; reason: string } }) {
  if (isMissing(f)) return <tr><td>{fd}</td><td colSpan={5}><MissingView m={f} /></td></tr>;
  const ptrs = Object.entries(f).filter(([k]) => /_(ptr|end|base)$/.test(k) && !k.startsWith('buf_'));
  return (
    <tr>
      <td>{STREAM_NAME[Number(fd)] ?? fd}</td>
      <td><Val v={f.addr} kind="libc" /></td>
      <td>{f.mode}{f.allocated ? '' : <span className="muted"> (no buffer)</span>}</td>
      <td className="mono">{f.allocated ? <><Val v={f.buf_base} kind="heap" plain />..{hex(f.buf_end)}</> : '-'}</td>
      <td className="mono">{f.pending_len ? <>{f.pending_len} B <span className="str">"{Array.from(hexToBytes(f.pending)).map(asciiOf).join('')}"</span></> : <span className="muted">empty</span>}</td>
      <td className="mono muted">{ptrs.map(([k, v]) => `${k}=${hex(v as number)}`).join(' ')}</td>
    </tr>
  );
}

