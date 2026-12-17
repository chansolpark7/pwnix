// Stack map at t: frames (innermost first) and their slots, addresses growing downward like the
// memory view: the innermost frame at the top, return addresses and callers below.
import { useState } from 'react';
import { api, type Frame, type Slot } from '../api';
import { asciiPreview, hex, isMissing, leHex, signedOff } from '../fmt';
import { showMem, useStore } from '../state/store';
import { invalidate, useQuery } from '../state/query';
import { openPanel } from '../dock';
import { Badge, MissingView, NoRun, Panel, Sym, TickLink, Val } from '../components/common';
import { showContextMenu } from '../commands';

export default function StackPanel() {
  const run = useStore((s) => s.runId);
  const t = useStore((s) => s.t);
  const q = useQuery(run ? `stack:${run}:${t}` : null, (sig) => api.stack(run!, t, sig), { delay: 20 });
  if (!run) return <Panel><NoRun /></Panel>;
  const d = q.data;
  return (
    <Panel loading={q.loading} error={q.error} toolbar={<><span className="title">frames at t = {t}</span><span className="muted">innermost first · higher addresses below</span></>}>
      {d === undefined ? null : isMissing(d) ? <MissingView m={d} /> : (
        <div className={q.stale ? 'stale' : ''}>
          {[...d].sort((a, b) => cmpBig(a.cfa, b.cfa)).map((f) => <FrameView key={`${f.index}:${f.entered}`} run={run} f={f} onRenamed={q.reload} />)}
        </div>
      )}
    </Panel>
  );
}

function cmpBig(a: unknown, b: unknown): number {
  const x = BigInt(a as bigint), y = BigInt(b as bigint);
  return x < y ? -1 : x > y ? 1 : 0;
}

function FrameView({ run, f, onRenamed }: { run: string; f: Frame; onRenamed: () => void }) {
  const lib = f.source === 'library';
  const [open, setOpen] = useState(!lib);
  return (
    <div className={'frame' + (f.ret_overwritten ? ' bad' : '')}>
      <div className="frame-head" onClick={() => setOpen(!open)}>
        <span className="caret">{open ? '▾' : '▸'}</span>
        <span className="muted">#{f.index}</span>
        <span className="fname">{f.name ?? hex(f.func)}</span>
        <span className="muted">entered <TickLink i={f.entered} /> via {f.via}</span>
        <span className="grow" />
        <span className="muted mono">cfa {hex(f.cfa)}</span>
        {lib && <Badge kind="muted">library</Badge>}
        {f.source === 'dwarf' && <Badge kind="muted">dwarf</Badge>}
      </div>
      {f.ret_overwritten && (
        <div className="frame-alert">
          return address overwritten: expected <Val v={f.ret_expected} kind="binary" plain /> now <Val v={f.ret_now} plain />
        </div>)}
      {open && f.note && <div className="frame-note muted">{f.note}</div>}
      {open && (
        <table className="grid slots">
          <thead><tr><th>cfa off</th><th>address</th><th>size</th><th>kind</th><th>name</th><th>value</th><th>annotation</th><th>writer</th></tr></thead>
          <tbody>{[...f.slots].sort((a, b) => cmpBig(a.lo, b.lo) || b.size - a.size).map((s) => <SlotRow key={`${s.cfa_off}:${s.size}:${s.kind}`} run={run} f={f} s={s} onRenamed={onRenamed} />)}</tbody>
        </table>
      )}
    </div>
  );
}

function SlotRow({ run, f, s, onRenamed }: { run: string; f: Frame; s: Slot; onRenamed: () => void }) {
  const [edit, setEdit] = useState<string | null>(null);
  const bad = (s.kind === 'ret' && f.ret_overwritten);
  const save = async () => {
    if (edit === null || !f.name) return;
    await api.setSlotName(run, { func: f.name, cfa_off: s.cfa_off, size: s.size, name: edit.trim(), type: s.type });
    setEdit(null);
    invalidate(`stack:${run}:`);
    onRenamed();
  };
  let value: JSX.Element;
  if (s.value === null || s.value === undefined) value = <span className="muted">-</span>;
  else if (isMissing(s.value)) value = <MissingView m={s.value} />;
  else if (s.size <= 8) value = <Val v={leHex(s.value)} kind={s.value_kind} sym={s.sym} />;
  else value = <span className="mono" title={s.value}>{s.value.slice(0, 32).replace(/(..)(?!$)/g, '$1 ')}{s.value.length > 32 ? ' …' : ''}</span>;
  const ascii = typeof s.value === 'string' && s.size > 8 ? asciiPreview(s.value, 32) : null;
  return (
    <tr className={'slot k-' + s.kind + (bad ? ' bad' : '')}
        onContextMenu={(e) => showContextMenu(e, { kind: 'addr', addr: BigInt(s.lo), size: s.size, text: s.name ?? undefined })}>
      <td className="num mono">{signedOff(s.cfa_off)}</td>
      <td className="mono link" onClick={() => { showMem(BigInt(s.lo)); openPanel('memory'); }}>{hex(s.lo)}</td>
      <td className="num">{s.size}</td>
      <td><Badge kind={s.kind}>{s.kind}</Badge></td>
      <td onDoubleClick={() => f.name && setEdit(s.name ?? '')} title={f.name ? 'double-click to rename (saved per program)' : undefined}>
        {edit !== null ? (
          <input autoFocus className="mono inline-edit" value={edit} onChange={(e) => setEdit(e.target.value)}
                 onKeyDown={(e) => { if (e.key === 'Enter') save(); if (e.key === 'Escape') setEdit(null); }} onBlur={() => setEdit(null)} />
        ) : <>{s.name ?? <span className="muted">-</span>}{s.type ? <span className="muted"> {s.type}</span> : null}</>}
      </td>
      <td>{value}</td>
      <td>{s.size <= 8 ? <Sym s={s.sym} /> : ascii ? <span className="str">{ascii}</span> : null}{s.access ? <span className="muted"> {s.access}{s.count ? ` ×${s.count}` : ''}</span> : null}</td>
      <td>{s.writer !== null && s.writer !== undefined ? <TickLink i={s.writer} /> : s.first !== undefined ? <TickLink i={s.first} /> : <span className="muted">-</span>}</td>
    </tr>
  );
}
