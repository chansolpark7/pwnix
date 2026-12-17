// Value-flow rendering: locations, values, origin trees, forward use lists.
import { useState } from 'react';
import type { FlowEvent, FlowLoc, FlowNode } from '../api';
import { asciiPreview, hex, isMissing, leHex, type Int, type Missing } from '../fmt';
import { jumpT, showMem } from '../state/store';
import { Badge, MissingView, TickLink } from './common';

const STREAMS: Record<number, string> = { 0: 'stdin', 1: 'stdout', 2: 'stderr' };

export function locText(l: FlowLoc | FlowLoc[] | null | undefined): string {
  if (!l) return '-';
  if (Array.isArray(l)) return l.map(locText).join(', ');
  switch (l.kind) {
    case 'reg': return l.reg ?? l.canon ?? 'reg';
    case 'mem': return `[${hex(l.addr ?? 0)}:${l.size ?? '?'}]`;
    case 'input': return `${STREAMS[l.fd ?? -1] ?? 'fd ' + l.fd}[${l.off}:${(l.off ?? 0) + (l.size ?? 0)})`;
    case 'imm': return 'immediate';
    default: return l.kind + (l.addr !== undefined ? ' ' + hex(l.addr) : '');
  }
}

export function Loc({ l }: { l: FlowLoc | FlowLoc[] | null | undefined }) {
  const single = l && !Array.isArray(l) ? l : null;
  const clickable = single?.kind === 'mem' && single.addr !== undefined;
  return (
    <span className={'mono loc' + (clickable ? ' link' : '')} title={clickable ? 'show in memory' : undefined}
          onClick={clickable ? (e) => { e.stopPropagation(); showMem(BigInt(single!.addr!)); } : undefined}>
      {locText(l)}
    </span>
  );
}

/** Values in flow results are little-endian byte strings (or ints). */
export function FlowValue({ v }: { v: string | Int | Missing | null | undefined }) {
  if (v === null || v === undefined) return null;
  if (isMissing(v)) return <MissingView m={v} />;
  if (typeof v !== 'string') return <span className="mono">{hex(v)}</span>;
  if (v.length <= 16) {
    const a = asciiPreview(v);
    const printable = /[\x21-\x7e]{2,}/.test(a);
    return <span className="mono">{hex(leHex(v))}{printable && <span className="str"> '{a}'</span>}</span>;
  }
  return <span className="mono" title={v}>{v.slice(0, 32)}… <span className="str">'{asciiPreview(v, 32)}'</span></span>;
}

export function EdgeBadge({ e }: { e?: string }) {
  if (!e) return null;
  return <Badge kind={'e-' + e}>{e}</Badge>;
}

export function RootSummary({ roots }: { roots: FlowNode[] }) {
  if (!roots.length) return <span className="muted">no roots</span>;
  return (
    <span className="roots">
      {roots.map((r, k) => (
        <span key={k} className="root-chip">
          <EdgeBadge e={r.root?.kind ?? r.edge} /> <Loc l={r.root ?? r.loc} />
          {r.t !== null && r.t !== undefined && <> <TickLink i={r.t} label={`t=${r.t}`} /></>}
        </span>))}
    </span>
  );
}

export function collectRoots(n: FlowNode, out: FlowNode[] = []): FlowNode[] {
  if (n.root || !n.children?.length) { if (n.edge) out.push(n); }
  n.children?.forEach((c) => collectRoots(c, out));
  return out;
}

export function collectTicks(n: FlowNode, out: number[] = []): number[] {
  if (typeof n.t === 'number') out.push(n.t);
  n.children?.forEach((c) => collectTicks(c, out));
  return out;
}

export function FlowTree({ node, depth = 0 }: { node: FlowNode; depth?: number }) {
  const [open, setOpen] = useState(depth < 12);
  const kids = node.children ?? [];
  const nodeTick = node.t;
  return (
    <div className="ftree">
      <div className={'fnode' + (node.edge === 'broken' || node.stopped ? ' broken' : '')}
           onClick={() => {
             if (typeof nodeTick === 'number') jumpT(nodeTick);
             const l = node.loc;
             if (l && !Array.isArray(l) && l.kind === 'mem' && l.addr !== undefined) showMem(BigInt(l.addr));
           }}>
        <span className="caret" onClick={(e) => { e.stopPropagation(); setOpen(!open); }}>{kids.length ? (open ? '▾' : '▸') : ' '}</span>
        {node.edge ? <EdgeBadge e={node.edge} /> : <Badge kind="muted">value</Badge>}
        <span className="ft">{typeof nodeTick === 'number' ? <TickLink i={nodeTick} label={`t=${nodeTick}`} /> : <span className="muted">-</span>}</span>
        <Loc l={node.root ?? node.loc} />
        <span className="eq">=</span>
        <FlowValue v={node.value} />
        {node.text && <span className="insn mono">{node.text}</span>}
        {node.stopped && <span className="missing">stopped: {node.stopped}</span>}
      </div>
      {open && kids.length > 0 && <div className="fkids">{kids.map((c, k) => <FlowTree key={k} node={c} depth={depth + 1} />)}</div>}
    </div>
  );
}

export function FwdList({ events }: { events: FlowEvent[] }) {
  if (!events.length) return <div className="muted pad">no later uses found</div>;
  return (
    <table className="grid">
      <thead><tr><th>tick</th><th>kind</th><th>instruction</th><th>to</th></tr></thead>
      <tbody>
        {events.map((e, k) => (
          <tr key={k} className="link-row" onClick={() => jumpT(e.t)}>
            <td><TickLink i={e.t} /></td>
            <td><EdgeBadge e={e.kind} /></td>
            <td className="mono">{e.text}{e.detail?.length ? <span className="muted"> {e.detail.join(', ')}</span> : null}</td>
            <td>{e.to.map((l, j) => <span key={j}><Loc l={l} /> </span>)}</td>
          </tr>))}
      </tbody>
    </table>
  );
}
