// Small shared renderers: values, missing, tick links, badges, panel shell.
import React from 'react';
import { asciiPreview, hex, isMissing, region, type Int, type Missing } from '../fmt';
import { jumpT, showMem, useStore } from '../state/store';
import { openPanel } from '../dock';

export function MissingView({ m, prefix }: { m: Missing; prefix?: string }) {
  return <span className="missing" title={m.missing}>{prefix ? prefix + ' ' : ''}{m.missing}: {m.reason}</span>;
}

/** An integer value in hex, colored by the region it points to; click → Memory. */
export function Val({ v, kind, sym, pad, plain, title }: {
  v: Int | null | undefined | Missing; kind?: string | null; sym?: string | null; pad?: number; plain?: boolean; title?: string;
}) {
  if (v === null || v === undefined) return <span className="muted">-</span>;
  if (isMissing(v)) return <MissingView m={v} />;
  const r = region(kind);
  const cls = 'mono val' + (r ? ' r-' + r : '') + (r && !plain ? ' link' : '');
  const onClick = r && !plain ? (e: React.MouseEvent) => { e.stopPropagation(); showMem(BigInt(v)); openPanel('memory'); } : undefined;
  return (
    <span className={cls} onClick={onClick} title={title ?? (r ? `${r}${sym ? ' · ' + sym : ''} — click to show in memory` : undefined)}>
      {hex(v, pad)}
    </span>
  );
}

export function Sym({ s }: { s: string | null | undefined }) {
  if (!s) return null;
  return <span className="sym">{s}</span>;
}

export function TickLink({ i, label }: { i: number | null | undefined; label?: string }) {
  const t = useStore((s) => s.t);
  if (i === null || i === undefined) return <span className="muted">-</span>;
  return (
    <span className={'tick-link' + (i === t ? ' cur' : '')} onClick={(e) => { e.stopPropagation(); jumpT(i); }}
          title={`go to t=${i}`}>
      {label ?? i}
    </span>
  );
}

export function Badge({ children, kind }: { children: React.ReactNode; kind?: string }) {
  return <span className={'badge' + (kind ? ' b-' + kind : '')}>{children}</span>;
}

export function HexStr({ h, max = 32 }: { h: string | null | undefined | Missing; max?: number }) {
  if (h === null || h === undefined) return <span className="muted">-</span>;
  if (isMissing(h)) return <MissingView m={h} />;
  const cut = h.length > max * 2;
  const shown = h.slice(0, max * 2).replace(/(..)(?!$)/g, '$1 ');
  return (
    <span className="mono" title={asciiPreview(h, 256)}>
      {shown}{cut && <span className="muted"> …(+{h.length / 2 - max})</span>}
    </span>
  );
}

export function Panel({ toolbar, children, loading, error, className }: {
  toolbar?: React.ReactNode; children?: React.ReactNode; loading?: boolean; error?: string | null; className?: string;
}) {
  return (
    <div className={'panel' + (className ? ' ' + className : '')}>
      {toolbar && <div className="toolbar">{toolbar}</div>}
      {loading && <div className="loading-bar" />}
      {error && <div className="error-line">{error}</div>}
      <div className="panel-body">{children}</div>
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** Shown by run-scoped panels when no run is open. */
export function NoRun() {
  return <Empty>No run open. Pick one in the Runs panel or the run picker above.</Empty>;
}

export function Section({ title, right, children }: { title: React.ReactNode; right?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="section">
      <div className="section-head"><span>{title}</span>{right && <span className="section-right">{right}</span>}</div>
      {children}
    </div>
  );
}

export function KV({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="kv"><span className="k">{k}</span><span className="v">{children}</span></div>;
}

export function Tabs<T extends string>({ value, options, onChange }: {
  value: T; options: { id: T; label: string }[]; onChange: (v: T) => void;
}) {
  return (
    <div className="seg">
      {options.map((o) => (
        <button key={o.id} className={o.id === value ? 'on' : ''} onClick={() => onChange(o.id)}>{o.label}</button>
      ))}
    </div>
  );
}

export function useRun() {
  return useStore((s) => s.runId);
}
