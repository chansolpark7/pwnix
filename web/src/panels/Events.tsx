// Events: notable events, crash analysis, format strings, ROP, shellcode, report.
import { useState } from 'react';
import { api, type FsbView, type NotableEvent } from '../api';
import { hex, isMissing, type Int, type Missing } from '../fmt';
import { jumpT, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { Badge, Empty, KV, MissingView, NoRun, Panel, Section, Tabs, TickLink, Val } from '../components/common';
import { FlowTree } from '../components/flow';
import type { FlowNode } from '../api';

type View = 'events' | 'crash' | 'fsb' | 'rop' | 'shellcode' | 'report';

export default function EventsPanel() {
  const run = useStore((s) => s.runId);
  const [view, setView] = useState<View>('events');
  if (!run) return <Panel><NoRun /></Panel>;
  return (
    <Panel toolbar={<Tabs value={view} onChange={setView} options={[
      { id: 'events', label: 'Events' }, { id: 'crash', label: 'Crash' }, { id: 'fsb', label: 'FSB' },
      { id: 'rop', label: 'ROP' }, { id: 'shellcode', label: 'Shellcode' }, { id: 'report', label: 'Report' }]} />}>
      {view === 'events' ? <EventList key={run} run={run} /> : view === 'crash' ? <Crash key={run} run={run} /> : view === 'fsb' ? <Fsb key={run} run={run} />
        : view === 'rop' ? <Rop key={run} run={run} /> : view === 'shellcode' ? <Shellcode key={run} run={run} /> : <Report key={run} run={run} />}
    </Panel>
  );
}

function Loading({ q }: { q: { loading: boolean; error: string | null } }) {
  if (q.error) return <div className="error-line">{q.error}</div>;
  return q.loading ? <div className="loading-bar" /> : null;
}

const GROUP_KIND: Record<string, string> = { stack: 'bad', signal: 'warn', end: 'bad', mode: 'warn', syscall: 'muted', warning: 'warn' };

function describe(e: NotableEvent): React.ReactNode {
  const f = e.frame_func_sym as string | undefined;
  switch (e.type) {
    case 'ret_overwritten': return <>return address of <b>{f ?? '?'}</b> overwritten at <Val v={e.slot as Int} kind="stack" /></>;
    case 'saved_bp_overwritten': return <>saved frame pointer of <b>{f ?? '?'}</b> overwritten at <Val v={e.slot as Int} kind="stack" /></>;
    case 'canary_overwritten': return <>stack canary of <b>{f ?? '?'}</b> overwritten</>;
    case 'ret_mismatch': return <>ret to <Val v={e.to as Int} plain /> (not the caller)</>;
    case 'crash': return <>crash: {String(e.sig ?? '')}</>;
    case 'threads': return <>the program started a thread: from here only the main thread is recorded <span className="muted">(other threads' instructions and syscalls are missing)</span></>;
    case 'signal': return <>signal {String(e.sig)} {e.action ? <span className="muted">({String(e.action)})</span> : null}</>;
    case 'syscall': return <span className="mono">{String(e.name)}({(e.args as Int[] | undefined)?.map((a) => hex(a)).join(', ')}) = {hex(e.ret as Int)}</span>;
    default: return <span>{e.type.replace(/_/g, ' ')}{f ? ' in ' + f : ''}</span>;
  }
}

function EventList({ run }: { run: string }) {
  const q = useQuery(`events:${run}`, (sig) => api.events(run, sig));
  const t = useStore((s) => s.t);
  return (
    <>
      <Loading q={q} />
      {q.data && (q.data.length === 0 ? <Empty>Nothing notable: no stack overwrites, signals, mode changes or crash.</Empty> : (
        <table className="grid">
          <thead><tr><th>tick</th><th>group</th><th>event</th></tr></thead>
          <tbody>{q.data.map((e, k) => (
            <tr key={k} className={'link-row' + (e.i === t ? ' cur' : '')} onClick={() => jumpT(e.i)}>
              <td><TickLink i={e.i} /></td>
              <td><Badge kind={GROUP_KIND[e.group] ?? 'muted'}>{e.group}</Badge></td>
              <td>{describe(e)}</td>
            </tr>))}</tbody>
        </table>))}
    </>
  );
}

function Crash({ run }: { run: string }) {
  const q = useQuery(`crash:${run}`, (sig) => api.crash(run, sig));
  const c = q.data;
  if (q.loading || q.error) return <Loading q={q} />;
  if (c === null || c === undefined) return <Empty>The run did not crash.</Empty>;
  if (isMissing(c)) return <div className="pad"><MissingView m={c} /></div>;
  const accesses = (c.accesses as Record<string, unknown>[] | undefined) ?? [];
  return (
    <>
      <div className="flow-head">
        <KV k="signal"><Badge kind="bad">{String(c.signal)}</Badge></KV>
        <KV k="pc"><Val v={c.pc as Int} kind={c.pc_region as string} /> <span className="sym">{String(c.pc_sym ?? '')}</span></KV>
        <KV k="last tick"><TickLink i={c.last_tick as number} /> <span className="mono">{String(c.last_text ?? '')}</span></KV>
        {c.insn ? <KV k="instruction"><span className="mono">{String(c.insn)}</span></KV> : null}
        {c.cause ? <KV k="cause"><span className="bad-text">{String(c.cause)}</span></KV> : null}
        {c.target !== undefined ? <KV k="target"><Val v={c.target as Int} plain /></KV> : null}
      </div>
      {c.origin ? <Section title="where the bad value came from">
        {isMissing(c.origin) ? <MissingView m={c.origin as Missing} /> : <FlowTree node={c.origin as FlowNode} />}</Section> : null}
      {accesses.length > 0 && <Section title="faulting memory accesses">
        {accesses.map((a, k) => (
          <div key={k} className="pad">
            <KV k="access">{a.write ? 'write' : 'read'} {String(a.size)} B at <Val v={a.addr as Int} plain /> <span className="muted">({String(a.region)}{a.implicit ? ', stack' : ''}{a.faults ? ', faults' : ''})</span></KV>
            {a.origin && typeof a.origin === 'object' ? Object.entries(a.origin as Record<string, FlowNode | Missing>).map(([reg, o]) => (
              <div key={reg}><div className="sub-head">origin of {reg}</div>{isMissing(o) ? <MissingView m={o} /> : <FlowTree node={o} />}</div>)) : null}
          </div>))}
      </Section>}
    </>
  );
}

function Fsb({ run }: { run: string }) {
  const q = useQuery(`fsbcalls:${run}`, (sig) => api.fsbCalls(run, sig));
  const [sel, setSel] = useState<number | null>(null);
  const d = useQuery(sel !== null ? `fsb:${run}:${sel}` : null, (sig) => api.fsb(run, sel!, sig));
  if (q.loading || q.error) return <Loading q={q} />;
  const calls = q.data;
  if (!calls) return null;
  if (isMissing(calls)) return <div className="pad"><MissingView m={calls} /></div>;
  if (!calls.length) return <Empty>No printf-family calls.</Empty>;
  return (
    <>
      <div className="io-ops pad-b">
        {calls.map((c) => (
          <span key={c.i} className={'chip' + (sel === c.i ? ' on' : '')} onClick={() => { setSel(c.i); jumpT(c.i); }}>
            t={c.i} {c.name}
          </span>))}
      </div>
      <Loading q={d} />
      {sel === null ? <Empty>Pick a call to see its conversions.</Empty> : d.data ? (isMissing(d.data) ? <MissingView m={d.data} /> : <FsbDetail f={d.data} />) : null}
    </>
  );
}

function FsbDetail({ f }: { f: FsbView }) {
  return (
    <>
      <div className="flow-head">
        <KV k="call"><TickLink i={f.i} label={`t=${f.i}`} /> {f.name} = {hex(f.ret)}</KV>
        <KV k="format"><Val v={f.fmt_addr} plain /> <span className="str">"{String(f.fmt).replace(/\n/g, '\\n')}"</span></KV>
        <KV k="format from"><span className="mono">{JSON.stringify(f.fmt_loc)}</span></KV>
      </div>
      <table className="grid">
        <thead><tr><th>conv</th><th>arg</th><th>from</th><th>value</th></tr></thead>
        <tbody>{f.conversions.map((c, k) => (
          <tr key={k} className={c.conv === 'n' ? 'bad' : ''}>
            <td className="mono">{c.text}</td><td className="num">{c.arg}</td>
            <td className="mono muted">{typeof c.loc === 'object' && c.loc ? Object.entries(c.loc as Record<string, unknown>).map(([k2, v]) => `${k2}=${typeof v === 'number' || typeof v === 'bigint' ? hex(v) : String(v)}`).join(' ') : String(c.loc ?? '')}</td>
            <td>{isMissing(c.value) ? <MissingView m={c.value} /> : <Val v={c.value as Int | null} kind={c.kind as string | undefined} />}</td>
          </tr>))}</tbody>
      </table>
    </>
  );
}

function Rop({ run }: { run: string }) {
  const q = useQuery(`rop:${run}`, (sig) => api.rop(run, sig));
  if (q.loading || q.error) return <Loading q={q} />;
  const d = q.data;
  if (!d) return null;
  if (isMissing(d)) return <div className="pad"><MissingView m={d} /></div>;
  if (!d.length) return <Empty>No ROP chain executed (no ret to a non-caller).</Empty>;
  return (
    <table className="grid">
      <thead><tr><th>ticks</th><th>gadget</th><th>sp</th><th>instructions</th></tr></thead>
      <tbody>{d.map((g, k) => (
        <tr key={k} className="link-row" onClick={() => jumpT(g.start as number)}>
          <td><TickLink i={g.start as number} />{g.end !== g.start ? <span className="muted">–{String(g.end)}</span> : null}</td>
          <td><Val v={g.addr as Int} plain /> <span className="sym">{String(g.sym ?? '')}</span></td>
          <td><Val v={g.sp as Int} kind="stack" /></td>
          <td className="mono">{((g.insns as { text: string }[]) ?? []).map((x) => x.text.replace(/\s+/g, ' ')).join('; ')}</td>
        </tr>))}</tbody>
    </table>
  );
}

function Shellcode({ run }: { run: string }) {
  const q = useQuery(`shellcode:${run}`, (sig) => api.shellcode(run, sig));
  if (q.loading || q.error) return <Loading q={q} />;
  const d = q.data;
  if (!d) return null;
  if (isMissing(d)) return <div className="pad"><MissingView m={d} /></div>;
  const ticks = (d.ticks as { i: number; pc: Int; text: string }[]) ?? [];
  const regions = (d.regions as { lo: Int; hi: Int; perm: string; path: string; kind: string }[]) ?? [];
  const sys = (d.syscalls as { i: number; name: string; args: Int[]; ret: Int }[]) ?? [];
  if (!ticks.length) return <Empty>No instructions executed outside mapped code.</Empty>;
  return (
    <>
      <div className="flow-head">
        <KV k="regions">{regions.map((r, k) => <span key={k}><Val v={r.lo} kind={r.kind} />..{hex(r.hi)} {r.perm} {r.path} </span>)}</KV>
        <KV k="instructions">{String(d.count ?? ticks.length)}</KV>
      </div>
      {sys.length > 0 && <Section title="syscalls from shellcode">
        {sys.map((s) => <div key={s.i} className="mono pad"><TickLink i={s.i} label={`t=${s.i}`} /> {s.name}({s.args.map((a) => hex(a)).join(', ')}) = {hex(s.ret)}</div>)}
      </Section>}
      <Section title="executed">
        <table className="grid"><tbody>{ticks.map((x) => (
          <tr key={x.i} className="link-row" onClick={() => jumpT(x.i)}><td><TickLink i={x.i} /></td><td className="mono muted">{hex(x.pc)}</td><td className="mono">{x.text}</td></tr>))}</tbody></table>
      </Section>
    </>
  );
}

function Report({ run }: { run: string }) {
  const q = useQuery(`report:${run}`, (sig) => api.report(run, sig));
  const [copied, setCopied] = useState(false);
  if (q.loading || q.error) return <Loading q={q} />;
  return (
    <>
      <div className="search-form">
        <button onClick={() => { navigator.clipboard.writeText(q.data ?? '').then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); }); }}>
          {copied ? 'Copied' : 'Copy markdown'}</button>
      </div>
      <pre className="report">{q.data}</pre>
    </>
  );
}

