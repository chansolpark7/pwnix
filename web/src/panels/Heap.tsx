// Heap at t: chunks, tcache, arena bins; malloc/free history.
import { useState } from 'react';
import { api, type Bin, type HeapState } from '../api';
import { hex, isMissing, type Int } from '../fmt';
import { showMem, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { openPanel } from '../dock';
import { Badge, Empty, KV, MissingView, NoRun, Panel, Section, Tabs, TickLink, Val } from '../components/common';

export default function HeapPanel() {
  const run = useStore((s) => s.runId);
  const t = useStore((s) => s.t);
  const [view, setView] = useState<'state' | 'history'>('state');
  const q = useQuery(run && view === 'state' ? `heap:${run}:${t}` : null, (sig) => api.heap(run!, t, sig), { delay: 30 });
  if (!run) return <Panel><NoRun /></Panel>;
  return (
    <Panel loading={q.loading} error={q.error} toolbar={<>
      <Tabs value={view} onChange={setView} options={[{ id: 'state', label: `Heap at t=${t}` }, { id: 'history', label: 'malloc / free history' }]} />
    </>}>
      {view === 'history' ? <History run={run} /> : !q.data ? null : isMissing(q.data) ? <div className="pad"><MissingView m={q.data} /></div>
        : <HeapView h={q.data} stale={q.stale} />}
    </Panel>
  );
}

function mem(a: Int) { showMem(BigInt(a)); openPanel('memory'); }

function HeapView({ h, stale }: { h: HeapState; stale: boolean }) {
  return (
    <div className={stale ? 'stale' : ''}>
      <div className="flow-head">
        <KV k="glibc">{!h.version ? <span className="muted">unknown</span> : isMissing(h.version) ? <MissingView m={h.version} /> : h.version.join('.')}</KV>
        <KV k="heap"><Val v={h.heap[0]} kind="heap" /> .. <span className="mono">{hex(h.heap[1])}</span></KV>
        {h.walk_stopped && <KV k="walk"><span className="missing">stopped: {h.walk_stopped}</span></KV>}
      </div>
      <Section title={`chunks · ${h.chunks.length}`}>
        <table className="grid">
          <thead><tr><th>chunk</th><th>user</th><th>size</th><th>flags</th><th>state</th></tr></thead>
          <tbody>{h.chunks.map((c) => (
            <tr key={String(c.addr)} className={'link-row' + (c.in.length ? ' free' : '')} onClick={() => mem(c.addr)}>
              <td className="mono r-heap">{hex(c.addr)}</td>
              <td className="mono">{hex(c.user)}</td>
              <td className="num mono">{hex(c.size)}</td>
              <td className="mono muted">{c.prev_inuse ? 'P' : '-'}{c.mmapped ? 'M' : '-'}{c.non_main ? 'N' : '-'}</td>
              <td>{c.top ? <Badge kind="muted">top</Badge> : c.in.length ? c.in.map((b) => <Badge key={b} kind="free">{b}</Badge>) : <span className="muted">in use</span>}</td>
            </tr>))}</tbody>
        </table>
      </Section>
      <Section title={<>tcache {h.tcache && !isMissing(h.tcache) && <span className="muted">{h.tcache.safe_linking ? '· safe-linking' : ''}</span>}</>}>
        {!h.tcache ? <div className="muted pad">none</div> : isMissing(h.tcache) ? <div className="pad"><MissingView m={h.tcache} /></div>
          : h.tcache.bins.length ? <Bins bins={h.tcache.bins} /> : <div className="muted pad">all bins empty</div>}
      </Section>
      <Section title="arena">
        {!h.arena ? <div className="muted pad">none</div> : isMissing(h.arena) ? <div className="pad"><MissingView m={h.arena} /></div> : (
          <>
            <div className="flow-head">
              <KV k="main_arena"><Val v={h.arena.addr} kind="libc" /></KV>
              <KV k="top">{h.arena.top != null ? <Val v={h.arena.top} kind="heap" /> : <span className="muted">?</span>}</KV>
              <KV k="last_remainder">{h.arena.last_remainder != null && BigInt(h.arena.last_remainder) ? <Val v={h.arena.last_remainder} kind="heap" /> : <span className="muted">0</span>}</KV>
            </div>
            <div className="sub-head">fastbins</div>
            {h.arena.fastbins.length ? <Bins bins={h.arena.fastbins} /> : <div className="muted pad">empty</div>}
            <div className="sub-head">bins (unsorted / small / large)</div>
            {h.arena.bins.length ? <Bins bins={h.arena.bins} /> : <div className="muted pad">empty</div>}
          </>)}
      </Section>
    </div>
  );
}

function Bins({ bins }: { bins: Bin[] }) {
  return (
    <table className="grid">
      <thead><tr><th>bin</th><th>size</th><th>count</th><th>entries (head first)</th></tr></thead>
      <tbody>{bins.map((b) => (
        <tr key={`${b.kind ?? ''}${b.index}`}>
          <td className="mono">{b.kind ? `${b.kind} ` : ''}{b.index}</td>
          <td className="mono">{b.size !== undefined ? hex(b.size) : '-'}</td>
          <td className="num">{b.count ?? b.entries.length}</td>
          <td className="chain">
            {b.entries.map((e, k) => <span key={k}>{k > 0 && <span className="muted"> → </span>}<Val v={e} kind="heap" /></span>)}
            {b.stopped && <span className="bad-text"> ✕ {b.stopped}</span>}
          </td>
        </tr>))}</tbody>
    </table>
  );
}

function History({ run }: { run: string }) {
  const q = useQuery(`heaphist:${run}`, (sig) => api.heapHistory(run, sig));
  const [ptr, setPtr] = useState<string | null>(null);
  const d = q.data;
  if (!d) return null;
  if (isMissing(d)) return <div className="pad"><MissingView m={d} /></div>;
  if (!d.calls.length) return <Empty>No malloc/free calls recorded.</Empty>;
  const calls = ptr ? d.calls.filter((c) => c.ptr !== null && hex(c.ptr) === ptr) : d.calls;
  return (
    <>
      <div className="search-form">
        <select value={ptr ?? ''} onChange={(e) => setPtr(e.target.value || null)}>
          <option value="">all pointers</option>
          {Object.entries(d.by_pointer).map(([p, ticks]) => <option key={p} value={p}>{p} ({ticks.length})</option>)}
        </select>
      </div>
      <table className="grid">
        <thead><tr><th>tick</th><th>call</th><th>size</th><th>pointer</th></tr></thead>
        <tbody>{calls.map((c, k) => (
          <tr key={k}>
            <td><TickLink i={c.i} /></td><td className="mono">{c.name}</td>
            <td className="mono">{c.size !== undefined ? hex(c.size) : ''}</td>
            <td className="mono link" onClick={() => c.ptr !== null && setPtr(hex(c.ptr))}>{c.ptr !== null ? hex(c.ptr) : '-'}</td>
          </tr>))}</tbody>
      </table>
    </>
  );
}
