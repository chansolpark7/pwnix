// Compare the open run with another: input/output, divergence, and state at two times.
import { useEffect, useState } from 'react';
import { api, type CmpSide } from '../api';
import { isMissing } from '../fmt';
import { useStore } from '../state/store';
import { useQuery } from '../state/query';
import { Empty, HexStr, KV, MissingView, NoRun, Panel, Section, Tabs, TickLink, Val } from '../components/common';

export default function ComparePanel() {
  const run = useStore((s) => s.runId);
  const runs = useStore((s) => s.runs);
  const project = useStore((s) => s.summary?.info.project);
  const t = useStore((s) => s.t);
  const [b, setB] = useState('');
  const [mode, setMode] = useState<'runs' | 'point'>('runs');
  const [tb, setTb] = useState('');
  useEffect(() => {
    if (!run || (b && b !== run)) return;
    const same = runs.find((r) => r.id !== run && r.project === project);
    setB(same ? same.id : '');          // never the open run against itself
  }, [run, project, runs]); // eslint-disable-line react-hooks/exhaustive-deps

  const tbN = tb === '' ? t : /^\d+$/.test(tb.trim()) ? parseInt(tb, 10) : NaN;
  const cmp = useQuery(run && b && mode === 'runs' ? `cmp:${run}:${b}` : null, (sig) => api.compare(run!, b, sig));
  const pt = useQuery(run && b && mode === 'point' && !isNaN(tbN) ? `cmpp:${run}:${b}:${t}:${tbN}` : null,
    (sig) => api.comparePoint(run!, b, t, tbN, sig), { delay: 60 });
  if (!run) return <Panel><NoRun /></Panel>;

  const others = [...runs].filter((r) => r.id !== run)
    .sort((x, y) => Number(y.project === project) - Number(x.project === project));
  const q = mode === 'runs' ? cmp : pt;
  return (
    <Panel loading={q.loading} error={q.error} toolbar={<>
      <span className="muted">{run} vs</span>
      <select value={b} onChange={(e) => setB(e.target.value)}>
        <option value="">pick a run…</option>
        {others.map((r) => <option key={r.id} value={r.id}>{r.id} · {r.binary}{r.notes.name ? ' · ' + r.notes.name : ''}{r.project === project ? '' : ' (other program)'}</option>)}
      </select>
      <Tabs value={mode} onChange={setMode} options={[{ id: 'runs', label: 'Runs' }, { id: 'point', label: 'At times' }]} />
      {mode === 'point' && <><span className="muted">ta = {t}, tb =</span>
        <input className="mono" value={tb} onChange={(e) => setTb(e.target.value)} placeholder={String(t)} style={{ width: 70 }} /></>}
    </>}>
      {!b ? <Empty>Pick a second run to compare with.</Empty> : mode === 'runs' ? <RunsView d={cmp.data} /> : <PointView d={pt.data} />}
    </Panel>
  );
}

function Side({ k, s }: { k: string; s: CmpSide }) {
  return (
    <KV k={k}>
      {s.a_len} B vs {s.b_len} B · {s.first_diff === null ? <span className="muted">identical</span>
        : <>first difference at byte {s.first_diff}: <span className="mono">a {s.a_at || '-'}</span> · <span className="mono">b {s.b_at || '-'}</span></>}
    </KV>
  );
}

function RunsView({ d }: { d: Awaited<ReturnType<typeof api.compare>> | undefined }) {
  if (!d) return null;
  if (isMissing(d)) return <div className="pad"><MissingView m={d} /></div>;
  const ea = d.end.a ?? {}, eb = d.end.b ?? {};
  const endText = (e: Record<string, unknown>) => `${e.reason ?? '?'}${e.sig ? ' ' + e.sig : ''}${e.code !== null && e.code !== undefined ? ' code ' + e.code : ''} · ${e.ticks ?? '?'} ticks`;
  return (
    <>
      <div className="flow-head">
        <Side k="input" s={d.input} />
        <Side k="output" s={d.output} />
        <KV k="end">a: {endText(ea)} — b: {endText(eb)}</KV>
        {d.note && <KV k="note"><span className="muted">{d.note}</span></KV>}
      </div>
      <Section title="divergence">
        {(['control', 'data'] as const).map((k) => {
          const v = d.divergence[k];
          return (
            <KV key={k} k={k}>
              {v ? <><TickLink i={v.tick} label={`t=${v.tick}`} /> <span>{v.reason}</span>
                <div className="mono muted">a: {v.a}<br />b: {v.b}</div></> : <span className="muted">none</span>}
            </KV>);
        })}
      </Section>
    </>
  );
}

function PointView({ d }: { d: Awaited<ReturnType<typeof api.comparePoint>> | undefined }) {
  if (!d) return null;
  if (isMissing(d)) return <div className="pad"><MissingView m={d} /></div>;
  return (
    <>
      <Section title={`registers · ${d.regs.length} differ`}>
        {d.regs.length ? (
          <table className="grid"><thead><tr><th>reg</th><th>a (t={d.ta})</th><th>b (t={d.tb})</th></tr></thead>
            <tbody>{d.regs.map((r) => <tr key={r.reg}><td>{r.reg}</td><td><Val v={r.a} plain /></td><td><Val v={r.b} plain /></td></tr>)}</tbody></table>
        ) : <div className="muted pad">identical</div>}
      </Section>
      <Section title={`memory · ${d.mem.length} differing ranges`}>
        {d.mem.length ? (
          <table className="grid"><thead><tr><th>region</th><th>a addr</th><th>b addr</th><th>size</th><th>a</th><th>b</th></tr></thead>
            <tbody>{d.mem.slice(0, 500).map((m, k) => (
              <tr key={k}><td>{m.region}</td><td><Val v={m.a_addr} kind={m.region} /></td><td><Val v={m.b_addr} plain /></td>
                <td className="num">{m.size}</td><td><HexStr h={m.a} max={16} /></td><td><HexStr h={m.b} max={16} /></td></tr>))}</tbody></table>
        ) : <div className="muted pad">identical</div>}
      </Section>
    </>
  );
}
