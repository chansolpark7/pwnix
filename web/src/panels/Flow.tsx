// Value Flow: origin tree (back) and later uses (forward) of a location; operand popups from the trace.
import { useEffect, useState } from 'react';
import { api, type FlowFwd, type FlowNode, type OperandFlow } from '../api';
import { isMissing } from '../fmt';
import { getState, openFlow, setState, useStore, type FlowRequest } from '../state/store';
import { useQuery } from '../state/query';
import { Empty, KV, MissingView, NoRun, Panel, Section, TickLink } from '../components/common';
import { collectRoots, collectTicks, FlowTree, FlowValue, FwdList, Loc, RootSummary } from '../components/flow';

function keyOf(run: string, f: FlowRequest, follow: string): string {
  return f.type === 'operand' ? `op:${run}:${f.i}:${f.k}` : `flow:${run}:${f.type}:${f.t}:${f.loc}:${follow}`;
}

export default function FlowPanel() {
  const run = useStore((s) => s.runId);
  const req = useStore((s) => s.flow);
  const t = useStore((s) => s.t);
  const nMarks = useStore((s) => s.marks.length);
  const [follow, setFollow] = useState('copy');
  const [loc, setLoc] = useState('');
  useEffect(() => { if (req && req.type !== 'operand') setLoc(req.loc); }, [req]);

  // The answer carries the request it answers: while a new request loads, the previous answer
  // stays on screen (q.stale) and must be drawn as what it is (an origin tree, a use list, an
  // operand), not as the type of the new request.
  type Answer = OperandFlow | FlowNode | FlowFwd | { missing: string; reason: string };
  const q = useQuery<{ req: FlowRequest; data: Answer }>(
    run && req ? keyOf(run, req, follow) : null,
    async (sig) => {
      if (!req) throw new Error('no request');
      const data: Answer = req.type === 'operand' ? await api.operand(run!, req.i, req.k, sig)
        : req.type === 'back' ? await api.flowBack(run!, req.t, req.loc, follow, sig)
        : await api.flowFwd(run!, req.t, req.loc, follow, sig);
      return { req, data };
    });

  // highlight the ticks of this flow in the trace
  useEffect(() => {
    if (!q.data || q.stale) return;
    const { req: r, data: d } = q.data;
    if (isMissing(d)) return;
    let ticks: number[] = [];
    if (r.type === 'operand') {
      const o = d as OperandFlow;
      ticks = [...(o.chain ?? [])];
      if (o.uses && !isMissing(o.uses)) ticks.push(...(o.uses.events ?? []).map((e) => e.t));
    } else if (r.type === 'back') ticks = collectTicks(d as FlowNode);
    else ticks = ((d as FlowFwd).events ?? []).map((e) => e.t);
    setState({ marks: ticks });
  }, [q.data, q.stale]);

  if (!run) return <Panel><NoRun /></Panel>;
  const submit = (type: 'back' | 'fwd') => { if (loc.trim()) openFlow({ type, t: getState().t, loc: loc.trim() }); };
  const shown = q.data;            // the answer on screen and the request it belongs to
  const d = shown?.data;
  const dreq = shown?.req;
  return (
    <Panel loading={q.loading} error={q.error} toolbar={<>
      <form className="addr-form" onSubmit={(e) => { e.preventDefault(); submit('back'); }}>
        <input className="mono" value={loc} onChange={(e) => setLoc(e.target.value)} placeholder="rax, al, [0x7ffd1000:8]" style={{ width: 170 }} spellCheck={false} />
        <button type="submit" title={`origin of this location at t=${t}`}>← origin</button>
        <button type="button" onClick={() => submit('fwd')} title={`later uses from t=${t}`}>uses →</button>
      </form>
      <select value={follow} onChange={(e) => setFollow(e.target.value)} title="which edges to follow">
        <option value="copy">follow copies</option>
        <option value="all">follow all (incl. compute)</option>
      </select>
      {req && req.type !== 'operand' && <span className="muted">at t={req.t}</span>}
      {nMarks > 0 && <button className="ghost" onClick={() => setState({ marks: [] })}>clear marks</button>}
    </>}>
      {!req ? <Empty>Click an operand in the Trace, a register name, or a byte in Memory, or type a location above.</Empty>
        : !d || !dreq ? null : isMissing(d) ? <MissingView m={d} />
        : dreq.type === 'operand' ? <OperandView o={d as OperandFlow} label={dreq.label} />
        : dreq.type === 'back' ? <BackView n={d as FlowNode} />
        : <FwdView f={d as FlowFwd} />}
    </Panel>
  );
}

function BackView({ n }: { n: FlowNode }) {
  const roots = collectRoots(n);
  return (
    <>
      <div className="flow-head">
        <KV k="location"><Loc l={n.loc} /> at <TickLink i={n.t} label={`t=${n.t}`} /></KV>
        <KV k="value"><FlowValue v={n.value} /></KV>
        <KV k="roots"><RootSummary roots={roots} /></KV>
      </div>
      <Section title={`origin tree${n.nodes !== undefined ? ` · ${n.nodes} nodes` : ''}`}><FlowTree node={n} /></Section>
    </>
  );
}

function FwdView({ f }: { f: FlowFwd }) {
  return (
    <>
      <div className="flow-head">
        <KV k="from"><Loc l={f.loc} /> at <TickLink i={f.t} label={`t=${f.t}`} /></KV>
        <KV k="scan">to t={f.scanned_to}{f.stopped ? <span className="muted"> · {f.stopped}</span> : null}</KV>
        <KV k="still holds">{f.alive?.length ? f.alive.map((l, k) => <span key={k}><Loc l={l} /> </span>) : <span className="muted">nothing</span>}</KV>
      </div>
      <Section title={`uses · ${f.events?.length ?? 0}`}><FwdList events={f.events ?? []} /></Section>
    </>
  );
}

function OperandView({ o, label }: { o: OperandFlow; label: string }) {
  const origin = o.origin;
  const uses = o.uses;
  return (
    <>
      <div className="flow-head">
        <KV k="instruction"><TickLink i={o.i} label={`t=${o.i}`} /> <span className="mono">{o.text || label}</span></KV>
        <KV k="operand"><span className="mono operand-sel">{o.operand.text}</span> <span className="muted">{o.operand.kind}{o.reads ? ' · read' : ''}{o.writes ? ' · write' : ''}</span>
          {' → '}<Loc l={o.loc} />{o.addr_regs?.length ? <span className="muted"> (address from {o.addr_regs.join(', ')})</span> : null}</KV>
        <KV k="before"><FlowValue v={o.value_before} /></KV>
        {o.value_after !== undefined && <KV k="after"><FlowValue v={o.value_after} /></KV>}
        {o.roots && <KV k="roots"><RootSummary roots={o.roots} /></KV>}
        {o.chain && o.chain.length > 0 && <KV k="copy chain">{o.chain.map((c) => <TickLink key={c} i={c} label={`t=${c}`} />)}</KV>}
      </div>
      {origin && (isMissing(origin) ? <Section title="origin"><MissingView m={origin} /></Section>
        : <Section title="origin tree"><FlowTree node={origin} /></Section>)}
      {uses && (isMissing(uses) ? <Section title="next uses"><MissingView m={uses} /></Section>
        : <Section title={`next uses · ${uses.events?.length ?? 0}${uses.stopped ? ' · ' + uses.stopped : ''}`}><FwdList events={uses.events ?? []} /></Section>)}
    </>
  );
}
