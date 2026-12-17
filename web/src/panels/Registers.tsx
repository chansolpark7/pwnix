// Registers at t: value, region/symbol annotation, changed by the previous tick.
import { api } from '../api';
import { big } from '../fmt';
import { openFlow, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { openPanel } from '../dock';
import { NoRun, Panel, Sym, Val } from '../components/common';
import { showContextMenu } from '../commands';

const FLAGS: [number, string][] = [[0, 'CF'], [2, 'PF'], [4, 'AF'], [6, 'ZF'], [7, 'SF'], [8, 'TF'], [9, 'IF'], [10, 'DF'], [11, 'OF']];

function eflags(v: number | bigint): string {
  const n = Number(big(v) & 0xfffn);
  return FLAGS.filter(([b]) => n & (1 << b)).map(([, s]) => s).join(' ');
}

export default function RegistersPanel() {
  const run = useStore((s) => s.runId);
  const t = useStore((s) => s.t);
  const q = useQuery(run ? `state:${run}:${t}` : null, (sig) => api.state(run!, t, sig));
  if (!run) return <Panel><NoRun /></Panel>;
  const regs = q.data?.regs ?? [];
  return (
    <Panel loading={q.loading} error={q.error} toolbar={
      <><span className="title">t = {t}</span><span className="muted">click a name for its value origin; a pointer for memory</span></>}>
      <table className={'grid regs' + (q.stale ? ' stale' : '')}>
        <tbody>
          {regs.map((r) => (
            <tr key={r.reg} className={r.changed ? 'changed' : ''}
                onContextMenu={(e) => showContextMenu(e, { kind: 'reg', reg: r.reg,
                  value: typeof r.value === 'string' || typeof r.value === 'number' || typeof r.value === 'bigint' ? BigInt(r.value) : null })}>
              <td className="reg-name link" title={`where did ${r.reg} come from? (flow back at t=${t})`}
                  onClick={() => { openFlow({ type: 'back', t, loc: r.reg }); openPanel('flow'); }}>{r.reg}</td>
              <td className="num"><Val v={r.value} kind={r.kind} sym={r.sym} pad={0} /></td>
              <td className="annot">
                {r.reg === 'eflags' || r.reg === 'flags' ? <span className="muted">{eflags(r.value)}</span> : null}
                <Sym s={r.sym} />
                {r.string ? <span className="str">"{r.string}"</span> : null}
                {!r.sym && !r.string && r.kind && r.kind !== 'none' && r.reg !== 'eflags' ? <span className="muted">{r.kind}</span> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {q.data && t > 0 && (
        <div className="foot muted">
          {regs.filter((r) => r.changed && r.reg !== 'rip' && r.reg !== 'eip').map((r) => r.reg).join(', ') || 'no register'} changed by tick {t - 1}
        </div>)}
    </Panel>
  );
}
