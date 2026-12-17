// Files: checksec of the main binary, loaded files, memory map at t.
import { api } from '../api';
import { hex, isMissing, region } from '../fmt';
import { useStore } from '../state/store';
import { useQuery } from '../state/query';
import { Badge, KV, MissingView, NoRun, Panel, Section, Val } from '../components/common';

function Flag({ on, good, label }: { on: boolean; good: boolean; label: string }) {
  return <span className={'flag ' + (on === good ? 'ok' : 'weak')}>{label} {on ? 'yes' : 'no'}</span>;
}

export default function FilesPanel() {
  const run = useStore((s) => s.runId);
  const sum = useStore((s) => s.summary);
  const t = useStore((s) => s.t);
  const st = useQuery(run ? `state:${run}:${t}` : null, (sig) => api.state(run!, t, sig), { delay: 40 });
  if (!run || !sum) return <Panel><NoRun /></Panel>;
  const cs = sum.checksec;
  const m = cs.main;
  return (
    <Panel>
      <Section title="checksec">
        <div className="flow-head">
          <KV k="binary"><span className="mono">{sum.main}</span></KV>
          <KV k="arch">{sum.arch} · {sum.w * 8}-bit</KV>
          <KV k="protections">{!m ? <span className="muted">main binary not available</span> : isMissing(m) ? <MissingView m={m} /> : (
            <span className="flags">
              <Flag on={m.nx} good label="NX" /><Flag on={m.pie} good label="PIE" /><Flag on={m.canary} good label="canary" />
              <span className={'flag ' + (m.relro === 'full' ? 'ok' : 'weak')}>RELRO {m.relro}</span>
              <Flag on={m.fortify} good label="FORTIFY" />{m.static && <Badge kind="muted">static</Badge>}
            </span>)}</KV>
          <KV k="ASLR">{!cs.aslr ? <span className="muted">not recorded</span> : <>{cs.aslr.effective ? 'on' : 'off'} <span className="muted">(requested: {cs.aslr.requested})</span></>}</KV>
        </div>
        <table className="grid">
          <thead><tr><th>base</th><th>kind</th><th>path</th></tr></thead>
          <tbody>{cs.files.map((f) => <tr key={f.path}><td><Val v={f.base} kind={f.kind} /></td><td>{f.kind}</td><td className="mono">{f.path}</td></tr>)}</tbody>
        </table>
      </Section>
      <Section title="files">
        <table className="grid">
          <thead><tr><th>path</th><th>status</th><th>size</th><th>sha256</th><th>first tick</th></tr></thead>
          <tbody>{sum.files.map((f) => (
            <tr key={f.path}>
              <td className="mono">{f.path}</td>
              <td>{f.status === 'missing' ? <span className="missing">missing: {f.reason}</span> : <Badge kind="muted">{f.status}</Badge>}</td>
              <td className="num">{f.size}</td>
              <td className="mono muted" title={f.sha256 ?? ''}>{f.sha256 ? f.sha256.slice(0, 12) : '-'}</td>
              <td className="num">{f.first_tick}</td>
            </tr>))}</tbody>
        </table>
      </Section>
      <Section title={`memory map at t = ${t}`}>
        <table className={'grid' + (st.stale ? ' stale' : '')}>
          <thead><tr><th>lo</th><th>hi</th><th>perm</th><th>kind</th><th>path</th></tr></thead>
          <tbody>{(st.data?.maps ?? []).map((mp) => (
            <tr key={String(mp.lo)}>
              <td className={'mono r-' + (region(mp.kind) ?? 'other')}>{hex(mp.lo, 12)}</td>
              <td className="mono">{hex(mp.hi, 12)}</td>
              <td className={'mono' + (mp.perm.includes('w') && mp.perm.includes('x') ? ' bad-text' : '')}>{mp.perm}</td>
              <td>{mp.kind}</td>
              <td className="mono muted">{mp.path}</td>
            </tr>))}</tbody>
        </table>
      </Section>
    </Panel>
  );
}
