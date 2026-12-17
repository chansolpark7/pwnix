// Runs: projects and their runs, filters, open (ingest), notes.
import { useEffect, useMemo, useState } from 'react';
import { api, type RunInfo } from '../api';
import { loadRuns, openRun, setState, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { Badge, Empty, Panel } from '../components/common';

function when(ts: number | null): string {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function endBadge(r: RunInfo) {
  if (r.reason === 'crash') return <Badge kind="bad">{r.sig ?? 'crash'}</Badge>;
  if (r.reason === 'exit') return <Badge kind={r.code ? 'warn' : 'ok'}>exit {r.code ?? ''}</Badge>;
  return <Badge kind="muted">{r.reason ?? 'running?'}</Badge>;
}

export default function RunsPanel() {
  const runs = useStore((s) => s.runs);
  const cur = useStore((s) => s.runId);
  const opening = useStore((s) => s.opening);
  const [tag, setTag] = useState('');
  const [reason, setReason] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const projects = useQuery('projects', (sig) => api.projects(sig), { cache: false });

  useEffect(() => {
    loadRuns({ tag: tag || undefined, reason: reason || undefined }).catch((e) => setErr(String(e.message || e)));
  }, [tag, reason]);

  const groups = useMemo(() => {
    const m = new Map<string, RunInfo[]>();
    for (const r of runs) {
      const k = r.project ?? '?';
      if (!m.has(k)) m.set(k, []);
      m.get(k)!.push(r);
    }
    const order = projects.data?.map((p) => p.sha256) ?? [];
    return [...m.entries()].sort((a, b) => {
      const ia = order.indexOf(a[0]), ib = order.indexOf(b[0]);
      return (ia < 0 ? 1e9 : ia) - (ib < 0 ? 1e9 : ib);
    });
  }, [runs, projects.data]);
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const allTags = useMemo(() => [...new Set(runs.flatMap((r) => r.notes.tags))].sort(), [runs]);

  return (
    <Panel error={err} toolbar={<>
      <select value={reason} onChange={(e) => setReason(e.target.value)} title="end reason">
        <option value="">all ends</option><option value="crash">crash</option><option value="exit">exit</option>
      </select>
      <input value={tag} onChange={(e) => setTag(e.target.value)} placeholder="tag" list="pwnix-tags" style={{ width: 80 }} />
      <datalist id="pwnix-tags">{allTags.map((t) => <option key={t} value={t} />)}</datalist>
      <span className="muted">{runs.length} runs</span>
    </>}>
      {opening && (
        <div className={'opening' + (opening.error ? ' bad' : '')}>
          {opening.error ? <>open {opening.id} failed: {opening.error}</> : <>indexing {opening.id}… {opening.progress != null ? Math.round(opening.progress * 100) + '%' : ''}
            <div className="progress"><div style={{ width: `${(opening.progress ?? 0) * 100}%` }} /></div></>}
        </div>)}
      {cur && <NotesEditor id={cur} />}
      {runs.length === 0 && <Empty>No runs found.</Empty>}
      <div className="run-list">
        {groups.map(([proj, rs]) => {
          const name = rs[0].binary || proj.slice(0, 12);
          const isClosed = closed[proj] ?? false;
          return (
            <div key={proj} className="proj">
              <div className="proj-head" onClick={() => setClosed({ ...closed, [proj]: !isClosed })}>
                <span className="caret">{isClosed ? '▸' : '▾'}</span><span className="fname">{name}</span>
                <span className="muted">{rs.length}</span><span className="grow" />
                <span className="muted mono" title={proj}>{proj.slice(0, 8)}</span>
              </div>
              {!isClosed && rs.map((r) => (
                <div key={r.id} className={'run-item' + (r.id === cur ? ' on' : '') + (opening?.id === r.id ? ' busy' : '')}
                     onClick={() => openRun(r.id)} title={r.path}>
                  <span className="mono">{r.id}</span>
                  <span className="muted">{when(r.started)}</span>
                  {endBadge(r)}
                  <span className="muted num">{r.ticks ?? '?'} t</span>
                  <span className="grow" />
                  {r.notes.name && <span className="note-name">{r.notes.name}</span>}
                  {r.notes.tags.map((t) => <Badge key={t} kind="tag">{t}</Badge>)}
                </div>))}
            </div>);
        })}
      </div>
    </Panel>
  );
}

function NotesEditor({ id }: { id: string }) {
  const info = useStore((s) => s.runs.find((r) => r.id === id) ?? s.summary?.info);
  const [name, setName] = useState('');
  const [tags, setTags] = useState('');
  const [memo, setMemo] = useState('');
  const [msg, setMsg] = useState('');
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!info) return;
    setName(info.notes.name); setTags(info.notes.tags.join(', ')); setMemo(info.notes.memo); setMsg('');
  }, [id, info?.notes]); // eslint-disable-line react-hooks/exhaustive-deps
  const save = async () => {
    const n = await api.setNotes(id, { name, memo, tags: tags.split(',').map((s) => s.trim()).filter(Boolean) });
    setState((s) => ({ runs: s.runs.map((r) => (r.id === id ? { ...r, notes: n } : r)) }));
    setMsg('saved');
  };
  if (!info) return null;
  return (
    <div className="notes">
      <div className="section-head link-head" onClick={() => setOpen(!open)}>
        <span className="caret">{open ? '▾' : '▸'}</span><span>notes · {id}</span>
        <span className="section-right muted">{info.notes.name || 'unnamed'}{info.notes.tags.length ? ' · ' + info.notes.tags.join(', ') : ''}</span>
      </div>
      {open && <>
      <div className="notes-grid">
        <label>name</label><input value={name} onChange={(e) => setName(e.target.value)} />
        <label>tags</label><input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="comma separated" />
        <label>memo</label><textarea value={memo} onChange={(e) => setMemo(e.target.value)} rows={3} />
      </div>
      <div className="search-form"><button onClick={save}>Save notes</button><span className="muted">{msg}</span>
        <span className="grow" />{info.sent_preview && <span className="mono muted" title="first bytes sent by the exploit">sent: {info.sent_preview}</span>}</div>
      </>}
    </div>
  );
}
