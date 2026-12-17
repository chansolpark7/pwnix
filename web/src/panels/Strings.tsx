// Strings (Shift+F12): printable strings in the program's (or every mapped file's) loaded data.
import { useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { api } from '../api';
import { hex } from '../fmt';
import { showMem, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { openPanel } from '../dock';
import { showContextMenu } from '../commands';
import { Empty, NoRun, Panel } from '../components/common';

export default function StringsPanel() {
  const run = useStore((s) => s.runId);
  if (!run) return <Panel><NoRun /></Panel>;
  return <StringsList key={run} run={run} />;
}

function StringsList({ run }: { run: string }) {
  const [scope, setScope] = useState<'main' | 'all'>('main');
  const [min, setMin] = useState(4);
  const [filter, setFilter] = useState('');
  const q = useQuery(`strings:${run}:${scope}:${min}`, (sig) => api.strings(run, scope, min, sig));
  const rows = useMemo(() => {
    const all = q.data?.strings ?? [];
    const f = filter.toLowerCase();
    return f ? all.filter((s) => s.text.toLowerCase().includes(f)) : all;
  }, [q.data, filter]);
  const parent = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: rows.length, getScrollElement: () => parent.current, estimateSize: () => 18, overscan: 20 });
  const go = (a: bigint) => { showMem(a); openPanel('memory'); };

  return (
    <Panel loading={q.loading} error={q.error} className="strings" toolbar={<>
      <input className="mono" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="filter" spellCheck={false} style={{ width: 160 }} />
      <span className="seg">
        <button className={scope === 'main' ? 'on' : ''} onClick={() => setScope('main')} title="the program only">program</button>
        <button className={scope === 'all' ? 'on' : ''} onClick={() => setScope('all')} title="every mapped file (libc, ld, …)">all files</button>
      </span>
      <label className="check" title="shortest string shown">min
        <select value={min} onChange={(e) => setMin(Number(e.target.value))} style={{ marginLeft: 4 }}>
          {[3, 4, 5, 6, 8, 10].map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
      </label>
      <span className="muted">{rows.length}{q.data?.truncated ? '+' : ''} strings</span>
    </>}>
      {q.data && q.data.missing.length > 0 &&
        <div className="pad muted">no local copy of {q.data.missing.join(', ')} (record again to download it)</div>}
      <div className="strings-head"><span className="s-addr">address</span><span className="s-sec">section</span><span className="s-len">len</span><span>string</span></div>
      <div ref={parent} className="strings-scroll">
        {q.data && rows.length === 0 && <Empty>No strings.</Empty>}
        <div style={{ height: v.getTotalSize(), position: 'relative' }}>
          {v.getVirtualItems().map((it) => {
            const s = rows[it.index];
            const a = BigInt(s.addr);
            return (
              <div key={it.index} className="srow" style={{ transform: `translateY(${it.start}px)` }}
                   onDoubleClick={() => go(a)}
                   onContextMenu={(e) => showContextMenu(e, { kind: 'addr', addr: a, size: s.len, text: s.text })}>
                <span className="s-addr mono link" onClick={() => go(a)}>{hex(a)}</span>
                <span className="s-sec muted">{scope === 'all' ? `${s.file} ` : ''}{s.section}</span>
                <span className="s-len muted">{s.len}</span>
                <span className="str">{JSON.stringify(s.text).slice(1, -1)}</span>
              </div>);
          })}
        </div>
      </div>
    </Panel>
  );
}
