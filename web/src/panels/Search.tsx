// Search memory data: where and when a byte string, text or value was in memory; and the times
// a register expression holds. (Code is found with G, the symbol search; ticks with T.)
import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import { hex, isMissing, type Int, type Missing } from '../fmt';
import { getState, jumpT, showMem, useStore } from '../state/store';
import { openPanel } from '../dock';
import { Empty, MissingView, NoRun, Panel, Tabs, TickLink } from '../components/common';

type Mode = 'bytes' | 'where';
type Kind = 'text' | 'hex' | 'value';
type Result =
  | { mode: 'where'; iv: [number, number][] }
  | { mode: 'bytes'; found: { addr: Int; from: number; to: number }[] }
  | { mode: 'missing'; m: Missing };

const KIND_KEY = 'pwnix.searchKind';

/** Hex digits of a value as it sits in memory: little-endian, `w` bytes (more if it needs them). */
function valueBytes(text: string, w: number): string {
  const t = text.trim().replace(/_/g, '');
  if (!/^(0x[0-9a-f]+|-?\d+)$/i.test(t)) throw new Error('a number: 0x41414141 or 1094795585');
  let v = BigInt(t);
  if (v < 0n) v += 1n << BigInt(w * 8);
  let n = w;
  while (v >> BigInt(n * 8) && n < 32) n++;
  let out = '';
  for (let k = 0; k < n; k++) out += ((v >> BigInt(k * 8)) & 0xffn).toString(16).padStart(2, '0');
  return out;
}

export default function SearchPanel() {
  const run = useStore((s) => s.runId);
  const [mode, setMode] = useState<Mode>('bytes');
  const [kind, setKindState] = useState<Kind>(() => (localStorage.getItem(KIND_KEY) as Kind) || 'text');
  const setKind = (k: Kind) => { localStorage.setItem(KIND_KEY, k); setKindState(k); };
  const [text, setText] = useState('');
  const [res, setResState] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // results belong to the run they were searched in: drop them (and late answers) on a run change
  const runRef = useRef(run);
  runRef.current = run;
  useEffect(() => { setResState(null); setErr(null); }, [run]);

  if (!run) return <Panel><NoRun /></Panel>;

  const go = async () => {
    if (!text.trim()) return;
    const asked = run;
    setBusy(true); setErr(null);
    const setRes = (r: Result | null) => { if (runRef.current === asked) setResState(r); };
    try {
      if (mode === 'where') {
        const r = await api.where(run, text);
        setRes(isMissing(r) ? { mode: 'missing', m: r } : { mode: 'where', iv: r });
      } else {
        const p = kind === 'text' ? { text }
          : kind === 'hex' ? { hex: text.replace(/[\s,]|0x|\\x/gi, '') }
          : { hex: valueBytes(text, getState().summary?.w ?? 8) };
        const r = await api.bytes(run, p);
        setRes(isMissing(r) ? { mode: 'missing', m: r } : { mode: 'bytes', found: r });
      }
    } catch (e) { if (runRef.current === asked) setErr(String((e as Error).message || e)); }
    setBusy(false);
  };

  const placeholder = mode === 'where' ? 'rax == 0x41 and rip in main'
    : { text: 'AAAA, /bin/sh', hex: '41 41 41 41', value: '0xdeadbeef (as a word, little-endian)' }[kind];

  return (
    <Panel loading={busy} error={err} toolbar={
      <Tabs value={mode} onChange={(m) => { setMode(m); setResState(null); }} options={[
        { id: 'bytes', label: 'Memory' }, { id: 'where', label: 'Registers' }]} />}>
      <form className="search-form" onSubmit={(e) => { e.preventDefault(); go(); }}>
        {mode === 'bytes' && (
          <select value={kind} onChange={(e) => setKind(e.target.value as Kind)} title="what the text is">
            <option value="text">text</option><option value="hex">hex bytes</option><option value="value">value</option>
          </select>)}
        <input data-focus="search" className="mono grow" value={text} onChange={(e) => setText(e.target.value)}
               placeholder={placeholder} spellCheck={false} />
        <button type="submit">Search</button>
      </form>
      {res === null ? <Empty>{mode === 'where' ? 'Times where a register expression holds, as [from, to) intervals.'
        : 'Where and when bytes were in memory: text, hex bytes, or a value as stored (little-endian word). Enter searches.'}</Empty>
        : <Results r={res} />}
    </Panel>
  );
}

function Results({ r }: { r: Result }) {
  if (r.mode === 'missing') return <div className="pad"><MissingView m={r.m} /></div>;
  if (r.mode === 'where') {
    if (!r.iv.length) return <Empty>The expression never holds.</Empty>;
    return (
      <table className="grid">
        <thead><tr><th>from</th><th>to</th><th>length</th></tr></thead>
        <tbody>{r.iv.map(([a, b]) => (
          <tr key={a} className="link-row" onClick={() => jumpT(a)}>
            <td><TickLink i={a} /></td><td><TickLink i={b} /></td><td className="num muted">{b - a}</td>
          </tr>))}</tbody>
      </table>);
  }
  if (!r.found.length) return <Empty>Not found in memory.</Empty>;
  return (
    <table className="grid">
      <thead><tr><th>address</th><th>from</th><th>to</th></tr></thead>
      <tbody>{r.found.map((f, k) => (
        <tr key={k} className="link-row" onClick={() => { jumpT(f.from); showMem(BigInt(f.addr)); openPanel('memory'); }}>
          <td className="mono">{hex(f.addr)}</td><td><TickLink i={f.from} /></td><td><TickLink i={f.to} /></td>
        </tr>))}</tbody>
    </table>);
}
