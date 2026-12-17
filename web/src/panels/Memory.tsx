// Memory hex view at t: unknown bytes as ??, last-tick writes highlighted, pointer words colored.
// Drag over bytes (hex or text side; Shift+click extends) to select a range: Ctrl+C copies it as
// shown on the side the drag started (hex bytes or text); the bar under the view has more formats.
import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { asciiOf, formatBytes, hex, hexToBytes, isMissing, region, type CopyFmt, type Region } from '../fmt';
import { getState, jumpT, openFlow, setState, showMem, toast, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { resolveAddr } from '../state/resolve';
import { activePanelId, openPanel } from '../dock';
import { Empty, NoRun, Panel, TickLink } from '../components/common';
import { showContextMenu } from '../commands';

const ROW_H = 18;

export default function MemoryPanel() {
  const run = useStore((s) => s.runId);
  if (!run) return <Panel><NoRun /></Panel>;
  return <MemoryView key={run} run={run} />;
}

function MemoryView({ run }: { run: string }) {
  const t = useStore((s) => s.t);
  const w = useStore((s) => s.summary?.w ?? 8);
  const sp = useStore((s) => s.summary?.sp ?? 'rsp');
  const memAddr = useStore((s) => s.memAddr);
  const sel = useStore((s) => s.selAddr);
  const [follow, setFollow] = useState<'none' | 'sp'>('none');
  const [input, setInput] = useState('');
  const [inputErr, setInputErr] = useState<string | null>(null);
  const [rows, setRows] = useState(16);
  const body = useRef<HTMLDivElement>(null);
  // drag selection: anchor and focus addresses, and which column it started in
  const [range, setRange] = useState<{ a: bigint; b: bigint; side: 'hex' | 'text' } | null>(null);
  const dragging = useRef(false);
  useEffect(() => {
    const up = () => { dragging.current = false; };
    window.addEventListener('mouseup', up);
    return () => window.removeEventListener('mouseup', up);
  }, []);
  const lo = range ? (range.a < range.b ? range.a : range.b) : null;
  const hi = range ? (range.a < range.b ? range.b : range.a) : null;      // inclusive
  const multi = range !== null && lo !== hi;

  // registers at t (shared cache with the Registers panel): default address and follow-sp
  const st = useQuery(`state:${run}:${t}`, (sig) => api.state(run, t, sig));
  const spVal = st.data?.regs.find((r) => r.reg === sp)?.value;
  useEffect(() => {
    if (spVal === undefined) return;
    if (memAddr === null || follow === 'sp') {
      const a = BigInt(spVal) & ~0xfn;
      setState({ memAddr: a - 0x20n });
    }
  }, [spVal, follow]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const el = body.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setRows(Math.max(4, Math.floor((el.clientHeight - 4) / ROW_H))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // the box shows the address looked for (the selected byte), not the top of the view, which
  // showMem puts a few rows above it; before anything is selected, the top of the view
  useEffect(() => { if (sel !== null) setInput(hex(sel)); }, [sel]);
  useEffect(() => { if (sel === null && memAddr !== null) setInput(hex(memAddr)); }, [memAddr, sel]);

  const n = rows * 16;
  const base = memAddr ?? null;
  const q = useQuery(base !== null ? `mem:${run}:${t}:${base}:${n}` : null, (sig) => api.mem(run, t, base!, n, sig), { delay: 20 });
  const view = useMemo(() => {
    const d = q.data;
    if (!d) return null;
    const a0 = BigInt(d.addr);
    const bytes = hexToBytes(d.hex);
    const known = d.known ? hexToBytes(d.known) : null;
    const kind: (Region | null)[] = new Array(bytes.length).fill(null);
    for (const [wa, k] of d.kinds) {
      const o = Number(BigInt(wa) - a0);
      const r = region(k);
      for (let j = 0; j < w; j++) if (o + j >= 0 && o + j < kind.length) kind[o + j] = r;
    }
    const changed = new Uint8Array(bytes.length);
    for (const [ca, len] of d.changed) {
      const o = Number(BigInt(ca) - a0);
      for (let j = 0; j < len; j++) if (o + j >= 0 && o + j < changed.length) changed[o + j] = 1;
    }
    return { a0, bytes, known, kind, changed };
  }, [q.data, w]);

  // local variables of the running calls: names for the address box and for the bytes
  const lv = useQuery(`locals:${run}:${t}`, (sig) => api.locals(run, t, sig), { delay: 40 });
  const locals = lv.data ?? [];
  const varOf = useMemo(() => {
    if (!view) return null;
    const m: (string | null)[] = new Array(view.bytes.length).fill(null);
    const start = new Uint8Array(view.bytes.length);
    for (const v of locals) {
      const o = Number(BigInt(v.addr) - view.a0);
      const label = `${v.func ?? '?'}::${v.name}${v.type ? ' (' + v.type + ')' : ''}`;
      for (let j = 0; j < v.size; j++) if (o + j >= 0 && o + j < m.length && m[o + j] === null) m[o + j] = label;
      if (o >= 0 && o < m.length) start[o] = 1;
    }
    return { m, start };
  }, [view, locals]);
  const dupNames = useMemo(() => {
    const c = new Map<string, number>();
    for (const v of locals) c.set(v.name, (c.get(v.name) ?? 0) + 1);
    return c;
  }, [locals]);

  const go = async (text: string) => {
    try {
      setInputErr(null); const a = await resolveAddr(text); setFollow('none'); showMem(a); setInput(hex(a));
      (document.activeElement as HTMLElement | null)?.blur();   // the keys (U, O, J/K…) work again
    } catch (e) { setInputErr(String((e as Error).message || e)); }
  };
  const copyRange = async (fmt: CopyFmt) => {
    if (lo === null || hi === null) return;
    const len = Number(hi - lo) + 1;
    if (len > 1 << 20) { toast('selection too large to copy (1 MiB at most)'); return; }
    const m = await api.mem(run, getState().t, lo, len);
    const b = hexToBytes(m.hex);
    const kn = m.known ? hexToBytes(m.known) : null;
    const text = formatBytes(b, fmt, kn);
    try {
      await navigator.clipboard.writeText(text);
      toast(`copied ${len} byte${len > 1 ? 's' : ''}${kn && !kn.slice(0, len).every((x) => x) ? ' (some unknown: ??)' : ''}`);
    } catch { toast('clipboard not available'); }
  };
  // Ctrl+C with the Memory tab in front and a range selected
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!multi || !range || !(e.ctrlKey || e.metaKey) || e.code !== 'KeyC' || e.shiftKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)) return;
      if (activePanelId() !== 'memory' && !body.current?.matches(':hover')) return;
      e.preventDefault();
      copyRange(range.side === 'text' ? 'text' : 'spaced');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  const scroll = (dRows: number) => {
    const a = getState().memAddr;
    if (a === null) return;
    setFollow('none');
    const na = a + BigInt(dRows * 16);
    const top = (1n << 64n) - BigInt(rows * 16);       // the last page of the address space
    setState({ memAddr: na < 0n ? 0n : na > top ? top : na });
  };

  return (
    // the error is drawn over the view, not above it: a line taking room would change the row
    // count, hence the request, whose error then goes away, and around again
    <Panel loading={q.loading} toolbar={<>
      <form className="addr-form" onSubmit={(e) => { e.preventDefault(); go(input); }}>
        <input data-focus="memory" className="mono" value={input} onChange={(e) => setInput(e.target.value)} list="mem-locals"
               placeholder="address, symbol, local (buf, main::buf, *buf), rsp+0x10"
               title="a number, a register (+offset), a symbol (main, libc:system), a local variable of a running call (buf, main::buf; innermost call first), *name for where a pointer points"
               spellCheck={false} style={{ width: 260 }} />
        <datalist id="mem-locals">
          {locals.map((v, k) => {
            const nm = (dupNames.get(v.name) ?? 0) > 1 ? `${v.func}::${v.name}` : v.name;
            return <option key={k} value={nm}>{`${v.func}: ${v.type ?? v.kind} · ${hex(v.addr)}`}</option>;
          })}
        </datalist>
        <button type="submit">Go</button>
      </form>
      <button onClick={() => scroll(-rows)} title="previous page">▲</button>
      <button onClick={() => scroll(rows)} title="next page">▼</button>
      <label className="check"><input type="checkbox" checked={follow === 'sp'} onChange={(e) => setFollow(e.target.checked ? 'sp' : 'none')} />follow {sp}</label>
    </>}>
      <div className="mem-wrap">
        {(q.error || inputErr) && <div className="error-line mem-error">{q.error || inputErr}</div>}
        <div ref={body} className={'hex' + (q.stale ? ' stale' : '')} onWheel={(e) => scroll(e.deltaY > 0 ? 3 : -3)}>
          {view ? Array.from({ length: Math.ceil(view.bytes.length / 16) }, (_, r) => {
            const ra = view.a0 + BigInt(r * 16);
            const cells: JSX.Element[] = [];
            const asc: JSX.Element[] = [];
            for (let j = 0; j < 16; j++) {
              const o = r * 16 + j;
              if (o >= view.bytes.length) break;
              const k = view.known ? view.known[o] : 1;
              const a = ra + BigInt(j);
              const isSel = sel !== null && a === sel && !multi;
              const inRange = multi && a >= lo! && a <= hi!;
              const vn = varOf?.m[o] ?? null;
              const cls = 'b' + (k ? '' : ' unk') + (view.kind[o] ? ' r-' + view.kind[o] : '') +
                (view.changed[o] ? ' chg' : '') + (isSel ? ' sel' : '') + (j === 8 ? ' gap' : '') +
                (vn ? ' var' : '') + (varOf?.start[o] ? ' var-start' : '');
              const down = (side: 'hex' | 'text') => (e: React.MouseEvent) => {
                if (e.button !== 0) return;
                e.preventDefault();
                if (e.shiftKey && range) setRange({ ...range, b: a });
                else { setRange({ a, b: a, side }); setState({ selAddr: a }); }
                dragging.current = true;
              };
              const enter = () => { if (dragging.current) setRange((r) => (r ? { ...r, b: a } : r)); };
              const onCtx = (e: React.MouseEvent) => {
                if (inRange) { showContextMenu(e, { kind: 'addr', addr: a, size: w }); return; }
                setRange(null); setState({ selAddr: a }); showContextMenu(e, { kind: 'addr', addr: a, size: w });
              };
              cells.push(<span key={j} className={cls + (inRange ? ' rsel' : '')} onMouseDown={down('hex')} onMouseEnter={enter}
                               onContextMenu={onCtx} title={vn ?? undefined}>{k ? view.bytes[o].toString(16).padStart(2, '0') : '??'}</span>);
              asc.push(<span key={j} className={'a' + (k ? '' : ' unk') + (view.changed[o] ? ' chg' : '') + (isSel ? ' sel' : '') + (inRange ? ' rsel' : '')}
                             onMouseDown={down('text')} onMouseEnter={enter} onContextMenu={onCtx}>{k ? asciiOf(view.bytes[o]) : '?'}</span>);
            }
            return (
              <div className="hrow" key={r}>
                <span className="haddr">{hex(ra, 12)}</span>
                <span className="hbytes">{cells}</span>
                <span className="hascii">{asc}</span>
              </div>);
          }) : <Empty>{base === null ? 'Enter an address.' : 'Loading…'}</Empty>}
        </div>
        {multi && (
          <div className="byte-info range-bar">
            <span className="mono">{hex(lo!)}–{hex(hi!)}</span>
            <span className="muted">{Number(hi! - lo!) + 1} bytes</span>
            <span className="sep" />
            <span className="muted">copy:</span>
            <button onClick={() => copyRange('spaced')} title="41 42 43 (Ctrl+C when the drag started in the hex column)">hex bytes</button>
            <button onClick={() => copyRange('hex')} title="414243">hex</button>
            <button onClick={() => copyRange('text')} title="the text column as shown (. for unprintable; Ctrl+C when the drag started there)">text</button>
            <button onClick={() => copyRange('py')} title="b'\x41\x42\x43'">python bytes</button>
            <span className="grow" />
            <button className="ghost" onClick={() => setRange(null)} title="clear the selection">×</button>
          </div>)}
        {sel !== null && view && !multi && <ByteInfo run={run} t={t} addr={sel} w={w} view={view}
                                           varName={varOf ? varOf.m[Number(sel - view.a0)] ?? null : null} />}
      </div>
    </Panel>
  );
}

function ByteInfo({ run, t, addr, w, view, varName }: {
  run: string; t: number; addr: bigint; w: number;
  view: { a0: bigint; bytes: Uint8Array; known: Uint8Array | null }; varName: string | null;
}) {
  const wr = useQuery(`writer:${run}:${t}:${addr}`, (sig) => api.writer(run, t, addr, sig), { delay: 30 });
  const [size, setSize] = useState(w);
  const [when, setWhen] = useState<number[] | string | null>(null);
  // a 'when = value' answer is dropped if another byte, size or tick was picked while it was on its way
  const whenFor = useRef('');
  useEffect(() => { whenFor.current = ''; setWhen(null); }, [addr, size, run, t]);

  // the value is read from the view when all its bytes are shown, else asked for on its own:
  // what the view shows must not decide the value (a value across the last row used to flip
  // to unknown and back as the bar under the view changed height)
  const o = Number(addr - view.a0);
  const inView = o >= 0 && o + size <= view.bytes.length;
  const own = useQuery(inView ? null : `mem:${run}:${t}:${addr}:${size}`, (sig) => api.mem(run, t, addr, size, sig), { delay: 20 });
  let src: { bytes: Uint8Array; known: Uint8Array | null; o: number } | null = null;
  if (inView) src = { bytes: view.bytes, known: view.known, o };
  else if (own.data && BigInt(own.data.addr) === addr) {
    src = { bytes: hexToBytes(own.data.hex), known: own.data.known ? hexToBytes(own.data.known) : null, o: 0 };
  }
  let val: bigint | null = null;
  if (src && src.o + size <= src.bytes.length && (!src.known || src.known.slice(src.o, src.o + size).every((x) => x))) {
    val = 0n;
    for (let j = size - 1; j >= 0; j--) val = (val << 8n) | BigInt(src.bytes[src.o + j]);
  }
  const loc = `[${hex(addr)}:${size}]`;
  const findWhen = async () => {
    if (val === null) return;
    const k = `${run}:${t}:${addr}:${size}`;
    whenFor.current = k;
    setWhen('…');
    try {
      const r = await api.when(run, addr, size, val);
      if (whenFor.current === k) setWhen(isMissing(r) ? r.reason : r);
    } catch (e) { if (whenFor.current === k) setWhen(String((e as Error).message)); }
  };
  const W = wr.data;
  return (
    <div className="byte-info">
      <span className="mono">{hex(addr)}</span>
      {varName && <span className="var-name mono" title="local variable">{varName}</span>}
      <select value={size} onChange={(e) => setSize(Number(e.target.value))} title="value size">
        {[1, 2, 4, 8].filter((s) => s <= Math.max(w, 8)).map((s) => <option key={s} value={s}>{s} B</option>)}
      </select>
      <span className="mono">= {val === null ? <span className="missing">unknown</span> : hex(val)}</span>
      <span className="sep" />
      <span className="muted">last writer:</span>
      {W ? (W.tick !== null ? <><TickLink i={W.tick} label={`t=${W.tick}`} /> <span className="muted">{W.source}{W.name ? ' ' + W.name : ''}</span></>
                            : <span className="missing">{W.source}</span>) : <span className="muted">…</span>}
      <span className="sep" />
      <button onClick={() => { openFlow({ type: 'back', t, loc }); openPanel('flow'); }} title="where did this value come from">origin</button>
      <button onClick={() => { openFlow({ type: 'fwd', t, loc }); openPanel('flow'); }} title="where does this value go">uses</button>
      <button onClick={findWhen} disabled={val === null} title="ticks at which this location became this value">when = value</button>
      {Array.isArray(when) ? (
        <span className="when-list">
          {when.length ? when.slice(0, 30).map((x) => <TickLink key={x} i={x} label={`t=${x}`} />) : <span className="muted">never written with this value</span>}
          {when.length > 30 && <span className="muted"> +{when.length - 30}</span>}
        </span>) : when ? <span className="muted">{when}</span> : null}
      <span className="grow" />
      <button className="ghost" onClick={() => { if (W?.tick != null) jumpT(W.tick); }} disabled={W?.tick == null}>go to writer</button>
    </div>
  );
}
