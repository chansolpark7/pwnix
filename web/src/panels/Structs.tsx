// Structs: the type definitions of this program. Three sources: the program's debug info
// (DWARF, the compiler's own layout), the user's C declarations (struct, union, enum, typedef,
// #define constants; each kept on its own, so redefining one leaves the others), and built-in
// glibc structs. Only definitions live here; reading one at an address is the Variables panel's job.
import { Fragment, useState } from 'react';
import { api, structTypeName, type StructDef, type StructFieldDef } from '../api';
import { hex, isMissing } from '../fmt';
import { useStore, toast } from '../state/store';
import { invalidate, useQuery } from '../state/query';
import { openPanel } from '../dock';
import { addVariable } from '../state/variables';
import { Badge, Empty, NoRun, Panel, Section } from '../components/common';

export default function StructsPanel() {
  const run = useStore((s) => s.runId);
  const list = useQuery(run ? `structs:${run}` : null, (sig) => api.structs(run!, sig));
  const [pick, setPick] = useState<string | null>(null);
  const [src, setSrc] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [showMore, setShowMore] = useState(false);
  if (!run) return <Panel><NoRun /></Panel>;

  // the list here and in Variables, and every value read with the old layouts
  const reload = () => { invalidate(`structs:${run}`); invalidate(`struct:${run}:`); };
  const define = async () => {
    try {
      const r = await api.defineStruct(run, src);
      if (isMissing(r)) { setMsg(r.reason); return; }
      const names = (r as StructDef[]).map((d) => d.name);
      setMsg(`defined ${names.join(', ')}`);
      const last = (r as StructDef[])[(r as StructDef[]).length - 1];
      if (last) setPick(`user:${last.kind ?? (last.union ? 'union' : 'struct')}:${last.kind === 'typedef' ? 'typedef ' + last.name : last.name}`);
      reload();
    } catch (e) { setMsg(String((e as Error).message)); }
  };
  const remove = async (d: StructDef) => {
    try { await api.removeStruct(run, d.key ?? d.name); toast(`removed ${structTypeName(d)}`); if (pick === idOf(d)) setPick(null); reload(); }
    catch (e) { toast(String((e as Error).message)); }
  };
  const defs = list.data ?? [];
  const origin = (d: StructDef) => d.origin ?? (d.builtin ? 'builtin' : 'user');
  // a struct and a typedef may share a name (typedef struct node {...} node;): tell them apart
  const idOf = (d: StructDef) => `${origin(d)}:${d.kind ?? 'struct'}:${d.key ?? d.name}`;
  const program = defs.filter((d) => origin(d) === 'dwarf' && !d.system);
  const user = defs.filter((d) => origin(d) === 'user');
  const more = defs.filter((d) => origin(d) === 'builtin' || (origin(d) === 'dwarf' && d.system));
  const cur = defs.find((d) => idOf(d) === pick) ?? null;
  const row = (d: StructDef) => (
    <tr key={idOf(d)} className={'link-row' + (idOf(d) === pick ? ' cur' : '')} onClick={() => setPick(idOf(d))}>
      <td className="mono" title={d.decl ?? undefined}>{structTypeName(d)}</td>
      <td className="mono muted num">{d.size ?? '-'}</td>
      <td>{d.error ? <span className="missing" title={d.error}>{d.error}</span>
        : d.kind === 'typedef' ? <span className="muted mono">= {d.target}</span>
        : d.kind === 'enum' ? <span className="muted">enum</span>
        : <span className="muted">{d.fields.length} fields</span>}</td>
      <td className="num">
        {origin(d) === 'user' && <button className="ghost" title="remove this declaration" onClick={(e) => { e.stopPropagation(); remove(d); }}>×</button>}
      </td>
    </tr>);
  const group = (title: string, items: StructDef[], empty?: string) => (
    <>
      <tr className="group-row"><td colSpan={4}>{title} <span className="muted">({items.length})</span></td></tr>
      {items.map(row)}
      {!items.length && empty && <tr><td colSpan={4} className="muted">{empty}</td></tr>}
    </>);
  return (
    <Panel loading={list.loading} error={list.error} toolbar={<>
      <span className="title">Struct definitions</span>
      <span className="muted">for this program · read one at an address in Variables</span>
      <span className="grow" />
      <label className="check" title="glibc structs built into Pwnix, and types the debug info took from system headers">
        <input type="checkbox" checked={showMore} onChange={(e) => setShowMore(e.target.checked)} />system &amp; built-in ({more.length})</label>
    </>}>
      <div className="structs-split">
        <div className="structs-list">
          <table className="grid">
            <thead><tr><th>type</th><th>size</th><th></th><th></th></tr></thead>
            <tbody>
              {group('from the debug info', program, 'None: the program has no debug info (build with -g), or declares no types of its own.')}
              {group('yours', user, 'None yet. Write C declarations below.')}
              {showMore && group('system headers & built-in', more)}
            </tbody>
          </table>
        </div>
        <div className="structs-detail">
          {!cur ? <Empty>Pick a type to see its layout.</Empty> : (
            <Section title={<>{structTypeName(cur)} <span className="muted">{cur.size ?? '?'} B{cur.align ? ` · align ${cur.align}` : ''}</span>
              <OriginBadge d={cur} /></>}>
              {cur.error && <div className="pad missing">{cur.error}</div>}
              {cur.kind === 'typedef' && <div className="pad mono">typedef {cur.target} {cur.name};</div>}
              {cur.kind === 'enum' && <pre className="pad mono">{cur.source}</pre>}
              {cur.fields.length > 0 && (
                <table className="grid">
                  <thead><tr><th>offset</th><th>field</th><th>type</th><th>size</th></tr></thead>
                  <tbody><LayoutRows fields={cur.fields} base={0} depth={0} known={defs}
                    onRef={(n) => { const d = defs.find((x) => x.name === n && x.kind !== 'typedef'); if (d) setPick(idOf(d)); }} /></tbody>
                </table>)}
              <div className="search-form">
                {origin(cur) === 'user' && <button onClick={() => { setSrc(cur.source); setMsg(null); }} title="put its declaration in the editor below">Edit</button>}
                {!cur.error && cur.kind !== 'enum' && <button onClick={() => { addVariable({ type: structTypeName(cur) }); openPanel('variables'); }}
                                       title="add a variable of this type in the Variables panel">Add Variable…</button>}
              </div>
            </Section>)}
        </div>
      </div>
      <Section title="declare or redeclare (C: struct, union, enum, typedef, #define constants; each is saved on its own)">
        <textarea className="mono code-input" value={src} onChange={(e) => setSrc(e.target.value)} rows={5} spellCheck={false}
                  placeholder={'#define NAME_LEN 16\ntypedef struct note {\n  char name[NAME_LEN];\n  size_t len : 12;\n  void (*show)(struct note *);\n} note_t;'} />
        <div className="search-form">
          <button onClick={define} disabled={!src.trim()}>Define</button>
          {msg && <span className="muted">{msg}</span>}
        </div>
      </Section>
    </Panel>
  );
}

function OriginBadge({ d }: { d: StructDef }) {
  const o = d.origin ?? (d.builtin ? 'builtin' : 'user');
  const file = d.decl ? d.decl.split('/').pop() : null;
  if (o === 'dwarf') return <span title={d.decl ?? undefined}><Badge kind="muted">debug info{file ? ` · ${file}` : ''}</Badge></span>;
  if (o === 'builtin') return <Badge kind="muted">built-in</Badge>;
  return <Badge kind="muted">yours</Badge>;
}

// layout rows; an anonymous struct or union member shows its own fields under it, and a
// field holding a named struct links to that struct's layout
function LayoutRows({ fields, base, depth, onRef, known }: {
  fields: StructFieldDef[]; base: number; depth: number; onRef: (name: string) => void; known: StructDef[];
}) {
  return (
    <>
      {fields.map((f, k) => {
        const off = base + f.offset;
        const ty = f.ctype || `${f.type} ${'*'.repeat(f.ptr)}${f.dims.map((x) => `[${x}]`).join('')}`;
        const ref = f.kind === 'struct' && !f.sub && f.ref && known.some((d) => d.name === f.ref) ? f.ref : null;
        return (
          <Fragment key={k}>
            <tr>
              <td className="mono muted num" title={f.bits ? `byte ${hex(off)}, bit ${f.bit}` : undefined}>
                {hex(off)}{f.bits ? <span className="muted">.{f.bit}</span> : null}</td>
              <td className="mono" style={{ paddingLeft: 6 + depth * 14 }}>{f.name || <span className="muted">(anonymous)</span>}</td>
              <td className="mono muted">{ref ? <a className="link" onClick={() => onRef(ref)} title="show its layout">{ty}</a> : ty}</td>
              <td className="mono muted num">{f.bits ? `${f.bits} bit${f.bits > 1 ? 's' : ''}` : f.size}</td>
            </tr>
            {f.sub && <LayoutRows fields={f.sub.fields} base={off} depth={depth + 1} onRef={onRef} known={known} />}
          </Fragment>);
      })}
    </>
  );
}
