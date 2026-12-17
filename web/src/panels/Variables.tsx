// Variables: watched (name, type, address) entries read at the current tick. The type is a C type
// (int, char[16], void *) or a struct from the Structs panel; the address an expression worked out
// again at every tick (buf, main::buf, *ptr, rsp+0x10, a symbol, a number). Click a row to open its
// fields; the address goes to Memory.
import { useEffect, useMemo, useState } from 'react';
import { api, structTypeName, type StructView } from '../api';
import { hex, isMissing } from '../fmt';
import { showMem, useStore } from '../state/store';
import { useQuery } from '../state/query';
import { resolveAddr } from '../state/resolve';
import { openPanel } from '../dock';
import { showContextMenu } from '../commands';
import { moveVar, removeVar, saveVar, takeDraft, useVars, type Var } from '../state/variables';
import { Empty, MissingView, NoRun, Panel, Val } from '../components/common';
import { Fields } from '../components/StructFields';

const PLAIN = ['int', 'unsigned int', 'long', 'unsigned long', 'short', 'char', 'unsigned char', 'size_t', 'ssize_t',
  'int8_t', 'uint8_t', 'int16_t', 'uint16_t', 'int32_t', 'uint32_t', 'int64_t', 'uint64_t', 'uintptr_t', 'float', 'double',
  'void *', 'char *', 'char[16]', 'char[32]', 'char[64]'];

export default function VariablesPanel() {
  const run = useStore((s) => s.runId);
  if (!run) return <Panel><NoRun /></Panel>;
  return <VariablesView run={run} />;
}

function VariablesView({ run }: { run: string }) {
  const t = useStore((s) => s.t);
  const sel = useStore((s) => s.selAddr);
  const { list, draft } = useVars();
  const structs = useQuery(`structs:${run}`, (sig) => api.structs(run, sig));
  const [name, setName] = useState('');
  const [type, setType] = useState('int');
  const [expr, setExpr] = useState('');
  const [editing, setEditing] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());

  // a draft from elsewhere (Memory's "Add to Variables", Structs' "Add Variable…") fills the form
  useEffect(() => {
    if (!draft) return;
    if (draft.type !== undefined) setType(draft.type);
    if (draft.expr !== undefined) setExpr(draft.expr);
    if (draft.name !== undefined) setName(draft.name);
    setEditing(draft.editing ?? null);
    takeDraft();
    setTimeout(() => (document.querySelector('[data-focus="variables"]') as HTMLInputElement | null)?.focus(), 0);
  }, [draft]);
  // nothing typed yet: the selected Memory byte
  useEffect(() => { if (sel !== null && !expr && !editing) setExpr(hex(sel)); }, [sel]); // eslint-disable-line react-hooks/exhaustive-deps

  const types = useMemo(() => [
    ...(structs.data ?? []).filter((d) => !d.error && !d.system).map(structTypeName), ...PLAIN,
  ], [structs.data]);

  const submit = async () => {
    setErr(null);
    if (!expr.trim() || !type.trim()) { setErr('a type and an address are needed'); return; }
    try { await resolveAddr(expr); } catch (e) { setErr(`address: ${(e as Error).message}`); return; }
    saveVar({ name, type: type.trim(), expr: expr.trim() }, editing ?? undefined);
    setName(''); setExpr(''); setEditing(null);
    (document.activeElement as HTMLElement | null)?.blur();
  };
  const edit = (v: Var) => { setName(v.name); setType(v.type); setExpr(v.expr); setEditing(v.id); setErr(null); };
  const toggle = (id: string) => setOpen((o) => { const n = new Set(o); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  return (
    <Panel error={err} toolbar={<>
      <form className="addr-form" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <input data-focus="variables" className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="name" style={{ width: 90 }} spellCheck={false} />
        <input className="mono" value={type} onChange={(e) => setType(e.target.value)} list="var-types" placeholder="type" style={{ width: 150 }} spellCheck={false}
               title="a C type (int, char[16], void *) or a struct defined in the Structs panel" />
        <datalist id="var-types">{types.map((x) => <option key={x} value={x} />)}</datalist>
        <span className="muted">at</span>
        <input className="mono" value={expr} onChange={(e) => setExpr(e.target.value)} placeholder="buf, main::buf, *ptr, rsp+0x10, 0x…" style={{ width: 170 }} spellCheck={false}
               title="worked out again at every tick: a local of a running call, *name for where a pointer points, a register (+offset), a symbol, a number" />
        <button type="submit">{editing ? 'Save' : 'Add'}</button>
        {editing && <button type="button" className="ghost" onClick={() => { setEditing(null); setName(''); setExpr(''); }}>Cancel</button>}
      </form>
      <span className="grow" />
      <span className="muted">t = {t}</span>
    </>}>
      {!list.length ? (
        <Empty>No variables. Give a name, a type (a C type or a struct from Structs) and an address, then Add.
          The address is worked out again at every tick, so a local such as main::buf or *ptr keeps following.</Empty>
      ) : (
        <table className="grid var-list">
          <colgroup>
            <col style={{ width: 18 }} /><col style={{ width: '15%' }} /><col style={{ width: '18%' }} />
            <col style={{ width: '24%' }} /><col /><col style={{ width: 92 }} />
          </colgroup>
          <thead><tr><th></th><th>name</th><th>type</th><th>address</th><th>value</th><th></th></tr></thead>
          <tbody>
            {list.map((v, k) => <VarRows key={v.id} run={run} t={t} v={v} open={open.has(v.id)} toggle={() => toggle(v.id)}
                                         edit={() => edit(v)} first={k === 0} last={k === list.length - 1} editing={editing === v.id} />)}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

function VarRows({ run, t, v, open, toggle, edit, first, last, editing }: {
  run: string; t: number; v: Var; open: boolean; toggle: () => void; edit: () => void; first: boolean; last: boolean; editing: boolean;
}) {
  const literal = /^(0x[0-9a-f]+|\d+)$/i.test(v.expr.trim());
  const at = useQuery(`varaddr:${run}:${v.expr}:${literal ? '' : t}`, () => resolveAddr(v.expr), { cache: false });
  // not the last address found when this t has none: that would read a value where nothing is
  const addr = at.error ? null : at.data ?? null;
  const q = useQuery(addr !== null ? `struct:${run}:${v.type}:${addr}:${t}` : null,
    (sig) => api.struct(run, v.type, addr!, t, sig), { delay: 30 });
  const d = q.data;
  const view = d && !isMissing(d) ? (d as StructView) : null;
  const plain = view?.plain ?? false;
  return (
    <>
      <tr className={'link-row' + (editing ? ' cur' : '') + (q.stale || at.stale ? ' stale' : '')} onClick={() => !plain && toggle()}
          onContextMenu={(e) => addr !== null && showContextMenu(e, { kind: 'addr', addr, size: view?.size ?? 8 })}>
        <td className="var-twisty">{view && !plain ? (open ? '▾' : '▸') : ''}</td>
        <td className="mono" title={v.name}>{v.name}</td>
        <td className="mono muted" title={v.type}>{v.type}</td>
        <td className="mono">
          {at.error ? <span className="missing" title={String(at.error)}>not found at t</span>
            : addr === null ? <span className="muted">…</span>
            : <a className="tick-link" title={`${v.expr} at t=${t} · show in Memory`}
                 onClick={(e) => { e.stopPropagation(); showMem(addr); openPanel('memory'); }}>{hex(addr)}</a>}
          {!literal && <span className="muted"> {v.expr}</span>}
        </td>
        <td>
          {d && isMissing(d) ? <MissingView m={d} />
            : !view ? <span className="muted">{addr === null ? '' : '…'}</span>
            : plain ? <PlainValue f={view.fields[0]} />
            : <span className="muted">{view.size} B · {view.fields.length} fields</span>}
        </td>
        <td className="num var-acts" onClick={(e) => e.stopPropagation()}>
          <button className="ghost" disabled={first} onClick={() => moveVar(v.id, -1)} title="move up">↑</button>
          <button className="ghost" disabled={last} onClick={() => moveVar(v.id, 1)} title="move down">↓</button>
          <button className="ghost" onClick={edit} title="edit">✎</button>
          <button className="ghost" onClick={() => removeVar(v.id)} title="remove">×</button>
        </td>
      </tr>
      {open && view && !plain && (
        <tr className="var-fields"><td></td><td colSpan={5}>
          <div className="var-fields-wrap">
            <table className="grid">
              <thead><tr><th>offset</th><th>field</th><th>type</th><th>value</th></tr></thead>
              <tbody><Fields fields={view.fields} depth={0} /></tbody>
            </table>
          </div>
        </td></tr>)}
    </>
  );
}

function PlainValue({ f }: { f: StructView['fields'][number] }) {
  if (!f || !f.known) return <span className="missing">unknown</span>;
  if (f.string !== undefined) return <span className="str">"{f.string}"</span>;
  if (f.float !== undefined) return <span className="mono">{String(f.float)}</span>;
  if (Array.isArray(f.elements)) {
    const els = f.elements as { index: number; value?: number | bigint | null; float?: number | string }[];
    const one = (e: typeof els[number]) => e.float !== undefined ? String(e.float) : e.value === undefined || e.value === null ? '?' : String(e.value);
    return <span className="mono">{'{'}{els.slice(0, 16).map(one).join(', ')}{els.length > 16 ? ', …' : ''}{'}'}</span>;
  }
  if (f.value !== undefined && f.value !== null) {
    return <>
      <Val v={f.value} kind={f.kind as string | undefined} />
      {typeof f.value === 'number' && !f.kind && Math.abs(f.value) > 9 && <span className="muted"> ({f.value})</span>}
      {typeof f.sym === 'string' && <span className="sym"> {f.sym}</span>}
      {typeof f.str === 'string' && <span className="str"> "{f.str}"</span>}
    </>;
  }
  return <span className="mono">{f.hex}</span>;
}
