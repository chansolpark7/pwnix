// Keyboard Shortcuts: every command with its keys. Click a key cell, press the new combination
// (Esc cancels, Backspace clears); conflicts are shown. Stored in this browser / app profile.
import { useEffect, useMemo, useRef, useState } from 'react';
import { COMMANDS, commandsForKey, isCustom, keyOf, keysOf, resetAllKeys, setKeys, setRecording, useKeymap, type Command } from '../commands';
import { isApp } from '../host';
import { Panel } from '../components/common';

export default function KeysPanel() {
  useKeymap();
  const [filter, setFilter] = useState('');
  const [edit, setEdit] = useState<{ id: string; add: boolean } | null>(null);
  const list = useMemo(() => {
    const f = filter.toLowerCase();
    return COMMANDS.filter((c) => (!c.appOnly || isApp) &&
      (!f || c.title.toLowerCase().includes(f) || c.id.includes(f) || (c.menu ?? '').toLowerCase().includes(f) ||
       keysOf(c.id).some((k) => k.toLowerCase().includes(f))));
  }, [filter, edit]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Panel className="keys" toolbar={<>
      <input className="mono" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="search command or key (e.g. shift+f12)"
             spellCheck={false} style={{ width: 260 }} />
      <span className="grow" />
      <button onClick={() => { if (confirm('Reset every key binding to the defaults?')) resetAllKeys(); }}>Reset all</button>
    </>}>
      <table className="keys-table">
        <thead><tr><th>Command</th><th>Keys</th><th>Menu</th><th /></tr></thead>
        <tbody>
          {list.map((c) => <Row key={c.id} c={c} edit={edit} setEdit={setEdit} />)}
        </tbody>
      </table>
      <div className="pad muted">Click the keys of a command, then press the new combination. Esc cancels, Backspace removes the keys.
        Letters follow the physical key, so they work with the Korean input method on.</div>
    </Panel>
  );
}

function Row({ c, edit, setEdit }: { c: Command; edit: { id: string; add: boolean } | null; setEdit: (e: { id: string; add: boolean } | null) => void }) {
  const keys = keysOf(c.id);
  const editing = edit?.id === c.id;
  return (
    <tr className={editing ? 'editing' : ''}>
      <td>{c.title} <span className="faint mono">{c.id}</span></td>
      <td className="keys-cell" onClick={() => setEdit({ id: c.id, add: false })} title="click to change">
        {editing ? <Recorder c={c} add={edit!.add} done={() => setEdit(null)} />
          : keys.length ? keys.map((k) => <Kbd key={k} k={k} conflict={commandsForKey(k).length > 1} />)
          : <span className="faint">—</span>}
      </td>
      <td className="muted">{c.menu ?? (c.targets ? 'right-click' : '')}</td>
      <td className="keys-actions">
        <button className="ghost" title="add another key" onClick={() => setEdit({ id: c.id, add: true })}>+</button>
        {isCustom(c.id) && <button className="ghost" title="back to the default keys" onClick={() => setKeys(c.id, null)}>↺</button>}
      </td>
    </tr>
  );
}

function Kbd({ k, conflict }: { k: string; conflict?: boolean }) {
  const others = conflict ? commandsForKey(k).map((c) => c.title).join(', ') : '';
  return <kbd className={conflict ? 'conflict' : ''} title={conflict ? `also bound: ${others} (the first that applies runs)` : undefined}>{k}</kbd>;
}

function Recorder({ c, add, done }: { c: Command; add: boolean; done: () => void }) {
  const me = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    setRecording(true);
    const onKey = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === 'Escape' && !e.ctrlKey && !e.altKey && !e.shiftKey) { done(); return; }
      if (e.key === 'Backspace' && !e.ctrlKey && !e.altKey && !e.shiftKey) { setKeys(c.id, []); done(); return; }
      const k = keyOf(e);
      if (!k) return;
      const cur = keysOf(c.id);
      setKeys(c.id, add ? [...cur.filter((x) => x !== k), k] : [k]);
      done();
    };
    // a click anywhere else, or leaving the window, ends recording without a change
    const onDown = (e: MouseEvent) => { if (!me.current?.contains(e.target as Node)) done(); };
    const onBlur = () => done();
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('mousedown', onDown, true);
    window.addEventListener('blur', onBlur);
    return () => {
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('mousedown', onDown, true);
      window.removeEventListener('blur', onBlur);
      setRecording(false);
    };
  }, [c.id, add]); // eslint-disable-line react-hooks/exhaustive-deps
  return <span ref={me} className="recording">press a key{add ? ' to add' : ''}…</span>;
}
