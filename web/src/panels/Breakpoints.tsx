// Breakpoints: every breakpoint of this program (shared by its runs), set in Source and Assembly.
// Tick a box to enable or disable one; click a location to go to that breakpoint's next hit
// (Shift: previous). R / C / Shift+C (keys, Run menu, the Source and Assembly toolbars) run from the
// start / continue / continue backwards.
import { addrOf, continueTo, removeAll, removeBp, setAllEnabled, setEnabled, useBps } from '../state/breakpoints';
import { keysOf, useKeymap } from '../commands';
import { hex } from '../fmt';
import { useStore } from '../state/store';
import { Empty, NoRun, Panel } from '../components/common';

export default function BreakpointsPanel() {
  const run = useStore((s) => s.runId);
  useStore((s) => s.summary);
  useKeymap();
  const { list, last } = useBps();
  if (!run) return <Panel><NoRun /></Panel>;
  const allOn = list.every((b) => b.on);
  return (
    <Panel className="breakpoints" toolbar={<>
      <span className="grow" />
      {list.length > 0 && <>
        <button className="ghost" onClick={() => setAllEnabled(!allOn)}>{allOn ? 'Disable all' : 'Enable all'}</button>
        <button className="ghost" onClick={() => { if (confirm(`Remove all ${list.length} breakpoints?`)) removeAll(); }}>Remove all</button>
      </>}
    </>}>
      {!list.length ? (
        <Empty>No breakpoints. Click the margin left of a line in Source or of an instruction in Assembly, or press {keysOf('run.toggleBreakpoint').join(', ') || 'F9'}.
          Then {keysOf('run.fromStart')[0] ?? 'R'} runs from the start to the first one, {keysOf('run.continue')[0] ?? 'C'} / {keysOf('run.continueBack')[0] ?? 'Shift+C'} go to the next / previous.</Empty>
      ) : (
        <table className="bp-list">
          <tbody>
            {list.map((b) => {
              const where = b.file ? null : addrOf(b);
              const missing = !b.file && where === null;
              return (
                <tr key={b.id} className={(b.on ? '' : 'off') + (last?.id === b.id ? ' hit' : '')}>
                  <td style={{ width: 22 }}>
                    <input type="checkbox" checked={b.on} onChange={(e) => setEnabled(b.id, e.target.checked)} title="enabled" />
                  </td>
                  <td className="bp-where mono" title={`go to its next hit (Shift: previous)${b.file ? '\n' + b.file : ''}`}
                      onClick={(e) => continueTo(e.shiftKey ? 'prev' : 'next', b.id)}>
                    {b.label}
                    {where !== null && <span className="faint"> {hex(where)}</span>}
                    {b.at && <span className="faint"> · {b.at.file.split('/').pop()}:{b.at.line}</span>}
                    {missing && <span className="faint"> (its file is not in this run)</span>}
                  </td>
                  <td className="muted mono" style={{ width: 80 }}>{last?.id === b.id ? `t=${last.t}` : ''}</td>
                  <td className="bp-x"><button className="ghost" title="remove" onClick={() => removeBp(b.id)}>×</button></td>
                </tr>);
            })}
          </tbody>
        </table>)}
    </Panel>
  );
}
