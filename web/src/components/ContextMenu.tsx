// Right-click menu: the commands that apply to what was clicked (a trace line, a byte, a register).
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { closeContextMenu, contextCommands, keysOf, runCommand, useContextMenu } from '../commands';

export function ContextMenu() {
  const m = useContextMenu();
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null);

  useLayoutEffect(() => {
    if (!m || !ref.current) { setPos(null); return; }
    const r = ref.current.getBoundingClientRect();
    const x = Math.min(m.x, window.innerWidth - r.width - 4);
    const y = m.y + r.height > window.innerHeight - 4 ? Math.max(4, m.y - r.height) : m.y;
    setPos({ x, y });
  }, [m]);

  useEffect(() => {
    if (!m) return;
    const down = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) closeContextMenu(); };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); closeContextMenu(); } };
    const away = () => closeContextMenu();
    window.addEventListener('mousedown', down, true);
    window.addEventListener('keydown', key, true);
    window.addEventListener('blur', away);
    window.addEventListener('resize', away);
    return () => {
      window.removeEventListener('mousedown', down, true);
      window.removeEventListener('keydown', key, true);
      window.removeEventListener('blur', away);
      window.removeEventListener('resize', away);
    };
  }, [m]);

  if (!m) return null;
  const sections = contextCommands(m.ctx);
  return (
    <div ref={ref} className="menu ctx-menu" style={{ left: pos?.x ?? m.x, top: pos?.y ?? m.y, visibility: pos ? 'visible' : 'hidden' }}
         onContextMenu={(e) => e.preventDefault()}>
      {sections.length === 0 && <div className="menu-item disabled">nothing to do here</div>}
      {sections.map((sec, k) => (
        <div key={k}>
          {k > 0 && <div className="menu-sep" />}
          {sec.map((c) => (
            <div key={c.id} className="menu-item" onClick={() => { closeContextMenu(); runCommand(c, m.ctx); }}>
              <span>{c.label ? c.label(m.ctx) : c.title}</span>
              <span className="menu-key">{keysOf(c.id)[0] ?? ''}</span>
            </div>))}
        </div>))}
    </div>
  );
}
