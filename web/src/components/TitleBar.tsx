// Title bar (the desktop app draws no window frame): menus on the left, a command center in the
// middle, the window buttons (drawn by the system over the right end) on the same row.
import { useEffect, useRef, useState } from 'react';
import { applies, keysOf, MENUS, menuCommands, runCommand, useKeymap, type MenuName } from '../commands';
import { forgetRecent, getState, openPalette, recentFolders, setFolders, toast, useStore } from '../state/store';
import { isApp } from '../host';

export function TitleBar() {
  const [open, setOpen] = useState<MenuName | null>(null);
  const bar = useRef<HTMLDivElement>(null);
  const roots = useStore((s) => s.roots);
  const runId = useStore((s) => s.runId);
  useStore((s) => s.scope);              // re-render menus when what applies changes
  useKeymap();

  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => { if (!bar.current?.contains(e.target as Node)) setOpen(null); };
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); setOpen(null); } };
    window.addEventListener('mousedown', down, true);
    window.addEventListener('keydown', key, true);
    const blur = () => setOpen(null);
    window.addEventListener('blur', blur);
    return () => {
      window.removeEventListener('mousedown', down, true); window.removeEventListener('keydown', key, true);
      window.removeEventListener('blur', blur);
    };
  }, [open]);

  const folder = roots?.length ? roots[0].split(/[\\/]/).filter(Boolean).pop() : null;
  useEffect(() => {
    document.title = [runId, folder, 'Pwnix Analyzer'].filter(Boolean).join(' — ');
  }, [runId, folder]);

  return (
    <div ref={bar} className={'titlebar' + (isApp ? ' app-frame' : '')}>
      <span className="tb-logo" title="Pwnix Analyzer"><AppIcon size={16} /></span>
      <span className="tb-menus">
        {MENUS.map((name) => (
          <span key={name} className="tb-menu-wrap">
            <button className={'tb-menu' + (open === name ? ' on' : '')}
                    onMouseDown={(e) => { e.preventDefault(); setOpen(open === name ? null : name); }}
                    onMouseEnter={() => { if (open && open !== name) setOpen(name); }}>{name}</button>
            {open === name && <MenuDrop name={name} close={() => setOpen(null)} />}
          </span>))}
      </span>
      <span className="tb-center">
        <button className="command-center" onClick={() => openPalette('')} title="Command palette (Ctrl+K)">
          <span className="cc-icon">⌕</span>
          <span className="cc-text">{folder ? `${folder}${runId ? ' · ' + runId : ''}` : 'Pwnix Analyzer'}</span>
          <span className="cc-key">{keysOf('edit.palette')[0] ?? ''}</span>
        </button>
      </span>
      <span className="tb-drag" />
      <span className="tb-controls-space" />
    </div>
  );
}

/** The app icon (scripts/make-icon.py draws the same shapes for the exe and the favicon). */
export function AppIcon({ size }: { size: number }) {
  const bars: [number, number][] = [[16, 40], [26, 30], [36, 44], [46, 17]];
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <rect x="2" y="2" width="60" height="60" rx="13" fill="#1f2a3f" />
      {bars.map(([y, w]) => <rect key={'d' + y} x="12" y={y} width={w} height="5" rx="2.5" fill="#6b788f" />)}
      {bars.map(([y, w]) => <rect key={'l' + y} x="12" y={y} width={Math.min(w, 22)} height="5" rx="2.5" fill="#e6ecf5" />)}
      <rect x="32.25" y="12" width="3.5" height="44" rx="1.5" fill="#3794ff" />
      <path d="M28 7H40L34 14.5Z" fill="#3794ff" />
    </svg>);
}

function MenuDrop({ name, close }: { name: MenuName; close: () => void }) {
  const sections = menuCommands(name);
  const recents = name === 'File' ? recentFolders() : [];
  return (
    <div className="menu tb-drop" onMouseDown={(e) => e.preventDefault()}>
      {sections.map((sec, k) => (
        <div key={k}>
          {k > 0 && <div className="menu-sep" />}
          {sec.map((c) => {
            const ok = applies(c, {});
            return (
              <div key={c.id} className={'menu-item' + (ok ? '' : ' disabled')}
                   onClick={() => { if (!ok) return; close(); runCommand(c, {}); }}>
                <span>{c.title}</span><span className="menu-key">{keysOf(c.id)[0] ?? ''}</span>
              </div>);
          })}
          {name === 'File' && k === 0 && recents.length > 0 && (
            <>
              <div className="menu-sep" />
              <div className="menu-head">Open Recent</div>
              {recents.slice(0, 8).map((p) => (
                <div key={p} className="menu-item" title={p}
                     onClick={() => { close(); setFolders([p]).catch((e) => { toast(String(e.message || e)); forgetRecent(p); }); }}>
                  <span className="recent-path">{p}</span>
                  {getState().roots?.[0] === p && <span className="menu-key">open</span>}
                </div>))}
            </>)}
        </div>))}
    </div>
  );
}
