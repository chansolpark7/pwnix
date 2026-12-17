// Shown while no folder is open: open one, or pick a recent one.
import { useEffect, useState } from 'react';
import { command, keysOf, runCommand } from '../commands';
import KeysPanel from '../panels/Keys';
import { AppIcon } from './TitleBar';
import { forgetRecent, recentFolders, setFolders, toast, useStore } from '../state/store';

export function Welcome() {
  useStore((s) => s.toast);              // re-render after a recent folder is forgotten
  const recents = recentFolders();
  const open = command('file.openFolder')!;
  // without a folder there are no panels: the Keyboard Shortcuts table opens here
  const [keys, setKeys] = useState(false);
  useEffect(() => {
    const f = (e: Event) => { if ((e as CustomEvent).detail === 'keys') setKeys(true); };
    window.addEventListener('pwnix:panel', f);
    return () => window.removeEventListener('pwnix:panel', f);
  }, []);
  if (keys) {
    return (
      <div className="welcome welcome-keys">
        <div className="welcome-keys-bar"><button onClick={() => setKeys(false)}>← Back</button><span>Keyboard Shortcuts</span></div>
        <div className="welcome-keys-body"><KeysPanel /></div>
      </div>);
  }
  return (
    <div className="welcome">
      <div className="welcome-inner">
        <h1 className="welcome-title"><AppIcon size={44} /> Pwnix Analyzer</h1>
        <p className="muted">Record once, analyze offline: open the folder your recordings are in (the <code>runs</code> folder).</p>
        <h3>Start</h3>
        <div className="welcome-link" onClick={() => runCommand(open)}>
          Open Folder… <span className="muted">{keysOf(open.id)[0] ?? ''}</span>
        </div>
        <div className="welcome-link" onClick={() => runCommand(command('edit.palette')!)}>
          Command Palette… <span className="muted">{keysOf('edit.palette')[0] ?? ''}</span>
        </div>
        <div className="welcome-link" onClick={() => runCommand(command('edit.keys')!)}>Keyboard Shortcuts</div>
        {recents.length > 0 && <>
          <h3>Recent</h3>
          {recents.map((p) => (
            <div key={p} className="welcome-recent">
              <span className="welcome-link" title={p}
                    onClick={() => setFolders([p]).catch((e) => { toast(String(e.message || e)); forgetRecent(p); })}>
                {p.split(/[\\/]/).filter(Boolean).slice(-2).join('/')}
              </span>
              <span className="muted recent-full">{p}</span>
              <span className="ghost-x" title="remove from the list" onClick={() => forgetRecent(p)}>×</span>
            </div>))}
        </>}
      </div>
    </div>
  );
}
