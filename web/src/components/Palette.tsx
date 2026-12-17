// Command palette (Ctrl+K): every command (with its keys), runs, and go-to actions for a tick
// number / address / symbol. ":" is the symbol search (G: where a function, library call or
// syscall ran), "run " lists runs (Ctrl+P), "tab " the panels to open (Ctrl+T).
import { useEffect, useMemo, useRef, useState } from 'react';
import { api, type SymGroup } from '../api';
import { hex, isMissing } from '../fmt';
import { closePalette, getState, jumpT, openRun, showMem, useStore } from '../state/store';
import { resolveAddr } from '../state/resolve';
import { isOpen, openPanel, PANEL_META, type PanelId } from '../dock';
import { applies, command, COMMANDS, keysOf, runCommand } from '../commands';

interface Item { id: string; label: string; hint?: string; detail?: string; run: () => void | Promise<void>; keep?: boolean }

export function CommandPalette() {
  const pal = useStore((s) => s.palette);
  if (!pal) return null;
  return <PaletteBox initial={pal.q} />;
}

function PaletteBox({ initial }: { initial: string }) {
  const [q, setQ] = useState(initial);
  const [sel, setSel] = useState(0);
  const [msg, setMsg] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => { input.current?.focus(); }, []);

  // ":" symbol search: asked from the server as the text changes
  const [syms, setSyms] = useState<{ q: string; groups: SymGroup[] } | null>(null);
  useEffect(() => {
    const st = getState();
    const s = q.startsWith(':') ? q.slice(1).trim() : '';
    if (!s || !st.runId || /^\d+$/.test(s)) { setSyms(null); return; }
    const ac = new AbortController();
    const h = setTimeout(() => {
      api.symsearch(st.runId!, s, ac.signal).then((groups) => setSyms({ q: s, groups }), () => {});
    }, 120);
    return () => { clearTimeout(h); ac.abort(); };
  }, [q]);

  const items = useMemo<Item[]>(() => {
    const st = getState();
    const out: Item[] = [];
    const runMode = q.startsWith('run ');
    const tabMode = q.startsWith('tab ');
    if (tabMode) {
      const f = q.slice(4).trim().toLowerCase();
      return PANEL_META.filter((p) => !f || p.title.toLowerCase().includes(f) || p.id.includes(f)).map((p) => ({
        id: 'tab-' + p.id, label: p.title, detail: isOpen(p.id as PanelId) ? 'open' : undefined,
        hint: keysOf(command('view.panel.' + p.id)?.id ?? (p.id === 'strings' ? 'view.strings' : 'edit.keys')).join('  '),
        run: () => openPanel(p.id as PanelId),
      }));
    }
    const gotoMode = q.startsWith(':');
    const s = (gotoMode ? q.slice(1) : runMode ? q.slice(4) : q).trim();
    const low = s.toLowerCase();

    if (runMode || (!gotoMode && low)) {
      for (const r of st.runs) {
        const hay = `${r.id} ${r.binary} ${r.notes.name} ${r.reason ?? ''}`.toLowerCase();
        if (runMode ? hay.includes(low) : low.length >= 2 && hay.includes(low))
          out.push({ id: 'run-' + r.id, label: `${r.id} · ${r.binary}`, detail: `${r.reason ?? '?'}${r.notes.name ? ' · ' + r.notes.name : ''}`,
                     hint: 'open run', run: () => { void openRun(r.id); } });   // the palette closes; the Runs panel shows the progress
      }
      if (runMode) return out.slice(0, 60);
    }

    const go: Item[] = [];
    if (s && st.runId) {
      if (/^\d+$/.test(s)) go.push({ id: 'tick', label: `Go to tick ${s}`, run: () => jumpT(parseInt(s, 10)) });
      go.push({ id: 'mem', label: `Show ${s} in memory`, hint: 'address, symbol, local, register',
        run: async () => { showMem(await resolveAddr(s)); openPanel('memory'); } });
      if (!/^\d+$/.test(s) && (gotoMode || !/^(0x)?[0-9a-f]+$/i.test(s))) {
        go.push({ id: 'exec', label: `Go to next execution of ${s}`, hint: 'code address / symbol',
          run: async () => {
            const r = await api.find(st.runId!, { at: s, t0: st.t + 1 });
            if (isMissing(r)) throw new Error(r.reason);
            const first = r[0] ?? (await api.find(st.runId!, { at: s }) as typeof r)[0];
            if (!first) throw new Error(`${s} is never executed`);
            jumpT(first.i);
          } });
        go.push({ id: 'call', label: `Go to next call of ${s}`, hint: 'library call / syscall',
          run: async () => {
            const r = await api.nav(st.runId!, st.t, 'next', 'call', s);
            if (r.t === null) throw new Error(`no later call of ${s}`);
            jumpT(r.t);
          } });
        go.push({ id: 'resolve', label: `Resolve ${s}`, keep: true,
          run: async () => {
            const r = await api.resolve(st.runId!, s, st.t);
            if (isMissing(r.addr)) throw new Error(r.addr.reason);
            setMsg(`${s} = ${hex(r.addr)}`);
          } });
      }
    }
    if (gotoMode) {
      const out2: Item[] = [];
      if (/^\d+$/.test(s) && go[0]) out2.push(go[0]);
      for (const g of syms?.q === s ? syms.groups : []) {
        const what = g.kind === 'func' ? 'call' : g.kind === 'call' ? 'library call' : 'syscall';
        g.hits.forEach((h, k) => out2.push({
          id: `sym-${g.kind}-${g.name}-${h.t}-${k}`, label: g.name,
          detail: `${what} ${k + 1}/${g.count}${h.from ? ' · from ' + h.from : ''}`,
          hint: `t=${h.t}`, run: () => jumpT(h.t),
        }));
      }
      if (/^(0x[0-9a-f]+|[\w.@]+[+-](0x[0-9a-f]+|\d+))$/i.test(s))       // an address: its executions
        out2.unshift(...go.filter((x) => x.id === 'exec'));
      return out2;
    }

    const cmds: Item[] = [];
    for (const c of COMMANDS) {
      if (!c.menu || !applies(c, {})) continue;
      const title = `${c.menu}: ${c.title}`;
      if (low && !title.toLowerCase().includes(low) && !c.id.includes(low)) continue;
      cmds.push({ id: c.id, label: title, hint: keysOf(c.id).join('  '), run: () => runCommand(c, {}) });
    }
    // a number or address: go-to first; words: commands first
    return /^(\d+|0x[0-9a-f]+)$/i.test(s) ? [...go, ...cmds, ...out] : [...cmds, ...out, ...go];
  }, [q, syms]);

  useEffect(() => setSel(0), [q, syms]);
  useEffect(() => {
    listRef.current?.querySelector('.palette-item.on')?.scrollIntoView({ block: 'nearest' });
  }, [sel]);

  const exec = async (it: Item | undefined) => {
    if (!it) return;
    try { setMsg(null); await it.run(); if (!it.keep) closePalette(); }
    catch (e) { setMsg(String((e as Error).message || e)); }
  };
  const ph = q.startsWith(':') ? 'function, library call or syscall: main, strcpy, read…'
    : q.startsWith('run ') ? 'run id, binary, name…' : q.startsWith('tab ') ? 'panel to open…'
    : 'command, run, tick, address…   (":" symbols, "run " runs, "tab " panels)';

  return (
    <div className="palette-back" onMouseDown={closePalette}>
      <div className="palette" onMouseDown={(e) => e.stopPropagation()}>
        <input ref={input} className="mono" value={q} placeholder={ph} spellCheck={false}
               onChange={(e) => setQ(e.target.value)}
               onKeyDown={(e) => {
                 if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closePalette(); }
                 else if (e.key === 'ArrowDown') { e.preventDefault(); setSel((x) => Math.min(items.length - 1, x + 1)); }
                 else if (e.key === 'ArrowUp') { e.preventDefault(); setSel((x) => Math.max(0, x - 1)); }
                 else if (e.key === 'Enter') { e.preventDefault(); exec(items[sel]); }
               }} />
        {msg && <div className="palette-msg">{msg}</div>}
        <div className="palette-list" ref={listRef}>
          {items.map((c, k) => (
            <div key={c.id} className={'palette-item' + (k === sel ? ' on' : '')} onMouseEnter={() => setSel(k)} onClick={() => exec(c)}>
              <span>{c.label}{c.detail && <span className="muted"> · {c.detail}</span>}</span>
              {c.hint && <span className="muted mono">{c.hint}</span>}
            </div>))}
          {items.length === 0 && <div className="palette-item muted">{q.startsWith(':') && q.slice(1).trim() && syms?.q !== q.slice(1).trim() ? 'searching…' : 'no match'}</div>}
        </div>
      </div>
    </div>
  );
}
