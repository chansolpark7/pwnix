// Pwnix Analyzer desktop shell: starts `python -m pwnix.analyzer ui` as a child process and shows
// the UI in its own window. Closing the window ends the server (and the server exits by itself
// if this process dies: --stdin-lifeline).
//
// The window has no system frame: the page draws the title bar with its menus (File, Edit, ...)
// and the system draws minimize / maximize / close over its right end (titleBarOverlay). No
// application menu exists, so every key (Ctrl+W, Ctrl+R, F12, ...) reaches the page, whose
// command system handles it. preload.js gives the page `window.pwnixHost` (open-folder dialog,
// zoom, devtools, ...).

const { app, BrowserWindow, Menu, dialog, ipcMain, shell } = require('electron');
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const net = require('net');
const path = require('path');

const userDir = app.getPath('userData');
const cfgPath = path.join(userDir, 'config.json');
const logPath = path.join(userDir, 'server.log');
// written by scripts/build-desktop.ps1: the Python that has pwnix installed
const bundled = readJson(path.join(__dirname, 'app-config.json')) || {};

let cfg = Object.assign({ roots: [], bounds: null }, readJson(cfgPath) || {});
let win = null;
let child = null;
let quitting = false;
let origin = null;       // http://127.0.0.1:<port> of the running server: the only page trusted

function readJson(p) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }
}

function saveCfg() {
  try { fs.mkdirSync(userDir, { recursive: true }); fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2)); } catch { /* ignore */ }
}

function pythonExe() {
  return process.env.PWNIX_PYTHON || cfg.python || bundled.python || (process.platform === 'win32' ? 'python' : 'python3');
}

function message(title, body) {
  const html = `<html><body style="background:#1e1e1e;color:#ccc;font:14px system-ui;margin:0">
    <div style="height:${BAR_H}px;background:#252526;-webkit-app-region:drag;display:flex;align-items:center;padding-left:12px;color:#888;font-size:12px">Pwnix Analyzer</div>
    <div style="padding:24px">
    <h2 style="color:#eee">${title}</h2><pre style="white-space:pre-wrap;color:#aaa">${body
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')}</pre></div></body></html>`;
  if (win) win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html));
}

/** Stop the server; resolves once it has exited (at most ~3 s), so its port is free again. */
function stopServer() {
  const c = child;
  child = null;
  origin = null;
  if (!c || c.exitCode !== null || c.signalCode !== null) return Promise.resolve();
  c.stopping = true;
  const done = new Promise((res) => { c.once('exit', res); setTimeout(res, 3000); });
  try { c.stdin.end(); } catch { /* ignore */ }
  if (process.platform === 'win32') execFile('taskkill', ['/pid', String(c.pid), '/T', '/F'], () => {});
  else c.kill();
  return done;
}

// The page keeps its settings (key bindings, recent folders, layout, theme) in localStorage,
// which belongs to the origin: use the same port every time, another one only if it is taken.
const PORT = 47391;
function freePort(port) {
  return new Promise((res) => {
    const s = net.createServer();
    s.once('error', () => res(0));
    s.listen(port, '127.0.0.1', () => s.close(() => res(port)));
  });
}

// a server that was just stopped may hold the port a moment longer: wait for it, since another
// port is another origin and the page would start without its saved settings
async function pickPort(want) {
  for (let k = 0; k < 20; k++) {
    if (await freePort(want)) return want;
    await new Promise((res) => setTimeout(res, 100));
  }
  return 0;      // taken by something else: any free port
}

let starting = false;
async function startServer() {
  if (starting) return;
  starting = true;
  try { await startServerNow(); } finally { starting = false; }
}

async function startServerNow() {
  await stopServer();
  const port = await pickPort(cfg.port || PORT);
  // the folders open last time (none: the page shows its welcome screen)
  cfg.roots = (cfg.roots || []).filter((r) => fs.existsSync(r));
  const py = pythonExe();
  const args = ['-m', 'pwnix.analyzer', 'ui', ...cfg.roots, '--port', String(port), '--no-browser', '--stdin-lifeline'];
  message('Starting the analyzer…', `${py} ${args.join(' ')}`);
  const log = fs.createWriteStream(logPath, { flags: 'w' });
  const c = spawn(py, args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
                              env: Object.assign({}, process.env, { PYTHONUNBUFFERED: '1', PYTHONIOENCODING: 'utf-8' }) });
  child = c;
  let out = '';
  let tail = '';
  let opened = false;
  c.stdout.on('data', (b) => {
    log.write(b);
    out += b.toString();
    const m = /pwnix analyzer: (http\S+)/.exec(out);
    if (m && !opened && child === c) { opened = true; origin = new URL(m[1]).origin; openUrl(m[1], 0, c); }
  });
  c.stderr.on('data', (b) => { log.write(b); tail = (tail + b.toString()).slice(-4000); });
  c.on('error', (e) => {
    message('Could not start Python', `${py}: ${e.message}\n\nSet the interpreter with PWNIX_PYTHON or run scripts/build-desktop.ps1 again.`);
  });
  c.on('exit', (code) => {
    log.end();
    if (child === c) child = null;
    if (!quitting && !c.stopping && child === null) {
      message('The analyzer stopped', `exit code ${code}\n\n${tail || '(no output)'}\n\nlog: ${logPath}\nCtrl+R restarts it.`);
    }
  });
}

// the server prints its URL just before it listens: retry briefly
function openUrl(url, tries, c) {
  if (!win || child !== c) return;        // a newer server took over: its own URL (token) wins
  win.loadURL(url).then(() => {
    // the "Starting the analyzer…" page stays behind it in the history: Back (the mouse's back
    // button too) would go there. The page itself keeps its state with replaceState only.
    if (win) win.webContents.navigationHistory.clear();
  }).catch(() => {
    if (tries < 50 && child === c) setTimeout(() => openUrl(url, tries + 1, c), 100);
  });
}

// ------------------------------------------------------------------ page <-> app --
const OVERLAY = {
  dark: { color: '#252526', symbolColor: '#cccccc' },
  light: { color: '#f3f3f3', symbolColor: '#2b2b2b' },
};
const BAR_H = 32;      // .titlebar height in the page

// IPC only from the analyzer's own page (not from a page the window was navigated to)
function fromPage(e) {
  if (!win || e.sender !== win.webContents || !origin) return false;
  try { return new URL(e.senderFrame.url).origin === origin; } catch { return false; }
}

// links that leave the analyzer: web pages only, in the default browser
function openOutside(url) {
  try { if (['http:', 'https:'].includes(new URL(url).protocol)) shell.openExternal(url); } catch { /* bad URL */ }
}

ipcMain.handle('pwnix:openFolder', async (e) => {
  if (!fromPage(e)) return null;
  const r = await dialog.showOpenDialog(win, {
    title: 'Open Folder (recordings made by pwnix)', properties: ['openDirectory'], defaultPath: cfg.roots[0],
  });
  return r.canceled || !r.filePaths.length ? null : r.filePaths[0];
});
ipcMain.handle('pwnix:openFile', async (e, title) => {
  if (!fromPage(e)) return null;
  const r = await dialog.showOpenDialog(win, { title: String(title || 'Open File'), properties: ['openFile'] });
  return r.canceled || !r.filePaths.length ? null : r.filePaths[0];
});
ipcMain.on('pwnix:roots', (e, roots) => {
  if (!fromPage(e) || !Array.isArray(roots)) return;
  cfg.roots = roots.filter((r) => typeof r === 'string');
  saveCfg();
});
ipcMain.on('pwnix:theme', (e, theme) => {
  if (!fromPage(e)) return;
  const o = OVERLAY[theme] || OVERLAY.dark;
  try { win.setTitleBarOverlay({ ...o, height: BAR_H }); } catch { /* not supported */ }
  win.setBackgroundColor(o.color);
});
ipcMain.on('pwnix:zoom', (e, d) => {
  if (!fromPage(e)) return;
  const wc = win.webContents;
  wc.setZoomLevel(d === null ? 0 : Math.max(-3, Math.min(5, wc.getZoomLevel() + Number(d))));
});
ipcMain.on('pwnix:devtools', (e) => { if (fromPage(e)) win.webContents.toggleDevTools(); });
ipcMain.on('pwnix:reload', (e) => { if (fromPage(e)) win.webContents.reload(); });
ipcMain.on('pwnix:restart', (e) => { if (fromPage(e)) startServer(); });
ipcMain.on('pwnix:log', (e) => { if (fromPage(e)) shell.openPath(logPath); });
ipcMain.on('pwnix:quit', (e) => { if (fromPage(e)) app.quit(); });

function createWindow() {
  const b = cfg.bounds || { width: 1600, height: 950 };
  win = new BrowserWindow({
    ...b, minWidth: 800, minHeight: 500, backgroundColor: OVERLAY.dark.color,
    title: 'Pwnix Analyzer', icon: path.join(__dirname, 'icon', 'icon.png'), titleBarStyle: 'hidden', titleBarOverlay: { ...OVERLAY.dark, height: BAR_H },
    webPreferences: { contextIsolation: true, sandbox: true, preload: path.join(__dirname, 'preload.js') },
  });
  if (cfg.maximized) win.maximize();
  // links that leave the analyzer open in the default browser
  win.webContents.setWindowOpenHandler(({ url }) => { openOutside(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (e, url) => {
    let o = null;
    try { o = new URL(url).origin; } catch { /* bad URL */ }
    if (origin && o === origin) return;       // the message pages are loaded by us (loadURL), never navigated to
    e.preventDefault();
    openOutside(url);
  });
  // the message pages (starting / stopped) have no title bar of their own: keep keys working there
  win.webContents.on('before-input-event', (e, input) => {
    if (!win.webContents.getURL().startsWith('data:') || input.type !== 'keyDown') return;
    if (input.control && input.key.toLowerCase() === 'r') { e.preventDefault(); startServer(); }
    if (input.control && input.shift && input.key.toLowerCase() === 'i') { e.preventDefault(); win.webContents.toggleDevTools(); }
  });
  win.on('close', () => { cfg.maximized = win.isMaximized(); if (!cfg.maximized) cfg.bounds = win.getBounds(); saveCfg(); });
  win.on('closed', () => { win = null; });
}

// runs folders on a command line (not options, not the exe or main.js itself)
function folderArgs(argv, cwd = process.cwd()) {
  return argv.slice(app.isPackaged ? 1 : 2)
    .filter((a) => !a.startsWith('-'))
    .map((a) => path.resolve(cwd, a))
    .filter((a) => fs.existsSync(a) && fs.statSync(a).isDirectory());
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  // launched again (on a runs folder, or a folder dropped on the exe): open that folder here
  app.on('second-instance', (_e, argv, cwd) => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
    const roots = folderArgs(argv, cwd);
    if (roots.length) { cfg.roots = roots; saveCfg(); startServer(); }
  });
  Menu.setApplicationMenu(null);      // menus are in the page
  app.whenReady().then(async () => {
    // runs folders given on the command line win over the saved ones
    const argRoots = folderArgs(process.argv);
    if (argRoots.length) { cfg.roots = argRoots; saveCfg(); }
    createWindow();
    startServer();
  });
  app.on('before-quit', () => { quitting = true; stopServer(); });
  app.on('window-all-closed', () => app.quit());
}
