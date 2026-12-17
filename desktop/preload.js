// What the page may ask of the app (web/src/host.ts): nothing else of Electron or Node is exposed.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('pwnixHost', {
  isApp: true,
  openFolder: () => ipcRenderer.invoke('pwnix:openFolder'),
  openFile: (title) => ipcRenderer.invoke('pwnix:openFile', String(title || '')),
  setRoots: (roots) => ipcRenderer.send('pwnix:roots', Array.from(roots || [], String)),
  setTheme: (theme) => ipcRenderer.send('pwnix:theme', theme === 'light' ? 'light' : 'dark'),
  zoom: (d) => ipcRenderer.send('pwnix:zoom', d === null ? null : Number(d)),
  toggleDevTools: () => ipcRenderer.send('pwnix:devtools'),
  reload: () => ipcRenderer.send('pwnix:reload'),
  restartServer: () => ipcRenderer.send('pwnix:restart'),
  showLog: () => ipcRenderer.send('pwnix:log'),
  quit: () => ipcRenderer.send('pwnix:quit'),
});
