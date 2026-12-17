// What the desktop app (Electron preload) offers the page; absent in a plain browser.

export interface Host {
  isApp: true;
  openFolder(): Promise<string | null>;
  openFile(title: string): Promise<string | null>;
  setRoots(roots: string[]): void;       // remembered for the next start
  setTheme(theme: 'dark' | 'light'): void;
  restartServer(): void;
  showLog(): void;
  toggleDevTools(): void;
  reload(): void;
  zoom(delta: number | null): void;      // null: actual size
  quit(): void;
}

declare global {
  interface Window { pwnixHost?: Host }
}

export const host: Host | null = typeof window !== 'undefined' && window.pwnixHost ? window.pwnixHost : null;
export const isApp = !!host;
