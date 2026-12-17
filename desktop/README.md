# Pwnix Analyzer desktop app (Windows)

An Electron window around the analyzer, built the way VS Code is. The app starts
`python -m pwnix.analyzer ui [folder] --port 47391 --no-browser --stdin-lifeline` as its child
process and shows its UI. Closing the window stops the server. If the app dies, the server sees its
stdin close and exits.

## Requirements

- Windows Python 3.10 or newer, on PATH or given with `-Python <exe>`. The script installs Pwnix
  into it.
- Node.js 20 or newer with npm, to package Electron. The first build downloads the npm packages
  and Electron.
- Recording still happens in WSL (gdb). The app only analyzes.

## Build

From the repository root (again after each update):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-desktop.ps1            # -Shortcut: desktop icon
```

- The app is written to `build\desktop\Pwnix Analyzer-win32-x64\Pwnix Analyzer.exe`.
- **Each person builds it on their own PC.** The paths of the Python and the clone used for the
  build are stored in the app (`app-config.json`), so a copied build folder does not work.
- Pwnix is installed in editable mode, so after a `git pull` that only changes Python code you just
  restart the app.
- The app uses the UI build committed in `pwnix/analyzer/web/dist`. Pass `-Web` only if you changed
  `web/` yourself. Without it your clone stays unchanged, so `git pull` does not conflict.

## Use

- On the welcome screen, File → Open Folder… (Ctrl+O) picks a runs folder. The app opens it again
  next time. `Pwnix Analyzer.exe <runs folder>` works too, and so do folders inside WSL
  (`\\wsl.localhost\...`).
- There is no window frame. The page draws the title bar (File, Edit, View, Go, Run, Help and the
  command center), and Windows draws minimize, maximize and close at its right end.
- There is no application menu, so every key (Ctrl+W, Ctrl+R, F12, ...) goes to the UI's commands.
  Edit → Keyboard Shortcuts changes them. On the error page, Ctrl+R restarts the server.
- The server uses port 47391 when it is free, so the UI's settings (keys, recent folders, layout)
  are kept between runs.
- Settings and the server log are in `%APPDATA%\Pwnix Analyzer\`.
- `PWNIX_PYTHON` overrides the Python interpreter.
