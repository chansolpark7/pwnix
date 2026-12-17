# Pwnix

Pwnix records **everything** a target program does while your exploit runs against it: every
instruction, memory write, syscall and byte of I/O. You then go back and forth through that
recording on your own machine, like a debugger that can run backwards.

It has two parts. The only thing they share is the run folder the recorder writes.

| | Recorder (`pwnix.recorder`) | Analyzer (`pwnix.analyzer`, `web/`, `desktop/`) |
|---|---|---|
| What it does | Runs the target under gdb and records instructions, memory writes, syscalls and I/O | Indexes a recording into SQLite and shows the state at any point, plus analyses |
| Where it runs | Linux or WSL, locally or on a remote server over ssh. The server needs only `python3` and `gdb` | Linux, WSL or Windows |
| How you use it | In your `solve.py`, replace `sh.process(...)` with `rec.process(...)` | Browser UI, Windows desktop app, Python API, CLI |

Design rule: **no guessing.** Everything shown comes from facts in the recording and fixed rules
(instruction semantics, the ABI, glibc's structures). If the rules don't cover something, it is
shown as unknown.

## Setup

You need:

- Linux or WSL to record. Recording uses ptrace and gdb, so it does not run on Windows itself.
- Python 3.10 or newer, and gdb built with Python (Ubuntu's gdb package is).
- For the analyzer on Windows (optional): Windows Python 3.10 or newer.
- For the desktop app (optional): Node.js 20 or newer.

### 1. WSL (Windows only)

In PowerShell:

```powershell
wsl --install -d Ubuntu-22.04
```

Restart if it asks you to, then open "Ubuntu" from the Start menu and pick a user name and
password. Everything in steps 2 and 3 runs inside that Ubuntu shell.

### 2. System packages

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip gdb
sudo apt install -y gcc gcc-multilib make     # only to run the tests (they build small C targets)
```

pwndbg, GEF or anything else in `~/.gdbinit` is fine: the recorder starts gdb with `-nx`, which
skips that file.

### 3. Pwnix

```bash
git clone https://github.com/chansolpark7/pwnix.git
cd pwnix
python3 -m venv .venv
. .venv/bin/activate                     # do this in every new shell (or point your IDE at .venv)
python3 -m pip install -e ".[analyzer]"  # add ,test to run the tests: ".[analyzer,test]"
```

On Ubuntu 23.04 and newer, `pip install` outside a venv fails with
`externally-managed-environment`, so don't skip the venv.

Check that it works:

```bash
pwnix-analyze --help
gdb -nx -batch -ex 'python print("gdb python ok")'
```

`-e` (editable) means a `git pull` is all you need to update.

### 4. Analyzer on Windows (optional)

You can skip this step: the analyzer in WSL serves a page that your Windows browser opens.
You only need it to run the analyzer outside WSL, or for the desktop app. In PowerShell, in a
clone on the Windows disk:

```powershell
python -m pip install -e ".[analyzer]"
```

## Recording

### Locally (Linux/WSL)

```python
from pwn import *
from pwnix.recorder import Recorder

rec = Recorder(None)                     # None: run here. Recordings go to ./runs
p = rec.process(["./target"])            # same arguments as pwntools' process()
p.sendline(b"A" * 40)
p.interactive()
run = rec.fetch(p)                       # -> runs/<id>/ (+ the binary and libc in runs/.files/)
print(run.summary["reason"], run.verify())
```

### On a remote server over ssh

Only one line changes: `sh.process(...)` becomes `rec.process(...)`.

```python
sh = ssh(user, host, port=port, password=password)   # log in the way you always do
rec = Recorder(sh)
p = rec.process(["/home/user/challenge/target"], env={"X": "1"})
p.sendline(payload)
p.interactive()
run = rec.fetch(p)                       # copies the recording to ./runs/<id>/
```

- `rec.process(argv, executable=, env=, cwd=, tty=, aslr=, run_id=)` takes the arguments of
  `ssh.process`. It returns an ordinary pwntools tube with `p.run_id` and `p.fetch()` added.
- The recorder agent is uploaded on first use to `/tmp/pwnrec-<you>-<account>/` on the server
  (mode 700). That folder is checked by hash before every run. Recordings are deleted from the
  server after `fetch` (pass `keep_remote=True` to keep them).
- `with Recorder(sh) as rec:` closes the tubes and fetches everything when the block ends.
- `fetch` also downloads the files the program mapped (binary, libc, ld), once per content, to
  `runs/.files/`. The analyzer uses them for symbols, PLT names, debug info and heap layouts.
- Options: `Recorder(sh, max_steps=, alarm="pass", step_libs=True, keep_remote=True, runs="runs")`.
- An ssh ControlMaster socket you already opened works too:
  `Recorder(SharedTransport(socket, host, port, user))` (from `pwnix.recorder.transport`).

### Ctrl-C

If your script is stuck reading (`recvuntil`, `recvall`, ...) while the target waits for input,
Ctrl-C stops only the **target**. The recording ends normally, the read gets EOF as usual, and your
script goes on, so a `rec.fetch(p)` later in the script still runs. Press Ctrl-C again to get the
usual `KeyboardInterrupt`. Pass `interrupt="raise"` to turn this off; call `rec.stop(p.run_id)` to
stop the target yourself.

### Without Python: prefix a command

```bash
python3 pwnix/recorder/agent/pwnrec.py run [-v] [--runs DIR] -- ./target arg1 < input
```

stdin, stdout and the exit code pass straight through. Options: `pwnrec.py --help`.

### Good to know

- A recording holds the target's whole memory, so it contains anything the program read
  (flags included). Think before you share a run folder.
- Programs run a few hundred times slower while recorded, so timing-dependent exploits (races) can
  behave differently.
- setuid/setgid bits do not apply under ptrace. Programs that check `TracerPid` notice the
  debugger.
- Only the first thread is followed. If the program starts threads, Events shows a warning from
  that point on.
- If you exec a shell, recording stops at the `exec` and the shell keeps working.

## Analyzing

```bash
pwnix-analyze ui runs/                   # starts a local server and opens the UI in a browser
pwnix-analyze show runs/<id> -t 120      # summary and the registers before tick 120
pwnix-analyze report runs/<id>           # Markdown report
pwnix-analyze diff runs/<a> runs/<b>     # compare two runs
```

In WSL no browser opens. Copy the printed `http://127.0.0.1:...?token=...` URL into your Windows
browser. The token keeps other programs on your machine out.

Main panels:

- Trace, Source and Assembly: step by line or instruction, forward and backward, with breakpoints.
- Registers, Memory and Stack (frames, locals, canary).
- Variables and Structs: types from the debug info, or C declarations you paste.
- Heap: chunks and bins.
- I/O: stdin/stdout buffers.
- Events: crash, overwritten return addresses, ROP, format strings, shellcode, and a report.
- Flow: where a value came from.
- Also Strings, Search, Compare and Files.

Press Ctrl+K for the command palette. Edit → Keyboard Shortcuts lists and changes the keys.

You can open a run folder inside WSL from Windows (`\\wsl.localhost\Ubuntu-22.04\home\...`). Its
index is then kept in `%USERPROFILE%\.cache\pwnix\db`. Runs you open often are faster on the
Windows disk: `Recorder(None, runs="/mnt/c/Users/<you>/pwnix-runs")`.

Python API:

```python
from pwnix.analyzer import open_run
run = open_run("runs/<id>")
st = run.at(120)                         # state just before tick 120
st.regs, st.mem(0x404040, 16)
run.last_writer(0x404040, 120)           # tick that last wrote this byte
run.find(call="strcpy")
```

Compile your target with `-g` to get source lines, variables and struct types.

## Windows desktop app (optional)

The desktop app is a window around the same UI. It needs Windows Python with Pwnix installed (step 4)
and Node.js 20 or newer. From the repository root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-desktop.ps1 -Shortcut
```

The script writes the app to `build\desktop\Pwnix Analyzer-win32-x64\Pwnix Analyzer.exe`. With
`-Shortcut` it also puts an icon on the desktop. **Build it on your own PC:** the app stores the
paths of your Python and your clone, so a copy built by someone else will not start. See
[desktop/README.md](desktop/README.md).

## Tests

These run in Linux/WSL with the test extras and gcc/gcc-multilib installed:

```bash
python3 -m pip install -e ".[analyzer,test]"
python3 -m pytest -q tests/
```

To change the UI, edit `web/` and run `cd web && npm ci && npm run build`. The built files in
`pwnix/analyzer/web/dist` are committed, so you can use Pwnix without Node.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `error: externally-managed-environment` | Use the venv from step 3 |
| `pwnix-analyze: command not found` | Activate the venv: `. .venv/bin/activate` |
| `gdb: command not found`, or gdb has no Python | `sudo apt install gdb` |
| The UI says "bad token" | Open the URL with `?token=...` exactly as the server printed it |

## Layout

```
pwnix/recorder/            recorder: driver (your side), transport, agent/ (runs inside gdb)
pwnix/analyzer/            analyzer: ingest (SQLite), state, analyses, flow/, server/ (FastAPI)
pwnix/analyzer/web/dist/   built UI (committed)
web/                       UI source (React + dockview, Vite)
desktop/                   Windows desktop app (Electron)
tests/                     tests and the small C programs they record
scripts/                   desktop build, icon
```

## License

[MIT](LICENSE)
