# Build the Pwnix Analyzer desktop app (Windows). Run it again after every update:
#   powershell -ExecutionPolicy Bypass -File scripts\build-desktop.ps1 [-Python <exe>] [-Shortcut] [-Web]
#
# 1. installs pwnix (editable) into the chosen Python, so Python changes need no rebuild
# 2. with -Web (for whoever changes web/): builds the web UI into pwnix/analyzer/web/dist.
#    Without it the committed build is used, so a checkout stays clean for git pull.
# 3. packages the Electron shell into build\desktop\Pwnix Analyzer-win32-x64\
#    (it remembers that Python in app-config.json and starts it as its child)
# -Shortcut also puts "Pwnix Analyzer" on the desktop.

param(
    [string]$Python = "python",
    [switch]$Shortcut,
    [switch]$Web,
    [switch]$SkipWeb        # the old default; kept so old command lines still work
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Run($exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed (exit $LASTEXITCODE)" }
}

Step "Python: install pwnix (editable) with the analyzer extras"
$pyExe = (& $Python -c "import sys; print(sys.executable)").Trim()
if ($LASTEXITCODE -ne 0 -or -not $pyExe) { throw "Python not found: $Python" }
Run $pyExe @("-m", "pip", "install", "--disable-pip-version-check", "-q", "-e", "$repo[analyzer]")
Run $pyExe @("-c", "import pwnix.analyzer.server, capstone, elftools, pycparser, uvicorn; print('  pwnix analyzer importable')")

if ($Web -and -not $SkipWeb) {
    Step "Web UI: build into pwnix\analyzer\web\dist"
    Push-Location "$repo\web"
    try {
        if (-not (Test-Path node_modules)) { Run "npm" @("ci", "--no-audit", "--no-fund") }
        Run "npm" @("run", "build")
    } finally { Pop-Location }
}

Step "Desktop shell: package with Electron"
Push-Location "$repo\desktop"
try {
    $json = @{ python = $pyExe; repo = $repo; built = (Get-Date).ToString("s") } | ConvertTo-Json
    [IO.File]::WriteAllText("$repo\desktop\app-config.json", $json, (New-Object Text.UTF8Encoding $false))   # no BOM
    if (-not (Test-Path node_modules)) { Run "npm" @("install", "--no-audit", "--no-fund") }
    Run "npm" @("run", "package")
} finally { Pop-Location }

$exe = Join-Path $repo "build\desktop\Pwnix Analyzer-win32-x64\Pwnix Analyzer.exe"
if (-not (Test-Path $exe)) { throw "packaging did not produce $exe" }

if ($Shortcut) {
    Step "Desktop shortcut"
    $lnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Pwnix Analyzer.lnk"
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($lnk)
    $s.TargetPath = $exe
    $s.WorkingDirectory = Split-Path $exe
    $s.Save()
    Write-Host "  $lnk"
}

Step "Done"
Write-Host "  $exe"
Write-Host "  Python: $pyExe"
