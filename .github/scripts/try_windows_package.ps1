# Tries what release.yml packaged, on the runner: each installer and the
# portable zip lays down its files, the program starts and stays up, the MCP
# server runs, and the uninstaller leaves nothing behind.
$ErrorActionPreference = 'Stop'

# Never the real profile.
$env:ORYXIS_HOME = Join-Path $env:RUNNER_TEMP 'cryptimus-home'
New-Item -ItemType Directory -Force $env:ORYXIS_HOME | Out-Null

function Test-Program([string]$dir) {
    foreach ($f in 'oryxis.exe', 'oryxis-mcp.exe', 'README.md', 'LICENSE', 'NOTICE') {
        if (-not (Test-Path "$dir\$f")) { throw "$dir has no $f" }
    }
    $pins = & "$dir\oryxis.exe" --font-pins | Out-String | ConvertFrom-Json
    if (-not $pins) { throw 'oryxis.exe --font-pins printed nothing' }

    # There is no open vault here, so it says that and exits with an error.
    $answer = '' | & "$dir\oryxis-mcp.exe" 2>&1 | Out-String
    if ($answer -notmatch 'No vault could be served') { throw "oryxis-mcp.exe said: $answer" }

    $app = Start-Process "$dir\oryxis.exe" -PassThru
    if ($app.WaitForExit(15000)) { throw "oryxis.exe ended by itself with exit code $($app.ExitCode)" }
    $app.Refresh()
    Write-Host "started: window '$($app.MainWindowTitle)', $([int]($app.WorkingSet64 / 1MB)) MB"
    if (-not (Test-Path "$env:ORYXIS_HOME\.oryxis")) { throw 'the app made no data folder' }
    Stop-Process $app -Force
    $app.WaitForExit()
}

function Test-Installer([string]$setup, [string]$dir) {
    Write-Host "== $setup"
    if ((Start-Process ".\$setup" '/S' -Wait -PassThru).ExitCode -ne 0) { throw "$setup failed" }
    Test-Program $dir
    # `_?=` keeps the uninstaller in place, so it can be waited for.
    if ((Start-Process "$dir\uninstall.exe" "/S _?=$dir" -Wait -PassThru).ExitCode -ne 0) { throw 'uninstall failed' }
    $left = Get-ChildItem $dir -ErrorAction SilentlyContinue | Where-Object Name -ne 'uninstall.exe'
    if ($left) { throw "left behind: $($left.Name -join ', ')" }
}

Test-Installer 'oryxis-user-setup-x86_64.exe' "$env:LOCALAPPDATA\Programs\Cryptimus"
Test-Installer 'oryxis-setup-x86_64.exe' "$env:ProgramFiles\Cryptimus"

Write-Host '== portable zip'
$dir = Join-Path $env:RUNNER_TEMP 'portable'
Expand-Archive oryxis-windows-x86_64.zip $dir -Force
Test-Program $dir

Write-Host 'All packages work.'
# Not the exit code oryxis-mcp.exe left behind.
exit 0
