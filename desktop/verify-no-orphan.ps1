# Proof that a force-killed host cannot orphan the engine.
#
# Starts a stand-in for the Tauri app, points the frozen sidecar at it with
# --parent-pid, waits for the API, then kills the host with Stop-Process -Force -
# the same path Task Manager's "End task" takes, where no Rust cleanup runs.
# Passes when the engine is gone, the port is free and no process is left behind.
#
#   .\desktop\verify-no-orphan.ps1
#   .\desktop\verify-no-orphan.ps1 -Port 8150
param(
    [string]$Triple = "x86_64-pc-windows-msvc",
    [int]$Port = 8125,
    [int]$GraceSeconds = 20
)

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$suffix = if ($Triple -match "windows") { ".exe" } else { "" }
$engine = Join-Path $repo "desktop\src-tauri\binaries\codeguard-engine-$Triple$suffix"
if (-not (Test-Path $engine)) {
    throw "sidecar missing: $engine (run: python desktop/build_sidecar.py --target $Triple)"
}

# A stand-in for the Tauri host: a process that just sleeps until it is killed.
$parent = Start-Process -FilePath (Get-Process -Id $PID).Path `
    -ArgumentList "-NoProfile", "-Command", "Start-Sleep -Seconds 300" `
    -PassThru -WindowStyle Hidden
Write-Host ("parent pid      : {0}" -f $parent.Id)

$engineProc = Start-Process -FilePath $engine `
    -ArgumentList "serve", "--host", "127.0.0.1", "--port", "$Port", "--parent-pid", "$($parent.Id)" `
    -PassThru -WindowStyle Hidden
Write-Host ("engine pid      : {0}" -f $engineProc.Id)

$watch = [Diagnostics.Stopwatch]::StartNew()
$healthy = $false
while ($watch.Elapsed.TotalSeconds -lt 60) {
    try {
        $response = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/api/health" -TimeoutSec 2
        if ($response.StatusCode -eq 200) { $healthy = $true; break }
    } catch { Start-Sleep -Milliseconds 400 }
}
if (-not $healthy) { throw "engine never became healthy on port $Port" }
Write-Host ("health          : 200 after {0:N2}s" -f $watch.Elapsed.TotalSeconds)

$engineProc.Refresh()
if ($engineProc.HasExited) { throw "engine exited before the parent was killed" }

Write-Host "killing parent  : Stop-Process -Force"
Stop-Process -Id $parent.Id -Force
$killClock = [Diagnostics.Stopwatch]::StartNew()

$exited = $false
while ($killClock.Elapsed.TotalSeconds -lt $GraceSeconds) {
    Start-Sleep -Milliseconds 250
    $engineProc.Refresh()
    if ($engineProc.HasExited) { $exited = $true; break }
}

# The engine is a PyInstaller one-file binary: bootloader parent + child. A process
# lingers in the table for a moment after exit, so let it settle before judging.
$name = "codeguard-engine-$Triple"
$settle = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep -Milliseconds 300
    $stragglers = Get-Process -Name $name -ErrorAction SilentlyContinue
} while ($stragglers -and $settle.Elapsed.TotalSeconds -lt 8)
if (-not $stragglers) { $stragglers = $null }

$portClosed = $false
try {
    $stream = New-Object Net.Sockets.TcpClient
    $connect = $stream.BeginConnect("127.0.0.1", $Port, $null, $null)
    $portClosed = -not $connect.AsyncWaitHandle.WaitOne(500)
    $stream.Close()
} catch { $portClosed = $true }

Write-Host ("engine exited   : {0} after {1:N2}s" -f $exited, $killClock.Elapsed.TotalSeconds)
Write-Host ("port closed     : {0}" -f $portClosed)
Write-Host ("stragglers      : {0}" -f $(if ($stragglers) { ($stragglers.Id -join ", ") } else { "none" }))

if ($stragglers) { $stragglers | Stop-Process -Force -ErrorAction SilentlyContinue }
if (-not $exited) { throw "FAIL: engine outlived its parent" }
if ($stragglers) { throw "FAIL: orphaned engine processes remain" }
if (-not $portClosed) { throw "FAIL: the engine still holds port $Port" }

Write-Host "RESULT          : PASS - no orphan"
