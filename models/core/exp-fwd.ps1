# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Windows version of exp-fwd.sh (PowerShell 5.1 or 7): the forward
# simulation experiment of the membership link. Compiles once, then runs the
# checks one after another (one job, no time limit, below-normal priority on
# a share of the cores, a progress line every five minutes) and prints a
# verdict, the time and the peak memory of each:
#   expFalse  length 0  the start exists                     [VIOLATED]
#   expCouple length 0  the build couples (proj = state)     [HOLDS]
#   expWit    length 1  a step changes the projection        [VIOLATED]
#   expObl    length 1  the step is a membership step        [HOLDS]
# -Obl names the obligations file (link_obl_mem.qnt: over the core slice);
# -Row a membership row other than Checkpoint (Page, Passport, RootChange,
# HaltProof) or a branch of the core step (DeliverPage, AdvCheckpoint,
# FaultPassport, OpRootChange, HostStart, FaultOther = the faults on the 24
# other kinds, ...), checked from its free start expInitFree<Row>; -Init
# another start.
#
# Example:
#   powershell -ExecutionPolicy Bypass -File models\core\exp-fwd.ps1 `
#     -WorkDir E:\ewok\cbb\cpb-runs\exp-mem-page -Java E:\ewok\cbb\cpb-runs\cpb-tools\jdk\bin\java.exe `
#     -QuintHome E:\ewok\cbb\cpb-runs\g0-ind\quint-home -Obl link_obl_mem.qnt -Row Page
#
# Ctrl+C stops only the progress output; to stop a check, use Stop-Process
# with the PID the script prints.

param(
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [Parameter(Mandatory = $true)][string]$Java,
    [Parameter(Mandatory = $true)][string]$QuintHome,
    [string]$Obl = "link_obl_membership.qnt",
    [string]$Row = "",
    [string]$Init = "",
    [string[]]$Checks = @("expFalse", "expCouple", "expWit", "expObl"),
    [double]$Share = 0.9,
    [int]$IntervalSeconds = 300
)

$ErrorActionPreference = "Stop"
# -File passes "a,b" as one string: split it into the check names
$Checks = @($Checks | ForEach-Object { $_ -split "," } | Where-Object { $_ })
$CoreDir = $PSScriptRoot
$ModelsDir = Split-Path -Parent $CoreDir
function Say([string]$Text) { Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text) }
if (-not $Init) { $Init = if ($Row) { "expInitFree$Row" } else { "expInit" } }
$Step = "expStep$Row"
$OblInv = "expObl$Row"
$WitInv = "expWit$Row"
# the invariants to compile: the four checks and any other check named
$Invs = (@("expFalse", "expCouple", $WitInv, $OblInv) + ($Checks | Where-Object { $_ -notin @("expFalse", "expCouple", "expWit", "expObl") })) -join ","

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$Java = (Resolve-Path $Java).Path
$env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $Java)
$env:PATH = (Split-Path -Parent $Java) + [System.IO.Path]::PathSeparator + $env:PATH
$env:QUINT_HOME = $QuintHome
$env:npm_config_cache = Join-Path (Split-Path -Parent $WorkDir) "npm-cache"

# Quint from models/package-lock.json, installed again when the lock changed.
$quint = Join-Path $ModelsDir "node_modules\.bin\quint.cmd"
$lockHash = (Get-FileHash -Algorithm SHA256 (Join-Path $ModelsDir "package-lock.json")).Hash
$lockMark = Join-Path $ModelsDir "node_modules\.package-lock.sha256"
if (-not (Test-Path $quint) -or -not (Test-Path $lockMark) -or (Get-Content $lockMark -Raw).Trim() -ne $lockHash) {
    Say "Installing Quint from models/package-lock.json"
    Push-Location $ModelsDir
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & npm ci --ignore-scripts 2>&1 | Out-Host } finally { $ErrorActionPreference = $saved; Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    Set-Content -Path $lockMark -Value $lockHash
}
$versions = Get-Content (Join-Path (Split-Path -Parent $ModelsDir) "tools\versions\versions.toml") -Raw
if ($versions -notmatch '(?ms)^\[apalache\].*?^version\s*=\s*"([^"]+)"') { throw "No Apalache version in tools/versions/versions.toml" }
$apalache = $Matches[1]
$jar = Get-ChildItem -Path $env:QUINT_HOME -Recurse -Filter "apalache.jar" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*apalache-dist-$apalache*" } | Select-Object -First 1
if (-not $jar) { throw "apalache.jar $apalache not found under $($env:QUINT_HOME) (run run-inductive.ps1 once to download it)" }

$memGb = [math]::Floor([int64](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
$heapGb = if ($memGb -gt 40) { $memGb - 20 } else { [math]::Floor($memGb / 2) }
$cores = [Environment]::ProcessorCount
$useCores = [math]::Max(1, [math]::Floor($cores * $Share))
$commit = "$(& git -C $CoreDir rev-parse --short HEAD)".Trim()
$rowName = if ($Row) { $Row } else { "Checkpoint" }
Say ("forward simulation, $Obl $Init obl_tiny, deliver $rowName, commit $commit, heap $heapGb GB of $memGb GB, $useCores of $cores cores, Apalache $apalache")

# the generated files must match their generators (where Python is present)
# (the Windows Store alias "python" exists without Python: it must answer)
$py = $null
foreach ($cand in @("python", "python3", "py")) {
    $cmd = Get-Command $cand -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { continue }
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = "$(& $cmd.Source -c "print('py-ok')" 2>$null)".Trim() } catch { $out = "" } finally { $ErrorActionPreference = $saved }
    if ($out -eq "py-ok") { $py = $cmd.Source; break }
}
if ($py) {
    Push-Location $CoreDir
    try {
        & $py make_core_mem.py --check; if ($LASTEXITCODE) { throw "core_mem.qnt is not up to date" }
        & $py make_link_obligations.py --check; if ($LASTEXITCODE) { throw "the obligations are not up to date" }
    } finally { Pop-Location }
} else { Say "no working python: the generated files are taken as committed" }

# Compile through stream-ir.js, then print the TLA+ module with Apalache.
$json = Join-Path $WorkDir "obl.qnt.json"
$streamIr = (Join-Path $ModelsDir "stream-ir.js") -replace '\\', '/'
$savedNode = $env:NODE_OPTIONS
$env:NODE_OPTIONS = "--require `"$streamIr`" --max-old-space-size=16000"
$env:QJSON = $json
$t0 = Get-Date
Push-Location $CoreDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $quint compile --target=tlaplus --main=obl_tiny "--init=$Init" "--step=$Step" "--invariant=$Invs" $Obl 2> (Join-Path $WorkDir "compile.err") | Out-Null }
finally { $ErrorActionPreference = $saved; Pop-Location; $env:NODE_OPTIONS = $savedNode; Remove-Item Env:QJSON }
if (-not (Test-Path $json) -or (Get-Item $json).Length -eq 0) { Get-Content (Join-Path $WorkDir "compile.err") -Tail 5 | Out-Host; throw "COMPILE FAILED" }
Say ("compiled in {0:N0} s, {1:N0} MB" -f ((Get-Date) - $t0).TotalSeconds, ((Get-Item $json).Length / 1MB))
Push-Location $WorkDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $Java "-Xmx$($heapGb)g" "-Xss16m" -jar $jar.FullName parse --output=obl.tla $json *> parse.log } finally { $ErrorActionPreference = $saved; Pop-Location }
if (-not (Test-Path (Join-Path $WorkDir "obl.tla"))) { Get-Content (Join-Path $WorkDir "parse.log") -Tail 5 | Out-Host; throw "PARSE FAILED" }
Remove-Item $json

$L = "obl_tiny_lobl_"
foreach ($C in $Checks) {
    $len = if ($C -eq "expFalse" -or $C -like "expCouple*") { 0 } else { 1 }
    $want = if ($C -eq "expFalse" -or $C -eq "expWit" -or $C -eq "expTaken") { "violated" } else { "holds" }
    $inv = if ($C -eq "expObl") { "$L$OblInv" } elseif ($C -eq "expWit") { "$L$WitInv" } else { "$L$C" }
    $log = Join-Path $WorkDir "$C.log"
    Say "=== $C length $len (expect $want)"
    $jargs = @("-Xmx$($heapGb)g", "-Xss16m", "-jar", "`"$($jar.FullName)`"", "check", "--no-deadlock", "--init=q_init", "--next=q_step", "--inv=$inv", "--length=$len", "obl.tla")
    $p = Start-Process -FilePath $Java -ArgumentList $jargs -WorkingDirectory $WorkDir -RedirectStandardOutput $log -RedirectStandardError (Join-Path $WorkDir "$C.err") -NoNewWindow -PassThru
    $null = $p.Handle
    try { $p.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { Say "Could not lower the priority: $_" }
    $mask = ([int64]1 -shl [math]::Min($useCores, 62)) - 1
    try { $p.ProcessorAffinity = [IntPtr]$mask } catch { Say "Could not limit the cores: $_" }
    Say ("check started, PID {0}; stop it with: Stop-Process -Id {0}" -f $p.Id)
    $t1 = Get-Date
    $peak = 0
    while (-not $p.WaitForExit($IntervalSeconds * 1000)) {
        $p.Refresh()
        $rss = 0
        Get-CimInstance Win32_Process -Filter "ParentProcessId = $($p.Id) or ProcessId = $($p.Id)" | ForEach-Object { $rss += [int64]$_.WorkingSetSize }
        if ($rss -gt $peak) { $peak = $rss }
        $last = (Get-Content $log -Tail 30 -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*>' } | Select-Object -Last 1)
        Say ("alive {0:N0} min, memory {1:N1} GB (peak {2:N1}), last: {3}" -f ((Get-Date) - $t1).TotalMinutes, ($rss / 1GB), ($peak / 1GB), "$last".Trim())
    }
    $p.Refresh()
    Say ("check rc={0} after {1:N0} min; peak memory seen {2:N1} GB" -f $p.ExitCode, ((Get-Date) - $t1).TotalMinutes, ($peak / 1GB))
    $text = Get-Content $log -Raw
    $got = if ($text -match 'EXITCODE: ERROR \(12\)') { "violated" } elseif ($text -match 'EXITCODE: OK') { "holds" } else { "none" }
    if ($got -eq "none") {
        Write-Host "--- $C.log (end)"; Get-Content $log -Tail 40 | Where-Object { $_ -notmatch '^\s*>' } | Select-Object -Last 15 | Out-Host
        Write-Host "--- $C.err (end)"; Get-Content (Join-Path $WorkDir "$C.err") -Tail 10 -ErrorAction SilentlyContinue | Out-Host
    }
    $as = if ($got -eq $want) { "AS EXPECTED" } else { "UNEXPECTED" }
    Write-Host "VERDICT $C $as (expected $want, got $got)"
}
Say "=== done"
