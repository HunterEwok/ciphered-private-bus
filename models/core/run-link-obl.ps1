# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Windows version of run-link-obl.sh (PowerShell 5.1 or 7): one-step
# obligation of the link to the membership model for one branch of the
# core step (-Branch, a name from BRANCHES in make_link_obligations.py;
# link_obl_membership.qnt, instance obl_tiny), from an arbitrary state:
# every core variable is Apalache's Gen(G), the auxiliary variables of the
# link hold the projection, and the projection satisfies the membership
# inductive invariant. One job, no time limit, below-normal priority on a
# share of the cores, a progress line every five minutes, time and peak
# memory at the end. Everything is written under -WorkDir.
#
# Example:
#   powershell -ExecutionPolicy Bypass -File models\core\run-link-obl.ps1 `
#     -WorkDir E:\runs\link-obl -Java E:\tools\jdk\bin\java.exe `
#     -QuintHome E:\runs\ind\quint-home -Branch DeliverPassport
#
# With -Witness the same run checks the invariant Wit (the projection did
# not change) instead of the obligation; it must report a counterexample:
# a state that meets the precondition and a step of the branch that changes
# the projection, so the obligation does not hold vacuously.
#
# Ctrl+C stops only the progress output; to stop the check, use
# Stop-Process with the PID the script prints.

param(
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [Parameter(Mandatory = $true)][string]$Java,
    [int]$G = 1,
    [double]$Share = 0.9,
    [int]$IntervalSeconds = 300,
    [string]$QuintHome = "",
    [switch]$Witness,
    [string]$Branch = "DeliverPassport"
)

$ErrorActionPreference = "Stop"
$CoreDir = $PSScriptRoot
$ModelsDir = Split-Path -Parent $CoreDir
function Say([string]$Text) { Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text) }

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
# Apalache is taken from a Quint home where run-inductive.ps1 already
# downloaded it (default: <WorkDir>\quint-home).
if (-not $QuintHome) { $QuintHome = Join-Path $WorkDir "quint-home" }
$Java = (Resolve-Path $Java).Path
$env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $Java)
$env:PATH = (Split-Path -Parent $Java) + [System.IO.Path]::PathSeparator + $env:PATH
$env:QUINT_HOME = $QuintHome
$env:npm_config_cache = Join-Path $WorkDir "npm-cache"

# Quint from models/package-lock.json, installed again when the lock changed.
$quint = Join-Path $ModelsDir "node_modules\.bin\quint.cmd"
$lockHash = (Get-FileHash -Algorithm SHA256 (Join-Path $ModelsDir "package-lock.json")).Hash
$lockMark = Join-Path $ModelsDir "node_modules\.package-lock.sha256"
if (-not (Test-Path $quint) -or -not (Test-Path $lockMark) -or (Get-Content $lockMark -Raw).Trim() -ne $lockHash) {
    Say "Installing Quint from models/package-lock.json"
    Push-Location $ModelsDir
    try { & npm ci --ignore-scripts | Out-Host } finally { Pop-Location }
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
$hash = "$(& node (Join-Path $ModelsDir "code-hash.js") (Join-Path $CoreDir "link_obl_membership.qnt"))".Trim()
$Mode = if ($Witness) { "witness" } else { "obligation" }
$Inv = if ($Witness) { "Wit" } else { "q_inv" }
$RunDir = Join-Path $WorkDir ("obl-{0}-{1}-g{2}-{3}" -f $Branch, $Mode, $G, (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
Say ("Branch $Branch, mode {8}, commit {0}, obligation file {1}, G={2}, heap {3} GB of {4} GB, {5} of {6} cores, Apalache {7}" -f $commit, $hash, $G, $heapGb, $memGb, $useCores, $cores, $apalache, $Mode)
Say "Run folder $RunDir"

# Compile to Quint's intermediate representation through stream-ir.js (the
# representation is larger than one JavaScript string), then print TLA+.
$json = Join-Path $RunDir "obl.qnt.json"
$streamIr = (Join-Path $ModelsDir "stream-ir.js") -replace '\\', '/'
$savedNode = $env:NODE_OPTIONS
$env:NODE_OPTIONS = "--require `"$streamIr`" --max-old-space-size=16000"
$env:QJSON = $json
$t0 = Get-Date
Push-Location $CoreDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $quint compile --target=tlaplus --main=obl_tiny --init=oblInit --step=b$Branch --invariant=inv$Branch link_obl_membership.qnt 2> (Join-Path $RunDir "compile.err") | Out-Null }
finally { $ErrorActionPreference = $saved; Pop-Location; $env:NODE_OPTIONS = $savedNode; Remove-Item Env:QJSON }
if (-not (Test-Path $json)) { Get-Content (Join-Path $RunDir "compile.err") -Tail 10 | Out-Host; throw "Quint wrote no intermediate representation" }
Say ("Compiled in {0:N0} s, {1:N0} MB" -f ((Get-Date) - $t0).TotalSeconds, ((Get-Item $json).Length / 1MB))
Push-Location $RunDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $Java "-Xmx16g" -jar $jar.FullName parse --output=obl.tla $json *> parse.log } finally { $ErrorActionPreference = $saved; Pop-Location }
if (-not (Test-Path (Join-Path $RunDir "obl.tla"))) { Get-Content (Join-Path $RunDir "parse.log") -Tail 10 | Out-Host; throw "Apalache printed no TLA+ module" }
Remove-Item $json
Say "TLA+ module written"

$P = "obl_tiny_lobl_lobl_core_"; $L = "obl_tiny_lobl_"; $G1 = $G + 1
# the witness: the projection changed, or for a branch whose obligation is
# a stutter, a step of the branch was taken
$Wit = if (Select-String -Quiet -SimpleMatch -Pattern "val wit$Branch = not(taken)" -Path (Join-Path $CoreDir "link_obl_membership.qnt")) { "~${L}taken" } else { "${L}mPrev = ${L}proj" }
$wrapper = @"
---- MODULE g$G ----
EXTENDS obl
GInit ==
  ${P}nodes = [d \in ${P}DEVICES |-> Gen($G)]
  /\ ${P}net = Gen($G1)
  /\ ${P}ikNext = Gen(1) /\ ${P}advIk = Gen($G) /\ ${P}rcs = Gen($G)
  /\ ${P}history = Gen($G) /\ ${P}issued = Gen($G) /\ ${P}got = Gen($G)
  /\ ${P}execd = Gen($G) /\ ${P}delivered = Gen($G) /\ ${P}named = Gen($G)
  /\ ${P}broken = Gen($G) /\ ${P}seen = Gen($G)
  /\ ${L}rootMem = Gen($G) /\ ${L}hpMem = Gen($G) /\ ${L}nodeMem = Gen($G) /\ ${L}tMem = Gen($G)
  /\ ${L}mPrev = ${L}proj /\ ${L}mPrev2 = ${L}mPrev /\ ${L}mBad = <<>> /\ ${L}netPrev = ${P}net /\ ${L}taken = FALSE
  /\ ${L}oblPre
Wit == $Wit
====
"@
[System.IO.File]::WriteAllText((Join-Path $RunDir "g$G.tla"), $wrapper)

$log = Join-Path $RunDir "check.log"
$jargs = @("-Xmx$($heapGb)g", "-Xss16m", "-jar", "`"$($jar.FullName)`"", "check", "--no-deadlock", "--init=GInit", "--next=q_step", "--inv=$Inv", "--length=1", "g$G.tla")
$p = Start-Process -FilePath $Java -ArgumentList $jargs -WorkingDirectory $RunDir -RedirectStandardOutput $log -RedirectStandardError (Join-Path $RunDir "check.err") -NoNewWindow -PassThru
$null = $p.Handle  # keeps the exit code readable after the process ends
try { $p.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { Say "Could not lower the priority: $_" }
# the mask in integer arithmetic (a double loses the "- 1" above 2^53)
$mask = ([int64]1 -shl [math]::Min($useCores, 62)) - 1
try { $p.ProcessorAffinity = [IntPtr]$mask } catch { Say "Could not limit the cores: $_" }
$p.Refresh()
Say ("Affinity 0x{0:X} ({1} cores)" -f [int64]$p.ProcessorAffinity, $useCores)
Say ("Check started, PID {0}; stop it with: Stop-Process -Id {0}" -f $p.Id)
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
Say ("Check ended with exit code {0} after {1:N0} min; peak memory seen {2:N1} GB" -f $p.ExitCode, ((Get-Date) - $t1).TotalMinutes, ($peak / 1GB))
Get-Content $log | Where-Object { $_ -match 'PASS #13|EXITCODE|Checker reports|rror|violat' } | Select-Object -First 8 | Out-Host
$text = Get-Content $log -Raw
if ($Witness) {
    if ($text -match 'EXITCODE: ERROR \(12\)') { Say "WITNESS FOUND: a $Branch step from a state that meets the precondition changes the projection (the obligation is not vacuous)" }
    else { Say "NO WITNESS: the obligation may hold vacuously" }
} else {
    if ($text -match 'EXITCODE: OK') { Say "OBLIGATION HOLDS" } else { Say "OBLIGATION NOT SHOWN (see check.log)" }
}
