# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Proof of a state machine model's safety (a folder under models/, named by
# -Model) with Apalache, from the inductive invariant in the model's
# inductive.qnt, on a shared machine with progress output. Works
# in Windows PowerShell 5.1 and PowerShell 7; needs Java 17 or later, Node, and
# git, but not Python.
#
# Three obligations: init implies IndInv, IndInv and one step imply IndInv, and
# IndInv implies safety; with them the further facts IndInv implies
# ("implied", such as Progress), and the probes that must break IndInv
# ("stepProbes") or Progress ("progressProbes"). Apalache hands each check to
# one solver, which runs on one core. With -Split the second obligation is checked branch by branch of
# the step (the actions listed under "inductive.steps" in the model's
# checks.json, which together are exactly the step, with those the instance
# never enables under "inductive.disabledSteps", each checked to have no
# transition from IndInv), and up to
# -Parallel checks run at the same time. Each check gets its own Apalache
# server at below-normal priority; together they use at most half of the
# -Share of the memory as Java heap (the solver needs memory outside the heap
# too). Everything is written under -WorkDir, with a summary at the end.
#
# Examples:
#   powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model channels `
#     -WorkDir D:\runs -Java C:\jdk\bin\java.exe -Split
#   ... -Model membership -Main large_ind -Split -Parallel 12
#   ... -Model membership -Main large_ind -Split -Parallel 1 -Only RootChangeRights
#
# -Only runs a subset of the checks, to repeat those of an earlier run that
# had no verdict: "init", "safety", an implied fact by name, or step branches named as in the progress
# output (without "step"). Each obligation stands on its own, so the checks of
# two runs of the same model and invariant hashes together make one result;
# the summary of such a run says that it is partial and names its checks.
#
# -Main defaults to "inductive.instance" in checks.json.
#
# -Section names another section of checks.json with the same layout, for a
# second invariant of the model (membership: "convergence"). Such a section
# may name its file ("file", default inductive.qnt), its safety invariant
# ("safety", default modelSafety), further checks on other instances
# ("extra": name, main, init, invariant, each at 0 steps) and the sentence of
# the summary on success ("result"). A section may instead list all its
# checks under "jobs" (name, init, step, invariant, steps, optional main,
# optional "expect": "violated" for a non-vacuity witness, which passes when
# Apalache finds a violation, or "expect": "disabled" for a step branch that the
# instance never enables, which passes when Apalache finds no state of the
# initial action that enables the step); -Only then takes check names.
#
# Exit status: 0 every obligation holds, 1 otherwise.

param(
    [Parameter(Mandatory = $true)][string]$Model,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [string]$Java = "java",
    [string]$Main = "",
    [switch]$Split,
    [int]$Parallel = 0,
    [double]$Share = 0.85,
    [int]$Port = 0,
    [int]$IntervalSeconds = 60,
    [int]$TimeoutHours = 0,
    [string[]]$Only = @(),
    [string]$Section = "inductive"
)

$ErrorActionPreference = "Stop"
$ModelsDir = $PSScriptRoot
$ModelDir = Join-Path $ModelsDir $Model
if (-not (Test-Path (Join-Path $ModelDir "checks.json"))) { throw "No model $Model (models/$Model/checks.json)" }
$Checks = (Get-Content (Join-Path $ModelDir "checks.json") -Raw | ConvertFrom-Json).$Section
if (-not $Checks) { throw "models/$Model/checks.json has no $Section section" }
$File = if ($Checks.file) { $Checks.file } else { "inductive.qnt" }
$SafetyInv = if ($Checks.safety) { $Checks.safety } else { "modelSafety" }
if (-not $Main) { $Main = $Checks.instance }
$OnWindows = [System.IO.Path]::DirectorySeparatorChar -eq '\'

function Say([string]$Text) { Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text) }

# Code hash (code-hash.js): comments, blank lines and line endings do not
# count, so a change of comments keeps the hash of a checked model.
function Get-ShortHash([string[]]$Names) {
    $paths = @($Names | ForEach-Object { Join-Path $ModelDir $_ })
    $h = "$(& node (Join-Path $ModelsDir "code-hash.js") @paths)".Trim()
    if ($h -notmatch '^[0-9a-f]{12}$') { throw "code-hash.js failed: $h" }
    return $h
}

function Format-Span([TimeSpan]$T) { return "{0:%d}d {0:hh}:{0:mm}" -f $T }

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path

# Quint and Apalache use the java found on the PATH.
if ($Java -ne "java") {
    $Java = (Resolve-Path $Java).Path
    $javaBin = Split-Path -Parent $Java
    $env:JAVA_HOME = Split-Path -Parent $javaBin
    $env:PATH = $javaBin + [System.IO.Path]::PathSeparator + $env:PATH
}
$env:QUINT_HOME = Join-Path $WorkDir "quint-home"
$env:npm_config_cache = Join-Path $WorkDir "npm-cache"

$quint = Join-Path $ModelsDir ("node_modules/.bin/" + $(if ($OnWindows) { "quint.cmd" } else { "quint" }))
# Quint is installed again whenever models/package-lock.json changed since the
# last install, so a run never uses an older Quint than the commit pins.
$lockHash = (Get-FileHash -Algorithm SHA256 (Join-Path $ModelsDir "package-lock.json")).Hash
$lockMark = Join-Path $ModelsDir "node_modules/.package-lock.sha256"
if (-not (Test-Path $quint) -or -not (Test-Path $lockMark) -or (Get-Content $lockMark -Raw).Trim() -ne $lockHash) {
    Say "Installing Quint from models/package-lock.json"
    Push-Location $ModelsDir
    try { & npm ci --ignore-scripts | Out-Host } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    Set-Content -Path $lockMark -Value $lockHash
}

$versions = Get-Content (Join-Path (Split-Path -Parent $ModelsDir) "tools/versions/versions.toml") -Raw
if ($versions -notmatch '(?ms)^\[apalache\].*?^version\s*=\s*"([^"]+)"') { throw "No Apalache version in tools/versions/versions.toml" }
$apalache = $Matches[1]

$modelHash = Get-ShortHash @("$Model.qnt", "instances.qnt")
$invHash = Get-ShortHash @($File)
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
$commit = "$(& git -C $ModelDir rev-parse --short HEAD 2>$null)".Trim()
$ErrorActionPreference = $saved
$RunDir = Join-Path $WorkDir ("{0}-{1}-{2}" -f $Model, $Main, (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
Say ("Model {5} {0}, inductive invariant {1}, commit {2}, instance {3}, Apalache {4}" -f $modelHash, $invHash, $commit, $Main, $apalache, $Model)
Say "Run folder $RunDir"

# Apalache itself: Quint downloads it on first use. A cheap check of the small
# instance triggers the download if it is missing.
function Find-ApalacheJar { Get-ChildItem -Path $env:QUINT_HOME -Recurse -Filter "apalache.jar" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*apalache-dist-$apalache*" } | Select-Object -First 1 }
$jar = Find-ApalacheJar
if (-not $jar) {
    Say "Downloading Apalache $apalache"
    Push-Location $ModelDir
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $quint verify "--main=$($Checks.smallInstance)" --init=modelInit --step=modelStep --invariant=IndInv --max-steps=0 "--apalache-version=$apalache" $File 2>&1 | Out-Null }
    finally { $ErrorActionPreference = $saved; Pop-Location }
    $jar = Find-ApalacheJar
    if (-not $jar) { throw "apalache.jar $apalache not found under $($env:QUINT_HOME)" }
}

# A step branch is checked through its alias "ind_<branch>" when the
# inductive file defines one (the alias may group several actions), else by
# its own name.
$IndText = Get-Content (Join-Path $ModelDir $File) -Raw
function Get-StepAction([string]$S) { if ($IndText -match "(?m)^\s*action\s+ind_$S\b") { return "ind_$S" } return $S }

# The checks. Each is (name, init, step, invariant, steps, instance).
if ($Checks.jobs) {
    # A section that lists its checks itself ("jobs": name, init, step,
    # invariant, steps, and optionally main), such as the proof of a TLC view.
    $jobs = @()
    foreach ($j in @($Checks.jobs)) {
        # -Only takes a comma-separated list, so a name must not hold a comma.
        if ($j.name -like "*,*") { throw "Job name holds a comma: $($j.name)" }
        if ($j.expect -and $j.expect -notin @('violated', 'disabled')) { throw "Job $($j.name): expect must be 'violated', 'disabled' or absent, not '$($j.expect)'" }
        $jobs += , @($j.name, $j.init, $j.step, $j.invariant, [int]$j.steps, $(if ($j.main) { $j.main } else { $Main }),
                     $(if ($j.expect) { $j.expect } else { "holds" }))
    }
} else {
$jobs = @(, @("init implies IndInv", "modelInit", "modelStep", "IndInv", 0, $Main))
# An instance with the thief ("thief.instances") takes every branch from
# "thief.steps" and has no disabled branch.
$isThief = $Checks.thief -and (@($Checks.thief.instances) -contains $Main)
$stepList = if ($isThief) { @($Checks.thief.steps) } else { @($Checks.steps) }
$disabledList = if ($isThief) { @() } else { @($Checks.disabledSteps) }
if ($Split) {
    foreach ($s in $stepList) {
        $jobs += , @(("IndInv and {0} imply IndInv" -f ($s -replace '^step', '')), "indInit", (Get-StepAction $s), "IndInv", 1, $Main)
    }
    # Branches the instance never enables ("disabledSteps"): the check passes
    # when no state of IndInv enables the branch.
    foreach ($s in $disabledList) {
        if ($s) { $jobs += , @(("{0} has no transition from IndInv" -f ($s -replace '^step', '')), "indInit", (Get-StepAction $s), "IndInv", 1, $Main, "disabled") }
    }
} else {
    $jobs += , @("IndInv and step imply IndInv", "indInit", "modelStep", "IndInv", 1, $Main)
}
$jobs += , @("IndInv implies safety", "indInit", "modelStep", $SafetyInv, 0, $Main)
# Probes whose defect breaks IndInv after one step of a branch
# ("stepProbes": probe instance and step); each passes when violated.
foreach ($p in @($Checks.stepProbes)) {
    if ($p) { $jobs += , @(("{0} breaks IndInv in {1}" -f $p.probe, ($p.step -replace '^step', '')), "indInit", (Get-StepAction $p.step), "IndInv", 1, $p.probe, "violated") }
}
# Probes whose defect breaks Progress ("progressProbes": probe instances);
# each passes when "IndInv implies Progress" is violated.
foreach ($p in @($Checks.progressProbes)) {
    if ($p) { $jobs += , @(("{0} breaks Progress" -f $p), "indInit", "modelStep", "Progress", 0, $p, "violated") }
}
# Further facts that IndInv implies ("inductive.implied" in checks.json), such
# as the enabledness lemma behind a liveness property.
foreach ($n in @($Checks.implied)) {
    if ($n) { $jobs += , @("IndInv implies $n", "indInit", "modelStep", $n, 0, $Main) }
}
foreach ($x in @($Checks.extra)) {
    if ($x) { $jobs += , @($x.name, $x.init, "modelStep", $x.invariant, 0, $x.main) }
}
}
# With powershell -File a list arrives as one string, "a,b".
$Only = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$totalJobs = $jobs.Count
if ($Only.Count -gt 0) {
    $picked = @()
    $known = @()
    foreach ($j in $jobs) {
        if ($Checks.jobs) { $key = $j[0] } elseif ($j.Count -gt 6 -and $j[6] -eq "violated") { $key = $j[5] } elseif ($j[0] -like "init *") { $key = "init" } elseif ($j[3] -eq $SafetyInv) { $key = "safety" } elseif ($j[3] -ne "IndInv") { $key = $j[3] } else { $key = $j[2] -replace '^(ind_)?step', '' }
        $known += $key
        if ($Only -contains $key) { $picked += , $j }
    }
    foreach ($o in $Only) { if ($known -notcontains $o) { throw "-Only ${o}: not one of $($known -join ', ')" } }
    $jobs = $picked
}

# Resources: every running check has its own server and heap.
if ($Parallel -le 0) { $Parallel = if ($Split) { 8 } else { 1 } }
$Parallel = [math]::Min($Parallel, $jobs.Count)
$cores = [Environment]::ProcessorCount
$Parallel = [math]::Max(1, [math]::Min($Parallel, [math]::Floor($cores * $Share)))
if ($OnWindows) { $memBytes = [int64](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory }
else { $memBytes = [int64](((Get-Content /proc/meminfo | Where-Object { $_ -like "MemTotal:*" }) -split "\s+")[1]) * 1024 }
$memGb = [math]::Floor($memBytes / 1GB)
$heapGb = [math]::Max(2, [math]::Floor($memGb * $Share * 0.5 / $Parallel))
$compat = @()
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
& $Java --sun-misc-unsafe-memory-access=allow -version 2>&1 | Out-Null
if ($LASTEXITCODE -eq 0) { $compat = @("--sun-misc-unsafe-memory-access=allow") }
$ErrorActionPreference = $saved
Say ("{0} checks, {1} at a time, heap {2} GB each, {3} GB RAM, {4} cores" -f $jobs.Count, $Parallel, $heapGb, $memGb, $cores)

# Stopping never throws: a process that is already gone, or a child that
# Windows refuses to stop, must not end the run.
function Stop-Tree($Proc) {
    if (-not $Proc -or $Proc.HasExited) { return }
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
        if ($OnWindows) { & taskkill /PID $Proc.Id /T /F 2>&1 | Out-Null }
        if (-not $Proc.HasExited) { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue }
        $Proc.WaitForExit(10000) | Out-Null
    } catch { } finally { $ErrorActionPreference = $saved }
}

function Test-Port([int]$P) {
    try { $tcp = New-Object System.Net.Sockets.TcpClient; $tcp.Connect("127.0.0.1", $P); $tcp.Close(); return $true } catch { return $false }
}

# Every check gets a port of its own, counting up from -Port and skipping
# ports in use, so that a server still shutting down (or left over from an
# earlier run) never stops the run. Without -Port each run starts from its
# own block of 50 ports chosen by its process id: two runs side by side
# would otherwise both find a port free while the other's server is still
# starting, and one server would fail to bind.
if ($Port -le 0) { $Port = 20000 + ($PID % 800) * 50 }
$script:NextPort = $Port
function Get-FreePort {
    for ($k = 0; $k -lt 1000; $k++) {
        $p = $script:NextPort; $script:NextPort++
        if (-not (Test-Port $p)) { return $p }
    }
    throw "No free port from $Port to $($script:NextPort); pass another -Port"
}

# Starts the server of a slot; the check itself starts once the port answers.
function Start-Check([int]$Index, [int]$Slot) {
    $j = $jobs[$Index]
    $p = Get-FreePort
    $tag = "{0:d2}-{1}" -f ($Index + 1), ($j[2] -replace '^(ind_)?step', '')
    $serverLog = Join-Path $RunDir "$tag-server.log"
    $sargs = $compat + @("-Xmx${heapGb}g", "-jar", "`"$($jar.FullName)`"", "server", "--port=$p")
    $server = Start-Process -FilePath $Java -ArgumentList $sargs -WorkingDirectory $RunDir -PassThru -NoNewWindow `
        -RedirectStandardOutput $serverLog -RedirectStandardError ($serverLog + ".err")
    try { $server.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }
    return [pscustomobject]@{ Index = $Index; Slot = $Slot; Port = $p; Tag = $tag; Server = $server; ServerLog = $serverLog;
                              Quint = $null; Log = (Join-Path $RunDir "$tag.log"); Started = (Get-Date); Waited = 0 }
}

function Start-Quint($C) {
    $j = $jobs[$C.Index]
    $qargs = @("verify", "--main=$($j[5])", "--init=$($j[1])", "--step=$($j[2])", "--invariant=$($j[3])",
               "--max-steps=$($j[4])", "--server-endpoint=localhost:$($C.Port)", $File)
    $exe = if ($OnWindows) { "cmd.exe" } else { $quint }
    $argList = if ($OnWindows) { @("/c", "`"$quint`"") + $qargs } else { $qargs }
    $C.Quint = Start-Process -FilePath $exe -ArgumentList $argList -WorkingDirectory $ModelDir -PassThru -NoNewWindow `
        -RedirectStandardOutput $C.Log -RedirectStandardError ($C.Log + ".err")
    try { $C.Quint.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }
}

function Get-Verdict($C, [bool]$TimedOut) {
    if ($TimedOut) { return "stopped at the time limit" }
    $text = @()
    foreach ($f in @($C.Log, ($C.Log + ".err"))) { if (Test-Path $f) { $text += Get-Content $f } }
    if (($text -match '^\[ok\]').Count -gt 0) { return "holds" }
    # Apalache checks for deadlock: a branch that no state enables is reported
    # as one, which is not a counterexample to the invariant.
    if (($text -match 'deadlock').Count -gt 0) { return "DEADLOCK (no transition of this branch is enabled), see $($C.Log)" }
    if (($text -match '^\[violation\]').Count -gt 0) { return "VIOLATED, see $($C.Log)" }
    # No verdict: name the first error found, the server's first (it is
    # usually the cause, for example an OutOfMemoryError), then Quint's.
    # Running out of memory first, since the solver's log has other lines
    # that mention errors; Java's protobuf warning is not one.
    $cause = ""
    $files = @($C.ServerLog, ($C.ServerLog + ".err"), $C.Log, ($C.Log + ".err")) | Where-Object { Test-Path $_ }
    foreach ($pattern in @('OutOfMemory|Ran out of heap', 'Exception|[Ee]rror')) {
        foreach ($f in $files) {
            if ($cause) { break }
            $hit = Get-Content $f | Where-Object { $_ -match $pattern -and $_ -notmatch 'protobuf|gencode' } | Select-Object -First 1
            if ($hit) { $cause = ": " + $hit.Trim().Substring(0, [math]::Min(160, $hit.Trim().Length)) }
        }
    }
    return "no verdict$cause; see $($C.Log) and $($C.ServerLog)"
}

function Get-FreeGb {
    if ($OnWindows) { return [double](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB }
    return [double](((Get-Content /proc/meminfo | Where-Object { $_ -like "MemAvailable:*" }) -split "\s+")[1]) / 1MB
}
$lastWait = (Get-Date).AddHours(-1)

$results = @{}
$running = @()
$next = 0
$freeSlots = New-Object System.Collections.Generic.Queue[int]
for ($s = 0; $s -lt $Parallel; $s++) { $freeSlots.Enqueue($s) }
$startedAll = Get-Date
$lastReport = Get-Date
try {
    while ($next -lt $jobs.Count -or $running.Count -gt 0) {
        while ($next -lt $jobs.Count -and $freeSlots.Count -gt 0) {
            # A further check starts only while the memory free now still holds
            # its heap and its solver, so that a process of another user never
            # pushes the machine into swap; the first check always starts.
            if ($running.Count -gt 0 -and (Get-FreeGb) -lt ($heapGb + 8)) {
                if (((Get-Date) - $lastWait).TotalMinutes -ge 10) {
                    $lastWait = Get-Date
                    Say ("Waiting: {0:N0} GB free, the next check needs {1} GB" -f (Get-FreeGb), ($heapGb + 8))
                }
                break
            }
            $c = Start-Check $next $freeSlots.Dequeue()
            Say ("Started {0}" -f $jobs[$next][0])
            $running += $c
            $next++
        }
        Start-Sleep -Seconds 1
        $still = @()
        foreach ($c in $running) {
            $done = $false; $timedOut = $false
            if (-not $c.Quint) {
                if (Test-Port $c.Port) { Start-Quint $c }
                elseif ($c.Server.HasExited -or ((Get-Date) - $c.Started).TotalSeconds -gt 180) {
                    $results[$c.Index] = "server did not start, see $($c.ServerLog)"; $done = $true
                }
            } elseif ($c.Quint.HasExited) {
                $results[$c.Index] = Get-Verdict $c $false; $done = $true
                # A witness is expected to be violated: that is its pass.
                if ($jobs[$c.Index].Count -gt 6 -and $jobs[$c.Index][6] -eq "violated") {
                    $results[$c.Index] = if ($results[$c.Index] -like "VIOLATED*") { "violated as expected" }
                                         elseif ($results[$c.Index] -eq "holds") { "HOLDS, a violation was expected" }
                                         else { $results[$c.Index] }
                }
                # A branch the instance never enables: Apalache's deadlock is its pass.
                if ($jobs[$c.Index].Count -gt 6 -and $jobs[$c.Index][6] -eq "disabled") {
                    $results[$c.Index] = if ($results[$c.Index] -like "DEADLOCK*") { "disabled as expected" }
                                         elseif ($results[$c.Index] -eq "holds") { "ENABLED, no transition was expected" }
                                         else { $results[$c.Index] }
                }
            } elseif ($TimeoutHours -gt 0 -and ((Get-Date) - $c.Started).TotalHours -ge $TimeoutHours) {
                Stop-Tree $c.Quint
                $results[$c.Index] = Get-Verdict $c $true; $done = $true
            }
            if ($done) {
                Stop-Tree $c.Server
                $mins = ((Get-Date) - $c.Started).TotalMinutes
                Say ("{0}: {1} ({2:N1} min)" -f $jobs[$c.Index][0], $results[$c.Index], $mins)
                $results[$c.Index] = "{0}|{1:N1}" -f $results[$c.Index], $mins
                $freeSlots.Enqueue($c.Slot)
            } else { $still += $c }
        }
        $running = $still
        if (((Get-Date) - $lastReport).TotalSeconds -ge $IntervalSeconds -and $running.Count -gt 0) {
            $lastReport = Get-Date
            Say ("{0} elapsed | done {1} of {2} | running: {3}" -f (Format-Span ((Get-Date) - $startedAll)), $results.Count,
                $jobs.Count, (($running | ForEach-Object { "{0} {1}" -f ($_.Tag -replace '^\d+-', ''), (Format-Span ((Get-Date) - $_.Started)) }) -join ", "))
        }
    }
} finally {
    foreach ($c in $running) { Stop-Tree $c.Quint; Stop-Tree $c.Server }
}

$rows = @(); $failures = 0
for ($i = 0; $i -lt $jobs.Count; $i++) {
    $verdict, $mins = $results[$i] -split '\|'
    $pass = $verdict -eq "holds" -or $verdict -eq "violated as expected" -or $verdict -eq "disabled as expected"
    if (-not $pass) { $failures++ }
    $rows += ("{0,-4}  {1,-44} {2}  {3,8} min" -f $(if ($pass) { "pass" } else { "FAIL" }), $jobs[$i][0], $verdict, $mins)
}
$summary = @(
    "model: $Model",
    "model hash: $modelHash",
    "inductive invariant hash: $invHash",
    "commit: $commit",
    "instance: $Main$(if ($Split) { ', step split into its branches' })",
    "apalache: $apalache, $Parallel at a time, heap $heapGb GB each",
    "started: $($startedAll.ToString('u')), ended: $((Get-Date).ToString('u')), elapsed: $((Get-Date) - $startedAll)",
    ""
) + $rows + @("", $(if ($Only.Count -gt 0) { "result: partial run, $($jobs.Count) of $totalJobs checks ($($Only -join ', ')), $(if ($failures -eq 0) { 'all as expected' } else { "$failures not as expected" }); a result only together with the other checks on the same hashes" } elseif ($failures -eq 0 -and $Checks.result) { "result: $($Checks.result)" } elseif ($failures -eq 0) { "result: safety holds in every reachable state$(if (@($Checks.implied | Where-Object { $_ }).Count -gt 0) { ', and IndInv implies ' + (@($Checks.implied) -join ', ') })" } else { "result: not proved" }))
[System.IO.File]::WriteAllLines((Join-Path $RunDir "summary.txt"), $summary)
Say "Summary ($(Join-Path $RunDir 'summary.txt')):"
$summary | ForEach-Object { Write-Host "  $_" }
if ($failures -eq 0) { exit 0 } else { exit 1 }
