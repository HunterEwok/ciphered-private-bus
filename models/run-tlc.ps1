# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Exhaustive TLC run of a state machine model (a folder under models/, named
# by -Model) on a shared machine, with progress output. Works in Windows
# PowerShell 5.1 and PowerShell 7.
#
# It compiles an instance of the model's instances.qnt to TLA+, starts TLC at below-normal
# priority within a share of the CPU cores and memory, prints progress every
# interval, stops TLC if free disk space falls below a limit, and writes a
# summary at the end. Everything is written under -WorkDir.
#
# Example:
#   powershell -ExecutionPolicy Bypass -File models\run-tlc.ps1 -Model channels `
#     -WorkDir D:\runs -Java C:\jdk\bin\java.exe
#
# Ctrl+C stops only the progress output; TLC keeps running. To stop TLC, use
# Stop-Process with the PID the script prints. To continue a stopped run from
# its last checkpoint, pass -Recover with the checkpoint folder (states\<date>).
# A run that ends with a verdict deletes its checkpoint and temporary files;
# the log and the summary stay.
# TLC writes a checkpoint every -CheckpointMinutes (default 60); 0 writes none,
# which saves disk space and time, but a stopped run then starts over.
# The state queue on disk is compressed (-gzip): about a sixth of the space
# at the same speed.
#
# -Probes checks the translation to TLA+ instead: it runs TLC on every probe
# instance (each must violate `safety`) and on every witness (each must be
# violated), as listed in the model's checks.json, one after another with -TimeoutMinutes each, and prints a table of
# expected and actual outcomes. A run that reaches its time limit has no
# verdict and counts as a failure.
#
# -View runs the instance and state view named under "view" in checks.json
# (file, instance, operator) with the TLC option VIEW: TLC keeps one state per
# value of the view. The view is proven exact for `safety` on its own instance
# only (models/<model>/view.qnt, section "bisim" of run-inductive.ps1), so
# -View refuses -Probes, -Temporal, another -Invariant and another -Main. The
# summary records the hash of the view's file next to the model hash.
#
# -Fp picks TLC's fingerprint function (0 to 130); without it TLC picks one at
# random. The summary records the one used. An exhaustive run can miss a state
# only if two distinct states share a fingerprint; a second run with another
# function makes the same miss need a collision in both runs.
#
# Exit status: 0 no error found (with -Probes: every outcome as expected),
# 2 invariant violated, 3 no verdict (time limit, disk limit, or an error).

param(
    [Parameter(Mandatory = $true)][string]$Model,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [string]$Java = "java",
    [string]$Main = "",
    [string]$Invariant = "safety",
    [string]$Temporal = "",
    [double]$Share = 0.9,
    [int]$MinFreeDiskPercent = 15,
    [int]$IntervalSeconds = 60,
    [string]$Recover = "",
    [int]$CheckpointMinutes = 60,
    [int]$TimeoutMinutes = 0,
    [switch]$Probes,
    [switch]$View,
    [int]$Fp = -1,
    [string]$ToolsDir = ""
)

$ErrorActionPreference = "Stop"
$TlaToolsVersion = "1.7.4"
$TlaToolsUrl = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
$ApalacheModules = @("Apalache.tla", "Variants.tla", "Option.tla", "__apalache_folds.tla", "__apalache_internal.tla")

$ModelsDir = $PSScriptRoot
$ModelDir = Join-Path $ModelsDir $Model
if (-not (Test-Path (Join-Path $ModelDir "checks.json"))) { throw "No model $Model (models/$Model/checks.json)" }
$Checks = Get-Content (Join-Path $ModelDir "checks.json") -Raw | ConvertFrom-Json
$SourceFile = "instances.qnt"
if ($View) {
    if (-not $Checks.view) { throw "models/$Model/checks.json has no view" }
    if ($Probes -or $Temporal -or $Invariant -ne "safety") { throw "-View is proven for safety only: no -Probes, -Temporal or -Invariant" }
    if ($Main -and $Main -ne $Checks.view.instance) { throw "-View is proven for the instance $($Checks.view.instance) only, not $Main" }
    $SourceFile = $Checks.view.file
    if (-not $Main) { $Main = $Checks.view.instance }
}
if (-not $Main) { $Main = $Checks.tlcInstance }
$OnWindows = [System.IO.Path]::DirectorySeparatorChar -eq '\'

function Say([string]$Text) { Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text) }

function Get-TotalMemoryBytes {
    if ($OnWindows) { return [int64](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory }
    $line = (Get-Content /proc/meminfo | Where-Object { $_ -like "MemTotal:*" })
    return [int64](($line -split "\s+")[1]) * 1024
}

function Get-FreeDiskPercent([string]$Path) {
    $drive = New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot((Resolve-Path $Path).Path))
    return [math]::Round(100.0 * $drive.AvailableFreeSpace / $drive.TotalSize, 1)
}

function Get-ModelHash {
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path $ModelDir "$Model.qnt")) +
             [System.IO.File]::ReadAllBytes((Join-Path $ModelDir "instances.qnt"))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hex = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") })
    return $hex.Substring(0, 12)
}

function Format-Count([int64]$N) { return $N.ToString("N0", [System.Globalization.CultureInfo]::InvariantCulture) }

# Runs a native command and returns its standard output lines. Standard error
# is collected separately: Windows PowerShell 5.1 would otherwise turn any
# line on it into a terminating error.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $script:NativeErrors = @()
    try {
        $out = & $Exe @Arguments 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { $script:NativeErrors += $_.ToString() } else { "$_" }
        }
        $script:NativeExit = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    return $out
}

# ------------------------------------------------------------------ probes mode
if ($Probes) {
    # Liveness probes need -Temporal and a long run, so checks.json leaves them out.
    $runs = @($Checks.probes | ForEach-Object { , @("probe_$_", "safety") }) +
            @($Checks.witnesses | ForEach-Object { , @($Checks.witnessInstance, $_) })
    $limit = if ($TimeoutMinutes -gt 0) { $TimeoutMinutes } else { 30 }
    $hostExe = (Get-Process -Id $PID).Path
    $rows = @(); $failures = 0
    foreach ($run in $runs) {
        $runMain = $run[0]; $runInv = $run[1]
        Say ("=== {0} / {1}: expected violated, limit {2} min" -f $runMain, $runInv, $limit)
        $childArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath, "-Model", $Model, "-WorkDir", $WorkDir,
                       "-Java", $Java, "-Main", $runMain, "-Invariant", $runInv, "-Share", "$Share",
                       "-MinFreeDiskPercent", "$MinFreeDiskPercent", "-IntervalSeconds", "$IntervalSeconds",
                       "-TimeoutMinutes", "$limit")
        $t0 = Get-Date
        & $hostExe @childArgs
        $code = $LASTEXITCODE
        $got = switch ($code) { 0 { "holds" } 2 { "violated" } default { "no verdict" } }
        $pass = $got -eq "violated"
        if (-not $pass) { $failures++ }
        $rows += ("{0,-4}  {1,-26} {2,-20} {3,-10} {4,6:N1} min" -f `
            $(if ($pass) { "pass" } else { "FAIL" }), $runMain, $runInv, $got, ((Get-Date) - $t0).TotalMinutes)
    }
    $table = @("model hash: $(Get-ModelHash)", "expected for every row: violated", "") + $rows +
             @("", $(if ($failures -eq 0) { "all outcomes as expected" } else { "$failures outcome(s) not as expected" }))
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $tableFile = Join-Path $WorkDir ("probes-{0}-{1}.txt" -f $Model, (Get-Date -Format "yyyyMMdd-HHmmss"))
    [System.IO.File]::WriteAllLines($tableFile, $table)
    Say "Probe table ($tableFile):"
    $table | ForEach-Object { Write-Host "  $_" }
    if ($failures -eq 0) { exit 0 } else { exit 1 }
}

# ------------------------------------------------------------------ preparation
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
# Downloaded tools (Apalache, tla2tools.jar) live once in -ToolsDir, by
# default cpb-tools next to the work folder, and are shared by every work
# folder there. A copy an older run left in a sibling work folder is used
# where it is, so nothing is downloaded twice.
if (-not $ToolsDir) { $ToolsDir = Join-Path (Split-Path -Parent $WorkDir) "cpb-tools" }
New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
$ToolsDir = (Resolve-Path $ToolsDir).Path
function Find-Tool([string]$Rel) {
    $places = @($ToolsDir, $WorkDir) + @(Get-ChildItem -Path (Split-Path -Parent $WorkDir) -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($p in $places) {
        $f = Join-Path $p $Rel
        if (Test-Path $f) { return (Resolve-Path $f).Path }
    }
    return $null
}

# Quint starts Apalache with the java found on the PATH, so put the given Java
# first on it.
if ($Java -ne "java") {
    $Java = (Resolve-Path $Java).Path
    $javaBin = Split-Path -Parent $Java
    $env:JAVA_HOME = Split-Path -Parent $javaBin
    $env:PATH = $javaBin + [System.IO.Path]::PathSeparator + $env:PATH
}
$env:QUINT_HOME = Join-Path $ToolsDir "quint-home"
$env:npm_config_cache = Join-Path $ToolsDir "npm-cache"

$quint = Join-Path $ModelsDir ("node_modules/.bin/" + $(if ($OnWindows) { "quint.cmd" } else { "quint" }))
# Quint is installed again whenever models/package-lock.json changed since the
# last install, so a run never uses an older Quint than the commit pins.
$lockHash = (Get-FileHash -Algorithm SHA256 (Join-Path $ModelsDir "package-lock.json")).Hash
$lockMark = Join-Path $ModelsDir "node_modules/.package-lock.sha256"
if (-not (Test-Path $quint) -or -not (Test-Path $lockMark) -or (Get-Content $lockMark -Raw).Trim() -ne $lockHash) {
    Say "Installing Quint from models/package-lock.json"
    Push-Location $ModelsDir
    try { Invoke-Native "npm" @("ci", "--ignore-scripts") | Out-Host } finally { Pop-Location }
    if ($script:NativeExit -ne 0) { $script:NativeErrors | Out-Host; throw "npm ci failed" }
    Set-Content -Path $lockMark -Value $lockHash
}
$versions = Get-Content (Join-Path (Split-Path -Parent $ModelsDir) "tools/versions/versions.toml") -Raw
if ($versions -notmatch '(?ms)^\[apalache\].*?^version\s*=\s*"([^"]+)"') { throw "No Apalache version in tools/versions/versions.toml" }
$apalache = $Matches[1]

$hash = Get-ModelHash
$commit = "$(Invoke-Native "git" @("-C", $ModelDir, "rev-parse", "--short", "HEAD"))".Trim()
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$RunDir = Join-Path $WorkDir ("{0}-{1}-{2}" -f $Model, $Main, $stamp)
New-Item -ItemType Directory -Force -Path $RunDir, (Join-Path $RunDir "tmp") | Out-Null
Say ("Model {0}, commit {1}, instance {2}, run folder {3}" -f $hash, $commit, $Main, $RunDir)

# Compile the instance to TLA+. Quint starts an Apalache server for the
# compilation and stops it afterwards. Each compilation gets a free port of its
# own, from a block chosen by the process id, instead of the shared default
# 8822: a compilation that found the server of the previous one still shutting
# down failed without a message. A failed compilation is tried again on a new
# port, at most three times, and its output is shown.
function Test-Port([int]$P) {
    try { $tcp = New-Object System.Net.Sockets.TcpClient; $tcp.Connect("127.0.0.1", $P); $tcp.Close(); return $true } catch { return $false }
}
$script:NextPort = 60000 + ($PID % 100) * 50
function Get-FreePort {
    for ($k = 0; $k -lt 50; $k++) {
        $p = $script:NextPort; $script:NextPort++
        if (-not (Test-Port $p)) { return $p }
    }
    throw "No free port for the Apalache server below $($script:NextPort)"
}
# A model whose checks.json says "compile": "stream" is too large for the
# JSON that Quint hands to the Apalache server in one string: Quint writes it
# to a file through stream-ir.js instead, and Apalache's own command line
# prints the TLA+ module from that file. Apalache comes from its release.
$Stream = $Checks.compile -eq "stream"
if ($Stream) {
    $apalacheJarPath = Find-Tool "apalache-$apalache\apalache\lib\apalache.jar"
    if (-not $apalacheJarPath) {
        $apaDir = Join-Path $ToolsDir "apalache-$apalache"
        $apalacheJarPath = Join-Path $apaDir "apalache\lib\apalache.jar"
        Say "Downloading Apalache $apalache (about 190 MB) into $ToolsDir"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        # the progress bar of Windows PowerShell 5.1 slows the download many times
        $ProgressPreference = "SilentlyContinue"
        $apaZip = Join-Path $ToolsDir "apalache-$apalache.zip"
        Invoke-WebRequest -Uri "https://github.com/apalache-mc/apalache/releases/download/v$apalache/apalache.zip" -OutFile $apaZip -UseBasicParsing
        Expand-Archive -Path $apaZip -DestinationPath $apaDir -Force
        Remove-Item $apaZip
    }
    Say "Apalache: $apalacheJarPath"
    $apalacheJar = Get-Item $apalacheJarPath
}

Say "Compiling to TLA+"
$spec = Join-Path $RunDir "$Main.tla"
if ($Stream) {
    $json = Join-Path $RunDir "$Main.qnt.json"
    # Quint puts every module of the file into the representation, so the
    # instance is compiled from a file of its own next to the model.
    $text = Get-Content (Join-Path $ModelDir $SourceFile) -Raw
    $m = [regex]::Match($text, "(?ms)^module $Main \{(?:[^\n]*\}\r?$|.*?^\})")
    if (-not $m.Success) { throw "No module $Main in $SourceFile" }
    $one = "_run_$Main.qnt"
    [System.IO.File]::WriteAllText((Join-Path $ModelDir $one), $m.Value + "`n")
    $nodeMb = [math]::Max(4096, [math]::Floor((Get-TotalMemoryBytes) / 1MB * $Share * 0.5))
    $savedNode = $env:NODE_OPTIONS
    # Node reads backslashes in NODE_OPTIONS as escapes, so pass the path with forward slashes.
    $streamIr = (Join-Path $ModelsDir 'stream-ir.js') -replace '\\', '/'
    $env:NODE_OPTIONS = "--require `"$streamIr`" --max-old-space-size=$nodeMb"
    $env:QJSON = $json
    Push-Location $ModelDir
    $streamArgs = @("compile", "--target=tlaplus", "--main=$Main", "--invariant=$Invariant")
    if ($Temporal) { $streamArgs += "--temporal=$Temporal" }
    try { Invoke-Native $quint ($streamArgs + @($one)) | Out-Null }
    finally { Remove-Item $one; Pop-Location; $env:NODE_OPTIONS = $savedNode; Remove-Item Env:QJSON }
    if ($script:NativeExit -ne 0 -or -not (Test-Path $json)) { $script:NativeErrors | Select-Object -Last 20 | Out-Host; throw "Quint wrote no intermediate representation" }
    Say ("Intermediate representation {0} MB; Apalache prints the module" -f [math]::Round((Get-Item $json).Length / 1MB))
    $apaHeap = [math]::Max(4, [math]::Floor((Get-TotalMemoryBytes) / 1GB * $Share * 0.5))
    Push-Location $RunDir
    try { Invoke-Native $Java @("-Xmx$($apaHeap)g", "-jar", $apalacheJar.FullName, "parse", "--output=$spec", $json) | Out-Null } finally { Pop-Location }
    if ($script:NativeExit -ne 0 -or -not (Test-Path $spec)) { $script:NativeErrors | Select-Object -Last 20 | Out-Host; throw "Apalache printed no TLA+ module $Main" }
    Remove-Item $json
} else {
    $compileArgs = @("compile", "--target=tlaplus", "--main=$Main", "--invariant=$Invariant", "--apalache-version=$apalache")
    if ($Temporal) { $compileArgs += "--temporal=$Temporal" }
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $port = Get-FreePort
        Push-Location $ModelDir
        try { $lines = @(Invoke-Native $quint ($compileArgs + @("--server-endpoint=localhost:$port", $SourceFile))) } finally { Pop-Location }
        $start = -1; $end = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($start -lt 0 -and $lines[$i] -match "^-+ MODULE $Main -+$") { $start = $i }
            if ($start -ge 0 -and $lines[$i] -match "^=+$") { $end = $i }
        }
        if ($start -ge 0 -and $end -ge 0) { break }
        Say ("Compilation attempt {0} of 3 produced no TLA+ module {1} (exit code {2}); its output:" -f $attempt, $Main, $script:NativeExit)
        $lines | Select-Object -Last 20 | Out-Host
        $script:NativeErrors | Select-Object -Last 20 | Out-Host
    }
    if ($start -lt 0 -or $end -lt 0) { throw "Compilation produced no TLA+ module $Main after 3 attempts" }
    [System.IO.File]::WriteAllLines($spec, $lines[$start..$end])
}

# Apalache modules the compiled specification extends.
if (-not $Stream) {
    $apalacheJar = Get-ChildItem -Path $env:QUINT_HOME -Recurse -Filter "apalache.jar" |
        Where-Object { $_.FullName -like "*apalache-dist-$apalache*" } | Select-Object -First 1
    if (-not $apalacheJar) { throw "apalache.jar $apalache not found under $($env:QUINT_HOME)" }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($apalacheJar.FullName)
try {
    foreach ($name in $ApalacheModules) {
        $entry = $zip.GetEntry("tla2sany/StandardModules/$name")
        if (-not $entry) { throw "$name not found in apalache.jar" }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $RunDir $name), $true)
    }
} finally { $zip.Dispose() }

# TLC itself.
$tools = Find-Tool "tla2tools-$TlaToolsVersion.jar"
if (-not $tools) {
    $tools = Join-Path $ToolsDir "tla2tools-$TlaToolsVersion.jar"
    Say "Downloading tla2tools.jar $TlaToolsVersion into $ToolsDir"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $TlaToolsUrl -OutFile $tools -UseBasicParsing
}
Say "TLC: $tools"

$cfg = @("INIT q_init", "NEXT q_step", "INVARIANT q_inv")
if ($Temporal) { $cfg += "PROPERTY q_temporalProps" }
$viewLine = @()
if ($View) {
    $cfg += "VIEW $($Checks.view.operator)"
    $vsha = [System.Security.Cryptography.SHA256]::Create()
    $vhash = (-join ($vsha.ComputeHash([System.IO.File]::ReadAllBytes((Join-Path $ModelDir $SourceFile))) |
        ForEach-Object { $_.ToString("x2") })).Substring(0, 12)
    $viewLine = @("view: $SourceFile $vhash, operator $($Checks.view.operator)")
    Say "View $SourceFile $vhash, operator $($Checks.view.operator)"
}
[System.IO.File]::WriteAllLines((Join-Path $RunDir "$Main.cfg"), $cfg)

# Resource limits.
$cores = [Environment]::ProcessorCount
$workers = [math]::Max(1, [math]::Floor($Share * $cores))
$memGb = [math]::Floor((Get-TotalMemoryBytes) / 1GB)
$heapGb = [math]::Max(1, [math]::Floor($memGb * $Share * 0.6))
$directGb = [math]::Max(1, [math]::Floor($memGb * $Share * 0.3))
Say ("Limits: {0} of {1} cores, heap {2} GB, direct memory {3} GB of {4} GB RAM, stop below {5}% free disk" -f `
    $workers, $cores, $heapGb, $directGb, $memGb, $MinFreeDiskPercent)

$tlcArgs = @("-XX:+UseParallelGC", "-Xmx${heapGb}g", "-XX:MaxDirectMemorySize=${directGb}g",
             "-Djava.io.tmpdir=`"$(Join-Path $RunDir 'tmp')`"", "-cp", "`"$tools`"", "tlc2.TLC",
             "-workers", "$workers", "-deadlock", "-gzip", "-checkpoint", "$CheckpointMinutes", "-metadir", "states")
if ($Recover) { $tlcArgs += @("-recover", "`"$Recover`"") }
if ($Fp -ge 0) {
    if ($Fp -gt 130) { throw "-Fp must be between 0 and 130" }
    $tlcArgs += @("-fp", "$Fp")
}
$tlcArgs += "$Main.tla"

$log = Join-Path $RunDir "tlc.log"
$started = Get-Date
$tlc = Start-Process -FilePath $Java -ArgumentList $tlcArgs -WorkingDirectory $RunDir `
    -RedirectStandardOutput $log -RedirectStandardError (Join-Path $RunDir "tlc.err") -PassThru -NoNewWindow
try { $tlc.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { Say "Could not lower the priority: $_" }
Say ("TLC started, PID {0}. Log: {1}" -f $tlc.Id, $log)

# ---------------------------------------------------------------------- progress
$pattern = 'Progress\((\d+)\) at .*?: ([\d,]+) states generated.*?, ([\d,]+) distinct states found \(([\d,]+) ds/min\), ([\d,]+) states left on queue'
$lastQueue = $null; $lastTime = $null; $lastLine = $null; $trend = ""; $stoppedForDisk = $false; $stoppedForTime = $false
while (-not $tlc.HasExited) {
    # Wait in short steps so that a run which ends early is not held for a whole interval.
    $waitUntil = (Get-Date).AddSeconds($IntervalSeconds)
    while (-not $tlc.HasExited -and (Get-Date) -lt $waitUntil) { Start-Sleep -Seconds 1 }
    if ($tlc.HasExited) { break }
    $free = Get-FreeDiskPercent $RunDir
    $elapsed = (Get-Date) - $started
    $line = $null
    if (Test-Path $log) { $line = Get-Content $log -Tail 50 | Where-Object { $_ -match $pattern } | Select-Object -Last 1 }
    if ($line -and ($line -match $pattern)) {
        $depth = $Matches[1]
        $distinct = [int64]($Matches[3] -replace ",", "")
        $rate = [int64]($Matches[4] -replace ",", "")
        $queue = [int64]($Matches[5] -replace ",", "")
        if ($line -ne $lastLine -and $null -ne $lastQueue) {
            $minutes = ((Get-Date) - $lastTime).TotalMinutes
            $perMin = ($queue - $lastQueue) / [math]::Max($minutes, 0.01)
            if ($perMin -lt 0) {
                $eta = [TimeSpan]::FromMinutes($queue / (-$perMin))
                $trend = ", queue shrinking {0}/min, about {1:%d}d {1:hh}h {1:mm}m left at this rate" -f (Format-Count ([int64](-$perMin))), $eta
            } else {
                $trend = ", queue growing {0}/min, end not in sight yet" -f (Format-Count ([int64]$perMin))
            }
        }
        if ($line -ne $lastLine) { $lastQueue = $queue; $lastTime = Get-Date; $lastLine = $line }
        Say ("{0:%d}d {0:hh}:{0:mm} elapsed | depth {1} | distinct {2} (+{3}/min) | queue {4}{5} | disk free {6}%" -f `
            $elapsed, $depth, (Format-Count $distinct), (Format-Count $rate), (Format-Count $queue), $trend, $free)
    } else {
        Say ("{0:%d}d {0:hh}:{0:mm} elapsed | starting | disk free {1}%" -f $elapsed, $free)
    }
    if ($free -lt $MinFreeDiskPercent) {
        Say "Free disk space is below $MinFreeDiskPercent%: stopping TLC. The last checkpoint is kept under states."
        Stop-Process -Id $tlc.Id
        $stoppedForDisk = $true
        break
    }
    if ($TimeoutMinutes -gt 0 -and $elapsed.TotalMinutes -ge $TimeoutMinutes) {
        Say "Time limit of $TimeoutMinutes min reached: stopping TLC. This is not a result."
        Stop-Process -Id $tlc.Id
        $stoppedForTime = $true
        break
    }
}
$tlc.WaitForExit()
$ended = Get-Date

# ----------------------------------------------------------------------- summary
$text = if (Test-Path $log) { Get-Content $log } else { @() }
# TLC also estimates the probability that two distinct states shared a
# fingerprint, which could have left states unexplored; the summary keeps it.
$keys = 'No error has been found|Error:|is violated|were violated|states generated, .* distinct states found|depth of the complete state graph|Finished in|Model checking completed|calculated \(optimistic\)|based on the actual fingerprints'
$result = @($text | Where-Object { $_ -match $keys })
$fpLine = $text | Where-Object { $_ -match 'with fp \d+' } | Select-Object -First 1
$fpUsed = if ($fpLine -and ($fpLine -match 'with fp (\d+)')) { $Matches[1] } else { "" }
$stopped = $stoppedForDisk -or $stoppedForTime
$ok = ($text -match 'No error has been found').Count -gt 0 -and -not $stopped
$violated = ($text -match 'is violated|Temporal properties were violated').Count -gt 0 -and -not $stopped
$summary = @(
    "model hash: $hash",
    "commit: $commit",
    "instance: $Main, invariant: $Invariant$(if ($Temporal) { ", temporal: $Temporal" })",
    "tla2tools: $TlaToolsVersion",
    "fingerprint function: $(if ($fpUsed) { $fpUsed } else { 'not reported' })",
    ("limits: {0} workers of {1} cores, heap {2} GB, direct {3} GB" -f $workers, $cores, $heapGb, $directGb),
    "started: $($started.ToString('u')), ended: $($ended.ToString('u')), elapsed: $($ended - $started)",
    "result: $(if ($ok) { 'no error found' } elseif ($stoppedForDisk) { 'stopped for disk space, not a result' } elseif ($stoppedForTime) { 'stopped at the time limit, not a result' } elseif ($violated) { 'VIOLATED, the trace is in tlc.log' } else { 'no verdict, see tlc.log and tlc.err' })",
    ""
) + $result
if ($viewLine.Count -gt 0) { $summary = $summary[0..2] + $viewLine + $summary[3..($summary.Count - 1)] }
[System.IO.File]::WriteAllLines((Join-Path $RunDir "summary.txt"), $summary)
Say "Summary ($(Join-Path $RunDir 'summary.txt')):"
$summary | ForEach-Object { Write-Host "  $_" }
# A run with a verdict needs no checkpoint: free the disk. A run without one
# keeps its checkpoint under states, so it can continue with -Recover.
if ($ok -or $violated) {
    foreach ($d in @("states", "tmp")) {
        $path = Join-Path $RunDir $d
        if (Test-Path $path) { Remove-Item -Recurse -Force -Path $path -ErrorAction SilentlyContinue }
    }
}
if ($ok) { exit 0 } elseif ($violated) { exit 2 } else { exit 3 }
