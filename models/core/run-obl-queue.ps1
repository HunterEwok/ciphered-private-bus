# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Windows version of run-obl-queue.sh: runs run-obl.ps1 job after job for
# the lines of a plan file (make_obl_plan.py), one at a time, with no time
# limit, and can be stopped and started again: a job whose output already
# holds a verdict is not run again. The rules per unit are those of
# run-obl-queue.sh (init once per link, instance and G; then unchanged,
# then taken or obligation; or the modes the line names). Every verdict goes
# to <WorkDir>\queue.txt; the output of each job, with its progress line
# every five minutes, is shown in the window and kept in its .out file.
#
# Example:
#   powershell -ExecutionPolicy Bypass -File models\core\run-obl-queue.ps1 `
#     -WorkDir E:\ewok\cbb\cpb-runs\obl -Plan E:\ewok\cbb\cpb-runs\obl\obl-plan-mi2.txt `
#     -Java E:\ewok\cbb\cpb-runs\cpb-tools\jdk\bin\java.exe -QuintHome E:\ewok\cbb\cpb-runs\g0-ind\quint-home

param(
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [Parameter(Mandatory = $true)][string]$Plan,
    [Parameter(Mandatory = $true)][string]$Java,
    [Parameter(Mandatory = $true)][string]$QuintHome,
    [double]$Share = 0.9
)

$ErrorActionPreference = "Stop"
$CoreDir = $PSScriptRoot
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$Q = Join-Path $WorkDir "queue.txt"
function Log([string]$Text) { Write-Host $Text; Add-Content -Path $Q -Value $Text }
$commit = "$(& git -C $CoreDir rev-parse --short HEAD)".Trim()
Log ("=== queue start {0}, commit {1}, plan {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm"), $commit, $Plan)

function Verdict([string]$Out) {
    if (-not (Test-Path $Out)) { return "" }
    $m = Select-String -Path $Out -Pattern '^VERDICT ([A-Z ]+) \(' | Select-Object -Last 1
    if ($m) { return $m.Matches[0].Groups[1].Value.Trim() } else { return "" }
}

function Job([string]$Link, [string]$Inst, [string]$Mode, [string]$B, [int]$G) {
    $name = "$Link-$Inst-$B-$Mode-g$G"
    $out = Join-Path $WorkDir "$name.out"
    $v = Verdict $out
    if ($v) { return $v }
    Log ("=== {0} {1} {2} {3} G={4} start {5}" -f $Link, $Inst, $B, $Mode, $G, (Get-Date -Format "yyyy-MM-dd HH:mm"))
    $script = Join-Path $CoreDir "run-obl.ps1"
    # Windows PowerShell 5.1 turns any stderr line of a redirected native
    # command (an npm warning) into a terminating error under "Stop": the
    # job's own output decides, so stderr is only written to the file.
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $script -RunDir (Join-Path $WorkDir $name) -Java $Java -QuintHome $QuintHome `
            -Link $Link -Instance $Inst -Mode $Mode -Branch $B -G $G -Share $Share *>&1 |
            ForEach-Object { "$_" } | Tee-Object -FilePath $out | Out-Host
    } finally { $ErrorActionPreference = $saved }
    $v = Verdict $out
    if (-not $v) { $v = "NOT SHOWN"; Add-Content -Path $out -Value "VERDICT NOT SHOWN (no verdict line)" }
    $stats = Select-String -Path $out -Pattern 'check rc=' | Select-Object -Last 1
    Log ("=== {0} {1} {2} {3} G={4} end {5} {6} {7}" -f $Link, $Inst, $B, $Mode, $G, (Get-Date -Format "yyyy-MM-dd HH:mm"), $v, "$($stats.Line)")
    return $v
}

$init = @{}
foreach ($line in Get-Content $Plan) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith("#")) { continue }
    $f = $t -split '\s+'
    $link = $f[0]; $inst = $f[1]; $b = $f[2]; $g = [int]$f[3]; $modes = @($f | Select-Object -Skip 4)
    $k = "$link $inst $g"
    if (-not $init.ContainsKey($k)) { $init[$k] = Job $link $inst "init" $b $g }
    if ($init[$k] -ne "SATISFIABLE") { Log "--- $link $inst $b G=$g skipped: init gave $($init[$k])"; continue }
    if ($modes.Count -gt 0) {
        foreach ($m in $modes) { Log "$link $inst $b ${m}: $(Job $link $inst $m $b $g)" }
    } elseif ($link -eq "core") {
        Log "$link $inst $b taken: $(Job $link $inst 'taken' $b $g)"
        Log "$link $inst $b obligation: $(Job $link $inst 'obligation' $b $g)"
    } else {
        $u = Job $link $inst "unchanged" $b $g
        Log "$link $inst $b unchanged: $u"
        if ($u -eq "UNCHANGED") { Log "$link $inst $b taken: $(Job $link $inst 'taken' $b $g)" }
        elseif ($u -eq "CHANGES THE PROJECTION") { Log "$link $inst $b obligation: $(Job $link $inst 'obligation' $b $g)" }
    }
}
Log ("=== queue done {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm"))
