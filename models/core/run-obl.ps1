# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Windows version of run-obl.sh (PowerShell 5.1 or 7): one job of the link
# queue, one check of one branch of the core step for one link, from an
# arbitrary state (see run-obl.sh for the links, instances and modes). One
# job, no time limit, below-normal priority on a share of the cores, a
# progress line every five minutes, the verdict, time and peak memory at
# the end. Everything is written under -RunDir; the last line of the
# output is "VERDICT <verdict> (expected <x>, got <y>)".
#
# Example:
#   powershell -ExecutionPolicy Bypass -File models\core\run-obl.ps1 `
#     -RunDir E:\ewok\cbb\cpb-runs\obl\membership-obl_tiny-DeliverPassport-unchanged-g2 `
#     -Java E:\ewok\cbb\cpb-runs\cpb-tools\jdk\bin\java.exe -QuintHome E:\ewok\cbb\cpb-runs\g0-ind\quint-home `
#     -Link membership -Instance obl_tiny -Mode unchanged -Branch DeliverPassport
#
# Ctrl+C stops only the progress output; to stop the check, use
# Stop-Process with the PID the script prints.

param(
    [Parameter(Mandatory = $true)][string]$RunDir,
    [Parameter(Mandatory = $true)][string]$Java,
    [Parameter(Mandatory = $true)][string]$QuintHome,
    [Parameter(Mandatory = $true)][string]$Link,
    [Parameter(Mandatory = $true)][string]$Instance,
    [Parameter(Mandatory = $true)][string]$Mode,
    [Parameter(Mandatory = $true)][string]$Branch,
    [int]$G = 2,
    [double]$Share = 0.9,
    [int]$IntervalSeconds = 300
)

$ErrorActionPreference = "Stop"
$CoreDir = $PSScriptRoot
$ModelsDir = Split-Path -Parent $CoreDir
function Say([string]$Text) { Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Text) }

# ------------------------------------------------------------ the links
$links = @{
    membership = @("link_obl_membership.qnt", "lobl",
        '/\ L_rootMem = [g \in DOMAIN L_M0S.roots |-> [dev |-> Gen(1), v |-> Gen(1), on |-> Gen(1), no |-> Gen(1), last |-> Gen(1), cnt |-> Gen(1), tab |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], inv |-> Gen(1), stop |-> Gen(1), lim |-> Gen(1), pno |-> Gen(1)]]
  /\ L_hpMem = Gen(G)
  /\ L_nodeMem = [m \in DOMAIN L_M0S.nodes |-> [gen |-> Gen(1), rv |-> Gen(1), cno |-> Gen(1), cf |-> Gen(1), ck |-> Gen(1), tno |-> Gen(1), tf |-> Gen(1), tk |-> Gen(1), stage |-> Gen(G), own |-> Gen(1), cache |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], halt |-> Gen(1), rcp |-> Gen(G), rrc |-> Gen(G), rhp |-> Gen(G)]]
  /\ L_tMem = [k \in DOMAIN L_M0S.tpool |-> [gen |-> Gen(1), v |-> Gen(1), no |-> Gen(1), f |-> Gen(1), pno |-> Gen(1), pf |-> Gen(1), cnt |-> Gen(1), tab |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], ch |-> Gen(1), inv |-> Gen(1), k |-> Gen(1)]]
  /\ L_mPrev = L_proj /\ L_mPrev2 = L_mPrev /\ L_mBad = <<>> /\ L_netPrev = P_net /\ L_taken = FALSE')
    channels   = @("link_obl_channels.qnt", "lcobl",
        '/\ L_pubMem = [k \in DOMAIN L_csInit(FALSE).pubs |-> Gen(G)] /\ L_cBel = {}
  /\ L_cx = [openCh |-> Gen(G), src |-> Gen(G), srcRet |-> [k \in DOMAIN L_csInit(FALSE).srcRet |-> Gen(G)], toGrant |-> [k \in DOMAIN L_csInit(FALSE).toGrant |-> Gen(G)], atRot |-> [k \in DOMAIN L_csInit(FALSE).atRot |-> Gen(G)], made |-> Gen(G), kidGen |-> [k \in DOMAIN L_csInit(FALSE).kidGen |-> Gen(G)], kidFirst |-> [k \in DOMAIN L_csInit(FALSE).kidFirst |-> Gen(G)], valid |-> [k \in DOMAIN L_csInit(FALSE).valid |-> Gen(G)], rr |-> [k \in DOMAIN L_csInit(FALSE).rr |-> Gen(G)], srcV |-> [k \in DOMAIN L_csInit(FALSE).srcV |-> Gen(G)], rch |-> [k \in DOMAIN L_csInit(FALSE).rch |-> Gen(G)], rrAt |-> [k \in DOMAIN L_csInit(FALSE).rrAt |-> Gen(G)], cfg |-> [k \in DOMAIN L_csInit(FALSE).cfg |-> Gen(G)], addKid |-> [k \in DOMAIN L_csInit(FALSE).addKid |-> Gen(G)], joined |-> [k \in DOMAIN L_csInit(FALSE).joined |-> Gen(G)], pubs |-> [k \in DOMAIN L_csInit(FALSE).pubs |-> Gen(G)], grants |-> [k \in DOMAIN L_csInit(FALSE).grants |-> Gen(G)], reqs |-> [k \in DOMAIN L_csInit(FALSE).reqs |-> Gen(G)], reqFloor |-> [k \in DOMAIN L_csInit(FALSE).reqFloor |-> Gen(G)], rd |-> [k \in DOMAIN L_csInit(FALSE).rd |-> Gen(G)], ret |-> [k \in DOMAIN L_csInit(FALSE).ret |-> Gen(G)]]
  /\ L_gOpen \in BOOLEAN /\ L_cxObs = L_proj /\ L_taken = FALSE')
    calls      = @("link_obl_calls.qnt", "lkobl",
        '/\ L_cx = [slots |-> [k \in DOMAIN L_ksInit.slots |-> Gen(G)], tep |-> Gen(G), issued |-> Gen(G), owner |-> [k \in DOMAIN L_ksInit.owner |-> Gen(G)], nera |-> [k \in DOMAIN L_ksInit.nera |-> Gen(G)], era |-> Gen(G), used |-> [k \in DOMAIN L_ksInit.used |-> Gen(G)], shown |-> [k \in DOMAIN L_ksInit.shown |-> Gen(G)], pp |-> [k \in DOMAIN L_ksInit.pp |-> Gen(G)], valid |-> [k \in DOMAIN L_ksInit.valid |-> Gen(G)], ppv |-> Gen(G), rep |-> [k \in DOMAIN L_ksInit.rep |-> Gen(G)], execd |-> [k \in DOMAIN L_ksInit.execd |-> Gen(G)], cm |-> [k \in DOMAIN L_ksInit.cm |-> Gen(G)], vw |-> [k \in DOMAIN L_ksInit.vw |-> Gen(G)], hev |-> Gen(G), call |-> [k \in DOMAIN L_ksInit.call |-> Gen(G)], body |-> [k \in DOMAIN L_ksInit.body |-> Gen(G)]]
  /\ L_cxObs = L_proj /\ L_taken = FALSE /\ L_act = L_NOACT /\ L_coNet = P_net')
    relay      = @("link_obl_relay.qnt", "lrobl",
        '/\ L_cx = [st |-> [k \in DOMAIN L_rsInit.st |-> Gen(G)], hi |-> [k \in DOMAIN L_rsInit.hi |-> Gen(G)], dep |-> [k \in DOMAIN L_rsInit.dep |-> Gen(G)], kg |-> [k \in DOMAIN L_rsInit.kg |-> Gen(G)], fl |-> [k \in DOMAIN L_rsInit.fl |-> Gen(G)], arr |-> Gen(G), conn |-> [k \in DOMAIN L_rsInit.conn |-> Gen(G)], strm |-> [k \in DOMAIN L_rsInit.strm |-> Gen(G)], revoked |-> [k \in DOMAIN L_rsInit.revoked |-> Gen(G)], listed |-> Gen(G), proof |-> [k \in DOMAIN L_rsInit.proof |-> Gen(G)], ev |-> Gen(G), out |-> Gen(G)]
  /\ L_cxObs = L_proj.o /\ L_netPre = P_net /\ L_taken = FALSE /\ L_act = L_NOACT /\ L_coNet = P_net')
    streams    = @("link_obl_streams.qnt", "lsobl",
        '/\ L_cc = [side |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).side |-> Gen(G)], res |-> Gen(G), pend |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).pend |-> Gen(G)], nextK |-> Gen(G), calls |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).calls |-> Gen(G)], done |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).done |-> Gen(G)], replies |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).replies |-> Gen(G)], chunks |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).chunks |-> Gen(G)], lnk |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).lnk |-> Gen(G)], halted |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).halted |-> Gen(G)], gone |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).gone |-> Gen(G)], ev |-> Gen(G), up |-> Gen(G)]
  /\ L_cl = [lOpen |-> Gen(G), lNext |-> Gen(G), lMarked |-> Gen(G), lSent |-> [k \in DOMAIN L_lxInit(FALSE).lSent |-> Gen(G)], lUsed |-> Gen(G), rHold |-> Gen(G), rHigh |-> Gen(G), rHeld |-> Gen(G), op |-> Gen(G), sl |-> Gen(G)]
  /\ L_cf = [sPub |-> Gen(G), sHas |-> [k \in DOMAIN L_fxInit.sHas |-> Gen(G)], hPub |-> Gen(G), hHas |-> [k \in DOMAIN L_fxInit.hHas |-> Gen(G)], hReq |-> [k \in DOMAIN L_fxInit.hReq |-> Gen(G)], served |-> Gen(G), fReq |-> [k \in DOMAIN L_fxInit.fReq |-> Gen(G)], fGot |-> [k \in DOMAIN L_fxInit.fGot |-> Gen(G)], fNext |-> Gen(G), fOn |-> Gen(G)]
  /\ L_pc = L_cProjOf(P_nodes) /\ L_pl = L_lProjOf(P_nodes) /\ L_pf = L_fProjOf(P_nodes)
  /\ L_preC \in BOOLEAN /\ L_preL \in BOOLEAN /\ L_preF \in BOOLEAN
  /\ L_taken = FALSE /\ L_gv0 = L_gvOf(P_nodes, P_net) /\ L_act = L_NOACT /\ L_coNet = P_net')
    enrollment = @("link_obl_enrollment.qnt", "leobl",
        '/\ L_ePrev = [gen |-> Gen(G), ep |-> Gen(G), ikNext |-> Gen(G), iks |-> [k \in DOMAIN L_E0.iks |-> Gen(G)], codeAt |-> [k \in DOMAIN L_E0.codeAt |-> Gen(G)], dv |-> [k \in DOMAIN L_E0.dv |-> Gen(G)], sent |-> [k \in DOMAIN L_E0.sent |-> Gen(G)], rq |-> [k \in DOMAIN L_E0.rq |-> Gen(G)], pp |-> [k \in DOMAIN L_E0.pp |-> Gen(G)]]
  /\ L_ePrev2 = L_ePrev /\ L_ropPrev = Gen(G) /\ L_madeMem = Gen(G) /\ L_repPrev = Gen(G)
  /\ L_taken = FALSE')
    core       = @("core_obl.qnt", "cobl", '/\ L_pre = FALSE')
}
if (-not $links.ContainsKey($Link)) { throw "unknown link $Link" }
$File = $links[$Link][0]; $Mod = $links[$Link][1]; $Extra = $links[$Link][2]
$B = $Branch

# ------------------------------------------------------------ the mode
$Step = "b$B"; $Pre = "oblPre"; $Len = 1; $Taken = "taken"; $Check = ""
switch ($Mode) {
    "init"       { $Inv = "wit$B"; $Check = "False"; $Len = 0; $Want = "violated" }
    "taken"      { $Inv = "wit$B"; $Check = "NotTaken"; $Want = "violated" }
    "witness"    { $Inv = "wit$B"; $Want = "violated" }
    "obligation" { $Inv = "inv$B"; $Want = "holds" }
    "start"      { $Inv = "st$B"; $Pre = "oblPreStart"; $Want = "holds" }
    "witstart"   { $Inv = "witSt$B"; $Pre = "oblPreStart"; $Want = "violated" }
    "co"         { $Inv = "co$B"; $Step = "bc$B"; $Pre = "coPre"; $Want = "holds" }
    "gap"        { $Inv = "gap$B"; $Want = "holds" }
    "unchanged"  { $Inv = "wit$B"; $Want = "holds" }
    "progress"   { $Inv = $B; $Step = "bOpCreateBus"; $Len = 0; $Want = "holds" }
    "initpre"    { $Inv = $B; $Pre = $B; $Step = "bOpCreateBus"; $Check = "False"; $Len = 0; $Want = "violated" }
    default      { throw "unknown mode $Mode" }
}
$fileText = Get-Content (Join-Path $CoreDir $File) -Raw
if ($Link -eq "membership" -and $Mode -eq "unchanged") { $Check = "Unchanged" }
if ($Link -eq "membership" -and $Mode -eq "witness") {
    $Check = if ($fileText.Contains("val wit$B = not(taken)")) { "NotTaken" } else { "Unchanged" }
}
if ($Link -eq "core") {
    $Step = "b_$B"; $Pre = ($B -split "_")[0]; $Taken = "pre"; $Inv = "inv_$B"
    if (@("init", "taken", "witness", "obligation") -notcontains $Mode) { throw "core: modes init, taken, witness, obligation" }
    if ($Mode -eq "taken" -or $Mode -eq "witness") { $Check = "NotTaken" }
}
if (-not $Check) { $Check = $Inv }
if ($fileText -notmatch "(?m)^module $Instance ") { throw "no instance $Instance in $File" }
if ($fileText -notmatch "(?m)^  val $Inv(:| =)") { throw "no value $Inv in $File" }

New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
$RunDir = (Resolve-Path $RunDir).Path
$Java = (Resolve-Path $Java).Path
$env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $Java)
$env:PATH = (Split-Path -Parent $Java) + [System.IO.Path]::PathSeparator + $env:PATH
$env:QUINT_HOME = $QuintHome
$env:npm_config_cache = Join-Path (Split-Path -Parent $RunDir) "npm-cache"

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
Say ("link $Link, instance $Instance, branch $B, mode $Mode (expect $Want), commit $commit, G=$G, heap $heapGb GB of $memGb GB, $useCores of $cores cores, Apalache $apalache")

# Compile through stream-ir.js (the representation is larger than one
# JavaScript string); the precondition is named next to the checked value so
# that the compiler keeps it. Then print TLA+.
$json = Join-Path $RunDir "obl.qnt.json"
$streamIr = (Join-Path $ModelsDir "stream-ir.js") -replace '\\', '/'
$savedNode = $env:NODE_OPTIONS
$env:NODE_OPTIONS = "--require `"$streamIr`" --max-old-space-size=16000"
$env:QJSON = $json
$t0 = Get-Date
Push-Location $CoreDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $quint compile --target=tlaplus --main=$Instance --init=oblInit --step=$Step "--invariant=$Inv,$Pre" $File 2> (Join-Path $RunDir "compile.err") | Out-Null }
finally { $ErrorActionPreference = $saved; Pop-Location; $env:NODE_OPTIONS = $savedNode; Remove-Item Env:QJSON }
if (-not (Test-Path $json)) { Get-Content (Join-Path $RunDir "compile.err") -Tail 10 | Out-Host; Say "VERDICT NOT SHOWN (compile failed)"; exit 1 }
Say ("Compiled in {0:N0} s, {1:N0} MB" -f ((Get-Date) - $t0).TotalSeconds, ((Get-Item $json).Length / 1MB))
Push-Location $RunDir
$saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
try { & $Java "-Xmx$($heapGb)g" "-Xss16m" -jar $jar.FullName parse --output=obl.tla $json *> parse.log } finally { $ErrorActionPreference = $saved; Pop-Location }
if (-not (Test-Path (Join-Path $RunDir "obl.tla"))) { Get-Content (Join-Path $RunDir "parse.log") -Tail 10 | Out-Host; Say "VERDICT NOT SHOWN (parse failed)"; exit 1 }
Remove-Item $json

$P = "${Instance}_${Mod}_${Mod}_core_"; $L = "${Instance}_${Mod}_"; $G1 = $G + 1
$ExtraText = $Extra.Replace("L_", $L).Replace("P_", $P).Replace("Gen(G)", "Gen($G)")
$checkExpr = if (@("False", "NotTaken", "Unchanged") -contains $Check) { $Check } else { "$L$Check" }
$unchangedDef = if ($Link -eq "membership") { "Unchanged == ${L}mPrev = ${L}proj" } else { "" }
$wrapper = @"
---- MODULE g ----
EXTENDS obl
GInit ==
  ${P}nodes = [d \in ${P}DEVICES |-> Gen($G)]
  /\ ${P}net = Gen($G1)
  /\ ${P}ikNext = Gen(1) /\ ${P}advIk = Gen($G) /\ ${P}rcs = Gen($G)
  /\ ${P}history = Gen($G) /\ ${P}issued = Gen($G) /\ ${P}got = Gen($G)
  /\ ${P}execd = Gen($G) /\ ${P}delivered = Gen($G) /\ ${P}named = Gen($G)
  /\ ${P}broken = Gen($G) /\ ${P}seen = Gen($G)
  $ExtraText
  /\ $L$Pre
False == FALSE
NotTaken == ~$L$Taken
$unchangedDef
Check == $checkExpr
====
"@
[System.IO.File]::WriteAllText((Join-Path $RunDir "g.tla"), $wrapper)

$log = Join-Path $RunDir "check.log"
$jargs = @("-Xmx$($heapGb)g", "-Xss16m", "-jar", "`"$($jar.FullName)`"", "check", "--no-deadlock", "--init=GInit", "--next=q_step", "--inv=Check", "--length=$Len", "g.tla")
$p = Start-Process -FilePath $Java -ArgumentList $jargs -WorkingDirectory $RunDir -RedirectStandardOutput $log -RedirectStandardError (Join-Path $RunDir "check.err") -NoNewWindow -PassThru
$null = $p.Handle  # keeps the exit code readable after the process ends
try { $p.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { Say "Could not lower the priority: $_" }
$mask = ([int64]1 -shl [math]::Min($useCores, 62)) - 1
try { $p.ProcessorAffinity = [IntPtr]$mask } catch { Say "Could not limit the cores: $_" }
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
Say ("check rc={0} after {1:N0} min; peak memory seen {2:N1} GB" -f $p.ExitCode, ((Get-Date) - $t1).TotalMinutes, ($peak / 1GB))
$text = Get-Content $log -Raw
$got = if ($text -match 'EXITCODE: ERROR \(12\)') { "violated" } elseif ($text -match 'EXITCODE: OK') { "holds" } else { "none" }
$v = switch ("${Mode}:$got") {
    "init:violated" { "SATISFIABLE" } "init:holds" { "PRECONDITION EMPTY" }
    "initpre:violated" { "SATISFIABLE" } "initpre:holds" { "PRECONDITION EMPTY" }
    "taken:violated" { "ENABLED" } "taken:holds" { "NEVER ENABLED" }
    "witness:violated" { "WITNESS FOUND" } "witness:holds" { "NO WITNESS" }
    "witstart:violated" { "WITNESS FOUND" } "witstart:holds" { "NO WITNESS" }
    "unchanged:holds" { "UNCHANGED" } "unchanged:violated" { "CHANGES THE PROJECTION" }
    default { if ($got -eq "holds") { "HOLDS" } elseif ($got -eq "violated") { "VIOLATED" } else { "NOT SHOWN" } }
}
if ($got -eq "none") {
    # no verdict: show the end of the logs so the cause is visible at once
    Write-Host "--- check.log (end)"; Get-Content $log -Tail 40 | Where-Object { $_ -notmatch '^\s*>' } | Select-Object -Last 15 | Out-Host
    Write-Host "--- check.err (end)"; Get-Content (Join-Path $RunDir "check.err") -Tail 10 -ErrorAction SilentlyContinue | Out-Host
}
Write-Host "VERDICT $v (expected $Want, got $got)"
