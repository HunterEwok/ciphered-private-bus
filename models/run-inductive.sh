#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The inductive invariant of a model under models/ with Apalache, one job per
# obligation, on a Linux machine. The jobs, from checks.json "inductive":
#   init      init implies IndInv
#   <branch>  IndInv and one step of that branch imply IndInv (ind_<branch>)
#   <branch>  for "disabledSteps": no transition from IndInv (deadlock expected)
#   safety    IndInv implies safety
#   Progress  IndInv implies Progress (A10)
#   probes    each of "progressProbes" violates Progress, and each of
#             "stepProbes" violates IndInv after one step of its branch
# Each job runs its own Apalache server with its own heap, at low priority.
# Every 5 minutes it prints each running job's last line and memory.
#
# Usage: bash run-inductive.sh [-M model] [-m main] [-j jobs] [-x heapGB] [-t timeout] [-o only] [commit]
#   -M  model folder under models/ (default membership)
#   -m  instance (tiny_ind, small_ind; default tiny_ind)
#   -j  jobs at once (default 1; lowered so that the jobs at full heap leave
#       16 GB free, and a job starts only while that much memory is free now)
#   -x  Java heap per job in GB (default: all memory but 20 GB for the solver
#       and the system, so that a job either ends or shows it does not fit here)
#   -t  timeout per job (default none: a job runs until it ends or is stopped by hand)
#   -o  comma-separated job names to run
# Tools are taken from ~/cpb-runs/cpb-tools (node, Java, apalache.jar); the
# repository is cloned into ~/cbb-work/runs/cpb-core-model; results go to
# ~/cpb-runs/<model>-ind/<main>-<commit>/ (run.log, one .log per job).
# NODEBIN, JAVA, APA and REPO may be set in the environment instead.
set -u
MODEL=membership; MAIN=tiny_ind; JOBS=1; HEAP=auto; TMO=0; ONLY=""
while getopts "M:m:j:x:t:o:" o; do case $o in
  M) MODEL=$OPTARG ;; m) MAIN=$OPTARG ;; j) JOBS=$OPTARG ;; x) HEAP=$OPTARG ;; t) TMO=$OPTARG ;; o) ONLY=",$OPTARG," ;;
  *) echo "bad option"; exit 2 ;; esac; done
shift $((OPTIND - 1))
C=${1:-feat/core-model}
T=$HOME/cpb-runs/cpb-tools
NODEBIN=${NODEBIN:-$(dirname "$(find "$T" -path '*/bin/node' -type f | head -1)")}
JAVA=${JAVA:-$(find "$T" -path '*/bin/java' -type f | head -1)}
APA=${APA:-$(find "$T" -name apalache.jar | head -1)}
[ -x "$NODEBIN/node" ] && [ -x "$JAVA" ] && [ -f "$APA" ] || { echo "TOOLS MISSING node=$NODEBIN java=$JAVA apa=$APA"; exit 1; }
export PATH=$NODEBIN:$PATH
REPO=${REPO:-$HOME/cbb-work/runs/cpb-core-model}
[ -d "$REPO" ] || git clone -q --branch feat/core-model https://github.com/HunterEwok/ciphered-private-bus.git "$REPO" || exit 1
git -C "$REPO" fetch -q origin feat/core-model || exit 1
git -C "$REPO" checkout -q --detach "$C" 2>/dev/null || git -C "$REPO" checkout -q --detach FETCH_HEAD || exit 1
COMMIT=$(git -C "$REPO" rev-parse --short HEAD)
(cd "$REPO/models" && { [ -d node_modules ] || npm ci --silent; }) || exit 1
M=$REPO/models/$MODEL
[ -f "$M/checks.json" ] || { echo "no model $MODEL at $C"; exit 1; }
W=$HOME/cpb-runs/$MODEL-ind/$MAIN-$COMMIT
mkdir -p "$W" || exit 1
LOG=$W/run.log
say() { echo "$*" | tee -a "$LOG"; }

# name|main|init|step|invariant|steps|expect
mapfile -t LIST < <(node -e '
  const c = require(process.argv[1]).inductive, m = process.argv[2], o = [];
  o.push(["init", m, "modelInit", "modelStep", "IndInv", 0, "holds"]);
  // an instance with the thief (inductive.thief.instances) takes every
  // branch from inductive.thief.steps and has no disabled branch
  const th = c.thief && c.thief.instances.includes(m);
  for (const s of th ? c.thief.steps : c.steps) o.push([s.replace(/^step/, ""), m, "indInit", "ind_" + s, "IndInv", 1, "holds"]);
  for (const l of c.lemmas || []) o.push([l.name, m, "indInit", l.step, l.invariant, 1, "holds"]);
  for (const s of th ? [] : c.disabledSteps || []) o.push([s.replace(/^step/, ""), m, "indInit", "ind_" + s, "IndInv", 1, "disabled"]);
  o.push(["safety", m, "indInit", "modelStep", "modelSafety", 0, "holds"]);
  o.push(["Progress", m, "indInit", "modelStep", "Progress", 0, "holds"]);
  for (const p of c.progressProbes || []) o.push([p, p, "indInit", "modelStep", "Progress", 0, "violated"]);
  for (const p of c.lemmaProbes || []) o.push([p.name, p.probe, "indInit", p.step, p.invariant, 1, "violated"]);
  for (const p of c.stepProbes || []) o.push([p.probe, p.probe, "indInit", "ind_" + p.step, "IndInv", 1, "violated"]);
  for (const j of o) console.log(j.join("|"));' "$M/checks.json" "$MAIN") || exit 1

CORES=$(nproc); MEMG=$(awk '/MemTotal/{print int($2/1048576)}' /proc/meminfo)
[ "$HEAP" = auto ] && HEAP=$((MEMG - 20))
if [ $((JOBS * 100)) -gt $((CORES * 90)) ]; then JOBS=$((CORES * 90 / 100)); fi
# a job takes its heap plus about 8 GB of solver memory outside it; the jobs
# at once together, each at its full heap, leave 16 GB to the system
[ $((HEAP + 8)) -le "$MEMG" ] || { echo "not enough memory for one job of ${HEAP} GB"; exit 1; }
if [ "$JOBS" -gt 1 ] && [ $((JOBS * (HEAP + 8))) -gt $((MEMG - 16)) ]; then JOBS=$(((MEMG - 16) / (HEAP + 8))); fi
[ "$JOBS" -ge 1 ] || JOBS=1
# a further job starts only while the memory free now still holds its heap and
# solver, so a job of another user or a leftover process never pushes it into swap
freeg() { awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo; }
say "$MODEL inductive, commit $COMMIT, instance $MAIN, model $(node "$REPO/models/code-hash.js" "$M/$MODEL.qnt" "$M/instances.qnt"), inductive $(node "$REPO/models/code-hash.js" "$M/inductive.qnt") (code hashes, code-hash.js)"
say "jobs at once $JOBS, heap ${HEAP} GB each, timeout $([ "$TMO" = 0 ] && echo none || echo "$TMO"), cores $CORES, memory ${MEMG} GB, $(date '+%F %H:%M')"

run_job() {  # index line
  local i=$1 name main init step inv steps expect port rc out verdict
  IFS='|' read -r name main init step inv steps expect <<< "$2"
  port=$((8900 + i))
  local jl=$W/$(printf '%02d' "$i")-$name.log
  nice -n 10 "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APA" server --port=$port > "$jl.server" 2>&1 &
  local srv=$!
  for _ in $(seq 60); do grep -q "running on port" "$jl.server" 2>/dev/null && break; sleep 2; done
  local s=$(date +%s)
  (cd "$M" && timeout "$TMO" npx quint verify --main="$main" --init="$init" --step="$step" --invariant="$inv" \
      --max-steps="$steps" --server-endpoint=localhost:$port inductive.qnt) > "$jl" 2>&1
  rc=$?
  kill $srv 2>/dev/null; wait $srv 2>/dev/null
  if grep -q "^\[ok\]" "$jl"; then out=holds
  elif grep -qi "deadlock" "$jl"; then out=disabled
  elif grep -q "^\[violation\]" "$jl"; then out=violated
  elif [ $rc -eq 124 ]; then out=timeout
  else out="error(rc=$rc)"; fi
  if [ "$out" = "$expect" ]; then verdict=pass; else verdict=FAIL; fi
  say "$(printf '%-5s %-22s %-9s expected %-9s %6d s' "$verdict" "$name" "$out" "$expect" $(( $(date +%s) - s )))"
}

( while sleep 300; do
    for f in "$W"/*.log; do [ -f "$f" ] || continue; [ "$f" = "$LOG" ] && continue
      grep -q "^\[\(ok\|violation\)\]\|EXITCODE\|rror" "$f" && continue
      echo "   alive $(date +%H:%M) $(basename "$f" .log): $(grep -v '^ *>' "$f.server" 2>/dev/null | tail -1 | cut -c1-80)"
    done | tee -a "$LOG"
    echo "   memory: $(ps -o rss= -C java | awk '{s+=$1} END {printf "%.1f GB java", s/1048576}'), free $(awk '/MemAvailable/{printf "%.0f GB", $2/1048576}' /proc/meminfo)" | tee -a "$LOG"
  done ) &
HB=$!
trap 'kill $HB 2>/dev/null; pkill -P $$ 2>/dev/null' EXIT

i=0
for line in "${LIST[@]}"; do
  i=$((i + 1)); name=${line%%|*}
  [ -n "$ONLY" ] && [[ "$ONLY" != *",$name,"* ]] && continue
  while [ "$(jobs -rp | wc -l)" -gt "$JOBS" ]; do sleep 5; done
  w=0
  while [ "$(jobs -rp | wc -l)" -gt 1 ] && [ "$(freeg)" -lt $((HEAP + 8)) ]; do
    [ $((w % 60)) -eq 0 ] && say "   waiting $(date +%H:%M): $(freeg) GB free, $name needs $((HEAP + 8)) GB"
    w=$((w + 1)); sleep 10; done
  run_job $i "$line" &
  sleep 30
done
while [ "$(jobs -rp | wc -l)" -gt 1 ]; do sleep 5; done
say "ALL DONE $(date '+%F %H:%M'): $(grep -c '^pass' "$LOG") pass, $(grep -c '^FAIL' "$LOG") FAIL"
