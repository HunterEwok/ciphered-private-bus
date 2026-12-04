#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# One-step obligation of a property of the core that no small model carries
# (core_obl.qnt, make_core_obligations.py) for one branch of the core step,
# from an arbitrary state: every core variable is Apalache's Gen(G) and the
# property holds. Prints progress every five minutes, then the time and peak
# memory of the check. No time limit; one job.
#
# With mode "witness" the run checks the invariant Wit (no step of the
# branch was taken from a state with the property) instead; it must report
# a counterexample, so the obligation does not hold vacuously.
#
# Usage: bash run-core-obl.sh <models dir> <work dir> <G> <obligation|witness> <property> <branch>
# Tools: node and npm on PATH, JAVA and APALACHE (jar) in the environment.
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; G=$3; MODE=$4; PR=$5; B=$6
case $MODE in obligation) INV=q_inv ;; witness) INV=Wit ;; *) echo "mode: obligation or witness"; exit 1 ;; esac
mkdir -p "$W" || exit 1
: "${JAVA:?set JAVA to the java binary}" "${APALACHE:?set APALACHE to apalache.jar}"
MEM_GB=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
HEAP=$(( MEM_GB > 40 ? MEM_GB - 20 : MEM_GB / 2 ))
echo "property $PR, branch $B, mode $MODE, commit $(git -C "$MODELS" rev-parse --short HEAD), G=$G, heap ${HEAP}g of ${MEM_GB}g, $(date '+%F %H:%M')"
cd "$MODELS/core" || exit 1
if command -v python3 > /dev/null; then python3 make_core_obligations.py --check || exit 1; fi
S=$(date +%s)
QJSON="$W/obl.qnt.json" NODE_OPTIONS="--require $MODELS/stream-ir.js --max-old-space-size=16000" \
  ../node_modules/.bin/quint compile --target=tlaplus --main=cobl_tiny --init=oblInit --step=b_${PR}_$B --invariant=inv_${PR}_$B \
  core_obl.qnt > /dev/null 2> "$W/compile.err" && test -s "$W/obl.qnt.json" \
  || { echo "COMPILE FAILED"; tail -5 "$W/compile.err"; exit 1; }
echo "compiled in $(( $(date +%s) - S )) s, $(du -m "$W/obl.qnt.json" | cut -f1) MB"
cd "$W" || exit 1
"$JAVA" -Xmx16g -jar "$APALACHE" parse --output=obl.tla obl.qnt.json > parse.log 2>&1 && test -s obl.tla \
  || { echo "PARSE FAILED"; tail -5 parse.log; exit 1; }
rm -f obl.qnt.json
P=cobl_tiny_cobl_cobl_core_; L=cobl_tiny_cobl_
cat > g$G.tla <<TLA
---- MODULE g$G ----
EXTENDS obl
GInit ==
  ${P}nodes = [d \\in ${P}DEVICES |-> Gen($G)]
  /\\ ${P}net = Gen($((G + 1)))
  /\\ ${P}ikNext = Gen(1) /\\ ${P}advIk = Gen($G) /\\ ${P}rcs = Gen($G)
  /\\ ${P}history = Gen($G) /\\ ${P}issued = Gen($G) /\\ ${P}got = Gen($G)
  /\\ ${P}execd = Gen($G) /\\ ${P}delivered = Gen($G) /\\ ${P}named = Gen($G)
  /\\ ${P}broken = Gen($G) /\\ ${P}seen = Gen($G)
  /\\ ${L}pre = FALSE
  /\\ ${L}${PR}
Wit == ~${L}pre
====
TLA
echo "check start $(date +%H:%M)"
( while sleep 300; do
    echo "  alive $(date +%H:%M) $(grep -v '^ *>' check.log | tail -1 | cut -c1-60) rss_mb=$(( $(ps -o rss= -C java | sort -n | tail -1) / 1024 ))"
  done ) &
HB=$!
/usr/bin/time -v "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" check --no-deadlock --init=GInit --next=q_step --inv=$INV --length=1 \
  g$G.tla > check.log 2> check.time
RC=$?
kill $HB 2>/dev/null
echo "check rc=$RC $(grep -E 'Elapsed|Maximum resident' check.time | tr -s ' ' | tr '\n' ' ')"
grep -v '^ *>' check.log | grep -E 'EXITCODE|Checker reports|error|Error' | head -5
