#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# One-step obligation of the link to the membership model for one branch of
# the core step (a name from BRANCHES in make_link_obligations.py;
# link_obl_membership.qnt, instance obl_tiny), from an arbitrary state:
# every core variable is Apalache's Gen(G), the auxiliary variables of the
# link hold the projection, and the projection satisfies the membership
# inductive invariant. Prints progress every five minutes, then the time
# and peak memory of the check. No time limit; one job.
#
# With mode "witness" the same run checks the invariant Wit (the projection
# did not change) instead of the obligation; it must report a
# counterexample, so the obligation does not hold vacuously.
#
# Usage: bash run-link-obl.sh <models dir> <work dir> [G] [obligation|witness] [branch]
# Tools: node and npm on PATH, JAVA and APALACHE (jar) in the environment.
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; G=${3:-1}; MODE=${4:-obligation}; B=${5:-DeliverPassport}
case $MODE in obligation) INV=q_inv ;; witness) INV=Wit ;; *) echo "mode: obligation or witness"; exit 1 ;; esac
mkdir -p "$W" || exit 1
: "${JAVA:?set JAVA to the java binary}" "${APALACHE:?set APALACHE to apalache.jar}"
MEM_GB=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
HEAP=$(( MEM_GB > 40 ? MEM_GB - 20 : MEM_GB / 2 ))
echo "branch $B, mode $MODE, commit $(git -C "$MODELS" rev-parse --short HEAD), G=$G, heap ${HEAP}g of ${MEM_GB}g, $(date '+%F %H:%M')"
cd "$MODELS/core" || exit 1
if command -v python3 > /dev/null; then python3 make_link_obligations.py --check || exit 1; fi
S=$(date +%s)
QJSON="$W/obl.qnt.json" NODE_OPTIONS="--require $MODELS/stream-ir.js --max-old-space-size=16000" \
  ../node_modules/.bin/quint compile --target=tlaplus --main=obl_tiny --init=oblInit --step=b$B --invariant=inv$B \
  link_obl_membership.qnt > /dev/null 2> "$W/compile.err" && test -s "$W/obl.qnt.json" \
  || { echo "COMPILE FAILED"; tail -5 "$W/compile.err"; exit 1; }
echo "compiled in $(( $(date +%s) - S )) s, $(du -m "$W/obl.qnt.json" | cut -f1) MB"
cd "$W" || exit 1
"$JAVA" -Xmx16g -jar "$APALACHE" parse --output=obl.tla obl.qnt.json > parse.log 2>&1 && test -s obl.tla \
  || { echo "PARSE FAILED"; tail -5 parse.log; exit 1; }
rm -f obl.qnt.json
P=obl_tiny_lobl_lobl_core_; L=obl_tiny_lobl_
# the witness: the projection changed, or for a branch whose obligation is
# a stutter, a step of the branch was taken
if grep -q "val wit$B = not(taken)" "$MODELS/core/link_obl_membership.qnt"; then WIT="~${L}taken"; else WIT="${L}mPrev = ${L}proj"; fi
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
  /\\ ${L}rootMem = Gen($G) /\\ ${L}hpMem = Gen($G) /\\ ${L}nodeMem = Gen($G) /\\ ${L}tMem = Gen($G)
  /\\ ${L}mPrev = ${L}proj /\\ ${L}mPrev2 = ${L}mPrev /\\ ${L}mBad = <<>> /\\ ${L}netPrev = ${P}net /\\ ${L}taken = FALSE
  /\\ ${L}oblPre
Wit == $WIT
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
