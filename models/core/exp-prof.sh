#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Profiling of the forward simulation start (section "profiling starts" of
# link_obl_membership.qnt): compiles each start, then checks at length 0 that each
# start exists (invariant expFalse, expected VIOLATED) and prints the time
# and peak memory of each, to show which part of the core build costs:
#   expInitP1  the membership state only
#   expInitP2  plus the nodes built from it, passport identifiers 0
#   expInitP3  plus the passport identifiers
#   expInit    plus history, root changes and one frame
# Usage: bash exp-prof.sh <models dir> <work dir> [start ...]
# Tools: node and npm on PATH, JAVA and APALACHE (jar) in the environment.
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; shift 2
CHECKS=${*:-expInitP1 expInitP2 expInitP3 expInit}
: "${JAVA:?set JAVA to the java binary}" "${APALACHE:?set APALACHE to apalache.jar}"
mkdir -p "$W" && W=$(cd "$W" && pwd) || exit 1
cd "$MODELS/core" || exit 1
MEM_GB=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
HEAP=$(( MEM_GB > 40 ? MEM_GB - 20 : MEM_GB / 2 ))
echo "forward simulation profiling, membership obl_tiny, deliver Checkpoint, commit $(git -C "$MODELS" rev-parse --short HEAD), heap ${HEAP}g of ${MEM_GB}g, $(date '+%F %H:%M')"
python3 make_link_obligations.py --check || exit 1
L=obl_tiny_lobl_
for C in $CHECKS; do
  # each start is compiled as the init of its own module (quint keeps only
  # the init, step and invariants named on the command line)
  cd "$MODELS/core" || exit 1
  S=$(date +%s)
  QJSON="$W/obl.qnt.json" NODE_OPTIONS="--require $MODELS/stream-ir.js --max-old-space-size=16000" \
    ../node_modules/.bin/quint compile --target=tlaplus --main=obl_tiny --init=$C --step=expStep \
    --invariant=expFalse link_obl_membership.qnt > /dev/null 2> "$W/compile.err" && test -s "$W/obl.qnt.json" \
    || { echo "COMPILE FAILED $C"; tail -5 "$W/compile.err"; exit 1; }
  echo "$C compiled in $(( $(date +%s) - S )) s, $(du -m "$W/obl.qnt.json" | cut -f1) MB"
  cd "$W" || exit 1
  rm -f obl.tla
  "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" parse --output=obl.tla obl.qnt.json > parse.log 2>&1 && test -s obl.tla \
    || { echo "PARSE FAILED $C"; tail -5 parse.log; exit 1; }
  rm -f obl.qnt.json
  LEN=0; WANT=violated
  echo "=== $C length $LEN (expect $WANT) start $(date +%H:%M)"
  ( while sleep 300; do
      echo "  alive $(date +%H:%M) $(grep -v '^ *>' $C.log | tail -1 | cut -c1-60) rss_mb=$(( $(ps -o rss= -C java | sort -n | tail -1) / 1024 ))"
    done ) &
  HB=$!
  /usr/bin/time -v "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" check --no-deadlock --init=q_init --next=q_step \
    --inv=${L}expFalse --length=$LEN obl.tla > $C.log 2> $C.time
  RC=$?
  kill $HB 2>/dev/null
  if grep -q 'EXITCODE: ERROR (12)' $C.log; then GOT=violated; elif grep -q 'EXITCODE: OK' $C.log; then GOT=holds; else GOT=none; fi
  echo "check rc=$RC $(grep -E 'Elapsed|Maximum resident' $C.time | tr -s ' ' | tr '\n' ' ')"
  [ "$GOT" = none ] && { echo "--- $C.log (end)"; grep -v '^ *>' $C.log | tail -15; }
  echo "VERDICT $C $( [ "$GOT" = "$WANT" ] && echo AS EXPECTED || echo UNEXPECTED ) (expected $WANT, got $GOT)"
done
echo "=== done $(date '+%F %H:%M')"
