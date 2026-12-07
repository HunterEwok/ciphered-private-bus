#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The forward simulation experiment of the membership link (section
# "forward simulation" of link_obl_membership.qnt): compiles once, then runs
# the four checks one after another and prints a verdict and the time and
# peak memory of each:
#   expFalse  length 0  the start exists                     [VIOLATED]
#   expCouple length 0  the build couples (proj = state)     [HOLDS]
#   expWit    length 1  a step changes the projection        [VIOLATED]
#   expObl    length 1  the step is a membership step        [HOLDS]
# Usage: [OBL=link_obl_mem.qnt] [INIT=expInitFree] [ROW=Page] bash exp-fwd.sh <models dir> <work dir> [check ...]
# OBL names the obligations file: link_obl_mem.qnt runs over the core slice;
# INIT the start: expInit (the core state built from the membership state)
# or expInitFree (the fields the projection does not read left free).
# Tools: node and npm on PATH, JAVA and APALACHE (jar) in the environment.
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; shift 2
CHECKS=${*:-expFalse expCouple expWit expObl}
# ROW: a membership row other than Checkpoint (Page, Passport, RootChange,
# HaltProof) checks the delivery of that row from its free start; a branch
# name of the core step (DeliverPage, AdvCheckpoint, FaultPassport,
# OpRootChange, HostStart, FaultOther = the faults on the 24 other kinds, ...)
# checks that branch from its free start
ROW=${ROW:-}
INIT=${INIT:-$( [ -n "$ROW" ] && echo "expInitFree$ROW" || echo expInit )}
: "${JAVA:?set JAVA to the java binary}" "${APALACHE:?set APALACHE to apalache.jar}"
mkdir -p "$W" && W=$(cd "$W" && pwd) || exit 1
cd "$MODELS/core" || exit 1
MEM_GB=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
HEAP=$(( MEM_GB > 40 ? MEM_GB - 20 : MEM_GB / 2 ))
echo "forward simulation, ${OBL:-link_obl_membership.qnt} $INIT obl_tiny, deliver ${ROW:-Checkpoint}, commit $(git -C "$MODELS" rev-parse --short HEAD), heap ${HEAP}g of ${MEM_GB}g, $(date '+%F %H:%M')"
python3 make_core_mem.py --check && python3 make_link_obligations.py --check || exit 1
# the invariants to compile: the four checks and any other check named
INVS=expFalse,expCouple,expWit$ROW,expObl$ROW
for C in $CHECKS; do case $C in expFalse|expCouple|expWit|expObl) ;; *) INVS=$INVS,$C ;; esac; done
S=$(date +%s)
QJSON="$W/obl.qnt.json" NODE_OPTIONS="--require $MODELS/stream-ir.js --max-old-space-size=16000" \
  ../node_modules/.bin/quint compile --target=tlaplus --main=obl_tiny --init="$INIT" --step=expStep$ROW \
  --invariant=$INVS "${OBL:-link_obl_membership.qnt}" > /dev/null 2> "$W/compile.err" && test -s "$W/obl.qnt.json" \
  || { echo "COMPILE FAILED"; tail -5 "$W/compile.err"; exit 1; }
echo "compiled in $(( $(date +%s) - S )) s, $(du -m "$W/obl.qnt.json" | cut -f1) MB"
cd "$W" || exit 1
"$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" parse --output=obl.tla obl.qnt.json > parse.log 2>&1 && test -s obl.tla \
  || { echo "PARSE FAILED"; tail -5 parse.log; exit 1; }
rm -f obl.qnt.json
L=obl_tiny_lobl_
for C in $CHECKS; do
  case $C in expFalse|expCouple*) LEN=0 ;; *) LEN=1 ;; esac
  case $C in expFalse|expWit|expTaken) WANT=violated ;; *) WANT=holds ;; esac
  echo "=== $C length $LEN (expect $WANT) start $(date +%H:%M)"
  ( while sleep 300; do
      echo "  alive $(date +%H:%M) $(grep -v '^ *>' $C.log | tail -1 | cut -c1-60) rss_mb=$(( $(ps -o rss= -C java | sort -n | tail -1) / 1024 ))"
    done ) &
  HB=$!
  /usr/bin/time -v "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" check --no-deadlock --init=q_init --next=q_step \
    --inv=$L$C$( [ $C = expObl ] || [ $C = expWit ] && echo "$ROW" ) --length=$LEN obl.tla > $C.log 2> $C.time
  RC=$?
  kill $HB 2>/dev/null
  if grep -q 'EXITCODE: ERROR (12)' $C.log; then GOT=violated; elif grep -q 'EXITCODE: OK' $C.log; then GOT=holds; else GOT=none; fi
  echo "check rc=$RC $(grep -E 'Elapsed|Maximum resident' $C.time | tr -s ' ' | tr '\n' ' ')"
  [ "$GOT" = none ] && { echo "--- $C.log (end)"; grep -v '^ *>' $C.log | tail -15; }
  echo "VERDICT $C $( [ "$GOT" = "$WANT" ] && echo AS EXPECTED || echo UNEXPECTED ) (expected $WANT, got $GOT)"
done
echo "=== done $(date '+%F %H:%M')"
