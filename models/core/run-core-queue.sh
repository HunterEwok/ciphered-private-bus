#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Runs run-core-obl.sh for a list of branches, one job at a time, at one
# size G, in the given modes, for one property of core_obl.qnt. Writes one
# summary line per run to <work dir>/queue.txt. No time limit.
#
# Usage: bash run-core-queue.sh <models dir> <work dir> <G> "<modes>" <property> <branch>...
#   (branch "all": every branch, from make_core_obligations.py --list)
# Tools: as run-core-obl.sh (node and npm on PATH, JAVA and APALACHE set).
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; G=$3; MODES=$4; PR=$5; shift 5
mkdir -p "$W" || exit 1
LIST="$*"
[ "$LIST" = "all" ] && LIST=$(cd "$MODELS/core" && python3 make_core_obligations.py --list)
for B in $LIST; do
  for MODE in $MODES; do
    D="$W/$PR-$B-$MODE-g$G"
    echo "=== $PR $B $MODE G=$G start $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
    bash "$MODELS/core/run-core-obl.sh" "$MODELS" "$D" "$G" "$MODE" "$PR" "$B" > "$D.out" 2>&1
    CODE=$(grep -ho 'EXITCODE: [A-Z]* *([0-9]*)\|EXITCODE: OK' "$D/check.log" 2>/dev/null | tail -1)
    case "$MODE:$CODE" in
      witness:*"(12)"*) V="WITNESS FOUND" ;; witness:*OK*) V="NO WITNESS" ;;
      obligation:*OK*) V="OBLIGATION HOLDS" ;; obligation:*"(12)"*) V="OBLIGATION VIOLATED" ;; *) V="NOT SHOWN" ;;
    esac
    STATS=$(grep -h '^check rc=' "$D.out" | tail -1)
    echo "=== $PR $B $MODE G=$G end $(date '+%F %H:%M') $V (${CODE:-no exit code}) $STATS" | tee -a "$W/queue.txt"
  done
done
echo "=== queue done $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
