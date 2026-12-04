#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Runs run-link-obl.sh for a list of branches, one job at a time, at one
# size G, in the given modes (for example "witness" alone, to learn first
# which obligations are not vacuous, or "witness obligation"). Writes one
# summary line per run to <work dir>/queue.txt. No time limit.
#
# Usage: bash run-link-queue.sh <models dir> <work dir> <G> "<modes>" <branch>...
# Tools: as run-link-obl.sh (node and npm on PATH, JAVA and APALACHE set).
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; G=$3; MODES=$4; shift 4
mkdir -p "$W" || exit 1
for B in "$@"; do
  for MODE in $MODES; do
    D="$W/$B-$MODE-g$G"
    echo "=== $B $MODE G=$G start $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
    bash "$MODELS/core/run-link-obl.sh" "$MODELS" "$D" "$G" "$MODE" "$B" > "$D.out" 2>&1
    CODE=$(grep -ho 'EXITCODE: [A-Z]* *([0-9]*)\|EXITCODE: OK' "$D/check.log" 2>/dev/null | tail -1)
    case "$MODE:$CODE" in
      witness:*"(12)"*) V="WITNESS FOUND" ;; witness:*OK*) V="NO WITNESS" ;;
      obligation:*OK*) V="OBLIGATION HOLDS" ;; *) V="NOT SHOWN" ;;
    esac
    STATS=$(grep -h '^check rc=' "$D.out" | tail -1)
    echo "=== $B $MODE G=$G end $(date '+%F %H:%M') $V (${CODE:-no exit code}) $STATS" | tee -a "$W/queue.txt"
  done
done
echo "=== queue done $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
