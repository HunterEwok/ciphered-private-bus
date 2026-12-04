#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Runs run-link-obl.sh for a list of branches, one job at a time: for each
# branch the witness first, then the obligation. Writes one summary line
# per run to <work dir>/queue.txt. No time limit.
#
# Usage: bash run-link-queue.sh <models dir> <work dir> <branch>...
# Tools: as run-link-obl.sh (node and npm on PATH, JAVA and APALACHE set).
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; shift 2
mkdir -p "$W" || exit 1
for B in "$@"; do
  for MODE in witness obligation; do
    D="$W/$B-$MODE"
    echo "=== $B $MODE start $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
    bash "$MODELS/core/run-link-obl.sh" "$MODELS" "$D" 1 "$MODE" "$B" 2>&1 | tee "$D.out"
    CODE=$(grep -ho 'EXITCODE: [A-Z]* *([0-9]*)\|EXITCODE: OK' "$D/check.log" 2>/dev/null | tail -1)
    STATS=$(grep -h '^check rc=' "$D.out" | tail -1)
    echo "=== $B $MODE end $(date '+%F %H:%M') ${CODE:-no exit code} $STATS" | tee -a "$W/queue.txt"
  done
done
echo "=== queue done $(date '+%F %H:%M')" | tee -a "$W/queue.txt"
