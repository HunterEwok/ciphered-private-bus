#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The link queue: runs run-obl.sh job after job (one at a time, no time
# limit) for the lines of a plan file, and can be stopped and started again:
# a job whose output already holds a verdict is not run again.
#
# Plan file: one line per unit, "<link> <instance> <branch> <G>", or
# "<link> <instance> <branch> <G> <mode>..." to name the modes; '#' starts a
# comment. make_obl_plan.py writes the full plan. For a unit without modes:
#   1. once per link, instance and G: init (the precondition is not empty;
#      when it is, every unit of that link, instance and G is skipped);
#   2. unchanged: does a step of the branch change the projection?
#      UNCHANGED  -> taken (the branch is enabled, so the stutter is not vacuous)
#      CHANGES    -> obligation (the violation of unchanged is its witness)
#   for the core-only properties (link core): init, taken, obligation.
# Every verdict goes to <work dir>/queue.txt, one line per job.
#
# Usage: bash run-obl-queue.sh <models dir> <work dir> <plan file>
# Tools: as run-obl.sh (node and npm on PATH, JAVA and APALACHE set).
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; PLAN=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
mkdir -p "$W" || exit 1
Q="$W/queue.txt"
echo "=== queue start $(date '+%F %H:%M'), commit $(git -C "$MODELS" rev-parse --short HEAD), plan $PLAN" | tee -a "$Q"

# job <link> <instance> <mode> <branch> <G>: prints the verdict
job() {
  local D="$W/$1-$2-$4-$3-g$5"
  if [ -f "$D.out" ] && grep -q '^VERDICT ' "$D.out"; then
    sed -n 's/^VERDICT \([A-Z ]*\) (.*/\1/p' "$D.out" | tail -1; return
  fi
  echo "=== $1 $2 $4 $3 G=$5 start $(date '+%F %H:%M')" >> "$Q"
  bash "$MODELS/core/run-obl.sh" "$MODELS" "$D" "$1" "$2" "$3" "$4" "$5" < /dev/null > "$D.out" 2>&1
  local V; V=$(sed -n 's/^VERDICT \([A-Z ]*\) (.*/\1/p' "$D.out" | tail -1)
  [ -n "$V" ] || { V="NOT SHOWN"; echo "VERDICT NOT SHOWN (no verdict line)" >> "$D.out"; }
  echo "=== $1 $2 $4 $3 G=$5 end $(date '+%F %H:%M') $V $(grep -h '^check rc=' "$D.out" | tail -1)" >> "$Q"
  echo "$V"
}

declare -A INITV
grep -v '^\s*#' "$PLAN" | grep -v '^\s*$' | while read -r LINK INST B G MODES; do
  # once per link, instance and G, at the first branch the plan names
  K="$LINK $INST $G"
  [ -n "${INITV[$K]:-}" ] || INITV[$K]=$(job "$LINK" "$INST" init "$B" "$G")
  INIT=${INITV[$K]}
  if [ "$INIT" != SATISFIABLE ]; then
    echo "--- $LINK $INST $B G=$G skipped: init gave $INIT" | tee -a "$Q"; continue
  fi
  if [ -n "$MODES" ]; then
    for M in $MODES; do echo "$LINK $INST $B $M: $(job "$LINK" "$INST" "$M" "$B" "$G")" | tee -a "$Q"; done
  elif [ "$LINK" = core ]; then
    echo "$LINK $INST $B taken: $(job "$LINK" "$INST" taken "$B" "$G")" | tee -a "$Q"
    echo "$LINK $INST $B obligation: $(job "$LINK" "$INST" obligation "$B" "$G")" | tee -a "$Q"
  else
    U=$(job "$LINK" "$INST" unchanged "$B" "$G")
    echo "$LINK $INST $B unchanged: $U" | tee -a "$Q"
    case $U in
      UNCHANGED) echo "$LINK $INST $B taken: $(job "$LINK" "$INST" taken "$B" "$G")" | tee -a "$Q" ;;
      "CHANGES THE PROJECTION") echo "$LINK $INST $B obligation: $(job "$LINK" "$INST" obligation "$B" "$G")" | tee -a "$Q" ;;
    esac
  fi
done
echo "=== queue done $(date '+%F %H:%M')" | tee -a "$Q"
