#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok
#
# Checks the ProVerif model of the keys and messages of the bus.
#
# Every part of the model (a .pv file with the library primitives.pvl) holds three kinds of checks,
# each written as a comment in the model:
#
#   (* property NAME
#      ADDRESS: "the sentence of the goals it proves" *)
#   query ...            ProVerif must answer true (a weaksecret statement too).
#
#   (* run NAME
#      ADDRESS: "the sentence of the goals it is about" *)
#   query event(...).    ProVerif must answer false: the events are reachable.
#
#   (* breakage of NAME: what is changed *)
#   if CONDITION then    The condition becomes true; the property NAME must then be false. A
#                        breakage of another statement gives the code that replaces it.
#
# Each check runs as a file of its own with that one query, so each answer belongs to one check and
# the checks run side by side. A property or run without an address, a breakage of a property that
# does not exist and a property with no breakage stop the script before anything runs.
#
# Answers (ProVerif manual, Section 3.3.1): "true" is a proof for any number of sessions; "false"
# comes with an attack trace; "cannot be proved" means that ProVerif does not know, and is never a
# PASS.
#
# The number of checks at once leaves memory and processors free for the rest of the machine; there
# is always at least one.
#
# Settings, all optional:
#   PROVERIF            the proverif program (default: proverif on the PATH)
#   CHECK_WORK_DIR      where the files of the checks and their outputs go (default: a new folder in
#                       the system's temporary folder)
#   MEMORY_PER_CHECK_GB the most memory one check may take (a check that needs more ends with
#                       "out of memory", and is run again alone with a larger value); also the
#                       memory counted for each check when the number of checks at once is chosen
#   CHECKS_AT_ONCE      the number of checks at once, instead of the number this script chooses
#   CHECK_TIMES_FILE    the times file of an earlier run: the longest checks then start first
#
# No check has a time limit.

set -euo pipefail

readonly default_memory_per_check_gb=8
readonly memory_left_free_gb=8
readonly processors_left_free=10
readonly kibibytes_per_gibibyte=1048576
readonly seconds_between_alive_lines=60
# Columns of the list of checks.
readonly kind_column=2
readonly part_column=6

model_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
proverif="${PROVERIF:-proverif}"
work_dir="${CHECK_WORK_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/keys-proverif.XXXXXX")}"
memory_per_check_gb="${MEMORY_PER_CHECK_GB:-$default_memory_per_check_gb}"
mkdir -p "$work_dir"

stamp() { date '+%Y-%m-%d %H:%M:%S'; }
say() { echo "$(stamp) $*"; }

proverif_version="$("$proverif" --help 2>&1 | head -n 1)"
say "tool: $proverif_version"

# The hash of the code alone: comments, trailing spaces and blank lines are left out, so that a
# change of a comment keeps the hash.
model_hash="$(cd "$model_dir" && for file in primitives.pvl ./*.pv; do
  echo "file ${file#./}"
  python3 -I -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
text = re.sub(r"\(\*.*?\*\)", "", text, flags=re.S)
for line in text.splitlines():
    line = line.rstrip()
    if line.strip():
        print(line)
' "$file"
done | sha256sum | cut -d ' ' -f 1)"
say "model code sha256: $model_hash"

# ------------------------------------------------------------------------------------------------
# The list of checks: one file and one line of the list for each check.

python3 -I - "$model_dir" "$work_dir" <<'PY'
import os
import re
import sys

model_dir, work_dir = sys.argv[1], sys.argv[2]
named_comment = re.compile(
    r"\(\*\s*(property|run)\s+([a-z][a-z0-9_]*)\s*\n\s*([^\n:\"]+):\s*(\".*?\")\s*\*\)", re.S)
breakage_comment = re.compile(
    r"\(\*\s*breakage of ([a-z][a-z0-9_]*):\s*(.*?)(?:\n\s*breakage code:\s*(.*?))?\s*\*\)", re.S)
longest_name = 64
errors = []
checks = []


def without_queries(text):
    """The part with every query and weaksecret statement left out."""
    kept, inside = [], False
    for line in text.splitlines(keepends=True):
        if re.match(r"(query|weaksecret)\b", line):
            inside = True
        if not inside:
            kept.append(line)
        if inside and line.rstrip().endswith("."):
            inside = False
    return "".join(kept)


def query_after(text, position):
    """The query or weaksecret statement that begins first after position."""
    start = re.compile(r"^(query|weaksecret)\b", re.M).search(text, position).start()
    end = start
    for line in text[start:].splitlines(keepends=True):
        end += len(line)
        if line.rstrip().endswith("."):
            break
    return text[start:end]


def break_statement(text, position, code):
    """The part with the statement that follows position (after any further comments) replaced:
    by `code` when the breakage gives one, otherwise an `if CONDITION then` becomes
    `if true then`. A statement ends with the first line that ends with "in", "then" or ";"."""
    start = position
    while True:
        while text[start] in " \t\n":
            start += 1
        if not text.startswith("(*", start):
            break
        start = text.index("*)", start) + len("*)")
    end = start
    for line in text[start:].splitlines(keepends=True):
        end += len(line)
        if re.search(r"(\bin|\bthen|;)\s*$", line):
            break
    statement = text[start:end]
    if code:
        return text[:start] + code + "\n" + text[end:]
    found = re.match(r"if\s(.*)\sthen\s*$", statement, re.S)
    if not found:
        raise ValueError("a breakage without code must stand before `if ... then`: " + statement)
    return text[:start] + "if true then\n" + text[end:]


for file_name in sorted(os.listdir(model_dir)):
    if not file_name.endswith(".pv"):
        continue
    part = file_name[: -len(".pv")]
    text = open(os.path.join(model_dir, file_name), encoding="utf-8").read()
    body = without_queries(text)
    properties = {}
    for found in named_comment.finditer(text):
        kind, name, address, sentence = found.groups()
        if len(name) > longest_name:
            errors.append(f"{file_name}: name longer than {longest_name} characters: {name}")
        query = query_after(text, found.end())
        statement = f"{address.strip()}: {sentence}"
        if kind == "property":
            properties.setdefault(name, []).append((query, statement))
        checks.append((part, kind, name, statement, query, None))
    for query_start in re.finditer(r"^(query|weaksecret)\b", text, re.M):
        before = text[: query_start.start()].rstrip()
        if not before.endswith("*)") or not named_comment.search(
                before[before.rfind("(*"):] + "\n"):
            errors.append(f"{file_name}: a query without a property or run comment at "
                          f"line {text[: query_start.start()].count(chr(10)) + 1}")
    broken = set()
    for found in breakage_comment.finditer(text):
        name, changed, code = found.groups()
        if name not in properties:
            errors.append(f"{file_name}: breakage of a property that does not exist: {name}")
            continue
        broken.add(name)
        try:
            broken_body = without_queries(break_statement(text, found.end(), code))
        except ValueError as error:
            errors.append(f"{file_name}: {error}")
            continue
        for query, statement in properties[name]:
            checks.append((part, "breakage", name, statement, query,
                           (" ".join(changed.split()), broken_body)))
    for name in properties:
        if name not in broken:
            errors.append(f"{file_name}: property without a breakage: {name}")

if errors:
    for error in errors:
        print("ERROR " + error)
    sys.exit(1)

with open(os.path.join(work_dir, "checks.tsv"), "w", encoding="utf-8") as listing:
    for number, (part, kind, name, statement, query, breakage) in enumerate(checks):
        check_id = f"{part}-{kind}-{name}-{number}"
        body = breakage[1] if breakage else without_queries(
            open(os.path.join(model_dir, part + ".pv"), encoding="utf-8").read())
        changed = breakage[0] if breakage else ""
        with open(os.path.join(work_dir, check_id + ".pv"), "w", encoding="utf-8") as check:
            check.write(body.replace("\nprocess", "\n" + query + "\nprocess", 1))
        expected = "true" if kind == "property" else "false"
        listing.write("\t".join([check_id, kind, name, expected, statement, part, changed]) + "\n")
PY

cp "$model_dir/primitives.pvl" "$work_dir/"
total_checks="$(wc -l < "$work_dir/checks.tsv")"

# Checks at once: as many as the processors and the free memory hold, less what is left free.
processors="$(nproc)"
available_kibibytes="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
available_gb=$(( available_kibibytes / kibibytes_per_gibibyte ))
by_processors=$(( processors - processors_left_free ))
by_memory=$(( (available_gb - memory_left_free_gb) / memory_per_check_gb ))
checks_at_once="${CHECKS_AT_ONCE:-$(( by_processors < by_memory ? by_processors : by_memory ))}"
if [ "$checks_at_once" -lt 1 ]; then checks_at_once=1; fi
say "checks: $total_checks, at once: $checks_at_once," \
  "memory limit of each check: $memory_per_check_gb GiB" \
  "(processors: $processors, left free: $processors_left_free;" \
  "memory free now: $available_gb GiB, left free: $memory_left_free_gb GiB)"

# The longest checks of an earlier run start first.
order_file="$work_dir/order.tsv"
if [ -n "${CHECK_TIMES_FILE:-}" ] && [ -f "$CHECK_TIMES_FILE" ]; then
  awk -F '\t' 'NR == FNR {seconds[$1] = $2; next} {print (($1 in seconds) ? seconds[$1] : 0) "\t" $0}' \
    "$CHECK_TIMES_FILE" "$work_dir/checks.tsv" | sort -t "$(printf '\t')" -k1,1nr | cut -f 2- > "$order_file"
else
  cp "$work_dir/checks.tsv" "$order_file"
fi

# One check, named by its id in the list: prints its line as soon as it is done.
run_one_check() {
  local check_id="$1" kind name expected statement changed
  local started finished answer verdict seconds
  IFS=$'\t' read -r _ kind name expected statement _ changed \
    < <(awk -F '\t' -v id="$check_id" '$1 == id' "$work_dir/checks.tsv")
  started="$(date +%s)"
  echo "$kind $name" > "$work_dir/running/$check_id"
  (ulimit -v $(( memory_per_check_gb * kibibytes_per_gibibyte )) && cd "$work_dir" \
    && "$proverif" -lib primitives "$check_id.pv" > "$check_id.out" 2>&1) || true
  finished="$(date +%s)"
  seconds=$(( finished - started ))
  if grep -qi "out of memory" "$work_dir/$check_id.out"; then
    answer="out of memory"
  elif grep -q "^RESULT .* cannot be proved" "$work_dir/$check_id.out"; then
    answer="cannot be proved"
  elif grep -q "^RESULT .* is false" "$work_dir/$check_id.out"; then
    answer="false"
  elif grep -q "^RESULT .* is true" "$work_dir/$check_id.out"; then
    answer="true"
  else
    answer="no answer$(grep -m 1 '^Error: ' "$work_dir/$check_id.out" | sed 's/^/, /')" || true
  fi
  if [ "$answer" = "$expected" ]; then verdict="PASS"; else verdict="FAIL"; fi
  printf '%s\t%s\n' "$check_id" "$seconds" >> "$work_dir/times.tsv"
  printf '%s\t%s\n' "$verdict" "$check_id" >> "$work_dir/verdicts.tsv"
  rm -f "$work_dir/running/$check_id"
  local line="$verdict $kind $name, $seconds s ($statement)"
  if [ -n "$changed" ]; then line="$line, when $changed"; fi
  if [ "$verdict" = "FAIL" ]; then line="$line: ProVerif answered $answer, $check_id.out"; fi
  echo "$(stamp) $line"
}
export -f run_one_check stamp
export work_dir proverif memory_per_check_gb kibibytes_per_gibibyte

: > "$work_dir/times.tsv"
: > "$work_dir/verdicts.tsv"
rm -rf "$work_dir/running"
mkdir "$work_dir/running"

# For every value of a column of the list of checks: how many checks, how they ended, their time.
summary_by() {
  local what="$1" column="$2"
  awk -F '\t' -v what="$what" -v column="$column" '
    FILENAME ~ /times.tsv$/ {seconds[$1] = $2; next}
    FILENAME ~ /verdicts.tsv$/ {verdict[$2] = $1; next}
    {
      group = $column
      if (checks[group]++ == 0) order[++groups] = group
      ended[group, verdict[$1]]++
      time[group] += seconds[$1]
    }
    END {
      for (i = 1; i <= groups; i++) {
        group = order[i]
        printf "%s %s: %d checks, %d PASS, %d FAIL, time %d s (sum over the checks)\n", what, group,
          checks[group], ended[group, "PASS"], ended[group, "FAIL"], time[group]
      }
    }' "$work_dir/times.tsv" "$work_dir/verdicts.tsv" "$work_dir/checks.tsv" \
    | while read -r line; do say "$line"; done
}

summary() {
  summary_by "part" "$part_column"
  summary_by "kind" "$kind_column"
}

stop_checks() {
  kill "${alive_process:-}" 2>/dev/null || true
  pkill -P $$ 2>/dev/null || true
  pgrep -x proverif 2>/dev/null | while read -r process; do
    if [ "$(readlink "/proc/$process/cwd" 2>/dev/null)" = "$work_dir" ]; then
      kill "$process" 2>/dev/null || true
    fi
  done || true
}
trap 'say "stopped by the user"; stop_checks; summary; exit 130' INT TERM

started_all="$(date +%s)"
(
  while sleep "$seconds_between_alive_lines" > /dev/null 2>&1; do
    say "alive: done $(wc -l < "$work_dir/verdicts.tsv") of $total_checks," \
      "running: $(cat "$work_dir"/running/* 2>/dev/null | sort | paste -s -d , | sed 's/,/, /g')"
  done
) &
alive_process=$!

# The single quotes keep "$1" for the shell that xargs starts.
# shellcheck disable=SC2016
cut -f 1 "$order_file" | xargs -P "$checks_at_once" -I '{}' bash -c 'run_one_check "$1"' _ '{}'

kill "$alive_process" 2>/dev/null || true
finished_all="$(date +%s)"

summary
say "time of the whole run: $(( finished_all - started_all )) s; times of the checks: $work_dir/times.tsv"

if [ "$(wc -l < "$work_dir/verdicts.tsv")" -eq "$total_checks" ] \
  && ! grep -q '^FAIL' "$work_dir/verdicts.tsv"; then
  say "ALL PASS"
else
  say "SOME FAILED"
  exit 1
fi
