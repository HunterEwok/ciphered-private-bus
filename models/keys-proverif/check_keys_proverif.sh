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
#   query ...            ProVerif must answer true (a weaksecret statement too). A statement that
#                        proves sentences of several places has one ADDRESS line for each.
#
#   (* run NAME
#      ADDRESS: "the sentence of the goals it is about" *)
#   query event(...).    ProVerif must answer false: the events are reachable.
#
#   (* breakage of NAME: what is changed *)
#   if CONDITION then    The condition becomes true; the property NAME must then be false. A
#                        breakage of another statement, or of a declaration, gives the code that
#                        replaces it.
#
# A breakage comment may also hold a line "breakage setting: set NAME = VALUE." for the file of
# that breakage, and a run comment a line "run setting: set NAME = VALUE." for the file of that run.
# Only settings of the search for a trace are taken (unifyDerivation,
# traceBacktracking, reconstructTrace): they change how ProVerif looks for a trace, never the model
# or the answer true, and a trace it prints is still a trace of the whole model.
#
# A breakage comment may hold a line "breakage names: NAME[VARIABLES]" too: in the file of that
# breakage `new NAME[...]` gets these variables in its brackets. They say how ProVerif tells apart the
# names that the copies of a process make, and leave the process as it is.
#
# A property comment may hold a line "property setting: set NAME = VALUE.", which takes only
# redundancyElim (whether ProVerif looks for rules that follow from several others), and a line
# "property names: NAME[VARIABLES]". Both change how long ProVerif takes to build its rules; an answer
# true is still a proof of the same statement about the same processes.
#
# A parallel branch `( ... )` after a comment "not in the breakages of NAME, ...: why" is replaced by
# `0` in the files of the breakages of those properties only, so that ProVerif saturates fewer
# rules there. A process without some of its parallel branches has only traces of the whole
# process, so a trace found is still a trace of the whole model with that breakage; the comment
# says why the trace of each such breakage does not need the branch. Properties and runs keep
# every branch.
#
# A run and a breakage must end with a trace, and ProVerif completes a trace only where it knows the
# length of the lists. There the processes, not the statements, use the narrower predicate that the
# comment "in runs and breakages: NARROW for WIDE" names, which holds only where the wide one does.
# So the change only takes behaviour away, and a trace found is a trace of the whole model, as long
# as no process does something because WIDE does not hold: in a process WIDE stands only in the
# condition of an `if ... then` with no `else` and not under `not`; this script checks that.
#
# Each check runs as a file of its own with that one query, so each answer belongs to one check and
# the checks run side by side. A property or run without an address, a breakage of a property that
# does not exist and a property with no breakage stop the script before anything runs, unless the
# model says why that property has none: (* no breakage of NAME: WHY *). The script prints each such
# line before the checks start.
#
# Answers (ProVerif manual, Section 3.3.1): "true" is a proof for any number of sessions; "false"
# comes with an attack trace; "cannot be proved" means that ProVerif does not know, and is never a
# PASS.
#
# The number of checks at once, unless CHECKS_AT_ONCE sets it, leaves memory and processors free for
# the rest of the machine; there is always at least one.
#
# Settings, all optional:
#   PROVERIF            the proverif program (default: proverif on the PATH)
#   CHECK_WORK_DIR      where the files of the checks and their outputs go (default: a new folder in
#                       the system's temporary folder)
#   MEMORY_PER_CHECK_GB the most memory one check may take (a check that needs more ends with
#                       "memory limit", and is run again alone with a larger value); also the
#                       memory counted for each check when the number of checks at once is chosen
#   CHECKS_AT_ONCE      the number of checks at once, instead of the number this script chooses
#   CHECK_TIMES_FILE    the times file of an earlier run (id, seconds, peak memory in KiB): the checks
#                       it does not name start first, then the longest
#   CHECKS_LAST         checks that start after all others, as "KIND NAME" separated by ";", for
#                       checks that may give no answer; when the run is stopped and only these were
#                       still running, the last line says how many checks answered and that all passed
#
# No check has a time limit.

set -euo pipefail

readonly default_memory_per_check_gb=8
readonly memory_left_free_gb=8
readonly processors_left_free=10
readonly kibibytes_per_gibibyte=1048576
readonly kibibytes_per_mebibyte=1024
readonly bytes_per_kibibyte=1024
readonly seconds_between_alive_lines=60
# A line of a ProVerif trace can be very long; no line that this script prints is longer than this.
readonly longest_printed_line=400
# The digest of a failed check, made to be pasted: lines of at most this length, and at most this
# many of them, of which at most this many steps of the derivation.
readonly longest_digest_line=240
readonly most_digest_lines=200
readonly most_derivation_lines=60
# Lines kept after the line that opens the hypothesis a trace assumes, and after each line of a
# derivation that opens one of its hypotheses (the fact is on the next line).
readonly hypothesis_lines=12
readonly derivation_hypothesis_lines=1
# Columns of the list of checks.
readonly kind_column=2
readonly part_column=6

model_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
proverif="${PROVERIF:-proverif}"
work_dir="${CHECK_WORK_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/keys-proverif.XXXXXX")}"
memory_per_check_gb="${MEMORY_PER_CHECK_GB:-$default_memory_per_check_gb}"
mkdir -p "$work_dir"

stamp() { date '+%H:%M:%S'; }
say() { local line; line="$(stamp) $*"; echo "${line:0:$longest_printed_line}"; }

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
    r"\(\*\s*(property|run)\s+([a-z][a-z0-9_]*)\s*\n\s*([^\n:\"]+):\s*(\".*?\")"
    r"((?:\s*(?:property|run) (?:setting|names):[^\n]*?)*)\s*\*\)", re.S)
breakage_comment = re.compile(
    r"\(\*\s*breakage of ([a-z][a-z0-9_]*):\s*(.*?)(?:\n\s*breakage code:\s*(.*?))?\s*\*\)", re.S)
narrow_comment = re.compile(r"in runs and breakages: ([a-z_]+) for ([a-z_]+)")
setting_line = re.compile(r"\n\s*(property|breakage|run) setting:\s*(set ([A-Za-z]+) = [A-Za-z0-9]+\.)")
names_line = re.compile(r"\n\s*(property|breakage) names:\s*([a-z][a-z0-9_]*)\[([a-z0-9_, ]+)\]")
trace_search_settings = {"unifyDerivation", "traceBacktracking", "reconstructTrace"}
settings_taken = {"property": {"redundancyElim"}, "breakage": trace_search_settings, "run": trace_search_settings}
no_breakage_comment = re.compile(r"\(\*\s*no breakage of ([a-z][a-z0-9_]*):\s*(.*?)\s*\*\)", re.S)
without_breakage = []
left_out_comment = re.compile(r"\(\*\s*not in the breakages of ([a-z0-9_, ]+?):.*?\*\)", re.S)
longest_name = 64
errors = []
checks = []


def settings_of(comment, file_name, kind, name):
    """The lines that set the search of ProVerif in the comment of a check of this kind."""
    settings = []
    for line_kind, setting, setting_name in setting_line.findall(comment):
        if line_kind != kind or setting_name not in settings_taken[kind]:
            errors.append(f"{file_name}: {kind} {name}: not a setting that a {kind} takes: {setting}")
        settings.append(setting + "\n")
    return "".join(settings)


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


def narrowed(text, narrow_predicates):
    """The part with the narrow predicates in its processes, which begin with the first `let`."""
    start = re.search(r"^let\b", text, re.M).start()
    processes = text[start:]
    for narrow, wide in narrow_predicates:
        processes = re.sub(rf"\b{wide}\(", narrow + "(", processes)
    return text[:start] + processes


def used_when_it_fails(text, wide):
    """The lines of the processes where the predicate stands under `not` or outside the condition of
    an `if`, or where its `if` has an `else`. An `else` belongs to the nearest open `if` or `let`."""
    start = re.search(r"^let\b", text, re.M).start()
    processes = re.sub(r"\(\*.*?\*\)", lambda found: re.sub(r"[^\n]", " ", found.group()),
                       text[start:], flags=re.S)
    lines, open_blocks, in_condition, negated = set(), [[]], None, False
    for found in re.finditer(r"\b(?:if|then|let|else|not|" + wide + r")\b|[()|.;]", processes):
        word = found.group()
        line = text.count("\n", 0, start + found.start()) + 1
        if word == "if":
            in_condition, negated = {"wide": None}, False
        elif word == "not":
            negated = True
        elif word == wide:
            if in_condition is None or negated:
                lines.add(line)
            else:
                in_condition["wide"] = line
        elif word == "then" and in_condition is not None:
            open_blocks[-1].append(in_condition["wide"])
            in_condition = None
        elif in_condition is not None:
            continue
        elif word == "let":
            open_blocks[-1].append(None)
        elif word == "(":
            open_blocks.append([])
        elif word == ")":
            open_blocks.pop()
        elif word in "|.":
            open_blocks[-1].clear()
        elif word == "else" and open_blocks[-1]:
            wide_line = open_blocks[-1].pop()
            if wide_line is not None:
                lines.add(wide_line)
    return sorted(lines)


def query_after(text, position):
    """The query or weaksecret statement that begins first after position."""
    start = re.compile(r"^(query|weaksecret)\b", re.M).search(text, position).start()
    end = start
    for line in text[start:].splitlines(keepends=True):
        end += len(line)
        if line.rstrip().endswith("."):
            break
    return text[start:end]


def matching_parenthesis(text, start):
    """The position just after the parenthesis that closes the one at start, comments skipped."""
    depth, position = 0, start
    while position < len(text):
        if text.startswith("(*", position):
            position = text.index("*)", position) + len("*)")
            continue
        if text[position] == "(":
            depth += 1
        elif text[position] == ")":
            depth -= 1
            if depth == 0:
                return position + 1
        position += 1
    raise ValueError("a branch that is left out in a breakage has no closing parenthesis")


def after_comments(text, position):
    """The position of the first code after position."""
    while True:
        while text[position] in " \t\n":
            position += 1
        if not text.startswith("(*", position):
            return position
        position = text.index("*)", position) + len("*)")


def leave_out_branches(text, name):
    """The text with each branch that is not in the breakages of name replaced by 0. A branch may
    have several such comments, each with its own reason."""
    for found in reversed(list(left_out_comment.finditer(text))):
        names = {word.strip() for word in found.group(1).split(",")}
        if name not in names:
            continue
        start = after_comments(text, found.end())
        if not text.startswith("(", start):
            raise ValueError("a comment \"not in the breakages of\" must stand before a branch ( ... )")
        text = text[:start] + "0" + text[matching_parenthesis(text, start):]
    return text


def with_name_variables(text, comment, kind):
    """The text with the variables that the comment of a check of this kind gives to the names it
    lists."""
    for line_kind, name, variables in names_line.findall(comment):
        if line_kind != kind:
            raise ValueError(f"\"{line_kind} names\" stands in the comment of a {kind}")
        text, replaced = re.subn(rf"\bnew {name}\[[^\]]*\]", f"new {name}[{variables}]", text)
        if replaced != 1:
            raise ValueError(f"\"{kind} names\" needs one `new {name}[...]`, found {replaced}")
    return text


def break_statement(text, position, code):
    """The part with the statement that follows position (after any further comments) replaced:
    by `code` when the breakage gives one, otherwise an `if CONDITION then` becomes
    `if true then`. A statement ends with the first line that ends with "in", "then" or ";", and a
    declaration with the first line that ends with "."."""
    start = after_comments(text, position)
    end = start
    for line in text[start:].splitlines(keepends=True):
        end += len(line)
        if re.search(r"(\bin|\bthen|;|\.)\s*$", line):
            break
    statement = text[start:end]
    if code:
        return text[:start] + code + "\n" + text[end:]
    found = re.match(r"if\s(.*)\sthen\s*$", statement, re.S)
    if not found:
        raise ValueError("a breakage without code must stand before `if ... then`: " + statement)
    return text[:start] + "if true then\n" + text[end:]


library = open(os.path.join(model_dir, "primitives.pvl"), encoding="utf-8").read()
for file_name in sorted(os.listdir(model_dir)):
    if not file_name.endswith(".pv"):
        continue
    part = file_name[: -len(".pv")]
    text = open(os.path.join(model_dir, file_name), encoding="utf-8").read()
    body = without_queries(text)
    for _, wide in narrow_comment.findall(library + text):
        for line in used_when_it_fails(text, wide):
            errors.append(f"{file_name}: line {line}: a process acts when {wide} does not hold")
    properties = {}
    for found in named_comment.finditer(text):
        kind, name, address, sentence, setting_lines = found.groups()
        if len(name) > longest_name:
            errors.append(f"{file_name}: name longer than {longest_name} characters: {name}")
        query = query_after(text, found.end())
        # A property may prove sentences of several places: each is a line ADDRESS: "SENTENCE".
        statement = " ".join(f"{address.strip()}: {sentence}".split())
        if kind == "property":
            properties.setdefault(name, []).append((query, statement))
        settings = settings_of(setting_lines, file_name, kind, name)
        try:
            check_body = with_name_variables(body, setting_lines, kind)
        except ValueError as error:
            errors.append(f"{file_name}: {error}")
            continue
        checks.append((part, kind, name, statement, query, "", check_body, settings))
    for query_start in re.finditer(r"^(query|weaksecret)\b", text, re.M):
        before = text[: query_start.start()].rstrip()
        if not before.endswith("*)") or not named_comment.search(
                before[before.rfind("(*"):] + "\n"):
            errors.append(f"{file_name}: a query without a property or run comment at "
                          f"line {text[: query_start.start()].count(chr(10)) + 1}")
    broken = set()
    for found in breakage_comment.finditer(text):
        name, changed, code = found.groups()
        settings = settings_of(found.group(0), file_name, "breakage", name)
        changed = names_line.sub("", setting_line.sub("", "\n" + changed)).strip()
        if code:
            code = names_line.sub("", setting_line.sub("", "\n" + code)).strip()
        if name not in properties:
            errors.append(f"{file_name}: breakage of a property that does not exist: {name}")
            continue
        broken.add(name)
        try:
            broken_body = with_name_variables(without_queries(leave_out_branches(
                break_statement(text, found.end(), code), name)), found.group(0), "breakage")
        except ValueError as error:
            errors.append(f"{file_name}: {error}")
            continue
        for query, statement in properties[name]:
            checks.append((part, "breakage", name, statement, query,
                           " ".join(changed.split()), broken_body, settings))
    for found in left_out_comment.finditer(text):
        for left_out_name in (word.strip() for word in found.group(1).split(",")):
            if left_out_name not in properties:
                errors.append(f"{file_name}: a branch is left out in the breakages of a property "
                              f"that does not exist: {left_out_name}")
    for found in no_breakage_comment.finditer(text):
        name, why = found.group(1), " ".join(found.group(2).split())
        if name not in properties:
            errors.append(f"{file_name}: no breakage of a property that does not exist: {name}")
        elif name in broken:
            errors.append(f"{file_name}: a property with a breakage and a line that says it has none: {name}")
        else:
            broken.add(name)
            without_breakage.append((name, why))
    for name in properties:
        if name not in broken:
            errors.append(f"{file_name}: property without a breakage: {name}")

if errors:
    for error in errors:
        print("ERROR " + error)
    sys.exit(1)

with open(os.path.join(work_dir, "without-breakage.tsv"), "w", encoding="utf-8") as listing:
    listing.writelines(f"{name}\t{why}\n" for name, why in without_breakage)

with open(os.path.join(work_dir, "checks.tsv"), "w", encoding="utf-8") as listing:
    for number, (part, kind, name, statement, query, changed, body, settings) in enumerate(checks):
        check_id = f"{part}-{kind}-{name}-{number}"
        part_text = open(os.path.join(model_dir, part + ".pv"), encoding="utf-8").read()
        if kind != "property":
            body = narrowed(body, narrow_comment.findall(library + part_text))
        with open(os.path.join(work_dir, check_id + ".pv"), "w", encoding="utf-8") as check:
            check.write(settings + body.replace("\nprocess", "\n" + query + "\nprocess", 1))
        expected = "true" if kind == "property" else "false"
        listing.write("\t".join([check_id, kind, name, expected, statement, part, changed]) + "\n")
PY

cp "$model_dir/primitives.pvl" "$work_dir/"
while IFS=$'\t' read -r name why; do
  say "property $name has no breakage: $why"
done < "$work_dir/without-breakage.tsv"
total_checks="$(wc -l < "$work_dir/checks.tsv")"

# Checks at once: as many as the processors and the free memory hold, less what is left free.
processors="$(nproc)"
available_kibibytes="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
available_gb=$(( available_kibibytes / kibibytes_per_gibibyte ))
by_processors=$(( processors - processors_left_free ))
by_memory=$(( (available_gb - memory_left_free_gb) / memory_per_check_gb ))
checks_at_once="${CHECKS_AT_ONCE:-$(( by_processors < by_memory ? by_processors : by_memory ))}"
if [ "$checks_at_once" -lt 1 ]; then checks_at_once=1; fi
if [ -n "${CHECKS_AT_ONCE:-}" ]; then
  chosen_by="set by CHECKS_AT_ONCE"
else
  chosen_by="$processors_left_free processors and $memory_left_free_gb GiB left free"
fi
say "checks: $total_checks, at once: $checks_at_once," \
  "memory limit of each check: $memory_per_check_gb GiB" \
  "($chosen_by; processors: $processors, memory free now: $available_gb GiB)"

# The longest checks of an earlier run start first. Before them go the checks that the earlier run
# does not name: new ones, and those that had not ended when it was stopped. The number at the end of
# an id changes when a check is added, so it is left out; several checks with one name (breakages of
# one property) take the longest time of them, once all of them have one.
order_file="$work_dir/order.tsv"
if [ -z "${CHECK_TIMES_FILE:-}" ]; then
  cp "$work_dir/checks.tsv" "$order_file"
  say "order: as in the model, no times of an earlier run are given"
elif [ ! -f "$CHECK_TIMES_FILE" ]; then
  say "ERROR: CHECK_TIMES_FILE names no file: $CHECK_TIMES_FILE"
  exit 1
else
  awk -F '\t' -v times="$CHECK_TIMES_FILE" '
    function name_of(id) {sub(/-[0-9]+$/, "", id); return id}
    {name = name_of($1)}
    FILENAME == times {
      ended[name]++
      if ($2 + 0 > seconds[name]) seconds[name] = $2 + 0
      next
    }
    {line[++lines] = $0; name_of_line[lines] = name; present[name]++}
    END {
      for (i = 1; i <= lines; i++) {
        name = name_of_line[i]
        state = (ended[name] < present[name]) ? "a new check" : "ended"
        print state "\t" seconds[name] + 0 "\t" line[i]
      }
    }' "$CHECK_TIMES_FILE" "$work_dir/checks.tsv" > "$work_dir/order-with-times.tsv"
  sort -s -t "$(printf '\t')" -k1,1 -k2,2nr "$work_dir/order-with-times.tsv" | cut -f 3- > "$order_file"
  say "order: $(grep -c '^a new check' "$work_dir/order-with-times.tsv" || true) checks without a time" \
    "first, then the longest first; times from $CHECK_TIMES_FILE"
fi

# The checks named in CHECKS_LAST go to the end of the order.
if [ -n "${CHECKS_LAST:-}" ]; then
  awk -F '\t' -v last="$CHECKS_LAST" '
    BEGIN {count = split(last, names, ";"); for (i = 1; i <= count; i++) wanted[names[i]] = 1}
    ($2 " " $3) in wanted {held[++kept] = $0; next}
    {print}
    END {for (i = 1; i <= kept; i++) print held[i]}' "$order_file" > "$order_file.last"
  mv "$order_file.last" "$order_file"
  say "last in the order, they may give no answer: $CHECKS_LAST"
fi

# Runs one ProVerif with the memory limit and prints how it ended (its exit status, or the name of
# the signal that ended it), its seconds and its peak memory in KiB.
cat > "$work_dir/run_with_limit.py" <<'PY'
import resource
import signal
import subprocess
import sys
import time

limit_bytes, output_name, *command = sys.argv[1:]
memory_limits = (int(limit_bytes), int(limit_bytes))
no_core_file = (0, 0)


def set_limits():
    resource.setrlimit(resource.RLIMIT_AS, memory_limits)
    resource.setrlimit(resource.RLIMIT_CORE, no_core_file)


signal.signal(signal.SIGINT, signal.SIG_DFL)
started = time.monotonic()
with open(output_name, "wb") as output:
    status = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, check=False,
                            preexec_fn=set_limits).returncode
seconds = round(time.monotonic() - started)
peak_kibibytes = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
ending = signal.Signals(-status).name if status < 0 else str(status)
print(ending, seconds, peak_kibibytes, sep="\t")
PY

# One check, named by its id in the list: prints its line as soon as it is done.
run_one_check() {
  local check_id="$1" kind name expected statement changed
  local ending seconds peak_kibibytes peak_mebibytes answer verdict output
  output="$work_dir/$check_id.out"
  IFS=$'\t' read -r _ kind name expected statement _ changed \
    < <(awk -F '\t' -v id="$check_id" '$1 == id' "$work_dir/checks.tsv")
  echo "$kind $name" > "$work_dir/running/$check_id"
  IFS=$'\t' read -r ending seconds peak_kibibytes < <(cd "$work_dir" \
    && python3 -I run_with_limit.py $(( memory_per_check_gb * kibibytes_per_gibibyte * bytes_per_kibibyte )) \
      "$output" "$proverif" -lib primitives "$check_id.pv")
  peak_mebibytes=$(( peak_kibibytes / kibibytes_per_mebibyte ))
  # A program that the memory limit stops may say so or may only abort: the peak shows how near it was.
  if grep -qi "out.of.memory" "$output"; then
    answer="memory limit of $memory_per_check_gb GiB (peak $peak_mebibytes MiB)"
  elif [[ "$ending" == SIG* ]]; then
    answer="nothing: ended by $ending (peak $peak_mebibytes MiB, memory limit $memory_per_check_gb GiB)"
  elif grep -q "^RESULT .* cannot be proved" "$output"; then
    answer="cannot be proved"
  elif grep -q "^RESULT .* is false" "$output"; then
    answer="false"
  elif grep -q "^RESULT .* is true" "$output"; then
    answer="true"
  else
    answer="no RESULT line, exit status $ending$(grep -m 1 '^Error: ' "$output" | sed 's/^/, /')" || true
  fi
  if [ "$answer" = "$expected" ]; then verdict="PASS"; else verdict="FAIL"; fi
  printf '%s\t%s\t%s\n' "$check_id" "$seconds" "$peak_kibibytes" >> "$work_dir/times.tsv"
  printf '%s\t%s\n' "$verdict" "$check_id" >> "$work_dir/verdicts.tsv"
  rm -f "$work_dir/running/$check_id"
  local line="$verdict $kind $name, $seconds s, $peak_mebibytes MiB ($statement)"
  if [ -n "$changed" ]; then line="$line, when $changed"; fi
  say "$line"
  # On a line of its own, so that cutting a long line above never takes it away.
  if [ "$verdict" = "FAIL" ]; then
    write_digest "$output" "$work_dir/$check_id.digest.txt"
    say "FAIL $kind $name: ProVerif answered $answer; digest to paste: $work_dir/$check_id.digest.txt"
  fi
}

# The short digest of a failed check: the query, the answer, the goal, the first steps of the
# derivation and the steps of the trace, each line cut short.
write_digest() {
  awk -v longest="$longest_digest_line" -v most="$most_digest_lines" \
    -v most_derivation="$most_derivation_lines" -v hypothesis="$hypothesis_lines" \
    -v derivation_hypothesis="$derivation_hypothesis_lines" '
    function keep(line) { if (kept < most) { print substr(line, 1, longest); kept++ } }
    hypothesis_left > 0 { keep($0); hypothesis_left--; next }
    /assuming the following hypothesis/ { keep($0); hypothesis_left = hypothesis; next }
    /We assume as hypothesis that/ { keep($0); hypothesis_left = derivation_hypothesis; next }
    /^-- Query|^RESULT|^goal reachable|^Error|trace has been found|find a trace|^The goal is reached/ {
      keep($0); goal_fact = /^The goal is reached/; next
    }
    goal_fact { keep($0); goal_fact = 0; next }
    /^Derivation:/ { in_derivation = 1; derivation_steps = 0; next }
    /^A more detailed output of the traces/ { in_derivation = 0; next }
    in_derivation && /^[0-9]+\. / { if (derivation_steps++ < most_derivation) keep($0); next }
    / at \{[0-9]+\}/ { keep($0) }
  ' "$1" > "$2"
}
export -f run_one_check stamp say write_digest
export work_dir proverif memory_per_check_gb longest_printed_line
export longest_digest_line most_digest_lines most_derivation_lines hypothesis_lines derivation_hypothesis_lines
export kibibytes_per_gibibyte kibibytes_per_mebibyte bytes_per_kibibyte

: > "$work_dir/times.tsv"
: > "$work_dir/verdicts.tsv"
rm -rf "$work_dir/running"
mkdir "$work_dir/running"

# For every value of a column of the list of checks: how many checks, how they ended, their time.
summary_by() {
  local what="$1" column="$2"
  awk -F '\t' -v what="$what" -v column="$column" \
    -v kibibytes_per_mebibyte="$kibibytes_per_mebibyte" '
    FILENAME ~ /times.tsv$/ {seconds[$1] = $2; peak[$1] = $3; next}
    FILENAME ~ /verdicts.tsv$/ {verdict[$2] = $1; next}
    {
      group = $column
      if (checks[group]++ == 0) order[++groups] = group
      ended[group, verdict[$1]]++
      time[group] += seconds[$1]
      if (peak[$1] > largest[group]) largest[group] = peak[$1]
    }
    END {
      for (i = 1; i <= groups; i++) {
        group = order[i]
        printf "%s %s: %d checks, %d PASS, %d FAIL, time %d s (sum over the checks), largest peak %d MiB\n",
          what, group, checks[group], ended[group, "PASS"], ended[group, "FAIL"], time[group],
          largest[group] / kibibytes_per_mebibyte
      }
    }' "$work_dir/times.tsv" "$work_dir/verdicts.tsv" "$work_dir/checks.tsv" \
    | while read -r line; do say "$line"; done
}

# The outputs of the failed checks, with their traces, go into one archive to pass on; the terminal
# shows only its name, since a trace has very long lines.
pack_failed_outputs() {
  local archive="$work_dir/failed-outputs.tar.gz"
  if grep -q '^FAIL' "$work_dir/verdicts.tsv"; then
    awk -F '\t' '$1 == "FAIL" {print $2 ".out"; print $2 ".pv"}' "$work_dir/verdicts.tsv" \
      | tar -czf "$archive" -C "$work_dir" -T - \
      && say "outputs of the failed checks, with their traces: $archive"
  fi
}

summary() {
  summary_by "part" "$part_column"
  summary_by "kind" "$kind_column"
  pack_failed_outputs || true
}

# The process of the alive lines, with the sleep it waits for.
stop_alive_lines() {
  if [ -n "${alive_process:-}" ]; then
    pkill -P "$alive_process" 2>/dev/null || true
    kill "$alive_process" 2>/dev/null || true
  fi
}

stop_checks() {
  stop_alive_lines
  pkill -P $$ 2>/dev/null || true
  pgrep -x proverif 2>/dev/null | while read -r process; do
    if [ "$(readlink "/proc/$process/cwd" 2>/dev/null)" = "$work_dir" ]; then
      kill "$process" 2>/dev/null || true
    fi
  done || true
}
# When the run is stopped: how many checks answered, and whether only checks of CHECKS_LAST were
# still running while every answer so far passed.
answered_when_stopped() {
  local answered running
  answered="$(wc -l < "$work_dir/verdicts.tsv")"
  running="$(cat "$work_dir"/running/* 2>/dev/null | sort | paste -s -d ';' || true)"
  say "answered: $answered of $total_checks; running when stopped: ${running:-none}"
  if ! grep -q '^FAIL' "$work_dir/verdicts.tsv" && [ -n "$running" ] && [ -n "${CHECKS_LAST:-}" ] \
    && awk -v running="$running" -v last="$CHECKS_LAST" 'BEGIN {
      count = split(last, names, ";"); for (i = 1; i <= count; i++) wanted[names[i]] = 1
      count = split(running, names, ";"); for (i = 1; i <= count; i++) if (!(names[i] in wanted)) exit 1
    }'; then
    say "ANSWERED ALL PASS: $answered of $total_checks answered, all PASS;" \
      "$(( total_checks - answered )) running when stopped: $running"
  fi
}
trap 'say "stopped by the user"; stop_checks; summary; answered_when_stopped; exit 130' INT TERM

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

stop_alive_lines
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
