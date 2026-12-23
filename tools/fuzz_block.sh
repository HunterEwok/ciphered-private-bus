#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs the fuzzers of the conformance tests on one commit of the core for a long time and prints every
# finding as it comes and a summary.
# Usage: fuzz_block.sh CORE_COMMIT TESTS_COMMIT INPUTS, the commits as full names; INPUTS is the number of
# inputs of each part of each fuzzer.
# Each chain below ends in a stop that leaves the script, so nothing runs after a failed step.
# shellcheck disable=SC2015
set -o pipefail
CORE=$1
TESTS=$2
INPUTS=$3
RUNS=$HOME/cpb-runs
RUST=1.97.0
RUSTUP_URL=https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init
RUSTUP_SUM=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
REPOSITORY=https://github.com/HunterEwok/ciphered-private-bus.git
SOURCE_URL=https://codeload.github.com/HunterEwok/ciphered-private-bus/tar.gz/$TESTS
WHAT="long run of the fuzzers"
SHORT=${CORE:0:8}
NAME=fuzz-$SHORT
LEAST_FREE_GB=8
MEMORY_LIMIT_GB=32
PROCESSORS_LEFT_FREE=10
LONGEST_LINE=240
STEPS=5
STEP=0
FETCH_LIMIT=300
BEAT=10
HB=
LOG=
say() { LINE="$(date +%H:%M:%S) $*"; echo "${LINE:0:$LONGEST_LINE}"; }
step() { STEP=$((STEP+1)); say "step $STEP of $STEPS: $*"; }
beat() { F0=$(date +%s); (while sleep $BEAT > /dev/null 2>&1; do say "  still $*: $(( $(date +%s) - F0 )) s"; done) & HB=$!; }
quiet() { if test -n "$HB"; then kill $HB 2> /dev/null; wait $HB 2> /dev/null; HB=; fi; }
stop() { quiet; if test -s "$LOG"; then echo "the end of $LOG:"; tail -n 5 "$LOG" | cut -c "1-$LONGEST_LINE"; fi; say "STOPPED, nothing started: $*"; echo "===== RESULT $WHAT | commit $SHORT | STOPPED at step $STEP of $STEPS, no check started"; exit 1; }
mkdir -p "$RUNS/cpb-tools" || exit 1
if test -e "$RUNS/$NAME" || test -e "$RUNS/$NAME.out"; then NAME=$NAME-$(date +%Y%m%d-%H%M%S); fi
WORK=$RUNS/$NAME
OUT=$RUNS/$NAME.out
{
  trap "stop stopped by hand" INT
  echo "===== BLOCK $WHAT | commit $SHORT | output is kept in $OUT"
  step "what runs beside on this server, and memory"
  for commit in "$CORE" "$TESTS"; do
    echo "$commit" | grep -Eq "^[0-9a-f]{40}$" || stop "not the full name of a commit: $commit"
  done
  echo "$INPUTS" | grep -Eq "^[1-9][0-9]*$" || stop "not a number of inputs: $INPUTS"
  BUSY=$(python3 -I - << GUARD
import os
checks = {"tamarin-prover", "check_keys", "proverif", "check_keys_proverif", "check_bus", "ivy_check", "run_conformance", "run_tests"}
program_and_script_words = 3
line_width = 120
for process in filter(str.isdigit, os.listdir("/proc")):
    try:
        with open("/proc/" + process + "/cmdline", "rb") as command:
            words = command.read().decode(errors="replace").split(chr(0))
    except OSError:
        continue
    # A word with a space is the text of a block, not the name of a program.
    first_words = [word for word in words[:program_and_script_words] if len(word.split()) == 1]
    if checks & {os.path.splitext(os.path.basename(word))[0] for word in first_words}:
        print("  process", process, " ".join(words)[:line_width])
GUARD
) || stop "the running programs could not be listed"
  if test -n "$BUSY"; then
    say "  these checks run beside; the block starts all the same:"
    echo "$BUSY"
  fi
  FREE_GB=$(awk "/^MemAvailable:/ {print int(\$2 / 1048576)}" /proc/meminfo)
  test "$FREE_GB" -ge "$LEAST_FREE_GB" || stop "$FREE_GB GiB of memory are free, the fuzzers need $LEAST_FREE_GB"
  say "  ok: $FREE_GB GiB of memory are free; this block keeps below $MEMORY_LIMIT_GB GiB"

  step "tools: Rust $RUST, Python 3.11 or later, a C compiler; what is missing goes into $RUNS/cpb-tools only"
  for tool in curl tar git python3 sha256sum awk nm cc timeout; do
    command -v $tool > /dev/null || stop "$tool is missing (Ubuntu: sudo apt-get install curl git python3 python3-venv binutils gcc)"
  done
  test "$(uname -sm)" = "Linux x86_64" || stop "this block is for Linux on x86_64, not $(uname -sm)"
  python3 -I -c "import tomllib, venv, ensurepip" 2> /dev/null || stop "$(python3 --version) is older than 3.11 or has no venv (Ubuntu: sudo apt-get install python3-venv)"
  export RUSTUP_HOME=$RUNS/cpb-tools/rust/rustup CARGO_HOME=$RUNS/cpb-tools/rust/cargo
  export PATH=$CARGO_HOME/bin:$PATH
  unset RUSTUP_TOOLCHAIN RUSTFLAGS CARGO_TARGET_DIR
  if ! "$CARGO_HOME/bin/cargo" "+$RUST" --version > /dev/null 2>&1; then
    LOG=$RUNS/cpb-tools/rust-install.log
    INIT=$RUNS/cpb-tools/rustup-init
    beat "installing Rust $RUST into $RUNS/cpb-tools/rust"
    curl -fsSL --connect-timeout 30 --max-time $FETCH_LIMIT -o "$INIT" "$RUSTUP_URL" 2> "$LOG" \
      && echo "$RUSTUP_SUM  $INIT" | sha256sum -c --quiet >> "$LOG" 2>&1 \
      && chmod +x "$INIT" \
      && timeout $FETCH_LIMIT "$INIT" -y --no-modify-path --profile minimal -c rustfmt -c clippy --default-toolchain $RUST >> "$LOG" 2>&1 \
      && "$CARGO_HOME/bin/cargo" "+$RUST" --version > /dev/null 2>&1 \
      || stop "the install of Rust failed, its log is above"
    quiet; LOG=
  fi
  say "  ok: $("$CARGO_HOME/bin/cargo" "+$RUST" --version), $(python3 --version), $(cc --version | head -n 1)"

  step "taking commit ${TESTS:0:8} of the tests from GitHub; a line every $BEAT s while it goes; gives up after $FETCH_LIMIT s"
  T0=$(date +%s)
  beat "taking the commit"
  mkdir "$WORK" "$WORK/tests" "$WORK/tmp" \
    && curl -fsSL --connect-timeout 30 --max-time $FETCH_LIMIT -o "$WORK/tests.tar.gz" "$SOURCE_URL" \
    && tar -xzf "$WORK/tests.tar.gz" -C "$WORK/tests" --strip-components=1 --exclude="ciphered-private-bus-$TESTS/crates" \
    || stop "GitHub gave no commit in $(( $(date +%s) - T0 )) s"
  quiet
  say "  ok: taken in $(( $(date +%s) - T0 )) s; the core itself is taken and built in step 5"

  step "files of commit ${TESTS:0:8} and the Python packages of the tests"
  ARCHIVE=$(python3 -I - "$WORK/tests.tar.gz" << READ
import sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    folders = {name.split("/")[0] for name in archive.getnames()}
    print(archive.pax_headers.get("comment", "no commit"), *sorted(folders))
READ
)
  test "$ARCHIVE" = "$TESTS ciphered-private-bus-$TESTS" || stop "the archive is of another commit: $ARCHIVE"
  test -e "$WORK/tests/tools/run_tests.py" || stop "the tests of commit ${TESTS:0:8} are older than the run of several test programs at once"
  NEEDS=$WORK/tests/tools/requirements.txt
  VENV=$RUNS/cpb-tools/python-$( (cat "$NEEDS"; python3 --version) | sha256sum | cut -c 1-12)
  if ! test -e "$VENV/complete"; then
    LOG=$RUNS/cpb-tools/python-install.log
    beat "installing the Python packages into $VENV"
    python3 -m venv --clear "$VENV" > "$LOG" 2>&1 \
      && timeout $FETCH_LIMIT "$VENV/bin/pip" install -q --require-hashes --no-deps --only-binary :all: -r "$NEEDS" >> "$LOG" 2>&1 \
      && touch "$VENV/complete" \
      || stop "the install of the Python packages failed, its log is above"
    quiet; LOG=
  fi
  say "  ok: the archive is of commit $TESTS; the packages are in $VENV"

  JOBS=$(( $(nproc) - PROCESSORS_LEFT_FREE )); test "$JOBS" -ge 1 || JOBS=1
  step "the fuzzers on the core of commit $SHORT, $INPUTS inputs for each part of each, side by side, no time limit; a line for every finding, once a minute how far each is"
  cat > "$WORK/follow.py" << FOLLOW
import collections, json, os, re, shutil, signal, sys, time
work, width, limit_gib = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
alive_seconds, still_seconds, look_seconds, memory_seconds = 60, 10, 0.2, 2
findings_shown = 10
gib = 1 << 30
# Places in /proc/PID/stat after the name of the program: the process group and the pages in memory.
group_field, pages_field = 2, 21
answer = re.compile(r"test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)")
progress = re.compile(r"(\S+): (\d+) of (\d+) inputs")
signal.signal(signal.SIGINT, signal.SIG_IGN)
start = spoken = shown = measured = time.monotonic()
readers, given, ended_parts, found = {}, {}, collections.Counter(), collections.Counter()
answers, folder = {}, None
def say(text):
    global spoken
    spoken = time.monotonic()
    print((time.strftime("%H:%M:%S ") + " ".join(text.split()))[:width], flush=True)
def look():
    global folder
    if folder is None:
        roots = [entry.path + "/whole" for entry in os.scandir(work + "/tmp")] if os.path.isdir(work + "/tmp") else []
        folder = next(filter(os.path.isdir, roots), None)
        if folder is None:
            return
    paths = {"output": folder + "/test-output.txt", "results": folder + "/results.jsonl", "progress": work + "/progress.txt"}
    for name, path in paths.items():
        if name not in readers and os.path.exists(path):
            readers[name] = [open(path, errors="replace"), ""]
def lines_of(name):
    # The file stays open, so its last lines are read even after the run has deleted it.
    if name not in readers:
        return []
    reader = readers[name]
    *lines, reader[1] = (reader[1] + reader[0].read()).split("\n")
    return lines
def read():
    for line in lines_of("progress"):
        if note := progress.fullmatch(line):
            test = note[1].split("::")[-1]
            given[test] = int(note[2]), int(note[3])
            ended_parts[test] += note[2] == note[3]
    for line in lines_of("results"):
        result = json.loads(line)
        if result["outcome"] != "failed":
            continue
        test = result["test"].split("::")[-1]
        found[test] += 1
        if found[test] <= findings_shown:
            say("FINDING %s | %s, seed %s | %s" % (test, result["section"], result["seed"], result["observed"]))
        elif found[test] == findings_shown + 1:
            say(f"more findings of {test}: they are counted here and listed in the results file")
    for note in filter(None, map(answer.match, lines_of("output"))):
        answers[note[1]] = "PASS" if note[2] == "ok" else "FAIL"
        say(f"{answers[note[1]]} {note[1]}: {found[note[1]]} findings")
def beat():
    global shown
    now = time.monotonic()
    if "progress" in readers or answers:
        if now - shown >= alive_seconds:
            shown = now
            for test, (done, total) in sorted(given.items()):
                if test not in answers:
                    say(f"alive: {now - start:.0f} s; {test}: {done} of {total} inputs, parts ended {ended_parts[test]}, findings {found[test]}")
    elif now - spoken >= still_seconds:
        is_built = folder is not None and os.path.exists(folder + "/library/libcpb.so")
        stage = "building the tests and before the first 1000 inputs" if is_built else "taking and building the core"
        say(f"  still {stage}: {now - start:.0f} s")
def memory():
    # The largest process of this block ends when all of them together pass the limit.
    global measured
    if time.monotonic() - measured < memory_seconds:
        return
    measured = time.monotonic()
    used = {}
    for process in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/" + process + "/stat") as stat:
                name, _, rest = stat.read().partition("(")[2].rpartition(")")
        except OSError:
            continue
        fields = rest.split()
        if int(fields[group_field]) == os.getpgrp() and int(process) != os.getpid():
            used[int(process)] = int(fields[pages_field]) * os.sysconf("SC_PAGE_SIZE"), name
    total = sum(size for size, _ in used.values())
    if total > limit_gib * gib:
        largest = max(used, key=used.get)
        size, name = used[largest]
        say(f"MEMORY: this block holds {total / gib:.1f} GiB, above its limit of {limit_gib}: its largest process is stopped, {name} with {size / gib:.1f} GiB")
        try:
            os.kill(largest, signal.SIGKILL)
        except ProcessLookupError:
            pass
ended = False
while not ended:
    ended = os.path.exists(work + "/ended")
    look()
    read()
    beat()
    memory()
    time.sleep(look_seconds)
if "results" in readers:
    say(f"findings in all: {sum(found.values())}; every check, also of a run stopped by hand, is in {work}/results.jsonl")
    readers["results"][0].seek(0)
    with open(work + "/results.jsonl", "w") as kept:
        shutil.copyfileobj(readers["results"][0], kept)
FOLLOW
  python3 -I "$WORK/follow.py" "$WORK" "$LONGEST_LINE" "$MEMORY_LIMIT_GB" &
  FOLLOWER=$!
  BY_HAND=0
  trap "BY_HAND=1" INT
  S0=$(date +%s)
  TMPDIR=$WORK/tmp CPB_REPOSITORY=$REPOSITORY CPB_PYTHON=$VENV/bin/python CPB_CONFORMANCE_FILTER=fuzz_ \
    CPB_FUZZ_INPUTS=$INPUTS CPB_FUZZ_PROGRESS=$WORK/progress.txt CARGO_BUILD_JOBS=$JOBS CPB_CONFORMANCE_JOBS=$JOBS \
    sh "$WORK/tests/tools/run_conformance.sh" "$CORE" "$WORK/$SHORT.md" > "$WORK/run.log" 2>&1
  RESULT=$?
  touch "$WORK/ended"
  wait $FOLLOWER
  S1=$(date +%s)
  rm -rf "${WORK:?}/tmp" "${WORK:?}/tests" "${WORK:?}/tests.tar.gz"
  cat > "$WORK/report.py" << "REPORT"
import base64, collections, hashlib, json, lzma, re, sys, textwrap
work, core, tests, inputs = sys.argv[1:5]
result, by_hand, width, seconds = int(sys.argv[5]), sys.argv[6] == "1", int(sys.argv[7]), int(sys.argv[8])
what, short_digits, lines_of_a_test, longest_packed = sys.argv[9], 8, 20, 200000
short = core[:short_digits]
summary = re.compile(
    r"- Tests: (\d+): (\d+) passed, (\d+) failed for another reason, (\d+) stopped on CPB_STATUS_NOT_BUILT of a part left out, "
    r"(\d+) on CPB_STATUS_NOT_BUILT of a function that cpb_build_features does not say is left out, (\d+) skipped, (\d+) not run"
)
heads = "tests", "passed", "failed", "not built", "skipped", "not run"
def row(title, cells):
    return f"{title:<18}" + "".join(f"{cell:>11}" for cell in cells)
def show(*lines):
    for line in lines:
        print(line[:width])
def show_some(lines):
    show(*lines[:lines_of_a_test])
    if len(lines) > lines_of_a_test:
        show(f"  and {len(lines) - lines_of_a_test} more")
def checks(text):
    # Every test that did not pass, with one line for each of its failed checks.
    section, found, unbuilt = "", collections.defaultdict(list), []
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:]
        cells = [cell.strip().replace("\\|", "|") for cell in line.removeprefix("| ").removesuffix(" |").split(" | ")]
        if not line.startswith("| ") or cells[0] == "Test":
            continue
        test = cells[0].split("/")[-1]
        if section == "Failures":
            found[test].append((f"{cells[2]}, seed {cells[5]}", cells[4]))
        elif section.startswith("Tests That Stopped"):
            found[test].append(("no failed check", cells[1]))
        elif section.startswith("Stopped on"):
            unbuilt.append(test)
    return found, sorted(unbuilt)
rows, texts, whole = [row("library", heads)], {}, True
for name, title in ((short + ".md", "every part"),):
    try:
        with open(work + "/" + name) as handle:
            text = texts[name] = handle.read()
    except OSError:
        text = ""
    found = summary.search(text)
    if not found:
        rows.append(f"{title:<18}  no tests were run")
        whole = False
        show_some([f"NOT RUN {title}: {line}" for line in text.splitlines() if line.strip() and not line.startswith(("#", "```"))])
        continue
    tests_run, passed, failed, stopped, undeclared, skipped, not_run = map(int, found.groups())
    # A run without a fuzzer has found nothing.
    whole = whole and tests_run > 0
    seen, unbuilt = checks(text)
    rows.append(row(title, (tests_run, passed, failed, stopped + undeclared, skipped, not_run)))
    for test in sorted(seen):
        show_some([f"FAILED {title}: {test} | {where} | {line}" for where, line in seen[test]])
    files = collections.defaultdict(list)
    for test in unbuilt:
        place, _, test_name = test.partition("::")
        files[place].append(test_name)
    for place, names in files.items():
        show(*textwrap.wrap(", ".join(names), width, initial_indent=f"NOT BUILT {title}, {place}: ", subsequent_indent="  ", break_on_hyphens=False))
if texts:
    data = json.dumps(texts).encode()
    packed = base64.b64encode(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME)).decode()
    if len(packed) <= longest_packed:
        show(f"===== FILES {what} | commit {short} | the results files, packed | sha256 {hashlib.sha256(data).hexdigest()}")
        show(*textwrap.wrap(packed, width))
        show("===== END OF FILES")
    else:
        show(f"the results file is too long to print: it is {work}/{short}.md")
show("===== SUMMARY a test here is one fuzzer; not built: it met a function that this core does not have", *rows)
show(f"core {core} | tests {tests} | inputs of each part of a fuzzer {inputs}")
word = "STOPPED BY HAND" if by_hand else "ALL PASS" if whole and result == 0 else "SOME FAILED" if whole else f"NOT ENDED, the script ended with status {result}"
show(f"===== RESULT {what} | commit {short} | {word} | took {seconds // 60} min {seconds % 60} s")
REPORT
  python3 -I "$WORK/report.py" "$WORK" "$CORE" "$TESTS" "$INPUTS" "$RESULT" "$BY_HAND" "$LONGEST_LINE" "$((S1 - S0))" "$WHAT"
  exit $RESULT
} 2>&1 | tee -i "$OUT"
