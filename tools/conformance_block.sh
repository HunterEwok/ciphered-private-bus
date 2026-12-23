#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs the conformance tests on one commit of the core and prints every answer and a summary.
# Usage: conformance_block.sh [CORE_COMMIT [TESTS_COMMIT]], both as full commit names; without them, the
# commits named below.
# Each chain below ends in a stop that leaves the script, so nothing runs after a failed step.
# shellcheck disable=SC2015
set -o pipefail
CORE=${1:-203b8e2bf4dec5e9520150623b3c5adeda9aa343}
TESTS=${2:-24f4358dbd6ea53a252a2f16680c3a4e94c5fc9e}
LONG_TESTS=0
RUNS=$HOME/cpb-runs
RUST=1.97.0
RUSTUP_URL=https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init
RUSTUP_SUM=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
REPOSITORY=https://github.com/HunterEwok/ciphered-private-bus.git
SOURCE_URL=https://codeload.github.com/HunterEwok/ciphered-private-bus/tar.gz/$TESTS
WHAT="conformance tests"
SHORT=${CORE:0:8}
NAME=conformance-$SHORT
LEAST_FREE_GB=8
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
  test "$FREE_GB" -ge "$LEAST_FREE_GB" || stop "$FREE_GB GiB of memory are free, the tests need $LEAST_FREE_GB"
  say "  ok: $FREE_GB GiB of memory are free"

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
  step "the tests on the core of commit $SHORT, each in a process of its own, $JOBS processes at once: with every part, then without the host; a line per test; Ctrl-C stops them"
  cat > "$WORK/follow.py" << FOLLOW
import collections, os, re, signal, sys, time
work, width = sys.argv[1], int(sys.argv[2])
alive_seconds, still_seconds, look_seconds = 60, 10, 0.2
names = {"whole": "every part", "host": "without the host"}
answer = re.compile(r"test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)")
signal.signal(signal.SIGINT, signal.SIG_IGN)
start = spoken = time.monotonic()
readers, counts, current = {}, collections.defaultdict(collections.Counter), None
def say(text):
    global spoken
    spoken = time.monotonic()
    print((time.strftime("%H:%M:%S ") + text)[:width], flush=True)
def look():
    global current
    try:
        roots = [entry.path for entry in os.scandir(work + "/tmp")]
    except OSError:
        return
    for part in names:
        for folder in (root + "/" + part for root in roots):
            if os.path.isdir(folder) and part not in counts:
                counts[part].clear()
                current = part, folder
                say(f"  library, {names[part]}: the core is taken and built, then the tests")
            if part not in readers and os.path.exists(folder + "/test-output.txt"):
                readers[part] = [open(folder + "/test-output.txt", errors="replace"), ""]
def read():
    # The file stays open here, so its last lines are read even after the run has deleted it.
    for part, reader in readers.items():
        *lines, reader[1] = (reader[1] + reader[0].read()).split("\n")
        for found in filter(None, map(answer.match, lines)):
            word = "PASS" if found[2] == "ok" else "FAIL"
            counts[part][word] += 1
            say(f"{word} {names[part]}: {found[1]}")
def beat():
    if current is None:
        return
    part, folder = current
    seconds, quiet = time.monotonic() - start, time.monotonic() - spoken
    done = counts[part]
    if done and quiet >= alive_seconds:
        passed, failed = done["PASS"], done["FAIL"]
        say(f"alive: {seconds:.0f} s; {names[part]}: {passed} passed, {failed} not")
    elif not done and quiet >= still_seconds:
        stage = "building the tests" if os.path.exists(folder + "/library/libcpb.so") else "taking and building the core"
        say(f"  still {stage}, {names[part]}: {seconds:.0f} s")
ended = False
while not ended:
    ended = os.path.exists(work + "/ended")
    look()
    read()
    beat()
    time.sleep(look_seconds)
FOLLOW
  python3 -I "$WORK/follow.py" "$WORK" "$LONGEST_LINE" &
  FOLLOWER=$!
  BY_HAND=0
  trap "BY_HAND=1" INT
  S0=$(date +%s)
  TMPDIR=$WORK/tmp CPB_REPOSITORY=$REPOSITORY CPB_PYTHON=$VENV/bin/python CPB_CONFORMANCE_LONG=$LONG_TESTS \
    CARGO_BUILD_JOBS=$JOBS CPB_CONFORMANCE_JOBS=$JOBS \
    sh "$WORK/tests/tools/run_conformance.sh" "$CORE" "$WORK/$SHORT.md" > "$WORK/run.log" 2>&1
  RESULT=$?
  touch "$WORK/ended"
  wait $FOLLOWER
  S1=$(date +%s)
  rm -rf "${WORK:?}/tmp" "${WORK:?}/tests" "${WORK:?}/tests.tar.gz"
  cat > "$WORK/report.py" << "REPORT"
import base64, collections, hashlib, json, lzma, re, sys, textwrap
work, core, tests, long_asked = sys.argv[1:5]
result, by_hand, width, seconds = int(sys.argv[5]), sys.argv[6] == "1", int(sys.argv[7]), int(sys.argv[8])
what, short_digits, lines_of_a_test = sys.argv[9], 8, 20
short = core[:short_digits]
summary = re.compile(
    r"- Tests: (\d+): (\d+) passed, (\d+) failed for another reason, (\d+) stopped on CPB_STATUS_NOT_BUILT of a part left out, "
    r"(\d+) on CPB_STATUS_NOT_BUILT of a function that cpb_build_features does not say is left out, (\d+) skipped, (\d+) not run"
)
left_out = re.compile(r"- Tests not run \(the long tests, left out unless asked\): (\d+)")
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
rows, texts, whole, long_tests = [row("library", heads)], {}, True, "not known"
for name, title in ((short + ".md", "every part"), (short + "-without-host.md", "without the host")):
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
    if left := left_out.search(text):
        long_tests = left[1]
    tests_run, passed, failed, stopped, undeclared, skipped, not_run = map(int, found.groups())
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
    show(f"===== FILES {what} | commit {short} | the results files, packed | sha256 {hashlib.sha256(data).hexdigest()}")
    show(*textwrap.wrap(packed, width))
    show("===== END OF FILES")
show("===== SUMMARY not built: the test met a function that this core does not have yet", *rows)
long_line = "run" if long_asked == "1" else f"left out: {long_tests}"
show(f"core {core} | tests {tests} | long tests {long_line}")
word = "STOPPED BY HAND" if by_hand else "ALL PASS" if whole and result == 0 else "SOME FAILED" if whole else f"NOT ENDED, the script ended with status {result}"
show(f"===== RESULT {what} | commit {short} | {word} | took {seconds // 60} min {seconds % 60} s")
REPORT
  python3 -I "$WORK/report.py" "$WORK" "$CORE" "$TESTS" "$LONG_TESTS" "$RESULT" "$BY_HAND" "$LONGEST_LINE" "$((S1 - S0))" "$WHAT"
  exit $RESULT
} 2>&1 | tee -i "$OUT"
