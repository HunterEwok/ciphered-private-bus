#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The measurements of the library on one commit: the deepest stack of every call, and the size of the code and of
# the static memory on the microcontrollers, for every target and build of .github/measurements.toml.
#
#   measure_block.sh COMMIT
#
# COMMIT is a whole commit number. CPB_CLONE names the clone that the commit is taken with. No limit of the stack
# is compared: the block takes the numbers that the limits are set by. A measurement passes when it gives a number.
#
# Everything goes to the standard output; the logs of the measurements, with the number of every call, stay in the
# folder that the first line names. SIGINT stops the measurements and prints the answers so far.

set -u
export LC_ALL=C

readonly USAGE="usage: measure_block.sh COMMIT"
readonly COMMIT=${1:-}
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "$USAGE; COMMIT has 40 digits" >&2; exit 2; }
readonly SHORT=${COMMIT:0:8}
readonly WHAT="core measurements"

RUN=$HOME/cpb-runs/core-measurements-$SHORT-$(date +%Y%m%d-%H%M%S)
readonly RUN
readonly CLONE=${CPB_CLONE:-$HOME/cbb-work/runs/cpb-core-model}
readonly TOOLS=$HOME/cpb-runs/cpb-tools
readonly FILES=$RUN/files
readonly ANSWERS=$RUN/answers.txt

readonly STABLE=1.97.0
readonly RUSTUP=1.29.4 RUSTUP_SHA=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
readonly HOST=x86_64-unknown-linux-gnu
readonly MICROCONTROLLERS="thumbv7em-none-eabihf riscv32imac-unknown-none-elf"
readonly MEASURE=.github/scripts/measure_library.py
readonly TOOL_TESTS="test_elf_object.py test_llvm_call_graph.py test_measure_library.py"

# The compiler of the library in C that a build with ML-DSA for little memory holds: the version of LLVM that
# Rust 1.97.0 is built with.
readonly CLANG_VERSION=22.1.6
readonly CLANG_ARCHIVE=llvm-$CLANG_VERSION-x86_64
readonly CLANG_SHA=7d1bac87ce9902f4df396abbc26e7630c4fdbdcb2b4e8dcea3c4aae70a4055f9
readonly CLANG_ADDRESS=https://www.kernel.org/pub/tools/llvm/files/$CLANG_ARCHIVE.tar.xz
readonly CLANG_PROGRAMS=$TOOLS/$CLANG_ARCHIVE/bin

readonly STEPS=5 LINE=240
# Seconds.
readonly FETCH_LIMIT=300 FETCH_LINE_EVERY=10 ALIVE_EVERY=60 STOP_LIMIT=10
# Measurements that build at once; the others wait for a place.
readonly AT_A_TIME=12
# GiB.
readonly LEAST_MEMORY=16
readonly KIB_OF_A_GIB=1048576
# How many of the deepest calls the summary names for each measurement.
readonly CALLS_SHOWN=5

STEP=0
say() { local text; text="$(date +%H:%M:%S) $*"; echo "${text:0:$LINE}"; }
step() { STEP=$((STEP + 1)); say "step $STEP of $STEPS: $*"; }
stopped() {
  # shellcheck disable=SC2046
  kill $(jobs -p) 2> /dev/null
  say "STOPPED, nothing started: $*"
  echo "===== RESULT $WHAT | commit $SHORT | STOPPED at step $STEP of $STEPS, no check started"
  exit 1
}
free_memory() { awk -v gib=$KIB_OF_A_GIB '/^MemAvailable:/ {print int($2 / gib)}' /proc/meminfo; }

# take NAME COMMAND...: a command that needs the network, with a line while it goes, and a limit.
take() {
  local name=$1 begun pid status
  shift
  begun=$(date +%s)
  say "  $name; gives up after $FETCH_LIMIT s"
  GIT_TERMINAL_PROMPT=0 timeout "$FETCH_LIMIT" "$@" > "$RUN/take.txt" 2>&1 < /dev/null &
  pid=$!
  while kill -0 "$pid" 2> /dev/null; do
    for _ in $(seq "$FETCH_LINE_EVERY"); do kill -0 "$pid" 2> /dev/null && sleep 1; done
    kill -0 "$pid" 2> /dev/null && say "  still $name: $(($(date +%s) - begun)) s"
  done
  wait "$pid"
  status=$?
  [ "$status" -eq 0 ] && return
  tail -n 3 "$RUN/take.txt" | cut -c1-"$LINE"
  stopped "$name ended with status $status after $(($(date +%s) - begun)) s"
}

# take_clang: Clang and its archiver, from kernel.org if they are not among the tools yet.
take_clang() {
  local program
  if [ ! -x "$CLANG_PROGRAMS/clang" ]; then
    for program in tar xz; do command -v "$program" > /dev/null || stopped "$program is not here"; done
    take "taking clang $CLANG_VERSION, 79 MB" curl -fsSL -o "$RUN/clang.tar.xz" "$CLANG_ADDRESS"
    echo "$CLANG_SHA  $RUN/clang.tar.xz" | sha256sum -c --quiet > /dev/null 2>&1 ||
      stopped "the archive of clang $CLANG_VERSION is not the one named"
    mkdir -p "$RUN/clang"
    take "unpacking clang" tar -xJf "$RUN/clang.tar.xz" -C "$RUN/clang"
    [ -x "$RUN/clang/$CLANG_ARCHIVE/bin/clang" ] || stopped "the archive holds no $CLANG_ARCHIVE/bin/clang"
    rm -rf "${TOOLS:?}/$CLANG_ARCHIVE"
    mv "$RUN/clang/$CLANG_ARCHIVE" "$TOOLS/" || stopped "clang was not moved to $TOOLS"
    rm -f "$RUN/clang.tar.xz"
  fi
  "$CLANG_PROGRAMS/clang" --version > "$RUN/clang.txt" 2>&1 ||
    stopped "clang does not start: $(head -n 1 "$RUN/clang.txt")"
  grep -q "version $CLANG_VERSION" "$RUN/clang.txt" || stopped "clang is another one: $(head -n 1 "$RUN/clang.txt")"
  [ -x "$CLANG_PROGRAMS/llvm-ar" ] || stopped "no llvm-ar beside clang in $CLANG_PROGRAMS"
}

mkdir -p "$RUN" "$TOOLS" || exit 1
: > "$ANSWERS"
trap 'stopped "by hand"' INT
echo "===== BLOCK $WHAT | commit $SHORT | logs are kept in $RUN"

# ---------------------------------------------------------------------------------------------------------
step "what runs beside, processors and memory"
BESIDE=$(pgrep -fa '[c]heck_bus.sh (one|put|seek)|[c]heck_keys.sh one|[m]ypyvy.py|[t]amarin-prover|[p]roverif |[c]argo-mutants' |
  grep -v '^[0-9]* [^ ]*bash -c ' | cut -c1-160)
[ -z "$BESIDE" ] || { say "  these checks run beside; the block starts all the same:"; echo "$BESIDE"; }
USED=$(nproc)
FREE=$(free_memory)
[ "$FREE" -ge "$LEAST_MEMORY" ] || stopped "$FREE GiB of memory are free, the measurements need $LEAST_MEMORY"
readonly USED
export CARGO_BUILD_JOBS=$USED
say "  ok: $USED processors, all of them for the block; $FREE GiB of memory are free"

# ---------------------------------------------------------------------------------------------------------
step "tools; what is missing goes to $TOOLS only"
for program in git curl cc sha256sum setsid taskset awk python3 pgrep pkill; do
  command -v "$program" > /dev/null || stopped "$program is not here"
done
python3 -c "import tomllib" 2> /dev/null || stopped "python3 is older than 3.11"
export RUSTUP_HOME=$TOOLS/rust/rustup CARGO_HOME=$TOOLS/rust/cargo PATH=$TOOLS/rust/cargo/bin:$PATH
unset RUSTUP_TOOLCHAIN CARGO_TARGET_DIR RUSTFLAGS
if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
  take "taking rustup $RUSTUP" curl -fsSL -o "$RUN/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP/$HOST/rustup-init"
  echo "$RUSTUP_SHA  $RUN/rustup-init" | sha256sum -c --quiet > /dev/null 2>&1 ||
    stopped "the file of rustup $RUSTUP is not the one named"
  chmod +x "$RUN/rustup-init"
  take "installing rustup" "$RUN/rustup-init" -y -q --no-modify-path --default-toolchain none --profile minimal
fi
toolchain() { echo "$RUSTUP_HOME/toolchains/$1-$HOST"; }
# has_rust VERSION [PART...]: whether that toolchain is here whole, with those components or targets: rustup writes
# the list of its parts last, so an installation that was stopped halfway has none of them there.
has_rust() {
  local part
  for part in '' "${@:2}"; do
    grep -qs "\"$part" "$(toolchain "$1")/lib/rustlib/multirust-config.toml" || return 1
  done
}
install_rust() { take "taking Rust $1" rustup -q toolchain install "$1" --profile minimal --no-self-update "${@:2}"; }
has_rust $STABLE || install_rust $STABLE
readonly LIBRARY_SOURCE=$RUSTUP_HOME/toolchains/$STABLE-$HOST/lib/rustlib/src/rust/library
has_rust $STABLE rust-src ||
  take "taking the source of the standard library" rustup -q component add --toolchain $STABLE rust-src
for triple in $MICROCONTROLLERS; do
  has_rust $STABLE "$triple" ||
    take "taking the target $triple" rustup -q target add --toolchain $STABLE "$triple"
done
# The measurements call cargo without naming a toolchain.
export RUSTUP_TOOLCHAIN=$STABLE-$HOST
say "  ok: $(cargo --version); $(python3 --version)"

# ---------------------------------------------------------------------------------------------------------
step "taking commit $SHORT from GitHub; a line every $FETCH_LINE_EVERY s while it goes"
cd "$CLONE" || stopped "no clone $CLONE"
BEGUN=$(date +%s)
take "taking the commit" git fetch -q origin "$COMMIT"
say "  ok: taken in $(($(date +%s) - BEGUN)) s"

# ---------------------------------------------------------------------------------------------------------
step "files of commit $SHORT, and the crates it names"
git worktree prune
{
  git worktree add -q --detach "$FILES" "$COMMIT" > /dev/null 2>&1 && cd "$FILES" &&
    [ "$(git rev-parse HEAD)" = "$COMMIT" ] && [ -z "$(git status --porcelain)" ]
} || stopped "the files are not those of commit $SHORT"
[ -f $MEASURE ] || stopped "commit $SHORT has no $MEASURE"
take "taking the crates" cargo fetch -q --locked
take "taking the crates of the standard library" env RUSTC_BOOTSTRAP=1 \
  cargo fetch -q --locked --manifest-path "$LIBRARY_SOURCE/Cargo.toml"
python3 $MEASURE list > "$RUN/list.txt" 2> "$RUN/list.log" || stopped "$(tail -n 1 "$RUN/list.log")"
if grep -q 'mldsa-native ' "$RUN/list.txt"; then
  take_clang
  export PATH=$CLANG_PROGRAMS:$PATH
  say "  some builds hold a library in C: $(head -n 1 "$RUN/clang.txt")"
fi
say "  ok: the files are those of the commit, the crates are here"

# ---------------------------------------------------------------------------------------------------------
# The measurements. Each runs in a session of its own; its lines go to a log, its status to a file beside it.

LEFT='' SESSIONS=''
start() {
  local name=$1
  shift
  # shellcheck disable=SC2016
  setsid taskset -c "0-$((USED - 1))" bash -c '"${@:2}" > "$1.log" 2>&1; echo $? > "$1.rc"' _ "$RUN/$name" "$@" \
    < /dev/null &
  SESSIONS="$SESSIONS $!"
  LEFT="$LEFT $name"
}

tool_tests() {
  local tests
  for tests in $TOOL_TESTS; do python3 -m unittest discover -s .github/scripts -p "$tests" || return; done
}
export TOOL_TESTS
export -f tool_tests

# Ends every process of the checks that still go, also one that a check put into a group of its own: first by
# asking, then by force.
stop_all() {
  local signal session live=''
  for session in $SESSIONS; do [ ! -d "/proc/$session" ] || live="$live,$session"; done
  live=${live#,}
  [ -n "$live" ] || return 0
  for signal in TERM KILL; do
    pkill -$signal -s "$live"
    for _ in $(seq "$STOP_LIMIT"); do pgrep -s "$live" > /dev/null || return 0; sleep 1; done
  done
}
BY_HAND=''
BEGUN=$(date +%s)
trap 'BY_HAND=1' INT
trap stop_all EXIT
trap 'exit 1' HUP TERM
step "the tests of the tools, the stack of $(wc -l < "$RUN/list.txt") builds and the size of" \
  "$(grep -c ' microcontroller$' "$RUN/list.txt"), $AT_A_TIME at a time; SIGINT stops them and prints the answers so far"
start tool-tests bash -c tool_tests
# The measurements that wait for a place, each as kind:target:build.
WAITING=''
while read -r target build kind; do
  WAITING="$WAITING stack:$target:$build"
  [ "$kind" != microcontroller ] || WAITING="$WAITING size:$target:$build"
done < "$RUN/list.txt"

start_waiting() {
  local measurement what target build rest='' running
  running=$(echo "$LEFT" | wc -w)
  for measurement in $WAITING; do
    if [ "$running" -lt $AT_A_TIME ]; then
      IFS=: read -r what target build <<< "$measurement"
      start "$what-$target-$build" python3 $MEASURE "$what" "$target" "$build"
      running=$((running + 1))
    else
      rest="$rest $measurement"
    fi
  done
  WAITING=$rest
}
start_waiting

# ---------------------------------------------------------------------------------------------------------
# The answers.

took() { local seconds=$(($(date +%s) - BEGUN)); echo "$((seconds / 60)) min $((seconds % 60)) s"; }
answer() { say "$@" | tee -a "$ANSWERS"; }

FAILED=''
result() {
  local name=$1 log=$RUN/$1.log status
  status=$(cat "$RUN/$name.rc")
  case $name:$status in
    stack*:0) answer "PASS $name, $(took): $(grep '^The deepest call takes' "$log")"; return ;;
    size*:0)
      answer "PASS $name, $(took):" \
        "$(awk '$2 == "flash:" { flash = $1 } $2 == "static" { memory = $1 }
          END { print flash " bytes of flash, " memory " of static memory" }' "$log")"
      return ;;
    *:0) answer "PASS $name, $(took)"; return ;;
  esac
  FAILED="$FAILED $name"
  answer "FAIL $name, status $status, $(took); all its lines are in $log"
  { grep -a '^measure_library: \|^error\|^FAIL:\|^ERROR:' "$log" | head -n 12; tail -n 3 "$log"; } |
    cut -c1-"$LINE" | tee -a "$ANSWERS"
}

SPOKEN=$BEGUN
while [ -n "$LEFT$WAITING" ] && [ -z "$BY_HAND" ]; do
  sleep 2
  REST=''
  for check in $LEFT; do
    if [ -s "$RUN/$check.rc" ]; then result "$check"; else REST="$REST $check"; fi
  done
  LEFT=$REST
  start_waiting
  if [ -n "$LEFT" ] && [ $(($(date +%s) - SPOKEN)) -ge $ALIVE_EVERY ]; then
    SPOKEN=$(date +%s)
    say "alive $(took); $(echo "$WAITING" | wc -w) wait for a place, $(echo "$LEFT" | wc -w) go:$LEFT"
  fi
done
trap '' INT
TOOK=$(took)
stop_all
echo "===== SUMMARY $WHAT | commit $SHORT | took $TOOK"
cat "$ANSWERS"
for log in "$RUN"/stack-*.log; do
  [ -f "$log" ] || continue
  echo "$(basename "$log" .log): the $CALLS_SHOWN deepest calls, in bytes; circles in the graph:" \
    "$(grep -c '^A circle of' "$log")"
  grep '^ *[0-9][0-9]*  cpb_' "$log" | head -n $CALLS_SHOWN
  grep '^A circle of' "$log" | cut -c1-"$LINE"
done
VERDICT="ALL PASS"
[ -z "$FAILED" ] || VERDICT="SOME FAILED:$FAILED"
[ -z "$BY_HAND" ] || VERDICT="STOPPED BY HAND, not ended:$LEFT$WAITING"
echo "===== RESULT $WHAT | commit $SHORT | $VERDICT | took $TOOK"
# The logs stay; the files of the commit and what was built in them go.
cd "$CLONE" && git worktree remove --force "$FILES" 2> /dev/null
[ "$VERDICT" = "ALL PASS" ]
