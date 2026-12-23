#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The stack that the C library mldsa-native takes for one check and one signature of ML-DSA-44, 65 and 87 on a
# Cortex-M4F, as it comes and with its option for less memory.
#
#   mldsa_native_block.sh COMMIT [take-clang]
#
# COMMIT is a whole commit number of the branch chore/signature-stack-probe. CPB_CLONE names the clone that it is
# taken with. The compiler clang is looked for in the folder of the tools only. If it is not there, the block names
# it and stops; with `take-clang` it takes the archive that kernel.org publishes, compares its sum and unpacks it
# into the folder of the tools. Nothing is installed into the system.
#
# Everything goes to the standard output; the logs stay in the folder that the first line names.

set -u
export LC_ALL=C

readonly USAGE="usage: mldsa_native_block.sh COMMIT [take-clang]"
readonly COMMIT=${1:-} TAKE_CLANG=${2:-}
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "$USAGE; COMMIT has 40 digits" >&2; exit 2; }
[[ $TAKE_CLANG =~ ^(take-clang)?$ ]] || { echo "$USAGE" >&2; exit 2; }
readonly SHORT=${COMMIT:0:8}
readonly WHAT="stack of mldsa-native"

RUN=$HOME/cpb-runs/mldsa-native-$SHORT-$(date +%Y%m%d-%H%M%S)
readonly RUN
readonly CLONE=${CPB_CLONE:-$HOME/cbb-work/runs/cpb-core-model}
readonly TOOLS=$HOME/cpb-runs/cpb-tools
readonly FILES=$RUN/files
readonly SOURCE=$RUN/mldsa-native
readonly LOG=$RUN/measure.log

readonly STABLE=1.97.0
readonly RUSTUP=1.29.4 RUSTUP_SHA=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
readonly HOST=x86_64-unknown-linux-gnu
readonly TRIPLE=thumbv7em-none-eabihf
# The version of LLVM that Rust 1.97.0 is built with, so both compilers write the same representation.
readonly CLANG_VERSION=22.1.6
readonly CLANG_ARCHIVE=llvm-$CLANG_VERSION-x86_64
readonly CLANG_SHA=7d1bac87ce9902f4df396abbc26e7630c4fdbdcb2b4e8dcea3c4aae70a4055f9
readonly CLANG_ADDRESS=https://www.kernel.org/pub/tools/llvm/files/$CLANG_ARCHIVE.tar.xz
readonly CLANG=$TOOLS/$CLANG_ARCHIVE/bin/clang
# The release of the library, and the commit that its tag names.
readonly LIBRARY=https://github.com/pq-code-package/mldsa-native
readonly LIBRARY_TAG=v2.0.0 LIBRARY_COMMIT=834a90d5e846ffa1e1611bd24e160bb2e9b86d35
readonly PROBE=probe/signature-stack/Cargo.toml
readonly MEASURE=.github/scripts/measure_mldsa_native.py

readonly STEPS=6 LINE=240
# Seconds.
readonly FETCH_LIMIT=300 FETCH_LINE_EVERY=10 ALIVE_EVERY=10
readonly PROCESSORS_LEFT_FREE=10
# GiB.
readonly LEAST_MEMORY=8
readonly KIB_OF_A_GIB=1048576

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

mkdir -p "$RUN" "$TOOLS" || exit 1
trap 'stopped "by hand"' INT
echo "===== BLOCK $WHAT | commit $SHORT | logs are kept in $RUN"

# ---------------------------------------------------------------------------------------------------------
step "what runs beside, processors and memory"
BESIDE=$(pgrep -fa '[c]heck_bus.sh (one|put|seek)|[c]heck_keys.sh one|[m]ypyvy.py|[t]amarin-prover|[p]roverif |[c]argo-mutants' |
  grep -v '^[0-9]* [^ ]*bash -c ' | cut -c1-160)
[ -z "$BESIDE" ] || { say "  these checks run beside; the block starts all the same:"; echo "$BESIDE"; }
USED=$(($(nproc) - PROCESSORS_LEFT_FREE))
[ "$USED" -ge 1 ] || stopped "$(nproc) processors are too few to leave $PROCESSORS_LEFT_FREE free"
FREE=$(free_memory)
[ "$FREE" -ge "$LEAST_MEMORY" ] || stopped "$FREE GiB of memory are free, the measurement needs $LEAST_MEMORY"
readonly USED
export CARGO_BUILD_JOBS=$USED
say "  ok: $(nproc) processors, $PROCESSORS_LEFT_FREE left free; $FREE GiB of memory are free"

# ---------------------------------------------------------------------------------------------------------
step "tools; what is missing goes to $TOOLS only"
for program in git curl cc sha256sum setsid taskset awk python3 tar xz; do
  command -v "$program" > /dev/null || stopped "$program is not here"
done
python3 -c "import tomllib" 2> /dev/null || stopped "python3 is older than 3.11"
if [ ! -x "$CLANG" ]; then
  [ -n "$TAKE_CLANG" ] || stopped "clang $CLANG_VERSION is not in $TOOLS; with take-clang the block takes it there"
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
"$CLANG" --version > "$RUN/clang.txt" 2>&1 || stopped "clang does not start: $(head -n 1 "$RUN/clang.txt")"
grep -q "version $CLANG_VERSION" "$RUN/clang.txt" || stopped "clang is another one: $(head -n 1 "$RUN/clang.txt")"
export RUSTUP_HOME=$TOOLS/rust/rustup CARGO_HOME=$TOOLS/rust/cargo PATH=$TOOLS/rust/cargo/bin:$PATH
unset RUSTUP_TOOLCHAIN CARGO_TARGET_DIR RUSTFLAGS
if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
  take "taking rustup $RUSTUP" curl -fsSL -o "$RUN/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP/$HOST/rustup-init"
  echo "$RUSTUP_SHA  $RUN/rustup-init" | sha256sum -c --quiet > /dev/null 2>&1 ||
    stopped "the file of rustup $RUSTUP is not the one named"
  chmod +x "$RUN/rustup-init"
  take "installing rustup" "$RUN/rustup-init" -y -q --no-modify-path --default-toolchain none --profile minimal
fi
toolchain() { echo "$RUSTUP_HOME/toolchains/$1-$HOST"; }
install_rust() { take "taking Rust $1" rustup -q toolchain install "$1" --profile minimal --no-self-update "${@:2}"; }
[ -x "$(toolchain $STABLE)/bin/cargo" ] || install_rust $STABLE
readonly LIBRARY_SOURCE=$RUSTUP_HOME/toolchains/$STABLE-$HOST/lib/rustlib/src/rust/library
[ -d "$LIBRARY_SOURCE" ] ||
  take "taking the source of the standard library" rustup -q component add --toolchain $STABLE rust-src
[ -d "$(toolchain $STABLE)/lib/rustlib/$TRIPLE" ] ||
  take "taking the target $TRIPLE" rustup -q target add --toolchain $STABLE $TRIPLE
# The measurement calls cargo without naming a toolchain.
export RUSTUP_TOOLCHAIN=$STABLE-$HOST
say "  ok: $(cargo --version); $(python3 --version); $(head -n 1 "$RUN/clang.txt")"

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
take "taking the crates" cargo fetch -q --locked --manifest-path $PROBE
take "taking the crates of the standard library" env RUSTC_BOOTSTRAP=1 \
  cargo fetch -q --locked --manifest-path "$LIBRARY_SOURCE/Cargo.toml"
say "  ok: the files are those of the commit, the crates are here"

# ---------------------------------------------------------------------------------------------------------
step "mldsa-native $LIBRARY_TAG, as it is released"
git init -q "$SOURCE" || stopped "no folder for the library"
take "taking the tag $LIBRARY_TAG" git -C "$SOURCE" fetch -q --depth 1 "$LIBRARY" \
  "refs/tags/$LIBRARY_TAG:refs/tags/$LIBRARY_TAG"
[ "$(git -C "$SOURCE" rev-parse "refs/tags/$LIBRARY_TAG^{commit}")" = "$LIBRARY_COMMIT" ] ||
  stopped "the tag $LIBRARY_TAG names another commit than $LIBRARY_COMMIT"
git -C "$SOURCE" -c core.autocrlf=false checkout -q --detach "$LIBRARY_COMMIT" ||
  stopped "the files of mldsa-native are not there"
say "  ok: commit ${LIBRARY_COMMIT:0:8}; the measurement compares the sum of its files"

# ---------------------------------------------------------------------------------------------------------
step "the measurement: six builds; its lines go to $LOG; SIGINT stops it"
BEGUN=$(date +%s)
took() { local seconds=$(($(date +%s) - BEGUN)); echo "$((seconds / 60)) min $((seconds % 60)) s"; }
BY_HAND=''
trap 'BY_HAND=1' INT
setsid taskset -c "0-$((USED - 1))" python3 $MEASURE --clang "$CLANG" --source "$SOURCE/mldsa" \
  > "$LOG" 2>&1 < /dev/null &
SESSION=$!
trap 'kill -- "-$SESSION" 2> /dev/null' EXIT
trap 'exit 1' HUP TERM
SPOKEN=$BEGUN
while kill -0 "$SESSION" 2> /dev/null && [ -z "$BY_HAND" ]; do
  sleep 1
  if [ $(($(date +%s) - SPOKEN)) -ge $ALIVE_EVERY ]; then
    SPOKEN=$(date +%s)
    say "alive $(took): $(tail -n 1 "$LOG")"
  fi
done
VERDICT="STOPPED BY HAND"
if [ -n "$BY_HAND" ]; then
  kill -- "-$SESSION" 2> /dev/null
else
  wait "$SESSION"
  STATUS=$?
  VERDICT="ALL PASS"
  [ "$STATUS" -eq 0 ] || VERDICT="SOME FAILED: the measurement ended with status $STATUS"
fi
trap - EXIT
trap '' INT
echo "===== SUMMARY $WHAT | commit $SHORT | took $(took)"
if grep -q '^Deepest stack in bytes' "$LOG"; then
  sed -n '/^Deepest stack in bytes/,$p' "$LOG" | cut -c1-"$LINE"
  echo "What the graph does not know, each line once with the number of functions that have it:"
  if grep -aq '^Not counted: ' "$LOG"; then
    grep -a '^Not counted: ' "$LOG" | sort | uniq -c | cut -c1-"$LINE"
  else
    echo "(no line)"
  fi
else
  tail -n 30 "$LOG" | cut -c1-"$LINE"
fi
echo "===== RESULT $WHAT | commit $SHORT | $VERDICT | took $(took)"
# The log stays; the files of the commit, of the library and what was built go.
cd "$CLONE" && git worktree remove --force "$FILES" 2> /dev/null
rm -rf "$SOURCE" "$RUN/clang"
[ "$VERDICT" = "ALL PASS" ]
