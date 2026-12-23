#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# The checks of the core that take longer than a few minutes, on one commit.
#
#   core_block.sh COMMIT quick                the tests of the default build, of each cipher suite alone and of
#                                             each part of the interface alone, and the builds; if the commit has
#                                             ML-DSA for little memory, the same with it as far as it differs
#   core_block.sh COMMIT mutants-list [LIST]  the mutants named in LIST, against every test of the core
#   core_block.sh COMMIT full [BASE]          all of quick, the C interface under Miri, and the mutants of
#                                             bootstrapping and of what changed from BASE to COMMIT: those
#                                             in the files of single suites against the tests of crypto/ in a
#                                             build with every suite
#
# COMMIT and BASE are whole commit numbers; without BASE it is the first parent of COMMIT. LIST is
# core_mutants_list.txt beside this script unless it is given: one mutant on a line, as cargo-mutants names it,
# with or without the line and the column. CPB_CLONE names the clone that the commit is taken with.
#
# Everything goes to the standard output; the logs of the checks stay in the folder that the first line names.
# SIGINT stops the checks and prints the answers so far.

set -u
export LC_ALL=C

readonly USAGE="usage: core_block.sh COMMIT quick | mutants-list [LIST] | full [BASE]"
readonly COMMIT=${1:-} MODE=${2:-} EXTRA=${3:-}
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "$USAGE; COMMIT has 40 digits" >&2; exit 2; }
case $MODE in quick | mutants-list | full) ;; *) echo "$USAGE" >&2; exit 2 ;; esac
readonly SHORT=${COMMIT:0:8}
readonly WHAT="core $MODE"

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUN=$HOME/cpb-runs/core-$MODE-$SHORT-$(date +%Y%m%d-%H%M%S)
readonly HERE RUN
readonly CLONE=${CPB_CLONE:-$HOME/cbb-work/runs/cpb-core-model}
readonly TOOLS=$HOME/cpb-runs/cpb-tools
readonly FILES=$RUN/files
readonly ANSWERS=$RUN/answers.txt

readonly STABLE=1.97.0 OLDEST=1.89.0 NIGHTLY=nightly-2026-12-18 MUTANTS=27.1.0
readonly RUSTUP=1.29.4 RUSTUP_SHA=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
readonly HOST=x86_64-unknown-linux-gnu BARE_METAL=thumbv7em-none-eabihf
readonly SUITES="suite-0x0001 suite-0x0002 suite-0x0003 suite-0x0004 suite-0x0005 suite-0x0006"
readonly MUTANT_FEATURES=suite-0x0001,suite-0x0005
readonly SOURCES=crates/cpb/src
# What changed is tried with a suite of each kind of short code; the files that such a build leaves out, with
# every suite.
readonly CHANGED_FEATURES=key-in-library,$MUTANT_FEATURES
readonly OF_SUITES_FEATURES=key-in-library,${SUITES// /,}
readonly FILES_OF_SUITES=(mldsa mlkem slhdsa xwing one_shot_random sha384 gcm_stream sm2 sm3)

# The compiler of the library in C that a build with ML-DSA for little memory holds: the version of LLVM that
# Rust 1.97.0 is built with.
readonly CLANG_VERSION=22.1.6
readonly CLANG_ARCHIVE=llvm-$CLANG_VERSION-x86_64
readonly CLANG_SHA=7d1bac87ce9902f4df396abbc26e7630c4fdbdcb2b4e8dcea3c4aae70a4055f9
readonly CLANG_ADDRESS=https://www.kernel.org/pub/tools/llvm/files/$CLANG_ARCHIVE.tar.xz
readonly CLANG_PROGRAMS=$TOOLS/$CLANG_ARCHIVE/bin
readonly MLDSA_NATIVE=crates/cpb-mldsa-native
readonly MLDSA_NATIVE_SUITES="suite-0x0002 suite-0x0003 suite-0x0004"
readonly MLDSA_NATIVE_CFG='--cfg cpb_mldsa_backend="mldsa_native"'

readonly STEPS=5 LINE=240
# Seconds.
readonly FETCH_LIMIT=300 FETCH_LINE_EVERY=10 ALIVE_EVERY=60 STOP_LIMIT=10 GUARD_EVERY=5 MUTANT_LIMIT=300
readonly PROCESSORS_OF_A_MUTANT=3 CHANGED_AT_A_TIME=2
# GiB.
readonly GUARD_LIMIT=8 LOW_MEMORY=16
if [ "$MODE" = quick ]; then LEAST_MEMORY=16; else LEAST_MEMORY=32; fi
readonly LEAST_MEMORY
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
[ "$USED" -ge "$PROCESSORS_OF_A_MUTANT" ] || stopped "$USED processors are too few, a mutant takes $PROCESSORS_OF_A_MUTANT"
FREE=$(free_memory)
[ "$FREE" -ge "$LEAST_MEMORY" ] || stopped "$FREE GiB of memory are free, the checks need $LEAST_MEMORY"
JOBS=$((USED / PROCESSORS_OF_A_MUTANT))
readonly USED JOBS
export CARGO_BUILD_JOBS=$USED
say "  ok: $USED processors, all of them for the block; $FREE GiB of memory are free"

# ---------------------------------------------------------------------------------------------------------
step "tools; what is missing goes to $TOOLS only"
for program in git curl cc sha256sum setsid taskset awk comm pgrep pkill; do
  command -v "$program" > /dev/null || stopped "$program is not here"
done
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
SHOWN=$(cargo +$STABLE --version)
if [ "$MODE" != mutants-list ]; then
  has_rust $OLDEST || install_rust $OLDEST
  has_rust $STABLE $BARE_METAL ||
    take "taking the target $BARE_METAL" rustup -q target add --toolchain $STABLE $BARE_METAL
  SHOWN="$SHOWN; $(cargo +$OLDEST --version); $(cc --version | head -n 1)"
fi
if [ "$MODE" = full ]; then
  has_rust $NIGHTLY miri rust-src ||
    install_rust $NIGHTLY --component miri --component rust-src
  SHOWN="$SHOWN; $(cargo +$NIGHTLY miri --version)"
fi
if [ "$MODE" != quick ]; then
  mutants_version() { cargo-mutants mutants --version 2> /dev/null; }
  [ "$(mutants_version)" = "cargo-mutants $MUTANTS" ] ||
    take "building cargo-mutants $MUTANTS" \
      cargo +$STABLE install -q --locked --force cargo-mutants --version $MUTANTS
  SHOWN="$SHOWN; $(mutants_version)"
fi
say "  ok: $SHOWN"

# ---------------------------------------------------------------------------------------------------------
step "taking commit $SHORT from GitHub; a line every $FETCH_LINE_EVERY s while it goes"
cd "$CLONE" || stopped "no clone $CLONE"
BASE=
if [ "$MODE" = full ]; then BASE=$EXTRA; fi
BEGUN=$(date +%s)
# shellcheck disable=SC2086
take "taking the commit" git fetch -q origin "$COMMIT" $BASE
say "  ok: taken in $(($(date +%s) - BEGUN)) s"

# ---------------------------------------------------------------------------------------------------------
step "files of commit $SHORT, and the crates it names"
git worktree prune
{
  git worktree add -q --detach "$FILES" "$COMMIT" > /dev/null 2>&1 && cd "$FILES" &&
    [ "$(git rev-parse HEAD)" = "$COMMIT" ] && [ -z "$(git status --porcelain)" ]
} || stopped "the files are not those of commit $SHORT"
take "taking the crates" cargo +$STABLE fetch -q --locked
[ "$MODE" != full ] || take "building the library Miri runs with" cargo +$NIGHTLY miri setup -q
WITH_MLDSA_NATIVE=
if [ "$MODE" != mutants-list ] && [ -d $MLDSA_NATIVE ]; then
  WITH_MLDSA_NATIVE=1
  take_clang
  say "  the commit has ML-DSA for little memory: its checks run too, with $(head -n 1 "$RUN/clang.txt")"
fi
readonly WITH_MLDSA_NATIVE
if [ "$MODE" = full ]; then
  # changed NAME PATH...: what changed in the paths, and the mutants of it.
  changed() {
    git diff "${BASE:-$COMMIT^1}" "$COMMIT" -- "${@:2}" > "$RUN/$1.diff" || stopped "no changes to $COMMIT"
    : > "$RUN/$1.list"
    [ ! -s "$RUN/$1.diff" ] ||
      cargo +$STABLE mutants --list -p cpb --colors never --in-diff "$RUN/$1.diff" > "$RUN/$1.list" 2> "$RUN/take.txt" ||
      stopped "cargo-mutants gives no list of the mutants of $1: $(tail -n 1 "$RUN/take.txt")"
  }
  readarray -t OF_SUITES < <(printf "$SOURCES/crypto/%s*\n" "${FILES_OF_SUITES[@]}")
  changed changed $SOURCES "${OF_SUITES[@]/#/:!}"
  changed changed-of-suites "${OF_SUITES[@]}"
fi

if [ "$MODE" = mutants-list ]; then
  LIST=${EXTRA:-$HERE/core_mutants_list.txt}
  [ -s "$LIST" ] || stopped "no list $LIST"
  list_mutants() { cargo +$STABLE mutants --list -p cpb --colors never "$@"; }
  without_place() { sed -E 's/^([^:]+):[0-9]+:[0-9]+: /\1: /'; }
  as_expression() { sed -e 's/[][\.*^$+?(){}|]/\\&/g' -e 's/^/^/' -e 's/$/$/'; }
  grep -v '^#' "$LIST" | without_place | sort -u > "$RUN/wanted.txt"
  readarray -t MUTATED < <(cut -d: -f1 "$RUN/wanted.txt" | sort -u | sed 's/^/--file=/')
  list_mutants "${MUTATED[@]}" > "$RUN/all.txt" || stopped "cargo-mutants gives no list of mutants"
  awk '
    NR == FNR { wanted[$0]; next }
    { name = $0; sub(/:[0-9]+:[0-9]+: /, ": ", name) }
    name in wanted' "$RUN/wanted.txt" "$RUN/all.txt" > "$RUN/named.txt"
  without_place < "$RUN/named.txt" | sort -u | comm -13 - "$RUN/wanted.txt" > "$RUN/gone.txt"
  [ -s "$RUN/named.txt" ] || stopped "commit $SHORT has none of the mutants of $LIST"
  readarray -t CHOICE < <(as_expression < "$RUN/named.txt" | sed 's/^/--re=/')
  # Some mutants are chosen whatever the expression says; those not named are left out by name.
  list_mutants "${MUTATED[@]}" "${CHOICE[@]}" | sort | comm -23 - <(sort "$RUN/named.txt") > "$RUN/others.txt"
  readarray -t LEFT_OUT < <(as_expression < "$RUN/others.txt" | sed 's/^/--exclude-re=/')
  say "  $(wc -l < "$RUN/wanted.txt") mutants are named, some at more than one place:" \
    "$(wc -l < "$RUN/named.txt") to try; $(wc -l < "$RUN/gone.txt") are not in this commit"
fi
say "  ok: the files are those of the commit, the crates are here"

# ---------------------------------------------------------------------------------------------------------
# The checks. Each runs in a session of its own; its lines go to a log, its status to a file beside it.

LEFT='' SESSIONS='' MUTANT_SESSIONS=''
start() {
  local name=$1
  shift
  # shellcheck disable=SC2016
  setsid taskset -c "0-$((USED - 1))" bash -c '"${@:2}" > "$1.log" 2>&1; echo $? > "$1.rc"' _ "$RUN/$name" "$@" \
    < /dev/null &
  SESSIONS="$SESSIONS $!"
  LEFT="$LEFT $name"
}

rust_oldest() { cargo +"$OLDEST" check --workspace --all-targets --all-features --locked; }

bare_metal() {
  local package suite
  build() { cargo +"$STABLE" build --target "$BARE_METAL" --release --locked "$@"; }
  for package in cpb cpb-ffi; do
    build -p $package && build -p $package --no-default-features || return
  done
  for suite in $SUITES; do build -p cpb --no-default-features --features "$suite" || return; done
}

# c_program NAME LIBRARY OPTION...: builds the C program that uses the header with the library, and runs it.
c_program() {
  local program=$CARGO_TARGET_DIR/$1 library=$2
  shift 2
  echo "C program: $program"
  cc -std=c11 -Wall -Wextra -Werror -pedantic "$@" -I include crates/cpb-ffi/c/link_check.c "$library" \
    -o "$program" && "$program" crates/cpb-ffi/testdata/group-of-four.bin
}

c_interface() {
  local whole=$CARGO_TARGET_DIR/release/libcpb_ffi.a device=$CARGO_TARGET_DIR/device
  cargo +"$STABLE" build -p cpb-ffi --release --locked &&
    cargo +"$STABLE" build -p cpb-ffi --release --locked --no-default-features \
      --features key-in-library,suite-0x0001 --target-dir "$device" &&
    c_program link_check "$whole" &&
    c_program link_check_sanitized "$whole" -fsanitize=address,undefined &&
    c_program link_check_device "$device/release/libcpb_ffi.a" \
      -DEXPECTED_BUILD_FEATURES=CPB_BUILD_FEATURE_KEY_IN_LIBRARY
}

# Each part of the interface alone: no part may build or pass only because another is switched on.
interface_parts() {
  local part
  cargo +"$STABLE" test -p cpb-ffi --locked --no-default-features || return
  for part in host key-in-library $SUITES; do
    cargo +"$STABLE" test -p cpb-ffi --locked --no-default-features --features "$part" || return
  done
}

# The static library with ML-DSA for little memory.
mldsa_native_bare_metal() {
  local suite
  for suite in $MLDSA_NATIVE_SUITES; do
    cargo +"$STABLE" build -p cpb-ffi --target "$BARE_METAL" --release --locked --no-default-features \
      --features "key-in-library,$suite" || return
  done
}

# A build that asks for an implementation of ML-DSA nobody knows has to fail, and to say so.
unknown_mldsa_refused() {
  local said
  said=$(RUSTFLAGS='--cfg cpb_mldsa_backend="unknown"' cargo +"$STABLE" check -p cpb --locked 2>&1) &&
    { echo "error: the build passes"; return 1; }
  echo "$said"
  grep -q "unknown implementation of ML-DSA" <<< "$said"
}

export STABLE OLDEST BARE_METAL SUITES MLDSA_NATIVE_SUITES
export -f rust_oldest bare_metal c_program c_interface interface_parts mldsa_native_bare_metal unknown_mldsa_refused

# start_tests NAME OPTION...
start_tests() {
  local name=$1
  shift
  start "$name" env CARGO_TARGET_DIR="$RUN/target-$name" CARGO_PROFILE_TEST_OPT_LEVEL=2 CARGO_PROFILE_TEST_DEBUG=0 \
    cargo +$STABLE test --lib --locked --no-fail-fast "$@"
}

start_quick() {
  local suite
  start_tests default-cpb -p cpb
  start_tests default-cpb-ffi -p cpb-ffi
  for suite in $SUITES; do start_tests "$suite" -p cpb --no-default-features --features "$suite"; done
  start build-rust-$OLDEST env CARGO_TARGET_DIR="$RUN/target-oldest" CARGO_PROFILE_DEV_DEBUG=0 bash -c rust_oldest
  start build-$BARE_METAL env CARGO_TARGET_DIR="$RUN/target-bare-metal" bash -c bare_metal
  start build-c-interface env CARGO_TARGET_DIR="$RUN/target-c" bash -c c_interface
  start interface-parts env CARGO_TARGET_DIR="$RUN/target-parts" CARGO_PROFILE_DEV_DEBUG=0 bash -c interface_parts
  [ -z "$WITH_MLDSA_NATIVE" ] || start_mldsa_native
}

start_mldsa_native() {
  local suite
  local -x RUSTFLAGS=$MLDSA_NATIVE_CFG CC=$CLANG_PROGRAMS/clang AR=$CLANG_PROGRAMS/llvm-ar
  start_tests mldsa-native-default-cpb -p cpb
  start_tests mldsa-native-default-cpb-ffi -p cpb-ffi
  start_tests mldsa-native-binding -p cpb-mldsa-native
  for suite in $MLDSA_NATIVE_SUITES; do
    start_tests "mldsa-native-$suite" -p cpb --no-default-features --features "$suite"
  done
  start build-mldsa-native-$BARE_METAL env CARGO_TARGET_DIR="$RUN/target-mldsa-native-bare-metal" \
    bash -c mldsa_native_bare_metal
  start build-mldsa-native-c-interface env CARGO_TARGET_DIR="$RUN/target-mldsa-native-c" bash -c c_interface
  start build-unknown-mldsa-refused env CARGO_TARGET_DIR="$RUN/target-unknown-mldsa" bash -c unknown_mldsa_refused
}

# start_miri NAME OPTION...
start_miri() {
  local name=$1
  shift
  start "miri-$name" env CARGO_TARGET_DIR="$RUN/target-miri" cargo +$NIGHTLY miri test -p cpb-ffi --lib \
    --no-default-features --features host,key-in-library,suite-0x0001 --locked -- --include-ignored "$@"
}

# start_mutants NAME JOBS OPTION...
start_mutants() {
  local name=$1 jobs=$2
  shift 2
  mkdir -p "$RUN/$name" "$RUN/tmp"
  start "$name" env TMPDIR="$RUN/tmp" CARGO_BUILD_JOBS=$PROCESSORS_OF_A_MUTANT CARGO_PROFILE_TEST_DEBUG=0 \
    cargo +$STABLE mutants -o "$RUN/$name" -p cpb --no-default-features --cap-lints true --colors never \
    --timeout $MUTANT_LIMIT -j "$jobs" "$@"
  MUTANT_SESSIONS="$MUTANT_SESSIONS $!"
}

# Stops a process of a mutant that holds more memory than GUARD_LIMIT, and the largest process of the block when
# the memory of the machine runs low; names each.
guard() {
  local pid session memory program mutant
  while kill -0 $$ 2> /dev/null; do
    sleep $GUARD_EVERY
    ps -u "$(id -u)" -o pid=,sid=,rss=,comm= | while read -r pid session memory program; do
      [ "$memory" -gt $((GUARD_LIMIT * KIB_OF_A_GIB)) ] || continue
      case " $MUTANT_SESSIONS $(readlink "/proc/$pid/exe" 2> /dev/null)" in
        *" $session "* | *" $RUN/tmp/"*) ;;
        *) continue ;;
      esac
      mutant=$(grep -rn 'changed by cargo-mutants' "$(readlink "/proc/$pid/cwd")/src" 2> /dev/null | head -n 1)
      say "memory guard: $program of a mutant held $((memory / KIB_OF_A_GIB)) GiB, over $GUARD_LIMIT, and was" \
        "stopped; mutant: ${mutant##*/src/}" | tee -a "$ANSWERS"
      kill -9 "$pid"
    done
    [ "$(free_memory)" -lt "$LOW_MEMORY" ] || continue
    # shellcheck disable=SC2086
    ps -s "$(echo $SESSIONS | tr ' ' ,)" -o pid=,rss=,comm= --sort=-rss | head -n 1 |
      while read -r pid memory program; do
        say "memory guard: less than $LOW_MEMORY GiB of memory are free; the largest process of this block," \
          "$program with $((memory / KIB_OF_A_GIB)) GiB, was stopped" | tee -a "$ANSWERS"
        kill -9 "$pid"
      done
  done
}

# start_changed NAME FEATURES ARGUMENT...: the mutants of NAME.diff, if it has one; the arguments are for cargo test.
start_changed() {
  local name=$1 features=$2
  shift 2
  if [ ! -s "$RUN/$name.list" ]; then
    say "none for mutants-$name: no mutant is in what changed there" | tee -a "$ANSWERS"
    return
  fi
  start_mutants "mutants-$name" $CHANGED_AT_A_TIME --in-diff "$RUN/$name.diff" --features "$features" -- \
    --lib --locked "$@"
}

GUARD=''
# Ends every process of the checks that still go, also one that a check put into a group of its own: first by
# asking, then by force.
stop_all() {
  local signal session live=''
  if [ -n "$GUARD" ]; then
    kill "$GUARD" 2> /dev/null
    pkill -P "$GUARD"
  fi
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
readonly HOW_TO_STOP="SIGINT stops them and prints the answers so far"
QUICK="12 checks"
[ -z "$WITH_MLDSA_NATIVE" ] || QUICK="12 checks, and 9 with ML-DSA for little memory"
readonly QUICK
case $MODE in
  quick)
    step "$QUICK, all at once: the default build of two crates, six cipher suites alone, three builds, each part of the interface alone; $HOW_TO_STOP"
    start_quick ;;
  mutants-list)
    step "the mutants of the list, $JOBS at a time, against every test of the core; $HOW_TO_STOP"
    start_mutants mutants-list "$JOBS" "${MUTATED[@]}" "${CHOICE[@]}" "${LEFT_OUT[@]}" \
      --features $MUTANT_FEATURES -- --lib --locked ;;
  full)
    step "all of quick ($QUICK), five parts of the C interface under Miri, three sets of mutants; $HOW_TO_STOP"
    start_quick
    for part in bootstrap manage group short_code; do start_miri $part "${part}_tests::"; done
    start_miri others --skip bootstrap_tests:: --skip manage_tests:: --skip group_tests:: --skip short_code_tests::
    start_mutants mutants-bootstrapping "$JOBS" \
      -f "$SOURCES/device/short_code_*.rs" -f "$SOURCES/device/bootstrap*.rs" -f $SOURCES/crypto/pbkdf2.rs \
      -f $SOURCES/crypto/sespake.rs -f $SOURCES/crypto/spake2plus.rs -f $SOURCES/crypto/short_code.rs \
      --features $MUTANT_FEATURES -- --lib --locked -- short_code spake pbkdf unit_bootstrap secrets
    start_changed changed "$CHANGED_FEATURES"
    start_changed changed-of-suites "$OF_SUITES_FEATURES" -- crypto:: ;;
esac
if [ -n "$MUTANT_SESSIONS" ]; then
  guard &
  GUARD=$!
fi

# ---------------------------------------------------------------------------------------------------------
# The answers.

took() { local seconds=$(($(date +%s) - BEGUN)); echo "$((seconds / 60)) min $((seconds % 60)) s"; }
named() { cat "$RUN/$1/mutants.out/$2.txt" 2> /dev/null; }
count() { named "$1" "$2" | wc -l; }
all_of() { local all; all=$(grep -c '"genre":' "$RUN/$1/mutants.out/mutants.json" 2> /dev/null); echo "${all:-0}"; }
tried() {
  local ended=$(($(count "$1" caught) + $(count "$1" missed) + $(count "$1" timeout) + $(count "$1" unviable)))
  echo "$1 $ended of $(all_of "$1"), missed $(count "$1" missed), out of time $(count "$1" timeout)"
}
answer() { say "$@" | tee -a "$ANSWERS"; }

FAILED=''
# The status of cargo-mutants: 0 all caught, 2 some missed, 3 some out of time.
result() {
  local name=$1 log=$RUN/$1.log status last
  status=$(cat "$RUN/$name.rc")
  last=$(grep '^test result' "$log" | tail -n 1 | cut -c1-120)
  case $name:$status in
    mutants*:[023])
      if [ "$(all_of "$name")" -gt 0 ]; then
        answer "PASS $name ran to the end, $(took): $(tried "$name"), caught $(count "$name" caught)," \
          "did not compile $(count "$name" unviable)"
        return
      fi ;;
    build*:0) answer "PASS $name, $(took)"; return ;;
    *:0) if [ -n "$last" ] && [[ $last != *" 0 passed"* ]]; then answer "PASS $name, $(took): $last"; return; fi ;;
  esac
  FAILED="$FAILED $name"
  answer "FAIL $name, status $status, $(took); all its lines are in $log"
  { grep -a 'FAILED\|panicked\|^error' "$log" | head -n 12; tail -n 3 "$log"; } | cut -c1-"$LINE" > "$RUN/failure.txt"
  tee -a "$ANSWERS" < "$RUN/failure.txt"
}

SPOKEN=$BEGUN
while [ -n "$LEFT" ] && [ -z "$BY_HAND" ]; do
  sleep 2
  REST=''
  for check in $LEFT; do
    if [ -s "$RUN/$check.rc" ]; then result "$check"; else REST="$REST $check"; fi
  done
  LEFT=$REST
  if [ -n "$LEFT" ] && [ $(($(date +%s) - SPOKEN)) -ge $ALIVE_EVERY ]; then
    SPOKEN=$(date +%s)
    MUTANTS_NOW=''
    for check in $LEFT; do case $check in mutants*) MUTANTS_NOW="$MUTANTS_NOW; $(tried "$check")" ;; esac; done
    say "alive $(took)$MUTANTS_NOW; still$LEFT"
  fi
done
trap '' INT
TOOK=$(took)
stop_all
echo "===== SUMMARY $WHAT | commit $SHORT | took $TOOK"
cat "$ANSWERS"
MISSED=''
for folder in "$RUN"/mutants-*/; do
  [ -d "$folder" ] || continue
  mutants=$(basename "$folder")
  MISSED=$((MISSED + $(count "$mutants" missed)))
  echo "$(tried "$mutants"); missed:"
  named "$mutants" missed | sed "s|^$SOURCES/||" | sort | cut -c1-"$LINE"
  echo "out of time:"
  named "$mutants" timeout | sed "s|^$SOURCES/||" | sort | cut -c1-"$LINE"
done
if [ -s "$RUN/gone.txt" ]; then echo "not in this commit:"; cat "$RUN/gone.txt"; fi
VERDICT="ALL PASS"
[ -z "$FAILED" ] || VERDICT="SOME FAILED:$FAILED"
[ -z "$BY_HAND" ] || VERDICT="STOPPED BY HAND, not ended:$LEFT"
echo "===== RESULT $WHAT | commit $SHORT | $VERDICT | ${MISSED:+mutants missed $MISSED | }took $TOOK"
# The logs stay; what was built and the files of the commit go.
cd "$CLONE" && git worktree remove --force "$FILES" 2> /dev/null
rm -rf "${RUN:?}"/target-* "${RUN:?}"/tmp
[ "$VERDICT" = "ALL PASS" ]
