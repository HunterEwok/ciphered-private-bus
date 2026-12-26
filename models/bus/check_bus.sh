#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

# Whole check of bus.pyv: the proof for any size, and the checks that the proof is not empty.
# usage: MYPYVY=/path/to/mypyvy JOBS=4 sh check_bus.sh
# One PASS/FAIL line per check, printed as the check ends; the last line is ALL PASS or SOME FAILED. A line says what
# was checked, by its name, and in brackets where the goals say it (docs/spec/goals.md); `bus_names.py` reads both from
# the comments of the model and of the runs, and nothing is checked if a property or a run has no such place. Kinds of
# lines: "proof" the initial state has every property, or one step of the model, or one case of it, keeps every
# property; "property" a property is proved, by all the steps together; "reachable" a run that must exist is found;
# "impossible" a run that must not exist is shown to be absent; "breakage" the model, changed as the line says, loses
# the property or has the forbidden run; "run" a run of a changed model that violates a property; "alarm" a step of a
# changed model raises the flag of a property; "holds" a change that loses nothing, listed with its reason in
# bus_sweep_expected.txt; "step" a step can be taken.
# JOBS is the number of solvers run at the same time (default 1): each waits for a free place (`bus_slot.py`),
# whatever check it serves. Half as many checks are under way at once, since a question is asked under two seeds. Every
# check asks the solver about a file of its own, so the order and the number of jobs do not change any answer.
# PROPS (default 4) is the number of properties asked at the same time where the solver has no answer on a whole step
# (checks 1 and 6); it does not change any answer either.
# At the end the seconds of the proof are printed by steps, each solver apart, and those of all checks by parts: the
# proof, the runs, the breakages.
# With CVC4, the check has two results. The first rests on those first answers. Then each question about a run or a
# variant is put to the solver whose answer was not taken (`bus_other.py`), so that each solver has answered it by itself;
# the check passes only if both answers are there and are the same. That solver has no limit, so the second result may take
# long: every minute the check names the questions open for longest, and stopped by hand the check prints what has two answers.
# A forbidden run (check 3) that is found is printed step by step (`bus_show.py`), in lines that begin with "found run".
# No printed line is longer than a terminal shows well, and the lines of one run have a limit too (`bus_print.py`).
# FULL_OUT=/path/to/folder gets the whole of each line and run that was cut; without it, a folder of the check does.
# TIMES_OUT=/path/to/file keeps the seconds of each check and of each property asked alone, with the seed that
# answered; TIMES=/path/to/file, such a file of an earlier run, starts the longest checks first. The same names with
# ".other" at the end are the files of the second answers. Neither changes any answer.
# Needs python3 with z3-solver, typing_extensions, networkx; mypyvy from https://github.com/wilcoxjay/mypyvy
# CVC4=/path/to/dir names a folder with a `cvc4` program (CVC4 1.8): the proof is then asked of that solver too, the
# same obligations, as a check of the answers of the first one. The proof is asked one step at a time, a long step in
# cases (`bus_cases.py`), each in a run of the solver of its own, so that what the solver learns on one step does not
# change its search on another.
# No question is left to one run of one solver with one seed: the time Z3 takes on a question depends on its random
# seed, a second under one seed and no end under another. A question about a run is put to Z3 as a question about a
# variant is put, again and again with new seeds (`seek`), and to CVC4 beside it, at once for a run that is looked for
# and after twenty seconds for one that must not exist, and the first answer is taken (`bus_race.py`); the runs
# answered by CVC4 are counted at the end. A property of the model's own proof that Z3 has not answered within its
# step is asked under more and more seeds beside each other (`bus_seeds.py`) until one of them answers, and the first
# answer is taken; a proof under any seed is a proof. The model's own proof is taken from each solver apart. A
# question about a variant of the model (checks 4 to 6) is put to Z3 so and, after twenty seconds, to CVC4 beside it,
# and the first answer is taken (`ask`).
M=${MYPYVY:-/tmp/mypyvy}; J=${JOBS:-1}; PJ=${PROPS:-4}; export JOBS=$J
SLOT="python3 bus_slot.py $CHECK_BUS_DIR/places $J"
V="python3 $M/src/mypyvy.py verify --no-print-counterexample --no-minimize-models"
R="python3 $M/src/mypyvy.py trace --no-minimize-models"
# The second solver is on PATH only for the commands that ask it. mypyvy asks `cvc4` by itself where Z3 ends with
# "unknown" and takes its answer; with no `cvc4` to find, such a question has no answer from Z3 and is put again.
C2=; [ -z "$CVC4" ] || C2="env PATH=$CVC4:$PATH"
search() {
  f=${1##*/}
  # the run is asked on its cone of influence: the steps it does not take and the memory cells nothing in it reads are
  # left out (bus_slice.py says why the answer is the same); a cell the run does not need costs the solver a quantified
  # formula in every state of the run and changes no answer
  python3 bus_slice.py "$1" "$1.cone" > /dev/null || return
  if [ -z "$CVC4" ]; then o=$(seek "$1.cone")
  else
    # Z3 under its seeds as `seek` puts them, and the second solver beside it: at once for a run that is looked for,
    # since a long run is found by finite model finding and seldom by Z3, and after twenty seconds for a run that must
    # not exist. The first answer is taken: a run found, or a run shown to be absent, by either solver
    beside=20; if grep -q '^sat trace' "$1"; then beside=0; fi
    o=$(python3 bus_race.py $beside "$ANSWER" sh "$0" seek "$1.cone" -- $SLOT $C2 $R --cvc4 "$1.cone" 2>&1)
    if [ $? = 3 ]; then echo "$f" >> $T/second.list; noted cvc4 trace "$1.cone"; else noted z3 trace "$1.cone"; fi
  fi
  printf '%s\n' "$o"
}
answer_of() {   # $o = what a solver printed: the answer in one word (`bus_other.py`), or nothing
  case "$1" in
    trace) if printf '%s\n' "$o" | grep -q "trace declared sat but was unsat"; then echo absent
      elif printf '%s\n' "$o" | grep -q "trace declared unsat but was sat"; then echo found
      elif ! printf '%s\n' "$o" | grep -q "checked 1 traces and found 0 errors"; then :
      elif grep -q '^unsat trace' "$2"; then echo absent; else echo found; fi;;
    verify) if printf '%s\n' "$o" | grep -q "is not preserved"; then echo lost
      elif printf '%s\n' "$o" | tail -n 1 | grep -q "all ok!"; then echo kept; fi;;
  esac
}
noted() {   # $1 = the solver whose answer is taken, $2 = trace or verify, the rest = the question, $o = what it printed
  [ -n "$CVC4" ] || return 0
  _who=$1; _kind=$2; shift 2; for _file; do :; done; _said=$(answer_of $_kind "$_file")
  [ -z "$_said" ] || printf '%s\t%s\t%s\t%s\t%s\n' "$CHECK" $_who $_kind $_said "$*" >> $T/asked
}
ANSWER="checked 1 traces and found 0 errors|trace declared (sat but was unsat|unsat but was sat)"
X=search
found() { $X "$1" 2>&1 | tail -n 1 | grep -q "checked 1 traces and found 0 errors"; }
absent() { $X "$1" 2>&1 | grep -q "trace declared sat but was unsat"; }

# ---------- one check: prints its line ----------
at() { awk -F '\t' -v n="$1" '$1 == n { print "(" $2 ")" }' $T/names; }               # a name: its place in the goals
says() { awk -F '\t' -v n="$1" '$1 == n { print "(" $2 ": \"" $3 "\")" }' $T/names; }   # ... and what it says there
when() { printf '%s\n' "$1" | tr _ ' '; }                                            # a breakage: what is changed
lost() {   # $1 = a single removal whose proof fails: a property it loses
  { cat $T/sw/$1.brk 2> /dev/null; sed -n "s/.*invariant \([a-z_]*\) is not preserved by transition ${1%%__*}.*/\1/p" $T/sw/$1.out; } | head -n 1
}
apart() {   # $1 = a variant of the model: the name of a copy of it for a question about a step. Its initial state is a
            # contradiction, from which every property follows at once: a run of the solver checks the initial state
            # before the step, and a question about a step says nothing of it (`bus_cases.py` does the same)
  [ -f "$1.apart" ] || { { grep -v '^init ' "$1"; echo 'init dup & !dup'; } > "$1.part.$$" && mv "$1.part.$$" "$1.apart"; }
  echo "$1.apart"
}
silent() {   # $1 = how a run of Z3 ended, $o = what it printed: stopped at its limit, or ended with "unknown"
  [ "$1" = 124 ] && return 0
  case "$o" in *"Solver.check: encountered unknown"*) return 0;; esac
  return 1
}
answered() {   # $1 = how a run of Z3 ended, $o = what it printed: does it answer the question? For `put`, a run that
               # stopped at its limit or ended with "unknown" does not; for the whole step of a variant ($WHOLE = the
               # step), a run answers if it found a property not preserved or ended with all preserved; for a run
               # ($RUN, `seek`), a run of the solver answers if it found the run or showed it absent
  if [ -n "$WHOLE" ]; then
    printf '%s\n' "$o" | grep -q "is not preserved by transition $WHOLE" || printf '%s\n' "$o" | tail -n 1 | grep -q "all ok!"
  elif [ -n "$RUN" ]; then printf '%s\n' "$o" | grep -Eq "$ANSWER"
  else ! silent "$1"; fi
}
pair() {   # $1 = a limit in seconds, $2 and $3 = two seeds, the rest = a question to `verify` (to `trace` for
           # `seek`, which sets $Q): Z3 is asked it under both seeds at once, each run within the limit. The first
           # answer is printed and the other run stopped; the status is 1 if neither run answers.
  _lim=$1; _s1=$2; _s2=$3; shift 3; _d=$(mktemp -d)
  ( $SLOT timeout $_lim ${Q:-$V} --seed $_s1 "$@" > $_d/o1 2>&1 & echo $! > $_d/p1; wait $!; echo $? > $_d/r1 ) 2> $_d/e1 &
  ( $SLOT timeout $_lim ${Q:-$V} --seed $_s2 "$@" > $_d/o2 2>&1 & echo $! > $_d/p2; wait $!; echo $? > $_d/r2 ) 2> $_d/e2 &
  _got=
  while [ -z "$_got" ] && { [ ! -f $_d/r1 ] || [ ! -f $_d/r2 ]; }; do
    sleep 0.2
    for _i in 1 2; do
      if [ -z "$_got" ] && [ -f $_d/r$_i ] && [ ! -f $_d/seen$_i ]; then
        : > $_d/seen$_i; o=$(cat $_d/o$_i); answered "$(cat $_d/r$_i)" && _got=$_i
      fi
    done
  done
  for _i in 1 2; do [ -f $_d/r$_i ] || kill $(cat $_d/p$_i 2> /dev/null) 2> /dev/null; done
  wait
  if [ -z "$_got" ]; then for _i in 1 2; do o=$(cat $_d/o$_i); answered "$(cat $_d/r$_i)" && _got=$_i; done; fi
  [ -n "$_got" ] && o=$(cat $_d/o$_got)
  # what the shell itself says of the two runs: only that the one stopped above was stopped is no news
  cat $_d/e1 $_d/e2 | grep -v '^Terminated *$' >&2
  rm -rf $_d
  [ -n "$_got" ] && { printf '%s\n' "$o"; return 0; }
  return 1
}
put() {   # $@ = a question to `verify`, put to Z3. Whether Z3 answers at once or wanders for a long time depends on
          # its random seed, so the question is put with the seeds 0 and 1 at once and then 2 and 3 at once, twenty
          # seconds each, then with the same seeds two minutes each, and then with a new seed each time and twice the
          # time of the time before, until there is an answer or Z3 has ended with "unknown" under eight new seeds,
          # which leaves the question without an answer. The first answer is taken: a state found under any seed is
          # a state, and a proof completed under any seed is a proof. A run in which Z3 ends with "unknown" is no
          # answer.
  if command -v timeout > /dev/null; then
    for lim in 20 120; do
      pair $lim 0 1 "$@" && return
      pair $lim 2 3 "$@" && return
    done
    sd=4; lim=240; u=0
    while :; do
      o=$($SLOT timeout $lim $V --seed $sd "$@" 2>&1); r=$?; silent $r || { printf '%s\n' "$o"; return; }
      # Z3 ended by itself with "unknown": after eight new seeds that end so, the question is left without an answer
      [ $r = 124 ] || { u=$((u + 1)); [ $u -lt 8 ] || { printf '%s\n' "$o"; return; }; }
      sd=$((sd + 1)); lim=$((lim * 2))
    done
  fi
  $SLOT $V "$@" 2>&1
}
seek() {   # $1 = a file with a run: Z3 is asked whether the run exists as `put` asks a question about a proof, with
           # the seeds 0 and 1 at once and then 2 and 3, twenty seconds each, then two minutes each, then with a new
           # seed each time and twice the time of the time before, until a run of Z3 finds the run or shows it absent
           # or eight runs have ended by themselves without either; the first answer is taken. A run of Z3 that
           # ends without either answer is no answer, and with none the output of the last run is printed
  RUN=1; Q=$R
  if command -v timeout > /dev/null; then
    for lim in 20 120; do
      pair $lim 0 1 "$@" && return
      pair $lim 2 3 "$@" && return
    done
    sd=4; lim=240; u=0
    while :; do
      o=$($SLOT timeout $lim $R --seed $sd "$@" 2>&1); r=$?; answered $r && { printf '%s\n' "$o"; return; }
      [ $r = 124 ] || { u=$((u + 1)); [ $u -lt 8 ] || { printf '%s\n' "$o"; return; }; }
      sd=$((sd + 1)); lim=$((lim * 2))
    done
  fi
  $SLOT $R "$@" 2>&1
}
ask() {   # $@ = a question to `verify` about a variant of the model: the answer is a state the solver has to find
          # (the proof of the variant fails) or a proof. Z3 is asked as `put` asks; if it has not answered in twenty
          # seconds the second solver is asked beside it, and the first answer of either is taken. The variants
          # answered by the second solver are counted and named at the end.
  if [ -z "$CVC4" ]; then put "$@"; return; fi
  o=$(python3 bus_race.py 20 "all ok!|is not preserved" sh "$0" put "$@" -- $SLOT $C2 $V --cvc4 "$@" 2>&1)
  if [ $? = 3 ]; then for a; do :; done; echo "${a##*/}" >> $T/second.ask; noted cvc4 verify "$@"; else noted z3 verify "$@"; fi
  printf '%s\n' "$o"
}
alone() {   # $1 = a step, $2 = the file of its question, $3 = the file its answers go beside, $4 = a property: Z3 is
            # asked whether the step keeps that property alone. A property starts as soon as another one of its step has
            # its answer, so a long one holds up no other; none starts once one is not kept. Its seconds, with those it
            # waited for its place, and the seed that answered go to the seconds of the checks
  [ ! -f $3.stop ] || return 0
  _file=${2##*/proof_}; _file=${_file%.pyv}; _begun=$(date +%s)
  o=$(python3 bus_seeds.py $CHECK_BUS_DIR/places $J "$_file $4" $V --check-transition $1 --check-invariant $4 $2)
  if printf '%s\n' "$o" | tail -n 1 | grep -q "all ok!" && printf '%s\n' "$o" | grep -q "^  preserves invariant $4\.\.\. ok"; then echo "$4" >> $3.one; else : > $3.stop; fi
  echo "$(( $(date +%s) - _begun )) property z3 $_file $4 $(printf '%s\n' "$o" | sed -n '1s/^seed /seed /p')" >> $T/times.out
}
breaks() {   # $1 = variant: does its proof fail? The whole step is asked first, with the seeds 0 and 1 of the
             # solver at once and then 2 and 3 at once, twenty seconds each. If none gives an answer, the properties
             # are asked each in a run of its own, PROPS at a time, and put as `ask` puts a question (Z3 with a new
             # seed under a growing limit each time, and the second solver beside it), those that speak of the memory
             # the variant keeps first: one property that fails is enough, whatever the solver says of the others; no
             # new property is asked once one fails. In one run over the whole step what the solver learns on one
             # property changes its search on the next, so a property it answers alone in a second can take minutes
             # there. "No answer" is left only where both solvers end without one.
  tr=${1%%__*}; v=$(apart $T/sw/$1.pyv); x=-; case "$1" in *__u_*) x=${1##*__u_};; esac
  grep -E " $x( |\$)" $T/mentions | cut -d' ' -f1 > $T/sw/$1.slow; grep -vE " $x( |\$)" $T/mentions | cut -d' ' -f1 >> $T/sw/$1.slow
  if command -v timeout > /dev/null; then
    for sd in "0 1" "2 3"; do
      WHOLE=$tr; pair 20 $sd --check-transition $tr $v > $T/sw/$1.out 2>&1; WHOLE=
      o=$(cat $T/sw/$1.out)
      if grep -q "is not preserved by transition $tr" $T/sw/$1.out; then noted z3 verify --check-transition $tr --check-invariant $(lost $1) $v; return 0; fi
      if tail -n 1 $T/sw/$1.out | grep -q "all ok!"; then noted z3 verify --check-transition $tr $v; return 1; fi
    done
  fi
  : > $T/sw/$1.none
  # with no property to ask there is no answer: an empty list must not read as "the proof passes"
  [ -s $T/sw/$1.slow ] || { echo "no property listed" > $T/sw/$1.none; return 2; }
  : > $T/sw/$1.brk; _np=0
  for p in $(cat $T/sw/$1.slow); do
    ( r=$(ask --check-transition $tr --check-invariant $p $v 2>&1)
      if echo "$r" | grep -q "is not preserved by transition $tr"; then echo $p >> $T/sw/$1.brk
      elif ! echo "$r" | tail -n 1 | grep -q "all ok!"; then echo $p >> $T/sw/$1.none; fi ) &
    _np=$((_np + 1)); [ $_np -lt $PJ ] && continue
    wait; _np=0; [ -s $T/sw/$1.brk ] && return 0
  done
  wait; [ -s $T/sw/$1.brk ] && return 0
  if [ ! -s $T/sw/$1.none ]; then return 1; fi
  return 2
}
one() {
  case "$1" in
  start)   # 1. the proof of the initial state, asked of the model as it stands: $2 = z3 or cvc4. No step has the name
           #    given here, so no step is asked
    out=$T/start_$2.out; all=$(wc -l < $T/mentions | tr -d ' ')
    if [ "$2" = z3 ]; then put --check-transition no_step bus.pyv > $out; else $SLOT $C2 $V --cvc4 --check-transition no_step bus.pyv > $out 2>&1; fi
    k=$(grep -c '^  implies invariant .*\.\.\. ok' $out)
    if tail -n 1 $out | grep -q "all ok!" && [ "$k" = "$all" ] && [ "$k" -gt 0 ]; then echo "PASS proof initial state ($2): $k obligations"; else echo "FAIL proof initial state ($2)"; fi;;
  step)   # 1. the proof of one step, or of one case of it (`bus_cases.py`), a run of the solver of its own: $2 = z3 or
          #    cvc4, $3 = the step, $4 = the case.
          #    Z3 is given the whole step for a minute. The properties it has not answered by then are asked each
          #    in a run of its own, PROPS at a time, under more and more seeds (`bus_seeds.py`): the
          #    time Z3 takes on one property depends on its seed. The step is proved when every property has its
          #    answer from Z3.
    f=$T/proof_$3${4:+__$4}.pyv; out=$T/step_$2_$3${4:+__$4}.out; all=$(wc -l < $T/mentions | tr -d ' ')
    if [ "$2" = z3 ] && command -v timeout > /dev/null; then $SLOT timeout 60 $V --check-transition $3 $f > $out 2>&1; r=$?
    elif [ "$2" = z3 ]; then $SLOT $V --check-transition $3 $f > $out 2>&1; r=$?
    else $SLOT $C2 $V --cvc4 --check-transition $3 $f > $out 2>&1; r=$?
    fi
    # Z3 ended with "unknown" on some property: no answer from Z3, the properties left are asked one by one
    if [ "$2" = z3 ] && grep -q "Solver.check: encountered unknown" $out; then r=124; fi
    sed -n '/^checking transition/,$p' $out | sed -n 's/^  preserves invariant \([a-z_0-9]*\)\.\.\. ok.*/\1/p' > $out.done
    if [ $r = 124 ]; then
      echo "$3${4:+, case $4}" >> $T/alone.list; : > $out.one
      cut -d' ' -f1 $T/mentions | grep -vxFf $out.done | xargs -r -P $PJ -n 1 sh "$0" alone "$3" $f $out
      cat $out.one >> $out.done
    elif ! tail -n 1 $out | grep -q "all ok!"; then : > $out.done; fi
    k=$(sort -u $out.done | wc -l | tr -d ' ')
    if [ "$k" = "$all" ] && [ "$k" -gt 0 ]; then echo "PASS proof step $3${4:+, case $4} ($2): $k obligations"; else echo "FAIL proof step $3${4:+, case $4} ($2)"; fi;;
  reachable)   # 2. the expected situations are reachable
    i=$2
    case "$($X $T/bus_traces_$i.pyv 2>&1)" in
      *"checked 1 traces and found 0 errors") echo "$i $(cat $T/steps_$i)" >> $T/taken.list; echo "PASS reachable $i $(says $i)";;
      *"trace declared sat but was unsat"*) echo "FAIL reachable $i $(says $i): there is no such run";;
      *) echo "FAIL reachable $i $(says $i): no answer from the solver";;
    esac;;
  impossible)   # 3. the forbidden ones are not, each by what its comment names (`unguarded`)
    #    a run that is found is printed, so that its steps need not be asked for again
    i=$2; o=$($X $T/bus_impossible_$i.pyv 2>&1)
    case "$o" in
      *"checked 1 traces and found 0 errors") echo "PASS impossible $i $(says $i)";;
      *"trace declared unsat but was sat"*) echo "FAIL impossible $i $(says $i): there is such a run"
        printf '%s\n' "$o" | python3 bus_show.py "found run $i, " "$FULL/run_$i.txt" || echo "found run $i, not in the output of the solver";;
      *) echo "FAIL impossible $i $(says $i): no answer from the solver";;
    esac;;
  unguarded)   # 3, the other way round: each forbidden run is forbidden by what its comment names, a guard of a step
               #    (`step__gN`, numbered as bus_sweep.py numbers the conditions of a step), the update of a cell in a
               #    step (`free: step cell`) or a fact of the initial state (`init: ...`). With all of them taken out
               #    of the model at once, the same run must be found
    i=$2; wo=$(cat $T/unguard_$i.txt)
    case "$($X $T/unguard_$i.pyv 2>&1)" in
      *"checked 1 traces and found 0 errors") echo "PASS breakage $i $(at $i), when the model has not $wo";;
      *"trace declared sat but was unsat"*) echo "FAIL breakage $i $(at $i): still impossible when the model has not $wo";;
      *) echo "FAIL breakage $i $(at $i): no answer from the solver when the model has not $wo";;
    esac;;
  control)   # control of the search itself: the first forbidden run, claimed to exist, must be reported as absent
    sed 's/^unsat trace/sat trace/' $T/bus_impossible_$(head -n 1 $T/bus_impossible.list).pyv > $T/control.pyv
    if absent $T/control.pyv; then echo "PASS control a run that does not exist is reported as absent"; else echo "FAIL control the search accepts a run that does not exist"; fi;;
  fire)   # 4. every step can be taken: it is a step of a reachable run found, or, for a step no run names, the claim
          #    "this step never fires" fails at that step, so the step can be taken from a state where all proved
          #    facts hold
    n=$2; i=$(grep -E " $n( |\$)" $T/taken.sorted | head -n 1 | cut -d' ' -f1)
    if [ -n "$i" ]; then echo "PASS step $n can be taken, in the run $i"
    elif ask --check-transition $n --check-invariant never_fired $(apart $T/live_$n.pyv) | grep -q "invariant never_fired is not preserved by transition $n"; then echo "PASS step $n can be taken, from a state where all proved facts hold"
    else echo "FAIL step $n cannot be taken"; fi;;
  removal)   # 5. the named rules: removing one breaks each property it is there for. Where bus_mutant_traces.py has a
             #    run of the variant that violates the property, the run is asked: found, it shows more than a proof
             #    that fails, which may fail at a state no run reaches. Elsewhere the proof must fail
    n=$2; p=$3
    if grep -q "^$n $p\$" $T/harm.list && found $T/harm_${n}__$p.pyv; then echo "PASS breakage $p $(at $p), when $(when $n) (shown by a run)"
    elif ask --check-invariant $p $(apart $T/mut_$n.pyv) | grep -q "invariant $p is not preserved"; then echo "PASS breakage $p $(at $p), when $(when $n)"
    else echo "FAIL breakage $p $(at $p): not lost when $(when $n)"; fi;;
  harm)   # every run of bus_mutant_traces.py, whether or not the proof of its removal fails: it is found on the
          # variant and is absent on the model, so it shows the harm of that removal and of nothing else
    n=$2; p=$3
    if ! found $T/harm_${n}__$p.pyv; then echo "FAIL run against $p $(at $p), when $(when $n): not found"
    elif ! absent $T/sound_${n}__$p.pyv; then echo "FAIL run against $p $(at $p), when $(when $n): the model itself has it"
    else echo "PASS run against $p $(at $p), when $(when $n)"; fi;;
  alarm)   # every property of the form "this flag is never raised" fails at each step that must raise the flag
    st=$2; p=$3; n=$4
    if ask --check-transition $st --check-invariant $p $(apart $T/mut_$n.pyv) | grep -q "invariant $p is not preserved by transition $st"; then echo "PASS alarm $p $(at $p), by the step $st when $(when $n)"
    else echo "FAIL alarm $p $(at $p): not raised by the step $st when $(when $n)"; fi;;
  single)   # 6. every single removal: each condition and each memory change of each step of the bus, one at a time.
            #    The proof must fail; the removals listed in bus_sweep_expected.txt are the only ones allowed to pass,
            #    and a "witness N" removal must make run N of check 2 impossible. For an "again X" removal the step
            #    with the condition turned round and X denied must never fire where the proved properties hold.
            #    For a removal named in bus_sweep_runs.pyv.part the failure is shown by a run instead: it ends in a
            #    state where a proved property is false, is found on the variant and is absent on the model.
    n=$2; what=$(cat $T/sw/$n.txt); exp=$(grep "^$n " bus_sweep_expected.txt | cut -d' ' -f2-)
    p=$(grep "^$n " $T/swrun.list | cut -d' ' -f2)
    if [ -n "$p" ]; then cat $T/sw/$n.pyv $T/swrun_$n.part > $T/sw/broken_$n.pyv; r=3; else breaks $n; r=$?; fi
    if [ $r = 3 ]; then
      if [ -n "$exp" ]; then echo "FAIL breakage $p $(at $p): $n is listed as a change that loses nothing, and a run is named for it"
      elif ! found $T/sw/broken_$n.pyv; then echo "FAIL breakage $p $(at $p): no run against it when $what"
      elif ! absent $T/swrun_$n.pyv; then echo "FAIL breakage $p $(at $p): the model itself has the run named for $n"
      else echo "PASS breakage $p $(at $p), when $what (shown by a run)"; fi
    elif [ $r = 2 ]; then echo "FAIL breakage $n: no answer from the solver when $what, on $(tr '\n' ' ' < $T/sw/$n.none)"
    elif [ $r = 0 ]; then
      p=$(lost $n)
      if [ -z "$exp" ]; then echo "PASS breakage $p $(at $p), when $what"; else echo "FAIL holds $p $(at $p): lost when $what ($n is listed as a change that loses nothing)"; fi
    else
      case "$exp" in
        # only the change of a cell that holds what a device may forget: the removal must name one of them
        "memory "*) p=${exp#memory }; case "$n" in
            *__u_seen|*__u_threshold_t|*__u_next_t|*__u_held_l) echo "PASS holds $p $(at $p), when $what: it only frees memory";;
            *) echo "FAIL holds $p $(at $p): $n is not the change of seen, threshold_t, next_t or held_l";;
          esac;;
        "witness "*) i=${exp#witness }; cat $T/sw/$n.pyv $T/bus_traces_$i.part > $T/sw/kill_$n.pyv
          if absent $T/sw/kill_$n.pyv; then echo "PASS breakage $i $(at $i), when $what: the run is gone, no property is lost"; else echo "FAIL breakage $i $(at $i): the run still exists when $what"; fi;;
        "again "*) ag=${exp#again }
          if ask --check-transition ${n%%__*} --check-invariant sw_again_never $(apart $T/sw/$n.again.pyv) | tail -n 1 | grep -q "all ok!"; then echo "PASS holds step ${n%%__*}, when $what: the condition follows from the others save where $ag"
          else echo "FAIL holds step ${n%%__*}: taken anew where not $ag, when $what"; fi;;
        *) echo "FAIL breakage $n: no property is lost when $what";;
      esac
    fi;;
  twin)   # 6, for a single removal that gives the same model as a removal written by hand: $2 = the single
          #    removal, $3 = the removal written by hand. The model was asked once, in check 5.
    n=$2; what=$(cat $T/sw/$n.txt); exp=$(grep "^$n " bus_sweep_expected.txt | cut -d' ' -f2-)
    p=$(grep -F ", when $(when $3)" $T/all.out | sed -n 's/^PASS breakage \([a-z_]*\) .*/\1/p' | head -n 1)
    if [ -n "$exp" ]; then echo "FAIL holds $n: listed as a change that loses nothing, and it is the same as $(when $3)"
    elif [ -n "$p" ]; then echo "PASS breakage $p $(at $p), when $what (the same model as when $(when $3))"
    else echo "FAIL breakage $n: the same model as when $(when $3), which loses no property"; fi;;
  *) echo "FAIL unknown check: $*";;
  esac
}
if [ "$1" = one ]; then
  T=$CHECK_BUS_DIR; shift; _t0=$(date +%s)
  # the seconds of the proof of a step are those of the solver: the time it waited for its place is taken off
  _waited=0; CHECK=$*; case "$1" in start|step) WAITED=$T/waited_$$; export WAITED;; esac
  one "$@"
  [ -z "$WAITED" ] || _waited=$(head -n 1 "$WAITED" | cut -d. -f1)
  echo "$(( $(date +%s) - _t0 - ${_waited:-0} )) $*" >> $T/times.out; exit 0
fi
if [ "$1" = put ]; then shift; put "$@"; exit 0; fi
if [ "$1" = alone ]; then T=$CHECK_BUS_DIR; shift; alone "$@"; exit 0; fi
if [ "$1" = seek ]; then shift; seek "$@"; exit 0; fi

# ---------- the whole check ----------
# mypyvy asks a `cvc4` it finds on PATH by itself where Z3 ends with "unknown": with one there, an answer counted
# as an answer of Z3 could come from the second solver, so the check does not start
if command -v cvc4 > /dev/null; then echo "STOPPED: cvc4 is on PATH ($(command -v cvc4)); name its folder in CVC4 and take it off PATH"; exit 2; fi
T=$(mktemp -d); mkdir $T/places; CHECK_BUS_DIR=$T; FULL=${FULL_OUT:-$T/full}; export CHECK_BUS_DIR MYPYVY CVC4 FULL
mkdir -p "$FULL" || { echo "STOPPED: no folder $FULL"; exit 2; }
rm -f "$FULL"/lines.txt "$FULL"/not_asked.txt "$FULL"/run_*.txt
# everything the check prints goes through bus_print.py, which ends after the last line of the check
mkfifo $T/lines; python3 bus_print.py "$FULL" < $T/lines & _print=$!
exec 3>&1 > $T/lines 2>&1
trap 'exec >&3 2>&3; wait $_print' EXIT
# stopped by hand, or by the program that started it: the solvers under way are stopped too
trap 'trap "" INT TERM; pkill -f "$T/"; echo "STOPPED before the first result"; exit 130' INT TERM
bad() { echo "FAIL $1" | tee -a $T/all.out; }
# a helper that fails, or a list that comes out empty, is a failure of the whole check
made() { [ -s "$1" ] || bad "nothing to check in $1"; }
# the checks of a list, half as many at a time as solvers; each prints one line. With TIMES, the longest checks of the
# earlier run start first; a check that run did not have counts as the longest
run() {
  if [ -n "$TIMES" ]; then
    awk 'NR == FNR { s = $1; sub(/^[0-9]+ /, ""); t[$0] = s; next } { print (($0 in t) ? t[$0] : 99999999), $0 }' \
      "$TIMES" "$1" | sort -s -k1,1nr | cut -d' ' -f2- > "$1.by_time"
    if [ "$(sort "$1.by_time" | cksum)" = "$(sort "$1" | cksum)" ]; then mv "$1.by_time" "$1"; else bad "ordering the checks by $TIMES"; fi
  fi
  xargs -P $(( (J + 1) / 2 )) -L 1 sh "$0" one < "$1" | tee -a $T/all.out
}
: > $T/all.out; : > $T/taken.list; : > $T/times.out
[ -z "$TIMES" ] || [ -s "$TIMES" ] || bad "no times in $TIMES"
[ -z "$CVC4" ] || [ -x "$CVC4/cvc4" ] || bad "no cvc4 program in $CVC4"
echo "file  $(sha256sum bus.pyv | cut -d' ' -f1)  bus.pyv"
# the hash of the model itself: comments and blank lines do not count
echo "model $(sed -e 's/#.*$//' -e 's/[[:space:]]*$//' bus.pyv | grep -v '^$' | sha256sum | cut -d' ' -f1)  bus.pyv without comments"
echo "tool  mypyvy $(git -C $M rev-parse --short HEAD 2>/dev/null), Z3 $(python3 -c 'import z3; print(z3.get_version_string())' 2>/dev/null)"
echo "jobs  $J solvers at a time"

# the names of the properties and of the runs, each with its place in the goals: without them nothing is checked
python3 bus_names.py > $T/names || { echo "STOPPED: bus_names.py"; exit 2; }
# the files of every check
python3 - "$T" <<'P'
import re, sys
base = open('bus.pyv').read()
# a run of bus_traces is one `sat trace`, a run of bus_impossible one `unsat trace`: the solver's "0 errors"
# reads the same for both kinds, so the kind is checked here
def kinds(c): return re.findall(r'^((?:un)?sat trace)\b', c, re.M)
# the runs of a file: a block begins at a line "# " followed by a letter, the first line of the comment of a run; a
# comment goes on in lines "#   ". A block that is only a comment is the head of the file, before the first run;
# one after it is a comment line that splits the name of a run, and stops the check. Every other block must be one
# run of its kind, so a run whose first line is misspelled stops the check too
def runs_of(nm, kind):
    blocks = re.split(r'\n(?=# \S)', open(nm + '.pyv.part').read().strip())
    runs = [c for c in blocks if re.search(r'^[^#\s]', c, re.M)]
    if runs:
        late = [c for c in blocks[blocks.index(runs[0]):] if c not in runs]
        assert not late, (nm, 'a comment outside a run', late[0].splitlines()[0])
    for c in runs: assert kinds(c) == [kind], (nm, c.splitlines()[0], kinds(c))
    return runs
# the axioms the reachable runs are asked with and the proof is not (bus_traces_axioms.pyv.part): a line of the
# file is a comment, blank, an `axiom`, a constant the axioms or the runs name, or the continuation of one. Such an
# axiom only narrows the worlds a run is looked for in, so it goes where a run must be found as on the bus (check 2) and nowhere
# else: the proof, the forbidden runs and their runs without what forbids them (check 3), the variants and their runs
# and the single removals (checks 4 to 6) are asked as the proof is, without it, which keeps each of them a claim
# about the model that is proved
WORLD = open('bus_traces_axioms.pyv.part').read()
for line in WORLD.splitlines():
    assert re.match(r'(#|axiom |immutable constant |[ \t]+\S|$)', line), ('bus_traces_axioms', 'not an axiom', line)
assert re.search(r'^axiom ', WORLD, re.M), ('bus_traces_axioms', 'no axiom')
EXTRA = {'bus_traces': WORLD, 'bus_impossible': ''}
# where a run must be gone from a variant (check 6), it is asked with any arguments: the steps without the names given
# them and without the claims that speak of those names, or only the run of those devices and values would be gone
NAMED = re.compile(r'\b(?:%s)\b' % '|'.join(re.findall(r'^immutable constant (\w+)', WORLD, re.M)))
def of_any(run):
    lines = [line for line in run.splitlines() if not (line.startswith('  assert ') and NAMED.search(line))]
    plain = '\n'.join(re.sub(r'^(  [a-z_0-9]+)\(.*\)$', r'\1', line) for line in lines)
    assert not NAMED.search(re.sub(r'^#.*', '', plain, flags=re.M)), ('bus_traces', run.splitlines()[0], 'a name is left')
    return plain
for nm, kind in (('bus_traces', 'sat trace'), ('bus_impossible', 'unsat trace')):
    runs = runs_of(nm, kind)
    with open(f"{sys.argv[1]}/{nm}.list", 'w') as lst:
        for c in runs:
            i = c.splitlines()[0].lstrip('# ')   # a run is known by its name
            open(f"{sys.argv[1]}/{nm}_{i}.pyv", 'w').write(base + '\n' + EXTRA[nm] + '\n' + c + '\n')
            open(f"{sys.argv[1]}/{nm}_{i}.part", 'w').write('\n' + of_any(c) + '\n')
            lst.write(f"{i}\n")
            if nm == 'bus_traces':
                open(f"{sys.argv[1]}/steps_{i}", 'w').write(' '.join(sorted(set(re.findall(r'^  ([a-z_0-9]+)(?:\(.*\))?$', c, re.M)))) + '\n')
# what forbids each run of bus_impossible: the comment of the run names it in lines "#   guard: step__gN" (the N-th
# condition of the step, counted as bus_sweep.py counts them: the conjuncts that set no cell), "#   free: step cell"
# (the step sets the cell as it likes) and "#   init: fact" (a line `init fact` of the model). All of them are taken
# out of the model at once, and the run, asked as a reachable one, must be found on what is left
TOP_LEVEL = 0
def split_top(body):
    # the conjuncts of a step body that are not inside brackets, as bus_sweep.py splits them
    parts, depth, current = [], TOP_LEVEL, ''
    for char in body:
        if char == '(': depth += 1
        if char == ')': depth -= 1
        if char == '&' and depth == TOP_LEVEL:
            parts.append(current.strip()); current = ''
        else: current += char
    parts.append(current.strip()); return parts
GUARD, FREE_CELL = 'guard', 'free'
def unguarded(run):
    title = run.splitlines()[0]
    named = re.findall(r'^#   (?P<kind>guard|free|init): (?P<what>.+)$', run, re.M)
    assert named, ('bus_impossible', title, 'names nothing that forbids it')
    text, removed, per_step = base, [], {}
    for kind, what in named:
        what = what.strip()
        if kind == 'init':
            line = '\ninit ' + what + '\n'
            assert text.count(line) == 1, ('bus_impossible', title, 'no line init', what)
            text = text.replace(line, '\n', 1); removed.append('the fact of the start: ' + what)
        elif kind == GUARD:
            found = re.fullmatch(r'(?P<step>[a-z_0-9]+)__g(?P<number>[0-9]+)', what)
            assert found, ('bus_impossible', title, 'not a guard', what)
            per_step.setdefault(found['step'], []).append((GUARD, int(found['number'])))
        else:
            found = re.fullmatch(r'(?P<step>[a-z_0-9]+) (?P<cell>[a-z_0-9]+)', what)
            assert found, ('bus_impossible', title, 'not a step and a cell', what)
            per_step.setdefault(found['step'], []).append((FREE_CELL, found['cell']))
    for step, wanted in per_step.items():
        found = re.search(r'^transition %s\((?P<params>.*?)\)\n  modifies (?P<cells>.*?)\n(?P<body>(?:  .*\n)+)' % step,
                          text, re.M)
        assert found, ('bus_impossible', title, 'no step', step)
        kept, guard_number = [], 0
        for part in split_top(found['body']):
            if 'new(' not in part:
                guard_number += 1
                if (GUARD, guard_number) in wanted:
                    wanted.remove((GUARD, guard_number))
                    removed.append('the condition of %s: %s' % (step, ' '.join(part.split()))); continue
            else:
                update = re.match(r'\(?new\((?P<cell>\w+)', part)
                if update and (FREE_CELL, update['cell']) in wanted:
                    # the cell is left free: mypyvy takes a cell the step names and does not set as a mistake, so it
                    # is named in a formula that always holds
                    wanted.remove((FREE_CELL, update['cell'])); removed.append('the change of %s in %s' % (update['cell'], step))
                    cell = re.match(r'\(?new\((?P<term>\w+(?:\([^()]*\))?)\)\s*(<->|=)', part)['term']
                    relation = part.lstrip('(').startswith('new(%s) <->' % cell)
                    kept.append(('(new(%s) <-> new(%s))' if relation else 'new(%s) = new(%s)') % (cell, cell)); continue
            kept.append(part)
        assert not wanted, ('bus_impossible', title, 'not in the step', step, wanted)
        text = (text[:found.start()] + 'transition %s(%s)\n  modifies %s\n  %s\n' % (step, found['params'], found['cells'],
                ' &\n  '.join(kept)) + text[found.end():])
    return text, ' and '.join(removed)
with open(f"{sys.argv[1]}/unguard.list", 'w') as lst:
    for run in runs_of('bus_impossible', 'unsat trace'):
        name = run.splitlines()[0].lstrip('# ')
        text, removed = unguarded(run)
        open(f"{sys.argv[1]}/unguard_{name}.pyv", 'w').write(text + '\n' + re.sub(r'^unsat trace', 'sat trace', run, flags=re.M) + '\n')
        open(f"{sys.argv[1]}/unguard_{name}.txt", 'w').write(removed + '\n')
        lst.write(f"{name}\n")
with open(f"{sys.argv[1]}/swrun.list", 'w') as lst:
    for c in runs_of('bus_sweep_runs', 'sat trace'):
        n, p = c.splitlines()[0].lstrip('# ').split()
        open(f"{sys.argv[1]}/swrun_{n}.pyv", 'w').write(base + '\n' + c + '\n')
        open(f"{sys.argv[1]}/swrun_{n}.part", 'w').write('\n' + c + '\n')
        lst.write(f"{n} {p}\n")
P
[ $? = 0 ] || bad "splitting the runs"; made $T/bus_traces.list; made $T/bus_impossible.list; made $T/unguard.list
python3 bus_live.py $T > $T/live.list || bad "bus_live.py"; made $T/live.list
# the two stop flags and the stop guard in every step of a device, as bus_flags.py writes and checks them, and the
# axioms in the steps their tables name
python3 bus_flags.py > $T/flags.out || bad "bus_flags.py: $(tail -n 1 $T/flags.out)"
python3 bus_axioms.py > $T/axioms.out || bad "bus_axioms.py: $(tail -n 1 $T/axioms.out)"
python3 bus_mutants.py $T > $T/mut.list || bad "bus_mutants.py"; made $T/mut.list; made $T/alarm.list
python3 bus_mutant_traces.py $T > $T/harm.list || bad "bus_mutant_traces.py"; made $T/harm.list
mkdir $T/sw; python3 bus_sweep.py $T/sw > $T/sw.list || bad "bus_sweep.py"; made $T/sw.list
# a single removal that gives the same model as a removal written by hand (the two texts are equal once comments
# and runs of blanks read as one blank) is not asked a second time: its line follows from the line of that removal
python3 - "$T" > $T/same.list <<'P'
import re, sys, hashlib
T = sys.argv[1]
def model(f): return hashlib.sha256(re.sub(r'\s+', ' ', re.sub(r'#.*', '', open(f).read())).strip().encode()).hexdigest()
hand = {}
for n in sorted(set(l.split()[0] for l in open(T + '/mut.list'))): hand.setdefault(model(f'{T}/mut_{n}.pyv'), n)
for s in open(T + '/sw.list').read().split():
    n = hand.get(model(f'{T}/sw/{s}.pyv'))
    if n: print(s, n)
P
[ $? = 0 ] || bad "comparing the removals"
# every property with the names it speaks of
python3 - > $T/mentions <<'P'
import re
for m in re.finditer(r'^(?:safety|invariant) \[([a-z_0-9]+)\](.*(?:\n[ \t]+\S.*)*)', open('bus.pyv').read(), re.M):
    print(m.group(1), ' '.join(sorted(set(re.findall(r'[a-z_][a-z_0-9]*', m.group(2))))))
P
[ $? = 0 ] || bad "listing the properties"; made $T/mentions
while read n p; do
  grep -q "^$n\$" $T/sw.list || bad "bus_sweep_runs.pyv.part names $n, which is not a single removal"
  grep -q "^$p " $T/mentions || bad "bus_sweep_runs.pyv.part names $p, which is not a property"
done < $T/swrun.list

# the questions of the proof: the initial state, and every step, a long one in cases
python3 bus_cases.py $T > $T/proof.list || bad "bus_cases.py"; made $T/proof.list
[ "$(cut -d' ' -f1 $T/proof.list | uniq)" = "$(grep -o '^transition [a-z_0-9]*' bus.pyv | cut -d' ' -f2)" ] || bad "bus_cases.py leaves out a step"
solvers="z3${CVC4:+ cvc4}"

# Every check but two kinds needs no answer of another one, so all of them wait in one queue, and no thread stands idle
# while the last long check of a kind ends. After the queue: that a step can be taken, which is read from the
# reachable runs found, and the single removals that give the same model as a removal written by hand. The reachable
# runs start first: they take longest. After them come the two single removals that take longest.
LONG_REMOVALS="take_state__u_next_t take_state__u_threshold_t"
for n in $LONG_REMOVALS; do grep -qx "$n" $T/sw.list || bad "there is no single removal $n"; done
printf 'single %s\n' $LONG_REMOVALS > $T/first.list
# a single removal with a run named for it keeps its own check
cut -d' ' -f1 $T/swrun.list > $T/swrun.names
awk 'NR == FNR { r[$1]; next } !($1 in r)' $T/swrun.names $T/same.list > $T/twin.list
cut -d' ' -f1 $T/twin.list > $T/twin.names
{ sed 's/^/reachable /' $T/bus_traces.list; cat $T/first.list
  for sv in $solvers; do echo "start $sv"; sed "s/^/step $sv /" $T/proof.list; done
  sed 's/^/impossible /' $T/bus_impossible.list; sed 's/^/unguarded /' $T/unguard.list; echo control
  sed 's/^/removal /' $T/mut.list; sed 's/^/harm /' $T/harm.list; sed 's/^/alarm /' $T/alarm.list; grep -vxFf $T/twin.names $T/sw.list | sed 's/^/single /' | grep -vxFf $T/first.list; } > $T/queue
{ sed 's/^/fire /' $T/live.list; sed 's/^/twin /' $T/twin.list; } > $T/after
_begun=$(date +%s); run $T/queue
sort $T/taken.list > $T/taken.sorted
run $T/after; _ended=$(date +%s)

# the proof: every question passed; its obligations are those of the initial state, once, and of every step
proved=; parts=$(wc -l < $T/proof.list | tr -d ' '); n=$(cut -d' ' -f1 $T/proof.list | uniq | wc -l | tr -d ' ')
for sv in $solvers; do
  ok=$(grep -c "^PASS proof step [a-z_0-9, ]* ($sv):" $T/all.out)
  if [ "$ok" = "$parts" ] && grep -q "^PASS proof initial state ($sv):" $T/all.out; then
    k=$(grep "^PASS proof [a-z_0-9, ]* ($sv):" $T/all.out | grep -o '[0-9]* obligations' | awk '{t += $1} END {print t}')
    if [ "$sv" = z3 ]; then w=; else w=", second solver ($($CVC4/cvc4 --version | head -n 1 | grep -o 'CVC4 version [0-9.]*'))"; fi
    echo "PASS proof of the whole model$w: $k obligations, the initial state and $n steps in $parts questions" | tee -a $T/all.out; proved="${proved:+$proved }$sv"
  else bad "proof ($sv): $((parts - ok)) of $parts questions about a step not proved, or the initial state"; fi
done
# with the whole proof from every solver asked, each property is proved
if [ "$proved" = "$solvers" ]; then
  sed -n 's/^safety \[\([a-z_]*\)\].*/\1/p' bus.pyv | while read p; do echo "PASS property $p $(says $p)"; done | tee -a $T/all.out
fi

# every `safety` line of the model has at least one removal that breaks it
for p in $(grep -o '^safety \[[a-z_0-9]*\]' bus.pyv | sed 's/.*\[\(.*\)\]/\1/'); do
  grep -q " $p\$" $T/mut.list || bad "no removal is named for the property $p"
done
# every listed removal exists
grep -v '^#' bus_sweep_expected.txt | while read n rest; do grep -q "^$n\$" $T/sw.list || bad "listed removal $n does not exist"; done
# every check gave its line
# (the lines of the whole proof and of the properties are not lines of a check and do not count)
want=$(cat $T/queue $T/after | wc -l | tr -d ' '); got=$(grep '^\(PASS\|FAIL\) ' $T/all.out | grep -vc '^PASS \(proof of the whole model\|property\) ')
[ "$got" -ge "$want" ] || bad "$want checks were started and only $got gave an answer"
# every line that speaks of a property or of a run says where the goals say it
grep '^\(PASS\|FAIL\) \(property\|reachable\|impossible\|breakage\|run\|alarm\) ' $T/all.out |
  grep -v '(\(helps [a-z_]*, \)\{0,1\}\(goal\|axiom\|life cycle\|System Components\|Attacker\|Residual risk\|Outside\)' > $T/nowhere
[ ! -s $T/nowhere ] || bad "$(wc -l < $T/nowhere | tr -d ' ') lines name no place in the goals: $(head -n 1 $T/nowhere)"
[ -z "$TIMES_OUT" ] || cp $T/times.out "$TIMES_OUT"
[ ! -s $T/second.list ] || echo "runs answered by the second solver before the first: $(sort -u $T/second.list | wc -l | tr -d ' ')"
[ ! -s $T/alone.list ] || echo "steps of the proof where the first solver was asked some properties one at a time: $(sort -u $T/alone.list | wc -l | tr -d ' '): $(sort -u $T/alone.list | tr '\n' ' ')"
_alone=$(grep '^[0-9]* property ' $T/times.out | cut -d' ' -f7 | sort -n | uniq -c | awk '{ printf " seed %s %d,", $2, $1 }')
[ -z "$_alone" ] || echo "properties asked one at a time, by the seed whose answer was taken:${_alone%,}"
[ ! -s $T/second.ask ] || echo "variants of the model answered by the second solver before the first: $(sort -u $T/second.ask | wc -l | tr -d ' '): $(sort -u $T/second.ask | tr '\n' ' ')"
# the seconds of the proof of each step under each solver, added up over its cases, the longest first
echo "time  of the proof by steps, in seconds: Z3${CVC4:+, CVC4}, the step"
awk -v two="$CVC4" '$2 == "start" { step = "initial state" } $2 == "step" { step = $4; if ($5 != "") cases[step " " $3]++ }
  $2 == "start" || $2 == "step" { spent[step " " $3] += $1; total[step] += $1 }
  END { for (step in total) printf "%d %6d %s%s%s\n", total[step], spent[step " z3"], (two == "" ? "" : sprintf("%6d ", spent[step " cvc4"])),
    step, (cases[step " z3"] ? " (" cases[step " z3"] " cases)" : "") }' $T/times.out | sort -k1,1nr -k4 | cut -d' ' -f2-
# the seconds of the checks by parts: added up over the checks, which run beside each other, and by the clock
part() { awk -v k="^($1)\$" '$2 ~ k { t += $1; n++ } END { printf "%d s in %d checks", t, n }' $T/times.out; }
echo "time  proof $(part 'start|step'); runs $(part 'reachable|impossible|control'); breakages $(part 'unguarded|removal|harm|alarm|single|twin|fire')"
echo "time  by the clock: $((_ended - _begun)) s"
echo "checks: $(cat $T/proof.list $T/live.list $T/bus_traces.list $T/bus_impossible.list $T/unguard.list $T/mut.list $T/harm.list $T/alarm.list $T/sw.list | wc -l | tr -d ' ') (the steps of the proof once), the initial state and the control"
# every question on a run and on a breakage was answered by one of the two solvers: the result by these first answers is
# printed, and the other solver is then asked the same questions
if [ -n "$CVC4" ]; then
  k=$(grep -c '^FAIL' $T/all.out)
  if [ $k = 0 ]; then echo "result by the first answer of either solver: every check passes"
  else echo "result by the first answer of either solver: $k failed"; grep '^FAIL' $T/all.out | sed 's/^FAIL/failed/'; fi
  trap : INT TERM; _asked=$(date +%s)   # stopped by hand, `bus_other.py` prints its table and the check ends
  TRACE=$R VERIFY=$V EARLIER=${TIMES:+$TIMES.other} python3 bus_other.py $T $J "$CVC4" "$FULL" ${TIMES_OUT:+"$TIMES_OUT.other"}; r=$?
  echo "time  second answers: $(( $(date +%s) - _asked )) s by the clock"
  [ $r != 130 ] || { echo "STOPPED: not every question has an answer of both solvers"; exit $r; }
  if [ -s $T/other.fail ]; then cat $T/other.fail >> $T/all.out; elif [ $r != 0 ]; then bad "bus_other.py"
  else echo "result by both solvers, each by itself: the same answer on every question"; fi
fi
if grep -q '^FAIL' $T/all.out; then echo "SOME FAILED: $(grep -c '^FAIL' $T/all.out)"; grep '^FAIL' $T/all.out; exit 1; fi
echo "ALL PASS"
