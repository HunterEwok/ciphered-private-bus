#!/bin/sh
# Whole check of bus.pyv: the proof for any size, and checks that the proof is not empty.
# usage: MYPYVY=/path/to/mypyvy sh check_bus.sh     (one PASS/FAIL line per check; no time limits)
# Needs python3 with z3-solver, typing_extensions, networkx; mypyvy from https://github.com/wilcoxjay/mypyvy
M=${MYPYVY:-/tmp/mypyvy}; T=$(mktemp -d); fail=0
V="python3 $M/src/mypyvy.py verify --no-print-counterexample --no-exit-on-error --no-minimize-models"
X="python3 $M/src/mypyvy.py trace --no-minimize-models"
found() { $X "$1" 2>&1 | tail -n 1 | grep -q "checked 1 traces and found 0 errors"; }
echo "file  $(sha256sum bus.pyv | cut -d' ' -f1)  bus.pyv"
# the hash of the model itself: comments and blank lines do not count
echo "model $(sed -e 's/#.*$//' -e 's/[[:space:]]*$//' bus.pyv | grep -v '^$' | sha256sum | cut -d' ' -f1)  bus.pyv without comments"

# 1. the proof
$V bus.pyv > $T/proof.out 2>&1
if tail -n 1 $T/proof.out | grep -q "all ok!"; then echo "PASS proof: $(grep -c '\.\.\. ok' $T/proof.out) obligations"; else echo "FAIL proof"; fail=1; fi

# 2. every transition can be taken from a state where all invariants hold
python3 bus_live.py $T > $T/live.list
while read n; do
  if $V --check-transition $n --check-invariant never_fired $T/live_$n.pyv 2>&1 | grep -q "invariant never_fired is not preserved by transition $n"; then echo "PASS can fire: $n"; else echo "FAIL cannot fire: $n"; fail=1; fi
done < $T/live.list

# 3. the expected situations are reachable (one file per situation)
python3 - "$T" <<'P' > $T/wit.list
import re, sys
base = open('bus.pyv').read(); part = open('bus_traces.pyv.part').read()
runs = [c for c in re.split(r'\n(?=# \S)', part.strip()) if 'sat trace' in c]
for i, c in enumerate(runs, 1):
    open(f"{sys.argv[1]}/wit_{i}.pyv", 'w').write(base + '\n' + c + '\n')
    print(i, c.split('\n')[0].lstrip('# '))
P
while read i what; do
  if found $T/wit_$i.pyv; then echo "PASS reachable: $what"; else echo "FAIL not reachable: $what"; fail=1; fi
done < $T/wit.list
# control of the search itself: a situation that must be impossible is reported as such
{ cat bus.pyv; printf '\nsat trace {\n  owner_decide\n  join\n  learn\n  recv_g_der\n  assert exists K, L. acc_g(K, L)\n}\n'; } > $T/neg.pyv
if $X $T/neg.pyv 2>&1 | grep -q "trace declared sat but was unsat"; then echo "PASS control: a greeting nobody sent is not accepted"; else echo "FAIL control: the search accepts an impossible run"; fail=1; fi

# 4. every rule removal breaks the proof, on the property the rule is there for
python3 bus_mutants.py $T > $T/mut.list
python3 bus_mutant_traces.py $T > $T/harm.list
while read n p; do
  $V $T/mut_$n.pyv > $T/mut_$n.out 2>&1
  if grep -q "invariant $p is not preserved" $T/mut_$n.out; then echo "PASS removal $n breaks $p (proof fails on it)"
  elif grep -q "^$n $p\$" $T/harm.list && grep -q "is not preserved" $T/mut_$n.out; then
    if found $T/harm_$n.pyv; then echo "PASS removal $n breaks $p (proof fails, run violating it found)"; else echo "FAIL removal $n: no run violating $p"; fail=1; fi
  else echo "FAIL removal $n does not break $p"; fail=1; fi
done < $T/mut.list
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
