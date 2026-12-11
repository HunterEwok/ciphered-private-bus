#!/bin/sh
# Proof of star.pyv for any size, its witnesses, and its mutants. usage: MYPYVY=/path/to/mypyvy sh check.sh
M=${MYPYVY:-/tmp/mypyvy}; T=$(mktemp -d); fail=0
sha256sum star.pyv
python3 $M/src/mypyvy.py verify star.pyv | tail -1 | grep -q "all ok!" && echo "PASS proof: every invariant holds at init and is preserved by every transition" || { echo "FAIL proof"; fail=1; }
python3 $M/src/mypyvy.py trace star.pyv | tail -1 | grep -q "found 0 errors" && echo "PASS witnesses reachable" || { echo "FAIL witnesses"; fail=1; }
python3 mutants.py $T | while read name prop; do
  if python3 $M/src/mypyvy.py verify $T/mut_$name.pyv 2>&1 | grep -q "invariant $prop is not preserved"; then echo "PASS mutant $name breaks $prop"; else echo "FAIL mutant $name does not break $prop"; fi
done
exit $fail
