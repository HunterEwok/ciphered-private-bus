#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

# Whole check of keys.spthy: every lemma holds on the model, each variant with one defect falsifies the
# lemma named for it in the header of the model, and each variant that drops one of two lines keeps the
# lemma named for it there.
# usage: TAMARIN=/path/to/dir JOBS=4 CORES=4 MEM=8G sh check_keys.sh
# One PASS/FAIL line per check, printed as the check ends, with the seconds it took; the last line is ALL PASS
# or SOME FAILED.
# TAMARIN is a folder with tamarin-prover 1.12.0 and maude 3.5.1; it is put first on PATH.
# JOBS is the number of checks run at the same time (default 1), CORES the cores of one prover (default 2),
# MEM the largest heap of one prover (default: no limit). A check that ends with no answer under MEM is asked
# again after the others with the heap MEM2 (default: no limit), JOBS2 such checks at the same time (default 1);
# no answer there is a FAIL.
# Every check is a separate run of the prover, so the number of jobs and their order do not change any answer.
# TIMES=/path/to/file names the output of an earlier run of this check: the checks are then started from the
# longest to the shortest by the seconds printed there (longest processing time first: the long checks do not
# end alone after the others), and a check that file gives no time for is started before them.
PATH=${TAMARIN:-/tmp/tam}:$PATH; LANG=C.UTF-8; export PATH LANG
J=${JOBS:-1}

one() {   # $1 = lemma or "wellformed", $2 = variant or "model", $3 = "keeps" for a variant that must keep the lemma
  l=$1; v=$2; d=""; [ "$v" = model ] || d="-D$v"
  t0=$(date +%s)
  if [ "$l" = wellformed ]; then
    if tamarin-prover keys.spthy --derivcheck-timeout=0 $d 2> /dev/null | grep -q "All wellformedness checks were successful"; then echo "PASS well-formed: $v, $(($(date +%s) - t0)) s"; else echo "FAIL not well-formed: $v"; fi
    return
  fi
  if [ "$l" = derivations ]; then
    # the prover names every rule that takes a key out of a message by its form; the header of the model states them
    r=$(tamarin-prover keys.spthy --derivcheck-timeout=${DERIV:-86400} 2> /dev/null | sed -n '/^Message Derivation Checks/,/^\*\//p' | grep '^Rule ' | sed 's/^Rule \([A-Za-z]*\).*/\1/' | sort | tr '\n' ' ')
    if [ "$r" = "BootstrapAnswerHost BootstrapAnswerNew LearnState Move MoveHost PassEpoch TakeRemoved " ]; then echo "PASS derivations: the rules that match a key by its form are the seven stated in the model, $(($(date +%s) - t0)) s"; else echo "FAIL derivations: the rules named are: ${r:-none, or no answer}"; fi
    return
  fi
  tamarin-prover keys.spthy --derivcheck-timeout=0 --prove="$l" $d +RTS -N${CORES:-2} ${MEM:+-M$MEM} -RTS > $T/$v.$l.out 2>&1
  sec=$(($(date +%s) - t0)); r=$(grep -E "^  $l \(" $T/$v.$l.out | sed 's/^ *//'); [ -z "$r" ] || r="$r, $sec s"
  # no blank at the end of the line: xargs -L joins a line that ends with one to the next line
  if [ -z "$r" ] && [ -n "$MEM" ] && [ -z "$AGAIN" ]; then echo "$l $v${3:+ $3}" >> $T/again; return; fi
  if [ "$v" = model ]; then
    case "$r" in *": verified"*) echo "PASS lemma $r";; *) echo "FAIL lemma $l: ${r:-no answer after $sec s}";; esac
  elif [ "$3" = keeps ]; then
    case "$r" in *": verified"*) echo "PASS variant $v keeps $r";; *) echo "FAIL variant $v does not keep $l: ${r:-no answer after $sec s}";; esac
  else
    case "$r" in *": falsified"*) echo "PASS variant $v breaks $r";; *) echo "FAIL variant $v does not break $l: ${r:-no answer after $sec s}";; esac
  fi
}
if [ "$1" = one ]; then T=$CHECK_KEYS_DIR; shift; one "$@"; exit 0; fi

T=$(mktemp -d); CHECK_KEYS_DIR=$T; export CHECK_KEYS_DIR CORES MEM; unset AGAIN
bad() { echo "FAIL $1" | tee -a $T/all.out; }
: > $T/all.out
echo "file  $(sha256sum keys.spthy | cut -d' ' -f1)  keys.spthy"
echo "tool  $(tamarin-prover --version 2>/dev/null | grep -o 'tamarin-prover [0-9.]*' | head -n 1), jobs $J"

# 1. the model and every variant pass the well-formedness checks of the prover; the check of what a rule can
#    derive from its premises is made once, on the model, and names only the rules stated there
grep -E '^ \*   [A-Z_0-9]+ .*-> [a-z_0-9]+$' keys.spthy | sed -E 's/^ \*   ([A-Z_0-9]+) .*-> ([a-z_0-9]+)$/\2 \1/' > $T/variants
[ -s $T/variants ] || bad "no variants found"
grep -E '^ \*   [A-Z_0-9]+ .* keeps [a-z_0-9]+$' keys.spthy | sed -E 's/^ \*   ([A-Z_0-9]+) .* keeps ([a-z_0-9]+)$/\2 \1 keeps/' > $T/kept
[ -s $T/kept ] || bad "no variants that keep a lemma found"
{ echo model; cat $T/variants $T/kept | cut -d' ' -f2 | sort -u; } | sed 's/^/wellformed /' > $T/wf
echo "derivations model" >> $T/wf
# every variant the model can be built with is listed in its header
for v in $(grep '^#ifdef' keys.spthy | grep -oE '[A-Z][A-Z_0-9]+' | sort -u); do
  cat $T/variants $T/kept | cut -d' ' -f2 | grep -qx "$v" || bad "the variant $v is in the model and not in the list of its header"
done
# and every variant of that list is one the model can be built with: a misspelt name would check the model itself
for v in $(cat $T/variants $T/kept | cut -d' ' -f2 | sort -u); do
  grep '^#ifdef' keys.spthy | grep -qw "$v" || bad "the variant $v is in the list of the header and not in the model"
done
# every step a host takes in a bootstrapping exchange carries the note `Hosts`: the restrictions on a host that holds the
# group closure of its group, or has moved, speak of that note, so a step without it would be left to such a host. The
# steps are the rules that write or read the record a host keeps of a bootstrapping code (`CodeHost`).
awk 'function flush() { if (b ~ /CodeHost\(/) { n = b; sub(/^rule /, "", n); sub(/:.*/, "", n); print n, (b ~ /Hosts\(/ ? "noted" : "bare") } b = "" }
     /^rule / { flush(); b = $0 "\n"; next }
     /^[ \t]*$/ { flush(); next }
     b != "" { l = $0; sub(/\/\/.*/, "", l); b = b l "\n" }
     END { flush() }' keys.spthy > $T/hosts
[ -s $T/hosts ] || bad "no step of a host in a bootstrapping exchange found"
for r in $(grep ' bare$' $T/hosts | cut -d' ' -f1); do bad "the rule $r is a step of a host in a bootstrapping exchange and carries no note Hosts"; done

# 2. every lemma of the model is verified (an `exists-trace` lemma by a run the prover builds),
# 3. each variant with one defect falsifies its lemma,
# 4. each variant that drops one of two lines keeps its lemma
grep -o '^lemma [a-z_0-9]*' keys.spthy | cut -d' ' -f2 | awk '!seen[$0]++' | sed 's/$/ model/' > $T/lemmas
[ -s $T/lemmas ] || bad "no lemmas found"
# the runs to be built go last: they are the longest checks and must not hold the places of the others
{ cat $T/wf; grep -v '^executable_' $T/lemmas; cat $T/variants $T/kept; grep '^executable_' $T/lemmas; } > $T/jobs
if [ -n "$TIMES" ]; then
  [ -s "$TIMES" ] || bad "no times in $TIMES"
  # the seconds of each check in the earlier output; a check with none there counts as the longest
  awk 'NR == FNR {
         if (!match($0, /, [0-9]+ s$/)) next
         s = substr($0, RSTART + 2, RLENGTH - 4)
         if (match($0, /PASS lemma [a-z_0-9]+ /)) { split(substr($0, RSTART, RLENGTH), a, " "); t[a[3] " model"] = s }
         else if (match($0, /PASS variant [A-Z_0-9]+ (breaks|keeps) [a-z_0-9]+ /)) {
           split(substr($0, RSTART, RLENGTH), a, " "); k = a[5] " " a[3]; if (a[4] == "keeps") k = k " keeps"; t[k] = s }
         else if (match($0, /PASS well-formed: [A-Za-z_0-9]+,/)) { split(substr($0, RSTART, RLENGTH - 1), a, " "); t["wellformed " a[3]] = s }
         else if ($0 ~ /PASS derivations:/) t["derivations model"] = s
         next }
       { print (($0 in t) ? t[$0] : 99999999), $0 }' "$TIMES" $T/jobs | sort -s -k1,1nr | cut -d' ' -f2- > $T/jobs.by_time
  if [ "$(sort $T/jobs.by_time | cksum)" = "$(sort $T/jobs | cksum)" ]; then mv $T/jobs.by_time $T/jobs; else bad "ordering the checks by $TIMES"; fi
fi
xargs -P $J -L 1 sh "$0" one < $T/jobs | tee -a $T/all.out
# the checks with no answer under MEM, JOBS2 at a time (default 1) with the heap MEM2
if [ -s $T/again ]; then
  echo "asked again with a larger heap: $(wc -l < $T/again | tr -d ' '): $(cut -d' ' -f1,2 $T/again | tr '\n' ';')"
  AGAIN=1; MEM=$MEM2; export AGAIN MEM
  xargs -P ${JOBS2:-1} -L 1 sh "$0" one < $T/again | tee -a $T/all.out
fi

# every lemma that is not a run to be built is named by at least one variant
for l in $(cut -d' ' -f1 $T/lemmas); do
  case $l in executable_*|exception_*) continue;; esac
  grep -q "^$l " $T/variants || bad "no variant is named for the lemma $l"
done
want=$(wc -l < $T/jobs | tr -d ' '); got=$(grep -c '^\(PASS\|FAIL\) ' $T/all.out)
[ "$got" -ge "$want" ] || bad "$want checks were started and only $got gave an answer"
echo "checks: $(wc -l < $T/lemmas | tr -d ' ') lemmas, $(wc -l < $T/variants | tr -d ' ') variants that break a lemma, $(wc -l < $T/kept | tr -d ' ') that keep one, the well-formedness of each, and the derivations of the model"
if grep -q '^FAIL' $T/all.out; then echo "SOME FAILED: $(grep -c '^FAIL' $T/all.out)"; grep '^FAIL' $T/all.out; exit 1; fi
echo "ALL PASS"
