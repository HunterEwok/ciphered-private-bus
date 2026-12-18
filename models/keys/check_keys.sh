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
# LONG_JOBS (default JOBS), with TIMES: at most this many long checks run at the same time, the other places go to
# the short ones. A check is long when that file gives it LONG_SECONDS or more (default 300), or no time. The long
# checks each hold a large heap, so with all of them started first the heaps of one wave together could exceed the
# memory of the machine.
# A variant that must falsify its lemma, and a lemma that is a run to be built (exists-trace), is searched with
# NO_PIPE_END, the model without its runs that end a pipe (the rule EndPipe left out), unless the check is about
# the pipe: a run found so is a run of the model. A lemma of the model that holds in all runs, a variant that
# keeps a lemma and a lemma that names the end of a pipe are never checked with it; each line of the output says
# when a check was. If the flag is not as this script expects, no check gets it.
PATH=${TAMARIN:-/tmp/tam}:$PATH; LANG=C.UTF-8; export PATH LANG
SEARCH_FLAG=NO_PIPE_END; PIPE_WORDS='PipeEnded|PipeErased|PipeOnce|EndPipe'
J=${JOBS:-1}
LONG_JOBS=${LONG_JOBS:-$J}
LONG_SECONDS=${LONG_SECONDS:-300}

one() {   # $1 = lemma or "wellformed", $2 = variant or "model", $3 = "keeps" for a variant that must keep the lemma
  l=$1; v=$2; d=""; [ "$v" = model ] || d="-D$v"; np=""
  if [ "$l" != wellformed ] && [ "$l" != derivations ] && grep -qx "$l $v" $T/nopipe; then
    [ "$3" = keeps ] && { echo "FAIL variant $v keeps $l: it would be checked with $SEARCH_FLAG"; return; }
    d="$d -D$SEARCH_FLAG"; np=", searched without the end of a pipe"
  fi
  t0=$(date +%s)
  if [ "$l" = wellformed ]; then
    if tamarin-prover keys.spthy --derivcheck-timeout=0 $d 2> /dev/null | grep -q "All wellformedness checks were successful"; then echo "PASS well-formed: $v, $(($(date +%s) - t0)) s"; else echo "FAIL not well-formed: $v"; fi
    return
  fi
  if [ "$l" = derivations ]; then
    # the prover names every rule that takes a key out of a message by its form; the header of the model states them.
    # The answer is read from the output of the prover: it ends with exit code 0 also when the check runs out of
    # time, so the line that says so is a failure of its own, and a list with no rule is one too
    tamarin-prover keys.spthy --derivcheck-timeout=${DERIV:-86400} > $T/derivations.out 2>&1; rc=$?
    sec=$(($(date +%s) - t0))
    r=$(sed -n '/^Message Derivation Checks/,/^\*\//p' $T/derivations.out | grep '^Rule ' | sed 's/^Rule \([A-Za-z]*\).*/\1/' | sort | tr '\n' ' ')
    if grep -q 'Derivation checks timed out' $T/derivations.out; then echo "FAIL derivations: no answer: time limit, after $sec s"
    elif [ "$rc" -ne 0 ]; then echo "FAIL derivations: the prover ended with exit code $rc, after $sec s"
    elif [ -z "$r" ]; then echo "FAIL derivations: no rules named, after $sec s"
    elif [ "$r" = "BootstrapAnswerHost BootstrapAnswerHostShort BootstrapAnswerNew BootstrapAnswerNewShort LearnState PassEpoch TakeRemoved " ]; then echo "PASS derivations: the rules that match a key by its form are the seven stated in the model, $sec s"
    else echo "FAIL derivations: the rules named are: $r"; fi
    return
  fi
  tamarin-prover keys.spthy --derivcheck-timeout=0 --prove="$l" $d +RTS -N${CORES:-2} ${MEM:+-M$MEM} -RTS > $T/$v.$l.out 2>&1
  sec=$(($(date +%s) - t0)); r=$(grep -E "^  $l \(" $T/$v.$l.out | sed 's/^ *//'); [ -z "$r" ] || r="$r$np, $sec s"
  # no blank at the end of the line: xargs -L joins a line that ends with one to the next line
  if [ -z "$r" ] && [ -n "$MEM" ] && [ -z "$AGAIN" ]; then echo "$l $v${3:+ $3}" >> $T/again; return; fi
  if [ "$v" = model ]; then
    case "$r" in *": verified"*) echo "PASS lemma $r";; *) echo "FAIL lemma $l: ${r:-no answer$np after $sec s}";; esac
  elif [ "$3" = keeps ]; then
    case "$r" in *": verified"*) echo "PASS variant $v keeps $r";; *) echo "FAIL variant $v does not keep $l: ${r:-no answer$np after $sec s}";; esac
  else
    case "$r" in *": falsified"*) echo "PASS variant $v breaks $r";; *) echo "FAIL variant $v does not break $l: ${r:-no answer$np after $sec s}";; esac
  fi
}
if [ "$1" = one ]; then T=$CHECK_KEYS_DIR; shift; one "$@"; exit 0; fi

T=$(mktemp -d); CHECK_KEYS_DIR=$T; export CHECK_KEYS_DIR CORES MEM; unset AGAIN
bad() { echo "FAIL $1" | tee -a $T/all.out; }
flagbad() { bad "$1"; : > $T/flag.bad; }
: > $T/all.out
echo "file  $(sha256sum keys.spthy | cut -d' ' -f1)  keys.spthy"
echo "tool  $(tamarin-prover --version 2>/dev/null | grep -o 'tamarin-prover [0-9.]*' | head -n 1), jobs $J"

# 1. the model and every variant pass the well-formedness checks of the prover; the check of what a rule can
#    derive from its premises is made once, on the model, and names only the rules stated there
grep -E '^ \*   [A-Z_0-9]+ .*-> [a-z_0-9]+$' keys.spthy | sed -E 's/^ \*   ([A-Z_0-9]+) .*-> ([a-z_0-9]+)$/\2 \1/' > $T/variants
[ -s $T/variants ] || bad "no variants found"
grep -E '^ \*   [A-Z_0-9]+ .* keeps [a-z_0-9]+$' keys.spthy | sed -E 's/^ \*   ([A-Z_0-9]+) .* keeps ([a-z_0-9]+)$/\2 \1 keeps/' > $T/kept
[ -s $T/kept ] || bad "no variants that keep a lemma found"
# every line of the header that begins with the name of a variant is one of the two lists: a line of another form
# would be a variant left unchecked
n=$(grep -cE '^ \*   [A-Z][A-Z_0-9]+ ' keys.spthy); m=$(cat $T/variants $T/kept | wc -l | tr -d ' ')
[ "$n" = "$m" ] || bad "the header has $n lines that name a variant and $m of them are read as a variant and its lemma"
{ echo model; cat $T/variants $T/kept | cut -d' ' -f2 | sort -u; } | sed 's/^/wellformed /' > $T/wf
echo "derivations model" >> $T/wf
echo "wellformed $SEARCH_FLAG" >> $T/wf
# the only directives of the preprocessor are `#ifdef`, `#else` and `#endif`, each at the start of a line: the
# lists below read only those, so a directive of another form would build a variant they do not see
grep -nE '^[[:space:]]*#[[:space:]]*(if|ifdef|ifndef|elif|else|endif|define|undef|include)([^a-z_]|$)' keys.spthy \
  | grep -vE '^[0-9]+:(#ifdef |#else$|#endif$)' > $T/directives
[ -s $T/directives ] && bad "a directive of the preprocessor other than #ifdef, #else or #endif at the start of a line: $(cut -d: -f1 $T/directives | tr '\n' ' ')"
# every variant the model can be built with is listed in its header
for v in $(grep '^#ifdef' keys.spthy | grep -oE '[A-Z][A-Z_0-9]+' | grep -vx "$SEARCH_FLAG" | sort -u); do
  cat $T/variants $T/kept | cut -d' ' -f2 | grep -qx "$v" || bad "the variant $v is in the model and not in the list of its header"
done
# and every variant of that list changes a rule, a macro or a restriction of the model itself, not only the small
# world it is searched in: a misspelt name, or one left only there, would check the model itself
sed '/^\/\/ A variant is searched for its counterexample in a small world/,/^\/\* -/d' keys.spthy | grep -v '^//' | grep -A 1 '^#ifdef' | grep -B 1 -E '^(rule |macros:|restriction )' | grep '^#ifdef' > $T/ifdefs
for v in $(cat $T/variants $T/kept | cut -d' ' -f2 | sort -u); do
  grep -qw "$v" $T/ifdefs || bad "the variant $v is in the list of the header and changes no rule, macro or restriction of the model"
done
# every step a device takes as a member or the host of a group names that group (`Acts`), as its premises say: the
# restrictions on a device that holds the group closure, has moved or was removed speak of that note, so a step
# without it would be left to such a device
python3 keys_acts.py > $T/acts.out 2>&1 || { cat $T/acts.out; bad "the note Acts of a step does not follow its premises (keys_acts.py)"; }
# a variant that keeps a lemma is checked with the lemma alone, and the prover takes every lemma marked `reuse`
# above it as given: each of those must be one the variant is checked to keep as well
for k in $(cut -d' ' -f1,2 $T/kept | tr ' ' ':'); do
  l=${k%%:*}; v=${k#*:}
  tamarin-prover keys.spthy --derivcheck-timeout=0 -D$v 2> /dev/null | grep -E '^lemma [a-z_0-9]+' > $T/order.$v
  grep -qE "^lemma $l[ :]" $T/order.$v || { bad "the variant $v keeps $l, and the model built with it has no such lemma"; continue; }
  for u in $(sed -n "/^lemma $l[ :]/q;p" $T/order.$v | grep -E '^lemma [a-z_0-9]+ \[[^]]*reuse' | cut -d' ' -f2); do
    grep -qx "$u $v keeps" $T/kept || bad "the variant $v keeps $l, and the lemma $u above it is used as given (reuse) and not checked to be kept"
  done
done
# the sources the prover computes for the model leave no message half taken apart: one left over makes every
# search that meets it grow without end, so the checks do not start
tamarin-prover keys.spthy --derivcheck-timeout=0 --precompute-only 2>&1 | grep -q '^Refined sources: .*deconstructions complete' \
  || { bad "partial deconstructions are left in the sources of the model"; exit 1; }

# 2. every lemma of the model is verified (an `exists-trace` lemma by a run the prover builds),
# 3. each variant with one defect falsifies its lemma,
# 4. each variant that drops one of two lines keeps its lemma
grep -o '^lemma [a-z_0-9]*' keys.spthy | cut -d' ' -f2 | awk '!seen[$0]++' | sed 's/$/ model/' > $T/lemmas
[ -s $T/lemmas ] || bad "no lemmas found"
# every lemma begins a line and its name is read: a lemma written in another way would be left unchecked
[ "$(grep -cE '^[[:space:]]*lemma[[:space:]]' keys.spthy)" = "$(grep -cE '^lemma [a-z_0-9]+[ :]' keys.spthy)" ] || bad "a lemma of the model is not written as 'lemma name' at the start of a line"
# the search for a run without the end of a pipe: the flag leaves out the one rule that ends a pipe, the
# restriction that then binds nothing, and the cases of PipeOnce after an end, and nothing else, so it only
# leaves runs out
perl -0777 -pe 's{/\*.*?\*/}{}gs; s{//[^\n]*}{}g' keys.spthy | awk '
  /^(rule|lemma|restriction|macros|builtins|functions|equations|heuristic|tactic|theory|begin|end)([^A-Za-z_0-9]|$)/ { r = "" }
  /^rule [A-Za-z_0-9]+/ { r = $2; sub(/[:[].*/, "", r) }
  r != "" && /PipeEnded\(/ { print r }' | sort | uniq -c | awk '{ print $2 " " $1 }' > $T/pipe.ends
[ "$(cat $T/pipe.ends)" = "EndPipe 1" ] || flagbad "PipeEnded is not an action of exactly one rule, EndPipe"
# every rule begins a line and its name is read: a rule written in another way would not be searched for PipeEnded
[ "$(grep -cE '^[[:space:]]*rule[[:space:]]' keys.spthy)" = "$(grep -cE '^rule [A-Za-z_0-9]+[ :[]' keys.spthy)" ] \
  || flagbad "a rule of the model is not written as 'rule Name' at the start of a line"
[ "$(grep "^#ifdef .*$SEARCH_FLAG" keys.spthy | tr '\n' '|')" = "#ifdef $SEARCH_FLAG|#ifdef not PIPE_KEPT & not $SEARCH_FLAG|#ifdef not $SEARCH_FLAG|" ] \
  || flagbad "$SEARCH_FLAG is not named by exactly its three #ifdef"
blk() { sed -n "/^$1\$/,/^#endif\$/p" keys.spthy | grep -E '^(rule|restriction|lemma) ' | tr '\n' '|'; }
[ "$(blk "#ifdef not $SEARCH_FLAG")" = "rule EndPipe:|" ] || flagbad "the #ifdef not $SEARCH_FLAG holds more than the rule EndPipe"
[ "$(blk "#ifdef not PIPE_KEPT & not $SEARCH_FLAG")" = "restriction PipeErased:|" ] \
  || flagbad "the #ifdef not PIPE_KEPT & not $SEARCH_FLAG holds more than the restriction PipeErased"
# under the flag PipeOnce is its full form without the case of an end between the two steps
sed -n "/^#ifdef $SEARCH_FLAG\$/,/^#endif\$/p" keys.spthy | awk -v c=' | (Ex #e. PipeEnded(A, ekA, B, ekB) @ e & ((#i < #e & #e < #j) | (#j < #e & #e < #i))))' '
  /^#ifdef / { part = 1; next } /^#else$/ { part = 2; next } /^#endif$/ { next }
  part == 1 { one = one $0 "\n" }
  part == 2 { while ((k = index($0, c)) > 0) $0 = substr($0, 1, k - 1) ")" substr($0, k + length(c)); full = full $0 "\n" }
  END { if (one != full || one !~ /^restriction PipeOnce:/) print "DIFFERS" }' | grep -q DIFFERS \
  && flagbad "PipeOnce under $SEARCH_FLAG is not its full form without the case of an end"
# the model checked without the flag: the code, comments left out, with the three blocks of the flag read as off
awk -v f="$SEARCH_FLAG" '$0 == "#ifdef " f { m = 1; next } m == 1 && /^#else$/ { m = 2; next } m == 1 { next }
  m == 2 && /^#endif$/ { m = 0; next } $0 == "#ifdef not " f { m = 3; next } m == 3 && /^#endif$/ { m = 0; next }
  $0 == "#ifdef not PIPE_KEPT & not " f { print "#ifdef not PIPE_KEPT"; next } { print }' keys.spthy > $T/noflag.spthy
echo "model $(perl -0777 -pe 's{/\*.*?\*/}{}gs; s{//[^\n]*}{}g; s{[ \t]+$}{}gm' $T/noflag.spthy | grep -v '^$' | sha256sum | cut -d' ' -f1)  keys.spthy with $SEARCH_FLAG off, comments left out"
# the checks about the pipe keep it: a lemma that names the end of a pipe in any of its forms, and a variant
# whose #ifdef holds a word of the pipe end; no #ifdef stands inside another
awk -v w="$PIPE_WORDS" '/^lemma [a-z_0-9]+/ { n = $2; sub(/[:[].*/, "", n); q = 0; in_lemma = 1 }
  in_lemma { if ($0 ~ w) p[n] = 1; q += gsub(/"/, "\""); if (q >= 2) in_lemma = 0 }
  END { for (n in p) print n }' keys.spthy | sort > $T/pipe.lemmas
awk -v w="$PIPE_WORDS" '/^#ifdef / { if (h != "") { print "NESTED"; exit } h = $0; b = 0; next }
  /^#else$/ { next } /^#endif$/ { if (b) print h; h = ""; next } h != "" && $0 ~ w { b = 1 }' keys.spthy > $T/pipe.ifdefs
grep -q NESTED $T/pipe.ifdefs && flagbad "an #ifdef inside another"
grep -oE '[A-Z][A-Z_0-9]+' $T/pipe.ifdefs | grep -vx "$SEARCH_FLAG" | sort -u > $T/pipe.variants
[ -s $T/pipe.lemmas ] && [ -s $T/pipe.variants ] || flagbad "no check about the pipe found"
grep -E '^lemma [a-z_0-9]+' keys.spthy | awk '{ n = $2; sub(/[:[].*/, "", n); if (!(n in e)) e[n] = 1; if ($0 !~ /: exists-trace$/) e[n] = 0 }
  END { for (n in e) if (e[n]) print n }' | sort > $T/exists
grep -E '^lemma [a-z_0-9]+.*: exists-trace$' keys.spthy | awk '{ n = $2; sub(/[:[].*/, "", n); print n }' | sort -u > $T/anyexists
{ awk 'FILENAME == ARGV[1] { p[$1] = 1; next } FILENAME == ARGV[2] { pv[$1] = 1; next } !($1 in p) && !($2 in pv)' \
    $T/pipe.lemmas $T/pipe.variants $T/variants
  grep -vxFf $T/pipe.lemmas $T/exists | sed 's/$/ model/'; } | sort > $T/nopipe
# the flag goes only to a search for a run: never to a lemma of the model that holds in all runs, nor to a
# variant whose lemma is a run to be built in any of its forms (no run found there is no answer for the model),
# nor to a variant that keeps a lemma
while read l v; do
  if [ "$v" = model ]; then grep -qx "$l" $T/exists || flagbad "$l holds in all runs and would be checked with $SEARCH_FLAG"
  else grep -qx "$l $v" $T/variants || flagbad "$v $l is not a variant that breaks a lemma and would be checked with $SEARCH_FLAG"
    grep -qx "$l" $T/anyexists && flagbad "$l of the variant $v is a run to be built in one of its forms and would be checked with $SEARCH_FLAG"; fi
  grep -q "^$l $v keeps" $T/kept && flagbad "$v keeps $l and would be checked with $SEARCH_FLAG"
  grep -qx "$l" $T/pipe.lemmas && flagbad "$l names the end of a pipe and would be checked with $SEARCH_FLAG"
  [ "$v" = PIPE_KEPT ] && flagbad "PIPE_KEPT would be checked with $SEARCH_FLAG"
done < $T/nopipe
[ -e $T/flag.bad ] && : > $T/nopipe
echo "searched without the end of a pipe: $(wc -l < $T/nopipe | tr -d ' ') checks; about the pipe, searched with it: $(tr '\n' ' ' < $T/pipe.lemmas)and the variants $(tr '\n' ' ' < $T/pipe.variants)"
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
       { print (($0 in t) ? t[$0] : 99999999), $0 }' "$TIMES" $T/jobs | sort -s -k1,1nr > $T/jobs.timed
  cut -d' ' -f2- $T/jobs.timed > $T/jobs.by_time
  if [ "$(sort $T/jobs.by_time | cksum)" = "$(sort $T/jobs | cksum)" ]; then mv $T/jobs.by_time $T/jobs; else bad "ordering the checks by $TIMES"; fi
fi
if [ -n "$TIMES" ] && [ "$LONG_JOBS" -lt "$J" ]; then
  # two queues, each in the order of the times: the long checks LONG_JOBS at a time, the short ones in the other places
  awk -v long="$LONG_SECONDS" '$1 >= long' $T/jobs.timed | cut -d' ' -f2- > $T/jobs.long
  awk -v long="$LONG_SECONDS" '$1 < long' $T/jobs.timed | cut -d' ' -f2- > $T/jobs.short
  [ "$(cat $T/jobs.long $T/jobs.short | sort | cksum)" = "$(sort $T/jobs | cksum)" ] || bad "splitting the checks into long and short ones"
  echo "long checks: $(wc -l < $T/jobs.long | tr -d ' '), $LONG_JOBS at a time; short checks: $(wc -l < $T/jobs.short | tr -d ' '), $((J - LONG_JOBS)) at a time"
  { xargs -P $LONG_JOBS -L 1 sh "$0" one < $T/jobs.long &
    xargs -P $((J - LONG_JOBS)) -L 1 sh "$0" one < $T/jobs.short
    wait; } | tee -a $T/all.out
else
  xargs -P $J -L 1 sh "$0" one < $T/jobs | tee -a $T/all.out
fi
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
want=$(wc -l < $T/jobs | tr -d ' '); got=$(grep -cE '^(PASS|FAIL) ' $T/all.out)
[ "$got" -ge "$want" ] || bad "$want checks were started and only $got gave an answer"
echo "checks: $(wc -l < $T/lemmas | tr -d ' ') lemmas, $(wc -l < $T/variants | tr -d ' ') variants that break a lemma, $(wc -l < $T/kept | tr -d ' ') that keep one, the well-formedness of each, and the derivations of the model"
if grep -q '^FAIL' $T/all.out; then echo "SOME FAILED: $(grep -c '^FAIL' $T/all.out)"; grep '^FAIL' $T/all.out; exit 1; fi
echo "ALL PASS"
