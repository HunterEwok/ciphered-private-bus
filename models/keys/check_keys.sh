#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

# Whole check of keys.spthy: every property and helper holds on the model, every run is built, each variant with
# one defect breaks the lemma named for it in the header of the model, and each variant that drops one of two
# lines keeps the lemma named for it there.
# usage: TAMARIN=/path/to/dir JOBS=4 CORES=4 MEM=8G sh check_keys.sh
# One PASS/FAIL line per check, printed as the check ends: what was checked, its name, the steps of the answer, the
# seconds it took, and in brackets the place of the goals and the statement of the lemma, as keys_names.py reads
# them from the model:
#   PASS property NAME ... (goal 7: ...)          a lemma that holds in all runs
#   PASS helper NAME ... (for NAME: ...)          a lemma that only the proof of others needs
#   PASS run NAME ... (goal 2: ...)               a run that the prover builds
#   PASS breakage NAME ... (goal 7), when ...     a variant that must falsify the lemma, and what it changes
#   PASS holds NAME ... (goal 7), when ...        a variant that must keep the lemma, and what it changes
# After them come the seconds of each part, and the last line is ALL PASS or SOME FAILED (PART PASS with ONLY).
# TAMARIN is a folder with tamarin-prover 1.12.0 and maude 3.5.1, or several with a colon between them; it is
# put first on PATH, and the check does not start without it. A folder that is not the caller's or root's, or that
# its group or anybody may write to, is refused: a program put there would answer in the place of the prover. The
# hash of the prover and of maude is printed beside the hash of the model.
# JOBS is the number of checks run at the same time (default 1), CORES the cores of one prover (default 2),
# MEM the largest heap of one prover (default: no limit). A check that ends with no answer under MEM is asked
# again after the others with the heap MEM2 (default: no limit), JOBS2 such checks at the same time (default 1);
# no answer there is a FAIL.
# Every check is a separate run of the prover, so the number of jobs and their order do not change any answer.
# TIMES=/path/to/file names the output of an earlier run of this check: the checks are then started from the
# longest to the shortest by the seconds printed there (longest processing time first: the long checks do not
# end alone after the others), and a check that file gives no time for is started before them.
# PREPARE_JOBS (default JOBS) is the number of runs of the prover at the same time before the first check: one reads
# the sources of the model, and one for each variant that keeps a lemma reads the order of its lemmas. None proves
# anything, and each step before the checks prints a line when it begins.
# ONLY=/path/to/file names the checks to make, one a line, as `lemma model`, `lemma VARIANT` or `lemma VARIANT keeps`:
# all that stands before the checks is done as in the whole check, the other checks are left out, and the last line
# is PART PASS with the number of checks made, never ALL PASS.
# LONG_JOBS (default JOBS), with TIMES: at most this many long checks run at the same time, the other places go to
# the short ones. A check is long when that file gives it LONG_SECONDS or more (default 300), or no time. The long
# checks each hold a large heap, so with all of them started first the heaps of one wave together could exceed the
# memory of the machine.
# A variant that must break its lemma, and a lemma that is a run to be built (exists-trace), is searched in the model
# without the rules it does not need: with NO_PIPE_END, without the runs that end a pipe (the rule EndPipe left out),
# unless the check is about the pipe, and with NO_GROUP_COPY, without the runs that take a group copy (the rules
# ProveNextKey and TakeCopy left out), unless the check is about the copy. A run found so is a run of the model. A
# lemma of the model that holds in all runs, a variant that keeps a lemma, a lemma that names the end of a pipe or
# the group copy and a variant of it are never checked with that flag; a line of the output ends with what was left
# out. If a flag is not as this script expects, no check gets it.
[ -n "${TAMARIN:-}" ] || { echo "TAMARIN is not set: name the folder of tamarin-prover and maude" >&2; exit 2; }
ROOT_USER=0; SELF=$(id -u)
tool_folder() {   # $1 = a folder of TAMARIN: refused if another user of the machine may change what is in it
  [ -d "$1" ] || { echo "TAMARIN names $1, which is no folder" >&2; exit 2; }
  listing=$(ls -ldLn "$1"); mode=${listing%% *}; owner=$(echo "$listing" | awk '{ print $3 }')
  case $mode in ?????w*|????????w*) echo "TAMARIN names $1, which others may write to ($mode)" >&2; exit 2;; esac
  [ "$owner" = "$SELF" ] || [ "$owner" = "$ROOT_USER" ] || { echo "TAMARIN names $1, which user $owner owns" >&2; exit 2; }
}
tools_ifs=$IFS; IFS=:
for folder in $TAMARIN; do IFS=$tools_ifs; tool_folder "$folder"; done
IFS=$tools_ifs
PATH=$TAMARIN:$PATH; LANG=C.UTF-8; export PATH LANG
PIPE_FLAG=NO_PIPE_END; PIPE_WORDS='PipeEnded|PipeErased|PipeOnce|EndPipe'; PIPE_KEPT=WITHOUT_ERASURE_OF_ENDED_PIPE_KEYS
COPY_FLAG=NO_GROUP_COPY; COPY_WORDS='TookCopy|ProvedNextKey|TakeCopy|ProveNextKey|OwnGroupProved|NextProofSigned|nextproof'
COPY_KEY=WITHOUT_CHECK_OF_NEXT_OWNER_KEY_IN_GROUP_COPY
J=${JOBS:-1}
PREPARE_JOBS=${PREPARE_JOBS:-$J}
LONG_JOBS=${LONG_JOBS:-$J}
LONG_SECONDS=${LONG_SECONDS:-300}

one() {   # $1 = lemma or "wellformed", $2 = variant or "model", $3 = "keeps" for a variant that must keep the lemma
  l=$1; v=$2; d=""; [ "$v" = model ] || d="-D$v"; left=""
  if [ "$l" != wellformed ] && [ "$l" != derivations ]; then
    for f in $PIPE_FLAG $COPY_FLAG; do
      grep -qx "$l $v" $T/search.$f || continue
      [ "$3" = keeps ] && { echo "FAIL holds $l under $v: it would be checked with $f"; return; }
      d="$d -D$f"; [ "$f" = $PIPE_FLAG ] && w="the end of a pipe" || w="the group copy"
      left="${left:+$left and }$w"
    done
    [ -z "$left" ] || left="; searched without $left"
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
    elif [ "$r" = "BootstrapAnswerHost BootstrapAnswerHostShort BootstrapAnswerNew BootstrapAnswerNewShort LearnState PassEpoch TakeOwnerKey TakeRemoved " ]; then echo "PASS derivations: the rules that match a key by its form are the eight stated in the model, $sec s"
    else echo "FAIL derivations: the rules named are: $r"; fi
    return
  fi
  # what the line says of the check: its part, the place of the goals with the statement, and what a variant changes
  what=$(awk -F '\t' -v l="$l" -v v="$v" 'NR == FNR { if ($1 == l) { kind = $2; place = $3; says = $4 } next }
    $1 == l && $2 == v { part = $3 == "keeps" ? "holds" : "breakage"; when = $4 }
    END { if (kind == "helper") place = "for " place
      if (v == "model") print (kind == "exception" ? "run" : kind) "\t (" place ": " says ")"
      else print part "\t (" place "), when " when }' $T/names.lemmas $T/names.variants)
  part=${what%%"$TAB"*}; what=${what#*"$TAB"}
  tamarin-prover keys.spthy --derivcheck-timeout=0 --prove="$l" $d +RTS -N${CORES:-2} ${MEM:+-M$MEM} -RTS > $T/$v.$l.out 2>&1
  sec=$(($(date +%s) - t0)); r=$(grep -E "^  $l \(" $T/$v.$l.out)
  # no blank at the end of the line: xargs -L joins a line that ends with one to the next line
  if [ -z "$r" ] && [ -n "$MEM" ] && [ -z "$AGAIN" ]; then echo "$l $v${3:+ $3}" >> $T/again; return; fi
  want=": verified ("; [ "$part" = breakage ] && want=": falsified "
  case "$r" in
    *"$want"*) echo "PASS $part $l, $(echo "$r" | grep -oE '[0-9]+ steps'), $sec s$what$left";;
    *) [ "$v" = model ] || part="$part under $v of"
      echo "FAIL $part $l: $([ -n "$r" ] && echo "$r" | sed 's/^.*): //' || echo "no answer"), $sec s$what$left";;
  esac
}
TAB=$(printf '\t')
if [ "$1" = one ]; then T=$CHECK_KEYS_DIR; shift; one "$@"; exit 0; fi

T=$(mktemp -d); CHECK_KEYS_DIR=$T; export CHECK_KEYS_DIR CORES MEM; unset AGAIN
bad() { echo "FAIL $1" | tee -a $T/all.out; }
flagbad() { bad "$1"; : > $T/flag.bad; }
: > $T/all.out
echo "file  $(sha256sum keys.spthy | cut -d' ' -f1)  keys.spthy"
echo "tool  $(tamarin-prover --version 2>/dev/null | grep -o 'tamarin-prover [0-9.]*' | head -n 1), jobs $J"
for tool in tamarin-prover maude; do
  found=$(command -v $tool) || { echo "FAIL no $tool is found"; exit 2; }
  echo "tool  $(sha256sum "$found" | cut -d' ' -f1)  $found"
done

# 1. the model and every variant pass the well-formedness checks of the prover; the check of what a rule can
#    derive from its premises is made once, on the model, and names only the rules stated there
# what each lemma states and where the goals ask for it, and the variants of the header with the lemma each breaks or
# keeps: read by keys_names.py, which fails on a lemma with no place in the goals, on a lemma that no variant breaks and
# on a line of the header in another form, that is on every line of this output that could not say what it is about
echo "before the checks, 1 of 3: what each lemma and variant says, against the goals (keys_names.py)"
python3 keys_names.py $T > $T/names.out 2>&1 || { cat $T/names.out; bad "the lemmas and the variants do not say what they are (keys_names.py)"; }
awk -F '\t' '$3 == "breaks" { print $1 " " $2 }' $T/names.variants > $T/variants
[ -s $T/variants ] || bad "no variants found"
awk -F '\t' '$3 == "keeps" { print $1 " " $2 " keeps" }' $T/names.variants > $T/kept
[ -s $T/kept ] || bad "no variants that keep a lemma found"
{ echo model; cat $T/variants $T/kept | cut -d' ' -f2 | sort -u; } | sed 's/^/wellformed /' > $T/wf
echo "derivations model" >> $T/wf
for f in $PIPE_FLAG $COPY_FLAG; do echo "wellformed $f" >> $T/wf; done
# the only directives of the preprocessor are `#ifdef`, `#else` and `#endif`, each at the start of a line: the
# lists below read only those, so a directive of another form would build a variant they do not see
grep -nE '^[[:space:]]*#[[:space:]]*(if|ifdef|ifndef|elif|else|endif|define|undef|include)([^a-z_]|$)' keys.spthy \
  | grep -vE '^[0-9]+:(#ifdef |#else$|#endif$)' > $T/directives
[ -s $T/directives ] && bad "a directive of the preprocessor other than #ifdef, #else or #endif at the start of a line: $(cut -d: -f1 $T/directives | tr '\n' ' ')"
# every variant the model can be built with is listed in its header
for v in $(grep '^#ifdef' keys.spthy | grep -oE '[A-Z][A-Z_0-9]+' | grep -vxE "$PIPE_FLAG|$COPY_FLAG" | sort -u); do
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
echo "before the checks, 2 of 3: the steps of a device in a group (keys_acts.py)"
python3 keys_acts.py > $T/acts.out 2>&1 || { cat $T/acts.out; bad "the note Acts of a step does not follow its premises (keys_acts.py)"; }
# the runs of the prover before the checks, PREPARE_JOBS at the same time: the sources of the model, and the order of
# the lemmas in the model built with each variant that keeps a lemma
cut -d' ' -f2 $T/kept | sort -u > $T/keeping
runs=$(($(wc -l < $T/keeping) + 1))
echo "before the checks, 3 of 3: the sources of the model and the order of its lemmas under each variant that keeps one, $runs runs of the prover, $PREPARE_JOBS at the same time"
: > $T/prepared
prepared() { echo "$1" >> $T/prepared; echo "  read $(grep -nxF "$1" $T/prepared | cut -d: -f1) of $runs: $1"; }
sources() {
  tamarin-prover keys.spthy --derivcheck-timeout=0 --precompute-only 2>&1 | grep '^Refined sources: ' > $T/sources
  prepared "the sources of the model"; }
order() {
  tamarin-prover keys.spthy --derivcheck-timeout=0 "-D$1" 2> /dev/null | grep -E '^lemma [a-z_0-9]+' > "$T/order.$1"
  prepared "$1"; }
sources & started=1
for v in $(cat $T/keeping); do
  [ $((started % PREPARE_JOBS)) -ne 0 ] || wait
  order "$v" & started=$((started + 1))
done
wait
# a variant that keeps a lemma is checked with the lemma alone, and the prover takes every lemma marked `reuse`
# above it as given: each of those must be one the variant is checked to keep as well
for k in $(cut -d' ' -f1,2 $T/kept | tr ' ' ':'); do
  l=${k%%:*}; v=${k#*:}
  grep -qE "^lemma $l[ :]" $T/order.$v || { bad "the variant $v keeps $l, and the model built with it has no such lemma"; continue; }
  for u in $(sed -n "/^lemma $l[ :]/q;p" $T/order.$v | grep -E '^lemma [a-z_0-9]+ \[[^]]*reuse' | cut -d' ' -f2); do
    grep -qx "$u $v keeps" $T/kept || bad "the variant $v keeps $l, and the lemma $u above it is used as given (reuse) and not checked to be kept"
  done
done
# the sources the prover computes for the model leave no message half taken apart: one left over makes every
# search that meets it grow without end, so the checks do not start
grep -q 'deconstructions complete' $T/sources \
  || { bad "partial deconstructions are left in the sources of the model"; exit 1; }

# 2. every lemma of the model is verified (an `exists-trace` lemma by a run the prover builds),
# 3. each variant with one defect breaks its lemma,
# 4. each variant that drops one of two lines keeps its lemma
grep -o '^lemma [a-z_0-9]*' keys.spthy | cut -d' ' -f2 | awk '!seen[$0]++' | sed 's/$/ model/' > $T/lemmas
[ -s $T/lemmas ] || bad "no lemmas found"
# every lemma begins a line and its name is read: a lemma written in another way would be left unchecked
[ "$(grep -cE '^[[:space:]]*lemma[[:space:]]' keys.spthy)" = "$(grep -cE '^lemma [a-z_0-9]+[ :]' keys.spthy)" ] || bad "a lemma of the model is not written as 'lemma name' at the start of a line"
cut -f1 $T/names.lemmas | sed 's/$/ model/' | cmp -s - $T/lemmas || bad "the lemmas of the model are not the ones keys_names.py reads"
# the two flags of a search each leave out rules, and what then binds nothing, and nothing else, so they only leave
# runs out. NO_PIPE_END: the one rule that ends a pipe, the restriction PipeErased, and the cases of PipeOnce after an
# end. NO_GROUP_COPY: the rule that proves the next owner key and the one that takes the copy
# every rule begins a line and its name is read: a rule written in another way would not be searched for an action
[ "$(grep -cE '^[[:space:]]*rule[[:space:]]' keys.spthy)" = "$(grep -cE '^rule [A-Za-z_0-9]+[ :[]' keys.spthy)" ] \
  || flagbad "a rule of the model is not written as 'rule Name' at the start of a line"
perl -0777 -pe 's{/\*.*?\*/}{}gs; s{//[^\n]*}{}g' keys.spthy > $T/code.spthy
# the rules with an action, each once: "rule action"
awk '/^(rule|lemma|restriction|macros|builtins|functions|equations|heuristic|tactic|theory|begin|end)([^A-Za-z_0-9]|$)/ { r = "" }
  /^rule [A-Za-z_0-9]+/ { r = $2; sub(/[:[].*/, "", r) }
  r != "" { for (n = split("PipeEnded TookCopy ProvedNextKey", a, " "); n > 0; n--) if (index($0, a[n] "(")) print r " " a[n] }' \
  $T/code.spthy | sort | uniq -c | awk '{ print $2 " " $3 " " $1 }' | tr '\n' '|' > $T/actions
[ "$(cat $T/actions)" = "EndPipe PipeEnded 1|ProveNextKey ProvedNextKey 1|TakeCopy TookCopy 2|" ] \
  || flagbad "PipeEnded, ProvedNextKey or TookCopy is not an action of the rules EndPipe, ProveNextKey and TakeCopy alone"
named() { grep "^#ifdef .*$1" keys.spthy | tr '\n' '|'; }
[ "$(named $PIPE_FLAG)" = "#ifdef $PIPE_FLAG|#ifdef not $PIPE_KEPT & not $PIPE_FLAG|#ifdef not $PIPE_FLAG|" ] \
  || flagbad "$PIPE_FLAG is not named by exactly its three #ifdef"
[ "$(named $COPY_FLAG)" = "#ifdef not $COPY_FLAG|#ifdef not $COPY_KEY & not $COPY_FLAG|" ] \
  || flagbad "$COPY_FLAG is not named by exactly its two #ifdef"
holds() {   # $1 = the line of an #ifdef, $2 = all that stands under it
  got=$(sed -n "/^$1\$/,/^#endif\$/p" keys.spthy | grep -E '^(rule|restriction|lemma|macros|#else)' | tr '\n' '|')
  [ "$got" = "$2|" ] || flagbad "the $1 holds more than the $2"; }
holds "#ifdef not $PIPE_FLAG" "rule EndPipe:"
holds "#ifdef not $PIPE_KEPT & not $PIPE_FLAG" "restriction PipeErased:"
holds "#ifdef not $COPY_FLAG" "rule ProveNextKey:"
holds "#ifdef not $COPY_KEY & not $COPY_FLAG" "rule TakeCopy:"
# without the end of a pipe PipeOnce is its full form without the case of an end between the two steps
sed -n "/^#ifdef $PIPE_FLAG\$/,/^#endif\$/p" keys.spthy | awk -v c=' | (Ex #e. PipeEnded(A, ekA, B, ekB) @ e & ((#i < #e & #e < #j) | (#j < #e & #e < #i))))' '
  /^#ifdef / { part = 1; next } /^#else$/ { part = 2; next } /^#endif$/ { next }
  part == 1 { one = one $0 "\n" }
  part == 2 { while ((k = index($0, c)) > 0) $0 = substr($0, 1, k - 1) ")" substr($0, k + length(c)); full = full $0 "\n" }
  END { if (one != full || one !~ /^restriction PipeOnce:/) print "DIFFERS" }' | grep -q DIFFERS \
  && flagbad "PipeOnce under $PIPE_FLAG is not its full form without the case of an end"
# the model checked without the flags: the code, comments left out, with the blocks of the flags read as off
awk -v f="$PIPE_FLAG" -v g="$COPY_FLAG" '$0 == "#ifdef " f { m = 1; next } m == 1 && /^#else$/ { m = 2; next } m == 1 { next }
  m == 2 && /^#endif$/ { m = 0; next } $0 == "#ifdef not " f || $0 == "#ifdef not " g { m = 3; next }
  m == 3 && /^#endif$/ { m = 0; next }
  /^#ifdef / { sub(" & not " f "$", ""); sub(" & not " g "$", "") } { print }' keys.spthy > $T/noflag.spthy
echo "model $(perl -0777 -pe 's{/\*.*?\*/}{}gs; s{//[^\n]*}{}g; s{[ \t]+$}{}gm' $T/noflag.spthy | grep -v '^$' | sha256sum | cut -d' ' -f1)  keys.spthy with $PIPE_FLAG and $COPY_FLAG off, comments left out"
# the lemmas that are a run to be built in every form, and in some form
grep -E '^lemma [a-z_0-9]+' keys.spthy | awk '{ n = $2; sub(/[:[].*/, "", n); if (!(n in e)) e[n] = 1; if ($0 !~ /: exists-trace$/) e[n] = 0 }
  END { for (n in e) if (e[n]) print n }' | sort > $T/exists
grep -E '^lemma [a-z_0-9]+.*: exists-trace$' keys.spthy | awk '{ n = $2; sub(/[:[].*/, "", n); print n }' | sort -u > $T/anyexists
# the checks a flag is given to. A check about what the flag leaves out keeps it: a lemma that names it in any of its
# forms, and a variant whose #ifdef holds a word of it; no #ifdef stands inside another
searched() {   # $1 = the flag, $2 = the words of what it leaves out, $3 = what that is
  awk -v w="$2" '/^lemma [a-z_0-9]+/ { n = $2; sub(/[:[].*/, "", n); q = 0; in_lemma = 1 }
    in_lemma { if ($0 ~ w) p[n] = 1; q += gsub(/"/, "\""); if (q >= 2) in_lemma = 0 }
    END { for (n in p) print n }' $T/code.spthy | sort > $T/about.lemmas
  awk -v w="$2" '/^#ifdef / { if (h != "") { print "NESTED"; exit } h = $0; b = 0; next }
    /^#else$/ { next } /^#endif$/ { if (b) print h; h = ""; next } h != "" && $0 ~ w { b = 1 }' $T/code.spthy > $T/about.ifdefs
  grep -q NESTED $T/about.ifdefs && flagbad "an #ifdef inside another"
  grep -oE '[A-Z][A-Z_0-9]+' $T/about.ifdefs | grep -vxE "$PIPE_FLAG|$COPY_FLAG" | sort -u > $T/about.variants
  [ -s $T/about.lemmas ] && [ -s $T/about.variants ] || flagbad "no check about $3 found"
  { awk 'FILENAME == ARGV[1] { p[$1] = 1; next } FILENAME == ARGV[2] { pv[$1] = 1; next } !($1 in p) && !($2 in pv)' \
      $T/about.lemmas $T/about.variants $T/variants
    grep -vxFf $T/about.lemmas $T/exists | sed 's/$/ model/'; } | sort > $T/search.$1
  # the flag goes only to a search for a run: never to a lemma of the model that holds in all runs, nor to a
  # variant whose lemma is a run to be built in any of its forms (no run found there is no answer for the model),
  # nor to a variant that keeps a lemma
  while read l v; do
    if [ "$v" = model ]; then grep -qx "$l" $T/exists || flagbad "$l holds in all runs and would be checked with $1"
    else grep -qx "$l $v" $T/variants || flagbad "$v $l is not a variant that breaks a lemma and would be checked with $1"
      grep -qx "$l" $T/anyexists && flagbad "$l of the variant $v is a run to be built in one of its forms and would be checked with $1"; fi
    grep -q "^$l $v keeps" $T/kept && flagbad "$v keeps $l and would be checked with $1"
    grep -qx "$l" $T/about.lemmas && flagbad "$l names $3 and would be checked with $1"
    case $v in $PIPE_KEPT|$COPY_KEY) grep -qx "$v" $T/about.variants && flagbad "$v would be checked with $1";; esac
  done < $T/search.$1
  echo "searched without $3: $(wc -l < $T/search.$1 | tr -d ' ') checks; about it, searched with it: $(tr '\n' ' ' < $T/about.lemmas)and the variants $(tr '\n' ' ' < $T/about.variants)"
}
searched $PIPE_FLAG "$PIPE_WORDS" "the end of a pipe"
searched $COPY_FLAG "$COPY_WORDS" "the group copy"
if [ -e $T/flag.bad ]; then for f in $PIPE_FLAG $COPY_FLAG; do : > $T/search.$f; done; fi
# the runs to be built go last: they are the longest checks and must not hold the places of the others
awk -F '\t' '$2 == "run" { print $1 " model" }' $T/names.lemmas > $T/runs
{ cat $T/wf; grep -vxFf $T/runs $T/lemmas; cat $T/variants $T/kept $T/runs; } > $T/jobs
whole=$(wc -l < $T/jobs | tr -d ' ')
if [ -n "$ONLY" ]; then
  [ -s "$ONLY" ] || { bad "no checks are named in $ONLY"; exit 1; }
  grep -vxFf $T/jobs "$ONLY" > $T/unknown && { bad "not a check of this model: $(tr '\n' ';' < $T/unknown)"; exit 1; }
  grep -xFf "$ONLY" $T/jobs > $T/jobs.only; mv $T/jobs.only $T/jobs
  echo "a part of the whole check: $(wc -l < $T/jobs | tr -d ' ') of $whole checks"
fi
if [ -n "$TIMES" ]; then
  [ -s "$TIMES" ] || bad "no times in $TIMES"
  # the seconds of each check in the earlier output; a check with none there counts as the longest
  awk 'FILENAME == ARGV[1] { split($0, a, "\t"); flag[a[1] "\t" a[4]] = a[2] (a[3] == "keeps" ? " keeps" : ""); next }
       FILENAME == ARGV[2] {
         if ($1 != "PASS" || !match($0, /, [0-9]+ s($| \(|;)/)) next
         s = substr($0, RSTART + 2) + 0; rest = $0; name = $3; sub(/,$/, "", name)
         if ($2 == "property" || $2 == "helper" || $2 == "run") t[name " model"] = s
         else if ($2 == "breakage" || $2 == "holds") {
           sub(/^.*\), when /, "", rest); sub(/; searched without .*$/, "", rest)
           if ((name "\t" rest) in flag) t[name " " flag[name "\t" rest]] = s }
         else if ($2 == "well-formed:") t["wellformed " name] = s
         else if ($2 == "derivations:") t["derivations model"] = s
         next }
       { print (($0 in t) ? t[$0] : 99999999), $0 }' $T/names.variants "$TIMES" $T/jobs | sort -s -k1,1nr > $T/jobs.timed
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

# the seconds of each part, added up over its checks
awk 'match($0, /, [0-9]+ s($| \(|;)/) { s = substr($0, RSTART + 2) + 0
    p = $2 == "breakage" || $2 == "holds" ? 2 : $2 == "run" ? 3 : $2 == "property" || $2 == "helper" ? 1 : 4; t[p] += s; n[p]++ }
  END { split("proof|breakages|runs|the form of the model", name, "|")
    for (p = 1; p <= 4; p++) printf "time of %s: %d s for %d\n", name[p], t[p], n[p] }' $T/all.out
want=$(wc -l < $T/jobs | tr -d ' '); got=$(grep -cE '^(PASS|FAIL) ' $T/all.out)
[ "$got" -ge "$want" ] || bad "$want checks were started and only $got gave an answer"
echo "checks: $(wc -l < $T/lemmas | tr -d ' ') lemmas ($(for k in property helper run exception; do echo "$(cut -f2 $T/names.lemmas | grep -cx $k) $k"; done | paste -sd, | sed 's/,/, /g')), $(wc -l < $T/variants | tr -d ' ') breakages, $(wc -l < $T/kept | tr -d ' ') variants that keep a lemma, the well-formedness of each, and the derivations of the model"
if grep -q '^FAIL' $T/all.out; then echo "SOME FAILED: $(grep -c '^FAIL' $T/all.out)"; grep '^FAIL' $T/all.out; exit 1; fi
if [ -n "$ONLY" ]; then echo "PART PASS: $want of $whole checks"; else echo "ALL PASS"; fi
