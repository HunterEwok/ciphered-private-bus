#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# One job of the link queue: one check of one branch of the core step for
# one link (or for the core-only properties), from an arbitrary state. Every
# core variable is Apalache's Gen(G); the auxiliary variables of the link
# hold the ghost state of the small model and the projection; the
# precondition of the mode holds. Prints progress every five minutes, then
# the verdict, the time and the peak memory. No time limit; one job.
#
# Usage: bash run-obl.sh <models dir> <work dir> <link> <instance> <mode> <branch> [G]
#   link      membership | channels | calls | relay | streams | enrollment | core
#             (core: <branch> is <property>_<branch> of core_obl.qnt)
#   instance  the obligation instance of the link's file (obl_tiny, obl_thief,
#             obl_ch, obl_calls_named, obl_calls_unnamed, obl_relay,
#             obl_streams, obl_enr, cobl_tiny)
#   mode      expected verdict in brackets:
#     init        the precondition has a state at all (length 0)    [SATISFIABLE]
#     taken       a step of the branch exists from it               [ENABLED]
#     witness     a step of the branch changes the projection       [WITNESS FOUND]
#     obligation  the step is a step of the small model             [HOLDS]
#     start       from a state where the link has not started: the  [HOLDS]
#                 step starts it in the small model's initial state
#     witstart    a step from such a state starts the link          [WITNESS FOUND]
#     co          the core-only properties of the step              [HOLDS]
#     gap         streams only: the gap property                    [HOLDS]
#     unchanged   the step leaves the projection unchanged; a       [HOLDS, or VIOLATED
#                 violation means the branch needs the obligation    = needs it]
#     progress    A10 through the link (length 0): <branch> is the  [HOLDS]
#                 name of the check (prog_<device>_<stage> or
#                 progRoot_<device>); the input of the stage lowers the
#                 measure (membership only so far)
#     initpre     as init, with <branch> as the precondition (any     [SATISFIABLE]
#                 value of the instance): to find which part of a
#                 precondition makes the check heavy
# A verdict other than the expected one is reported as such; NOT SHOWN means
# the check ended without one (see check.log).
# Every map of a ghost state of a small model is built key by key over its
# full domain (the domain of the model's initial value), scalars by Gen(1): Apalache's Gen(G)
# makes a function of at most G pairs, which no precondition that names a
# larger domain admits.
# Tools: node and npm on PATH, JAVA and APALACHE (jar) in the environment.
set -u
MODELS=$(cd "$1" && pwd) || exit 1
W=$2; LINK=$3; INST=$4; MODE=$5; B=$6; G=${7:-2}
: "${JAVA:?set JAVA to the java binary}" "${APALACHE:?set APALACHE to apalache.jar}"
mkdir -p "$W" || exit 1

# ------------------------------------------------------------ the links
# FILE, GEN (its generator), MOD (the module the instance imports), EXTRA
# (initial values of the link's own variables, with L as the prefix).
case $LINK in
  membership) FILE=link_obl_membership.qnt; GEN=make_link_obligations.py; MOD=lobl
    EXTRA='/\ L_rootMem = [g \in DOMAIN L_M0S.roots |-> [dev |-> Gen(1), v |-> Gen(1), on |-> Gen(1), no |-> Gen(1), last |-> Gen(1), cnt |-> Gen(1), tab |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], inv |-> Gen(1), stop |-> Gen(1), lim |-> Gen(1), pno |-> Gen(1)]]
  /\ L_hpMem = Gen(G)
  /\ L_nodeMem = [m \in DOMAIN L_M0S.nodes |-> [gen |-> Gen(1), rv |-> Gen(1), cno |-> Gen(1), cf |-> Gen(1), ck |-> Gen(1), tno |-> Gen(1), tf |-> Gen(1), tk |-> Gen(1), stage |-> Gen(G), own |-> Gen(1), cache |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], halt |-> Gen(1), rcp |-> Gen(G), rrc |-> Gen(G), rhp |-> Gen(G)]]
  /\ L_tMem = [k \in DOMAIN L_M0S.tpool |-> [gen |-> Gen(1), v |-> Gen(1), no |-> Gen(1), f |-> Gen(1), pno |-> Gen(1), pf |-> Gen(1), cnt |-> Gen(1), tab |-> [s \in DOMAIN L_FIRST.tab |-> Gen(1)], ch |-> Gen(1), inv |-> Gen(1), k |-> Gen(1)]]
  /\ L_mPrev = L_proj /\ L_mPrev2 = L_mPrev /\ L_mBad = <<>> /\ L_netPrev = P_net /\ L_taken = FALSE' ;;
  channels) FILE=link_obl_channels.qnt; GEN=make_link_ch_obligations.py; MOD=lcobl
    EXTRA='/\ L_pubMem = [k \in DOMAIN L_csInit(FALSE).pubs |-> Gen(G)] /\ L_cBel = {}
  /\ L_cx = [openCh |-> Gen(G), src |-> Gen(G), srcRet |-> [k \in DOMAIN L_csInit(FALSE).srcRet |-> Gen(G)], toGrant |-> [k \in DOMAIN L_csInit(FALSE).toGrant |-> Gen(G)], atRot |-> [k \in DOMAIN L_csInit(FALSE).atRot |-> Gen(G)], made |-> Gen(G), kidGen |-> [k \in DOMAIN L_csInit(FALSE).kidGen |-> Gen(G)], kidFirst |-> [k \in DOMAIN L_csInit(FALSE).kidFirst |-> Gen(G)], valid |-> [k \in DOMAIN L_csInit(FALSE).valid |-> Gen(G)], rr |-> [k \in DOMAIN L_csInit(FALSE).rr |-> Gen(G)], srcV |-> [k \in DOMAIN L_csInit(FALSE).srcV |-> Gen(G)], rch |-> [k \in DOMAIN L_csInit(FALSE).rch |-> Gen(G)], rrAt |-> [k \in DOMAIN L_csInit(FALSE).rrAt |-> Gen(G)], cfg |-> [k \in DOMAIN L_csInit(FALSE).cfg |-> Gen(G)], addKid |-> [k \in DOMAIN L_csInit(FALSE).addKid |-> Gen(G)], joined |-> [k \in DOMAIN L_csInit(FALSE).joined |-> Gen(G)], pubs |-> [k \in DOMAIN L_csInit(FALSE).pubs |-> Gen(G)], grants |-> [k \in DOMAIN L_csInit(FALSE).grants |-> Gen(G)], reqs |-> [k \in DOMAIN L_csInit(FALSE).reqs |-> Gen(G)], reqFloor |-> [k \in DOMAIN L_csInit(FALSE).reqFloor |-> Gen(G)], rd |-> [k \in DOMAIN L_csInit(FALSE).rd |-> Gen(G)], ret |-> [k \in DOMAIN L_csInit(FALSE).ret |-> Gen(G)]]
  /\ L_gOpen \in BOOLEAN /\ L_cxObs = L_proj /\ L_taken = FALSE' ;;
  calls) FILE=link_obl_calls.qnt; GEN=make_link_calls_obligations.py; MOD=lkobl
    EXTRA='/\ L_cx = [slots |-> [k \in DOMAIN L_ksInit.slots |-> Gen(G)], tep |-> Gen(G), issued |-> Gen(G), owner |-> [k \in DOMAIN L_ksInit.owner |-> Gen(G)], nera |-> [k \in DOMAIN L_ksInit.nera |-> Gen(G)], era |-> Gen(G), used |-> [k \in DOMAIN L_ksInit.used |-> Gen(G)], shown |-> [k \in DOMAIN L_ksInit.shown |-> Gen(G)], pp |-> [k \in DOMAIN L_ksInit.pp |-> Gen(G)], valid |-> [k \in DOMAIN L_ksInit.valid |-> Gen(G)], ppv |-> Gen(G), rep |-> [k \in DOMAIN L_ksInit.rep |-> Gen(G)], execd |-> [k \in DOMAIN L_ksInit.execd |-> Gen(G)], cm |-> [k \in DOMAIN L_ksInit.cm |-> Gen(G)], vw |-> [k \in DOMAIN L_ksInit.vw |-> Gen(G)], hev |-> Gen(G), call |-> [k \in DOMAIN L_ksInit.call |-> Gen(G)], body |-> [k \in DOMAIN L_ksInit.body |-> Gen(G)]]
  /\ L_cxObs = L_proj /\ L_taken = FALSE /\ L_act = L_NOACT /\ L_coNet = P_net' ;;
  relay) FILE=link_obl_relay.qnt; GEN=make_link_relay_obligations.py; MOD=lrobl
    EXTRA='/\ L_cx = [st |-> [k \in DOMAIN L_rsInit.st |-> Gen(G)], hi |-> [k \in DOMAIN L_rsInit.hi |-> Gen(G)], dep |-> [k \in DOMAIN L_rsInit.dep |-> Gen(G)], kg |-> [k \in DOMAIN L_rsInit.kg |-> Gen(G)], fl |-> [k \in DOMAIN L_rsInit.fl |-> Gen(G)], arr |-> Gen(G), conn |-> [k \in DOMAIN L_rsInit.conn |-> Gen(G)], strm |-> [k \in DOMAIN L_rsInit.strm |-> Gen(G)], revoked |-> [k \in DOMAIN L_rsInit.revoked |-> Gen(G)], listed |-> Gen(G), proof |-> [k \in DOMAIN L_rsInit.proof |-> Gen(G)], ev |-> Gen(G), out |-> Gen(G)]
  /\ L_cxObs = L_proj.o /\ L_netPre = P_net /\ L_taken = FALSE /\ L_act = L_NOACT /\ L_coNet = P_net' ;;
  streams) FILE=link_obl_streams.qnt; GEN=make_link_streams_obligations.py; MOD=lsobl
    EXTRA='/\ L_cc = [side |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).side |-> Gen(G)], res |-> Gen(G), pend |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).pend |-> Gen(G)], nextK |-> Gen(G), calls |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).calls |-> Gen(G)], done |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).done |-> Gen(G)], replies |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).replies |-> Gen(G)], chunks |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).chunks |-> Gen(G)], lnk |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).lnk |-> Gen(G)], halted |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).halted |-> Gen(G)], gone |-> [k \in DOMAIN L_cxInit(FALSE, FALSE).gone |-> Gen(G)], ev |-> Gen(G), up |-> Gen(G)]
  /\ L_cl = [lOpen |-> Gen(G), lNext |-> Gen(G), lMarked |-> Gen(G), lSent |-> [k \in DOMAIN L_lxInit(FALSE).lSent |-> Gen(G)], lUsed |-> Gen(G), rHold |-> Gen(G), rHigh |-> Gen(G), rHeld |-> Gen(G), op |-> Gen(G), sl |-> Gen(G)]
  /\ L_cf = [sPub |-> Gen(G), sHas |-> [k \in DOMAIN L_fxInit.sHas |-> Gen(G)], hPub |-> Gen(G), hHas |-> [k \in DOMAIN L_fxInit.hHas |-> Gen(G)], hReq |-> [k \in DOMAIN L_fxInit.hReq |-> Gen(G)], served |-> Gen(G), fReq |-> [k \in DOMAIN L_fxInit.fReq |-> Gen(G)], fGot |-> [k \in DOMAIN L_fxInit.fGot |-> Gen(G)], fNext |-> Gen(G), fOn |-> Gen(G)]
  /\ L_pc = L_cProjOf(P_nodes) /\ L_pl = L_lProjOf(P_nodes) /\ L_pf = L_fProjOf(P_nodes)
  /\ L_preC \in BOOLEAN /\ L_preL \in BOOLEAN /\ L_preF \in BOOLEAN
  /\ L_taken = FALSE /\ L_gv0 = L_gvOf(P_nodes, P_net) /\ L_act = L_NOACT /\ L_coNet = P_net' ;;
  enrollment) FILE=link_obl_enrollment.qnt; GEN=make_link_enr_obligations.py; MOD=leobl
    EXTRA='/\ L_ePrev = [gen |-> Gen(G), ep |-> Gen(G), ikNext |-> Gen(G), iks |-> [k \in DOMAIN L_E0.iks |-> Gen(G)], codeAt |-> [k \in DOMAIN L_E0.codeAt |-> Gen(G)], dv |-> [k \in DOMAIN L_E0.dv |-> Gen(G)], sent |-> [k \in DOMAIN L_E0.sent |-> Gen(G)], rq |-> [k \in DOMAIN L_E0.rq |-> Gen(G)], pp |-> [k \in DOMAIN L_E0.pp |-> Gen(G)]]
  /\ L_ePrev2 = L_ePrev /\ L_ropPrev = Gen(G) /\ L_madeMem = Gen(G) /\ L_repPrev = Gen(G)
  /\ L_taken = FALSE' ;;
  core) FILE=core_obl.qnt; GEN=make_core_obligations.py; MOD=cobl
    EXTRA='/\ L_pre = FALSE' ;;
  *) echo "unknown link $LINK"; exit 1 ;;
esac

# ------------------------------------------------------------ the mode
# STEP: the action; INV: the value checked; PRE: the precondition;
# LEN: the number of steps; WANT: the verdict that is expected.
cd "$MODELS/core" || exit 1
STEP=b$B; PRE=oblPre; LEN=1; TAKEN=taken
case $MODE in
  init)       INV=wit$B; CHECK=False; LEN=0; WANT=violated ;;
  taken)      INV=wit$B; CHECK=NotTaken; WANT=violated ;;
  witness)    INV=wit$B; WANT=violated ;;
  obligation) INV=inv$B; WANT=holds ;;
  start)      INV=st$B; PRE=oblPreStart; WANT=holds ;;
  witstart)   INV=witSt$B; PRE=oblPreStart; WANT=violated ;;
  co)         INV=co$B; STEP=bc$B; PRE=coPre; WANT=holds ;;
  gap)        INV=gap$B; WANT=holds ;;
  unchanged)  INV=wit$B; WANT=holds ;;
  progress)   INV=$B; STEP=bOpCreateBus; LEN=0; WANT=holds ;;
  initpre)    INV=$B; PRE=$B; STEP=bOpCreateBus; CHECK=False; LEN=0; WANT=violated ;;
  *) echo "unknown mode $MODE"; exit 1 ;;
esac
# membership: the witness compares the projections (a branch whose
# obligation is a stutter has "not(taken)" as its witness)
if [ "$LINK" = membership ] && [ "$MODE" = unchanged ]; then CHECK=Unchanged; fi
if [ "$LINK" = membership ] && [ "$MODE" = witness ]; then CHECK=Unchanged; grep -q "val wit$B = not(taken)" link_obl_membership.qnt 2> /dev/null && CHECK=NotTaken; fi
# core-only properties of core_obl.qnt: <branch> is <property>_<branch>, the
# precondition is the property, and `pre` records that a step was taken
if [ "$LINK" = core ]; then
  STEP=b_$B; PRE=${B%%_*}; TAKEN=pre; INV=inv_$B
  case $MODE in obligation) ;; init|taken|witness) [ "$MODE" = init ] || CHECK=NotTaken ;; *) echo "core: modes init, taken, witness, obligation"; exit 1 ;; esac
fi
CHECK=${CHECK:-$INV}

MEM_GB=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo)
HEAP=$(( MEM_GB > 40 ? MEM_GB - 20 : MEM_GB / 2 ))
echo "link $LINK, instance $INST, branch $B, mode $MODE (expect $WANT), commit $(git -C "$MODELS" rev-parse --short HEAD), G=$G, heap ${HEAP}g of ${MEM_GB}g, $(date '+%F %H:%M')"
grep -q "^module $INST " "$FILE" || { echo "no instance $INST in $FILE"; exit 1; }
grep -q "val $INV = \|val $INV: " "$FILE" || { echo "no value $INV in $FILE"; exit 1; }
if command -v python3 > /dev/null; then python3 "$GEN" --check || exit 1; fi
S=$(date +%s)
# the precondition is named next to the checked value so that the compiler
# keeps it in the TLA+ module
QJSON="$W/obl.qnt.json" NODE_OPTIONS="--require $MODELS/stream-ir.js --max-old-space-size=16000" \
  ../node_modules/.bin/quint compile --target=tlaplus --main="$INST" --init=oblInit --step="$STEP" --invariant="$INV,$PRE" \
  "$FILE" > /dev/null 2> "$W/compile.err" && test -s "$W/obl.qnt.json" \
  || { echo "COMPILE FAILED"; tail -5 "$W/compile.err"; exit 1; }
echo "compiled in $(( $(date +%s) - S )) s, $(du -m "$W/obl.qnt.json" | cut -f1) MB"
cd "$W" || exit 1
"$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" parse --output=obl.tla obl.qnt.json > parse.log 2>&1 && test -s obl.tla \
  || { echo "PARSE FAILED"; tail -5 parse.log; exit 1; }
rm -f obl.qnt.json
P=${INST}_${MOD}_${MOD}_core_; L=${INST}_${MOD}_
EXTRA=$(printf '%s' "$EXTRA" | sed -e "s/L_/$L/g" -e "s/P_/$P/g" -e "s/Gen(G)/Gen($G)/g")
cat > g.tla <<TLA
---- MODULE g ----
EXTENDS obl
GInit ==
  ${P}nodes = [d \\in ${P}DEVICES |-> Gen($G)]
  /\\ ${P}net = Gen($((G + 1)))
  /\\ ${P}ikNext = Gen(1) /\\ ${P}advIk = Gen($G) /\\ ${P}rcs = Gen($G)
  /\\ ${P}history = Gen($G) /\\ ${P}issued = Gen($G) /\\ ${P}got = Gen($G)
  /\\ ${P}execd = Gen($G) /\\ ${P}delivered = Gen($G) /\\ ${P}named = Gen($G)
  /\\ ${P}broken = Gen($G) /\\ ${P}seen = Gen($G)
  $EXTRA
  /\\ ${L}${PRE}
False == FALSE
NotTaken == ~${L}${TAKEN}
$( [ "$LINK" = membership ] && echo "Unchanged == ${L}mPrev = ${L}proj" )
Check == $( case $CHECK in False|NotTaken|Unchanged) echo "$CHECK" ;; *) echo "${L}$CHECK" ;; esac )
====
TLA
echo "check start $(date +%H:%M)"
( while sleep 300; do
    echo "  alive $(date +%H:%M) $(grep -v '^ *>' check.log | tail -1 | cut -c1-60) rss_mb=$(( $(ps -o rss= -C java | sort -n | tail -1) / 1024 ))"
  done ) &
HB=$!
/usr/bin/time -v "$JAVA" -Xmx${HEAP}g -Xss16m -jar "$APALACHE" check --no-deadlock --init=GInit --next=q_step --inv=Check --length=$LEN \
  g.tla > check.log 2> check.time
RC=$?
kill $HB 2>/dev/null
echo "check rc=$RC $(grep -E 'Elapsed|Maximum resident' check.time | tr -s ' ' | tr '\n' ' ')"
grep -v '^ *>' check.log | grep -E 'EXITCODE|Checker reports|error|Error' | head -5
if grep -q 'EXITCODE: ERROR (12)' check.log; then GOT=violated; elif grep -q 'EXITCODE: OK' check.log; then GOT=holds; else GOT=none; fi
case "$MODE:$GOT" in
  init:violated|initpre:violated) V="SATISFIABLE" ;; init:holds|initpre:holds) V="PRECONDITION EMPTY" ;;
  taken:violated) V="ENABLED" ;; taken:holds) V="NEVER ENABLED" ;;
  witness:violated|witstart:violated) V="WITNESS FOUND" ;; witness:holds|witstart:holds) V="NO WITNESS" ;;
  unchanged:holds) V="UNCHANGED" ;; unchanged:violated) V="CHANGES THE PROJECTION" ;;
  *:holds) V="HOLDS" ;; *:violated) V="VIOLATED" ;; *) V="NOT SHOWN" ;;
esac
# no verdict: show the end of the logs so the cause is visible at once
[ "$GOT" = none ] && { echo "--- check.log (end)"; grep -v '^ *>' check.log | tail -15; echo "--- check.time (end)"; tail -5 check.time; }
echo "VERDICT $V (expected $WANT, got $GOT)"
