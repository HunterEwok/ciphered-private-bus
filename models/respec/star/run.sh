#!/bin/sh
# Random simulation of the bus model. usage: sh run.sh [samples] [steps]
Q=${QUINT:-../../node_modules/.bin/quint}
N=${1:-20000}; S=${2:-40}
chk() {
  out=$($Q run bus.qnt --main=$1 --invariant=$2 --step=${4:-step} --max-samples=$N --max-steps=$S 2>&1)
  if echo "$out" | grep -q "\[ok\]"; then got=ok; elif echo "$out" | grep -q "\[violation\]"; then got=violation; else got=ERROR; fi
  [ "$got" = "$3" ] && res=PASS || res=FAIL
  echo "$res $1 $2 ${4:-step} expected=$3 got=$got"
}
sha256sum bus.qnt
chk tiny Safety ok
for w in witChildAccept witStarClosed witMainAfterClose witData witAfterRestart witChildAfterRestart; do chk tiny $w violation; done
# rare scenarios: searched with honest moves only (every such trace is a trace of `step`)
for w in witHandover witTwoStars witFull; do chk tiny $w violation stepHonest; done
chk mut_no_host AcceptByState violation
chk mut_star_rollback StarNoRollback violation stepHonest
chk mut_keep_stars AcceptByState violation stepHonest
chk mut_forge StarOnlyByKey violation
chk mut_no_close AcceptByState violation stepHonest
chk mut_no_session AtMostOnce violation stepHonest
chk mut_old_report StarOnlyByKey violation
chk mut_no_fresh FreshAfterRestart violation
chk mut_no_len LengthBound violation
chk mut_no_sig OnlyOwner violation
chk mut_unbound JoinFirst violation
