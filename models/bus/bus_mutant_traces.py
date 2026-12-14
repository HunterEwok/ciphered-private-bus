#!/usr/bin/env python3
"""For the variants of bus_mutants.py whose named property is still preserved step by step (the removed rule
breaks an auxiliary fact first): a run of the variant in which the named property itself is violated.
Each run must be found on its variant and must be absent on the model.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>__<property>.pyv, the run on the
variant, and sound_<name>__<property>.pyv, the same run on the model, and prints 'name property')"""
import sys
T = [
 # any captured device makes a report: an uncaptured device holds a certified state the key of the main host never signed
 ('forge', 'state_by_host_key', """sat trace {
  owner_decide
  join
  say_hello
  take_hello
  compromise
  adv_report
  learn
  assert exists D. has_l(D) & !bad(D) & !l_legit(the_l(D))
}"""),
 # the main host answers with a certified state that is not its last: after a restart a device holds a certified state older than the last one the main host had signed when the device drew its session
 ('any_list_reported', 'fresh_list', """sat trace {
  owner_decide
  join
  join
  learn_host
  host_list
  say_hello
  say_hello
  take_hello
  host_report
  learn
  host_list
  restart
  say_hello
  take_hello
  host_report
  take_list
  assert exists D, H, V. has_l(D) & !bad(D) & host(known(D), H) & !bad(H) & !early(D, boot(D)) & base_l(D, boot(D), known(D), V) & !le_l(V, held_l(D))
}"""),
 # the adversary makes packets of an uncaptured device: a greeting it never sent is accepted
 ('forge_packet', 'authentic_g', """sat trace {
  owner_decide
  join
  learn_host
  adv_send_g
  say_hello
  take_hello
  recv_g
  assert exists K, L. acc_g(K, L) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_g(K, L)
}"""),
 # ... and a data packet
 ('forge_packet', 'authentic_d', """sat trace {
  owner_decide
  join
  learn_host
  adv_send_g
  say_hello
  take_hello
  recv_g
  adv_send_d
  recv_d
  assert exists K, Q, C. acc_d(K, Q, C) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_d(K, Q)
}"""),
 # ... and an end mark
 ('forge_packet', 'authentic_end', """sat trace {
  owner_decide
  join
  learn_host
  adv_send_g
  say_hello
  take_hello
  recv_g
  adv_send_dl
  recv_d
  assert exists K, Q. acc_end(K, Q) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_end(K, Q)
}"""),
 # the adversary makes packets for a session the device ended before it was captured: a greeting the device never sent is accepted in that session
 ('old_session_key', 'ended_session_g', """sat trace {
  owner_decide
  join
  learn_host
  say_hello
  restart
  compromise
  adv_send_g
  take_hello
  recv_g
  assert exists K, L. acc_g(K, L) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_g(K, L)
}"""),
 # ... and a data packet
 ('old_session_key', 'ended_session_d', """sat trace {
  owner_decide
  join
  learn_host
  say_hello
  restart
  compromise
  adv_send_g
  take_hello
  recv_g
  adv_send_d
  recv_d
  assert exists K, Q, C. acc_d(K, Q, C) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_d(K, Q)
}"""),
 # ... and an end mark
 ('old_session_key', 'ended_session_end', """sat trace {
  owner_decide
  join
  learn_host
  say_hello
  restart
  compromise
  adv_send_g
  take_hello
  recv_g
  adv_send_dl
  recv_d
  assert exists K, Q. acc_end(K, Q) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_end(K, Q)
}"""),
 # a restart keeps the open transfers: a data packet made for the session before the restart is accepted
 ('restart_keeps_open', 'this_session', """sat trace {
  owner_decide
  join
  learn_host
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g
  restart
  adv_send_d
  recv_d
  assert old_sess
}"""),
 # a device draws a session number it has used: a greeting accepted before the restart is accepted again
 ('session_reuse', 'at_most_once', """sat trace {
  owner_decide
  join
  learn_host
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g
  restart
  take_hello
  recv_g
  assert dup
}"""),
 # a device takes the announcement of an older session than the one it holds: it accepts a greeting of the older session
 ('take_older_hello', 'peer_session', """sat trace {
  owner_decide
  join
  learn_host
  compromise
  adv_hello
  take_hello
  adv_hello
  take_hello
  adv_send_g
  recv_g
  assert old_peer
}"""),
 # a sender names any session of a receiver: it opens a transfer to a session older than the one whose announcement it has taken
 ('to_older_session', 'receiver_session', """sat trace {
  owner_decide
  join
  learn_host
  adv_hello
  take_hello
  greet
  assert late_to
}"""),
 # a receiver loses an open transfer without raising its floor: the greeting is accepted again
 ('transfer_lost', 'at_most_once', """sat trace {
  owner_decide
  join
  learn_host
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g
  forget_t
  recv_g
  assert dup
}"""),
 # a device does not compare the era of a main state with its own: it moves back to an earlier era
 ('era_back', 'no_way_back', """sat trace {
  owner_decide
  join
  learn_host
  assert exists D, W. left(D, W) & !(le_a(W, oera(D)) & W != oera(D))
}"""),
 # evidence that a key is copied is made of an uncaptured device: a device refuses an uncaptured one
 ('evidence_forged', 'copied_only_captured', """sat trace {
  adv_evidence
  take_evidence
  assert exists D, F. copied(D, F) & !bad(F)
}"""),
]
for name, prop, tr in T:
    src = open(f"{sys.argv[1]}/mut_{name}.pyv").read()
    open(f"{sys.argv[1]}/harm_{name}__{prop}.pyv", "w").write(src + "\n" + tr + "\n")
    open(f"{sys.argv[1]}/sound_{name}__{prop}.pyv", "w").write(open('bus.pyv').read() + "\n" + tr + "\n")
    print(name, prop)
