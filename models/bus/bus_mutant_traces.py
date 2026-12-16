#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""For the variants of bus_mutants.py whose named property is still preserved step by step (the removed rule
breaks an auxiliary fact first): a run of the variant in which the named property itself is violated.
Each run must be found on its variant and must be absent on the model.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>__<property>.pyv, the run on the
variant, and sound_<name>__<property>.pyv, the same run on the model, and prints 'name property')"""
import sys
T = [
 # the adversary makes an update unavailable packet for a device and a host neither of them captured: an uncaptured
 #   device takes one the host never sent
 ('forge_unavailable', 'unavailable_authentic', """sat trace {
  owner_decide
  bind
  bind
  take_state
  host_certify
  announce
  announce
  take_announce
  host_send_state
  take_state
  take_cstate
  adv_unavailable
  take_unavailable
  assert exists D, X, H, M. unav_taken(D, X, H, M) & !hunav_sent(D, X, H, M) & !bad(D) & !bad(H)
}"""),
 # the host answers a session of an epoch for which it keeps the owner key update records with an update unavailable
 #   packet: an uncaptured device takes it though it has not fallen behind
 ('unavailable_in_window', 'unavailable_only_behind', """sat trace {
  owner_decide
  bind
  bind
  take_state
  host_certify
  announce
  announce
  take_announce
  host_send_state
  take_state
  take_cstate
  host_unavailable
  take_unavailable
  assert exists D, X, H, M. unav_taken(D, X, H, M) & !bad(D) & !bad(H) & le_e(hlow(H), oepoch(D))
}"""),
 # ... and from a session the host ended before it was captured: a member takes one made in a session of the host
 #   that ended at its restart
 ('forge_unavailable_ended', 'unavailable_authentic', """sat trace {
  owner_decide
  bind
  bind
  take_state
  host_certify
  announce
  announce
  take_announce
  host_send_state
  take_state
  take_cstate
  restart
  compromise
  adv_unavailable
  take_unavailable
  assert exists D, X, H, M. unav_taken(D, X, H, M) & !hunav_sent(D, X, H, M) & gone(H, M) & !bad(D)
}"""),
 # any captured device makes a certificate packet: an uncaptured device holds a group state certificate the key of the host never signed
 # the adversary holding the host makes a certificate packet in a session the host ended before it was captured: a member
 #   that holds that session takes a group state certificate the host never sent it
 ('old_session_state_packet', 'authentic_state', """sat trace {
  owner_decide
  bind
  bind
  take_state
  host_certify
  announce
  announce
  take_announce
  take_state
  restart
  compromise
  adv_send_state
  take_cstate
  assert exists D, X, M, B, H. acc_state(D, X, M, B) & host(l_gstate(B), H) & !hstate_packet(D, X, M, B) & gone(H, M) & !bad(D)
}"""),
 ('forge', 'state_by_host_key', """sat trace {
  owner_decide
  bind
  announce
  take_announce
  compromise
  adv_send_state
  take_state
  take_cstate
  assert exists D. has_l(D) & !bad(D) & !l_legit(the_l(D))
}"""),
 # the host answers with a group state certificate that is not its last: after a restart a device holds a group state certificate older than the last one the host had signed when the device drew its session
 ('any_cstate_sent', 'fresh_cstate', """sat trace {
  owner_decide
  bind
  bind
  take_state
  host_certify
  announce
  announce
  take_announce
  host_send_state
  take_state
  take_cstate
  host_certify
  restart
  announce
  take_announce
  host_send_state
  take_cstate
  assert exists D, H, V. has_l(D) & !bad(D) & host(known(D), H) & !bad(H) & !early(D, boot(D)) & base_l(D, boot(D), known(D), V) & !le_l(V, held_l(D))
}"""),
 # the adversary makes packets of an uncaptured device: a setup packet it never sent is accepted
 ('forge_packet', 'authentic_setup', """sat trace {
  owner_decide
  bind
  take_state
  adv_send_setup
  announce
  take_announce
  recv_setup
  assert exists K, L. acc_setup(K, L) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_setup(K, L)
}"""),
 # ... and a data packet
 ('forge_packet', 'authentic_d', """sat trace {
  owner_decide
  bind
  take_state
  adv_send_setup
  announce
  take_announce
  recv_setup
  adv_send_d
  recv_d
  assert exists K, Q, C. acc_d(K, Q, C) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_d(K, Q)
}"""),
 # ... and an end mark
 ('forge_packet', 'authentic_end', """sat trace {
  owner_decide
  bind
  take_state
  adv_send_setup
  announce
  take_announce
  recv_setup
  adv_send_dl
  recv_d
  assert exists K, Q. acc_end(K, Q) & !bad(k_from(K)) & !bad(k_to(K)) & !sent_end(K, Q)
}"""),
 # the adversary makes packets for a session the device ended before it was captured: a setup packet the device never sent is accepted in that session
 ('old_session_key', 'ended_session_setup', """sat trace {
  owner_decide
  bind
  take_state
  announce
  restart
  compromise
  adv_send_setup
  take_announce
  recv_setup
  assert exists K, L. acc_setup(K, L) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_setup(K, L)
}"""),
 # ... and a data packet
 ('old_session_key', 'ended_session_d', """sat trace {
  owner_decide
  bind
  take_state
  announce
  restart
  compromise
  adv_send_setup
  take_announce
  recv_setup
  adv_send_d
  recv_d
  assert exists K, Q, C. acc_d(K, Q, C) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_d(K, Q)
}"""),
 # ... and an end mark
 ('old_session_key', 'ended_session_end', """sat trace {
  owner_decide
  bind
  take_state
  announce
  restart
  compromise
  adv_send_setup
  take_announce
  recv_setup
  adv_send_dl
  recv_d
  assert exists K, Q. acc_end(K, Q) & gone(k_from(K), k_ss(K)) & !bad(k_to(K)) & !sent_end(K, Q)
}"""),
 # a restart keeps the open transfers: a data packet made for the session before the restart is accepted
 ('restart_keeps_open', 'this_session', """sat trace {
  owner_decide
  bind
  take_state
  compromise
  adv_send_setup
  adv_announce
  take_announce
  recv_setup
  restart
  adv_send_d
  recv_d
  assert old_sess
}"""),
 # a device draws a session number it has used: a setup packet accepted before the restart is accepted again
 ('session_reuse', 'at_most_once', """sat trace {
  owner_decide
  bind
  take_state
  compromise
  adv_send_setup
  adv_announce
  take_announce
  recv_setup
  restart
  take_announce
  recv_setup
  assert dup
}"""),
 # a device takes the announcement of an older session than the one it holds: it accepts a setup packet of the older session
 ('take_older_announcement', 'peer_session', """sat trace {
  owner_decide
  bind
  take_state
  compromise
  adv_announce
  take_announce
  adv_announce
  take_announce
  adv_send_setup
  recv_setup
  assert old_peer
}"""),
 # a sender names any session of a receiver: it opens a transfer to a session older than the one whose announcement it has taken
 ('to_older_session', 'receiver_session', """sat trace {
  owner_decide
  bind
  take_state
  adv_announce
  take_announce
  setup
  assert late_to
}"""),
 # a receiver loses an open transfer without raising its threshold: the setup packet is accepted again
 ('transfer_lost', 'at_most_once', """sat trace {
  owner_decide
  bind
  take_state
  compromise
  adv_send_setup
  adv_announce
  take_announce
  recv_setup
  forget_t
  recv_setup
  assert dup
}"""),
 # a device does not compare the epoch of a group state with its own: it moves back to an earlier epoch
 ('epoch_back', 'no_way_back', """sat trace {
  owner_decide
  bind
  take_state
  assert exists D, W. left(D, W) & !(le_e(W, oepoch(D)) & W != oepoch(D))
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
