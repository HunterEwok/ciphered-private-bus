#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""For the variants of bus_mutants.py whose named property is still preserved step by step (the removed rule
breaks an auxiliary fact first): a run of the variant in which the named property itself is violated.
Each run must be found on its variant and must be absent on the model.
A run may name what it speaks of by the constants of bus_traces_axioms.pyv.part, which no axiom of the model speaks of,
and say at its start how many devices, group states and sessions there are: a run found so is a run of the variant.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>__<property>.pyv, the run on the
variant, and sound_<name>__<property>.pyv, the same run on the model, and prints 'name property')"""
import re
import sys
NAMES = "".join(re.findall(r"^immutable constant (?!\w*_epoch:).*\n", open("bus_traces_axioms.pyv.part").read(), re.M))
# two members of one epoch and the host the group states name, none of them captured, each in its first session
MEMBERS = """  assert init
  assert (forall D. D = the_host | D = the_member | D = another_member) & (forall S. S = boot(the_member))
  assert the_host != the_member & the_host != another_member & the_member != another_member & (forall D. !bad(D))
  assert (forall D, E. oepoch(D) = g_epoch(E))
"""
# a permission between two members is taken away and given back; the other member never holds the group state between
LOST_PERMISSION = """sat trace {
""" + MEMBERS + """  assert (forall E. E = zero | E = approved_state | E = next_state | E = later_state)
  owner_decide(approved_state, the_host)
  owner_decide(next_state, the_host)
  owner_decide(later_state, the_host)
  bind(the_member)
  bind(another_member)
  take_state(the_member, approved_state)
  announce(the_member)
  announce(another_member)
  take_announce(the_member, another_member, *)
  take_state(the_member, next_state)
  see_line(the_member, another_member)
  take_state(the_member, later_state)
  take_announce_again(the_member, another_member, *)
  assert made_twice(the_member, boot(the_member), another_member, boot(another_member)) & !cut_off(the_member, boot(the_member), another_member, boot(another_member))
}"""
T = [
 # the adversary makes an update unavailable packet for a device and a host neither of them captured: an uncaptured
 #   device takes one the host never sent
 ('the_attacker_makes_update_unavailable_of_any_device', 'update_unavailable_taken_was_made_by_the_host', """sat trace {
  owner_decide
  create_group
  bind
  take_state
  restart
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
 ('update_unavailable_is_sent_to_a_member_not_behind', 'update_unavailable_comes_only_to_a_member_that_fell_behind', """sat trace {
  owner_decide
  create_group
  bind
  take_state
  restart
  host_certify
  announce
  announce
  take_announce
  host_send_state
  take_state
  take_cstate
  host_unavailable
  take_unavailable
  assert exists D, X, H, M. unav_taken(D, X, H, M) & !bad(D) & !bad(H) & le_e(hunav_low(D, X, H, M), s_epoch(D, X))
}"""),
 # ... and from a session the host ended before it was captured: a member takes one made in a session of the host
 #   that ended at its restart
 ('the_attacker_makes_update_unavailable_in_an_ended_session', 'update_unavailable_taken_was_made_by_the_host', """sat trace {
  owner_decide
  create_group
  bind
  take_state
  restart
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
 # any captured device makes a certificate packet: an uncaptured device holds a group state certificate the key of the
 #   host never signed; the adversary that holds the host makes a certificate packet in a session the host ended before
 #   it was captured: a member that holds that session takes a group state certificate the host never sent it
 ('the_attacker_sends_certificates_in_ended_sessions', 'accepted_certificate_packet_was_made_by_the_host', """sat trace {
  owner_decide
  create_group
  bind
  take_state
  restart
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
 ('the_attacker_makes_a_certificate_nobody_signed', 'held_certificate_is_signed_by_the_host_of_the_held_group_state', """sat trace {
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
 # the host answers with a group state certificate that is not its last: after a restart a device holds a group state
 # certificate older than the last one the host had signed when the device drew its session
 ('the_host_sends_a_certificate_that_is_not_its_last', 'certificate_is_no_older_than_the_session_that_took_it', """sat trace {
  owner_decide
  create_group
  bind
  take_state
  restart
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
  assert exists D, H, V. has_l(D) & !bad(D) & host(known(D), H) & !bad(H) & base_l(D, boot(D), known(D), V) & !le_l(V, held_l(D))
}"""),
 # the adversary makes packets of an uncaptured device: a setup packet it never sent is accepted
 ('the_attacker_makes_packets_of_uncompromised_devices', 'accepted_setup_packet_was_made_by_its_sender', """sat trace {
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
 ('the_attacker_makes_packets_of_uncompromised_devices', 'accepted_data_packet_was_made_by_its_sender', """sat trace {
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
 ('the_attacker_makes_packets_of_uncompromised_devices', 'accepted_end_of_transfer_flag_was_set_by_the_sender', """sat trace {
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
 # the adversary makes packets for a session the device ended before it was captured: a setup packet the device never
 # sent is accepted in that session
 ('the_attacker_has_the_keys_of_ended_sessions', 'no_forged_setup_packet_in_a_session_ended_before_the_compromise', """sat trace {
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
 ('the_attacker_has_the_keys_of_ended_sessions', 'no_forged_data_packet_in_a_session_ended_before_the_compromise', """sat trace {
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
 ('the_attacker_has_the_keys_of_ended_sessions', 'no_forged_end_of_transfer_in_a_session_ended_before_compromise', """sat trace {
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
 ('open_transfers_outlive_a_restart', 'accepted_packet_is_of_the_current_session_of_the_receiver', """sat trace {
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
 ('a_boot_count_is_used_again', 'packet_is_accepted_at_most_once', """sat trace {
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
 # a device takes the announcement of an older session of a receiver than the one it holds: it opens a transfer to
 #   the older session
 ('a_device_takes_an_older_announcement', 'no_packet_is_sent_to_an_older_session_of_the_receiver', """sat trace {
  owner_decide
  bind
  take_state
  compromise
  adv_announce
  take_announce
  adv_announce
  take_announce
  setup
  assert late_to
}"""),
 # a sender names any session of a receiver: it opens a transfer to a session older than the one whose announcement it
 # has taken
 ('a_sender_names_any_session_of_the_receiver', 'no_packet_is_sent_to_an_older_session_of_the_receiver', """sat trace {
  owner_decide
  bind
  take_state
  announce
  take_announce
  setup
  assert late_to
}"""),
 # a receiver loses an open transfer without raising its threshold: the setup packet is accepted again
 ('a_receiver_loses_a_transfer_and_raises_no_threshold', 'packet_is_accepted_at_most_once', """sat trace {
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
 ('a_device_does_not_compare_epochs', 'device_never_returns_to_an_epoch_it_left', """sat trace {
  owner_decide
  bind
  take_state
  assert exists D, W. left(D, W) & !(le_e(W, oepoch(D)) & W != oepoch(D))
}"""),
 # evidence that a key is copied is made of an uncaptured device: a device refuses an uncaptured one
 ('evidence_is_made_of_an_uncompromised_device', 'key_is_held_as_copied_only_if_its_device_is_compromised', """sat trace {
  adv_evidence
  take_evidence
  assert exists D, F. copied(D, F) & !bad(F)
}"""),
 # a device starts a session and does not write its boot count: after it announced the session it starts another
 #   one under the same count
 ('the_boot_count_is_not_written_at_a_start', 'no_second_session_under_a_boot_count_announced', """sat trace {
  restart
  announce
  restart
  assert count_twice
}"""),
 # a device takes an announcement signed with its own key under a higher boot count and does not write that count:
 #   it announces a session under it, and after a restart it starts another one under the same count
 ('a_device_does_not_write_the_boot_count_it_takes', 'no_second_session_under_a_boot_count_announced', """sat trace {
  compromise
  adv_announce
  take_own
  restart
  assert count_twice
}"""),
 # a device takes a group state and does not keep the owner key it is signed with: it takes the next one of the epoch
 #   under an owner key a thief confirmed
 ('a_device_does_not_keep_the_owner_key_it_takes', 'device_takes_one_owner_key_in_an_epoch', """sat trace {
  owner_decide
  bind
  take_state
  adv_steal
  adv_confirm
  adv_steal
  adv_decide
  take_state
  assert exists D, W, K1, K2. took_key(D, W, K1) & took_key(D, W, K2) & K1 != K2 & !bad(D)
}"""),
 # ... and a new device does not keep the owner key of the group state it is shown when it is bootstrapped
 ('a_new_device_does_not_keep_the_owner_key_it_is_shown', 'device_takes_one_owner_key_in_an_epoch', """sat trace {
  owner_decide
  create_group
  take_state
  restart
  bootstrap
  adv_steal
  adv_confirm
  adv_steal
  adv_decide
  take_state
  assert exists D, H, E, W, K1, K2. bootstrapped(D, H, E) & took_key(D, W, K1) & took_key(D, W, K2) & K1 != K2 & !bad(D)
}"""),
 # the keys of a pipe. A member sends its answer again only when the announcement comes again: the other member takes
 #   the next group state first, discards the answer and announces its session before the first one can take that
 #   announcement; nothing is on its way any more, and it has no keys
 ('an_answer_is_not_sent_again_in_a_new_group_state', 'linked_group_members_have_common_keys', """sat trace {
""" + MEMBERS + """  assert (forall E. E = zero | E = approved_state | E = next_state)
  owner_decide(approved_state, the_host)
  owner_decide(next_state, the_host)
  bind(the_member)
  bind(another_member)
  take_state(the_member, approved_state)
  take_state(another_member, approved_state)
  announce(the_member)
  announce(another_member)
  take_announce(the_member, another_member, *)
  take_announce(another_member, the_member, *)
  take_state(another_member, next_state)
  drop_answer(another_member, the_member, *, approved_state, *)
  announce(another_member)
  drop_announcement(the_member, another_member, *, next_state)
  take_state(the_member, next_state)
  announce(the_member)
  take_announce_again(another_member, the_member, *)
  take_answer(the_member, another_member, *)
  assert linked_members(the_member, another_member) & !announcement_open(the_member, another_member) & !announcement_open(another_member, the_member) & !answer_open(the_member, another_member) & !answer_open(another_member, the_member) & !holds_keys(another_member, the_member)
}"""),
 # ... a member that ended a pipe for a lost permission goes on in its session: a later group state gives the
 #   permission back, and the member makes a second answer for the same two sessions
 ('a_lost_permission_begins_no_new_session', 'second_answer_only_after_the_host_left_the_device_out', LOST_PERMISSION),
 # ... also where the pipe had no keys yet
 ('a_lost_permission_begins_a_new_session_only_after_the_keys', 'second_answer_only_after_the_host_left_the_device_out',
  LOST_PERMISSION),
 # ... a device that the host left out is bootstrapped again in the same session: the host makes a second answer for the
 #   same two sessions
 ('a_device_left_out_is_bootstrapped_again_in_the_same_session', 'group_member_and_its_host_have_common_keys', """sat trace {
""" + MEMBERS.replace("S = boot(the_member)", "S = boot(the_member) | S = later_session") + """  assert (forall E. E = zero | E = approved_state | E = next_state)
  owner_decide(approved_state, the_host)
  owner_decide(next_state, the_host)
  create_group(the_host, *)
  take_state(the_host, approved_state)
  restart(the_host, later_session)
  announce(the_host)
  announce(the_member)
  take_announce(the_host, the_member, *)
  take_state(the_host, next_state)
  bootstrap(the_host, the_member)
  announce(the_member)
  take_announce(the_host, the_member, *)
  take_announce(the_member, the_host, *)
  take_answer(the_host, the_member, *)
  take_answer(the_member, the_host, *)
  assert served(the_member, the_host) & exchange(the_host, the_member) & !announcement_open(the_member, the_host) & !announcement_open(the_host, the_member) & !answer_to_host_due(the_member, boot(the_member), the_host, boot(the_host)) & !answer_open(the_host, the_member) & made_twice(the_host, boot(the_host), the_member, boot(the_member))
}"""),
]
for name, prop, tr in T:
    src = open(f"{sys.argv[1]}/mut_{name}.pyv").read()
    open(f"{sys.argv[1]}/harm_{name}__{prop}.pyv", "w").write(src + "\n" + NAMES + tr + "\n")
    open(f"{sys.argv[1]}/sound_{name}__{prop}.pyv", "w").write(open('bus.pyv').read() + "\n" + NAMES + tr + "\n")
    print(name, prop)
