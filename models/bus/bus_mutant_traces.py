#!/usr/bin/env python3
"""For the variants of bus_mutants.py whose named property is still preserved step by step (the removed rule
breaks an auxiliary fact first): a run of the variant in which the named property itself is violated.
Each run must be found.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>__<property>.pyv and prints 'name property')"""
import sys
T = [
 # any captured device makes a report: an honest device holds a decision the main host's key never made
 ('forge', 'star_only_by_key', """sat trace {
  owner_decide
  join
  learn
  say_hello
  take_hello
  compromise
  adv_list
  adv_report
  take_list
  assert exists D, S. sknown(D, S) & !bad(D) & !s_legit(S)
}"""),
 # a captured device that is not the main host makes star decisions while the main host is honest
 ('honest_host_any_star', 'human_g_dec', """sat trace {
  owner_decide
  join
  learn
  say_hello
  take_hello
  compromise
  adv_star
  adv_list
  adv_report
  take_list
  adv_send_g
  adv_hello
  take_hello
  recv_g_dec
  assert exists K, L, S, H. acc_g_dec(K, L, S) & host(k_epoch(K), H) & !bad(H) & !s_honest(S)
}"""),
 # a list taken without a report: after a restart a device takes a list the main host never signed, with no
 # decision on a star the honest main host closed, and accepts in that star
 ('no_report', 'recv_no_star_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  say_hello
  take_hello
  host_list
  host_report
  take_list
  restart
  take_hello
  take_list
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  assert roll_r
}"""),
 # a restart keeps "the star state is known": the same harm with no report at all
 ('restart_keeps_conf', 'recv_no_star_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  say_hello
  take_hello
  host_list
  host_report
  take_list
  restart
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  assert roll_r
}"""),
 # a restart keeps open transfers: data of a transfer opened in the old session is accepted in the new one
 ('restart_keeps_open', 'this_session', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  restart
  adv_send_d
  recv_d_der
  assert old_sess
}"""),
 # a device that is not captured: the adversary makes a greeting, then a data packet, in its name
 ('forge_packet', 'authentic_g', """sat trace {
  owner_decide
  join
  learn
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  assert exists K, L. acc_g(K, L) & !bad(k_from(K)) & !sent_g(K, L)
}"""),
 ('forge_packet', 'authentic_d', """sat trace {
  owner_decide
  join
  learn
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  adv_send_d
  recv_d_der
  assert exists K, Q, C. acc_d(K, Q, C) & !bad(k_from(K)) & !sent_d(K, Q)
}"""),
 # the main host names itself the host of the star of another device and sends in it
 ('main_host_sends_in_child', 'send_main_host_own_star', """sat trace {
  owner_decide
  join
  learn
  host_star
  greet_dec
  assert exists K, L. sent_g(K, L) & host(k_epoch(K), k_from(K)) & k_root(K) != k_from(K)
}"""),
 ('honest_host_any_star', 'human_d_dec', """sat trace {
  owner_decide
  join
  learn
  say_hello
  take_hello
  compromise
  adv_star
  adv_list
  adv_report
  take_list
  adv_send_g
  adv_hello
  take_hello
  recv_g_dec
  adv_send_d
  recv_d_dec
  assert exists K, Q, S, H. acc_d_dec(K, Q, S) & host(k_epoch(K), H) & !bad(H) & !s_honest(S)
}"""),
 # a device draws a session number again: a greeting accepted in the first session with that number is accepted again
 ('session_reuse', 'at_most_once', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  greet_der
  say_hello
  take_hello
  recv_g_der
  restart
  restart
  take_hello
  recv_g_der
  assert dup
}"""),
 # a receiver that does not look at the rights of the star's root: the data follow the greeting
 ('recv_dec_no_right', 'human_d_dec', """sat trace {
  owner_decide
  join
  learn
  host_star
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_dec
  adv_send_d
  recv_d_dec
  assert exists K, Q, S, H. acc_d_dec(K, Q, S) & host(k_epoch(K), H) & !bad(H) & !right(k_epoch(K), s_root(S), k_to(K))
}"""),
 # a captured main host names itself the host of the star of another device: its data are accepted there
 ('main_host_in_child', 'main_host_own_star_d', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_star
  adv_hello
  take_hello
  adv_list
  adv_report
  take_list
  adv_send_g
  recv_g_dec
  adv_send_d
  recv_d_dec
  assert exists K, Q, C. acc_d(K, Q, C) & host(k_epoch(K), k_from(K)) & k_root(K) != k_from(K)
}"""),
 # the key of an ended session survives: a device captured after a restart opens a transfer in its earlier session
 ('old_session_key', 'ended_session_g', """sat trace {
  owner_decide
  join
  learn
  restart
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  assert exists K, L. acc_g(K, L) & gone(k_from(K), k_ss(K)) & !sent_g(K, L)
}"""),
 # ... and adds data to a transfer it opened before the restart
 ('old_session_key', 'ended_session_d', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  greet_der
  say_hello
  take_hello
  recv_g_der
  restart
  compromise
  adv_send_d
  recv_d_der
  assert exists K, Q, C. acc_d(K, Q, C) & gone(k_from(K), k_ss(K)) & !sent_d(K, Q)
}"""),
 # ... and a data packet with an end mark
 ('forge_packet', 'authentic_end', """sat trace {
  owner_decide
  join
  learn
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  adv_send_dl
  recv_d_der
  assert exists K, Q. acc_end(K, Q) & !bad(k_from(K)) & !sent_end(K, Q)
}"""),
 # ... and ends a transfer it opened before the restart
 ('old_session_key', 'ended_session_end', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  greet_der
  say_hello
  take_hello
  recv_g_der
  restart
  compromise
  adv_send_dl
  recv_d_der
  assert exists K, Q. acc_end(K, Q) & gone(k_from(K), k_ss(K)) & !sent_end(K, Q)
}"""),
 # the receiver takes the announcement of an older session of a sender after a newer one: a greeting of the older
 # session is accepted
 ('take_older_hello', 'peer_session', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  greet_der
  say_hello
  restart
  say_hello
  take_hello
  take_hello
  recv_g_der
  assert old_peer
}"""),
 # no sending step checks the session of the receiver that the sender holds: it sends in a transfer it opened to
 # the older session after it took the announcement of the newer one
 ('to_older_session', 'receiver_session', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  say_hello
  take_hello
  greet_der
  restart
  say_hello
  take_hello
  send_der
  assert late_to
}"""),
 # the main host forgets its decisions at a restart and gives a decision on a star a number it used before: a device
 # that held a later decision takes the earlier number after its own restart
 ('host_forgets', 'star_no_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  say_hello
  take_hello
  host_list
  host_report
  take_list
  restart
  host_star
  restart
  say_hello
  say_hello
  take_hello
  host_list
  host_report
  take_list
  assert exists D, S, N, H. sknown(D, S) & !bad(D) & host(known(D), H) & !bad(H) & ever_n(D, s_root(S), N) & !le_n(N, s_n(S))
}"""),
 # the main host puts an older decision on a star into a newer list: a device that took the newer decision
 # takes the older one back
 ('host_lists_old', 'star_no_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  host_star
  say_hello
  say_hello
  take_hello
  host_list
  host_report
  take_list
  host_list
  host_report
  take_list
  assert exists D, S, N, H. sknown(D, S) & !bad(D) & host(known(D), H) & !bad(H) & ever_n(D, s_root(S), N) & !le_n(N, s_n(S))
}"""),
 # the main host signs two lists under one number: a device that took the list with the newer decision takes
 # the one with the older decision
 ('list_number_reuse', 'star_no_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  say_hello
  take_hello
  host_list
  host_star
  host_list
  host_report
  take_list
  host_report
  take_list
  assert exists D, S, N, H. sknown(D, S) & !bad(D) & host(known(D), H) & !bad(H) & ever_n(D, s_root(S), N) & !le_n(N, s_n(S))
}"""),
 # the receiver loses an open transfer and its floor stays: the greeting is accepted again
 ('transfer_lost', 'at_most_once', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_send_g
  adv_hello
  take_hello
  recv_g_der
  forget_t
  recv_g_der
  assert dup
}"""),
 # the uncaptured main host answers a session with a list that is not its last: a device takes a list older than
 # the last list the main host had signed when the device drew its session
 ('any_list_reported', 'fresh_list', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_list
  host_list
  restart
  say_hello
  say_hello
  take_hello
  host_report
  take_list
  assert exists D, H, V. got_l(D) & !bad(D) & host(known(D), H) & !bad(H) & D != H & !early(D, boot(D)) &
    base_l(D, boot(D), known(D), V) & !le_l(V, held_l(D))
}"""),
 # a device does not compare the era of a first main state with its own: it moves back to an earlier era
 ('era_back', 'no_way_back', """sat trace {
  owner_decide
  join
  learn
  owner_first
  owner_hand
  move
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
    print(name, prop)
