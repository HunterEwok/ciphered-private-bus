#!/usr/bin/env python3
"""Variants of bus.pyv with one rule removed, each with the properties the rule is there for.
The proof of each named property must fail on the variant; where the proof of the variant fails only on an
auxiliary fact, bus_mutant_traces.py holds a run of the variant that violates the named property.
Every `safety` line of bus.pyv must be named here at least once: check_bus.sh fails otherwise.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and alarm.list ('step property name'), and prints
'name property', one line per pair)"""
import sys
src = open('bus.pyv').read()
LEARN = "  !le_e(l_epoch(l), known(d)) & bound(d) & chained(oera(d), e_era(l_epoch(l))) & !closed_at(known(d)) &\n"
CHAINED = "  le_a(a, b) & (forall W. le_a(a, W) & W != b & le_a(W, b) -> handed(W) & hs(W) = g_suite)\n"
HOSTED = "  (exists H. host(l_epoch(l), H) & peer(d, H, m)) &\n"
SUSPEND = "  host(known(h), h) & r != h & member(known(h), r) &\n"
SIGNED = "  (new(ltop(E)) = if E = known(h) then l_num(l) else ltop(E)) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l) &\n  (new(l_honest(B)) <-> l_honest(B) | B = l) &\n"
RANK = "  !le_c(c, last_c(k)) & c != lim(k) & le_c(c, lim(k)) &\n"
TAKE = "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & open(k, len) &\n"
END = "  !fin(k) & (m = last -> !le_q(q, last_q(k))) &\n"
NAME = "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t) & (forall S. peer(d, t, S) -> le_s(S, x))\n"
SHOWS = "definition shows(l: lst, f: dev) = l_copied(l, f) & evidence(f)\n"
NAMES = "  (forall F. l_copied(l, F) <-> copied(h, F) & member(known(h), F)) &\n"
HOLDS = "  (forall R. l_susp(l, R) <-> susp(known(h), R)) &\n"
RESTART = "  modifies boot, used_s, s_era, has_l, next_t, mine, open, seen, floor_t, gone, peer, has_peer, adopted, pending, base_l\n"
TAKE_LIST = "transition take_list(d: dev, m: sess, l: lst)\n  modifies has_l, the_l, held_l, ever_l, old_peer, copied, peer, open, from_copied, acted, own_used, ever_copied\n  rep_list(d, boot(d), m, l) &"
RECV = "  net_g(k, len) & k_epoch(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n"
ADV = "  (bad(k_from(k)) & !gone(k_from(k), k_ss(k)) | bad(k_to(k))) & "
ADV_OLD = "  (bad(k_from(k)) | bad(k_to(k))) & "
MUTS = {
  # the owner and the main state
  'no_sig': ('only_owner', [(" & bound(h) & host(e, h) & chained(oera(h), e_era(e)) &", " & bound(h) & chained(oera(h), e_era(e)) &", 1)]),
  'unbound': ('join_first', [(LEARN, LEARN.replace(" & bound(d)", ""), 1)]),
  'main_rollback': ('no_rollback', [(LEARN, LEARN.replace("!le_e(l_epoch(l), known(d)) & ", ""), 1)]),
  'close_any_number': ('closed_is_last closed_empty', [("  is_top(e) &\n  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", "  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", 1)]),
  'decide_top': ('top_is_closing', [("  e != zero & !is_top(e) & (forall E.", "  e != zero & (forall E.", 1)]),
  # the eras of the owner keys
  'era_unwritten': ('held_era', [("copied, peer, from_copied, acted, oera, left, moved, pending, gone, own_used, ever_copied\n", "copied, peer, from_copied, acted, left, moved, pending, gone, own_used, ever_copied\n", 1),
                                 ("  (new(oera(D)) = if D = d then e_era(l_epoch(l)) else oera(D)) &\n", "", 1)]),
  'no_record': ('move_by_record era_by_era', [(CHAINED, "  le_a(a, b)\n", 1)]),
  'any_suite': ('move_by_record era_by_era', [(CHAINED, CHAINED.replace(" & hs(W) = g_suite", ""), 1)]),
  'closed_moves': ('closing_final', [(LEARN, LEARN.replace(" & !closed_at(known(d))", ""), 1)]),
  'closed_announces': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", 1)]),
  'closed_takes_evidence': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The honest main host takes the evidence", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The honest main host takes the evidence", 1)]),
  'closed_takes_closing': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The lifetime of a session runs out", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The lifetime of a session runs out", 1)]),
  # the closing of a later era is taken with no record of a change of the owner key; it leaves the device its session
  'closing_no_record': ('move_by_record', [(" & closed_at(e) & chained(oera(d), e_era(e)) &\n", " & closed_at(e) &\n", 1)]),
  'closing_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & e_era(e) != oera(d) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n", 1)]),
  # the lifetime of a session: the session runs out and the device goes on in it; the key of the session is kept
  'expired_goes_on': ('ended_session_unused', [("  modifies pending, gone\n  (new(pending(D)) <-> pending(D) | D = d) &\n", "  modifies gone\n", 1)]),
  'expired_keeps_key': ('move_ends_session', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d))\n", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X))\n", 1)]),
  'closed_takes_announcement': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", 1)]),
  'era_back': ('no_way_back', [(CHAINED, CHAINED.replace("  le_a(a, b) & (", "  ("), 1)]),
  'era_skipped': ('era_by_era', [(CHAINED, "  le_a(a, b) & (a != b -> handed(a) & hs(a) = g_suite)\n", 1)]),
  'moved_greets': ('waits_for_session session_one_era_s', [("  !pending(k_from(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k)))\n\n# An honest device sends a data packet", "  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k)))\n\n# An honest device sends a data packet", 1)]),
  'move_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & e_era(l_epoch(l)) != oera(d) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n", 1)]),
  'moved_accepts': ('waits_for_session session_one_era_r', [("  !pending(k_to(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k)))\n\n# The receiver forgets", "  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k)))\n\n# The receiver forgets", 1)]),
  'host_right_missing': ('main_star_all', [("  (new(member(e, D)) & D != h -> new(right(e, h, D))) &\n", "", 1)]),
  'host_not_member': ('host_is_member', [("  new(member(e, h)) &\n", "", 1)]),
  # the introduction of a new device
  'intro_any_member': ('intro_by_host', [("  host(known(h), h) & !bound(d) &", "  !bound(d) &", 1)]),
  'intro_other_era': ('shown_by_intro', [(" & !bound(d) & oera(d) = oera(h) &", " & !bound(d) &", 1)]),
  'intro_stopped': ('stops_on_own_copy', [("  !copied(d, d) &\n  !copied(d, h) &\n", "  !copied(d, h) &\n", 1)]),
  'intro_from_copied': ('nothing_from_copied', [("  !copied(d, h) &\n  (new(from_copied) <-> from_copied | copied(d, h)) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  'intro_expired': ('waits_for_session', [(" &\n  !pending(d)\n\n# A device accepts a newer main state", "\n\n# A device accepts a newer main state", 1)]),
  'shown_forgotten': ('shown_kept', [(" &\n  le_e(shown(d), l_epoch(l))\n", "\n", 1)]),
  # suspensions and certified states
  'host_suspends_itself': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & r != h", ""), 1)]),
  'host_suspends_outsider': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & member(known(h), r)", ""), 1)]),
  'other_state': ('state_by_host_key', [("  rep_list(d, boot(d), m, l) & l_epoch(l) = known(d) & le_l(", "  rep_list(d, boot(d), m, l) & le_l(", 1)]),
  'forge_list': ('signed_by_host', [("  host(l_epoch(l), h) & bad(h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", "  host(l_epoch(l), h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", 1)]),
  'forge': ('state_by_host_key', [("  l_legit(l) & host(l_epoch(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  bad(h) &\n", 1)]),
  'no_report': ('state_by_host_key fresh_state', [("  rep_list(d, boot(d), m, l) & l_epoch(l) = known(d) &", "  l_epoch(l) = known(d) &", 1)]),
  'learn_no_report': ('state_by_host_key fresh_state', [("  rep_list(d, boot(d), m, l) &\n" + HOSTED, HOSTED, 1)]),
  'old_report': ('fresh_state', [(TAKE_LIST, TAKE_LIST.replace("l: lst)", "l: lst, n: sess)").replace("rep_list(d, boot(d), m, l)", "rep_list(d, n, m, l)"), 1)]),
  'restart_keeps_list': ('fresh_state', [(RESTART, RESTART.replace(" has_l,", ""), 1), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n  (new(base_l(", "  (new(base_l(", 1)]),
  'list_rollback': ('list_no_rollback', [(" & le_l(held_l(d), l_num(l)) &\n", " &\n", 1)]),
  'restart_forgets_list': ('list_no_rollback', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, held_l") + "  new(held_l(d)) = zero_l & (forall D. D != d -> new(held_l(D)) = held_l(D)) &\n", 1)]),
  'host_lists_part': ('list_is_current', [(HOLDS, "  (forall R. l_susp(l, R) -> susp(known(h), R)) &\n", 2)]),
  'suspension_without_list': ('list_is_current suspension_certified', [("  modifies susp, ltop, l_legit, l_honest, acted, own_used\n" + SUSPEND + "  l_epoch(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n  (forall R. l_susp(l, R) <-> susp(known(h), R) | R = r) &\n" + NAMES + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n" + SIGNED,
                                                  "  modifies susp, acted, own_used\n" + SUSPEND + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n", 1)]),
  'list_number_reuse': ('list_is_current one_list_per_number', [("  host(known(h), h) & l_epoch(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n", "  host(known(h), h) & l_epoch(l) = known(h) &\n", 1)]),
  'any_list_reported': ('fresh_list', [("  l_num(l) = ltop(known(h)) &\n", "", 1)]),
  # no packet against a suspension, and none before the certified state
  'send_ignores_suspension': ('suspension_kept', [("  !susp_for(k_from(k), k_from(k)) &\n", "", 2)]),
  'recv_ignores_suspension': ('suspension_kept', [("  !susp_for(k_to(k), k_from(k)) &\n", "", 2)]),
  'send_unready': ('state_first', [("  ready(k_from(k)) &\n", "", 1)]),
  'recv_unready': ('state_first', [("  (host(known(k_to(k)), k_from(k)) | ready(k_to(k))) &\n", "", 1)]),
  # accepting
  'recv_no_check': ('accept_g', [("  allowed(known(k_to(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'forge_packet': ('authentic_g authentic_d authentic_end', [(ADV + "(new(net_dl(K, Q))", "  (new(net_dl(K, Q))", 1),
                                                 (ADV + "(new(net_g(K, L))", "  (new(net_g(K, L))", 1),
                                                 (ADV + "(new(net_d(K, Q))", "  (new(net_d(K, Q))", 1)]),
  'old_session_key': ('ended_session_g ended_session_d ended_session_end', [(ADV + "(new(net_dl(K, Q))", ADV_OLD + "(new(net_dl(K, Q))", 1),
                                                          (ADV + "(new(net_g(K, L))", ADV_OLD + "(new(net_g(K, L))", 1),
                                                          (ADV + "(new(net_d(K, Q))", ADV_OLD + "(new(net_d(K, Q))", 1)]),
  # the adversary holds a device, and the device ends a session: the session is ended for the adversary too
  'captured_session_ends': ('ended_session_g ended_session_d ended_session_end ended_session_report',
                            [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d)) &\n", 1)]),
  'no_state': ('this_state', [(RECV, RECV.replace(" & k_epoch(k) = known(k_to(k))", ""), 1)]),
  'no_session': ('this_session', [(RECV, RECV.replace(" & k_rs(k) = boot(k_to(k))", ""), 1)]),
  'restart_keeps_open': ('this_session', [(RESTART, RESTART.replace(" open,", ""), 1),
                                          ("  (new(open(K, L)) <-> open(K, L) & k_to(K) != d) &\n  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(floor_t(D, F)) = if D = d then zero_t else floor_t(D, F))\n\n# A device announces its session number",
                                           "  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(floor_t(D, F)) = if D = d then zero_t else floor_t(D, F))\n\n# A device announces its session number", 1)]),
  'session_reuse': ('at_most_once', [("  !le_s(s, boot(d)) &\n", "", 1)]),
  'two_lengths': ('at_most_once', [("  (forall L. !open(k, L)) & !le_t(", "  !open(k, len) & !le_t(", 1)]),
  'no_floor_t': ('at_most_once floors_kept', [("  (forall L. !open(k, L)) & !le_t(k_tid(k), floor_t(k_to(k), k_from(k))) &\n", "  (forall L. !open(k, L)) &\n", 1)]),
  'no_floor_q': ('at_most_once length floors_kept', [("  !le_q(q, floor_q(k)) & le_q(q, len) &\n", "  le_q(q, len) &\n", 1)]),
  'no_once': ('at_most_once limit_one_packet_one_rank', [("  !seen(k, q) &\n", "", 1)]),
  'no_greeting': ('after_greeting accept_d', [(TAKE, "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) &\n", 1)]),
  # the end mark
  'mark_ignored': ('end_kept authentic_end', [(TAKE, "  (net_dl(k, q) | net_d(k, q)) & open(k, len) &\n", 1)]),
  'send_after_end': ('end_is_last', [(END, "  (m = last -> !le_q(q, last_q(k))) &\n", 1)]),
  'end_not_above': ('end_is_last', [(END, "  !fin(k) &\n", 1)]),
  # the one session of a sender
  'any_peer_session': ('announced_first peer_session', [("  peer(k_to(k), k_from(k), k_ss(k)) &\n", "", 1)]),
  'take_older_hello': ('peer_session', [("  hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  hello(f, s) & d != f &\n", 1)]),
  'self_hello': ('no_own_session', [("  hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) &\n", 1)]),
  # a report of the main host is a packet of a session of the main host
  'report_any_session': ('peer_session', [("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "", 1)]),
  'learn_any_session': ('peer_session', [(HOSTED, "  (exists H. host(l_epoch(l), H)) &\n", 1)]),
  'old_session_report': ('ended_session_report', [("  l_legit(l) & host(l_epoch(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  l_legit(l) & host(l_epoch(l), h) & (bad(h) | bad(d)) &\n", 1)]),
  'report_to_itself': ('no_own_report', [("hello(d, n) & d != h & l_honest(l)", "hello(d, n) & l_honest(l)", 1)]),
  # the one session of a receiver
  'to_older_session': ('receiver_session', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t)\n", 1)]),
  # a copied key
  'evidence_unchecked': ('copied_only_captured', [(SHOWS, "definition shows(l: lst, f: dev) = l_copied(l, f)\n", 1)]),
  'copied_announces': ('nothing_from_copied', [("  !copied(d, f) &\n  (new(from_copied)", "  (new(from_copied)", 1)]),
  'to_copied_key': ('nothing_to_copied', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = (forall S. peer(d, t, S) -> le_s(S, x))\n", 1)]),
  'report_to_copied': ('nothing_to_copied', [("  !copied(h, d) &\n", "", 1)]),
  'intro_copied': ('nothing_to_copied', [(" & oera(d) = oera(h) & !copied(h, d) &\n", " & oera(d) = oera(h) &\n", 1)]),
  'list_without_evidence': ('list_names_copied', [(NAMES, "", 3)]),
  # a device that holds evidence that its own key is copied goes on: it sends, it accepts
  'copied_sends': ('stops_on_own_copy', [("  !copied(k_from(k), k_from(k)) &\n", "", 2)]),
  'copied_accepts': ('stops_on_own_copy', [("  !copied(k_to(k), k_to(k)) &\n", "", 2)]),
  'restart_forgets_evidence': ('evidence_kept', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, copied") + "  (new(copied(D, F)) <-> copied(D, F) & D != d) &\n", 1)]),
  'evidence_without_list': ('list_names_copied', [("  evidence(f) & !host(known(d), d) &\n", "  evidence(f) &\n", 1)]),
  # an assumption lifted: evidence that a key is copied can be made of an uncaptured device (assumption 10)
  'evidence_forged': ('copied_only_captured', [("  bad(f) &\n  (new(evidence(F)) <-> evidence(F) | F = f)\n", "  (new(evidence(F)) <-> evidence(F) | F = f)\n", 1)]),
  # an assumption on the memory of a device lifted: the main host forgets its suspensions at a restart (assumption 6);
  # a device holds the number of a main state and the rights of an older one (assumption 7);
  # a receiver loses an open transfer without raising its floor (assumption 8)
  'stale_state': ('send_g', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "  (exists E. issued(E) & le_e(E, known(k_from(k))) & allowed(E, k_from(k), k_to(k))) &\n", 1)]),
  'host_forgets': ('list_is_current', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, susp") + "  (new(susp(E, R)) <-> susp(E, R) & !host(E, d)) &\n", 1)]),
  'transfer_lost': ('at_most_once', [("  modifies floor_t, open, seen, acted\n  !le_t(t, floor_t(d, f)) &\n  (new(floor_t(D, F)) = if D = d & F = f then t else floor_t(D, F)) &\n",
                                      "  modifies open, seen, acted\n  !le_t(t, floor_t(d, f)) &\n", 1)]),
  'no_len': ('length', [("  !le_q(q, floor_q(k)) & le_q(q, len) &\n", "  !le_q(q, floor_q(k)) &\n", 1)]),
  'no_limit': ('limit_below', [(RANK, "  !le_c(c, last_c(k)) &\n", 1)]),
  'same_rank': ('limit_one_rank_one_packet', [(RANK, "  c != lim(k) & le_c(c, lim(k)) &\n", 1)]),
  # sending
  'sender_no_check': ('send_g', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'send_unopened': ('send_d send_length', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  q != zero_q & le_q(q, len) &\n", 1)]),
  'tid_reuse': ('one_length', [("  !le_t(k_tid(k), next_t(k_from(k))) &\n", "", 1)]),
  'send_over_length': ('send_length', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  mine(k, len) & q != zero_q &\n", 1)]),
}
# The alarms. Ten properties say "this flag is never raised"; such a property is empty at a step that does not
# raise the flag. For every step that sends or accepts a packet or a report and every flag it must carry: the
# removal that lets the step do the forbidden thing, after which the property must fail at that very step.
SEND = ['greet', 'send']
RECV_STEPS = ['recv_g', 'recv_d']
ALARMS = {}
for st in SEND:
    ALARMS[(st, 'suspension_kept')] = 'send_ignores_suspension'
    ALARMS[(st, 'receiver_session')] = 'to_older_session'
    ALARMS[(st, 'nothing_to_copied')] = 'to_copied_key'
ALARMS[('greet', 'state_first')] = 'send_unready'
for st in RECV_STEPS:
    ALARMS[(st, 'suspension_kept')] = 'recv_ignores_suspension'
    ALARMS[(st, 'this_session')] = 'no_session' if st == 'recv_g' else 'no_greeting'
    ALARMS[(st, 'this_state')] = 'no_state' if st == 'recv_g' else 'no_greeting'
    ALARMS[(st, 'at_most_once')] = 'two_lengths' if st == 'recv_g' else 'no_once'
    ALARMS[(st, 'peer_session')] = 'any_peer_session' if st == 'recv_g' else 'no_greeting'
    ALARMS[(st, 'nothing_from_copied')] = 'any_peer_session' if st == 'recv_g' else 'no_greeting'
ALARMS[('recv_g', 'state_first')] = 'recv_unready'
ALARMS[('recv_g', 'floors_kept')] = 'no_floor_t'
ALARMS[('recv_d', 'floors_kept')] = 'no_floor_q'
for st, name in (('take_list', 'report_any_session'), ('learn', 'learn_any_session')):
    ALARMS[(st, 'peer_session')] = name
    ALARMS[(st, 'nothing_from_copied')] = name
ALARMS[('take_hello', 'nothing_from_copied')] = 'copied_announces'
ALARMS[('host_report', 'nothing_to_copied')] = 'report_to_copied'
ALARMS[('introduce', 'nothing_to_copied')] = 'intro_copied'
ALARMS[('introduce', 'nothing_from_copied')] = 'intro_from_copied'
# Three more properties say "this flag is never raised for any device": `stops_on_own_copy`, `waits_for_session`
# and `closed_is_silent`. Each is empty at a step that neither checks the condition nor raises the flag, so the
# steps that must carry each flag are listed here, each with the devices that take the step, and the text of the
# model is compared with the list: the step holds the condition and raises the flag for that device. That every
# such condition is needed is shown by its single removal (bus_sweep.py), after which the proof must fail.
# A step of a device that holds evidence that its own key is copied, and a step of a device that has to start a
# session: every step of a device but the restart, the end of the lifetime of a session and, for the first, the
# two forgetting steps.
ACTORS = {'join': ['d'], 'introduce': ['h', 'd'], 'learn': ['d'], 'learn_host': ['h'], 'take_closing': ['d'],
          'say_hello': ['d'], 'take_hello': ['d'], 'take_evidence': ['d'], 'host_evidence': ['h'],
          'host_suspend': ['h'], 'host_cancel': ['h'], 'host_list': ['h'], 'host_report': ['h'], 'take_list': ['d'],
          'greet': ['k_from(k)'], 'send': ['k_from(k)'], 'recv_g': ['k_to(k)'], 'recv_d': ['k_to(k)'],
          'forget_t': ['d'], 'forget_q': ['k_to(k)']}
FORGETS = ['forget_t', 'forget_q']
# The steps of the owner, of the adversary and of the environment carry no flag, and neither do the restart and
# the end of the lifetime of a session.
NO_ACTOR = ['owner_decide', 'owner_close', 'owner_hand', 'restart', 'expire', 'adv_hello', 'adv_evidence', 'adv_list',
            'adv_report', 'adv_send_g', 'adv_send_d', 'adv_send_dl', 'compromise']
# A step of a device that holds the closing of its group, where no other condition of the step stops it: a main
# state that has a main host, a member or a right is no closing (`closed_empty`, `aux_l_legit`), so every other
# step of a device is stopped by what it reads of its main state.
CLOSED = ['take_closing', 'say_hello', 'take_hello', 'take_evidence']
def inventory(src):
    import re
    body = {m.group(1): [c.strip() for c in m.group(2).split(' &\n')]
            for m in re.finditer(r'^transition (\w+)\(.*?\)\n  modifies .*?\n((?:  .*\n)+)', src, re.M)}
    assert sorted(body) == sorted(list(ACTORS) + NO_ACTOR), sorted(set(body) ^ set(list(ACTORS) + NO_ACTOR))
    def carries(step, cond, cell, when):
        cs = body[step]
        assert cond in cs, (step, cond)
        assert any(c.startswith('(new(%s(D)) <-> %s(D) | ' % (cell, cell)) and when in c for c in cs), (step, cell, when)
    for step, devs in ACTORS.items():
        for x in devs:
            carries(step, '!pending(%s)' % x, 'acted', 'D = %s & pending(%s)' % (x, x))
            if step not in FORGETS: carries(step, '!copied(%s, %s)' % (x, x), 'own_used', 'D = %s & copied(%s, %s)' % (x, x, x))
    for step in CLOSED:
        x = ACTORS[step][0]
        carries(step, '!closed_at(known(%s))' % x, 'spoke', 'D = %s & closed_at(known(%s))' % (x, x))
    for step in body:
        for cell in ('acted', 'own_used', 'spoke'):
            listed = step in ACTORS and (cell == 'acted' or cell == 'own_used' and step not in FORGETS or cell == 'spoke' and step in CLOSED)
            assert listed or all('new(%s(' % cell not in c for c in body[step]), (step, cell)
if __name__ == '__main__':
    import re
    steps = re.findall(r'^transition (\w+)\(', src, re.M)
    assert [t for t in steps if t in ('greet', 'send')] == SEND, steps
    assert [t for t in steps if t.startswith('recv_')] == RECV_STEPS, steps
    flags = dict(re.findall(r'^safety \[(\w+)\] !(\w+)$', src, re.M))
    assert sorted(flags) == sorted({p for _, p in ALARMS}), flags
    inventory(src)
    with open(f"{sys.argv[1]}/alarm.list", "w") as f:
        for (st, p), name in ALARMS.items():
            assert name in MUTS, name
            f.write(f"{st} {p} {name}\n")
    for name, (prop, subs) in MUTS.items():
        t = src
        for old, new, n in subs:
            assert t.count(old) == n, (name, old, t.count(old))
            t = t.replace(old, new)
        open(f"{sys.argv[1]}/mut_{name}.pyv", "w").write(t)
        for p in prop.split():
            print(name, p)
