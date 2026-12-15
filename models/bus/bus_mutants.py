#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Variants of bus.pyv with one rule removed, each with the properties the rule is there for.
The proof of each named property must fail on the variant; where the proof of the variant fails only on an
auxiliary fact, bus_mutant_traces.py holds a run of the variant that violates the named property.
Every `safety` line of bus.pyv must be named here at least once: check_bus.sh fails otherwise.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and alarm.list ('step property name'), and prints
'name property', one line per pair)"""
import sys
src = open('bus.pyv').read()
LEARN = "  !le_g(l_gstate(l), known(d)) & bound(d) & chained(oepoch(d), g_epoch(l_gstate(l))) & !closed_at(known(d)) &\n"
CHAINED = "  le_e(a, b) & (forall W. le_e(a, W) & W != b & le_e(W, b) -> updated(W) & upd_suite(W) = g_suite)\n"
HOSTED = "  (exists H. host(l_gstate(l), H) & peer(d, H, m)) &\n"
SUSPEND = "  host(known(h), h) & r != h & member(known(h), r) &\n"
SIGNED = "  (new(ltop(E)) = if E = known(h) then l_num(l) else ltop(E)) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l) &\n  (new(l_honest(B)) <-> l_honest(B) | B = l) &\n"
RANK = "  !le_c(c, last_c(k)) & c != lim(k) & le_c(c, lim(k)) &\n"
TAKE = "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & open(k, len) &\n"
END = "  !fin(k) & (m = last -> !le_q(q, last_q(k))) &\n"
NAME = "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t) & (forall S. peer(d, t, S) -> le_s(S, x))\n"
NAMES = "  (forall F. l_copied(l, F) <-> copied(h, F) & member(known(h), F)) &\n"
HOLDS = "  (forall R. l_susp(l, R) <-> susp(known(h), R)) &\n"
RESTART = "  modifies boot, used_s, s_epoch, has_l, next_t, mine, open, seen, threshold_t, gone, peer, has_peer, adopted, pending, base_l\n"
SHOWS = "definition shows(l: cstate, f: dev) = l_copied(l, f) & evidence(f)\n"
TAKE_LIST = "transition take_cstate(d: dev, m: sess, l: cstate)\n  modifies has_l, the_l, held_l, ever_l, old_peer, copied, peer, open, from_copied, acted, own_used, ever_copied, after_no_update, spoke\n  state_packet(d, boot(d), m, l) &"
RECV = "  net_setup(k, len) & k_gstate(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n"
ADV = "  (bad(k_from(k)) & !gone(k_from(k), k_ss(k)) | bad(k_to(k))) & "
ADV_OLD = "  (bad(k_from(k)) | bad(k_to(k))) & "
RM = "  !le_g(e, known(d)) & bound(d) & issued(e) & !closed_at(e) & !member(e, d) & member(known(d), d) &\n  chained(oepoch(d), g_epoch(e)) &\n"
RMH = "  host(known(h), h) & !member(known(h), d) &\n  signed(d, n) &\n  !copied(h, d) &\n  (new(to_copied) <-> to_copied | copied(h, d)) &\n  member(f, d) & le_g(f, known(h)) &\n"
SENDEV = "  host(known(h), h) & copied(h, f) & d != h &\n  (allowed(known(h), d, f) | allowed(known(h), f, d)) &\n"
LOST = "  host(known(h), h) & !le_g(e, known(h)) & issued(e) & !host(e, h) & !closed_at(e) & chained(oepoch(h), g_epoch(e)) &\n"
MUTS = {
  # the group owner and the group state
  'no_sig': ('only_owner', [(" & bound(h) & host(e, h) & chained(oepoch(h), g_epoch(e)) &", " & bound(h) & chained(oepoch(h), g_epoch(e)) &", 1)]),
  'unbound': ('bind_first', [(LEARN, LEARN.replace(" & bound(d)", ""), 1)]),
  'state_rollback': ('no_rollback', [(LEARN, LEARN.replace("!le_g(l_gstate(l), known(d)) & ", ""), 1)]),
  'close_any_number': ('closed_is_last closed_empty', [("  is_top(e) &\n  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", "  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", 1)]),
  'decide_top': ('top_is_closure', [("  e != zero & !is_top(e) & (forall E.", "  e != zero & (forall E.", 1)]),
  # the epochs of the owner keys
  'epoch_unwritten': ('held_epoch', [("copied, peer, from_copied, acted, oepoch, left, moved, pending, gone, own_used, ever_copied, after_no_update, no_update, rm_learned, spoke\n", "copied, peer, from_copied, acted, left, moved, pending, gone, own_used, ever_copied, after_no_update, no_update, rm_learned, spoke\n", 1),
                                 ("  (new(oepoch(D)) = if D = d then g_epoch(l_gstate(l)) else oepoch(D)) &\n", "", 1)]),
  'no_record': ('move_by_record epoch_by_epoch', [(CHAINED, "  le_e(a, b)\n", 1)]),
  'any_suite': ('move_by_record epoch_by_epoch', [(CHAINED, CHAINED.replace(" & upd_suite(W) = g_suite", ""), 1)]),
  'closed_moves': ('closure_final', [(LEARN, LEARN.replace(" & !closed_at(known(d))", ""), 1)]),
  'closed_announces': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", 1)]),
  'closed_takes_evidence': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The honest host takes the evidence", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The honest host takes the evidence", 1)]),
  'closed_takes_closure': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The lifetime of a session runs out", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The lifetime of a session runs out", 1)]),
  # the group closure of a later epoch is taken with no owner key update record; it leaves the device its session
  'closure_no_record': ('move_by_record', [(" & closed_at(e) & chained(oepoch(d), g_epoch(e)) &\n", " & closed_at(e) &\n", 1)]),
  'closure_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  (new(ended(D))", "  (new(gone(D, X)) <-> gone(D, X)) &\n  (new(ended(D))", 1)]),
  # the lifetime of a session: the session runs out and the device goes on in it; the key of the session is kept
  'expired_goes_on': ('ended_session_unused', [("  modifies pending, gone\n  (new(pending(D)) <-> pending(D) | D = d) &\n", "  modifies gone\n", 1)]),
  'expired_keeps_key': ('move_ends_session', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d))\n", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X))\n", 1)]),
  'closed_takes_own': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", 1)]),
  'closed_takes_announcement': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d))) &\n  !marked(d, f) &", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d))) &\n  !marked(d, f) &", 1)]),
  'closed_answers': ('closed_is_silent', [("  !closed_at(known(m)) &\n  (new(spoke(D)) <-> spoke(D) | D = m & closed_at(known(m)))\n", "  (new(spoke(D)) <-> spoke(D) | D = m & closed_at(known(m)))\n", 1)]),
  'epoch_back': ('no_way_back', [(CHAINED, CHAINED.replace("  le_e(a, b) & (", "  ("), 1)]),
  # an owner key update record or a group closure taken signed with the owner key of the epoch, not its next owner key
  'update_current_key': ('update_by_next_key', [(CHAINED, CHAINED.replace("updated(W) & upd_suite(W) = g_suite", "(updated(W) & upd_suite(W) = g_suite | cur_upd(W))"), 1)]),
  'closure_current_key': ('closure_by_next_key', [(" & closed_at(e) & chained(oepoch(d), g_epoch(e)) &\n", " & (closed_at(e) | cur_closed(e)) & chained(oepoch(d), g_epoch(e)) &\n", 1)]),
  'epoch_skipped': ('epoch_by_epoch', [(CHAINED, "  le_e(a, b) & (a != b -> updated(a) & upd_suite(a) = g_suite)\n", 1)]),
  'moved_sends_setup': ('waits_for_session session_one_epoch_s', [("  !pending(k_from(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k))) &\n  (new(spoke(D)) <-> spoke(D) | D = k_from(k) & closed_at(known(k_from(k))))\n\n# An honest device sends a data packet", "  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k))) &\n  (new(spoke(D)) <-> spoke(D) | D = k_from(k) & closed_at(known(k_from(k))))\n\n# An honest device sends a data packet", 1)]),
  'move_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & (g_epoch(l_gstate(l)) != oepoch(d) | !member(l_gstate(l), d)) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n", 1)]),
  'moved_accepts': ('waits_for_session session_one_epoch_r', [("  !pending(k_to(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k))) &\n  (new(spoke(D)) <-> spoke(D) | D = k_to(k) & closed_at(known(k_to(k))))\n\n# The receiver forgets", "  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k))) &\n  (new(spoke(D)) <-> spoke(D) | D = k_to(k) & closed_at(known(k_to(k))))\n\n# The receiver forgets", 1)]),
  'host_perm_missing': ('host_perm_all', [("  (new(member(e, D)) & D != h -> new(perm(e, h, D))) &\n", "", 1)]),
  'host_not_member': ('host_is_member', [("  new(member(e, h)) &\n", "", 1)]),
  # the bootstrapping of a new device
  'bootstrap_any_member': ('bootstrapped_by_host', [("  host(known(h), h) & !bound(d) &", "  !bound(d) &", 1)]),
  'bootstrap_other_epoch': ('shown_by_bootstrap', [(" & !bound(d) & oepoch(d) = oepoch(h) &", " & !bound(d) &", 1)]),
  'bootstrap_stopped': ('stops_on_own_copy', [("  !copied(d, d) &\n  !copied(d, h) &\n", "  !copied(d, h) &\n", 1)]),
  'bootstrap_from_copied': ('nothing_from_copied', [("  !copied(d, h) &\n  (new(from_copied) <-> from_copied | copied(d, h)) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  'bootstrap_expired': ('waits_for_session', [(" &\n  !pending(d)\n\n# A device accepts a newer group state", "\n\n# A device accepts a newer group state", 1)]),
  'shown_forgotten': ('shown_kept', [(" &\n  le_g(shown(d), l_gstate(l))\n", "\n", 1)]),
  # suspensions and certified group states
  'host_suspends_itself': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & r != h", ""), 1)]),
  'host_suspends_outsider': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & member(known(h), r)", ""), 1)]),
  'other_state': ('state_by_host_key', [("  state_packet(d, boot(d), m, l) & l_gstate(l) = known(d) & le_l(", "  state_packet(d, boot(d), m, l) & le_l(", 1)]),
  'forge_cstate': ('signed_by_host', [("  host(l_gstate(l), h) & bad(h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", "  host(l_gstate(l), h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", 1)]),
  'forge': ('state_by_host_key', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  bad(h) &\n", 1)]),
  'no_state_packet': ('state_by_host_key fresh_state', [("  state_packet(d, boot(d), m, l) & l_gstate(l) = known(d) &", "  l_gstate(l) = known(d) &", 1)]),
  'learn_no_state_packet': ('state_by_host_key fresh_state', [("  state_packet(d, boot(d), m, l) &\n" + HOSTED, HOSTED, 1)]),
  'old_state_packet': ('fresh_state', [(TAKE_LIST, TAKE_LIST.replace("l: cstate)", "l: cstate, n: sess)").replace("state_packet(d, boot(d), m, l)", "state_packet(d, n, m, l)"), 1)]),
  'restart_keeps_cstate': ('fresh_state', [(RESTART, RESTART.replace(" has_l,", ""), 1), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n  (new(base_l(", "  (new(base_l(", 1)]),
  'cstate_rollback': ('cstate_no_rollback', [(" & le_l(held_l(d), l_num(l)) &\n", " &\n", 1)]),
  'restart_forgets_cstate': ('cstate_no_rollback', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, held_l") + "  new(held_l(d)) = zero_l & (forall D. D != d -> new(held_l(D)) = held_l(D)) &\n", 1)]),
  'host_certifies_part': ('cstate_is_current', [(HOLDS, "  (forall R. l_susp(l, R) -> susp(known(h), R)) &\n", 2)]),
  'suspension_without_cstate': ('cstate_is_current suspension_certified', [("  modifies susp, ltop, l_legit, l_honest, acted, own_used, after_no_update, spoke\n" + SUSPEND + "  l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n  (forall R. l_susp(l, R) <-> susp(known(h), R) | R = r) &\n" + NAMES + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n" + SIGNED,
                                                  "  modifies susp, acted, own_used, after_no_update, spoke\n" + SUSPEND + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n", 1)]),
  'cstate_number_reuse': ('cstate_is_current one_cstate_per_number', [("  host(known(h), h) & l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n", "  host(known(h), h) & l_gstate(l) = known(h) &\n", 1)]),
  'any_cstate_sent': ('fresh_cstate', [("  l_num(l) = ltop(known(h)) &\n", "", 1)]),
  # no packet against a suspension, and none before the certified group state
  'send_ignores_suspension': ('suspension_kept', [("  !susp_for(k_from(k), k_from(k)) &\n", "", 2)]),
  'recv_ignores_suspension': ('suspension_kept', [("  !susp_for(k_to(k), k_from(k)) &\n", "", 2)]),
  'send_unready': ('state_first', [("  ready(k_from(k)) &\n", "", 1)]),
  'recv_unready': ('state_first', [("  (host(known(k_to(k)), k_from(k)) | ready(k_to(k))) &\n", "", 1)]),
  # accepting
  'recv_no_check': ('accept_setup', [("  allowed(known(k_to(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'forge_packet': ('authentic_setup authentic_d authentic_end', [(ADV + "(new(net_dl(K, Q))", "  (new(net_dl(K, Q))", 1),
                                                 (ADV + "(new(net_setup(K, L))", "  (new(net_setup(K, L))", 1),
                                                 (ADV + "(new(net_d(K, Q))", "  (new(net_d(K, Q))", 1)]),
  'old_session_key': ('ended_session_setup ended_session_d ended_session_end', [(ADV + "(new(net_dl(K, Q))", ADV_OLD + "(new(net_dl(K, Q))", 1),
                                                          (ADV + "(new(net_setup(K, L))", ADV_OLD + "(new(net_setup(K, L))", 1),
                                                          (ADV + "(new(net_d(K, Q))", ADV_OLD + "(new(net_d(K, Q))", 1)]),
  # the adversary holds a device, and the device ends a session: the session is ended for the adversary too
  'captured_session_ends': ('ended_session_setup ended_session_d ended_session_end ended_session_state_packet',
                            [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  (new(boot(D))", "  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d)) &\n  (new(boot(D))", 1)]),
  'no_state': ('this_state', [(RECV, RECV.replace(" & k_gstate(k) = known(k_to(k))", ""), 1)]),
  'no_session': ('this_session', [(RECV, RECV.replace(" & k_rs(k) = boot(k_to(k))", ""), 1)]),
  'restart_keeps_open': ('this_session', [(RESTART, RESTART.replace(" open,", ""), 1),
                                          ("  (new(open(K, L)) <-> open(K, L) & k_to(K) != d) &\n  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(threshold_t(D, F)) = if D = d then zero_t else threshold_t(D, F))\n\n# A device announces its session number",
                                           "  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(threshold_t(D, F)) = if D = d then zero_t else threshold_t(D, F))\n\n# A device announces its session number", 1)]),
  'session_reuse': ('at_most_once', [(RESTART + "  !le_s(s, boot(d)) &\n", RESTART, 1)]),
  'two_lengths': ('at_most_once', [("  (forall L. !open(k, L)) & !le_t(", "  !open(k, len) & !le_t(", 1)]),
  'no_threshold_t': ('at_most_once thresholds_kept', [("  (forall L. !open(k, L)) & !le_t(k_tid(k), threshold_t(k_to(k), k_from(k))) &\n", "  (forall L. !open(k, L)) &\n", 1)]),
  'no_threshold_q': ('at_most_once length thresholds_kept', [("  !le_q(q, threshold_q(k)) & le_q(q, len) &\n", "  le_q(q, len) &\n", 1)]),
  'no_once': ('at_most_once limit_one_packet_one_rank', [("  !seen(k, q) &\n", "", 1)]),
  'no_setup': ('after_setup accept_d', [(TAKE, "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) &\n", 1)]),
  # the end mark
  'mark_ignored': ('end_kept authentic_end', [(TAKE, "  (net_dl(k, q) | net_d(k, q)) & open(k, len) &\n", 1)]),
  'send_after_end': ('end_is_last', [(END, "  (m = last -> !le_q(q, last_q(k))) &\n", 1)]),
  'end_not_above': ('end_is_last', [(END, "  !fin(k) &\n", 1)]),
  # the one session of a sender
  'any_peer_session': ('announced_first peer_session', [("  peer(k_to(k), k_from(k), k_ss(k)) &\n", "", 1)]),
  'take_older_announcement': ('peer_session', [("  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  announced(f, s) & d != f &\n", 1)]),
  'self_announcement': ('no_own_session', [("  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) &\n", 1)]),
  # a state packet of the host is a packet of a session of the host
  'state_packet_any_session': ('peer_session', [("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "", 1)]),
  'learn_any_session': ('peer_session', [(HOSTED, "  (exists H. host(l_gstate(l), H)) &\n", 1)]),
  'old_session_state_packet': ('ended_session_state_packet', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  l_legit(l) & host(l_gstate(l), h) & (bad(h) | bad(d)) &\n", 1)]),
  'state_packet_to_itself': ('no_own_state_packet', [("announced(d, n) & d != h & l_honest(l)", "announced(d, n) & l_honest(l)", 1)]),
  # the one session of a receiver
  'to_older_session': ('receiver_session', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t)\n", 1)]),
  # a copied key
  'evidence_unchecked': ('copied_only_captured blocked_on_evidence', [(SHOWS, "definition shows(l: cstate, f: dev) = l_copied(l, f)\n", 1)]),
  'evidence_taken_unchecked': ('copied_only_captured blocked_on_evidence', [("  evidence(f) & !host(known(d), d) &\n  (f = d", "  !host(known(d), d) &\n  (f = d", 1)]),
  # a device takes evidence of a key whose line it does not hold; the host sends evidence it does not hold, being
  # no host, or to a member that may not exchange packets with that device
  'evidence_any_key': ('evidence_about_held', [("  (f = d | host(known(d), f) | has_peer(d, f)) &\n  (new(ev_other)", "  (new(ev_other)", 1)]),
  'evidence_sent_unheld': ('evidence_sent_real', [(SENDEV, SENDEV.replace(" copied(h, f) &", ""), 1)]),
  'evidence_sent_any_host': ('evidence_sent_to_peer', [(SENDEV, SENDEV.replace("host(known(h), h) & ", ""), 1)]),
  'evidence_sent_to_any': ('evidence_sent_to_peer', [(SENDEV, SENDEV.replace("  (allowed(known(h), d, f) | allowed(known(h), f, d)) &\n", ""), 1)]),
  'evidence_sent_to_itself': ('evidence_sent_to_peer', [(SENDEV, SENDEV.replace(" & d != h", ""), 1)]),
  'evidence_sent_to_copied': ('nothing_to_copied', [("  !copied(h, d) &\n  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(hev_sent(", "  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(hev_sent(", 1)]),
  'evidence_of_nonmember': ('evidence_about_held', [("  host(known(h), h) & evidence(f) & member(known(h), f) &\n", "  host(known(h), h) & evidence(f) &\n", 1)]),
  'copied_announces': ('nothing_from_copied', [("  !copied(d, f) &\n  (new(from_copied)", "  (new(from_copied)", 1)]),
  'to_copied_key': ('nothing_to_copied', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = (forall S. peer(d, t, S) -> le_s(S, x))\n", 1)]),
  'state_packet_to_copied': ('nothing_to_copied', [("  !copied(h, d) &\n  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(state_packet(", "  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(state_packet(", 1)]),
  'bootstrap_copied': ('nothing_to_copied', [(" & oepoch(d) = oepoch(h) & !copied(h, d) &\n", " & oepoch(d) = oepoch(h) &\n", 1)]),
  'cstate_without_evidence': ('cstate_names_copied', [(NAMES, "", 3)]),
  'cstate_names_nonmember': ('cstate_copied_real', [(NAMES, NAMES.replace(" & member(known(h), F)", ""), 3)]),
  # a device that holds evidence that its own key is copied goes on: it sends, it accepts and forgets
  'copied_sends': ('stops_on_own_copy', [("  !copied(k_from(k), k_from(k)) &\n", "", 2)]),
  'copied_accepts': ('stops_on_own_copy', [("  !copied(k_to(k), k_to(k)) &\n", "", 3)]),
  'restart_forgets_evidence': ('evidence_kept', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, copied") + "  (new(copied(D, F)) <-> copied(D, F) & D != d) &\n", 1)]),
  'evidence_without_cstate': ('cstate_names_copied', [("  evidence(f) & !host(known(d), d) &\n", "  evidence(f) &\n", 1)]),
  # an assumption lifted: evidence that a key is copied can be made of an uncaptured device (assumption 10)
  'evidence_forged': ('copied_only_captured', [("  bad(f) &\n  (new(evidence(F)) <-> evidence(F) | F = f)\n", "  (new(evidence(F)) <-> evidence(F) | F = f)\n", 1)]),
  # an assumption on the memory of a device lifted: the host forgets its suspensions at a restart (assumption 6);
  # a device holds the number of a group state and the permissions of an older one (assumption 7);
  # a receiver loses an open transfer without raising its threshold (assumption 8)
  'stale_state': ('send_setup', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "  (exists E. issued(E) & le_g(E, known(k_from(k))) & allowed(E, k_from(k), k_to(k))) &\n", 1)]),
  'host_forgets': ('cstate_is_current', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, susp") + "  (new(susp(E, R)) <-> susp(E, R) & !host(E, d)) &\n", 1)]),
  'transfer_lost': ('at_most_once', [("  modifies threshold_t, open, seen, acted, own_used, after_no_update, spoke\n  !le_t(t, threshold_t(d, f)) &\n  (new(threshold_t(D, F)) = if D = d & F = f then t else threshold_t(D, F)) &\n",
                                      "  modifies open, seen, acted, own_used, after_no_update, spoke\n  !le_t(t, threshold_t(d, f)) &\n", 1)]),
  'no_len': ('length', [("  !le_q(q, threshold_q(k)) & le_q(q, len) &\n", "  !le_q(q, threshold_q(k)) &\n", 1)]),
  'no_limit': ('limit_below', [(RANK, "  !le_c(c, last_c(k)) &\n", 1)]),
  'same_rank': ('limit_one_rank_one_packet', [(RANK, "  c != lim(k) & le_c(c, lim(k)) &\n", 1)]),
  # sending
  'sender_no_check': ('send_setup', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'send_unopened': ('send_d send_length', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  q != zero_q & le_q(q, len) &\n", 1)]),
  'tid_reuse': ('one_length', [("  !le_t(k_tid(k), next_t(k_from(k))) &\n", "", 1)]),
  'send_over_length': ('send_length', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  mine(k, len) & q != zero_q &\n", 1)]),
  # the owner key update records the host keeps: the earliest one kept goes back, or above the epoch of the host
  'window_lowered': ('unavailable_only_below', [("  le_e(hlow(h), w) & le_e(w, oepoch(h)) &\n", "  le_e(w, oepoch(h)) &\n", 1)]),
  'window_above_epoch': ('window_holds_own_epoch', [("  le_e(hlow(h), w) & le_e(w, oepoch(h)) &\n", "  le_e(hlow(h), w) &\n", 1)]),
  # the host brings a member to its epoch without the records, or says it cannot when it can
  'send_beyond_window': ('window_kept', [("  le_e(hlow(h), s_epoch(d, n)) &\n  (new(beyond_window)", "  (new(beyond_window)", 1)]),
  'unavailable_within_window': ('unavailable_only_below', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !copied(h, d) &\n", 1)]),
  'unavailable_to_copied': ('nothing_to_copied', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !le_e(hlow(h), s_epoch(d, n)) &\n", 1)]),
  # the update unavailable packet taken from a device other than the host, made by the adversary, from another session
  'unavailable_any_sender': ('unavailable_by_host', [("  unavail(d, n, h, m) & host(known(d), h) &\n", "  unavail(d, n, h, m) &\n", 1)]),
  'forge_unavailable': ('unavailable_authentic', [("  (bad(h) & !gone(h, m) | bad(d)) &\n  (new(unavail(D, N, H, M))", "  (new(unavail(D, N, H, M))", 1)]),
  'unavailable_any_session': ('peer_session nothing_from_copied', [("  unavail(d, n, h, m) & host(known(d), h) &\n  peer(d, h, m) &\n", "  unavail(d, n, h, m) & host(known(d), h) &\n", 1)]),
  # the adversary makes it from a session the host ended before it was captured; a device takes one made for an
  # older session of its own; a device other than the host of the group state it names makes one, or for itself
  'forge_unavailable_ended': ('unavailable_authentic', [("  (bad(h) & !gone(h, m) | bad(d)) &\n  (new(unavail(D, N, H, M))", "  (bad(h) | bad(d)) &\n  (new(unavail(D, N, H, M))", 1)]),
  'unavailable_old_session': ('this_session', [("  n = boot(d) &\n  (new(old_sess) <-> old_sess | n != boot(d))\n", "  (new(old_sess) <-> old_sess | n != boot(d))\n", 1)]),
  # the host sends a state packet to a session nobody signed, or an update unavailable packet to a device that has
  # not fallen behind
  'state_any_session': ('state_packet_to_signed', [("pending(h)) &\n  (new(spoke(D)) <-> spoke(D) | D = h & closed_at(known(h))) &\n  signed(d, n)\n\n", "pending(h)) &\n  (new(spoke(D)) <-> spoke(D) | D = h & closed_at(known(h)))\n\n", 1)]),
  'unavailable_in_window': ('unavailable_only_behind', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !copied(h, d) &\n", 1)]),
  'unavailable_from_any': ('unavailable_from_host', [("  host(known(h), h) & d != h &\n  (new(unav_off)", "  (new(unav_off)", 1)]),
  # a stop leaves the device its session: the update unavailable packet
  'unavailable_keeps_session': ('move_ends_session', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  (new(unav_taken", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X)) &\n  (new(unav_taken", 1)]),
  # the device that took it forgets it, or goes on: it sends, it accepts, it takes a group state
  'no_update_forgotten': ('no_update_kept', [("  modifies no_update, unav_taken,", "  modifies unav_taken,", 1), ("  (new(from_copied) <-> from_copied | copied(d, h)) &\n  (new(no_update(D)) <-> no_update(D) | D = d) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  'stopped_sends': ('no_update_is_silent', [("  !no_update(k_from(k)) &\n", "", 2)]),
  'stopped_accepts': ('no_update_is_silent', [("  !no_update(k_to(k)) &\n", "", 3)]),
  'stopped_learns': ('no_update_is_silent', [("  !no_update(d) &\n  (new(after_no_update(D)) <-> after_no_update(D) | D = d & no_update(d)) &\n  !pending(d) &\n  (new(acted(D)) <-> acted(D) | D = d & pending(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d))) &\n  le_g(shown(d), l_gstate(l))\n",
                                              "  (new(after_no_update(D)) <-> after_no_update(D) | D = d & no_update(d)) &\n  !pending(d) &\n  (new(acted(D)) <-> acted(D) | D = d & pending(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d))) &\n  le_g(shown(d), l_gstate(l))\n", 1)]),
  # an announcement of a lower boot count answered by one not higher; an announcement of its own taken unchecked,
  # or under a boot count not above its own, or taken without making the evidence
  'answer_not_lower': ('answer_lower', [("  announced(f, x) &\n  !le_s(s, x) &\n", "  announced(f, x) &\n", 1)]),
  'own_unsigned': ('own_higher_only_captured', [("  signed(d, s) &\n  !le_s(s, boot(d)) &\n", "  !le_s(s, boot(d)) &\n", 1)]),
  'own_replayed': ('own_higher_only_captured', [("  signed(d, s) &\n  !le_s(s, boot(d)) &\n", "  signed(d, s) &\n", 1)]),
  # a removal notice taken with a group state that names the device, one not later than its own, one the group owner
  # did not approve, one of a later epoch without the records, or by a device not bound; the device goes on, or keeps
  # its session
  'removal_present': ('removed_by_owner', [(RM, RM.replace(" & !member(e, d)", ""), 1)]),
  'removal_older': ('removed_by_owner', [(RM, RM.replace("!le_g(e, known(d)) & ", ""), 1)]),
  'removal_unapproved': ('removed_by_owner', [(RM, RM.replace(" & issued(e)", ""), 1)]),
  'removal_unchained': ('removed_by_owner', [(RM, RM.replace(" & chained(oepoch(d), g_epoch(e))", ""), 1)]),
  'removal_unbound': ('removed_by_owner', [(RM, RM.replace(" & bound(d)", ""), 1)]),
  'removal_forgotten': ('removed_stops', [("  modifies no_update, rm_by,", "  modifies rm_by,", 1), ("  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e) &\n  (new(no_update(D)) <-> no_update(D) | D = d) &\n", "  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e) &\n", 1)]),
  'removal_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  !copied(d, d) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n  !copied(d, d) &\n", 1)]),
  'removal_of_closure': ('removed_by_owner', [(RM, RM.replace(" & !closed_at(e)", ""), 1)]),
  'removal_without_line': ('removed_by_owner', [(RM, RM.replace(" & member(known(d), d)", ""), 1)]),
  # a device takes from its host a group state that does not name it and goes on
  'removed_state_goes_on': ('removed_by_state', [("after_no_update, no_update, rm_learned, spoke\n", "after_no_update, rm_learned, spoke\n", 1), ("  (new(no_update(D)) <-> no_update(D) | D = d & !member(l_gstate(l), d)) &\n", "", 1)]),
  # the former host is the host no more by a state that names it as the host, or keeps its old state
  'lost_any_host': ('lost_by_owner', [(LOST, LOST.replace(" & !host(e, h)", ""), 1)]),
  'lost_keeps_state': ('lost_leaves', [("  modifies known, max_known, held_l, ever_l, next_t, mine, open, seen, threshold_t, oepoch,", "  modifies max_known, held_l, ever_l, next_t, mine, open, seen, threshold_t, oepoch,", 1), ("  (new(known(D)) = if D = h & member(e, h) then e else known(D)) &\n", "", 1)]),
  # a step of the host taken by a device that took a removal notice
  'stopped_certifies': ('no_update_is_silent', [("  !no_update(h) &\n  (new(after_no_update(D)) <-> after_no_update(D) | D = h & no_update(h)) &\n  !pending(h) &\n  (new(acted(D)) <-> acted(D) | D = h & pending(h)) &\n  (new(spoke(D)) <-> spoke(D) | D = h & closed_at(known(h)))\n\n# The adversary holding the host of a state",
                                                  "  (new(after_no_update(D)) <-> after_no_update(D) | D = h & no_update(h)) &\n  !pending(h) &\n  (new(acted(D)) <-> acted(D) | D = h & pending(h)) &\n  (new(spoke(D)) <-> spoke(D) | D = h & closed_at(known(h)))\n\n# The adversary holding the host of a state", 1)]),
  # the host makes an update unavailable packet for a session nobody signed
  'unavailable_unsigned': ('unavailable_to_signed', [("  signed(d, n) &\n  host(known(h), h) & d != h &\n", "  host(known(h), h) & d != h &\n", 1)]),
  # a device sends to, accepts from, or takes the announcement of a device the certified group state it holds marks
  'send_ignores_mark': ('mark_kept', [("  !marked(k_from(k), k_to(k)) &\n", "", 2)]),
  'recv_ignores_mark': ('mark_kept', [("  !marked(k_to(k), k_from(k)) &\n", "", 2)]),
  'announcement_ignores_mark': ('mark_kept', [("  !marked(d, f) &\n", "", 1)]),
  'notice_to_copied': ('nothing_to_copied', [(RMH, RMH.replace("  !copied(h, d) &\n", ""), 1)]),
  # a removal notice sent by a device that is not the host, to a member, to a session nobody signed, or to a device
  # that showed no line, or a line of a later group state
  'notice_any_host': ('notice_by_host', [(RMH, RMH.replace("host(known(h), h) & ", ""), 1)]),
  'notice_to_member': ('notice_to_nonmember', [(RMH, RMH.replace(" & !member(known(h), d)", ""), 1)]),
  'notice_unsigned': ('notice_to_signed', [(RMH, RMH.replace("  signed(d, n) &\n", ""), 1)]),
  'notice_to_stranger': ('notice_to_former_member', [(RMH, RMH.replace("member(f, d) & ", ""), 1)]),
  'notice_later_line': ('notice_to_former_member', [(RMH, RMH.replace(" & le_g(f, known(h))", ""), 1)]),
  'own_no_evidence': ('own_higher_only_captured', [("  modifies evidence, own_raised,", "  modifies own_raised,", 1), ("  (new(evidence(F)) <-> evidence(F) | F = d) &\n  (new(own_raised", "  (new(own_raised", 1)]),
}
# The alarms. Fourteen properties say "this flag is never raised"; such a property is empty at a step that does not
# raise the flag. For every step that sends or accepts a packet or a state packet and every flag it must carry: the
# removal that lets the step do the forbidden thing, after which the property must fail at that very step.
SEND = ['setup', 'send']
RECV_STEPS = ['recv_setup', 'recv_d']
ALARMS = {}
for st in SEND:
    ALARMS[(st, 'suspension_kept')] = 'send_ignores_suspension'
    ALARMS[(st, 'receiver_session')] = 'to_older_session'
    ALARMS[(st, 'nothing_to_copied')] = 'to_copied_key'
ALARMS[('setup', 'state_first')] = 'send_unready'
for st in RECV_STEPS:
    ALARMS[(st, 'suspension_kept')] = 'recv_ignores_suspension'
    ALARMS[(st, 'this_session')] = 'no_session' if st == 'recv_setup' else 'no_setup'
    ALARMS[(st, 'this_state')] = 'no_state' if st == 'recv_setup' else 'no_setup'
    ALARMS[(st, 'at_most_once')] = 'two_lengths' if st == 'recv_setup' else 'no_once'
    ALARMS[(st, 'peer_session')] = 'any_peer_session' if st == 'recv_setup' else 'no_setup'
    ALARMS[(st, 'nothing_from_copied')] = 'any_peer_session' if st == 'recv_setup' else 'no_setup'
ALARMS[('recv_setup', 'state_first')] = 'recv_unready'
ALARMS[('recv_setup', 'thresholds_kept')] = 'no_threshold_t'
ALARMS[('recv_d', 'thresholds_kept')] = 'no_threshold_q'
for st, name in (('take_cstate', 'state_packet_any_session'), ('learn', 'learn_any_session')):
    ALARMS[(st, 'peer_session')] = name
    ALARMS[(st, 'nothing_from_copied')] = name
ALARMS[('take_announce', 'nothing_from_copied')] = 'copied_announces'
ALARMS[('host_send_state', 'nothing_to_copied')] = 'state_packet_to_copied'
ALARMS[('bootstrap', 'nothing_to_copied')] = 'bootstrap_copied'
ALARMS[('bootstrap', 'nothing_from_copied')] = 'bootstrap_from_copied'
ALARMS[('host_send_state', 'window_kept')] = 'send_beyond_window'
ALARMS[('host_unavailable', 'nothing_to_copied')] = 'unavailable_to_copied'
ALARMS[('take_unavailable', 'peer_session')] = 'unavailable_any_session'
ALARMS[('take_unavailable', 'nothing_from_copied')] = 'unavailable_any_session'
ALARMS[('take_unavailable', 'this_session')] = 'unavailable_old_session'
ALARMS[('host_unavailable', 'unavailable_from_host')] = 'unavailable_from_any'
ALARMS[('take_evidence', 'evidence_about_held')] = 'evidence_any_key'
ALARMS[('host_evidence', 'evidence_about_held')] = 'evidence_of_nonmember'
ALARMS[('host_send_evidence', 'nothing_to_copied')] = 'evidence_sent_to_copied'
ALARMS[('host_removed', 'nothing_to_copied')] = 'notice_to_copied'
for st in SEND:
    ALARMS[(st, 'mark_kept')] = 'send_ignores_mark'
for st in RECV_STEPS:
    ALARMS[(st, 'mark_kept')] = 'recv_ignores_mark'
ALARMS[('take_announce', 'mark_kept')] = 'announcement_ignores_mark'
# Four more properties say "this flag is never raised for any device": `stops_on_own_copy`, `waits_for_session`,
# `closed_is_silent` and `no_update_is_silent`. bus_flags.py writes the four flags into every step of a device, for
# every device that takes it, and checks that the model is as it writes it: no list of steps says where they are
# needed, and a step that holds no condition for a flag leaves the proof to show that the condition never holds there.
if __name__ == '__main__':
    import re
    steps = re.findall(r'^transition (\w+)\(', src, re.M)
    assert [t for t in steps if t in ('setup', 'send')] == SEND, steps
    assert [t for t in steps if t.startswith('recv_')] == RECV_STEPS, steps
    flags = dict(re.findall(r'^safety \[(\w+)\] !(\w+)$', src, re.M))
    assert sorted(flags) == sorted({p for _, p in ALARMS}), flags
    import bus_flags
    written, errors = bus_flags.rewrite(src)
    assert not errors and written == src, errors or 'bus.pyv differs from what bus_flags.py writes'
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
