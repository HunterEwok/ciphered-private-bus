#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Variants of bus.pyv with one rule removed, each with the properties the rule is there for.
The proof of each named property must fail on the variant; where the proof of the variant fails only on an
auxiliary fact, bus_mutant_traces.py holds a run of the variant that violates the named property.
Every `safety` line of bus.pyv must be named here at least once: check_bus.sh fails otherwise.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and alarm.list ('step property name'), and prints
'name property', one line per pair)"""
import re, sys
import bus_axioms
src = open('bus.pyv').read()
CHAINED = "  le_e(a, b) & (forall W. le_e(a, W) & W != b & le_e(W, b) -> updated(W) & upd_suite(W) = g_suite)\n"
SUSPEND = "  host(known(h), h) & r != h & member(known(h), r) &\n"
SIGNED = "  (new(ltop(E)) = if E = known(h) then l_num(l) else ltop(E)) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l) &\n  (new(l_honest(B)) <-> l_honest(B) | B = l) &\n  (new(first_l(B)) <-> first_l(B) | B = l & ltop(known(h)) = zero_l) &\n"
RANK = "  !le_c(c, last_c(k)) & le_q(q, lim(k)) &\n"
TAKE = "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & open(k, len) &\n"
END = "  !fin(k) & (m = last -> !le_q(q, last_q(k))) &\n"
NAME = "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t) & (forall S. peer(d, t, S) -> le_s(S, x))\n"
NAMES = "  (forall F. l_copied(l, F) <-> copied(h, F) & member(known(h), F)) &\n"
HOLDS = "  (forall R. l_susp(l, R) <-> susp(known(h), R)) &\n"
RESTART = "  modifies boot, used_s, s_epoch, has_l, next_t, mine, open, seen, threshold_t, forgot_t, gone, peer, has_peer, adopted, pending, base_l\n"
RECV = "  net_setup(k, len) & k_gstate(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n"
ADV = "  (bad(k_from(k)) & !gone(k_from(k), k_ss(k)) | bad(k_to(k))) & "
ADV_OLD = "  (bad(k_from(k)) | bad(k_to(k))) & "
SENDEV = "  host(known(h), h) & held_ev(h, f) & d != h &\n  (allowed(known(h), d, f) | allowed(known(h), f, d)) &\n"
# the step that takes a group state of the group owner, and the step that takes a group state certificate of the host
TS = re.search(r'^transition take_state\(.*?\n\n', src, re.M | re.S).group(0)
TC = re.search(r'^transition take_cstate\(.*?\n\n', src, re.M | re.S).group(0)
def ts(*subs):
    t = TS
    for a, b in subs:
        assert t.count(a) == 1, (a, t.count(a))
        t = t.replace(a, b)
    return [(TS, t, 1)]
def tc(*subs):
    t = TC
    for a, b in subs:
        assert t.count(a) == 1, (a, t.count(a))
        t = t.replace(a, b)
    return [(TC, t, 1)]
def step(name, *subs):   # the step of that name with the replacements made in it
    st = re.search(r'^transition %s\(.*?\n\n' % name, src, re.M | re.S).group(0)
    t = st
    for a, b in subs:
        assert t.count(a) == 1, (name, a, t.count(a))
        t = t.replace(a, b)
    return [(st, t, 1)]
def mod(cell):   # the cell taken out of the list of cells the step changes
    return (', %s,' % cell, ',')
MUTS = {
  # the group owner and the group state
  'close_any_number': ('closed_is_last closed_empty', [("  is_top(e) &\n  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", "  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", 1)]),
  'decide_top': ('top_is_closure', [("  e != zero & !is_top(e) & (forall E.", "  e != zero & (forall E.", 1)]),
  # the group state of the group owner: taken unapproved, older, by a device not bound, without writing the epoch, after
  # the group closure, of a later epoch without the records, earlier than the one shown at the bootstrapping, by a
  # stopped device; it leaves the device its session, its old group state or its group state certificate; a member keeps
  # the earliest record of its old epoch
  # (a group state that names the device, or a group closure, is issued already: the signature check serves removal)
  'no_sig': ('removed_by_owner', ts((" & issued(e) &", " &"))),
  'unbound': ('bind_first', ts((" & bound(d) &", " &"))),
  'state_rollback': ('no_rollback removed_by_owner', ts(("  !le_g(e, known(d)) & bound(d)", "  bound(d)"))),
  'epoch_unwritten': ('held_epoch', ts(mod('oepoch'), ("  (new(oepoch(D)) = if D = d & (closed_at(e) | member(e, d)) then g_epoch(e) else oepoch(D)) &\n", ""))),
  'closed_moves': ('closure_final stopped_is_silent', ts(("  !stopped(d) &\n", ""))),
  # the host that took the group closure of its group takes a step that does not bring members that fell behind: a
  # later group state, a binding, an announcement, or it forgets transfers
  'closing_takes_state': ('closing_host_only_brings', ts(("  !closing(d) &\n", ""))),
  'closing_binds': ('closing_host_only_brings', step('bind', ("  !closing(d) &\n", ""))),
  'closing_takes_announcement': ('closing_host_only_brings', step('take_announce', ("  !closing(d) &\n", ""))),
  'closing_forgets': ('closing_host_only_brings', step('forget_t', ("  !closing(d) &\n", ""))),
  'closing_forgets_seq': ('closing_host_only_brings', step('forget_q', ("  !closing(k_to(k)) &\n", ""))),
  # every device that takes the group closure goes on as the host that took it
  'closing_any_taker': ('closing_only_host', ts(("  (new(closing(D)) <-> closing(D) | D = d & closed_at(e) & host(known(d), d)) &\n", "  (new(closing(D)) <-> closing(D) | D = d & closed_at(e)) &\n"))),
  'state_no_record': ('move_by_record', ts((" & chained(oepoch(d), g_epoch(e)) &", " &"))),
  'state_keeps_session': ('move_ends_session', ts(("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & (!member(e, d) | g_epoch(e) != oepoch(d)) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n"))),
  'closure_current_key': ('closure_by_next_key only_owner', [(TS, TS.replace("issued(e)", "(issued(e) | cur_closed(e))").replace("closed_at(e)", "(closed_at(e) | cur_closed(e))"), 1)]),
  'shown_forgotten': ('shown_kept', ts(("  le_g(shown(d), e) &\n", ""))),
  'state_not_kept': ('no_rollback', ts(mod('known'), ("  (new(known(D)) = if D = d & (closed_at(e) | member(e, d)) then e else known(D)) &\n", ""))),
  'state_keeps_cstate': ('state_by_host_key replaced_host_silent', ts(mod('has_l'), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n", ""))),
  'member_keeps_records': ('member_keeps_no_records', ts(mod('hlow'), ("  (new(hlow(D)) = if D = d & (closed_at(e) | member(e, d)) & !host(e, d) & !(closed_at(e) & host(known(d), d)) then g_epoch(e) else hlow(D)) &\n", ""))),
  # removed by a group state that names the device, by the group closure, while the state the device holds does not
  # name it; the device goes on
  'removal_present': ('removed_by_owner', ts(("  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e) & !member(e, d)) &\n", "  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e)) &\n"))),
  'removal_of_closure': ('removed_by_owner', ts(("  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e) & !member(e, d)) &\n", "  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !member(e, d)) &\n"))),
  'removal_without_line': ('removed_by_owner', ts(("  (closed_at(e) | member(e, d) | member(known(d), d)) &\n", ""))),
  'removal_forgotten': ('removed_stops', ts(mod('no_update'), ("  (new(no_update(D)) <-> no_update(D) | D = d & !closed_at(e) & !member(e, d)) &\n", ""))),
  # the group state certificate of the host: taken with no certificate packet, for another session of the device, of another
  # group state, numbered below the last one, the one it holds taken again, from a session of a device that is not
  # the host of its group state, with evidence of a key whose line the device does not hold
  'no_state_packet': ('state_by_host_key fresh_state', tc(("  state_packet(d, n, m, l) &\n", ""))),
  'cstate_old_session': ('this_session fresh_state', tc(("  n = boot(d) &\n", ""))),
  'other_state': ('state_by_host_key this_state state_taken_by_member', tc(("  l_gstate(l) = known(d) &\n", ""))),
  'cstate_rollback': ('cstate_no_rollback', tc(("  le_l(held_l(d), l_num(l)) &\n", ""))),
  'cstate_again_taken': ('at_most_once', tc(("  !(has_l(d) & l_num(l) = held_l(d)) &\n", ""))),
  'cstate_substituted': ('no_substitution', tc(("  (ever_l(d, l_num(l)) -> l = the_l(d)) &\n", ""))),
  'cstate_any_host': ('held_session', tc(("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "  (exists H. peer(d, H, m)) &\n"))),
  # a group state certificate that revokes the key of its own host; one taken while the group state the device holds
  # is not of its epoch, after a move by the record alone; one from a session of the host older than one taken
  'cstate_revokes_host': ('revoked_host_refused host_never_marked', tc(("  (forall H. host(known(d), H) -> !l_copied(l, H)) &\n", ""))),
  'cstate_suspends_host': ('suspended_host_refused host_never_suspended', tc(("  (forall H. host(known(d), H) -> !l_susp(l, H)) &\n", ""))),
  'cstate_other_epoch': ('own_epoch', tc(("  g_epoch(known(d)) = oepoch(d) &\n", ""))),
  'cstate_old_pipe': ('peer_session', tc(("  (forall H, X. host(known(d), H) & taken(d, n, H, X) -> le_s(X, m)) &\n", ""))),
  # the epochs of the owner keys
  'no_record': ('move_by_record epoch_by_epoch', [(CHAINED, "  le_e(a, b)\n", 1)]),
  'any_suite': ('move_by_record epoch_by_epoch', [(CHAINED, CHAINED.replace(" & upd_suite(W) = g_suite", ""), 1)]),
  'stopped_announces': ('stopped_is_silent', step('announce', ("  !stopped(d) &\n", ""))),
  'stopped_takes_evidence': ('stopped_is_silent', step('take_evidence', ("  !stopped(d) &\n", ""))),
  # the lifetime of a session: the session runs out and the device goes on in it; the key of the session is kept
  'expired_goes_on': ('ended_session_unused', [("  modifies pending, gone\n  (new(pending(D)) <-> pending(D) | D = d) &\n", "  modifies gone\n", 1)]),
  'expired_keeps_key': ('move_ends_session', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d))\n", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X))\n", 1)]),
  'stopped_takes_own': ('stopped_is_silent', step('take_own', ("  !stopped(d) &\n", ""))),
  'stopped_takes_announcement': ('stopped_is_silent', step('take_announce', ("  !stopped(d) &\n", ""))),
  'stopped_answers': ('stopped_is_silent', step('answer', ("  !stopped(m) &\n", ""))),
  'epoch_back': ('no_way_back no_state_of_left_epoch', [(CHAINED, CHAINED.replace("  le_e(a, b) & (", "  ("), 1)]),
  # an owner key update record or a group closure taken signed with the owner key of the epoch, not its next owner key
  'update_current_key': ('update_by_next_key', [(CHAINED, CHAINED.replace("updated(W) & upd_suite(W) = g_suite", "(updated(W) & upd_suite(W) = g_suite | cur_upd(W))"), 1)]),
  'epoch_skipped': ('epoch_by_epoch', [(CHAINED, "  le_e(a, b) & (a != b -> updated(a) & upd_suite(a) = g_suite)\n", 1)]),
  'moved_sends_setup': ('waits_for_session session_one_epoch_s', step('setup', ("  !pending(k_from(k)) &\n", ""))),
  'moved_accepts': ('waits_for_session session_one_epoch_r', step('recv_setup', ("  !pending(k_to(k)) &\n", ""))),
  'host_perm_missing': ('host_perm_all', [("  (new(member(e, D)) & D != h -> new(perm(e, h, D))) &\n", "", 1)]),
  'host_not_member': ('host_is_member', [("  new(member(e, h)) &\n", "", 1)]),
  # the bootstrapping of a new device
  'bootstrap_any_member': ('bootstrapped_by_host', [("  host(known(h), h) & !bound(d) &", "  !bound(d) &", 1)]),
  'bootstrap_other_epoch': ('shown_by_bootstrap', [(" & !bound(d) & oepoch(d) = oepoch(h) &", " & !bound(d) &", 1)]),
  'bootstrap_stopped': ('stopped_is_silent', step('bootstrap', ("  !stopped(d) &\n", ""))),
  'bootstrap_from_copied': ('nothing_from_copied', [("  !copied(d, h) &\n  (new(from_copied) <-> from_copied | copied(d, h)) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  'bootstrap_expired': ('waits_for_session', [(" &\n  !pending(d)\n\n# A device takes a newer group state", "\n\n# A device takes a newer group state", 1)]),
  # suspensions and group state certificates
  'host_suspends_itself': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & r != h", ""), 1)]),
  'host_suspends_outsider': ('suspension_shape certified_shape', [(SUSPEND, SUSPEND.replace(" & member(known(h), r)", ""), 1)]),
  # the host suspends a member in the first certified group state of its group state
  'suspension_first': ('first_cstate_unsuspended', step('host_suspend', ("  ltop(known(h)) != zero_l &\n", ""))),
  'forge_cstate': ('signed_by_host', [("  host(l_gstate(l), h) & bad(h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", "  host(l_gstate(l), h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", 1)]),
  'forge': ('state_by_host_key', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  bad(h) &\n", 1)]),
  'restart_keeps_cstate': ('fresh_state', [(RESTART, RESTART.replace(" has_l,", ""), 1), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n  (new(base_l(", "  (new(base_l(", 1)]),
  'restart_forgets_cstate': ('cstate_no_rollback', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, held_l") + "  new(held_l(d)) = zero_l & (forall D. D != d -> new(held_l(D)) = held_l(D)) &\n", 1)]),
  'host_certifies_part': ('cstate_is_current', [(HOLDS, "  (forall R. l_susp(l, R) -> susp(known(h), R)) &\n", 2)]),
  # the host suspends a member without certifying its group state, and before it has ever certified it
  'suspension_without_cstate': ('cstate_is_current suspension_certified', [("  modifies susp, ltop, l_legit, l_honest, first_l, acted, stop_used, close_used\n" + SUSPEND + "  l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n  (forall R. l_susp(l, R) <-> susp(known(h), R) | R = r) &\n" + NAMES + "  ltop(known(h)) != zero_l &\n  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n" + SIGNED,
                                                  "  modifies susp, acted, stop_used, close_used\n" + SUSPEND + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n", 1)]),
  'cstate_number_reuse': ('cstate_is_current one_cstate_per_number', [("  host(known(h), h) & l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n", "  host(known(h), h) & l_gstate(l) = known(h) &\n", 1)]),
  'any_cstate_sent': ('fresh_cstate', [("  l_num(l) = ltop(known(h)) &\n", "", 1)]),
  # no packet against a suspension, and none before the group state certificate
  'send_ignores_suspension': ('suspension_kept', [("  !susp_for(k_from(k), k_from(k)) &\n", "", 2)]),
  'recv_ignores_suspension': ('suspension_kept', [("  !susp_for(k_to(k), k_from(k)) &\n", "", 2)]),
  'send_unready': ('state_first', [("  (ready(k_from(k)) | host(known(k_from(k)), k_to(k))) &\n", "", 1)]),
  # a transfer opened or accepted while the group state the device holds is not of its epoch
  'send_other_epoch': ('own_epoch session_one_epoch_s', step('setup', ("  g_epoch(known(k_from(k))) = oepoch(k_from(k)) &\n", ""))),
  'recv_other_epoch': ('own_epoch session_one_epoch_r', step('recv_setup', ("  g_epoch(known(k_to(k))) = oepoch(k_to(k)) &\n", ""))),
  # the move by the record alone: without the record, or the session goes on
  'pass_no_record': ('move_by_record', step('pass_epoch', (" & updated(oepoch(d)) & upd_suite(oepoch(d)) = g_suite &", " &"))),
  'pass_keeps_session': ('move_ends_session', step('pass_epoch', ("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n"))),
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
  'any_peer_session': ('announced_first held_session', [("  peer(k_to(k), k_from(k), k_ss(k)) &\n", "", 1)]),
  'take_older_announcement': ('receiver_session', [("  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  announced(f, s) & d != f &\n", 1)]),
  'self_announcement': ('no_own_session', [("  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  announced(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) &\n", 1)]),
  # a certificate packet of the host is a packet of a session of the host
  'state_packet_any_session': ('held_session', [("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "", 1)]),
  'old_session_state_packet': ('ended_session_state_packet authentic_state', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  l_legit(l) & host(l_gstate(l), h) & (bad(h) | bad(d)) &\n", 1)]),
  'state_packet_to_itself': ('no_own_state_packet', [("announced(d, n) & d != h & member(known(h), d) & l_honest(l)", "announced(d, n) & member(known(h), d) & l_honest(l)", 1)]),
  'state_to_nonmember': ('state_packet_to_member', step('host_send_state', (" & member(known(h), d) &", " &"))),
  # a pipe that ended: a packet of an older session of the sender than one the receiver took in its session
  'old_pipe': ('peer_session', step('recv_setup', ("  (forall X. taken(k_to(k), k_rs(k), k_from(k), X) -> le_s(X, k_ss(k))) &\n", ""))),
  # the one session of a receiver
  'to_older_session': ('receiver_session', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t)\n", 1)]),
  # a copied key
  'evidence_taken_unchecked': ('copied_only_captured blocked_on_evidence', [("  evidence(f) & !host(known(d), d) &\n  (f = d", "  !host(known(d), d) &\n  (f = d", 1)]),
  # a device takes evidence of a key whose line it does not hold; the host sends evidence it does not keep, being
  # no host, or to a member that may not exchange packets with that device
  'evidence_any_key': ('evidence_about_held', [("  (f = d | host(known(d), f) | has_peer(d, f)) &\n  (new(ev_other)", "  (new(ev_other)", 1)]),
  'evidence_sent_unheld': ('evidence_sent_real', [(SENDEV, SENDEV.replace(" held_ev(h, f) &", ""), 1)]),
  # the host sends evidence of a key it knows only by the key reference it kept as a member
  'evidence_sent_by_reference': ('evidence_sent_held', [(SENDEV, SENDEV.replace(" held_ev(h, f) &", " copied(h, f) &"), 1)]),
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
  'stopped_sends': ('stopped_is_silent', [("  !stopped(k_from(k)) &\n", "", 2)]),
  'stopped_accepts': ('stopped_is_silent', [("  !stopped(k_to(k)) &\n", "", 3)]),
  'restart_forgets_evidence': ('evidence_kept', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, copied") + "  (new(copied(D, F)) <-> copied(D, F) & D != d) &\n", 1)]),
  'evidence_without_cstate': ('cstate_names_copied', [("  evidence(f) & !host(known(d), d) &\n", "  evidence(f) &\n", 1)]),
  # an assumption lifted: evidence that a key is copied can be made of an uncaptured device (assumption 10)
  'evidence_forged': ('copied_only_captured', [("  bad(f) &\n  (new(evidence(F)) <-> evidence(F) | F = f)\n", "  (new(evidence(F)) <-> evidence(F) | F = f)\n", 1)]),
  # an assumption on the memory of a device lifted: the host forgets its suspensions at a restart (assumption 6);
  # a device holds the number of a group state and the permissions of an older one (assumption 7);
  # a receiver loses an open transfer without raising its threshold (assumption 8)
  'stale_state': ('send_setup', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "  (exists E. issued(E) & le_g(E, known(k_from(k))) & allowed(E, k_from(k), k_to(k))) &\n", 1)]),
  'host_forgets': ('cstate_is_current', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, susp") + "  (new(susp(E, R)) <-> susp(E, R) & !host(E, d)) &\n", 1)]),
  'transfer_lost': ('at_most_once', step('forget_t', ("  modifies threshold_t, ", "  modifies "), ("  (new(threshold_t(D, F)) = if D = d & F = f then t else threshold_t(D, F)) &\n", ""))),
  'no_len': ('length', [("  !le_q(q, threshold_q(k)) & le_q(q, len) &\n", "  !le_q(q, threshold_q(k)) &\n", 1)]),
  'no_limit': ('limit_below', [(RANK, "  !le_c(c, last_c(k)) &\n", 1)]),
  'same_rank': ('limit_one_rank_one_packet', [(RANK, "  le_q(q, lim(k)) &\n", 1)]),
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
  'unavailable_any_session': ('held_session nothing_from_copied', [("  unavail(d, n, h, m) & host(known(d), h) &\n  peer(d, h, m) &\n", "  unavail(d, n, h, m) & host(known(d), h) &\n", 1)]),
  # the adversary makes it from a session the host ended before it was captured; a device takes one made for an
  # older session of its own; a device other than the host of the group state it names makes one, or for itself
  'forge_unavailable_ended': ('unavailable_authentic', [("  (bad(h) & !gone(h, m) | bad(d)) &\n  (new(unavail(D, N, H, M))", "  (bad(h) | bad(d)) &\n  (new(unavail(D, N, H, M))", 1)]),
  'unavailable_old_pipe': ('peer_session', step('take_unavailable', ("  (forall X. taken(d, n, h, X) -> le_s(X, m)) &\n", ""))),
  'unavailable_old_session': ('this_session', [("  n = boot(d) &\n  (new(old_sess) <-> old_sess | n != boot(d))\n", "  (new(old_sess) <-> old_sess | n != boot(d))\n", 1)]),
  # the host sends a certificate packet to a session nobody signed, or an update unavailable packet to a device that has
  # not fallen behind
  'state_any_session': ('state_packet_to_signed', step('host_send_state', (" &\n  signed(d, n)\n", "\n"))),
  'unavailable_in_window': ('unavailable_only_behind', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !copied(h, d) &\n", 1)]),
  'unavailable_from_any': ('unavailable_from_host', [("  (host(known(h), h) | closing(h)) & d != h &\n  (new(unav_off)", "  (new(unav_off)", 1)]),
  # a stop leaves the device its session: the update unavailable packet
  'unavailable_keeps_session': ('move_ends_session', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  (new(unav_taken", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X)) &\n  (new(unav_taken", 1)]),
  # the device that took it forgets it, or goes on: it sends, it accepts, it takes a group state
  'no_update_forgotten': ('no_update_kept', [("  modifies no_update, unav_taken,", "  modifies unav_taken,", 1), ("  (new(from_copied) <-> from_copied | copied(d, h)) &\n  (new(no_update(D)) <-> no_update(D) | D = d) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  # an announcement of a lower boot count answered by one not higher; an announcement of its own taken unchecked,
  # or under a boot count not above its own, or taken without making the evidence
  'answer_not_lower': ('answer_lower', [("  announced(f, x) &\n  !le_s(s, x) &\n", "  announced(f, x) &\n", 1)]),
  'own_unsigned': ('own_higher_only_captured', [("  signed(d, s) &\n  !le_s(s, boot(d)) &\n", "  !le_s(s, boot(d)) &\n", 1)]),
  'own_replayed': ('own_higher_only_captured', [("  signed(d, s) &\n  !le_s(s, boot(d)) &\n", "  signed(d, s) &\n", 1)]),
  # a step of the host taken by a device that took a removal notice
  'stopped_certifies': ('stopped_is_silent', step('host_send_state', ("  !stopped(h) &\n", ""))),
  # the host makes an update unavailable packet for a session nobody signed
  'unavailable_unsigned': ('unavailable_to_signed', [("  signed(d, n) &\n  (host(known(h), h) | closing(h)) & d != h &\n", "  (host(known(h), h) | closing(h)) & d != h &\n", 1)]),
  # a device sends to, accepts from, or takes the announcement of a device whose key the group state certificate it holds
  # revokes
  'send_ignores_mark': ('mark_kept', [("  !marked(k_from(k), k_to(k)) &\n", "", 2)]),
  'recv_ignores_mark': ('mark_kept', [("  !marked(k_to(k), k_from(k)) &\n", "", 2)]),
  'announcement_ignores_mark': ('mark_kept', [("  !marked(d, f) &\n", "", 1)]),
  'own_no_evidence': ('own_higher_only_captured', [("  modifies evidence, own_raised,", "  modifies own_raised,", 1), ("  (new(evidence(F)) <-> evidence(F) | F = d) &\n  (new(own_raised", "  (new(own_raised", 1)]),
}
# The alarms. Twenty properties say "this flag is never raised"; such a property is empty at a step that does not
# raise the flag. For every step that sends or accepts a packet or a certificate packet and every flag it must carry: the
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
    ALARMS[(st, 'this_state')] = 'no_state' if st == 'recv_setup' else 'no_setup'
    ALARMS[(st, 'nothing_from_copied')] = 'any_peer_session' if st == 'recv_setup' else 'no_setup'
# the pipe: the steps that take a packet, from the table of bus_axioms.py
for st, (_, _, _, _, muts) in bus_axioms.PIPE.items():
    for p, name in muts.items():
        ALARMS[(st, p)] = name
ALARMS[('recv_setup', 'state_first')] = 'recv_unready'
ALARMS[('recv_setup', 'thresholds_kept')] = 'no_threshold_t'
ALARMS[('recv_d', 'thresholds_kept')] = 'no_threshold_q'
ALARMS[('take_cstate', 'nothing_from_copied')] = 'state_packet_any_session'
ALARMS[('take_cstate', 'this_state')] = 'other_state'
ALARMS[('take_cstate', 'no_substitution')] = 'cstate_substituted'
ALARMS[('take_cstate', 'revoked_host_refused')] = 'cstate_revokes_host'
ALARMS[('take_cstate', 'suspended_host_refused')] = 'cstate_suspends_host'
ALARMS[('take_cstate', 'own_epoch')] = 'cstate_other_epoch'
ALARMS[('setup', 'own_epoch')] = 'send_other_epoch'
ALARMS[('recv_setup', 'own_epoch')] = 'recv_other_epoch'
ALARMS[('take_state', 'no_state_of_left_epoch')] = 'epoch_back'
ALARMS[('take_announce', 'nothing_from_copied')] = 'copied_announces'
ALARMS[('host_send_state', 'nothing_to_copied')] = 'state_packet_to_copied'
ALARMS[('bootstrap', 'nothing_to_copied')] = 'bootstrap_copied'
ALARMS[('bootstrap', 'nothing_from_copied')] = 'bootstrap_from_copied'
ALARMS[('host_send_state', 'window_kept')] = 'send_beyond_window'
ALARMS[('host_unavailable', 'nothing_to_copied')] = 'unavailable_to_copied'
ALARMS[('take_unavailable', 'nothing_from_copied')] = 'unavailable_any_session'
ALARMS[('host_unavailable', 'unavailable_from_host')] = 'unavailable_from_any'
ALARMS[('take_evidence', 'evidence_about_held')] = 'evidence_any_key'
ALARMS[('host_evidence', 'evidence_about_held')] = 'evidence_of_nonmember'
ALARMS[('host_send_evidence', 'nothing_to_copied')] = 'evidence_sent_to_copied'
for st in SEND:
    ALARMS[(st, 'mark_kept')] = 'send_ignores_mark'
for st in RECV_STEPS:
    ALARMS[(st, 'mark_kept')] = 'recv_ignores_mark'
ALARMS[('take_announce', 'mark_kept')] = 'announcement_ignores_mark'
# Three more properties say "this flag is never raised for any device": `waits_for_session`, `stopped_is_silent` and
# `closing_host_only_brings`. bus_flags.py writes the flags into every step of a device, for every device that takes
# it (the third outside the table BRINGING of bus_axioms.py), checks the guards `!stopped(x)` and `!closing(x)` there
# and that the model is as it writes it: no list of steps says where they are needed, and a step that holds no
# condition for a flag leaves the proof to show that the condition never holds there.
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
