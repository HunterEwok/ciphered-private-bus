#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Variants of bus.pyv with one rule removed, each with the properties the rule is there for.
The proof of each named property must fail on the variant, or a run of the variant in bus_mutant_traces.py must
violate the property: so it is where the proof of the variant fails only on an auxiliary fact.
Every `safety` line of bus.pyv must be named here at least once: check_bus.sh fails otherwise.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and alarm.list ('step property name'), and prints
'name property', one line per pair)"""
import re, sys
import bus_axioms
src = open('bus.pyv').read()
CHAINED = "  le_e(a, b) & (forall W. le_e(a, W) & W != b & le_e(W, b) -> updated(W) & upd_suite(W) = g_suite)\n"
SUSPEND = "  hosting(h) & r != h & member(known(h), r) &\n"
SIGNED = "  (new(ltop(E)) = if E = known(h) then l_num(l) else ltop(E)) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l) &\n  (new(l_honest(B)) <-> l_honest(B) | B = l) &\n  (new(first_l(B)) <-> first_l(B) | B = l & ltop(known(h)) = zero_l) &\n"
RANK = "  !le_c(c, last_c(k)) & le_q(q, lim(k)) &\n"
TAKE = "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & open(k, len) &\n"
END = "  !fin(k) & (m = last -> !le_q(q, last_q(k))) &\n"
NAME = "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t) & (forall S. peer(d, t, S) -> le_s(S, x))\n"
NAMES = "  (forall F. l_copied(l, F) <-> copied(h, F) & member(known(h), F)) &\n"
HOLDS = "  (forall R. l_susp(l, R) <-> susp(known(h), R)) &\n"
RESTART = "  modifies boot, used_s, s_epoch, has_l, next_t, mine, open, seen, threshold_t, forgot_t, gone, peer, has_peer, adopted, pending, base_l, boot_kept, count_twice, own_answer, other_answer, answer_kept, must_renew, mark_seen, has_last, must_announce\n"
RECV = "  net_setup(k, len) & k_gstate(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n"
ADV = "  (bad(k_from(k)) & !gone(k_from(k), k_ss(k)) | bad(k_to(k))) & "
ADV_OLD = "  (bad(k_from(k)) | bad(k_to(k))) & "
SENDEV = "  hosting(h) & held_ev(h, f) & d != h &\n  (allowed(known(h), d, f) | allowed(known(h), f, d)) &\n"
CONFIRMED = "  (closed_at(e) | confirmed(g_epoch(e), s_key(e))) &\n"
SAME_KEY = "  (forall Y. holds_key(d, Y) & g_epoch(e) = oepoch(d) & !closed_at(e) -> s_key(e) = Y) &\n"
COMMON_KEYS_OF_MEMBERS = 'linked_group_members_have_common_keys'
COMMON_KEYS_WITH_THE_HOST = 'group_member_and_its_host_have_common_keys'
COMMON_KEYS = '%s %s' % (COMMON_KEYS_OF_MEMBERS, COMMON_KEYS_WITH_THE_HOST)
ONE_ANSWER = 'second_answer_only_after_the_host_left_the_device_out'
FITS = "definition fits(d: dev, f: dev, e: gstate) = hosting(d) | host_of(d, f) | e = known(d) & e != zero\n"
ANNOUNCE_AGAIN = "  (new(must_announce(D)) <-> must_announce(D) | D = d & member(e, d) & !host(e, d)) &\n"
ANSWER_AGAIN = "  (new(answer_due(D, N, E, F, S)) <-> answer_due(D, N, E, F, S) | D = d & N = boot(d) & E = e & member(e, d) & !host(e, d) & !host(e, F) & answer_kept(d, F) & own_answer(d, F, S) & g_epoch(e) = oepoch(d) & !must_renew(d)) &\n"
RENEW = "  (new(must_renew(D)) <-> must_renew(D) | D = d & (exists S. own_answer(d, f, S))) &\n"
NAMED_AGAIN = "  (forall F. member(e, F) & !member(known(d), F) & cut_off(d, boot(d), F, boot(F)) -> bad(F)) &\n"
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
  'group_closure_takes_any_number': ('group_closure_is_the_last_group_state_of_its_epoch closed_group_has_no_host_no_members_and_no_permissions', [("  is_top(e) &\n  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", "  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", 1)]),
  'the_group_owner_gives_a_group_state_the_number_of_group_closure': ('last_number_of_an_epoch_belongs_to_group_closure', step('owner_decide', ("  e != zero & !is_top(e) & (forall E.", "  e != zero & (forall E."))),
  # the owner key of an epoch: a group state taken under a key nobody confirmed for the epoch, under the key that
  # confirms, or under one confirmed for another epoch; a device that takes a group state under another owner key than
  # the one it keeps, or does not keep the one it takes or is shown; the group owner that confirms the owner key of an
  # epoch twice, or approves with another key
  'a_group_state_is_taken_under_a_key_not_confirmed': ('group_state_is_taken_only_under_a_confirmed_owner_key group_state_is_of_the_group_owner_or_a_thief_of_its_epoch', ts((CONFIRMED, ""))),
  'a_group_state_is_taken_under_the_key_that_confirms': ('group_state_is_taken_only_under_a_confirmed_owner_key', ts((CONFIRMED, CONFIRMED.replace("closed_at(e) | ", "closed_at(e) | s_key(e) = ckey(g_epoch(e)) | ")))),
  'an_owner_key_confirmed_for_one_epoch_serves_every_epoch': ('group_state_is_taken_only_under_a_confirmed_owner_key group_state_is_of_the_group_owner_or_a_thief_of_its_epoch', ts((CONFIRMED, CONFIRMED.replace("confirmed(g_epoch(e), s_key(e))", "(exists W. confirmed(W, s_key(e)))")))),
  'a_device_takes_a_group_state_under_another_owner_key': ('device_takes_one_owner_key_in_an_epoch', ts((SAME_KEY, ""))),
  'a_device_does_not_keep_the_owner_key_it_takes': ('device_takes_one_owner_key_in_an_epoch', ts((" | D = d & !closed_at(e) & member(e, d) & Y = s_key(e)) &\n", ") &\n"))),
  'a_new_device_does_not_keep_the_owner_key_it_is_shown': ('device_takes_one_owner_key_in_an_epoch', step('bootstrap', (", holds_key,", ","), ("  (new(holds_key(D, Y)) <-> holds_key(D, Y) | D = d & Y = s_key(known(h)) & g_epoch(known(h)) = oepoch(h)) &\n", ""))),
  'the_group_owner_confirms_an_owner_key_on_a_second_device': ('owner_key_of_an_epoch_is_confirmed_on_one_device', step('confirm_key', ("  (forall D. !key_on(D, oepoch(d))) &\n", ""))),
  'the_group_owner_approves_with_another_key': ('group_owner_approves_only_with_the_owner_key_of_the_epoch', step('owner_decide', (" &\n  s_key(e) = ekey(g_epoch(e))\n", "\n"))),
  # the group state of the group owner: taken unapproved, older, by a device not bound, without writing the epoch, after
  # the group closure, of a later epoch without the records, not later than the one shown at the bootstrapping, by a
  # stopped device; it leaves the device its session, its old group state or its group state certificate; a member keeps
  # the earliest record of its old epoch
  # (a group state that names the device, or a group closure, is issued already: the signature check serves removal)
  'a_device_takes_a_group_state_nobody_approved': ('member_is_removed_only_by_a_group_state_without_its_key', ts((" & issued(e) &", " &"))),
  'a_device_outside_the_group_takes_a_group_state': ('device_holds_a_group_state_only_after_it_entered_the_group', ts((" & bound(d) &", " &"))),
  'a_device_takes_an_earlier_group_state': ('device_never_returns_to_an_earlier_group_state member_is_removed_only_by_a_group_state_without_its_key', ts(("  !le_g(e, known(d)) & bound(d)", "  bound(d)"))),
  'a_device_does_not_store_the_epoch_it_entered': ('held_group_state_is_never_of_a_later_epoch_than_the_device', ts(mod('oepoch'), ("  (new(oepoch(D)) = if D = d & (closed_at(e) | member(e, d)) then g_epoch(e) else oepoch(D)) &\n", ""))),
  'a_stopped_device_takes_a_group_state': ('device_that_took_group_closure_keeps_it stopped_device_takes_no_step_in_the_group', ts(("  !stopped(d) &\n", ""))),
  # the host that took the group closure of its group takes a step that does not bring members that fell behind: a
  # later group state, a binding, an announcement, or it forgets transfers
  'the_host_takes_a_group_state_after_group_closure': ('host_after_group_closure_only_brings_members_that_fell_behind', ts(("  !closing(d) &\n", ""))),
  'the_host_enters_a_group_after_group_closure': ('host_after_group_closure_only_brings_members_that_fell_behind', step('bind', ("  !closing(d) &\n", ""))),
  'the_host_takes_an_announcement_after_group_closure': ('host_after_group_closure_only_brings_members_that_fell_behind', step('take_announce', ("  !closing(d) &\n", ""))),
  'the_host_forgets_transfers_after_group_closure': ('host_after_group_closure_only_brings_members_that_fell_behind', step('forget_t', ("  !closing(d) &\n", ""))),
  'the_host_forgets_packets_after_group_closure': ('host_after_group_closure_only_brings_members_that_fell_behind', step('forget_q', ("  !closing(k_to(k)) &\n", ""))),
  # every device that takes the group closure goes on as the host that took it
  'every_device_goes_on_after_group_closure': ('only_the_host_goes_on_after_group_closure', ts(("  (new(closing(D)) <-> closing(D) | D = d & closed_at(e) & hosting(d) & g_epoch(e) = oepoch(d)) &\n", "  (new(closing(D)) <-> closing(D) | D = d & closed_at(e)) &\n"))),
  'a_group_state_brings_a_device_to_a_later_epoch_by_itself': ('device_enters_an_epoch_only_with_its_owner_key_update', ts((" & chained(oepoch(d), g_epoch(e)) &", " &"))),
  'the_session_key_outlives_a_new_group_state_of_a_later_epoch': ('session_ends_with_its_epoch_its_lifetime_or_a_stop', ts(("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & (!member(e, d) | g_epoch(e) != oepoch(d) | must_renew(d)) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n"))),
  'the_current_owner_key_closes_the_group': ('group_is_closed_only_by_the_group_owner_or_a_stolen_recovery_key device_holds_only_group_states_the_group_owner_approved', [(TS, TS.replace("issued(e)", "(issued(e) | cur_closed(e))").replace("closed_at(e)", "(closed_at(e) | cur_closed(e))"), 1)]),
  'a_new_device_forgets_the_group_state_it_was_shown': ('new_device_accepts_only_a_group_state_later_than_the_one_shown', ts(("  !le_g(e, shown(d)) &\n", ""))),
  'a_device_does_not_store_the_group_state_it_took': ('device_never_returns_to_an_earlier_group_state', ts(mod('known'), ("  (new(known(D)) = if D = d & (closed_at(e) | member(e, d)) then e else known(D)) &\n", ""))),
  'the_certificate_outlives_a_new_group_state': ('held_certificate_is_signed_by_the_host_of_the_held_group_state replaced_host_certifies_nothing_a_member_holds', ts(mod('has_l'), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n", ""))),
  'a_member_keeps_the_updates_of_earlier_epochs': ('only_the_host_keeps_owner_key_updates', ts(mod('hlow'), ("  (new(hlow(D)) = if D = d & !host(e, d) & !(closed_at(e) & hosting(d) & g_epoch(e) = oepoch(d)) then (if closed_at(e) | member(e, d) then g_epoch(e) else oepoch(d)) else hlow(D)) &\n", ""))),
  # removed by a group state that names the device, by the group closure, while the state the device holds does not
  # name it; the device goes on
  'a_group_state_that_names_the_device_removes_it': ('member_is_removed_only_by_a_group_state_without_its_key', ts(("  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e) & !member(e, d)) &\n", "  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e)) &\n"))),
  'group_closure_counts_as_a_removal': ('member_is_removed_only_by_a_group_state_without_its_key', ts(("  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !closed_at(e) & !member(e, d)) &\n", "  (new(rm_by(D, E)) <-> rm_by(D, E) | D = d & E = e & !member(e, d)) &\n"))),
  'a_device_never_named_is_removed': ('member_is_removed_only_by_a_group_state_without_its_key', ts(("  (closed_at(e) | member(e, d) | member(known(d), d)) &\n", ""))),
  'a_removed_device_does_not_store_its_removal': ('removed_member_stops', ts(mod('removed'), ("  (new(removed(D)) <-> removed(D) | D = d & !closed_at(e) & !member(e, d)) &\n", ""))),
  # the group state certificate of the host: taken with no certificate packet, for another session of the device, of
  # another group state, numbered below the last one, the one it holds taken again, from a session of a device that is
  # not the host of its group state, with evidence of a key whose line the device does not hold
  'a_device_takes_a_certificate_without_a_packet': ('held_certificate_is_signed_by_the_host_of_the_held_group_state held_certificate_was_sent_for_the_current_session', tc(("  state_packet(d, n, m, l) &\n", ""))),
  'a_certificate_packet_for_another_session_is_taken': ('accepted_packet_is_of_the_current_session_of_the_receiver held_certificate_was_sent_for_the_current_session', tc(("  n = boot(d) &\n", ""))),
  'a_certificate_of_another_group_state_is_taken': ('held_certificate_is_signed_by_the_host_of_the_held_group_state accepted_packet_is_of_the_group_state_the_receiver_holds certificate_is_taken_only_by_a_group_member', tc(("  l_gstate(l) = known(d) &\n", ""))),
  'a_certificate_with_a_lower_number_is_taken': ('device_never_takes_a_certificate_with_a_lower_number', tc(("  le_l(held_l(d), l_num(l)) &\n", ""))),
  'the_held_certificate_is_taken_again_in_the_session': ('packet_is_accepted_at_most_once', tc(("  !(has_l(d) & l_num(l) = held_l(d)) &\n", ""))),
  'another_certificate_under_the_same_number_is_taken': ('device_never_takes_another_certificate_under_the_same_number', tc(("  (ever_l(d, l_num(l)) -> l = the_l(d)) &\n", ""))),
  'a_certificate_is_taken_from_a_device_that_is_not_the_host': ('packet_is_accepted_only_from_the_session_held_of_its_sender', tc(("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "  (exists H. peer(d, H, m)) &\n"))),
  # a group state certificate that revokes the key of its own host; one taken while the group state the device holds
  # is not of its epoch, after a move by the record alone; one from a session of the host older than one taken
  'a_certificate_that_revokes_the_key_of_its_host_is_taken': ('certificate_that_revokes_the_key_of_its_host_is_refused held_certificate_never_revokes_the_key_of_its_host', tc(("  (forall H. host(known(d), H) -> !l_copied(l, H)) &\n", ""))),
  'a_certificate_that_suspends_its_host_is_taken': ('certificate_that_suspends_its_own_host_is_refused held_certificate_never_suspends_its_host', tc(("  (forall H. host(known(d), H) -> !l_susp(l, H)) &\n", ""))),
  'a_certificate_is_taken_for_a_group_state_of_a_left_epoch': ('no_transfer_until_the_group_state_is_of_the_current_epoch', tc(("  g_epoch(known(d)) = oepoch(d) &\n", ""))),
  'a_certificate_is_taken_from_an_older_session_of_the_host': ('no_packet_from_an_older_session_of_the_sender', tc(("  (forall H, X. host(known(d), H) & taken(d, n, H, X) -> le_s(X, m)) &\n", ""))),
  # the epochs of the owner keys
  'an_epoch_is_entered_without_an_owner_key_update': ('device_enters_an_epoch_only_with_its_owner_key_update missed_epochs_are_passed_one_by_one_in_order', [(CHAINED, "  le_e(a, b)\n", 1)]),
  'an_epoch_is_entered_with_any_cipher_suite': ('device_enters_an_epoch_only_with_its_owner_key_update missed_epochs_are_passed_one_by_one_in_order', [(CHAINED, CHAINED.replace(" & upd_suite(W) = g_suite", ""), 1)]),
  'a_stopped_device_announces_a_session': ('stopped_device_takes_no_step_in_the_group', step('announce', ("  !stopped(d) &\n", ""))),
  'a_stopped_device_takes_evidence': ('stopped_device_takes_no_step_in_the_group', step('take_evidence', ("  !stopped(d) &\n", ""))),
  # the lifetime of a session: the session runs out and the device goes on in it; the key of the session is kept
  'a_device_goes_on_after_the_session_lifetime': ('device_never_goes_on_in_a_session_it_ended', [("  modifies pending, gone\n  (new(pending(D)) <-> pending(D) | D = d) &\n", "  modifies gone\n", 1)]),
  'the_session_key_outlives_the_session_lifetime': ('session_ends_with_its_epoch_its_lifetime_or_a_stop', [("  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d))\n", "  (new(pending(D)) <-> pending(D) | D = d) &\n  (new(gone(D, X)) <-> gone(D, X))\n", 1)]),
  'a_stopped_device_takes_its_own_announcement': ('stopped_device_takes_no_step_in_the_group', step('take_own', ("  !stopped(d) &\n", ""))),
  'a_stopped_device_takes_an_announcement': ('stopped_device_takes_no_step_in_the_group', step('take_announce', ("  !stopped(d) &\n", ""))),
  'a_stopped_device_answers_an_announcement': ('stopped_device_takes_no_step_in_the_group', step('answer', ("  !stopped(m) &\n", ""))),
  'a_device_does_not_compare_epochs': ('device_never_returns_to_an_epoch_it_left device_takes_no_group_state_of_an_epoch_it_left', [(CHAINED, CHAINED.replace("  le_e(a, b) & (", "  ("), 1)]),
  # an owner key update record or a group closure taken signed with the owner key of the epoch, not its recovery key
  'the_current_owner_key_signs_an_owner_key_update': ('epoch_begins_only_by_the_group_owner_or_a_stolen_recovery_key', [(CHAINED, CHAINED.replace("updated(W) & upd_suite(W) = g_suite", "(updated(W) & upd_suite(W) = g_suite | cur_upd(W))"), 1)]),
  'a_device_checks_only_the_first_owner_key_update': ('missed_epochs_are_passed_one_by_one_in_order', [(CHAINED, "  le_e(a, b) & (a != b -> updated(a) & upd_suite(a) = g_suite)\n", 1)]),
  'a_device_opens_a_transfer_before_it_begins_a_session': ('device_without_a_session_takes_no_step packet_is_sent_in_a_session_of_the_epoch_of_its_group_state', step('setup', ("  !pending(k_from(k)) &\n", ""))),
  'a_device_accepts_a_transfer_before_it_begins_a_session': ('device_without_a_session_takes_no_step packet_is_accepted_in_a_session_of_the_epoch_of_its_state', step('recv_setup', ("  !pending(k_to(k)) &\n", ""))),
  'a_group_state_gives_the_host_no_permissions': ('host_may_send_to_every_group_member', step('owner_decide', ("  (new(member(e, D)) & D != h -> new(perm(e, h, D))) &\n", ""))),
  'a_group_state_names_a_host_outside_the_group': ('host_is_a_group_member', step('owner_decide', ("  new(member(e, h)) &\n", ""))),
  # the bootstrapping of a new device
  'any_group_member_bootstraps_a_device': ('only_the_host_bootstraps_a_new_device', [("  hosting(h) & !bound(d) &", "  !bound(d) &", 1)]),
  'a_device_of_another_epoch_is_bootstrapped': ('group_state_is_shown_only_to_a_bootstrapped_device', [(" & !bound(d) & oepoch(d) = oepoch(h) &", " & !bound(d) &", 1)]),
  'a_stopped_device_is_bootstrapped': ('stopped_device_takes_no_step_in_the_group', step('bootstrap', ("  !stopped(d) &\n", ""))),
  'a_device_is_bootstrapped_by_a_host_with_a_copied_key': ('nothing_is_accepted_from_a_device_whose_key_is_copied', [("  !copied(d, h) &\n  (new(from_copied) <-> from_copied | copied(d, h)) &\n", "  (new(from_copied) <-> from_copied | copied(d, h)) &\n", 1)]),
  'a_device_without_a_session_is_bootstrapped': ('device_without_a_session_takes_no_step', step('bootstrap', ("  !pending(d) &\n", ""))),
  # suspensions and group state certificates
  'the_host_suspends_itself': ('only_a_group_member_other_than_the_host_is_suspended certificate_suspends_only_members_other_than_the_host', [(SUSPEND, SUSPEND.replace(" & r != h", ""), 1)]),
  'the_host_suspends_a_device_outside_the_group': ('only_a_group_member_other_than_the_host_is_suspended certificate_suspends_only_members_other_than_the_host', [(SUSPEND, SUSPEND.replace(" & member(known(h), r)", ""), 1)]),
  # the host suspends a member in the first certified group state of its group state
  'the_host_suspends_before_its_first_certificate': ('first_certificate_of_a_group_state_suspends_nobody', step('host_suspend', ("  ltop(known(h)) != zero_l &\n", ""))),
  'the_attacker_signs_as_an_uncompromised_host': ('only_the_host_signs_its_group_state_certificates', [("  host(l_gstate(l), h) & bad(h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", "  host(l_gstate(l), h) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l)\n", 1)]),
  'the_attacker_makes_a_certificate_nobody_signed': ('held_certificate_is_signed_by_the_host_of_the_held_group_state', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  bad(h) &\n", 1)]),
  'the_certificate_outlives_a_restart': ('held_certificate_was_sent_for_the_current_session', [(RESTART, RESTART.replace(" has_l,", ""), 1), ("  (new(has_l(D)) <-> has_l(D) & D != d) &\n  (new(base_l(", "  (new(base_l(", 1)]),
  'a_restart_erases_the_number_of_the_last_certificate': ('device_never_takes_a_certificate_with_a_lower_number', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, held_l") + "  new(held_l(d)) = zero_l & (forall D. D != d -> new(held_l(D)) = held_l(D)) &\n", 1)]),
  'a_certificate_leaves_out_a_suspension': ('last_certificate_lists_exactly_the_current_suspensions', [(HOLDS, "  (forall R. l_susp(l, R) -> susp(known(h), R)) &\n", 2)]),
  # the host suspends a member without certifying its group state, and before it has ever certified it
  'the_host_suspends_without_a_new_certificate': ('last_certificate_lists_exactly_the_current_suspensions every_suspension_is_in_a_group_state_certificate', [("  modifies susp, ltop, l_legit, l_honest, first_l, acted, stop_used, close_used, host_used\n" + SUSPEND + "  l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n  (forall R. l_susp(l, R) <-> susp(known(h), R) | R = r) &\n" + NAMES + "  ltop(known(h)) != zero_l &\n  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n" + SIGNED,
                                                  "  modifies susp, acted, stop_used, close_used, host_used\n" + SUSPEND + "  (new(susp(E, R)) <-> susp(E, R) | E = known(h) & R = r) &\n", 1)]),
  'the_host_uses_a_certificate_number_again': ('last_certificate_lists_exactly_the_current_suspensions host_never_signs_two_certificates_under_one_number', [("  hosting(h) & l_gstate(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n", "  hosting(h) & l_gstate(l) = known(h) &\n", 1)]),
  'the_host_sends_a_certificate_that_is_not_its_last': ('certificate_is_no_older_than_the_session_that_took_it', [("  l_num(l) = ltop(known(h)) &\n", "", 1)]),
  # no packet against a suspension, and none before the group state certificate
  'a_suspended_member_sends': ('no_packet_from_a_suspended_group_member', [("  !susp_for(k_from(k), k_from(k)) &\n", "", 2)]),
  'a_receiver_accepts_from_a_suspended_member': ('no_packet_from_a_suspended_group_member', [("  !susp_for(k_to(k), k_from(k)) &\n", "", 2)]),
  'a_member_sends_before_it_holds_a_certificate': ('no_exchange_between_members_before_the_certificate', [("  (ready(k_from(k)) | host(known(k_from(k)), k_to(k))) &\n", "", 1)]),
  'the_host_opens_a_transfer_before_its_first_certificate': ('no_exchange_between_members_before_the_certificate', [("  (ready(k_from(k)) | host(known(k_from(k)), k_to(k))) &\n", "  (ready(k_from(k)) | hosting(k_from(k)) | host(known(k_from(k)), k_to(k))) &\n", 1)]),
  # a transfer opened or accepted while the group state the device holds is not of its epoch
  'a_transfer_is_opened_under_a_group_state_of_a_left_epoch': ('no_transfer_until_the_group_state_is_of_the_current_epoch packet_is_sent_in_a_session_of_the_epoch_of_its_group_state', step('setup', ("  g_epoch(known(k_from(k))) = oepoch(k_from(k)) &\n", ""))),
  'a_transfer_is_accepted_under_a_group_state_of_a_left_epoch': ('no_transfer_until_the_group_state_is_of_the_current_epoch packet_is_accepted_in_a_session_of_the_epoch_of_its_state', step('recv_setup', ("  g_epoch(known(k_to(k))) = oepoch(k_to(k)) &\n", ""))),
  # the move by the record alone: without the record, or the session goes on
  'a_device_passes_into_the_next_epoch_without_an_update': ('device_enters_an_epoch_only_with_its_owner_key_update', step('pass_epoch', (" & updated(oepoch(d)) & upd_suite(oepoch(d)) = g_suite &", " &"))),
  'the_session_key_outlives_an_owner_key_update': ('session_ends_with_its_epoch_its_lifetime_or_a_stop', step('pass_epoch', ("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n"))),
  'a_member_accepts_before_it_holds_a_certificate': ('no_exchange_between_members_before_the_certificate', [("  (host(known(k_to(k)), k_from(k)) | hosting(k_to(k)) | has_l(k_to(k))) &\n", "", 1)]),
  # accepting
  'a_receiver_accepts_a_packet_above_the_end_of_a_transfer': ('receiver_accepts_nothing_after_the_end_of_a_transfer', [("  (taken_end(k) = zero_q | le_q(q, taken_end(k))) &\n", "", 1)]),
  'a_receiver_accepts_an_end_below_a_packet_it_accepted': ('receiver_accepts_nothing_after_the_end_of_a_transfer', [("  (m = last -> le_q(taken_top(k), q)) &\n", "", 1)]),
  'a_receiver_does_not_check_the_permission': ('transfer_is_accepted_only_with_a_permission', [("  allowed(known(k_to(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'the_attacker_makes_packets_of_uncompromised_devices': ('accepted_setup_packet_was_made_by_its_sender accepted_data_packet_was_made_by_its_sender accepted_end_of_transfer_flag_was_set_by_the_sender', [(ADV + "(new(net_dl(K, Q))", "  (new(net_dl(K, Q))", 1),
                                                 (ADV + "(new(net_setup(K, L))", "  (new(net_setup(K, L))", 1),
                                                 (ADV + "(new(net_d(K, Q))", "  (new(net_d(K, Q))", 1)]),
  'the_attacker_has_the_keys_of_ended_sessions': ('no_forged_setup_packet_in_a_session_ended_before_the_compromise no_forged_data_packet_in_a_session_ended_before_the_compromise no_forged_end_of_transfer_in_a_session_ended_before_compromise', [(ADV + "(new(net_dl(K, Q))", ADV_OLD + "(new(net_dl(K, Q))", 1),
                                                          (ADV + "(new(net_setup(K, L))", ADV_OLD + "(new(net_setup(K, L))", 1),
                                                          (ADV + "(new(net_d(K, Q))", ADV_OLD + "(new(net_d(K, Q))", 1)]),
  # the adversary holds a device, and the device ends a session: the session is ended for the adversary too
  'a_compromised_device_ends_its_session_for_the_attacker_too': ('no_forged_setup_packet_in_a_session_ended_before_the_compromise no_forged_data_packet_in_a_session_ended_before_the_compromise no_forged_end_of_transfer_in_a_session_ended_before_compromise no_forged_certificate_packet_in_an_ended_session_of_the_host',
                            [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d) & !bad(d)) &\n  (new(boot(D))", "  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d)) &\n  (new(boot(D))", 1)]),
  'a_setup_packet_of_another_group_state_is_accepted': ('accepted_packet_is_of_the_group_state_the_receiver_holds', [(RECV, RECV.replace(" & k_gstate(k) = known(k_to(k))", ""), 1)]),
  'a_setup_packet_for_another_session_is_accepted': ('accepted_packet_is_of_the_current_session_of_the_receiver', [(RECV, RECV.replace(" & k_rs(k) = boot(k_to(k))", ""), 1)]),
  'open_transfers_outlive_a_restart': ('accepted_packet_is_of_the_current_session_of_the_receiver', step('restart', mod('open'), ("  (new(open(K, L)) <-> open(K, L) & k_to(K) != d) &\n", ""))),
  'a_boot_count_is_used_again': ('packet_is_accepted_at_most_once no_second_session_under_a_boot_count_announced', [(RESTART + "  !le_s(s, boot_kept(d)) &\n", RESTART, 1)]),
  'a_transfer_is_accepted_twice_with_two_lengths': ('packet_is_accepted_at_most_once', [("  (forall L. !open(k, L)) & !le_t(", "  !open(k, len) & !le_t(", 1)]),
  'a_receiver_ignores_its_threshold_of_transfers': ('packet_is_accepted_at_most_once nothing_at_or_below_a_threshold_is_accepted', [("  (forall L. !open(k, L)) & !le_t(k_tid(k), threshold_t(k_to(k), k_from(k))) &\n", "  (forall L. !open(k, L)) &\n", 1)]),
  'a_receiver_ignores_its_threshold_of_packets': ('packet_is_accepted_at_most_once data_is_accepted_only_within_the_length_of_its_transfer nothing_at_or_below_a_threshold_is_accepted', [("  !le_q(q, threshold_q(k)) & le_q(q, len) &\n", "  le_q(q, len) &\n", 1)]),
  'a_data_packet_is_accepted_again': ('packet_is_accepted_at_most_once each_packet_takes_one_place_in_a_transfer', [("  !seen(k, q) &\n", "", 1)]),
  'data_is_accepted_without_a_setup_packet': ('data_is_accepted_only_in_an_accepted_transfer data_is_accepted_only_with_a_permission', [(TAKE, "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) &\n", 1)]),
  # the end mark
  'the_end_of_transfer_flag_is_not_checked': ('end_of_transfer_flag_is_never_removed_from_a_packet accepted_end_of_transfer_flag_was_set_by_the_sender', [(TAKE, "  (net_dl(k, q) | net_d(k, q)) & open(k, len) &\n", 1)]),
  'a_sender_goes_on_after_the_end_of_a_transfer': ('sender_sends_nothing_after_the_end_of_a_transfer', [(END, "  (m = last -> !le_q(q, last_q(k))) &\n", 1)]),
  'a_sender_ends_a_transfer_below_its_highest_packet': ('sender_sends_nothing_after_the_end_of_a_transfer', [(END, "  !fin(k) &\n", 1)]),
  # the one session of a sender
  'a_setup_packet_is_accepted_from_any_session_of_the_sender': ('transfer_is_accepted_only_from_an_announced_session packet_is_accepted_only_from_the_session_held_of_its_sender', [("  peer(k_to(k), k_from(k), k_ss(k)) &\n", "", 1)]),
  'a_device_takes_an_older_announcement': ('no_packet_is_sent_to_an_older_session_of_the_receiver', [("  signed(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  signed(f, s) & d != f &\n", 1)]),
  'a_device_takes_its_own_announcement_as_of_another_device': ('device_holds_no_session_with_itself', [("  signed(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  signed(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) &\n", 1)]),
  # a certificate packet of the host is a packet of a session of the host
  'a_certificate_is_taken_from_any_session': ('packet_is_accepted_only_from_the_session_held_of_its_sender', [("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "", 1)]),
  'the_attacker_sends_certificates_in_ended_sessions': ('no_forged_certificate_packet_in_an_ended_session_of_the_host accepted_certificate_packet_was_made_by_the_host', [("  l_legit(l) & host(l_gstate(l), h) & (bad(h) & !gone(h, m) | bad(d)) &\n", "  l_legit(l) & host(l_gstate(l), h) & (bad(h) | bad(d)) &\n", 1)]),
  'the_host_sends_a_certificate_to_itself': ('host_sends_no_certificate_to_itself', [("announced(d, n) & d != h & member(known(h), d) & l_honest(l)", "announced(d, n) & member(known(h), d) & l_honest(l)", 1)]),
  'the_host_sends_a_certificate_to_a_device_outside_the_group': ('certificate_is_sent_only_to_a_group_member', step('host_send_state', (" & member(known(h), d) &", " &"))),
  # a pipe that ended: a packet of an older session of the sender than one the receiver took in its session
  'a_setup_packet_is_accepted_from_an_older_session': ('no_packet_from_an_older_session_of_the_sender', step('recv_setup', ("  (forall X. taken(k_to(k), k_rs(k), k_from(k), X) -> le_s(X, k_ss(k))) &\n", ""))),
  # the one session of a receiver
  'a_sender_names_any_session_of_the_receiver': ('no_packet_is_sent_to_an_older_session_of_the_receiver', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t)\n", 1)]),
  # a copied key
  'evidence_is_taken_unchecked': ('key_is_held_as_copied_only_if_its_device_is_compromised key_is_held_as_copied_only_on_evidence', [("  evidence(f) & !hosting(d) &\n  (f = d", "  !hosting(d) &\n  (f = d", 1)]),
  # a device takes evidence of a key whose line it does not hold; the host sends evidence it does not keep, being
  # no host, or to a member that may not exchange packets with that device
  'evidence_is_taken_about_a_device_whose_entry_is_not_held': ('evidence_is_taken_only_about_a_device_whose_entry_is_held', [("  (f = d | host(known(d), f) | has_peer(d, f)) &\n  (new(ev_other)", "  (new(ev_other)", 1)]),
  'the_host_sends_evidence_it_does_not_hold': ('host_sends_only_real_evidence', [(SENDEV, SENDEV.replace(" held_ev(h, f) &", ""), 1)]),
  # the host sends evidence of a key it knows only by the key reference it kept as a member
  'the_host_sends_evidence_of_a_key_it_knows_by_reference': ('host_sends_only_evidence_it_keeps', [(SENDEV, SENDEV.replace(" held_ev(h, f) &", " copied(h, f) &"), 1)]),
  'a_device_that_is_not_the_host_sends_evidence': ('evidence_goes_only_to_members_that_exchange_with_the_device', [(SENDEV, SENDEV.replace("hosting(h) & ", ""), 1)]),
  'the_host_sends_evidence_to_any_group_member': ('evidence_goes_only_to_members_that_exchange_with_the_device', [(SENDEV, SENDEV.replace("  (allowed(known(h), d, f) | allowed(known(h), f, d)) &\n", ""), 1)]),
  'the_host_sends_evidence_to_itself': ('evidence_goes_only_to_members_that_exchange_with_the_device', [(SENDEV, SENDEV.replace(" & d != h", ""), 1)]),
  'the_host_sends_evidence_to_a_device_with_a_copied_key': ('nothing_is_sent_to_a_device_whose_key_is_copied', [("  !copied(h, d) &\n  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(hev_sent(", "  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(hev_sent(", 1)]),
  'the_host_takes_evidence_about_a_device_outside_the_group': ('evidence_is_taken_only_about_a_device_whose_entry_is_held', [("  hosting(h) & evidence(f) & member(known(h), f) &\n", "  hosting(h) & evidence(f) &\n", 1)]),
  'an_announcement_of_a_device_with_a_copied_key_is_taken': ('nothing_is_accepted_from_a_device_whose_key_is_copied', [("  !copied(d, f) &\n  (new(from_copied)", "  (new(from_copied)", 1)]),
  'a_sender_sends_to_a_device_with_a_copied_key': ('nothing_is_sent_to_a_device_whose_key_is_copied', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = (forall S. peer(d, t, S) -> le_s(S, x))\n", 1)]),
  'the_host_sends_a_certificate_to_a_device_with_a_copied_key': ('nothing_is_sent_to_a_device_whose_key_is_copied', [("  !copied(h, d) &\n  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(state_packet(", "  (new(to_copied) <-> to_copied | copied(h, d)) &\n  (new(state_packet(", 1)]),
  'the_host_bootstraps_a_device_with_a_copied_key': ('nothing_is_sent_to_a_device_whose_key_is_copied', [(" & oepoch(d) = oepoch(h) & !copied(h, d) &\n", " & oepoch(d) = oepoch(h) &\n", 1)]),
  'a_certificate_names_any_keys_as_copied': ('last_certificate_revokes_every_key_the_host_holds_as_copied', [(NAMES, "", 3)]),
  'a_certificate_revokes_keys_of_devices_outside_the_group': ('certificate_revokes_only_copied_keys_of_group_members', [(NAMES, NAMES.replace(" & member(known(h), F)", ""), 3)]),
  # a device that holds evidence that its own key is copied goes on: it sends, it accepts and forgets
  'a_stopped_device_sends': ('stopped_device_takes_no_step_in_the_group', [("  !stopped(k_from(k)) &\n", "", 2)]),
  'a_stopped_device_accepts': ('stopped_device_takes_no_step_in_the_group', [("  !stopped(k_to(k)) &\n", "", 3)]),
  'a_restart_erases_the_evidence': ('copied_key_is_never_forgotten', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, copied") + "  (new(copied(D, F)) <-> copied(D, F) & D != d) &\n", 1)]),
  'the_host_takes_evidence_without_a_new_certificate': ('last_certificate_revokes_every_key_the_host_holds_as_copied', [("  evidence(f) & !hosting(d) &\n", "  evidence(f) &\n", 1)]),
  # an assumption lifted: evidence that a key is copied can be made of an uncaptured device (assumption 10)
  'evidence_is_made_of_an_uncompromised_device': ('key_is_held_as_copied_only_if_its_device_is_compromised', [("  bad(f) &\n  (new(evidence(F)) <-> evidence(F) | F = f)\n", "  (new(evidence(F)) <-> evidence(F) | F = f)\n", 1)]),
  # an assumption on the memory of a device lifted: the host forgets its suspensions at a restart (assumption 6);
  # a device holds the number of a group state and the permissions of an older one (assumption 7);
  # a receiver loses an open transfer without raising its threshold (assumption 8)
  'a_sender_reads_the_permissions_of_an_older_group_state': ('transfer_is_opened_only_with_a_permission', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "  (exists E. issued(E) & le_g(E, known(k_from(k))) & allowed(E, k_from(k), k_to(k))) &\n", 1)]),
  'a_restart_erases_the_suspensions_of_the_host': ('last_certificate_lists_exactly_the_current_suspensions', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, susp") + "  (new(susp(E, R)) <-> susp(E, R) & !host(E, d)) &\n", 1)]),
  'a_receiver_loses_a_transfer_and_raises_no_threshold': ('packet_is_accepted_at_most_once', step('forget_t', ("  modifies threshold_t, ", "  modifies "), ("  (new(threshold_t(D, F)) = if D = d & F = f then t else threshold_t(D, F)) &\n", ""))),
  'a_data_packet_above_the_length_is_accepted': ('data_is_accepted_only_within_the_length_of_its_transfer', [("  !le_q(q, threshold_q(k)) & le_q(q, len) &\n", "  !le_q(q, threshold_q(k)) &\n", 1)]),
  'a_data_packet_above_the_limit_is_accepted': ('data_is_accepted_only_within_the_limit_of_the_receiver', [(RANK, "  !le_c(c, last_c(k)) &\n", 1)]),
  'two_packets_take_one_place_in_a_transfer': ('each_place_in_a_transfer_is_taken_by_one_packet', [(RANK, "  le_q(q, lim(k)) &\n", 1)]),
  # sending
  'a_sender_does_not_check_the_permission': ('transfer_is_opened_only_with_a_permission', [("  allowed(known(k_from(k)), k_from(k), k_to(k)) &\n", "", 1)]),
  'a_sender_sends_data_in_a_transfer_it_did_not_open': ('data_is_sent_only_with_a_permission sender_never_exceeds_the_length_it_declared', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  q != zero_q & le_q(q, len) &\n", 1)]),
  'a_sender_uses_a_transfer_number_again': ('transfer_has_one_maximum_length', [("  !le_t(k_tid(k), next_t(k_from(k))) &\n", "", 1)]),
  'a_sender_sends_above_the_length_it_declared': ('sender_never_exceeds_the_length_it_declared', [("  mine(k, len) & q != zero_q & le_q(q, len) &\n", "  mine(k, len) & q != zero_q &\n", 1)]),
  # the owner key update records the host keeps: the earliest one kept goes back, or above the epoch of the host
  'the_host_counts_an_update_it_dropped_as_kept': ('host_keeps_every_owner_key_update_up_to_its_epoch', [("  le_e(hlow(h), w) & le_e(w, oepoch(h)) &\n", "  le_e(w, oepoch(h)) &\n", 1)]),
  'the_host_drops_updates_above_its_epoch': ('host_keeps_no_owner_key_updates_beyond_its_own_epoch', [("  le_e(hlow(h), w) & le_e(w, oepoch(h)) &\n", "  le_e(hlow(h), w) &\n", 1)]),
  # the host brings a member to its epoch without the records, or says it cannot when it can
  'the_host_answers_a_session_below_its_kept_updates': ('host_brings_a_member_only_from_an_epoch_it_keeps_updates_of', [("  le_e(hlow(h), s_epoch(d, n)) &\n  (new(beyond_window)", "  (new(beyond_window)", 1)]),
  'update_unavailable_is_sent_though_the_update_is_kept': ('update_is_unavailable_only_below_the_updates_the_host_keeps', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !copied(h, d) &\n", 1)]),
  'update_unavailable_is_sent_to_a_device_with_a_copied_key': ('nothing_is_sent_to_a_device_whose_key_is_copied', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !le_e(hlow(h), s_epoch(d, n)) &\n", 1)]),
  # the update unavailable packet taken from a device other than the host, made by the adversary, from another session
  'update_unavailable_is_taken_from_any_device': ('update_unavailable_is_taken_only_from_the_current_host', [("  unavail(d, n, h, m, p) & host(known(d), h) &\n", "  unavail(d, n, h, m, p) &\n", 1)]),
  'the_attacker_makes_update_unavailable_of_any_device': ('update_unavailable_taken_was_made_by_the_host', [("  (bad(h) & !gone(h, m) | bad(d)) &\n  (new(unavail(D, N, H, M, P))", "  (new(unavail(D, N, H, M, P))", 1)]),
  'update_unavailable_is_taken_from_any_session': ('packet_is_accepted_only_from_the_session_held_of_its_sender nothing_is_accepted_from_a_device_whose_key_is_copied', [("  unavail(d, n, h, m, p) & host(known(d), h) &\n  peer(d, h, m) &\n", "  unavail(d, n, h, m, p) & host(known(d), h) &\n", 1)]),
  # the adversary makes it from a session the host ended before it was captured; a device takes one made for an
  # older session of its own; a device other than the host of the group state it names makes one, or for itself
  'the_attacker_makes_update_unavailable_in_an_ended_session': ('update_unavailable_taken_was_made_by_the_host', [("  (bad(h) & !gone(h, m) | bad(d)) &\n  (new(unavail(D, N, H, M, P))", "  (bad(h) | bad(d)) &\n  (new(unavail(D, N, H, M, P))", 1)]),
  'update_unavailable_is_taken_from_an_older_session': ('no_packet_from_an_older_session_of_the_sender', step('take_unavailable', ("  (forall X. taken(d, n, h, X) -> le_s(X, m)) &\n", ""))),
  'update_unavailable_for_another_session_is_taken': ('accepted_packet_is_of_the_current_session_of_the_receiver', step('take_unavailable', ("  n = boot(d) &\n", ""))),
  # the host sends a certificate packet to a session nobody signed, or an update unavailable packet to a device that has
  # not fallen behind
  'the_host_answers_a_session_nobody_signed': ('certificate_is_sent_only_to_a_session_its_device_announced', step('host_send_state', ("  signed(d, n) &\n", ""))),
  'update_unavailable_is_sent_to_a_member_not_behind': ('update_unavailable_comes_only_to_a_member_that_fell_behind', [("  !le_e(hlow(h), s_epoch(d, n)) &\n  !copied(h, d) &\n", "  !copied(h, d) &\n", 1)]),
  'a_device_that_is_not_the_host_sends_update_unavailable': ('only_the_host_makes_update_unavailable', [("  (hosting(h) | closing(h)) & d != h &\n  (new(unav_off)", "  (new(unav_off)", 1)]),
  # the same update unavailable packet is taken again: the sequence number is not compared
  'update_unavailable_is_taken_twice': ('packet_is_accepted_at_most_once', step('take_unavailable', (" &\n  !le_n(p, unav_top(key_of(h, m, d, n)))\n", "\n"))),
  # a packet is sealed with a key under a sequence number already used with it, in each step that makes a packet
  'a_setup_packet_is_sealed_under_a_number_used': (bus_axioms.SEALED_PROPERTY, step('setup', (" &\n  !le_n(p, last_n(key_of(k_from(k), k_ss(k), k_to(k), k_rs(k))))\n", "\n"))),
  'a_data_packet_is_sealed_under_a_number_used': (bus_axioms.SEALED_PROPERTY, step('send', (" &\n  !le_n(p, last_n(key_of(k_from(k), k_ss(k), k_to(k), k_rs(k))))\n", "\n"))),
  'a_certificate_packet_is_sealed_under_a_number_used': (bus_axioms.SEALED_PROPERTY, step('host_send_state', (" &\n  !le_n(p, last_n(key_of(h, boot(h), d, n)))\n", "\n"))),
  'update_unavailable_is_sealed_under_a_number_used': (bus_axioms.SEALED_PROPERTY, step('host_unavailable', (" &\n  !le_n(p, last_n(key_of(h, boot(h), d, n)))\n", "\n"))),
  'an_evidence_packet_is_sealed_under_a_number_used': (bus_axioms.SEALED_PROPERTY, step('host_send_evidence', (" &\n  !le_n(p, last_n(key_of(h, boot(h), d, n)))\n", "\n"))),
  # the member that took the update unavailable packet stops for good instead of waiting for the records
  'update_unavailable_stops_a_member': ('only_the_group_owner_removes_a_member', step('take_unavailable', ("  modifies unav_taken,", "  modifies removed, unav_taken,"), ("  (new(unav_not_host) <->", "  (new(removed(D)) <-> removed(D) | D = d) &\n  (new(unav_not_host) <->"))),
  # an announcement of a lower boot count answered by one not higher; an announcement of its own taken unchecked,
  # or under a boot count not above its own, or taken without making the evidence
  'a_device_answers_an_announcement_that_is_not_older': ('announcement_is_sent_back_only_to_a_lower_boot_count', [("  announced(f, x) &\n  !le_s(s, x) &\n", "  announced(f, x) &\n", 1)]),
  'a_device_takes_an_unsigned_announcement_as_its_own': ('own_key_under_an_unreached_boot_count_gives_evidence', [("  signed(d, s) &\n  !le_s(s, boot_kept(d)) &\n", "  !le_s(s, boot_kept(d)) &\n", 1)]),
  'a_device_takes_an_old_announcement_of_its_own_as_a_copy': ('own_key_under_an_unreached_boot_count_gives_evidence no_second_session_under_a_boot_count_announced', [("  signed(d, s) &\n  !le_s(s, boot_kept(d)) &\n", "  signed(d, s) &\n", 1)]),
  # a step of the host taken by a device that took a removal notice
  'a_stopped_host_sends_a_certificate': ('stopped_device_takes_no_step_in_the_group', step('host_send_state', ("  !stopped(h) &\n", ""))),
  # the host makes an update unavailable packet for a session nobody signed
  'update_unavailable_answers_a_session_nobody_signed': ('update_unavailable_goes_only_to_an_announced_session', [("  signed(d, n) &\n  (hosting(h) | closing(h)) & d != h &\n", "  (hosting(h) | closing(h)) & d != h &\n", 1)]),
  # a device sends to, accepts from, or takes the announcement of a device whose key the group state certificate it
  # holds revokes
  'a_sender_sends_to_a_device_with_a_revoked_key': ('no_packet_to_or_from_a_device_with_a_revoked_key', [("  !marked(k_from(k), k_to(k)) &\n", "", 2)]),
  'a_receiver_accepts_from_a_device_with_a_revoked_key': ('no_packet_to_or_from_a_device_with_a_revoked_key', [("  !marked(k_to(k), k_from(k)) &\n", "", 2)]),
  'an_announcement_of_a_device_with_a_revoked_key_is_taken': ('no_packet_to_or_from_a_device_with_a_revoked_key', [("  !marked(d, f) &\n", "", 3)]),
  'a_device_that_finds_a_copy_of_its_key_makes_no_evidence': ('own_key_under_an_unreached_boot_count_gives_evidence key_is_held_as_copied_only_on_evidence', [("  modifies evidence, own_raised,", "  modifies own_raised,", 1), ("  (new(evidence(F)) <-> evidence(F) | F = d) &\n  (new(own_raised", "  (new(own_raised", 1)]),
  # the boot count a device keeps: not written at a start, or when the device takes an announcement signed with its
  # own key under a higher one; the device does not stop
  'the_boot_count_is_not_written_at_a_start': ('no_second_session_under_a_boot_count_announced', [(RESTART, RESTART.replace(", boot_kept", ""), 1), ("  (new(boot(D)) = if D = d then s else boot(D)) &\n  (new(boot_kept(D)) = if D = d then s else boot_kept(D)) &\n", "  (new(boot(D)) = if D = d then s else boot(D)) &\n", 1)]),
  'a_device_does_not_write_the_boot_count_it_takes': ('session_is_announced_only_under_a_boot_count_kept device_raises_its_boot_count_announces_under_it_and_stops no_second_session_under_a_boot_count_announced', step('take_own', mod('boot_kept'), ("  (new(boot_kept(D)) = if D = d then s else boot_kept(D)) &\n", ""))),
  'a_device_that_finds_a_copy_of_its_key_does_not_stop': ('device_raises_its_boot_count_announces_under_it_and_stops copied_key_is_never_forgotten', step('take_own', mod('copied'), ("  (new(copied(D, F)) <-> copied(D, F) | D = d & F = d) &\n", ""))),
  # one way to become the host: a device takes a group state that names another host than the one it holds, or was
  # shown, in the same epoch; it takes one that names itself without the group owner on it, or of an epoch the group
  # owner has not begun on it; the host stays the host after an owner key update made elsewhere, and after a group
  # closure of a later epoch
  'a_device_takes_another_host_in_the_epoch_of_the_state_it_holds': ('member_never_changes_the_host_within_an_epoch', ts(("  (forall H. host(known(d), H) & g_epoch(known(d)) = g_epoch(e) & !closed_at(e) -> host(e, H)) &\n", ""))),
  'a_new_device_takes_another_host_than_the_one_it_was_shown': ('member_never_changes_the_host_within_an_epoch', ts(("  (forall H. host(shown(d), H) & g_epoch(shown(d)) = g_epoch(e) & !closed_at(e) -> host(e, H)) &\n", ""))),
  'a_device_takes_a_state_that_names_it_the_host_from_the_network': ('host_holds_only_an_epoch_begun_on_it', ts(("  (host(e, d) -> hosting(d) | stateless(d)) &\n", ""))),
  'a_new_host_takes_its_first_group_state_of_a_later_epoch': ('host_holds_only_an_epoch_begun_on_it', ts(("  (host(e, d) -> g_epoch(e) = oepoch(d)) &\n", ""))),
  'the_host_stays_the_host_after_an_update_made_elsewhere': ('host_holds_only_an_epoch_begun_on_it', step('pass_epoch', ("  modifies oepoch, hosting, ", "  modifies oepoch, "), ("  (new(hosting(D)) <-> hosting(D) & D != d) &\n", ""))),
  'the_host_goes_on_after_the_group_closure_of_a_later_epoch': ('host_holds_only_an_epoch_begun_on_it only_the_host_goes_on_after_group_closure', ts(("  (new(closing(D)) <-> closing(D) | D = d & closed_at(e) & hosting(d) & g_epoch(e) = oepoch(d)) &\n", "  (new(closing(D)) <-> closing(D) | D = d & closed_at(e) & hosting(d)) &\n"))),
  # the next epoch begins on a device by an owner key update the group owner did not make
  'a_new_host_begins_its_epoch_without_the_group_owner': ('new_host_begins_its_epoch_only_with_the_group_owner', step('continue_group', (" & own_upd(oepoch(d)) &", " & updated(oepoch(d)) &"))),
  'the_host_moves_to_the_next_epoch_without_the_group_owner': ('new_host_begins_its_epoch_only_with_the_group_owner', step('host_update', (" & own_upd(oepoch(d)) &", " & updated(oepoch(d)) &"))),
  # a host without a group state begins a session, keeps the one it had, or takes a group state of another host
  'a_host_without_a_group_state_begins_a_session': ('host_without_a_group_state_has_no_session', step('restart', ("  !stateless(d) &\n", ""))),
  'a_new_host_keeps_the_session_it_had_as_a_member': ('host_without_a_group_state_has_no_session', step('continue_group', (", pending,", ","), ("  (new(pending(D)) <-> pending(D) | D = d) &\n", ""))),
  'a_host_without_a_group_state_takes_another_host': ('new_host_takes_only_a_group_state_that_names_it', ts(("  (stateless(d) -> host(e, d)) &\n", ""))),
  # a step of the host taken by the host of the group state it holds, though the group owner has not begun its epoch
  # on it
  'the_former_host_still_sends_certificates': ('only_the_current_host_acts_as_the_host', step('host_send_state', ("  hosting(h) & announced", "  host(known(h), h) & announced"))),
  # a group copy without an owner key update between the first one it brings and the epoch it names
  'a_new_device_takes_a_group_copy_with_a_missing_update': ('host_keeps_every_owner_key_update_up_to_its_epoch', step('create_group', (" & chained(low, oepoch(d)) &", " & le_e(low, oepoch(d)) &"))),
  'a_member_takes_a_group_copy_with_a_missing_update': ('host_keeps_every_owner_key_update_up_to_its_epoch', step('continue_group', (" & chained(low, oepoch(d)) &", " & le_e(low, oepoch(d)) &"))),
  # the keys of a pipe: an announcement not sent again in a new group state; an answer not sent again in a new group
  # state or when the announcement comes again; a host that answers no announcement with a line of an earlier group
  # state; no new session after a pipe that a lost permission ended, or only after one that had its keys; a device
  # named, or bootstrapped, again in the session in which the host left it out
  'a_device_does_not_announce_its_session_in_a_new_group_state': (COMMON_KEYS, step('take_state', mod('must_announce'), (ANNOUNCE_AGAIN, ""))),
  'an_answer_is_not_sent_again_in_a_new_group_state': (COMMON_KEYS_OF_MEMBERS + ' ' + 'answer_of_a_linked_member_has_arrived_or_is_on_its_way', step('take_state', (", answer_due\n", "\n"), (ANSWER_AGAIN, ""))),
  'an_answer_is_not_sent_again_when_the_announcement_comes_again': (COMMON_KEYS, [("(!own_answer(d, f, s) | answer_kept(d, f))", "!own_answer(d, f, s)", 4)]),
  'the_host_discards_an_announcement_beside_an_earlier_line': (COMMON_KEYS_WITH_THE_HOST, [(FITS, FITS.replace("hosting(d) | host_of(d, f)", "hosting(d) & (e = known(d) | e = zero) | !hosting(d) & host_of(d, f)"), 1)]),
  'a_lost_permission_begins_no_new_session': (ONE_ANSWER + ' ' + 'answer_made_is_kept_until_its_pipe_ends', step('see_line', mod('must_renew'), (RENEW, ""))),
  'a_lost_permission_begins_a_new_session_only_after_the_keys': (ONE_ANSWER + ' ' + 'answer_made_is_kept_until_its_pipe_ends', [(RENEW, RENEW.replace("own_answer", "other_answer"), 1)]),
  'a_device_left_out_is_named_again_in_the_same_session': (COMMON_KEYS_WITH_THE_HOST, step('take_state', (NAMED_AGAIN, ""))),
  'a_device_left_out_is_bootstrapped_again_in_the_same_session': (COMMON_KEYS_WITH_THE_HOST + ' ' + 'host_exchanges_with_no_session_it_left_out', step('bootstrap', (" &\n  (cut_off(h, boot(h), d, boot(d)) -> bad(d))\n", "\n"))),
}
# The alarms. Many properties say "this flag is never raised"; such a property is empty at a step that does not raise
# the flag. For every step that sends or accepts a packet or a certificate packet and every flag it must carry: the
# removal that lets the step do the forbidden thing, after which the property must fail at that very step.
SEND = ['setup', 'send']
RECV_STEPS = ['recv_setup', 'recv_d']
ALARMS = {}
for st in SEND:
    ALARMS[(st, 'no_packet_from_a_suspended_group_member')] = 'a_suspended_member_sends'
    ALARMS[(st, 'no_packet_is_sent_to_an_older_session_of_the_receiver')] = 'a_sender_names_any_session_of_the_receiver'
    ALARMS[(st, 'nothing_is_sent_to_a_device_whose_key_is_copied')] = 'a_sender_sends_to_a_device_with_a_copied_key'
ALARMS[('setup', 'no_exchange_between_members_before_the_certificate')] = 'a_member_sends_before_it_holds_a_certificate'
for st in RECV_STEPS:
    ALARMS[(st, 'no_packet_from_a_suspended_group_member')] = 'a_receiver_accepts_from_a_suspended_member'
    ALARMS[(st, 'accepted_packet_is_of_the_group_state_the_receiver_holds')] = 'a_setup_packet_of_another_group_state_is_accepted' if st == 'recv_setup' else 'data_is_accepted_without_a_setup_packet'
    ALARMS[(st, 'nothing_is_accepted_from_a_device_whose_key_is_copied')] = 'a_setup_packet_is_accepted_from_any_session_of_the_sender' if st == 'recv_setup' else 'data_is_accepted_without_a_setup_packet'
# the pipe: the steps that take a packet, from the table of bus_axioms.py
for st, (_, _, _, _, muts) in bus_axioms.PIPE.items():
    for p, name in muts.items():
        ALARMS[(st, p)] = name
ALARMS[('recv_setup', 'no_exchange_between_members_before_the_certificate')] = 'a_member_accepts_before_it_holds_a_certificate'
ALARMS[('recv_setup', 'nothing_at_or_below_a_threshold_is_accepted')] = 'a_receiver_ignores_its_threshold_of_transfers'
ALARMS[('recv_d', 'nothing_at_or_below_a_threshold_is_accepted')] = 'a_receiver_ignores_its_threshold_of_packets'
ALARMS[('take_cstate', 'nothing_is_accepted_from_a_device_whose_key_is_copied')] = 'a_certificate_is_taken_from_any_session'
ALARMS[('take_cstate', 'accepted_packet_is_of_the_group_state_the_receiver_holds')] = 'a_certificate_of_another_group_state_is_taken'
ALARMS[('take_cstate', 'device_never_takes_another_certificate_under_the_same_number')] = 'another_certificate_under_the_same_number_is_taken'
ALARMS[('take_cstate', 'certificate_that_revokes_the_key_of_its_host_is_refused')] = 'a_certificate_that_revokes_the_key_of_its_host_is_taken'
ALARMS[('take_cstate', 'certificate_that_suspends_its_own_host_is_refused')] = 'a_certificate_that_suspends_its_host_is_taken'
ALARMS[('take_cstate', 'no_transfer_until_the_group_state_is_of_the_current_epoch')] = 'a_certificate_is_taken_for_a_group_state_of_a_left_epoch'
ALARMS[('setup', 'no_transfer_until_the_group_state_is_of_the_current_epoch')] = 'a_transfer_is_opened_under_a_group_state_of_a_left_epoch'
ALARMS[('recv_setup', 'no_transfer_until_the_group_state_is_of_the_current_epoch')] = 'a_transfer_is_accepted_under_a_group_state_of_a_left_epoch'
ALARMS[('take_state', 'device_takes_no_group_state_of_an_epoch_it_left')] = 'a_device_does_not_compare_epochs'
ALARMS[('take_state', 'new_host_takes_only_a_group_state_that_names_it')] = 'a_host_without_a_group_state_takes_another_host'
ALARMS[('take_announce', 'nothing_is_accepted_from_a_device_whose_key_is_copied')] = 'an_announcement_of_a_device_with_a_copied_key_is_taken'
ALARMS[('host_send_state', 'nothing_is_sent_to_a_device_whose_key_is_copied')] = 'the_host_sends_a_certificate_to_a_device_with_a_copied_key'
ALARMS[('bootstrap', 'nothing_is_sent_to_a_device_whose_key_is_copied')] = 'the_host_bootstraps_a_device_with_a_copied_key'
ALARMS[('bootstrap', 'nothing_is_accepted_from_a_device_whose_key_is_copied')] = 'a_device_is_bootstrapped_by_a_host_with_a_copied_key'
ALARMS[('host_send_state', 'host_brings_a_member_only_from_an_epoch_it_keeps_updates_of')] = 'the_host_answers_a_session_below_its_kept_updates'
ALARMS[('host_unavailable', 'nothing_is_sent_to_a_device_whose_key_is_copied')] = 'update_unavailable_is_sent_to_a_device_with_a_copied_key'
ALARMS[('take_unavailable', 'nothing_is_accepted_from_a_device_whose_key_is_copied')] = 'update_unavailable_is_taken_from_any_session'
ALARMS[('take_unavailable', 'update_unavailable_is_taken_only_from_the_current_host')] = 'update_unavailable_is_taken_from_any_device'
ALARMS[('host_unavailable', 'only_the_host_makes_update_unavailable')] = 'a_device_that_is_not_the_host_sends_update_unavailable'
ALARMS[('take_evidence', 'evidence_is_taken_only_about_a_device_whose_entry_is_held')] = 'evidence_is_taken_about_a_device_whose_entry_is_not_held'
ALARMS[('host_evidence', 'evidence_is_taken_only_about_a_device_whose_entry_is_held')] = 'the_host_takes_evidence_about_a_device_outside_the_group'
ALARMS[('host_send_evidence', 'nothing_is_sent_to_a_device_whose_key_is_copied')] = 'the_host_sends_evidence_to_a_device_with_a_copied_key'
for st in SEND:
    ALARMS[(st, 'no_packet_to_or_from_a_device_with_a_revoked_key')] = 'a_sender_sends_to_a_device_with_a_revoked_key'
for st in RECV_STEPS:
    ALARMS[(st, 'no_packet_to_or_from_a_device_with_a_revoked_key')] = 'a_receiver_accepts_from_a_device_with_a_revoked_key'
for st in ('take_announce', 'take_announce_again', 'take_answer'):
    ALARMS[(st, 'no_packet_to_or_from_a_device_with_a_revoked_key')] = 'an_announcement_of_a_device_with_a_revoked_key_is_taken'
# one key, one sequence number, one packet: the steps that make a packet, from the table of bus_axioms.py
for st, (_, name) in bus_axioms.SEAL.items():
    ALARMS[(st, bus_axioms.SEALED_PROPERTY)] = name
# one boot count, one session of the device: the start of a session, and the session a device announces when it
# takes an announcement signed with its own key
ALARMS[('restart', 'no_second_session_under_a_boot_count_announced')] = 'a_boot_count_is_used_again'
ALARMS[('take_own', 'no_second_session_under_a_boot_count_announced')] = 'a_device_takes_an_old_announcement_of_its_own_as_a_copy'
# Four more properties say "this flag is never raised for any device": `device_without_a_session_takes_no_step`,
# `stopped_device_takes_no_step_in_the_group`, `host_after_group_closure_only_brings_members_that_fell_behind` and
# `only_the_current_host_acts_as_the_host`. bus_flags.py writes the flags into every step of a device, for every
# device that takes it (the third outside the table BRINGING of bus_axioms.py, the fourth in the steps of the host
# only), checks the guards `!stopped(x)` and `!closing(x)` there and that the model is as it writes it: no list of
# steps says where they are needed, and a step that holds no condition for a flag leaves the proof to show that the
# condition never holds there.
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
