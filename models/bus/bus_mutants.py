#!/usr/bin/env python3
"""Variants of bus.pyv with one rule removed, each with the properties the rule is there for.
The proof of each named property must fail on the variant; where the proof of the variant fails only on an
auxiliary fact, bus_mutant_traces.py holds a run of the variant that violates the named property.
Every `safety` line of bus.pyv must be named here at least once: check_bus.sh fails otherwise.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and alarm.list ('step property name'), and prints
'name property', one line per pair)"""
import sys
src = open('bus.pyv').read()
DEC = "definition allowed_dec(e: epoch, s: sd, f: dev, t: dev) =\n  base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e & f = s_host(s) & !host(e, s_host(s))\n"
assert src.count(DEC) == 1
def recv_dec(body):   # receivers use another rule for stars by decision; senders and the properties keep the real one
    return [(DEC, DEC + "definition allowed_dec_recv(e: epoch, s: sd, f: dev, t: dev) =\n  " + body + "\n", 1),
            ("  allowed_dec(known(k_to(k)), s, k_from(k), k_to(k)) &\n", "  allowed_dec_recv(known(k_to(k)), s, k_from(k), k_to(k)) &\n", 2)]
def send_dec(body):   # the same for senders
    return [(DEC, DEC + "definition allowed_dec_send(e: epoch, s: sd, f: dev, t: dev) =\n  " + body + "\n", 1),
            ("  allowed_dec(known(k_from(k)), s, k_from(k), k_to(k)) &\n", "  allowed_dec_send(known(k_from(k)), s, k_from(k), k_to(k)) &\n", 2)]
SHAPE = "  member(known(h), s_root(s)) & (s_closed(s) | member(known(h), s_host(s)) & s_host(s) != h) &\n"
RANK = "  !le_c(c, last_c(k)) & c != lim(k) & le_c(c, lim(k)) &\n"
TAKE = "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & !bad(k_to(k)) & open(k, len) &\n"
END = "  !fin(k) & (m = last -> !le_q(q, last_q(k))) &\n"
NAME = "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t) & (forall S. peer(d, t, S) -> le_s(S, x))\n"
SHOWS = "definition shows(l: lst, f: dev) = l_copied(l, f) & evidence(f)\n"
NAMES = "  (forall F. l_copied(l, F) <-> copied(h, F) & member(known(h), F)) &\n"
RESTART = "  modifies boot, used_s, s_era, sknown, held_n, conf, next_t, mine, open, seen, floor_t, gone, peer, has_peer, adopted, pending, got_l, base_l\n"
MUTS = {
  # the owner and the main state
  'no_sig': ('only_owner', [("!le_e(e, known(d)) & bound(d) & issued(e) &", "!le_e(e, known(d)) & bound(d) &", 1)]),
  'unbound': ('join_first', [("!le_e(e, known(d)) & bound(d) & issued(e) &", "!le_e(e, known(d)) & issued(e) &", 1)]),
  'main_rollback': ('no_rollback', [("  !bad(d) & !le_e(e, known(d)) & bound(d)", "  !bad(d) & bound(d)", 1)]),
  'close_any_number': ('closed_is_last closed_empty', [("  is_top(e) &\n  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", "  (new(issued(E)) <-> issued(E) | E = e) &\n  (new(closed_at(E))", 1)]),
  'decide_top': ('top_is_closing', [("  e != zero & !is_top(e) & (forall E.", "  e != zero & (forall E.", 1)]),
  # the eras of the owner keys
  'old_era_state': ('held_era', [("bound(d) & issued(e) & e_era(e) = oera(d) & !is_hand(e) &", "bound(d) & issued(e) & !is_hand(e) &", 1)]),
  'take_record': ('no_record_held', [("bound(d) & issued(e) & e_era(e) = oera(d) & !is_hand(e) &", "bound(d) & issued(e) & e_era(e) = oera(d) &", 1)]),
  'record_any_era': ('move_by_record', [("handed(r, f) & e_era(r) = oera(d) & !le_e(r, known(d))", "handed(r, f) & !le_e(r, known(d))", 1)]),
  'first_unnamed': ('move_by_record', [(" & first_from(f, oera(d)) &\n", " &\n", 1)]),
  'any_suite': ('move_by_record', [("  hs(r) = g_suite & same(r) &\n", "  same(r) &\n", 1)]),
  'rights_unchecked': ('move_keeps_rights', [("  hs(r) = g_suite & same(r) &\n", "  hs(r) = g_suite &\n", 1)]),
  'closed_moves': ('closing_final', [(" & !le_e(r, known(d)) & first_from(", " & first_from(", 1)]),
  'closed_announces': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# The adversary announces", 1)]),
  'closed_takes_announcement': ('closed_is_silent', [("  !closed_at(known(d)) &\n  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", "  (new(spoke(D)) <-> spoke(D) | D = d & closed_at(known(d)))\n\n# ---------- a copied key", 1)]),
  'era_back': ('no_way_back', [("  !le_a(e_era(f), oera(d)) &\n", "", 1)]),
  'era_skipped': ('era_by_era', [(" &\n  !le_a(e_era(f), oera(d)) &\n  (forall W. le_a(W, oera(d)) | le_a(e_era(f), W))\n", " &\n  !le_a(e_era(f), oera(d))\n", 1)]),
  'moved_greets': ('waits_for_session session_one_era_s', [("  !pending(k_from(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k)))\n\ntransition greet_dec", "  (new(acted(D)) <-> acted(D) | D = k_from(k) & pending(k_from(k)))\n\ntransition greet_dec", 1)]),
  'move_keeps_session': ('move_ends_session', [("  (new(gone(D, X)) <-> gone(D, X) | D = d & X = boot(d)) &\n  (new(known(D)) = if D = d then f else known(D)) &\n", "  (new(gone(D, X)) <-> gone(D, X)) &\n  (new(known(D)) = if D = d then f else known(D)) &\n", 1)]),
  'moved_accepts': ('waits_for_session session_one_era_r', [("  !pending(k_to(k)) &\n  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k)))\n\ntransition recv_g_dec", "  (new(acted(D)) <-> acted(D) | D = k_to(k) & pending(k_to(k)))\n\ntransition recv_g_dec", 1)]),
  'first_late': ('first_is_first', [("  is_first(f) & (forall E. issued(E) -> e_era(E) != e_era(f)) &", "  is_first(f) &", 1)]),
  'main_star_part': ('main_star_all', [("  (new(member(e, D)) & D != h -> new(right(e, h, D))) &\n", "", 1)]),
  # the introduction of a new device
  'intro_any_member': ('intro_by_host', [("  !bad(h) & host(known(h), h) & !bound(d) &", "  !bad(h) & !bound(d) &", 1)]),
  'intro_other_era': ('shown_by_intro', [(" & !bound(d) & oera(d) = oera(h) &", " & !bound(d) &", 1)]),
  'shown_forgotten': ('shown_kept', [(" &\n  le_e(shown(d), e)\n", "\n", 1)]),
  # star decisions
  'keep_stars': ('star_only_by_key', [("  (new(sknown(D, S)) <-> sknown(D, S) & D != d) &\n  (new(held_n(D, R)) = if D = d then zero_n else held_n(D, R)) &\n  (new(ever_n(D, R, N)) <-> ever_n(D, R, N) & D != d) &\n  (new(conf(D, R)) <-> conf(D, R) | D = d) &\n",
                                      "  (new(sknown(D, S)) <-> sknown(D, S)) &\n  (new(held_n(D, R)) = held_n(D, R)) &\n  (new(ever_n(D, R, N)) <-> ever_n(D, R, N) & D != d) &\n  (new(conf(D, R)) <-> conf(D, R) | D = d) &\n", 1)]),
  'other_state': ('star_only_by_key', [("  rep_list(d, boot(d), m, l) & !bad(d) & l_epoch(l) = known(d) & le_l(", "  rep_list(d, boot(d), m, l) & !bad(d) & le_l(", 1)]),
  'host_any_decision': ('decision_shape', [(SHAPE, "", 1)]),
  'host_names_itself': ('decision_shape', [(SHAPE, "  member(known(h), s_root(s)) & (s_closed(s) | member(known(h), s_host(s))) &\n", 1)]),
  'host_names_outsider': ('decision_shape', [(SHAPE, "  member(known(h), s_root(s)) & (s_closed(s) | s_host(s) != h) &\n", 1)]),
  'forge': ('star_only_by_key', [("  l_legit(l) & host(l_epoch(l), h) & bad(h) & !gone(h, m) &\n", "  bad(h) &\n", 1)]),
  'list_rollback': ('list_no_rollback star_no_rollback', [(" & le_l(held_l(d), l_num(l)) &\n", " &\n", 1)]),
  'restart_forgets_list': ('list_no_rollback', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, held_l") + "  new(held_l(d)) = zero_l & (forall D. D != d -> new(held_l(D)) = held_l(D)) &\n", 1)]),
  'host_lists_old': ('star_no_rollback list_is_current', [("  (forall S. l_has(l, S) <-> s_honest(S) & s_epoch(S) = known(h) & s_n(S) = top_n(known(h), s_root(S))) &\n  (forall R. l_nof(l, R) = top_n(known(h), R)) &\n",
                                         "  (forall S. l_has(l, S) -> s_honest(S) & s_epoch(S) = known(h) & le_n(s_n(S), top_n(known(h), s_root(S)))) &\n  (forall R. le_n(l_nof(l, R), top_n(known(h), R))) &\n", 2)]),
  'decision_without_list': ('list_is_current', [("  modifies s_legit, s_honest, top_n, sknown, held_n, ever_n, ltop, l_legit, l_honest, acted\n", "  modifies s_legit, s_honest, top_n, sknown, held_n, ever_n, acted\n", 1),
                                                ("  !le_l(l_num(l), ltop(known(h))) &\n  (forall S. l_has(l, S) <-> S = s | s_honest(S) & s_epoch(S) = known(h) & s_root(S) != s_root(s) &\n    s_n(S) = top_n(known(h), s_root(S))) &\n  (forall R. l_nof(l, R) = if R = s_root(s) then s_n(s) else top_n(known(h), R)) &\n" + NAMES + "  (new(ltop(E)) = if E = known(h) then l_num(l) else ltop(E)) &\n  (new(l_legit(B)) <-> l_legit(B) | B = l) &\n  (new(l_honest(B)) <-> l_honest(B) | B = l) &\n  (new(top_n(E, R))", "  (new(top_n(E, R))", 1)]),
  'any_list_reported': ('fresh_list', [("  l_num(l) = ltop(known(h)) &\n", "", 1)]),
  'list_number_reuse': ('star_no_rollback', [("  !bad(h) & host(known(h), h) & l_epoch(l) = known(h) & !le_l(l_num(l), ltop(known(h))) &\n", "  !bad(h) & host(known(h), h) & l_epoch(l) = known(h) &\n", 1)]),
  'host_not_itself': ('star_no_rollback', [("  (new(s_honest(S)) <-> s_honest(S) | S = s) &\n  (new(held_n(D, R)) = if D = h & R = s_root(s) then s_n(s) else held_n(D, R)) &\n  (new(sknown(D, S)) <-> sknown(D, S) & !(D = h & s_root(S) = s_root(s)) | D = h & S = s) &\n  (new(ever_n(D, R, N)) <-> ever_n(D, R, N) | D = h & R = s_root(s) & N = s_n(s)) &\n",
                                            "  (new(s_honest(S)) <-> s_honest(S) | S = s) &\n  (new(held_n(D, R)) = held_n(D, R)) &\n  (new(sknown(D, S)) <-> sknown(D, S)) &\n  (new(ever_n(D, R, N)) <-> ever_n(D, R, N) | D = h & R = s_root(s) & N = s_n(s)) &\n", 1)]),
  'old_report': ('fresh_star', [("transition take_list(d: dev, m: sess, l: lst)\n  modifies sknown, held_n, ever_n, conf, held_l, ever_l, got_l, old_peer, copied, peer, open, from_copied, acted\n  rep_list(d, boot(d), m, l) &",
                                 "transition take_list(d: dev, m: sess, l: lst, n: sess)\n  modifies sknown, held_n, ever_n, conf, held_l, ever_l, got_l, old_peer, copied, peer, open, from_copied, acted\n  rep_list(d, n, m, l) &", 1)]),
  'honest_host_any_star': ('human_g_dec human_d_dec', [("  l_legit(l) & host(l_epoch(l), h) & bad(h) & !gone(h, m) &\n", "  l_legit(l) &\n", 1),
                                                       ("  host(l_epoch(l), h) & bad(h) &\n  (new(l_legit(B))", "  bad(h) &\n  (new(l_legit(B))", 1),
                                                       ("  host(s_epoch(s), h) & bad(h) &\n  (new(s_legit(S))", "  bad(h) &\n  (new(s_legit(S))", 1)]),
  # no use of an older star state, also after a restart
  'no_report': ('recv_no_star_rollback', [("  rep_list(d, boot(d), m, l) & !bad(d) &", "  !bad(d) &", 1)]),
  'restart_keeps_conf': ('recv_no_star_rollback', [("  modifies boot, used_s, s_era, sknown, held_n, conf, next_t, mine, open, seen, floor_t, gone, peer, has_peer, adopted, pending, got_l, base_l\n", "  modifies boot, used_s, s_era, sknown, held_n, next_t, mine, open, seen, floor_t, gone, peer, has_peer, adopted, pending, got_l, base_l\n", 1),
                                                   ("  (new(conf(D, R)) <-> conf(D, R) & D != d) &\n", "", 1)]),
  'recv_unconfirmed': ('recv_no_star_rollback', [("  usable(k_to(k), k_root(k)) & uses_der(k_to(k), k_root(k)) &\n", "  uses_der(k_to(k), k_root(k)) &\n", 2)]),
  'recv_ignores_decision': ('recv_no_star_rollback', [("  usable(k_to(k), k_root(k)) & uses_der(k_to(k), k_root(k)) &\n", "  usable(k_to(k), k_root(k)) &\n", 2)]),
  'send_unconfirmed': ('send_no_star_rollback', [("  usable(k_from(k), k_root(k)) & uses_der(k_from(k), k_root(k)) &\n", "  uses_der(k_from(k), k_root(k)) &\n", 2)]),
  'send_ignores_decision': ('send_no_star_rollback', [("  usable(k_from(k), k_root(k)) & uses_der(k_from(k), k_root(k)) &\n", "  usable(k_from(k), k_root(k)) &\n", 2)]),
  'recv_old_decision': ('recv_no_star_rollback', [("  uses_dec(k_to(k), s) & s_root(s) = k_root(k) &\n", "  s_root(s) = k_root(k) &\n", 2)]),
  'send_old_decision': ('send_no_star_rollback', [("  uses_dec(k_from(k), s) & s_root(s) = k_root(k) &\n", "  s_root(s) = k_root(k) &\n", 2)]),
  # accepting
  'recv_no_check_der': ('accept_g_der accept_d_der human_g_der human_d_der', [("  allowed_der(known(k_to(k)), k_root(k), k_from(k), k_to(k)) &\n", "", 2)]),
  'recv_dec_no_right': ('human_g_dec human_d_dec', recv_dec("e != zero & !closed_at(e) & f != t & member(e, f) & member(e, t) & member(e, s_root(s)) & t != s_root(s) & !s_closed(s) & s_epoch(s) = e & f = s_host(s) & !host(e, s_host(s))")),
  'forge_packet': ('authentic_g authentic_d authentic_end', [("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_dl(K, Q))", "  (new(net_dl(K, Q))", 1),
                                                 ("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_g(K, L))", "  (new(net_g(K, L))", 1),
                                                 ("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_d(K, Q))", "  (new(net_d(K, Q))", 1)]),
  'old_session_key': ('ended_session_g ended_session_d ended_session_end', [("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_dl(K, Q))", "  bad(k_from(k)) & (new(net_dl(K, Q))", 1),
                                                          ("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_g(K, L))", "  bad(k_from(k)) & (new(net_g(K, L))", 1),
                                                          ("  bad(k_from(k)) & !gone(k_from(k), k_ss(k)) & (new(net_d(K, Q))", "  bad(k_from(k)) & (new(net_d(K, Q))", 1)]),
  'no_host': ('accept_g_dec accept_d_dec', recv_dec("base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e & !host(e, s_host(s))")),
  'no_close': ('accept_g_dec accept_d_dec', recv_dec("base(e, s_root(s), f, t) & s_epoch(s) = e & f = s_host(s) & !host(e, s_host(s))")),
  'main_host_in_child': ('main_host_own_star_g main_host_own_star_d', recv_dec("base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e & f = s_host(s)")),
  'no_state': ('this_state', [("  net_g(k, len) & !bad(k_to(k)) & k_epoch(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n", "  net_g(k, len) & !bad(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n", 2)]),
  'no_session': ('this_session', [("  net_g(k, len) & !bad(k_to(k)) & k_epoch(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n", "  net_g(k, len) & !bad(k_to(k)) & k_epoch(k) = known(k_to(k)) &\n", 2)]),
  'restart_keeps_open': ('this_session', [("  modifies boot, used_s, s_era, sknown, held_n, conf, next_t, mine, open, seen, floor_t, gone, peer, has_peer, adopted, pending, got_l, base_l\n", "  modifies boot, used_s, s_era, sknown, held_n, conf, next_t, mine, seen, floor_t, gone, peer, has_peer, adopted, pending, got_l, base_l\n", 1),
                                          ("  (new(open(K, L)) <-> open(K, L) & k_to(K) != d) &\n  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(floor_t(D, R, F)) = if D = d then zero_t else floor_t(D, R, F))\n\n# A device moves to the next era",
                                           "  (new(seen(K, Q)) <-> seen(K, Q) & k_to(K) != d) &\n  (new(floor_t(D, R, F)) = if D = d then zero_t else floor_t(D, R, F))\n\n# A device moves to the next era", 1)]),
  'session_reuse': ('at_most_once', [("  !bad(d) & !le_s(s, boot(d)) &\n", "  !bad(d) &\n", 1)]),
  'two_lengths': ('at_most_once', [("  (forall L. !open(k, L)) & !le_t(", "  !open(k, len) & !le_t(", 2)]),
  'no_floor_t': ('at_most_once', [("  (forall L. !open(k, L)) & !le_t(k_tid(k), floor_t(k_to(k), k_root(k), k_from(k))) &\n", "  (forall L. !open(k, L)) &\n", 2)]),
  'no_floor_q': ('at_most_once length', [("  !le_q(q, floor_q(k)) & le_q(q, len) &\n", "  le_q(q, len) &\n", 2)]),
  'no_once': ('at_most_once limit_one_packet_one_rank', [("  !seen(k, q) &\n", "", 2)]),
  'no_greeting': ('after_greeting', [(TAKE, "  (m = last & net_dl(k, q) | m != last & net_d(k, q)) & !bad(k_to(k)) &\n", 2)]),
  # the end mark
  'mark_ignored': ('end_kept authentic_end', [(TAKE, "  (net_dl(k, q) | net_d(k, q)) & !bad(k_to(k)) & open(k, len) &\n", 2)]),
  'send_after_end': ('end_is_last', [(END, "  (m = last -> !le_q(q, last_q(k))) &\n", 2)]),
  'end_not_above': ('end_is_last', [(END, "  !fin(k) &\n", 2)]),
  # the one session of a sender
  'any_peer_session': ('announced_first peer_session', [("  peer(k_to(k), k_from(k), k_ss(k)) &\n", "", 2)]),
  'take_older_hello': ('peer_session', [("  !bad(d) & hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  !bad(d) & hello(f, s) & d != f &\n", 1)]),
  'self_hello': ('no_own_session', [("  !bad(d) & hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) & d != f &\n", "  !bad(d) & hello(f, s) & (forall S. peer(d, f, S) -> !le_s(s, S)) &\n", 1)]),
  # a report of the main host is a packet of a session of the main host
  'report_any_session': ('peer_session', [("  (exists H. host(known(d), H) & peer(d, H, m)) &\n", "", 1)]),
  'old_session_report': ('ended_session_report', [("  l_legit(l) & host(l_epoch(l), h) & bad(h) & !gone(h, m) &\n", "  l_legit(l) & host(l_epoch(l), h) & bad(h) &\n", 1)]),
  'report_to_itself': ('no_own_report', [("hello(d, n) & d != h & l_honest(l)", "hello(d, n) & l_honest(l)", 1)]),
  # the one session of a receiver
  'to_older_session': ('receiver_session', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = !copied(d, t)\n", 1)]),
  # a copied key
  'evidence_unchecked': ('copied_only_captured', [(SHOWS, "definition shows(l: lst, f: dev) = l_copied(l, f)\n", 1)]),
  'copied_announces': ('nothing_from_copied', [("  !copied(d, f) &\n  (new(from_copied)", "  (new(from_copied)", 1)]),
  'to_copied_key': ('nothing_to_copied', [(NAME, "definition may_name(d: dev, t: dev, x: sess) = (forall S. peer(d, t, S) -> le_s(S, x))\n", 1)]),
  'report_to_copied': ('nothing_to_copied', [("  !copied(h, d) &\n", "", 1)]),
  'list_without_evidence': ('list_names_copied', [(NAMES, "", 2)]),
  'evidence_without_list': ('list_names_copied', [("  !bad(d) & evidence(f) & !host(known(d), d) &\n", "  !bad(d) & evidence(f) &\n", 1)]),
  # an assumption lifted: evidence that a key is copied can be made of an uncaptured device (assumption 10)
  'evidence_forged': ('copied_only_captured', [("  bad(f) &\n  (new(evidence(F)) <-> evidence(F) | F = f)\n", "  (new(evidence(F)) <-> evidence(F) | F = f)\n", 1)]),
  # an assumption on the memory of a device lifted: the main host forgets its decisions at a restart (assumption 6);
  # a device holds the number of a main state and the rights of an older one (assumption 7);
  # a receiver loses an open transfer without raising its floor (assumption 8)
  'stale_state': ('send_g_der', [("  allowed_der(known(k_from(k)), k_root(k), k_from(k), k_to(k)) &\n  (new(sent_g_der",
                                  "  (exists E. issued(E) & le_e(E, known(k_from(k))) & allowed_der(E, k_root(k), k_from(k), k_to(k))) &\n  (new(sent_g_der", 1)]),
  'host_forgets': ('star_no_rollback', [(RESTART, RESTART.replace("gone, peer, has_peer, adopted", "gone, peer, has_peer, adopted, top_n") + "  (new(top_n(E, R)) = if host(E, d) then zero_n else top_n(E, R)) &\n", 1)]),
  'transfer_lost': ('at_most_once', [("  modifies floor_t, open, seen, acted\n  !bad(d) & !le_t(t, floor_t(d, r, f)) &\n  (new(floor_t(D, R, F)) = if D = d & R = r & F = f then t else floor_t(D, R, F)) &\n",
                                      "  modifies open, seen, acted\n  !bad(d) & !le_t(t, floor_t(d, r, f)) &\n", 1)]),
  'no_len': ('length', [("  !le_q(q, floor_q(k)) & le_q(q, len) &\n  usable(k_to(k)", "  !le_q(q, floor_q(k)) &\n  usable(k_to(k)", 1)]),
  'no_limit': ('limit_below', [(RANK, "  !le_c(c, last_c(k)) &\n", 2)]),
  'same_rank': ('limit_one_rank_one_packet', [(RANK, "  c != lim(k) & le_c(c, lim(k)) &\n", 2)]),
  # sending
  'sender_no_check': ('send_g_der', [("  allowed_der(known(k_from(k)), k_root(k), k_from(k), k_to(k)) &\n  (new(sent_g_der", "  (new(sent_g_der", 1)]),
  'greet_no_check_dec': ('send_g_dec', [("  allowed_dec(known(k_from(k)), s, k_from(k), k_to(k)) &\n  (new(sent_g_dec", "  (new(sent_g_dec", 1)]),
  'send_no_check_der': ('send_d_der', [("  allowed_der(known(k_from(k)), k_root(k), k_from(k), k_to(k)) &\n  (new(sent_d_der", "  (new(sent_d_der", 1)]),
  'main_host_sends_in_child': ('send_main_host_own_star', [(SHAPE, "  member(known(h), s_root(s)) & (s_closed(s) | member(known(h), s_host(s))) &\n", 1)] +
                               send_dec("base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e & f = s_host(s)")),
  'send_after_change': ('send_d_dec', [("  allowed_dec(known(k_from(k)), s, k_from(k), k_to(k)) &\n  (new(sent_d_dec", "  (new(sent_d_dec", 1)]),
  'tid_reuse': ('one_length', [("  !le_t(k_tid(k), next_t(k_from(k))) &\n", "", 2)]),
  'send_over_length': ('send_length', [("  mine(k, len) & !bad(k_from(k)) & q != zero_q & le_q(q, len) &\n", "  mine(k, len) & !bad(k_from(k)) & q != zero_q &\n", 2)]),
}
# The alarms. Nine properties say "this flag is never raised"; such a property is empty at a step that does not
# raise the flag. For every step that sends or accepts a packet or a report and every flag it must carry: the
# removal that lets the step do the forbidden thing, after which the property must fail at that very step.
SEND = ['greet_der', 'greet_dec', 'send_der', 'send_dec']
RECV = ['recv_g_der', 'recv_g_dec', 'recv_d_der', 'recv_d_dec']
ALARMS = {}
for st in SEND:
    ALARMS[(st, 'send_no_star_rollback')] = 'send_ignores_decision' if st.endswith('_der') else 'send_old_decision'
    ALARMS[(st, 'receiver_session')] = 'to_older_session'
    ALARMS[(st, 'nothing_to_copied')] = 'to_copied_key'
for st in RECV:
    ALARMS[(st, 'recv_no_star_rollback')] = 'recv_ignores_decision' if st.endswith('_der') else 'recv_old_decision'
    ALARMS[(st, 'this_session')] = 'no_session' if st.startswith('recv_g') else 'no_greeting'
    ALARMS[(st, 'this_state')] = 'no_state' if st.startswith('recv_g') else 'no_greeting'
    ALARMS[(st, 'at_most_once')] = 'two_lengths' if st.startswith('recv_g') else 'no_once'
    ALARMS[(st, 'peer_session')] = 'any_peer_session' if st.startswith('recv_g') else 'no_greeting'
    ALARMS[(st, 'nothing_from_copied')] = 'any_peer_session' if st.startswith('recv_g') else 'no_greeting'
ALARMS[('take_list', 'peer_session')] = 'report_any_session'
ALARMS[('take_list', 'nothing_from_copied')] = 'report_any_session'
ALARMS[('take_hello', 'nothing_from_copied')] = 'copied_announces'
ALARMS[('host_report', 'nothing_to_copied')] = 'report_to_copied'
if __name__ == '__main__':
    import re
    steps = re.findall(r'^transition (\w+)\(', src, re.M)
    assert [t for t in steps if t.startswith(('greet_', 'send_'))] == SEND, steps
    assert [t for t in steps if t.startswith('recv_')] == RECV, steps
    flags = dict(re.findall(r'^safety \[(\w+)\] !(\w+)$', src, re.M))
    assert sorted(flags) == sorted({p for _, p in ALARMS}), flags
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
