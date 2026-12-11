#!/usr/bin/env python3
"""Mutants of bus.pyv: one check removed in each; the proof must fail, and the named property must be among the broken ones.
usage: python3 bus_mutants.py <out-dir>   (writes mut_<name>.pyv and prints 'name property')"""
import sys
src = open('bus.pyv').read()
DEC = "definition allowed_dec(e: epoch, s: sd, f: dev, t: dev) =\n  base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e & f = s_host(s)\n"
assert src.count(DEC) == 1
def recv_dec(body):   # receivers use another rule for stars by decision; senders keep the real one
    return [(DEC, DEC + "definition allowed_dec_recv(e: epoch, s: sd, f: dev, t: dev) =\n  " + body + "\n"),
            ("  allowed_dec(known(k_to(k)), s, k_from(k), k_to(k)) &\n", "  allowed_dec_recv(known(k_to(k)), s, k_from(k), k_to(k)) &\n")]
CLEAR_S = "  (new(sknown(D, S)) <-> sknown(D, S) & D != d) &\n  (new(held_n(D, R)) = if D = d then zero_n else held_n(D, R)) &\n  (new(seen_n(D, R, N)) <-> seen_n(D, R, N) & D != d) &\n  (new(conf(D, R)) <-> conf(D, R) | D = d) &\n"
MUTS = {
  'no_host': ('accept_g_dec', recv_dec("base(e, s_root(s), f, t) & !s_closed(s) & s_epoch(s) = e")),
  'no_close': ('accept_g_dec', recv_dec("base(e, s_root(s), f, t) & s_epoch(s) = e & f = s_host(s)")),
  'keep_stars': ('accept_g_dec', recv_dec("base(e, s_root(s), f, t) & !s_closed(s) & f = s_host(s)") + [
      (CLEAR_S, "  (new(sknown(D, S)) <-> sknown(D, S)) &\n  (new(held_n(D, R)) = held_n(D, R)) &\n  (new(seen_n(D, R, N)) <-> seen_n(D, R, N)) &\n  (new(conf(D, R)) <-> conf(D, R) | D = d) &\n"),
      ("  s_epoch(s) = known(d) & !host(known(d), s_root(s)) &\n", "  !host(known(d), s_root(s)) &\n")]),
  'star_rollback': ('star_no_rollback', [("  (!conf(d, s_root(s)) | !le_n(s_n(s), held_n(d, s_root(s)))) &\n", "")]),
  'forge': ('star_only_by_key', [("  s_legit(s) & host(s_epoch(s), h) & bad(h) &\n", "  bad(h) &\n")]),
  'old_report': ('fresh_star', [("transition s_learn_dec(d: dev, s: sd)\n  modifies sknown, held_n, seen_n, conf\n  rep_dec(d, boot(d), s) &",
                                 "transition s_learn_dec(d: dev, s: sd, n: sess)\n  modifies sknown, held_n, seen_n, conf\n  rep_dec(d, n, s) &")]),
  'no_session': ('at_most_once', [(" & k_epoch(k) = known(k_to(k)) & k_rs(k) = boot(k_to(k)) &\n", " & k_epoch(k) = known(k_to(k)) &\n")]),
  'no_fresh': ('fresh_after_restart', [("  usable(k_to(k), k_root(k)) & uses_", "  uses_")]),
  'no_len': ('length', [("  le_q(q, len) &\n  usable(k_to(k)", "  usable(k_to(k)")]),
  'no_limit': ('limit_below', [("  c != lim & le_c(c, lim) & (forall Q, C. seen(k, Q) & rank(k, Q, C) -> !le_c(c, C)) &\n", "  (forall Q, C. seen(k, Q) & rank(k, Q, C) -> !le_c(c, C)) &\n")]),
  'same_rank': ('limit_one_rank_one_packet', [("  c != lim & le_c(c, lim) & (forall Q, C. seen(k, Q) & rank(k, Q, C) -> !le_c(c, C)) &\n", "  c != lim & le_c(c, lim) &\n")]),
  'no_once': ('at_most_once', [("  !seen(k, q) &\n", "")]),
  'no_sig': ('only_owner', [("!le_e(e, known(d)) & bound(d) & issued(e) &", "!le_e(e, known(d)) & bound(d) &")]),
  'unbound': ('join_first', [("!le_e(e, known(d)) & bound(d) & issued(e) &", "!le_e(e, known(d)) & issued(e) &")]),
  'main_rollback': ('no_rollback', [("!bad(d) & !closed_at(known(d)) & !le_e(e, known(d)) & bound(d)", "!bad(d) & !closed_at(known(d)) & bound(d)")]),
  'sender_no_check': ('send_by_rights_g', [("  allowed_der(known(k_from(k)), k_root(k), k_from(k), k_to(k)) &\n  (new(next_t(D))", "  (new(next_t(D))")]),
  'no_greeting': ('after_greeting', [("net_d(k, q) & !bad(k_to(k)) & q != zero_q & open(k, len) &", "net_d(k, q) & !bad(k_to(k)) & q != zero_q &")]),
  'honest_host_any_star': ('human_g_dec', [("  s_legit(s) & host(s_epoch(s), h) & bad(h) &\n", "  s_legit(s) &\n"), ("  issued(s_epoch(s)) & host(s_epoch(s), h) & bad(h) & s_n(s) != zero_n &\n", "  issued(s_epoch(s)) & bad(h) & s_n(s) != zero_n &\n")]),
}
for name, (prop, subs) in MUTS.items():
    t = src
    for old, new in subs:
        assert t.count(old) >= 1, (name, old)
        t = t.replace(old, new)
    open(f"{sys.argv[1]}/mut_{name}.pyv", "w").write(t)
    print(name, prop)
