#!/usr/bin/env python3
"""Mutants of star.pyv: one check removed in each; the proof must fail on the named property.
usage: python3 mutants.py <out-dir>   (writes mut_<name>.pyv and prints 'name property')"""
import sys
src = open('star.pyv').read().split("# ---------- witnesses")[0]
ALLOWED = "definition allowed(e: epoch, f: dev, t: dev) =\n  !closed_at(e) & e != zero & member(e, f) & member(e, t) & right(e, f, t) & (host(e, f) | host(e, t))"
MUTS = {
  # name: (property that must break, [(old, new), ...])
  'no_epoch': ('accept_by_state', [("net(e, f, d, i) & !bad(d) & e = known(d) & allowed", "net(e, f, d, i) & !bad(d) & allowed")]),
  'no_host': ('accept_by_state', [(ALLOWED, ALLOWED + "\ndefinition allowed_recv(e: epoch, f: dev, t: dev) =\n  e != zero & member(e, f) & member(e, t) & right(e, f, t)"),
                                  ("e = known(d) & allowed(known(d), f, d)", "e = known(d) & allowed_recv(known(d), f, d)")]),
  'rollback': ('no_rollback', [("issued(e) & !le(e, known(d)) &", "issued(e) &")]),
  'no_once': ('at_most_once', [("  (forall A. !acc(d, e, f, i, A)) &\n", "")]),
  'no_sender_check': ('send_by_state', [("!bad(f) & f != t & allowed(known(f), f, t) &", "!bad(f) & f != t &")]),
}
for name, (prop, subs) in MUTS.items():
    t = src
    for old, new in subs:
        assert t.count(old) == 1, (name, old)
        t = t.replace(old, new)
    open(f"{sys.argv[1]}/mut_{name}.pyv", "w").write(t)
    print(name, prop)
