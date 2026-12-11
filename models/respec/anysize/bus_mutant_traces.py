#!/usr/bin/env python3
"""For the mutants of bus.pyv whose proof fails first on an auxiliary fact and not on the named property:
a run of the mutant in which the named property itself is violated. Each run must be found (sat).
The named witnesses only narrow the search; a run with them is a run of the mutant.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>.pyv and prints 'name property')"""
import sys
W = """
immutable constant w_h: dev
immutable constant w_t: dev
immutable constant w_x: dev
immutable constant w_e: epoch
immutable constant w_e2: epoch
immutable constant w_s: sd
immutable constant w_k: key
immutable constant w_l: seqn
immutable constant w_q: seqn
"""
T = {
 # star decisions survive a new main state: a packet is accepted by a decision of the old state
 'keep_stars': ('accept_g_dec', """sat trace {
  owner_decide(w_e, w_h)
  join(w_h)
  learn(w_h, w_e)
  host_star(w_h, w_s)
  owner_decide(w_e2, *)
  join(w_t)
  learn(w_t, w_e2)
  say_hello(w_t)
  host_report_dec(w_h, w_t, *, w_s)
  s_learn_dec(w_t, w_s)
  compromise(w_x)
  adv_send_g(w_k, w_l)
  recv_g_dec(w_k, w_l, w_s)
  assert exists K, L, S. acc_g_dec(K, L, S) & !(allowed_dec(k_epoch(K), S, k_from(K), k_to(K)) & s_root(S) = k_root(K))
}"""),
 # any captured device makes a report: an honest device holds a decision the main host's key never made
 'forge': ('star_only_by_key', """sat trace {
  owner_decide(w_e, w_h)
  join(w_t)
  learn(w_t, w_e)
  compromise(w_x)
  adv_report_dec(w_x, w_t, *, w_s)
  s_learn_dec(w_t, w_s)
  assert exists D, S. sknown(D, S) & !bad(D) & !s_legit(S)
}"""),
 # data without a greeting: a data packet is accepted in a transfer nobody opened
 'no_greeting': ('after_greeting', """sat trace {
  owner_decide(w_e, w_h)
  join(w_t)
  learn(w_t, w_e)
  compromise(w_x)
  adv_send_d(w_k, w_q)
  recv_d_der(w_k, w_q, *, *)
  assert exists K, Q, C. acc_d(K, Q, C) & (forall L. !acc_g(K, L))
}"""),
 # a captured device that is not the main host makes star decisions while the main host is honest
 'honest_host_any_star': ('human_g_dec', """sat trace {
  owner_decide(w_e, w_h)
  join(w_t)
  learn(w_t, w_e)
  compromise(w_x)
  adv_star(w_x, w_s)
  adv_report_dec(w_x, w_t, *, w_s)
  s_learn_dec(w_t, w_s)
  adv_send_g(w_k, w_l)
  recv_g_dec(w_k, w_l, w_s)
  assert exists K, L, S, H. acc_g_dec(K, L, S) & host(k_epoch(K), H) & !bad(H) &
    !(right(k_epoch(K), k_from(K), k_to(K)) | s_host(S) != s_root(S) & s_honest(S))
}"""),
}
for name, (prop, tr) in T.items():
    src = open(f"{sys.argv[1]}/mut_{name}.pyv").read()
    open(f"{sys.argv[1]}/harm_{name}.pyv", "w").write(src + W + tr + "\n")
    print(name, prop)
