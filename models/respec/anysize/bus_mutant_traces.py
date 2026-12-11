#!/usr/bin/env python3
"""For the variants of bus_mutants.py whose named property is still preserved step by step (the removed rule
breaks an auxiliary fact first): a run of the variant in which the named property itself is violated.
Each run must be found.
usage: python3 bus_mutant_traces.py <dir-with-mut_*.pyv>   (writes harm_<name>.pyv and prints 'name property')"""
import sys
T = {
 # any captured device makes a report: an honest device holds a decision the main host's key never made
 'forge': ('star_only_by_key', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_report_dec
  s_learn_dec
  assert exists D, S. sknown(D, S) & !bad(D) & !s_legit(S)
}"""),
 # a captured device that is not the main host makes star decisions while the main host is honest
 'honest_host_any_star': ('human_g_dec', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_star
  adv_report_dec
  s_learn_dec
  adv_send_g
  recv_g_dec
  assert exists K, L, S, H. acc_g_dec(K, L, S) & host(k_epoch(K), H) & !bad(H) & !s_honest(S)
}"""),
 # "no decision" taken without a report: after a restart a device accepts in a star the honest main host closed
 'no_report_none': ('recv_no_star_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  host_report_dec
  s_learn_dec
  restart
  s_learn_none
  compromise
  adv_send_g
  recv_g_der
  assert roll_r
}"""),
 # a restart keeps "the star state is known": the same harm with no report at all
 'restart_keeps_conf': ('recv_no_star_rollback', """sat trace {
  owner_decide
  join
  join
  learn
  learn
  host_star
  say_hello
  host_report_dec
  s_learn_dec
  restart
  compromise
  adv_send_g
  recv_g_der
  assert roll_r
}"""),
 # a restart keeps open transfers: data of a transfer opened in the old session is accepted in the new one
 'restart_keeps_open': ('this_session', """sat trace {
  owner_decide
  join
  learn
  compromise
  adv_send_g
  recv_g_der
  restart
  adv_send_d
  recv_d_der
  assert old_sess
}"""),
}
for name, (prop, tr) in T.items():
    src = open(f"{sys.argv[1]}/mut_{name}.pyv").read()
    open(f"{sys.argv[1]}/harm_{name}.pyv", "w").write(src + "\n" + tr + "\n")
    print(name, prop)
