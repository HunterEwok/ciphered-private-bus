#!/usr/bin/env python3
"""For every transition of bus.pyv: a copy where the transition raises a ghost flag `fired` and `!fired` is claimed.
The proof of that claim must FAIL at that transition: it shows the transition can be taken from a state where every
invariant holds, so its guard and frame are not contradictory. (This is not reachability; the traces show that.)
usage: python3 bus_live.py <out-dir>   (writes live_<transition>.pyv and prints the names)"""
import re, sys
src = open('bus.pyv').read()
names = re.findall(r"^transition (\w+)\(", src, re.M)
for n in names:
    m = re.search(r"^transition %s\((.*?)\)\n  modifies (.*?)\n" % n, src, re.M)
    head = m.group(0)
    new_head = head.rstrip("\n") + ", fired\n  new(fired) &\n"
    t = src.replace(head, new_head)
    t = t.replace("mutable relation unconf() ", "mutable relation fired()\nmutable relation unconf() ", 1)
    t = t.replace("init !unconf\n", "init !unconf\ninit !fired\n", 1)
    t += "safety [never_fired] !fired\n"
    open(f"{sys.argv[1]}/live_{n}.pyv", "w").write(t)
    print(n)
