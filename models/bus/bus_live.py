#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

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
    assert t.count("mutable relation dup() ") == 1 and t.count("init !dup\n") == 1
    t = t.replace("mutable relation dup() ", "mutable relation fired()\nmutable relation dup() ", 1)
    t = t.replace("init !dup\n", "init !dup\ninit !fired\n", 1)
    t += "safety [never_fired] !fired\n"
    open(f"{sys.argv[1]}/live_{n}.pyv", "w").write(t)
    print(n)
