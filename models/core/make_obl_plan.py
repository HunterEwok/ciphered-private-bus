#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Write the plan of the link queue (run-obl-queue.sh): every branch of
every link, at size G, split into two plan files, one per machine, unit by
unit in turn, so that both take the same mix of links.

A unit without modes runs init (once per link, instance and G), then
unchanged, then taken or obligation (see run-obl-queue.sh). The units with
modes add the start obligation and its witness (calls, relay, streams), the
core-only properties (calls, relay, streams) and the gap property
(streams). The membership file has obligations only for the branches that
can write its projection (make_link_obligations.py); the core-only
properties of core_obl.qnt are one unit per branch.

Usage: python3 make_obl_plan.py [G] [out dir]   (default 2 and the current folder)
Writes obl-plan-mi2.txt and obl-plan-mi3.txt.
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# link, obligations file, instances, extra units (modes)
LINKS = [
    ("membership", "link_obl_membership.qnt", ["obl_tiny", "obl_thief"], []),
    ("enrollment", "link_obl_enrollment.qnt", ["obl_enr"], []),
    ("channels", "link_obl_channels.qnt", ["obl_ch"], []),
    ("calls", "link_obl_calls.qnt", ["obl_calls_named", "obl_calls_unnamed"], ["witstart start", "co"]),
    ("streams", "link_obl_streams.qnt", ["obl_streams"], ["witstart", "co gap"]),
    ("relay", "link_obl_relay.qnt", ["obl_relay"], ["witstart start", "co"]),
]


def units(g):
    out = []
    for link, file, insts, extra in LINKS:
        text = (HERE / file).read_text()
        names = re.findall(r"^  val inv(\w+) = ", text, re.M)
        for inst in insts:
            for b in names:
                out.append(f"{link} {inst} {b} {g}")
                for modes in extra:
                    if all(re.search(rf"^  val {m_val(m)}{b} = ", text, re.M) for m in modes.split()):
                        out.append(f"{link} {inst} {b} {g} {modes}")
    core = (HERE / "core_obl.qnt").read_text()
    for name in re.findall(r"^  val inv_(\w+) = ", core, re.M):
        out.append(f"core cobl_tiny {name} {g}")
    return out


def m_val(mode):
    return {"start": "st", "witstart": "witSt", "co": "co", "gap": "gap"}[mode]


if __name__ == "__main__":
    g = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path.cwd()
    us = units(g)
    head = "# link instance branch G [modes]; written by make_obl_plan.py\n"
    for i, machine in enumerate(["mi2", "mi3"]):
        part = us[i::2]
        (out_dir / f"obl-plan-{machine}.txt").write_text(head + "\n".join(part) + "\n")
        print(f"obl-plan-{machine}.txt: {len(part)} units")
