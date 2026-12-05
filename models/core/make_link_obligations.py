#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Write link_obl_membership.qnt from link_membership.qnt.

A one-step obligation of the link holds only the projection and the one
membership step that a core branch must match, so that its translation
to TLA+ stays small: the full monitor (every membership step) is left
out. The module takes the projection of link_membership.qnt verbatim and
adds, per branch, the membership step and the obligation. The instance
`obl_tiny` is the size of the membership inductive proof (devices r, a, b;
one instance per device; versions 1..3; no thief of the root key), so the
precondition is the proven inductive invariant on the projection. The
instance `obl_thief` is the same size with the thief of the root key of
generation 1 (link_ind of models/membership): the core branches that only
the thief enables have a witness there.
Run with --check to verify that the file is up to date.
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "link_membership.qnt"
OUT = HERE / "link_obl_membership.qnt"

ROWS = {"Passport": "Pp", "Checkpoint": "Cp", "Page": "Page", "RootChange": "Rc", "HaltProof": "Hp"}


def row(k):
    e = "x == y or M::DEVICES.exists(d => mDel%s(x, d).contains(y))" % ROWS[k]
    return e + (" or mRootForeigns(x).contains(y)" if k == "Checkpoint" else "")


def fault(k):
    return row(k) + (" or M::DEVICES.exists(d => mRestart(x, d).contains(y)"
                     " or mDel%s(x, d).exists(z => mRestart(z, d).contains(y)))" % ROWS[k])


# (branch, core action, obligation on x = mPrev and y = proj)
BRANCHES = (
    [("Deliver" + k, 'deliverRow("%s")' % k, row(k)) for k in ROWS]
    + [("Adv" + k, 'advRow("%s")' % k, row(k)) for k in ROWS]
    + [("Copied" + k, 'copiedRow("%s")' % k, row(k)) for k in ROWS]
    + [("Fault" + k, 'faultRow("%s")' % k, fault(k)) for k in ROWS]
    + [("OpCreateBus", "stepOpCreateBus", "x == y"),
       ("OpRootChange", "stepOpRootChange", "oblOpRootChange(x, y)"),
       ("HostKeyResult", "stepHostKeyResult", "oblKeyResult(x, y)"),
       ("HostStart", "stepHostStart", "oblStart(x, y)"),
       ("HostNewInstance", "stepHostNewInstance", "x == y"),
       ("Thief", "stepThiefBranch", "oblThief(x, y)")])

TAIL_HEAD = '''
  // ------------------------------------------------ the branches
  // Each branch action takes one branch of the core step and stores the
  // projection of the state before it in mPrev (and the network before it in
  // netPrev); its obligation, read in the state after the step, compares that
  // projection with the projection of the state after it. The precondition:
  // the projection satisfies the membership inductive invariant (the
  // arbitrary-state initial predicate of the run script conjoins oblPre;
  // each obligation names it so that it is kept in the TLA+ module).
  var netPrev: Set[Frame]
  // `taken`: a step of the branch was taken (the witness of a branch whose
  // obligation is a stutter, where the projection never changes).
  var taken: bool
  val oblPre = I::indInvOf(mPrev.nodes, mPrev.roots, mPrev.hist, mPrev.tpool, mPrev.rcs, mPrev.hps, Set(), Set())
  action auxStep = {
    nondet p = Set(proj).oneOf()
    all { mPrev' = p, rootMem' = p.roots, hpMem' = p.hps, nodeMem' = p.nodes, tMem' = p.tpool, mPrev2' = mPrev, mBad' = mBad, netPrev' = net, taken' = true }
  }
'''

TAIL_END = '''
  action oblInit = all { init, mPrev' = M0S, rootMem' = M0S.roots, hpMem' = M0S.hps, nodeMem' = M0S.nodes, tMem' = M0S.tpool,
                         mPrev2' = M0S, mBad' = [], netPrev' = Set(), taken' = false }
  val M0S: MS = { nodes: M::DEVICES.mapBy(m => M::store(M0)), roots: M::GENS.mapBy(g => M::NOROOT), hist: M::HKEYS.mapBy(k => M::NOCP),
                  tpool: M::TKEYS.mapBy(k => M::NOCP), rcs: Set(), hps: Set() }
}
'''


def tail():
    out = [TAIL_HEAD]
    for name, act, obl in BRANCHES:
        out.append("  val inv%s = { val x = mPrev val y = proj if (oblPre) %s else %s }\n" % (name, obl, obl))
        out.append("  val wit%s = %s\n" % (name, "not(taken)" if obl == "x == y" else "mPrev == proj"))
        out.append("  action b%s = all { %s, auxStep }\n" % (name, act))
    return "".join(out) + TAIL_END

INSTANCE = '''
// The size of the membership inductive proof (tiny_ind of models/membership).
module obl_tiny {
  import lobl(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", M_MAX_VER = 3, M_TK = 1,
              L_NAME = Map(("r", 1) -> "r", ("a", 1) -> "a", ("b", 1) -> "b"),
              L_INST = Map("r" -> ("r", 1), "a" -> ("a", 1), "b" -> ("b", 1)),
              L_MDEVS = Set("r", "a", "b"), L_HONV = 1, L_MROOT1 = "r", L_MROOTS = Set("a", "b")).* from "./link_obl_membership"
}

// The same size with the thief of the root key of generation 1 and a stolen
// recovery key (link_ind of models/membership).
module obl_thief {
  import lobl(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = true, L_MUTANT = "none", M_MAX_VER = 3, M_TK = 2,
              L_NAME = Map(("r", 1) -> "r", ("a", 1) -> "a", ("b", 1) -> "b"),
              L_INST = Map("r" -> ("r", 1), "a" -> ("a", 1), "b" -> ("b", 1)),
              L_MDEVS = Set("r", "a", "b"), L_HONV = 1, L_MROOT1 = "r", L_MROOTS = Set("a", "b")).* from "./link_obl_membership"
}
'''


def grab(s, name):
    i = s.index("  pure def %s(" % name)
    ends = [x for x in (s.find("\n  pure def", i + 5), s.find("\n  //", i + 5), s.find("\n  val ", i + 5), s.find("\n  action", i + 5)) if x != -1]
    return s[i:min(ends)] + "\n"


def generate():
    s = SRC.read_text()
    head = s[s.index("module lmem {"):s.index("  // ------------------------------------------------------------ the state")]
    head = head.replace("module lmem {", "module lobl {")
    m = ' as M from "../membership/membership"\n'
    head = head.replace(m, m + '  import inductive(I_DEVICES = L_MDEVS, I_ROOT1 = L_MROOT1, I_ROOTS = L_MROOTS, I_SLOTS = L_MAX_PP, '
                        'I_MAX_VER = M_MAX_VER, I_MAX_GEN = L_MAX_GEN, I_MAX_NO = L_MAX_CP, I_STOLEN_RC = true, '
                        'I_THIEF = L_THIEF, I_THIEF_GEN = 1, I_TK = M_TK, I_MUTANT = "none") as I'
                        ' from "../membership/inductive"\n', 1)
    proj = s[s.index("  // ------------------------------------------------------------ the state"):s.index("  // ------------------------------------------------- the membership step")]
    steps = "".join(grab(s, n) for n in ["mv", "mCommit", "mPool", "mDelCp", "mDelPage", "mDelPp", "mDelRc", "mDelHp", "mRestart",
                                         "mIssue", "mRoot", "mRootChange", "mRootForeign", "mRootForeigns", "mThief", "oblOpRootChange", "oblKeyResult", "oblStart", "oblThief"])
    top = ("// SPDX-License-Identifier: MPL-2.0\n// Copyright (C) 2026 HunterEwok\n//\n"
           "// Generated by make_link_obligations.py from link_membership.qnt: the\n"
           "// projection and the one-step obligations of the link to the membership\n"
           "// model, branch by branch. Do not edit; edit link_membership.qnt and run\n"
           "// the script.\n\n")
    return top + head + proj + steps + tail() + INSTANCE


if __name__ == "__main__":
    text = generate()
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            sys.exit(f"{OUT.name} is out of date: run {Path(__file__).name}")
        print(f"{OUT.name} is up to date")
    else:
        OUT.write_text(text)
        print(f"wrote {OUT.name}")
