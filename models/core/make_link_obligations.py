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


# A10 (no dead ends) through the link: from every state of the precondition
# where the membership model has a helpful step (its Progress), a named core
# input, taken by a named node, lowers the measure (failed nodes of the pair,
# membership rank, minus the stage of the core path). A10 says that some
# sequence of inputs completes the operation, so no fairness is needed: a
# strictly decreasing measure gives the sequence. Each check evaluates one
# reaction (a pure function) in the state itself, at length 0. The core
# premises that no small model states are named `cp...` and listed in the
# README as lemmas of the core.
PROGRESS = """
  // ------------------------------------------------ A10 through the link
  // The state after node d takes input i (the update of `commit`): nodes,
  // network and the history of checkpoints.
  pure def pOut(d: str, ns: str -> Node, i: Input): Out =
    val n = ns.get(d)
    val o = react0(d, n, i)
    val e = reactEnd(d, o)
    val o2 = reactPost(d, n, i, o, e, reactKept(e.n))
    { ...o2, n: countHellos(d, n, o2) }
  pure def liveRootsOf(ns: str -> Node): int -> M::Root =
    M::GENS.mapBy(g => DEVICES.fold(M::NOROOT, (a, d) => if (liveRoot(d, ns.get(d), g)) pRoot(d, ns.get(d)) else a))
  // the projection after node d takes input i, from projection x before
  def pAfter(d: str, i: Input, x: MS): MS =
    val o = pOut(d, nodes, i)
    val ns = nodes.set(d, o.n)
    val hs = if (o.tags.contains("issue")) history.union(Set(o.n.cp)) else history
    val fs = net.union(o.f)
    projOf(ns, hs, rcs, fs, hs.exists(c => c.gen == 1 and c.no == 1), x.roots, x.hps, liveRootsOf(ns), x.nodes, x.tpool)
  def netAfter(d: str, i: Input): Set[Frame] = net.union(pOut(d, nodes, i).f)
  def nodesAfter(d: str, i: Input): str -> Node = nodes.set(d, pOut(d, nodes, i).n)

  // The membership node m (device di._1, instance di._2) is behind the last
  // checkpoint L its Root signed: the premise of the membership model's
  // Progress, for a current instance with a bus (a device without a bus is
  // the enrollment model's; an instance the core replaced takes no input).
  def pDev(m: str): str = L_INST.get(m)._1
  def pBehind(x: MS, m: str): bool =
    val n = mv(x, m)
    val rt = x.roots.get(n.gen)
    val c = nodes.get(pDev(m))
    and { c.inc == L_INST.get(m)._2, c.bus, rt.on, n.rv == rt.v, not(M::isHalted(n)), n.cp.no < rt.last }
  def pL(x: MS, m: str): M::Cp = val n = mv(x, m) I::lastOf(x.hist, x.roots.get(n.gen), n.gen)
  def pRank(x: MS, m: str, l: M::Cp): int = I::rank(mv(x, m), l)
  // The device of the live Root of the node's generation ("" none).
  pure def pRootDev(ns: str -> Node, g: int): str = DEVICES.fold("", (a, d) => if (liveRoot(d, ns.get(d), g)) d else a)
  // cpRootHolds: the live Root holds the checkpoint L it signed last.
  def cpRootHolds(x: MS, m: str): bool =
    val r = pRootDev(nodes, nodes.get(pDev(m)).gen)
    r != "" and pCp0(nodes.get(r).cp) == pL(x, m)

  // The stage of the core path from the Root r to node d (higher is closer).
  // 8: a page of L that d lacks is on the network to d; 7: d asked r for
  // such a page; 6: L is on the network to d; 5: d's hello below L is on the
  // network to r; 4: r's LinkReply is on the network to d; 3: d's LinkInit
  // is on the network to r; 2: r waits as the responder; 0: else. Stages 7
  // and 8 count only while d obtains L (its target is L).
  pure def pStage(ns: str -> Node, fs: Set[Frame], d: str, r: str): int =
    val n = ns.get(d)
    val q = ns.get(r)
    val lr = q.links.get(d)
    val ld = n.links.get(r)
    val tgtL = n.obt == q.cp and n.obt.no > n.cp.no
    if (tgtL and ld.keyed and fs.exists(f => f.src == r and f.dst == d and f.m.t == "Page"
                                       and lacks(n, q.cp).exists(k => f.m.page == pageOf(q.cp, k)))) 8
    else if (tgtL and ld.keyed and lr.keyed and fs.exists(f => f.src == d and f.dst == r and f.m.t == "Get" and f.m.x == 9
                                                     and f.m.cp == q.cp and lacks(n, q.cp).contains(f.m.no))) 7
    else if (ld.keyed and fs.exists(f => f.src == r and f.dst == d and f.m.t == "Checkpoint" and f.m.cp == q.cp)) 6
    else if (ld.keyed and lr.keyed and fs.exists(f => f.src == d and f.dst == r and f.m.t == "Hello"
                                                 and f.m.g == q.gen and f.m.no < q.cp.no)) 5
    else if (lr.keyed and ld.up and ld.init and ld.ctx == 0
             and fs.exists(f => f.src == r and f.dst == d and f.m.t == "LinkReply" and f.m.ctxs.contains(BUSCTX))) 4
    else if (lr.up and not(lr.init) and not(lr.keyed) and lr.ctx == 0 and ld.up and ld.init and ld.ctx == 0
             and fs.exists(f => f.src == d and f.dst == r and f.m.t == "LinkInit" and f.m.ctxs.contains(BUSCTX))) 3
    else if (lr.up and not(lr.init) and not(lr.keyed) and lr.ctx == 0) 2
    else 0
  pure def pick(fs: Set[Frame], p: Frame => bool): Frame = fs.fold({ src: "", dst: "", m: BLANK }, (a, f) => if (p(f)) f else a)
  // The input of the stage: who takes it and what.
  pure def pWit(ns: str -> Node, fs: Set[Frame], d: str, r: str): (str, Input) =
    val n = ns.get(d)
    val q = ns.get(r)
    val k = pStage(ns, fs, d, r)
    val fr = if (k == 8) pick(fs, f => f.src == r and f.dst == d and f.m.t == "Page" and lacks(n, q.cp).exists(j => f.m.page == pageOf(q.cp, j)))
      else if (k == 7) pick(fs, f => f.src == d and f.dst == r and f.m.t == "Get" and f.m.x == 9 and f.m.cp == q.cp and lacks(n, q.cp).contains(f.m.no))
      else if (k == 6) pick(fs, f => f.src == r and f.dst == d and f.m.t == "Checkpoint" and f.m.cp == q.cp)
      else if (k == 5) pick(fs, f => f.src == d and f.dst == r and f.m.t == "Hello" and f.m.g == q.gen and f.m.no < q.cp.no)
      else if (k == 4) pick(fs, f => f.src == r and f.dst == d and f.m.t == "LinkReply" and f.m.ctxs.contains(BUSCTX))
      else pick(fs, f => f.src == d and f.dst == r and f.m.t == "LinkInit" and f.m.ctxs.contains(BUSCTX))
    if (n.failed) (d, { ...NOIN, row: "Start" })
    else if (q.failed) (r, { ...NOIN, row: "Start" })
    else if (k == 2) (d, { ...NOIN, row: "LinkUp", peer: r, init: true, streams: true })
    else if (k == 0) (r, { ...NOIN, row: "LinkUp", peer: d, init: false, streams: true })
    else (fr.dst, { ...NOIN, row: rowOf(fr.m.t), peer: fr.src, m: fr.m })
  pure def pFailed(ns: str -> Node, d: str, r: str): int =
    (if (ns.get(d).failed) 1 else 0) + (if (ns.get(r).failed) 1 else 0)

  // progStage_m_k: from a state of the precondition where node m is behind L
  // and the path is at stage k, the input of the stage lowers the measure.
  def progOf(m: str, k: int): bool =
    val x = proj
    val d = pDev(m)
    val r = pRootDev(nodes, nodes.get(d).gen)
    val l = pL(x, m)
    val w = pWit(nodes, net, d, r)
    val y = pAfter(w._1, w._2, x)
    val ns2 = nodesAfter(w._1, w._2)
    val fs2 = netAfter(w._1, w._2)
    val f1 = pFailed(nodes, d, r)
    val f2 = pFailed(ns2, d, r)
    val r1 = pRank(x, m, l)
    val r2 = pRank(y, m, l)
    (oblPre and pBehind(x, m) and cpRootHolds(x, m) and pStage(nodes, net, d, r) == k)
      implies (f2 < f1 or (f2 == f1 and (r2 < r1 or (r2 == r1 and pStage(ns2, fs2, d, r) > k))))
  // progRoot_m: the core premise cpRootHolds follows from the precondition
  // (if not, a node can be behind a checkpoint no live Root holds).
  def progRootOf(m: str): bool = (oblPre and pBehind(proj, m)) implies cpRootHolds(proj, m)
"""

PROG_DEVS = ["r", "a", "b"]
PROG_STAGES = [0, 2, 3, 4, 5, 6, 7, 8]


def progress():
    out = [PROGRESS]
    for m in PROG_DEVS:
        out.append('  val progRoot_%s = progRootOf("%s")\n' % (m, m))
        for k in PROG_STAGES:
            out.append('  val prog_%s_%d = progOf("%s", %d)\n' % (m, k, m, k))
    return "".join(out)


def tail():
    out = [TAIL_HEAD]
    for name, act, obl in BRANCHES:
        out.append("  val inv%s = { val x = mPrev val y = proj if (oblPre) %s else %s }\n" % (name, obl, obl))
        out.append("  val wit%s = %s\n" % (name, "not(taken)" if obl == "x == y" else "mPrev == proj"))
        out.append("  action b%s = all { %s, auxStep }\n" % (name, act))
    return "".join(out) + progress() + TAIL_END

INSTANCE = '''
// The size of the membership inductive proof (tiny_ind of models/membership).
module obl_tiny {
  import lobl(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 3, L_KEEP_EP = 2,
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
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 3, L_KEEP_EP = 2,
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
