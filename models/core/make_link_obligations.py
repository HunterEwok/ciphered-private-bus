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
OUT_MEM = HERE / "link_obl_mem.qnt"

ROWS = {"Passport": "Pp", "Checkpoint": "Cp", "Page": "Page", "RootChange": "Rc", "HaltProof": "Hp"}
# The frame kinds of the core step that are not membership frames.
OTHER_ROWS = ["BusKeys", "Call", "CallChunk", "ChanChunk", "ChunkGet", "DeviceProof", "Get", "Hello",
              "IntroAbort", "IntroHello", "IntroRequest", "JoinRequest", "KeyGrant", "KeyRequest", "LinkInit",
              "LinkReply", "Nonce", "NonceRequest", "NotFound", "Publication", "Refusal", "RelayRefusal",
              "Reply", "SealClaim"]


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
    # A fault on a frame the membership does not read: the frame is not
    # taken, no frame goes out, and a power loss clears the node's cache,
    # obtained checkpoint and pages (persisted), which the projection reads.
    + [("Fault" + k, 'faultRow("%s")' % k, "oblStart(x, y)") for k in OTHER_ROWS]
    + [("OpCreateBus", "stepOpCreateBus", "x == y"),
       ("OpRootChange", "stepOpRootChange", "oblOpRootChange(x, y)"),
       ("HostKeyResult", "stepHostKeyResult", "oblKeyResult(x, y)"),
       ("HostStart", "stepHostStart", "oblStart(x, y)"),
       ("HostNewInstance", "stepHostNewInstance", "x == y"),
       ("Thief", "stepThiefBranch", "oblThief(x, y)")])


def free_start():
    """expInitFree: expInit with the free fields of cFree."""
    f = FORWARD
    init = f[f.index("  action expInit = {"):f.index("  action expStep")]
    init = init.replace("  action expInit = {\n", "  action expInitFree = {\n"
        "    nondet lk = setOfMaps(tuples(DEVICES, ALL), Set(false, true)).oneOf()\n"
        "    nondet fl = setOfMaps(DEVICES, Set(false, true)).oneOf()\n"
        "    nondet st = setOfMaps(tuples(DEVICES, ALL), Set(false, true)).oneOf()\n"
        "    nondet ep = setOfMaps(DEVICES, 1.to(L_MAX_EP)).oneOf()\n"
        "    nondet rf = setOfMaps(DEVICES, 0.to(L_MAX_CP)).oneOf()\n"
        "    nondet ok = setOfMaps(DEVICES, Set(\"none\", \"proof\", \"admit\", \"rights\", \"revoke\", \"invite\", \"cancel\")).oneOf()\n"
        "    nondet os = setOfMaps(DEVICES, 1.to(L_MAX_PP)).oneOf()\n"
        "    nondet orr = setOfMaps(DEVICES, Set(FULL, PUBLISH + RELAY)).oneOf()\n"
        "    nondet oi = setOfMaps(DEVICES, 1.to(L_MAX_IK)).oneOf()\n"
        "    nondet od = setOfMaps(DEVICES, ALL).oneOf()\n", 1)
    a = "      nodes' = DEVICES.mapBy(d => cNode(L_NAME.get((d, 1)), a)),\n"
    assert a in init
    init = init.replace(a, "      nodes' = DEVICES.mapBy(d => cFree(cNode(L_NAME.get((d, 1)), a), d, lk, fl, st, ep, rf, ok, os, orr, oi, od)),\n")
    out = ["\n  // ------------------------------------------------ the free start\n", init]
    # one frame of each membership row in flight, as the invariants of the
    # core allow it: a page of an honest checkpoint (C3), a passport of an
    # honest table, a root change record the owner signed (C4), a halt proof
    # a node holds or the membership state names
    net0 = "      net' = Set({ src: src, dst: dst, m: { ...msg(\"Checkpoint\"), cp: cCp(hInit.get(k)) } }),\n"
    pre0 = "      hInit.get(k) != M::NOCP, src != dst,\n"
    assert net0 in init and pre0 in init
    rows = {
        "Page": ("    nondet pk = 1.to(L_MAX_PP).oneOf()\n",
                 "pk >= 1 and pageNos(cCp(hInit.get(k))).contains(pk)",
                 "{ ...msg(\"Page\"), no: pk, page: pageOf(cCp(hInit.get(k)), pk) }"),
        "Passport": ("    nondet ps = M::SLOTSET.oneOf()\n",
                     "hInit.get(k).tab.get(ps).pp != M::NOPP",
                     "{ ...msg(\"Passport\"), pp: cPp(hInit.get(k).tab.get(ps).pp) }"),
        "RootChange": ("    nondet rr = M::GENS.oneOf()\n",
                       "rc1.get(rr)",
                       "{ ...msg(\"RootChange\"), rc: cRc({ gen: rr, v: 1, rk: rDev.get(rr) }) }"),
        "HaltProof": ("    nondet hd = M::DEVICES.oneOf()\n",
                      "ns.get(hd).halt != M::NOHP",
                      "{ ...msg(\"HaltProof\"), hp: cHp(ns.get(hd).halt) }"),
    }
    for t, (nd, guard, m) in rows.items():
        x = init.replace("  action expInitFree = {\n", "  action expInitFree%s = {\n" % t + nd, 1)
        x = x.replace(pre0, "      hInit.get(k) != M::NOCP, src != dst, %s,\n" % guard)
        x = x.replace(net0, "      net' = Set({ src: src, dst: dst, m: %s }),\n" % m)
        out.append(x)
        out.append("  action expStep%s = bDeliver%s\n  val expObl%s = invDeliver%s\n  val expWit%s = witDeliver%s\n\n" % (t, t, t, t, t, t))
    # one frame of a kind the membership does not read; the slice keeps no
    # reaction to these kinds, so the content of the frame is blank
    x = init.replace("  action expInitFree = {\n", "  action expInitFreeOther = {\n"
                     "    nondet okd = Set(%s).oneOf()\n" % ", ".join('"%s"' % k for k in OTHER_ROWS), 1)
    x = x.replace(net0, "      net' = Set({ src: src, dst: dst, m: msg(okd) }),\n")
    out.append(x)
    # every branch of the core step from the free start that has its frame
    out.append("  // ------------------------------------------- each branch, from its free start\n")
    for name, _, _ in BRANCHES:
        t = next((t for t in ROWS if name.endswith(t) and name[:-len(t)] in ("Deliver", "Adv", "Copied", "Fault")), None)
        start = ("expInitFree" + ("" if t == "Checkpoint" else t)) if t else ("expInitFreeOther" if name[len("Fault"):] in OTHER_ROWS else "expInitFree")
        out.append("  action expInitFree%s = %s\n  action expStep%s = b%s\n  val expObl%s = inv%s\n  val expWit%s = wit%s\n"
                   % (name, start, name, name, name, name, name, name))
    # the faults on the other kinds together: one obligation for all of them
    out.append("  action expInitFreeFaultOther = expInitFreeOther\n"
               "  action expStepFaultOther = any { %s }\n"
               "  val expOblFaultOther = { val x = mPrev val y = proj oblStart(x, y) }\n"
               "  val expWitFaultOther = mPrev == proj\n\n" % ", ".join("bFault" + k for k in OTHER_ROWS))
    return "".join(out)


def profile():
    """Profiling starts for the forward simulation: the same start as expInit
    with parts of the core build left out, to measure which part costs."""
    f = FORWARD
    a = f.index("  action expInit = {")
    b = f.index("  action expStep")
    init = f[a:b]
    h0 = f.index("  pure def cEnt(")
    h1 = f.index("  // ------------------------------------------------------------ the run")
    helpers = f[h0:h1]
    z = helpers.replace("pid: pidOf(cPp(e.pp))", "pid: 0")
    for n in ["cEnt", "cTab", "cCp", "cHp", "cRc", "cNode"]:
        z = z.replace(n + "(", n + "Z(")
    build = ("      nodes' = DEVICES.mapBy(d => cNode(L_NAME.get((d, 1)), a)),\n"
             "      history' = hc,\n"
             "      rcs' = rs.map(r => cRc(r)),\n"
             "      net' = Set({ src: src, dst: dst, m: { ...msg(\"Checkpoint\"), cp: cCp(hInit.get(k)) } }),\n")
    assert build in init
    rest = ("      history' = Set(),\n      rcs' = Set(),\n      net' = Set(),\n")
    variants = [
        ("P1", "      nodes' = DEVICES.mapBy(d => initNode(d)),\n" + rest),
        ("P2", "      nodes' = DEVICES.mapBy(d => cNodeZ(L_NAME.get((d, 1)), a)),\n" + rest),
        ("P3", "      nodes' = DEVICES.mapBy(d => cNode(L_NAME.get((d, 1)), a)),\n" + rest),
    ]
    out = ["\n  // ------------------------------------------------ profiling starts\n"
           "  // P1: the membership state only (core variables at their initial values);\n"
           "  // P2: plus the nodes built from it, passport identifiers 0;\n"
           "  // P3: plus the passport identifiers (pidOf); expInit adds history, root\n"
           "  // changes and one frame. Each is run at length 0 with expFalse.\n", z]
    for name, body in variants:
        out.append(init.replace("action expInit =", "action expInit" + name + " =").replace(build, body))
    return "".join(out)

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


FORWARD = r"""
  // ------------------------------------------------ forward simulation (experiment)
  // The membership link by forward simulation (Abadi and Lamport, "The
  // Existence of Refinement Mappings", 1991; Lamport, "Specifying Systems",
  // 2002, section 5.8): the start is a state of the membership inductive
  // invariant, and the core state is BUILT from it, instead of an arbitrary
  // core state constrained by the invariant on its projection. One branch
  // so far: delivery of a Checkpoint frame. Run by exp-fwd.sh:
  //   length 0, expFalse    the start exists (expect violated)
  //   length 0, expCouple   the projection of the built core state is the
  //                         membership state (expect holds)
  //   length 1, expWit      a step of the branch changes the projection (expect violated)
  //   length 1, expObl      the projected pair is a membership step or a stutter (expect holds)
  // Fields of the core outside membership keep their initial values: this
  // measures size; it is not yet the obligation of record.
  // the core variant of membership variant mv in generation g (inverse of hv)
  pure def cv(g: int, mv: int): int = if (g < 2 or mv < 1) mv else if (mv == 1) L_HONV else 3 - L_HONV
  pure def keyOfName(m: str): Key =
    if (m == ADV) ADVKEY else { val di = L_INST.get(m) { dev: di._1, inc: di._2, s: 1 } }
  pure def cPp(p: M::Pp): Pp =
    if (p == M::NOPP) NOPP else { gen: p.gen, v: cv(p.gen, p.v), no: p.slot, ver: p.ver, key: keyOfName(p.dev), pres: false, cmd: Set() }
  pure def cEnt(s: int, e: M::Ent): Ent =
    { no: s, st: e.st, rights: if (e.pp == M::NOPP) 0 else 1, ver: e.ver, last: e.last, pid: pidOf(cPp(e.pp)) }
  pure def cTab(t: int -> M::Ent): Set[Ent] = M::SLOTSET.filter(s => t.get(s).st != 0).map(s => cEnt(s, t.get(s)))
  pure def cCp(c: M::Cp): Cp =
    if (c == M::NOCP) NOCP
    else if (c.no == 0) { ...NOCP, gen: c.gen, v: cv(c.gen, c.v) }
    else { gen: c.gen, v: cv(c.gen, c.v), no: c.no, f: c.f, pno: c.pno, pf: c.pf, cnt: c.cnt, tab: cTab(c.tab),
           ch: if (c.ch == 0) NOENT else cEnt(c.ch, c.tab.get(c.ch)), inv: if (c.inv == 1) Set(1) else Set() }
  pure def cHp(h: M::Hp): Hp = { kind: h.kind, gen: h.gen, v: if (h.kind == "cp") cv(h.gen, h.v) else h.v }
  pure def cRc(r: M::Rc): Rc = { gen: r.gen, v: cv(r.gen, r.v), rk: keyOfName(r.rk) }

  // The core node of membership node m.
  pure def cNode(m: str, a: MS): Node =
    val n = a.nodes.get(m)
    val w = M::view(a.hist, a.tpool, n)
    val di = L_INST.get(m)
    val d = di._1
    val n0 = initNode(d)
    val r = a.roots.get(w.gen)
    val isRoot = r != M::NOROOT and r.dev == m and w.rv == r.v
    val cp = cCp(w.cp)
    val obt = cCp(w.tgt)
    { ...n0, inc: di._2, suite: 1, bus: true, gen: w.gen, rv: cv(w.gen, w.rv),
      cp: cp, obt: if (w.tgt == M::NOCP) NOCP else obt,
      pages: w.stage.map(k => pageOf(obt, k)),
      own: cPp(w.own), cache: M::SLOTSET.filter(s => w.cache.get(s) != M::NOPP).map(s => cPp(w.cache.get(s))),
      halt: cHp(w.halt),
      // every node of the bus knows the root key of the generation it holds
      // (core: bus creation, root change record, introduction); none when
      // halted by two root change records
      rk: if (w.rv == -1) NOKEY else if (w.gen == 1) keyOfName(M::ROOT1)
          else a.rcs.fold(NOKEY, (acc, x) => if (x.gen == w.gen and x.v == w.rv) keyOfName(x.rk) else acc),
      rCp: if (isRoot) r.no else 0, rLast: if (isRoot) r.last else 0, rNext: if (isRoot) r.cnt + 1 else 1,
      rTab: if (isRoot) cTab(r.tab) else Set(), rInv: if (isRoot and r.inv == 1) Set(1) else Set(),
      rStop: isRoot and r.stop, rLim: if (isRoot) r.lim else 0, rPf: if (isRoot) r.pno else 0 }

  // ------------------------------------------------------------ the run
  // The start: a membership state of the inductive invariant, drawn field
  // by field as in inductive.qnt (indInit, without the thief), and the core
  // state built from it, with one Checkpoint frame of the honest history in
  // flight between two devices.
  // The start with the fields the projection does not read left free
  // (forward simulation needs every core state coupled to a membership
  // state, not one): whether a link is keyed (its offer and hello choose
  // only which Get frames go out, which nothing in the slice reads back), a
  // storage failure, stopped device keys, the sealing epoch, and at the
  // Root its waiting operation and the highest foreign number to answer.
  // Join requests and candidates stay empty for now.
  pure def cOp(kind: str, n: Node, s: int, rights: int, ik: int, k: Key): Op =
    val e = n.rTab.fold(NOENT, (acc, x) => if (x.no == s and x.st == 1) x else acc)
    if (kind == "proof") { ...NOOP, kind: "proof" }
    else if (kind == "admit") { ...NOOP, kind: "admit", key: k, rights: rights, ik: ik, fp: k }
    else if (kind == "rights" and e != NOENT) { ...NOOP, kind: "rights", pp: ppOf(e.pid), rights: rights }
    else if (kind == "revoke" and e != NOENT) { ...NOOP, kind: "revoke", pp: ppOf(e.pid) }
    else if (kind == "invite") { ...NOOP, kind: "invite", ik: ik }
    else if (kind == "cancel") { ...NOOP, kind: "cancel", ik: ik }
    else NOOP
  pure def devKey(p: str): Key = if (p == ADV) ADVKEY else { dev: p, inc: 1, s: 1 }
  pure def cFree(n: Node, d: str, lk: (str, str) -> bool, fl: str -> bool, st: (str, str) -> bool, ep: str -> int,
                 rf: str -> int, ok: str -> str, os: str -> int, orr: str -> int, oi: str -> int, od: str -> str): Node =
    val root = n.rk == { dev: d, inc: n.inc, s: 1 }
    { ...n, links: n.links.keys().mapBy(p => { ...NOLINK, up: lk.get((d, p)), keyed: lk.get((d, p)), done: lk.get((d, p)) }),
      failed: fl.get(d), stopped: ALL.filter(p => st.get((d, p))).map(p => devKey(p)), ep: ep.get(d),
      rFor: if (root) rf.get(d) else 0,
      rop: if (root) cOp(ok.get(d), n, os.get(d), orr.get(d), oi.get(d), devKey(od.get(d))) else NOOP }

  action expInit = {
    nondet hOn = setOfMaps(M::HKEYS, Set(false, true)).oneOf()
    nondet hPno = setOfMaps(M::HKEYS, I::NOS0).oneOf()
    nondet hCnt = setOfMaps(M::HKEYS, 0.to(M::SLOTS)).oneOf()
    nondet hCh = setOfMaps(M::HKEYS, 0.to(M::SLOTS)).oneOf()
    nondet hInv = setOfMaps(M::HKEYS, Set(0, 1)).oneOf()
    val HS = tuples(M::HKEYS, M::SLOTSET)
    nondet hSt = setOfMaps(HS, Set(0, 1, 2)).oneOf()
    nondet hRt = setOfMaps(HS, M::RIGHTS).oneOf()
    nondet hVer = setOfMaps(HS, 0.to(M::MAX_VER)).oneOf()
    nondet hLast = setOfMaps(HS, I::NOS0).oneOf()
    nondet hDev = setOfMaps(HS, M::ALLDEV).oneOf()
    nondet hPerm = setOfMaps(HS, M::PERMS).oneOf()
    nondet hBurn = setOfMaps(HS, Set(false, true)).oneOf()
    val hInit = M::HKEYS.mapBy(k => if (not(hOn.get(k))) M::NOCP else
      { gen: k._1, v: M::rootVar(k._1), no: k._2, f: 1, pno: hPno.get(k), pf: 1, cnt: hCnt.get(k),
        tab: M::SLOTSET.mapBy(s => I::mkEnt(hSt.get((k, s)), hRt.get((k, s)), hVer.get((k, s)), hLast.get((k, s)), hDev.get((k, s)), hPerm.get((k, s)),
                                     k._1, M::rootVar(k._1), s, hBurn.get((k, s)))),
        ch: hCh.get(k), inv: hInv.get(k), k: 0 })
    val tInit = M::TKEYS.mapBy(k => M::NOCP)
    nondet rOn = setOfMaps(M::GENS, Set(false, true)).oneOf()
    nondet rNo = setOfMaps(M::GENS, I::NOS0).oneOf()
    nondet rLast = setOfMaps(M::GENS, I::NOS0).oneOf()
    nondet rLim = setOfMaps(M::GENS, I::NOS0).oneOf()
    nondet rPno = setOfMaps(M::GENS, I::NOS0).oneOf()
    nondet rCnt = setOfMaps(M::GENS, 0.to(M::SLOTS)).oneOf()
    nondet rInv = setOfMaps(M::GENS, Set(0, 1)).oneOf()
    val RS = tuples(M::GENS, M::SLOTSET)
    nondet rSt = setOfMaps(RS, Set(0, 1, 2)).oneOf()
    nondet rRt = setOfMaps(RS, M::RIGHTS).oneOf()
    nondet rVer = setOfMaps(RS, 0.to(M::MAX_VER)).oneOf()
    nondet rLst = setOfMaps(RS, I::NOS0).oneOf()
    nondet rDv = setOfMaps(RS, M::ALLDEV).oneOf()
    nondet rPerm = setOfMaps(RS, M::PERMS).oneOf()
    nondet rBurn = setOfMaps(RS, Set(false, true)).oneOf()
    nondet rDev = setOfMaps(M::GENS, M::ROOTS).oneOf()
    val rts = M::GENS.mapBy(g => if (not(rOn.get(g))) M::NOROOT else
      { dev: if (g == 1) M::ROOT1 else rDev.get(g), v: M::rootVar(g), on: true, no: rNo.get(g), last: rLast.get(g), cnt: rCnt.get(g),
        tab: M::SLOTSET.mapBy(s => I::mkEnt(rSt.get((g, s)), rRt.get((g, s)), rVer.get((g, s)), rLst.get((g, s)), rDv.get((g, s)), rPerm.get((g, s)),
                                     g, M::rootVar(g), s, rBurn.get((g, s)))), inv: rInv.get(g),
        stop: false, lim: rLim.get(g), pno: rPno.get(g) })
    nondet rc1 = setOfMaps(M::GENS, Set(false, true)).oneOf()
    nondet rc2 = setOfMaps(M::GENS, Set(false, true)).oneOf()
    val rs = M::GENS.filter(g => rc1.get(g)).map(g => { gen: g, v: 1, rk: rDev.get(g) })
      .union(M::GENS.filter(g => rc2.get(g)).map(g => { gen: g, v: 2, rk: ADV }))
    nondet hpOn = setOfMaps(M::GENS, Set(false, true)).oneOf()
    val hs = M::GENS.filter(g => hpOn.get(g)).map(g => { kind: "rc", gen: g, v: 0 })
    nondet nGen = setOfMaps(M::DEVICES, M::GENS).oneOf()
    nondet nRv = setOfMaps(M::DEVICES, Set(0, 1, 2, -1)).oneOf()
    nondet nCp = setOfMaps(M::DEVICES, I::NOS0).oneOf()
    nondet nCk = setOfMaps(M::DEVICES, 0.to(M::TK)).oneOf()
    nondet nTgt = setOfMaps(M::DEVICES, I::NOS0).oneOf()
    nondet nTk = setOfMaps(M::DEVICES, 0.to(M::TK)).oneOf()
    nondet nStage = setOfMaps(tuples(M::DEVICES, M::PAGES), Set(false, true)).oneOf()
    nondet nHalt = setOfMaps(M::DEVICES, Set("", "rc")).oneOf()
    nondet nOwnOn = setOfMaps(M::DEVICES, Set(false, true)).oneOf()
    nondet nOwnG = setOfMaps(M::DEVICES, M::GENS).oneOf()
    nondet nOwnV = setOfMaps(M::DEVICES, Set(0, 1, 2)).oneOf()
    nondet nOwnS = setOfMaps(M::DEVICES, M::SLOTSET).oneOf()
    nondet nOwnVer = setOfMaps(M::DEVICES, I::VERS).oneOf()
    nondet nOwnP = setOfMaps(M::DEVICES, M::PERMS).oneOf()
    nondet nCache = setOfMaps(tuples(M::DEVICES, M::SLOTSET), Set(false, true)).oneOf()
    nondet nCVer = setOfMaps(tuples(M::DEVICES, M::SLOTSET), I::VERS).oneOf()
    nondet nCDev = setOfMaps(tuples(M::DEVICES, M::SLOTSET), M::ALLDEV).oneOf()
    nondet nCPerm = setOfMaps(tuples(M::DEVICES, M::SLOTSET), M::PERMS).oneOf()
    val ns = M::DEVICES.mapBy(d =>
      val g = nGen.get(d)
      val c = nCp.get(d)
      { gen: g, rv: nRv.get(d), cno: c, cf: 1, ck: nCk.get(d),
        tno: nTgt.get(d), tf: if (nTgt.get(d) == 0) 0 else 1, tk: nTk.get(d),
        stage: M::PAGES.filter(k => nStage.get((d, k))),
        own: if (nOwnOn.get(d)) { gen: nOwnG.get(d), v: nOwnV.get(d), slot: nOwnS.get(d), ver: nOwnVer.get(d), dev: d, perm: nOwnP.get(d) } else M::NOPP,
        cache: M::SLOTSET.mapBy(s => if (nCache.get((d, s)) and c > 0)
                 { gen: g, v: M::rootVar(g), slot: s, ver: nCVer.get((d, s)), dev: nCDev.get((d, s)), perm: nCPerm.get((d, s)) }
               else M::NOPP),
        halt: if (nHalt.get(d) == "rc") { kind: "rc", gen: g, v: 0 } else M::NOHP,
        rcp: Set(), rrc: Set(), rhp: Set() })
    val a: MS = { nodes: ns, roots: rts, hist: hInit, tpool: tInit, rcs: rs, hps: hs }
    val hc = M::HKEYS.filter(k => hInit.get(k) != M::NOCP).map(k => cCp(hInit.get(k)))
    nondet src = DEVICES.oneOf()
    nondet dst = DEVICES.oneOf()
    nondet k = M::HKEYS.oneOf()
    all {
      I::indInvOf(ns, rts, hInit, tInit, rs, hs, Set(), Set()),
      // what the core has whenever the bus exists and the induction does not
      // state: the first checkpoint is in the history (the projection reads
      // the existence of the bus from it), and the halt proof of a halted
      // node is among the halt proofs (the projection collects those)
      hOn.get((1, 1)),
      M::DEVICES.forall(d => ns.get(d).halt == M::NOHP or hs.contains(ns.get(d).halt)),
      // a staged page differs from that page of the node's checkpoint: the
      // core node holds an equal page through its checkpoint, so the
      // projection never shows such a page as staged
      M::DEVICES.forall(d => { val w = M::view(hInit, tInit, ns.get(d))
        w.stage.forall(k => M::pageOf(w.cp, k) != M::pageOf(w.tgt, k)) }),
      hInit.get(k) != M::NOCP, src != dst,
      nodes' = DEVICES.mapBy(d => cNode(L_NAME.get((d, 1)), a)),
      history' = hc,
      rcs' = rs.map(r => cRc(r)),
      net' = Set({ src: src, dst: dst, m: { ...msg("Checkpoint"), cp: cCp(hInit.get(k)) } }),
      ikNext' = 0, advIk' = Set(), issued' = Set(), got' = Set(), execd' = Set(), delivered' = Set(),
      named' = DEVICES.map(d => { dev: d, inc: 1, s: 1 }), broken' = Set(), seen' = Set(),
      mPrev' = a, rootMem' = rts, hpMem' = hs, nodeMem' = ns, tMem' = tInit, mPrev2' = a, mBad' = List(),
      netPrev' = Set(), taken' = false,
    }
  }

  action expStep = bDeliverCheckpoint

  // ------------------------------------------------------------ checks
  // length 0: the start exists (expect violated); the build couples (expect holds)
  val expFalse = false
  val expCouple = proj == mPrev
  // the same, in parts (smaller proofs, and a failure names its part)
  val expCoupleNodes = M::DEVICES.forall(m => proj.nodes.get(m) == mPrev.nodes.get(m))
  val expCoupleRoots = proj.roots == mPrev.roots
  val expCoupleHist = proj.hist == mPrev.hist and proj.tpool == mPrev.tpool
  val expCoupleRest = proj.rcs == mPrev.rcs and proj.hps == mPrev.hps
  // length 1: a step of the branch changes the projection (expect violated);
  // the projected pair is a membership step or a stutter (expect holds)
  val expWit = not(taken) or mPrev == proj
  // length 1, cheaper: a step of the branch is possible at all (expect violated)
  val expTaken = not(taken)
  val expObl = invDeliverCheckpoint

  // ------------------------------------------------ one delivery, one target
  // Row "Fwd": the delivery of a Checkpoint frame from the free start
  // (expInitFree: the links keyed or not, freely; from expInit every link is
  // NOLINK, so the core drops every frame and the step is always a stutter).
  // The obligation names ONE membership target, built from the frame the
  // core delivered, instead of the set of all membership successors:
  //  - the target is the stutter x, or an element of mCommit(x, m, o) with
  //    the checkpoint in the pools, not foreign and not missed (an element of
  //    mDelCp(x, m)), or an element of mRootForeign(x, m, c, 1) with the
  //    checkpoint in the pools (an element of mRootForeigns(x)); so
  //    "ok and proj == target" implies invDeliverCheckpoint, whatever the
  //    choice of the target; a wrong choice only shows as a violation;
  //  - the start puts exactly one frame in net (net' = Set({ ... })), so the
  //    delivered frame is the one frame of netPrev, and the checks below,
  //    one per part of the state, all speak of that frame;
  //  - auxStepFwd keeps mPrev instead of recomputing proj of the state before
  //    the step: expCouple* (proj == mPrev on the same start) proves them
  //    equal, so this step stores the same values as auxStep.
  pure def one(s: Set[MS], x: MS): (bool, MS) = (s != Set(), s.fold(x, (acc, e) => e))
  pure def cpTarget(x: MS, m: str, c: M::Cp, active: bool): (bool, MS) =
    val a = mv(x, m)
    val o = M::onCheckpoint(a, c)
    val missed = not(M::isHalted(a)) and c.gen == a.gen and c.v == a.rv and M::forkWithRule(a, c, true) and not(M::isHalted(o.n))
    if (not(active) or not(M::isIn(x.hist, x.tpool, c))) (true, x)
    else if (M::isForeign(x.nodes, x.roots, m, c)) one(mRootForeign(x, m, c, 1), x)
    else if (missed) (true, x)
    else one(mCommit(x, m, o), x)
  pure def rowIn(t: str, f: Frame): bool = f.m.t == t and DEVICES.contains(f.dst)
  // the other rows: the item the frame carries, when it is one the membership
  // state offers (a page or passport of the pools, a record or proof of the
  // sets); otherwise the target is the stutter
  pure def pageTarget(x: MS, m: str, no: int, es: Set[Ent], active: bool): (bool, MS) =
    val pg = { k: no, es: M::pageSlots(no).mapBy(s => pTab(es).get(s)) }
    if (not(active) or not(mPool(x).exists(c => M::pageNos(c).contains(no) and M::pageOf(c, no) == pg))) (true, x)
    else one(mCommit(x, m, M::onPage(mv(x, m), pg)), x)
  pure def ppTarget(x: MS, m: str, p: M::Pp, active: bool): (bool, MS) =
    if (not(active) or p == M::NOPP or not(mPool(x).exists(c => M::SLOTSET.exists(s => c.tab.get(s).pp == p)))) (true, x)
    else one(mCommit(x, m, M::onPassport(m, mv(x, m), p)), x)
  pure def rcTarget(x: MS, m: str, r: M::Rc, active: bool): (bool, MS) =
    if (not(active) or not(x.rcs.contains(r))) (true, x) else one(mCommit(x, m, M::onRootChange(mv(x, m), r)), x)
  pure def hpTarget(x: MS, m: str, h: M::Hp, active: bool): (bool, MS) =
    if (not(active) or not(x.hps.contains(h))) (true, x) else one(mCommit(x, m, M::onHaltProof(mv(x, m), h)), x)
  // the frame is taken (not dropped) when its link at the receiver is keyed
  def rowTarget(t: str, f: Frame): (bool, MS) =
    val n = nodes.get(f.dst)
    val m = L_NAME.get((f.dst, n.inc))
    val act = n.links.get(f.src).keyed
    if (t == "Checkpoint") cpTarget(mPrev, m, pCp(f.m.cp, mPrev.tpool), act)
    else if (t == "Page") pageTarget(mPrev, m, f.m.no, f.m.page, act)
    else if (t == "Passport") ppTarget(mPrev, m, pPp(f.m.pp), act)
    else if (t == "RootChange") rcTarget(mPrev, m, pRc(f.m.rc), act)
    else hpTarget(mPrev, m, pHp(f.m.hp), act)
  action auxStepFwd = all { mPrev' = mPrev, rootMem' = rootMem, hpMem' = hpMem, nodeMem' = nodeMem, tMem' = tMem,
                            mPrev2' = mPrev, mBad' = mBad, netPrev' = net, taken' = true }
  action expInitFreeFwd = expInitFree
  action expStepFwd = all { deliverRow("Checkpoint"), auxStepFwd }
  val expOblFwdOk = not(taken) or netPrev.exists(f => rowIn("Checkpoint", f) and rowTarget("Checkpoint", f)._1)
  val expOblFwdNodes = not(taken) or netPrev.exists(f => rowIn("Checkpoint", f) and { val t = rowTarget("Checkpoint", f)._2 M::DEVICES.forall(m => proj.nodes.get(m) == t.nodes.get(m)) })
  val expOblFwdRoots = not(taken) or netPrev.exists(f => rowIn("Checkpoint", f) and proj.roots == rowTarget("Checkpoint", f)._2.roots)
  val expOblFwdHist = not(taken) or netPrev.exists(f => rowIn("Checkpoint", f) and { val t = rowTarget("Checkpoint", f)._2 proj.hist == t.hist and proj.tpool == t.tpool })
  val expOblFwdRest = not(taken) or netPrev.exists(f => rowIn("Checkpoint", f) and { val t = rowTarget("Checkpoint", f)._2 proj.rcs == t.rcs and proj.hps == t.hps })
  val expOblFwd = expOblFwdOk and expOblFwdNodes and expOblFwdRoots and expOblFwdHist and expOblFwdRest
  val expWitFwd = not(taken) or netPrev.forall(f => not(rowIn("Checkpoint", f)) or rowTarget("Checkpoint", f)._2 == mPrev)
  action expInitFreeFwdPage = expInitFreePage
  action expStepFwdPage = all { deliverRow("Page"), auxStepFwd }
  val expOblFwdPageOk = not(taken) or netPrev.exists(f => rowIn("Page", f) and rowTarget("Page", f)._1)
  val expOblFwdPageNodes = not(taken) or netPrev.exists(f => rowIn("Page", f) and { val t = rowTarget("Page", f)._2 M::DEVICES.forall(m => proj.nodes.get(m) == t.nodes.get(m)) })
  val expOblFwdPageRoots = not(taken) or netPrev.exists(f => rowIn("Page", f) and proj.roots == rowTarget("Page", f)._2.roots)
  val expOblFwdPageHist = not(taken) or netPrev.exists(f => rowIn("Page", f) and { val t = rowTarget("Page", f)._2 proj.hist == t.hist and proj.tpool == t.tpool })
  val expOblFwdPageRest = not(taken) or netPrev.exists(f => rowIn("Page", f) and { val t = rowTarget("Page", f)._2 proj.rcs == t.rcs and proj.hps == t.hps })
  val expOblFwdPage = expOblFwdPageOk and expOblFwdPageNodes and expOblFwdPageRoots and expOblFwdPageHist and expOblFwdPageRest
  val expWitFwdPage = not(taken) or netPrev.forall(f => not(rowIn("Page", f)) or rowTarget("Page", f)._2 == mPrev)
  action expInitFreeFwdPassport = expInitFreePassport
  action expStepFwdPassport = all { deliverRow("Passport"), auxStepFwd }
  val expOblFwdPassportOk = not(taken) or netPrev.exists(f => rowIn("Passport", f) and rowTarget("Passport", f)._1)
  val expOblFwdPassportNodes = not(taken) or netPrev.exists(f => rowIn("Passport", f) and { val t = rowTarget("Passport", f)._2 M::DEVICES.forall(m => proj.nodes.get(m) == t.nodes.get(m)) })
  val expOblFwdPassportRoots = not(taken) or netPrev.exists(f => rowIn("Passport", f) and proj.roots == rowTarget("Passport", f)._2.roots)
  val expOblFwdPassportHist = not(taken) or netPrev.exists(f => rowIn("Passport", f) and { val t = rowTarget("Passport", f)._2 proj.hist == t.hist and proj.tpool == t.tpool })
  val expOblFwdPassportRest = not(taken) or netPrev.exists(f => rowIn("Passport", f) and { val t = rowTarget("Passport", f)._2 proj.rcs == t.rcs and proj.hps == t.hps })
  val expOblFwdPassport = expOblFwdPassportOk and expOblFwdPassportNodes and expOblFwdPassportRoots and expOblFwdPassportHist and expOblFwdPassportRest
  val expWitFwdPassport = not(taken) or netPrev.forall(f => not(rowIn("Passport", f)) or rowTarget("Passport", f)._2 == mPrev)
  action expInitFreeFwdRootChange = expInitFreeRootChange
  action expStepFwdRootChange = all { deliverRow("RootChange"), auxStepFwd }
  val expOblFwdRootChangeOk = not(taken) or netPrev.exists(f => rowIn("RootChange", f) and rowTarget("RootChange", f)._1)
  val expOblFwdRootChangeNodes = not(taken) or netPrev.exists(f => rowIn("RootChange", f) and { val t = rowTarget("RootChange", f)._2 M::DEVICES.forall(m => proj.nodes.get(m) == t.nodes.get(m)) })
  val expOblFwdRootChangeRoots = not(taken) or netPrev.exists(f => rowIn("RootChange", f) and proj.roots == rowTarget("RootChange", f)._2.roots)
  val expOblFwdRootChangeHist = not(taken) or netPrev.exists(f => rowIn("RootChange", f) and { val t = rowTarget("RootChange", f)._2 proj.hist == t.hist and proj.tpool == t.tpool })
  val expOblFwdRootChangeRest = not(taken) or netPrev.exists(f => rowIn("RootChange", f) and { val t = rowTarget("RootChange", f)._2 proj.rcs == t.rcs and proj.hps == t.hps })
  val expOblFwdRootChange = expOblFwdRootChangeOk and expOblFwdRootChangeNodes and expOblFwdRootChangeRoots and expOblFwdRootChangeHist and expOblFwdRootChangeRest
  val expWitFwdRootChange = not(taken) or netPrev.forall(f => not(rowIn("RootChange", f)) or rowTarget("RootChange", f)._2 == mPrev)
  action expInitFreeFwdHaltProof = expInitFreeHaltProof
  action expStepFwdHaltProof = all { deliverRow("HaltProof"), auxStepFwd }
  val expOblFwdHaltProofOk = not(taken) or netPrev.exists(f => rowIn("HaltProof", f) and rowTarget("HaltProof", f)._1)
  val expOblFwdHaltProofNodes = not(taken) or netPrev.exists(f => rowIn("HaltProof", f) and { val t = rowTarget("HaltProof", f)._2 M::DEVICES.forall(m => proj.nodes.get(m) == t.nodes.get(m)) })
  val expOblFwdHaltProofRoots = not(taken) or netPrev.exists(f => rowIn("HaltProof", f) and proj.roots == rowTarget("HaltProof", f)._2.roots)
  val expOblFwdHaltProofHist = not(taken) or netPrev.exists(f => rowIn("HaltProof", f) and { val t = rowTarget("HaltProof", f)._2 proj.hist == t.hist and proj.tpool == t.tpool })
  val expOblFwdHaltProofRest = not(taken) or netPrev.exists(f => rowIn("HaltProof", f) and { val t = rowTarget("HaltProof", f)._2 proj.rcs == t.rcs and proj.hps == t.hps })
  val expOblFwdHaltProof = expOblFwdHaltProofOk and expOblFwdHaltProofNodes and expOblFwdHaltProofRoots and expOblFwdHaltProofHist and expOblFwdHaltProofRest
  val expWitFwdHaltProof = not(taken) or netPrev.forall(f => not(rowIn("HaltProof", f)) or rowTarget("HaltProof", f)._2 == mPrev)
"""


def tail():
    out = [TAIL_HEAD]
    for name, act, obl in BRANCHES:
        out.append("  val inv%s = { val x = mPrev val y = proj if (oblPre) %s else %s }\n" % (name, obl, obl))
        out.append("  val wit%s = %s\n" % (name, "not(taken)" if obl == "x == y" else "mPrev == proj"))
        out.append("  action b%s = all { %s, auxStep }\n" % (name, act))
    return "".join(out) + progress() + FORWARD + free_start() + profile() + TAIL_END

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


import make_core_mem  # noqa: E402


def generate_mem(text):
    """The same obligations over core_mem.qnt, the slice of the core that the
    link needs (make_core_mem.py)."""
    a = '.* from "./core"\n'
    assert text.count(a) == 1
    text = text.replace(a, '.* from "./core_mem"\n')
    text = text.replace("  import core(", "  import core_mem(", 1)
    text = text.replace('from "./link_obl_membership"', 'from "./link_obl_mem"')
    text = make_core_mem.drop_vars(text, make_core_mem.DROP_VARS)
    text = make_core_mem.pid_to_pp(text)
    # A10 through the link reads link frames, which the slice does not keep
    a = text.index("  // ------------------------------------------------ A10 through the link")
    b = text.index("  // ------------------------------------------------ forward simulation")
    text = text[:a] + text[b:]
    return text.replace("// Generated by make_link_obligations.py from link_membership.qnt: the\n",
                        "// Generated by make_link_obligations.py from link_membership.qnt, over\n"
                        "// core_mem.qnt (the slice of the core for this link): the\n", 1)


if __name__ == "__main__":
    text = generate()
    for out, t in ((OUT, text), (OUT_MEM, generate_mem(text))):
        if "--check" in sys.argv:
            if out.read_text() != t:
                sys.exit(f"{out.name} is out of date: run {Path(__file__).name}")
            print(f"{out.name} is up to date")
        else:
            out.write_text(t)
            print(f"wrote {out.name}")
