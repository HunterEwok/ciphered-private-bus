// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Link of the core model to the membership model (gate G0, step 1).
//
// `proj` maps a state of the core to a state of the membership model, and
// the monitor `linkMembership` checks every step of the core: the pair of
// projected states is a stutter or one step of the membership model, taken
// from the membership model's own reactions (its pure functions), with no
// single-step property of the membership model violated by it.
//
// The core model is not changed. This module runs the core's `init` and
// `step` and keeps three auxiliary variables of its own:
// - `mPrev`: the projection of the previous state (the monitor compares it
//   with the projection of the current state);
// - `rootMem`: the last projected Root of each generation while its device
//   held it, so that a Root whose device has left its generation keeps its
//   counters (the core erases them, the membership model keeps them);
// - `hpMem`: every halt proof the projection has shown (halt proofs held
//   by nodes, or sent), since the membership model's pool never shrinks.
//
// What the projection abstracts (each choice is stated so that a reader
// can judge what a green run shows):
// - Device identity: a device of the core with any instance is the node of
//   the same name in the membership model; a passport names the device of
//   its key. Rights project to the one value 1 (0 for a burned slot),
//   permits and the presence key to nothing, as in the membership model.
// - Invitations project to the parity of the number of open invitations.
// - A device of the core without a bus and without a checkpoint is a node of
//   generation 1 at genesis.
// - Before the bus is created, the projection is the membership model's
//   initial state (the core's bus creation then projects to a stutter).
// - The ghost records of the membership model (TRACK) are not projected:
//   the core checks A7 itself.
// - Two root change records of one generation: the core lets whoever holds
//   the recovery key sign a second one, and its device then works as a
//   Root. The membership model takes variant 1 as the owner's line and
//   variant 2 as the adversary's record, which signs nothing. L_HONV picks
//   which core variant is the honest line; the other line's checkpoints,
//   passports and halt proofs are not projected, and a node on it is the
//   membership node that took the adversary's record and holds nothing
//   since. Each instance runs with both choices.
module lmem {
  // the core's constants
  const L_DEVICES: Set[str]
  const L_ADV: str
  const L_ROOT1: str
  const L_ROOTS: Set[str]
  const L_COPIED: Set[str]
  const L_MAX_GEN: int
  const L_MAX_PP: int
  const L_MAX_CP: int
  const L_PAGE: int
  const L_STAGE: int
  const L_THIEF: bool
  const L_ORDER: List[str]
  const L_MAX_INC: int
  const L_MAX_EP: int
  const L_KEEP_EP: int
  const L_CACHE: int
  const L_MAX_IK: int
  const L_CHSRC: Set[str]
  const L_MAX_KG: int
  const L_MAX_NO: int
  const L_MAX_DEPTH: int
  const L_CALLT: Set[str]
  const L_CMDRS: Set[str]
  const L_MAX_N: int
  const L_QM: int
  const L_QB: int
  const L_MAX_CH: int
  const L_SUITES: Set[int]
  const L_MUTANT: str
  // the membership model's own: versions per slot and thief checkpoints per number
  const M_MAX_VER: int
  const M_TK: int
  // Device identity: each instance of a device of the core (its device key)
  // is a node of its own in the membership model. L_NAME names the node of
  // (device, instance); L_INST is its inverse; L_MDEVS are all such nodes
  // of honest devices, L_MROOTS those of devices in ROOTS; the adversary's
  // device keeps its name.
  const L_NAME: (str, int) -> str
  const L_INST: str -> (str, int)
  const L_MDEVS: Set[str]
  const L_MROOT1: str
  const L_MROOTS: Set[str]
  // The variant of a generation's root change record that the projection
  // takes as the honest line (1 or 2); the other variant's Root is the
  // adversary's (the membership model's record of a stolen recovery key).
  const L_HONV: int

  import core(DEVICES = L_DEVICES, REINST = L_DEVICES, ADV = L_ADV, ROOT1 = L_ROOT1, ROOTS = L_ROOTS, COPIED = L_COPIED, MAX_GEN = L_MAX_GEN, MAX_PP = L_MAX_PP,
              MAX_CP = L_MAX_CP, PAGE = L_PAGE, STAGE = L_STAGE, THIEF = L_THIEF, ORDER = L_ORDER, MAX_INC = L_MAX_INC, MAX_EP = L_MAX_EP,
              KEEP_EP = L_KEEP_EP, CACHE = L_CACHE, MAX_IK = L_MAX_IK, CHSRC = L_CHSRC, MAX_KG = L_MAX_KG, MAX_NO = L_MAX_NO,
              MAX_DEPTH = L_MAX_DEPTH, CALLT = L_CALLT, CMDRS = L_CMDRS, MAX_N = L_MAX_N, QM = L_QM, QB = L_QB, MAX_CH = L_MAX_CH,
              SUITES = L_SUITES, MUTANT = L_MUTANT, TRACK = false).* from "./core"

  import membership(DEVICES = L_MDEVS, ADV = L_ADV, ROOT1 = L_MROOT1, ROOTS = L_MROOTS, MAX_GEN = L_MAX_GEN, MAX_NO = L_MAX_CP,
                    SLOTS = L_MAX_PP, PAGE = L_PAGE, MAX_VER = M_MAX_VER, TK = M_TK, THIEF = L_THIEF, THIEF_GEN = 1,
                    STOLEN_RC = true, MUTANT = "none", TRACK = false) as M from "../membership/membership"

  // ------------------------------------------------------------ the state
  type MS = {
    nodes: str -> M::Node, roots: int -> M::Root, hist: (int, int) -> M::Cp, tpool: (int, int) -> M::Cp,
    rcs: Set[M::Rc], hps: Set[M::Hp],
  }

  // ------------------------------------------------------------ records
  // The membership variant of a core variant of generation g: the honest
  // line is variant 1, the other line variant 2 (the adversary's).
  pure def hv(g: int, v: int): int = if (g < 2 or v < 1) v else if (v == L_HONV) 1 else 2
  pure def nm(k: Key): str = if (k.dev == ADV) ADV else L_NAME.get((k.dev, k.inc))
  pure def pPp(p: Pp): M::Pp =
    if (p == NOPP) M::NOPP else { gen: p.gen, v: hv(p.gen, p.v), slot: p.no, ver: p.ver, dev: nm(p.key), perm: 0 }
  pure def pEnt(e: Ent): M::Ent =
    if (e == NOENT) M::NOENT
    else { st: e.st, rights: if (e.pid == 0) 0 else 1, ver: e.ver, last: e.last, pp: pPp(ppOf(e.pid)) }
  pure def pTab(t: Set[Ent]): int -> M::Ent =
    M::SLOTSET.mapBy(s => pEnt(t.fold(NOENT, (a, e) => if (e.no == s) e else a)))
  pure def pInv(inv: Set[int]): int = inv.size() % 2
  pure def pCp0(c: Cp): M::Cp =
    if (c.no == 0) M::genesis(c.gen, hv(c.gen, c.v))
    else { gen: c.gen, v: hv(c.gen, c.v), no: c.no, f: c.f, pno: c.pno, pf: c.pf, cnt: c.cnt, tab: pTab(c.tab), ch: c.ch.no, inv: pInv(c.inv), k: 0 }
  // A checkpoint of the thief carries the key the projection gave it in
  // the thief's pool (tp); an honest one key 0.
  pure def pCp(c: Cp, tp: (int, int) -> M::Cp): M::Cp =
    val w = pCp0(c)
    if (c.f != 2) w else tp.keys().fold(w, (a, k) => if (M::wire(tp.get(k)) == M::wire(w)) tp.get(k) else a)
  // The thief's pool: the keys given before (tm), and the lowest free key of
  // its number for a checkpoint of the thief seen for the first time.
  pure def pTpool(fs: Set[Frame], tm: (int, int) -> M::Cp): (int, int) -> M::Cp =
    val cs = fs.filter(f => f.m.t == "Checkpoint" and f.m.cp.f == 2 and hv(f.m.cp.gen, f.m.cp.v) == M::rootVar(f.m.cp.gen)).map(f => pCp0(f.m.cp))
    cs.fold(tm, (t, w) =>
      if (t.keys().exists(k => M::wire(t.get(k)) == M::wire(w))) t
      else
        val free = M::TKEYS.filter(k => k._1 == w.no and t.get(k) == M::NOCP)
        val k = free.fold((0, 99), (a, x) => if (x._2 < a._2) x else a)
        if (k._1 == 0) t else t.set(k, { ...w, k: k._2 }))
  pure def pRc(r: Rc): M::Rc = { gen: r.gen, v: hv(r.gen, r.v), rk: if (hv(r.gen, r.v) == 2) ADV else nm(r.rk) }
  pure def pHp(h: Hp): M::Hp = { kind: h.kind, gen: h.gen, v: if (h.kind == "cp") hv(h.gen, h.v) else h.v }
  // a halt proof the membership model has: of two root change records, or
  // of two checkpoints of the honest line
  pure def honestHp(h: M::Hp): bool = h.kind == "rc" or h.v == M::rootVar(h.gen)
  // a node of the core on the adversary's line of its generation
  pure def onAdvLine(n: Node): bool = n.gen >= 2 and hv(n.gen, n.rv) == 2

  // The bus exists once the root device of generation 1 created it; before
  // that the projection is the membership model's initial state.
  def created: bool = history.exists(c => c.gen == 1 and c.no == 1)
  val FIRST: M::Cp = M::firstCp(1, 0, M::ROOT1)

  // ------------------------------------------------------------ nodes
  // The page of the membership model's table that holds slot s.
  pure def mPage(s: int): int = (s - 1) / PAGE
  // A node of the core holds the entry of slot s of target t: the core page
  // holding s is staged, or equal to that page of its own table.
  pure def holdsSlot(n: Node, t: Cp, s: int): bool =
    val pg = pageOf(t, (s - 1) / PAGE)
    n.pages.contains(pg) or pagesOf(n.cp).contains(pg)
  pure def pNode(d: str, n: Node, tp: (int, int) -> M::Cp): M::Node =
    val g = if (n.bus or n.cp.no > 0 or n.gen > 0) n.gen else 1
    val cp = if (n.cp.no == 0) M::genesis(g, hv(g, n.rv)) else pCp(n.cp, tp)
    // a halted node of the core may keep the checkpoint it was obtaining; it
    // never uses it again (a halted node takes no checkpoint and no page),
    // and the membership model drops it on the halt
    val tgt = if (n.obt.no > n.cp.no and not(isHalted(n))) pCp(n.obt, tp) else M::NOCP
    val stage = if (tgt == M::NOCP) Set()
      else M::pageNos(tgt).filter(k => M::pageOf(cp, k) != M::pageOf(tgt, k)
                                    and M::pageSlots(k).forall(s => s > n.obt.cnt or holdsSlot(n, n.obt, s)))
    val w: M::View = {
      gen: g, rv: hv(g, n.rv), cp: cp, tgt: tgt, stage: stage, own: pPp(n.own),
      cache: M::SLOTSET.mapBy(s => n.cache.fold(M::NOPP, (a, q) => if (q.no == s) pPp(q) else a)),
      halt: pHp(n.halt), rcp: Set(), rrc: Set(), rhp: Set(),
    }
    M::store(w)
  val M0: M::View = { gen: 1, rv: 0, cp: M::genesis(1, 0), tgt: M::NOCP, stage: Set(), own: M::NOPP, cache: M::NOCACHE,
                      halt: M::NOHP, rcp: Set(), rrc: Set(), rhp: Set() }

  // ------------------------------------------------------------ Roots
  // The Root of generation g in the core lives at its device while that
  // device holds g with the record of the Root.
  pure def liveRoot(d: str, n: Node, g: int): bool =
    n.bus and n.gen == g and n.rv >= 0 and n.rk == keyOf(d, n) and not(onAdvLine(n))
  pure def pRoot(d: str, n: Node): M::Root =
    { dev: nm(keyOf(d, n)), v: hv(n.gen, n.rv), on: true, no: n.rCp, last: n.rLast, cnt: n.rNext - 1, tab: pTab(n.rTab), inv: pInv(n.rInv),
      stop: n.rStop, lim: n.rLim, pno: n.rPf }
  def liveRoots: int -> M::Root =
    M::GENS.mapBy(g => DEVICES.fold(M::NOROOT, (a, d) => if (liveRoot(d, nodes.get(d), g)) pRoot(d, nodes.get(d)) else a))

  // ------------------------------------------------------------ projection
  pure def projOf(ns: str -> Node, hs: Set[Cp], rs: Set[Rc], fs: Set[Frame], made: bool,
                  rmem: int -> M::Root, hmem: Set[M::Hp], live: int -> M::Root, nmem: str -> M::Node,
                  tm: (int, int) -> M::Cp): MS =
    val tp = pTpool(fs, tm)
    val hist = M::HKEYS.mapBy(k =>
      if (k == (1, 1) and not(made)) FIRST
      else hs.fold(M::NOCP, (a, c) => if (c.gen == k._1 and c.no == k._2 and hv(c.gen, c.v) == M::rootVar(c.gen)) pCp0(c) else a))
    {
      nodes: M::DEVICES.mapBy(m =>
        val di = L_INST.get(m)
        val n = ns.get(di._1)
        if (not(made) and m == M::ROOT1) M::store({ ...M0, cp: FIRST, own: FIRST.tab.get(1).pp })
        // a node on the adversary's line is the membership node that took
        // the adversary's root change record and stays there: it accepts
        // nothing of that line (the membership model has none of it)
        else if (n.inc == di._2 and onAdvLine(n))
          val o = nmem.get(m)
          if (o.gen == n.gen and o.rv == 2) o else M::store(M::newGen(M::view(hist, tp, o), n.gen, 2))
        else if (n.inc == di._2) pNode(m, n, tp)
        else if (n.inc < di._2) M::store(M0)
        else nmem.get(m)),
      roots: M::GENS.mapBy(g =>
        if (not(made) and g == 1) M::firstRoot(1, 0, M::ROOT1)
        else if (live.get(g) != M::NOROOT) live.get(g)
        else rmem.get(g)),
      hist: hist,
      tpool: tp,
      rcs: rs.map(r => pRc(r)),
      hps: hmem.union(fs.filter(f => f.m.t == "HaltProof").map(f => pHp(f.m.hp)))
               .union(ns.keys().filter(d => isHalted(ns.get(d))).map(d => pHp(ns.get(d).halt))).filter(h => honestHp(h)),
    }

  var mPrev: MS
  var rootMem: int -> M::Root
  var hpMem: Set[M::Hp]
  // the last projection of each node: an instance the core replaced by a
  // new one keeps it (it takes no input any more)
  var nodeMem: str -> M::Node
  // the keys the projection gave to the thief's checkpoints
  var tMem: (int, int) -> M::Cp
  // diagnosis only: the projection two states back, so that a failing trace
  // shows both projected states of the failing step
  var mPrev2: MS
  // diagnosis only: the first failing pair of projected states (a list of at most one)
  var mBad: List[(MS, MS)]

  def proj: MS = projOf(nodes, history, rcs, net, created, rootMem, hpMem, liveRoots, nodeMem, tMem)

  // ------------------------------------------------- the membership step
  // Every step of the membership model from state x, as the successor state,
  // only those that violate none of its single-step properties.
  pure def mv(x: MS, d: str): M::View = M::view(x.hist, x.tpool, x.nodes.get(d))
  // commit of a reaction of node d (TRACK off): the successor, or none when
  // a single-step property breaks
  pure def mCommit(x: MS, d: str, o: M::Out): Set[MS] =
    val a = mv(x, d)
    if (M::stepProblems(a, o.n) != Set()) Set()
    else Set({ ...x, nodes: x.nodes.set(d, M::store(o.n)), hps: if (o.hp != M::NOHP) x.hps.union(Set(o.hp)) else x.hps })
  pure def mPool(x: MS): Set[M::Cp] =
    x.hist.keys().map(k => x.hist.get(k)).union(x.tpool.keys().map(k => x.tpool.get(k))).filter(c => c.f != 0)
  // the deliveries of node d by the kind of object (a checkpoint, a page, a
  // passport, a root change record, a halt proof)
  pure def mDelCp(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    val cps = mPool(x).filter(c => M::isIn(x.hist, x.tpool, c) and not(M::isForeign(x.nodes, x.roots, d, c)))
    cps.fold(Set(), (acc, c) =>
      val o = M::onCheckpoint(a, c)
      val missed = not(M::isHalted(a)) and c.gen == a.gen and c.v == a.rv and M::forkWithRule(a, c, true) and not(M::isHalted(o.n))
      if (missed) acc else acc.union(mCommit(x, d, o)))
  pure def mDelPage(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    mPool(x).fold(Set(), (acc, c) =>
      M::pageNos(c).fold(acc, (acc2, k) => acc2.union(mCommit(x, d, M::onPage(a, M::pageOf(c, k))))))
  pure def mDelPp(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    mPool(x).fold(Set(), (acc, c) =>
      M::SLOTSET.filter(s => c.tab.get(s).pp != M::NOPP).fold(acc, (acc2, s) => acc2.union(mCommit(x, d, M::onPassport(d, a, c.tab.get(s).pp)))))
  pure def mDelRc(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    x.rcs.fold(Set(), (acc, r) => acc.union(mCommit(x, d, M::onRootChange(a, r))))
  pure def mDelHp(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    x.hps.fold(Set(), (acc, h) => acc.union(mCommit(x, d, M::onHaltProof(a, h))))
  pure def mDeliveries(x: MS, d: str): Set[MS] =
    mDelCp(x, d).union(mDelPage(x, d)).union(mDelPp(x, d)).union(mDelRc(x, d)).union(mDelHp(x, d))
  pure def mRestart(x: MS, d: str): Set[MS] =
    val a = mv(x, d)
    val rt = x.roots.get(a.gen)
    val isRoot = rt.on and rt.dev == d and rt.v == a.rv
    val b = { ...a, tgt: M::NOCP, stage: Set(), cache: if (isRoot) a.cache else M::NOCACHE }
    if (M::stepProblems(a, { ...b, cache: a.cache }) != Set()) Set() else Set({ ...x, nodes: x.nodes.set(d, M::store(b)) })
  // rule 9: a signature of the Root of g
  pure def mIssue(x: MS, g: int, ch: int, e: M::Ent, inv: int): Set[MS] =
    val rt = x.roots.get(g)
    val tab = if (ch == 0) rt.tab else rt.tab.set(ch, e)
    val cnt = M::max(rt.cnt, ch)
    val no = rt.no + 1
    val c = { gen: g, v: rt.v, no: no, f: 1, pno: rt.last, pf: 1, cnt: cnt, tab: tab, ch: ch, inv: inv, k: 0 }
    val p = if (ch == 0 or e.st != 1) M::NOPP else e.pp
    val dn = mv(x, rt.dev)
    val dn2 = { ...dn, cp: c, tgt: M::NOCP, stage: Set(),
                own: if (p != M::NOPP and p.dev == rt.dev) p else dn.own,
                cache: M::pruned(if (p != M::NOPP and p.dev != rt.dev) dn.cache.set(p.slot, p) else dn.cache, c) }
    if (not(M::rootLive(x.nodes, rt, g)) or not(rt.last > 0 or (ch > 0 and e.st == 1 and e.pp.dev == rt.dev))
        or x.hist.get((g, no)) != M::NOCP or M::stepProblems(dn, dn2) != Set()) Set()
    else Set({ ...x, roots: x.roots.set(g, { ...rt, no: no, last: no, cnt: cnt, tab: tab, inv: inv }),
               nodes: x.nodes.set(rt.dev, M::store(dn2)), hist: x.hist.set((g, no), c) })
  pure def mRoot(x: MS, g: int): Set[MS] =
    val rt = x.roots.get(g)
    val s = rt.cnt + 1
    val admits = M::ALLDEV.fold(Set(), (acc, dev) =>
      if (s <= M::SLOTS and not(M::SLOTSET.exists(k => rt.tab.get(k).st == 1 and rt.tab.get(k).pp.dev == dev)))
        acc.union(mIssue(x, g, s, { st: 1, rights: 1, ver: 1, last: rt.no + 1, pp: { gen: g, v: rt.v, slot: s, ver: 1, dev: dev, perm: 0 } }, rt.inv))
      else acc)
    val changes = M::SLOTSET.fold(Set(), (acc, k) =>
      val e = rt.tab.get(k)
      val rights = if (e.st == 1 and e.ver < M::MAX_VER)
        mIssue(x, g, k, { st: 1, rights: 1, ver: e.ver + 1, last: rt.no + 1, pp: { ...e.pp, ver: e.ver + 1, perm: 0 } }, rt.inv) else Set()
      val revoke = if (e.st == 1 and e.pp.dev != rt.dev and e.ver < M::MAX_VER)
        mIssue(x, g, k, { ...e, st: 2, ver: e.ver + 1, last: rt.no + 1 }, rt.inv) else Set()
      acc.union(rights).union(revoke))
    val invite = mIssue(x, g, 0, M::NOENT, 1 - rt.inv)
    val burn = if (M::rootLive(x.nodes, rt, g))
      Set({ ...x, roots: x.roots.set(g, { ...rt, no: rt.no + 1 }) })
        .union(if (s <= M::SLOTS) Set({ ...x, roots: x.roots.set(g, { ...rt, no: rt.no + 1, cnt: s,
                                                                      tab: rt.tab.set(s, { ...M::NOENT, st: 2, ver: 1, last: rt.no + 1 }) }) }) else Set())
      else Set()
    admits.union(changes).union(invite).union(burn)
  // root change by the owner (variant 1), and a record of a stolen recovery key (variant 2)
  pure def mRootChange(x: MS, g: int, dev: str): Set[MS] =
    val r = { gen: g, v: 1, rk: dev }
    val a = mv(x, dev)
    val b = if (a.gen < g) M::newGen(a, g, 1) else a
    if (g < 2 or not(M::ROOTS.contains(dev)) or x.roots.get(g).on or not(a.gen < g) or x.rcs.exists(y => y.gen == g and y.v == 1)
        or M::stepProblems(a, b) != Set()) Set()
    else Set({ ...x, rcs: x.rcs.union(Set(r)), roots: x.roots.set(g, { ...M::NOROOT, dev: dev, v: 1, on: true }), nodes: x.nodes.set(dev, M::store(b)) })
  // rule 0: the Root of node d's generation meets a checkpoint of its own
  // chain above its last signed one (phase 1 stops it, phase 0 signs the
  // proof checkpoint and halts, phase 2 signs it without halting)
  pure def mRootForeign(x: MS, d: str, c: M::Cp, phase: int): Set[MS] =
    val n = mv(x, d)
    val g = n.gen
    val rt = x.roots.get(g)
    val l = if (rt.last == 0) M::genesis(g, rt.v) else x.hist.get((g, rt.last))
    val pn = M::max(c.no + 1, rt.no + 1)
    val p = { gen: g, v: rt.v, no: pn, f: 1, pno: rt.last, pf: 1, cnt: l.cnt, tab: l.tab, ch: 0, inv: l.inv, k: 0 }
    val signs = rt.pno == 0 and phase != 1 and not(M::isHalted(n))
    val rt2 = { ...rt, stop: true, lim: if (rt.stop) rt.lim else rt.last,
                no: if (signs) pn else rt.no, last: if (signs) pn else rt.last, pno: if (signs) pn else rt.pno }
    val n2 = if (signs) { ...n, cp: p, tgt: M::NOCP, stage: Set() } else n
    val halts = phase == 0 or rt.pno > 0
    val h = { kind: "cp", gen: g, v: rt.v }
    val n3 = if (halts and not(M::isHalted(n2))) { ...n2, halt: h, tgt: M::NOCP, stage: Set() } else n2
    if (not(M::isIn(x.hist, x.tpool, c)) or not(M::isForeign(x.nodes, x.roots, d, c)) or not(not(M::isHalted(n)) or rt.pno == 0)
        or M::stepProblems(n, n3) != Set() or (signs and x.hist.get((g, pn)) != M::NOCP)) Set()
    else Set({ ...x, roots: x.roots.set(g, rt2), hist: if (signs) x.hist.set((g, pn), p) else x.hist,
               nodes: x.nodes.set(d, M::store(n3)), hps: if (halts) x.hps.union(Set(h)) else x.hps })
  pure def mRootForeigns(x: MS): Set[MS] =
    M::DEVICES.fold(Set(), (acc, d) => mPool(x).fold(acc, (acc2, c) =>
      0.to(2).fold(acc2, (acc3, ph) => acc3.union(mRootForeign(x, d, c, ph)))))
  pure def mAdversary(x: MS): Set[MS] =
    M::GENS.filter(g => g >= 2).map(g => { ...x, rcs: x.rcs.union(Set({ gen: g, v: 2, rk: ADV })) })
      .union(M::GENS.filter(g => x.rcs.exists(y => y.gen == g and y.v == 1) and x.rcs.exists(y => y.gen == g and y.v == 2))
               .map(g => { ...x, hps: x.hps.union(Set({ kind: "rc", gen: g, v: 0 })) }))
  // The thief of the root key of generation THIEF_GEN (1) signs one
  // checkpoint into a free key of its pool: on a base it knows, with at most
  // one slot changed to any entry of the shape the membership model allows.
  pure def mThief(x: MS, y: MS): bool =
    val tg = M::THIEF_GEN
    val tv = M::rootVar(tg)
    val nk = M::TKEYS.filter(k => x.tpool.get(k) == M::NOCP and y.tpool.get(k) != M::NOCP)
    M::THIEF and x.roots.get(tg).on and y == { ...x, tpool: y.tpool } and nk.size() == 1
      and M::TKEYS.forall(k => nk.contains(k) or y.tpool.get(k) == x.tpool.get(k))
      and nk.forall(k =>
        val c = y.tpool.get(k)
        val bases = mPool(x).filter(b => b.gen == tg and b.v == tv).union(Set(M::genesis(tg, tv)))
        val e = if (c.ch == 0) M::NOENT else c.tab.get(c.ch)
        c.gen == tg and c.v == tv and c.f == 2 and c.k == k._2 and c.no == k._1 and 0 <= c.pno and c.pno < c.no
          and Set(1, 2).contains(c.pf) and 0 <= c.ch and c.ch <= M::SLOTS and Set(0, 1).contains(c.inv)
          and (c.ch == 0 or (Set(1, 2).contains(e.st) and M::RIGHTS.contains(e.rights) and 1 <= e.ver and e.ver <= M::MAX_VER
                             and 0 <= e.last and e.last <= M::MAX_NO
                             and e.pp == { gen: tg, v: tv, slot: c.ch, ver: e.ver, dev: e.pp.dev, perm: 0 } and M::ALLDEV.contains(e.pp.dev)))
          and bases.exists(b => c.cnt == M::max(b.cnt, c.ch) and M::SLOTSET.forall(s => s == c.ch or c.tab.get(s) == b.tab.get(s))))
  pure def mNext(x: MS): Set[MS] =
    M::DEVICES.fold(Set(), (acc, d) => acc.union(mDeliveries(x, d)).union(mRestart(x, d)))
      .union(M::GENS.fold(Set(), (acc, g) => acc.union(mRoot(x, g))))
      .union(M::GENS.fold(Set(), (acc, g) => M::ROOTS.fold(acc, (acc2, dev) => acc2.union(mRootChange(x, g, dev)))))
      .union(mAdversary(x))
      .union(mRootForeigns(x))

  // A step of the membership model or a stutter. A root change of the core
  // is one event that the membership model takes as two (the record, then
  // the first checkpoint with the Root's passport), so a root change may be
  // followed by one more step.
  pure def mStep(x: MS, y: MS): bool =
    x == y or mThief(x, y) or mNext(x).contains(y)
      or mNext(x).filter(z => z.rcs != x.rcs).exists(z => mNext(z).contains(y))

  // ------------------------------------------------------------ monitor
  val linkMembership = mStep(mPrev, proj)
  val linkLag = mStep(mPrev2, mPrev)
  // non-vacuity: a run reaches a second root change record of a generation
  // (both projections then differ)
  val witnessSecondRc = not(rcs.exists(r => r.v == 2))
  val linkInit = not(created) implies proj.roots.get(1) == M::firstRoot(1, 0, ROOT1)

  // diagnosis: what differs between the previous and the current projection
  val linkWhat = {
    nodes: M::DEVICES.filter(d => mPrev.nodes.get(d) != proj.nodes.get(d)),
    roots: M::GENS.filter(g => mPrev.roots.get(g) != proj.roots.get(g)),
    hist: M::HKEYS.filter(k => mPrev.hist.get(k) != proj.hist.get(k)),
    rcs: mPrev.rcs != proj.rcs, hps: mPrev.hps != proj.hps,
  }

  action linkInitAction = all {
    init,
    mPrev' = projOf(DEVICES.mapBy(d => initNode(d)), Set(), Set(), Set(), false, M::GENS.mapBy(g => M::NOROOT), Set(),
                    M::GENS.mapBy(g => M::NOROOT), M::DEVICES.mapBy(m => M::store(M0)), M::TKEYS.mapBy(k => M::NOCP)),
    mBad' = [],
    rootMem' = M::GENS.mapBy(g => M::NOROOT),
    hpMem' = Set(),
    nodeMem' = M::DEVICES.mapBy(m => M::store(M0)),
    tMem' = M::TKEYS.mapBy(k => M::NOCP),
    mPrev2' = projOf(DEVICES.mapBy(d => initNode(d)), Set(), Set(), Set(), false, M::GENS.mapBy(g => M::NOROOT), Set(),
                    M::GENS.mapBy(g => M::NOROOT), M::DEVICES.mapBy(m => M::store(M0)), M::TKEYS.mapBy(k => M::NOCP)),
  }
  // A step of the core given as an action (scenarios), with the auxiliary
  // variables of the link.
  action lk(a: bool): bool = all {
    a,
    mPrev' = proj,
    rootMem' = proj.roots,
    hpMem' = proj.hps,
    nodeMem' = proj.nodes,
    tMem' = proj.tpool,
    mPrev2' = mPrev,
    mBad' = if (mBad == [] and not(mStep(mPrev, proj))) [(mPrev, proj)] else mBad,
  }
  val linkOk = linkMembership

  // ---------------------------------------------- step 2: one-step obligations
  // Branch Passport of the core (a passport frame on the network reaches
  // its honest receiver): the projected step is a stutter or the membership
  // model's delivery of that passport (deliverPp) to the node of the
  // receiver's instance. The witness is the frame itself. The obligations
  // run from link_obl_membership.qnt (make_link_obligations.py).
  pure def mByPp(x: MS, m: str, p: M::Pp): Set[MS] =
    if (mPool(x).exists(c => M::SLOTSET.exists(s => c.tab.get(s).pp == p and p != M::NOPP)))
      mCommit(x, m, M::onPassport(m, mv(x, m), p))
    else Set()
  pure def oblPp(x: MS, y: MS, fs: Set[Frame]): bool =
    x == y or fs.filter(f => f.m.t == "Passport" and DEVICES.contains(f.dst)).exists(f =>
      M::DEVICES.filter(m => L_INST.get(m)._1 == f.dst).exists(m => mByPp(x, m, pPp(f.m.pp)).contains(y)))
  // The obligations of the branches are written out per branch by
  // make_link_obligations.py: a frame of kind K (delivered, sent by the
  // adversary, or sent with a copied key) is a delivery of an object of that
  // kind, and a checkpoint at the root device may also be rule 0; a host
  // fault while a frame is taken may also restart the node (a power loss
  // keeps only what was persisted).
  // the owner's root change: the record, then possibly the first checkpoint
  // of the new Root
  pure def oblOpRootChange(x: MS, y: MS): bool =
    x == y or M::GENS.exists(g => M::ROOTS.exists(dev =>
      mRootChange(x, g, dev).exists(z => z == y or mRoot(z, g).contains(y))))
  // a key result at the root device: a signature of the Root (issue, burn,
  // invitation) or rule 0
  pure def oblKeyResult(x: MS, y: MS): bool =
    x == y or M::GENS.exists(g => mRoot(x, g).contains(y)) or mRootForeigns(x).contains(y)
  pure def oblStart(x: MS, y: MS): bool = x == y or M::DEVICES.exists(d => mRestart(x, d).contains(y))
  pure def oblThief(x: MS, y: MS): bool = x == y or mThief(x, y)
  action linkStep = all {
    step,
    mPrev' = proj,
    rootMem' = proj.roots,
    hpMem' = proj.hps,
    nodeMem' = proj.nodes,
    tMem' = proj.tpool,
    mPrev2' = mPrev,
    mBad' = if (mBad == [] and not(mStep(mPrev, proj))) [(mPrev, proj)] else mBad,
  }
}
