// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Link of the core model to the enrollment model (gate G0, step 1).
//
// `proj` maps a state of the core to a state of the enrollment model, and
// the monitor `linkEnrollment` checks every step of the core: the pair of
// projected states is a stutter or one step of the enrollment model, with
// no single-step property of the enrollment model violated by it. The
// enrollment model writes its steps as actions over its own variables, so
// this module restates each step as a function of a state (`eNext`); the
// test module `enr_self` checks that every step of the enrollment model
// itself is accepted by that restatement.
//
// The core model is not changed. This module runs the core's `init` and
// `step` and keeps auxiliary variables of its own:
// - `ePrev`: the projection of the previous state;
// - `ropPrev`: the operation the root device had in progress in the
//   previous state (an admission is decided when the owner gives it and
//   signed in the next event; the passport's ghosts come from it).
//
// What the projection abstracts:
// - Joiners are device instances of the core (L_JNAME); the acceptors are
//   roles: the root device of the current generation is `r`, a device whose
//   key the adversary copied is `c`, any other device is `a`.
// - The Root's generation and sealing epoch are those of the node of the
//   root device of the highest generation (1 and 1 before the bus exists).
// - Names and the presence key: the core carries no name, so a request and
//   a passport project to the name of their key; the core's presence flag
//   projects to the key's own presence key (every joiner has one).
// - Passports: those the honest Roots issued in the current generation to a
//   key that waited in the root device's queue (a reissue to a member of
//   the previous generation is a membership step and is not projected).
// - The ghosts of an introduction key (kind, device, generation, used,
//   withdrawn) are kept from the previous projection; the core forgets
//   them once the introduction ends.
module lenr {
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
  // the enrollment model's own
  const E_QJ: int
  const E_MAX_EP: int
  // Joiners: each instance (device, incarnation) of the core that may enroll
  // is a joiner of its own; L_JINST is the inverse of L_JNAME.
  const L_JNAME: (str, int) -> str
  const L_JINST: str -> (str, int)
  const L_JOINERS: Set[str]

  import core(DEVICES = L_DEVICES, REINST = L_DEVICES, ADV = L_ADV, ROOT1 = L_ROOT1, ROOTS = L_ROOTS, COPIED = L_COPIED, MAX_GEN = L_MAX_GEN, MAX_PP = L_MAX_PP,
              MAX_CP = L_MAX_CP, PAGE = L_PAGE, STAGE = L_STAGE, THIEF = L_THIEF, ORDER = L_ORDER, MAX_INC = L_MAX_INC, MAX_EP = L_MAX_EP,
              KEEP_EP = L_KEEP_EP, CACHE = L_CACHE, MAX_IK = L_MAX_IK, CHSRC = L_CHSRC, MAX_KG = L_MAX_KG, MAX_NO = L_MAX_NO,
              MAX_DEPTH = L_MAX_DEPTH, CALLT = L_CALLT, CMDRS = L_CMDRS, MAX_N = L_MAX_N, QM = L_QM, QB = L_QB, MAX_CH = L_MAX_CH,
              SUITES = L_SUITES, MUTANT = L_MUTANT, TRACK = false).* from "./core"

  import enrollment(JOINERS = L_JOINERS, PRESENCE = L_JOINERS, MAX_IK = L_MAX_IK, MAX_GEN = L_MAX_GEN, MAX_EP = E_MAX_EP, KEEP_EP = L_KEEP_EP,
                    QJ = E_QJ, MUTANT = "none") as E from "../enrollment/enrollment"

  // ------------------------------------------------------------ the state
  type ES = {
    gen: int, ep: int, ikNext: int, iks: int -> E::Ik, codeAt: (int, str) -> int, dv: str -> E::Dev,
    sent: (str, int, int, int) -> bool, rq: (int, str, str) -> E::Q, pp: str -> E::Pp,
  }

  val E0: ES = {
    gen: 1, ep: 1, ikNext: 0, iks: E::IKS.mapBy(i => E::NOIK), codeAt: E::CAK.mapBy(x => 0),
    dv: L_JOINERS.mapBy(d => E::NODEV), sent: E::SNT.mapBy(x => false), rq: E::RQK.mapBy(x => E::NOQ),
    pp: E::KEYS.mapBy(k => E::NOPP),
  }

  // ------------------------------------------------- the enrollment step
  // Each step of the enrollment model as a function of a state: the set of
  // states it leads to (empty when its guard fails or it would violate one
  // of the model's single-step properties).
  pure def lostOk(x: ES, d2: str -> E::Dev, ends: Set[str]): bool =
    L_JOINERS.forall(j => x.dv.get(j).ik == 0 or d2.get(j).ik == x.dv.get(j).ik or ends.contains(j))
  pure def introSig(x: ES, r: E::Req, honest: bool): bool = honest or x.iks.get(r.ik).adv
  pure def accOk(x: ES, acc: str, r: E::Req, honest: bool): bool =
    acc == E::BAD or and {
      r.gen == x.gen, introSig(x, r, honest),
      val k = x.iks.get(r.ik)
      if (k.kind == "inv") k.gen == x.gen and (acc != "r" or k.open)
      else k.kind == "code" and x.codeAt.get((r.ik, acc)) == x.gen and not(x.pp.get(k.dev).on),
    }
  pure def rootOk(x: ES, r: E::Req, honest: bool): bool =
    r.gen == x.gen and r.ep == x.ep and introSig(x, r, honest) and E::devSig(r, honest) and not(x.pp.get(r.key).on)
  pure def mineOf(x: ES, acc: str, key: (int, str, str)): Set[(int, str, str)] =
    E::RQK.filter(z => z != key and z._3 == acc and x.rq.get(z).on)
  pure def fullFor(x: ES, acc: str, key: (int, str, str)): bool = mineOf(x, acc, key).size() >= E_QJ
  pure def fwdQ(x: ES, acc: str, r: E::Req, ev: (int, str, str)): (int, str, str) -> E::Q =
    val key = (r.ik, r.key, acc)
    val q2 = x.rq.set(key, { on: true, pres: r.pres, name: r.name })
    if (not(fullFor(x, acc, key))) q2 else q2.set(ev, E::NOQ)
  pure def evOk(x: ES, acc: str, key: (int, str, str), ev: (int, str, str)): bool =
    not(fullFor(x, acc, key)) or (x.rq.get(ev).on and ev != key and mineOf(x, acc, key).contains(ev))

  pure def eMakeCode(x: ES, d: str): Set[ES] =
    val i = x.ikNext + 1
    if (not(x.dv.get(d).mem) and x.ikNext < L_MAX_IK)
      Set({ ...x, ikNext: i, iks: x.iks.set(i, { ...E::NOIK, kind: "code", dev: d }), dv: x.dv.set(d, { ...E::NODEV, ik: i }) })
    else Set()
  pure def eGiveCode(x: ES, i: int, acc: str): Set[ES] =
    if (x.iks.get(i).kind != "code") Set()
    else if (acc == E::BAD) Set({ ...x, iks: x.iks.setBy(i, k => { ...k, adv: true }) })
    else Set({ ...x, codeAt: x.codeAt.set((i, acc), x.gen) })
  pure def eDropCode(x: ES, i: int, acc: str): Set[ES] =
    if (x.codeAt.get((i, acc)) != 0) Set({ ...x, codeAt: x.codeAt.set((i, acc), 0) }) else Set()
  pure def eInvite(x: ES): Set[ES] =
    val i = x.ikNext + 1
    if (x.ikNext < L_MAX_IK) Set({ ...x, ikNext: i, iks: x.iks.set(i, { ...E::NOIK, kind: "inv", gen: x.gen, open: true }) }) else Set()
  pure def ePlaceInv(x: ES, i: int, d: str): Set[ES] =
    if (x.iks.get(i).kind == "inv" and x.iks.get(i).dev == "" and not(x.dv.get(d).mem))
      val d2 = x.dv.set(d, { ...E::NODEV, ik: i, gen: x.iks.get(i).gen })
      if (lostOk(x, d2, Set(d))) Set({ ...x, iks: x.iks.setBy(i, k => { ...k, dev: d }), dv: d2 }) else Set()
    else Set()
  pure def eCancelInv(x: ES, i: int): Set[ES] =
    if (x.iks.get(i).open) Set({ ...x, iks: x.iks.setBy(i, k => { ...k, open: false, wd: true }) }) else Set()
  pure def eSteal(x: ES, i: int): Set[ES] =
    if (x.iks.get(i).kind != "" and not(x.iks.get(i).adv)) Set({ ...x, iks: x.iks.setBy(i, k => { ...k, adv: true }) }) else Set()
  pure def eKeep(x: ES, d2: str -> E::Dev, ends: Set[str]): Set[ES] = if (lostOk(x, d2, ends)) Set({ ...x, dv: d2 }) else Set()
  pure def eHello(x: ES, d: str, g: int, fromAdv: bool): Set[ES] =
    val v = x.dv.get(d)
    if (v.ik != 0 and x.iks.get(v.ik).kind == "code" and v.gen == 0 and
        (if (fromAdv) x.iks.get(v.ik).adv
         else ((g == x.gen and x.codeAt.get((v.ik, "r")) != 0) or (g <= x.gen and x.codeAt.get((v.ik, "a")) != 0))))
      eKeep(x, x.dv.set(d, E::onHello(v, g)), Set())
    else Set()
  pure def eClaim(x: ES, d: str, e: int): Set[ES] =
    val v = x.dv.get(d)
    if (v.ik != 0 and v.gen == x.gen and 1 <= e and e <= x.ep) eKeep(x, x.dv.set(d, E::onClaim(v, e)), Set()) else Set()
  pure def eCloseRc(x: ES, d: str): Set[ES] =
    val v = x.dv.get(d)
    if (v.ik != 0 and v.gen > 0 and v.gen < x.gen) eKeep(x, x.dv.set(d, E::NODEV), Set(d)) else Set()
  pure def eSendReq(x: ES, d: str): Set[ES] =
    val v = x.dv.get(d)
    if (v.ik != 0 and v.gen > 0 and v.ep > 0) Set({ ...x, sent: x.sent.set((d, v.ik, v.gen, v.ep), true) }) else Set()
  pure def eCancelIntro(x: ES, d: str): Set[ES] =
    if (x.dv.get(d).ik != 0) eKeep(x, x.dv.set(d, E::NODEV), Set(d)) else Set()
  pure def eRestart(x: ES, d: str): Set[ES] =
    val v = x.dv.get(d)
    val isCode = x.iks.get(v.ik).kind == "code"
    val y = if (isCode) E::NODEV else { ...v, ep: 0 }
    if (v.ik != 0) eKeep(x, x.dv.set(d, y), if (isCode) Set(d) else Set()) else Set()
  pure def eDeliverPp(x: ES, d: str): Set[ES] =
    val v = x.dv.get(d)
    if (x.pp.get(d).on and not(v.mem) and v.ik != 0 and v.gen == x.gen) eKeep(x, x.dv.set(d, E::onPassport(v)), Set(d)) else Set()
  // A request through acceptor `acc`: accepted into the queue or dropped by
  // the root device. An honest acceptor forwards only what its checks
  // allow (acceptorChecks); the root device keeps a request only sealed to
  // its current epoch (sealedToCurrent, inside rootOk); a member's requests
  // evict only its own (ownEvict, inside evOk).
  pure def eForward(x: ES, acc: str, r: E::Req, honest: bool, ev: (int, str, str)): Set[ES] =
    val key = (r.ik, r.key, acc)
    if (not(E::IKS.contains(r.ik)) or not(accOk(x, acc, r, honest))) Set()
    else if (rootOk(x, r, honest)) (if (evOk(x, acc, key, ev)) Set({ ...x, rq: fwdQ(x, acc, r, ev) }) else Set())
    else Set(x)
  pure def admitQ(x: ES, i: int, k: str, a: str): (int, str, str) -> E::Q =
    E::RQK.mapBy(z => if (z == (i, k, a) or z._2 == k) E::NOQ else x.rq.get(z))
  pure def eAdmit(x: ES, i: int, k: str, a: str, fp: str): Set[ES] =
    val q = x.rq.get((i, k, a))
    val ik = x.iks.get(i)
    val asInv = E::asInvOf(ik, x.gen)
    val bad = (not(asInv) and fp != k) or (L_JOINERS.contains(k) and (q.pres != E::presOf(k) or q.name != k))
      or (asInv and ik.used) or (asInv and ik.wd) or (asInv and ik.gen != x.gen) or x.pp.get(k).on
    if (q.on and (asInv or fp == k) and not(x.pp.get(k).on) and not(bad))
      Set({ ...x, iks: if (asInv) x.iks.set(i, { ...ik, open: false, used: true }) else x.iks, rq: admitQ(x, i, k, a),
            pp: x.pp.set(k, { on: true, pres: q.pres, name: q.name, ik: i, inv: asInv, fp: if (asInv) "" else fp, via: "root" }) })
    else Set()
  pure def eDecline(x: ES, i: int, k: str, a: str): Set[ES] =
    if (x.rq.get((i, k, a)).on) Set({ ...x, rq: x.rq.set((i, k, a), E::NOQ) }) else Set()
  pure def eRootChange(x: ES): Set[ES] =
    if (x.gen < L_MAX_GEN)
      Set({ ...x, gen: x.gen + 1, iks: E::IKS.mapBy(i => { ...x.iks.get(i), open: false }), codeAt: E::CAK.mapBy(z => 0),
            rq: E::RQK.mapBy(z => E::NOQ), pp: E::KEYS.mapBy(k => E::NOPP) })
    else Set()
  pure def eRotate(x: ES): Set[ES] = if (x.ep < E_MAX_EP) Set({ ...x, ep: x.ep + 1 }) else Set()

  // One step of the enrollment model from x to y. The forward and admit
  // steps take their choices from what changed between x and y.
  pure def eNext(x: ES, y: ES): bool =
    val J = L_JOINERS
    or {
      J.exists(d => eMakeCode(x, d).contains(y)),
      E::IKS.exists(i => E::ACCS.exists(a => eGiveCode(x, i, a).contains(y))),
      E::CAK.exists(z => eDropCode(x, z._1, z._2).contains(y)),
      eInvite(x).contains(y),
      E::IKS.exists(i => J.exists(d => ePlaceInv(x, i, d).contains(y))),
      E::IKS.exists(i => eCancelInv(x, i).contains(y)),
      E::IKS.exists(i => eSteal(x, i).contains(y)),
      J.exists(d => E::GENS.exists(g => Set(false, true).exists(a => eHello(x, d, g, a).contains(y)))),
      J.exists(d => E::EPS.exists(e => eClaim(x, d, e).contains(y))),
      J.exists(d => eCloseRc(x, d).contains(y)),
      J.exists(d => eSendReq(x, d).contains(y)),
      J.exists(d => eCancelIntro(x, d).contains(y)),
      J.exists(d => eRestart(x, d).contains(y)),
      J.exists(d => eDeliverPp(x, d).contains(y)),
      // forward: the entry that changed names the request
      E::RQK.filter(z => y.rq.get(z).on and y.rq.get(z) != x.rq.get(z)).exists(z =>
        Set(true, false).exists(h => {
          val r = { key: z._2, ik: z._1, gen: x.gen, ep: x.ep, pres: y.rq.get(z).pres, name: y.rq.get(z).name }
          (h implies (J.contains(z._2) and x.sent.get((z._2, z._1, x.gen, x.ep)) and r.pres == E::presOf(z._2) and r.name == z._2))
            and E::RQK.exists(ev => eForward(x, z._3, r, h, ev).contains(y))
        })),
      // admit: the key that got a passport names the request
      E::KEYS.filter(k => y.pp.get(k).on and not(x.pp.get(k).on)).exists(k =>
        E::RQK.filter(z => z._2 == k and x.rq.get(z).on).exists(z => J.exists(fp => eAdmit(x, z._1, k, z._3, fp).contains(y)))),
      E::RQK.exists(z => eDecline(x, z._1, z._2, z._3).contains(y)),
      eRootChange(x).contains(y),
      eRotate(x).contains(y),
    }
  // Several codes held by one acceptor may expire in the same core event,
  // each at its own second idle reset (B.11 rule 3): a sequence of drop
  // steps, which leaves everything else unchanged.
  pure def eDrops(x: ES, y: ES): bool =
    { ...x, codeAt: y.codeAt } == y and E::CAK.forall(z => y.codeAt.get(z) == x.codeAt.get(z) or y.codeAt.get(z) == 0)
  pure def eStep(x: ES, y: ES): bool = x == y or eNext(x, y) or eDrops(x, y)

  // ------------------------------------------------------------ the projection
  // the root device of the highest generation
  pure def rootDevs(ns: str -> Node): Set[str] = DEVICES.filter(d => isRootDev(d, ns.get(d)))
  pure def topRoot(ns: str -> Node): str =
    rootDevs(ns).fold("", (a, d) => if (a == "" or ns.get(d).gen > ns.get(a).gen) d else a)
  // the acceptor role of a device key
  pure def role(ns: str -> Node, k: Key): str =
    if (COPIED.contains(k.dev)) E::BAD else if (k.dev == topRoot(ns)) "r" else "a"
  pure def kname(k: Key): str =
    if (k.dev == ADV) E::ADV else if (L_JNAME.keys().contains((k.dev, k.inc))) L_JNAME.get((k.dev, k.inc)) else ""
  pure def presName(k: Key, pres: bool): str = if (pres) kname(k) else "none"

  // The introduction keys made so far. The core draws a number for every
  // attempt (a refused operation spends one, an invitation's is drawn when
  // the owner gives it and made when the root key signs), the enrollment
  // model numbers only the keys it makes, in the order they are made; the
  // projection numbers the keys made in that order (a map from the core's
  // number to the model's).
  pure def madeOf(ns: str -> Node, hist: Set[Cp], mm: int -> int, g: int): int -> int =
    // an invitation of a generation below the Root's (signed by a Root that
    // has not learned the root change) is outside the enrollment model
    val now = DEVICES.filter(d => ns.get(d).intro.kind == "code" or (ns.get(d).intro.kind == "inv" and ns.get(d).intro.gen >= g))
                     .map(d => ns.get(d).intro.ik)
      .union(DEVICES.fold(Set(), (acc, d) => acc.union(ns.get(d).codes).union(if (ns.get(d).cp.gen >= g) ns.get(d).cp.inv else Set())))
      .union(hist.filter(c => c.gen >= g).fold(Set(), (acc, c) => acc.union(c.inv)))
      .filter(i => i > 0 and not(mm.keys().contains(i)))
    now.fold(mm, (acc, i) => acc.put(i, acc.keys().size() + 1))
  // the Root's generation: that of the root device of the highest
  // generation; it never goes down (a new instance of the root device, or a
  // lagging device, does not move it)
  pure def genOf(ns: str -> Node, prevGen: int): int =
    val rd = topRoot(ns)
    if (rd != "" and ns.get(rd).gen > prevGen) ns.get(rd).gen else prevGen
  pure def rankIn(mm: int -> int, i: int): int = if (mm.keys().contains(i)) mm.get(i) else 0

  pure def projOf(ns: str -> Node, frames: Set[Frame], hist: Set[Cp], made: int -> int, advKeys: Set[int], iss: Set[Pp], prev: ES, ropP: Op, repP: (str, int)): ES =
    val rd = topRoot(ns)
    val rn = if (rd == "") ns.get(ROOT1) else ns.get(rd)
    val g = genOf(ns, prev.gen)
    // OPEN (E6): the core gives each root device its own sealing epoch, the
    // enrollment model one epoch across root changes; the projection moves
    // the epoch when the same root device rotates its key
    val e = if (rd == repP._1 and rn.ep > repP._2) prev.ep + (rn.ep - repP._2) else prev.ep
    val lastInv = hist.filter(c => c.gen == g).fold({ no: 0, inv: Set() }, (a, c) => if (c.no > a.no) { no: c.no, inv: c.inv } else a).inv
    // the core number of the projected key p (0 if none)
    val cn = E::IKS.mapBy(p => made.keys().filter(i => made.get(i) == p).fold(0, (a, i) => i))
    // a joiner's node, while it is that instance
    val jn = L_JOINERS.mapBy(j => ns.get(L_JINST.get(j)._1))
    val live = L_JOINERS.filter(j => jn.get(j).inc == L_JINST.get(j)._2)
    // introduction keys
    val iks = E::IKS.mapBy(q => {
      val i = cn.get(q)
      val p = prev.iks.get(q)
      val codeAt = L_JOINERS.filter(j => live.contains(j) and jn.get(j).intro.kind == "code" and jn.get(j).intro.ik == i)
      val invAt = L_JOINERS.filter(j => live.contains(j) and jn.get(j).intro.kind == "inv" and jn.get(j).intro.ik == i)
      // open: listed in the Root's last signed checkpoint of the generation
      val opened = lastInv.contains(i)
      val kind = if (p.kind != "") p.kind else if (codeAt != Set()) "code" else if (opened or invAt != Set()) "inv" else ""
      if (i == 0 or kind == "") E::NOIK
      else {
        kind: kind,
        dev: if (p.dev != "") p.dev else if (codeAt != Set()) codeAt.fold("", (a, j) => j) else if (invAt != Set()) invAt.fold("", (a, j) => j) else "",
        gen: if (kind == "inv" and p.kind == "") g else p.gen,
        open: kind == "inv" and opened,
        used: p.used, wd: p.wd, adv: advKeys.contains(i),
      }
    })
    // passports of the current generation that came through the queue
    val rik = rankIn(made, ropP.ik)
    val pp = E::KEYS.mapBy(k => {
      val has = iss.exists(x => x.gen == g and kname(x.key) == k)
      val p = prev.pp.get(k)
      if (not(has)) E::NOPP
      else if (p.on and prev.gen == g) p
      else if (ropP.kind == "admit" and kname(ropP.key) == k and rik != 0) {
        val asInv = E::asInvOf(prev.iks.get(rik), g)
        { on: true, pres: presName(ropP.key, ropP.pres), name: k, ik: rik, inv: asInv,
          // the key whose fingerprint the owner gave (the core's ghost fp)
          fp: if (asInv) "" else kname(ropP.fp), via: "root" }
      }
      else E::NOPP
    })
    // an admission under an open invitation uses it up; an invitation that
    // leaves the open set otherwise was withdrawn
    val iks2 = E::IKS.mapBy(q => {
      val k = iks.get(q)
      val usedNow = E::KEYS.exists(x => pp.get(x).on and not(prev.pp.get(x).on) and pp.get(x).ik == q and pp.get(x).inv)
      val wdNow = prev.iks.get(q).open and not(k.open) and not(usedNow) and prev.gen == g
      { ...k, used: k.used or usedNow, wd: k.wd or wdNow }
    })
    {
      gen: g, ep: e, ikNext: made.keys().size(), iks: iks2,
      codeAt: E::CAK.mapBy(z =>
        if (cn.get(z._1) != 0 and DEVICES.exists(d => ns.get(d).bus and ns.get(d).gen == g and role(ns, keyOf(d, ns.get(d))) == z._2
                                                     and ns.get(d).codes.contains(cn.get(z._1)))) g
        else 0),
      dv: L_JOINERS.mapBy(j => {
        val n = jn.get(j)
        if (not(live.contains(j))) { ...E::NODEV, mem: prev.dv.get(j).mem }
        // a member by its own passport through an introduction; a device
        // that has a bus another way (it created it, or a root change) is
        // outside the enrollment model
        else if (n.bus) { ...E::NODEV, mem: prev.dv.get(j).mem or (prev.dv.get(j).ik != 0 and pp.get(j).on) }
        else if ((n.intro.kind != "code" and n.intro.kind != "inv") or rankIn(made, n.intro.ik) == 0) E::NODEV
        else {
          val lg = if (n.intro.kind == "inv" or n.intro.learned) n.intro.gen else 0
          val cl = n.claims.filter(c => c.key.dev == n.rk.dev and c.gen == n.intro.gen)
          { ik: rankIn(made, n.intro.ik), gen: lg, ep: if (lg == 0) 0 else cl.fold(0, (a, c) => if (c.ep > a) c.ep else a), mem: false }
        }
      }),
      sent: E::SNT.mapBy(z => cn.get(z._2) != 0 and frames.exists(f => f.m.t == "IntroRequest" and DEVICES.contains(f.src) and f.m.ir.key.dev != ADV
                                            and kname(f.m.ir.key) == z._1 and f.m.ir.ik == cn.get(z._2) and f.m.ir.gen == z._3 and f.m.ir.ep == z._4)),
      rq: E::RQK.mapBy(z => {
        val js = if (rd == "" or cn.get(z._1) == 0) Set()
                 else rn.jq.filter(jr => jr.req.ik == cn.get(z._1) and kname(jr.req.key) == z._2 and role(ns, jr.acc) == z._3)
        js.fold(E::NOQ, (a, jr) => { on: true, pres: presName(jr.req.key, jr.req.pres), name: z._2 })
      }),
      pp: pp,
    }

  // ------------------------------------------------------------ the monitor
  var ePrev: ES
  var ropPrev: Op
  var ePrev2: ES
  var madeMem: int -> int
  def made: int -> int = madeOf(nodes, history, madeMem, genOf(nodes, ePrev.gen))
  var repPrev: (str, int)
  def proj: ES = projOf(nodes, net, history, made, advIk, issued, ePrev, ropPrev, repPrev)
  pure def repOf(ns: str -> Node): (str, int) = { val rd = topRoot(ns) (rd, if (rd == "") ns.get(ROOT1).ep else ns.get(rd).ep) }
  val linkEnrollment = eStep(ePrev, proj)
  // the same check one step later, with both projections in variables (for diagnosis)
  val linkEnrLag = eStep(ePrev2, ePrev)
  pure def rootOp(ns: str -> Node): Op = { val rd = topRoot(ns) if (rd == "") NOOP else ns.get(rd).rop }

  action linkInitAction = all { init, ePrev' = E0, ropPrev' = NOOP, ePrev2' = E0, madeMem' = Map(), repPrev' = ("", 1) }
  action linkStep = all { step, ePrev' = proj, ropPrev' = rootOp(nodes), ePrev2' = ePrev, madeMem' = made, repPrev' = repOf(nodes) }
  action lk(a: bool): bool = all { a, ePrev' = proj, ropPrev' = rootOp(nodes), ePrev2' = ePrev, madeMem' = made, repPrev' = repOf(nodes) }

  // ------------------------------------------------------------ scenarios
  // Scenario helper: deliver an introduction request for code ik.
  action deliverIr(src: str, dst: str, ik: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "IntroRequest" and f.m.ir.ik == ik)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "IntroRequest", peer: src, m: f.m }) }
  }
  // Scenario helper: deliver a checkpoint that lists invitation ik.
  action deliverCpInv(src: str, dst: str, ik: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Checkpoint" and f.m.cp.inv.contains(ik))
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Checkpoint", peer: src, m: f.m }) }
  }
  val I = NOIN
  val ok = linkEnrollment
  // A device is introduced by a pairing code read by the root device and
  // admitted with its fingerprint.
  run pairingTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "a", "LinkInit"))).expect(ok)
      .then(lk(deliver("a", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "a", "IntroHello"))).expect(ok)
      .then(lk(deliver("r", "a", "BusKeys"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "a", "SealClaim"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("a", "r", "IntroRequest"))).expect(ok)
      .expect(proj.rq.get((1, "a1", "r")).on)
      .then(lk(takeWith("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }, ikNext, rcs, named.union(Set({ dev: "a", inc: 1, s: 1 }))))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .expect(proj.pp.get("a1").on)
      .then(lk(deliver("r", "a", "Checkpoint"))).expect(ok)
      .then(lk(deliverPage("a", "r", "Get", 0))).expect(ok)
      .then(lk(deliverPage("a", "r", "Get", 1))).expect(ok)
      .then(lk(deliverPage("r", "a", "Page", 0))).expect(ok)
      .then(lk(deliverPage("r", "a", "Page", 1))).expect(ok)
      .then(lk(deliver("r", "a", "Passport"))).expect(ok)
      .expect(proj.dv.get("a1").mem)

  // E2: the root device refuses a request sealed to a sealing epoch whose
  // key it no longer holds.
  run oldEpochTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "a", "LinkInit"))).expect(ok)
      .then(lk(deliver("a", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "a", "IntroHello"))).expect(ok)
      .then(lk(deliver("r", "a", "BusKeys"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "a", "SealClaim"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "TimeRotate" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "TimeRotate" }))).expect(ok)
      .expect(nodes.get("r").ep == 3)
      .then(lk(deliver("a", "r", "IntroRequest"))).expect(ok)
      .expect(nodes.get("r").jq == Set())

  // A device is introduced by an invitation of the root device and admitted
  // without a fingerprint.
  run inviteTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .expect(proj.iks.get(1).open)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "takeInvite", ik: 1, v: 10, s: 1 }))).expect(ok)
      .expect(proj.dv.get("a1").ik == 1)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "a", "LinkInit"))).expect(ok)
      .then(lk(deliver("a", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "a", "BusKeys"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "a", "SealClaim"))).expect(ok)
      .expect(proj.dv.get("a1").ep == 1)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("a", "r", "IntroRequest"))).expect(ok)
      .expect(proj.rq.get((1, "a1", "r")).on)
      .then(lk(takeWith("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "b", inc: 1, s: 1 }, rights: FULL }, ikNext, rcs, named.union(Set(nodes.get("r").jq.fold(NOJR, (a, j) => j).req.key))))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .expect(proj.pp.get("a1").on and proj.pp.get("a1").inv and proj.iks.get(1).used)
      .then(lk(deliver("r", "a", "Checkpoint"))).expect(ok)
      .then(lk(deliverPage("a", "r", "Get", 0))).expect(ok)
      .then(lk(deliverPage("a", "r", "Get", 1))).expect(ok)
      .then(lk(deliverPage("r", "a", "Page", 0))).expect(ok)
      .then(lk(deliverPage("r", "a", "Page", 1))).expect(ok)
      .then(lk(deliver("r", "a", "Passport"))).expect(ok)
      .expect(proj.dv.get("a1").mem)

  // E1: the same introduction request reaches the Root through two
  // acceptors, the root device itself and the member a; the Root keeps one
  // entry per acceptor, as the enrollment model does.
  run sharedQueueTest =
    pairingTest
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .then(lk(deliverCpInv("r", "a", 2))).expect(ok)
      .expect(nodes.get("a").cp.inv.contains(2))
      .then(lk(deliverHello("r", "a"))).expect(ok)
      .then(lk(deliverGetKey("a", "r", "r"))).expect(ok)
      .then(lk(deliverPp("r", "a", "r"))).expect(ok)
      .then(lk(deliverHello("r", "a"))).expect(ok)
      .then(lk(deliverHello("a", "r"))).expect(ok)
      .expect(nodes.get("a").links.get("r").done and nodes.get("r").links.get("a").done)
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "takeInvite", ik: 2, v: 10, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))).expect(ok)
      .then(lk(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "b", "LinkInit"))).expect(ok)
      .then(lk(deliver("b", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "b", "BusKeys"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "b", "SealClaim"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("b", "r", "IntroRequest"))).expect(ok)
      .expect(nodes.get("r").jq.exists(j => j.req.key.dev == "b" and j.acc.dev == "r"))
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))).expect(ok)
      .then(lk(take("b", { ...I, row: "LinkUp", peer: "a", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("a", "b", "LinkInit"))).expect(ok)
      .then(lk(deliver("b", "a", "LinkReply"))).expect(ok)
      .then(lk(deliver("b", "a", "IntroRequest"))).expect(ok)
      .then(lk(deliver("a", "r", "JoinRequest"))).expect(ok)
      .expect(nodes.get("r").jq.filter(j => j.req.key.dev == "b").map(j => j.acc.dev) == Set("a", "r"))

  // E1, the bound: three requests reach the Root through the root device
  // (QJ = 2): the third evicts the oldest one of that acceptor, in the core
  // as in the enrollment model.
  run queueBoundTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "takeInvite", ik: 1, v: 10, s: 1 }))).expect(ok)
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "takeInvite", ik: 2, v: 10, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "a", "LinkInit"))).expect(ok)
      .then(lk(deliver("a", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "a", "BusKeys"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "a", "SealClaim"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("a", "r", "IntroRequest"))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))).expect(ok)
      .then(lk(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "b", "LinkInit"))).expect(ok)
      .then(lk(deliver("b", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "b", "BusKeys"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "b", "SealClaim"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("b", "r", "IntroRequest"))).expect(ok)
      .expect(nodes.get("r").jq.filter(j => j.acc.dev == "r").size() == 2)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 3 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "takeInvite", ik: 3, v: 10, s: 1 }))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "b", "BusKeys"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "b", "SealClaim"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverIr("b", "r", 3))).expect(ok)
      .expect(nodes.get("r").jq.filter(j => j.acc.dev == "r").map(j => j.req.ik) == Set(2, 3))

  // E5 (B.11 rule 3): each code an acceptor holds expires at its own second
  // idle reset; two codes accepted in the same interval expire in the same
  // event, a sequence of drop steps of the enrollment model.
  run codesExpireTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))).expect(ok)
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "makeCode", ik: 2 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))).expect(ok)
      .expect(nodes.get("r").codes.size() == 2)
      .then(lk(take("r", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "TimeReset" }))).expect(ok)
      .expect(nodes.get("r").codes == Set())

  // E5: a code accepted after a reset outlives the code accepted before it:
  // at the second reset only the older code expires.
  run codesOwnExpiryTest =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))).expect(ok)
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "makeCode", ik: 2 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "TimeReset" }))).expect(ok)
      .expect(nodes.get("r").codes == Set(2))
      .then(lk(take("r", { ...I, row: "TimeReset" }))).expect(ok)
      .expect(nodes.get("r").codes == Set())

  // Probe no_fingerprint: the owner names another device's fingerprint for
  // a pairing code and the Root admits the request anyway. Caught (E8): the
  // projection reads the fingerprint from the core's ghost fp.
  run noFingerprintProbe =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" })))
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 })))
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 })))
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true })))
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true })))
      .then(lk(deliver("r", "a", "LinkInit")))
      .then(lk(deliver("a", "r", "LinkReply")))
      .then(lk(deliverX("a", "r", "Get", 6)))
      .then(lk(deliver("r", "a", "IntroHello")))
      .then(lk(deliver("r", "a", "BusKeys")))
      .then(lk(take("a", { ...I, row: "TimeReset" })))
      .then(lk(deliverX("a", "r", "Get", 4)))
      .then(lk(deliver("r", "a", "SealClaim")))
      .then(lk(take("a", { ...I, row: "TimeReset" })))
      .then(lk(deliver("a", "r", "IntroRequest")))
      .then(lk(takeWith("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "b", inc: 1, s: 1 }, rights: FULL }, ikNext, rcs, named.union(Set({ dev: "b", inc: 1, s: 1 })))))
      .then(lk(take("r", { ...I, row: "KeyResult" })))
      .expect(issued.exists(x => x.key.dev == "a"))
      .expect(proj.pp.get("a1").on)
      .expect(not(ok))

  // E7: a Root that has not learned the owner's root change signs an
  // invitation of the old generation; it admits only into the old
  // generation, never into the Root's current one.
  run oldGenInviteTest =
    pairingTest
      .then(lk(take("a", { ...I, row: "Start", fail: true, s: 2 }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "knowBus" }))).expect(ok)
      .then(lk(rootChange("a", 1))).expect(ok)
      .expect(nodes.get("a").gen == 2 and nodes.get("r").gen == 1 and proj.gen == 2)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .expect(nodes.get("r").cp.inv.contains(2))
      .then(lk(take("b", { ...I, row: "OpNoBus", op: "takeInvite", ik: 2, v: 10, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))).expect(ok)
      .then(lk(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "b", "LinkInit"))).expect(ok)
      .then(lk(deliver("b", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "b", "BusKeys"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("b", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "b", "SealClaim"))).expect(ok)
      .then(lk(take("b", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("b", "r", "IntroRequest"))).expect(ok)
      .expect(nodes.get("r").jq.exists(j => j.req.key.dev == "b"))
      .then(lk(takeWith("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.filter(j => j.req.key.dev == "b").fold(NOJR, (a, j) => j), key: { dev: "b", inc: 1, s: 1 }, rights: FULL }, ikNext, rcs, named))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .expect(issued.exists(x => x.key.dev == "b" and x.gen == 1))
      .expect(not(issued.exists(x => x.key.dev == "b" and x.gen >= 2)) and not(proj.pp.get("b1").on))
}

// The restated steps accept every step of the enrollment model itself.
module enr_self {
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("j", "k"), MAX_IK = 3, MAX_GEN = 2, MAX_EP = 3, KEEP_EP = 2, QJ = 1, MUTANT = "none").* from "../enrollment/enrollment"
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", E_QJ = 1, E_MAX_EP = 3,
              L_JNAME = Map(("b", 1) -> "j", ("b", 2) -> "k"), L_JINST = Map("j" -> ("b", 1), "k" -> ("b", 2)),
              L_JOINERS = Set("j", "k")) as L from "./link_enrollment"
  var sPrev: L::ES
  val cur: L::ES = { gen: gen, ep: ep, ikNext: ikNext, iks: iks, codeAt: codeAt, dv: dv, sent: sent, rq: rq, pp: pp }
  val selfOk = L::eStep(sPrev, cur) or not(safety)
  action sInit = all { init, sPrev' = L::E0 }
  action sStep = all { step, sPrev' = cur }
}

// The core's tiny size: devices r, a, b; the first instances of a and b
// are the joiners j and k.
module link_enr_tiny {
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", E_QJ = 2, E_MAX_EP = 4,
              L_JNAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_JINST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2")).* from "./link_enrollment"
}

// Scenarios: the core's scenario size (one slot per page), no copied key.
module link_enr_scen {
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "r"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 4, L_MAX_CP = 6, L_PAGE = 1, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", E_QJ = 2, E_MAX_EP = 4,
              L_JNAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_JINST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2")).* from "./link_enrollment"
}

module link_enr_scen_probe_no_fingerprint {
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "r"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 4, L_MAX_CP = 6, L_PAGE = 1, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "no_fingerprint", E_QJ = 2, E_MAX_EP = 4,
              L_JNAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_JINST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2")).* from "./link_enrollment"
}

module link_enr_scen_probe_erased_epoch {
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "r"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 4, L_MAX_CP = 6, L_PAGE = 1, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "erased_epoch", E_QJ = 2, E_MAX_EP = 4,
              L_JNAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_JINST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2")).* from "./link_enrollment"
}

module link_enr_scen_probe_shared_queue {
  import lenr(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "r"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 4, L_MAX_CP = 6, L_PAGE = 1, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 3, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
              L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "shared_queue", E_QJ = 2, E_MAX_EP = 4,
              L_JNAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_JINST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2")).* from "./link_enrollment"
}
