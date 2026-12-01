// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the membership model without the thief of the
// root key (R-VER-3). Apalache proves three facts, each for all reachable
// states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive.ps1 -Split).
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every such state, reachable or not.
//
// The adversary here holds no root key (THIEF = false): it reorders,
// drops and replays every record, may hold the recovery key (STOLEN_RC),
// and power fails at the Root and at every node. The instances with the
// thief are checked by the simulator and by TLC only (README).
module inductive {
  const I_MAX_GEN: int
  const I_MAX_NO: int
  const I_STOLEN_RC: bool
  const I_MUTANT: str
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"),
                    MAX_GEN = I_MAX_GEN, MAX_NO = I_MAX_NO, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 1,
                    THIEF = false, STOLEN_RC = I_STOLEN_RC, THIEF_GEN = 1, MUTANT = I_MUTANT, TRACK = false).* from "./membership"

  // ------------------------------------------------------------ bounded types
  val VERS = 1.to(MAX_VER)
  val NOS0 = 0.to(MAX_NO)
  val TAGS = Set("accept", "halt", "rootChanged", "rcAccepted", "obtained", "burn", "issue")
  pure def ppOk(p: Pp): bool =
    p == NOPP or and { GENS.contains(p.gen), Set(0, 1, 2).contains(p.v), SLOTSET.contains(p.slot), VERS.contains(p.ver),
                       ALLDEV.contains(p.dev), PERMS.contains(p.perm) }
  // A burned slot: revoked from the start, no passport.
  pure def burned(e: Ent): bool = e == { ...NOENT, st: 2, ver: 1, last: e.last }
  // An entry of slot s in a table of generation g, variant v, at number no.
  // A revocation raises the version and keeps the passport, so a revoked
  // entry that is not burned names the version below its own.
  pure def entOk(e: Ent, g: int, v: int, s: int, no: int): bool =
    e == NOENT or (burned(e) and 1 <= e.last and e.last <= no) or and {
      Set(1, 2).contains(e.st), RIGHTS.contains(e.rights), VERS.contains(e.ver), 1 <= e.last, e.last <= no,
      e.pp.gen == g, e.pp.v == v, e.pp.slot == s, e.pp.ver == (if (e.st == 1) e.ver else e.ver - 1),
      e.pp.ver >= 1, ALLDEV.contains(e.pp.dev), PERMS.contains(e.pp.perm),
    }
  // A table of count cnt: entries only below the count, every one present.
  pure def tabOk(t: int -> Ent, g: int, v: int, cnt: int, no: int): bool =
    t.keys() == SLOTSET and 0 <= cnt and cnt <= SLOTS
      and SLOTSET.forall(s => if (s > cnt) t.get(s) == NOENT else (t.get(s) != NOENT and entOk(t.get(s), g, v, s, no)))

  // ------------------------------------------------------------------- parts
  // The honest Root of generation g: counters, table, and its last signed
  // checkpoint L. Its table differs from L's only by slots burned after L.
  // The first checkpoint the Root signs carries the passport of its own
  // device (in slot 1, or later if the first slots were burned); that slot
  // is never revoked, and no other slot is valid for the same device
  // (R-JOIN-7, R-JOIN-8, R-API-2).
  pure def lastOf(h: (int, int) -> Cp, rt: Root, g: int): Cp = if (rt.last == 0) genesis(g, rt.v) else h.get((g, rt.last))
  pure def rootOk(h: (int, int) -> Cp, rs: Set[Rc], rt: Root, g: int): bool =
    if (not(rt.on)) rt == NOROOT and NOSX.forall(no => h.get((g, no)) == NOCP)
    else and {
      if (g == 1) rt.dev == ROOT1 else (ROOTS.contains(rt.dev) and rs.contains({ gen: g, v: 1, rk: rt.dev })),
      rt.v == rootVar(g),
      // without the thief no checkpoint is foreign to a Root (rule 0 never fires)
      not(rt.stop), rt.lim == 0, rt.pno == 0,
      0 <= rt.last, rt.last <= rt.no, rt.no <= MAX_NO, Set(0, 1).contains(rt.inv),
      tabOk(rt.tab, g, rt.v, rt.cnt, rt.no),
      // the first checkpoint the Root signs carries its own device's passport
      rt.last > 0 implies SLOTSET.exists(s => rt.tab.get(s).st == 1 and rt.tab.get(s).pp.dev == rt.dev),
      g == 1 implies rt.last > 0,
      SLOTSET.forall(i => SLOTSET.forall(j =>
        (i < j and rt.tab.get(i).st == 1 and rt.tab.get(j).st == 1) implies rt.tab.get(i).pp.dev != rt.tab.get(j).pp.dev)),
      NOSX.forall(no => no > rt.last implies h.get((g, no)) == NOCP),
      rt.last > 0 implies h.get((g, rt.last)) != NOCP,
      val l = lastOf(h, rt, g)
      and {
        l.cnt <= rt.cnt, l.inv == rt.inv,
        SLOTSET.forall(s => rt.tab.get(s) == l.tab.get(s) or (s > l.cnt and burned(rt.tab.get(s)))),
      },
    }

  // The honest checkpoints of generation g: each names the last one signed
  // before it, so their ranges (pno, no] are disjoint; each entry is one the
  // Root's table can still be reached from; and every pair is a legal
  // succession (rule 10 never fires between two honest checkpoints).
  pure def histOk(h: (int, int) -> Cp, rt: Root, g: int): bool = and {
    NOS.forall(no =>
      val c = h.get((g, no))
      c == NOCP or and {
        c.gen == g, c.v == rt.v, c.no == no, c.f == 1, c.k == 0, c.pf == 1, 0 <= c.pno, c.pno < no,
        c.pno > 0 implies h.get((g, c.pno)) != NOCP,
        NOS.forall(j => (c.pno < j and j < no) implies h.get((g, j)) == NOCP),
        tabOk(c.tab, g, rt.v, c.cnt, no), 1 <= c.cnt, c.cnt <= rt.cnt, 0 <= c.ch, c.ch <= SLOTS, Set(0, 1).contains(c.inv),
        c.ch > 0 implies c.tab.get(c.ch).last == no,
        SLOTSET.forall(s => not(impossibleEnt(c.tab.get(s), rt.tab.get(s)))),
      }),
    NOS.forall(i => NOS.forall(j =>
      (i < j and h.get((g, i)) != NOCP and h.get((g, j)) != NOCP) implies not(impossible(h.get((g, i)), h.get((g, j)))))),
  }

  // A node: generation and variant, the numbers of its checkpoint and target
  // in the honest history, staged pages of the target, a cache of passports
  // its checkpoint's entries name, and a halt only on two root change
  // records. Only numbers and single fields of the history are read here:
  // no record is compared whole.
  // The history record of generation g at number no (none at 0).
  pure def recAt(h: (int, int) -> Cp, g: int, no: int): Cp = if (HKEYS.contains((g, no))) h.get((g, no)) else NOCP
  // A node: the two history records it names are looked up once each.
  pure def nodeOk(hc: (int, int) -> Cp, rts: int -> Root, rs: Set[Rc], d: str, n: Node): bool = {
    val nodeCp = recAt(hc, n.gen, n.cno)
    val nodeTgt = recAt(hc, n.gen, n.tno)
    and {
      GENS.contains(n.gen),
      if (n.gen == 1) n.rv == 0 else Set(1, 2, -1).contains(n.rv),
      n.rv >= 1 implies rs.exists(r => r.gen == n.gen and r.v == n.rv),
      n.rv == 2 implies n.cno == 0,
      Set("", "rc").contains(n.halt.kind),
      n.halt.kind == "rc" implies (n.halt == { kind: "rc", gen: n.gen, v: 0 } and rs.exists(r => r.gen == n.gen and r.v == 1) and rs.exists(r => r.gen == n.gen and r.v == 2)),
      // a halt on two root change records erases the generation's state
      (n.rv == -1) == (n.halt.kind == "rc"),
      n.halt.kind == "rc" implies (n.cno == 0 and n.cache == NOCACHE),
      n.cf == 1, n.ck == 0,
      n.cno == 0 or (n.rv == rootVar(n.gen) and NOS.contains(n.cno) and nodeCp.f == 1),
      n.tk == 0,
      if (n.tf == 0) n.tno == 0
      else (n.tf == 1 and n.tno > n.cno and NOS.contains(n.tno) and n.rv == rootVar(n.gen) and nodeTgt.f == 1),
      n.halt.kind != "" implies n.tf == 0,
      n.stage.subseteq(PAGES),
      n.tf == 0 implies n.stage == Set(),
      n.stage.forall(k => k * PAGE < nodeTgt.cnt),
      // a target is accepted in the event that completes its pages, so a
      // node with a target lacks one of them (rule 5', amendment 5)
      n.tf == 1 implies pageNos(nodeTgt).exists(k => not(n.stage.contains(k)) and pageOf(nodeCp, k) != pageOf(nodeTgt, k)),
      n.own == NOPP or (ppOk(n.own) and n.own.dev == d and n.own.gen <= n.gen),
      n.cache.keys() == SLOTSET,
      SLOTSET.forall(s => n.cache.get(s) == NOPP
        or (n.cno > 0 and nodeCp.tab.get(s).st == 1 and nodeCp.tab.get(s).pp == n.cache.get(s))),
      n.rcp == Set(), n.rrc == Set(), n.rhp == Set(),
      // the root device holds the last checkpoint it signed, and, once there
      // is one, its own passport is the one its valid slot names
      (rts.get(n.gen).on and rts.get(n.gen).dev == d and rts.get(n.gen).v == n.rv)
        implies (n.cno == rts.get(n.gen).last and n.tf == 0
                 and (n.cno > 0 implies SLOTSET.exists(s => nodeCp.tab.get(s).st == 1 and nodeCp.tab.get(s).pp.dev == d
                                                           and n.own == nodeCp.tab.get(s).pp))),
    }
  }

  pure def rcsOk(rts: int -> Root, rs: Set[Rc]): bool =
    rs.forall(r => and {
      2 <= r.gen, r.gen <= MAX_GEN,
      (r.v == 1 and rts.get(r.gen).on and r.rk == rts.get(r.gen).dev) or (r.v == 2 and STOLEN_RC and r.rk == ADV),
    })
  pure def hpsOk(rs: Set[Rc], hs: Set[Hp]): bool =
    hs.forall(x => x.kind == "rc" and x.v == 0 and rs.exists(r => r.gen == x.gen and r.v == 1) and rs.exists(r => r.gen == x.gen and r.v == 2))

  def indInvOf(ns: str -> Node, rts: int -> Root, h: (int, int) -> Cp, t: (int, int) -> Cp, rs: Set[Rc], hs: Set[Hp], b: Set[str], sn: Set[str]): bool = and {
    ns.keys() == DEVICES, rts.keys() == GENS, h.keys() == HKEYS, t.keys() == TKEYS,
    TKEYS.forall(k => t.get(k) == NOCP),
    rts.get(1).on,
    GENS.forall(g => rootOk(h, rs, rts.get(g), g) and histOk(h, rts.get(g), g)),
    DEVICES.forall(d => nodeOk(h, rts, rs, d, ns.get(d))),
    // the root device of a generation with a Root holds it with the Root's
    // variant, is halted in it, or has moved past it
    GENS.forall(g => rts.get(g).on implies (val n = ns.get(rts.get(g).dev)
      n.gen > g or (n.gen == g and (n.rv == rts.get(g).v or n.halt.kind == "rc")))),
    rcsOk(rts, rs), hpsOk(rs, hs),
    b == Set(), sn.subseteq(TAGS),
  }

  val IndInv = indInvOf(nodes, roots, hist, tpool, rcs, hps, broken, seen)

  // The model's own initial state, step and safety, under names the
  // instances below can see.
  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  // The branches of the step, one per obligation 2 job (run-inductive -Split).
  action ind_stepAdmit = stepAdmit
  action ind_stepRights = stepRights
  action ind_stepRevoke = stepRevoke
  action ind_stepInvite = stepInvite
  action ind_stepBurn = stepBurn
  action ind_stepRootChange = stepRootChange
  action ind_stepCpH = stepCpH
  action ind_stepCpT = stepCpT
  action ind_stepPageH = stepPageH
  action ind_stepPageT = stepPageT
  action ind_stepPpH = stepPpH
  action ind_stepPpT = stepPpT
  action ind_stepRc = stepRc
  action ind_stepHp = stepHp
  action ind_stepRestart = stepRestart
  action ind_stepRootForeign = stepRootForeign
  action ind_stepThief = stepThief
  action ind_stepStealRc = stepStealRc
  action ind_stepAdvProof = stepAdvProof

  // A10 for membership: a node behind the last checkpoint L its Root signed
  // always has a helpful input, and taking it strictly lowers the rank
  // below. The input is L itself while the target is not L, and otherwise
  // a page of L the node lacks, both from the Root, which holds L. The
  // reactions are pure functions, so the outcome of the helpful input is
  // computed in the state itself. With finitely many checkpoints the rank
  // reaches 0, the node holds L, under the fairness of these deliveries
  // (an honest link that holds L eventually delivers it and its pages).
  pure def lacking(n: View): Set[int] = pageNos(n.tgt).filter(k => not(holds(n, k)))
  pure def rank(n: View, l: Cp): int =
    if (isHalted(n) or n.cp.no >= l.no) 0
    else (l.no - n.cp.no) * 10 + (if (n.tgt == l) lacking(n).size() else 9)
  val Progress = DEVICES.forall(d => progressOf(d))
  def progressOf(d: str): bool = {
    val n = nv(d)
    val rt = roots.get(n.gen)
    val l = lastOf(hist, rt, n.gen)
    (rt.on and n.rv == rt.v and not(isHalted(n)) and n.cp.no < rt.last) implies (
      if (n.tgt != l) rank(onCheckpoint(n, l).n, l) < rank(n, l)
      else lacking(n).exists(k => rank(onPage(n, pageOf(l, k)).n, l) < rank(n, l)))
  }
  val PrA = progressOf("a")
  val PrB = progressOf("b")
  val PrR = progressOf("r")

  // ------------------------------------------- an arbitrary state of IndInv
  // Built from per-key choices rather than picked from powersets of records
  // (G1 lesson): every checkpoint is a map from its key, every node's
  // checkpoint and target are indices into the honest history, the cache is
  // one flag per slot. Every state of IndInv is among the states built here.
  // An entry from one choice per field (a choice from a set of tuples makes
  // Apalache expand one disjunct per tuple, for every key).
  pure def mkEnt(st: int, r: int, ver: int, last: int, dev: str, perm: int, g: int, v: int, s: int, burn: bool): Ent =
    if (st == 0) NOENT
    else if (burn) { ...NOENT, st: 2, ver: 1, last: last }
    else { st: st, rights: r, ver: ver, last: last,
           pp: { gen: g, v: v, slot: s, ver: if (st == 1) ver else ver - 1, dev: dev, perm: perm } }
  action indInit = {
    // the honest history
    nondet hOn = setOfMaps(HKEYS, Set(false, true)).oneOf()
    nondet hPno = setOfMaps(HKEYS, NOS0).oneOf()
    nondet hCnt = setOfMaps(HKEYS, 0.to(SLOTS)).oneOf()
    nondet hCh = setOfMaps(HKEYS, 0.to(SLOTS)).oneOf()
    nondet hInv = setOfMaps(HKEYS, Set(0, 1)).oneOf()
    val HS = tuples(HKEYS, SLOTSET)
    nondet hSt = setOfMaps(HS, Set(0, 1, 2)).oneOf()
    nondet hRt = setOfMaps(HS, RIGHTS).oneOf()
    nondet hVer = setOfMaps(HS, 0.to(MAX_VER)).oneOf()
    nondet hLast = setOfMaps(HS, NOS0).oneOf()
    nondet hDev = setOfMaps(HS, ALLDEV).oneOf()
    nondet hPerm = setOfMaps(HS, PERMS).oneOf()
    nondet hBurn = setOfMaps(HS, Set(false, true)).oneOf()
    val hInit = HKEYS.mapBy(k => if (not(hOn.get(k))) NOCP else
      { gen: k._1, v: rootVar(k._1), no: k._2, f: 1, pno: hPno.get(k), pf: 1, cnt: hCnt.get(k),
        tab: SLOTSET.mapBy(s => mkEnt(hSt.get((k, s)), hRt.get((k, s)), hVer.get((k, s)), hLast.get((k, s)), hDev.get((k, s)), hPerm.get((k, s)),
                                     k._1, rootVar(k._1), s, hBurn.get((k, s)))),
        ch: hCh.get(k), inv: hInv.get(k), k: 0 })
    // the Roots
    nondet rOn = setOfMaps(GENS, Set(false, true)).oneOf()
    nondet rNo = setOfMaps(GENS, NOS0).oneOf()
    nondet rLast = setOfMaps(GENS, NOS0).oneOf()
    nondet rCnt = setOfMaps(GENS, 0.to(SLOTS)).oneOf()
    nondet rInv = setOfMaps(GENS, Set(0, 1)).oneOf()
    val RS = tuples(GENS, SLOTSET)
    nondet rSt = setOfMaps(RS, Set(0, 1, 2)).oneOf()
    nondet rRt = setOfMaps(RS, RIGHTS).oneOf()
    nondet rVer = setOfMaps(RS, 0.to(MAX_VER)).oneOf()
    nondet rLst = setOfMaps(RS, NOS0).oneOf()
    nondet rDv = setOfMaps(RS, ALLDEV).oneOf()
    nondet rPerm = setOfMaps(RS, PERMS).oneOf()
    nondet rBurn = setOfMaps(RS, Set(false, true)).oneOf()
    nondet rDev = setOfMaps(GENS, ROOTS).oneOf()
    val rts = GENS.mapBy(g => if (not(rOn.get(g))) NOROOT else
      { dev: if (g == 1) ROOT1 else rDev.get(g), v: rootVar(g), on: true, no: rNo.get(g), last: rLast.get(g), cnt: rCnt.get(g),
        tab: SLOTSET.mapBy(s => mkEnt(rSt.get((g, s)), rRt.get((g, s)), rVer.get((g, s)), rLst.get((g, s)), rDv.get((g, s)), rPerm.get((g, s)),
                                     g, rootVar(g), s, rBurn.get((g, s)))), inv: rInv.get(g),
        stop: false, lim: 0, pno: 0 })
    // records and proofs
    nondet rc1 = setOfMaps(GENS, Set(false, true)).oneOf()
    nondet rc2 = setOfMaps(GENS, Set(false, true)).oneOf()
    val rs = GENS.filter(g => rc1.get(g)).map(g => { gen: g, v: 1, rk: rDev.get(g) })
      .union(GENS.filter(g => rc2.get(g)).map(g => { gen: g, v: 2, rk: ADV }))
    nondet hpOn = setOfMaps(GENS, Set(false, true)).oneOf()
    val hs = GENS.filter(g => hpOn.get(g)).map(g => { kind: "rc", gen: g, v: 0 })
    // the nodes
    nondet nGen = setOfMaps(DEVICES, GENS).oneOf()
    nondet nRv = setOfMaps(DEVICES, Set(0, 1, 2, -1)).oneOf()
    nondet nCp = setOfMaps(DEVICES, NOS0).oneOf()
    nondet nTgt = setOfMaps(DEVICES, NOS0).oneOf()
    nondet nStage = setOfMaps(tuples(DEVICES, PAGES), Set(false, true)).oneOf()
    nondet nHalt = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet nOwnOn = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet nOwnG = setOfMaps(DEVICES, GENS).oneOf()
    nondet nOwnV = setOfMaps(DEVICES, Set(0, 1, 2)).oneOf()
    nondet nOwnS = setOfMaps(DEVICES, SLOTSET).oneOf()
    nondet nOwnVer = setOfMaps(DEVICES, VERS).oneOf()
    nondet nOwnP = setOfMaps(DEVICES, PERMS).oneOf()
    nondet nCache = setOfMaps(tuples(DEVICES, SLOTSET), Set(false, true)).oneOf()
    // the cached passports drawn field by field; nodeOk ties them to the history
    nondet nCVer = setOfMaps(tuples(DEVICES, SLOTSET), VERS).oneOf()
    nondet nCDev = setOfMaps(tuples(DEVICES, SLOTSET), ALLDEV).oneOf()
    nondet nCPerm = setOfMaps(tuples(DEVICES, SLOTSET), PERMS).oneOf()
    val ns = DEVICES.mapBy(d =>
      val g = nGen.get(d)
      val c = nCp.get(d)
      { gen: g, rv: nRv.get(d), cno: c, cf: 1, ck: 0,
        tno: nTgt.get(d), tf: if (nTgt.get(d) == 0) 0 else 1, tk: 0,
        stage: PAGES.filter(k => nStage.get((d, k))),
        own: if (nOwnOn.get(d)) { gen: nOwnG.get(d), v: nOwnV.get(d), slot: nOwnS.get(d), ver: nOwnVer.get(d), dev: d, perm: nOwnP.get(d) } else NOPP,
        cache: SLOTSET.mapBy(s => if (nCache.get((d, s)) and c > 0)
                 { gen: g, v: rootVar(g), slot: s, ver: nCVer.get((d, s)), dev: nCDev.get((d, s)), perm: nCPerm.get((d, s)) }
               else NOPP),
        halt: if (nHalt.get(d)) { kind: "rc", gen: g, v: 0 } else NOHP,
        rcp: Set(), rrc: Set(), rhp: Set() })
    nondet sn = TAGS.powerset().oneOf()
    val t0 = TKEYS.mapBy(k => NOCP)
    all {
      indInvOf(ns, rts, hInit, t0, rs, hs, Set(), sn),
      nodes' = ns, roots' = rts, hist' = hInit, tpool' = t0, rcs' = rs, hps' = hs, broken' = Set(), seen' = sn,
    }
  }
}

// Probe: a page that arrives is not staged; "IndInv implies Progress" must fail.
module probe_page_lost_ind {
  import inductive(I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_MUTANT = "page_lost").* from "./inductive"
}

// The size of tiny: two generations, three numbers.
module tiny_ind {
  import inductive(I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_MUTANT = "none").* from "./inductive"
}

// The agreed size (README): three generations, numbers 0..4, four slots in
// pages of two, versions 1..3, a stolen recovery key.
module small_ind {
  import inductive(I_MAX_GEN = 3, I_MAX_NO = 4, I_STOLEN_RC = true, I_MUTANT = "none").* from "./inductive"
}

// Probe: a checkpoint accepted by rule 3 that completes the target's pages
// does not accept the target; IndInv must fail after one delivery.
module probe_no_complete_ind {
  import inductive(I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_MUTANT = "no_complete").* from "./inductive"
}

// Probe: a target whose pages the node already holds is not accepted when
// it is set (amendment 5); IndInv must fail after one delivery.
module probe_equal_wait_ind {
  import inductive(I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_MUTANT = "equal_wait").* from "./inductive"
}
