// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the membership model, without and with the thief
// of the root key (R-VER-3). Apalache proves three facts, each for all reachable
// states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive.ps1 -Split).
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every such state, reachable or not.
//
// The adversary reorders, drops and replays every record, may hold the
// recovery key (STOLEN_RC), and power fails at the Root and at every node.
// In the instances with the thief (I_THIEF) it also holds the root key of
// generation THIEF_GEN and signs any checkpoint of it: its checkpoints live
// in the pool `tpool`, a node may hold one as its checkpoint or target, a
// node may halt on a contradiction (rule 10'), and the Root of that
// generation may stop by rule 0 and sign its proof checkpoint. Every branch
// of the step is then in the proof. A10 is not claimed under the thief: a
// node may wait for the pages of a target only the thief can send, and
// protection against a compromised root is a non-goal (Section 1); so
// `Progress` is stated for the instances without the thief.
module inductive {
  const I_DEVICES: Set[str]
  const I_ROOT1: str
  const I_ROOTS: Set[str]
  const I_SLOTS: int
  const I_MAX_VER: int
  const I_MAX_GEN: int
  const I_MAX_NO: int
  const I_STOLEN_RC: bool
  const I_THIEF: bool
  const I_THIEF_GEN: int
  const I_TK: int
  const I_MUTANT: str
  import membership(DEVICES = I_DEVICES, ADV = "x", ROOT1 = I_ROOT1, ROOTS = I_ROOTS,
                    MAX_GEN = I_MAX_GEN, MAX_NO = I_MAX_NO, SLOTS = I_SLOTS, PAGE = 2, MAX_VER = I_MAX_VER, TK = I_TK,
                    THIEF = I_THIEF, STOLEN_RC = I_STOLEN_RC, THIEF_GEN = I_THIEF_GEN, MUTANT = I_MUTANT, TRACK = false).* from "./membership"

  // ------------------------------------------------------------ bounded types
  val VERS = 1.to(MAX_VER)
  val NOS0 = 0.to(MAX_NO)
  val NOSX0 = 0.to(MAX_NO + 1)
  val TG = THIEF_GEN
  val TV = rootVar(THIEF_GEN)
  val TAGS = Set("accept", "halt", "cpHalt", "rootChanged", "rcAccepted", "obtained", "burn", "issue", "thief", "rootStop")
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

  // An entry of slot s in a checkpoint of the thief: an entry of the honest
  // table it was built on, or one it signed itself, of any state, rights of
  // TRIGHTS, version, last number, device, and a passport of any version up
  // to the entry's (D5, D6). Every honest entry of generation THIEF_GEN is one.
  pure def tEntOk(e: Ent, s: int): bool =
    e == NOENT or (burned(e) and 0 <= e.last and e.last <= MAX_NO + 1) or and {
      Set(1, 2).contains(e.st), TRIGHTS.contains(e.rights), VERS.contains(e.ver), 0 <= e.last, e.last <= MAX_NO + 1,
      e.pp.gen == TG, e.pp.v == TV, e.pp.slot == s, 1 <= e.pp.ver, e.pp.ver <= e.ver,
      ALLDEV.contains(e.pp.dev), PERMS.contains(e.pp.perm),
    }
  // A table of the thief: entries only below its count, which may leave
  // slots below the count empty (the thief may change any slot).
  pure def tTabOk(t: int -> Ent, cnt: int): bool =
    t.keys() == SLOTSET and 0 <= cnt and cnt <= SLOTS
      and SLOTSET.forall(s => if (s > cnt) t.get(s) == NOENT else tEntOk(t.get(s), s))
  // The thief's pool: each cell empty, or a checkpoint of generation
  // THIEF_GEN under its own number and key, with any previous number below
  // its own, either chain, any change and invitations. The pool is empty
  // without the thief, and filled only once the Root of THIEF_GEN exists.
  pure def poolOk(t: (int, int) -> Cp, rts: int -> Root): bool =
    TKEYS.forall(key =>
      val c = t.get(key)
      c == NOCP or and {
        THIEF, rts.get(TG).on, c.gen == TG, c.v == TV, c.no == key._1, c.f == 2, c.k == key._2,
        0 <= c.pno, c.pno < c.no, Set(1, 2).contains(c.pf), 0 <= c.ch, c.ch <= SLOTS, Set(0, 1).contains(c.inv),
        tTabOk(c.tab, c.cnt),
      })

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
      // rule 0: only a checkpoint of the thief is foreign to a Root, so only
      // the Root of THIEF_GEN stops. Stopped, it has signed nothing since
      // `lim` but at most its proof checkpoint `pno`, which takes the number
      // after the foreign one and may be MAX_NO + 1.
      if (not(rt.stop)) (rt.lim == 0 and rt.pno == 0 and rt.no <= MAX_NO)
      else and {
        THIEF, g == TG, 0 <= rt.lim,
        if (rt.pno == 0) (rt.lim == rt.last and rt.no <= MAX_NO)
        // the proof checkpoint names the last one signed before the stop, so
        // nothing honest lies between `lim` and it
        else and { rt.lim < rt.pno, rt.pno == rt.last, rt.pno == rt.no, rt.no <= MAX_NO + 1, h.get((g, rt.pno)).pno == rt.lim },
      },
      0 <= rt.last, rt.last <= rt.no, Set(0, 1).contains(rt.inv),
      tabOk(rt.tab, g, rt.v, rt.cnt, rt.no),
      // the first checkpoint the Root signs carries its own device's passport;
      // a proof checkpoint of a Root that had signed none has an empty table
      (rt.last > 0 and not(rt.stop and rt.lim == 0))
        implies SLOTSET.exists(s => rt.tab.get(s).st == 1 and rt.tab.get(s).pp.dev == rt.dev),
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
    NOSX.forall(no =>
      val c = h.get((g, no))
      c == NOCP or and {
        c.gen == g, c.v == rt.v, c.no == no, c.f == 1, c.k == 0, c.pf == 1, 0 <= c.pno, c.pno < no,
        c.pno > 0 implies h.get((g, c.pno)) != NOCP,
        NOSX.forall(j => (c.pno < j and j < no) implies h.get((g, j)) == NOCP),
        tabOk(c.tab, g, rt.v, c.cnt, no), 1 <= c.cnt or (rt.stop and rt.lim == 0 and no == rt.pno),
        c.cnt <= rt.cnt, 0 <= c.ch, c.ch <= SLOTS, Set(0, 1).contains(c.inv),
        c.ch > 0 implies c.tab.get(c.ch).last == no,
        SLOTSET.forall(s => not(impossibleEnt(c.tab.get(s), rt.tab.get(s)))),
      }),
    NOSX.forall(i => NOSX.forall(j =>
      (i < j and h.get((g, i)) != NOCP and h.get((g, j)) != NOCP) implies not(impossible(h.get((g, i)), h.get((g, j)))))),
  }

  // A node: generation and variant, the numbers of its checkpoint and target
  // in the honest history, staged pages of the target, a cache of passports
  // its checkpoint's entries name, and a halt only on two root change
  // records. Only numbers and single fields of the history are read here:
  // no record is compared whole.
  // The history record of generation g at number no (none at 0).
  pure def recAt(h: (int, int) -> Cp, g: int, no: int): Cp = if (HKEYS.contains((g, no))) h.get((g, no)) else NOCP
  // The thief's checkpoint of number no under key k (none outside the pool).
  pure def poolAt(t: (int, int) -> Cp, no: int, k: int): Cp = if (TKEYS.contains((no, k))) t.get((no, k)) else NOCP
  // A node: the two records it names are looked up once each, in the
  // honest history (chain 1) or in the thief's pool (chain 2).
  pure def nodeOk(hc: (int, int) -> Cp, tp: (int, int) -> Cp, rts: int -> Root, rs: Set[Rc], d: str, n: Node): bool = {
    val nodeCp = if (n.cf == 2) poolAt(tp, n.cno, n.ck) else recAt(hc, n.gen, n.cno)
    val nodeTgt = if (n.tf == 2) poolAt(tp, n.tno, n.tk) else recAt(hc, n.gen, n.tno)
    // the generation and variant whose checkpoints the thief signs
    val thiefs = THIEF and n.gen == TG and n.rv == TV
    and {
      GENS.contains(n.gen),
      if (n.gen == 1) n.rv == 0 else Set(1, 2, -1).contains(n.rv),
      n.rv >= 1 implies rs.exists(r => r.gen == n.gen and r.v == n.rv),
      n.rv == 2 implies n.cno == 0,
      Set("", "rc", "cp").contains(n.halt.kind),
      n.halt.kind == "rc" implies (n.halt == { kind: "rc", gen: n.gen, v: 0 } and rs.exists(r => r.gen == n.gen and r.v == 1) and rs.exists(r => r.gen == n.gen and r.v == 2)),
      // a halt by rule 10' needs a checkpoint of the thief, so it is of the
      // thief's generation and variant
      n.halt.kind == "cp" implies (thiefs and n.halt == { kind: "cp", gen: n.gen, v: n.rv }),
      // a halt on two root change records erases the generation's state
      (n.rv == -1) == (n.halt.kind == "rc"),
      n.halt.kind == "rc" implies (n.cno == 0 and n.cache == NOCACHE),
      // the checkpoint: genesis, an honest one (the Root's proof checkpoint
      // of rule 0 may have number MAX_NO + 1), or one of the thief's
      if (n.cno == 0) (n.cf == 1 and n.ck == 0)
      else if (n.cf == 1) (n.ck == 0 and n.rv == rootVar(n.gen) and NOSX.contains(n.cno) and nodeCp.f == 1)
      else and { n.cf == 2, thiefs, NOS.contains(n.cno), 1 <= n.ck, n.ck <= TK, nodeCp.f == 2 },
      if (n.tf == 0) (n.tno == 0 and n.tk == 0)
      else and {
        n.tno > n.cno,
        if (n.tf == 1) (n.tk == 0 and n.rv == rootVar(n.gen) and NOSX.contains(n.tno) and nodeTgt.f == 1)
        else and { n.tf == 2, thiefs, NOS.contains(n.tno), 1 <= n.tk, n.tk <= TK, nodeTgt.f == 2 },
      },
      n.halt.kind != "" implies n.tf == 0,
      n.stage.subseteq(PAGES),
      n.tf == 0 implies n.stage == Set(),
      n.stage.forall(k => k * PAGE < nodeTgt.cnt),
      // a target is accepted in the event that completes its pages, so a
      // node with a target lacks one of them (rule 5', amendment 5)
      n.tf != 0 implies pageNos(nodeTgt).exists(k => not(n.stage.contains(k)) and pageOf(nodeCp, k) != pageOf(nodeTgt, k)),
      n.own == NOPP or (ppOk(n.own) and n.own.dev == d and n.own.gen <= n.gen),
      n.cache.keys() == SLOTSET,
      SLOTSET.forall(s => n.cache.get(s) == NOPP
        or (n.cno > 0 and nodeCp.tab.get(s).st == 1 and nodeCp.tab.get(s).pp == n.cache.get(s))),
      n.rcp == Set(), n.rrc == Set(), n.rhp == Set(),
      // the root device holds the last checkpoint it signed, which is honest
      // (it never takes one of the thief: rule 0), and, once there is one
      // with a table, its own passport is the one its valid slot names
      (rts.get(n.gen).on and rts.get(n.gen).dev == d and rts.get(n.gen).v == n.rv)
        implies (n.cno == rts.get(n.gen).last and n.cf == 1 and n.tf == 0
                 and ((n.cno > 0 and not(rts.get(n.gen).stop and rts.get(n.gen).lim == 0)) implies SLOTSET.exists(s => nodeCp.tab.get(s).st == 1 and nodeCp.tab.get(s).pp.dev == d
                                                           and n.own == nodeCp.tab.get(s).pp))),
    }
  }

  pure def rcsOk(rts: int -> Root, rs: Set[Rc]): bool =
    rs.forall(r => and {
      2 <= r.gen, r.gen <= MAX_GEN,
      (r.v == 1 and rts.get(r.gen).on and r.rk == rts.get(r.gen).dev) or (r.v == 2 and STOLEN_RC and r.rk == ADV),
    })
  // A proof of two root change records, or of two checkpoints of the
  // thief's generation and variant (from the thief, a node or the Root).
  pure def hpsOk(rts: int -> Root, rs: Set[Rc], hs: Set[Hp]): bool =
    hs.forall(x =>
      (x.kind == "rc" and x.v == 0 and rs.exists(r => r.gen == x.gen and r.v == 1) and rs.exists(r => r.gen == x.gen and r.v == 2))
        or (x.kind == "cp" and THIEF and x.gen == TG and x.v == TV and rts.get(TG).on))

  def indInvOf(ns: str -> Node, rts: int -> Root, h: (int, int) -> Cp, t: (int, int) -> Cp, rs: Set[Rc], hs: Set[Hp], b: Set[str], sn: Set[str]): bool = and {
    ns.keys() == DEVICES, rts.keys() == GENS, h.keys() == HKEYS, t.keys() == TKEYS,
    poolOk(t, rts),
    rts.get(1).on,
    GENS.forall(g => rootOk(h, rs, rts.get(g), g) and histOk(h, rts.get(g), g)),
    DEVICES.forall(d => nodeOk(h, t, rts, rs, d, ns.get(d))),
    // the root device of a generation with a Root holds it with the Root's
    // variant, is halted in it, or has moved past it
    GENS.forall(g => rts.get(g).on implies (val n = ns.get(rts.get(g).dev)
      n.gen > g or (n.gen == g and (n.rv == rts.get(g).v or n.halt.kind == "rc")))),
    rcsOk(rts, rs), hpsOk(rts, rs, hs),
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
  // Stated without the thief (header): with it the obligation holds trivially.
  val Progress = THIEF or DEVICES.forall(d => progressOf(d))
  def progressOf(d: str): bool = {
    val n = nv(d)
    val rt = roots.get(n.gen)
    val l = lastOf(hist, rt, n.gen)
    (rt.on and n.rv == rt.v and not(isHalted(n)) and n.cp.no < rt.last) implies (
      if (n.tgt != l) rank(onCheckpoint(n, l).n, l) < rank(n, l)
      else lacking(n).exists(k => rank(onPage(n, pageOf(l, k)).n, l) < rank(n, l)))
  }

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
  // An entry of the thief, with the version of its passport drawn apart.
  pure def mkTEnt(st: int, r: int, ver: int, pver: int, last: int, dev: str, perm: int, s: int, burn: bool): Ent =
    if (st == 0) NOENT
    else if (burn) { ...NOENT, st: 2, ver: 1, last: last }
    else { st: st, rights: r, ver: ver, last: last, pp: { gen: TG, v: TV, slot: s, ver: pver, dev: dev, perm: perm } }
  // The ranges the thief adds; without it each is the honest one, so the
  // instances without the thief build the same states as before.
  val NOSN = if (THIEF) NOSX0 else NOS0
  val CHAINS = if (THIEF) Set(1, 2) else Set(1)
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
    // the thief's pool
    nondet tOn = setOfMaps(TKEYS, if (THIEF) Set(false, true) else Set(false)).oneOf()
    nondet tPno = setOfMaps(TKEYS, NOS0).oneOf()
    nondet tPf = setOfMaps(TKEYS, Set(1, 2)).oneOf()
    nondet tCnt = setOfMaps(TKEYS, 0.to(SLOTS)).oneOf()
    nondet tCh = setOfMaps(TKEYS, 0.to(SLOTS)).oneOf()
    nondet tInv = setOfMaps(TKEYS, Set(0, 1)).oneOf()
    val TS = tuples(TKEYS, SLOTSET)
    nondet tSt = setOfMaps(TS, Set(0, 1, 2)).oneOf()
    nondet tRt = setOfMaps(TS, TRIGHTS).oneOf()
    nondet tVer = setOfMaps(TS, VERS).oneOf()
    nondet tPver = setOfMaps(TS, VERS).oneOf()
    nondet tLast = setOfMaps(TS, NOSX0).oneOf()
    nondet tDev = setOfMaps(TS, ALLDEV).oneOf()
    nondet tPerm = setOfMaps(TS, PERMS).oneOf()
    nondet tBurn = setOfMaps(TS, Set(false, true)).oneOf()
    val tInit = TKEYS.mapBy(k => if (not(tOn.get(k))) NOCP else
      { gen: TG, v: TV, no: k._1, f: 2, pno: tPno.get(k), pf: tPf.get(k), cnt: tCnt.get(k),
        tab: SLOTSET.mapBy(s => mkTEnt(tSt.get((k, s)), tRt.get((k, s)), tVer.get((k, s)), tPver.get((k, s)), tLast.get((k, s)),
                                      tDev.get((k, s)), tPerm.get((k, s)), s, tBurn.get((k, s)))),
        ch: tCh.get(k), inv: tInv.get(k), k: k._2 })
    // the Roots
    nondet rOn = setOfMaps(GENS, Set(false, true)).oneOf()
    nondet rNo = setOfMaps(GENS, NOSN).oneOf()
    nondet rLast = setOfMaps(GENS, NOSN).oneOf()
    nondet rStop = setOfMaps(GENS, if (THIEF) Set(false, true) else Set(false)).oneOf()
    nondet rLim = setOfMaps(GENS, NOS0).oneOf()
    nondet rPno = setOfMaps(GENS, NOSN).oneOf()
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
        stop: rStop.get(g), lim: rLim.get(g), pno: rPno.get(g) })
    // records and proofs
    nondet rc1 = setOfMaps(GENS, Set(false, true)).oneOf()
    nondet rc2 = setOfMaps(GENS, Set(false, true)).oneOf()
    val rs = GENS.filter(g => rc1.get(g)).map(g => { gen: g, v: 1, rk: rDev.get(g) })
      .union(GENS.filter(g => rc2.get(g)).map(g => { gen: g, v: 2, rk: ADV }))
    nondet hpOn = setOfMaps(GENS, Set(false, true)).oneOf()
    nondet hpCp = Set(false, THIEF).oneOf()
    val hs = GENS.filter(g => hpOn.get(g)).map(g => { kind: "rc", gen: g, v: 0 })
      .union(if (hpCp) Set({ kind: "cp", gen: TG, v: TV }) else Set())
    // the nodes
    nondet nGen = setOfMaps(DEVICES, GENS).oneOf()
    nondet nRv = setOfMaps(DEVICES, Set(0, 1, 2, -1)).oneOf()
    nondet nCp = setOfMaps(DEVICES, NOSN).oneOf()
    nondet nCf = setOfMaps(DEVICES, CHAINS).oneOf()
    nondet nCk = setOfMaps(DEVICES, 0.to(TK)).oneOf()
    nondet nTgt = setOfMaps(DEVICES, NOSN).oneOf()
    nondet nTf = setOfMaps(DEVICES, CHAINS).oneOf()
    nondet nTk = setOfMaps(DEVICES, 0.to(TK)).oneOf()
    nondet nStage = setOfMaps(tuples(DEVICES, PAGES), Set(false, true)).oneOf()
    nondet nHalt = setOfMaps(DEVICES, if (THIEF) Set("", "rc", "cp") else Set("", "rc")).oneOf()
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
      { gen: g, rv: nRv.get(d), cno: c, cf: nCf.get(d), ck: nCk.get(d),
        tno: nTgt.get(d), tf: if (nTgt.get(d) == 0) 0 else nTf.get(d), tk: nTk.get(d),
        stage: PAGES.filter(k => nStage.get((d, k))),
        own: if (nOwnOn.get(d)) { gen: nOwnG.get(d), v: nOwnV.get(d), slot: nOwnS.get(d), ver: nOwnVer.get(d), dev: d, perm: nOwnP.get(d) } else NOPP,
        cache: SLOTSET.mapBy(s => if (nCache.get((d, s)) and c > 0)
                 { gen: g, v: rootVar(g), slot: s, ver: nCVer.get((d, s)), dev: nCDev.get((d, s)), perm: nCPerm.get((d, s)) }
               else NOPP),
        halt: if (nHalt.get(d) == "rc") { kind: "rc", gen: g, v: 0 }
              else if (nHalt.get(d) == "cp") { kind: "cp", gen: g, v: nRv.get(d) } else NOHP,
        rcp: Set(), rrc: Set(), rhp: Set() })
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(ns, rts, hInit, tInit, rs, hs, Set(), sn),
      nodes' = ns, roots' = rts, hist' = hInit, tpool' = tInit, rcs' = rs, hps' = hs, broken' = Set(), seen' = sn,
    }
  }
}

// Probe: a page that arrives is not staged; "IndInv implies Progress" must fail.
module probe_page_lost_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = false, I_THIEF_GEN = 1, I_TK = 1, I_MUTANT = "page_lost").* from "./inductive"
}

// The size of tiny: two generations, three numbers.
module tiny_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = false, I_THIEF_GEN = 1, I_TK = 1, I_MUTANT = "none").* from "./inductive"
}

// The agreed size (README): three generations, numbers 0..4, four slots in
// pages of two, versions 1..3, a stolen recovery key.
module small_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 3, I_MAX_NO = 4, I_STOLEN_RC = true, I_THIEF = false, I_THIEF_GEN = 1, I_TK = 1, I_MUTANT = "none").* from "./inductive"
}

// Probe: a checkpoint accepted by rule 3 that completes the target's pages
// does not accept the target; IndInv must fail after one delivery.
module probe_no_complete_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = false, I_THIEF_GEN = 1, I_TK = 1, I_MUTANT = "no_complete").* from "./inductive"
}

// Probe: a target whose pages the node already holds is not accepted when
// it is set (amendment 5); IndInv must fail after one delivery.
module probe_equal_wait_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = false, I_THIEF_GEN = 1, I_TK = 1, I_MUTANT = "equal_wait").* from "./inductive"
}

// The thief of the root key of generation 1, at the size of the instance
// `thief`: two generations, three numbers, two thief checkpoints per number.
module thief_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = false, I_THIEF = true, I_THIEF_GEN = 1, I_TK = 2, I_MUTANT = "none").* from "./inductive"
}

// The thief of the root key of generation 2, whose first checkpoint comes
// after the root change, with a stolen recovery key, at the size of the
// instance `thief_small`.
module thief_small_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 3, I_MAX_NO = 4, I_STOLEN_RC = true, I_THIEF = true, I_THIEF_GEN = 2, I_TK = 2, I_MUTANT = "none").* from "./inductive"
}

// The membership side of the link to the core model (core/link_obl_membership).
// The obligation instance `obl_tiny` imports membership at the constants of
// `tiny_ind` (devices r, a, b; two generations; numbers 0..3; four slots;
// versions 1..3; one thief checkpoint per number; no thief), so `tiny_ind`
// is its inductive instance as it stands. The branches of the core that only
// the thief enables (its checkpoints, pages, passports, halt proofs and the
// root change it signs) need the same size with the thief of generation 1 and
// a stolen recovery key, as the link passes them: `link_ind`.
module link_ind {
  import inductive(I_DEVICES = Set("r", "a", "b"), I_ROOT1 = "r", I_ROOTS = Set("a", "b"), I_SLOTS = 4, I_MAX_VER = 3, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = true, I_THIEF_GEN = 1, I_TK = 2, I_MUTANT = "none").* from "./inductive"
}

// The link at two instances of every device (core MAX_INC 2): six membership
// nodes, as the link instance `link_thief` names them, with its versions 1..4
// and four thief checkpoints per number.
module link6_ind {
  import inductive(I_DEVICES = Set("r1", "r2", "a1", "a2", "b1", "b2"), I_ROOT1 = "r1", I_ROOTS = Set("a1", "a2"), I_SLOTS = 4, I_MAX_VER = 4, I_MAX_GEN = 2, I_MAX_NO = 3, I_STOLEN_RC = true, I_THIEF = true, I_THIEF_GEN = 1, I_TK = 4, I_MUTANT = "none").* from "./inductive"
}
