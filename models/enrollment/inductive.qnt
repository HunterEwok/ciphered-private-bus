// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the enrollment model (R-VER-3). Apalache proves
// three facts, each for all reachable states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive -Split), and
//   4. IndInv implies Progress (A10)      (--init=indInit --invariant=Progress, 0 steps)
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every such state, reachable or not.
module inductive {
  const I_JOINERS: Set[str]
  const I_PRESENCE: Set[str]
  const I_MAX_IK: int
  const I_MAX_GEN: int
  const I_MAX_EP: int
  const I_KEEP_EP: int
  const I_QJ: int
  const I_MUTANT: str
  import enrollment(JOINERS = I_JOINERS, PRESENCE = I_PRESENCE, MAX_IK = I_MAX_IK, MAX_GEN = I_MAX_GEN, MAX_EP = I_MAX_EP, KEEP_EP = I_KEEP_EP,
                    QJ = I_QJ, MUTANT = I_MUTANT).* from "./enrollment"

  // ------------------------------------------------------------ bounded types
  val GENS0 = 0.to(MAX_GEN)
  val EPS0 = 0.to(MAX_EP)
  val IKS0 = 0.to(MAX_IK)
  val TAGS = Set("invited", "stolen", "introClosed", "abort", "member", "evicted", "replaced", "tampered", "admitted",
                 "admittedInv", "admittedCode", "copyAdmitted", "rootChanged", "rotated", "codeCancelled", "invWithdrawn",
                 "staleHello", "introCancelled", "declined")

  // An introduction key below ikNext is made, above it untouched.
  pure def ikOk(k: Ik, i: int, n: int, g: int): bool =
    if (i > n) k == NOIK
    else if (k.kind == "code") and { JOINERS.contains(k.dev), k.gen == 0, not(k.open), not(k.used), not(k.wd) }
    else and {
      k.kind == "inv", k.dev == "" or JOINERS.contains(k.dev), 1 <= k.gen, k.gen <= g,
      k.open implies (k.gen == g and not(k.used) and not(k.wd)),
    }
  // A device's introduction: a code it made or an invitation placed into
  // it; the generation it learned is the current one or below unless the
  // adversary holds the code; the epoch it knows is one the Root reached.
  pure def devOk(x: Dev, d: str, ks: int -> Ik, n: int, g: int, e: int): bool =
    if (x.ik == 0) x.gen == 0 and x.ep == 0
    else and {
      1 <= x.ik, x.ik <= n, not(x.mem),
      val k = ks.get(x.ik)
      and {
        k.dev == d,
        if (k.kind == "inv") x.gen == k.gen else (GENS0.contains(x.gen) and (k.adv or x.gen <= g)),
      },
      0 <= x.ep, x.ep <= e, x.ep > 0 implies x.gen > 0,
    }
  // A request an honest device sent was made with its own introduction.
  pure def sentOk(ks: int -> Ik, n: int, g: int, e: int, s: (str, int, int, int)): bool =
    val k = ks.get(s._2)
    and {
      s._2 <= n, k.dev == s._1, s._4 <= e,
      if (k.kind == "inv") s._3 == k.gen else (k.adv or s._3 <= g),
    }
  // A waiting request: an honest key's carries what that device signed and
  // was made with its introduction; the adversary's key needs a copy of the
  // introduction; and no entry waits for a key that holds a passport.
  pure def rqOk(ks: int -> Ik, n: int, p: str -> Pp, q: Q, x: (int, str, str),
                s: (str, int, int, int) -> bool, g: int): bool =
    (not(q.on) and q == NOQ) or and {
      q.on, x._1 <= n, not(p.get(x._2).on),
      val k = ks.get(x._1)
      if (JOINERS.contains(x._2)) and {
        q.pres == presOf(x._2), q.name == x._2, k.dev == x._2,
        // Rotation preserves opened requests and the record of all sends.
        EPS.exists(e => s.get((x._2, x._1, g, e))),
      }
      else k.adv and PRESALL.contains(q.pres) and NAMES.contains(q.name),
    }
  // A passport: issued by the Root, under an introduction that was made;
  // as an invitation it used that invitation, otherwise the owner named its
  // key, an honest one; an honest key's carries what it signed; the
  // adversary's key came in on an invitation it holds a copy of.
  pure def ppOk(ks: int -> Ik, n: int, p: Pp, key: str): bool =
    (not(p.on) and p == NOPP) or and {
      p.on, p.via == "root", 1 <= p.ik, p.ik <= n,
      if (p.inv) (ks.get(p.ik).kind == "inv" and ks.get(p.ik).used and not(ks.get(p.ik).open) and p.fp == "")
      else (p.fp == key and JOINERS.contains(key)),
      if (JOINERS.contains(key)) p.pres == presOf(key) and p.name == key
      else PRESALL.contains(p.pres) and NAMES.contains(p.name) and p.inv and ks.get(p.ik).adv,
    }

  def indInvOf(g: int, e: int, n: int, ks: int -> Ik, ca: (int, str) -> int, d: str -> Dev,
               s: (str, int, int, int) -> bool, q: (int, str, str) -> Q, p: str -> Pp, b: Set[str], sn: Set[str]): bool = and {
    GENS.contains(g), EPS.contains(e), IKS0.contains(n),
    IKS.forall(i => ikOk(ks.get(i), i, n, g)),
    // a code a member holds was given in the current generation
    CAK.forall(x => (ca.get(x) == 0 or ca.get(x) == g) and (ca.get(x) != 0 implies (x._1 <= n and ks.get(x._1).kind == "code"))),
    JOINERS.forall(j => devOk(d.get(j), j, ks, n, g, e)),
    SNT.forall(x => s.get(x) implies sentOk(ks, n, g, e, x)),
    RQK.forall(x => rqOk(ks, n, p, q.get(x), x, s, g)),
    ACCS.forall(a => RQK.filter(x => x._3 == a and q.get(x).on).size() <= QJ),
    KEYS.forall(k => ppOk(ks, n, p.get(k), k)),
    b == Set(), sn.subseteq(TAGS),
  }
  val IndInv = indInvOf(gen, ep, ikNext, iks, codeAt, dv, sent, rq, pp, broken, seen)

  // The model's own initial state, step and safety, under names the
  // instances below can see.
  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  // The branches of the step, one per obligation 2 job.
  action ind_stepMakeCode = stepMakeCode
  action ind_stepGiveCode = stepGiveCode
  action ind_stepDropCode = stepDropCode
  action ind_stepInvite = stepInvite
  action ind_stepPlaceInv = stepPlaceInv
  action ind_stepCancelInv = stepCancelInv
  action ind_stepSteal = stepSteal
  action ind_stepHello = stepHello
  action ind_stepClaim = stepClaim
  action ind_stepCloseRc = stepCloseRc
  action ind_stepSendReq = stepSendReq
  action ind_stepAbort = stepAbort
  action ind_stepCancelIntro = stepCancelIntro
  action ind_stepRestart = stepRestart
  action ind_stepDeliverPp = stepDeliverPp
  action ind_stepFwdH = stepFwdH
  action ind_stepFwdA = stepFwdA
  action ind_stepAdmit = stepAdmit
  action ind_stepDecline = stepDecline
  action ind_stepRootChange = stepRootChange
  action ind_stepRotate = stepRotate
  action ind_stepBadIssue = stepBadIssue

  // A10 for enrollment: a device whose introduction can still succeed has
  // a helpful input, the input is enabled, and taking it strictly lowers
  // the device's rank. It can still succeed when its passport is issued
  // under the generation it learned, when it is an invitation that is open
  // in the current generation, or when it is a code that an honest member
  // holds in the current generation and that has given the device no
  // generation other than the current one. (An introduction of a past
  // generation is closed by a root change record, which the device reports;
  // the adversary that holds a copy of an introduction can take it over,
  // N10.) The helpful inputs, in order: an IntroHello from the honest
  // member, the root device's current sealing key claim, the device sending
  // its request, an honest member forwarding it, the owner admitting it
  // with the device's fingerprint, the device's passport. Each outcome is
  // computed in the state itself by the same functions the steps use.
  def viable(d: str): bool = {
    val x = dv.get(d)
    if (x.ik == 0) false
    else {
      val k = iks.get(x.ik)
      or {
        pp.get(d).on and x.gen == gen,
        k.kind == "inv" and k.open and k.gen == gen,
        k.kind == "code" and HACCS.exists(a => codeAt.get((x.ik, a)) == gen) and (x.gen == 0 or x.gen == gen),
      }
    }
  }
  def rankOf(d: str, x: Dev, s: (str, int, int, int) -> bool, q: (int, str, str) -> Q, p: str -> Pp): int =
    if (x.mem) 0
    else if (p.get(d).on and x.gen == gen) 1
    else if (x.gen == 0) 6
    else if (not(heldEpoch(x.ep))) 5
    else if (not(s.get((d, x.ik, x.gen, x.ep)))) 4
    else if (not(ACCS.exists(a => q.get((x.ik, d, a)).on))) 3
    else 2
  def rank(d: str, x: Dev): int = rankOf(d, x, sent, rq, pp)
  def progressOf(d: str): bool = {
    val x = dv.get(d)
    val r = rank(d, x)
    val rr = reqOf(d, x)
    viable(d) implies (
      if (r == 6) iks.get(x.ik).kind == "code" and HACCS.exists(a => codeAt.get((x.ik, a)) != 0)
                  and rank(d, onHello(x, gen)) < r
      else if (r == 5) x.gen == gen and rank(d, onClaim(x, ep)) < r
      else if (r == 4) x.gen > 0 and x.ep > 0 and rankOf(d, x, sent.set((d, x.ik, x.gen, x.ep), true), rq, pp) < r
      else if (r == 3) HACCS.exists(a => accOk(a, rr, true) and rootOk(rr, true) and
                         RQK.exists(ev => evOk(a, (x.ik, d, a), ev) and rankOf(d, x, sent, fwdQ(a, rr, ev), pp) < r))
      else if (r == 2) ACCS.exists(a => admitOk(x.ik, d, a, d) and
                         rankOf(d, x, sent, admitQ(x.ik, d, a), pp.set(d, { ...NOPP, on: true })) < r)
      else x.ik != 0 and x.gen == gen and pp.get(d).on and not(x.mem) and rank(d, onPassport(x)) < r)
  }
  val Progress = JOINERS.forall(d => progressOf(d))

  // ------------------------------------------- an arbitrary state of IndInv
  // Every variable from one choice per key and field (no powersets of
  // records; G1 lesson). Every state of IndInv is among the states built
  // here.
  action indInit = {
    nondet g = GENS.oneOf()
    nondet e = EPS.oneOf()
    nondet n = IKS0.oneOf()
    nondet kKind = setOfMaps(IKS, Set("code", "inv")).oneOf()
    nondet kDev = setOfMaps(IKS, JOINERS.union(Set(""))).oneOf()
    nondet kGen = setOfMaps(IKS, GENS0).oneOf()
    nondet kOpen = setOfMaps(IKS, Set(false, true)).oneOf()
    nondet kUsed = setOfMaps(IKS, Set(false, true)).oneOf()
    nondet kAdv = setOfMaps(IKS, Set(false, true)).oneOf()
    nondet kWd = setOfMaps(IKS, Set(false, true)).oneOf()
    val ks = IKS.mapBy(i => if (i > n) NOIK else
      { kind: kKind.get(i), dev: kDev.get(i), gen: kGen.get(i), open: kOpen.get(i), used: kUsed.get(i), wd: kWd.get(i), adv: kAdv.get(i) })
    nondet ca = setOfMaps(CAK, GENS0).oneOf()
    nondet dIk = setOfMaps(JOINERS, IKS0).oneOf()
    nondet dGen = setOfMaps(JOINERS, GENS0).oneOf()
    nondet dEp = setOfMaps(JOINERS, EPS0).oneOf()
    nondet dMem = setOfMaps(JOINERS, Set(false, true)).oneOf()
    val d = JOINERS.mapBy(j => { ik: dIk.get(j), gen: dGen.get(j), ep: dEp.get(j), mem: dMem.get(j) })
    nondet s = setOfMaps(SNT, Set(false, true)).oneOf()
    nondet qOn = setOfMaps(RQK, Set(false, true)).oneOf()
    nondet qPres = setOfMaps(RQK, PRESALL).oneOf()
    nondet qName = setOfMaps(RQK, NAMES).oneOf()
    val q = RQK.mapBy(x => if (qOn.get(x)) { on: true, pres: qPres.get(x), name: qName.get(x) } else NOQ)
    nondet pOn = setOfMaps(KEYS, Set(false, true)).oneOf()
    nondet pPres = setOfMaps(KEYS, PRESALL).oneOf()
    nondet pName = setOfMaps(KEYS, NAMES).oneOf()
    nondet pIk = setOfMaps(KEYS, IKS).oneOf()
    nondet pInv = setOfMaps(KEYS, Set(false, true)).oneOf()
    nondet pFp = setOfMaps(KEYS, JOINERS.union(Set(""))).oneOf()
    val p = KEYS.mapBy(k => if (pOn.get(k))
      { on: true, pres: pPres.get(k), name: pName.get(k), ik: pIk.get(k), inv: pInv.get(k), fp: pFp.get(k), via: "root" }
      else NOPP)
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(g, e, n, ks, ca, d, s, q, p, Set(), sn),
      gen' = g, ep' = e, ikNext' = n, iks' = ks, codeAt' = ca, dv' = d, sent' = s, rq' = q, pp' = p,
      broken' = Set(), seen' = sn,
    }
  }
}

// The size of tiny.
module tiny_ind {
  import inductive(I_JOINERS = Set("j", "k"), I_PRESENCE = Set("k"), I_MAX_EP = 3, I_KEEP_EP = 2, I_MAX_IK = 3, I_MAX_GEN = 2, I_QJ = 1, I_MUTANT = "none").* from "./inductive"
}
// The agreed size (README).
module small_ind {
  import inductive(I_JOINERS = Set("j", "k"), I_PRESENCE = Set("k"), I_MAX_EP = 3, I_KEEP_EP = 2, I_MAX_IK = 4, I_MAX_GEN = 3, I_QJ = 2, I_MUTANT = "none").* from "./inductive"
}
// Probe: a device keeps the first sealing key claim it got and never seals
// its request again; "IndInv implies Progress" must fail.
module probe_no_reseal_ind {
  import inductive(I_JOINERS = Set("j", "k"), I_PRESENCE = Set("k"), I_MAX_EP = 3, I_KEEP_EP = 2, I_MAX_IK = 3, I_MAX_GEN = 2, I_QJ = 1, I_MUTANT = "no_reseal").* from "./inductive"
}
// Probe: a full queue drops the new request instead of evicting one of the
// same member's; "IndInv implies Progress" must fail.
module probe_evict_new_ind {
  import inductive(I_JOINERS = Set("j", "k"), I_PRESENCE = Set("k"), I_MAX_EP = 3, I_KEEP_EP = 2, I_MAX_IK = 3, I_MAX_GEN = 2, I_QJ = 1, I_MUTANT = "evict_new").* from "./inductive"
}
// Probe: receiving an honest replay after key erasure breaks the step monitor.
module probe_old_epoch_ind {
  import inductive(I_JOINERS = Set("j", "k"), I_PRESENCE = Set("k"), I_MAX_EP = 3, I_KEEP_EP = 2, I_MAX_IK = 3, I_MAX_GEN = 2, I_QJ = 1, I_MUTANT = "old_epoch").* from "./inductive"
}
// The size the link to the core needs (models/core/link_enrollment.qnt):
// the joiners are the six device instances of the core's link instance
// (three devices, two instances each), all with a user-presence key; the
// root device's epochs are projected monotonically across its instances
// and root changes, which takes four epochs at the core's sizes, with the
// two retained keys of R-KEY-4; two requests per member at the Root, as the
// core's QJ.
module link_ind {
  import inductive(I_JOINERS = Set("r1", "r2", "a1", "a2", "b1", "b2"), I_PRESENCE = Set("r1", "r2", "a1", "a2", "b1", "b2"), I_MAX_EP = 4, I_KEEP_EP = 2, I_MAX_IK = 3, I_MAX_GEN = 2, I_QJ = 2, I_MUTANT = "none").* from "./inductive"
}
