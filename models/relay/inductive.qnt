// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the relay model (R-VER-3). Apalache proves three
// facts, each for all reachable states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive -Split), and
//   4. IndInv implies Progress (A10)      (--init=indInit --invariant=Progress, 0 steps)
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every state of IndInv, reachable or not.
module inductive {
  const I_MAX_ARR: int
  const I_MAX_EV: int
  const I_MUTANT: str
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 5, MAX_ARR = I_MAX_ARR, MAX_EV = I_MAX_EV,
               MUTANT = I_MUTANT).* from "./relay"

  val ARRS = 1.to(MAX_ARR)
  val TAGS = Set("ownEvict", "busEvict", "refused", "busRefused", "stored", "shrink", "lateKept", "grantReplaced", "proofFound",
                 "oldGenPurged", "floorPurged", "served", "reqAnswered", "forwarded0", "liveForwarded", "chunkForwarded",
                 "unsignedForwarded", "forwarded", "revokedPurge", "unlisted")

  // A stored object carries the fields of its kind and nothing else.
  pure def objOk(k: (str, int, int), o: Obj, a: int): bool =
    if (not(o.on)) o == NOOBJ
    else and {
      1 <= o.arr, o.arr <= a,
      if (k._1 == "p") (SIZES.contains(o.size) and 1 <= o.depth and o.depth <= 2 and GENS.contains(o.gen) and o.floor == 0
                        and o.nonce == 0 and o.com == 0)
      else if (k._1 == "g") (o.size == 1 and o.depth == 0 and GENS.contains(o.gen) and FLOORS.contains(o.floor)
                             and NONCES.contains(o.nonce) and COMS.contains(o.com))
      else if (k._1 == "q") (o.size == 1 and o.depth == 0 and o.gen == 0 and o.floor == 0 and NONCES1.contains(o.nonce)
                             and o.com == 0)
      else (o.size == 1 and o.depth == 0 and o.gen == 0 and o.floor == 0 and o.nonce == 0 and o.com == 0),
    }

  def indInvOf(s: (str, int, int) -> Obj, h: int -> int, dp: int -> int, g: int -> int, f: int -> int, a: int,
               c: int -> bool, sm: int -> bool, rv: int -> bool, ls: bool, pf: int -> bool, e: int, b: Set[str],
               sn: Set[str]): bool = and {
    0 <= a, a <= MAX_ARR, 0 <= e, e <= MAX_EV,
    DEVS.forall(x => NOS0.contains(h.get(x)) and DEPTHS.contains(dp.get(x)) and 0.to(MAX_GEN).contains(g.get(x))
                     and FL0.contains(f.get(x))),
    SL.forall(k => objOk(k, s.get(k), a)),
    // R-REL-4: both limits hold
    total(s) <= BUS_BYTES, DEVS.forall(x => use(s, x) <= MEMBER_BYTES),
    // R-REL-6: nothing from or for a revoked device, no link to it, and a
    // relay without the relay right holds nothing and has no link
    SL.forall(k => s.get(k).on implies (not(rv.get(k._2)) and (k._1 == "j" or k._1 == "p" or not(rv.get(k._3))))),
    DEVS.forall(x => c.get(x) implies (not(rv.get(x)) and ls)),
    not(ls) implies SL.forall(k => not(s.get(k).on)),
    // R-MEM-19: nothing from or for a stopped source, and no link to it
    SL.forall(k => s.get(k).on implies not(pf.get(k._2) or (k._1 != "j" and k._1 != "p" and pf.get(k._3)))),
    DEVS.forall(x => c.get(x) implies not(pf.get(x))),
    // R-CH-10, R-CH-11: at most as many publications as the governing depth,
    // none above the newest
    DEVS.forall(x => held(s, x).size() <= dp.get(x) and held(s, x).forall(n => n <= h.get(x) and n >= f.get(x))),
    b == Set(), sn.subseteq(TAGS),
  }
  val IndInv = indInvOf(st, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, broken, seen)

  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  action ind_stepHello = stepHello
  action ind_stepDown = stepDown
  action ind_stepPub = stepPub
  action ind_stepGrant = stepGrant
  action ind_stepReq = stepReq
  action ind_stepJoin = stepJoin
  action ind_stepServe = stepServe
  action ind_stepForward = stepForward
  action ind_stepRevoke = stepRevoke
  action ind_stepUnlist = stepUnlist
  action ind_stepReboot = stepReboot

  // A10 for relays: an object of a member that, after the member phase
  // has evicted the member's own objects in order, fits its own limit and
  // stays within its equal share of the bus is stored, whatever the other
  // members hold: the bus phase finds the victims it needs among the
  // members above the average. `place` stores exactly when `decide` says
  // so, given a free arrival number; the arrival counter is bounded, so a
  // relay at the bound is outside the claim.
  def progressOf(who: int, sz: int): bool = {
    val s1 = memberStep(memberStep(st, who, sz, false), who, sz, false)
    (listed and not(revoked.get(who)) and not(proof.get(who)) and arr < MAX_ARR and use(s1, who) + sz <= MEMBER_BYTES
     and (use(s1, who) + sz) * members(s1, who, sz) <= BUS_BYTES) implies decide(st, who, sz, false).ok
  }
  val Progress = DEVS.forall(who => SIZES.forall(sz => progressOf(who, sz)))

  // ------------------------------------------- an arbitrary state of IndInv
  action indInit = {
    nondet on = setOfMaps(SL, Set(false, true)).oneOf()
    nondet oArr = setOfMaps(SL, ARRS).oneOf()
    nondet oSize = setOfMaps(PSL, SIZES).oneOf()
    nondet oPGen = setOfMaps(PSL, GENS).oneOf()
    nondet oDepth = setOfMaps(PSL, 1.to(2)).oneOf()
    nondet oGen = setOfMaps(GSL, GENS).oneOf()
    nondet oFloor = setOfMaps(GSL, FLOORS).oneOf()
    nondet oNonce = setOfMaps(GSL, NONCES).oneOf()
    nondet oQNonce = setOfMaps(QSL, NONCES1).oneOf()
    nondet oCom = setOfMaps(GSL, COMS).oneOf()
    val s = SL.mapBy(k =>
      if (not(on.get(k))) NOOBJ
      else if (k._1 == "p") { ...NOOBJ, on: true, arr: oArr.get(k), size: oSize.get(k), depth: oDepth.get(k), gen: oPGen.get(k) }
      else if (k._1 == "g") { ...NOOBJ, on: true, arr: oArr.get(k), size: 1, gen: oGen.get(k), floor: oFloor.get(k),
                              nonce: oNonce.get(k), com: oCom.get(k) }
      else if (k._1 == "q") { ...NOOBJ, on: true, arr: oArr.get(k), size: 1, nonce: oQNonce.get(k) }
      else { ...NOOBJ, on: true, arr: oArr.get(k), size: 1 })
    nondet h = setOfMaps(DEVS, NOS0).oneOf()
    nondet dp = setOfMaps(DEVS, DEPTHS).oneOf()
    nondet g = setOfMaps(DEVS, 0.to(MAX_GEN)).oneOf()
    nondet f = setOfMaps(DEVS, FL0).oneOf()
    nondet a = 0.to(MAX_ARR).oneOf()
    nondet c = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet sm = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet rv = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet ls = Set(false, true).oneOf()
    nondet pf = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet e = 0.to(MAX_EV).oneOf()
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(s, h, dp, g, f, a, c, sm, rv, ls, pf, e, Set(), sn),
      st' = s, hi' = h, dep' = dp, kg' = g, fl' = f, arr' = a, conn' = c, strm' = sm, revoked' = rv, listed' = ls, proof' = pf, ev' = e,
      broken' = Set(), seen' = sn,
    }
  }
}

module tiny_ind { import inductive(I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "none").* from "./inductive" }
module small_ind { import inductive(I_MAX_ARR = 12, I_MAX_EV = 3, I_MUTANT = "none").* from "./inductive" }
module probe_refuse_early_ind { import inductive(I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "refuse_early").* from "./inductive" }
