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
  const I_MEMBER_BYTES: int
  const I_BUS_BYTES: int
  const I_MAX_ARR: int
  const I_MAX_EV: int
  const I_MUTANT: str
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = I_MEMBER_BYTES, BUS_BYTES = I_BUS_BYTES, MAX_ARR = I_MAX_ARR, MAX_EV = I_MAX_EV,
               STEP_MONITORS = false, MUTANT = I_MUTANT).* from "./relay"

  val ARRS = 1.to(MAX_ARR)
  val TAGS = Set("ownEvict", "busEvict", "busTwice", "refused", "busRefused", "lateRefused", "onlyIncoming", "genPurged", "stored", "shrink", "lateKept", "grantReplaced", "proofFound", "lateDropped",
                 "oldGenPurged", "floorPurged", "served", "reqAnswered", "forwarded0", "liveForwarded", "chunkForwarded",
                 "unsignedForwarded", "forwarded", "revokedPurge", "unlisted")

  // A stored object carries a key and the fields of its kind and nothing
  // else; an empty entry is NOOBJ.
  pure def objOk(o: Obj, a: int): bool =
    if (not(o.on)) o == NOOBJ
    else and {
      SL.contains(o.key), 1 <= o.arr, o.arr <= a,
      if (o.key._1 == "p") (SIZES.contains(o.size) and 1 <= o.depth and o.depth <= 2 and GENS.contains(o.gen) and o.floor == 0
                        and o.nonce == 0 and o.com == 0)
      else if (o.key._1 == "g") (o.size == 1 and o.depth == 0 and GENS.contains(o.gen) and FLOORS.contains(o.floor)
                             and NONCES.contains(o.nonce) and COMS.contains(o.com))
      else if (o.key._1 == "q") (o.size == 1 and o.depth == 0 and o.gen == 0 and o.floor == 0 and NONCES1.contains(o.nonce)
                             and o.com == 0)
      else (o.size == 1 and o.depth == 0 and o.gen == 0 and o.floor == 0 and o.nonce == 0 and o.com == 0),
    }

  def indInvOf(s: Store, h: int -> int, dp: int -> int, g: int -> int, f: int -> int, a: int,
               c: int -> bool, sm: int -> bool, rv: int -> bool, ls: bool, pf: int -> bool, e: int, b: Set[str],
               sn: Set[str]): bool = and {
    0 <= a, a <= MAX_ARR, 0 <= e, e <= MAX_EV,
    CHS.forall(c => NOS0.contains(h.get(c)) and DEPTHS.contains(dp.get(c)) and 0.to(MAX_GEN).contains(g.get(c))
                    and FL0.contains(f.get(c))),
    IDX.forall(i => objOk(s.get(i), a)),
    // one object per key, and rule 4 of Section B.10: arrival numbers are
    // distinct, so the eviction order is total
    IDX.forall(i => IDX.forall(j => (i < j and s.get(i).on and s.get(j).on)
                                    implies (s.get(i).key != s.get(j).key and s.get(i).arr != s.get(j).arr))),
    // R-REL-4: both limits hold
    total(s) <= BUS_BYTES, DEVS.forall(x => use(s, x) <= MEMBER_BYTES),
    // R-REL-6: nothing from or for a revoked device, no link to it, and a
    // relay without the relay right holds nothing and has no link
    IDX.forall(i => s.get(i).on implies not(rv.get(payer(s.get(i).key)) or rv.get(other(s.get(i).key)))),
    DEVS.forall(x => c.get(x) implies (not(rv.get(x)) and ls)),
    not(ls) implies IDX.forall(i => not(s.get(i).on)),
    // R-MEM-19: nothing from or for a stopped source, and no link to it
    IDX.forall(i => s.get(i).on implies not(pf.get(payer(s.get(i).key)) or pf.get(other(s.get(i).key)))),
    DEVS.forall(x => c.get(x) implies not(pf.get(x))),
    // R-CH-9, R-CH-10, R-CH-11: at most as many publications as the governing
    // depth, none above the newest, none below the floor, and, once the
    // channel has a grant, none of another generation
    CHS.forall(c => heldCount(s, c) <= dp.get(c)),
    IDX.forall(i => (s.get(i).on and s.get(i).key._1 == "p") implies {
      val c = s.get(i).key._2
      val n = s.get(i).key._3
      n <= h.get(c) and n >= f.get(c) and (g.get(c) == 0 or s.get(i).gen == g.get(c))
    }),
    // R-REL-3: every held grant is of its channel's highest generation
    IDX.forall(i => (s.get(i).on and s.get(i).key._1 == "g") implies s.get(i).gen == g.get(s.get(i).key._2)),
    // no monitor fired: one conjunct per monitor, so a solver checks each
    // on its own, and no tag outside the list
    not(b.contains("onlyVerified")), not(b.contains("nothingTransient")), not(b.contains("servedOnlyGranted")), not(b.contains("revokedPurged")), not(b.contains("stoppedPurged")), not(b.contains("quotasHold")), not(b.contains("fairShare")), not(b.contains("evictOrder")), not(b.contains("newestKept")), not(b.contains("joinsOnly")), not(b.contains("refusedNothing")), not(b.contains("latestGrant")), not(b.contains("proofKept")), not(b.contains("oldGenGone")), not(b.contains("floorPurge")), not(b.contains("evictsOnlyOwn")), not(b.contains("relayFloor")), not(b.contains("reqDeleted")), not(b.contains("replaceFrees")), not(b.contains("streamLinks")), not(b.contains("liveFromSource")), not(b.contains("unsignedFromSender")),
    b.subseteq(Set("onlyVerified", "nothingTransient", "servedOnlyGranted", "revokedPurged", "stoppedPurged", "quotasHold", "fairShare", "evictOrder", "newestKept", "joinsOnly", "refusedNothing", "latestGrant", "proofKept", "oldGenGone", "floorPurge", "evictsOnlyOwn", "relayFloor", "reqDeleted", "replaceFrees", "streamLinks", "liveFromSource", "unsignedFromSender")), sn.subseteq(TAGS),
  }
  val IndInv = indInvOf(st, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, broken, seen)


  // The eviction monitors of the quota step (evictsOnlyOwn, joinsOnly,
  // fairShare, evictOrder, newestKept) are pure functions of the store the
  // step starts from, the incoming key and its size. The inductive instance
  // leaves them out of the step (STEP_MONITORS = false) and proves them here
  // once, for every store of IndInv and every key the store does not hold:
  // the store a quota step starts from is the current one with entries
  // removed (a predecessor, publications below a floor, older generations),
  // and removing entries keeps every conjunct of IndInv, so it is again a
  // store of IndInv. The other monitors stay in the step.
  // true unless part p of the monitors fires for key k of size z
  def quotaOk(k: (str, int, int), z: int, p: str): bool = {
    val jn = k._1 == "j"
    val d = decide(st, k, z, jn and MUTANT != "join_evicts_any")
    (not(has(st, k)) and (d.ok or MUTANT == "refuse_after_evict"))
      implies not(evictPart(st, d, k, z, jn, ages(st), ages(d.m1), ages(d.s1), ages(d.sa), p))
  }
  // One symbolic key per check and one part per job: from a state of IndInv
  // the step only records whether part p holds for the key and size it
  // picks; the check is that it never records "quota".
  action quotaStep(p: str): bool = {
    nondet k = SL.oneOf()
    nondet z = SIZES.oneOf()
    all { k._1 == "p" or z == 1, keepAll(if (quotaOk(k, z, p)) Set() else Set("quota"), Set()) }
  }
  action ind_quota_own = quotaStep("own")
  action ind_quota_joins = quotaStep("joins")
  action ind_quota_fair = quotaStep("fair")
  action ind_quota_bus1 = quotaStep("bus1")
  action ind_quota_bus2 = quotaStep("bus2")
  action ind_quota_order0 = quotaStep("order0")
  action ind_quota_order1 = quotaStep("order1")
  action ind_quota_order2 = quotaStep("order2")
  action ind_quota_order3 = quotaStep("order3")
  action ind_quota_newest = quotaStep("newest")
  val QuotaLemma = not(broken.contains("quota"))
  // The premise of the lemma, checked: removing any one entry from a store
  // of IndInv gives a store of IndInv, so every store a quota step starts
  // from (the current one with a predecessor, publications below a floor or
  // older generations removed, one entry at a time) is one the lemma covers.
  action ind_remove = {
    nondet i = IDX.oneOf()
    commit(st.set(i, NOOBJ), hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, Set(), Set())
  }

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

  // A10 for relays: an object of a member that may store, that fits its
  // own limit once the member phase has evicted what it may evict (for a
  // join request: the member's other objects leave room for it), and whose
  // member stays within its equal share of the bus even at its limit, is
  // stored, whatever the other members hold: the member phase finds its own
  // victims and the bus phase finds the victims it needs among the members
  // above the average. The premise reads only the store before the step. A
  // replacing object frees its predecessor first; a publication is newer
  // than every held one of its channel (a late one may be refused). `place`
  // stores exactly when `decide` says so, given a free arrival number; the
  // arrival counter is bounded, so a relay at the bound is outside the claim.
  pure def min2(a: int, b: int): int = if (a < b) a else b
  pure def nonJoin(s: Store, x: int): int =
    IDX.fold(0, (acc, i) => if (s.get(i).on and payer(s.get(i).key) == x and s.get(i).key._1 != "j") acc + s.get(i).size else acc)
  def progressOf(k: (str, int, int), sz: int): bool = {
    val pm = payer(k)
    val s0 = delKey(st, k)
    val jn = k._1 == "j"
    val ownOk = if (jn) nonJoin(s0, pm) + sz <= MEMBER_BYTES else sz <= MEMBER_BYTES
    val capped = min2(use(s0, pm) + sz, MEMBER_BYTES)
    (listed and not(revoked.get(pm)) and not(proof.get(pm)) and arr < MAX_ARR and ownOk
     and times(capped, members(s0, pm, sz)) <= BUS_BYTES) implies decide(s0, k, sz, jn).ok
  }
  val Progress = and {
    PSL.forall(k => held(st, k._2).forall(n => n < k._3) implies SIZES.forall(sz => progressOf(k, sz))),
    GSL.union(QSL).union(JSL).forall(k => progressOf(k, 1)),
  }

  // ------------------------------------------- an arbitrary state of IndInv
  action indInit = {
    nondet on = setOfMaps(IDX, Set(false, true)).oneOf()
    nondet oKey = setOfMaps(IDX, SL).oneOf()
    nondet oArr = setOfMaps(IDX, ARRS).oneOf()
    nondet oSize = setOfMaps(IDX, SIZES).oneOf()
    nondet oDepth = setOfMaps(IDX, 1.to(2)).oneOf()
    nondet oGen = setOfMaps(IDX, GENS).oneOf()
    nondet oFloor = setOfMaps(IDX, FLOORS).oneOf()
    nondet oNonce = setOfMaps(IDX, NONCES).oneOf()
    nondet oCom = setOfMaps(IDX, COMS).oneOf()
    val s = IDX.mapBy(i => {
      val k = oKey.get(i)
      if (not(on.get(i))) NOOBJ
      else if (k._1 == "p") { ...NOOBJ, on: true, key: k, arr: oArr.get(i), size: oSize.get(i), depth: oDepth.get(i),
                              gen: oGen.get(i) }
      else if (k._1 == "g") { ...NOOBJ, on: true, key: k, arr: oArr.get(i), size: 1, gen: oGen.get(i), floor: oFloor.get(i),
                              nonce: oNonce.get(i), com: oCom.get(i) }
      else if (k._1 == "q") { ...NOOBJ, on: true, key: k, arr: oArr.get(i), size: 1, nonce: oNonce.get(i) }
      else { ...NOOBJ, on: true, key: k, arr: oArr.get(i), size: 1 }
    })
    nondet h = setOfMaps(CHS, NOS0).oneOf()
    nondet dp = setOfMaps(CHS, DEPTHS).oneOf()
    nondet g = setOfMaps(CHS, 0.to(MAX_GEN)).oneOf()
    nondet f = setOfMaps(CHS, FL0).oneOf()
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

module tiny_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "none").* from "./inductive" }
module small_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 12, I_MAX_EV = 3, I_MUTANT = "none").* from "./inductive" }
module probe_refuse_early_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "refuse_early").* from "./inductive" }
module probe_member_no_evict_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "member_no_evict").* from "./inductive" }
// Witness of the quota lemma: the mutant evict_other breaks the quota step, and its
// lemma part must fail (checks.json lemmaProbes).
module probe_evict_other_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "evict_other").* from "./inductive" }
// Witness of the quota lemma: the mutant join_evicts_any breaks the quota step, and its
// lemma part must fail (checks.json lemmaProbes).
module probe_join_evicts_any_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "join_evicts_any").* from "./inductive" }
// Witness of the quota lemma: the mutant late_evicts breaks the quota step, and its
// lemma part must fail (checks.json lemmaProbes).
module probe_late_evicts_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "late_evicts").* from "./inductive" }
// Witness of the quota lemma: the mutant evict_by_arrival breaks the quota step, and its
// lemma part must fail (checks.json lemmaProbes).
module probe_evict_by_arrival_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "evict_by_arrival").* from "./inductive" }
// Witness of the quota lemma: the mutant unfair breaks the quota step, and its
// lemma part must fail (checks.json lemmaProbes).
module probe_unfair_ind { import inductive(I_MEMBER_BYTES = 3, I_BUS_BYTES = 4, I_MAX_ARR = 8, I_MAX_EV = 2, I_MUTANT = "unfair").* from "./inductive" }

// The size of the link to the core model (core/link_relay.qnt, link_obl_relay.qnt):
// member quota 2, bus quota 4, twelve arrivals, two revocations or removals.
module link_ind { import inductive(I_MEMBER_BYTES = 2, I_BUS_BYTES = 4, I_MAX_ARR = 12, I_MAX_EV = 2, I_MUTANT = "none").* from "./inductive" }
