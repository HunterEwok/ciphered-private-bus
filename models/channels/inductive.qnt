// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the channels model (R-VER-3). Apalache proves
// three facts, each for all reachable states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive -Split), and
//   4. IndInv implies Progress (A10)      (--init=indInit --invariant=Progress, 0 steps)
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every such state, reachable or not.
module inductive {
  const I_DEVICES: Set[str]
  const I_NO_READ: Set[str]
  const I_LATE: Set[str]
  const I_MAX_RCH: int
  const I_MAX_KID: int
  const I_MAX_NO: int
  const I_MAX_DEPTH: int
  const I_BLOCK: int
  const I_MAX_REQ: int
  const I_MUTANT: str
  import channels(DEVICES = I_DEVICES, NO_READ = I_NO_READ, MAX_RCH = I_MAX_RCH, LATE = I_LATE, MAX_KID = I_MAX_KID, MAX_NO = I_MAX_NO,
                  MAX_DEPTH = I_MAX_DEPTH, BLOCK = I_BLOCK, MAX_REQ = I_MAX_REQ, MUTANT = I_MUTANT).* from "./channels"

  // ------------------------------------------------------------ bounded types
  val NOS0 = 0.to(MAX_NO)
  val NEXTS = 1.to(MAX_NO + BLOCK)
  val RESV = 0.to(MAX_NO + BLOCK - 1)
  val FLOORS0 = 0.to(MAX_NO + BLOCK)
  val CNTS = 0.to(MAX_REQ)
  val TAGS = Set("joined", "rotateAfterRemove", "answered", "clear", "grant", "newKeyAccepted", "accept", "shrink",
                 "lateClear", "refill", "higherSeen", "joinedOpenRead", "readGiven", "readTaken", "readRegained",
                 "reissueAsks")

  // Keys: key i has generation i, keys are made in order, and the first
  // number under each is not below the one before.
  def keysOk(m: int, s: Src, kg: int -> int, kf: int -> int): bool = and {
    KIDS0.contains(m), s.kid == m, s.gen == m, s.keyOk implies m > 0, s.mark implies m > 0,
    KIDS.forall(i => if (i <= m) kg.get(i) == i and 1 <= kf.get(i) and kf.get(i) <= s.nextNo
                     else kg.get(i) == 0 and kf.get(i) == 0),
    KIDS.forall(i => KIDS.forall(j => (i < j and j <= m) implies kf.get(i) <= kf.get(j))),
    NEXTS.contains(s.nextNo), RESV.contains(s.reserved), s.nextNo <= s.reserved + 1,
  }
  // A publication: under a key made, numbered below the next number, inside
  // the numbers of its key (from its first, below the next key's first).
  def pubOk(m: int, s: Src, kf: int -> int, p: Pub, no: int): bool =
    if (not(p.made)) p == NOPUB
    else and {
      no < s.nextNo, 1 <= p.kid, p.kid <= m, DEPTHS.contains(p.depth), kf.get(p.kid) <= no,
      p.kid < m implies no < kf.get(p.kid + 1),
    }

  def rdblOf(o: bool, v: str -> bool, rrs: str -> bool, c: str -> bool, d: str): bool = v.get(d) and rrs.get(d) and (o or c.get(d))
  def gAnyOf(gr: (int, str, int, int) -> bool, k: int, d: str): bool = FLOORS.exists(f => NONCES.exists(n => gr.get((k, d, f, n))))

  def indInvOf(o: bool, s: Src, sr: int -> bool, tg: str -> bool, ar: str -> bool, m: int, kg: int -> int, kf: int -> int,
               v: str -> bool, rrs: str -> bool, sv: str -> int, rc: str -> int, ra: (str, int) -> bool, c: str -> bool, ak: str -> int, j: str -> bool, p: int -> Pub,
               gr: (int, str, int, int) -> bool, rq: (str, int) -> bool, rf: (str, int) -> int,
               r: str -> Rd, rt: (str, int) -> bool, b: Set[str], sn: Set[str]): bool = {
    val sf = minOf(sr, s.nextNo)
    and {
      keysOk(m, s, kg, kf),
      NOS.forall(no => pubOk(m, s, kf, p.get(no), no)),
      // the source's window: publications of the current key, retained ones
      NOS.forall(no => sr.get(no) implies (p.get(no).made and p.get(no).kid == s.kid and p.get(no).depth > 0)),
      // the device sets
      DEVICES.forall(d => and {
        0 <= rc.get(d), rc.get(d) <= MAX_RCH,
        // the versions of the passport: the first one as at the start, none
        // above the latest; the source holds one of them
        ra.get((d, 0)) == not(NO_READ.contains(d)),
        0.to(MAX_RCH).forall(w => w > rc.get(d) implies not(ra.get((d, w)))),
        0 <= sv.get(d), sv.get(d) <= rc.get(d), rrs.get(d) == ra.get((d, sv.get(d))),
        // a device without the read right at the start that never had it given
        (NO_READ.contains(d) and rc.get(d) == 0) implies not(rrs.get(d)),
        (not(NO_READ.contains(d)) and rc.get(d) == 0) implies rrs.get(d),
        (LATE.contains(d) and not(j.get(d))) implies not(v.get(d)),
        not(LATE.contains(d)) implies not(j.get(d)),
        0 <= ak.get(d), ak.get(d) <= m,
        tg.get(d) implies (not(o) and m > 0),
        ar.get(d) implies (m > 0 and (LATE.contains(d) implies j.get(d))),
        // R-CH-5: while the channel is not marked, a reader of the current
        // key is granted it or still to be
        (m > 0 and not(o) and not(s.mark) and ar.get(d) and rdblOf(o, v, rrs, c, d)) implies (tg.get(d) or gAnyOf(gr, s.kid, d)),
        // a reader when the current key was made stays one until the
        // channel is marked: losing the read right, the membership or the
        // configuration marks it in the same event (R-CH-5)
        (m > 0 and not(s.mark) and ar.get(d)) implies rdblOf(o, v, rrs, c, d),
        // P5: a device that is no longer a reader holds the current key only
        // while the channel is marked
        (m > 0 and gAnyOf(gr, s.kid, d) and not(rdblOf(o, v, rrs, c, d))) implies s.mark,
        // R-CH-6: a configured reader added after the current key was made
        // waits for a new key
        (not(o) and c.get(d) and 0 < s.kid and s.kid <= ak.get(d)) implies s.mark,
      }),
      // grants: of a key made, never to a device without the read right,
      // with a floor between the first number of the key and the source's
      // floor (below the next key's first), and the answer to a request
      // carries a floor not below the source's floor when it was made
      GKEYS.forall(g => gr.get(g) implies and {
        g._1 <= m, not(NO_READ.contains(g._2)) or rc.get(g._2) > 0, kf.get(g._1) <= g._3, g._3 <= sf,
        g._1 < m implies g._3 <= kf.get(g._1 + 1),
        g._4 > 0 implies (rq.get((g._2, g._4)) and g._3 >= rf.get((g._2, g._4))),
      }),
      RKEYS.forall(x => if (rq.get(x)) (x._2 <= r.get(x._1).cnt and 1 <= rf.get(x) and rf.get(x) <= sf) else rf.get(x) == 0),
      // readers
      DEVICES.forall(d => {
        val x = r.get(d)
        val rs = NOS.filter(y => rt.get((d, y)))
        and {
          CNTS.contains(x.cnt), x.pend == 0 or (x.pend == x.cnt and rq.get((d, x.pend))),
          DEPTHS.contains(x.depth), NOS0.contains(x.hiNo), x.hiNo < s.nextNo, FLOORS0.contains(x.floor),
          not(x.sub) implies (x == { ...NORD, srcOk: x.srcOk, rr: x.rr, pv: x.pv, cnt: x.cnt } and rs == Set()),
          not(x.srcOk) implies (x.kid == 0 and x.pend == 0 and rs == Set()),
          not(x.rr) implies (x.kid == 0 and x.pend == 0 and rs == Set()),
          // the reader's own view of its right is a version the Root made
          0 <= x.pv, x.pv <= rc.get(d), x.rr == ra.get((d, x.pv)),
          (x.sub and x.srcOk and x.rr and x.kid == 0) implies x.need,
          x.kid != 0 implies (x.kid == x.lastKid and x.floor >= kf.get(x.kid)),
          KIDS0.contains(x.lastKid), x.lastKid <= m, x.hiGen == x.lastKid,
          // the generation that made the key invalid is one the source made,
          // and the key stays due until a grant of it
          KIDS0.contains(x.needGen), x.needGen <= m, (x.sub and x.srcOk and x.rr and x.needGen > x.hiGen) implies x.need,
          (NO_READ.contains(d) and rc.get(d) == 0) implies x.lastKid == 0,
          x.sub implies (x.lastKid != 0 implies x.floor >= 1),
          // what it retains: under the key it holds, in its window, at most
          // its depth, none of depth 0, none below a retained clearing one
          rs.size() <= x.depth,
          rs.forall(y => and { p.get(y).made, x.kid != 0, p.get(y).kid == x.kid, p.get(y).depth > 0, x.floor <= y, y <= x.hiNo }),
          rs.forall(cl => p.get(cl).empty implies (x.floor >= cl and rs.forall(y => y >= cl))),
        }
      }),
      b == Set(), sn.subseteq(TAGS),
    }
  }
  val IndInv = indInvOf(openCh, src, srcRet, toGrant, atRot, made, kidGen, kidFirst, valid, rr, srcV, rch, rrAt, cfg, addKid, joined, pubs, grants,
                        reqs, reqFloor, rd, ret, broken, seen)

  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  action ind_stepLeave = stepLeave
  action ind_stepJoin = stepJoin
  action ind_stepCfgAdd = stepCfgAdd
  action ind_stepCfgRemove = stepCfgRemove
  action ind_stepRotate = stepRotate
  action ind_stepNewKey = stepNewKey
  action ind_stepGrant = stepGrant
  action ind_stepPublish = stepPublish
  action ind_stepSrcReboot = stepSrcReboot
  action ind_stepSubscribe = stepSubscribe
  action ind_stepUnsubscribe = stepUnsubscribe
  action ind_stepRequest = stepRequest
  action ind_stepRecvGrant = stepRecvGrant
  action ind_stepRecvPub = stepRecvPub
  action ind_stepSrcGone = stepSrcGone
  action ind_stepSrcBack = stepSrcBack
  action ind_stepRdReboot = stepRdReboot
  action ind_stepRightChange = stepRightChange
  action ind_stepSrcRight = stepSrcRight
  action ind_stepRdRight = stepRdRight

  // A10 for channels: a reader of the channel with a pending key request
  // gets the answer. While the source must rotate (no key, or the mark), the
  // helpful input is a new key, after which the source may answer the
  // request (it was made, and the source puts its nonce in the answer); then
  // the source's grant of the current key with the request's nonce; then the
  // reader accepting that grant, which ends the request, since the current
  // key's generation is not below the one that made the reader's key invalid. Keys made in a run are bounded, so a reader at the
  // bound with a source that must rotate is outside the claim.
  def progressOf(d: str): bool = {
    val x = rd.get(d)
    val answer = FLOORS.exists(f => grants.get((src.kid, d, f, x.pend)) and grantOk(d, src.kid)
                                     and onGrant(d, src.kid, f, x.pend).x.pend == 0)
    val viable = x.sub and x.srcOk and x.rr and readable(d) and x.pend != 0 and (made < MAX_KID or not(mustRotate))
    viable implies (
      if (mustRotate) rotateOk and reqs.get((d, x.pend)) and answerNonce(x.pend) == x.pend
      else if (not(FLOORS.exists(f => grants.get((src.kid, d, f, x.pend))))) grantGuard(d, x.pend) and answerNonce(x.pend) == x.pend
      else answer)
  }
  val Progress = DEVICES.forall(d => progressOf(d))

  // ------------------------------------------- an arbitrary state of IndInv
  action indInit = {
    nondet o = Set(false, true).oneOf()
    nondet m = KIDS0.oneOf()
    nondet sKeyOk = Set(false, true).oneOf()
    nondet sMark = Set(false, true).oneOf()
    nondet sNext = NEXTS.oneOf()
    nondet sRes = RESV.oneOf()
    val s = { gen: m, kid: m, keyOk: sKeyOk, mark: sMark, nextNo: sNext, reserved: sRes }
    nondet sr = setOfMaps(NOS, Set(false, true)).oneOf()
    nondet tg = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet ar = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet kf0 = setOfMaps(KIDS, NEXTS).oneOf()
    val kg = KIDS.mapBy(i => if (i <= m) i else 0)
    val kf = KIDS.mapBy(i => if (i <= m) kf0.get(i) else 0)
    nondet v = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet rrs = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet rc = setOfMaps(DEVICES, 0.to(MAX_RCH)).oneOf()
    nondet sv = setOfMaps(DEVICES, 0.to(MAX_RCH)).oneOf()
    nondet ra = setOfMaps(RRK, Set(false, true)).oneOf()
    nondet c = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet ak = setOfMaps(DEVICES, KIDS0).oneOf()
    nondet j = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet pMade = setOfMaps(NOS, Set(false, true)).oneOf()
    nondet pKid = setOfMaps(NOS, KIDS).oneOf()
    nondet pDepth = setOfMaps(NOS, DEPTHS).oneOf()
    nondet pEmpty = setOfMaps(NOS, Set(false, true)).oneOf()
    val p = NOS.mapBy(no => if (pMade.get(no)) { made: true, kid: pKid.get(no), depth: pDepth.get(no), empty: pEmpty.get(no) } else NOPUB)
    nondet gr = setOfMaps(GKEYS, Set(false, true)).oneOf()
    nondet rq = setOfMaps(RKEYS, Set(false, true)).oneOf()
    nondet rf = setOfMaps(RKEYS, FLOORS0).oneOf()
    nondet xSub = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet xOk = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet xRr = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet xPv = setOfMaps(DEVICES, 0.to(MAX_RCH)).oneOf()
    nondet xKid = setOfMaps(DEVICES, KIDS0).oneOf()
    nondet xLast = setOfMaps(DEVICES, KIDS0).oneOf()
    nondet xHiNo = setOfMaps(DEVICES, NOS0).oneOf()
    nondet xFloor = setOfMaps(DEVICES, FLOORS0).oneOf()
    nondet xDepth = setOfMaps(DEVICES, DEPTHS).oneOf()
    nondet xPend = setOfMaps(DEVICES, CNTS).oneOf()
    nondet xCnt = setOfMaps(DEVICES, CNTS).oneOf()
    nondet xNeed = setOfMaps(DEVICES, Set(false, true)).oneOf()
    nondet xNeedGen = setOfMaps(DEVICES, KIDS0).oneOf()
    val r = DEVICES.mapBy(d => { sub: xSub.get(d), srcOk: xOk.get(d), rr: xRr.get(d), pv: xPv.get(d), kid: xKid.get(d), lastKid: xLast.get(d), hiGen: xLast.get(d),
                                 hiNo: xHiNo.get(d), floor: xFloor.get(d), depth: xDepth.get(d), pend: xPend.get(d), cnt: xCnt.get(d),
                                 need: xNeed.get(d), needGen: xNeedGen.get(d) })
    nondet rt = setOfMaps(RETK, Set(false, true)).oneOf()
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(o, s, sr, tg, ar, m, kg, kf, v, rrs, sv, rc, ra, c, ak, j, p, gr, rq, rf, r, rt, Set(), sn),
      openCh' = o, src' = s, srcRet' = sr, toGrant' = tg, atRot' = ar, made' = m, kidGen' = kg, kidFirst' = kf,
      valid' = v, rr' = rrs, srcV' = sv, rch' = rc, rrAt' = ra, cfg' = c, addKid' = ak, joined' = j, pubs' = p, grants' = gr, reqs' = rq, reqFloor' = rf,
      rd' = r, ret' = rt, broken' = Set(), seen' = sn,
    }
  }
}

// The size of tiny.
module tiny_ind {
  import inductive(I_DEVICES = Set("a", "b", "n"), I_NO_READ = Set("n"), I_LATE = Set("b"), I_MAX_RCH = 2, I_MAX_DEPTH = 2, I_BLOCK = 2, I_MAX_KID = 2, I_MAX_NO = 4, I_MAX_REQ = 1, I_MUTANT = "none").* from "./inductive"
}
// The agreed size (README).
module small_ind {
  import inductive(I_DEVICES = Set("a", "b", "n"), I_NO_READ = Set("n"), I_LATE = Set("b"), I_MAX_RCH = 2, I_MAX_DEPTH = 2, I_BLOCK = 2, I_MAX_KID = 3, I_MAX_NO = 5, I_MAX_REQ = 2, I_MUTANT = "none").* from "./inductive"
}
// Probe: a reader rejects a grant of its own generation and key, so the
// answer to its request never ends it; "IndInv implies Progress" must fail.
module probe_reject_equal_gen_ind {
  import inductive(I_DEVICES = Set("a", "b", "n"), I_NO_READ = Set("n"), I_LATE = Set("b"), I_MAX_RCH = 2, I_MAX_DEPTH = 2, I_BLOCK = 2, I_MAX_KID = 2, I_MAX_NO = 4, I_MAX_REQ = 1, I_MUTANT = "reject_equal_gen").* from "./inductive"
}
// Probe: the source answers a key request without its nonce; "IndInv
// implies Progress" must fail.
module probe_answer_wrong_nonce_ind {
  import inductive(I_DEVICES = Set("a", "b", "n"), I_NO_READ = Set("n"), I_LATE = Set("b"), I_MAX_RCH = 2, I_MAX_DEPTH = 2, I_BLOCK = 2, I_MAX_KID = 2, I_MAX_NO = 4, I_MAX_REQ = 1, I_MUTANT = "answer_wrong_nonce").* from "./inductive"
}
// Probe: the source cannot make a new key while the channel is marked, so a
// pending request is never answered; "IndInv implies Progress" must fail.
module probe_rotate_blocked_ind {
  import inductive(I_DEVICES = Set("a", "b", "n"), I_NO_READ = Set("n"), I_LATE = Set("b"), I_MAX_RCH = 2, I_MAX_DEPTH = 2, I_BLOCK = 2, I_MAX_KID = 2, I_MAX_NO = 4, I_MAX_REQ = 1, I_MUTANT = "rotate_blocked").* from "./inductive"
}
// The instance the core model projects onto (models/core, step 2 of the
// link): readers r and b, every passport starting at version 0 without the
// read right and before admission, every number persisted (BLOCK 1).
module link_ind {
  import inductive(I_DEVICES = Set("r", "b"), I_NO_READ = Set("r", "b"), I_LATE = Set("r", "b"), I_MAX_RCH = 3, I_MAX_DEPTH = 2,
                   I_BLOCK = 1, I_MAX_KID = 2, I_MAX_NO = 3, I_MAX_REQ = 3, I_MUTANT = "none").* from "./inductive"
}
