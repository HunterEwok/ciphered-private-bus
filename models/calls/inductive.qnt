// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the calls model (R-VER-3). Apalache proves three
// facts, each for all reachable states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive -Split), and
//   4. IndInv implies Progress (A10)      (--init=indInit --invariant=Progress, 0 steps)
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every such state, reachable or not.
module inductive {
  const I_MAX_NONCE: int
  const I_MAX_EP: int
  const I_RETAIN: int
  const I_MAX_RESETS: int
  const I_PP0: (str, int) -> int
  const I_MUTANT: str
  import calls(MAX_NONCE = I_MAX_NONCE, MAX_EP = I_MAX_EP, RETAIN = I_RETAIN, MAX_CALLS = 2, MAX_RESETS = I_MAX_RESETS, MAX_HEV = 2,
               MAX_PP = 2, PP0 = I_PP0, MUTANT = I_MUTANT).* from "./calls"

  // ------------------------------------------------------------ bounded types
  val ERAS = 0.to(MAX_RESETS)
  val NERAS = (-1).to(MAX_RESETS)
  val OWNERS = DEVS.union(Set(""))
  val EPS0 = 0.to(MAX_EP)
  val KEYS0 = 0.to(3)
  val NEXTS = 1.to(MAX_CALLS + 1)
  val TAGS = Set("staleNonce", "staleEpoch", "noRight", "staleView", "notServed", "executed", "epochRetryExecuted",
                 "mismatchRetryExecuted", "rootKey", "forgedDropped", "replyNoNonce", "reset", "reboot", "localRefusal",
                 "done", "lateReply", "neverSent", "unknown", "olderEpochOpened")

  pure def allowedOf(p: (str, int) -> int, v: str -> bool, d: str): bool =
    d == ROOT or (v.get(d) and ACTS.exists(a => p.get((d, a)) > 0))
  pure def nRetries(k: Cmd): int = (if (k.tE) 1 else 0) + (if (k.tM) 1 else 0)

  def indInvOf(sl: str -> int, te: int, is: int, ow: int -> str, ne: int -> int, er: int, us: int -> bool,
               sh: int -> bool, p: (str, int) -> int, v: str -> bool, pv: int, re: (str, int, int) -> Rep,
               ex: (str, int) -> bool, k: str -> Cmd, w: (str, int) -> int, h: int, ca: (str, int) -> CallR,
               bo: (str, int, int) -> Body, b: Set[str], sn: Set[str]): bool = and {
    EPS.contains(te), NONCES0.contains(is), ERAS.contains(er), 0 <= pv, pv <= MAX_PP, 0 <= h, h <= MAX_HEV,
    // nonces: issued in order, each to one device in one era; consumed and
    // shown only once issued
    NONCES.forall(n => if (n <= is) (DEVS.contains(ow.get(n)) and 0 <= ne.get(n) and ne.get(n) <= er)
                       else (ow.get(n) == "" and ne.get(n) == -1 and not(us.get(n)) and not(sh.get(n)))),
    // R-CALL-7: a slot holds a nonce issued to its own device in the current
    // era and not consumed, and only a device that may have a slot has one
    DEVS.forall(d => sl.get(d) != 0 implies and {
      sl.get(d) <= is, ow.get(sl.get(d)) == d, ne.get(sl.get(d)) == er, not(us.get(sl.get(d))), allowedOf(p, v, d),
    }),
    DEVS.forall(d => NONCES0.contains(sl.get(d))),
    // the passport: the root device is valid, a revoked device has no right
    v.get(ROOT),
    PK.forall(x => CLASSES.contains(p.get(x)) and CLASSES.contains(w.get(x)) and (not(v.get(x._1)) implies p.get(x) == 0)),
    // calls: started in order; an honest commander signs with the key of the
    // rule for the class it saw, the dishonest device with a key it holds
    CK.forall(x => {
      val c = ca.get(x)
      if (x._2 < k.get(x._1).next) and {
        c.on, ACTS.contains(c.act), CLASSES.contains(c.cls), KEYS.contains(c.key), hasKey(x._1, c.key),
        HONEST.contains(x._1) implies c.key == ruleKey(x._1, c.cls),
        x._1 == BAD implies (c.cls == 0 and not(c.idem)),
      } else (c == NOCALL and not(ex.get(x)))
    }),
    // bodies: of a started call, in order, over a nonce issued and an epoch
    // reached; the bodies of an honest call that is not idempotent share
    // the nonce of the first, and a confirmation-class call has one body
    BK.forall(x => {
      val d = x._1
      val y = bo.get(x)
      val c = ca.get((d, x._2))
      val kk = k.get(d)
      val cur = HONEST.contains(d) and x._2 == kk.next - 1
      if (y.sent) and {
        c.on, 1 <= y.nonce, y.nonce <= is, 1 <= y.ep, y.ep <= te,
        d == BAD implies x._3 == 0,
        (cur and kk.ph == 2) implies x._3 <= kk.b,
        not(cur and kk.ph == 1),
        (HONEST.contains(d) and not(c.idem)) implies y.nonce == bo.get((d, x._2, 0)).nonce,
        (HONEST.contains(d) and c.key != 1) implies x._3 == 0,
        HONEST.contains(d) implies y.ep <= kk.ep,
        x._3 > 0 implies bo.get((d, x._2, x._3 - 1)).sent,
        // the first body is no retry; a retry after a stale epoch carries the
        // nonce of the body before it
        Set(0, 1, 2).contains(y.rk), (x._3 == 0) == (y.rk == 0),
        y.rk == 2 implies y.nonce == bo.get((d, x._2, x._3 - 1)).nonce,
      } else (y == NOBODY and ((cur and kk.ph == 2) implies x._3 > kk.b))
    }),
    // replies: to a body whose nonce was consumed; a reply "done" means the
    // call was executed, and an executed honest call that is not idempotent
    // consumed the nonce of its first body
    BK.forall(x => {
      val r = re.get(x)
      if (r.st == 0) r == NOREP
      else and {
        bo.get(x).sent, us.get(bo.get(x).nonce), r.st <= 3, CLASSES.contains(r.code), NONCES0.contains(r.next),
        r.next <= is, r.code == 0 implies ex.get((x._1, x._2)),
      }
    }),
    CK.forall(x => ex.get(x) implies bo.get((x._1, x._2, 0)).sent),
    CK.forall(x => (ex.get(x) and HONEST.contains(x._1) and not(ca.get(x).idem)) implies us.get(bo.get((x._1, x._2, 0)).nonce)),
    // commanders
    DEVS.forall(d => {
      val kk = k.get(d)
      val i = curId(kk)
      and {
        NONCES0.contains(kk.nonce), kk.nonce <= is, EPS.contains(kk.ep), kk.ep <= te, NEXTS.contains(kk.next),
        0 <= kk.ph, kk.ph <= 2, BS.contains(kk.b), 0 <= kk.rs, kk.rs <= 1,
        kk.ph != 0 implies (kk.next >= 2 and kk.nonce == 0),
        kk.gone implies (kk.ph == 0 and kk.nonce == 0),
        kk.mism implies kk.ph == 2,
        kk.ph == 2 implies kk.b == nRetries(kk),
        kk.ph == 1 implies (kk.b == 0 and not(kk.tE) and not(kk.tM)),
        d == BAD implies kk == { ...IDLE, next: kk.next },
      }
    }),
    b == Set(), sn.subseteq(TAGS),
  }
  val IndInv = indInvOf(slots, tep, issued, owner, nera, era, used, shown, pp, valid, ppv, rep, execd, cm, vw, hev, call,
                        body, broken, seen)

  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  action ind_stepAnswer = stepAnswer
  action ind_stepCall = stepCall
  action ind_stepForge = stepForge
  action ind_stepReply = stepReply
  action ind_stepReset = stepReset
  action ind_stepRotate = stepRotate
  action ind_stepPp = stepPp
  action ind_stepRevoke = stepRevoke
  action ind_stepStart = stepStart
  action ind_stepRefuse = stepRefuse
  action ind_stepLearn = stepLearn
  action ind_stepCmdReply = stepCmdReply
  action ind_stepMismatch = stepMismatch
  action ind_stepEpoch = stepEpoch
  action ind_stepClaim = stepClaim
  action ind_stepCmdReset = stepCmdReset
  action ind_stepGone = stepGone
  action ind_stepView = stepView
  action ind_stepBad = stepBad

  // A10 for calls: an honest commander's call in flight always has a
  // helpful input. Each conjunct names a situation of the call and states
  // that the actions that move it on are enabled, with the facts their
  // guards need that only the inductive invariant gives (the latest body
  // was sent, the slot holds a nonce of the commander's own of this era and
  // not yet used, a retry is still allowed because the latest body counts
  // the retries made, a reply is to a body that was sent and consumed).
  // - Waiting for a nonce: the target answers a device it may hold a slot
  //   for, the answer is taken, and the nonce in the slot is the
  //   commander's own, of this era, unused, so the body sent with it is
  //   accepted.
  // - Its latest body carries the nonce of its slot and an epoch the target
  //   keeps: the body was sent and is consumed, leaving a reply to be sent.
  // - Its latest body carries the nonce of its slot and is sealed to an
  //   epoch the target no longer keeps, the call is automatic and not yet
  //   retried for the epoch: the body was sent, the target refuses it with
  //   the claim of the current epoch, the claim is taken and the call
  //   retried with it.
  // - Its latest body carries another nonce than the slot's, the call is
  //   idempotent and automatic and not yet retried for a mismatch: the body
  //   was sent, the target refuses it with the slot's nonce in the open
  //   (making a slot when there is none), and the call is retried with it.
  // - A reply to one of its bodies is pending or sent while the commander
  //   is valid: it was made for a body that was sent and consumed, it is
  //   sent, and it is taken, which ends the call.
  // - A call in flight at the previous "reset nonces" event ends at the next
  //   one, so no call stays in flight for good (R-CALL-8).
  // Issued nonces and reset events are bounded, so a target at the bound is
  // outside the claim.
  def progressOf(c: str): bool = {
    val k = cm.get(c)
    val i = curId(k)
    val y = body.get((c, i, k.b))
    val x = call.get((c, i))
    val hc = HONEST.contains(c) and not(k.gone)
    val sl = slots.get(c)
    val fresh = owner.get(sl) == c and nera.get(sl) == era and not(used.get(sl))
    and {
      (hc and k.ph == 1 and allowed(c) and (sl != 0 or issued < MAX_NONCE))
        implies (answerOk(c) and learnOk(k) and (sl != 0 implies fresh)),
      (hc and k.ph == 2 and y.nonce == sl and epochOk(y.ep) and issued < MAX_NONCE and rep.get((c, i, k.b)).st == 0)
        implies (y.sent and sl != 0 and fresh and callRep(c, i, k.b, 0, issued + 1).get((c, i, k.b)).st == 1),
      (hc and k.ph == 2 and y.nonce == sl and not(epochOk(y.ep)) and not(k.tE) and x.key == 1)
        implies (y.sent and sl != 0 and refusalTaken(k, y, tep) and epochOk(tep) and epochRetry(k, x)),
      (hc and k.ph == 2 and y.nonce != sl and x.idem and x.key == 1 and not(k.tM) and (sl != 0 or (allowed(c) and issued < MAX_NONCE)))
        implies (y.sent and mismatchRetry(k, x)),
      BS.forall(b => {
        val r = rep.get((c, i, b))
        (hc and k.ph == 2 and b <= k.b and (r.st == 1 or r.st == 2) and valid.get(c))
          implies (body.get((c, i, b)).sent and used.get(body.get((c, i, b)).nonce) and replyOk(k, b, { ...r, st: 2 }))
      }),
      (HONEST.contains(c) and k.ph != 0 and k.rs == 1 and hev < MAX_HEV) implies afterReset(k).ph == 0,
    }
  }
  val Progress = DEVS.forall(c => progressOf(c))

  // ------------------------------------------- an arbitrary state of IndInv
  action indInit = {
    nondet sl = setOfMaps(DEVS, NONCES0).oneOf()
    nondet te = EPS.oneOf()
    nondet is = NONCES0.oneOf()
    nondet ow = setOfMaps(NONCES, OWNERS).oneOf()
    nondet ne = setOfMaps(NONCES, NERAS).oneOf()
    nondet er = ERAS.oneOf()
    nondet us = setOfMaps(NONCES, Set(false, true)).oneOf()
    nondet sh = setOfMaps(NONCES, Set(false, true)).oneOf()
    nondet p = setOfMaps(PK, CLASSES).oneOf()
    nondet v = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet pv = 0.to(MAX_PP).oneOf()
    nondet rSt = setOfMaps(BK, 0.to(3)).oneOf()
    nondet rCode = setOfMaps(BK, CLASSES).oneOf()
    nondet rNext = setOfMaps(BK, NONCES0).oneOf()
    val re = BK.mapBy(x => { st: rSt.get(x), code: rCode.get(x), next: rNext.get(x) })
    nondet ex = setOfMaps(CK, Set(false, true)).oneOf()
    nondet kNonce = setOfMaps(DEVS, NONCES0).oneOf()
    nondet kEp = setOfMaps(DEVS, EPS).oneOf()
    nondet kNext = setOfMaps(DEVS, NEXTS).oneOf()
    nondet kPh = setOfMaps(DEVS, 0.to(2)).oneOf()
    nondet kB = setOfMaps(DEVS, BS).oneOf()
    nondet kTE = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet kTM = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet kMism = setOfMaps(DEVS, Set(false, true)).oneOf()
    nondet kRs = setOfMaps(DEVS, 0.to(1)).oneOf()
    nondet kGone = setOfMaps(DEVS, Set(false, true)).oneOf()
    val k = DEVS.mapBy(d => { nonce: kNonce.get(d), ep: kEp.get(d), next: kNext.get(d), ph: kPh.get(d), b: kB.get(d),
                              tE: kTE.get(d), tM: kTM.get(d), mism: kMism.get(d), rs: kRs.get(d), gone: kGone.get(d) })
    nondet w = setOfMaps(PK, CLASSES).oneOf()
    nondet h = 0.to(MAX_HEV).oneOf()
    nondet cOn = setOfMaps(CK, Set(false, true)).oneOf()
    nondet cAct = setOfMaps(CK, ACTS).oneOf()
    nondet cIdem = setOfMaps(CK, Set(false, true)).oneOf()
    nondet cKey = setOfMaps(CK, KEYS).oneOf()
    nondet cCls = setOfMaps(CK, CLASSES).oneOf()
    val ca = CK.mapBy(x => { on: cOn.get(x), act: cAct.get(x), idem: cIdem.get(x), key: cKey.get(x), cls: cCls.get(x) })
    nondet bSent = setOfMaps(BK, Set(false, true)).oneOf()
    nondet bNonce = setOfMaps(BK, NONCES0).oneOf()
    nondet bEp = setOfMaps(BK, EPS0).oneOf()
    nondet bRk = setOfMaps(BK, 0.to(2)).oneOf()
    val bo = BK.mapBy(x => { sent: bSent.get(x), nonce: bNonce.get(x), ep: bEp.get(x), rk: bRk.get(x) })
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(sl, te, is, ow, ne, er, us, sh, p, v, pv, re, ex, k, w, h, ca, bo, Set(), sn),
      slots' = sl, tep' = te, issued' = is, owner' = ow, nera' = ne, era' = er, used' = us, shown' = sh, pp' = p,
      valid' = v, ppv' = pv, rep' = re, execd' = ex, cm' = k, vw' = w, hev' = h, call' = ca, body' = bo,
      broken' = Set(), seen' = sn,
    }
  }
}

module tiny_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "none").* from "./inductive" }
module small_ind { import inductive(I_MAX_NONCE = 7, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 2, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "none").* from "./inductive" }
module probe_no_reply_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "no_reply").* from "./inductive" }
module probe_no_epoch_retry_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "no_epoch_retry").* from "./inductive" }
module probe_strict_epoch_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "strict_epoch").* from "./inductive" }
module probe_keep_in_flight_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "keep_in_flight").* from "./inductive" }
module probe_no_answer_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "no_answer").* from "./inductive" }
module probe_no_mismatch_retry_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "no_mismatch_retry").* from "./inductive" }
module probe_reply_dropped_ind { import inductive(I_MAX_NONCE = 5, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 1, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "reply_dropped").* from "./inductive" }

// The sizes of the link to the core (models/core/link_calls.qnt): the core's
// nonces, epochs and retained epoch. In link_named_ind the core's root
// device maps to `a` and keeps the passport of `a`; in link_unnamed_ind it
// maps to the calls model's root device, whose passport names neither class
// (the commanders are `b` alone in the core instance).
module link_named_ind { import inductive(I_MAX_NONCE = 3, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 2, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "none").* from "./inductive" }
module link_unnamed_ind { import inductive(I_MAX_NONCE = 3, I_MAX_EP = 3, I_RETAIN = 2, I_MAX_RESETS = 2, I_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 0, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), I_MUTANT = "none").* from "./inductive" }
