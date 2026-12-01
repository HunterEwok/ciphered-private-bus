// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Calls: one target and the devices that call it; nonce requests, the nonce
// slots, the order of the target's checks, the two open refusals and the
// commander's automatic retries, the reply and its next nonce, "reset
// nonces" and reboot of the target, "reset nonces" at a commander and the
// one call in flight, rotation of the target's sealing key, changes of the
// target's passport and revocation, the target ceasing to be valid at a
// commander, and the commander's choice of the signing key (Sections 10.1,
// 10.2). This is the fourth of the small models of gate G0 (see README.md).
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures, sealing and the reply's encryption are perfect: nobody signs
//   with a key it does not hold, opens a command or a reply, or forges a
//   signed sealing key claim. Nonces are fresh values from a counter: a
//   random 16-byte nonce is not guessed and does not repeat by chance. The
//   value 0 stands for "no nonce".
// - The network and every relay are a pool of every call body and reply ever
//   sent; any of them reaches its end at any time, any number of times, or
//   never. Nonce answers and the two refusals are unsigned and travel in the
//   open, so the adversary shows a commander any nonce value that appeared in
//   the open, and replays any sealing key claim the target ever signed. It
//   also sends bodies with a signature that does not verify, under the name
//   of any device and with any nonce seen in the open (`targetForge`).
// - One target: each target keeps its own slots, its own passport and its own
//   key epoch, so two targets share nothing, and a body for another target
//   carries a nonce this target never issued, which the adversary already
//   supplies.
// - A call names one of two actions; arguments, data and streams are not
//   modelled. The checks after the nonce is consumed that belong to streams
//   and handlers (action served, streams carried, a free stream slot) are one
//   nondeterministic outcome "not served". The halt of a target is the
//   membership model's (R-MEM-10).
// - Membership is reduced to what the target's passport says: the class of
//   each action for each device (none, automatic, confirmation), and whether
//   the device is valid. A passport change sets one class of one device; a
//   revocation clears a device for good. The root device is never revoked.
//   At a commander, the target stays valid or stops being valid once.
// - Processing at the target is instantaneous up to the reply: an executed
//   call leaves a reply that is sent in a later step, so the slot can be
//   erased between the call and its reply (R-CALL-5). Slots live in RAM only;
//   the order "erase, then execute" of R-CALL-5 is a property of the
//   implementation (storage test), not of this model.
// - Device `x` is dishonest: it holds its own device and user-presence keys,
//   signs any action with them, ignores the retry rules, and learns the next
//   nonces of its own replies. The other devices follow the rules.
module calls {
  // ---------------------------------------------------------------- parameters
  const MAX_NONCE: int    // nonces the target may issue
  const MAX_EP: int       // highest sealing key epoch of the target
  const RETAIN: int       // sealing key epochs the target keeps (R-KEY-4)
  const MAX_CALLS: int    // calls each device may start
  const MAX_RESETS: int   // "reset nonces" events and reboots of the target
  const MAX_HEV: int      // "reset nonces" events at the commanders, together
  const MAX_PP: int       // passport changes and revocations together
  const MUTANT: str       // "none", or a deliberate defect (R-VER-2)

  // --------------------------------------------------------------------- names
  val ROOT = "r"                          // the root device of the generation
  val BAD = "x"                           // the dishonest device
  val HONEST = Set("a", "b", "r")
  val DEVS = HONEST.union(Set(BAD))
  val PRESENCE = Set("a", "r", "x")       // devices that hold a user-presence key
  val ACTS = Set(1, 2)
  // Classes of an action under the passport: 0 no right, 1 automatic, 2
  // confirmation. Keys: 1 device key, 2 user-presence key, 3 root key, 0 none.
  val CLASSES = 0.to(2)
  val KEYS = 1.to(3)
  val NONCES = 1.to(MAX_NONCE)
  val NONCES0 = 0.to(MAX_NONCE)
  val EPS = 1.to(MAX_EP)
  val IDS = 1.to(MAX_CALLS)
  val BS = 0.to(2)                        // a call's bodies: the first and at most two retries
  val CK = tuples(DEVS, IDS)
  val BK = tuples(DEVS, IDS, BS)
  val PK = tuples(DEVS, ACTS)

  // The target's passport at the start: `a` has both classes and a
  // user-presence key; `b` only the automatic action; the root device only
  // the automatic action under its own keys; `x` nothing.
  pure val PP0: (str, int) -> int = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0,
                                         ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0)

  // --------------------------------------------------------------------- types
  // A commander's state for this target: the nonce it holds, the epoch of the
  // target's key it knows, its next call, the phase of the call in flight
  // (0 none, 1 waiting for a nonce, 2 sent), the index of its latest body,
  // the retries made after each kind of refusal, whether a mismatch came
  // back, the "reset nonces" events seen while in flight, and whether the
  // target stopped being valid.
  type Cmd = { nonce: int, ep: int, next: int, ph: int, b: int, tE: bool, tM: bool, mism: bool, rs: int, gone: bool }
  // A call: the action, whether the application marked it idempotent, the
  // signing key, and the class the commander saw when it chose the key.
  type CallR = { on: bool, act: int, idem: bool, key: int, cls: int }
  // rk: 0 the first body, 1 a retry after a mismatch, 2 a retry after a stale epoch.
  type Body = { sent: bool, nonce: int, ep: int, rk: int }
  // A reply to one body: 0 none, 1 executed and not yet sent, 2 sent, 3 not
  // sent (the device is no longer valid, or the target rebooted and lost the
  // reply key); result 0 done, 1 no right, 2 not served.
  type Rep = { st: int, code: int, next: int }

  pure val IDLE: Cmd = { nonce: 0, ep: 1, next: 1, ph: 0, b: 0, tE: false, tM: false, mism: false, rs: 0, gone: false }
  pure val NOCALL: CallR = { on: false, act: 1, idem: false, key: 1, cls: 0 }
  pure val NOBODY: Body = { sent: false, nonce: 0, ep: 0, rk: 0 }
  pure val NOREP: Rep = { st: 0, code: 0, next: 0 }

  // ----------------------------------------------------------------- variables
  // target
  var slots: str -> int              // the nonce slot of each device, 0 for none (RAM)
  var tep: int                       // current sealing key epoch
  var issued: int                    // nonces issued so far
  var owner: int -> str              // ghost: the device each nonce was issued to
  var nera: int -> int               // ghost: the era in which each nonce was issued
  var era: int                       // ghost: resets and reboots of the target so far
  var used: int -> bool              // ghost: nonces consumed
  var shown: int -> bool             // nonce values that appeared in the open
  var pp: (str, int) -> int          // the target's passport: class of each action per device
  var valid: str -> bool             // validity of each device under the target's checkpoint
  var ppv: int                       // passport changes and revocations so far
  var rep: (str, int, int) -> Rep    // replies, per body
  var execd: (str, int) -> bool      // ghost: calls whose action was executed
  // commanders
  var cm: str -> Cmd
  var vw: (str, int) -> int          // each commander's copy of its classes in the target's passport
  var hev: int                       // "reset nonces" events at the commanders so far
  var call: (str, int) -> CallR      // calls started
  var body: (str, int, int) -> Body  // call bodies sent
  // Monitor: properties of a single step are checked when it is taken, and
  // the name of a violated one is added here.
  var broken: Set[str]
  var seen: Set[str]                 // ghost: behaviours reached, for the witnesses

  // ------------------------------------------------------------------- helpers
  def named(d: str): bool = ACTS.exists(a => pp.get((d, a)) > 0)
  // R-CALL-7: slots only for valid commanders named in the passport and for
  // the root device.
  def allowed(d: str): bool = d == ROOT or (valid.get(d) and named(d))
  pure def hasKey(d: str, k: int): bool = k == 1 or (k == 2 and PRESENCE.contains(d)) or (k == 3 and d == ROOT)
  // R-CALL-4: the root key has every right; the device key signs an
  // automatic action and the user-presence key a confirmation-class one,
  // each only with the class the target's current passport gives.
  def rightOk(d: str, a: int, k: int): bool = k == 3 or (k == pp.get((d, a)) and k > 0)
  // The target's decision, with the mutants that weaken it.
  def targetRight(d: str, a: int, k: int): bool = or {
    rightOk(d, a, k),
    MUTANT == "no_right_check",
    MUTANT == "presence_not_required" and k == 1 and pp.get((d, a)) == 2,
    MUTANT == "root_device_all_rights" and d == ROOT,
    MUTANT == "revoked_calls" and k == PP0.get((d, a)) and k > 0,
  }
  // R-CALL-4: the commander's core chooses the signing key from its copy of
  // the target's passport; 0 means it refuses the operation.
  pure def ruleKey(c: str, cl: int): int =
    if (cl == 1) 1
    else if (cl == 2) (if (PRESENCE.contains(c)) 2 else if (c == ROOT) 3 else 0)
    else if (c == ROOT) 3 else 0
  pure def chooseKey(c: str, cl: int): int = if (MUTANT == "root_key_first" and c == ROOT) 3 else ruleKey(c, cl)
  // A sealing key epoch the target can still open (R-KEY-4).
  def epochOk(e: int): bool = e > tep - RETAIN

  // The call in flight, or the latest call (ids start at 1).
  pure def curId(k: Cmd): int = if (k.next > 1) k.next - 1 else 1
  // R-CALL-13, R-CORE-2: after a "stale key epoch" refusal the call in
  // flight is retried once, unless it was signed with the user-presence key
  // or the root key, which need a new confirmation by the user.
  pure def epochRetry(k: Cmd, x: CallR): bool = and {
    k.ph == 2, k.b < 2,
    not(k.tE) or MUTANT == "retry_twice",
    x.key == 1 or MUTANT == "retry_confirmation",
    MUTANT != "no_epoch_retry",
  }
  // R-CALL-13: a "stale key epoch" refusal for the call in flight is taken
  // when its claim's epoch is not below the one the commander knows and is
  // above the epoch the latest body was sealed to; the claim may have
  // reached the commander on its own first. The mutant strict_epoch takes it
  // only above the known epoch.
  pure def refusalTaken(k: Cmd, y: Body, e: int): bool =
    if (MUTANT == "strict_epoch") e > k.ep
    else if (MUTANT == "any_refusal") true
    else e >= k.ep and e > y.ep
  // R-CALL-8: what a "reset nonces" event leaves of a commander's state.
  pure def afterReset(k: Cmd): Cmd =
    if (k.ph == 0) (if (MUTANT == "reset_keeps_nonce") k else { ...k, nonce: 0 })
    else if (k.rs == 1 and MUTANT != "keep_in_flight") { ...k, ph: 0, nonce: 0, mism: false }
    else { ...k, rs: 1 }
  // The reply an executed body leaves at the target, to be sent later.
  def callRep(d: str, i: int, b: int, code: int, nxt: int): (str, int, int) -> Rep =
    if (MUTANT == "no_reply") rep else rep.set((d, i, b), { st: 1, code: code, next: nxt })

  action commit(sl: str -> int, te: int, is: int, ow: int -> str, ne: int -> int, er: int, us: int -> bool,
                sh: int -> bool, p: (str, int) -> int, v: str -> bool, pv: int, re: (str, int, int) -> Rep,
                ex: (str, int) -> bool, k: str -> Cmd, w: (str, int) -> int, h: int, ca: (str, int) -> CallR,
                bo: (str, int, int) -> Body, bad: Set[str], tags: Set[str]): bool = all {
    slots' = sl, tep' = te, issued' = is, owner' = ow, nera' = ne, era' = er, used' = us, shown' = sh, pp' = p,
    valid' = v, ppv' = pv, rep' = re, execd' = ex, cm' = k, vw' = w, hev' = h, call' = ca, body' = bo,
    broken' = broken.union(bad), seen' = seen.union(tags),
  }
  // A step of the target only.
  action tStep(sl: str -> int, is: int, ow: int -> str, ne: int -> int, us: int -> bool, sh: int -> bool,
               re: (str, int, int) -> Rep, ex: (str, int) -> bool, bad: Set[str], tags: Set[str]): bool =
    commit(sl, tep, is, ow, ne, era, us, sh, pp, valid, ppv, re, ex, cm, vw, hev, call, body, bad, tags)
  // A step of one commander only.
  action cStep(c: str, k: Cmd, ca: (str, int) -> CallR, bo: (str, int, int) -> Body, bad: Set[str],
               tags: Set[str]): bool =
    commit(slots, tep, issued, owner, nera, era, used, shown, pp, valid, ppv, rep, execd, cm.set(c, k), vw, hev, ca,
      bo, bad, tags)

  // -------------------------------------------------------------- initial state
  action init = all {
    slots' = DEVS.mapBy(d => 0), tep' = 1, issued' = 0, owner' = NONCES.mapBy(n => ""), nera' = NONCES.mapBy(n => -1),
    era' = 0, used' = NONCES.mapBy(n => false), shown' = NONCES.mapBy(n => false), pp' = PP0,
    valid' = DEVS.mapBy(d => true), ppv' = 0, rep' = BK.mapBy(x => NOREP), execd' = CK.mapBy(x => false),
    cm' = DEVS.mapBy(d => IDLE), vw' = PP0, hev' = 0, call' = CK.mapBy(x => NOCALL), body' = BK.mapBy(x => NOBODY),
    broken' = Set(), seen' = Set(),
  }

  // -------------------------------------------------------------------- target
  // A fresh nonce in the slot of device d, shown in the open.
  action newSlot(d: str, bad: Set[str], tags: Set[str]): bool = all {
    issued < MAX_NONCE,
    val n = issued + 1
    tStep(slots.set(d, n), n, owner.set(n, d), nera.set(n, era), used, shown.set(n, true), rep, execd, bad, tags),
  }
  // A nonce request (R-CALL-1, R-CALL-7): the target answers with the
  // current value of the slot, creating it on the first request; a request
  // from a device that may have no slot is not answered.
  def answerOk(d: str): bool = (allowed(d) or MUTANT == "slot_for_anyone") and MUTANT != "no_answer"
  action targetAnswer(d: str): bool = all {
    answerOk(d),
    if (slots.get(d) != 0)
      tStep(slots, issued, owner, nera, used, shown.set(slots.get(d), true), rep, execd, Set(), Set())
    else newSlot(d, if (allowed(d)) Set() else Set("slotsKnown"), Set()),
  }
  // "Nonce mismatch" (R-CALL-6, R-CALL-13): nothing is executed, the slot
  // does not change, and the refusal carries the current nonce in the open.
  // Without a slot it is the answer to a nonce request (R-CALL-7).
  action mismatch(d: str, n: int): bool = {
    val cur = slots.get(d)
    val tags = if (n != 0 and nera.get(n) < era) Set("staleNonce") else Set()
    if (cur == 0)
      if (allowed(d)) newSlot(d, Set(), tags) else tStep(slots, issued, owner, nera, used, shown, rep, execd, Set(), tags)
    else
      // the slot after the refusal; the monitor compares it on every path
      val chg = MUTANT == "mismatch_changes"
      val n2 = if (chg) issued + 1 else cur
      all {
        not(chg) or issued < MAX_NONCE,
        tStep(slots.set(d, n2), if (chg) n2 else issued, if (chg) owner.set(n2, d) else owner,
          if (chg) nera.set(n2, era) else nera, used, shown.set(n2, true), rep, execd,
          if (n2 != cur) Set("mismatchKeepsSlot") else Set(), tags),
      }
  }
  // A body of a call arrives (R-CALL-4, R-CALL-5, R-CALL-13). The checks run
  // in order: the nonce, the key epoch, the signature and the opening (the
  // body is genuine), then the nonce is consumed and the slot takes a fresh
  // value, then the right and the handler and stream checks.
  action targetCall(d: str, i: int, b: int, served: bool): bool = {
    val y = body.get((d, i, b))
    val k = call.get((d, i))
    val cur = slots.get(d)
    all {
      y.sent,
      if ((cur == 0 or y.nonce != cur) and not(MUTANT == "epoch_first" and not(epochOk(y.ep)))) mismatch(d, y.nonce)
      else if (not(epochOk(y.ep)) or (MUTANT == "epoch_exact" and y.ep != tep))
        // "Stale key epoch": the nonce is not consumed; the signed claim of
        // the current epoch is in the open. It answers only a body whose
        // nonce matched, since it tells the commander that the nonce was not
        // consumed, and only one sealed to an epoch the target no longer
        // keeps (R-CALL-13, R-KEY-4).
        tStep(slots, issued, owner, nera, used, shown, rep, execd,
          Set().union(if (cur == 0 or y.nonce != cur) Set("staleOnMatch") else Set())
               .union(if (y.ep > tep - RETAIN) Set("retainedOpens") else Set()), Set("staleEpoch"))
      else all {
        issued < MAX_NONCE,
        val keep = MUTANT == "no_erase"
        val nxt = if (keep) cur else issued + 1
        val code = if (not(targetRight(d, k.act, k.key))) 1 else if (not(served)) 2 else 0
        val y0 = body.get((d, i, 0))
        val bad = Set()
          .union(if (code == 0 and HONEST.contains(d) and not(k.idem) and execd.get((d, i))) Set("atMostOnce") else Set())
          .union(if (owner.get(y.nonce) == d and nera.get(y.nonce) == era and not(used.get(y.nonce))) Set() else Set("freshNonce"))
          .union(if (code == 0 and not(allowed(d) and hasKey(d, k.key) and rightOk(d, k.act, k.key))) Set("permitted") else Set())
        val tags = if (code == 1) Set("noRight").union(if (HONEST.contains(d)) Set("staleView") else Set())
          else if (code == 2) Set("notServed")
          else Set("executed")
            .union(if (y.rk == 2) Set("epochRetryExecuted") else Set())
            .union(if (y.rk == 1) Set("mismatchRetryExecuted") else Set())
            .union(if (k.key == 3 and pp.get((d, k.act)) == 0) Set("rootKey") else Set())
            .union(if (y.ep < tep) Set("olderEpochOpened") else Set())
        tStep(slots.set(d, nxt), if (keep) issued else nxt, if (keep) owner else owner.set(nxt, d),
          if (keep) nera else nera.set(nxt, era), used.set(y.nonce, true), shown,
          callRep(d, i, b, code, nxt),
          if (code == 0) execd.set((d, i), true) else execd, bad, tags),
      },
    }
  }
  // A body whose signature does not verify, under the name of device d with
  // a nonce n seen in the open: on a mismatch it is answered like any other
  // body; when the nonce matches it is dropped and the slot does not change,
  // so nobody but the commander consumes its nonce (R-CALL-5).
  action targetForge(d: str, n: int): bool = all {
    shown.get(n),
    if (slots.get(d) != n) mismatch(d, n)
    else
      // the slot after the dropped body; the monitor compares it on every path
      val chg = MUTANT == "consume_before_sig"
      val n2 = if (chg) issued + 1 else n
      all {
        not(chg) or issued < MAX_NONCE,
        tStep(slots.set(d, n2), if (chg) n2 else issued, if (chg) owner.set(n2, d) else owner,
          if (chg) nera.set(n2, era) else nera, used, if (chg) shown.set(n2, true) else shown, rep, execd,
          if (n2 != n) Set("ownerConsumes") else Set(), Set("forgedDropped")),
      },
  }
  // The reply to an executed body is sent with the value the slot holds now,
  // 0 if it was erased meanwhile (R-CALL-5), and not to a device that is no
  // longer valid (R-CALL-7). The dishonest device reads its own replies.
  action targetReply(d: str, i: int, b: int): bool = {
    val r = rep.get((d, i, b))
    val nxt = if (MUTANT == "reply_stale_next") r.next else slots.get(d)
    all {
      r.st == 1,
      if (valid.get(d) or MUTANT == "reply_to_revoked")
        tStep(slots, issued, owner, nera, used, if (d == BAD and nxt != 0) shown.set(nxt, true) else shown,
          rep.set((d, i, b), { ...r, st: 2, next: nxt }), execd,
          Set().union(if (nxt != slots.get(d)) Set("replyNonce") else Set())
               .union(if (not(valid.get(d))) Set("noReplyToInvalid") else Set()),
          if (nxt == 0) Set("replyNoNonce") else Set())
      else tStep(slots, issued, owner, nera, used, shown, rep.set((d, i, b), { ...r, st: 3 }), execd, Set(), Set()),
    }
  }
  // "Reset nonces" (R-CALL-8) and reboot (R-CORE-6) erase every slot.
  // A reboot also loses the reply keys of the calls whose replies are not
  // sent yet: those replies are never sent (R-CORE-6).
  action targetReset(kind: str): bool = all {
    era < MAX_RESETS,
    val keep = (kind == "reset" and MUTANT == "reset_keeps_slots") or (kind == "reboot" and MUTANT == "reboot_keeps_slots")
    val re = if (kind == "reboot" and MUTANT != "reboot_keeps_replies")
      BK.mapBy(x => if (rep.get(x).st == 1) { ...rep.get(x), st: 3 } else rep.get(x)) else rep
    commit(if (keep) slots else DEVS.mapBy(d => 0), tep, issued, owner, nera, era + 1, used, shown, pp, valid, ppv, re,
      execd, cm, vw, hev, call, body,
      if (kind == "reboot" and BK.exists(x => re.get(x).st == 1)) Set("rebootDropsReplies") else Set(), Set(kind)),
  }
  // The target's sealing key moves to the next epoch (R-KEY-5).
  action targetRotate: bool = all {
    tep < MAX_EP,
    commit(slots, tep + 1, issued, owner, nera, era, used, shown, pp, valid, ppv, rep, execd, cm, vw, hev, call, body,
      Set(), Set()),
  }
  // A new passport of the target sets the class of one action of one device.
  // A device that stops being a commander loses its slot in the same event
  // (R-CALL-7).
  action ppChange(d: str, a: int, cl: int): bool = all {
    ppv < MAX_PP, valid.get(d), cl != pp.get((d, a)),
    val p = pp.set((d, a), cl)
    val lost = d != ROOT and named(d) and not(ACTS.exists(z => p.get((d, z)) > 0))
    commit(if (lost and MUTANT != "keep_revoked_slot") slots.set(d, 0) else slots, tep, issued, owner, nera, era, used,
      shown, p, valid, ppv + 1, rep, execd, cm, vw, hev, call, body, Set(), Set()),
  }
  // A device is revoked: it is no longer valid and loses every right and its
  // slot in the same event (R-CALL-7).
  action revoke(d: str): bool = all {
    ppv < MAX_PP, d != ROOT, valid.get(d),
    commit(if (MUTANT == "keep_revoked_slot") slots else slots.set(d, 0), tep, issued, owner, nera, era, used, shown,
      ACTS.fold(pp, (acc, z) => acc.set((d, z), 0)), valid.set(d, false), ppv + 1, rep, execd, cm, vw, hev, call, body,
      Set(), Set()),
  }

  // ----------------------------------------------------------------- commander
  // The application invokes action a. The core chooses the key from its copy
  // of the target's passport (R-CALL-4); one call is in flight per target
  // (R-CALL-8). With a nonce held the body is sent at once, otherwise the
  // call waits for a nonce.
  action cmdStart(c: str, a: int, idem: bool): bool = {
    val k = cm.get(c)
    val cl = vw.get((c, a))
    val key = chooseKey(c, cl)
    all {
      HONEST.contains(c), k.ph == 0, not(k.gone), k.next <= MAX_CALLS, key != 0,
      val i = k.next
      val ca = call.set((c, i), { on: true, act: a, idem: idem, key: key, cls: cl })
      val bad = if (key != ruleKey(c, cl)) Set("keyChoice") else Set()
      val k1 = { ...k, next: i + 1, b: 0, tE: false, tM: false, mism: false, rs: 0 }
      if (k.nonce != 0)
        // the body's nonce travels in the open
        commit(slots, tep, issued, owner, nera, era, used, shown.set(k.nonce, true), pp, valid, ppv, rep, execd,
          cm.set(c, { ...k1, nonce: 0, ph: 2 }), vw, hev, ca, body.set((c, i, 0), { sent: true, nonce: k.nonce, ep: k.ep, rk: 0 }),
          bad, Set())
      else cStep(c, { ...k1, ph: 1 }, ca, body, bad, Set()),
    }
  }
  // No key may sign the action: the core refuses the operation with a result
  // code and sends nothing (R-CALL-4).
  action cmdRefuse(c: str, a: int): bool = all {
    HONEST.contains(c), cm.get(c).ph == 0, not(cm.get(c).gone), chooseKey(c, vw.get((c, a))) == 0,
    cStep(c, cm.get(c), call, body, Set(), Set("localRefusal")),
  }
  // A nonce answer, which the adversary may forge with any value seen in the
  // open. Only a call waiting for a nonce uses it: it is sent with it; an
  // idle commander drops the answer (Table 12.3).
  pure def learnOk(k: Cmd): bool = not(k.gone) and (k.ph == 1 or (k.ph == 0 and MUTANT == "learn_idle"))
  action cmdLearn(c: str, n: int): bool = {
    val k = cm.get(c)
    val i = curId(k)
    all {
      HONEST.contains(c), shown.get(n), learnOk(k),
      if (k.ph == 0) cStep(c, { ...k, nonce: n }, call, body, Set("nonceInFlight"), Set())
      else cStep(c, { ...k, ph: 2 }, call, body.set((c, i, 0), { sent: true, nonce: n, ep: k.ep, rk: 0 }), Set(), Set()),
    }
  }
  // A reply to any body of the call in flight ends it; its next nonce is
  // held for the next call. A reply is accepted only from a valid target
  // (R-CALL-8), also after a mismatch (R-CALL-13).
  pure def replyOk(k: Cmd, b: int, r: Rep): bool =
    k.ph == 2 and b <= k.b and r.st == 2 and (not(k.gone) or MUTANT == "accept_after_gone") and MUTANT != "reply_dropped"
  action cmdReply(c: str, b: int): bool = {
    val k = cm.get(c)
    val r = rep.get((c, curId(k), b))
    all {
      HONEST.contains(c), replyOk(k, b, r),
      cStep(c, { ...k, nonce: r.next, ph: 0, mism: false }, call, body,
        if (k.gone) Set("replyFromValid") else Set(), Set("done").union(if (k.mism) Set("lateReply") else Set())),
    }
  }
  // A "nonce mismatch" refusal for the call in flight, which the adversary
  // may forge with any value seen in the open (R-CALL-13). Only a call the
  // application marked idempotent, and not of the confirmation class, is
  // retried, once, with the nonce of the refusal; any other call stays in
  // flight until its reply or the next "reset nonces" event.
  pure def mismatchRetry(k: Cmd, x: CallR): bool = and {
    k.b < 2,
    not(k.tM) or MUTANT == "retry_twice",
    x.key == 1 or MUTANT == "retry_confirmation_mismatch",
    x.idem or MUTANT == "retry_on_mismatch",
    MUTANT != "no_mismatch_retry",
  }
  action cmdMismatch(c: str, n: int): bool = {
    val k = cm.get(c)
    val i = curId(k)
    val x = call.get((c, i))
    val retry = mismatchRetry(k, x)
    all {
      HONEST.contains(c), shown.get(n), not(k.gone), k.ph == 2,
      if (retry)
        cStep(c, { ...k, b: k.b + 1, tM: true }, call, body.set((c, i, k.b + 1), { sent: true, nonce: n, ep: k.ep, rk: 1 }),
          Set().union(if (x.key != 1) Set("noConfirmRetry") else Set())
               .union(if (k.tM) Set("oneRetryPerKind") else Set()), Set())
      else cStep(c, { ...k, mism: true }, call, body, Set(), Set()),
    }
  }
  // A sealing key claim of the target on its own, which the adversary
  // replays from any the target ever signed: it is taken only with an epoch
  // above the known one (R-KEY-3). It retries nothing.
  action cmdClaim(c: str, e: int): bool = {
    val k = cm.get(c)
    all {
      HONEST.contains(c), not(k.gone), 1 <= e, e <= tep,
      e > k.ep or (MUTANT == "accept_any_epoch" and e != k.ep),
      cStep(c, { ...k, ep: e }, call, body, if (e <= k.ep) Set("epochGrows") else Set(), Set()),
    }
  }
  // A "stale key epoch" refusal for the call in flight, carrying a claim
  // the adversary may pick from any the target ever signed (R-CALL-13): it
  // is taken under `refusalTaken`; then the call in flight is retried once
  // with the same nonce, sealed to the claim's key, unless it was signed
  // with the user-presence key or the root key.
  action cmdEpoch(c: str, e: int): bool = {
    val k = cm.get(c)
    val i = curId(k)
    val x = call.get((c, i))
    val y = body.get((c, i, k.b))
    val retry = epochRetry(k, x)
    val ep2 = if (e > k.ep) e else k.ep
    all {
      HONEST.contains(c), not(k.gone), k.ph == 2, 1 <= e, e <= tep, refusalTaken(k, y, e),
      // R-CALL-13: the claim is not below the known epoch and is above the
      // epoch the latest body was sealed to
      val bad = if (e < k.ep or e <= y.ep) Set("refusalChecked") else Set()
      if (retry)
        cStep(c, { ...k, ep: ep2, b: k.b + 1, tE: true }, call,
          body.set((c, i, k.b + 1), { sent: true, nonce: y.nonce, ep: e, rk: 2 }),
          bad.union(if (x.key != 1) Set("noConfirmRetry") else Set())
             .union(if (k.tE) Set("oneRetryPerKind") else Set()), Set())
      else cStep(c, { ...k, ep: ep2 }, call, body, bad, Set()),
    }
  }
  // "Reset nonces" at a commander (R-CALL-8): with no call in flight it
  // forgets the nonce it holds; a call that was in flight at the previous
  // event ends now, with a result code if it was never sent and with the
  // outcome unknown otherwise.
  action cmdReset(c: str): bool = {
    val k = cm.get(c)
    val ends = k.ph != 0 and k.rs == 1
    val k1 = afterReset(k)
    all {
      HONEST.contains(c), hev < MAX_HEV,
      commit(slots, tep, issued, owner, nera, era, used, shown, pp, valid, ppv, rep, execd, cm.set(c, k1), vw, hev + 1,
        call, body,
        Set().union(if (ends and k1.ph != 0) Set("endsAtReset") else Set())
             .union(if (k1.ph == 0 and k1.nonce != 0) Set("resetForgets") else Set()),
        if (ends) Set(if (k.ph == 1) "neverSent" else "unknown") else Set()),
    }
  }
  // The target stops being valid under the commander's checkpoint: the call
  // in flight ends as at a "reset nonces" event (R-CALL-8).
  action cmdGone(c: str): bool = {
    val k = cm.get(c)
    all {
      HONEST.contains(c), not(k.gone),
      cStep(c, if (MUTANT == "accept_after_gone") { ...k, gone: true } else { ...k, gone: true, ph: 0, nonce: 0, mism: false },
        call, body, Set(),
        if (k.ph == 2) Set("unknown") else if (k.ph == 1) Set("neverSent") else Set()),
    }
  }
  // The commander fetches the target's current passport (R-MEM-7).
  action cmdView(c: str): bool = all {
    HONEST.contains(c), ACTS.exists(a => vw.get((c, a)) != pp.get((c, a))),
    commit(slots, tep, issued, owner, nera, era, used, shown, pp, valid, ppv, rep, execd, cm,
      ACTS.fold(vw, (acc, a) => acc.set((c, a), pp.get((c, a)))), hev, call, body, Set(), Set()),
  }
  // The dishonest device sends a new call with any action, any key it holds,
  // any nonce seen in the open and any epoch.
  action badCall(a: int, key: int, n: int, e: int): bool = {
    val k = cm.get(BAD)
    val i = k.next
    all {
      i <= MAX_CALLS, hasKey(BAD, key), shown.get(n), 1 <= e, e <= tep,
      cStep(BAD, { ...k, next: i + 1 }, call.set((BAD, i), { on: true, act: a, idem: false, key: key, cls: 0 }),
        body.set((BAD, i, 0), { sent: true, nonce: n, ep: e, rk: 0 }), Set(), Set()),
    }
  }

  // ---------------------------------------------------------------------- step
  action stepAnswer = nondet d = DEVS.oneOf() targetAnswer(d)
  action stepCall = {
    nondet d = DEVS.oneOf()
    nondet i = IDS.oneOf()
    nondet b = BS.oneOf()
    nondet served = Set(false, true).oneOf()
    targetCall(d, i, b, served)
  }
  action stepForge = { nondet d = DEVS.oneOf() nondet n = NONCES.oneOf() targetForge(d, n) }
  action stepReply = { nondet d = DEVS.oneOf() nondet i = IDS.oneOf() nondet b = BS.oneOf() targetReply(d, i, b) }
  action stepReset = nondet kind = Set("reset", "reboot").oneOf() targetReset(kind)
  action stepRotate = targetRotate
  action stepPp = { nondet d = DEVS.oneOf() nondet a = ACTS.oneOf() nondet cl = CLASSES.oneOf() ppChange(d, a, cl) }
  action stepRevoke = nondet d = DEVS.oneOf() revoke(d)
  action stepStart = { nondet c = HONEST.oneOf() nondet a = ACTS.oneOf() nondet idem = Set(false, true).oneOf() cmdStart(c, a, idem) }
  action stepRefuse = { nondet c = HONEST.oneOf() nondet a = ACTS.oneOf() cmdRefuse(c, a) }
  action stepLearn = { nondet c = HONEST.oneOf() nondet n = NONCES.oneOf() cmdLearn(c, n) }
  action stepCmdReply = { nondet c = HONEST.oneOf() nondet b = BS.oneOf() cmdReply(c, b) }
  action stepMismatch = { nondet c = HONEST.oneOf() nondet n = NONCES.oneOf() cmdMismatch(c, n) }
  action stepEpoch = { nondet c = HONEST.oneOf() nondet e = EPS.oneOf() cmdEpoch(c, e) }
  action stepClaim = { nondet c = HONEST.oneOf() nondet e = EPS.oneOf() cmdClaim(c, e) }
  action stepCmdReset = nondet c = HONEST.oneOf() cmdReset(c)
  action stepGone = nondet c = HONEST.oneOf() cmdGone(c)
  action stepView = nondet c = HONEST.oneOf() cmdView(c)
  action stepBad = {
    nondet a = ACTS.oneOf()
    nondet key = KEYS.oneOf()
    nondet n = NONCES.oneOf()
    nondet e = EPS.oneOf()
    badCall(a, key, n, e)
  }
  action step = any {
    stepAnswer, stepCall, stepForge, stepReply, stepReset, stepRotate, stepPp, stepRevoke, stepStart, stepRefuse,
    stepLearn, stepCmdReply, stepMismatch, stepEpoch, stepClaim, stepCmdReset, stepGone, stepView, stepBad,
  }

  // ---------------------------------------------------------------- invariants
  // P10, R-CALL-5, R-CALL-13: a call that is not idempotent is executed at
  // most once, also across automatic retries.
  val atMostOnce = not(broken.contains("atMostOnce"))
  // P10, R-CALL-1, R-CALL-8, R-CORE-6: a nonce is consumed only if the target
  // issued it to this device since its latest reset or reboot and did not
  // consume it before.
  val freshNonce = not(broken.contains("freshNonce"))
  // P10, R-CALL-4: an action runs only for a device that may have a slot,
  // signed by a key it holds, with the right and the key class under the
  // target's current passport.
  val permitted = not(broken.contains("permitted"))
  // P14, R-CALL-7: slots only for valid named commanders and the root device.
  val slotsKnown = not(broken.contains("slotsKnown")) and DEVS.forall(d => slots.get(d) != 0 implies allowed(d))
  // P14, R-CALL-6: a mismatch does not change the slot.
  val mismatchKeepsSlot = not(broken.contains("mismatchKeepsSlot"))
  // R-CALL-5: a body whose signature does not verify consumes no nonce.
  val ownerConsumes = not(broken.contains("ownerConsumes"))
  // R-CALL-5: a reply carries the value the slot holds when it is sent.
  val replyNonce = not(broken.contains("replyNonce"))
  // R-CALL-7: no reply to a device that is no longer valid.
  val noReplyToInvalid = not(broken.contains("noReplyToInvalid"))
  // R-CALL-13, R-CORE-2: a call signed with the user-presence key or the
  // root key is never retried automatically.
  val noConfirmRetry = not(broken.contains("noConfirmRetry"))
  // R-CALL-13: "stale key epoch" answers only a body whose nonce matched;
  // R-KEY-4: a body sealed to a kept epoch is opened.
  val staleOnMatch = not(broken.contains("staleOnMatch"))
  val retainedOpens = not(broken.contains("retainedOpens"))
  // Table 12.3: a Nonce answer is used only by a call waiting for one.
  val nonceInFlight = not(broken.contains("nonceInFlight"))
  // R-CORE-6: a reboot of the target leaves no reply to be sent.
  val rebootDropsReplies = not(broken.contains("rebootDropsReplies"))
  // R-CALL-8: "reset nonces" makes an idle commander forget its nonce.
  val resetForgets = not(broken.contains("resetForgets"))
  // R-CALL-13: per call, at most one automatic retry per kind of refusal.
  val oneRetryPerKind = not(broken.contains("oneRetryPerKind"))
  // R-KEY-3, R-CALL-13: the key epoch a commander knows never goes back.
  val epochGrows = not(broken.contains("epochGrows"))
  val refusalChecked = not(broken.contains("refusalChecked"))
  // R-CALL-4: the commander signs with the key the rule chooses.
  val keyChoice = not(broken.contains("keyChoice"))
  // R-CALL-8: a call in flight at the previous "reset nonces" event ends at
  // this one.
  val endsAtReset = not(broken.contains("endsAtReset"))
  // R-CALL-8: a reply is accepted only from a valid target.
  val replyFromValid = not(broken.contains("replyFromValid"))

  val safety = and {
    atMostOnce, freshNonce, permitted, slotsKnown, mismatchKeepsSlot, ownerConsumes, replyNonce, noReplyToInvalid,
    noConfirmRetry, oneRetryPerKind, epochGrows, refusalChecked, keyChoice, endsAtReset, replyFromValid, staleOnMatch, retainedOpens,
    nonceInFlight, rebootDropsReplies, resetForgets,
  }

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessExecuted = not(seen.contains("executed"))
  val witnessNoRight = not(seen.contains("noRight"))
  val witnessStaleView = not(seen.contains("staleView"))
  val witnessNotServed = not(seen.contains("notServed"))
  val witnessUnknown = not(seen.contains("unknown"))
  val witnessNeverSent = not(seen.contains("neverSent"))
  val witnessStaleNonce = not(seen.contains("staleNonce"))
  val witnessStaleEpoch = not(seen.contains("staleEpoch"))
  val witnessEpochRetryExecuted = not(seen.contains("epochRetryExecuted"))
  val witnessMismatchRetryExecuted = not(seen.contains("mismatchRetryExecuted"))
  val witnessLateReply = not(seen.contains("lateReply"))
  val witnessReplyNoNonce = not(seen.contains("replyNoNonce"))
  val witnessForgedDropped = not(seen.contains("forgedDropped"))
  val witnessRootKey = not(seen.contains("rootKey"))
  val witnessLocalRefusal = not(seen.contains("localRefusal"))
  val witnessOlderEpochOpened = not(seen.contains("olderEpochOpened"))
}
