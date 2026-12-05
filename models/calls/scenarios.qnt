// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): call sequences random simulation reaches
// rarely, and the probes that need a specific sequence.

module scen {
  const MUT: str
  import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2,
               PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0), MUTANT = MUT).* from "./calls"

  val ok = safety
  // Commander c starts its first call, which asks for a nonce; the target
  // answers with the nonce of its new slot and the call is sent with it.
  action started(c: str, a: int, idem: bool): bool =
    init.then(cmdStart(c, a, idem)).then(targetAnswer(c)).then(cmdLearn(c, 1))
  // a calls the automatic action, not idempotent; the target executes it and
  // sends the reply.
  action executed =
    started("a", 1, false).then(targetCall("a", 1, 0, true)).then(targetReply("a", 1, 0))

  // A replayed body after the reply was withheld: the replay is answered
  // with a mismatch, the call is not retried and stays in flight, and the
  // withheld reply is still accepted.
  run replayNotRetriedTest =
    executed.then(targetCall("a", 1, 0, true)).then(cmdMismatch("a", 2))
      .expect(ok and cm.get("a").ph == 2 and cm.get("a").mism and not(body.get(("a", 1, 1)).sent))
      .then(cmdReply("a", 0))
      .expect(ok and cm.get("a").ph == 0 and cm.get("a").nonce == 2)
  run lateReplyWitnessTest = replayNotRetriedTest.expect(not(witnessLateReply))

  // An idempotent call is retried once after a mismatch and executed again.
  run idempotentRetryTest =
    started("a", 1, true).then(targetCall("a", 1, 0, true)).then(targetCall("a", 1, 0, true))
      .then(cmdMismatch("a", 2)).then(targetCall("a", 1, 1, true))
      .expect(ok and seen.contains("mismatchRetryExecuted"))

  // The target's key moves two epochs on: the body sealed to epoch 1 is
  // refused as stale without consuming the nonce, the commander takes the
  // claim of epoch 3 and retries once with the same nonce, and the retry is
  // executed.
  run epochRetryTest =
    init.then(cmdStart("a", 1, false)).then(targetAnswer("a")).then(targetRotate).then(targetRotate).then(cmdLearn("a", 1))
      .then(targetCall("a", 1, 0, true))
      .expect(ok and slots.get("a") == 1 and seen.contains("staleEpoch"))
      .then(cmdEpoch("a", 3)).then(targetCall("a", 1, 1, true))
      .expect(ok and seen.contains("epochRetryExecuted") and execd.get(("a", 1)))
  run epochRetryWitnessTest = epochRetryTest.expect(not(witnessEpochRetryExecuted))

  // A confirmation-class call is not retried after a stale epoch; it ends at
  // the second "reset nonces" event with the outcome unknown.
  run confirmNotRetriedTest =
    init.then(cmdStart("a", 2, false)).then(targetAnswer("a")).then(targetRotate).then(targetRotate).then(cmdLearn("a", 1))
      .then(targetCall("a", 1, 0, true)).then(cmdEpoch("a", 3))
      .expect(ok and cm.get("a").ep == 3 and not(body.get(("a", 1, 1)).sent))
      .then(cmdReset("a")).then(cmdReset("a"))
      .expect(ok and cm.get("a").ph == 0 and seen.contains("unknown"))

  // A reset at the target makes the nonce held from a reply stale: the next
  // call meets a mismatch, which creates the slot anew and carries its value.
  run resetStaleTest =
    executed.then(cmdReply("a", 0)).then(targetReset("reset")).then(cmdStart("a", 1, false)).then(targetCall("a", 2, 0, true))
      .expect(ok and slots.get("a") == 3 and shown.get(3) and seen.contains("staleNonce"))

  // The root device signs the action its passport does not give it with the
  // root key, and the automatic action with its device key.
  run rootDeviceKeyTest =
    started("r", 2, false)
      .expect(call.get(("r", 1)).key == 3)
      .then(targetCall("r", 1, 0, true)).then(targetReply("r", 1, 0)).then(cmdReply("r", 0))
      .then(cmdStart("r", 1, false))
      .expect(call.get(("r", 2)).key == 1)
      .then(targetCall("r", 2, 0, true))
      .expect(ok and execd.get(("r", 1)) and execd.get(("r", 2)) and seen.contains("rootKey"))

  // b holds no user-presence key and no right to action 2: the core refuses
  // and sends nothing.
  run localRefusalTest =
    init.then(cmdRefuse("b", 2)).expect(ok and cm.get("b").ph == 0 and call.get(("b", 1)) == NOCALL)

  // A passport change makes action 1 of a confirmation-class after a signed
  // with its device key: the target consumes the nonce and answers "no
  // right".
  run staleViewTest =
    started("a", 1, false).then(ppChange("a", 1, 2)).then(targetCall("a", 1, 0, true))
      .expect(ok and not(execd.get(("a", 1))) and rep.get(("a", 1, 0)).code == 1 and used.get(1))

  // The slot is erased between the call and its reply: the reply carries no
  // next nonce, and the commander starts the next call with a request.
  run replyAfterResetTest =
    started("a", 1, false).then(targetCall("a", 1, 0, true)).then(targetReset("reset"))
      .then(targetReply("a", 1, 0)).then(cmdReply("a", 0))
      .expect(ok and cm.get("a").nonce == 0 and cm.get("a").ph == 0)

  // A call waiting for a nonce ends at the second "reset nonces" event with
  // a result code: it was never sent.
  run neverSentTest =
    init.then(cmdStart("a", 1, false)).then(cmdReset("a")).expect(cm.get("a").ph == 1)
      .then(cmdReset("a")).expect(ok and cm.get("a").ph == 0 and seen.contains("neverSent"))

  // A revoked device loses its slot, and the reply to its executed call is
  // not sent.
  run revokedNoReplyTest =
    started("b", 1, false).then(targetCall("b", 1, 0, true)).then(revoke("b"))
      .expect(slots.get("b") == 0)
      .then(targetReply("b", 1, 0))
      .expect(ok and rep.get(("b", 1, 0)).st == 3)

  // A reboot of the target loses the reply keys: the reply of an executed
  // call is never sent.
  run rebootNoReplyTest =
    started("a", 1, false).then(targetCall("a", 1, 0, true)).then(targetReset("reboot"))
      .expect(ok and rep.get(("a", 1, 0)).st == 3)
  // The target's claim of epoch 3 reaches the commander on its own before
  // the refusal of its body sealed to epoch 1: the refusal is still taken
  // and the call is retried once and executed.
  action claimFirst =
    init.then(cmdStart("a", 1, false)).then(targetAnswer("a")).then(targetRotate).then(targetRotate).then(cmdLearn("a", 1))
      .then(cmdClaim("a", 3)).then(targetCall("a", 1, 0, true))
  run claimFirstTest =
    claimFirst.then(cmdEpoch("a", 3)).then(targetCall("a", 1, 1, true))
      .expect(ok and execd.get(("a", 1)) and seen.contains("epochRetryExecuted"))
  // The root device's call signed with the root key is not retried after a
  // stale epoch: it needs the user's confirmation again.
  run rootNotRetriedTest =
    init.then(cmdStart("r", 2, false)).then(targetAnswer("r")).then(targetRotate).then(targetRotate).then(cmdLearn("r", 1))
      .then(targetCall("r", 1, 0, true)).then(cmdEpoch("r", 3))
      .expect(ok and call.get(("r", 1)).key == 3 and not(body.get(("r", 1, 1)).sent))
  // An idle commander drops a Nonce answer (Table 12.3).
  run idleDropsAnswerTest = init.then(targetAnswer("a")).then(cmdLearn("a", 1)).fail()
  // A claim taken on its own between the first body and a mismatch retry
  // makes the retry a mismatch retry, not an epoch retry.
  run claimThenMismatchTest =
    started("a", 1, true).then(targetRotate).then(cmdClaim("a", 2)).then(targetCall("a", 1, 0, true))
      .then(targetCall("a", 1, 0, true)).then(cmdMismatch("a", 2)).then(targetCall("a", 1, 1, true))
      .expect(ok and seen.contains("mismatchRetryExecuted") and not(seen.contains("epochRetryExecuted")))
  // An idle commander holding the nonce of a reply forgets it at "reset
  // nonces" (R-CALL-8).
  run idleDropsNonceTest =
    executed.then(cmdReply("a", 0)).expect(ok and cm.get("a").ph == 0 and cm.get("a").nonce == 2)
      .then(cmdReset("a")).expect(ok and cm.get("a").nonce == 0)

  // Probes: each must pass under its mutant and fail on the correct model.
  run strictEpochProbe = claimFirst.expect(not(refusalTaken(cm.get("a"), body.get(("a", 1, 0)), 3)))
  run retryOnMismatchProbe =
    executed.then(targetCall("a", 1, 0, true)).then(cmdMismatch("a", 2)).then(targetCall("a", 1, 1, true))
      .expect(not(atMostOnce))
  run acceptAfterGoneProbe =
    executed.then(cmdGone("a")).then(cmdReply("a", 0)).expect(not(replyFromValid))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_retry_on_mismatch { import scen(MUT = "retry_on_mismatch").* from "./scenarios" }
module scenarios_probe_accept_after_gone { import scen(MUT = "accept_after_gone").* from "./scenarios" }
module scenarios_probe_strict_epoch { import scen(MUT = "strict_epoch").* from "./scenarios" }
