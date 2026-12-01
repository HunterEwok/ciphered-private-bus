// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): call sequences random simulation reaches
// rarely, and the probes that need a specific sequence.

module scen {
  const MUT: str
  import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2,
               MUTANT = MUT).* from "./calls"

  val ok = safety
  // Commander c holds the nonce of its slot.
  action holds(c: str): bool = init.then(targetAnswer(c)).then(cmdLearn(c, 1))
  // a calls the automatic action, not idempotent; the target executes it and
  // sends the reply.
  action executed =
    holds("a").then(cmdStart("a", 1, false)).then(targetCall("a", 1, 0, true)).then(targetReply("a", 1, 0))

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
    holds("a").then(cmdStart("a", 1, true)).then(targetCall("a", 1, 0, true)).then(targetCall("a", 1, 0, true))
      .then(cmdMismatch("a", 2)).then(targetCall("a", 1, 1, true))
      .expect(ok and seen.contains("mismatchRetryExecuted"))

  // The target's key moves two epochs on: the body sealed to epoch 1 is
  // refused as stale without consuming the nonce, the commander takes the
  // claim of epoch 3 and retries once with the same nonce, and the retry is
  // executed.
  run epochRetryTest =
    holds("a").then(targetRotate).then(targetRotate).then(cmdStart("a", 1, false)).then(targetCall("a", 1, 0, true))
      .expect(ok and slots.get("a") == 1 and seen.contains("staleEpoch"))
      .then(cmdEpoch("a", 3)).then(targetCall("a", 1, 1, true))
      .expect(ok and seen.contains("epochRetryExecuted") and execd.get(("a", 1)))
  run epochRetryWitnessTest = epochRetryTest.expect(not(witnessEpochRetryExecuted))

  // A confirmation-class call is not retried after a stale epoch; it ends at
  // the second "reset nonces" event with the outcome unknown.
  run confirmNotRetriedTest =
    holds("a").then(targetRotate).then(targetRotate).then(cmdStart("a", 2, false)).then(targetCall("a", 1, 0, true))
      .then(cmdEpoch("a", 3))
      .expect(ok and cm.get("a").ep == 3 and not(body.get(("a", 1, 1)).sent))
      .then(cmdReset("a")).then(cmdReset("a"))
      .expect(ok and cm.get("a").ph == 0 and seen.contains("unknown"))

  // A reset at the target makes the held nonce stale: the call meets a
  // mismatch, which creates the slot anew and carries its value.
  run resetStaleTest =
    holds("a").then(targetReset("reset")).then(cmdStart("a", 1, false)).then(targetCall("a", 1, 0, true))
      .expect(ok and slots.get("a") == 2 and shown.get(2) and seen.contains("staleNonce"))

  // The root device signs the action its passport does not give it with the
  // root key, and the automatic action with its device key.
  run rootDeviceKeyTest =
    holds("r").then(cmdStart("r", 2, false))
      .expect(call.get(("r", 1)).key == 3)
      .then(targetCall("r", 1, 0, true)).then(targetReply("r", 1, 0)).then(cmdReply("r", 0))
      .then(cmdStart("r", 1, false))
      .expect(call.get(("r", 2)).key == 1)
      .then(targetCall("r", 2, 0, true))
      .expect(ok and execd.get(("r", 1)) and execd.get(("r", 2)) and seen.contains("rootKey"))

  // b holds no user-presence key and no right to action 2: the core refuses
  // and sends nothing.
  run localRefusalTest =
    holds("b").then(cmdRefuse("b", 2)).expect(ok and cm.get("b").ph == 0 and call.get(("b", 1)) == NOCALL)

  // A passport change makes action 1 of a confirmation-class after a signed
  // with its device key: the target consumes the nonce and answers "no
  // right".
  run staleViewTest =
    holds("a").then(cmdStart("a", 1, false)).then(ppChange("a", 1, 2)).then(targetCall("a", 1, 0, true))
      .expect(ok and not(execd.get(("a", 1))) and rep.get(("a", 1, 0)).code == 1 and used.get(1))

  // The slot is erased between the call and its reply: the reply carries no
  // next nonce, and the commander starts the next call with a request.
  run replyAfterResetTest =
    holds("a").then(cmdStart("a", 1, false)).then(targetCall("a", 1, 0, true)).then(targetReset("reboot"))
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
    holds("b").then(cmdStart("b", 1, false)).then(targetCall("b", 1, 0, true)).then(revoke("b"))
      .expect(slots.get("b") == 0)
      .then(targetReply("b", 1, 0))
      .expect(ok and rep.get(("b", 1, 0)).st == 3)

  // Probes: each must pass under its mutant and fail on the correct model.
  run retryOnMismatchProbe =
    executed.then(targetCall("a", 1, 0, true)).then(cmdMismatch("a", 2)).then(targetCall("a", 1, 1, true))
      .expect(not(atMostOnce))
  run acceptAfterGoneProbe =
    executed.then(cmdGone("a")).then(cmdReply("a", 0)).expect(not(replyFromValid))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_retry_on_mismatch { import scen(MUT = "retry_on_mismatch").* from "./scenarios" }
module scenarios_probe_accept_after_gone { import scen(MUT = "accept_after_gone").* from "./scenarios" }
