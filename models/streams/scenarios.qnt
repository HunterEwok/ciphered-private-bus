// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): stream sequences random simulation
// reaches rarely, and the probes that need a specific sequence.

module scen {
  const MUT: str
  import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = MUT).* from "./streams"

  val ok = safety
  // Call k opens stream sid in the given modes, with the commander's and
  // the target's initial credit.
  action call(k: int, sid: int, mc: int, mt: int, cc: int, tc: int): bool =
    cmdCall(mc, mt, cc).then(tgtCall(k, sid, tc)).then(cmdReply(k))
  action opened(mc: int, mt: int, cc: int, tc: int): bool = initWith(true, true).then(call(1, 1, mc, mt, cc, tc))

  // Ordered from the commander, with credit 2 from the target: two data
  // chunks are accepted in order and both wait for the application; a
  // repeat is dropped; the commander has no credit left.
  run orderedTest =
    opened(1, 1, 1, 2).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1))
      .then(recv("T", 1, "C", 1, 1)).then(recv("T", 1, "C", 1, 2)).then(recv("T", 1, "C", 1, 1))
      .expect(ok and side.get(("T", 1)).held == 2 and side.get(("T", 1)).rcr == 0 and side.get(("C", 1)).scr == 0
              and seen.contains("dropped"))
  // An ordered number that skips ahead closes the stream.
  run skipTest =
    opened(1, 1, 1, 2).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1)).then(recv("T", 1, "C", 1, 2))
      .expect(ok and not(side.get(("T", 1)).open) and seen.contains("ruleClosed"))
  // The target adds credit as the application takes data; the commander
  // applies it on arrival.
  run creditTest =
    opened(1, 1, 1, 1).then(send("C", 1, 1, 1)).then(recv("T", 1, "C", 1, 1)).then(take("T", 1)).then(send("T", 1, 2, 2))
      .then(recv("C", 1, "T", 1, 1))
      .expect(ok and side.get(("C", 1)).scr == 2 and seen.contains("credited"))
  // Lossy both ways: a higher number replaces the chunk not taken, a lower
  // one is dropped and does not close the stream.
  run lossyTest =
    opened(2, 2, 0, 0).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1))
      .then(recv("T", 1, "C", 1, 2)).then(recv("T", 1, "C", 1, 3)).then(recv("T", 1, "C", 1, 1))
      .expect(ok and side.get(("T", 1)).open and side.get(("T", 1)).high == 3 and side.get(("T", 1)).held == 1
              and seen.contains("replaced"))
  run replacedWitnessTest = lossyTest.expect(not(witnessReplaced))
  // Without streams on its own link the commander refuses and sends
  // nothing; on the target's link the target answers "not carried".
  run notCarriedTest =
    initWith(false, true).then(cmdCall(1, 1, 1)).expect(ok and not(calls.get(1).sent) and res == 0)
      .then(initWith(true, false)).then(cmdCall(1, 1, 1)).then(tgtCall(1, 1, 1)).then(cmdReply(1))
      .expect(ok and replies.get(1).code == 3 and res == 0 and not(side.get(("C", 1)).open))
  // The commander reserves its places: with one stream open and one call
  // awaiting its reply, it refuses a third.
  run limitTest =
    opened(2, 2, 0, 0).then(cmdCall(2, 2, 0)).then(cmdCall(2, 2, 0))
      .expect(ok and seen.contains("refusedLimit") and res == 1 and not(calls.get(3).sent))
  // After the commander's reboot the target still holds two streams and
  // answers "too many", closing none.
  run tooManyTest =
    opened(2, 2, 0, 0).then(call(2, 2, 2, 2, 0, 0)).then(closeAll("C", "reboot")).then(cmdCall(2, 2, 0))
      .then(tgtCall(3, 1, 0)).then(cmdReply(3))
      .expect(ok and replies.get(3).code == 2 and side.get(("T", 1)).open and side.get(("T", 2)).open and res == 0)
  // "Reset nonces" closes a stream idle since the previous event and keeps
  // one with traffic.
  run resetTest =
    opened(2, 2, 0, 0).then(call(2, 2, 2, 2, 0, 0)).then(reset("T")).then(send("T", 1, 1, 1)).then(reset("T"))
      .expect(ok and side.get(("T", 1)).open and not(side.get(("T", 2)).open) and seen.contains("idleClosed"))
  // A halted node closes its streams and opens none.
  run haltTest =
    opened(2, 2, 0, 0).then(closeAll("T", "halt")).expect(ok and halted.get("T") and not(side.get(("T", 1)).open))
  // A live stream: a stale chunk is dropped, a made-up one rejected; after
  // the mark the source sends only "end", which closes the reader's stream.
  run liveTest =
    initWith(true, true).then(liveOpen).then(liveAccept).then(liveTake(true)).then(liveSend(false)).then(liveSend(false))
      .then(liveRecv(2, true, true)).then(liveRecv(1, true, true)).then(liveRecv(3, false, true))
      .expect(ok and rHigh == 2 and rHeld == 2)
      .then(liveMark).expect(ok and not(lOpen) and lSent.get(3) == 2).then(liveRecv(3, true, true))
      .expect(ok and not(rHold) and seen.contains("liveEnded"))
  // A stored stream: the relay rejects depth 0, stores only requested
  // chunks, serves when complete; the reader fetches in a window of two and
  // delivers in order.
  action stored = initWith(true, true).then(makeChunk(1)).then(makeChunk(2)).then(makeChunk(3)).then(publish)
  run storedTest =
    stored.then(relayAccept(0, true)).expect(ok and not(hPub))
      .then(relayAccept(1, true)).then(relayGet(1, true, true, true, true)).expect(ok and not(hHas.get(1)))
      .then(relayAsk(1)).then(relayAsk(2)).then(relayAsk(3)).then(relayGet(1, true, true, true, true)).then(relayGet(2, true, true, true, true))
      .then(relayGet(3, true, true, true, true)).then(relayServe)
      .then(fetchStart).then(fetchAsk(1)).then(fetchAsk(2))
      .then(fetchGet(2, true, true, true)).then(fetchGet(1, true, true, true)).then(fetchDeliver(1)).then(fetchDeliver(2))
      .then(fetchAsk(3)).then(fetchGet(3, true, true, true)).then(fetchDeliver(3))
      .expect(ok and not(fOn) and seen.contains("fetchDone"))
  run fetchDoneWitnessTest = storedTest.expect(not(witnessFetchDone))
  // A data chunk that carries an amount of credit closes the stream.
  action amountBreak = opened(1, 1, 1, 1).then(faulty(1, 1, 1, 1)).then(recv("C", 1, "T", 1, 1))
  run amountTest = amountBreak.expect(ok and not(side.get(("C", 1)).open) and seen.contains("ruleClosed"))
  // A chunk with an older number that breaks a rule of its form (credit for
  // a lossy direction) closes the stream; it is not dropped as stale.
  action staleForm =
    opened(2, 2, 0, 0).then(send("T", 1, 1, 1)).then(send("T", 1, 1, 1)).then(recv("C", 1, "T", 1, 2))
      .then(faulty(1, 2, 1, 1)).then(recv("C", 1, "T", 1, 1))
  run staleFormTest = staleForm.expect(ok and not(side.get(("C", 1)).open) and seen.contains("ruleClosed"))
  // The last chunk number stays free for "end".
  action toLast = opened(2, 2, 0, 0).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1))
  run lastNumberTest =
    toLast.expect(ok and side.get(("C", 1)).next == MAX_NO).then(send("C", 1, 3, 1)).expect(ok and not(side.get(("C", 1)).open))
  // A root change at the commander ends its call in flight and frees the
  // place; at the target the call of the previous generation is not executed.
  run rootChangeTest =
    initWith(true, true).then(cmdCall(2, 2, 0)).then(closeAll("C", "rootChange"))
      .expect(ok and res == 0 and not(pend.get(1)))
      .then(initWith(true, true)).then(cmdCall(2, 2, 0)).then(closeAll("T", "rootChange"))
      .expect(ok and done.get(1) and replies.get(1).code == 0)
  // Closing on "end" discards all state of the stream, as every close
  // does: the application may take it again, starting from no number, and
  // the stream is closed again by any closing event (R-STR-9, R-STR-10).
  run liveEndedTest =
    liveTest.expect(not(rHold) and rHigh == 0)
      .then(liveTake(true)).expect(ok and rHold and rHigh == 0)
      .then(liveClose).expect(ok and not(rHold) and rHigh == 0)
  // A reader that takes the stream anew, after a close or after a reboot,
  // accepts again a chunk it accepted before, as the numbers start anew on
  // every take (N13).
  action liveGotOne = initWith(true, true).then(liveOpen).then(liveAccept).then(liveTake(true)).then(liveSend(false)).then(liveRecv(1, true, true))
  run liveRetakeTest =
    liveGotOne.then(liveClose).then(liveTake(true)).then(liveRecv(1, true, true))
      .expect(ok and rHold and rHigh == 1 and seen.contains("liveRedelivered"))
  run liveRetakeRebootTest =
    liveGotOne.then(liveRdReboot).then(liveTake(true)).fail()
  run liveRetakeRebootRefillTest =
    liveGotOne.then(liveRdReboot).then(liveAccept).then(liveTake(true)).then(liveRecv(1, true, true))
      .expect(ok and rHold and rHigh == 1 and seen.contains("liveRedelivered"))
  run liveReplacedWitnessTest = liveGotOne.then(liveSend(false)).then(liveRecv(2, true, true)).expect(not(witnessLiveReplaced))
  // A reader that accepts a chunk at or below the highest accepted number.
  run liveStaleProbe = liveGotOne.then(liveRecv(1, true, true)).expect(not(liveNewer))
  run liveRedeliveredWitnessTest = liveRetakeRebootRefillTest.expect(not(witnessLiveRedelivered))
  // A live stream opens only with depth 1 or more: depth 0 is refused and
  // changes nothing (R-STR-8).
  run liveOpenDepth0Test =
    initWith(true, true).then(liveOpenAt(0)).expect(ok and not(lOpen) and not(lUsed) and op == NOOP)
      .then(liveOpenAt(1)).expect(ok and lOpen and op.d == 1)
  run openRefusedWitnessTest = liveOpenDepth0Test.expect(not(witnessOpenRefusedDepth0))
  // The reader takes the stream only while it retains the opening
  // publication: not before accepting it, not after it left the window,
  // nor after a start until it is accepted again; once it left the window
  // it is never accepted again (R-STR-9, R-CH-9).
  run liveTakeUnacceptedTest = initWith(true, true).then(liveOpen).then(liveTake(true)).fail()
  run liveTakeAfterLeaveTest = initWith(true, true).then(liveOpen).then(liveAccept).then(liveLeave).then(liveTake(true)).fail()
  run liveAcceptAfterLeaveTest = initWith(true, true).then(liveOpen).then(liveAccept).then(liveLeave).then(liveAccept).fail()
  // A held stream stays open when its opening publication leaves the
  // window; it closes only by R-STR-10, and is not taken again.
  run liveHeldSurvivesTest =
    initWith(true, true).then(liveOpen).then(liveAccept).then(liveTake(true)).then(liveLeave)
      .expect(ok and rHold and op.below).then(liveSend(false)).then(liveRecv(1, true, true)).expect(ok and rHigh == 1)
      .then(liveClose).then(liveTake(true)).fail()
  run heldSurvivesWitnessTest =
    initWith(true, true).then(liveOpen).then(liveAccept).then(liveTake(true)).then(liveLeave).expect(not(witnessHeldSurvives))
  run liveRebootTest =
    initWith(true, true).then(liveOpen).then(liveAccept).then(liveTake(true)).then(liveSend(false)).then(liveRecv(1, true, true))
      .then(liveRdReboot).expect(ok and not(rHold) and rHigh == 0 and rHeld == 0)
  // A reboot of the source ends its live stream for good, even before a
  // chunk was sent.
  run liveReopenTest = initWith(true, true).then(liveOpen).then(liveSrcReboot).then(liveOpen).fail()
  // A reply that opens a stream reaches the commander after its link came
  // back without streams: the result is delivered, no side opens, the place
  // is freed.
  action replyLate = initWith(true, true).then(cmdCall(1, 1, 1)).then(linkNoStreams).then(tgtCall(1, 1, 1)).then(cmdReply(1))
  run replyNoStreamsTest =
    replyLate.expect(ok and res == 0 and not(side.get(("C", 1)).open) and seen.contains("replyNoStreams"))
  run replyNoStreamsWitnessTest = replyNoStreamsTest.expect(not(witnessReplyNoStreams))
  // A holder answers NotFound: only that request ends, the fetch goes on and
  // asks again.
  action fetchNotFound =
    stored.then(relayAccept(1, true)).then(relayAsk(1)).then(relayAsk(2)).then(relayAsk(3)).then(relayGet(1, true, true, true, true))
      .then(relayGet(2, true, true, true, true)).then(relayGet(3, true, true, true, true)).then(relayServe).then(fetchStart).then(fetchAsk(1)).then(fetchAsk(2))
      .then(fetchLost(1, true))
  run notFoundTest =
    fetchNotFound.expect(ok and fOn and not(fReq.get(1)) and fReq.get(2) and seen.contains("notFoundHint"))
      .then(fetchAsk(1)).then(fetchGet(1, true, true, true)).then(fetchDeliver(1)).expect(ok and fNext == 2)
  run notFoundWitnessTest = notFoundTest.expect(not(witnessNotFoundHint))
  // The link to the holder goes down: its requests end, the fetch goes on.
  run requestLostTest = fetchNotFound.then(fetchLost(2, false)).expect(ok and fOn and not(fReq.get(2)) and seen.contains("requestLost"))
  run requestLostWitnessTest = requestLostTest.expect(not(witnessRequestLost))
  action haltPending = initWith(true, true).then(cmdCall(2, 2, 0)).then(closeAll("C", "halt"))

  // Probes: each must pass under its mutant and fail on the correct model.
  run amountUncheckedProbe = amountBreak.expect(not(breakCloses))
  run staleFirstProbe = staleForm.expect(not(breakCloses))
  run noEndReserveProbe = toLast.then(send("C", 1, 1, 1)).expect(not(lastForEnd))
  run keepReservedProbe = haltPending.expect(not(callsEnd))
  // The faulty target sends a second data chunk on a credit of one.
  run noCreditCheckProbe =
    opened(1, 1, 1, 1).then(faulty(1, 1, 0, 1)).then(faulty(1, 1, 0, 2)).then(recv("C", 1, "T", 1, 1)).then(recv("C", 1, "T", 1, 2))
      .expect(not(creditRespected))
  // Two ordered chunks wait for the application; the second must not replace the first.
  run orderedReplaceProbe =
    opened(1, 1, 1, 2).then(send("C", 1, 1, 1)).then(send("C", 1, 1, 1)).then(recv("T", 1, "C", 1, 1)).then(recv("T", 1, "C", 1, 2))
      .expect(not(orderedNoLoss))
  // A later chunk is delivered before the next one.
  run deliverAnyProbe = fetchNotFound.then(fetchGet(2, true, true, true)).then(fetchDeliver(2)).expect(not(fetchOrdered))
  run notfoundEndsProbe = fetchNotFound.expect(not(hintOnly))
  run openOnReplyProbe = replyLate.expect(not(streamsCarried))
  // The faulty target sends credit for the commander's lossy direction.
  run lossyCreditProbe = opened(2, 2, 0, 0).then(faulty(1, 2, 1, 1)).then(recv("C", 1, "T", 1, 1)).expect(not(noLossyCredit))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_amount_unchecked { import scen(MUT = "amount_unchecked").* from "./scenarios" }
module scenarios_probe_stale_first { import scen(MUT = "stale_first").* from "./scenarios" }
module scenarios_probe_no_end_reserve { import scen(MUT = "no_end_reserve").* from "./scenarios" }
module scenarios_probe_keep_reserved { import scen(MUT = "keep_reserved").* from "./scenarios" }
module scenarios_probe_no_credit_check { import scen(MUT = "no_credit_check").* from "./scenarios" }
module scenarios_probe_ordered_replace { import scen(MUT = "ordered_replace").* from "./scenarios" }
module scenarios_probe_deliver_any { import scen(MUT = "deliver_any").* from "./scenarios" }
module scenarios_probe_notfound_ends { import scen(MUT = "notfound_ends").* from "./scenarios" }
module scenarios_probe_live_stale { import scen(MUT = "live_stale").* from "./scenarios" }
module scenarios_probe_open_on_reply { import scen(MUT = "open_on_reply").* from "./scenarios" }
module scenarios_probe_lossy_credit { import scen(MUT = "lossy_credit").* from "./scenarios" }
