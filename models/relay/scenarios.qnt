// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): quota and forwarding sequences random
// simulation reaches rarely, and the probes that need a specific sequence.

module scen {
  const MUT: str
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = MUT).* from "./relay"

  val ok = safety
  action linked(streams: bool): bool = init.then(hello(1, streams)).then(hello(2, streams)).then(hello(3, streams))
  // Member 1 holds one unit, member 2 three, and member 3 sends one more:
  // the bus is over its limit by one.
  action crowded = linked(false).then(recvPub(1, 1, 1, 1, 1, 1, true)).then(recvPub(2, 2, 1, 2, 2, 1, true))
    .then(recvPub(2, 2, 2, 2, 1, 1, true)).then(recvPub(3, 3, 1, 1, 1, 1, true))

  // The largest member, 2, which is above the average, loses its oldest
  // publication; member 1, within its share, keeps its own.
  run fairShareTest =
    crowded.expect(ok and has(st, ("p", 1, 1)) and not(has(st, ("p", 2, 1))) and has(st, ("p", 2, 2))
                   and has(st, ("p", 3, 1)))

  // A member over its own limit evicts its own oldest publication.
  run ownLimitTest =
    linked(false).then(recvPub(1, 1, 1, 2, 2, 1, true)).then(recvPub(1, 1, 2, 2, 2, 1, true))
      .expect(ok and not(has(st, ("p", 1, 1))) and has(st, ("p", 1, 2)) and seen.contains("ownEvict"))

  // A member holding a publication and two join requests receives a third
  // join request: it evicts the older join request, not the publication.
  action joins =
    linked(false).then(recvPub(1, 1, 1, 1, 1, 1, true)).then(recvJoin(1, 1, 1, true)).then(recvJoin(1, 1, 2, true))
      .then(recvJoin(1, 1, 3, true))
  run joinOverflowTest =
    joins.expect(ok and has(st, ("p", 1, 1)) and not(has(st, ("j", 1, 1))) and has(st, ("j", 1, 2))
                 and has(st, ("j", 1, 3)))

  // A live chunk from the source's link goes to a reader with a grant over
  // links that carry streams.
  action granted = linked(true).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true))
  run liveForwardTest = granted.then(forward(1, 1, 2, true, 1, false)).expect(ok and seen.contains("liveForwarded"))
  run liveForwardWitnessTest = liveForwardTest.expect(not(witnessLiveForwarded))

  // A grant with the nonce of the reader's request answers it: serving the
  // reader deletes the request.
  action answered = linked(false).then(recvReq(2, 2, 1, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 1, 1, true)).then(serve(2))
  run answeredTest = answered.expect(ok and not(has(st, ("q", 2, 1))) and seen.contains("reqAnswered"))

  // A grant of a higher generation deletes the other readers' grants of the
  // lower one; a publication of the lower generation is no longer accepted,
  // one of the grant's generation is.
  run generationsTest =
    linked(false).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvGrant(1, 1, 3, 2, 1, 0, 1, true))
      .expect(ok and not(has(st, ("g", 1, 2))) and objAt(st, ("g", 1, 3)).gen == 2)
      .then(recvPub(1, 1, 1, 1, 1, 1, true)).expect(ok and not(has(st, ("p", 1, 1))))
      .then(recvPub(1, 1, 1, 1, 1, 2, true)).expect(ok and has(st, ("p", 1, 1)))
  // A grant of a generation below the channel's highest is dropped, for a
  // reader that holds none as well: with a grant of generation 3 held for
  // one reader, late grants of generations 1 and 2 for two others are not
  // stored, and the held one stays.
  action lateGrants =
    linked(false).then(recvGrant(1, 1, 2, 2, 1, 0, 1, true)).then(recvGrant(1, 1, 3, 1, 1, 0, 1, true))
  run lateGrantTest =
    lateGrants
      .expect(ok and not(has(st, ("g", 1, 3))) and objAt(st, ("g", 1, 2)).gen == 2 and seen.contains("lateDropped"))
  run lateDroppedWitnessTest = lateGrantTest.expect(not(witnessLateDropped))
  action oldGenPub = linked(false).then(recvGrant(1, 1, 2, 2, 1, 0, 1, true)).then(recvPub(1, 1, 1, 1, 1, 1, true))
  // Under a grant of generation 1, a publication of generation 2 is not
  // stored either: the relay holds no key generation 2 grant to serve it with.
  action newGenPub = linked(false).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvPub(1, 1, 1, 2, 1, 2, true))
  run newGenTest = newGenPub.expect(ok and not(has(st, ("p", 1, 1))))
  // A grant of a higher generation than the channel's highest deletes the
  // publications of another generation, even when it does not raise the
  // floor above them.
  run genPurgeTest =
    linked(false).then(recvPub(1, 1, 1, 2, 1, 1, true)).then(recvGrant(1, 1, 2, 2, 1, 0, 1, true))
      .expect(ok and not(has(st, ("p", 1, 1))) and kg.get(1) == 2 and seen.contains("genPurged"))
  // Two commitments under one generation, even to the same reader, are a
  // proof: the source is stopped, what is stored from or for it on both of
  // its channels is deleted and its link dropped.
  action equivocated =
    linked(false).then(recvPub(1, 1, 1, 1, 1, 1, true)).then(recvPub(1, 4, 1, 1, 1, 1, true))
      .then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 0, 2, true))
  run stopTest =
    equivocated.expect(ok and proof.get(1) and not(has(st, ("p", 1, 1))) and not(has(st, ("p", 4, 1)))
                       and not(has(st, ("g", 1, 2))) and not(conn.get(1)) and seen.contains("proofFound"))
  // A grant that raises the floor deletes what is below it, and a
  // publication below the floor is not accepted again.
  action belowFloor =
    linked(false).then(recvPub(1, 1, 1, 2, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvGrant(1, 1, 2, 1, 3, 0, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
  run floorTest = belowFloor.expect(ok and not(has(st, ("p", 1, 1))) and not(has(st, ("p", 1, 2))) and fl.get(1) == 3)
  // Over its own limit a member loses its publications lowest number first,
  // whatever order they arrived in: a late #2 goes before #3.
  action lateThenFull =
    linked(false).then(recvPub(1, 1, 3, 2, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvReq(1, 1, 2, 1, true))
  run byNumberTest = lateThenFull.expect(ok and has(st, ("p", 1, 3)) and not(has(st, ("p", 1, 2))))
  // A late publication that would have to evict a newer one of its channel
  // is refused: over the member's limit, and on a full bus.
  run lateRefusedTest =
    linked(false).then(recvPub(1, 1, 3, 2, 2, 1, true)).then(recvPub(1, 1, 2, 2, 2, 1, true))
      .expect(ok and has(st, ("p", 1, 3)) and not(has(st, ("p", 1, 2))) and seen.contains("lateRefused"))
  run lateBusTest =
    linked(false).then(recvPub(1, 1, 3, 2, 2, 1, true)).then(recvPub(2, 2, 1, 1, 1, 1, true))
      .then(recvPub(3, 3, 1, 1, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .expect(ok and has(st, ("p", 1, 3)) and not(has(st, ("p", 1, 2))) and seen.contains("lateRefused"))
  // Two channels of one member: #3 of channel 1 arrived first, then #1 of
  // channel 4, then a late #2 of channel 1. The channel of the oldest
  // publication is channel 1, so its lowest number, the late #2, goes first.
  action twoChannels =
    linked(false).then(recvPub(1, 1, 3, 2, 1, 1, true)).then(recvPub(1, 4, 1, 1, 1, 1, true))
      .then(recvPub(1, 1, 2, 2, 1, 1, true)).then(recvReq(1, 1, 2, 1, true))
  run twoChannelsTest =
    twoChannels.expect(ok and has(st, ("p", 1, 3)) and has(st, ("p", 4, 1)) and not(has(st, ("p", 1, 2))))
  // On a full bus, a join request whose signer occupies the most evicts
  // none of that member's publications: with no join request of its own to
  // evict, it is refused.
  action joinOnFullBus =
    linked(false).then(recvPub(1, 1, 1, 1, 2, 1, true)).then(recvPub(2, 2, 1, 1, 1, 1, true))
      .then(recvPub(3, 3, 1, 1, 1, 1, true)).then(recvJoin(1, 1, 1, true))
  run joinBusTest =
    joinOnFullBus.expect(ok and has(st, ("p", 1, 1)) and not(has(st, ("j", 1, 1))) and seen.contains("busRefused"))
  run busRefusedWitnessTest = joinBusTest.expect(not(witnessBusRefused))
  // The incoming object is never evicted: member 1, holding nothing, sends
  // two units to a bus where it ties member 2 as the largest above the
  // average; the incoming object is all that is left of it, so it is
  // refused.
  run onlyIncomingTest =
    linked(false).then(recvPub(2, 2, 1, 1, 2, 1, true)).then(recvPub(3, 3, 1, 1, 1, 1, true))
      .then(recvPub(1, 1, 1, 1, 2, 1, true))
      .expect(ok and not(has(st, ("p", 1, 1))) and has(st, ("p", 2, 1)) and seen.contains("onlyIncoming"))
  run onlyIncomingWitnessTest = onlyIncomingTest.expect(not(witnessOnlyIncoming))
  // Members 1 and 2 tie as the largest on a full bus: the smaller
  // identifier, 1, loses its lowest publication.
  action tie =
    linked(false).then(recvPub(1, 1, 1, 2, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvPub(3, 3, 1, 1, 1, 1, true)).then(recvPub(2, 2, 1, 2, 1, 1, true)).then(recvPub(2, 2, 2, 2, 1, 1, true))
  run tieTest = tie.expect(ok and not(has(st, ("p", 1, 1))) and has(st, ("p", 2, 1)) and has(st, ("p", 2, 2)))
  // A replacing grant frees its predecessor first: on a full bus, with
  // member 1 at its limit, the new grant takes the old one's place and
  // nothing else is evicted.
  action replaced =
    linked(false).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvPub(1, 1, 1, 1, 2, 1, true))
      .then(recvPub(2, 2, 1, 1, 1, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 1, 1, true))
  run replaceTest =
    replaced.expect(ok and has(st, ("p", 1, 1)) and objAt(st, ("g", 1, 2)).nonce == 1 and has(st, ("p", 2, 1))
                    and seen.contains("grantReplaced"))
  // An unsigned frame is forwarded only from the link of its sender.
  run unsignedTest =
    linked(false).then(forward(1, 1, 2, false, 0, true)).expect(ok and seen.contains("unsignedForwarded"))

  // Revocation deletes what is stored from and for the device.
  run revokeTest =
    granted.then(recvPub(1, 1, 1, 1, 1, 1, true)).then(revoke(2))
      .expect(ok and not(has(st, ("g", 1, 2))) and has(st, ("p", 1, 1)) and not(conn.get(2)))
      .then(revoke(1))
      .expect(ok and not(has(st, ("p", 1, 1))))

  // Probes: each must pass under its mutant and fail on the correct model.
  run unfairProbe = crowded.expect(not(fairShare))
  run joinEvictsAnyProbe = joins.expect(not(joinsOnly))
  run chunkAnyLinkProbe = granted.then(forward(3, 1, 2, true, 1, false)).expect(not(liveFromSource))
  run relayNoFloorProbe = belowFloor.expect(not(relayFloor))
  run relayOldGenProbe = oldGenPub.expect(not(relayFloor))
  run evictByArrivalProbe = lateThenFull.expect(not(evictOrder))
  run evictLowestAnyProbe = twoChannels.expect(not(evictOrder))
  run joinBusAnyProbe = joinOnFullBus.expect(not(joinsOnly))
  run tieLargerProbe = tie.expect(not(fairShare))
  run noCommitCheckProbe = equivocated.expect(not(proofKept))
  run reqKeptProbe = answered.expect(not(reqDeleted))
  run lateGrantProbe = lateGrants.expect(not(grantsCurrent))
  run replaceLateProbe = replaced.expect(not(replaceFrees))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_unfair { import scen(MUT = "unfair").* from "./scenarios" }
module scenarios_probe_join_evicts_any { import scen(MUT = "join_evicts_any").* from "./scenarios" }
module scenarios_probe_chunk_any_link { import scen(MUT = "chunk_any_link").* from "./scenarios" }
module scenarios_probe_relay_no_floor { import scen(MUT = "relay_no_floor").* from "./scenarios" }
module scenarios_probe_relay_old_gen { import scen(MUT = "relay_old_gen").* from "./scenarios" }
module scenarios_probe_late_grant { import scen(MUT = "late_grant").* from "./scenarios" }
module scenarios_probe_evict_by_arrival { import scen(MUT = "evict_by_arrival").* from "./scenarios" }
module scenarios_probe_evict_lowest_any { import scen(MUT = "evict_lowest_any").* from "./scenarios" }
module scenarios_probe_join_bus_any { import scen(MUT = "join_bus_any").* from "./scenarios" }
module scenarios_probe_no_commit_check { import scen(MUT = "no_commit_check").* from "./scenarios" }
module scenarios_probe_tie_larger { import scen(MUT = "tie_larger").* from "./scenarios" }
module scenarios_probe_replace_late { import scen(MUT = "replace_late").* from "./scenarios" }
module scenarios_probe_req_kept { import scen(MUT = "req_kept").* from "./scenarios" }
