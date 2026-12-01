// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): quota and forwarding sequences random
// simulation reaches rarely, and the probes that need a specific sequence.

module scen {
  const MUT: str
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 5, MAX_ARR = 12, MAX_EV = 3, MUTANT = MUT).* from "./relay"

  val ok = safety
  action linked(streams: bool): bool = init.then(hello(1, streams)).then(hello(2, streams)).then(hello(3, streams))
  // Member 1 holds one unit, member 2 three, and member 3 sends two more:
  // the bus is over its limit by one.
  action crowded = linked(false).then(recvPub(1, 1, 1, 1, 1, 1, true)).then(recvPub(2, 2, 1, 2, 2, 1, true))
    .then(recvPub(2, 2, 2, 2, 1, 1, true)).then(recvPub(3, 3, 1, 1, 2, 1, true))

  // The largest member, 2, which is above the average, loses its oldest
  // publication; member 1, within its share, keeps its own.
  run fairShareTest =
    crowded.expect(ok and st.get(("p", 1, 1)).on and not(st.get(("p", 2, 1)).on) and st.get(("p", 2, 2)).on
                   and st.get(("p", 3, 1)).on)

  // A member over its own limit evicts its own oldest publication.
  run ownLimitTest =
    linked(false).then(recvPub(1, 1, 1, 2, 2, 1, true)).then(recvPub(1, 1, 2, 2, 2, 1, true))
      .expect(ok and not(st.get(("p", 1, 1)).on) and st.get(("p", 1, 2)).on and seen.contains("ownEvict"))

  // A join request that does not fit evicts only the member's join
  // requests, not its publication.
  action joins = linked(false).then(recvPub(1, 1, 1, 1, 2, 1, true)).then(recvJoin(1, 1, 1, true)).then(recvJoin(1, 1, 2, true))
  run joinOverflowTest =
    joins.expect(ok and st.get(("p", 1, 1)).on and not(st.get(("j", 1, 1)).on) and st.get(("j", 1, 2)).on)

  // A live chunk from the source's link goes to a reader with a grant over
  // links that carry streams.
  action granted = linked(true).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true))
  run liveForwardTest = granted.then(forward(1, 1, 2, true, true, false)).expect(ok and seen.contains("liveForwarded"))
  run liveForwardWitnessTest = liveForwardTest.expect(not(witnessLiveForwarded))

  // A grant with the nonce of the reader's request answers it: serving the
  // reader deletes the request.
  run answeredTest =
    linked(false).then(recvReq(2, 2, 1, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 1, 1, true)).then(serve(2))
      .expect(ok and not(st.get(("q", 2, 1)).on) and seen.contains("reqAnswered"))

  // A grant of a higher generation deletes the other readers' grants of the
  // lower one, and a publication of the lower generation is no longer
  // accepted.
  run generationsTest =
    linked(false).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvGrant(1, 1, 3, 2, 1, 0, 1, true))
      .expect(ok and not(st.get(("g", 1, 2)).on) and st.get(("g", 1, 3)).gen == 2)
      .then(recvPub(1, 1, 1, 1, 1, 1, true)).expect(ok and not(st.get(("p", 1, 1)).on))
  action oldGenPub = linked(false).then(recvGrant(1, 1, 2, 2, 1, 0, 1, true)).then(recvPub(1, 1, 1, 1, 1, 1, true))
  // Two commitments under one generation, even to the same reader, are a
  // proof: the source is stopped, what is stored from or for it is deleted
  // and its link dropped.
  action equivocated =
    linked(false).then(recvPub(1, 1, 1, 1, 1, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true))
      .then(recvGrant(1, 1, 2, 1, 1, 0, 2, true))
  run stopTest =
    equivocated.expect(ok and proof.get(1) and not(st.get(("p", 1, 1)).on) and not(st.get(("g", 1, 2)).on)
                       and not(conn.get(1)) and seen.contains("proofFound"))
  // A grant that raises the floor deletes what is below it, and a
  // publication below the floor is not accepted again.
  action belowFloor =
    linked(false).then(recvPub(1, 1, 1, 2, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvGrant(1, 1, 2, 1, 3, 0, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
  run floorTest = belowFloor.expect(ok and not(st.get(("p", 1, 1)).on) and not(st.get(("p", 1, 2)).on) and fl.get(1) == 3)
  // Over its own limit a member loses its publications lowest number first,
  // whatever order they arrived in: a late #2 goes before #3.
  action lateThenFull =
    linked(false).then(recvPub(1, 1, 3, 2, 1, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvReq(1, 1, 2, 1, true))
  run byNumberTest = lateThenFull.expect(ok and st.get(("p", 1, 3)).on and not(st.get(("p", 1, 2)).on))
  // On a full bus, a join request whose signer occupies the most evicts
  // none of that member's publications: with no join request of its own to
  // evict, it is refused.
  action joinOnFullBus =
    linked(false).then(recvPub(1, 1, 1, 1, 2, 1, true)).then(recvPub(2, 2, 1, 1, 2, 1, true))
      .then(recvPub(3, 3, 1, 1, 1, 1, true)).then(recvJoin(1, 1, 1, true))
  run joinBusTest =
    joinOnFullBus.expect(ok and st.get(("p", 1, 1)).on and not(st.get(("j", 1, 1)).on) and seen.contains("busRefused"))
  run busRefusedWitnessTest = joinBusTest.expect(not(witnessBusRefused))
  // Members 1 and 2 tie as the largest on a full bus: the smaller
  // identifier, 1, loses its lowest publication.
  action tie =
    linked(false).then(recvPub(1, 1, 1, 2, 2, 1, true)).then(recvPub(1, 1, 2, 2, 1, 1, true))
      .then(recvPub(3, 3, 1, 1, 1, 1, true)).then(recvPub(2, 2, 1, 2, 1, 1, true)).then(recvPub(2, 2, 2, 2, 2, 1, true))
  run tieTest = tie.expect(ok and not(st.get(("p", 1, 1)).on) and st.get(("p", 2, 1)).on and st.get(("p", 2, 2)).on)
  // An unsigned frame is forwarded only from the link of its sender.
  run unsignedTest =
    linked(false).then(forward(1, 1, 2, false, false, true)).expect(ok and seen.contains("unsignedForwarded"))

  // Revocation deletes what is stored from and for the device.
  run revokeTest =
    granted.then(recvPub(1, 1, 1, 1, 1, 1, true)).then(revoke(2))
      .expect(ok and not(st.get(("g", 1, 2)).on) and st.get(("p", 1, 1)).on and not(conn.get(2)))
      .then(revoke(1))
      .expect(ok and not(st.get(("p", 1, 1)).on))

  // Probes: each must pass under its mutant and fail on the correct model.
  run unfairProbe = crowded.expect(not(fairShare))
  run joinEvictsAnyProbe = joins.expect(not(joinsOnly))
  run chunkAnyLinkProbe = granted.then(forward(3, 1, 2, true, true, false)).expect(not(liveFromSource))
  run relayNoFloorProbe = belowFloor.expect(not(relayFloor))
  run relayOldGenProbe = oldGenPub.expect(not(relayFloor))
  run evictByArrivalProbe = lateThenFull.expect(not(evictOrder))
  run joinBusAnyProbe = joinOnFullBus.expect(not(joinsOnly))
  run tieLargerProbe = tie.expect(not(fairShare))
  run noCommitCheckProbe = equivocated.expect(not(proofKept))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_unfair { import scen(MUT = "unfair").* from "./scenarios" }
module scenarios_probe_join_evicts_any { import scen(MUT = "join_evicts_any").* from "./scenarios" }
module scenarios_probe_chunk_any_link { import scen(MUT = "chunk_any_link").* from "./scenarios" }
module scenarios_probe_relay_no_floor { import scen(MUT = "relay_no_floor").* from "./scenarios" }
module scenarios_probe_relay_old_gen { import scen(MUT = "relay_old_gen").* from "./scenarios" }
module scenarios_probe_evict_by_arrival { import scen(MUT = "evict_by_arrival").* from "./scenarios" }
module scenarios_probe_join_bus_any { import scen(MUT = "join_bus_any").* from "./scenarios" }
module scenarios_probe_no_commit_check { import scen(MUT = "no_commit_check").* from "./scenarios" }
module scenarios_probe_tie_larger { import scen(MUT = "tie_larger").* from "./scenarios" }
