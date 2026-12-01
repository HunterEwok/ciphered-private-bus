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
  action crowded = linked(false).then(recvPub(1, 1, 1, 1, 1, true)).then(recvPub(2, 2, 1, 2, 2, true))
    .then(recvPub(2, 2, 2, 2, 1, true)).then(recvPub(3, 3, 1, 1, 2, true))

  // The largest member, 2, which is above the average, loses its oldest
  // publication; member 1, within its share, keeps its own.
  run fairShareTest =
    crowded.expect(ok and st.get(("p", 1, 1)).on and not(st.get(("p", 2, 1)).on) and st.get(("p", 2, 2)).on
                   and st.get(("p", 3, 1)).on)

  // A member over its own limit evicts its own oldest publication.
  run ownLimitTest =
    linked(false).then(recvPub(1, 1, 1, 2, 2, true)).then(recvPub(1, 1, 2, 2, 2, true))
      .expect(ok and not(st.get(("p", 1, 1)).on) and st.get(("p", 1, 2)).on and seen.contains("ownEvict"))

  // A join request that does not fit evicts only the member's join
  // requests, not its publication.
  action joins = linked(false).then(recvPub(1, 1, 1, 1, 2, true)).then(recvJoin(1, 1, 1, true)).then(recvJoin(1, 1, 2, true))
  run joinOverflowTest =
    joins.expect(ok and st.get(("p", 1, 1)).on and not(st.get(("j", 1, 1)).on) and st.get(("j", 1, 2)).on)

  // A live chunk from the source's link goes to a reader with a grant over
  // links that carry streams.
  action granted = linked(true).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true))
  run liveForwardTest = granted.then(forward(1, 1, 2, true, true)).expect(ok and seen.contains("liveForwarded"))
  run liveForwardWitnessTest = liveForwardTest.expect(not(witnessLiveForwarded))

  // A grant with the nonce of the reader's request answers it: serving the
  // reader deletes the request.
  run answeredTest =
    linked(false).then(recvReq(2, 2, 1, 1, true)).then(recvGrant(1, 1, 2, 1, 1, 1, 1, true)).then(serve(2))
      .expect(ok and not(st.get(("q", 2, 1)).on) and seen.contains("reqAnswered"))

  // A grant of a higher generation deletes the other readers' grants of the
  // lower one; two commitments under one generation leave a proof.
  run generationsTest =
    linked(false).then(recvGrant(1, 1, 2, 1, 1, 0, 1, true)).then(recvGrant(1, 1, 3, 1, 1, 0, 2, true))
      .expect(ok and proof.get(1))
      .then(recvGrant(1, 1, 3, 2, 1, 0, 1, true))
      .expect(ok and not(st.get(("g", 1, 2)).on) and st.get(("g", 1, 3)).gen == 2)

  // Revocation deletes what is stored from and for the device.
  run revokeTest =
    granted.then(recvPub(1, 1, 1, 1, 1, true)).then(revoke(2))
      .expect(ok and not(st.get(("g", 1, 2)).on) and st.get(("p", 1, 1)).on and not(conn.get(2)))
      .then(revoke(1))
      .expect(ok and not(st.get(("p", 1, 1)).on))

  // Probes: each must pass under its mutant and fail on the correct model.
  run unfairProbe = crowded.expect(not(fairShare))
  run joinEvictsAnyProbe = joins.expect(not(joinsOnly))
  run chunkAnyLinkProbe = granted.then(forward(3, 1, 2, true, true)).expect(not(liveFromSource))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_unfair { import scen(MUT = "unfair").* from "./scenarios" }
module scenarios_probe_join_evicts_any { import scen(MUT = "join_evicts_any").* from "./scenarios" }
module scenarios_probe_chunk_any_link { import scen(MUT = "chunk_any_link").* from "./scenarios" }
