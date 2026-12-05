// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios for the core model: long sequences that random simulation
// rarely produces. The correct model must reach them with safety intact
// (module `scenarios`). A probe that random simulation rarely reaches has a
// module of its own, where its run, named ...Probe, must end in a violation.

module scen {
  const MUT: str
  import core(DEVICES = Set("r", "a", "b"), REINST = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "r"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 3, MAX_PP = 4, MAX_CP = 6, PAGE = 1, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, THIEF = true, MUTANT = MUT, TRACK = true).* from "./core"

  val I = NOIN
  // One slot per page here (PAGE = 1): the scenarios name the pages of the
  // Root's entry (slot 1, page 0) and of a's entry (slot 2, page 1).

  // A device is introduced by a pairing code read by the root device and
  // admitted with its fingerprint (Section 7; Appendix B, Section B.11).
  run pairingTest =
    init
      .then(take("r", { ...I, row: "OpNoBus", op: "createBus" }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliverX("a", "r", "Get", 6))
      .then(deliver("r", "a", "IntroHello"))
      .then(deliver("r", "a", "BusKeys"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverX("a", "r", "Get", 4))
      .then(deliver("r", "a", "SealClaim"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliver("a", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.size() == 1 and safety)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))
      .expect(nodes.get("r").rop.kind == "admit")
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 2)
      .then(deliver("r", "a", "Checkpoint"))
      .expect(targets(nodes.get("a")).exists(t => t.no == 2))
      .then(deliverPage("a", "r", "Get", 0))
      .then(deliverPage("a", "r", "Get", 1))
      .then(deliverPage("r", "a", "Page", 0))
      .then(deliverPage("r", "a", "Page", 1))
      .expect(nodes.get("a").cp.no == 2)
      .then(deliver("r", "a", "Passport"))
      .expect(nodes.get("a").bus)
      .expect(column("a", nodes.get("a")) == "Member" and safety)

  // A root change to the post-quantum suite: the new root device begins it
  // on a new instance of that suite, which knows only the bus (R-KEY-10,
  // R-API-2). The classical device moves to the new generation and is not
  // a member there; its candidate is refused (R-MEM-18).
  run suiteChanged =
    init
      .then(take("r", { ...I, row: "OpNoBus", op: "createBus" }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliverX("a", "r", "Get", 6))
      .then(deliver("r", "a", "IntroHello"))
      .then(deliver("r", "a", "BusKeys"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverX("a", "r", "Get", 4))
      .then(deliver("r", "a", "SealClaim"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliver("a", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.size() == 1 and safety)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))
      .expect(nodes.get("r").rop.kind == "admit")
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 2)
      .then(deliver("r", "a", "Checkpoint"))
      .expect(targets(nodes.get("a")).exists(t => t.no == 2))
      .then(deliverPage("a", "r", "Get", 0))
      .then(deliverPage("a", "r", "Get", 1))
      .then(deliverPage("r", "a", "Page", 0))
      .then(deliverPage("r", "a", "Page", 1))
      .expect(nodes.get("a").cp.no == 2)
      .then(deliver("r", "a", "Passport"))
      .expect(nodes.get("a").bus)
      .then(take("a", { ...I, row: "Start", fail: true, s: 2 }))
      .then(take("a", { ...I, row: "OpNoBus", op: "knowBus" }))
      .then(rootChange("a", 1))
      .expect(nodes.get("a").gen == 2 and nodes.get("a").rk.s == 2 and column("a", nodes.get("a")) == "Member")
      .then(take("r", { ...I, row: "LinkDown", peer: "a" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliver("a", "r", "Hello"))
      .then(deliverX("r", "a", "Get", 3))
      .then(deliver("a", "r", "RootChange"))

  run suiteChangeTest =
    suiteChanged
      .expect(nodes.get("r").gen == 2 and column("r", nodes.get("r")) == "NotMember")
      .expect(safety)
      .expect(
        val ra = nodes.get("r").own
        val na = { ...nodes.get("a"), cands: Set(ra) }
        react("a", na, { ...I, row: "OpRoot", op: "admitCand", pp: ra, key: ra.key, rights: FULL }).tags.contains("admitRefused"))

  // A reader subscribes to a channel, is granted its key, and receives a
  // publication; a second publication of depth 1 replaces it in the window
  // (R-CH-16, R-CH-2, R-CH-9, R-CH-10, R-CH-11).
  // Two members r and a, linked with streams, hello done on both sides.
  run linked =
    init
      .then(take("r", { ...I, row: "OpNoBus", op: "createBus" }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliverX("a", "r", "Get", 6))
      .then(deliver("r", "a", "IntroHello"))
      .then(deliver("r", "a", "BusKeys"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverX("a", "r", "Get", 4))
      .then(deliver("r", "a", "SealClaim"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliver("a", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.size() == 1 and safety)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))
      .expect(nodes.get("r").rop.kind == "admit")
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 2)
      .then(deliver("r", "a", "Checkpoint"))
      .expect(targets(nodes.get("a")).exists(t => t.no == 2))
      .then(deliverPage("a", "r", "Get", 0))
      .then(deliverPage("a", "r", "Get", 1))
      .then(deliverPage("r", "a", "Page", 0))
      .then(deliverPage("r", "a", "Page", 1))
      .expect(nodes.get("a").cp.no == 2)
      .then(deliver("r", "a", "Passport"))
      .expect(nodes.get("a").bus)
      .then(take("r", { ...I, row: "LinkDown", peer: "a" }))
      .then(take("a", { ...I, row: "LinkDown", peer: "r" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliverCtx("r", "a", "LinkInit", BUSCTX))
      .then(deliverCtx("a", "r", "LinkReply", BUSCTX))
      .expect(nodes.get("r").links.get("a").ctx == BUSCTX and nodes.get("a").links.get("r").ctx == BUSCTX)
      .then(deliverHello("a", "r"))
      .then(deliverHello("r", "a"))
      .then(deliverGetKey("a", "r", "r"))
      .then(deliverPp("r", "a", "r"))
      .then(deliverHello("r", "a"))
      .expect(nodes.get("r").links.get("a").done and nodes.get("a").links.get("r").done)

  run channelTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))
      .then(deliver("r", "a", "KeyRequest"))
      .expect(nodes.get("a").sch.key and nodes.get("a").sch.kg == 1)
      .then(deliver("a", "r", "KeyGrant"))
      .expect(nodes.get("r").rch.get("a").has)
      .then(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .expect(nodes.get("r").rch.get("a").hi == 1 and nodes.get("r").rch.get("a").ret.size() == 1)
      .then(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))
      .expect(nodes.get("a").sch.no == 2)
      .then(deliverNo("a", "r", 2))
      .expect(nodes.get("r").rch.get("a").hi == 2)
      .expect(nodes.get("r").rch.get("a").ret.size() == 1)
      .expect(nodes.get("r").rch.get("a").floor == 2)
      .then(deliverNo("a", "r", 1))
      .expect(nodes.get("r").rch.get("a").hi == 2 and delivered.size() == 2)
      // the root device holds the relay right and also retains the channel for others (R-REL-3)
      .expect(nodes.get("r").rw.get("a").ret.size() == 1 and seen.contains("relayStored"))
      .expect(safety)

  // Back to the classical suite: the device left behind in generation 2
  // changes the Root again with its classical key (allowed in the column
  // "not a member"), and the post-quantum device, now lagging, meets it,
  // moves to generation 3, and is not a member there (R-KEY-10, R-MEM-18).
  run suiteBackTest =
    init
      .then(take("r", { ...I, row: "OpNoBus", op: "createBus" }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliverX("a", "r", "Get", 6))
      .then(deliver("r", "a", "IntroHello"))
      .then(deliver("r", "a", "BusKeys"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverX("a", "r", "Get", 4))
      .then(deliver("r", "a", "SealClaim"))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliver("a", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.size() == 1 and safety)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))
      .expect(nodes.get("r").rop.kind == "admit")
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 2)
      .then(deliver("r", "a", "Checkpoint"))
      .expect(targets(nodes.get("a")).exists(t => t.no == 2))
      .then(deliverPage("a", "r", "Get", 0))
      .then(deliverPage("a", "r", "Get", 1))
      .then(deliverPage("r", "a", "Page", 0))
      .then(deliverPage("r", "a", "Page", 1))
      .expect(nodes.get("a").cp.no == 2)
      .then(deliver("r", "a", "Passport"))
      .expect(nodes.get("a").bus)
      .then(take("a", { ...I, row: "Start", fail: true, s: 2 }))
      .then(take("a", { ...I, row: "OpNoBus", op: "knowBus" }))
      .then(rootChange("a", 1))
      .expect(nodes.get("a").gen == 2 and nodes.get("a").rk.s == 2 and column("a", nodes.get("a")) == "Member")
      .then(take("r", { ...I, row: "LinkDown", peer: "a" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "a", "LinkInit"))
      .then(deliver("a", "r", "LinkReply"))
      .then(deliver("a", "r", "Hello"))
      .then(deliverX("r", "a", "Get", 3))
      .then(deliver("a", "r", "RootChange"))
      .expect(nodes.get("r").gen == 2 and column("r", nodes.get("r")) == "NotMember")
      .then(rootChange("r", 1))
      .expect(nodes.get("r").gen == 3 and nodes.get("r").rk.s == 1 and column("r", nodes.get("r")) == "Member")
      .then(deliverHello("r", "a"))
      .then(deliverX("a", "r", "Get", 3))
      .then(deliverRc("r", "a", 3))
      .expect(nodes.get("a").gen == 3 and column("a", nodes.get("a")) == "NotMember")
      .expect(safety)
      .expect(
        val pa = nodes.get("a").own
        val nr = { ...nodes.get("r"), cands: Set(pa) }
        react("r", nr, { ...I, row: "OpRoot", op: "admitCand", pp: pa, key: pa.key, rights: FULL }).tags.contains("admitRefused"))

  // The root device calls the target with the root key: nonce request,
  // call, reply with the next nonce; a replayed call is refused and executes
  // nothing; the next call uses the held nonce (R-CALL-5, R-CALL-6, R-CALL-13).
  run called =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliver("r", "a", "Call"))

  run callTest =
    called
      .expect(execd.size() == 1)
      .then(deliver("a", "r", "Reply"))
      .expect(nodes.get("r").held.get("a") == 2 and nodes.get("r").fl.get("a").call.act == 0)
      .then(deliver("r", "a", "Call"))
      .expect(execd.size() == 1 and net.exists(f => f.m.t == "Refusal"))
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 2 }))
      .then(deliverCallNonce("r", "a", 2))
      .expect(execd.size() == 2)
      .expect(safety)

  // A call whose reply never comes: two resets at the caller end it with the
  // outcome unknown (R-CALL-8).
  run unknownOutcomeTest =
    called
      .then(take("r", { ...I, row: "TimeReset" }))
      .then(take("r", { ...I, row: "TimeReset" }))
      .expect(seen.contains("outcomeUnknown") and nodes.get("r").fl.get("a").call.act == 0)
      .expect(safety)

  // A call stream ordered both ways (R-STR-2, R-STR-4): a chunk within the
  // credit, the next write waits for credit, a replayed chunk is dropped,
  // the end closes the stream at the target.
  run callStreamTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, rights: 1 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliver("r", "a", "Call"))
      .expect(execd.size() == 1 and nodes.get("a").cs.size() == 1)
      .then(deliver("a", "r", "Reply"))
      .expect(nodes.get("r").cs.size() == 1)
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 1, 1))
      .expect(seen.contains("chunkTaken"))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .expect(seen.contains("streamRefused") and nodes.get("r").cs.forall(c => c.sent == 1))
      .then(take("a", { ...I, row: "OpMember", op: "credit", peer: "r" }))
      .then(deliverChunk("a", "r", "CallChunk", 0, 1, 2))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 2, 1))
      .expect(nodes.get("a").cs.forall(c => c.hiIn == 2))
      .then(deliverChunk("r", "a", "CallChunk", 0, 1, 1))
      .expect(nodes.get("a").cs.forall(c => c.hiIn == 2))
      .then(take("r", { ...I, row: "OpMember", op: "end", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 3, 3))
      .expect(nodes.get("a").cs == Set() and nodes.get("r").cs == Set())
      .expect(safety)

  // Channel streams (R-STR-8..R-STR-12): a stored stream fetched chunk by
  // chunk from the source, then a live stream taken by the reader.
  run chanStreamTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))
      .then(deliver("r", "a", "KeyRequest"))
      .then(deliver("a", "r", "KeyGrant"))
      .expect(nodes.get("r").rch.get("a").has)
      .then(take("a", { ...I, row: "OpMember", op: "openStored", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .then(take("r", { ...I, row: "OpMember", op: "fetch", peer: "a", v: 1 }))
      .expect(nodes.get("r").ft.size() == 1)
      .then(deliverChunk("r", "a", "ChunkGet", 1, 1, 0))
      .then(deliverChunk("r", "a", "ChunkGet", 1, 2, 0))
      .then(deliverChunk("a", "r", "ChanChunk", 1, 1, 1))
      .then(deliverChunk("a", "r", "ChanChunk", 1, 2, 1))
      .expect(seen.contains("fetched") and nodes.get("r").ft == Set())
      .then(take("a", { ...I, row: "OpMember", op: "openLive", v: 1 }))
      .then(deliverNo("a", "r", 2))
      .then(take("r", { ...I, row: "OpMember", op: "take", peer: "a", v: 2 }))
      .then(take("a", { ...I, row: "OpMember", op: "liveWrite", v: 2 }))
      .then(deliverChunk("a", "r", "ChanChunk", 2, 1, 1))
      .expect(seen.contains("liveTaken"))
      .then(take("a", { ...I, row: "OpMember", op: "liveEnd", v: 2 }))
      .then(deliverChunk("a", "r", "ChanChunk", 2, 1, 3))
      .expect(nodes.get("r").rlv == Set() and safety)

  // Probes that random simulation rarely reaches (R-VER-2): each run,
  // named ...Probe, ends in a violation under its defect and is run only
  // in the module of that probe.

  // B.4 rule 4: a node that answers every equal hello never stops.
  run helloLoopProbe =
    linked
      .then(deliverHello("a", "r")).then(deliverHello("a", "r"))
      .then(deliverHello("a", "r")).then(deliverHello("a", "r"))
      .expect(not(helloEnds))

  run noHaltProbe =
    linked
      .then(rootChange("a", 1))
      .then(rootChange("r", 2))
      .expect(nodes.get("a").gen == 2 and nodes.get("r").gen == 2)
      .then(deliverHello("a", "r"))
      .then(deliverHello("r", "a"))
      .then(deliverRc("r", "a", 2))
      .expect(not(forkMissed))

  // R-MEM-13: a sees the Root's record of variant 2 of its own generation
  // itself: it halts as one that receives the proof does, with the
  // generation's state erased, and sends the proof on
  run twoRecords =
    linked
      .then(rootChange("a", 1))
      .then(rootChange("r", 2))
      .then(deliverHello("a", "r"))
      .then(deliverHello("r", "a"))
      .then(deliverRc("r", "a", 2))
  run rcHaltTest =
    twoRecords
      .expect(nodes.get("a").halt.kind == "rc" and nodes.get("a").rv == -1 and nodes.get("a").cp.no == 0 and nodes.get("a").cache == Set())
      .expect(net.exists(f => f.src == "a" and f.m.t == "HaltProof" and f.m.hp.kind == "rc"))
  run rcHaltKeepsProbe = twoRecords.expect(not(rcHaltErased))

  // R-JOIN-7: the same introduction request reaches the Root through two
  // acceptors, the root device itself and the member a; the Root keeps one
  // entry per acceptor
  action deliverCpInv(src: str, dst: str, ik: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Checkpoint" and f.m.cp.inv.contains(ik))
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Checkpoint", peer: src, m: f.m }) }
  }
  run twoAcceptors =
    pairingTest
      .then(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .then(deliverCpInv("r", "a", 2))
      .expect(nodes.get("a").cp.inv.contains(2))
      .then(deliverHello("r", "a"))
      .then(deliverGetKey("a", "r", "r"))
      .then(deliverPp("r", "a", "r"))
      .then(deliverHello("r", "a"))
      .then(deliverHello("a", "r"))
      .expect(nodes.get("a").links.get("r").done and nodes.get("r").links.get("a").done)
      .then(take("b", { ...I, row: "OpNoBus", op: "takeInvite", ik: 2, v: 10, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))
      .then(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "b", "LinkInit"))
      .then(deliver("b", "r", "LinkReply"))
      .then(deliverX("b", "r", "Get", 6))
      .then(deliver("r", "b", "BusKeys"))
      .then(take("b", { ...I, row: "TimeReset" }))
      .then(deliverX("b", "r", "Get", 4))
      .then(deliver("r", "b", "SealClaim"))
      .then(take("b", { ...I, row: "TimeReset" }))
      .then(deliver("b", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.exists(j => j.req.key.dev == "b" and j.acc.dev == "r"))
      .then(take("a", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))
      .then(take("b", { ...I, row: "LinkUp", peer: "a", init: false, streams: true }))
      .then(deliver("a", "b", "LinkInit"))
      .then(deliver("b", "a", "LinkReply"))
      .then(deliver("b", "a", "IntroRequest"))
      .then(deliver("a", "r", "JoinRequest"))
  run twoAcceptorsTest =
    twoAcceptors.expect(nodes.get("r").jq.filter(j => j.req.key.dev == "b").map(j => j.acc.dev) == Set("r", "a"))
  run sharedQueueProbe = twoAcceptors.expect(not(ownEvict))

  run acceptLowerProbe =
    linked
      .then(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 3)
      .then(deliverCp("r", "a", 3))
      .expect(nodes.get("a").cp.no == 3)
      .then(deliverCp("r", "a", 2))
      .expect(not(noRollback))

  // Rule 1: a passport of an older version of its entry is not valid.
  run ignoreVerProbe =
    linked
      .then(honestRights)
      .then(deliverCp("r", "a", 3))
      .expect(nodes.get("a").cp.no == 3)
      .expect(not(verifiedAgainstCp))

  // Rule 8: the cache drops a passport whose entry moved on.
  run keepStaleProbe =
    linked
      .expect(nodes.get("a").cache.exists(p => p.key.dev == "r"))
      .then(take("r", { ...I, row: "OpRoot", op: "rights", pp: nodes.get("r").own, rights: FULL }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .then(deliverCp("r", "a", 3))
      .expect(nodes.get("a").cp.no == 3)
      .expect(not(cacheValid))

  // a link of d with the adversary, keyed in every context it offers
  action advLink(d: str): bool =
    take(d, { ...I, row: "LinkUp", peer: "x", init: true, streams: true })
      .then(deliverAdv(d, m => m.t == "LinkReply" and m.ctxs.contains(BUSCTX)))

  run noFingerprintProbe =
    linked
      .then(leak(1))
      .then(take("r", { ...I, row: "LinkUp", peer: "x", init: true, streams: true }))
      .then(deliverAdv("r", m => m.t == "LinkReply" and m.ctxs == Set(BUSCTX, codeCtx(1))))
      .then(deliverAdv("r", m => m.t == "IntroRequest" and m.ir.ik == 1 and m.ir.key == ADVKEY))
      .expect(nodes.get("r").jq.size() == 1)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "b", inc: 1, s: 1 }, rights: FULL }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(not(onlyNamedMembers))

  // R-KEY-10: the root device of the new suite admits a candidate of the
  // old one (the candidate is placed as in suiteChangeTest).
  run anySuiteProbe =
    suiteChanged
      .expect(
        val ra = nodes.get("r").own
        val na = { ...nodes.get("a"), cands: Set(ra) }
        val o1 = react("a", na, { ...I, row: "OpRoot", op: "admitCand", pp: ra, key: ra.key, rights: FULL })
        val o2 = react("a", o1.n, { ...I, row: "KeyResult" })
        not(validPps(o2.n.cp).forall(p => p.key.s == o2.n.rk.s)))

  run subscribed =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))
      .then(deliver("r", "a", "KeyRequest"))
      .then(deliver("a", "r", "KeyGrant"))
      .expect(nodes.get("r").rch.get("a").has)

  run noStopProbe =
    subscribed
      .then(advLink("r"))
      .then(deliverAdv("r", m => m.t == "KeyGrant" and m.gr.src.dev == "a" and m.gr.kg == 1 and m.gr.kid == 2 and m.gr.floor == 1))
      .expect(not(stopMissed))

  run noMarkProbe =
    subscribed
      .then(take("r", { ...I, row: "OpRoot", op: "rights", pp: nodes.get("r").own, rights: FULL - READ }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .then(deliverCp("r", "a", 3))
      .expect(nodes.get("a").cp.no == 3)
      .expect(not(keyOnlyReaders))

  run noWindowProbe =
    subscribed
      .then(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .then(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))
      .then(deliverNo("a", "r", 2))
      .then(deliverNo("a", "r", 1))
      .expect(not(redelivered and windowHolds))

  run acceptRevokedProbe =
    subscribed
      .then(take("r", { ...I, row: "OpRoot", op: "revoke", pp: nodes.get("a").own }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .then(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .expect(not(revokedPubAccepted))

  run noNonceProbe =
    called
      .then(deliver("r", "a", "Call"))
      .expect(not(execTwice))

  run keepSlotProbe =
    called
      .then(deliver("r", "a", "Call"))
      .expect(not(execTwice))

  // the copied key of the root device a commands a with its device key
  // (it may get a slot, being the root device, but has no right)
  run noRightProbe =
    linked
      .then(rootChange("a", 1))
      .expect(nodes.get("a").rk.dev == "a")
      .then(advLink("a"))
      .then(deliverAdv("a", m => m.t == "NonceRequest" and m.call.cmdr.dev == "a"))
      .then(deliverAdv("a", m => m.t == "Call" and m.call.cmdr.dev == "a" and m.call.act == 1 and m.call.sk == "dev"
                                 and m.call.nonce == nodes.get("a").slots.get("a")))
      .expect(not(execWithoutRight))

  run retryConfProbe =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 2 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliver("r", "a", "Call"))
      .then(deliver("a", "r", "Refusal"))
      .expect(not(confirmRetried))

  run streamed =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, rights: 1 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliver("r", "a", "Call"))
      .then(deliver("a", "r", "Reply"))
      .expect(nodes.get("r").cs.size() == 1 and nodes.get("a").cs.size() == 1)

  run skipOkProbe =
    streamed
      .then(take("a", { ...I, row: "OpMember", op: "credit", peer: "r" }))
      .then(deliverChunk("a", "r", "CallChunk", 0, 1, 2))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 2, 1))
      .expect(not(orderBroken))

  run noCreditProbe =
    streamed
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 1, 1))
      .then(deliverChunk("r", "a", "CallChunk", 0, 2, 1))
      .expect(not(creditOverrun))

  // R-STR-12: a reader fetching a stored stream of two chunks takes no
  // chunk numbered beyond the count of the opening; the adversary sends
  // chunk 3 as a, whose first device key it holds
  run noCountProbe =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))
      .then(deliver("r", "a", "KeyRequest"))
      .then(deliver("a", "r", "KeyGrant"))
      .then(take("a", { ...I, row: "OpMember", op: "openStored", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .then(take("r", { ...I, row: "OpMember", op: "fetch", peer: "a", v: 1 }))
      .expect(nodes.get("r").ft.size() == 1 and nodes.get("r").ft.forall(f => f.cnt == 2))
      .then(deliverAdvAs("r", "a", m => m.t == "ChanChunk" and m.ch.src.dev == "a" and m.ch.sno == 1 and m.ch.no == 3 and m.ch.flag == 1))
      .expect(not(chunkBeyondCount))

  // P8: forks of a thief holding the root key, seen by a node that holds
  // the thief's checkpoint 3 when the honest Root's checkpoint 4 or 5
  // reaches it. `honest(ops)` issues on the root device.
  run thiefInvites =
    linked
      .expect(nodes.get("a").cp.tab == nodes.get("r").cp.tab)
      .expect(nodes.get("a").cp.inv == nodes.get("r").cp.inv)
      .then(thiefSigns(nodes.get("r").cp, 3, 4, 0, 0, 1))
      .then(take("a", { ...I, row: "LinkUp", peer: "x", init: true, streams: false }))
      .then(deliverAdv("a", m => m.t == "LinkReply" and m.ctxs.contains(BUSCTX)))
      .then(deliverThief("a", 3))
      .expect(nodes.get("a").cp.no == 3 and nodes.get("a").cp.f == 2)
  run honestInvites =
    take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }).then(take("r", { ...I, row: "KeyResult" }))
  // one apart: the honest checkpoint 4 names checkpoint 3 of the honest Root
  run forkOneApartTest =
    thiefInvites.then(honestInvites).then(honestInvites)
      .then(deliverCp("r", "a", 4))
      .expect(isHalted(nodes.get("a")))
  // two apart, the thief changed only the invitations: not noticed
  run forkInvitesUnnoticedTest =
    thiefInvites.then(honestInvites).then(honestInvites).then(honestInvites)
      .expect(nodes.get("r").cp.no == 5)
      .then(deliverCp("r", "a", 5))
      .expect(not(isHalted(nodes.get("a"))) and nodes.get("a").cp.no == 5 and nodes.get("a").cp.f == 1)
  // two apart, the thief revoked a slot the honest Root did not touch: noticed
  run forkRevokeNoticedTest =
    linked
      .then(thiefSigns(nodes.get("r").cp, 3, 2, 2, 0, 0))
      .then(take("a", { ...I, row: "LinkUp", peer: "x", init: true, streams: false }))
      .then(deliverAdv("a", m => m.t == "LinkReply" and m.ctxs.contains(BUSCTX)))
      .then(deliverThief("a", 3))
      .then(honestInvites).then(honestInvites).then(honestInvites)
      .then(deliverCp("r", "a", 5))
      .then(deliverGetPg("a", "r", 1, 5))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 1)))
      .expect(isHalted(nodes.get("a")))
  // two apart, the thief changed the rights of a slot the honest Root
  // changed once: noticed; twice: not noticed
  run honestRights =
    take("r", { ...I, row: "OpRoot", op: "rights", pp: nodes.get("r").cache.fold(NOPP, (a, x) => if (x.key.dev == "a") x else a), rights: FULL })
      .then(take("r", { ...I, row: "KeyResult" }))
  run forkRightsOnceNoticedTest =
    linked
      .then(thiefSigns(nodes.get("r").cp, 3, 3, 2, READ, 0))
      .then(take("a", { ...I, row: "LinkUp", peer: "x", init: true, streams: false }))
      .then(deliverAdv("a", m => m.t == "LinkReply" and m.ctxs.contains(BUSCTX)))
      .then(deliverThief("a", 3))
      .then(honestRights).then(honestInvites).then(honestInvites)
      .then(deliverCp("r", "a", 5))
      .then(deliverGetPg("a", "r", 1, 5))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 1)))
      .expect(isHalted(nodes.get("a")))
  run forkRightsTwiceUnnoticedTest =
    linked
      .then(thiefSigns(nodes.get("r").cp, 3, 3, 2, READ, 0))
      .then(take("a", { ...I, row: "LinkUp", peer: "x", init: true, streams: false }))
      .then(deliverAdv("a", m => m.t == "LinkReply" and m.ctxs.contains(BUSCTX)))
      .then(deliverThief("a", 3))
      .then(honestRights).then(honestRights).then(honestInvites)
      .then(deliverCp("r", "a", 5))
      .then(deliverGetPg("a", "r", 1, 5))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 1)))
      .expect(not(isHalted(nodes.get("a"))) and nodes.get("a").cp.f == 1)

  // A10 under an adversary that shows genuine checkpoints and serves no
  // page: the Root changes its own entry (page 0), then the entry of a
  // (page 1), twice, so node a at checkpoint 2 lacks both pages of
  // checkpoint 6, and checkpoint 4 shares no page with it. (Checkpoint 3 is
  // one change above a's and is applied by rule 3 without pages.)
  action rightsOp(w: str): bool =
    take("r", { ...I, row: "OpRoot", op: "rights", rights: FULL,
                pp: if (w == "r") nodes.get("r").own else nodes.get("r").cache.fold(NOPP, (a, x) => if (x.key.dev == w) x else a) })
  action keyResult: bool = take("r", { ...I, row: "KeyResult" })
  run behind =
    linked
      .then(rightsOp("r")).then(keyResult).then(rightsOp("a")).then(keyResult)
      .then(rightsOp("r")).then(keyResult).then(rightsOp("a")).then(keyResult)
      .expect(nodes.get("r").cp.no == 6 and nodes.get("a").cp.no == 2)
      .expect(lacks(nodes.get("a"), nodes.get("r").cp) == Set(0, 1))
      .then(advLink("a"))
  // Rule 5': a link that shows the target and serves nothing takes no room
  // from the honest link: both pages of checkpoint 6 from r are taken and a
  // accepts it
  run replayedTargetTest =
    behind
      .then(deliverAdv("a", m => m.t == "Checkpoint" and m.cp.no == 6))
      .then(deliverCp("r", "a", 6))
      .then(deliverGetPg("a", "r", 0, 6)).then(deliverGetPg("a", "r", 1, 6))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 0)))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 1)))
      .expect(nodes.get("a").cp.no == 6)
  // a lower checkpoint shown later never moves the target: the page taken
  // for checkpoint 6 stays across "reset nonces", and the second page,
  // one interval later, completes it
  run lowerKeepsTargetTest =
    behind
      .then(deliverCp("r", "a", 6))
      .then(deliverAdv("a", m => m.t == "Checkpoint" and m.cp.no == 4))
      .expect(nodes.get("a").obt.no == 6)
      .then(deliverGetPg("a", "r", 1, 6))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 1)))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(take("a", { ...I, row: "TimeReset" }))
      .expect(nodes.get("a").obt.no == 6 and nodes.get("a").pages.size() == 1)
      .then(deliverGetPg("a", "r", 0, 6))
      .then(deliverPg("r", "a", "Page", pageOf(nodes.get("r").cp, 0)))
      .expect(nodes.get("a").cp.no == 6)
  // Rule 10': a thief of the root key signs checkpoint 5 on the Root's
  // checkpoint 3 and withholds a page; node a makes it its target; the
  // honest checkpoint 4, range (3,4], overlaps the thief's (3,5]: a halts
  run thiefTargetHaltTest =
    linked
      .then(rightsOp("r")).then(keyResult)
      .then(thiefSigns(nodes.get("r").cp, 5, 3, 2, READ, 0))
      .then(rightsOp("a")).then(keyResult)
      .expect(nodes.get("r").cp.no == 4 and nodes.get("a").cp.no == 2)
      .then(advLink("a"))
      .then(deliverThief("a", 5))
      .expect(nodes.get("a").obt.no == 5 and nodes.get("a").obt.f == 2)
      .then(deliverCp("r", "a", 4))
      .expect(isHalted(nodes.get("a")))
  // the delay that remains: the thief names a previous number of its own
  // above every honest one, range (5,6]; the honest checkpoint 4 neither
  // overlaps nor is named, so a neither halts nor moves until the Root
  // signs checkpoint 5, which the thief's names with another identifier
  run thiefGapDelayTest =
    linked
      .then(rightsOp("r")).then(keyResult)
      .then(thiefSignsAt(nodes.get("r").cp, 5, 6, 3, 2, READ, 0))
      .then(rightsOp("a")).then(keyResult)
      .then(advLink("a"))
      .then(deliverThief("a", 6))
      .expect(nodes.get("a").obt.no == 6 and nodes.get("a").obt.f == 2)
      .then(deliverCp("r", "a", 4))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(take("a", { ...I, row: "TimeReset" }))
      .expect(nodes.get("a").cp.no == 2 and nodes.get("a").obt.f == 2 and not(isHalted(nodes.get("a"))))
      .then(rightsOp("r")).then(keyResult)
      .expect(nodes.get("r").cp.no == 5)
      .then(deliverCp("r", "a", 5))
      .expect(isHalted(nodes.get("a")))
  // Rule 0: the thief signs checkpoint 5 on the Root's checkpoint 3 and
  // the Root receives it; the Root stops, signs its proof checkpoint 6
  // (above the foreign number) and halts
  run rootMeetsForeign =
    linked
      .then(rightsOp("r")).then(keyResult)
      .then(thiefSigns(nodes.get("r").cp, 5, 3, 2, READ, 0))
      .then(advLink("r"))
      .then(deliverThief("r", 5))
  run rootStopTest =
    rootMeetsForeign
      .expect(nodes.get("r").rStop and not(isHalted(nodes.get("r"))) and nodes.get("r").cp.no == 3)
      .then(keyResult)
      .expect(isHalted(nodes.get("r")) and nodes.get("r").cp.no == 6 and nodes.get("r").cp.f == 1)
      .then(take("r", { ...I, row: "OpRoot", op: "invite", ik: 2 }))
      .expect(nodes.get("r").rop == NOOP)
  run rootAdoptsProbe = rootMeetsForeign.expect(not(rootTakesNone))
  // R-MEM-9: the Root halts on a fork of the thief (checkpoint 3 on the
  // Root's checkpoint 2) with an operation pending; the key result signs
  // nothing
  run haltedSignsProbe =
    linked
      .then(thiefSigns(nodes.get("r").cp, 3, 3, 2, READ, 0))
      .then(rightsOp("r")).then(keyResult)
      .then(rightsOp("a"))
      .then(advLink("r"))
      .then(deliverThief("r", 3))
      .expect(isHalted(nodes.get("r")) and nodes.get("r").rop != NOOP)
      .then(keyResult)
      .expect(not(haltedIsInert))
  // Three members: b is introduced like a (pairing code 2), linked to the
  // Root, and a learns checkpoint 3 and b's passport.
  run introB =
    linked
      .then(take("b", { ...I, row: "OpNoBus", op: "makeCode", ik: 2 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))
      .then(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))
      .then(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliver("r", "b", "LinkInit"))
      .then(deliver("b", "r", "LinkReply"))
      .then(deliverX("b", "r", "Get", 6))
      .then(deliver("r", "b", "IntroHello"))
      .then(deliver("r", "b", "BusKeys"))
      .then(take("b", { ...I, row: "TimeReset" }))
      .then(deliverX("b", "r", "Get", 4))
      .then(deliver("r", "b", "SealClaim"))
      .then(take("b", { ...I, row: "TimeReset" }))
  // R-KEY-4: the root device rotates its sealing epoch twice (two kept)
  // before b's request, sealed to the erased epoch, arrives: it is not taken
  run erasedEpoch =
    introB
      .then(take("r", { ...I, row: "TimeRotate" }))
      .then(take("r", { ...I, row: "TimeRotate" }))
      .then(deliver("b", "r", "IntroRequest"))
  run erasedEpochTest = erasedEpoch.expect(nodes.get("r").jq == Set())
  run erasedEpochProbe = erasedEpoch.expect(not(joinHeldEpoch))
  // B.11 rule 3: a code accepted after a reset outlives the code accepted
  // before it; at the second reset only the older code expires
  run codesStaggered =
    init
      .then(take("r", { ...I, row: "OpNoBus", op: "createBus" }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))
      .then(take("r", { ...I, row: "TimeReset" }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))
      .then(take("r", { ...I, row: "TimeReset" }))
  run codesStaggeredTest = codesStaggered.expect(nodes.get("r").codes == Set(2) and codeOwnExpiry)
  run codesTogetherProbe = codesStaggered.expect(not(codeOwnExpiry))
  run linked3 =
    introB
      .then(deliver("b", "r", "IntroRequest"))
      .expect(nodes.get("r").jq.size() == 1)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "b", inc: 1, s: 1 }, rights: FULL }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(nodes.get("r").cp.no == 3)
      .then(deliverCp("r", "b", 3))
      .then(deliverGetPg("b", "r", 0, 3)).then(deliverGetPg("b", "r", 1, 3)).then(deliverGetPg("b", "r", 2, 3))
      .then(deliverPg("r", "b", "Page", pageOf(nodes.get("r").cp, 0)))
      .then(deliverPg("r", "b", "Page", pageOf(nodes.get("r").cp, 1)))
      .then(deliverPg("r", "b", "Page", pageOf(nodes.get("r").cp, 2)))
      .expect(nodes.get("b").cp.no == 3)
      .then(deliverPp("r", "b", "b"))
      .expect(nodes.get("b").bus)
  action deliverGetClaim(src: str, dst: str, who: str): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Get" and f.m.x == 4 and f.m.key.dev == who)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Get", peer: src, m: f.m }) }
  }
  // R-STR-12: relay r holds a's stored publication before its chunks; the
  // grant for reader b arrives; r must not hand out the opening yet
  run servePartialProbe =
    linked3
      .then(take("r", { ...I, row: "LinkDown", peer: "b" }))
      .then(take("b", { ...I, row: "LinkDown", peer: "r" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "b", init: true, streams: true }))
      .then(take("b", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliverCtx("r", "b", "LinkInit", BUSCTX))
      .then(deliverCtx("b", "r", "LinkReply", BUSCTX))
      .then(deliverHello("b", "r"))
      .then(deliverHello("r", "b"))
      .then(deliverGetKey("b", "r", "r"))
      .then(deliverPp("r", "b", "r"))
      .then(deliverHello("r", "b"))
      .expect(nodes.get("r").links.get("b").done and nodes.get("b").links.get("r").done)
      .then(deliverCp("r", "a", 3))
      .expect(nodes.get("a").cp.no == 3)
      .then(take("a", { ...I, row: "OpMember", op: "learn" }))
      .then(deliverX("a", "r", "Get", 5))
      .then(deliverPp("r", "a", "b"))
      .then(take("a", { ...I, row: "OpMember", op: "openStored", v: 1 }))
      .then(deliverNo("a", "r", 1))
      .expect(nodes.get("r").rw.get("a").ret.size() == 1)
      .then(take("b", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))
      .then(deliver("b", "r", "KeyRequest"))
      .then(deliver("r", "a", "KeyRequest"))
      .then(deliverClaim("b", "r", "b"))
      .then(deliverGetClaim("a", "r", "b"))
      .then(deliverClaim("r", "a", "b"))
      .then(deliver("r", "a", "KeyRequest"))
      .then(deliver("a", "r", "KeyGrant"))
      .expect(not(servedPartial))

  // Non-vacuity: each witness that random simulation rarely reaches is
  // reached by a fixed scenario of the correct model (checks.json,
  // "scenarioWitnesses").
  run witnessAdmittedTest = pairingTest.expect(not(witnessAdmitted))
  run witnessHaltTest = thiefTargetHaltTest.expect(not(witnessHalt))
  run witnessHelloTest = linked3.expect(not(witnessHello))
  run witnessDeliveredTest = channelTest.expect(not(witnessDelivered))
  run witnessKeyTakenTest = channelTest.expect(not(witnessKeyTaken))
  run witnessExecutedTest = callTest.expect(not(witnessExecuted))
  run witnessUnknownTest = unknownOutcomeTest.expect(not(witnessUnknown))
  run witnessRelayStoredTest = channelTest.expect(not(witnessRelayStored))
  run witnessChunkTest = callStreamTest.expect(not(witnessChunk))
  run witnessLiveTest = chanStreamTest.expect(not(witnessLive))
  run witnessFetchedTest = chanStreamTest.expect(not(witnessFetched))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_hello_loop { import scen(MUT = "hello_loop").* from "./scenarios" }
module scenarios_probe_no_halt { import scen(MUT = "no_halt").* from "./scenarios" }
module scenarios_probe_accept_lower { import scen(MUT = "accept_lower").* from "./scenarios" }
module scenarios_probe_ignore_ver { import scen(MUT = "ignore_ver").* from "./scenarios" }
module scenarios_probe_no_fingerprint { import scen(MUT = "no_fingerprint").* from "./scenarios" }
module scenarios_probe_any_suite { import scen(MUT = "any_suite").* from "./scenarios" }
module scenarios_probe_no_stop { import scen(MUT = "no_stop").* from "./scenarios" }
module scenarios_probe_no_mark { import scen(MUT = "no_mark").* from "./scenarios" }
module scenarios_probe_no_window { import scen(MUT = "no_window").* from "./scenarios" }
module scenarios_probe_accept_revoked { import scen(MUT = "accept_revoked").* from "./scenarios" }
module scenarios_probe_no_nonce { import scen(MUT = "no_nonce").* from "./scenarios" }
module scenarios_probe_keep_slot { import scen(MUT = "keep_slot").* from "./scenarios" }
module scenarios_probe_no_right { import scen(MUT = "no_right").* from "./scenarios" }
module scenarios_probe_retry_conf { import scen(MUT = "retry_conf").* from "./scenarios" }
module scenarios_probe_skip_ok { import scen(MUT = "skip_ok").* from "./scenarios" }
module scenarios_probe_no_credit { import scen(MUT = "no_credit").* from "./scenarios" }
module scenarios_probe_no_count { import scen(MUT = "no_count").* from "./scenarios" }
module scenarios_probe_serve_partial { import scen(MUT = "serve_partial").* from "./scenarios" }
module scenarios_probe_keep_stale { import scen(MUT = "keep_stale").* from "./scenarios" }
module scenarios_probe_root_adopts { import scen(MUT = "root_adopts").* from "./scenarios" }
module scenarios_probe_halted_signs { import scen(MUT = "halted_signs").* from "./scenarios" }
module scenarios_probe_rc_halt_keeps { import scen(MUT = "rc_halt_keeps").* from "./scenarios" }
module scenarios_probe_erased_epoch { import scen(MUT = "erased_epoch").* from "./scenarios" }
module scenarios_probe_shared_queue { import scen(MUT = "shared_queue").* from "./scenarios" }
module scenarios_probe_codes_together { import scen(MUT = "codes_together").* from "./scenarios" }
