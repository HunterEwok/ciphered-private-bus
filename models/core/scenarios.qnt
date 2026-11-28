// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios for the core model: long sequences that random simulation
// rarely produces. The correct model must reach them with safety intact
// (module `scenarios`). A probe that random simulation rarely reaches has a
// module of its own, where its run, named ...Probe, must end in a violation.

module scen {
  const MUT: str
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "r"), COPIED = Set(),
              MAX_GEN = 3, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), MUTANT = MUT, TRACK = true).* from "./core"

  val I = NOIN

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
      .expect(nodes.get("a").obt.no == 2)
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
  run suiteChangeTest =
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
      .expect(nodes.get("a").obt.no == 2)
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
      .expect(nodes.get("a").obt.no == 2)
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
      .expect(nodes.get("a").obt.no == 2)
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
  run callTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliver("r", "a", "Call"))
      .expect(execd.size() == 1)
      .then(deliver("a", "r", "Reply"))
      .expect(nodes.get("r").held.get("a") == 2 and nodes.get("r").fl.get("a").call.act == 0)
      .then(deliver("r", "a", "Call"))
      .expect(execd.size() == 1 and net.exists(f => f.m.t == "Refusal"))
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 2 }))
      .then(deliverCallNonce("r", "a", 2))
      .expect(execd.size() == 2)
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
      .then(deliverChunk("a", "r", "CallChunk", 0, 0, 2))
      .then(take("r", { ...I, row: "OpMember", op: "write", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 2, 1))
      .expect(nodes.get("a").cs.forall(c => c.hiIn == 2))
      .then(deliverChunk("r", "a", "CallChunk", 0, 1, 1))
      .expect(nodes.get("a").cs.forall(c => c.hiIn == 2))
      .then(take("r", { ...I, row: "OpMember", op: "end", peer: "a" }))
      .then(deliverChunk("r", "a", "CallChunk", 0, 2, 3))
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
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_hello_loop { import scen(MUT = "hello_loop").* from "./scenarios" }
