// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios for the core model: long sequences that random simulation
// rarely produces. The correct model must reach them with safety intact.

module scenarios {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(),
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, SUITES = Set(1, 2), MUTANT = "none").* from "./core"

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
      .expect(oneColumn)
      .expect(noRollback)
      .expect(haltIsSticky)
      .expect(haltedIsInert)
      .expect(stopIsSticky)
      .expect(currentGeneration)
      .expect(onlyNamedMembers)
      .expect(stoppedNeverValid)
      .expect(cacheConsistent)
      .expect(
        val ra = nodes.get("r").own
        val na = { ...nodes.get("a"), cands: Set(ra) }
        react("a", na, { ...I, row: "OpRoot", op: "admitCand", pp: ra, key: ra.key, rights: FULL }).tags.contains("admitRefused"))
}
