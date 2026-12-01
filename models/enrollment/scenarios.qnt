// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): the two directions of an introduction end
// to end, and the behaviours at the edges of the rules.

module scen {
  const MUT: str
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 1,
                    MUTANT = MUT).* from "./enrollment"

  val ok = broken == Set()
  pure def fwdReq(d: str, i: int, g: int, e: int): Req = { key: d, ik: i, gen: g, ep: e, pres: presOf(d), name: d }
  // An honest device's request forwarded by `acc`; no eviction.
  action fwdH(acc: str, d: str, i: int, g: int, e: int): bool = forward(acc, fwdReq(d, i, g, e), true, (1, "x"))
  // A request the adversary makes.
  action fwdA(acc: str, key: str, i: int, pres: str, name: str): bool =
    forward(acc, { key: key, ik: i, gen: gen, ep: ep, pres: pres, name: name }, false, (1, "x"))

  // A pairing code: the joiner makes it, the member `a` reads it, sends
  // IntroHello, the joiner learns the generation and the sealing key claim,
  // sends its request, `a` forwards it, the owner admits it with the
  // joiner's fingerprint, and the joiner's passport makes it a member.
  run codeTest =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1))
      .expect(rq.get((1, "j")).on)
      .then(admit(1, "j", "j"))
      .expect(pp.get("j").on and not(pp.get("j").inv))
      .then(deliverPp("j"))
      .expect(ok and dv.get("j").mem and dv.get("j").ik == 0)

  // An invitation: the root device makes it, the owner places it into k,
  // k sends its request through `a`, the owner admits it without a
  // fingerprint, and the invitation is no longer open.
  run invitationTest =
    init
      .then(invite).then(placeInv(1, "k")).then(claim("k", 1)).then(sendReq("k")).then(fwdH("a", "k", 1, 1, 1))
      .then(admit(1, "k", "j"))
      .expect(ok and pp.get("k").on and pp.get("k").inv and pp.get("k").pres == "k" and not(iks.get(1).open))

  // N10: a copy of an invitation admits the adversary's key in place of
  // the device it was meant for; then the invitation is closed, an honest
  // member answers the device's own request with an abort, and nothing
  // admits it under that invitation.
  run copiedInvitationTest =
    init
      .then(invite).then(placeInv(1, "k")).then(steal(1)).then(fwdA("c", "x", 1, "x", "k"))
      .then(admit(1, "x", "j"))
      .expect(ok and pp.get("x").on and seen.contains("copyAdmitted"))
      .then(claim("k", 1)).then(sendReq("k"))
      .expect(not(iks.get(1).open) and not(accOk("a", fwdReq("k", 1, 1, 1), true)) and not(admitOk(1, "k", "j")))

  // A code read by the compromised member: the adversary's key under the
  // code is never admitted, because the owner names the joiner's
  // fingerprint (R-JOIN-6).
  run codeReadByAdversaryTest =
    init
      .then(makeCode("j")).then(giveCode(1, "c")).then(fwdA("c", "x", 1, "x", "j"))
      .expect(rq.get((1, "x")).on and not(admitOk(1, "x", "j")) and not(admitOk(1, "x", "k")))

  // The compromised member cannot put its own presence key into a request
  // for an honest key: the device signature does not verify (R-JOIN-11).
  run tamperTest =
    init
      .then(makeCode("j")).then(giveCode(1, "c")).then(fwdA("c", "j", 1, "x", "j"))
      .expect(ok and not(rq.get((1, "j")).on) and seen.contains("tampered"))

  // A request sealed to a sealing key the root device has replaced is not
  // taken; the device seals again to the new claim (R-JOIN-10).
  run resealTest =
    init
      .then(invite).then(placeInv(1, "k")).then(claim("k", 1)).then(sendReq("k")).then(rotate)
      .then(fwdH("a", "k", 1, 1, 1))
      .expect(not(rq.get((1, "k")).on))
      .then(claim("k", 2)).then(sendReq("k")).then(fwdH("a", "k", 1, 1, 2))
      .expect(ok and rq.get((1, "k")).on)

  // An abort is a hint: the introduction stays (rule 5).
  run abortTest =
    init
      .then(makeCode("j")).then(abort("j"))
      .expect(ok and dv.get("j").ik == 1)

  // A root change closes the open invitations; the device given generation 1
  // closes its introduction on the record of generation 2 (R-JOIN-2,
  // R-JOIN-9).
  run rootChangeTest =
    init
      .then(invite).then(placeInv(1, "k")).then(rootChange)
      .expect(not(iks.get(1).open))
      .then(closeRc("k"))
      .expect(ok and dv.get("k").ik == 0 and seen.contains("introClosed"))

  // With one request per member, the compromised member's flood evicts only
  // its own requests; the honest member's request stays (R-JOIN-7).
  run evictTest =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1))
      .then(invite).then(steal(2)).then(fwdA("c", "x", 2, "x", "x"))
      .then(makeCode("k")).then(giveCode(3, "c")).then(forward("c", { key: "x", ik: 3, gen: 1, ep: 1, pres: "none", name: "x" }, false, (2, "x")))
      .expect(ok and rq.get((1, "j")).on and rq.get((3, "x")).on and not(rq.get((2, "x")).on))

  // Probe scenario: under evict_any the compromised member's request evicts
  // the honest member's (on the correct model the step is not enabled).
  run evictAnyProbe =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1))
      .then(invite).then(steal(2)).then(fwdA("c", "x", 2, "x", "x"))
      .then(makeCode("k")).then(giveCode(3, "c")).then(forward("c", { key: "x", ik: 3, gen: 1, ep: 1, pres: "none", name: "x" }, false, (1, "j")))
      .expect(broken.contains("ownEvict"))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_evict_any { import scen(MUT = "evict_any").* from "./scenarios" }
