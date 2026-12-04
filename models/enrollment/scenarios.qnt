// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): the two directions of an introduction end
// to end, and the behaviours at the edges of the rules.

module scen {
  const MUT: str
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 1,
                    MUTANT = MUT).* from "./enrollment"

  val ok = broken == Set()
  pure def fwdReq(d: str, i: int, g: int, e: int): Req = { key: d, ik: i, gen: g, ep: e, pres: presOf(d), name: d }
  // An honest device's request forwarded by `acc`; no eviction.
  action fwdH(acc: str, d: str, i: int, g: int, e: int): bool = all {
    sent.get((d, i, g, e)),
    forward(acc, fwdReq(d, i, g, e), true, (1, "x", "c")),
  }
  // A request the adversary makes.
  action fwdA(acc: str, key: str, i: int, pres: str, name: str): bool =
    forward(acc, { key: key, ik: i, gen: gen, ep: ep, pres: pres, name: name }, false, (1, "x", "c"))

  // A pairing code: the joiner makes it, the member `a` reads it, sends
  // IntroHello, the joiner learns the generation and the sealing key claim,
  // sends its request, `a` forwards it, the owner admits it with the
  // joiner's fingerprint, and the joiner's passport makes it a member.
  // A joiner admitted by a code reboots before its own passport verifies
  // and forgets the bus. A new code with the same device key fingerprint
  // reaches a member that holds its passport: the member still answers with
  // IntroHello and BusKeys, forwards nothing, and the device fetches its
  // passport (rule 3 of Section B.11, R-JOIN-10). The Root signs nothing.
  run rebootedCodeJoinerTest =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1)).then(admit(1, "j", "a", "j"))
      .then(restart("j")).expect(dv.get("j").ik == 0 and pp.get("j").on)
      .then(makeCode("j")).then(giveCode(2, "a")).then(hello("j", 1, false))
      .expect(not(accOk("a", { key: "j", ik: 2, gen: 1, ep: 1, pres: "", name: "j" }, true)))
      .then(deliverPp("j"))
      .expect(ok and dv.get("j").mem and pp.get("j").ik == 1)
  run codeTest =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1))
      .expect(rq.get((1, "j", "a")).on)
      .then(admit(1, "j", "a", "j"))
      .expect(pp.get("j").on and not(pp.get("j").inv))
      .then(deliverPp("j"))
      .expect(ok and dv.get("j").mem and dv.get("j").ik == 0)

  // An invitation: the root device makes it, the owner places it into k,
  // k sends its request through `a`, the owner admits it without a
  // fingerprint, and the invitation is no longer open.
  run invitationTest =
    init
      .then(invite).then(placeInv(1, "k")).then(claim("k", 1)).then(sendReq("k")).then(fwdH("a", "k", 1, 1, 1))
      .then(admit(1, "k", "a", "j"))
      .expect(ok and pp.get("k").on and pp.get("k").inv and pp.get("k").pres == "k" and not(iks.get(1).open))

  // N10: a copy of an invitation admits the adversary's key in place of
  // the device it was meant for; then the invitation is closed. The
  // device's own request still reaches the queue through a lagging member,
  // and the owner cannot admit it under that invitation, only with the
  // device's fingerprint, or decline it.
  run copiedInvitationTest =
    init
      .then(invite).then(placeInv(1, "k")).then(steal(1)).then(fwdA("c", "x", 1, "x", "k"))
      .then(admit(1, "x", "c", "j"))
      .expect(ok and pp.get("x").on and seen.contains("copyAdmitted"))
      .then(claim("k", 1)).then(sendReq("k")).then(fwdH("a", "k", 1, 1, 1))
      .expect(ok and not(iks.get(1).open) and rq.get((1, "k", "a")).on and not(admitOk(1, "k", "a", "j"))
              and admitOk(1, "k", "a", "k"))
      .then(decline(1, "k", "a")).expect(ok and not(rq.get((1, "k", "a")).on) and not(pp.get("k").on))

  // A code read by the compromised member: the adversary's key under the
  // code is never admitted, because the owner names the joiner's
  // fingerprint (R-JOIN-6).
  run codeReadByAdversaryTest =
    init
      .then(makeCode("j")).then(giveCode(1, "c")).then(fwdA("c", "x", 1, "x", "j"))
      .expect(rq.get((1, "x", "c")).on and not(admitOk(1, "x", "c", "j")) and not(admitOk(1, "x", "c", "k")))

  // The compromised member cannot put its own presence key into a request
  // for an honest key: the device signature does not verify (R-JOIN-11).
  run tamperTest =
    init
      .then(makeCode("j")).then(giveCode(1, "c")).then(fwdA("c", "j", 1, "x", "j"))
      .expect(ok and not(rq.get((1, "j", "c")).on) and seen.contains("tampered"))

  action sentAtEpochOne =
    init.then(invite).then(placeInv(1, "k")).then(claim("k", 1)).then(sendReq("k"))

  // Epoch 1 is still held at epoch 2. Once opened, the request survives
  // erasure of its sealing key and the owner can still admit it.
  run previousHeldEpochTest =
    sentAtEpochOne.then(rotate).then(fwdH("a", "k", 1, 1, 1))
      .expect(ok and rq.get((1, "k", "a")).on)
      .then(rotate).then(admit(1, "k", "a", "j")).expect(ok and pp.get("k").on)

  action replayAfterErasure =
    sentAtEpochOne.then(rotate).then(rotate).then(fwdH("a", "k", 1, 1, 1))

  // At epoch 3 the replay is dropped. Even a delayed claim for epoch 2
  // lets the device seal again and submit the same introduction (R-JOIN-10).
  run resealTest =
    replayAfterErasure.expect(ok and not(rq.get((1, "k", "a")).on))
      .then(claim("k", 2)).then(sendReq("k")).then(fwdH("a", "k", 1, 1, 2))
      .expect(ok and rq.get((1, "k", "a")).on)

  run oldEpochProbe =
    replayAfterErasure.expect(rq.get((1, "k", "a")).on and not(sealedToHeld))

  // The copied invitation admits x first. An open, used invitation then
  // admits the intended device a second time under that same invitation.
  run keepInviteProbe =
    sentAtEpochOne.then(steal(1)).then(fwdA("c", "x", 1, "x", "k"))
      .then(admit(1, "x", "c", "j")).then(fwdH("a", "k", 1, 1, 1))
      .then(admit(1, "k", "a", "k")).expect(pp.get("x").inv and pp.get("k").inv and not(oneInvite))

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
      .then(makeCode("k")).then(giveCode(3, "c")).then(forward("c", { key: "x", ik: 3, gen: 1, ep: 1, pres: "none", name: "x" }, false, (2, "x", "c")))
      .expect(ok and rq.get((1, "j", "a")).on and rq.get((3, "x", "c")).on and not(rq.get((2, "x", "c")).on))

  // Decision on one key from two members (R-JOIN-4, R-JOIN-7): the code is
  // given to `a` and to the root device; each forwards the request and keeps
  // its own entry, a repeat through `a` replaces its entry; declining one
  // entry leaves the other reported; admitting drops every entry of the key.
  action twoEntries =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(giveCode(1, "r")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1)).then(fwdH("r", "j", 1, 1, 1))
  run twoAcceptorsTest =
    twoEntries.then(fwdH("a", "j", 1, 1, 1))
      .expect(ok and rq.get((1, "j", "a")).on and rq.get((1, "j", "r")).on and seen.contains("replaced"))
      .then(decline(1, "j", "a")).expect(ok and not(rq.get((1, "j", "a")).on) and rq.get((1, "j", "r")).on)
      .then(fwdH("a", "j", 1, 1, 1)).then(admit(1, "j", "r", "j"))
      .expect(ok and pp.get("j").on and not(rq.get((1, "j", "a")).on) and not(rq.get((1, "j", "r")).on))
  run replacedWitnessTest = twoAcceptorsTest.expect(not(witnessReplaced))
  // A root change erases the codes members hold (R-MEM-12): the joiner
  // cannot learn the new generation from them.
  run rootChangeCodeTest =
    init.then(makeCode("j")).then(giveCode(1, "a")).then(rootChange)
      .expect(ok and codeAt.get((1, "a")) == 0 and not(HACCS.exists(a => codeAt.get((1, a)) != 0)))
  // A withdrawn invitation: a lagging member still forwards the request; the
  // owner can only decline it or admit it with the fingerprint; the device
  // cancels its introduction.
  run withdrawTest =
    init.then(invite).then(placeInv(1, "k")).then(cancelInv(1)).then(claim("k", 1)).then(sendReq("k"))
      .then(fwdH("a", "k", 1, 1, 1))
      .expect(ok and rq.get((1, "k", "a")).on and not(admitOk(1, "k", "a", "j")))
      .then(decline(1, "k", "a")).then(cancelIntro("k"))
      .expect(ok and dv.get("k").ik == 0 and not(rq.get((1, "k", "a")).on))
  run withdrawnWitnessTest = withdrawTest.expect(not(witnessWithdrawn))
  run declinedWitnessTest = withdrawTest.expect(not(witnessDeclined))
  // A reboot keeps an invitation and its generation and forgets the claim.
  run restartInviteTest =
    init.then(invite).then(placeInv(1, "k")).then(claim("k", 1)).then(restart("k"))
      .expect(ok and dv.get("k").ik == 1 and dv.get("k").gen == 1 and dv.get("k").ep == 0)
  // A lagging member tells the joiner an older generation; the joiner takes
  // no claim under it, sends no request, and the root change record closes
  // the introduction.
  run staleHelloTest =
    init.then(makeCode("j")).then(rootChange).then(giveCode(1, "a")).then(hello("j", 1, false))
      .expect(ok and dv.get("j").gen == 1 and seen.contains("staleHello"))
  run staleHelloNoClaimTest = staleHelloTest.then(claim("j", 1)).fail()
  run staleHelloClosesTest =
    staleHelloTest.then(closeRc("j")).expect(ok and dv.get("j").ik == 0)
  // The adversary's stale IntroHello is not a lagging member's.
  run advHelloNotStaleTest =
    init.then(makeCode("j")).then(steal(1)).then(rootChange).then(hello("j", 1, true))
      .expect(ok and not(seen.contains("staleHello")))
  // The root device never forwards an invitation the owner withdrew.
  run rootRejectsWithdrawnTest =
    init.then(invite).then(cancelInv(1))
      .expect(not(accOk("r", { key: "j", ik: 1, gen: 1, ep: 1, pres: "", name: "j" }, true)) and accOk("a", { key: "j", ik: 1, gen: 1, ep: 1, pres: "", name: "j" }, true))

  // Probe scenario: under evict_any the compromised member's request evicts
  // the honest member's (on the correct model the step is not enabled).
  run evictAnyProbe =
    init
      .then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1))
      .then(invite).then(steal(2)).then(fwdA("c", "x", 2, "x", "x"))
      .then(makeCode("k")).then(giveCode(3, "c")).then(forward("c", { key: "x", ik: 3, gen: 1, ep: 1, pres: "none", name: "x" }, false, (1, "j", "a")))
      .expect(broken.contains("ownEvict"))
  // Under rc_keeps_code a member forwards on a code of the past generation.
  run rcKeepsCodeProbe =
    init.then(makeCode("j")).then(giveCode(1, "a")).then(rootChange).then(hello("j", 2, false))
      .then(claim("j", 1)).then(sendReq("j")).then(fwdH("a", "j", 1, 2, 1))
      .expect(not(acceptorChecks))
  // Under code_after_member a member keeps forwarding on the code of a
  // device that already holds its passport.
  run codeAfterMemberProbe =
    init.then(makeCode("j")).then(giveCode(1, "a")).then(hello("j", 1, false)).then(claim("j", 1))
      .then(sendReq("j")).then(fwdH("a", "j", 1, 1, 1)).then(admit(1, "j", "a", "j")).then(steal(1))
      .then(fwdA("a", "x", 1, "x", "x"))
      .expect(not(acceptorChecks))
  // Under admit_keeps_others the entry of the admitted key from another
  // member stays waiting.
  run admitKeepsOthersProbe = twoEntries.then(admit(1, "j", "a", "j")).expect(not(decidedOnce))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_evict_any { import scen(MUT = "evict_any").* from "./scenarios" }
module scenarios_probe_rc_keeps_code { import scen(MUT = "rc_keeps_code").* from "./scenarios" }
module scenarios_probe_code_after_member { import scen(MUT = "code_after_member").* from "./scenarios" }
module scenarios_probe_admit_keeps_others { import scen(MUT = "admit_keeps_others").* from "./scenarios" }
module scenarios_probe_old_epoch { import scen(MUT = "old_epoch").* from "./scenarios" }
module scenarios_probe_keep_invite { import scen(MUT = "keep_invite").* from "./scenarios" }
