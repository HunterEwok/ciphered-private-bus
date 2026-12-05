// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): behaviours random simulation reaches
// rarely, and the exact boundary of the fork detection (P8).

module scen {
  const MUT: str
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 3, MAX_NO = 5, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = MUT, TRACK = true).* from "./membership"

  // The checkpoint of generation g with number no and chain f in the pool.
  // (the thief's checkpoints are signed with k = 1 in these scenarios)
  pure def cpOf(h: (int, int) -> Cp, t: (int, int) -> Cp, g: int, no: int, f: int): Cp = if (f == 1) h.get((g, no)) else t.get((no, 1))
  action cpTo(d: str, g: int, no: int, f: int): bool = deliverCp(d, cpOf(hist, tpool, g, no, f))
  action pageTo(d: str, g: int, no: int, f: int, k: int): bool = deliverPage(d, cpOf(hist, tpool, g, no, f), k)
  action ppTo(d: str, g: int, no: int, s: int): bool = deliverPp(d, hist.get((g, no)), s)
  // the thief signs on top of checkpoint (1, bno, bf)
  action thief(bno: int, bf: int, no: int, pno: int, pf: int, s: int, st: int, r: int, ver: int, last: int, dev: str, inv: int): bool =
    thiefV(bno, bf, no, pno, pf, s, st, r, ver, ver, last, dev, inv)
  // the same, naming a passport of version pver
  action thiefV(bno: int, bf: int, no: int, pno: int, pf: int, s: int, st: int, r: int, ver: int, pver: int, last: int, dev: str, inv: int): bool =
    thiefSigns(if (bno == 0) genesis(1, 0) else cpOf(hist, tpool, 1, bno, bf), 1, no, pno, pf, s, st, r, ver, pver, last, dev, 0, inv)

  val ok = broken == Set() and not(seen.contains("forkMissedTag"))
  pure def at(n: View, no: int): bool = n.cp.no == no and not(isHalted(n))

  // Admission, then the checkpoints in order: each continues the held one
  // and is applied at once (rule 3); the passport is valid (rule 1).
  run joinInOrderTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      .then(ppTo("a", 1, 3, 2)).then(ppTo("a", 1, 3, 3))
      .expect(ok and at(nv("a"), 3) and isMember("a", nv("a")) and SLOTSET.filter(k => nv("a").cache.get(k) != NOPP).size() == 1)

  // Out of order: checkpoint 3 first is obtained by pages (rules 4, 5');
  // a later checkpoint 2 is lower and changes nothing.
  run obtainByPagesTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("b", 1, 3, 1))
      .expect(nv("b").tgt.no == 3 and nv("b").cp.no == 0)
      .then(pageTo("b", 1, 3, 1, 1))
      .expect(nv("b").cp.no == 0 and nv("b").stage.size() == 1)
      .then(pageTo("b", 1, 3, 1, 0))
      .expect(at(nv("b"), 3) and nv("b").stage == Set())
      .then(cpTo("b", 1, 2, 1))
      .expect(ok and at(nv("b"), 3))

  // Rule 3 in every state: while obtaining 3, checkpoint 1 continues the
  // held genesis and is applied at once; the target stays.
  run continueWhileObtainingTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 3, 1)).then(cpTo("a", 1, 1, 1))
      .expect(ok and at(nv("a"), 1) and nv("a").tgt.no == 3)

  // Revocation (rule 7): b's passport is no longer valid at a, its cached
  // passport is dropped, and the entry never comes back (P5).
  run revokeTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1)).then(ppTo("a", 1, 3, 3))
      .expect(SLOTSET.filter(k => nv("a").cache.get(k) != NOPP).size() == 1)
      .then(rootRevoke(1, 3)).then(cpTo("a", 1, 4, 1))
      .expect(ok and at(nv("a"), 4) and nv("a").cache == NOCACHE and nv("a").cp.tab.get(3).st == 2)

  // A change of rights (rule 8): the cached passport of the old version is
  // dropped and the new one is taken; passport before checkpoint is
  // refused, after it is taken (no cache of passports not valid yet).
  run rightsTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1)).then(ppTo("a", 1, 3, 3))
      .then(rootRights(1, 3, 1, 0))
      .then(ppTo("a", 1, 4, 3))
      .expect(nv("a").cache.get(3).ver == 1)
      .then(cpTo("a", 1, 4, 1))
      .expect(nv("a").cache == NOCACHE)
      .then(ppTo("a", 1, 4, 3))
      .expect(ok and nv("a").cache.get(3).ver == 2 and rightsIn(nv("a").cp, nv("a").cache.get(3)) == 1)

  // Rule 9: a power loss of the Root burns number 2 and slot 3; the next
  // checkpoint names checkpoint 1 as its previous one and does not
  // continue a node at 1 by rule 3 (two slots differ), so it is obtained.
  run burnTest =
    init
      .then(rootAdmit(1, "a", 1))
      .then(rootBurn(1, true))
      .then(rootAdmit(1, "b", 1))
      .expect(hist.get((1, 4)).pno == 2 and hist.get((1, 4)).tab.get(3).st == 2)
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 4, 1))
      .expect(nv("a").tgt.no == 4)
      .then(pageTo("a", 1, 4, 1, 1))
      .expect(ok and at(nv("a"), 4))

  // Root change (R-MEM-12, rule 12): the old table is erased, the own
  // passport stays as a candidate; a second record of the generation (a
  // stolen recovery key) halts for good.
  run rootChangeTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("b", 1, 1, 1)).then(cpTo("b", 1, 2, 1)).then(cpTo("b", 1, 3, 1)).then(ppTo("b", 1, 3, 3))
      .expect(isMember("b", nv("b")))
      .then(rootChange(2, "a")).then(rootAdmit(2, "a", 1))
      .expect(isMember("a", nv("a")) and nv("a").cp.no == 1)
      .then(deliverRc("b", { gen: 2, v: 1, rk: "a" }))
      .expect(nv("b").gen == 2 and nv("b").cp.no == 0 and nv("b").own.gen == 1 and not(isMember("b", nv("b"))))
      .then(stealRc(2))
      .then(deliverRc("b", { gen: 2, v: 2, rk: "x" }))
      .expect(ok and nv("b").halt.kind == "rc")

  // A power loss between accepting the root change record and issuing the
  // first checkpoint (R-API-2, R-MEM-15): the burned number and slot are
  // not used again; Complete repeated issues the root device's passport in
  // slot 2 with checkpoint 2.
  run rootChangePowerLossTest =
    init
      .then(rootChange(2, "a"))
      .expect(ok and nv("a").gen == 2 and nv("a").cp.no == 0 and roots.get(2).last == 0)
      .then(rootBurn(2, true)).then(restart("a")).then(rootAdmit(2, "a", 1))
      .expect(ok and isMember("a", nv("a")) and nv("a").cp.no == 2 and nv("a").own.slot == 2
              and hist.get((2, 2)).pno == 0)
  // Before its own passport the Root issues nothing else.
  run rootStartsWithOwnTest =
    init.then(rootChange(2, "a"))
      .then(rootAdmit(2, "b", 1)).fail()
  // A stolen recovery key moves the root device to a generation the honest
  // owner never made; the owner's next record skips it (R-API-2).
  run rootSkipsStolenGenTest =
    init.then(stealRc(2)).then(deliverRc("a", { gen: 2, v: 2, rk: "x" }))
      .expect(nv("a").gen == 2 and nv("a").rv == 2)
      .then(rootChange(3, "a")).then(rootAdmit(3, "a", 1))
      .expect(ok and nv("a").gen == 3 and isMember("a", nv("a")))

  // ------------------------------------------------------------ the thief
  // Two checkpoints with one number halt (rule 10' i).
  run thiefSameNumberTest =
    init
      .then(rootAdmit(1, "a", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1))
      .then(thief(1, 1, 2, 1, 1, 2, 1, 1, 1, 2, "x", 0))
      .then(cpTo("a", 1, 2, 2))
      .expect(ok and isHalted(nv("a")))

  // Amendment 3: the thief's target 5 = (3, 5] stalls the node; the honest
  // checkpoint 4 = (3, 4] overlaps it, and the node halts when it arrives.
  run thiefTargetHaltTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      // two slot changes on top of honest 3, so 5 does not continue 3
      .then(thief(3, 1, 4, 3, 1, 4, 1, 1, 1, 5, "x", 0))
      .then(thief(4, 2, 5, 3, 1, 2, 1, 1, 2, 5, "a", 0))
      .then(cpTo("a", 1, 5, 2))
      .expect(nv("a").tgt.no == 5 and at(nv("a"), 3))
      .then(rootInvite(1))
      .then(cpTo("a", 1, 4, 1))
      .expect(ok and isHalted(nv("a")))

  // The remaining delay (N4): the thief names a previous number above the
  // honest numbering; honest 4 = (3, 4] lies below (4, 5] and continues the
  // held 3, so it is applied, and the node waits for the thief's pages that
  // no honest node serves until the honest Root signs 5, which overlaps.
  run thiefGapDelayTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      .then(thief(3, 1, 4, 3, 1, 4, 1, 1, 1, 5, "x", 0))
      .then(thief(4, 2, 5, 4, 1, 2, 1, 1, 2, 5, "a", 0))
      .then(cpTo("a", 1, 5, 2))
      .then(rootInvite(1)).then(cpTo("a", 1, 4, 1))
      .expect(at(nv("a"), 4) and nv("a").tgt.no == 5)
      .then(rootInvite(1)).then(cpTo("a", 1, 5, 1))
      .expect(ok and isHalted(nv("a")))

  // Rule 0 (amendment 4): the Root never accepts a checkpoint. On the
  // thief's 4 = (0, 4] it signs 4 = (1, 4] without a change and halts; a
  // node at the Root's 1 takes that by rule 3 without effect and halts when
  // the thief's arrives.
  run rootSeesThiefTest =
    init
      .then(cpTo("a", 1, 1, 1))
      .then(thief(0, 1, 4, 0, 1, 4, 1, 1, 1, 1, "x", 1))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 4, 2), 0))
      .expect(isHalted(nv("r")) and roots.get(1).stop and hist.get((1, 5)).pno == 1 and hist.get((1, 5)).ch == 0)
      .then(cpTo("a", 1, 5, 1))
      .expect(at(nv("a"), 5) and nv("a").cp.tab == hist.get((1, 1)).tab)
      .then(cpTo("a", 1, 4, 2))
      .expect(ok and isHalted(nv("a")))

  // Rule 0 for a number below the Root's next one: after a burned number
  // the proof takes the next number, not N (no number used twice); the
  // ranges (2, 4] and (0, 3] still meet.
  run rootSeesLowerThiefTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootBurn(1, false))
      .then(thief(0, 1, 3, 0, 1, 4, 1, 1, 1, 1, "x", 0))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 0))
      .expect(hist.get((1, 4)).pno == 2 and hist.get((1, 3)) == NOCP and chainClash(hist.get((1, 4)), cpOf(hist, tpool, 1, 3, 2)))
      .then(cpTo("a", 1, 3, 2))
      .then(cpTo("a", 1, 4, 1))
      .expect(ok and isHalted(nv("a")))

  // Rule 0 when the thief signs, on top of the Root's last checkpoint L, a
  // checkpoint without a change at L's next number N: that is byte for byte
  // what the Root would sign at N, and two signatures over one body are one
  // record. The proof takes N + 1, so it differs from the foreign one and
  // its range (L, N + 1] contains N: a node holding the foreign one halts on
  // it. The mutant proof_at_n signs at N and its proof is the foreign record.
  run sameBodyThiefTest =
    init
      .then(cpTo("a", 1, 1, 1))
      .then(thief(1, 1, 2, 1, 1, 0, 1, 1, 1, 0, "x", 0))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 2, 2), 0))
      .expect(roots.get(1).pno == 3 and chainClash(hist.get((1, 3)), cpOf(hist, tpool, 1, 2, 2)))
      .then(cpTo("a", 1, 2, 2))
      .then(cpTo("a", 1, 3, 1))
      .expect(ok and isHalted(nv("a")))
  run proofAtNProbe =
    init
      .then(cpTo("a", 1, 1, 1))
      .then(thief(1, 1, 2, 1, 1, 0, 1, 1, 1, 0, "x", 0))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 2, 2), 0))
      .expect(wire(hist.get((1, roots.get(1).pno))) == wire(cpOf(hist, tpool, 1, 2, 2)))

  // Rule 0 under power loss: after (a) only, the foreign checkpoint again
  // finishes (b) and (c); after (b), it finishes (c) with the same proof.
  run rootStopPowerLossTest =
    init
      .then(thief(0, 1, 3, 1, 2, 4, 1, 1, 1, 1, "x", 1))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 1))
      .expect(roots.get(1).stop and roots.get(1).pno == 0 and not(isHalted(nv("r"))))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 2))
      .expect(roots.get(1).pno == 4 and not(isHalted(nv("r"))))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 0))
      .expect(ok and roots.get(1).pno == 4 and isHalted(nv("r")))

  // An honest Root restored from an older state (N4): the original signed
  // 2 (admits a) and 3 (admits b) after 1; the restored copy holds the state
  // after 1. Seen from the copy, the original's records are records of its
  // key above its last that it did not sign, so they are written as records
  // of another chain (f = 2) and the model's Root plays the copy. Node b
  // holds the original's 3. In every order the copy halts by rule 0 with one
  // proof (a halted Root takes no further foreign record), never two records
  // under one number, and b halts on the copy's records. Order A: the copy signs 2 first, then meets b's 3.
  run restoredCopySignsFirstTest =
    init
      .then(thief(1, 1, 2, 1, 1, 2, 1, 1, 1, 2, "a", 0)).then(thief(2, 2, 3, 2, 2, 3, 1, 1, 1, 3, "b", 0))
      .then(cpTo("b", 1, 1, 1)).then(cpTo("b", 1, 2, 2)).then(cpTo("b", 1, 3, 2))
      .expect(at(nv("b"), 3) and nv("b").cp.f == 2)
      .then(rootAdmit(1, "b", 1))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 0))
      .expect(isHalted(nv("r")) and hist.get((1, 4)).pno == 2 and hist.get((1, 4)).ch == 0)
      .then(cpTo("b", 1, 2, 1))
      .expect(isHalted(nv("b")))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 4, 1)).then(cpTo("a", 1, 3, 2))
      .expect(ok and isHalted(nv("a")))
  // Order B: the copy meets b's 3 before signing anything; the proof takes
  // number 4 with previous 1, and its range (1, 4] meets the original's 3.
  run restoredCopyMeetsFirstTest =
    init
      .then(thief(1, 1, 2, 1, 1, 2, 1, 1, 1, 2, "a", 0)).then(thief(2, 2, 3, 2, 2, 3, 1, 1, 1, 3, "b", 0))
      .then(cpTo("b", 1, 1, 1)).then(cpTo("b", 1, 2, 2)).then(cpTo("b", 1, 3, 2))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 3, 2), 0))
      .expect(isHalted(nv("r")) and hist.get((1, 4)).pno == 1 and hist.get((1, 2)) == NOCP and hist.get((1, 3)) == NOCP)
      .then(cpTo("b", 1, 4, 1))
      .expect(ok and isHalted(nv("b")))
  // Order C: the copy first meets the original's 2 (from a node that has
  // not taken 3 yet); the proof takes number 3 with previous 1, and b,
  // holding the original's 3, halts on it.
  run restoredCopyMeetsLowerTest =
    init
      .then(thief(1, 1, 2, 1, 1, 2, 1, 1, 1, 2, "a", 0)).then(thief(2, 2, 3, 2, 2, 3, 1, 1, 1, 3, "b", 0))
      .then(cpTo("b", 1, 1, 1)).then(cpTo("b", 1, 2, 2)).then(cpTo("b", 1, 3, 2))
      .then(rootForeign("r", cpOf(hist, tpool, 1, 2, 2), 0))
      .expect(isHalted(nv("r")) and hist.get((1, 3)).pno == 1 and hist.get((1, 2)) == NOCP)
      .then(cpTo("b", 1, 3, 1))
      .expect(ok and isHalted(nv("b")))

  // Review point: a fork and a skipped number in one run, with a power loss
  // of the node. The Root burns 2; the thief signs 3' = (1, 3] with slot 2
  // for x while the honest 3 = (1, 3] gives slot 2 to a: equal ranges
  // overlap, the node halts.
  run forkAndBurnTest =
    init
      .then(rootBurn(1, false))
      .then(rootAdmit(1, "a", 1))
      .expect(hist.get((1, 3)).pno == 1)
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 3, 1))
      .expect(at(nv("a"), 3))
      .then(restart("a"))
      .then(thief(1, 1, 3, 1, 1, 2, 1, 1, 1, 3, "x", 0))
      .then(cpTo("a", 1, 3, 2))
      .expect(ok and isHalted(nv("a")))

  // Amendment 5: after a skipped number, a checkpoint that changed only
  // the invitations has the table the node holds; it becomes the target and
  // is accepted in the same event, with no page to wait for.
  run equalTargetTest =
    init
      .then(rootInvite(1)).then(rootInvite(1))
      .then(cpTo("a", 1, 1, 1))
      .then(cpTo("a", 1, 3, 1))
      .expect(ok and at(nv("a"), 3) and not(hasTgt(nv("a"))))

  // The boundary of P8 (amendment 3, the brief's known gap): which forks two
  // nodes notice when they meet, by how far apart their checkpoints are.

  // The thief signs 1' = (0, 1] that changes only the invitations. Node a
  // holds 1', node b holds the honest chain up to 3. Lag 2: b's 3 = (2, 3]
  // does not overlap 1' = (0, 1] and does not name 1 as previous; a takes 2?
  // The honest 2 = (1, 2] names 1 (honest chain) as previous with chain 1,
  // while a holds 1' with chain 2: rule 10' ii halts a.
  run inviteForkLag1Test =
    init
      .then(thief(0, 1, 1, 0, 1, 0, 1, 1, 1, 1, "x", 1))
      .then(rootInvite(1)).then(rootInvite(1))
      .then(cpTo("a", 1, 1, 2))
      .expect(at(nv("a"), 1) and nv("a").cp.f == 2)
      .then(cpTo("a", 1, 2, 1))
      .expect(ok and isHalted(nv("a")))

  // Lag 2: a holds 1'; it receives only the honest 3 = (2, 3] (b is at 3 and
  // sends what it holds). No overlap, no named previous: a obtains 3 by
  // pages. Every slot entry of 3 is a legal successor of 1' when 1' changed
  // only invitations: a accepts 3 and the fork is never noticed. This is
  // the brief's known gap at lag 2, kept as a non-guarantee (N4 class) if
  // the architecture confirms it.
  run inviteForkLag2Test =
    init
      .then(thief(0, 1, 1, 0, 1, 0, 1, 1, 1, 1, "x", 1))
      .then(rootInvite(1)).then(rootInvite(1))
      .then(cpTo("a", 1, 1, 2))
      .then(cpTo("a", 1, 3, 1))
      .expect(not(isHalted(nv("a"))) and nv("a").tgt.no == 3)
      .then(pageTo("a", 1, 3, 1, 0))
      .expect(ok and at(nv("a"), 3) and nv("a").cp.f == 1)
  // Lag 2 with a slot the honest Root changed twice: the thief's 2 admits x
  // in slot 2 (version 1); the honest Root admits a there (version 1) at 2
  // and changes its rights (version 2) at 3. Node a holds the thief's 2 and
  // then sees only the honest 4: no overlap, no named previous, and slot 2
  // goes from version 1 to version 2 with a later "last changed", a legal
  // change. The fork is not noticed; a ends on the honest table.
  run slotTwiceLag2Test =
    init
      .then(thief(1, 1, 2, 1, 1, 2, 1, 1, 1, 2, "x", 0))
      .then(rootAdmit(1, "a", 1)).then(rootRights(1, 2, 1, 0)).then(rootInvite(1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 2))
      .expect(at(nv("a"), 2) and nv("a").cp.tab.get(2).pp.dev == "x")
      .then(cpTo("a", 1, 4, 1))
      .then(pageTo("a", 1, 4, 1, 0))
      .expect(ok and at(nv("a"), 4) and nv("a").cp.f == 1)

  // Probe scenarios: each passes under its defect and fails on the model.
  // ignore_ver: after a change of rights, the passport of the old version
  // is still taken into the cache.
  run oldPassportProbe =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(rootRights(1, 3, 1, 0))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1)).then(cpTo("a", 1, 4, 1))
      .then(ppTo("a", 1, 3, 3))
      .expect(not(cacheValid))
  // skip_impossible: a checkpoint obtained by pages that empties slot 1 and
  // brings back the revoked slot 2 is accepted instead of halting.
  run revivedByPagesProbe =
    init
      .then(rootAdmit(1, "b", 1)).then(rootRevoke(1, 2))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      .then(thief(0, 1, 4, 0, 1, 2, 1, 1, 1, 4, "x", 0))
      .then(thief(4, 2, 5, 4, 2, 3, 1, 1, 1, 5, "x", 0))
      .then(cpTo("a", 1, 5, 2)).then(pageTo("a", 1, 5, 2, 0)).then(pageTo("a", 1, 5, 2, 1))
      .expect(broken.contains("revokedStays"))

  // rule 0 is reachable (needs the thief, so witnessed by a scenario)
  run rootStopWitnessTest = rootSeesThiefTest.expect(not(witnessRootStop))
  run memberWitnessTest = joinInOrderTest.expect(not(witnessMember))
  run cpHaltWitnessTest = thiefSameNumberTest.expect(not(witnessCpHalt))

  // Rule 10' for a lower checkpoint: the node holds honest 3 = (2, 3]; the
  // thief's 1' = (0, 1] does not overlap it but names four slots where 3
  // has three, which an honest Root cannot have signed below 3. The node
  // halts; the mutant no_lower_check misses the fork.
  run lowerForkTest =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      .then(thief(0, 1, 1, 0, 1, 4, 1, 1, 1, 1, "x", 0))
      .then(cpTo("a", 1, 1, 2))
      .expect(ok and isHalted(nv("a")))
  run noLowerCheckProbe =
    init
      .then(rootAdmit(1, "a", 1)).then(rootAdmit(1, "b", 1))
      .then(cpTo("a", 1, 1, 1)).then(cpTo("a", 1, 2, 1)).then(cpTo("a", 1, 3, 1))
      .then(thief(0, 1, 1, 0, 1, 4, 1, 1, 1, 1, "x", 0))
      .then(cpTo("a", 1, 1, 2))
      .expect(not(forkHalts))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_ignore_ver { import scen(MUT = "ignore_ver").* from "./scenarios" }
module scenarios_probe_skip_impossible { import scen(MUT = "skip_impossible").* from "./scenarios" }
module scenarios_probe_no_lower_check { import scen(MUT = "no_lower_check").* from "./scenarios" }
module scenarios_probe_proof_at_n { import scen(MUT = "proof_at_n").* from "./scenarios" }
