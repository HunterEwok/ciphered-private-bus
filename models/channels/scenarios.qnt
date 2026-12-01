// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Fixed scenarios (`quint test`): the window behaviours random simulation
// reaches rarely, and the probes that need a long specific sequence.

module scen {
  const MUT: str
  import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 6,
                  MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = MUT).* from "./channels"

  val ok = safety
  pure def rs(r: (str, int) -> bool, d: str): Set[int] = NOS.filter(y => r.get((d, y)))
  // A configured channel with reader a holding key 1 (floor 1).
  action ready =
    initWith(false).then(subscribe("a")).then(cfgAdd("a")).then(rotate).then(grantTo("a", 0)).then(recvGrant("a", 1, 1, 0))

  // A reader that loses the read right erases its key, what it retains and
  // its pending request; given the right back it asks anew, is granted the
  // current key and reads the publication retained under it, published
  // while it lacked the right (R-CH-13, R-CH-16, R-CH-11).
  run readRegainedTest =
    ready.then(publish(1, false)).then(recvPub("a", 1))
      .then(rightChange("a")).then(rdRight("a"))
      .expect(ok and rd.get("a").kid == 0 and rs(ret, "a") == Set() and rd.get("a").hiNo == 1 and rd.get("a").sub)
      .then(rotate).then(publish(1, false))
      .then(rightChange("a")).then(rdRight("a"))
      .expect(ok and rd.get("a").need)
      .then(request("a")).then(grantTo("a", 1)).then(recvGrant("a", 2, 2, 1))
      .expect(ok and rd.get("a").kid == 2 and not(rd.get("a").need))
      .then(recvPub("a", 2))
      .expect(ok and rs(ret, "a") == Set(2))
  run readRegainedWitnessTest = readRegainedTest.expect(not(witnessReadRegained))
  // An unprompted grant does not end the key request that subscribing made
  // due: the reader still asks and learns the fresh floor (R-CH-16, N7).
  run unpromptedKeepsRequestTest =
    initWith(false).then(cfgAdd("a")).then(rotate).then(grantTo("a", 0))
      .then(publish(1, false)).then(publish(1, false)).then(subscribe("a")).then(recvGrant("a", 1, 1, 0))
      .expect(ok and rd.get("a").kid == 1 and rd.get("a").need)
      .then(request("a")).then(grantTo("a", 1)).then(recvGrant("a", 1, 2, 1))
      .expect(ok and not(rd.get("a").need) and rd.get("a").floor == 2)

  // Refill: 1 and 2 at depth 2 arrive in the order 2, 1; the window holds both.
  run refillTest =
    ready.then(publish(2, false)).then(publish(2, false)).then(recvPub("a", 2)).then(recvPub("a", 1))
      .expect(ok and rs(ret, "a") == Set(1, 2) and rd.get("a").hiNo == 2)
  run refillWitnessTest = refillTest.expect(not(witnessRefill))

  // Shrink: a publication of depth 1 leaves only itself, and the floor moves to it.
  run shrinkTest =
    refillTest.then(publish(1, false)).then(recvPub("a", 3))
      .expect(ok and rs(ret, "a") == Set(3) and rd.get("a").floor == 3)
  run shrinkWitnessTest = shrinkTest.expect(not(witnessShrink))

  // A late clearing publication: 3 arrives first, then the clearing 2,
  // which moves the floor to 2; then 1 is below the floor and changes nothing.
  run lateClearTest =
    ready.then(publish(2, false)).then(publish(2, true)).then(publish(2, false))
      .then(recvPub("a", 3)).then(recvPub("a", 2))
      .expect(ok and rs(ret, "a") == Set(2, 3) and rd.get("a").floor == 2)
      .then(recvPub("a", 1))
      .expect(ok and rs(ret, "a") == Set(2, 3))
  run lateClearWitnessTest = lateClearTest.expect(not(witnessLateClear))

  // Trim then reboot: 1, 3, 2 at depth 2; trim evicts 1 and the floor moves
  // to 2; after a reboot that loses the window, 1 is not accepted again.
  run floorAfterEvictionTest =
    ready.then(publish(2, false)).then(publish(2, false)).then(publish(2, false))
      .then(recvPub("a", 1)).then(recvPub("a", 3)).then(recvPub("a", 2))
      .expect(ok and rs(ret, "a") == Set(2, 3) and rd.get("a").floor == 2)
      .then(rdReboot("a", false)).then(recvPub("a", 1))
      .expect(ok and rs(ret, "a") == Set())

  // A new key: the reader erases the window of the old key, and the grant's
  // floor (the first number under the new key) bounds what it accepts.
  run newKeyTest =
    ready.then(publish(2, false)).then(recvPub("a", 1)).then(newKey).then(rotate).then(grantTo("a", 0))
      .then(recvGrant("a", 2, 2, 0))
      .expect(ok and rs(ret, "a") == Set() and rd.get("a").floor == 2 and rd.get("a").kid == 2)
  run newKeyWitnessTest = newKeyTest.expect(not(witnessNewKey))

  // An open channel: a late member joins, asks, and is answered with the
  // current key; the answer ends its request.
  run openJoinTest =
    initWith(true).then(rotate).then(join("b")).then(subscribe("b")).then(request("b")).then(grantTo("b", 1))
      .then(recvGrant("b", 1, 1, 1))
      .expect(ok and rd.get("b").kid == 1 and rd.get("b").pend == 0)

  // The source stops being valid at the reader: key and window go, the
  // numbers stay; when it is valid again the reader needs a key.
  run srcGoneTest =
    refillTest.then(srcGone("a")).expect(ok and rd.get("a").kid == 0 and rs(ret, "a") == Set() and rd.get("a").hiNo == 2)
      .then(srcBack("a")).expect(ok and rd.get("a").need)

  // A late publication that trim removes at once: 3 and 4 at depth 2, then
  // 2; the floor moves above 2, so 2 is not accepted again.
  run lateTrimmedTest =
    ready.then(publish(2, false)).then(publish(2, false)).then(publish(2, false)).then(publish(2, false))
      .then(recvPub("a", 3)).then(recvPub("a", 4)).then(recvPub("a", 2))
      .expect(ok and rs(ret, "a") == Set(3, 4) and rd.get("a").floor == 3)
      .then(recvPub("a", 2)).expect(ok and rs(ret, "a") == Set(3, 4) and rd.get("a").floor == 3)

  // A publication of a newer generation makes the key due; a replayed grant
  // of the held key does not end that, nor does a reboot; the answer of the
  // new generation does.
  action keyDue2 =
    ready.then(newKey).then(rotate).then(grantTo("a", 0)).then(publish(2, false)).then(recvPub("a", 1))
      .then(recvGrant("a", 1, 1, 0))
  run keyDueTest =
    keyDue2.expect(ok and rd.get("a").need and rd.get("a").needGen == 2 and rd.get("a").kid == 1)
      .then(rdReboot("a", true)).expect(ok and rd.get("a").need)
      .then(request("a")).then(grantTo("a", 1)).then(recvGrant("a", 2, 1, 1))
      .expect(ok and rd.get("a").kid == 2 and not(rd.get("a").need) and rd.get("a").pend == 0)

  // A reboot drops the pending request; the reader asks again.
  run rebootPendTest =
    initWith(true).then(rotate).then(join("b")).then(subscribe("b")).then(request("b")).then(rdReboot("b", true))
      .expect(ok and rd.get("b").pend == 0 and rd.get("b").need)
      .then(request("b")).expect(ok and rd.get("b").pend == 2)

  // Probe scenarios: each passes under its defect, and fails on the correct
  // model (a step is not enabled or the expectation does not hold).
  run acceptOldGrantProbe =
    ready.then(newKey).then(rotate).then(grantTo("a", 0)).then(recvGrant("a", 2, 1, 0)).then(recvGrant("a", 1, 1, 0))
      .expect(rd.get("a").kid == 1 and not(freshness))
  run refillMovesHighProbe =
    ready.then(publish(2, false)).then(publish(2, false)).then(recvPub("a", 2)).then(recvPub("a", 1))
      .expect(rd.get("a").hiNo == 1 and not(freshness))
  run noTrimProbe =
    ready.then(publish(1, false)).then(publish(1, false)).then(recvPub("a", 1)).then(recvPub("a", 2))
      .expect(rs(ret, "a") == Set(1, 2) and not(retention))
  run floorStaysProbe =
    ready.then(publish(2, false)).then(publish(2, false)).then(publish(2, false))
      .then(recvPub("a", 1)).then(recvPub("a", 3)).then(recvPub("a", 2))
      .expect(rd.get("a").floor == 1 and not(windowFloor))
  run clearKeepsLowerProbe =
    ready.then(publish(2, false)).then(publish(2, true)).then(recvPub("a", 1)).then(recvPub("a", 2))
      .expect(not(retention))
  run needClearedProbe = keyDue2.expect(not(keyDue))
  run readUncheckedProbe =
    initWith(false).then(subscribe("n")).then(cfgAdd("n")).then(rotate).then(grantTo("n", 0)).then(recvGrant("n", 1, 1, 0))
      .expect(not(noReadNoKey))
  run grantKeepsOldWindowProbe =
    ready.then(publish(2, false)).then(recvPub("a", 1)).then(newKey).then(rotate).then(grantTo("a", 0))
      .then(recvGrant("a", 2, 2, 0))
      .expect(rs(ret, "a") == Set(1) and not(retention))
  run lateDepth0Probe =
    ready.then(publish(2, false)).then(publish(0, false)).then(publish(2, false))
      .then(recvPub("a", 1)).then(recvPub("a", 3)).then(recvPub("a", 2))
      .expect(not(retention))
}

module scenarios { import scen(MUT = "none").* from "./scenarios" }
module scenarios_probe_accept_old_grant { import scen(MUT = "accept_old_grant").* from "./scenarios" }
module scenarios_probe_refill_moves_high { import scen(MUT = "refill_moves_high").* from "./scenarios" }
module scenarios_probe_no_trim { import scen(MUT = "no_trim").* from "./scenarios" }
module scenarios_probe_floor_stays { import scen(MUT = "floor_stays").* from "./scenarios" }
module scenarios_probe_late_depth0 { import scen(MUT = "late_depth0").* from "./scenarios" }
module scenarios_probe_need_cleared_any { import scen(MUT = "need_cleared_any").* from "./scenarios" }
module scenarios_probe_clear_keeps_lower { import scen(MUT = "clear_keeps_lower").* from "./scenarios" }
module scenarios_probe_grant_keeps_old_window { import scen(MUT = "grant_keeps_old_window").* from "./scenarios" }
module scenarios_probe_read_unchecked { import scen(MUT = "read_unchecked").* from "./scenarios" }
