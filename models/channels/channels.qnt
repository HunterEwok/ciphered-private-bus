// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Channels and publications: one source and one channel; the channel key,
// its rotation mark and grants, configured readers or an open channel, key
// requests and their answers, publication numbers reserved in blocks, the
// window of every holder with its floor and retention depth, the clearing
// publication, the source becoming invalid at a reader, subscriptions, and
// reboots (Section 9). This is the third of the small models of gate G0 (see
// README.md); the core model (models/core) is linked to it by a monitor on
// every branch of its step.
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures, the key commitment and sealing are perfect: a reader opens
//   exactly the grants made to it, and nobody forges a publication, a grant
//   or a key request. The network and every relay are a pool of every
//   publication, grant and key request ever made; any of them reaches any
//   node at any time, any number of times, or never. This is a relay that
//   behaves arbitrarily except that it cannot forge (A4), and it serves old
//   grants with the publications of their time (N7).
// - One source and one channel: the source keeps its numbers per channel
//   (R-CH-8) and a reader keeps its values per channel (R-CH-9), so two
//   channels share nothing, and a second source is a second channel.
// - Membership is reduced to two facts the source and each reader know: a
//   device is a valid member under the source's checkpoint (it leaves once,
//   a late device joins once), and the source is valid at a reader (it may
//   stop and start being valid, R-CH-13). The Root reissues a device's
//   passport with or without the read right (R-MEM-4, rightChange); each
//   reissue is a version of the passport, and the source and the reader each
//   learn a later version under their own checkpoint at their own time,
//   either one first, and either may skip versions (srcRight, rdRight; a
//   node holds only its latest checkpoint, R-MEM-5). The reader keeps its
//   channel record across a reissue. Each device leaves at most once and a
//   late device joins at most once. A removed device keeps running with what
//   it holds.
// - Whether the channel is open or has configured readers is fixed for a
//   run (both are drawn at the start); switching between the two goes
//   through the same mark as adding or removing a configured reader.
// - A key is named by its generation and by a ghost identity `kid`, new for
//   every key made, so two keys under one generation are visible. A grant
//   carries the key, the reader, the floor and the nonce of the request it
//   answers (0 for none); sealing epochs belong to the enrollment and core
//   models, and a grant the reader cannot open is one that never arrives.
// - Data, padding and streams are not modelled; a publication is data or the
//   clearing publication without data, with a depth.
// - Two keys under one generation from the source are a contradiction
//   handled by R-MEM-19 (the membership and core models); the honest source
//   here never makes them, and the probe `gen_not_persisted` shows the
//   monitor that sees it.
// - Depths are 0..2 (MAX_DEPTH <= 2); the window rules are the same for any
//   depth, and a larger one repeats the trim of depth 2.
module channels {
  // ---------------------------------------------------------------- parameters
  const DEVICES: Set[str]   // devices other than the source
  const NO_READ: Set[str]   // devices whose passport has no read right at the start
  const MAX_RCH: int        // changes of one device's read right in a run
  const LATE: Set[str]      // devices that start outside the members and may join once
  const MAX_KID: int        // keys made in a run
  const MAX_NO: int         // highest publication number
  const MAX_DEPTH: int      // highest retention depth
  const BLOCK: int          // publication numbers reserved per storage write (R-CH-8)
  const MAX_REQ: int        // key requests per reader in a run
  const MUTANT: str         // "none", or a deliberate defect (R-VER-2)

  // --------------------------------------------------------------------- names
  val KIDS = 1.to(MAX_KID)
  val KIDS0 = 0.to(MAX_KID)
  val NOS = 1.to(MAX_NO)
  val FLOORS = 1.to(MAX_NO + BLOCK)
  val NONCES = 0.to(MAX_REQ)
  val DEPTHS = 0.to(MAX_DEPTH)
  val GKEYS = tuples(KIDS, DEVICES, FLOORS, NONCES)
  val RKEYS = tuples(DEVICES, 1.to(MAX_REQ))
  val RETK = tuples(DEVICES, NOS)
  val RRK = tuples(DEVICES, 0.to(MAX_RCH))
  val NONE: int -> bool = NOS.mapBy(x => false)
  pure def max(a: int, b: int): int = if (a > b) a else b

  // --------------------------------------------------------------------- types
  // The source: the generation and identity of its current key (the
  // generation is persisted), whether the key is held (it may not survive a
  // reboot), the rotation mark (persisted), the next number and the
  // persisted upper bound of the reserved block.
  type Src = { gen: int, kid: int, keyOk: bool, mark: bool, nextNo: int, reserved: int }
  // A publication by number: made, its key, depth, and whether it is the
  // publication without data.
  type Pub = { made: bool, kid: int, depth: int, empty: bool }
  // A reader: subscribed; whether the source is valid at it; the key it
  // holds (0 none); the key of the latest grant it accepted (persisted with
  // its header, R-CH-9); the highest generation and number; the floor (0
  // before the first grant); the depth of the latest accepted publication;
  // the pending request (its nonce, 0 none; not persisted) and the requests
  // made so far; whether it has no valid key, and the generation of the
  // publication that made its key invalid (persisted, 0 none).
  // rr: the read right in the reader's own passport under its checkpoint;
  // pv: the version of that passport (the Root's reissues of it).
  type Rd = { sub: bool, srcOk: bool, rr: bool, pv: int, kid: int, lastKid: int, hiGen: int, hiNo: int, floor: int, depth: int,
              pend: int, cnt: int, need: bool, needGen: int }

  val NOPUB: Pub = { made: false, kid: 0, depth: 0, empty: false }
  val NORD: Rd = { sub: false, srcOk: true, rr: true, pv: 0, kid: 0, lastKid: 0, hiGen: 0, hiNo: 0, floor: 0, depth: 0, pend: 0, cnt: 0, need: false, needGen: 0 }

  // ----------------------------------------------------------------- variables
  var openCh: bool                   // the channel has no configured readers (R-CH-6); fixed in a run
  var src: Src
  var srcRet: int -> bool            // publications the source retains
  var toGrant: str -> bool           // persisted: configured readers still to be granted the current key
  var atRot: str -> bool             // ghost: readers when the current key was made
  var made: int                      // keys made so far
  var kidGen: int -> int             // ghost: generation of each key made
  var kidFirst: int -> int           // ghost: first publication number under each key
  var valid: str -> bool             // valid members under the source's checkpoint
  var rr: str -> bool                // the read right under the source's checkpoint
  var srcV: str -> int               // the version of each passport under the source's checkpoint
  var rch: str -> int                // the Root's latest version of each passport (its reissues so far)
  var rrAt: (str, int) -> bool       // the read right in each version of each passport
  var cfg: str -> bool               // configured readers (unused in an open channel)
  var addKid: str -> int             // ghost: keys made when the device was configured
  var joined: str -> bool            // ghost: a late device joined
  var pubs: int -> Pub
  var grants: (int, str, int, int) -> bool   // (key, reader, floor, nonce)
  var reqs: (str, int) -> bool       // key requests made: (reader, nonce)
  var reqFloor: (str, int) -> int    // ghost: the source's floor when the request was made
  var rd: str -> Rd
  var ret: (str, int) -> bool        // publications each reader retains
  var broken: Set[str]               // monitor: violated step properties
  var seen: Set[str]                 // ghost: behaviours reached (witnesses)

  // ------------------------------------------------------------------ window
  // The lowest retained number, or `dflt` when none is retained.
  pure def minOf(s: int -> bool, dflt: int): int = NOS.fold(dflt, (m, x) => if (s.get(x) and x < m) x else m)
  pure def anyOf(s: int -> bool): bool = NOS.exists(x => s.get(x))
  // The n retained publications with the highest numbers (R-CH-11).
  pure def trim(s: int -> bool, n: int): int -> bool =
    if (MUTANT == "no_trim") s else NOS.mapBy(x => s.get(x) and NOS.filter(y => s.get(y) and y > x).size() < n)
  type Win = { r: int -> bool, floor: int }
  // A new publication `no` (above the highest) of depth d (R-CH-9, R-CH-10):
  // depth 0 is not retained and moves the floor above it; a publication
  // without data at depth 1 or more clears the lower ones, is retained, and
  // moves the floor to it; otherwise trim to d, and the floor moves to the
  // lowest retained number when trim removed one.
  pure def onNew(s: int -> bool, floor: int, no: int, d: int, empty: bool): Win =
    if (d == 0) { r: NONE, floor: no + 1 }
    else if (empty and MUTANT == "clear_keeps_lower") { r: trim(s.set(no, true), d), floor: floor }
    else if (empty) { r: NONE.set(no, true), floor: no }
    else
      val sa = s.set(no, true)
      val k = trim(sa, d)
      { r: k, floor: if (MUTANT != "floor_stays" and NOS.exists(x => sa.get(x) and not(k.get(x)))) minOf(k, no) else floor }
  // A missing publication in the window, under the current depth d: a
  // clearing one removes the lower ones; then trim. When the clearing one
  // came or trim removed one, the floor moves to the lowest retained number,
  // which is above the late publication if trim removed it.
  pure def onLate(s: int -> bool, floor: int, no: int, d: int, empty: bool): Win =
    val sa = if (empty) NOS.mapBy(x => (s.get(x) and x > no) or x == no) else s.set(no, true)
    val k = trim(sa, d)
    { r: k, floor: if (MUTANT != "floor_stays" and (empty or NOS.exists(x => sa.get(x) and not(k.get(x))))) minOf(k, MAX_NO + 1) else floor }

  // ------------------------------------------------------------------ helpers
  // The source's floor: the lowest number it retains, or its next number
  // (R-CH-2).
  def sFloor: int = minOf(srcRet, src.nextNo)
  // A reader of the channel at the source: a valid member with the read
  // right, configured unless the channel is open (R-CH-6, R-CH-13).
  def readable(d: str): bool = valid.get(d) and rr.get(d) and (openCh or cfg.get(d))
  def mustRotate: bool = not(src.keyOk) or src.mark
  def grantedAny(k: int, d: str): bool = FLOORS.exists(f => NONCES.exists(n => grants.get((k, d, f, n))))
  // The nonce the source puts into the grant that answers request n.
  pure def answerNonce(n: int): int = if (MUTANT == "answer_wrong_nonce") 0 else n

  // A reader accepts a grant (R-CH-9, R-CH-13, R-CH-17): subscribed, the
  // source valid, the read right, and a generation not below its highest; at
  // equal generation the key of its latest grant. The mutant read_unchecked
  // drops the read right check here and at the source.
  def grantOk(d: str, k: int): bool = {
    val x = rd.get(d)
    val g = kidGen.get(k)
    and {
      x.sub or MUTANT == "sub_unchecked", x.srcOk, x.rr or MUTANT == "read_unchecked",
      g > x.hiGen or (g == x.hiGen and k == x.lastKid and MUTANT != "reject_equal_gen") or MUTANT == "accept_old_grant",
    }
  }
  // What accepting a grant does: a key of another identity erases the
  // previous key and what is retained under it (R-CH-7); the floor rises to
  // the grant's, and what is below it goes. A grant of a generation not
  // below the one that made the held key invalid gives a valid key, and with
  // the nonce of the pending request it answers it (R-CH-9, R-CH-16); an
  // older grant, replayed or answering the request before a rotation, leaves
  // the key due; so does any grant that does not carry the nonce of the
  // pending request, unprompted or answering an earlier one (R-CH-16). The
  // mutant need_cleared_any lets any accepted grant end the request. A new
  // key's floor lies above every number of the old key, so the floor alone
  // already empties the old window; the mutant grant_keeps_old_window keeps
  // the old window and skips the floor.
  type GOut = { x: Rd, r: int -> bool }
  def onGrant(d: str, k: int, f: int, n: int): GOut = {
    val x = rd.get(d)
    val keep = if (k == x.kid or MUTANT == "grant_keeps_old_window") NOS.mapBy(y => ret.get((d, y))) else NONE
    val fl = max(x.floor, f)
    val ok = kidGen.get(k) >= x.needGen
    val answers = n != 0 and n == x.pend and ok
    { x: { ...x, kid: k, lastKid: k, hiGen: kidGen.get(k), floor: fl,
           need: if (answers or MUTANT == "need_cleared_any") false else x.need,
           pend: if (answers or MUTANT == "any_answer") 0 else x.pend },
      r: NOS.mapBy(y => keep.get(y) and (y >= fl or MUTANT == "grant_keeps_old_window")) }
  }

  // ------------------------------------------------------------------ commit
  // Every step goes through here. The monitors for every reader: the
  // highest number and generation never fall while it is subscribed
  // (freshness, P12); the floor never falls, and everything that leaves the
  // window is below the new floor (windowFloor) except when a reboot loses
  // what is retained or the source stops being valid (`lossy`); retained
  // publications are under the key held (R-CH-7).
  action commit(o: bool, s: Src, sr: int -> bool, tg: str -> bool, ar: str -> bool, m: int, kg: int -> int, kf: int -> int,
                v: str -> bool, c: str -> bool, ak: str -> int, j: str -> bool, p: int -> Pub,
                gr: (int, str, int, int) -> bool, rq: (str, int) -> bool, rf: (str, int) -> int,
                r2: str -> Rd, rt2: (str, int) -> bool, lossy: Set[str], bad: Set[str], tags: Set[str]): bool = {
    val probs = DEVICES.fold(Set(), (acc, d) => {
      val a = rd.get(d)
      val b = r2.get(d)
      val fresh = not(a.sub and b.sub) or (b.hiNo >= a.hiNo and b.hiGen >= a.hiGen)
      val win = not(a.sub and b.sub) or (b.floor >= a.floor and
        (lossy.contains(d) or NOS.forall(y => (ret.get((d, y)) and not(rt2.get((d, y)))) implies y < b.floor)))
      acc.union(if (fresh) Set() else Set("freshness")).union(if (win) Set() else Set("windowFloor"))
    })
    all {
      openCh' = o, src' = s, srcRet' = sr, toGrant' = tg, atRot' = ar, made' = m, kidGen' = kg, kidFirst' = kf,
      valid' = v, rr' = rr, srcV' = srcV, rch' = rch, rrAt' = rrAt, cfg' = c, addKid' = ak, joined' = j, pubs' = p, grants' = gr, reqs' = rq, reqFloor' = rf,
      rd' = r2, ret' = rt2,
      broken' = broken.union(bad).union(probs), seen' = seen.union(tags),
    }
  }
  // A step of the source side only.
  action srcStep(s: Src, sr: int -> bool, tg: str -> bool, ar: str -> bool, m: int, kg: int -> int, kf: int -> int,
                 v: str -> bool, c: str -> bool, ak: str -> int, j: str -> bool, p: int -> Pub,
                 gr: (int, str, int, int) -> bool, bad: Set[str], tags: Set[str]): bool =
    commit(openCh, s, sr, tg, ar, m, kg, kf, v, c, ak, j, p, gr, reqs, reqFloor, rd, ret, Set(), bad, tags)
  // A step of one reader only.
  action rdStep(d: str, x: Rd, r: int -> bool, rq: (str, int) -> bool, rf: (str, int) -> int, lossy: bool,
                bad: Set[str], tags: Set[str]): bool =
    commit(openCh, src, srcRet, toGrant, atRot, made, kidGen, kidFirst, valid, cfg, addKid, joined, pubs, grants, rq, rf,
      rd.set(d, x), NOS.fold(ret, (acc, y) => acc.set((d, y), r.get(y))), if (lossy) Set(d) else Set(), bad, tags)

  // -------------------------------------------------------------- environment
  // A device stops being a valid member with the read right under the
  // source's checkpoint (R-CH-5): in the same event the source marks the
  // channel and persists the mark.
  action leave(d: str): bool = all {
    valid.get(d),
    srcStep({ ...src, mark: src.mark or (src.gen > 0 and MUTANT != "no_rotate_on_remove") }, srcRet, toGrant, atRot,
      made, kidGen, kidFirst, valid.set(d, false), cfg, addKid, joined, pubs, grants, Set(), Set()),
  }
  // A late device is admitted, or given the read right, once. In an open
  // channel it is a reader at once and gets the current key when it asks;
  // its admission starts no new key (R-CH-6).
  action join(d: str): bool = all {
    LATE.contains(d), not(joined.get(d)), not(valid.get(d)),
    srcStep(src, srcRet, toGrant, atRot, made, kidGen, kidFirst, valid.set(d, true), cfg, addKid, joined.set(d, true),
      pubs, grants, Set(), Set("joined")),
  }
  // The application adds a configured reader: the channel is marked, so the
  // new reader gets only the new key (R-CH-6).
  action cfgAdd(d: str): bool = all {
    not(openCh), not(cfg.get(d)),
    srcStep({ ...src, mark: src.mark or (src.gen > 0 and MUTANT != "add_no_rotate") }, srcRet, toGrant, atRot,
      made, kidGen, kidFirst, valid, cfg.set(d, true), addKid.set(d, made), joined, pubs, grants, Set(), Set()),
  }
  // The application removes a configured reader (R-CH-5).
  action cfgRemove(d: str): bool = all {
    not(openCh), cfg.get(d),
    srcStep({ ...src, mark: src.mark or (src.gen > 0 and MUTANT != "no_rotate_on_remove") }, srcRet, toGrant, atRot,
      made, kidGen, kidFirst, valid, cfg.set(d, false), addKid, joined, pubs, grants, Set(), Set()),
  }

  // ------------------------------------------------------------------- source
  // A new key (R-CH-5, R-CH-8): the generation rises and is persisted, the
  // mark is cleared, the window starts empty, and the configured readers are
  // to be granted it before the next publication.
  // The source may make a new key whenever keys remain in the run; the
  // mutant rotate_blocked forbids it while the channel is marked.
  def rotateOk: bool = made < MAX_KID and not(MUTANT == "rotate_blocked" and src.mark)
  action rotate: bool = all {
    rotateOk,
    val k = made + 1
    val g = src.gen + 1
    val reused = KIDS.exists(i => i <= made and kidGen.get(i) >= g)
    srcStep({ ...src, gen: g, kid: k, keyOk: true, mark: false }, NONE,
      DEVICES.mapBy(d => not(openCh) and readable(d)), DEVICES.mapBy(d => readable(d)),
      k, kidGen.set(k, g), kidFirst.set(k, src.nextNo), valid, cfg, addKid, joined, pubs, grants,
      if (reused) Set("uniqueKeys") else Set(),
      if (src.mark and DEVICES.exists(d => grantedAny(src.kid, d) and not(readable(d)))) Set("rotateAfterRemove") else Set()),
  }
  // The application asks for a new key (R-CH-5).
  action newKey: bool = all {
    src.gen > 0, not(src.mark),
    srcStep({ ...src, mark: true }, srcRet, toGrant, atRot, made, kidGen, kidFirst, valid, cfg, addKid, joined, pubs,
      grants, Set(), Set()),
  }
  // The source grants the current key to a reader: unprompted to a
  // configured reader, or as the answer to its key request (nonce n), with
  // the source's floor. While the mark is set it grants nothing (R-CH-5,
  // R-CH-6, R-CH-13, R-CH-16).
  def grantGuard(d: str, n: int): bool = and {
    src.keyOk,
    not(src.mark) or MUTANT == "grant_marked",
    readable(d)
      // a device granted an earlier key that left or was removed from the configured readers
      or (MUTANT == "grant_removed" and rr.get(d) and KIDS.exists(k => k <= made and grantedAny(k, d)))
      or ((MUTANT == "grant_no_read" or MUTANT == "read_unchecked") and not(rr.get(d))),
    if (n == 0) (not(openCh) or MUTANT == "open_unprompted") else reqs.get((d, n)),
  }
  action grantTo(d: str, n: int): bool = all {
    grantGuard(d, n),
    val bad = Set()
      .union(if (not(readable(d))) Set("grantsToReaders") else Set())
      .union(if (src.mark) Set("noMarkedGrant") else Set())
      .union(if (not(openCh) and src.kid <= addKid.get(d)) Set("newReaderNew") else Set())
      .union(if (openCh and n == 0) Set("openAnswersOnly") else Set())
    srcStep(src, srcRet, toGrant.set(d, false), atRot, made, kidGen, kidFirst, valid, cfg, addKid, joined, pubs,
      grants.set((src.kid, d, sFloor, answerNonce(n)), true), bad, Set()),
  }
  // A publication under the current key (R-CH-5, R-CH-8, R-CH-10): only
  // after the new key was granted to every configured reader, with the next
  // number, reserving the next block before handing out a number beyond the
  // last one. The source applies its own window to it.
  action publish(d: int, empty: bool): bool = all {
    not(mustRotate) or (MUTANT == "publish_marked" and src.keyOk),
    DEVICES.forall(x => not(toGrant.get(x) and readable(x))) or MUTANT == "publish_before_grant",
    src.nextNo <= MAX_NO,
    val no = src.nextNo
    val w = onNew(srcRet, sFloor, no, d, empty)
    val dup = NOS.exists(y => y >= no and pubs.get(y).made)
    val leak = DEVICES.exists(x => grantedAny(src.kid, x) and not(readable(x)))
    val ungranted = not(openCh) and DEVICES.exists(x => atRot.get(x) and readable(x) and not(grantedAny(src.kid, x)))
    srcStep({ ...src, nextNo: no + 1, reserved: if (no > src.reserved) no + BLOCK - 1 else src.reserved }, w.r,
      toGrant, atRot, made, kidGen, kidFirst, valid, cfg, addKid, joined,
      pubs.set(no, { made: true, kid: src.kid, depth: d, empty: empty }), grants,
      Set().union(if (dup) Set("uniqueNumbers") else Set()).union(if (leak) Set("rotateOnRemove") else Set())
        .union(if (ungranted) Set("grantBeforePublish") else Set()).union(if (mustRotate) Set("noMarkedPublish") else Set()),
      if (empty and d > 0) Set("clear") else Set()),
  }
  // A reboot of the source (R-CH-5, R-CH-8, R-CORE-5, Table 12.1): the
  // generation, the key, the block bound, the mark and the configured readers
  // still to be granted survive; what it retains may not; it continues with
  // the next block.
  action srcReboot(keepRet: bool): bool = {
    val start = if (MUTANT == "no_block_skip") max(1, src.reserved - BLOCK + 1) else src.reserved + 1
    val s2 = { ...src, gen: if (MUTANT == "gen_not_persisted" and src.gen > 0) src.gen - 1 else src.gen,
               keyOk: src.keyOk and MUTANT != "key_not_persisted",
               mark: src.mark and MUTANT != "mark_not_persisted",
               nextNo: max(start, 1) }
    srcStep(s2,
      if (keepRet) srcRet else NONE, if (MUTANT == "grant_list_not_persisted") DEVICES.mapBy(x => false) else toGrant,
      atRot, made, kidGen, kidFirst, valid, cfg, addKid, joined, pubs, grants,
      if (src.keyOk and not(s2.keyOk)) Set("keyPersisted") else Set(), Set())
  }

  // ------------------------------------------------------------------ readers
  // The application subscribes: the reader sends a key request (R-CH-17).
  action subscribe(d: str): bool = all {
    not(rd.get(d).sub),
    rdStep(d, { ...NORD, sub: true, srcOk: rd.get(d).srcOk, rr: rd.get(d).rr, pv: rd.get(d).pv, cnt: rd.get(d).cnt, need: rd.get(d).rr }, NONE, reqs, reqFloor, false,
      Set(), Set()),
  }
  // The application unsubscribes: the key and the channel record are erased.
  // The mutant unsub_keeps keeps the record.
  action unsubscribe(d: str): bool = all {
    rd.get(d).sub,
    if (MUTANT == "unsub_keeps")
      rdStep(d, { ...rd.get(d), sub: false }, NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, true, Set(), Set())
    else rdStep(d, { ...NORD, srcOk: rd.get(d).srcOk, rr: rd.get(d).rr, pv: rd.get(d).pv, cnt: rd.get(d).cnt }, NONE, reqs, reqFloor, true, Set(), Set()),
  }
  // A reader without a valid key sends a key request; it stays pending until
  // a grant with its nonce arrives (R-CH-16).
  action request(d: str): bool = {
    val x = rd.get(d)
    val n = x.cnt + 1
    all {
      x.sub, x.srcOk, x.rr, x.need, x.pend == 0, x.cnt < MAX_REQ,
      rdStep(d, { ...x, pend: n, cnt: n }, NOS.mapBy(y => ret.get((d, y))), reqs.set((d, n), true),
        reqFloor.set((d, n), sFloor), false, Set(), Set()),
    }
  }
  // A grant from the pool. One that is not accepted changes nothing.
  action recvGrant(d: str, k: int, f: int, n: int): bool = all {
    grants.get((k, d, f, n)),
    if (grantOk(d, k)) {
      val o = onGrant(d, k, f, n)
      val x = rd.get(d)
      val stale = x.pend != 0 and o.x.pend == 0 and f < reqFloor.get((d, x.pend))
      rdStep(d, o.x, o.r, reqs, reqFloor, false, if (stale) Set("freshAnswer") else Set(),
        Set("grant").union(if (x.kid != 0 and k != x.kid) Set("newKeyAccepted") else Set())
                    .union(if (x.pend != 0 and o.x.pend == 0) Set("answered") else Set()))
    } else rdStep(d, rd.get(d), NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, false, Set(), Set()),
  }
  // A publication from the pool (R-CH-9, R-CH-10, R-CH-13). Under the key the
  // reader holds: accepted as a new one, or as a missing one in the window;
  // a publication of depth 0 only as a new one. A publication that leaves the
  // window in the same step is below the new floor (windowFloor). Under
  // another key of a generation above both the highest and the one already
  // recorded: the held key is no longer valid, the generation is recorded
  // and a key request becomes due. Anything else changes nothing.
  action recvPub(d: str, no: int): bool = {
    val x = rd.get(d)
    val p = pubs.get(no)
    val r = NOS.mapBy(y => ret.get((d, y)))
    val held = x.sub and x.srcOk and ((x.kid != 0 and p.kid == x.kid) or (MUTANT == "accept_without_key" and x.floor > 0))
    val isNew = no > x.hiNo
    val late = x.depth > 0 and (p.depth > 0 or MUTANT == "late_depth0") and x.floor <= no and no <= x.hiNo and not(r.get(no))
    all {
      p.made,
      if (held and no >= x.floor and isNew) {
        val w = onNew(r, x.floor, no, p.depth, p.empty)
        rdStep(d, { ...x, hiNo: no, depth: p.depth, floor: w.floor }, w.r, reqs, reqFloor, false,
          Set().union(if (p.kid != x.kid) Set("acceptUnderHeldKey") else Set())
               .union(if (not(w.r.get(no)) and no >= w.floor) Set("windowFloor") else Set()),
          Set("accept").union(if (p.depth < x.depth and p.depth > 0 and not(p.empty)) Set("shrink") else Set())
                       .union(if (openCh and joined.get(d)) Set("joinedOpenRead") else Set()))
      } else if (held and late) {
        val w = onLate(r, x.floor, no, x.depth, p.empty)
        rdStep(d, { ...x, floor: w.floor, hiNo: if (MUTANT == "refill_moves_high") no else x.hiNo }, w.r, reqs, reqFloor,
          false, Set().union(if (p.kid != x.kid) Set("acceptUnderHeldKey") else Set())
                      .union(if (not(w.r.get(no)) and no >= w.floor) Set("windowFloor") else Set()),
          Set(if (p.empty) "lateClear" else "refill"))
      } else if (x.sub and x.srcOk and p.kid != x.kid and kidGen.get(p.kid) > max(x.hiGen, x.needGen))
        rdStep(d, { ...x, need: true, needGen: kidGen.get(p.kid) }, r, reqs, reqFloor, false, Set(),
          if (x.kid != 0) Set("higherSeen") else Set())
      else rdStep(d, x, r, reqs, reqFloor, false, Set(), Set()),
    }
  }
  // The source stops being valid at the reader: in the same event the reader
  // erases the key, what it retains, and its pending request; the numbers and
  // the floor stay (R-CH-13). The mutant src_gone_keeps keeps them.
  action srcGone(d: str): bool = {
    val x = rd.get(d)
    all {
      x.srcOk,
      if (MUTANT == "src_gone_keeps") rdStep(d, { ...x, srcOk: false }, NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, true, Set(), Set())
      else rdStep(d, { ...x, srcOk: false, kid: 0, pend: 0, need: false }, NONE, reqs, reqFloor, true, Set(), Set()),
    }
  }
  // The source is valid at the reader again: it sends its key request anew.
  action srcBack(d: str): bool = {
    val x = rd.get(d)
    all { not(x.srcOk), rdStep(d, { ...x, srcOk: true, need: x.sub and x.rr }, NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, false, Set(), Set()) }
  }
  // The Root reissues a device's passport, with or without the read right
  // (R-MEM-4): a new version, which a reissue that changes only permits also
  // makes (`on` equal to the right before).
  action rightChange(d: str, on: bool): bool = {
    val v = rch.get(d) + 1
    all {
      v <= MAX_RCH,
      openCh' = openCh, src' = src, srcRet' = srcRet, toGrant' = toGrant, atRot' = atRot, made' = made, kidGen' = kidGen,
      kidFirst' = kidFirst, valid' = valid, rr' = rr, srcV' = srcV, rch' = rch.set(d, v), rrAt' = rrAt.set((d, v), on),
      cfg' = cfg, addKid' = addKid, joined' = joined, pubs' = pubs, grants' = grants, reqs' = reqs, reqFloor' = reqFloor,
      rd' = rd, ret' = ret, broken' = broken, seen' = seen.union(Set(if (on) "readGiven" else "readTaken")),
    }
  }
  // The source accepts a checkpoint with a later version v of the device's
  // passport, possibly skipping versions. Losing the right marks the channel
  // in the same event, as a removal does (R-CH-5).
  action srcRight(d: str, v: int): bool = {
    val on = rrAt.get((d, v))
    val s2 = { ...src, mark: src.mark or (rr.get(d) and not(on) and src.gen > 0 and MUTANT != "no_rotate_on_remove") }
    all {
      srcV.get(d) < v, v <= rch.get(d),
      openCh' = openCh, src' = s2, srcRet' = srcRet, toGrant' = toGrant, atRot' = atRot, made' = made, kidGen' = kidGen,
      kidFirst' = kidFirst, valid' = valid, rr' = rr.set(d, on), srcV' = srcV.set(d, v), rch' = rch, rrAt' = rrAt,
      cfg' = cfg, addKid' = addKid, joined' = joined, pubs' = pubs, grants' = grants, reqs' = reqs, reqFloor' = reqFloor,
      rd' = rd, ret' = ret, broken' = broken, seen' = seen,
    }
  }
  // The reader accepts a checkpoint with a later version v of its own
  // passport, possibly skipping versions. Without the read right it erases,
  // in the same event, its channel key, what it retains, and its pending
  // request; the numbers, the floor and the subscription stay (R-CH-13).
  // With the read right it sends its key request anew, keeping the key it
  // holds until the answer, whether or not it held the right before: it may
  // have skipped the version without it (R-CH-16). The mutant
  // read_lost_keeps keeps what it holds without the right; the mutant
  // request_on_return_only asks anew only when its previous version lacked
  // the right.
  action rdRight(d: str, v: int): bool = {
    val x = rd.get(d)
    val on = rrAt.get((d, v))
    all {
      x.pv < v, v <= rch.get(d),
      if (not(on) and MUTANT != "read_lost_keeps")
        rdStep(d, { ...x, rr: false, pv: v, kid: 0, pend: 0, need: false }, NONE, reqs, reqFloor, true, Set(), Set())
      else if (not(on))
        rdStep(d, { ...x, rr: false, pv: v }, NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, false, Set(), Set())
      else rdStep(d, { ...x, rr: true, pv: v,
                       need: if (MUTANT == "request_on_return_only" and x.rr) x.need else x.sub and x.srcOk },
             NOS.mapBy(y => ret.get((d, y))), reqs, reqFloor, false, Set(),
             Set().union(if (x.sub and x.lastKid != 0 and not(x.rr)) Set("readRegained") else Set())
                  .union(if (x.sub and x.kid != 0 and x.rr) Set("reissueAsks") else Set())),
    }
  }
  // A reboot of a reader (R-CH-9, R-CH-11, R-CH-16, R-CORE-5, Table 12.1):
  // the key, the numbers, the floor and the generation that made the key
  // invalid survive; the pending request does not, and after the start the
  // reader sends its key request anew for the subscribed channel while it
  // holds the read right, valid key or not, keeping the key until the
  // answer; the retained store may or may not keep the publications. The
  // mutant reboot_keeps_pend keeps the pending request; the mutant
  // reboot_no_request asks again only when it holds no valid key.
  action rdReboot(d: str, keep: bool): bool = {
    val x = rd.get(d)
    val due = x.sub and x.srcOk and x.rr
    val x2 = { ...x, hiNo: if (MUTANT == "high_not_persisted") 0 else x.hiNo,
                    pend: if (MUTANT == "reboot_keeps_pend") x.pend else 0,
                    need: if (MUTANT == "reboot_no_request") due and (x.kid == 0 or x.needGen > x.hiGen) else due }
    rdStep(d, x2, if (keep) NOS.mapBy(y => ret.get((d, y))) else NONE, reqs, reqFloor, true,
      if (x2.pend != 0) Set("rebootDropsPend") else Set(), Set())
  }

  // -------------------------------------------------------------- initial state
  action init = { nondet o = Set(false, true).oneOf() initWith(o) }
  action initWith(o: bool): bool = {
    all {
      openCh' = o,
      src' = { gen: 0, kid: 0, keyOk: false, mark: false, nextNo: 1, reserved: 0 },
      srcRet' = NONE,
      toGrant' = DEVICES.mapBy(d => false), atRot' = DEVICES.mapBy(d => false),
      made' = 0, kidGen' = KIDS.mapBy(k => 0), kidFirst' = KIDS.mapBy(k => 0),
      valid' = DEVICES.mapBy(d => not(LATE.contains(d))),
      rr' = DEVICES.mapBy(d => not(NO_READ.contains(d))), srcV' = DEVICES.mapBy(d => 0), rch' = DEVICES.mapBy(d => 0),
      rrAt' = RRK.mapBy(k => k._2 == 0 and not(NO_READ.contains(k._1))),
      cfg' = DEVICES.mapBy(d => false), addKid' = DEVICES.mapBy(d => 0), joined' = DEVICES.mapBy(d => false),
      pubs' = NOS.mapBy(x => NOPUB),
      grants' = GKEYS.mapBy(x => false),
      reqs' = RKEYS.mapBy(x => false), reqFloor' = RKEYS.mapBy(x => 0),
      rd' = DEVICES.mapBy(d => { ...NORD, rr: not(NO_READ.contains(d)) }),
      ret' = RETK.mapBy(x => false),
      broken' = Set(), seen' = Set(),
    }
  }

  // ---------------------------------------------------------------------- step
  action stepLeave = { nondet d = DEVICES.oneOf() leave(d) }
  action stepJoin = { nondet d = DEVICES.oneOf() join(d) }
  action stepCfgAdd = { nondet d = DEVICES.oneOf() cfgAdd(d) }
  action stepCfgRemove = { nondet d = DEVICES.oneOf() cfgRemove(d) }
  action stepRotate = rotate
  action stepNewKey = newKey
  action stepGrant = { nondet d = DEVICES.oneOf() nondet n = NONCES.oneOf() grantTo(d, n) }
  action stepPublish = { nondet d = DEPTHS.oneOf() nondet e = Set(false, true).oneOf() publish(d, e) }
  action stepSrcReboot = { nondet r = Set(false, true).oneOf() srcReboot(r) }
  action stepSubscribe = { nondet d = DEVICES.oneOf() subscribe(d) }
  action stepUnsubscribe = { nondet d = DEVICES.oneOf() unsubscribe(d) }
  action stepRequest = { nondet d = DEVICES.oneOf() request(d) }
  action stepRecvGrant = {
    nondet g = GKEYS.oneOf()
    recvGrant(g._2, g._1, g._3, g._4)
  }
  action stepRecvPub = { nondet d = DEVICES.oneOf() nondet no = NOS.oneOf() recvPub(d, no) }
  action stepSrcGone = { nondet d = DEVICES.oneOf() srcGone(d) }
  action stepSrcBack = { nondet d = DEVICES.oneOf() srcBack(d) }
  action stepRdReboot = { nondet d = DEVICES.oneOf() nondet k = Set(false, true).oneOf() rdReboot(d, k) }
  action stepRightChange = { nondet d = DEVICES.oneOf() nondet on = Set(false, true).oneOf() rightChange(d, on) }
  action stepSrcRight = { nondet d = DEVICES.oneOf() nondet v = 1.to(MAX_RCH).oneOf() srcRight(d, v) }
  action stepRdRight = { nondet d = DEVICES.oneOf() nondet v = 1.to(MAX_RCH).oneOf() rdRight(d, v) }

  action step = any {
    stepLeave, stepJoin, stepCfgAdd, stepCfgRemove, stepRotate, stepNewKey, stepGrant, stepPublish, stepSrcReboot,
    stepSubscribe, stepUnsubscribe, stepRequest, stepRecvGrant, stepRecvPub, stepSrcGone, stepSrcBack, stepRdReboot,
    stepRightChange, stepSrcRight, stepRdRight,
  }

  // ---------------------------------------------------------------- invariants
  // Step properties (the monitor in commit and the actions).
  val freshness = not(broken.contains("freshness"))                   // P12, R-CH-9
  val windowFloor = not(broken.contains("windowFloor"))               // P12, R-CH-9, R-CH-10
  val uniqueNumbers = not(broken.contains("uniqueNumbers"))           // R-CH-8
  val uniqueKeys = not(broken.contains("uniqueKeys"))                 // R-CH-8
  val rotateOnRemove = not(broken.contains("rotateOnRemove"))         // P5, R-CH-5
  val grantsToReaders = not(broken.contains("grantsToReaders"))       // P1, R-CH-13
  val noMarkedGrant = not(broken.contains("noMarkedGrant"))           // R-CH-5
  val grantBeforePublish = not(broken.contains("grantBeforePublish")) // R-CH-5
  val newReaderNew = not(broken.contains("newReaderNew"))             // P1, R-CH-6
  val acceptUnderHeldKey = not(broken.contains("acceptUnderHeldKey")) // R-CH-9
  val freshAnswer = not(broken.contains("freshAnswer"))               // N7, R-CH-16
  val noMarkedPublish = not(broken.contains("noMarkedPublish"))       // R-CH-5
  val rebootDropsPend = not(broken.contains("rebootDropsPend"))       // R-CORE-5, Table 12.1
  val keyPersisted = not(broken.contains("keyPersisted"))             // R-CORE-5, Table 12.1
  val openAnswersOnly = not(broken.contains("openAnswersOnly"))       // R-CH-5, R-CH-6

  // R-CH-9, R-CH-10, R-CH-11: a reader retains at most `depth` publications,
  // all in its window [floor, highest] and under the key it holds (R-CH-7),
  // none of depth 0, and none below a retained clearing publication.
  val retention = DEVICES.forall(d => {
    val x = rd.get(d)
    val r = NOS.filter(y => ret.get((d, y)))
    and {
      r.size() <= x.depth,
      r.forall(y => x.floor <= y and y <= x.hiNo and pubs.get(y).made and pubs.get(y).kid == x.kid and pubs.get(y).depth > 0),
      r.forall(c => pubs.get(c).empty implies r.forall(y => y >= c)),
    }
  })
  // R-CH-13: a device whose own passport has no read right holds no key,
  // nothing retained, and no pending request; neither does a reader at
  // which the source is not valid.
  val noReadNoKey = DEVICES.forall(d => not(rd.get(d).rr) implies
    (rd.get(d).kid == 0 and rd.get(d).pend == 0 and NOS.forall(y => not(ret.get((d, y))))))
  val srcErase = DEVICES.forall(d => not(rd.get(d).srcOk) implies
    (rd.get(d).kid == 0 and rd.get(d).pend == 0 and NOS.forall(y => not(ret.get((d, y))))))
  // R-CH-17: a reader that is not subscribed holds no channel record.
  val subscribedOnly = DEVICES.forall(d => not(rd.get(d).sub) implies
    (rd.get(d) == { ...NORD, srcOk: rd.get(d).srcOk, rr: rd.get(d).rr, pv: rd.get(d).pv, cnt: rd.get(d).cnt } and NOS.forall(y => not(ret.get((d, y))))))
  // R-CH-9, R-CH-16: a reader that saw a generation above the key it was
  // last granted keeps its key due, while it holds the read right, until a
  // grant of that generation answers its request.
  val keyDue = DEVICES.forall(d => {
    val x = rd.get(d)
    (x.sub and x.srcOk and x.rr and x.needGen > x.hiGen) implies x.need
  })

  val safety = freshness and windowFloor and uniqueNumbers and uniqueKeys and rotateOnRemove and grantsToReaders
    and noMarkedGrant and grantBeforePublish and newReaderNew and acceptUnderHeldKey and freshAnswer
    and noMarkedPublish and rebootDropsPend and keyPersisted and openAnswersOnly and retention and noReadNoKey and srcErase and subscribedOnly and keyDue

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessAccept = not(seen.contains("accept"))
  val witnessRefill = not(seen.contains("refill"))
  val witnessLateClear = not(seen.contains("lateClear"))
  val witnessClear = not(seen.contains("clear"))
  val witnessShrink = not(seen.contains("shrink"))
  val witnessRotateAfterRemove = not(seen.contains("rotateAfterRemove"))
  val witnessAnswered = not(seen.contains("answered"))
  val witnessNewKey = not(seen.contains("newKeyAccepted"))
  val witnessHigherSeen = not(seen.contains("higherSeen"))
  val witnessJoinedOpen = not(seen.contains("joinedOpenRead"))
  val witnessReadRegained = not(seen.contains("readRegained"))
  val witnessReissueAsks = not(seen.contains("reissueAsks"))
}
