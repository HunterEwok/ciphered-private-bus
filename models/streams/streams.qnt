// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Streams: the one stream mechanism in its three uses (Sections 10.3 and
// 10.4). A call stream between a commander C and a target T, opened by the
// reply to a call, with a mode and a credit per direction, the rules that
// close a stream, the limit on open streams with the commander's
// reservation, links with and without streams, and every event that closes
// a stream. A live channel stream from a source to a reader, taken after
// its opening publication, ended when the channel is marked. A stored
// channel stream, complete before its opening publication, fetched by a
// relay and by a reader in a window. This is the sixth of the small models
// of gate G0 (see README.md).
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Keys are perfect. Each call has its own HPKE context, named by the
//   number `k` of the call, so a chunk of another call never authenticates
//   in a stream; the network keeps chunks by (direction, call, number) and
//   delivers any of them to either party at any time, any number of times,
//   or never. It cannot forge a call stream chunk. A live channel chunk may
//   be made up by a relay or the network (R-STR-11); it then fails the
//   stream key signature.
// - The call and its reply are the calls model's: each is executed and
//   accepted at most once. The target may be faulty and send any
//   authenticated chunk that breaks a rule of R-STR-2.
// - Bytes are units: a data chunk carries one unit, credit is counted in
//   units, and MAX_CR stands for the largest unspent credit of the format.
// - Membership, halt and root change are events. For call streams each
//   closes what R-STR-5 says (`closeAll`, `linkDown`, `reset`). The live
//   stream has its own events: the mark at the source ends it, and the
//   reader's closing events of R-STR-10 (a grant of a higher generation,
//   the source no longer valid, unsubscribe, a halt) are one `liveClose`,
//   and its reboot is `liveRdReboot`. A fetch belongs to no link and no
//   holder: it ends by `fetchEnd`, and a lost link, an invalid holder or a
//   NotFound ends only a request (`fetchLost`). A holder, the source or a
//   relay, answers a relay's chunk request as it answers a reader's
//   (R-STR-12). The channel key and its mark are the channels model's.
// - One commander and one target. The commander may have several calls in
//   flight with the target at once; they stand for calls to several targets
//   (R-CALL-8 allows one per target), each opening a stream at the
//   commander. Whether the target's link carries streams is fixed for a
//   run; "link down" closes the streams at both ends at once, and the
//   commander's link may come back without streams (`linkNoStreams`).
// - One live stream and one stored stream, each named by its opening
//   publication; a second one of a channel shares nothing with the first.
module streams {
  // ---------------------------------------------------------------- parameters
  const MAX_ST: int      // open call streams per node (profile limit, R-STR-6)
  const MAX_CALLS: int   // calls the commander may start
  const MAX_NO: int      // highest chunk number per direction
  const MAX_CR: int      // largest unspent credit of a direction
  const MAX_EV: int      // closing events (link down, reset, halt, invalid peer, reboot, root change)
  const CNT: int         // chunk count of the stored stream
  const WIN: int         // the reader's fetch window (R-STR-12)
  const MUTANT: str      // "none", or a deliberate defect (R-VER-2)

  // --------------------------------------------------------------------- names
  val PARTIES = Set("C", "T")
  pure def peer(p: str): str = if (p == "C") "T" else "C"
  val SIDS = 1.to(MAX_ST)
  val KS = 1.to(MAX_CALLS)
  val NOS = 1.to(MAX_NO)
  val NOS0 = 0.to(MAX_NO)
  // depths of a live opening publication: 0 is refused (R-STR-8), and 1
  // stands for any depth of 1 or more
  val DEPTHS = Set(0, 1)
  val CRS = 0.to(MAX_CR)
  val CRS1 = 1.to(MAX_CR)    // an initial credit of an ordered direction is at least 1 (B.6)
  val CHS = 1.to(CNT)
  // Modes: 1 ordered, 2 lossy. Chunk kinds: 1 data, 2 credit, 3 end, 4 a
  // flag combination that breaks R-STR-2.
  val MODES = Set(1, 2)
  val KINDS = 1.to(4)
  val TK = tuples(PARTIES, SIDS)
  val CK = tuples(PARTIES, KS, NOS)    // a call stream chunk: sender, call, number

  // --------------------------------------------------------------------- types
  // One side of a call stream at a node: the call, the mode of the direction
  // it sends in and of the one it receives in, the next number it sends, the
  // highest it accepted, what it may still send and what it still lets the
  // peer send, the data it accepted and the application has not taken, and
  // whether there was no traffic since the previous "reset nonces" event.
  type Side = { open: bool, k: int, sm: int, rm: int, next: int, high: int, scr: int, rcr: int, held: int, idle: bool }
  pure val NOSIDE: Side = { open: false, k: 0, sm: 1, rm: 1, next: 1, high: 0, scr: 0, rcr: 0, held: 0, idle: false }
  // A call that requests a stream: modes of the direction from the commander
  // and from the target, and the commander's initial credit.
  type CallR = { sent: bool, mc: int, mt: int, cc: int }
  pure val NOCALL: CallR = { sent: false, mc: 1, mt: 1, cc: 0 }
  // The reply: 0 none, 1 opens stream sid with the target's initial credit,
  // 2 too many streams, 3 streams not carried.
  type ReplyR = { code: int, sid: int, tc: int }
  pure val NOREPLY: ReplyR = { code: 0, sid: 0, tc: 0 }
  type Chunk = { sent: bool, kind: int, amt: int }
  // The opening publication of the live stream: its depth (0 before the
  // source opens the stream), whether the reader retains it in the window
  // of the channel (R-CH-9), and whether it is below the reader's floor, so
  // that it is never accepted again.
  type Op = { d: int, ret: bool, below: bool }
  pure val NOCHUNK: Chunk = { sent: false, kind: 1, amt: 0 }

  // ----------------------------------------------------------------- variables
  // call streams
  var side: (str, int) -> Side     // each node's stream table
  var res: int                     // the commander's reserved places
  var pend: int -> bool            // the commander's calls awaiting their reply
  var nextK: int                   // the commander's next call
  var calls: int -> CallR          // calls sent
  var done: int -> bool            // the target executed the call (at most once)
  var replies: int -> ReplyR       // replies sent
  var chunks: (str, int, int) -> Chunk
  var lnk: str -> bool             // the node's link carries streams (R-REL-12)
  var halted: str -> bool          // the node halted (R-STR-5)
  var gone: str -> bool            // the node knows its peer is no longer valid (R-STR-5)
  var ev: int
  // live channel stream
  var lOpen: bool                  // the source holds the stream (private stream key in memory)
  var lNext: int                   // the source's next chunk number
  var lMarked: bool                // the channel is marked for a new key
  var lSent: int -> int            // chunks sent: 0 none, 1 data, 2 end; with the mark they were sent after
  var lAfter: int -> bool          // ghost: the chunk was sent after the mark
  var lUsed: bool                  // ghost: the stream was opened (a new one needs a new opening publication)
  var rHold: bool                  // the reader holds the stream
  var rHigh: int
  var rHeld: int                   // accepted chunk not taken: its number, 0 for none
  var rGot: int -> bool            // ghost: chunks the reader accepted
  var op: Op                       // the live opening publication at the reader
  // stored channel stream
  var sPub: bool                   // the opening publication exists, with the count
  var sHas: int -> bool            // the source holds the chunk (it made it)
  var hPub: bool                   // the relay retains the opening publication
  var hHas: int -> bool            // chunks the relay stores
  var hReq: int -> bool            // chunks the relay asked the source for
  var served: bool                 // ghost: the relay served the opening publication to the reader
  var fReq: int -> bool            // the reader's requests in flight
  var fGot: int -> bool            // chunks the reader accepted and has not delivered
  var fNext: int                   // the next chunk the reader delivers
  var fOn: bool                    // the reader's fetch is running
  // Monitor: properties of a single step are checked when it is taken, and
  // the name of a violated one is added here.
  var broken: Set[str]
  var seen: Set[str]

  val NOOP: Op = { d: 0, ret: false, below: false }

  // ------------------------------------------------------------------ helpers
  def openCount(p: str): int = SIDS.filter(s => side.get((p, s)).open).size()
  // The commander has a free place for a call that requests a stream: its
  // open streams and its reservations stay below the limit (R-STR-6).
  def placeFree: bool =
    if (MUTANT == "no_reserve") true
    else if (MUTANT == "strict_limit") res + openCount("C") + 1 < MAX_ST
    else res + openCount("C") < MAX_ST

  action commitCall(sd: (str, int) -> Side, r: int, pe: int -> bool, nk: int, ca: int -> CallR, dn: int -> bool,
                    re: int -> ReplyR, ch: (str, int, int) -> Chunk, l: str -> bool, h: str -> bool, g: str -> bool, e: int,
                    bad: Set[str], tags: Set[str]): bool = all {
    side' = sd, res' = r, pend' = pe, nextK' = nk, calls' = ca, done' = dn, replies' = re, chunks' = ch, lnk' = l,
    halted' = h, gone' = g, ev' = e,
    lOpen' = lOpen, lNext' = lNext, lMarked' = lMarked, lSent' = lSent, lAfter' = lAfter, rHold' = rHold, rHigh' = rHigh,
    rHeld' = rHeld, rGot' = rGot, lUsed' = lUsed, op' = op,
    sPub' = sPub, sHas' = sHas, hPub' = hPub, hHas' = hHas, hReq' = hReq, served' = served, fReq' = fReq, fGot' = fGot,
    fNext' = fNext, fOn' = fOn,
    broken' = broken.union(bad), seen' = seen.union(tags),
  }
  action sideStep(sd: (str, int) -> Side, ch: (str, int, int) -> Chunk, bad: Set[str], tags: Set[str]): bool =
    commitCall(sd, res, pend, nextK, calls, done, replies, ch, lnk, halted, gone, ev, bad, tags)
  action commitLive2(lo: bool, ln: int, lm: bool, ls: int -> int, la: int -> bool, rh: bool, rhi: int, rhe: int,
                     rg: int -> bool, lu: bool, bad: Set[str], tags: Set[str]): bool =
    commitLiveOp(lo, ln, lm, ls, la, rh, rhi, rhe, rg, lu, op, bad, tags)
  action commitLiveOp(lo: bool, ln: int, lm: bool, ls: int -> int, la: int -> bool, rh: bool, rhi: int, rhe: int,
                      rg: int -> bool, lu: bool, o: Op, bad: Set[str], tags: Set[str]): bool = all {
    lOpen' = lo, lNext' = ln, lMarked' = lm, lSent' = ls, lAfter' = la, rHold' = rh, rHigh' = rhi, rHeld' = rhe, rGot' = rg,
    lUsed' = lu, op' = o,
    side' = side, res' = res, pend' = pend, nextK' = nextK, calls' = calls, done' = done, replies' = replies,
    chunks' = chunks, lnk' = lnk, halted' = halted, gone' = gone, ev' = ev,
    sPub' = sPub, sHas' = sHas, hPub' = hPub, hHas' = hHas, hReq' = hReq, served' = served, fReq' = fReq, fGot' = fGot,
    fNext' = fNext, fOn' = fOn,
    broken' = broken.union(bad), seen' = seen.union(tags),
  }
  action commitLive(lo: bool, ln: int, lm: bool, ls: int -> int, la: int -> bool, rh: bool, rhi: int, rhe: int,
                    rg: int -> bool, bad: Set[str], tags: Set[str]): bool =
    commitLive2(lo, ln, lm, ls, la, rh, rhi, rhe, rg, lUsed, bad, tags)
  action commitStored(sp: bool, sh: int -> bool, hp: bool, hh: int -> bool, hr: int -> bool, sv: bool,
                      fr: int -> bool, fg: int -> bool, fn: int, fo: bool, bad: Set[str], tags: Set[str]): bool = all {
    sPub' = sp, sHas' = sh, hPub' = hp, hHas' = hh, hReq' = hr, served' = sv, fReq' = fr, fGot' = fg, fNext' = fn, fOn' = fo,
    side' = side, res' = res, pend' = pend, nextK' = nextK, calls' = calls, done' = done, replies' = replies,
    chunks' = chunks, lnk' = lnk, halted' = halted, gone' = gone, ev' = ev,
    lOpen' = lOpen, lNext' = lNext, lMarked' = lMarked, lSent' = lSent, lAfter' = lAfter, rHold' = rHold, rHigh' = rHigh,
    rHeld' = rHeld, rGot' = rGot, lUsed' = lUsed, op' = op,
    broken' = broken.union(bad), seen' = seen.union(tags),
  }

  // -------------------------------------------------------------- initial state
  action initWith(lc: bool, lt: bool): bool = all {
    side' = TK.mapBy(x => NOSIDE), res' = 0, pend' = KS.mapBy(k => false), nextK' = 1, calls' = KS.mapBy(k => NOCALL),
    done' = KS.mapBy(k => false), replies' = KS.mapBy(k => NOREPLY), chunks' = CK.mapBy(x => NOCHUNK),
    lnk' = Map("C" -> lc, "T" -> lt), halted' = Map("C" -> false, "T" -> false), gone' = Map("C" -> false, "T" -> false), ev' = 0,
    lOpen' = false, lNext' = 1, lMarked' = false, lSent' = NOS.mapBy(n => 0), lAfter' = NOS.mapBy(n => false),
    rHold' = false, rHigh' = 0, rHeld' = 0, rGot' = NOS.mapBy(n => false), lUsed' = false, op' = NOOP,
    sPub' = false, sHas' = CHS.mapBy(n => false), hPub' = false, hHas' = CHS.mapBy(n => false),
    hReq' = CHS.mapBy(n => false), served' = false, fReq' = CHS.mapBy(n => false), fGot' = CHS.mapBy(n => false),
    fNext' = 1, fOn' = false,
    broken' = Set(), seen' = Set(),
  }
  action init = { nondet lc = Set(false, true).oneOf() nondet lt = Set(false, true).oneOf() initWith(lc, lt) }

  // ============================================================ call streams
  // The commander invokes a call that requests a stream (R-STR-6, R-STR-7):
  // with no place free, or without streams on its link, the core refuses and
  // sends nothing; otherwise it reserves a place. The mutant
  // send_without_streams sends the call without streams on its link.
  action cmdCall(mc: int, mt: int, cc: int): bool = all {
    not(halted.get("C")), not(gone.get("C")), nextK <= MAX_CALLS,
    val k = nextK
    if (not(lnk.get("C")) and MUTANT != "send_without_streams")
      commitCall(side, res, pend, nextK + 1, calls, done, replies, chunks, lnk, halted, gone, ev, Set(), Set("refusedNoStreams"))
    else if (not(placeFree))
      commitCall(side, res, pend, nextK + 1, calls, done, replies, chunks, lnk, halted, gone, ev, Set(), Set("refusedLimit"))
    else
      commitCall(side, res + 1, pend.set(k, true), nextK + 1, calls.set(k, { sent: true, mc: mc, mt: mt, cc: if (mt == 1) cc else 0 }),
        done, replies, chunks, lnk, halted, gone, ev, if (not(lnk.get("C"))) Set("streamsCarried") else Set(), Set()),
  }
  // The target executes the call once (R-CALL-5): on a link without streams
  // it answers "streams not carried"; at the limit "too many streams", with
  // no stream closed; otherwise it opens the stream under a number that its
  // open streams with this commander do not use, with its initial credit
  // for an ordered direction from the commander (R-STR-2, R-STR-4, R-STR-6,
  // R-STR-7).
  action tgtCall(k: int, sid: int, tc: int): bool = {
    val c = calls.get(k)
    all {
      c.sent, not(done.get(k)), not(halted.get("T")), not(gone.get("T")),
      if (not(lnk.get("T")) and MUTANT != "open_without_streams")
        commitCall(side, res, pend, nextK, calls, done.set(k, true), replies.set(k, { ...NOREPLY, code: 3 }), chunks, lnk, halted, gone,
          ev, Set(), Set("notCarried"))
      else if (openCount("T") >= MAX_ST and MUTANT != "evict")
        commitCall(side, res, pend, nextK, calls, done.set(k, true), replies.set(k, { ...NOREPLY, code: 2 }), chunks, lnk, halted, gone,
          ev, Set(), Set("tooMany"))
      else all {
        not(side.get(("T", sid)).open) or (openCount("T") >= MAX_ST and MUTANT == "evict") or MUTANT == "reuse_sid",
        val tcr = if (c.mc == 1) tc else 0
        val s = { open: true, k: k, sm: c.mt, rm: c.mc, next: 1, high: 0, scr: c.cc, rcr: tcr, held: 0, idle: false }
        commitCall(side.set(("T", sid), s), res, pend, nextK, calls, done.set(k, true), replies.set(k, { code: 1, sid: sid, tc: tcr }),
          chunks, lnk, halted, gone, ev,
          Set().union(if (side.get(("T", sid)).open) Set("openKeepsStreams") else Set())
               .union(if (not(lnk.get("T"))) Set("streamsCarried") else Set()),
          Set("opened")),
      },
    }
  }
  // The commander accepts the reply once: it opens its side of the stream,
  // or frees the place it reserved. A reply that opens a stream while the
  // commander's link no longer carries streams delivers the result of the
  // call, and the stream is closed with a reason at once: the commander
  // opens no side and frees the place (R-STR-7); the target's side closes
  // by idle or link down (R-STR-5).
  action cmdReply(k: int): bool = {
    val r = replies.get(k)
    val c = calls.get(k)
    val opens = r.code == 1 and not(side.get(("C", r.sid)).open) and (lnk.get("C") or MUTANT == "open_on_reply")
    all {
      pend.get(k), r.code != 0, not(halted.get("C")), not(gone.get("C")),
      if (opens)
        commitCall(side.set(("C", r.sid), { open: true, k: k, sm: c.mc, rm: c.mt, next: 1, high: 0, scr: r.tc, rcr: c.cc, held: 0, idle: false }),
          res - 1, pend.set(k, false), nextK, calls, done, replies, chunks, lnk, halted, gone, ev,
          if (not(lnk.get("C"))) Set("streamsCarried") else Set(), Set())
      else commitCall(side, res - 1, pend.set(k, false), nextK, calls, done, replies, chunks, lnk, halted, gone, ev, Set(),
        if (r.code == 1 and not(lnk.get("C"))) Set("replyNoStreams") else if (r.code == 1) Set("sidClash") else Set()),
    }
  }
  // The call ends without a reply (R-CALL-8): the commander frees
  // the place it reserved; a reply that comes later is not accepted.
  action cmdEnd(k: int): bool = all {
    pend.get(k),
    commitCall(side, res - 1, pend.set(k, false), nextK, calls, done, replies, chunks, lnk, halted, gone, ev, Set(), Set("callEnded")),
  }
  // An honest side sends: data within its credit in an ordered direction,
  // credit for the ordered direction it receives in, or "end", which closes
  // its side (R-STR-2, R-STR-4, R-STR-5).
  action send(p: str, s: int, kind: int, amt: int): bool = {
    val x = side.get((p, s))
    all {
      x.open, kind != 4, not(halted.get(p)),
      // the last number stays free for "end" (R-STR-2, R-LIM-3)
      x.next < MAX_NO or (x.next == MAX_NO and (kind == 3 or MUTANT == "no_end_reserve")),
      kind != 1 or x.sm == 2 or x.scr >= 1 or MUTANT == "overrun",
      kind != 2 or (x.rm == 1 and amt >= 1 and x.rcr + x.held + amt <= MAX_CR),
      val y = if (kind == 3) NOSIDE
        else { ...x, next: if (kind == 2 and MUTANT == "reuse_no") x.next else x.next + 1, idle: false,
               scr: if (kind == 1 and x.sm == 1) x.scr - 1 else x.scr, rcr: if (kind == 2) x.rcr + amt else x.rcr }
      sideStep(side.set((p, s), y), chunks.set((p, x.k, x.next), { sent: true, kind: kind, amt: if (kind == 2) amt else 0 }),
        Set().union(if (kind == 1 and x.sm == 1 and x.scr < 1) Set("creditRespected") else Set())
             .union(if (chunks.get((p, x.k, x.next)).sent) Set("chunkNumbersUnique") else Set())
             .union(if (kind != 3 and x.next >= MAX_NO) Set("lastForEnd") else Set()), Set()),
    }
  }
  // The faulty target sends an authenticated chunk that breaks a rule: a bad
  // flag combination, data beyond its credit, credit for a lossy direction,
  // credit that adds nothing or overflows, or a number that skips ahead.
  action faulty(s: int, kind: int, amt: int, no: int): bool = {
    val x = side.get(("T", s))
    all {
      x.open, NOS.contains(no),
      sideStep(side.set(("T", s), { ...x, next: if (no >= x.next) no + 1 else x.next }),
        chunks.set(("T", x.k, no), { sent: true, kind: kind, amt: amt }), Set(), Set()),
    }
  }
  // A side receives chunk `no` of the peer's direction. A chunk of a stream
  // it does not have, or of another call, does not authenticate and changes
  // nothing. The checks go in one order (R-STR-2, R-STR-3, R-STR-4): a chunk
  // that breaks a rule of its own form (flags, credit without the credit
  // flag, credit that adds nothing or is for a lossy direction) closes the
  // stream; then a repeat or an older number is dropped; then a chunk that
  // skips ahead in an ordered direction, overruns the credit, or raises the
  // unspent credit above its bound closes the stream; "end" closes it;
  // otherwise the chunk is accepted. The mutant stale_first drops a stale
  // chunk before the form checks.
  action recv(p: str, s: int, from: str, k: int, no: int): bool = {
    val x = side.get((p, s))
    val c = chunks.get((from, k, no))
    val authentic = x.open and (k == x.k or MUTANT == "id_only") and (from != p or MUTANT == "no_dir")
    val ordered = x.rm == 1
    val skip = ordered and no > x.high + 1
    val stale = if (ordered) no <= x.high else no <= x.high and MUTANT != "lossy_any"
    val formRule = or { c.kind == 4, c.kind == 2 and ((x.sm == 2 and MUTANT != "lossy_credit") or c.amt < 1), c.kind != 2 and c.amt != 0 }
    val formBad = formRule and not(c.kind != 2 and c.amt != 0 and c.kind != 4 and MUTANT == "amount_unchecked")
    val stateBad = or {
      c.kind == 2 and x.scr + c.amt > MAX_CR,
      c.kind == 1 and ordered and x.rcr < 1 and MUTANT != "no_credit_check",
      skip and MUTANT != "ordered_any",
    }
    val formFirst = formBad and not(stale and MUTANT == "stale_first")
    val closes = formFirst or (not(stale) and stateBad)
    val y0 = { ...x, high: no, idle: false }
    val acc = if (c.kind == 2) { ...y0, scr: x.scr + c.amt }
      else if (ordered and MUTANT == "ordered_replace") { ...y0, rcr: x.rcr - 1, held: 1 }
      else if (ordered) { ...y0, rcr: x.rcr - 1, held: x.held + 1 }
      else { ...y0, held: 1 }
    // the side after the step
    val y = if (not(authentic)) x
      else if (closes) (if (MUTANT == "keep_on_break") x else NOSIDE)
      else if (stale) x
      else if (c.kind == 3) (if (MUTANT == "end_keeps") x else NOSIDE)
      else acc
    val accepted = authentic and not(closes) and not(stale) and c.kind != 3
    val bad = Set()
      .union(if (authentic and (formRule or (not(stale) and stateBad)) and y.open) Set("breakCloses") else Set())
      .union(if (authentic and not(closes) and not(stale) and c.kind == 3 and y.open) Set("endCloses") else Set())
      .union(if (accepted and (k != x.k or from == p)) Set("chunkBinding") else Set())
      .union(if (accepted and ordered and no != x.high + 1) Set("orderedInOrder") else Set())
      .union(if (accepted and not(ordered) and no <= x.high) Set("lossyIncreasing") else Set())
      .union(if (accepted and c.kind == 2 and x.sm == 2) Set("noLossyCredit") else Set())
      .union(if (accepted and c.kind == 1 and ordered and x.rcr < 1) Set("creditRespected") else Set())
      .union(if (accepted and c.kind == 1 and ordered and y.held != x.held + 1) Set("orderedNoLoss") else Set())
    all {
      c.sent, not(halted.get(p)),
      sideStep(side.set((p, s), y), chunks, bad,
        if (not(authentic)) Set()
        else if (closes) Set("ruleClosed")
        else if (stale) Set("dropped")
        else if (c.kind == 3) Set("endClosed")
        else Set("accepted").union(if (c.kind == 1 and not(ordered) and x.held > 0) Set("replaced") else Set())
                            .union(if (c.kind == 2) Set("credited") else Set())),
    }
  }
  // The application takes the data delivered on a stream.
  action take(p: str, s: int): bool = all {
    side.get((p, s)).held > 0,
    sideStep(side.set((p, s), { ...side.get((p, s)), held: side.get((p, s)).held - 1 }), chunks, Set(), Set()),
  }
  // Events that close call streams (R-STR-5): "link down" closes every
  // stream and ends no call in flight; the commander's link may come back
  // without streams (`linkNoStreams`); "reset nonces" at a node closes the streams with no traffic
  // since the previous one and starts a new period for the others. A halt,
  // a root change, the peer ceasing to be valid, and a reboot close every
  // stream of the node and end its calls in flight, which frees the
  // commander's reservations (R-MEM-9, R-MEM-12, R-CALL-8, R-STR-6); a root
  // change leaves the halted state (R-MEM-12), and the target executes no
  // call of the previous generation.
  action linkDown: bool = all {
    ev < MAX_EV,
    val sd = if (MUTANT == "linkdown_keeps") side else TK.mapBy(x => NOSIDE)
    commitCall(sd, res, pend, nextK, calls, done, replies, chunks, lnk, halted, gone, ev + 1,
      if (TK.exists(x => sd.get(x).open)) Set("eventCloses") else Set(), Set("linkDown")),
  }
  action linkNoStreams: bool = all {
    ev < MAX_EV, lnk.get("C"),
    commitCall(TK.mapBy(x => NOSIDE), res, pend, nextK, calls, done, replies, chunks, lnk.set("C", false), halted, gone, ev + 1,
      Set(), Set("linkLost")),
  }
  action reset(p: str): bool = all {
    ev < MAX_EV,
    val sd = TK.mapBy(x => if (x._1 != p) side.get(x)
                           else if (side.get(x).open and side.get(x).idle and MUTANT != "reset_keeps_idle") NOSIDE
                           else if (side.get(x).open and MUTANT == "reset_closes_busy") NOSIDE
                           else if (side.get(x).open) { ...side.get(x), idle: true } else side.get(x))
    commitCall(sd, res, pend, nextK, calls, done, replies, chunks, lnk, halted, gone, ev + 1,
      if (SIDS.exists(s => side.get((p, s)).open and (side.get((p, s)).idle == sd.get((p, s)).open))) Set("resetOnlyIdle") else Set(),
      if (SIDS.exists(s => side.get((p, s)).open and side.get((p, s)).idle)) Set("idleClosed") else Set()),
  }
  action closeAll(p: str, what: str): bool = all {
    ev < MAX_EV,
    val keep = (MUTANT == "halt_keeps" and what == "halt") or (MUTANT == "invalid_keeps" and what == "peerInvalid")
      or (MUTANT == "rc_keeps" and what == "rootChange")
    val sd = TK.mapBy(x => if (x._1 == p and not(keep)) NOSIDE else side.get(x))
    val endCalls = p == "C" and MUTANT != "keep_reserved"
    // the target drops the calls of the previous generation it has not executed
    val voided = if (p == "T" and what == "rootChange") KS.filter(k => calls.get(k).sent and not(done.get(k))) else Set()
    val r2 = if (endCalls) 0 else res
    val pe2 = if (endCalls) KS.mapBy(k => false) else pend
    commitCall(sd, r2, pe2, nextK, calls,
      KS.mapBy(k => done.get(k) or voided.contains(k)), replies, chunks, lnk,
      halted.set(p, if (what == "rootChange") false else halted.get(p) or what == "halt"),
      gone.set(p, gone.get(p) or what == "peerInvalid"), ev + 1,
      Set().union(if (SIDS.exists(s => sd.get((p, s)).open)) Set("eventCloses") else Set())
           .union(if (p == "C" and (r2 != 0 or KS.exists(k => pe2.get(k)))) Set("callsEnd") else Set()),
      Set(what)),
  }

  // ======================================================= live channel stream
  // The source opens a live stream with an opening publication (R-STR-8),
  // once: after a reboot of the source it is over (R-STR-10). The opening
  // publication has depth 1 or more: the core refuses depth 0 with a result
  // code and changes nothing (R-STR-8).
  action liveOpenAt(d: int): bool = all {
    not(lOpen), lNext == 1, not(lMarked), not(lUsed) or MUTANT == "reopen_live", DEPTHS.contains(d),
    if (d == 0 and MUTANT != "open_depth0")
      commitLive2(lOpen, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, lUsed, Set(), Set("openRefusedDepth0"))
    else
      commitLiveOp(true, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, true, { ...NOOP, d: d },
        Set().union(if (lUsed) Set("liveOnce") else Set()).union(if (d == 0) Set("openDepth") else Set()), Set()),
  }
  action liveOpen: bool = liveOpenAt(1)
  // The reader accepts the opening publication, as a new one or, after a
  // start lost its store, as a missing one: only while its number is at or
  // above the floor (R-CH-9). A publication of depth 0 is never retained and
  // its acceptance raises the floor above it (R-CH-10).
  action liveAccept: bool = all {
    lUsed, not(op.ret), not(op.below),
    commitLiveOp(lOpen, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, lUsed,
      if (op.d == 0) { ...op, below: true } else { ...op, ret: true }, Set(), Set("opAccepted")),
  }
  // Newer publications of the channel push the opening publication out of
  // the window: the floor rises above it and it is never accepted again
  // (R-CH-9). A stream the reader holds stays open (R-STR-9).
  action liveLeave: bool = all {
    lUsed, not(op.below),
    commitLiveOp(lOpen, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, lUsed, { ...op, ret: false, below: true },
      Set(), Set("opLeft").union(if (rHold) Set("heldSurvives") else Set())),
  }
  // The source sends a data chunk, or the signed "end" chunk, which ends
  // the stream. When the channel is marked for a new key it ends every live
  // stream of the channel (R-STR-10).
  action liveSend(end: bool): bool = all {
    lOpen, lNext < MAX_NO or (lNext == MAX_NO and end), not(lMarked) or end or MUTANT == "no_end_on_mark",
    commitLive(not(end), lNext + 1, lMarked, lSent.set(lNext, if (end) 2 else 1), lAfter.set(lNext, lMarked), rHold, rHigh,
      rHeld, rGot, if (lMarked and not(end)) Set("endOnMark") else Set(), Set()),
  }
  // Setting the mark ends every live stream of the channel in the same
  // event, with the signed "end" chunk (R-CH-5, R-STR-10); the last number
  // is kept free for it.
  action liveMark: bool = all {
    not(lMarked),
    if (lOpen and MUTANT != "no_end_on_mark")
      commitLive(false, lNext + 1, true, lSent.set(lNext, 2), lAfter.set(lNext, true), rHold, rHigh, rHeld, rGot, Set(),
        Set("marked"))
    else commitLive(lOpen, lNext, true, lSent, lAfter, rHold, rHigh, rHeld, rGot, Set(), Set("marked")),
  }
  // A reboot of the source loses the private stream key: the stream ends.
  action liveSrcReboot: bool = all {
    lOpen,
    commitLive(false, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, Set(), Set()),
  }
  // The reader's application takes the stream named in the opening
  // publication it retains, when a link to the source or a relay carries
  // streams (R-STR-9). Taking is an act of the application, never a
  // reaction of the core; a stream may be taken again after any close,
  // "end" included, since closing discards all of its state, as long as the
  // opening publication is retained. The mutant take_unretained takes it
  // after the publication left the window.
  action liveTake(streamsLink: bool): bool = all {
    not(rHold), lNext > 1 or lOpen, streamsLink, op.ret or (MUTANT == "take_unretained" and lUsed),
    commitLive(lOpen, lNext, lMarked, lSent, lAfter, true, rHigh, 0, rGot,
      if (op.ret) Set() else Set("takeRetained"), Set()),
  }
  // A chunk reaches the reader: genuine or made up by a relay or the
  // network. It accepts only a genuine chunk with a number above the highest
  // accepted, from a valid source; a newer accepted chunk replaces the one
  // not taken; "end" closes the stream (R-STR-9, R-STR-10, R-STR-11).
  action liveRecv(no: int, genuine: bool, srcValid: bool): bool = all {
    rHold, NOS.contains(no), genuine implies lSent.get(no) != 0,
    val okSig = (genuine or MUTANT == "live_no_verify") and (srcValid or MUTANT == "live_any_source")
    val fresh = no > rHigh or MUTANT == "live_stale"
    val bad = Set()
      .union(if (not(genuine)) Set("liveGenuine") else Set())
      .union(if (not(srcValid)) Set("liveFromValid") else Set())
      .union(if (no <= rHigh) Set("liveNewer") else Set())
    if (not(okSig) or not(fresh))
      commitLive(lOpen, lNext, lMarked, lSent, lAfter, rHold, rHigh, rHeld, rGot, Set(), Set())
    else if (genuine and lSent.get(no) == 2) {
      // "end" closes the stream at the reader (R-STR-10)
      val keepIt = MUTANT == "live_end_keeps"
      commitLive2(lOpen, lNext, lMarked, lSent, lAfter, keepIt, if (keepIt) no else 0, 0, rGot, lUsed,
        bad.union(if (keepIt) Set("liveEndCloses") else Set()), Set("liveEnded"))
    }
    else
      commitLive(lOpen, lNext, lMarked, lSent, lAfter, rHold, no, no, rGot.set(no, true), bad,
        Set("liveAccepted").union(if (rHeld != 0) Set("liveReplaced") else Set())
          // a chunk accepted before the stream was taken anew (N13)
          .union(if (rGot.get(no)) Set("liveRedelivered") else Set())),
  }
  action liveRead: bool = all {
    rHeld != 0,
    commitLive(lOpen, lNext, lMarked, lSent, lAfter, rHold, rHigh, 0, rGot, Set(), Set()),
  }
  // The reader closes the stream: a grant of a higher generation, the
  // source no longer valid, its own passport without the read right,
  // unsubscribe or release, a halt, a root change (R-STR-10, R-CH-13,
  // R-MEM-12). It
  // keeps live stream state only while it holds the stream (R-STR-9).
  action liveClose: bool = all {
    rHold,
    commitLive(lOpen, lNext, lMarked, lSent, lAfter, false, if (MUTANT == "close_keeps_high") rHigh else 0, 0, rGot, Set(), Set()),
  }
  // A reboot of the reader: no live stream state survives it (R-CORE-6,
  // Table 12.1).
  action liveRdReboot: bool = all {
    rHold or rHigh != 0 or op.ret,
    commitLiveOp(lOpen, lNext, lMarked, lSent, lAfter, false, if (MUTANT == "close_keeps_high") rHigh else 0, 0, rGot, lUsed,
      { ...op, ret: false }, Set(), Set("liveRdReboot")),
  }

  // ===================================================== stored channel stream
  // The source makes the chunks first, then publishes the opening
  // publication with the count, at depth 1 or more; a publication with a
  // count and depth 0 is rejected by every holder (R-STR-12).
  action makeChunk(n: int): bool = all {
    not(sPub), not(sHas.get(n)),
    commitStored(sPub, sHas.set(n, true), hPub, hHas, hReq, served, fReq, fGot, fNext, fOn, Set(), Set()),
  }
  action publish: bool = all {
    not(sPub), CHS.forall(n => sHas.get(n)),
    commitStored(true, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, fOn, Set(), Set()),
  }
  // The relay accepts the opening publication on the source's link, only
  // if that link carries streams; a header with a count and depth 0 is
  // rejected (R-STR-12).
  action relayAccept(depth: int, srcStreams: bool): bool = all {
    sPub, not(hPub), depth >= 0, depth <= 2,
    if ((depth == 0 and MUTANT != "accept_depth0") or (not(srcStreams) and MUTANT != "store_without_streams"))
      commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, fOn, Set(), Set())
    else
      commitStored(sPub, sHas, true, hHas, hReq, served, fReq, fGot, fNext, fOn,
        Set().union(if (depth == 0) Set("depthNonZero") else Set()).union(if (not(srcStreams)) Set("storedFromStreams") else Set()),
        Set()),
  }
  // The relay asks a holder for a chunk it lacks, and stores only a chunk
  // that answers its request, on a link to any holder (the source or
  // another relay), signed under the stream key (R-REL-2, R-STR-12). A
  // holder answers a ChunkGet only after the hello, over a link with
  // streams, to a device it serves the publication or to a valid member
  // with the relay right (R-STR-12, R-REL-5, R-REL-12): `hello`, `sl` and
  // `right` describe the answering holder's link and the requester; the
  // mutant answer_unchecked answers without these checks.
  action relayAsk(n: int): bool = all {
    hPub, not(hHas.get(n)),
    commitStored(sPub, sHas, hPub, hHas, hReq.set(n, true), served, fReq, fGot, fNext, fOn, Set(), Set()),
  }
  def holderAnswers(hello: bool, sl: bool, toWhom: bool): bool = (hello and sl and toWhom) or MUTANT == "answer_unchecked"
  def answerBad(genuine: bool, hello: bool, sl: bool, toWhom: bool): Set[str] =
    if (genuine and not(hello and sl and toWhom)) Set("chunkGetChecked") else Set()
  action relayGet(n: int, genuine: bool, hello: bool, sl: bool, right: bool): bool = all {
    hPub, genuine implies (sHas.get(n) and holderAnswers(hello, sl, right)),
    if ((hReq.get(n) or MUTANT == "relay_unrequested") and (genuine or MUTANT == "relay_no_verify"))
      commitStored(sPub, sHas, hPub, hHas.set(n, true), hReq.set(n, false), served, fReq, fGot, fNext, fOn,
        Set().union(if (not(hReq.get(n)) or not(genuine)) Set("relayStoresVerified") else Set())
             .union(answerBad(genuine, hello, sl, right)), Set())
    else commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, fOn, Set(), Set()),
  }
  // The relay serves the opening publication only when it holds every chunk.
  action relayServe: bool = all {
    hPub, CHS.forall(n => hHas.get(n)) or MUTANT == "serve_incomplete",
    commitStored(sPub, sHas, hPub, hHas, hReq, true, fReq, fGot, fNext, fOn,
      if (CHS.exists(n => not(hHas.get(n)))) Set("servedComplete") else Set(), Set("relayServed")),
  }
  // The publication leaves the relay's window: its chunks go with it
  // (R-CH-11).
  action relayDrop: bool = all {
    hPub,
    commitStored(sPub, sHas, false, if (MUTANT == "keep_chunks") hHas else CHS.mapBy(n => false), CHS.mapBy(n => false), served,
      fReq, fGot, fNext, fOn, Set(), Set()),
  }
  // The reader fetches: it requests chunks within its window, accepts only
  // a requested chunk with a number not above the count and signed under
  // the stream key, and delivers them in order; the fetch ends when the
  // range is delivered or for the other reasons of R-STR-12.
  action fetchStart: bool = all {
    served, not(fOn), fNext == 1,
    commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, true, Set(), Set()),
  }
  action fetchAsk(n: int): bool = all {
    fOn, n >= fNext, not(fReq.get(n)), not(fGot.get(n)),
    n < fNext + WIN or MUTANT == "no_window",
    commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq.set(n, true), fGot, fNext, fOn,
      if (n >= fNext + WIN) Set("windowBound") else Set(), Set()),
  }
  action fetchGet(n: int, genuine: bool, hello: bool, sl: bool): bool = all {
    fOn, genuine implies ((hHas.get(n) or sHas.get(n)) and holderAnswers(hello, sl, served)),
    if ((fReq.get(n) or MUTANT == "accept_unrequested") and (genuine or MUTANT == "fetch_no_verify"))
      commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq.set(n, false), fGot.set(n, true), fNext, fOn,
        Set().union(if (not(fReq.get(n)) or not(genuine)) Set("fetchVerified") else Set())
             .union(answerBad(genuine, hello, sl, served)), Set("fetched"))
    else commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, fOn, Set(), Set()),
  }
  // The reader delivers accepted chunks in number order; the mutant
  // deliver_any delivers a later one first.
  action fetchDeliver(n: int): bool = all {
    fOn, fNext <= CNT, fGot.get(n), n == fNext or MUTANT == "deliver_any",
    val fn = if (n == fNext) fNext + 1 else fNext
    commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq, fGot.set(n, false), fn, fn <= CNT,
      if (n != fNext) Set("fetchOrdered") else Set(), if (fn > CNT) Set("fetchDone") else Set()),
  }
  // A fetch belongs to no link and no holder (R-STR-12). It ends early when
  // the application cancels it, the source is no longer valid, the bus
  // halts, or the opening publication is no longer retained.
  action fetchEnd: bool = all {
    fOn,
    commitStored(sPub, sHas, hPub, hHas, hReq, served, CHS.mapBy(n => false), CHS.mapBy(n => false), fNext, false, Set(),
      Set("fetchEnded")),
  }
  // A link to a holder goes down, or the holder is no longer valid: only the
  // requests sent to it end, and the reader asks again on a link with
  // streams to a holder; with none left, the application is told as a hint.
  // A holder that answers NotFound for a chunk ends only that request, and
  // the application is told as a hint (R-STR-12, R-JOIN-10). The mutant
  // notfound_ends ends the fetch.
  action fetchLost(n: int, notFound: bool): bool = all {
    fOn, fReq.get(n),
    val ends = notFound and MUTANT == "notfound_ends"
    commitStored(sPub, sHas, hPub, hHas, hReq, served, fReq.set(n, false), if (ends) CHS.mapBy(c => false) else fGot, fNext,
      not(ends), if (ends) Set("hintOnly") else Set(), if (notFound) Set("notFoundHint") else Set("requestLost")),
  }

  // ---------------------------------------------------------------------- step
  action stepCall = {
    nondet mc = MODES.oneOf()
    nondet mt = MODES.oneOf()
    nondet cc = CRS1.oneOf()
    cmdCall(mc, mt, cc)
  }
  action stepTgt = { nondet k = KS.oneOf() nondet s = SIDS.oneOf() nondet tc = CRS1.oneOf() tgtCall(k, s, tc) }
  action stepReply = nondet k = KS.oneOf() cmdReply(k)
  action stepEnd = nondet k = KS.oneOf() cmdEnd(k)
  action stepSend = {
    nondet p = PARTIES.oneOf()
    nondet s = SIDS.oneOf()
    nondet kind = 1.to(3).oneOf()
    nondet amt = 1.to(MAX_CR).oneOf()
    send(p, s, kind, amt)
  }
  action stepFaulty = {
    nondet s = SIDS.oneOf()
    nondet kind = KINDS.oneOf()
    nondet amt = CRS.oneOf()
    nondet no = NOS.oneOf()
    faulty(s, kind, amt, no)
  }
  action stepRecv = {
    nondet p = PARTIES.oneOf()
    nondet s = SIDS.oneOf()
    nondet from = PARTIES.oneOf()
    nondet k = KS.oneOf()
    nondet no = NOS.oneOf()
    recv(p, s, from, k, no)
  }
  action stepTake = { nondet p = PARTIES.oneOf() nondet s = SIDS.oneOf() take(p, s) }
  action stepLinkDown = any { linkDown, linkNoStreams }
  action stepReset = nondet p = PARTIES.oneOf() reset(p)
  action stepClose = {
    nondet p = PARTIES.oneOf()
    nondet what = Set("halt", "rootChange", "peerInvalid", "reboot").oneOf()
    closeAll(p, what)
  }
  action stepLiveOpen = any { nondet d = DEPTHS.oneOf() liveOpenAt(d), liveAccept, liveLeave }
  action stepLiveSend = nondet e = Set(false, true).oneOf() liveSend(e)
  action stepLiveMark = liveMark
  action stepLiveSrcReboot = liveSrcReboot
  action stepLiveTake = nondet b = Set(false, true).oneOf() liveTake(b)
  action stepLiveRecv = {
    nondet no = NOS.oneOf()
    nondet g = Set(false, true).oneOf()
    nondet v = Set(false, true).oneOf()
    liveRecv(no, g, v)
  }
  action stepLiveRead = liveRead
  action stepLiveClose = any { liveClose, liveRdReboot }
  action stepMakeChunk = nondet n = CHS.oneOf() makeChunk(n)
  action stepPublish = publish
  action stepRelayAccept = { nondet d = 0.to(2).oneOf() nondet b = Set(false, true).oneOf() relayAccept(d, b) }
  action stepRelayAsk = nondet n = CHS.oneOf() relayAsk(n)
  action stepRelayGet = {
    nondet n = CHS.oneOf() nondet g = Set(false, true).oneOf() nondet h = Set(false, true).oneOf()
    nondet sl = Set(false, true).oneOf() nondet r = Set(false, true).oneOf()
    relayGet(n, g, h, sl, r)
  }
  action stepRelayServe = relayServe
  action stepRelayDrop = relayDrop
  action stepFetchStart = fetchStart
  action stepFetchAsk = nondet n = CHS.oneOf() fetchAsk(n)
  action stepFetchGet = {
    nondet n = CHS.oneOf() nondet g = Set(false, true).oneOf() nondet h = Set(false, true).oneOf()
    nondet sl = Set(false, true).oneOf()
    fetchGet(n, g, h, sl)
  }
  action stepFetchDeliver = nondet n = CHS.oneOf() fetchDeliver(n)
  action stepFetchEnd = any { fetchEnd, { nondet n = CHS.oneOf() nondet nf = Set(false, true).oneOf() fetchLost(n, nf) } }
  action step = any {
    stepCall, stepTgt, stepReply, stepEnd, stepSend, stepFaulty, stepRecv, stepTake, stepLinkDown, stepReset, stepClose,
    stepLiveOpen, stepLiveSend, stepLiveMark, stepLiveSrcReboot, stepLiveTake, stepLiveRecv, stepLiveRead, stepLiveClose,
    stepMakeChunk, stepPublish, stepRelayAccept, stepRelayAsk, stepRelayGet, stepRelayServe, stepRelayDrop,
    stepFetchStart, stepFetchAsk, stepFetchGet, stepFetchDeliver, stepFetchEnd,
  }

  // ---------------------------------------------------------------- invariants
  // R-STR-6: open streams and the commander's reservations stay within the
  // limit, and opening beyond it closes no stream.
  val withinLimit = res + openCount("C") <= MAX_ST and openCount("T") <= MAX_ST
  val openKeepsStreams = not(broken.contains("openKeepsStreams"))
  // R-STR-7: each end of a call stream opens only while its own link
  // carries streams.
  val streamsCarried = not(broken.contains("streamsCarried"))
  // R-STR-1, R-STR-2, R-STR-3: an accepted chunk belongs to the stream's
  // call and comes from the peer;
  // ordered accepts only the next number, lossy only a higher one.
  val chunkBinding = not(broken.contains("chunkBinding"))
  val orderedInOrder = not(broken.contains("orderedInOrder"))
  val lossyIncreasing = not(broken.contains("lossyIncreasing"))
  // R-STR-3, R-STR-4: no credit for a lossy direction; an honest sender
  // sends and a recipient accepts ordered data only within the credit
  // granted, and an authenticated chunk that breaks a
  // rule closes the stream.
  val noLossyCredit = not(broken.contains("noLossyCredit"))
  val creditRespected = not(broken.contains("creditRespected"))
  val breakCloses = not(broken.contains("breakCloses"))
  // R-STR-2, R-STR-5: "end" closes the stream; an honest sender keeps the
  // last number for "end".
  val endCloses = not(broken.contains("endCloses"))
  val lastForEnd = not(broken.contains("lastForEnd"))
  // Ordered data accepted is kept until the application takes it.
  val orderedNoLoss = not(broken.contains("orderedNoLoss"))
  // R-STR-5: "reset nonces" closes exactly the streams idle since the
  // previous one; a halted node has no open stream.
  val resetOnlyIdle = not(broken.contains("resetOnlyIdle"))
  // R-STR-5: link down, a halt, a root change, an invalid peer and a reboot
  // leave no stream of the node open; a halt, a root change, an invalid peer
  // and a reboot also end the commander's calls in flight and free their
  // places (R-CALL-8, R-STR-6); link down ends no call.
  val eventCloses = not(broken.contains("eventCloses"))
  val callsEnd = not(broken.contains("callsEnd"))
  // R-STR-2, R-KEY-9: an honest sender never uses a chunk number twice in a
  // direction of a call, so the cipher nonce never repeats.
  val chunkNumbersUnique = not(broken.contains("chunkNumbersUnique"))
  val haltCloses = PARTIES.forall(p => halted.get(p) implies SIDS.forall(s => not(side.get((p, s)).open)))
  // R-STR-5: a node that knows its peer is no longer valid has no open
  // stream with it.
  val invalidCloses = PARTIES.forall(p => gone.get(p) implies SIDS.forall(s => not(side.get((p, s)).open)))
  // An ordered direction holds no more than its recipient granted: what
  // waits for the application and what the sender may still send fit in the
  // buffer the credit stands for.
  val bufferBound = TK.forall(x => side.get(x).rm == 1 implies side.get(x).held + side.get(x).rcr <= MAX_CR)
  // R-STR-10: no data chunk of a live stream is sent after the channel is
  // marked, so a removed reader reads nothing sent after its removal.
  val endOnMark = not(broken.contains("endOnMark")) and NOS.forall(n => (lAfter.get(n) and lSent.get(n) == 1) implies false)
                  and (lMarked implies not(lOpen))
  // R-STR-10: a reader that accepts "end" no longer holds the stream; the
  // source opens its live stream once.
  val liveEndCloses = not(broken.contains("liveEndCloses"))
  val liveOnce = not(broken.contains("liveOnce"))
  // R-STR-8: a live stream is opened only with depth 1 or more. R-STR-9: the
  // reader takes a stream only while it retains its opening publication.
  val openDepth = not(broken.contains("openDepth"))
  val takeRetained = not(broken.contains("takeRetained"))
  // R-STR-9, R-CORE-6: a reader keeps live stream state only while it holds
  // the stream.
  val liveForgets = not(rHold) implies (rHigh == 0 and rHeld == 0)
  // R-STR-9, R-STR-11: the reader accepts only genuine live chunks from a
  // valid source.
  val liveGenuine = not(broken.contains("liveGenuine"))
  val liveFromValid = not(broken.contains("liveFromValid"))
  val liveNewer = not(broken.contains("liveNewer"))
  // R-STR-12: a holder rejects a count with depth 0, the relay stores only
  // requested and verified chunks and serves the opening publication only
  // complete, and its chunks go with the publication; the reader accepts
  // only requested and verified chunks, within its window.
  val depthNonZero = not(broken.contains("depthNonZero"))
  val storedFromStreams = not(broken.contains("storedFromStreams"))
  val relayStoresVerified = not(broken.contains("relayStoresVerified"))
  val servedComplete = not(broken.contains("servedComplete"))
  val chunksWithPub = not(hPub) implies CHS.forall(n => not(hHas.get(n)))
  val fetchVerified = not(broken.contains("fetchVerified"))
  // R-STR-12, R-REL-5, R-REL-12: a holder answers a ChunkGet only after the
  // hello, over a link with streams, to a device it serves the publication
  // or to a valid member with the relay right.
  val chunkGetChecked = not(broken.contains("chunkGetChecked"))
  val windowBound = not(broken.contains("windowBound"))
  // R-STR-12: the reader delivers chunks in number order; NotFound and a
  // lost link end only a request, never the fetch.
  val fetchOrdered = not(broken.contains("fetchOrdered"))
  val hintOnly = not(broken.contains("hintOnly"))

  val safety = and {
    withinLimit, openKeepsStreams, streamsCarried, chunkBinding, orderedInOrder, lossyIncreasing, noLossyCredit,
    creditRespected, breakCloses, endCloses, lastForEnd, orderedNoLoss, bufferBound, resetOnlyIdle, eventCloses, callsEnd,
    haltCloses, invalidCloses, chunkNumbersUnique, endOnMark, liveEndCloses, liveOnce, openDepth, takeRetained, liveForgets, liveGenuine,
    liveFromValid, liveNewer, depthNonZero, storedFromStreams, relayStoresVerified, servedComplete, chunksWithPub, fetchVerified,
    windowBound, fetchOrdered, hintOnly, chunkGetChecked,
  }

  // ------------------------------------------------- non-vacuity witnesses
  val witnessOpened = not(seen.contains("opened"))
  val witnessTooMany = not(seen.contains("tooMany"))
  val witnessNotCarried = not(seen.contains("notCarried"))
  val witnessRefusedNoStreams = not(seen.contains("refusedNoStreams"))
  val witnessRefusedLimit = not(seen.contains("refusedLimit"))
  val witnessCredited = not(seen.contains("credited"))
  val witnessReplaced = not(seen.contains("replaced"))
  val witnessRuleClosed = not(seen.contains("ruleClosed"))
  val witnessEndClosed = not(seen.contains("endClosed"))
  val witnessIdleClosed = not(seen.contains("idleClosed"))
  val witnessLiveReplaced = not(seen.contains("liveReplaced"))
  val witnessLiveEnded = not(seen.contains("liveEnded"))
  val witnessFetchDone = not(seen.contains("fetchDone"))
  val witnessRelayServed = not(seen.contains("relayServed"))
  val witnessCallEnded = not(seen.contains("callEnded"))
  val witnessSidClash = not(seen.contains("sidClash"))
  val witnessReplyNoStreams = not(seen.contains("replyNoStreams"))
  val witnessNotFoundHint = not(seen.contains("notFoundHint"))
  val witnessRequestLost = not(seen.contains("requestLost"))
  val witnessLiveRdReboot = not(seen.contains("liveRdReboot"))
  val witnessLiveRedelivered = not(seen.contains("liveRedelivered"))
  val witnessOpenRefusedDepth0 = not(seen.contains("openRefusedDepth0"))
  val witnessHeldSurvives = not(seen.contains("heldSurvives"))
}
