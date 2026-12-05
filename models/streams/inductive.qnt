// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Inductive invariant of the streams model (R-VER-3). Apalache proves three
// facts, each for all reachable states and not only up to a bound:
//   1. init implies IndInv               (--init=modelInit --invariant=IndInv, 0 steps)
//   2. IndInv and one step imply IndInv   (--init=indInit --invariant=IndInv, 1 step)
//   3. IndInv implies safety              (--init=indInit --invariant=modelSafety, 0 steps)
// with --step=modelStep, or branch by branch (run-inductive -Split), and
//   4. IndInv implies Progress (A10)      (--init=indInit --invariant=Progress, 0 steps)
// indInit builds an arbitrary state of the bounded types that satisfies
// IndInv, so fact 2 starts from every state of IndInv, reachable or not.
module inductive {
  const I_MAX_ST: int
  const I_MAX_CALLS: int
  const I_MAX_NO: int
  const I_MAX_CR: int
  const I_MAX_EV: int
  const I_CNT: int
  const I_WIN: int
  const I_MUTANT: str
  import streams(MAX_ST = I_MAX_ST, MAX_CALLS = I_MAX_CALLS, MAX_NO = I_MAX_NO, MAX_CR = I_MAX_CR, MAX_EV = I_MAX_EV,
                 CNT = I_CNT, WIN = I_WIN, MUTANT = I_MUTANT).* from "./streams"

  val NEXTS = 1.to(MAX_NO + 1)
  val CALLS0 = 1.to(MAX_CALLS + 1)
  val FNEXTS = 1.to(CNT + 1)
  val TAGS = Set("refusedNoStreams", "refusedLimit", "notCarried", "tooMany", "opened", "sidClash", "callEnded", "dropped", "ruleClosed",
                 "endClosed", "accepted", "replaced", "credited", "linkDown", "idleClosed", "halt", "rootChange",
                 "peerInvalid", "reboot", "marked", "liveEnded", "liveAccepted", "liveReplaced", "relayServed", "fetched",
                 "fetchDone", "fetchEnded", "linkLost", "replyNoStreams", "liveRdReboot", "notFoundHint", "requestLost",
                 "liveRedelivered", "openRefusedDepth0", "opAccepted", "opLeft", "heldSurvives")

  // A side of a call stream: closed is the empty side; an open one has its
  // fields in range, and in an ordered receive direction what waits for the
  // application and what the sender may still send fit in the credit.
  pure def sideOk(x: Side): bool =
    if (not(x.open)) x == NOSIDE
    else and {
      KS.contains(x.k), MODES.contains(x.sm), MODES.contains(x.rm), NEXTS.contains(x.next), NOS0.contains(x.high),
      CRS.contains(x.scr), CRS.contains(x.rcr), CRS.contains(x.held),
      x.sm == 2 implies x.scr == 0, x.rm == 2 implies (x.rcr == 0 and x.held <= 1),
      x.rm == 1 implies x.held + x.rcr <= MAX_CR,
    }

  pure def chunkOk(c: Chunk): bool = if (c.sent) (KINDS.contains(c.kind) and CRS.contains(c.amt)) else c == NOCHUNK

  def indInvOf(sd: (str, int) -> Side, r: int, pe: int -> bool, nk: int, ca: int -> CallR, dn: int -> bool,
               re: int -> ReplyR, ch: (str, int, int) -> Chunk, l: str -> bool, h: str -> bool, g: str -> bool, e: int,
               lo: bool, ln: int, lm: bool, ls: int -> int, la: int -> bool, rh: bool, rhi: int, rhe: int,
               rg: int -> bool, lu: bool, o: Op, sp: bool, sh: int -> bool, hp: bool, hh: int -> bool, hr: int -> bool, sv: bool,
               fr: int -> bool, fg: int -> bool, fn: int, fo: bool, b: Set[str], sn: Set[str]): bool = and {
    // call streams: types
    TK.forall(x => sideOk(sd.get(x))),
    CALLS0.contains(nk), 0 <= e, e <= MAX_EV,
    KS.forall(k => if (ca.get(k).sent) (k < nk and MODES.contains(ca.get(k).mc) and MODES.contains(ca.get(k).mt)
                                        and CRS.contains(ca.get(k).cc) and (if (ca.get(k).mt == 2) ca.get(k).cc == 0 else ca.get(k).cc >= 1))
                   else (ca.get(k) == NOCALL and not(dn.get(k)))),
    KS.forall(k => re.get(k).code == 0 implies re.get(k) == NOREPLY),
    KS.forall(k => re.get(k).code != 0 implies (dn.get(k) and Set(1, 2, 3).contains(re.get(k).code))),
    KS.forall(k => re.get(k).code == 1 implies (SIDS.contains(re.get(k).sid) and CRS.contains(re.get(k).tc)
                                                and (if (ca.get(k).mc == 2) re.get(k).tc == 0 else re.get(k).tc >= 1))),
    CK.forall(x => chunkOk(ch.get(x))),
    // R-STR-6: the commander reserves one place per call awaiting its reply
    KS.forall(k => pe.get(k) implies ca.get(k).sent),
    r == KS.filter(k => pe.get(k)).size(),
    r + SIDS.filter(s => sd.get(("C", s)).open).size() <= MAX_ST,
    // R-STR-7: the commander's side is open only while its link carries streams
    SIDS.forall(s => sd.get(("C", s)).open implies l.get("C")),
    // a target side belongs to a call it executed and opened, in the modes
    // of the call; a commander side to a call whose reply opened it
    SIDS.forall(s => sd.get(("T", s)).open implies {
      val x = sd.get(("T", s))
      and { ca.get(x.k).sent, re.get(x.k).code == 1, re.get(x.k).sid == s, x.sm == ca.get(x.k).mt, x.rm == ca.get(x.k).mc }
    }),
    SIDS.forall(s => sd.get(("C", s)).open implies {
      val x = sd.get(("C", s))
      and { ca.get(x.k).sent, re.get(x.k).code == 1, re.get(x.k).sid == s, not(pe.get(x.k)), x.sm == ca.get(x.k).mc,
            x.rm == ca.get(x.k).mt }
    }),
    // R-STR-5: a halted node has no open stream
    PARTIES.forall(p => (h.get(p) or g.get(p)) implies SIDS.forall(s => not(sd.get((p, s)).open))),
    // R-STR-2: an open side's next number is free in its direction, and a
    // side that is still to open finds its direction unused
    KS.forall(k => not(dn.get(k)) implies NOS.forall(n => not(ch.get(("T", k, n)).sent))),
    KS.forall(k => (pe.get(k) or not(ca.get(k).sent)) implies NOS.forall(n => not(ch.get(("C", k, n)).sent))),
    TK.forall(x => sd.get(x).open implies NOS.forall(n => n >= sd.get(x).next implies not(ch.get((x._1, sd.get(x).k, n)).sent))),
    // live channel stream: types; no data chunk is sent after the mark
    NEXTS.contains(ln), NOS0.contains(rhi), NOS0.contains(rhe), lo implies ln <= MAX_NO,
    (lo or ln > 1) implies lu, lm implies not(lo), not(rh) implies (rhi == 0 and rhe == 0),
    // the live opening publication: depth 1 once opened, retained only if
    // opened and not below the floor
    if (lu) o.d == 1 else o == NOOP, o.ret implies not(o.below),
    NOS.forall(n => Set(0, 1, 2).contains(ls.get(n)) and ((la.get(n) and ls.get(n) != 0) implies (lm and ls.get(n) == 2))),
    // stored channel stream: the relay's chunks go with the publication
    FNEXTS.contains(fn),
    not(hp) implies CHS.forall(n => not(hh.get(n)) and not(hr.get(n))),
    // monitors
    b == Set(), sn.subseteq(TAGS),
  }
  val IndInv = indInvOf(side, res, pend, nextK, calls, done, replies, chunks, lnk, halted, gone, ev, lOpen, lNext, lMarked, lSent,
                        lAfter, rHold, rHigh, rHeld, rGot, lUsed, op, sPub, sHas, hPub, hHas, hReq, served, fReq, fGot, fNext, fOn,
                        broken, seen)

  action modelInit = init
  action modelStep = step
  val modelSafety = safety

  action ind_stepCall = stepCall
  action ind_stepTgt = stepTgt
  action ind_stepReply = stepReply
  action ind_stepEnd = stepEnd
  action ind_stepSend = stepSend
  action ind_stepFaulty = stepFaulty
  action ind_stepRecv = stepRecv
  action ind_stepTake = stepTake
  action ind_stepLinkDown = stepLinkDown
  action ind_stepReset = stepReset
  action ind_stepClose = stepClose
  action ind_stepLive = any { stepLiveOpen, stepLiveSend, stepLiveMark, stepLiveSrcReboot, stepLiveTake, stepLiveRecv,
                              stepLiveRead, stepLiveClose }
  action ind_stepStored = any { stepMakeChunk, stepPublish, stepRelayAccept, stepRelayAsk, stepRelayGet, stepRelayServe,
                                stepRelayDrop }
  action ind_stepFetch = any { stepFetchStart, stepFetchAsk, stepFetchGet, stepFetchDeliver, stepFetchEnd }

  // A10 for call streams: a commander that has no call awaiting its reply
  // and fewer open streams than the limit, on a link with streams, gets a
  // place for a call that requests a stream; no reservation leaks.
  val Progress =
    (not(halted.get("C")) and not(gone.get("C")) and lnk.get("C") and KS.forall(k => not(pend.get(k)))
     and SIDS.filter(s => side.get(("C", s)).open).size() < MAX_ST) implies placeFree

  // ------------------------------------------- an arbitrary state of IndInv
  action indInit = {
    nondet sOpen = setOfMaps(TK, Set(false, true)).oneOf()
    nondet sK = setOfMaps(TK, KS).oneOf()
    nondet sSm = setOfMaps(TK, MODES).oneOf()
    nondet sRm = setOfMaps(TK, MODES).oneOf()
    nondet sNext = setOfMaps(TK, NEXTS).oneOf()
    nondet sHigh = setOfMaps(TK, NOS0).oneOf()
    nondet sScr = setOfMaps(TK, CRS).oneOf()
    nondet sRcr = setOfMaps(TK, CRS).oneOf()
    nondet sHeld = setOfMaps(TK, CRS).oneOf()
    nondet sIdle = setOfMaps(TK, Set(false, true)).oneOf()
    val sd = TK.mapBy(x => if (not(sOpen.get(x))) NOSIDE
      else { open: true, k: sK.get(x), sm: sSm.get(x), rm: sRm.get(x), next: sNext.get(x), high: sHigh.get(x),
             scr: sScr.get(x), rcr: sRcr.get(x), held: sHeld.get(x), idle: sIdle.get(x) })
    nondet r = 0.to(MAX_CALLS).oneOf()
    nondet pe = setOfMaps(KS, Set(false, true)).oneOf()
    nondet nk = CALLS0.oneOf()
    nondet cSent = setOfMaps(KS, Set(false, true)).oneOf()
    nondet cMc = setOfMaps(KS, MODES).oneOf()
    nondet cMt = setOfMaps(KS, MODES).oneOf()
    nondet cCc = setOfMaps(KS, CRS).oneOf()
    val ca = KS.mapBy(k => if (cSent.get(k)) { sent: true, mc: cMc.get(k), mt: cMt.get(k), cc: cCc.get(k) } else NOCALL)
    nondet dn = setOfMaps(KS, Set(false, true)).oneOf()
    nondet rCode = setOfMaps(KS, 0.to(3)).oneOf()
    nondet rSid = setOfMaps(KS, SIDS).oneOf()
    nondet rTc = setOfMaps(KS, CRS).oneOf()
    val re = KS.mapBy(k => if (rCode.get(k) == 0) NOREPLY
      else { code: rCode.get(k), sid: if (rCode.get(k) == 1) rSid.get(k) else 0, tc: if (rCode.get(k) == 1) rTc.get(k) else 0 })
    nondet chSent = setOfMaps(CK, Set(false, true)).oneOf()
    nondet chKind = setOfMaps(CK, KINDS).oneOf()
    nondet chAmt = setOfMaps(CK, CRS).oneOf()
    val ch = CK.mapBy(x => if (chSent.get(x)) { sent: true, kind: chKind.get(x), amt: chAmt.get(x) } else NOCHUNK)
    nondet l = setOfMaps(PARTIES, Set(false, true)).oneOf()
    nondet h = setOfMaps(PARTIES, Set(false, true)).oneOf()
    nondet g = setOfMaps(PARTIES, Set(false, true)).oneOf()
    nondet e = 0.to(MAX_EV).oneOf()
    nondet lo = Set(false, true).oneOf()
    nondet ln = NEXTS.oneOf()
    nondet lm = Set(false, true).oneOf()
    nondet ls = setOfMaps(NOS, 0.to(2)).oneOf()
    nondet la = setOfMaps(NOS, Set(false, true)).oneOf()
    nondet rh = Set(false, true).oneOf()
    nondet rhi = NOS0.oneOf()
    nondet rhe = NOS0.oneOf()
    nondet rg = setOfMaps(NOS, Set(false, true)).oneOf()
    nondet lu = Set(false, true).oneOf()
    nondet od = DEPTHS.oneOf()
    nondet ort = Set(false, true).oneOf()
    nondet obl = Set(false, true).oneOf()
    val o = { d: od, ret: ort, below: obl }
    nondet sp = Set(false, true).oneOf()
    nondet sh = setOfMaps(CHS, Set(false, true)).oneOf()
    nondet hp = Set(false, true).oneOf()
    nondet hh = setOfMaps(CHS, Set(false, true)).oneOf()
    nondet hr = setOfMaps(CHS, Set(false, true)).oneOf()
    nondet sv = Set(false, true).oneOf()
    nondet fr = setOfMaps(CHS, Set(false, true)).oneOf()
    nondet fg = setOfMaps(CHS, Set(false, true)).oneOf()
    nondet fn = FNEXTS.oneOf()
    nondet fo = Set(false, true).oneOf()
    nondet sn = TAGS.powerset().oneOf()
    all {
      indInvOf(sd, r, pe, nk, ca, dn, re, ch, l, h, g, e, lo, ln, lm, ls, la, rh, rhi, rhe, rg, lu, o, sp, sh, hp, hh, hr, sv, fr, fg,
               fn, fo, Set(), sn),
      side' = sd, res' = r, pend' = pe, nextK' = nk, calls' = ca, done' = dn, replies' = re, chunks' = ch, lnk' = l,
      halted' = h, gone' = g, ev' = e, lOpen' = lo, lNext' = ln, lMarked' = lm, lSent' = ls, lAfter' = la, rHold' = rh, rHigh' = rhi,
      rHeld' = rhe, rGot' = rg, lUsed' = lu, op' = o, sPub' = sp, sHas' = sh, hPub' = hp, hHas' = hh, hReq' = hr, served' = sv, fReq' = fr,
      fGot' = fg, fNext' = fn, fOn' = fo, broken' = Set(), seen' = sn,
    }
  }
}

module tiny_ind { import inductive(I_MAX_ST = 1, I_MAX_CALLS = 2, I_MAX_NO = 3, I_MAX_CR = 2, I_MAX_EV = 2, I_CNT = 2, I_WIN = 1, I_MUTANT = "none").* from "./inductive" }
module small_ind { import inductive(I_MAX_ST = 2, I_MAX_CALLS = 3, I_MAX_NO = 4, I_MAX_CR = 2, I_MAX_EV = 3, I_CNT = 3, I_WIN = 2, I_MUTANT = "none").* from "./inductive" }
module probe_strict_limit_ind { import inductive(I_MAX_ST = 1, I_MAX_CALLS = 2, I_MAX_NO = 3, I_MAX_CR = 2, I_MAX_EV = 2, I_CNT = 2, I_WIN = 1, I_MUTANT = "strict_limit").* from "./inductive" }

// The size of the link to the core model (core/link_streams.qnt, link_obl_streams.qnt):
// two streams, two calls, numbers up to 4, three credits, three events, count 3, window 2.
module link_ind { import inductive(I_MAX_ST = 2, I_MAX_CALLS = 2, I_MAX_NO = 4, I_MAX_CR = 3, I_MAX_EV = 3, I_CNT = 3, I_WIN = 2, I_MUTANT = "none").* from "./inductive" }
