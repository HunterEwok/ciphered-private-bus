// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Link of the core model to the channels model (gate G0, step 1).
//
// The channels model keeps ghosts that no node of the core holds: the
// nonce and floor of every key request, the pending request of a reader,
// the generation that made its key invalid, the readers at each rotation.
// So the monitor does not compute one channels state from a core state.
// It keeps the set `cBel` of channels states that agree with every core
// state so far, and checks every step of the core: some state of the set
// reaches, by channels steps, a state whose observable part (`obsOf`)
// equals the projection of the new core state (`proj`). The steps of one
// core event are a short sequence of channels steps: one publication with
// a new key is a rotation, the grants to the configured readers and the
// publication; one checkpoint is the joins, departures and passport
// versions it carries. A sequence is searched to a fixed length, every step
// in it bringing the observable part closer to the projection, except a
// key request and a reboot that keeps the store, which change only ghosts.
// After each event every reader whose key request is due sends it.
//
// The channels model writes its steps as actions over its own variables,
// so this module restates each step as a function of a state (`cSucc1`);
// the test module `ch_self` checks that every step of the channels model
// itself is accepted by that restatement. Every single-step property of the
// channels model (its `broken` set) is part of the restatement: a step that
// would break one is not a step.
//
// The core model is not changed. What the projection abstracts:
// - One source: the core device L_CSRC, its first instance, in the first
//   root generation (the link instances have one generation and one
//   instance per device). The readers are the core devices in L_CREADERS;
//   the adversary is not a reader of the channels model, and its effect on
//   the source (a reader that leaves marks the channel) is a `newKey` step.
// - A channel key is named by its generation: the honest source makes one
//   key per generation (kid = generation).
// - Membership is read from checkpoint entries: a device is valid at a node
//   when its entry in the node's checkpoint is valid, and it has a right
//   when the entry carries it. Version v of a passport is the entry version
//   v; version 0 of the channels model stands for "not yet admitted" and
//   carries no read right (NO_READ is every reader, LATE is every reader).
// - Whether the channel is open is fixed per instance (C_OPEN), as in the
//   channels model; the core configures readers on an open channel, so in
//   an instance of a configured channel a grant before the first configured
//   reader, and in an instance of an open channel a configured reader, is
//   reported.
// - Publication numbers are persisted one by one (the channels model's
//   BLOCK is 1).
// - Grants carry no nonce in the core: a grant is observed by its key, its
//   reader and its floor, and the nonce of the channels grant is chosen by
//   the search among the requests the reader made.
module lch {
  // the core's constants
  const L_DEVICES: Set[str]
  const L_ADV: str
  const L_ROOT1: str
  const L_ROOTS: Set[str]
  const L_COPIED: Set[str]
  const L_MAX_GEN: int
  const L_MAX_PP: int
  const L_MAX_CP: int
  const L_PAGE: int
  const L_STAGE: int
  const L_THIEF: bool
  const L_ORDER: List[str]
  const L_MAX_INC: int
  const L_MAX_EP: int
  const L_KEEP_EP: int
  const L_CACHE: int
  const L_MAX_IK: int
  const L_CHSRC: Set[str]
  const L_MAX_KG: int
  const L_MAX_NO: int
  const L_MAX_DEPTH: int
  const L_CALLT: Set[str]
  const L_CMDRS: Set[str]
  const L_MAX_N: int
  const L_QM: int
  const L_QB: int
  const L_MAX_CH: int
  const L_SUITES: Set[int]
  const L_MUTANT: str
  // the link's own: the source, the readers, versions and requests
  const L_CSRC: str
  const L_CREADERS: Set[str]
  const C_MAX_RCH: int
  const C_MAX_REQ: int
  // whether the channel is open (no configured readers); fixed per instance
  const C_OPEN: bool
  // the length of the searched sequence of channels steps per core event
  const C_DEPTH: int

  import core(DEVICES = L_DEVICES, ADV = L_ADV, ROOT1 = L_ROOT1, ROOTS = L_ROOTS, COPIED = L_COPIED, MAX_GEN = L_MAX_GEN, MAX_PP = L_MAX_PP,
              MAX_CP = L_MAX_CP, PAGE = L_PAGE, STAGE = L_STAGE, THIEF = L_THIEF, ORDER = L_ORDER, MAX_INC = L_MAX_INC, MAX_EP = L_MAX_EP,
              KEEP_EP = L_KEEP_EP, CACHE = L_CACHE, MAX_IK = L_MAX_IK, CHSRC = L_CHSRC, MAX_KG = L_MAX_KG, MAX_NO = L_MAX_NO,
              MAX_DEPTH = L_MAX_DEPTH, CALLT = L_CALLT, CMDRS = L_CMDRS, MAX_N = L_MAX_N, QM = L_QM, QB = L_QB, MAX_CH = L_MAX_CH,
              SUITES = L_SUITES, MUTANT = L_MUTANT, TRACK = false).* from "./core"

  import channels(DEVICES = L_CREADERS, NO_READ = L_CREADERS, MAX_RCH = C_MAX_RCH, LATE = L_CREADERS, MAX_KID = L_MAX_KG,
                  MAX_NO = L_MAX_NO, MAX_DEPTH = L_MAX_DEPTH, BLOCK = 1, MAX_REQ = C_MAX_REQ, MUTANT = "none") as C from "../channels/channels"

  // ------------------------------------------------------------ the state
  type ChS = {
    openCh: bool, src: C::Src, srcRet: int -> bool, toGrant: str -> bool, atRot: str -> bool, made: int,
    kidGen: int -> int, kidFirst: int -> int, valid: str -> bool, rr: str -> bool, srcV: str -> int, rch: str -> int,
    rrAt: (str, int) -> bool, cfg: str -> bool, addKid: str -> int, joined: str -> bool, pubs: int -> C::Pub,
    grants: (int, str, int, int) -> bool, reqs: (str, int) -> bool, reqFloor: (str, int) -> int,
    rd: str -> C::Rd, ret: (str, int) -> bool,
  }
  val RDS = L_CREADERS
  pure def csInit(o: bool): ChS = {
    openCh: o,
    src: { gen: 0, kid: 0, keyOk: false, mark: false, nextNo: 1, reserved: 0 },
    srcRet: C::NONE, toGrant: RDS.mapBy(d => false), atRot: RDS.mapBy(d => false), made: 0,
    kidGen: C::KIDS.mapBy(k => 0), kidFirst: C::KIDS.mapBy(k => 0),
    valid: RDS.mapBy(d => false), rr: RDS.mapBy(d => false), srcV: RDS.mapBy(d => 0), rch: RDS.mapBy(d => 0),
    rrAt: C::RRK.mapBy(k => false), cfg: RDS.mapBy(d => false), addKid: RDS.mapBy(d => 0), joined: RDS.mapBy(d => false),
    pubs: C::NOS.mapBy(x => C::NOPUB), grants: C::GKEYS.mapBy(x => false),
    reqs: C::RKEYS.mapBy(x => false), reqFloor: C::RKEYS.mapBy(x => 0),
    rd: RDS.mapBy(d => { ...C::NORD, rr: false }), ret: C::RETK.mapBy(x => false),
  }

  // ------------------------------------------------- the channels step
  // Helpers of the channels model over a state.
  pure def sFloorOf(x: ChS): int = C::minOf(x.srcRet, x.src.nextNo)
  pure def readableIn(x: ChS, d: str): bool = x.valid.get(d) and x.rr.get(d) and (x.openCh or x.cfg.get(d))
  pure def grantedIn(x: ChS, k: int, d: str): bool = C::FLOORS.exists(f => C::NONCES.exists(n => x.grants.get((k, d, f, n))))
  pure def retOf(x: ChS, d: str): int -> bool = C::NOS.mapBy(y => x.ret.get((d, y)))
  pure def setRet(x: ChS, d: str, r: int -> bool): (str, int) -> bool = C::NOS.fold(x.ret, (acc, y) => acc.set((d, y), r.get(y)))
  // The monitor of `commit` for the readers (freshness and windowFloor).
  pure def readersOk(x: ChS, y: ChS, lossy: Set[str]): bool = RDS.forall(d => {
    val a = x.rd.get(d)
    val b = y.rd.get(d)
    val fresh = not(a.sub and b.sub) or (b.hiNo >= a.hiNo and b.hiGen >= a.hiGen)
    val win = not(a.sub and b.sub) or (b.floor >= a.floor and
      (lossy.contains(d) or C::NOS.forall(q => (x.ret.get((d, q)) and not(y.ret.get((d, q)))) implies q < b.floor)))
    fresh and win
  })
  pure def rdUpd(x: ChS, d: str, r: C::Rd, ret: int -> bool, lossy: bool): Set[ChS] =
    val y = { ...x, rd: x.rd.set(d, r), ret: setRet(x, d, ret) }
    if (readersOk(x, y, if (lossy) Set(d) else Set())) Set(y) else Set()

  pure def cLeave(x: ChS, d: str): Set[ChS] =
    if (x.valid.get(d)) Set({ ...x, src: { ...x.src, mark: x.src.mark or x.src.gen > 0 }, valid: x.valid.set(d, false) }) else Set()
  pure def cJoin(x: ChS, d: str): Set[ChS] =
    if (not(x.joined.get(d)) and not(x.valid.get(d))) Set({ ...x, valid: x.valid.set(d, true), joined: x.joined.set(d, true) }) else Set()
  pure def cCfgAdd(x: ChS, d: str): Set[ChS] =
    if (not(x.openCh) and not(x.cfg.get(d)))
      Set({ ...x, src: { ...x.src, mark: x.src.mark or x.src.gen > 0 }, cfg: x.cfg.set(d, true), addKid: x.addKid.set(d, x.made) })
    else Set()
  pure def cCfgRemove(x: ChS, d: str): Set[ChS] =
    if (not(x.openCh) and x.cfg.get(d)) Set({ ...x, src: { ...x.src, mark: x.src.mark or x.src.gen > 0 }, cfg: x.cfg.set(d, false) }) else Set()
  pure def cRotate(x: ChS): Set[ChS] =
    val k = x.made + 1
    val g = x.src.gen + 1
    val reused = C::KIDS.exists(i => i <= x.made and x.kidGen.get(i) >= g)
    if (x.made < L_MAX_KG and not(reused))
      Set({ ...x, src: { ...x.src, gen: g, kid: k, keyOk: true, mark: false }, srcRet: C::NONE,
            toGrant: RDS.mapBy(d => not(x.openCh) and readableIn(x, d)), atRot: RDS.mapBy(d => readableIn(x, d)),
            made: k, kidGen: x.kidGen.set(k, g), kidFirst: x.kidFirst.set(k, x.src.nextNo) })
    else Set()
  pure def cNewKey(x: ChS): Set[ChS] =
    if (x.src.gen > 0 and not(x.src.mark)) Set({ ...x, src: { ...x.src, mark: true } }) else Set()
  pure def cGrant(x: ChS, d: str, n: int): Set[ChS] =
    val guard = and {
      x.src.keyOk, not(x.src.mark), readableIn(x, d),
      if (n == 0) not(x.openCh) else x.reqs.get((d, n)),
    }
    val bad = not(x.openCh) and x.src.kid <= x.addKid.get(d)
    if (guard and not(bad))
      Set({ ...x, toGrant: x.toGrant.set(d, false), grants: x.grants.set((x.src.kid, d, sFloorOf(x), n), true) })
    else Set()
  pure def cPublish(x: ChS, dp: int, empty: bool): Set[ChS] =
    val no = x.src.nextNo
    val guard = and {
      x.src.keyOk, not(x.src.mark),
      RDS.forall(q => not(x.toGrant.get(q) and readableIn(x, q))),
      no <= L_MAX_NO,
    }
    val w = C::onNew(x.srcRet, sFloorOf(x), no, dp, empty)
    val dup = C::NOS.exists(q => q >= no and x.pubs.get(q).made)
    val leak = RDS.exists(q => grantedIn(x, x.src.kid, q) and not(readableIn(x, q)))
    val ungranted = not(x.openCh) and RDS.exists(q => x.atRot.get(q) and readableIn(x, q) and not(grantedIn(x, x.src.kid, q)))
    if (guard and not(dup or leak or ungranted))
      Set({ ...x, src: { ...x.src, nextNo: no + 1, reserved: if (no > x.src.reserved) no else x.src.reserved }, srcRet: w.r,
            pubs: x.pubs.set(no, { made: true, kid: x.src.kid, depth: dp, empty: empty }) })
    else Set()
  pure def cSrcReboot(x: ChS, keep: bool): Set[ChS] =
    Set({ ...x, src: { ...x.src, nextNo: C::max(x.src.reserved + 1, 1) }, srcRet: if (keep) x.srcRet else C::NONE })
  pure def cSubscribe(x: ChS, d: str): Set[ChS] =
    val a = x.rd.get(d)
    if (not(a.sub)) rdUpd(x, d, { ...C::NORD, sub: true, srcOk: a.srcOk, rr: a.rr, pv: a.pv, cnt: a.cnt, need: a.rr }, C::NONE, false)
    else Set()
  pure def cUnsubscribe(x: ChS, d: str): Set[ChS] =
    val a = x.rd.get(d)
    if (a.sub) rdUpd(x, d, { ...C::NORD, srcOk: a.srcOk, rr: a.rr, pv: a.pv, cnt: a.cnt }, C::NONE, true) else Set()
  pure def cRequest(x: ChS, d: str): Set[ChS] =
    val a = x.rd.get(d)
    val n = a.cnt + 1
    if (a.sub and a.srcOk and a.rr and a.need and a.pend == 0 and a.cnt < C_MAX_REQ)
      Set({ ...x, rd: x.rd.set(d, { ...a, pend: n, cnt: n }), reqs: x.reqs.set((d, n), true), reqFloor: x.reqFloor.set((d, n), sFloorOf(x)) })
    else Set()
  pure def grantOkIn(x: ChS, d: str, k: int): bool =
    val a = x.rd.get(d)
    val g = x.kidGen.get(k)
    a.sub and a.srcOk and a.rr and (g > a.hiGen or (g == a.hiGen and k == a.lastKid))
  pure def cRecvGrant(x: ChS, d: str, k: int, f: int, n: int): Set[ChS] =
    val a = x.rd.get(d)
    if (x.grants.get((k, d, f, n)) and grantOkIn(x, d, k))
      val keep = if (k == a.kid) retOf(x, d) else C::NONE
      val fl = C::max(a.floor, f)
      val answers = n != 0 and n == a.pend and x.kidGen.get(k) >= a.needGen
      val a2 = { ...a, kid: k, lastKid: k, hiGen: x.kidGen.get(k), floor: fl,
                 need: if (answers) false else a.need, pend: if (answers) 0 else a.pend }
      val stale = a.pend != 0 and a2.pend == 0 and f < x.reqFloor.get((d, a.pend))
      if (stale) Set() else rdUpd(x, d, a2, C::NOS.mapBy(q => keep.get(q) and q >= fl), false)
    else Set()
  pure def cRecvPub(x: ChS, d: str, no: int): Set[ChS] =
    val a = x.rd.get(d)
    val p = x.pubs.get(no)
    val r = retOf(x, d)
    val held = a.sub and a.srcOk and a.kid != 0 and p.kid == a.kid
    val isNew = no > a.hiNo
    val late = a.depth > 0 and p.depth > 0 and a.floor <= no and no <= a.hiNo and not(r.get(no))
    if (not(p.made)) Set()
    else if (held and no >= a.floor and isNew)
      val w = C::onNew(r, a.floor, no, p.depth, p.empty)
      if (not(w.r.get(no)) and no >= w.floor) Set()
      else rdUpd(x, d, { ...a, hiNo: no, depth: p.depth, floor: w.floor }, w.r, false)
    else if (held and late)
      val w = C::onLate(r, a.floor, no, a.depth, p.empty)
      if (not(w.r.get(no)) and no >= w.floor) Set()
      else rdUpd(x, d, { ...a, floor: w.floor }, w.r, false)
    else if (a.sub and a.srcOk and p.kid != a.kid and x.kidGen.get(p.kid) > C::max(a.hiGen, a.needGen))
      rdUpd(x, d, { ...a, need: true, needGen: x.kidGen.get(p.kid) }, r, false)
    else Set()
  pure def cSrcGone(x: ChS, d: str): Set[ChS] =
    val a = x.rd.get(d)
    if (a.srcOk) rdUpd(x, d, { ...a, srcOk: false, kid: 0, pend: 0, need: false }, C::NONE, true) else Set()
  pure def cSrcBack(x: ChS, d: str): Set[ChS] =
    val a = x.rd.get(d)
    if (not(a.srcOk)) rdUpd(x, d, { ...a, srcOk: true, need: a.sub and a.rr }, retOf(x, d), false) else Set()
  pure def cRightChange(x: ChS, d: str, on: bool): Set[ChS] =
    val v = x.rch.get(d) + 1
    if (v <= C_MAX_RCH) Set({ ...x, rch: x.rch.set(d, v), rrAt: x.rrAt.set((d, v), on) }) else Set()
  pure def cSrcRight(x: ChS, d: str, v: int): Set[ChS] =
    val on = x.rrAt.get((d, v))
    if (x.srcV.get(d) < v and v <= x.rch.get(d))
      Set({ ...x, src: { ...x.src, mark: x.src.mark or (x.rr.get(d) and not(on) and x.src.gen > 0) },
            rr: x.rr.set(d, on), srcV: x.srcV.set(d, v) })
    else Set()
  pure def cRdRight(x: ChS, d: str, v: int): Set[ChS] =
    val a = x.rd.get(d)
    val on = x.rrAt.get((d, v))
    if (not(a.pv < v and v <= x.rch.get(d))) Set()
    else if (not(on)) rdUpd(x, d, { ...a, rr: false, pv: v, kid: 0, pend: 0, need: false }, C::NONE, true)
    else rdUpd(x, d, { ...a, rr: true, pv: v, need: a.sub and a.srcOk }, retOf(x, d), false)
  pure def cRdReboot(x: ChS, d: str, keep: bool): Set[ChS] =
    val a = x.rd.get(d)
    rdUpd(x, d, { ...a, pend: 0, need: a.sub and a.srcOk and a.rr }, if (keep) retOf(x, d) else C::NONE, true)

  val VS = 1.to(C_MAX_RCH)
  // Every single step of the channels model from x.
  pure def cSucc1(x: ChS): Set[ChS] =
    RDS.fold(Set(), (acc, d) => acc
      .union(cLeave(x, d)).union(cJoin(x, d)).union(cCfgAdd(x, d)).union(cCfgRemove(x, d))
      .union(C::NONCES.fold(Set(), (s, n) => s.union(cGrant(x, d, n))))
      .union(cSubscribe(x, d)).union(cUnsubscribe(x, d)).union(cRequest(x, d))
      .union(C::NOS.fold(Set(), (s, no) => s.union(cRecvPub(x, d, no))))
      .union(cSrcGone(x, d)).union(cSrcBack(x, d)).union(cRdReboot(x, d, true)).union(cRdReboot(x, d, false))
      .union(cRightChange(x, d, true)).union(cRightChange(x, d, false))
      .union(VS.fold(Set(), (s, v) => s.union(cSrcRight(x, d, v)).union(cRdRight(x, d, v)))))
      .union(C::GKEYS.filter(g => x.grants.get(g)).fold(Set(), (s, g) => s.union(cRecvGrant(x, g._2, g._1, g._3, g._4))))
      .union(cRotate(x)).union(cNewKey(x)).union(cSrcReboot(x, true)).union(cSrcReboot(x, false))
      .union(C::DEPTHS.fold(Set(), (s, dp) => s.union(cPublish(x, dp, false)).union(cPublish(x, dp, true))))

  // ------------------------------------------------- what the core shows
  type RO = { sub: bool, srcOk: bool, rr: bool, pv: int, kid: int, lastKid: int, hiGen: int, hiNo: int, floor: int, depth: int }
  type OB = {
    openCh: bool, src: C::Src, srcRet: int -> bool, valid: str -> bool, rr: str -> bool, srcV: str -> int,
    rch: str -> int, rrAt: (str, int) -> bool, cfg: str -> bool, pubs: int -> C::Pub, grants: Set[(int, str, int)],
    rd: str -> RO, ret: (str, int) -> bool,
  }
  // The observable part of a channels state. A reader whose key was made
  // invalid by a publication of a higher generation shows no key; a device
  // that is no longer valid at the source shows no right and version 0.
  pure def obsOf(x: ChS): OB = {
    openCh: x.openCh, src: x.src, srcRet: x.srcRet, valid: x.valid,
    rr: RDS.mapBy(d => x.valid.get(d) and x.rr.get(d)), srcV: RDS.mapBy(d => if (x.valid.get(d)) x.srcV.get(d) else 0),
    rch: x.rch, rrAt: C::RRK.mapBy(k => k._2 > 0 and k._2 <= x.rch.get(k._1) and x.rrAt.get(k)), cfg: x.cfg,
    pubs: x.pubs, grants: C::GKEYS.filter(g => x.grants.get(g)).map(g => (g._1, g._2, g._3)),
    rd: RDS.mapBy(d => {
      val a = x.rd.get(d)
      { sub: a.sub, srcOk: a.srcOk, rr: a.rr, pv: a.pv, kid: if (a.needGen > a.hiGen) 0 else a.kid, lastKid: a.lastKid,
        hiGen: a.hiGen, hiNo: a.hiNo, floor: a.floor, depth: a.depth }
    }),
    ret: x.ret,
  }
  pure def b2i(b: bool): int = if (b) 1 else 0
  // How many observable atoms differ.
  pure def dist(a: OB, b: OB): int =
    b2i(a.openCh != b.openCh) + b2i(a.src.gen != b.src.gen) + b2i(a.src.kid != b.src.kid) + b2i(a.src.keyOk != b.src.keyOk)
      + b2i(a.src.mark != b.src.mark) + b2i(a.src.nextNo != b.src.nextNo) + b2i(a.src.reserved != b.src.reserved)
      + C::NOS.fold(0, (s, q) => s + b2i(a.srcRet.get(q) != b.srcRet.get(q)) + b2i(a.pubs.get(q) != b.pubs.get(q)))
      + RDS.fold(0, (s, d) => {
          val x = a.rd.get(d)
          val y = b.rd.get(d)
          s + b2i(a.valid.get(d) != b.valid.get(d)) + b2i(a.rr.get(d) != b.rr.get(d)) + b2i(a.srcV.get(d) != b.srcV.get(d))
            + b2i(a.rch.get(d) != b.rch.get(d)) + b2i(a.cfg.get(d) != b.cfg.get(d))
            + b2i(a.grants.filter(g => g._2 == d) != b.grants.filter(g => g._2 == d))
            + VS.fold(0, (t, v) => t + b2i(a.rrAt.get((d, v)) != b.rrAt.get((d, v))))
            + b2i(x.sub != y.sub) + b2i(x.srcOk != y.srcOk) + b2i(x.rr != y.rr) + b2i(x.pv != y.pv) + b2i(x.kid != y.kid)
            + b2i(x.lastKid != y.lastKid) + b2i(x.hiGen != y.hiGen) + b2i(x.hiNo != y.hiNo) + b2i(x.floor != y.floor)
            + b2i(x.depth != y.depth) + b2i(C::NOS.exists(q => a.ret.get((d, q)) != b.ret.get((d, q))))
        })

  // One round of the search toward the observation t: every step that
  // brings the observable part closer, and the steps that change only
  // ghosts (a key request, a reboot of a reader that keeps its store).
  pure def toward(xs: Set[ChS], t: OB): Set[ChS] =
    xs.union(xs.fold(Set(), (acc, x) => {
      val dx = dist(obsOf(x), t)
      if (dx == 0) acc
      else acc.union(cSucc1(x).filter(y => {
        val oy = obsOf(y)
        dist(oy, t) < dx or (oy == obsOf(x) and y.rd != x.rd)
      }))
    }))
  // Every reader whose key request is due sends it.
  pure def eager(x: ChS): ChS =
    RDS.fold(x, (y, d) => { val z = cRequest(y, d) if (z == Set()) y else z.fold(y, (a, b) => b) })
  pure def search(xs: Set[ChS], t: OB): Set[ChS] =
    1.to(C_DEPTH).fold(xs, (s, i) => toward(s, t)).filter(y => obsOf(y) == t).map(y => eager(y))

  // ------------------------------------------------- the fixed order
  // The one-step obligations (step 2) cannot search: from a channels state
  // x and the projection t of the core state after a step, `canon` applies
  // a fixed order of channels steps that t asks for, and the obligation is
  // that one of its results shows t. The belief-set monitor above checks in
  // the scenarios that the fixed order finds what the search finds
  // (`linkChannelsFixed`). Each stage keeps its input when its step does
  // not apply, so a stage that t does not ask for changes nothing.
  pure def first(xs: Set[ChS], dflt: ChS): ChS = xs.fold(dflt, (a, y) => y)
  pure def keepOr(x: ChS, ys: Set[ChS]): ChS = first(ys, x)
  // the Root's new passport versions, in order
  pure def stRoot(x: ChS, t: OB): ChS =
    RDS.fold(x, (y, d) => VS.fold(y, (z, v) =>
      if (v > z.rch.get(d) and v <= t.rch.get(d)) keepOr(z, cRightChange(z, d, t.rrAt.get((d, v)))) else z))
  // the source learns members and versions: joins, new versions, departures
  pure def stSrcEnv(x: ChS, t: OB): ChS =
    RDS.fold(x, (y, d) => {
      val y1 = if (not(y.valid.get(d)) and t.valid.get(d)) keepOr(y, cJoin(y, d)) else y
      val y2 = if (t.valid.get(d) and t.srcV.get(d) > y1.srcV.get(d)) keepOr(y1, cSrcRight(y1, d, t.srcV.get(d))) else y1
      val y3 = if (y2.valid.get(d) and not(t.valid.get(d))) keepOr(y2, cLeave(y2, d)) else y2
      val y4 = if (not(y3.cfg.get(d)) and t.cfg.get(d)) keepOr(y3, cCfgAdd(y3, d)) else y3
      if (y4.cfg.get(d) and not(t.cfg.get(d))) keepOr(y4, cCfgRemove(y4, d)) else y4
    })
  // the nonce of a grant to d: the pending request of d, if any
  pure def nonceFor(x: ChS, d: str): int = if (x.rd.get(d).pend != 0) x.rd.get(d).pend else 0
  pure def stGrants(x: ChS, t: OB): ChS =
    RDS.fold(x, (y, d) =>
      if (t.grants.exists(g => g._2 == d and g._1 == y.src.kid and g._3 == sFloorOf(y)) and not(grantedIn(y, y.src.kid, d) and
          C::FLOORS.exists(f => C::NONCES.exists(n => y.grants.get((y.src.kid, d, f, n)) and f == sFloorOf(y)))))
        keepOr(y, cGrant(y, d, nonceFor(y, d)).union(cGrant(y, d, 0)))
      else y)
  pure def stPublish(x: ChS, t: OB): ChS =
    val no = x.src.nextNo
    if (no <= L_MAX_NO and t.src.nextNo > no) keepOr(x, cPublish(x, t.pubs.get(no).depth, t.pubs.get(no).empty)) else x
  // the source: a mark (a departure the channels model does not see), a
  // reboot that lost what it retains, a rotation, then grants and the
  // publication in either order
  pure def stSrc(x: ChS, t: OB): Set[ChS] =
    val x1 = if (t.src.mark and not(x.src.mark)) keepOr(x, cNewKey(x)) else x
    val x2 = if (x1.src.gen == t.src.gen and t.src.nextNo == x1.src.nextNo and C::anyOf(x1.srcRet) and not(C::anyOf(t.srcRet)))
               keepOr(x1, cSrcReboot(x1, false)) else x1
    val x3 = if (t.src.gen > x2.src.gen) keepOr(x2, cRotate(x2)) else x2
    Set(stPublish(stGrants(x3, t), t), stGrants(stPublish(x3, t), t))
  // a reader: its own new version, the source's validity, then one step
  // of its own (any of them; the core reacts to one input)
  pure def stRdEnv(x: ChS, t: OB): ChS =
    RDS.fold(x, (y, d) => {
      val o = t.rd.get(d)
      val y1 = if (o.pv > y.rd.get(d).pv) keepOr(y, cRdRight(y, d, o.pv)) else y
      val y2 = if (y1.rd.get(d).srcOk and not(o.srcOk)) keepOr(y1, cSrcGone(y1, d)) else y1
      if (not(y2.rd.get(d).srcOk) and o.srcOk) keepOr(y2, cSrcBack(y2, d)) else y2
    })
  pure def rdOne(x: ChS): Set[ChS] =
    Set(x).union(RDS.fold(Set(), (acc, d) => acc
      .union(cSubscribe(x, d)).union(cUnsubscribe(x, d)).union(cRdReboot(x, d, false)).union(cRdReboot(x, d, true))
      .union(C::NOS.fold(Set(), (s2, no) => s2.union(cRecvPub(x, d, no))))
      .union(C::GKEYS.filter(g => g._2 == d and x.grants.get(g)).fold(Set(), (s2, g) => s2.union(cRecvGrant(x, d, g._1, g._3, g._4))))))
  pure def canon(x: ChS, t: OB): Set[ChS] =
    stSrc(stSrcEnv(stRoot(x, t), t), t).fold(Set(), (acc, y) => acc.union(rdOne(stRdEnv(y, t))))
      .filter(y => obsOf(y) == t).map(y => eager(y))
  pure def fixedOk(x: ChS, t: OB): bool = obsOf(x) == t or canon(x, t) != Set()

  // ------------------------------------------------- the projection
  pure def slotOf(iss: Set[Pp], d: str): int = iss.filter(p => p.key.dev == d and p.gen == 1).fold(0, (a, p) => p.no)
  pure def entIn(iss: Set[Pp], c: Cp, d: str): Ent = if (slotOf(iss, d) == 0) NOENT else entryOf(c, slotOf(iss, d))
  // The entry versions the honest Root signed for device d, with the read
  // right of each.
  pure def versOf(iss: Set[Pp], hist: Set[Cp], d: str): Set[(int, bool)] =
    if (slotOf(iss, d) == 0) Set()
    else hist.filter(c => c.gen == 1).map(c => entryOf(c, slotOf(iss, d))).filter(e => e.st == 1).map(e => (e.ver, has(e.rights, READ)))
  pure def isHonestPub(x: Pub): bool = x.src.dev == L_CSRC and x.kid == 1 and x.g == 1
  pure def pubOf(x: Pub): C::Pub = { made: true, kid: x.kg, depth: x.depth, empty: x.clear }
  // The projection; `pm` holds the publications already seen (a publication
  // of depth 0 that reached no link shows only in the source's number).
  pure def projOf(ns: str -> Node, frames: Set[Frame], iss: Set[Pp], hist: Set[Cp], pm: int -> C::Pub): OB =
    val s = ns.get(L_CSRC)
    val seenPubs = frames.filter(f => f.m.t == "Publication" and isHonestPub(f.m.pub)).map(f => f.m.pub).union(s.sch.ret)
    {
      openCh: C_OPEN,
      src: { gen: s.sch.kg, kid: s.sch.kg, keyOk: s.sch.key, mark: s.sch.mark, nextNo: s.sch.no + 1, reserved: s.sch.no },
      srcRet: C::NOS.mapBy(q => s.sch.ret.exists(p => p.no == q)),
      valid: RDS.mapBy(d => entIn(iss, s.cp, d).st == 1),
      rr: RDS.mapBy(d => entIn(iss, s.cp, d).st == 1 and has(entIn(iss, s.cp, d).rights, READ)),
      srcV: RDS.mapBy(d => if (entIn(iss, s.cp, d).st == 1) entIn(iss, s.cp, d).ver else 0),
      rch: RDS.mapBy(d => versOf(iss, hist, d).fold(0, (a, e) => if (e._1 > a) e._1 else a)),
      rrAt: C::RRK.mapBy(k => versOf(iss, hist, k._1).contains((k._2, true))),
      cfg: RDS.mapBy(d => s.sch.cfg.contains(d)),
      pubs: C::NOS.mapBy(q =>
        val ps = seenPubs.filter(p => p.no == q)
        if (ps != Set()) ps.fold(C::NOPUB, (a, p) => pubOf(p))
        else if (pm.get(q).made) pm.get(q)
        else if (q <= s.sch.no) { made: true, kid: s.sch.kg, depth: 0, empty: false }
        else C::NOPUB),
      grants: frames.filter(f => f.m.t == "KeyGrant" and f.m.gr.src.dev == L_CSRC and f.m.gr.kid == 1 and f.m.gr.g == 1
                                 and RDS.contains(f.m.gr.rdr.dev))
                    .map(f => (f.m.gr.kg, f.m.gr.rdr.dev, f.m.gr.floor)),
      rd: RDS.mapBy(d => {
        val n = ns.get(d)
        val rc = n.rch.get(L_CSRC)
        val own = entIn(iss, n.cp, d)
        val se = entIn(iss, n.cp, L_CSRC)
        { sub: n.subs.contains(L_CSRC), srcOk: se.st == 1 and has(se.rights, PUBLISH),
          rr: own.st == 1 and has(own.rights, READ), pv: if (own.st == 1) own.ver else 0,
          kid: if (rc.has) rc.kg else 0, lastKid: rc.last.kg, hiGen: rc.kg, hiNo: rc.hi, floor: rc.floor, depth: rc.depth }
      }),
      ret: C::RETK.mapBy(k => ns.get(k._1).rch.get(L_CSRC).ret.exists(p => p.no == k._2 and isHonestPub(p))),
    }

  // ------------------------------------------------------------ the monitor
  // `cBel` holds the channels states that agree with the previous core
  // state; the check compares them with the current one.
  var cBel: Set[ChS]
  var pubMem: int -> C::Pub
  def proj: OB = projOf(nodes, net, issued, history, pubMem)
  pure def nextBel(b: Set[ChS], t: OB): Set[ChS] = if (b.exists(x => obsOf(x) == t)) b.filter(x => obsOf(x) == t) else search(b, t)
  def belNow: Set[ChS] = nextBel(cBel, proj)
  val linkChannels = belNow != Set()
  // the fixed order finds a successor from some state of the set
  val linkChannelsFixed = cBel.exists(x => fixedOk(x, proj))

  action linkInitAction = all { init, cBel' = Set(csInit(C_OPEN)), pubMem' = C::NOS.mapBy(q => C::NOPUB) }
  action lk(a: bool): bool = all { a, cBel' = { val b = belNow if (b == Set()) cBel else b }, pubMem' = proj.pubs }
  action linkStep = lk(step)

  // ------------------------------------------------------------ scenarios
  val I = NOIN
  val ok = linkChannels and linkChannelsFixed
  // The root device admits `a` (the source) and both link.
  run linked =
    linkInitAction
      .then(lk(take("r", { ...I, row: "OpNoBus", op: "createBus" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 1, s: 1 }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliver("r", "a", "LinkInit"))).expect(ok)
      .then(lk(deliver("a", "r", "LinkReply"))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 6))).expect(ok)
      .then(lk(deliver("r", "a", "IntroHello"))).expect(ok)
      .then(lk(deliver("r", "a", "BusKeys"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliverX("a", "r", "Get", 4))).expect(ok)
      .then(lk(deliver("r", "a", "SealClaim"))).expect(ok)
      .then(lk(take("a", { ...I, row: "TimeReset" }))).expect(ok)
      .then(lk(deliver("a", "r", "IntroRequest"))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" }))).expect(ok)
      .then(lk(deliver("r", "a", "Checkpoint"))).expect(ok)
      .then(lk(deliverPage("a", "r", "Get", 0))).expect(ok)
      .then(lk(deliverPage("r", "a", "Page", 0))).expect(ok)
      .then(lk(deliver("r", "a", "Passport"))).expect(ok)
      .expect(nodes.get("a").bus)
      .then(lk(take("r", { ...I, row: "LinkDown", peer: "a" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkDown", peer: "r" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliverCtx("r", "a", "LinkInit", BUSCTX))).expect(ok)
      .then(lk(deliverCtx("a", "r", "LinkReply", BUSCTX))).expect(ok)
      .then(lk(deliverHello("a", "r"))).expect(ok)
      .then(lk(deliverHello("r", "a"))).expect(ok)
      .then(lk(deliverGetKey("a", "r", "r"))).expect(ok)
      .then(lk(deliverPp("r", "a", "r"))).expect(ok)
      .then(lk(deliverHello("r", "a"))).expect(ok)
      .expect(nodes.get("r").links.get("a").done and nodes.get("a").links.get("r").done)

  // The root device reads the open channel of `a`: a key request, the grant
  // of the first key, two publications at depth 1 and a late repeat.
  run channelTest =
    linked
      .then(lk(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))).expect(ok)
      .then(lk(deliver("r", "a", "KeyRequest"))).expect(ok)
      .expect(nodes.get("a").sch.key and nodes.get("a").sch.kg == 1)
      .then(lk(deliver("a", "r", "KeyGrant"))).expect(ok)
      .expect(nodes.get("r").rch.get("a").has)
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))).expect(ok)
      .then(lk(deliverNo("a", "r", 1))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))).expect(ok)
      .then(lk(deliverNo("a", "r", 2))).expect(ok)
      .expect(nodes.get("r").rch.get("a").floor == 2)
      .then(lk(deliverNo("a", "r", 1))).expect(ok)

  // Probes (run only in the instance of their defect, see below): the
  // monitor must catch them.
  // no_window: the reader takes a publication below its floor.
  run noWindowProbe =
    keyed
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))).expect(ok)
      .then(lk(deliverNo("a", "r", 1))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))).expect(ok)
      .then(lk(deliverNo("a", "r", 2))).expect(ok)
      .then(lk(deliverNo("a", "r", 1)))
      .expect(not(ok))

  // Scenario helper: deliver a grant of key generation kg.
  action deliverGrantKg(src: str, dst: str, kg: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "KeyGrant" and f.m.gr.kg == kg)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "KeyGrant", peer: src, m: f.m }) }
  }
  // The reader of channelTest holding the first key.
  run keyed =
    linked
      .then(lk(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))).expect(ok)
      .then(lk(deliver("r", "a", "KeyRequest"))).expect(ok)
      .then(lk(deliver("a", "r", "KeyGrant"))).expect(ok)
      .expect(nodes.get("r").rch.get("a").has)

  // C1 (R-CH-9, R-CH-16, N7): a publication of the second key makes the
  // reader's key invalid; the replayed grant of the first key must not make
  // it valid again. The core takes it (has), the channels model keeps the
  // key due, so the monitor fails.
  run c1Revived =
    keyed
      .then(lk(take("a", { ...I, row: "OpMember", op: "newKey" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 }))).expect(ok)
      .expect(nodes.get("a").sch.kg == 2)
      .then(lk(deliverNo("a", "r", 1))).expect(ok)
      .expect(not(nodes.get("r").rch.get("a").has))
      .then(lk(deliverGrantKg("a", "r", 1)))
      .expect(nodes.get("r").rch.get("a").has)
  run c1RevivedTest = c1Revived.expect(not(ok))

  // A configured channel (instance with C_OPEN false): the source
  // configures r before its first key; r reads the first key; the source
  // asks for a new key, and the next publication is a rotation, the grant
  // to r and the publication (three channels steps).
  run configured =
    linked
      .then(lk(take("a", { ...I, row: "OpMember", op: "addReader", peer: "r" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "OpMember", op: "subscribe", peer: "a" }))).expect(ok)
      .then(lk(deliver("r", "a", "KeyRequest"))).expect(ok)
      .then(lk(deliver("a", "r", "KeyGrant"))).expect(ok)
      .expect(nodes.get("r").rch.get("a").has)
      .then(lk(take("a", { ...I, row: "OpMember", op: "newKey" }))).expect(ok)
      .then(lk(take("a", { ...I, row: "OpMember", op: "publish", v: 1 })))
      .expect(nodes.get("a").sch.kg == 2)
  run configuredCfg = configured.expect(ok)
  // The search is bounded (C_DEPTH): a core event that needs a longer
  // sequence of channels steps is reported, not passed. With C_DEPTH 2 the
  // last publication of `configured` is reported.
  run depthBoundProbe = configured.expect(not(ok))

  // C3 (R-CH-13): the root device's own passport loses the read right; the
  // core keeps the channel key, the channels model erases it in the same
  // event, so the monitor fails.
  run c3ReadLost =
    keyed
      .then(lk(take("r", { ...I, row: "OpRoot", op: "rights", pp: nodes.get("r").own, rights: FULL - READ }))).expect(ok)
      .then(lk(take("r", { ...I, row: "KeyResult" })))
      .expect(nodes.get("r").rch.get("a").has)
  run c3ReadLostTest = c3ReadLost.expect(not(ok))

  // C2 (R-CH-16): after a start the reader sends its key request anew for a
  // subscribed channel even while it holds a valid key. The core's "reset
  // nonces" after the start sends none (a request is not a state the
  // monitor sees, so this scenario checks the core's reaction itself).
  run c2NoRequestTest =
    keyed
      .then(lk(take("r", { ...I, row: "Start", v: 0 }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkDown", peer: "r" }))).expect(ok)
      .then(lk(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))).expect(ok)
      .then(lk(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))).expect(ok)
      .then(lk(deliverCtx("r", "a", "LinkInit", BUSCTX))).expect(ok)
      .then(lk(deliverCtx("a", "r", "LinkReply", BUSCTX))).expect(ok)
      .then(lk(deliverHello("a", "r"))).expect(ok)
      .then(lk(deliverHello("r", "a"))).expect(ok)
      .then(lk(deliverGetKey("r", "a", "a"))).expect(ok)
      .then(lk(deliverPp("a", "r", "a"))).expect(ok)
      .then(lk(deliverHello("a", "r"))).expect(ok)
      .expect(nodes.get("r").links.get("a").done)
      .expect(nodes.get("r").rch.get("a").has)
      .expect(react0("r", nodes.get("r"), { ...I, row: "TimeReset" }).f.filter(f => f.m.t == "KeyRequest") == Set())

  // C2, second half (R-CH-13, R-CH-16): in the event in which the root
  // device passes to a new passport of its own that carries the read right
  // (a reissue with the same rights), it sends its key request anew while
  // it holds the key. The core's reaction sends none.
  run c2NewPassportTest =
    keyed
      .then(lk(take("r", { ...I, row: "OpRoot", op: "rights", pp: nodes.get("r").own, rights: FULL }))).expect(ok)
      .expect(react0("r", nodes.get("r"), { ...I, row: "KeyResult" }).n.own.ver == 2)
      .expect(react0("r", nodes.get("r"), { ...I, row: "KeyResult" }).f.filter(f => f.m.t == "KeyRequest") == Set())
}

// The restatement accepts every step of the channels model.
module ch_self {
  import channels(DEVICES = Set("r", "b"), NO_READ = Set("r", "b"), MAX_RCH = 2, LATE = Set("r", "b"), MAX_KID = 2, MAX_NO = 3,
                  MAX_DEPTH = 2, BLOCK = 1, MAX_REQ = 2, MUTANT = "none").* from "../channels/channels"
  import lch(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set(), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
             L_MAX_GEN = 1, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
             L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
             L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none",
             L_CSRC = "a", L_CREADERS = Set("r", "b"), C_MAX_RCH = 2, C_MAX_REQ = 2, C_OPEN = true, C_DEPTH = 1) as L from "./link_channels"
  var sPrev: L::ChS
  var sStarted: bool
  val cur: L::ChS = { openCh: openCh, src: src, srcRet: srcRet, toGrant: toGrant, atRot: atRot, made: made, kidGen: kidGen,
                     kidFirst: kidFirst, valid: valid, rr: rr, srcV: srcV, rch: rch, rrAt: rrAt, cfg: cfg, addKid: addKid,
                     joined: joined, pubs: pubs, grants: grants, reqs: reqs, reqFloor: reqFloor, rd: rd, ret: ret }
  val selfOk = not(sStarted) or sPrev == cur or L::cSucc1(sPrev).contains(cur) or not(safety)
  action sInit = all { init, sPrev' = L::csInit(true), sStarted' = false }
  action sStep = all { step, sPrev' = cur, sStarted' = true }
}

module link_ch_scen {
  import lch(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set(), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
             L_MAX_GEN = 1, L_MAX_PP = 4, L_MAX_CP = 4, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
             L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
             L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none",
             L_CSRC = "a", L_CREADERS = Set("r", "b"), C_MAX_RCH = 3, C_MAX_REQ = 3, C_OPEN = true, C_DEPTH = 4).* from "./link_channels"
}

module link_ch_scen_probe_no_window {
  import lch(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set(), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
             L_MAX_GEN = 1, L_MAX_PP = 4, L_MAX_CP = 4, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
             L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
             L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "no_window",
             L_CSRC = "a", L_CREADERS = Set("r", "b"), C_MAX_RCH = 3, C_MAX_REQ = 3, C_OPEN = true, C_DEPTH = 4).* from "./link_channels"
}

module link_ch_scen_depth2 {
  import lch(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set(), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
             L_MAX_GEN = 1, L_MAX_PP = 4, L_MAX_CP = 4, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
             L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
             L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none",
             L_CSRC = "a", L_CREADERS = Set("r", "b"), C_MAX_RCH = 3, C_MAX_REQ = 3, C_OPEN = false, C_DEPTH = 2).* from "./link_channels"
}

module link_ch_scen_cfg {
  import lch(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set(), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
             L_MAX_GEN = 1, L_MAX_PP = 4, L_MAX_CP = 4, L_PAGE = 2, L_MAX_INC = 1, L_MAX_EP = 2, L_KEEP_EP = 1,
             L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"),
             L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2), L_STAGE = 3, L_THIEF = false, L_MUTANT = "none",
             L_CSRC = "a", L_CREADERS = Set("r", "b"), C_MAX_RCH = 3, C_MAX_REQ = 3, C_OPEN = false, C_DEPTH = 4).* from "./link_channels"
}
