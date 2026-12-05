#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Write link_calls.qnt: scenarios that compare the core's call reactions
with the rules of the calls model (models/calls). The admission prefix
`linked` is taken from scenarios.qnt, so that the scenarios reach their
starting state through the core's own admission path; the one change is
that the owner names the target's commanders when admitting it (v = 1).
Run with --check to verify that the file is up to date.
"""

import re
import sys
from pathlib import Path

from core_only import DEFS

HERE = Path(__file__).resolve().parent
OUT = HERE / "link_calls.qnt"
SCEN = HERE / "scenarios.qnt"

MON = r'''  // ------------------------------------------------------------ the calls model
  import calls(MAX_NONCE = 3, MAX_EP = 3, RETAIN = 2, MAX_CALLS = C_MAX_CALLS, MAX_RESETS = C_MAX_RESETS, MAX_HEV = C_MAX_HEV,
               MAX_PP = C_MAX_PP,
               PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> if (C_RNAME == "r") 0 else 1, ("r", 2) -> 0,
                         ("x", 1) -> 0, ("x", 2) -> 0),
               MUTANT = "none") as K from "../calls/calls"

  // The state of the calls model as a record.
  type KS = {
    slots: str -> int, tep: int, issued: int, owner: int -> str, nera: int -> int, era: int, used: int -> bool,
    shown: int -> bool, pp: (str, int) -> int, valid: str -> bool, ppv: int, rep: (str, int, int) -> K::Rep,
    execd: (str, int) -> bool, cm: str -> K::Cmd, vw: (str, int) -> int, hev: int, call: (str, int) -> K::CallR,
    body: (str, int, int) -> K::Body,
  }
  val ksInit: KS = {
    slots: K::DEVS.mapBy(d => 0), tep: 1, issued: 0, owner: K::NONCES.mapBy(n => ""), nera: K::NONCES.mapBy(n => -1),
    era: 0, used: K::NONCES.mapBy(n => false), shown: K::NONCES.mapBy(n => false), pp: C_PP0,
    valid: K::DEVS.mapBy(d => true), ppv: 0, rep: K::BK.mapBy(z => K::NOREP), execd: K::CK.mapBy(z => false),
    cm: K::DEVS.mapBy(d => K::IDLE), vw: C_PP0, hev: 0, call: K::CK.mapBy(z => K::NOCALL), body: K::BK.mapBy(z => K::NOBODY),
  }

  // ------------------------------------------------- the calls steps, restated
  // Each step of calls.qnt (MUTANT none) as a function of a state: the set
  // of its successors, empty when it is not enabled.
  pure def kNamed(x: KS, d: str): bool = K::ACTS.exists(a => x.pp.get((d, a)) > 0)
  pure def kAllowed(x: KS, d: str): bool = d == K::ROOT or (x.valid.get(d) and kNamed(x, d))
  pure def kRightOk(x: KS, d: str, a: int, k: int): bool = k == 3 or (k == x.pp.get((d, a)) and k > 0)
  pure def kEpochOk(x: KS, e: int): bool = e > x.tep - K::RETAIN
  pure def kNewSlot(x: KS, d: str): Set[KS] =
    if (x.issued >= K::MAX_NONCE) Set()
    else
      val n = x.issued + 1
      Set({ ...x, slots: x.slots.set(d, n), issued: n, owner: x.owner.set(n, d), nera: x.nera.set(n, x.era), shown: x.shown.set(n, true) })
  pure def kAnswer(x: KS, d: str): Set[KS] =
    if (not(kAllowed(x, d))) Set()
    else if (x.slots.get(d) != 0) Set({ ...x, shown: x.shown.set(x.slots.get(d), true) })
    else kNewSlot(x, d)
  pure def kMismatch(x: KS, d: str): Set[KS] =
    val cur = x.slots.get(d)
    if (cur == 0) (if (kAllowed(x, d)) kNewSlot(x, d) else Set(x))
    else Set({ ...x, shown: x.shown.set(cur, true) })
  pure def kCall(x: KS, d: str, i: int, b: int, served: bool): Set[KS] =
    val y = x.body.get((d, i, b))
    val k = x.call.get((d, i))
    val cur = x.slots.get(d)
    if (not(y.sent)) Set()
    else if (cur == 0 or y.nonce != cur) kMismatch(x, d)
    else if (not(kEpochOk(x, y.ep))) Set(x)
    else if (x.issued >= K::MAX_NONCE) Set()
    else
      val nxt = x.issued + 1
      val code = if (not(kRightOk(x, d, k.act, k.key))) 1 else if (not(served)) 2 else 0
      Set({ ...x, slots: x.slots.set(d, nxt), issued: nxt, owner: x.owner.set(nxt, d), nera: x.nera.set(nxt, x.era),
            used: x.used.set(y.nonce, true), rep: x.rep.set((d, i, b), { st: 1, code: code, next: nxt }),
            execd: if (code == 0) x.execd.set((d, i), true) else x.execd })
  pure def kForge(x: KS, d: str, n: int): Set[KS] =
    if (not(x.shown.get(n))) Set() else if (x.slots.get(d) != n) kMismatch(x, d) else Set(x)
  pure def kReply(x: KS, d: str, i: int, b: int): Set[KS] =
    val r = x.rep.get((d, i, b))
    val nxt = x.slots.get(d)
    if (r.st != 1) Set()
    else if (x.valid.get(d))
      Set({ ...x, shown: if (d == K::BAD and nxt != 0) x.shown.set(nxt, true) else x.shown, rep: x.rep.set((d, i, b), { ...r, st: 2, next: nxt }) })
    else Set({ ...x, rep: x.rep.set((d, i, b), { ...r, st: 3 }) })
  pure def kReset(x: KS, reboot: bool): Set[KS] =
    if (x.era >= K::MAX_RESETS) Set()
    else Set({ ...x, slots: K::DEVS.mapBy(d => 0), era: x.era + 1,
                    rep: if (reboot) K::BK.mapBy(z => if (x.rep.get(z).st == 1) { ...x.rep.get(z), st: 3 } else x.rep.get(z)) else x.rep })
  pure def kRotate(x: KS): Set[KS] = if (x.tep < K::MAX_EP) Set({ ...x, tep: x.tep + 1 }) else Set()
  pure def kPpChange(x: KS, d: str, a: int, cl: int): Set[KS] =
    if (x.ppv >= K::MAX_PP or not(x.valid.get(d)) or cl == x.pp.get((d, a))) Set()
    else
      val p = x.pp.set((d, a), cl)
      val lost = d != K::ROOT and kNamed(x, d) and not(K::ACTS.exists(z => p.get((d, z)) > 0))
      Set({ ...x, slots: if (lost) x.slots.set(d, 0) else x.slots, pp: p, ppv: x.ppv + 1 })
  pure def kRevoke(x: KS, d: str): Set[KS] =
    if (x.ppv >= K::MAX_PP or d == K::ROOT or not(x.valid.get(d))) Set()
    else Set({ ...x, slots: x.slots.set(d, 0), pp: K::ACTS.fold(x.pp, (acc, z) => acc.set((d, z), 0)), valid: x.valid.set(d, false), ppv: x.ppv + 1 })
  pure def kStart(x: KS, c: str, a: int, idem: bool): Set[KS] =
    val k = x.cm.get(c)
    val cl = x.vw.get((c, a))
    val key = K::ruleKey(c, cl)
    if (not(K::HONEST.contains(c)) or k.ph != 0 or k.gone or k.next > K::MAX_CALLS or key == 0) Set()
    else
      val i = k.next
      val ca = x.call.set((c, i), { on: true, act: a, idem: idem, key: key, cls: cl })
      val k1 = { ...k, next: i + 1, b: 0, tE: false, tM: false, mism: false, rs: 0 }
      if (k.nonce != 0)
        Set({ ...x, shown: x.shown.set(k.nonce, true), cm: x.cm.set(c, { ...k1, nonce: 0, ph: 2 }), call: ca,
              body: x.body.set((c, i, 0), { sent: true, nonce: k.nonce, ep: k.ep, rk: 0 }) })
      else Set({ ...x, cm: x.cm.set(c, { ...k1, ph: 1 }), call: ca })
  pure def kLearn(x: KS, c: str, n: int): Set[KS] =
    val k = x.cm.get(c)
    if (not(K::HONEST.contains(c)) or not(x.shown.get(n)) or not(K::learnOk(k)) or k.ph != 1) Set()
    else Set({ ...x, cm: x.cm.set(c, { ...k, ph: 2 }), body: x.body.set((c, K::curId(k), 0), { sent: true, nonce: n, ep: k.ep, rk: 0 }) })
  pure def kCmdReply(x: KS, c: str, b: int): Set[KS] =
    val k = x.cm.get(c)
    val r = x.rep.get((c, K::curId(k), b))
    if (not(K::HONEST.contains(c)) or not(K::replyOk(k, b, r))) Set()
    else Set({ ...x, cm: x.cm.set(c, { ...k, nonce: r.next, ph: 0, mism: false }) })
  pure def kCmdMismatch(x: KS, c: str, n: int): Set[KS] =
    val k = x.cm.get(c)
    val i = K::curId(k)
    if (not(K::HONEST.contains(c)) or not(x.shown.get(n)) or k.gone or k.ph != 2) Set()
    else if (K::mismatchRetry(k, x.call.get((c, i))))
      Set({ ...x, cm: x.cm.set(c, { ...k, b: k.b + 1, tM: true }), body: x.body.set((c, i, k.b + 1), { sent: true, nonce: n, ep: k.ep, rk: 1 }) })
    else Set({ ...x, cm: x.cm.set(c, { ...k, mism: true }) })
  pure def kClaim(x: KS, c: str, e: int): Set[KS] =
    val k = x.cm.get(c)
    if (not(K::HONEST.contains(c)) or k.gone or e < 1 or e > x.tep or e <= k.ep) Set()
    else Set({ ...x, cm: x.cm.set(c, { ...k, ep: e }) })
  pure def kEpoch(x: KS, c: str, e: int): Set[KS] =
    val k = x.cm.get(c)
    val i = K::curId(k)
    val y = x.body.get((c, i, k.b))
    val ep2 = if (e > k.ep) e else k.ep
    if (not(K::HONEST.contains(c)) or k.gone or k.ph != 2 or e < 1 or e > x.tep or not(K::refusalTaken(k, y, e))) Set()
    else if (K::epochRetry(k, x.call.get((c, i))))
      Set({ ...x, cm: x.cm.set(c, { ...k, ep: ep2, b: k.b + 1, tE: true }), body: x.body.set((c, i, k.b + 1), { sent: true, nonce: y.nonce, ep: e, rk: 2 }) })
    else Set({ ...x, cm: x.cm.set(c, { ...k, ep: ep2 }) })
  pure def kCmdReset(x: KS, c: str): Set[KS] =
    if (not(K::HONEST.contains(c)) or x.hev >= K::MAX_HEV) Set()
    else Set({ ...x, cm: x.cm.set(c, K::afterReset(x.cm.get(c))), hev: x.hev + 1 })
  pure def kGone(x: KS, c: str): Set[KS] =
    val k = x.cm.get(c)
    if (not(K::HONEST.contains(c)) or k.gone) Set()
    else Set({ ...x, cm: x.cm.set(c, { ...k, gone: true, ph: 0, nonce: 0, mism: false }) })
  pure def kView(x: KS, c: str): Set[KS] =
    if (not(K::HONEST.contains(c)) or K::ACTS.forall(a => x.vw.get((c, a)) == x.pp.get((c, a)))) Set()
    else Set({ ...x, vw: K::ACTS.fold(x.vw, (acc, a) => acc.set((c, a), x.pp.get((c, a)))) })
  pure def kBad(x: KS, a: int, key: int, n: int, e: int): Set[KS] =
    val k = x.cm.get(K::BAD)
    val i = k.next
    if (i > K::MAX_CALLS or not(K::hasKey(K::BAD, key)) or not(x.shown.get(n)) or e < 1 or e > x.tep) Set()
    else Set({ ...x, cm: x.cm.set(K::BAD, { ...k, next: i + 1 }), call: x.call.set((K::BAD, i), { on: true, act: a, idem: false, key: key, cls: 0 }),
               body: x.body.set((K::BAD, i, 0), { sent: true, nonce: n, ep: e, rk: 0 }) })

  // Every successor of a state under one calls step.
  pure def kSucc1(x: KS): Set[KS] =
    val BOOL = Set(false, true)
    K::DEVS.fold(Set(), (acc, d) => acc.union(kAnswer(x, d)).union(kRevoke(x, d))
      .union(K::IDS.fold(Set(), (s, i) => s.union(K::BS.fold(Set(), (t, b) => t.union(kReply(x, d, i, b))
                                                   .union(kCall(x, d, i, b, true)).union(kCall(x, d, i, b, false))))))
      .union(K::NONCES.fold(Set(), (s, n) => s.union(kForge(x, d, n))))
      .union(K::ACTS.fold(Set(), (s, a) => s.union(K::CLASSES.fold(Set(), (t, cl) => t.union(kPpChange(x, d, a, cl)))))))
    .union(kReset(x, false)).union(kReset(x, true)).union(kRotate(x))
    .union(K::HONEST.fold(Set(), (acc, c) => acc.union(kCmdReset(x, c)).union(kGone(x, c)).union(kView(x, c))
      .union(K::ACTS.fold(Set(), (s, a) => s.union(kStart(x, c, a, false)).union(kStart(x, c, a, true))))
      .union(K::NONCES.fold(Set(), (s, n) => s.union(kLearn(x, c, n)).union(kCmdMismatch(x, c, n))))
      .union(K::BS.fold(Set(), (s, b) => s.union(kCmdReply(x, c, b))))
      .union(K::EPS.fold(Set(), (s, e) => s.union(kClaim(x, c, e)).union(kEpoch(x, c, e))))))
    .union(K::ACTS.fold(Set(), (acc, a) => acc.union(K::KEYS.fold(Set(), (s, key) => s.union(K::NONCES.fold(Set(), (t, n) =>
      t.union(K::EPS.fold(Set(), (u, e) => u.union(kBad(x, a, key, n, e))))))))))

  // ------------------------------------------------- the observation
  // What the core shows of a calls state: the target's slots, epoch, nonces
  // issued, passport classes and validity; each honest commander's phase,
  // the nonce it holds when idle, the epoch it knows, its retries and resets
  // while a call is in flight, whether the target is gone, and its view of
  // the classes. Everything else (which nonce went to whom, what was shown
  // in the open, call and body numbering, replies) is ghost state.
  // While a call is in flight its action, idempotence and signing key
  // (1 device, 2 user presence, 3 root) are shown too; and per device the
  // number of bodies executed.
  type CO = { ph: int, nonce: int, ep: int, b: int, tE: bool, tM: bool, rs: int, gone: bool, act: int, idem: bool, key: int }
  type KO = { slots: str -> int, tep: int, issued: int, pp: (str, int) -> int, valid: str -> bool, vw: (str, int) -> int,
              cm: str -> CO, execN: str -> int }
  val IDLECO: CO = { ph: 0, nonce: 0, ep: 1, b: 0, tE: false, tM: false, rs: 0, gone: false, act: 0, idem: false, key: 0 }
  pure def coOf(k: K::Cmd, ca: K::CallR): CO =
    if (k.ph == 0) { ...IDLECO, nonce: k.nonce, ep: k.ep, gone: k.gone }
    else { ph: k.ph, nonce: 0, ep: k.ep, b: k.b, tE: k.tE, tM: k.tM, rs: k.rs, gone: k.gone, act: ca.act, idem: ca.idem, key: ca.key }
  pure def kObs(x: KS): KO =
    { slots: x.slots, tep: x.tep, issued: x.issued, pp: x.pp, valid: x.valid, vw: x.vw,
      cm: K::HONEST.mapBy(c => coOf(x.cm.get(c), x.call.get((c, K::curId(x.cm.get(c)))))),
      execN: K::DEVS.mapBy(d => K::IDS.fold(0, (s, i) => K::BS.fold(s, (t, b) =>
        t + (if (x.rep.get((d, i, b)).st > 0 and x.rep.get((d, i, b)).code == 0) 1 else 0)))) }
'''

PROJ = r'''
  // ------------------------------------------------- the projection
  // core commander -> calls device (the instance constant C_RNAME names the
  // calls device of the root device r)
  val CMAP: str -> str = Map("r" -> C_RNAME, "b" -> "b")
  val TGT = "a"
  pure def coreOf(sd: str): str = CMAP.keys().fold("", (acc, c) => if (CMAP.get(c) == sd) c else acc)
  pure def admitted(ns: str -> Node, c: str): bool = ns.get(c).own != NOPP
  pure def tgtKey(n: Node): Key = tgtPp(n, TGT).fold(NOKEY, (acc, p) => p.key)
  pure def b2n(b: bool): int = if (b) 1 else 0
  pure def projOf(ns: str -> Node, ex: Set[Ex]): KO =
    val t = ns.get(TGT)
    val live = K::DEVS.filter(sd => coreOf(sd) != "" and admitted(ns, coreOf(sd)))
    pure def ppOf(sd: str, a: int): int =
      if (not(live.contains(sd))) C_PP0.get((sd, a))
      else
        val c = coreOf(sd)
        val named = t.own.cmd.contains(c)
        val pres = passportOf(t, keyOf(c, ns.get(c))).exists(p => p.pres)
        if (a == 1) b2n(named) else if (named and pres) 2 else 0
    pure def vwOf(sd: str, a: int): int =
      if (not(live.contains(sd))) C_PP0.get((sd, a))
      else
        val c = coreOf(sd)
        val n = ns.get(c)
        val named = tgtPp(n, TGT).exists(p => p.cmd.contains(c))
        if (a == 1) b2n(named) else if (named and n.own.pres) 2 else 0
    pure def cmOf(sd: str): CO =
      if (not(live.contains(sd))) IDLECO
      else
        val n = ns.get(coreOf(sd))
        val f = n.fl.get(TGT)
        val ce = claimEp(n, tgtKey(n))
        val ep = if (ce > 1) ce else 1
        val gone = tgtPp(n, TGT) == Set()
        if (f.call.act == 0) { ...IDLECO, nonce: n.held.get(TGT), ep: ep, gone: gone }
        else { ph: if (f.call.nonce == 0) 1 else 2, nonce: 0, ep: ep, b: b2n(f.rM) + b2n(f.rE), tE: f.rE, tM: f.rM, rs: f.age, gone: gone,
               act: f.call.act, idem: f.idem, key: if (f.call.sk == "dev") 1 else if (f.call.sk == "pres") 2 else 3 }
    { slots: K::DEVS.mapBy(sd => if (coreOf(sd) == "") 0 else t.slots.get(coreOf(sd))),
      tep: t.ep, issued: t.nc, pp: K::PK.mapBy(k => ppOf(k._1, k._2)),
      valid: K::DEVS.mapBy(sd => not(live.contains(sd)) or validKey(t, keyOf(coreOf(sd), ns.get(coreOf(sd))))),
      vw: K::PK.mapBy(k => vwOf(k._1, k._2)), cm: K::HONEST.mapBy(sd => cmOf(sd)),
      execN: K::DEVS.mapBy(sd => if (coreOf(sd) == "") 0 else ex.filter(e => e.tgt.dev == TGT and e.call.cmdr.dev == coreOf(sd)).size()) }
  // The link starts once the target is admitted and every admitted
  // commander and the target hold each other's passports.
  pure def setupOf(ns: str -> Node): bool =
    val t = ns.get(TGT)
    t.own != NOPP and CMAP.keys().forall(c => not(admitted(ns, c))
      or (tgtPp(ns.get(c), TGT) != Set() and passportOf(t, keyOf(c, ns.get(c))) != Set()))

  // ------------------------------------------------- the search
  pure def coDist(a: CO, b: CO): int =
    b2n(a.act != b.act) + b2n(a.idem != b.idem) + b2n(a.key != b.key) + b2n(a.ph != b.ph) + b2n(a.nonce != b.nonce) + b2n(a.ep != b.ep) + b2n(a.b != b.b) + b2n(a.tE != b.tE) + b2n(a.tM != b.tM)
      + b2n(a.rs != b.rs) + b2n(a.gone != b.gone)
  pure def kDist(a: KO, b: KO): int =
    b2n(a.tep != b.tep) + b2n(a.issued != b.issued) + K::DEVS.fold(0, (s, d) => s + b2n(a.execN.get(d) != b.execN.get(d)))
      + K::DEVS.fold(0, (s, d) => s + b2n(a.slots.get(d) != b.slots.get(d)) + b2n(a.valid.get(d) != b.valid.get(d)))
      + K::PK.fold(0, (s, k) => s + b2n(a.pp.get(k) != b.pp.get(k)) + b2n(a.vw.get(k) != b.vw.get(k)))
      + K::HONEST.fold(0, (s, c) => s + coDist(a.cm.get(c), b.cm.get(c)))
  // The core sends a reply in the same step as the call: every reply due is sent.
  pure def kEager(x: KS): KS =
    K::BK.fold(x, (y, z) => if (y.rep.get(z).st == 1) kReply(y, z._1, z._2, z._3).fold(y, (acc, w) => w) else y)
  pure def kToward(xs: Set[KS], t: KO): Set[KS] =
    xs.union(xs.fold(Set(), (acc, x) => {
      val dx = kDist(kObs(x), t)
      if (dx == 0) acc else acc.union(kSucc1(x).map(y => kEager(y)).filter(y => kDist(kObs(y), t) < dx))
    }))
  pure def kSearch(xs: Set[KS], t: KO): Set[KS] =
    1.to(C_DEPTH).fold(xs, (s, i) => kToward(s, t)).filter(y => kObs(y) == t)

  // The one-step obligations (step 2) cannot search: from a calls state x
  // and the projection t of the core state after a step, `kCanon` applies
  // the calls steps in a fixed order of stages, and the obligation is that
  // one of its results shows t. A stage keeps its input and adds every
  // result of one step of its kind that brings the observation closer to
  // t. The order: the target's passports (per device), the target's host,
  // each commander's view and resets, each commander's own steps, what the
  // target receives (per device), then a call nobody may make. The monitor
  // checks in the scenarios that the fixed order finds what the search
  // finds (`linkCallsFixed`).
  pure def kStage(xs: Set[KS], t: KO, f: (KS) => Set[KS]): Set[KS] =
    xs.union(xs.fold(Set(), (acc, x) => {
      val dx = kDist(kObs(x), t)
      if (dx == 0) acc else acc.union(f(x).map(y => kEager(y)).filter(y => kDist(kObs(y), t) < dx))
    }))
  pure def gEnv(x: KS, d: str): Set[KS] =
    kRevoke(x, d).union(K::ACTS.fold(Set(), (s, a) => s.union(K::CLASSES.fold(Set(), (u, cl) => u.union(kPpChange(x, d, a, cl))))))
  pure def gHost(x: KS): Set[KS] = kReset(x, false).union(kReset(x, true)).union(kRotate(x))
  pure def gCmdEnv(x: KS, c: str): Set[KS] = kCmdReset(x, c).union(kGone(x, c)).union(kView(x, c))
  pure def gCmd(x: KS, c: str): Set[KS] =
    K::ACTS.fold(Set(), (s, a) => s.union(kStart(x, c, a, false)).union(kStart(x, c, a, true)))
      .union(K::NONCES.fold(Set(), (s, n) => s.union(kLearn(x, c, n)).union(kCmdMismatch(x, c, n))))
      .union(K::BS.fold(Set(), (s, b) => s.union(kCmdReply(x, c, b))))
      .union(K::EPS.fold(Set(), (s, e) => s.union(kClaim(x, c, e)).union(kEpoch(x, c, e))))
  pure def gTgt(x: KS, d: str): Set[KS] =
    kAnswer(x, d)
      .union(K::IDS.fold(Set(), (s, i) => s.union(K::BS.fold(Set(), (u, b) => u.union(kReply(x, d, i, b))
                                                   .union(kCall(x, d, i, b, true)).union(kCall(x, d, i, b, false))))))
      .union(K::NONCES.fold(Set(), (s, n) => s.union(kForge(x, d, n))))
  pure def gBad(x: KS): Set[KS] =
    K::ACTS.fold(Set(), (acc, a) => acc.union(K::KEYS.fold(Set(), (s, key) => s.union(K::NONCES.fold(Set(), (u, n) =>
      u.union(K::EPS.fold(Set(), (w, e) => w.union(kBad(x, a, key, n, e)))))))))
  pure def kCanon(x: KS, t: KO): Set[KS] =
    val s1 = K::DEVS.fold(Set(x), (xs, d) => kStage(xs, t, y => gEnv(y, d)))
    val s2 = kStage(s1, t, y => gHost(y))
    val s3 = K::HONEST.fold(s2, (xs, c) => kStage(xs, t, y => gCmdEnv(y, c)))
    val s4 = K::HONEST.fold(s3, (xs, c) => kStage(xs, t, y => gCmd(y, c)))
    val s5 = K::DEVS.fold(s4, (xs, d) => kStage(xs, t, y => gTgt(y, d)))
    kStage(s5, t, y => gBad(y)).filter(y => kObs(y) == t)
  pure def kFixedOk(x: KS, t: KO): bool = kObs(x) == t or kCanon(x, t) != Set()

  // ------------------------------------------------- the monitor
  // `cBel` holds the calls states that agree with the previous core state
  // (empty before the link starts); the check compares them with the
  // current one.
  var cBel: Set[KS]
  // scenario helper: the frames present when a scenario marks a point, so
  // that later steps can take only frames sent after it
  var netMark: Set[Frame]
  def proj: KO = projOf(nodes, execd)
  def setup: bool = setupOf(nodes)
  pure def nextBel(b: Set[KS], t: KO): Set[KS] = if (b.exists(x => kObs(x) == t)) b.filter(x => kObs(x) == t) else kSearch(b, t)
  def started: bool = cBel != Set()
  def belNow: Set[KS] =
    if (started) nextBel(cBel, proj) else if (setup) Set(ksInit).filter(x => kObs(x) == proj) else Set()
  val linkCalls = (not(started) and not(setup)) or belNow != Set()
  // the fixed order finds a successor from some state of the set
  val linkCallsFixed = not(started) or belNow == Set() or cBel.exists(x => kFixedOk(x, proj))
  // whether the fixed order missed at an earlier step of a scenario
  var fixedMiss: bool
  val fixedAll = not(fixedMiss) and linkCallsFixed
  action linkInitAction = all { init, cBel' = Set(), netMark' = Set(), fixedMiss' = false }
  action lk(a: bool): bool = all { a, cBel' = { val b = belNow if (b == Set()) cBel else b }, netMark' = netMark, fixedMiss' = (fixedMiss or not(linkCallsFixed)) }
  action lkMark(a: bool): bool = all { a, cBel' = { val b = belNow if (b == Set()) cBel else b }, netMark' = net, fixedMiss' = (fixedMiss or not(linkCallsFixed)) }
  action deliverFresh(src: str, dst: str, t: str, p: (Msg) => bool): bool = {
    val all_ = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and p(f.m))
    // a frame sent again equal to an old one is on the network once
    val fresh_ = all_.exclude(netMark)
    val fs = if (fresh_ != Set()) fresh_ else all_
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }
  val ok = linkCalls and fixedAll
'''

HEAD = '''// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Generated by make_link_calls.py from scenarios.qnt (the admission prefix
// `linked`). Do not edit; edit the script.
//
// Link of the core model to the calls model: scenarios on the core's call
// reactions. Roles: the call target a of the core is the target of the
// calls model; the core's commander b is the calls commander a when its
// passport carries a user-presence key and b otherwise; the root device r
// is r, named as a commander (CMDRS = {b, r}), so that its classes are
// those of the calls model's starting passport; the adversary is x. The
// module lcall_scen_unnamed keeps the core's own CMDRS = {b}, where r is
// not named and signs with the root key.

module lcall_scen {
  const MUT: str
  const L_CMDRS: Set[str]
  // the calls device of the root device r, and the target's starting passport
  const C_RNAME: str
  const C_PP0: (str, int) -> int
  // bounds of the calls model at the link, and the searched length
  const C_MAX_CALLS: int
  const C_MAX_RESETS: int
  const C_MAX_HEV: int
  const C_MAX_PP: int
  const C_DEPTH: int
  import core(DEVICES = Set("r", "a", "b"), REINST = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "r"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 3, MAX_PP = 4, MAX_CP = 6, PAGE = 1, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = L_CMDRS, MAX_N = 3,
              QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, THIEF = true, MUTANT = MUT, TRACK = true).* from "./core"

''' + DEFS + MON + PROJ + '''
  val I = NOIN

'''

TAIL = '''
  // The link holds along the admission and a call with its reply.
  run linkedTest =
    linked.expect(ok and started)
  run callOkTest =
    idemCalled
      .expect(ok)
      .then(deliver("a", "r", "Reply"))
      .expect(ok and nodes.get("r").fl.get("a").call.act == 0)

  // r calls a's automatic action 1, marked idempotent, and the body with
  // nonce 1 is executed; its reply stays in the network.
  run idemCalled =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliverCallNonce("r", "a", 1))
      .expect(execd.size() == 1)

  // K3 (Table 12.3, calls cmdLearn): a commander with no call in flight
  // drops a nonce answer. Here the answer of the first call, replayed after
  // the reply, would replace the next nonce the reply gave.
  run k3IdleNonceTest =
    idemCalled
      .then(deliver("a", "r", "Reply"))
      .expect(nodes.get("r").held.get("a") == 2 and nodes.get("r").fl.get("a").call.act == 0)
      .then(deliver("a", "r", "Nonce"))
      .expect(nodes.get("r").held.get("a") == 2)

  // K6 (R-CALL-13, calls replyOk): the reply to an earlier body of the call
  // in flight ends the call. The adversary replays the executed body, the
  // mismatch refusal makes the commander retry the idempotent call over
  // nonce 2, then the withheld reply to the first body arrives.
  run k6EarlierReplyTest =
    idemCalled
      .then(deliverCallNonce("r", "a", 1))
      .then(deliver("a", "r", "Refusal"))
      .expect(nodes.get("r").fl.get("a").rM and nodes.get("r").fl.get("a").call.nonce == 2)
      .then(deliverX("a", "r", "Reply", 0))
      .expect(nodes.get("r").fl.get("a").call.act == 0)

  // A sealing key claim of epoch e, delivered on its own.
  action deliverClaimEp(src: str, dst: str, e: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "SealClaim" and f.m.cl.ep == e)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "SealClaim", peer: src, m: f.m }) }
  }

  // K2 (R-CALL-13, calls refusalTaken): a stale-epoch refusal is taken when
  // its claim is not below the known epoch and above the epoch the call was
  // sealed to. a rotates after r learned epoch 1; the body sealed to epoch 1
  // is refused; the new claim reaches r on its own first, then the refusal
  // carrying the same claim: r retries the call.
  run k2ClaimFirstTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .expect(nodes.get("r").fl.get("a").call.ep == 1)
      .expect(nodes.get("r").fl.get("a").call.sk == "dev")
      .then(deliverCallNonce("r", "a", 1))
      .expect(net.exists(f => f.m.t == "Refusal" and f.m.x == 1))
      .then(deliverClaimEp("a", "r", 3))
      .then(deliver("a", "r", "Refusal"))
      .expect(nodes.get("r").fl.get("a").rE)

  // The monitor's view of K3 and K1: the core's reaction has no calls step.
  run k3MonitorTest =
    idemCalled
      .then(deliver("a", "r", "Reply"))
      .expect(ok)
      .then(deliver("a", "r", "Nonce"))
      .expect(ok)
  run k1MonitorTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliverCallNonce("r", "a", 1))
      .expect(ok)
      .then(deliver("a", "r", "Refusal"))
      .expect(ok)

  // Probes: under the core mutants keep_slot and no_nonce a replayed body
  // executes again, under retry_conf a confirmation-class call is retried;
  // the monitor must report each (modules lcall_probe_*). With the correct
  // core these runs hold.
  run replayProbe =
    idemCalled
      .then(deliverCallNonce("r", "a", 1))
      .expect(ok)
  run confRetryProbe =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 2 }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliverCallNonce("r", "a", 1))
      .then(deliver("a", "r", "Refusal"))
      .expect(ok)

  // K7 (R-MEM-19, R-KEY-1: a new instance is a new device; the sealing
  // epoch and the calls state belong to the device key): r's call to a is
  // in flight when a starts as a new instance and is admitted again; once r
  // holds the checkpoint and passport of the new key, the call to the old
  // key has ended (the old key is gone).
  run k7NewInstanceTest =
    idemCalled
      .expect(nodes.get("r").fl.get("a").call.act != 0)
      .mark(take("a", { ...I, row: "Start", fail: true, s: 1 }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 2 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))
      .then(take("r", { ...I, row: "LinkDown", peer: "a" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliverFresh("r", "a", "LinkInit", m => true))
      .then(deliverFresh("a", "r", "LinkReply", m => true))
      .then(deliverFresh("a", "r", "Get", m => m.x == 6))
      .then(deliverFresh("r", "a", "IntroHello", m => true))
      .then(deliverFresh("r", "a", "BusKeys", m => true))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverFresh("a", "r", "Get", m => m.x == 4))
      .then(deliverFresh("r", "a", "SealClaim", m => true))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverFresh("a", "r", "IntroRequest", m => true))
      .expect(nodes.get("r").jq.size() == 1)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 2, s: 1 }, rights: FULL, v: 1 }))
      .then(take("r", { ...I, row: "KeyResult" }))
      .expect(tgtPp(nodes.get("r"), "a").exists(p => p.key.inc == 2))
      .expect(nodes.get("r").fl.get("a").call.act == 0)

  // Probe of the core-only property K7: the step of k7NewInstanceTest in
  // which r signs the admission of a's new key with the root key keeps K7.
  run k7CoreOnlyTest =
    idemCalled
      .expect(nodes.get("r").fl.get("a").call.act != 0)
      .mark(take("a", { ...I, row: "Start", fail: true, s: 1 }))
      .then(take("a", { ...I, row: "OpNoBus", op: "makeCode", ik: 2 }))
      .then(take("r", { ...I, row: "OpMember", op: "acceptCode", ik: 2, s: 1 }))
      .then(take("r", { ...I, row: "LinkDown", peer: "a" }))
      .then(take("r", { ...I, row: "LinkUp", peer: "a", init: true, streams: true }))
      .then(take("a", { ...I, row: "LinkUp", peer: "r", init: false, streams: true }))
      .then(deliverFresh("r", "a", "LinkInit", m => true))
      .then(deliverFresh("a", "r", "LinkReply", m => true))
      .then(deliverFresh("a", "r", "Get", m => m.x == 6))
      .then(deliverFresh("r", "a", "IntroHello", m => true))
      .then(deliverFresh("r", "a", "BusKeys", m => true))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverFresh("a", "r", "Get", m => m.x == 4))
      .then(deliverFresh("r", "a", "SealClaim", m => true))
      .then(take("a", { ...I, row: "TimeReset" }))
      .then(deliverFresh("a", "r", "IntroRequest", m => true))
      .expect(nodes.get("r").jq.size() == 1)
      .then(take("r", { ...I, row: "OpRoot", op: "admit", jr: nodes.get("r").jq.fold(NOJR, (a, j) => j), key: { dev: "a", inc: 2, s: 1 }, rights: FULL, v: 1 }))
      .expect(coStepIn("K7", "r", { ...I, row: "KeyResult" }, "HostKeyResult"))

  // The K1 runs need r unnamed (module lcall_scen_unnamed).
  // K1 (R-CALL-13, R-CORE-2): a call signed with the root key is never
  // retried automatically. r is not named, signs action 1 with the root key,
  // a rotates its sealing key, and the stale-epoch refusal comes back.
  run k1RootRetryTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .expect(nodes.get("r").fl.get("a").call.sk == "root")
      .then(deliverCallNonce("r", "a", 1))
      .then(deliver("a", "r", "Refusal"))
      .expect(not(nodes.get("r").fl.get("a").rE))
  // the same with a mismatch: the executed body replayed, the refusal comes back
  run k1RootMismatchTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliverCallNonce("r", "a", 1))
      .then(deliverCallNonce("r", "a", 1))
      .then(deliver("a", "r", "Refusal"))
      .expect(not(nodes.get("r").fl.get("a").rM))

  // Probes of the core-only property K1 (module lcall_scen_unnamed): the
  // step of each K1 run that takes the refusal keeps K1.
  run k1CoreOnlyTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(take("a", { ...I, row: "TimeRotate" }))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .expect(nodes.get("r").fl.get("a").call.sk == "root")
      .then(deliverCallNonce("r", "a", 1))
      .expect(net.filter(f => f.src == "a" and f.dst == "r" and f.m.t == "Refusal").forall(f => coStep("K1", "r", "a", f.m)))
  run k1MismatchCoreOnlyTest =
    linked
      .then(take("r", { ...I, row: "OpMember", op: "invoke", peer: "a", v: 1, init: true }))
      .then(deliverX("r", "a", "Get", 4))
      .then(deliverClaim("a", "r", "a"))
      .then(deliver("r", "a", "NonceRequest"))
      .then(deliver("a", "r", "Nonce"))
      .then(deliverCallNonce("r", "a", 1))
      .then(deliverCallNonce("r", "a", 1))
      .expect(net.filter(f => f.src == "a" and f.dst == "r" and f.m.t == "Refusal").forall(f => coStep("K1", "r", "a", f.m)))
}

module lcall_scen_named {
  import lcall_scen(MUT = "none", L_CMDRS = Set("b", "r"), C_RNAME = "a",
                    C_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0),
                    C_MAX_CALLS = 2, C_MAX_RESETS = 2, C_MAX_HEV = 2, C_MAX_PP = 2, C_DEPTH = 3).* from "./link_calls"
}
module lcall_scen_unnamed {
  import lcall_scen(MUT = "none", L_CMDRS = Set("b"), C_RNAME = "r",
                    C_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 0, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0),
                    C_MAX_CALLS = 2, C_MAX_RESETS = 2, C_MAX_HEV = 2, C_MAX_PP = 2, C_DEPTH = 3).* from "./link_calls"
}
module lcall_probe_keep_slot {
  import lcall_scen(MUT = "keep_slot", L_CMDRS = Set("b", "r"), C_RNAME = "a",
                    C_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0),
                    C_MAX_CALLS = 2, C_MAX_RESETS = 2, C_MAX_HEV = 2, C_MAX_PP = 2, C_DEPTH = 3).* from "./link_calls"
}
module lcall_probe_no_nonce {
  import lcall_scen(MUT = "no_nonce", L_CMDRS = Set("b", "r"), C_RNAME = "a",
                    C_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0),
                    C_MAX_CALLS = 2, C_MAX_RESETS = 2, C_MAX_HEV = 2, C_MAX_PP = 2, C_DEPTH = 3).* from "./link_calls"
}
module lcall_probe_retry_conf {
  import lcall_scen(MUT = "retry_conf", L_CMDRS = Set("b", "r"), C_RNAME = "a",
                    C_PP0 = Map(("a", 1) -> 1, ("a", 2) -> 2, ("b", 1) -> 1, ("b", 2) -> 0, ("r", 1) -> 1, ("r", 2) -> 0, ("x", 1) -> 0, ("x", 2) -> 0),
                    C_MAX_CALLS = 2, C_MAX_RESETS = 2, C_MAX_HEV = 2, C_MAX_PP = 2, C_DEPTH = 3).* from "./link_calls"
}
'''


def generate():
    s = SCEN.read_text()
    start = s.index("  run linked =")
    end = s.index("\n\n", start)
    # the owner names the target's commanders at admission (v = 1, cmdFor)
    lk = s[start:end]
    adm = 'key: { dev: "a", inc: 1, s: 1 }, rights: FULL }))'
    assert lk.count(adm) == 1
    lk = lk.replace(adm, 'key: { dev: "a", inc: 1, s: 1 }, rights: FULL, v: 1 }))')
    lk = lk.replace("\n    init\n", "\n    linkInitAction\n")
    return HEAD + linked_steps(lk) + "\n" + fixed_checks(linked_steps(TAIL))


def fixed_checks(text):
    # a run that ends in an expectation on the core alone also checks,
    # just before it, that the fixed order found every step so far
    lines = text.split("\n")
    out, i = [], 0
    while i < len(lines):
        if not lines[i].startswith("  run "):
            out.append(lines[i])
            i += 1
            continue
        j = i + 1
        while j < len(lines) and lines[j].startswith("    "):
            j += 1
        run = lines[i:j]
        last = run[-1].strip()
        if last.startswith(".expect(") and "ok" not in last:
            run.insert(len(run) - 1, run[-1][:len(run[-1]) - len(run[-1].lstrip())] + ".expect(fixedAll)")
        out.extend(run)
        i = j
    return "\n".join(out)


def linked_steps(text):
    # every step of a run goes through the monitor
    out = []
    for line in text.split("\n"):
        # a step written .mark(X) also marks the frames on the network as old
        m = re.match(r"^(\s*)\.(then|mark)\((.*)\)$", line)
        if m:
            w = "lkMark" if m.group(2) == "mark" else "lk"
            line = m.group(1) + ".then(" + w + "(" + m.group(3) + "))"
        out.append(line)
    return "\n".join(out)


if __name__ == "__main__":
    text = generate()
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            sys.exit(f"{OUT.name} is out of date: run {Path(__file__).name}")
        print(f"{OUT.name} is up to date")
    else:
        OUT.write_text(text)
        print(f"wrote {OUT.name}")
