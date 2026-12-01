// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Device enrollment: introduction keys carried outside the bus in both
// directions (a pairing code made by the device, an invitation made by the
// root device), the introduction request, the join request through any
// member, the root device's queue of requests, and admission by the owner
// with the fingerprint (Section 7, Appendix B, Section B.11). This is the
// second of the small models of gate G0 (see README.md); the core model
// (models/core) is linked to it by a monitor on every branch of its step.
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures, hashes and sealing are perfect (Tamarin covers them). An
//   introduction request is named by its content: the device key, the
//   introduction key, the generation and the sealing epoch it was sealed
//   to. The device's signature binds the key, the presence key, the name,
//   the introduction key and the generation, so nobody can move a request
//   of an honest device to another introduction, key or generation, or
//   change what it carries; only the honest device makes it.
// - One bus. A pairing code read by the adversary can take the device into a
//   bus of the adversary's own (N10); that admits nobody here, and the
//   model keeps only what the adversary can do in this bus with the code.
// - The members that forward are fixed: an honest member `a`, the root
//   device `r` (rule 7 of Section B.11), and a compromised member `c` that
//   shares everything with the network adversary. Membership, revocation
//   and root change records are the membership model's; here a root change
//   is one event that moves the generation, and the passports of the past
//   generation stop counting (their reissue is a membership step).
// - An acceptor's checkpoint is taken as current when it checks an
//   invitation, and its copy of the generation as the Root's. A stale
//   acceptor only answers IntroAbort more often, and an abort is a hint
//   that the device ignores (rule 5), as it ignores the adversary's.
// - The acceptor's own store of join requests and its quota at a relay
//   belong to the relay model; here a request reaches the Root through an
//   acceptor whenever the acceptor's checks hold, any number of times.
// - Rights and permits are the owner's input at the admission and travel
//   in no message (note 2 of Section B.11); they are left out.
module enrollment {
  // ---------------------------------------------------------------- parameters
  const JOINERS: Set[str]   // honest devices that enroll; a device key is named by its device
  const PRESENCE: Set[str]  // joiners with a user-presence key
  const MAX_IK: int         // introduction keys made in a run
  const MAX_GEN: int        // highest root generation
  const MAX_EP: int         // highest sealing key epoch of the root device
  const QJ: int             // join requests the root device keeps per member (Section 13.2)
  const MUTANT: str         // "none", or a deliberate defect (R-VER-2)

  // --------------------------------------------------------------------- names
  val ADV = "x"             // the adversary's own device key
  val BAD = "c"             // the compromised member
  val HACCS = Set("a", "r") // honest members that forward: a member and the root device
  val ACCS = HACCS.union(Set(BAD))
  val KEYS = JOINERS.union(Set(ADV))
  val NAMES = KEYS
  val PRESALL = KEYS.union(Set("none"))
  val IKS = 1.to(MAX_IK)
  val GENS = 1.to(MAX_GEN)
  val EPS = 1.to(MAX_EP)
  val RQK = tuples(IKS, KEYS)
  val SNT = tuples(JOINERS, IKS, GENS, EPS)
  pure def presOf(d: str): str = if (PRESENCE.contains(d)) d else "none"
  pure def max(a: int, b: int): int = if (a > b) a else b

  // --------------------------------------------------------------------- types
  // A device: its introduction key (0 none), the generation it was given (0
  // not yet learned), the sealing epoch of the root device it knows (0
  // none), and whether it has verified its own passport.
  type Dev = { ik: int, gen: int, ep: int, mem: bool }
  // An introduction key: "code" (made by the device `dev`) or "inv" (made by
  // the Root of generation `gen`, placed into `dev`); `open`: listed among
  // the open invitations of the Root's checkpoint; `used`: ghost, it has
  // admitted a key; `adv`: the adversary holds a copy (N10).
  type Ik = { kind: str, dev: str, gen: int, open: bool, used: bool, adv: bool }
  // An introduction request as the Root opens it.
  type Req = { key: str, ik: int, gen: int, ep: int, pres: str, name: str }
  // A request waiting for the owner on the root device, by (introduction
  // key, device key): the member that forwarded it and what it carries.
  type Q = { on: bool, acc: str, pres: str, name: str }
  // A passport of the current generation, by device key, with ghosts: the
  // introduction it was admitted under, whether as an invitation, the
  // fingerprint the owner named ("" for an invitation), and who issued it.
  type Pp = { on: bool, pres: str, name: str, ik: int, inv: bool, fp: str, via: str }

  val NODEV: Dev = { ik: 0, gen: 0, ep: 0, mem: false }
  val NOIK: Ik = { kind: "", dev: "", gen: 0, open: false, used: false, adv: false }
  val NOQ: Q = { on: false, acc: "", pres: "", name: "" }
  val NOPP: Pp = { on: false, pres: "", name: "", ik: 0, inv: false, fp: "", via: "" }

  // ----------------------------------------------------------------- variables
  var gen: int                       // the Root's generation
  var ep: int                        // the root device's sealing key epoch
  var ikNext: int                    // introduction keys made so far
  var iks: int -> Ik
  var codeAt: (int, str) -> bool     // honest members whose application was given the code
  var dv: str -> Dev
  var sent: (str, int, int, int) -> bool   // requests honest devices sent: (key, ik, gen, epoch)
  var rq: (int, str) -> Q            // requests waiting for the owner
  var pp: str -> Pp                  // passports of the current generation
  var broken: Set[str]               // monitor: violated step properties
  var seen: Set[str]                 // ghost: behaviours that happened (witnesses)

  // ----------------------------------------------------------- the checks
  // The request an honest device sends with its introduction.
  pure def reqOf(d: str, x: Dev): Req = { key: d, ik: x.ik, gen: x.gen, ep: x.ep, pres: presOf(d), name: d }
  // The signature of the introduction key verifies: an honest device signs
  // with its own introduction, the adversary with a copy it holds.
  def introSig(r: Req, honest: bool): bool = honest or iks.get(r.ik).adv
  // The device's own signature verifies (R-JOIN-11): only an honest device
  // signs for its key, so a request for an honest key that the adversary
  // made does not verify; the mutant sig_key_only skips the check.
  pure def devSig(r: Req, honest: bool): bool = honest or r.key == ADV or MUTANT == "sig_key_only"
  // An acceptor's checks (R-JOIN-11, step 5 of Section B.11): the
  // generation, the signature of the introduction key, and that the
  // introduction is open at this acceptor. The compromised member forwards
  // anything.
  def accOk(acc: str, r: Req, honest: bool): bool =
    acc == BAD or and {
      r.gen == gen, introSig(r, honest),
      val k = iks.get(r.ik)
      if (k.kind == "inv") k.open and k.gen == gen else k.kind == "code" and codeAt.get((r.ik, acc)),
    }
  // The root device's checks on receipt (R-JOIN-11, rule 6): its current
  // generation, an epoch whose sealing key it still holds (the replaced
  // ones are destroyed, A9), both signatures, and a key that holds no valid
  // passport.
  def rootOk(r: Req, honest: bool): bool = and {
    r.gen == gen, r.ep == ep, introSig(r, honest), devSig(r, honest),
    not(pp.get(r.key).on) or MUTANT == "no_member_drop",
  }
  // Admission of a waiting request: as an invitation when its key is open
  // among the Root's invitations, otherwise only with the fingerprint the
  // owner names, which must be the key's (R-JOIN-6, R-JOIN-9).
  pure def asInvOf(k: Ik, g: int): bool = k.kind == "inv" and k.open and (k.gen == g or MUTANT == "old_invite")
  def admitOk(i: int, k: str, fp: str): bool = and {
    rq.get((i, k)).on,
    asInvOf(iks.get(i), gen) or fp == k or MUTANT == "no_fingerprint_compare",
    not(pp.get(k).on) or MUTANT == "no_member_drop",
  }

  // A device learns the generation from an IntroHello, keeps the newest
  // sealing key claim of the root device (its request is sealed to it), and
  // becomes a member when its own passport verifies, erasing the
  // introduction (R-JOIN-2, R-JOIN-10).
  pure def onHello(x: Dev, g: int): Dev = { ...x, gen: g }
  pure def onClaim(x: Dev, e: int): Dev = { ...x, ep: if (MUTANT == "no_reseal" and x.ep > 0) x.ep else max(x.ep, e) }
  pure def onPassport(x: Dev): Dev = { ...NODEV, mem: true }

  // ------------------------------------------------------------------ commit
  // Every step goes through here. The monitor: an introduction ends only by
  // a new one, the device's own passport, a root change record of a higher
  // generation, or a reboot of a joiner with a code (R-JOIN-10, rule 4);
  // `ends` names the devices whose introduction this step may end.
  action commit(g: int, e: int, n: int, k: int -> Ik, ca: (int, str) -> bool, d: str -> Dev,
                s: (str, int, int, int) -> bool, q: (int, str) -> Q, p: str -> Pp,
                ends: Set[str], bad: Set[str], tags: Set[str]): bool = {
    val lost = JOINERS.filter(j => dv.get(j).ik != 0 and d.get(j).ik != dv.get(j).ik and not(ends.contains(j)))
    all {
      gen' = g, ep' = e, ikNext' = n, iks' = k, codeAt' = ca, dv' = d, sent' = s, rq' = q, pp' = p,
      broken' = broken.union(bad).union(if (lost != Set()) Set("keptIntro") else Set()),
      seen' = seen.union(tags),
    }
  }
  action keep(d: str -> Dev, ends: Set[str], tags: Set[str]): bool =
    commit(gen, ep, ikNext, iks, codeAt, d, sent, rq, pp, ends, Set(), tags)

  // ------------------------------------------------------------ introductions
  // A joiner's core makes a pairing code; a new code replaces the previous
  // introduction (R-JOIN-1, R-JOIN-10).
  action makeCode(d: str): bool = all {
    not(dv.get(d).mem), ikNext < MAX_IK,
    val i = ikNext + 1
    commit(gen, ep, i, iks.set(i, { ...NOIK, kind: "code", dev: d }), codeAt,
      dv.set(d, { ...NODEV, ik: i }), sent, rq, pp, Set(d), Set(), Set()),
  }
  // The joiner's application gives the code to a member's application; the
  // compromised member shares it with the adversary.
  action giveCode(i: int, acc: str): bool = all {
    iks.get(i).kind == "code",
    if (acc == BAD) commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, adv: true }), codeAt, dv, sent, rq, pp, Set(), Set(), Set())
    else commit(gen, ep, ikNext, iks, codeAt.set((i, acc), true), dv, sent, rq, pp, Set(), Set(), Set()),
  }
  // The root device makes an invitation; the next checkpoint lists it
  // (R-JOIN-9).
  action invite: bool = all {
    ikNext < MAX_IK,
    val i = ikNext + 1
    commit(gen, ep, i, iks.set(i, { ...NOIK, kind: "inv", gen: gen, open: true }), codeAt, dv, sent, rq, pp,
      Set(), Set(), Set("invited")),
  }
  // The owner places an invitation into a device; it replaces the previous
  // introduction (R-JOIN-10).
  action placeInv(i: int, d: str): bool = all {
    iks.get(i).kind == "inv", iks.get(i).dev == "", not(dv.get(d).mem),
    commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, dev: d }), codeAt,
      dv.set(d, { ...NODEV, ik: i, gen: iks.get(i).gen }), sent, rq, pp, Set(d), Set(), Set()),
  }
  // The owner cancels an open invitation: the next checkpoint no longer
  // lists it (R-JOIN-9).
  action cancelInv(i: int): bool = all {
    iks.get(i).open,
    commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, open: false }), codeAt, dv, sent, rq, pp, Set(), Set(), Set()),
  }
  // The adversary obtains a copy of an introduction: an invitation copied on
  // its way, a code read by someone else (N10).
  action steal(i: int): bool = all {
    iks.get(i).kind != "", not(iks.get(i).adv),
    commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, adv: true }), codeAt, dv, sent, rq, pp, Set(), Set(), Set("stolen")),
  }

  // ------------------------------------------------------------------ devices
  // A joiner verifies an IntroHello with its code and learns the generation
  // (R-JOIN-2): from an honest member that holds the code, the current one;
  // from the adversary with a copy of the code, any.
  action hello(d: str, g: int, fromAdv: bool): bool = {
    val x = dv.get(d)
    all {
      x.ik != 0, iks.get(x.ik).kind == "code", x.gen == 0,
      if (fromAdv) iks.get(x.ik).adv else (g == gen and HACCS.exists(a => codeAt.get((x.ik, a)))),
      keep(dv.set(d, onHello(x, g)), Set(), Set()),
    }
  }
  // The device receives a sealing key claim of the root device: the current
  // one, or an older one replayed (R-JOIN-10, rule 4).
  action claim(d: str, e: int): bool = {
    val x = dv.get(d)
    all { x.ik != 0, x.gen > 0, 1 <= e, e <= ep, keep(dv.set(d, onClaim(x, e)), Set(), Set()) }
  }
  // A verified root change record of a higher generation closes the
  // introduction (R-JOIN-2, rule 1).
  action closeRc(d: str): bool = {
    val x = dv.get(d)
    all { x.ik != 0, x.gen > 0, x.gen < gen, keep(dv.set(d, NODEV), Set(d), Set("introClosed")) }
  }
  // The device sends its request, sealed to the newest claim it holds.
  action sendReq(d: str): bool = {
    val x = dv.get(d)
    all {
      x.ik != 0, x.gen > 0, x.ep > 0,
      commit(gen, ep, ikNext, iks, codeAt, dv, sent.set((d, x.ik, x.gen, x.ep), true), rq, pp, Set(), Set(), Set()),
    }
  }
  // An IntroAbort or NotFound, from anyone: a hint, reported, and the
  // introduction stays (rule 5). The mutant close_on_abort ends it.
  action abort(d: str): bool = all {
    dv.get(d).ik != 0,
    keep(if (MUTANT == "close_on_abort") dv.set(d, NODEV) else dv, Set(), Set("abort")),
  }
  // A reboot ends a joiner's code; an invitation is kept (rule 4, Section
  // 12.1).
  action restart(d: str): bool = all {
    dv.get(d).ik != 0,
    keep(if (iks.get(dv.get(d).ik).kind == "code") dv.set(d, NODEV) else dv, Set(d), Set()),
  }
  // The device's own passport verifies (R-JOIN-10).
  action deliverPp(d: str): bool = all {
    pp.get(d).on, not(dv.get(d).mem),
    keep(dv.set(d, onPassport(dv.get(d))), Set(d), Set("member")),
  }

  // ------------------------------------------------------------- join requests
  // A request reaches the Root through a member. The member checks it; the
  // root device checks it again and keeps it, one per (introduction key,
  // device key), up to QJ per member; beyond that a new one evicts one of
  // the same member's (R-JOIN-7). `ev` is the request evicted, chosen among
  // that member's (the oldest in the specification; any here). The mutant
  // evict_any may evict another member's, evict_new drops the new one.
  def mineOf(acc: str, key: (int, str)): Set[(int, str)] = RQK.filter(x => x != key and rq.get(x).on and rq.get(x).acc == acc)
  def fullFor(acc: str, key: (int, str)): bool = mineOf(acc, key).size() >= QJ
  action forward(acc: str, r: Req, honest: bool, ev: (int, str)): bool = {
    val key = (r.ik, r.key)
    val mine = mineOf(acc, key)
    val full = fullFor(acc, key)
    val q2 = rq.set(key, { on: true, acc: acc, pres: r.pres, name: r.name })
    all {
      accOk(acc, r, honest),
      if (rootOk(r, honest)) all {
        not(full) or rq.get(ev).on and ev != key and (mine.contains(ev) or MUTANT == "evict_any"),
        if (full and MUTANT == "evict_new")
          commit(gen, ep, ikNext, iks, codeAt, dv, sent, rq, pp, Set(), Set(), Set("evicted"))
        else
          commit(gen, ep, ikNext, iks, codeAt, dv, sent, if (full) q2.set(ev, NOQ) else q2, pp, Set(),
            if (full and rq.get(ev).acc != acc) Set("ownEvict") else Set(),
            if (full) Set("evicted") else Set()),
      }
      else commit(gen, ep, ikNext, iks, codeAt, dv, sent, rq, pp, Set(), Set(),
             if (not(honest) and r.key != ADV) Set("tampered") else Set()),
    }
  }

  // ------------------------------------------------------------------- the Root
  // The owner admits a waiting request on the root device (R-JOIN-4,
  // R-JOIN-6, R-JOIN-9). For a pairing code the owner names the fingerprint
  // of the device in front of them, so `fp` is an honest device; for an
  // invitation no fingerprint is given. The admission closes the
  // invitation. The monitors are the step properties of the README.
  action admit(i: int, k: str, fp: str): bool = {
    val q = rq.get((i, k))
    val ik = iks.get(i)
    val asInv = asInvOf(ik, gen)
    val bad = Set()
      .union(if (not(asInv) and fp != k) Set("intended") else Set())
      .union(if (JOINERS.contains(k) and (q.pres != presOf(k) or q.name != k)) Set("asSigned") else Set())
      .union(if (asInv and ik.used) Set("oneInvite") else Set())
      .union(if (asInv and ik.gen != gen) Set("invGen") else Set())
      .union(if (pp.get(k).on) Set("onePassport") else Set())
    all {
      admitOk(i, k, fp),
      commit(gen, ep, ikNext,
        if (asInv) iks.set(i, { ...ik, open: MUTANT == "keep_invite", used: true }) else iks, codeAt, dv, sent,
        rq.set((i, k), NOQ),
        pp.set(k, { on: true, pres: q.pres, name: q.name, ik: i, inv: asInv, fp: if (asInv) "" else fp, via: "root" }),
        Set(), bad,
        Set("admitted").union(if (asInv) Set("admittedInv") else Set("admittedCode"))
          .union(if (k == ADV) Set("copyAdmitted") else Set())),
    }
  }
  // A root change: no invitation stays open, the waiting requests and the
  // passports of the past generation stop counting (R-JOIN-9). The mutant
  // old_invite keeps the invitations open.
  action rootChange: bool = all {
    gen < MAX_GEN,
    commit(gen + 1, ep, ikNext,
      if (MUTANT == "old_invite") iks else IKS.mapBy(i => { ...iks.get(i), open: false }),
      codeAt, dv, sent, RQK.mapBy(x => NOQ), KEYS.mapBy(k => NOPP), Set(), Set(), Set("rootChanged")),
  }
  // The root device replaces its sealing key and destroys the old one (A9).
  action rotate: bool = all {
    ep < MAX_EP,
    commit(gen, ep + 1, ikNext, iks, codeAt, dv, sent, rq, pp, Set(), Set(), Set("rotated")),
  }
  // The mutant acceptor_issues lets the compromised member issue a passport
  // (R-JOIN-5).
  action badIssue(k: str): bool = all {
    MUTANT == "acceptor_issues", not(pp.get(k).on),
    commit(gen, ep, ikNext, iks, codeAt, dv, sent, rq, pp.set(k, { ...NOPP, on: true, pres: ADV, name: k, via: "c" }),
      Set(), Set(), Set()),
  }

  // -------------------------------------------------------------- initial state
  action init = all {
    gen' = 1, ep' = 1, ikNext' = 0,
    iks' = IKS.mapBy(i => NOIK),
    codeAt' = tuples(IKS, HACCS).mapBy(x => false),
    dv' = JOINERS.mapBy(d => NODEV),
    sent' = SNT.mapBy(x => false),
    rq' = RQK.mapBy(x => NOQ),
    pp' = KEYS.mapBy(k => NOPP),
    broken' = Set(), seen' = Set(),
  }

  // ---------------------------------------------------------------------- step
  // One branch per kind of event, so the inductive step is checked branch by
  // branch (run-inductive -Split).
  action stepMakeCode = { nondet d = JOINERS.oneOf() makeCode(d) }
  action stepGiveCode = { nondet i = IKS.oneOf() nondet a = ACCS.oneOf() giveCode(i, a) }
  action stepInvite = invite
  action stepPlaceInv = { nondet i = IKS.oneOf() nondet d = JOINERS.oneOf() placeInv(i, d) }
  action stepCancelInv = { nondet i = IKS.oneOf() cancelInv(i) }
  action stepSteal = { nondet i = IKS.oneOf() steal(i) }
  action stepHello = { nondet d = JOINERS.oneOf() nondet g = GENS.oneOf() nondet a = Set(false, true).oneOf() hello(d, g, a) }
  action stepClaim = { nondet d = JOINERS.oneOf() nondet e = EPS.oneOf() claim(d, e) }
  action stepCloseRc = { nondet d = JOINERS.oneOf() closeRc(d) }
  action stepSendReq = { nondet d = JOINERS.oneOf() sendReq(d) }
  action stepAbort = { nondet d = JOINERS.oneOf() abort(d) }
  action stepRestart = { nondet d = JOINERS.oneOf() restart(d) }
  action stepDeliverPp = { nondet d = JOINERS.oneOf() deliverPp(d) }
  // a request an honest device sent, replayed through any member
  action stepFwdH = {
    nondet s = SNT.oneOf()
    nondet acc = ACCS.oneOf()
    nondet ev = RQK.oneOf()
    all { sent.get(s), forward(acc, { key: s._1, ik: s._2, gen: s._3, ep: s._4, pres: presOf(s._1), name: s._1 }, true, ev) }
  }
  // a request the adversary makes with an introduction key it holds
  action stepFwdA = {
    nondet key = KEYS.oneOf()
    nondet i = IKS.oneOf()
    nondet g = GENS.oneOf()
    nondet e = EPS.oneOf()
    nondet pres = PRESALL.oneOf()
    nondet name = NAMES.oneOf()
    nondet acc = ACCS.oneOf()
    nondet ev = RQK.oneOf()
    forward(acc, { key: key, ik: i, gen: g, ep: e, pres: pres, name: name }, false, ev)
  }
  action stepAdmit = { nondet i = IKS.oneOf() nondet k = KEYS.oneOf() nondet fp = JOINERS.oneOf() admit(i, k, fp) }
  action stepRootChange = rootChange
  action stepRotate = rotate
  action stepBadIssue = { nondet k = KEYS.oneOf() badIssue(k) }

  action step = any {
    stepMakeCode, stepGiveCode, stepInvite, stepPlaceInv, stepCancelInv, stepSteal,
    stepHello, stepClaim, stepCloseRc, stepSendReq, stepAbort, stepRestart, stepDeliverPp,
    stepFwdH, stepFwdA, stepAdmit, stepRootChange, stepRotate, stepBadIssue,
  }

  // ---------------------------------------------------------------- invariants
  // P4, R-JOIN-6, N8: a device admitted by a pairing code is the device whose
  // fingerprint the owner named.
  val intended = not(broken.contains("intended"))
  // P4, R-JOIN-11: an honest device's passport carries exactly the presence
  // key and name it signed.
  val asSigned = not(broken.contains("asSigned"))
  // R-JOIN-9: one invitation admits one device key.
  val oneInvite = not(broken.contains("oneInvite"))
  // A2, R-JOIN-9: an invitation admits only in its own generation.
  val invGen = not(broken.contains("invGen"))
  // R-JOIN-7, rule 6: a device key holds at most one passport.
  val onePassport = not(broken.contains("onePassport"))
  // A10, R-JOIN-10: an introduction ends only by a new one, the device's own
  // passport, a root change record of a higher generation, or a reboot of
  // a joiner; never by an abort or anything the adversary sends.
  val keptIntro = not(broken.contains("keptIntro"))
  // P14, R-JOIN-7: a member's requests evict only its own.
  val ownEvict = not(broken.contains("ownEvict"))
  // A1, R-JOIN-5: every passport is issued by the Root.
  val rootOnly = KEYS.forall(k => pp.get(k).on implies pp.get(k).via == "root")

  val safety = intended and asSigned and oneInvite and invGen and onePassport and keptIntro and ownEvict and rootOnly

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessAdmittedCode = not(seen.contains("admittedCode"))
  val witnessAdmittedInv = not(seen.contains("admittedInv"))
  val witnessCopyAdmitted = not(seen.contains("copyAdmitted"))
  val witnessMember = not(seen.contains("member"))
  val witnessEvicted = not(seen.contains("evicted"))
  val witnessClosed = not(seen.contains("introClosed"))
  val witnessTampered = not(seen.contains("tampered"))
}
