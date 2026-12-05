// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Device enrollment: introduction keys carried outside the bus in both
// directions (a pairing code made by the device, an invitation made by the
// root device), the introduction request, the join request through any
// member, the root device's queue of requests, and admission or decline by
// the owner with the fingerprint (Section 7, Appendix B, Section B.11). This
// is the second of the small models of gate G0 (see README.md); the core
// model (models/core) is linked to it by a monitor on every branch of its
// step.
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures, hashes and sealing are perfect (Tamarin covers them), and
//   one signature suite stands for both suites of a generation: the checks
//   are the same under either. An introduction request is named by its
//   content: the device key, the introduction key, the generation and the
//   sealing epoch it was sealed to. The device's signature binds the key,
//   the presence key, the name, the introduction key and the generation, so
//   nobody can move a request of an honest device to another introduction,
//   key or generation, or change what it carries; only the honest device
//   makes it.
// - One bus. A pairing code read by the adversary can take the device into a
//   bus of the adversary's own (N10); that admits nobody here, and the
//   model keeps only what the adversary can do in this bus with the code.
// - The members that forward are fixed: an honest member `a`, the root
//   device `r` (rule 7 of Section B.11), and a compromised member `c` that
//   shares everything with the network adversary. Membership, revocation
//   and root change records are the membership model's; here a root change
//   is one event that moves the generation, and the passports of the past
//   generation stop counting (their reissue is a membership step).
// - The member `a` may lag behind the Root, the root device `r` never: an
//   IntroHello of `a` may carry any generation up to the current one (the
//   device then takes no claim and the root change record closes its
//   introduction), and `a` may forward an invitation of the current
//   generation that the Root has already cancelled or used. A code is
//   checked against the generation it was given in, the Root's: a root
//   change erases the codes it holds (R-MEM-12). The order of an acceptor's checks
//   and its abort codes (step 5 of Section B.11) only choose which hint the
//   device reports; an abort changes nothing here (rule 5).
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
  const KEEP_EP: int        // most recent sealing epochs whose private keys the Root holds (R-KEY-4)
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
  // A waiting request is kept per (introduction key, device key, acceptor).
  val RQK = tuples(IKS, KEYS, ACCS)
  val CAK = tuples(IKS, HACCS)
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
  type Ik = { kind: str, dev: str, gen: int, open: bool, used: bool, wd: bool, adv: bool }
  // An introduction request as the Root opens it.
  type Req = { key: str, ik: int, gen: int, ep: int, pres: str, name: str }
  // A request waiting for the owner on the root device, by (introduction
  // key, device key, acceptor): what it carries.
  type Q = { on: bool, pres: str, name: str }
  // A passport of the current generation, by device key, with ghosts: the
  // introduction it was admitted under, whether as an invitation, the
  // fingerprint the owner named ("" for an invitation), and who issued it.
  type Pp = { on: bool, pres: str, name: str, ik: int, inv: bool, fp: str, via: str }

  val NODEV: Dev = { ik: 0, gen: 0, ep: 0, mem: false }
  val NOIK: Ik = { kind: "", dev: "", gen: 0, open: false, used: false, wd: false, adv: false }
  val NOQ: Q = { on: false, pres: "", name: "" }
  val NOPP: Pp = { on: false, pres: "", name: "", ik: 0, inv: false, fp: "", via: "" }

  // ----------------------------------------------------------------- variables
  var gen: int                       // the Root's generation
  var ep: int                        // the root device's sealing key epoch
  var ikNext: int                    // introduction keys made so far
  var iks: int -> Ik
  var codeAt: (int, str) -> int      // the generation in which an honest member's application was given the code (0 none)
  var dv: str -> Dev
  var sent: (str, int, int, int) -> bool   // requests honest devices sent: (key, ik, gen, epoch)
  var rq: (int, str, str) -> Q       // requests waiting for the owner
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
  // An honest acceptor's checks (R-JOIN-11, step 5 and rule 3 of Section
  // B.11): the generation, the signature of the introduction key, and that
  // it holds the introduction: an invitation of the current generation (a
  // lagging member may still list one the Root cancelled or used; the root
  // device lists only open ones), or a
  // code given to it in the current generation whose device does not yet
  // hold a passport (under a code whose device holds a passport it forwards
  // nothing, and only answers the IntroHello, rule 3).
  def accChecks(acc: str, r: Req, honest: bool): bool = and {
    r.gen == gen, introSig(r, honest),
    val k = iks.get(r.ik)
    if (k.kind == "inv") k.gen == gen and (acc != "r" or k.open)
    else k.kind == "code" and codeAt.get((r.ik, acc)) == gen and not(pp.get(k.dev).on),
  }
  // What the acceptor does; the compromised member forwards anything. The
  // mutants: acc_unchecked forwards anything also at an honest member;
  // rc_keeps_code takes a code of any generation; code_after_member keeps
  // the code after its device holds a passport.
  def accOk(acc: str, r: Req, honest: bool): bool =
    acc == BAD or MUTANT == "acc_unchecked" or and {
      r.gen == gen, introSig(r, honest),
      val k = iks.get(r.ik)
      if (k.kind == "inv") k.gen == gen and (acc != "r" or k.open)
      else and {
        k.kind == "code",
        if (MUTANT == "rc_keeps_code") codeAt.get((r.ik, acc)) != 0 else codeAt.get((r.ik, acc)) == gen,
        not(pp.get(k.dev).on) or MUTANT == "code_after_member",
      },
    }
  // Epoch zero means the device has no claim. Public claims for all reached
  // epochs can be replayed; only the last KEEP_EP private keys can open them.
  def heldEpoch(e: int): bool = 1 <= e and ep - KEEP_EP < e and e <= ep
  // The root device checks the generation, sealing epoch, both signatures
  // and passport on receipt (R-KEY-4, R-JOIN-11, rule 6). The old_epoch
  // mutant also opens requests sealed to an erased key.
  def rootOk(r: Req, honest: bool): bool = and {
    r.gen == gen, heldEpoch(r.ep) or (MUTANT == "old_epoch" and 1 <= r.ep and r.ep <= ep - KEEP_EP),
    introSig(r, honest) or MUTANT == "no_intro_sig", devSig(r, honest),
    not(pp.get(r.key).on) or MUTANT == "no_member_drop",
  }
  // Admission of a waiting request: as an invitation when its key is open
  // among the Root's invitations, otherwise only with the fingerprint the
  // owner names, which must be the key's (R-JOIN-6, R-JOIN-9).
  pure def asInvOf(k: Ik, g: int): bool = k.kind == "inv" and k.open and (k.gen == g or MUTANT == "old_invite")
  def admitOk(i: int, k: str, a: str, fp: str): bool = and {
    rq.get((i, k, a)).on,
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

  // The queue after a request reaches the root device through `acc` and
  // passes its checks (R-JOIN-7): the entry of this acceptor for the same
  // (introduction key, device key) is replaced; up to QJ entries per
  // acceptor, beyond that the new one evicts `ev`, one of the same
  // acceptor's (the oldest in the specification; any here). The mutants:
  // evict_new drops the new one, no_bound evicts nothing.
  def mineOf(acc: str, key: (int, str, str)): Set[(int, str, str)] =
    RQK.filter(x => x != key and x._3 == acc and rq.get(x).on)
  def fullFor(acc: str, key: (int, str, str)): bool = mineOf(acc, key).size() >= QJ
  def fwdQ(acc: str, r: Req, ev: (int, str, str)): (int, str, str) -> Q = {
    val key = (r.ik, r.key, acc)
    val q2 = rq.set(key, { on: true, pres: r.pres, name: r.name })
    if (not(fullFor(acc, key)) or MUTANT == "no_bound") q2
    else if (MUTANT == "evict_new") rq
    else q2.set(ev, NOQ)
  }
  // `ev` may be evicted: one of the same acceptor's entries (the mutant
  // evict_any takes any other entry).
  def evOk(acc: str, key: (int, str, str), ev: (int, str, str)): bool =
    not(fullFor(acc, key)) or MUTANT == "no_bound" or
      (rq.get(ev).on and ev != key and (mineOf(acc, key).contains(ev) or MUTANT == "evict_any"))
  // The queue after the owner admits device key k: every entry of that key
  // goes (the mutant admit_keeps_others drops only the admitted one).
  def admitQ(i: int, k: str, a: str): (int, str, str) -> Q =
    RQK.mapBy(x => if (x == (i, k, a) or (x._2 == k and MUTANT != "admit_keeps_others")) NOQ else rq.get(x))

  // ------------------------------------------------------------------ commit
  // Every step goes through here. The monitor: an introduction ends only by
  // a new one, the device's own passport, a root change record of a higher
  // generation, a reboot of a joiner with a code, or the device cancelling
  // it (R-JOIN-10, rule 4); `ends` names the devices whose introduction this
  // step may end.
  action commit(g: int, e: int, n: int, k: int -> Ik, ca: (int, str) -> int, d: str -> Dev,
                s: (str, int, int, int) -> bool, q: (int, str, str) -> Q, p: str -> Pp,
                ends: Set[str], bad: Set[str], tags: Set[str]): bool = {
    val lost = JOINERS.filter(j => dv.get(j).ik != 0 and d.get(j).ik != dv.get(j).ik and not(ends.contains(j)))
    all {
      gen' = g, ep' = e, ikNext' = n, iks' = k, codeAt' = ca, dv' = d, sent' = s, rq' = q, pp' = p,
      broken' = broken.union(bad).union(if (lost != Set()) Set("keptIntro") else Set()),
      seen' = seen.union(tags),
    }
  }
  action keep(d: str -> Dev, ends: Set[str], bad: Set[str], tags: Set[str]): bool =
    commit(gen, ep, ikNext, iks, codeAt, d, sent, rq, pp, ends, bad, tags)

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
    else commit(gen, ep, ikNext, iks, codeAt.set((i, acc), gen), dv, sent, rq, pp, Set(), Set(), Set()),
  }
  // The member's application cancels the code it was given
  // (cancel_pairing_code).
  action dropCode(i: int, acc: str): bool = all {
    codeAt.get((i, acc)) != 0,
    commit(gen, ep, ikNext, iks, codeAt.set((i, acc), 0), dv, sent, rq, pp, Set(), Set(), Set("codeCancelled")),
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
  // The owner withdraws an open invitation: the next checkpoint no longer
  // lists it (R-JOIN-9, withdraw_invitation). The ghost wd records the
  // withdrawal; the mutant withdraw_keeps leaves the invitation open.
  action cancelInv(i: int): bool = all {
    iks.get(i).open,
    commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, open: MUTANT == "withdraw_keeps", wd: true }), codeAt, dv, sent, rq, pp, Set(), Set(),
      Set("invWithdrawn")),
  }
  // The adversary obtains a copy of an introduction: an invitation copied on
  // its way, a code read by someone else (N10).
  action steal(i: int): bool = all {
    iks.get(i).kind != "", not(iks.get(i).adv),
    commit(gen, ep, ikNext, iks.setBy(i, k => { ...k, adv: true }), codeAt, dv, sent, rq, pp, Set(), Set(), Set("stolen")),
  }

  // ------------------------------------------------------------------ devices
  // A joiner verifies an IntroHello with its code and learns the generation
  // (R-JOIN-2): from an honest member that holds the code, the current one
  // or, if the member lags, an older one; from the adversary with a copy of
  // the code, any. The mutant hello_no_auth takes an IntroHello the
  // adversary makes without the code.
  action hello(d: str, g: int, fromAdv: bool): bool = {
    val x = dv.get(d)
    all {
      x.ik != 0, iks.get(x.ik).kind == "code", x.gen == 0,
      if (fromAdv) iks.get(x.ik).adv or MUTANT == "hello_no_auth"
      else ((g == gen and codeAt.get((x.ik, "r")) != 0) or (g <= gen and codeAt.get((x.ik, "a")) != 0)),
      keep(dv.set(d, onHello(x, g)), Set(), if (fromAdv and not(iks.get(x.ik).adv)) Set("helloSigned") else Set(),
        if (g < gen and not(fromAdv)) Set("staleHello") else Set()),
    }
  }
  // The device receives the sealing key claim of the root device of the
  // generation it learned: the current one, or an older one replayed
  // (R-JOIN-2, R-JOIN-10, rule 4). The mutant claim_any_gen takes it under
  // any learned generation.
  action claim(d: str, e: int): bool = {
    val x = dv.get(d)
    all {
      x.ik != 0, x.gen == gen or (MUTANT == "claim_any_gen" and x.gen > 0), 1 <= e, e <= ep,
      keep(dv.set(d, onClaim(x, e)), Set(), if (x.gen != gen) Set("claimOfGen") else Set(), Set()),
    }
  }
  // A verified root change record of a higher generation closes the
  // introduction (R-JOIN-2, rule 1); the monitor closeOnlyHigher names a
  // close on a record that is not higher (mutant close_any_gen).
  action closeRc(d: str): bool = {
    val x = dv.get(d)
    all {
      x.ik != 0, x.gen > 0, x.gen < gen or MUTANT == "close_any_gen",
      keep(dv.set(d, NODEV), Set(d), if (x.gen >= gen) Set("closeOnlyHigher") else Set(), Set("introClosed")),
    }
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
    keep(if (MUTANT == "close_on_abort") dv.set(d, NODEV) else dv, Set(), Set(), Set("abort")),
  }
  // The device's application cancels its introduction (cancel_introduction).
  action cancelIntro(d: str): bool = all {
    dv.get(d).ik != 0,
    keep(dv.set(d, NODEV), Set(d), Set(), Set("introCancelled")),
  }
  // A reboot ends a joiner's code; an invitation and its generation are kept
  // and the sealing key claim is not (rule 4, Table 12.1). The mutants:
  // reboot_drops_invite ends the invitation, restart_keeps_ep keeps the claim.
  action restart(d: str): bool = {
    val x = dv.get(d)
    val isCode = iks.get(x.ik).kind == "code"
    val y = if (isCode or MUTANT == "reboot_drops_invite") NODEV
            else { ...x, ep: if (MUTANT == "restart_keeps_ep") x.ep else 0 }
    all {
      x.ik != 0,
      keep(dv.set(d, y), if (isCode) Set(d) else Set(), if (y.ik != 0 and y.ep != 0) Set("restartForgetsEp") else Set(), Set()),
    }
  }
  // The device's own passport verifies: only in an introduction, under the
  // generation it learned (R-JOIN-10, Table 12.3). The mutant pp_any takes
  // it without one.
  action deliverPp(d: str): bool = {
    val x = dv.get(d)
    all {
      pp.get(d).on, not(x.mem), (x.ik != 0 and x.gen == gen) or MUTANT == "pp_any",
      keep(dv.set(d, onPassport(x)), Set(d), if (x.ik == 0 or x.gen != gen) Set("ppInIntro") else Set(), Set("member")),
    }
  }

  // ------------------------------------------------------------- join requests
  // A request reaches the Root through a member. The member checks it; the
  // root device checks it again and keeps it in the queue (`fwdQ`). The
  // monitors: an honest member forwards only what its checks allow, and a
  // member's requests evict only its own.
  action forward(acc: str, r: Req, honest: bool, ev: (int, str, str)): bool = {
    val key = (r.ik, r.key, acc)
    val full = fullFor(acc, key)
    val bad = Set()
      .union(if (HACCS.contains(acc) and not(accChecks(acc, r, honest))) Set("acceptorChecks") else Set())
    all {
      IKS.contains(r.ik), accOk(acc, r, honest),
      if (rootOk(r, honest)) all {
        evOk(acc, key, ev),
        val q2 = fwdQ(acc, r, ev)
        val gone = RQK.filter(x => rq.get(x).on and not(q2.get(x).on))
        commit(gen, ep, ikNext, iks, codeAt, dv, sent, q2, pp, Set(),
          bad.union(if (gone.exists(x => x._3 != acc)) Set("ownEvict") else Set())
            .union(if (not(heldEpoch(r.ep))) Set("sealedToHeld") else Set()),
          if (gone != Set()) Set("evicted") else if (rq.get(key).on) Set("replaced") else Set()),
      }
      else commit(gen, ep, ikNext, iks, codeAt, dv, sent, rq, pp, Set(), bad,
             if (not(devSig(r, honest)) and r.gen == gen and heldEpoch(r.ep) and introSig(r, honest)) Set("tampered") else Set()),
    }
  }

  // ------------------------------------------------------------------- the Root
  // The owner admits a waiting request on the root device (R-JOIN-4,
  // R-JOIN-6, R-JOIN-9). For a pairing code the owner names the fingerprint
  // of the device in front of them, so `fp` is an honest device; for an
  // invitation no fingerprint is given. The admission closes the invitation
  // and drops every entry of the admitted key. The monitors are the step
  // properties of the README.
  action admit(i: int, k: str, a: str, fp: str): bool = {
    val q = rq.get((i, k, a))
    val ik = iks.get(i)
    val asInv = asInvOf(ik, gen)
    val bad = Set()
      .union(if (not(asInv) and fp != k) Set("intended") else Set())
      .union(if (JOINERS.contains(k) and (q.pres != presOf(k) or q.name != k)) Set("asSigned") else Set())
      .union(if (asInv and ik.used) Set("oneInvite") else Set())
      .union(if (asInv and ik.wd) Set("withdrawnClosed") else Set())
      .union(if (asInv and ik.gen != gen) Set("invGen") else Set())
      .union(if (pp.get(k).on) Set("onePassport") else Set())
    all {
      admitOk(i, k, a, fp),
      commit(gen, ep, ikNext,
        if (asInv) iks.set(i, { ...ik, open: MUTANT == "keep_invite", used: true }) else iks, codeAt, dv, sent,
        admitQ(i, k, a),
        pp.set(k, { on: true, pres: q.pres, name: q.name, ik: i, inv: asInv, fp: if (asInv) "" else fp, via: "root" }),
        Set(), bad,
        Set("admitted").union(if (asInv) Set("admittedInv") else Set())
          .union(if (ik.kind == "code") Set("admittedCode") else Set())
          .union(if (k == ADV) Set("copyAdmitted") else Set())),
    }
  }
  // The owner declines one waiting request (R-JOIN-4): that entry goes,
  // nothing is signed, and the entries of the same key from other members
  // stay reported.
  action decline(i: int, k: str, a: str): bool = all {
    rq.get((i, k, a)).on,
    commit(gen, ep, ikNext, iks, codeAt, dv, sent, rq.set((i, k, a), NOQ), pp, Set(), Set(), Set("declined")),
  }
  // A root change: no invitation stays open, the codes held by members are
  // erased (R-MEM-12), the waiting requests and the passports of the past
  // generation stop counting (R-JOIN-9). The mutant old_invite keeps the
  // invitations open, rc_keeps_code the codes.
  action rootChange: bool = all {
    gen < MAX_GEN,
    commit(gen + 1, ep, ikNext,
      if (MUTANT == "old_invite") iks else IKS.mapBy(i => { ...iks.get(i), open: false }),
      if (MUTANT == "rc_keeps_code") codeAt else CAK.mapBy(x => 0),
      dv, sent, RQK.mapBy(x => NOQ), KEYS.mapBy(k => NOPP), Set(), Set(), Set("rootChanged")),
  }
  // The root device advances the window of retained private keys (R-KEY-4).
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
    codeAt' = CAK.mapBy(x => 0),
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
  action stepDropCode = { nondet x = CAK.oneOf() dropCode(x._1, x._2) }
  action stepInvite = invite
  action stepPlaceInv = { nondet i = IKS.oneOf() nondet d = JOINERS.oneOf() placeInv(i, d) }
  action stepCancelInv = { nondet i = IKS.oneOf() cancelInv(i) }
  action stepSteal = { nondet i = IKS.oneOf() steal(i) }
  action stepHello = { nondet d = JOINERS.oneOf() nondet g = GENS.oneOf() nondet a = Set(false, true).oneOf() hello(d, g, a) }
  action stepClaim = { nondet d = JOINERS.oneOf() nondet e = EPS.oneOf() claim(d, e) }
  action stepCloseRc = { nondet d = JOINERS.oneOf() closeRc(d) }
  action stepSendReq = { nondet d = JOINERS.oneOf() sendReq(d) }
  action stepAbort = { nondet d = JOINERS.oneOf() abort(d) }
  action stepCancelIntro = { nondet d = JOINERS.oneOf() cancelIntro(d) }
  action stepRestart = { nondet d = JOINERS.oneOf() restart(d) }
  action stepDeliverPp = { nondet d = JOINERS.oneOf() deliverPp(d) }
  // a request an honest device sent, replayed through any member
  action stepFwdH = {
    nondet s = SNT.oneOf()
    nondet acc = ACCS.oneOf()
    nondet ev = RQK.oneOf()
    all { sent.get(s), forward(acc, { key: s._1, ik: s._2, gen: s._3, ep: s._4, pres: presOf(s._1), name: s._1 }, true, ev) }
  }
  // a request the adversary makes with an introduction key it holds, sealed
  // to any epoch (one the Root has not reached opens nowhere)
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
  action stepAdmit = { nondet x = RQK.oneOf() nondet fp = JOINERS.oneOf() admit(x._1, x._2, x._3, fp) }
  action stepDecline = { nondet x = RQK.oneOf() decline(x._1, x._2, x._3) }
  action stepRootChange = rootChange
  action stepRotate = rotate
  action stepBadIssue = { nondet k = KEYS.oneOf() badIssue(k) }

  action step = any {
    stepMakeCode, stepGiveCode, stepDropCode, stepInvite, stepPlaceInv, stepCancelInv, stepSteal,
    stepHello, stepClaim, stepCloseRc, stepSendReq, stepAbort, stepCancelIntro, stepRestart, stepDeliverPp,
    stepFwdH, stepFwdA, stepAdmit, stepDecline, stepRootChange, stepRotate, stepBadIssue,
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
  // R-JOIN-9: a withdrawn invitation never admits as an invitation.
  val withdrawnClosed = not(broken.contains("withdrawnClosed"))
  // R-JOIN-7, rule 6: a device key holds at most one passport.
  val onePassport = not(broken.contains("onePassport"))
  // A10, R-JOIN-10: an introduction ends only by a new one, the device's own
  // passport, a root change record of a higher generation, a reboot of a
  // joiner with a code, or the device cancelling it; never by an abort or
  // anything the adversary sends.
  val keptIntro = not(broken.contains("keptIntro"))
  // P14, R-JOIN-7: a member's requests evict only its own.
  val ownEvict = not(broken.contains("ownEvict"))
  // R-JOIN-11, rule 3: an honest member forwards only a request of an
  // introduction it holds in the current generation.
  val acceptorChecks = not(broken.contains("acceptorChecks"))
  // R-JOIN-2: a device takes the sealing key claim only under the generation
  // it learned.
  val claimOfGen = not(broken.contains("claimOfGen"))
  // R-JOIN-10, Table 12.3: a device takes its passport only in an
  // introduction, under the generation it learned.
  val ppInIntro = not(broken.contains("ppInIntro"))
  // Table 12.1: a reboot keeps an invitation and its generation, not the
  // sealing key claim.
  val restartForgetsEp = not(broken.contains("restartForgetsEp"))
  // R-JOIN-2, rule 1: only a root change record of a higher generation
  // closes an introduction.
  val closeOnlyHigher = not(broken.contains("closeOnlyHigher"))
  // R-KEY-4, R-JOIN-3, R-JOIN-11: the root device holds the private key
  // for the sealing epoch when the request enters its queue.
  val sealedToHeld = not(broken.contains("sealedToHeld"))
  // R-JOIN-2: a device takes an IntroHello from the adversary only when the
  // adversary holds a copy of its code, at every generation.
  val helloSigned = not(broken.contains("helloSigned"))
  // A1, R-JOIN-5: every passport is issued by the Root.
  val rootOnly = KEYS.forall(k => pp.get(k).on implies pp.get(k).via == "root")
  // N10, R-JOIN-11: the adversary's own key holds a passport only through
  // a copy of the invitation it was admitted under.
  val advNeedsCopy = (pp.get(ADV).on and pp.get(ADV).via == "root") implies
    (pp.get(ADV).inv and IKS.contains(pp.get(ADV).ik) and iks.get(pp.get(ADV).ik).adv)
  // R-JOIN-2: a joiner holds a generation above the Root's only from the
  // adversary that holds a copy of its code.
  val genFromHolder = JOINERS.forall(j => {
    val x = dv.get(j)
    (x.ik != 0 and x.gen > gen) implies iks.get(x.ik).adv
  })
  // R-JOIN-7: at most QJ waiting requests per member.
  val queueBound = ACCS.forall(a => RQK.filter(x => x._3 == a and rq.get(x).on).size() <= QJ)
  // R-JOIN-4, R-JOIN-7: once a key is admitted no entry of it waits, so each
  // owner's decision on a key is taken once.
  val decidedOnce = RQK.forall(x => rq.get(x).on implies not(pp.get(x._2).on))

  val safety = and {
    intended, asSigned, oneInvite, invGen, withdrawnClosed, onePassport, keptIntro, ownEvict, acceptorChecks, claimOfGen, ppInIntro,
    restartForgetsEp, closeOnlyHigher, sealedToHeld, helloSigned, rootOnly, advNeedsCopy, genFromHolder, queueBound,
    decidedOnce,
  }

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessAdmittedCode = not(seen.contains("admittedCode"))
  val witnessAdmittedInv = not(seen.contains("admittedInv"))
  val witnessCopyAdmitted = not(seen.contains("copyAdmitted"))
  val witnessMember = not(seen.contains("member"))
  val witnessEvicted = not(seen.contains("evicted"))
  val witnessReplaced = not(seen.contains("replaced"))
  val witnessClosed = not(seen.contains("introClosed"))
  val witnessTampered = not(seen.contains("tampered"))
  val witnessDeclined = not(seen.contains("declined"))
  val witnessWithdrawn = not(seen.contains("invWithdrawn"))
  val witnessStaleHello = not(seen.contains("staleHello"))
}
