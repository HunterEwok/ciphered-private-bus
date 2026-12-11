// The bus: the main group approved by the owner, the stars under it, transfers with a
// declared length, the receiver's limit, restart of a device and the first joining.
// Persistent memory of a device (decision 143): its id and key, the group, the owner's key
// (written once) and the number of the last accepted main state. Everything else is volatile
// and tied to a random session number the device draws at every start.
// Extends two.qnt (same rules for states and stars).
// Source of the design: owner decisions 128-139 (decisions.md).
// A star is the outgoing rights of one device ("root") with that device as host.
// A star exists as soon as the main state is known: nobody opens it.
// The main host holds the recovery key of every star under it: with it the main host
// closes a star or hands it to another host. The star of the main host itself
// needs no such decision: its key is the owner's key.
// Abstractions (environment assumptions):
//  - an owner decision cannot be forged;
//  - a star decision for main state e can be created only by the main host of e,
//    or by the adversary once that main host is compromised;
//  - a packet "from d" can be created only by d, or by the adversary if d is compromised;
//  - the network belongs to the adversary: anything ever sent may reach anyone, any time.
module bus {
  type Dev = str
  type MSt = { epoch: int, host: Dev, members: Set[Dev], rights: Set[(Dev, Dev)], closed: bool }
  type SSt = { epoch: int, root: Dev, n: int, host: Dev, closed: bool }
  // seq 0 is the greeting: it opens transfer `tid` and declares its length `len` in packets
  // ss, rs: session numbers of the sender and of the receiver the transfer is tied to
  type Pkt = { epoch: int, root: Dev, from: Dev, to: Dev, ss: int, rs: int, tid: int, seq: int, len: int }
  type Acc = { pkt: Pkt, at: int, s: SSt, len: int, conf: bool }
  type Hello = { from: Dev, n: int }
  // the main host tells device `to`, for its session `sess`, the current decision on one star
  // (s.n == 0: no decision, the star is as derived)
  type Rep = { to: Dev, sess: int, s: SSt }

  const DEV: Set[Dev]
  const MAXE: int
  const MAXN: int
  const MAXB: int              // restarts in one run
  const MAXT: int              // transfers one sender may open in one session
  const LENS: Set[int]         // lengths a sender may declare
  const QLIM: int              // packets of one transfer a receiver is ready to take
  // mutation switches (all false in the real model)
  const M_NO_HOST: bool        // receiver does not require the sender to be the host of the star
  const M_STAR_ROLLBACK: bool  // device accepts an older star decision
  const M_KEEP_STARS: bool     // star decisions survive a new main state
  const M_FORGE: bool          // any compromised device can create star decisions
  const M_NO_CLOSE: bool       // receiver ignores that the star is closed
  const M_NO_SESSION: bool     // receiver does not tie a transfer to its own session
  const M_OLD_REPORT: bool     // device accepts a report made for an earlier session
  const M_NO_FRESH: bool       // after a restart a device uses stars without a report of the main host
  const M_NO_LEN: bool         // receiver ignores the declared length
  const M_NO_SIG: bool         // device accepts a main state not approved by the owner
  const M_UNBOUND: bool        // a device that never joined accepts the owner's state

  pure val noM: MSt = { epoch: 0, host: "", members: Set(), rights: Set(), closed: false }
  pure def noS(r: Dev): SSt = { epoch: 0, root: r, n: 0, host: r, closed: true }

  var issued: Set[MSt]            // owner decisions
  var fake: Set[MSt]              // states made by someone else's key
  var bound: Set[Dev]             // devices that learned the owner's key at first joining (outside the bus)
  var boot: Dev -> int            // volatile: session number drawn at start
  var fresh: int                  // source of session numbers that never repeat
  var hellos: Set[Hello]          // session numbers announced on the network
  var peer: Dev -> (Dev -> int)   // volatile: session number of each receiver as the sender heard it (-1: not heard)
  var reports: Set[Rep]           // reports of the main host on the network
  var honestReps: Set[Rep]        // ghost: reports made by an honest main host
  var conf: Dev -> Set[Dev]       // volatile: stars whose state is known in this session
  var nextT: Dev -> int           // volatile: last transfer this device opened in this session
  var open: Dev -> Set[Pkt]       // volatile: greetings accepted
  var seen: Dev -> Set[Pkt]       // volatile: data packets accepted
  var mine: Dev -> Set[Pkt]       // volatile: greetings this device sent
  var dup: bool                   // ghost: some packet was accepted twice
  var ownerClosed: bool
  var sIssued: Set[SSt]           // star decisions on the network
  var sLegit: Set[SSt]            // ghost: star decisions made with the main host's key
  var sHonest: Set[SSt]           // ghost: star decisions made by an honest main host
  var known: Dev -> MSt           // persistent (the number): main state accepted by each device
  var sKnown: Dev -> (Dev -> SSt) // volatile: star decision accepted by each device, by root
  var sMax: Dev -> (Dev -> int)   // ghost: highest star decision number accepted in the current main state
  var bad: Set[Dev]
  var net: Set[Pkt]
  var sentHonest: Set[Pkt]        // ghost
  var accepted: Dev -> Set[Acc]   // ghost
  var maxKnown: Dev -> int        // ghost

  val lastEpoch = issued.fold(0, (m, r) => if (r.epoch > m) r.epoch else m)
  def recOf(e: int): MSt = issued.fold(noM, (m, r) => if (r.epoch == e) r else m)
  // the star of root r as derived from main state m, before any decision of the main host
  def derived(m: MSt, r: Dev): SSt = { epoch: m.epoch, root: r, n: 0, host: r, closed: false }
  // the star a device uses for root r, by its own accepted decisions
  def starOf(d: Dev, r: Dev): SSt =
    if (r == known.get(d).host or sKnown.get(d).get(r).n == 0) derived(known.get(d), r) else sKnown.get(d).get(r)

  // a device uses a star only when it knows its state in the current session
  def usable(d: Dev, r: Dev): bool = or { M_NO_FRESH, r == known.get(d).host, r.in(conf.get(d)) }

  // Exact rule: in star s of main state m, f may send to t.
  def allowed(m: MSt, s: SSt, f: Dev, t: Dev): bool = and {
    m.epoch > 0, not(m.closed),
    not(s.closed), s.epoch == m.epoch,
    f != t, f.in(m.members), t.in(m.members), s.root.in(m.members),
    f == s.host,                    // exchange only with the host: the host sends
    (s.root, t).in(m.rights),       // the star carries the outgoing rights of its root
    t != s.root,                    // a root that lost its star is not served by the new host
  }
  // The same rule as the cores apply it (with mutations).
  def allowedCore(m: MSt, s: SSt, f: Dev, t: Dev): bool = and {
    m.epoch > 0, not(m.closed),
    M_NO_CLOSE or not(s.closed), M_KEEP_STARS or s.epoch == m.epoch,
    f != t, f.in(m.members), t.in(m.members), s.root.in(m.members),
    M_NO_HOST or f == s.host,
    (s.root, t).in(m.rights),
    t != s.root,
  }

  action init = all {
    issued' = Set(), ownerClosed' = false, sIssued' = Set(), sLegit' = Set(), sHonest' = Set(),
    known' = DEV.mapBy(d => noM),
    sKnown' = DEV.mapBy(d => DEV.mapBy(r => noS(r))),
    sMax' = DEV.mapBy(d => DEV.mapBy(r => 0)),
    bad' = Set(), net' = Set(), sentHonest' = Set(),
    accepted' = DEV.mapBy(d => Set()), maxKnown' = DEV.mapBy(d => 0),
    fake' = Set(), bound' = Set(), nextT' = DEV.mapBy(d => 0),
    boot' = DEV.mapBy(d => 0), fresh' = 0, hellos' = Set(), peer' = DEV.mapBy(d => DEV.mapBy(x => -1)),
    reports' = Set(), honestReps' = Set(), conf' = DEV.mapBy(d => Set()),
    open' = DEV.mapBy(d => Set()), seen' = DEV.mapBy(d => Set()), mine' = DEV.mapBy(d => Set()), dup' = false,
  }

  action ownerDecide = {
    nondet h = DEV.oneOf()
    nondet ms = DEV.powerset().oneOf()
    nondet rs = tuples(DEV, DEV).powerset().oneOf()
    all {
      not(ownerClosed), lastEpoch < MAXE, h.in(ms),
      issued' = issued.union(Set({ epoch: lastEpoch + 1, host: h, members: ms, rights: rs, closed: false })),
      ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net,
      sentHonest' = sentHonest, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  action ownerClose = all {
    not(ownerClosed), lastEpoch < MAXE,
    issued' = issued.union(Set({ epoch: lastEpoch + 1, host: "", members: Set(), rights: Set(), closed: true })),
    ownerClosed' = true, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
    known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net,
    sentHonest' = sentHonest, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
  }

  // First joining happens outside the bus: the device learns the group and the owner's key.
  action join = {
    nondet d = DEV.oneOf()
    all {
      not(d.in(bound)),
      bound' = bound.union(Set(d)),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // Someone with another key makes a state that looks like the owner's.
  action forgeState = {
    nondet h = DEV.oneOf()
    nondet ms = DEV.powerset().oneOf()
    nondet rs = tuples(DEV, DEV).powerset().oneOf()
    nondet e = 1.to(MAXE).oneOf()
    all {
      h.in(ms),
      fake' = fake.union(Set({ epoch: e, host: h, members: ms, rights: rs, closed: false })),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown,
      bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // A device accepts a newer state approved by the owner; everything of the old state is dropped.
  action learn = {
    nondet d = DEV.oneOf()
    nondet r = issued.union(fake).oneOf()
    all {
      not(d.in(bad)), not(known.get(d).closed), r.epoch > known.get(d).epoch,
      M_UNBOUND or d.in(bound),
      M_NO_SIG or r.in(issued),
      known' = known.set(d, r),
      maxKnown' = maxKnown.set(d, r.epoch),
      sKnown' = if (M_KEEP_STARS) sKnown else sKnown.set(d, DEV.mapBy(x => noS(x))),
      sMax' = if (M_KEEP_STARS) sMax else sMax.set(d, DEV.mapBy(x => 0)),
      nextT' = nextT.set(d, 0), conf' = conf.set(d, DEV),
      boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps,
      open' = open.set(d, Set()), seen' = seen.set(d, Set()), mine' = mine.set(d, Set()),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      bad' = bad, net' = net, sentHonest' = sentHonest, accepted' = accepted,
      fake' = fake, bound' = bound, dup' = dup,
    }
  }

  // A device restarts: only the main state survives; it draws a new session number.
  action restart = {
    nondet d = DEV.oneOf()
    all {
      not(d.in(bad)), fresh < MAXB,
      boot' = boot.set(d, fresh + 1), fresh' = fresh + 1,
      open' = open.set(d, Set()), seen' = seen.set(d, Set()), mine' = mine.set(d, Set()),
      nextT' = nextT.set(d, 0), peer' = peer.set(d, DEV.mapBy(x => -1)),
      sKnown' = sKnown.set(d, DEV.mapBy(x => noS(x))), sMax' = sMax.set(d, DEV.mapBy(x => 0)),
      conf' = conf.set(d, Set()),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, hellos' = hellos, reports' = reports, honestReps' = honestReps, dup' = dup,
    }
  }

  // A device announces its session number (the return service message of a member).
  action hello = {
    nondet d = DEV.oneOf()
    all {
      not(d.in(bad)), known.get(d).epoch > 0,
      hellos' = hellos.union(Set({ from: d, n: boot.get(d) })),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown, fake' = fake, bound' = bound,
      boot' = boot, fresh' = fresh, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  action advHello = {
    nondet d = bad.oneOf()
    nondet n = 0.to(MAXB).oneOf()
    all {
      hellos' = hellos.union(Set({ from: d, n: n })),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown, fake' = fake, bound' = bound,
      boot' = boot, fresh' = fresh, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // A sender hears a session number of a receiver (any announcement, also a replayed one).
  action peerLearn = {
    nondet f = DEV.oneOf()
    nondet h = hellos.oneOf()
    all {
      not(f.in(bad)),
      peer' = peer.set(f, peer.get(f).set(h.from, h.n)),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown, fake' = fake, bound' = bound,
      boot' = boot, fresh' = fresh, hellos' = hellos, reports' = reports, honestReps' = honestReps, conf' = conf,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // The honest main host closes the star of root r, hands it to another host, or restores it.
  action hostStar = {
    nondet h = DEV.oneOf()
    nondet r = DEV.oneOf()
    nondet z = DEV.oneOf()
    nondet c = Set(true, false).oneOf()
    val m = known.get(h)
    val n = sIssued.filter(s => s.epoch == m.epoch and s.root == r).fold(0, (a, s) => if (s.n > a) s.n else a) + 1
    val s = { epoch: m.epoch, root: r, n: n, host: z, closed: c }
    all {
      not(h.in(bad)), m.epoch > 0, not(m.closed), m.host == h,
      r != h, r.in(m.members), z.in(m.members), n <= MAXN,
      sIssued' = sIssued.union(Set(s)), sLegit' = sLegit.union(Set(s)), sHonest' = sHonest.union(Set(s)),
      issued' = issued, ownerClosed' = ownerClosed, known' = known, sKnown' = sKnown, sMax' = sMax,
      bad' = bad, net' = net, sentHonest' = sentHonest, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // The adversary holding the main host of state e creates any star decision for e.
  action advStar = {
    nondet m = issued.oneOf()
    nondet r = DEV.oneOf()
    nondet z = DEV.oneOf()
    nondet n = 1.to(MAXN).oneOf()
    nondet c = Set(true, false).oneOf()
    val s = { epoch: m.epoch, root: r, n: n, host: z, closed: c }
    val byKey = m.host.in(bad)
    all {
      byKey or (M_FORGE and bad != Set()),
      sIssued' = sIssued.union(Set(s)),
      sLegit' = if (byKey) sLegit.union(Set(s)) else sLegit,
      sHonest' = sHonest,
      issued' = issued, ownerClosed' = ownerClosed, known' = known, sKnown' = sKnown, sMax' = sMax,
      bad' = bad, net' = net, sentHonest' = sentHonest, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // The honest main host answers an announced session with the current decision on one star.
  action hostReport = {
    nondet h = DEV.oneOf()
    nondet x = hellos.oneOf()
    nondet r = DEV.oneOf()
    val m = known.get(h)
    val s = sIssued.filter(y => y.in(sHonest) and y.epoch == m.epoch and y.root == r).fold(derived(m, r), (a, y) => if (y.n > a.n) y else a)
    all {
      not(h.in(bad)), m.epoch > 0, not(m.closed), m.host == h, r != h, r.in(m.members),
      reports' = reports.union(Set({ to: x.from, sess: x.n, s: s })),
      honestReps' = honestReps.union(Set({ to: x.from, sess: x.n, s: s })),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown, fake' = fake, bound' = bound,
      boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, conf' = conf,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // The adversary puts any decision it has on the network as a report for any session.
  action advReport = {
    nondet s = sIssued.oneOf()
    nondet d = DEV.oneOf()
    nondet n = 0.to(MAXB).oneOf()
    all {
      s.in(sLegit) or M_FORGE,
      recOf(s.epoch).host.in(bad) or M_FORGE,
      reports' = reports.union(Set({ to: d, sess: n, s: s })), honestReps' = honestReps,
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown, fake' = fake, bound' = bound,
      boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, conf' = conf,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // A device accepts a report of the main host made for its current session, by any path.
  action sLearn = {
    nondet d = DEV.oneOf()
    nondet rp = reports.oneOf()
    val s = rp.s
    val m = known.get(d)
    all {
      not(d.in(bad)), m.epoch > 0, not(m.closed), rp.to == d,
      M_OLD_REPORT or rp.sess == boot.get(d),
      M_KEEP_STARS or s.epoch == m.epoch,
      s.root != m.host,
      M_STAR_ROLLBACK or not(s.root.in(conf.get(d))) or s.n > sKnown.get(d).get(s.root).n,
      sKnown' = sKnown.set(d, sKnown.get(d).set(s.root, s)),
      sMax' = sMax.set(d, sMax.get(d).set(s.root, if (s.n > sMax.get(d).get(s.root)) s.n else sMax.get(d).get(s.root))),
      conf' = conf.set(d, conf.get(d).union(Set(s.root))),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, bad' = bad, net' = net, sentHonest' = sentHonest, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps,
      nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  // An honest device opens a transfer in its own star: the greeting declares the length.
  action greet = {
    nondet f = DEV.oneOf()
    nondet t = DEV.oneOf()
    nondet r = DEV.oneOf()
    nondet l = LENS.oneOf()
    val p = { epoch: known.get(f).epoch, root: r, from: f, to: t, ss: boot.get(f), rs: peer.get(f).get(t), tid: nextT.get(f) + 1, seq: 0, len: l }
    all {
      not(f.in(bad)), nextT.get(f) < MAXT, f != t, peer.get(f).get(t) >= 0, usable(f, r),
      allowed(known.get(f), starOf(f, r), f, t),
      nextT' = nextT.set(f, nextT.get(f) + 1),
      mine' = mine.set(f, mine.get(f).union(Set(p))),
      net' = net.union(Set(p)), sentHonest' = sentHonest.union(Set(p)),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, open' = open, seen' = seen, dup' = dup,
    }
  }

  // An honest device sends a data packet of a transfer it opened, within the declared length.
  action send = {
    nondet f = DEV.oneOf()
    nondet g = mine.get(f).oneOf()
    nondet q = 1.to(g.len).oneOf()
    val p = { epoch: g.epoch, root: g.root, from: f, to: g.to, ss: g.ss, rs: g.rs, tid: g.tid, seq: q, len: 0 }
    all {
      not(f.in(bad)), g.epoch == known.get(f).epoch, g.ss == boot.get(f), usable(f, g.root),
      allowed(known.get(f), starOf(f, g.root), f, g.to),
      net' = net.union(Set(p)), sentHonest' = sentHonest.union(Set(p)),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  action advSend = {
    nondet f = bad.oneOf()
    nondet t = DEV.oneOf()
    nondet r = DEV.oneOf()
    nondet e = 0.to(MAXE).oneOf()
    nondet i = 1.to(MAXT).oneOf()
    nondet q = 0.to(3).oneOf()
    nondet l = 0.to(3).oneOf()
    nondet a = 0.to(MAXB).oneOf()
    nondet b = 0.to(MAXB).oneOf()
    all {
      net' = net.union(Set({ epoch: e, root: r, from: f, to: t, ss: a, rs: b, tid: i, seq: q, len: l })),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  action compromise = {
    nondet d = DEV.oneOf()
    all {
      bad' = bad.union(Set(d)),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, net' = net, sentHonest' = sentHonest,
      accepted' = accepted, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, seen' = seen, mine' = mine, dup' = dup,
    }
  }

  def sameT(a: Pkt, b: Pkt): bool = and { a.epoch == b.epoch, a.root == b.root, a.from == b.from, a.ss == b.ss, a.rs == b.rs, a.tid == b.tid }

  // Accepting a greeting opens the transfer; the mark of the sender's last transfer is persistent.
  action receiveGreeting = {
    nondet p = net.oneOf()
    val d = p.to
    val m = known.get(d)
    val s = starOf(d, p.root)
    all {
      not(d.in(bad)), p.seq == 0,
      p.epoch == m.epoch,
      allowedCore(m, s, p.from, d),
      M_NO_SESSION or p.rs == boot.get(d),
      usable(d, p.root),
      not(open.get(d).exists(g => sameT(g, p))),
      open' = open.set(d, open.get(d).union(Set(p))),
      dup' = (dup or accepted.get(d).exists(a => a.pkt == p)),
      accepted' = accepted.set(d, accepted.get(d).union(Set({ pkt: p, at: m.epoch, s: s, len: p.len, conf: p.root == m.host or p.root.in(conf.get(d)) }))),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net,
      sentHonest' = sentHonest, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, nextT' = nextT, seen' = seen, mine' = mine,
      boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf,
    }
  }

  // A data packet is accepted once, inside an open transfer, within its length and the receiver's limit.
  action receive = {
    nondet p = net.oneOf()
    val d = p.to
    val m = known.get(d)
    val s = starOf(d, p.root)
    nondet g = open.get(d).oneOf()
    all {
      not(d.in(bad)), p.seq >= 1, sameT(g, p),
      p.epoch == m.epoch,
      allowedCore(m, s, p.from, d),
      M_NO_LEN or p.seq <= g.len,
      usable(d, p.root),
      seen.get(d).filter(x => sameT(x, p)).size() < QLIM,
      not(p.in(seen.get(d))),
      seen' = seen.set(d, seen.get(d).union(Set(p))),
      dup' = (dup or accepted.get(d).exists(a => a.pkt == p)),
      accepted' = accepted.set(d, accepted.get(d).union(Set({ pkt: p, at: m.epoch, s: s, len: g.len, conf: p.root == m.host or p.root.in(conf.get(d)) }))),
      issued' = issued, ownerClosed' = ownerClosed, sIssued' = sIssued, sLegit' = sLegit, sHonest' = sHonest,
      known' = known, sKnown' = sKnown, sMax' = sMax, bad' = bad, net' = net,
      sentHonest' = sentHonest, maxKnown' = maxKnown,
      fake' = fake, bound' = bound, boot' = boot, fresh' = fresh, hellos' = hellos, peer' = peer, reports' = reports, honestReps' = honestReps, conf' = conf, nextT' = nextT, open' = open, mine' = mine,
    }
  }

  action step = any { ownerDecide, ownerClose, join, forgeState, learn, restart, hello, advHello, peerLearn,
    hostStar, advStar, hostReport, advReport, sLearn, greet, send, advSend, compromise, receiveGreeting, receive }

  // Narrower step relations, used only to reach rare scenarios faster in random simulation.
  // Every trace of them is a trace of `step`, so a state they reach is reachable in the model.
  action stepHonest = any { ownerDecide, ownerClose, join, learn, restart, hello, peerLearn,
    hostStar, hostReport, sLearn, greet, send, receiveGreeting, receive }
  action stepSender = any { ownerDecide, join, learn, hello, peerLearn, hostReport, sLearn, greet, send,
    advSend, compromise, receiveGreeting, receive }

  // ---------- properties (each must hold) ----------
  val OnlyOwner = DEV.forall(d => known.get(d) == noM or known.get(d).in(issued))
  val NoRollback = DEV.forall(d => d.in(bad) or known.get(d).epoch == maxKnown.get(d))
  // A star changes only by the key of the main host.
  val StarOnlyByKey = DEV.forall(d => d.in(bad) or DEV.forall(r =>
    sKnown.get(d).get(r).n == 0 or sKnown.get(d).get(r).in(sLegit)))
  val StarNoRollback = DEV.forall(d => d.in(bad) or DEV.forall(r => sKnown.get(d).get(r).n == sMax.get(d).get(r)))
  // While the main host is honest, a decision on a star that a device uses was sent by the main host
  // for the device's current session, that is, it was current after the device last started.
  val FreshStar = DEV.forall(d => d.in(bad) or recOf(known.get(d).epoch).host.in(bad) or DEV.forall(r =>
    sKnown.get(d).get(r).n == 0 or
    honestReps.exists(rp => rp.to == d and rp.sess == boot.get(d) and rp.s == sKnown.get(d).get(r))))
  // After a restart a star is used only with a report of the main host made for the new session.
  val FreshAfterRestart = DEV.forall(d => accepted.get(d).forall(a => a.conf))
  // Every accepted packet was allowed by the main state and the star state the receiver held then.
  val AcceptByState = DEV.forall(d => accepted.get(d).forall(a =>
    a.pkt.epoch == a.at and allowed(recOf(a.at), a.s, a.pkt.from, d)))
  // What the human sees: while the main host is honest, a packet is accepted only between
  // devices the owner's rights allow, or from a host to whom the main host handed a star.
  val HumanView = DEV.forall(d => accepted.get(d).forall(a =>
    recOf(a.at).host.in(bad) or (a.pkt.from, d).in(recOf(a.at).rights)
      or (a.s.host != a.s.root and a.s.in(sHonest))))
  val Authentic = DEV.forall(d => accepted.get(d).forall(a => a.pkt.from.in(bad) or a.pkt.in(sentHonest)))
  val SendByRights = sentHonest.forall(p => (p.from, p.to).in(recOf(p.epoch).rights) or
    sLegit.exists(s => s.epoch == p.epoch and s.root == p.root and s.host == p.from and s.host != s.root))
  // The decomposition is exact: a right of the owner's group is a permission in the sender's own star, and back.
  val Cover = issued.forall(m => m.closed or m.members.forall(f => m.members.forall(t => f == t or
    ((f, t).in(m.rights) iff allowed(m, derived(m, f), f, t)))))
  // A packet is accepted at most once, also across a restart.
  val AtMostOnce = not(dup)
  // Data is accepted only inside the declared length and the receiver's limit, after the greeting.
  val LengthBound = DEV.forall(d => accepted.get(d).forall(a => a.pkt.seq == 0 or and {
    a.pkt.seq <= a.len,
    accepted.get(d).exists(g => g.pkt.seq == 0 and sameT(g.pkt, a.pkt)),
    accepted.get(d).filter(x => x.pkt.seq >= 1 and sameT(x.pkt, a.pkt)).size() <= QLIM,
  }))
  // A device that never joined holds no state of the group.
  val JoinFirst = DEV.forall(d => d.in(bound) or d.in(bad) or known.get(d) == noM)
  val Safety = and { OnlyOwner, NoRollback, StarOnlyByKey, StarNoRollback, AcceptByState, HumanView, Authentic,
    SendByRights, Cover, AtMostOnce, LengthBound, JoinFirst, FreshAfterRestart, FreshStar }

  // ---------- strengthening for the inductive proof ----------
  // Facts about the state that the properties rest on. IndInv = Safety and Aux is meant to be inductive:
  // it holds at init and every step keeps it.
  val AuxMain = and {
    issued.forall(a => a.epoch >= 1 and issued.forall(b => a.epoch == b.epoch implies a == b)),
    DEV.forall(d => known.get(d) == noM or known.get(d).in(issued)),
    fresh >= 0, fresh <= MAXB, DEV.forall(d => boot.get(d) >= 0 and boot.get(d) <= fresh),
  }
  val AuxStar = and {
    sHonest.subseteq(sLegit), sLegit.subseteq(sIssued),
    sLegit.forall(s => s.n >= 1 and issued.exists(m => m.epoch == s.epoch)),
    sLegit.forall(s => recOf(s.epoch).host.in(bad) or s.in(sHonest)),
    reports.forall(rp => rp.s.n == 0 or rp.s.in(sLegit)),
    honestReps.subseteq(reports),
    reports.forall(rp => rp.s.n == 0 or recOf(rp.s.epoch).host.in(bad) or rp.in(honestReps)),
    DEV.forall(d => d.in(bad) or DEV.forall(r => and {
      sKnown.get(d).get(r).root == r,
      sKnown.get(d).get(r).n == 0 or sKnown.get(d).get(r).epoch == known.get(d).epoch,
    })),
  }
  val AuxNet = and {
    sentHonest.subseteq(net),
    net.forall(p => p.from.in(bad) or p.in(sentHonest)),
    DEV.forall(f => f.in(bad) or mine.get(f).forall(g => and {
      g.seq == 0, g.from == f, g.in(sentHonest), g.ss == boot.get(f), g.epoch == known.get(f).epoch })),
  }
  val AuxRecv = DEV.forall(d => and {
    accepted.get(d).forall(a => and {
      a.pkt.to == d, a.pkt.epoch == a.at, a.at >= 1, a.at <= known.get(d).epoch, a.pkt.rs <= boot.get(d),
      d.in(bad) or a.at != known.get(d).epoch or a.pkt.rs != boot.get(d) or
        (if (a.pkt.seq == 0) a.pkt.in(open.get(d)) else a.pkt.in(seen.get(d))),
    }),
    d.in(bad) or open.get(d).forall(g => and {
      g.seq == 0, g.to == d, g.rs == boot.get(d), g.epoch == known.get(d).epoch,
      accepted.get(d).exists(a => a.pkt == g and a.len == g.len) }),
    d.in(bad) or seen.get(d).forall(p => and {
      p.seq >= 1,
      open.get(d).exists(g => sameT(g, p) and p.seq <= g.len),
      accepted.get(d).exists(a => a.pkt == p) }),
  })
  val Aux = and { AuxMain, AuxStar, AuxNet, AuxRecv }
  val IndInv = and { Safety, Aux }

  // ---------- witnesses (each must FAIL: the situation is reachable) ----------
  val witChildAccept = DEV.forall(d => accepted.get(d).forall(a => a.s.root == recOf(a.at).host))
  val witHandover = DEV.forall(d => accepted.get(d).forall(a => a.s.host == a.s.root))
  val witStarClosed = DEV.forall(d => DEV.forall(r => not(sKnown.get(d).get(r).n >= 1 and sKnown.get(d).get(r).closed)))
  val witMainAfterClose = DEV.forall(d => accepted.get(d).forall(a =>
    not(a.s.root == recOf(a.at).host and DEV.exists(r => sKnown.get(d).get(r).n >= 1 and sKnown.get(d).get(r).closed and sKnown.get(d).get(r).epoch == a.at))))
  val witTwoStars = DEV.forall(d => not(accepted.get(d).exists(a => accepted.get(d).exists(b => a.at == b.at and a.s.root != b.s.root))))
  val witData = DEV.forall(d => accepted.get(d).forall(a => a.pkt.seq == 0))
  val witFull = DEV.forall(d => accepted.get(d).forall(a => a.pkt.seq < 2))
  val witAfterRestart = DEV.forall(d => accepted.get(d).forall(a => a.pkt.rs == 0))
  val witChildAfterRestart = DEV.forall(d => accepted.get(d).forall(a => a.pkt.rs == 0 or a.s.root == recOf(a.at).host))
}

module tiny {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_host {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = true, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_star_rollback {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = true, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_keep_stars {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = true, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_forge {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = true, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_close {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = true, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_session {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = true, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_old_report {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = true, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_fresh {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = true, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_len {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = true, M_NO_SIG = false, M_UNBOUND = false).*
}
module mut_no_sig {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = true, M_UNBOUND = false).*
}
module mut_unbound {
  import bus(DEV = Set("a", "b", "c"), MAXE = 2, MAXN = 2, MAXB = 2, MAXT = 2, LENS = Set(1, 2), QLIM = 2,
    M_NO_HOST = false, M_STAR_ROLLBACK = false, M_KEEP_STARS = false, M_FORGE = false, M_NO_CLOSE = false, M_NO_SESSION = false, M_OLD_REPORT = false, M_NO_FRESH = false, M_NO_LEN = false, M_NO_SIG = false, M_UNBOUND = true).*
}
