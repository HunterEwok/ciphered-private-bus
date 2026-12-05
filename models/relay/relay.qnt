// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Relays: one member relay serving one bus; what it accepts on which link,
// stores, replaces, evicts, refuses, serves, forwards and forgets.
// Publications with their retention depth, key grants with generation,
// floor, request nonce and key commitment, key requests, join requests,
// calls and stream chunks; quotas per member and per bus with the eviction
// order and the fair share of R-REL-4 and Appendix B, Section B.10; links
// with and without streams; revocation of a device and of the relay itself
// (Section 11). This is the fifth of the small models of gate G0 (see
// README.md).
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures are perfect: an arriving object either carries a valid
//   signature of the device it names as its signer or not (`ok`), and the
//   relay can tell. The network delivers any object, forged or not, on any
//   link, at any time, any number of times. What a device sends is
//   arbitrary: a dishonest source may sign two grants with different key
//   commitments under one generation.
// - Each device is a possible source with one channel label, and a possible
//   reader of the other devices' channels; device 1 has a second label
//   (channel 4), so that two channels of one source share its quota and meet
//   in one eviction order. Devices are numbered, so "the smaller
//   identifier" of rule 3 of Section B.10 is the smaller number.
// - Sizes are small units: a publication takes 1 or 2 (its stored chunks
//   included), a grant, a key request and a join request take 1. Stored
//   stream chunks are counted with their publication and evicted with it
//   (R-CH-11, B.10 rule 2). How a relay fetches them (on a link with streams
//   to any holder, verified under the stream key), that it serves the
//   opening publication only when it holds them all, and that a reader
//   fetches them in a window are the streams model's (R-STR-12).
// - A proof against a source (two commitments under one generation) is kept
//   outside the quotas, and the source is then stopped at the relay
//   (R-MEM-19). Other ways a device is stopped (two publications under one
//   number, two claims, two chunks) reach the relay as a proof object, which
//   the membership model carries; here they are the same stop.
// - The relay's checkpoint is reduced to which devices are revoked and
//   whether the relay's own passport still carries the relay right;
//   control-plane objects are stored outside `bus_bytes` and are not
//   modelled. Their exchange before the hello is the membership model's.
// - What the relay sends is not kept: properties of a send are checked by a
//   monitor when it happens. Serving sends the grant first and then the
//   publications in number order; the order itself is a delivery property.
// - Calls, replies, refusals and call stream chunks are one kind of frame
//   for a target; chunks of live channel streams and publications of depth 0
//   are another, for the readers of a channel (R-REL-8).
// - A reboot of the relay takes back its retained store (R-CH-11); objects
//   that no longer pass the checks are gone already, since revocation
//   deletes them, so a reboot only drops the links.
// - The store is a table of `BUS_BYTES` entries, each empty or holding one
//   object with its key. Every object takes at least one unit and the store
//   stays within the bus limit, so the table holds every store the relay
//   can have. Which entry holds an object means nothing: every rule reads an
//   object by its key, its kind and its arrival number, an object that
//   replaces its predecessor takes its entry, and a new one takes the first
//   empty entry.
module relay {
  // ---------------------------------------------------------------- parameters
  const MAX_NO: int       // highest publication number per channel
  const MAX_GEN: int      // highest channel key generation
  const MEMBER_BYTES: int // per-member limit
  const BUS_BYTES: int    // per-bus limit
  const MAX_ARR: int      // objects the relay may store over a run (its arrival counter)
  const MAX_EV: int       // revocations and the relay's own removal together
  const MUTANT: str       // "none", or a deliberate defect (R-VER-2)
  const STEP_MONITORS: bool // the quota step computes its eviction monitors (false: proved by QuotaLemma instead)

  // --------------------------------------------------------------------- names
  val DEVS = Set(1, 2, 3)
  val DEVS0 = 0.to(3)
  // Channels: one label of each device, and a second label of device 1.
  val CHS = 1.to(4)
  val CHS0 = 0.to(4)
  pure def src(c: int): int = if (c == 4) 1 else c
  val NOS = 1.to(MAX_NO)
  val NOS0 = 0.to(MAX_NO)
  val DEPTHS = 0.to(2)
  val SIZES = Set(1, 2)
  val GENS = 1.to(MAX_GEN)
  val FLOORS = 1.to(MAX_NO + 1)
  val NONCES = 0.to(2)            // a grant's nonce: 0 when it answers no request
  val NONCES1 = 1.to(2)           // a key request always carries a nonce (B.4)
  val FL0 = 0.to(MAX_NO + 1)
  val COMS = Set(1, 2)
  val IKS = Set(1, 2, 3)
  // Object keys: a publication (channel, number), the grant (channel,
  // reader), the key request (reader, channel), the join request (acceptor,
  // introduction key). `payer` is the member that signed the object and
  // pays for it: the channel's source for a publication and a grant, the
  // reader for a key request, the acceptor for a join request; `other` is
  // the second device an object is for (the reader of a grant, the source of
  // a requested channel).
  val PSL = tuples(Set("p"), CHS, NOS)
  val GSL = tuples(Set("g"), CHS, DEVS).filter(k => k._3 != src(k._2))
  val QSL = tuples(Set("q"), DEVS, CHS).filter(k => k._2 != src(k._3))
  val JSL = tuples(Set("j"), DEVS, IKS)
  val SL = PSL.union(GSL).union(QSL).union(JSL)
  pure val NOKEY: (str, int, int) = ("", 0, 0)
  pure def payer(k: (str, int, int)): int = if (k._1 == "p" or k._1 == "g") src(k._2) else k._2
  pure def other(k: (str, int, int)): int = if (k._1 == "g") k._3 else if (k._1 == "q") src(k._3) else payer(k)

  // The entries of the store (see the abstractions above).
  val IDX = 1.to(BUS_BYTES)

  // --------------------------------------------------------------------- types
  // A stored object: its key, arrival number, size, and the header fields of
  // its kind (0 where a kind has none).
  type Obj = { on: bool, key: (str, int, int), arr: int, size: int, depth: int, gen: int, floor: int, nonce: int, com: int }
  pure val NOOBJ: Obj = { on: false, key: NOKEY, arr: 0, size: 0, depth: 0, gen: 0, floor: 0, nonce: 0, com: 0 }
  type Store = int -> Obj
  // The outcome of the quota step: stored or refused, and the store after
  // each eviction: m1 after the first of the member phase, s1 after the
  // member phase, sa after the first of the bus phase, s at the end. `fits`:
  // both limits hold with the object; `late`: storing it would evict a
  // publication of its channel with a higher number.
  type Dec = { ok: bool, fits: bool, late: bool, m1: Store, s1: Store, sa: Store, s: Store }

  // ----------------------------------------------------------------- variables
  var st: Store                   // what the relay stores
  var hi: int -> int              // per channel: highest publication number accepted
  var dep: int -> int             // per channel: depth of that publication; it governs retention
  var kg: int -> int              // per channel: highest key generation of a grant accepted (R-CH-9)
  var fl: int -> int              // per channel: the floor; no publication below it is accepted (R-CH-9)
  var arr: int                    // arrival counter (rule 4 of Section B.10)
  var conn: int -> bool           // devices whose hello on a link to the relay completed
  var strm: int -> bool           // the link to the device carries streams (R-REL-12)
  var revoked: int -> bool        // devices revoked under the relay's checkpoint
  var listed: bool                // the relay's passport is valid with the relay right
  var proof: int -> bool          // a proof against the source, kept outside the quotas: the source is stopped (R-MEM-19)
  var ev: int
  // Monitor: properties of a single step are checked when it is taken, and
  // the name of a violated one is added here.
  var broken: Set[str]
  var seen: Set[str]              // ghost: behaviours reached, for the witnesses

  // ------------------------------------------------------------------ helpers
  // The store as read by key: whether it holds the object of key k, that
  // object (NOOBJ if none), the store without it, and the store with object
  // o in the entry of its key, or else in the first empty entry.
  pure def has(s: Store, k: (str, int, int)): bool = IDX.exists(i => s.get(i).on and s.get(i).key == k)
  pure def objAt(s: Store, k: (str, int, int)): Obj =
    IDX.fold(NOOBJ, (b, i) => if (s.get(i).on and s.get(i).key == k) s.get(i) else b)
  pure def delKey(s: Store, k: (str, int, int)): Store =
    IDX.mapBy(i => if (s.get(i).on and s.get(i).key == k) NOOBJ else s.get(i))
  pure def putObj(s: Store, o: Obj): Store = {
    val at = IDX.fold(0, (b, i) => if (s.get(i).on and s.get(i).key == o.key) i else b)
    val free = IDX.fold(0, (b, i) => if (b == 0 and not(s.get(i).on)) i else b)
    val j = if (at != 0) at else free
    IDX.mapBy(i => if (i == j) o else s.get(i))
  }
  // o is a stored publication, or grant, of channel c.
  pure def isPub(o: Obj, c: int): bool = o.on and o.key._1 == "p" and o.key._2 == c
  pure def isGrant(o: Obj, c: int): bool = o.on and o.key._1 == "g" and o.key._2 == c

  // Rule 2 of Section B.10: stored chunks and publications, then join
  // requests, then key requests, then grants.
  pure def rank(k: (str, int, int)): int = if (k._1 == "p") 0 else if (k._1 == "j") 1 else if (k._1 == "q") 2 else 3
  pure def use(s: Store, x: int): int =
    IDX.fold(0, (acc, i) => if (s.get(i).on and payer(s.get(i).key) == x) acc + s.get(i).size else acc)
  pure def total(s: Store): int = IDX.fold(0, (acc, i) => if (s.get(i).on) acc + s.get(i).size else acc)
  // The arrival number of a channel's oldest stored publication.
  pure def chanAge(s: Store, c: int): int =
    IDX.fold(MAX_ARR + 1, (b, i) => if (isPub(s.get(i), c) and s.get(i).arr < b) s.get(i).arr else b)
  // The ages of every channel, computed once per store.
  pure def ages(s: Store): int -> int = CHS.mapBy(c => chanAge(s, c))
  // The order of eviction among one member's objects (rule 2 of Section
  // B.10): by kind; publications by the age of their channel's oldest
  // publication, then lowest number first, so that the channel of the
  // oldest publication loses its lowest number and a late publication never
  // outlives a newer one of its channel (R-CH-10, R-CH-11); the other kinds
  // oldest first. Arrival numbers are distinct, so this is a total order and
  // every state has one next victim (`oneVictim`).
  pure def before(ag: int -> int, a: Obj, b: Obj): bool =
    rank(a.key) < rank(b.key) or (rank(a.key) == rank(b.key) and (
      if (a.key._1 == "p") (ag.get(a.key._2) < ag.get(b.key._2) or (a.key._2 == b.key._2 and a.key._3 < b.key._3))
      else a.arr < b.arr))
  // The order the relay applies; the mutants evict_newest, evict_by_arrival
  // and evict_lowest_any break it.
  pure def evictsFirst(ag: int -> int, a: Obj, b: Obj): bool =
    if (MUTANT == "evict_newest") rank(a.key) < rank(b.key) or (rank(a.key) == rank(b.key) and a.arr > b.arr)
    else if (MUTANT == "evict_by_arrival") rank(a.key) < rank(b.key) or (rank(a.key) == rank(b.key) and a.arr < b.arr)
    else if (MUTANT == "evict_lowest_any" and a.key._1 == "p" and b.key._1 == "p")
      a.key._3 < b.key._3 or (a.key._3 == b.key._3 and a.arr < b.arr)
    else before(ag, a, b)
  // The object in entry i is one of member x's that may be evicted: any of
  // them, or only its join requests for a join request.
  pure def cand(s: Store, x: int, joins: bool, i: int): bool =
    s.get(i).on and payer(s.get(i).key) == x and (not(joins) or s.get(i).key._1 == "j")
  // Member x's objects without its next victim, the first candidate in the
  // order the relay applies (the store unchanged if x has no candidate). The
  // order is total on candidates, so at most one is first.
  pure def firstBy(s: Store, ag: int -> int, x: int, joins: bool, i: int): bool =
    cand(s, x, joins, i) and IDX.forall(j => not(cand(s, x, joins, j)) or j == i or evictsFirst(ag, s.get(i), s.get(j)))
  pure def evictFirst(s: Store, ag: int -> int, x: int, joins: bool): Store =
    IDX.mapBy(i => if (firstBy(s, ag, x, joins, i)) NOOBJ else s.get(i))
  pure def hasCand(s: Store, x: int, joins: bool): bool = IDX.exists(i => cand(s, x, joins, i))
  // The object in entry i is the first of member x's candidates in the
  // order of rule 2.
  pure def isFirst(s: Store, ag: int -> int, x: int, joins: bool, i: int): bool =
    cand(s, x, joins, i) and IDX.forall(j => not(cand(s, x, joins, j)) or j == i or before(ag, s.get(i), s.get(j)))
  // Occupancy with the incoming object counted under its signer m.
  pure def occ(s: Store, m: int, z: int, x: int): int = use(s, x) + (if (x == m) z else 0)
  // (counts are sums, not set sizes: a solver encodes a sum cheaply)
  pure def members(s: Store, m: int, z: int): int = DEVS.fold(0, (a, x) => if (occ(s, m, z, x) > 0) a + 1 else a)
  // The member that occupies the most; the smaller identifier on a tie (the
  // mutant tie_larger takes the larger).
  pure def largest(s: Store, m: int, z: int): int =
    DEVS.fold(0, (b, x) => if (b == 0 or occ(s, m, z, x) > occ(s, m, z, b)
                               or (occ(s, m, z, x) == occ(s, m, z, b) and (if (MUTANT == "tie_larger") x > b else x < b))) x else b)
  // a times n for a member count n (0 <= n <= |DEVS|), as a sum: a product
  // of two unknowns is nonlinear arithmetic, which a solver handles badly
  pure def times(a: int, n: int): int = DEVS.fold(0, (acc, x) => if (x <= n) acc + a else acc)
  pure def above(s: Store, m: int, z: int, x: int): bool = times(occ(s, m, z, x), members(s, m, z)) > total(s) + z
  // The payer of the oldest stored publication (for the mutant unfair).
  pure def oldestSrc(s: Store): int =
    payer(IDX.fold(NOOBJ, (b, i) => if (s.get(i).on and s.get(i).key._1 == "p" and (not(b.on) or s.get(i).arr < b.arr)) s.get(i)
                                    else b).key)

  // Rule 2: member m's object of size z that does not fit evicts m's own
  // objects in order, or only its join requests for a join request.
  pure def memberStep(s: Store, ag: int -> int, m: int, z: int, joins: bool): Store =
    if (use(s, m) + z <= MEMBER_BYTES or MUTANT == "member_no_evict") s
    else {
      val o = if (m == 1) 2 else 1
      if (MUTANT == "evict_other" and not(joins) and hasCand(s, o, false)) evictFirst(s, ag, o, false)
      else evictFirst(s, ag, m, joins)
    }
  // Rule 3: while the bus is over its limit, the member that occupies the
  // most loses its objects in the full order, as long as it is above the
  // average of the members with stored data; the incoming object is never
  // evicted here. A join request never evicts publications of its own
  // member (R-JOIN-7): when its signer is the largest member, only the
  // signer's other join requests go.
  pure def busStep(s: Store, ag: int -> int, m: int, z: int, joins: bool): Store =
    if (total(s) + z <= BUS_BYTES or MUTANT == "refuse_early") s
    else {
      val l = if (MUTANT == "unfair") oldestSrc(s) else largest(s, m, z)
      if (above(s, m, z, l) or MUTANT == "unfair") evictFirst(s, ag, l, joins and l == m and MUTANT != "join_bus_any") else s
    }
  // The whole quota step for the incoming object k of size z, decided before
  // anything changes (rules 2 and 3). Two victims per rule are enough: every
  // object takes at least one unit, the incoming one at most two, and the
  // store is within both limits. A publication that would evict a
  // publication of its own channel with a higher number is refused, so a
  // late publication never outlives a newer one (R-REL-4, B.10 rule 2).
  // Evictions only empty entries, so an entry that held an object and is
  // empty after the step lost that object.
  pure def decide(s: Store, k: (str, int, int), z: int, joins: bool): Dec = {
    val m = payer(k)
    val m1 = memberStep(s, ages(s), m, z, joins)
    val s1 = memberStep(m1, ages(m1), m, z, joins)
    val sa = busStep(s1, ages(s1), m, z, joins)
    decOf(s, k, z, m1, s1, sa, busStep(sa, ages(sa), m, z, joins))
  }
  // The decision from the stages of the quota step.
  pure def decOf(s: Store, k: (str, int, int), z: int, m1: Store, s1: Store, sa: Store, s2: Store): Dec = {
    val m = payer(k)
    val fits = z <= MEMBER_BYTES and use(s1, m) + z <= MEMBER_BYTES and (total(s2) + z <= BUS_BYTES or MUTANT == "over_bus")
    val late = k._1 == "p" and IDX.exists(i => isPub(s.get(i), k._2) and not(s2.get(i).on) and s.get(i).key._3 > k._3)
    { ok: fits and (not(late) or MUTANT == "late_evicts"), fits: fits, late: late, m1: m1, s1: s1, sa: sa, s: s2 }
  }
  // The entries a step emptied; it only removed objects, so each of them
  // holds in a the object removed.
  pure def gone(a: Store, b: Store): Set[int] = IDX.filter(i => a.get(i).on and not(b.get(i).on))

  // Retention by depth alone (R-CH-10, R-CH-11): the d highest numbers of a
  // channel are kept.
  pure def held(s: Store, c: int): Set[int] = NOS.filter(n => has(s, ("p", c, n)))
  // How many publications of channel c are stored (one object per key).
  pure def heldCount(s: Store, c: int): int = IDX.fold(0, (a, i) => if (isPub(s.get(i), c)) a + 1 else a)
  pure def keep(ns: Set[int], d: int): Set[int] =
    if (MUTANT == "retain_all") ns else ns.filter(n => NOS.fold(0, (a, y) => if (ns.contains(y) and y > n) a + 1 else a) < d)
  // (a fold over the constant range: a fold over a set the solver does not
  // know is costly)
  pure def lowest(ns: Set[int]): int = NOS.fold(MAX_NO + 1, (b, n) => if (ns.contains(n) and n < b) n else b)

  // One eviction of the bus phase from a to b is fair: what goes belongs to
  // the member that occupies the most (the smaller identifier on a tie), and
  // that member is above the average (rule 3, P14).
  pure def busOk(a: Store, b: Store, m: int, z: int): bool =
    gone(a, b).forall(i => {
      val p = payer(a.get(i).key)
      and {
        DEVS.forall(x => occ(a, m, z, x) < occ(a, m, z, p) or (occ(a, m, z, x) == occ(a, m, z, p) and p <= x)),
        above(a, m, z, p),
      }
    })
  // Each eviction from a to b takes the first candidate of its member in
  // the order of rule 2; `jm` is the signer of a join request (0 if none):
  // only its own join requests are candidates.
  pure def inOrder(a: Store, ag: int -> int, b: Store, jm: int): bool =
    gone(a, b).forall(i => isFirst(a, ag, payer(a.get(i).key), payer(a.get(i).key) == jm, i))
  // The monitors of an eviction while object k of member m is stored: the
  // member phase takes only m's objects in order (only join requests for a
  // join request); the bus phase takes only from the largest member above
  // the average, and a member within its fair share loses nothing to
  // another member's object (P14); a join request takes no publication of
  // its own member in either phase; a publication evicts none of its channel
  // with a higher number.
  pure def evictBad(s: Store, d: Dec, k: (str, int, int), z: int, joins: bool,
                    a0: int -> int, a1: int -> int, a2: int -> int, a3: int -> int): Set[str] =
    EVICT_PARTS.filter(p => evictPart(s, d, k, z, joins, a0, a1, a2, a3, p)).map(p => partTag(p))
  // The parts of the eviction monitors, each on its own so that a proof can
  // take them one at a time; partTag names the monitor each part belongs to.
  val EVICT_PARTS = Set("own", "joins", "fair", "bus1", "bus2", "order0", "order1", "order2", "order3", "newest")
  pure def partTag(p: str): str =
    if (p == "own") "evictsOnlyOwn" else if (p == "joins") "joinsOnly"
    else if (p == "fair" or p == "bus1" or p == "bus2") "fairShare"
    else if (p == "newest") "newestKept" else "evictOrder"
  // true: the part is violated
  pure def evictPart(s: Store, d: Dec, k: (str, int, int), z: int, joins: bool,
                     a0: int -> int, a1: int -> int, a2: int -> int, a3: int -> int, p: str): bool = {
    val m = payer(k)
    val jm = if (joins) m else 0
    if (p == "own") gone(s, d.s1).exists(i => payer(s.get(i).key) != m)
    else if (p == "joins") joins and gone(s, d.s).exists(i => payer(s.get(i).key) == m and s.get(i).key._1 != "j")
    else if (p == "fair") {
      val cnt = members(d.s1, m, z)
      gone(d.s1, d.s).exists(i => payer(d.s1.get(i).key) != m and times(occ(d.s1, m, z, payer(d.s1.get(i).key)), cnt) <= BUS_BYTES)
    }
    else if (p == "bus1") not(busOk(d.s1, d.sa, m, z))
    else if (p == "bus2") not(busOk(d.sa, d.s, m, z))
    else if (p == "order0") not(inOrder(s, a0, d.m1, jm))
    else if (p == "order1") not(inOrder(d.m1, a1, d.s1, jm))
    else if (p == "order2") not(inOrder(d.s1, a2, d.sa, jm))
    else if (p == "order3") not(inOrder(d.sa, a3, d.s, jm))
    else k._1 == "p" and gone(s, d.s).exists(i => isPub(s.get(i), k._2) and s.get(i).key._3 > k._3)
  }
  // The behaviours of a quota step, for the witnesses; evictions count only
  // when they happen.
  pure def evictTags(s: Store, d: Dec, m: int, z: int, applied: bool): Set[str] = {
    val g = gone(s, d.s)
    val memberOk = z <= MEMBER_BYTES and use(d.s1, m) + z <= MEMBER_BYTES
    Set()
      .union(if (applied and g.exists(i => payer(s.get(i).key) == m)) Set("ownEvict") else Set())
      .union(if (applied and g.exists(i => payer(s.get(i).key) != m)) Set("busEvict") else Set())
      .union(if (applied and gone(d.s1, d.sa) != Set() and gone(d.sa, d.s) != Set()) Set("busTwice") else Set())
      .union(if (not(d.ok)) Set("refused") else Set())
      .union(if (not(d.ok) and not(d.late) and memberOk) Set("busRefused") else Set())
      .union(if (not(d.ok) and d.late and d.fits) Set("lateRefused") else Set())
      .union(if (not(d.ok) and not(d.late) and memberOk and largest(d.s, m, z) == m and use(d.s, m) == 0 and above(d.s, m, z, m))
             Set("onlyIncoming") else Set())
  }

  // An object of member m may be stored: it arrived on m's own link after
  // the hello, with a valid signature, and m is neither revoked nor stopped
  // (R-REL-1, R-REL-2, R-REL-6, R-MEM-19).
  def storable(l: int, m: int, ok: bool): bool = and {
    listed or MUTANT == "keep_unserved",
    conn.get(l),
    l == m or MUTANT == "any_link",
    ok or MUTANT == "no_verify",
    not(revoked.get(m)) or MUTANT == "accept_revoked",
    not(proof.get(m)) or MUTANT == "accept_stopped",
  }
  def storeBad(l: int, m: int, ok: bool): Set[str] =
    if (l == m and ok and not(revoked.get(m)) and not(proof.get(m)) and listed) Set() else Set("onlyVerified")
  // What is stored from or for device x (revocation and stop delete it).
  pure def ofDev(k: (str, int, int), x: int): bool = payer(k) == x or other(k) == x
  // Reader r holds a grant of channel c (never for the channel's source).
  pure def hasGrant(s: Store, c: int, r: int): bool = if (c == 0 or src(c) == r) false else has(s, ("g", c, r))
  // Reader r's key request for channel c.
  pure def asked(s: Store, r: int, c: int): bool = if (src(c) == r) false else has(s, ("q", r, c))

  action commit(s: Store, h: int -> int, dp: int -> int, g: int -> int, f: int -> int, a: int,
                c: int -> bool, sm: int -> bool, rv: int -> bool, ls: bool, pf: int -> bool, e: int, bad: Set[str],
                tags: Set[str]): bool = all {
    st' = s, hi' = h, dep' = dp, kg' = g, fl' = f, arr' = a, conn' = c, strm' = sm, revoked' = rv, listed' = ls,
    proof' = pf, ev' = e, broken' = broken.union(bad), seen' = seen.union(tags),
  }
  action keepAll(bad: Set[str], tags: Set[str]): bool =
    commit(st, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, bad, tags)
  // The quota step for object k of member m, from the store s1 in which its
  // predecessor and whatever it replaces are already freed; on a refusal
  // nothing changes.
  action place(s1in: Store, k: (str, int, int), o: Obj, joins: bool, h: int -> int, dp: int -> int,
               g: int -> int, f: int -> int, bad: Set[str], tags: Set[str]): bool = {
    val m = payer(k)
    nondet s1 = Set(s1in).oneOf()
    // each stage of decide is bound once, so a solver does not copy the
    // stages into every use
    nondet a0 = Set(ages(s1)).oneOf()
    nondet m1 = Set(memberStep(s1, a0, m, o.size, joins)).oneOf()
    nondet a1 = Set(ages(m1)).oneOf()
    nondet t1 = Set(memberStep(m1, a1, m, o.size, joins)).oneOf()
    nondet a2 = Set(ages(t1)).oneOf()
    nondet ta = Set(busStep(t1, a2, m, o.size, joins)).oneOf()
    nondet a3 = Set(ages(ta)).oneOf()
    nondet t2 = Set(busStep(ta, a3, m, o.size, joins)).oneOf()
    nondet d = Set(decOf(s1, k, o.size, m1, t1, ta, t2)).oneOf()
    // the evictions happen only if the object is stored
    val applied = d.ok or MUTANT == "refuse_after_evict"
    val bad2 = bad.union(if (applied and STEP_MONITORS) evictBad(s1, d, k, o.size, k._1 == "j", a0, a1, a2, a3) else Set())
      // R-REL-4: a replacing object enters the quota step with its predecessor freed
      .union(if (has(s1, k)) Set("replaceFrees") else Set())
      .union(if (not(d.ok) and applied and gone(st, d.s) != Set()) Set("refusedNothing") else Set())
      // R-REL-4: what is stored fits the bus limit
      .union(if (d.ok and total(d.s) + o.size > BUS_BYTES) Set("quotasHold") else Set())
    // the mutant arr_reuse stores without advancing the arrival counter
    val a2 = if (MUTANT == "arr_reuse") arr else arr + 1
    all {
      arr < MAX_ARR,
      if (d.ok)
        commit(putObj(d.s, { ...o, on: true, key: k, arr: if (a2 > 0) a2 else 1 }), h, dp, g, f, a2, conn, strm, revoked, listed,
          proof, ev, bad2, tags.union(evictTags(s1, d, m, o.size, applied)).union(Set("stored")))
      else if (MUTANT == "refuse_after_evict")
        commit(d.s, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, bad2, evictTags(s1, d, m, o.size, applied))
      else keepAll(bad2, evictTags(s1, d, m, o.size, applied)),
    }
  }

  // -------------------------------------------------------------- initial state
  action init = all {
    st' = IDX.mapBy(i => NOOBJ), hi' = CHS.mapBy(c => 0), dep' = CHS.mapBy(c => 0), kg' = CHS.mapBy(c => 0),
    fl' = CHS.mapBy(c => 0), arr' = 0, conn' = DEVS.mapBy(x => false), strm' = DEVS.mapBy(x => false),
    revoked' = DEVS.mapBy(x => false), listed' = true, proof' = DEVS.mapBy(x => false), ev' = 0, broken' = Set(),
    seen' = Set(),
  }

  // ---------------------------------------------------------------- links
  // A device's hello completes; it states whether it carries streams on the
  // link. A revoked or stopped device's frames are dropped (R-REL-1, R-REL-6,
  // R-MEM-19).
  action hello(x: int, streams: bool): bool = all {
    listed or MUTANT == "keep_unserved", not(conn.get(x)), not(revoked.get(x)) or MUTANT == "accept_revoked",
    not(proof.get(x)) or MUTANT == "accept_stopped",
    commit(st, hi, dep, kg, fl, arr, conn.set(x, true), strm.set(x, streams), revoked, listed, proof, ev,
      Set().union(if (revoked.get(x) or not(listed)) Set("revokedPurged") else Set())
           .union(if (proof.get(x)) Set("stoppedPurged") else Set()), Set()),
  }
  action down(x: int): bool = all {
    conn.get(x),
    commit(st, hi, dep, kg, fl, arr, conn.set(x, false), strm, revoked, listed, proof, ev, Set(), Set()),
  }

  // ------------------------------------------------------------ publications
  // A publication of channel c with number no, depth d, size z and key
  // generation g arrives on link l. The relay applies the reader's rule to
  // what it stores (R-CH-9, R-REL-3): below the channel's floor, or of
  // another generation than the highest it holds a grant of, it is dropped.
  // Depth 0 is accepted only as a new one: it is forwarded to the connected
  // readers that hold a grant and never stored, and it raises the floor
  // above its number (R-CH-12, R-REL-8). Otherwise the relay keeps the d
  // highest numbers when the publication is the newest, or the window under
  // the governing depth when it is older; whatever leaves the window raises
  // the floor to the lowest number retained, and a repeat is not stored
  // (R-CH-10, R-CH-11).
  action recvPub(l: int, c: int, no: int, d: int, z: int, g: int, ok: bool): bool = {
    val m = src(c)
    val k = ("p", c, no)
    val newest = no > hi.get(c)
    val genOk = kg.get(c) == 0 or g == kg.get(c)
    val fresh = (no >= fl.get(c) or MUTANT == "relay_no_floor") and (genOk or MUTANT == "relay_old_gen")
    val ns = held(st, c).union(Set(no))
    val kept = keep(ns, if (newest) (if (d == 0 and MUTANT == "store_depth0") 1 else d) else dep.get(c))
    val out = ns.exists(n => not(kept.contains(n)))
    val f2 = if (out and lowest(kept) > fl.get(c)) lowest(kept) else fl.get(c)
    val s1 = IDX.mapBy(i => if (isPub(st.get(i), c) and not(kept.contains(st.get(i).key._3))) NOOBJ else st.get(i))
    val readers = DEVS.exists(y => conn.get(y) and hasGrant(st, c, y))
    val bad = storeBad(l, m, ok).union(if (no < fl.get(c) or not(genOk)) Set("relayFloor") else Set())
    all {
      storable(l, m, ok),
      if (not(fresh)) keepAll(Set(), Set())
      else if (d == 0 and MUTANT != "store_depth0")
        // the newest publication now has depth 0: nothing of the channel is
        // retained any more (R-CH-10); an older one of depth 0 is dropped
        if (newest)
          commit(IDX.mapBy(i => if (isPub(st.get(i), c)) NOOBJ else st.get(i)), hi.set(c, no), dep.set(c, 0), kg, fl.set(c, no + 1),
            arr, conn, strm, revoked, listed, proof, ev, bad, if (readers) Set("forwarded0") else Set())
        else keepAll(Set(), Set())
      else if (has(st, k)) keepAll(Set(), Set())
      else if (not(kept.contains(no)))
        // accepted and at once outside the window: the floor rises past it
        commit(st, hi, dep, kg, fl.set(c, f2), arr, conn, strm, revoked, listed, proof, ev, bad, Set())
      else
        place(s1, k, { ...NOOBJ, size: z, depth: d, gen: g }, false,
          if (newest) hi.set(c, no) else hi, if (newest) dep.set(c, d) else dep, kg, fl.set(c, f2),
          bad.union(if (d == 0) Set("nothingTransient") else Set()),
          if (newest and d < dep.get(c) and held(st, c).exists(n => not(kept.contains(n)))) Set("shrink")
          else if (not(newest)) Set("lateKept") else Set()),
    }
  }

  // ------------------------------------------------------------------- grants
  // A replacing object frees its predecessor before the quota step
  // (R-REL-4); the mutant replace_late keeps it there.
  pure def freed(s: Store, k: (str, int, int)): Store =
    if (MUTANT == "replace_late") s else delKey(s, k)
  // A grant of channel c to reader r arrives on link l (R-REL-3). Two
  // commitments under one generation, for any readers of the channel, the
  // held grant of the same reader included, are a proof against the source:
  // the relay keeps the proof outside the quotas and treats the source as
  // stopped, deleting what it stores from or for it, on every channel, and
  // dropping its link (R-MEM-19). Otherwise a grant of a generation below the
  // channel's highest is dropped, whoever its reader is: the key it carries
  // opens nothing the relay still retains. A grant of the highest generation
  // replaces the held one of its reader, except one with a lower floor. A
  // grant of a higher generation than the channel's highest deletes the
  // grants of the other readers, which are all of a lower generation, and
  // the publications of another generation; a grant that raises the
  // channel's floor deletes the publications below it (R-CH-9).
  action recvGrant(l: int, c: int, r: int, g: int, f: int, n: int, cm: int, ok: bool): bool = {
    val m = src(c)
    val k = ("g", c, r)
    val h = objAt(st, k)
    val clash = IDX.exists(i => isGrant(st.get(i), c) and st.get(i).gen == g and st.get(i).com != cm)
    val late = g < kg.get(c)
    val lower = h.on and (g < h.gen or (g == h.gen and f < h.floor))
    val drop = late or lower
    val downgrade = (lower and MUTANT == "grant_downgrade") or (late and not(lower) and MUTANT == "late_grant")
    val raises = f > fl.get(c)
    val up = g > kg.get(c)
    val higher = up
    val s0 = freed(st, k)
    val s1 = IDX.mapBy(i => if (higher and isGrant(s0.get(i), c) and s0.get(i).key != k and MUTANT != "keep_old_gen") NOOBJ
                            else s0.get(i))
    val s2 = IDX.mapBy(i =>
      if (isPub(s1.get(i), c) and ((raises and s1.get(i).key._3 < f and MUTANT != "floor_no_purge")
                                   or (up and s1.get(i).gen != g and MUTANT != "grant_keeps_pubs")))
        NOOBJ
      else s1.get(i))
    val stopped = IDX.mapBy(i => if (st.get(i).on and ofDev(st.get(i).key, m) and MUTANT != "keep_stopped") NOOBJ else st.get(i))
    all {
      storable(l, m, ok), m != r, not(revoked.get(r)) or MUTANT == "accept_revoked",
      not(proof.get(r)) or MUTANT == "accept_stopped",
      if (clash and MUTANT != "no_commit_check")
        commit(stopped, hi, dep, kg, fl, arr, conn.set(m, false), strm, revoked, listed, proof.set(m, true), ev, Set(),
          Set("proofFound"))
      else if (drop and not(downgrade))
        keepAll(if (clash) Set("proofKept") else Set(), if (late and not(lower)) Set("lateDropped") else Set())
      else
        place(s2, k, { ...NOOBJ, size: 1, gen: g, floor: f, nonce: n, com: cm }, false, hi, dep,
          kg.set(c, if (up) g else kg.get(c)), fl.set(c, if (raises) f else fl.get(c)),
          storeBad(l, m, ok)
            .union(if (lower) Set("latestGrant") else Set())
            .union(if (clash) Set("proofKept") else Set())
            .union(if (revoked.get(r)) Set("revokedPurged") else Set())
            .union(if (proof.get(r)) Set("stoppedPurged") else Set())
            .union(if (higher and IDX.exists(i => isGrant(s2.get(i), c) and s2.get(i).key != k and s2.get(i).gen < g)) Set("oldGenGone")
                   else Set())
            .union(if (raises and held(s2, c).exists(no => no < f)) Set("floorPurge") else Set()),
          Set()
            .union(if (h.on) Set("grantReplaced") else Set())
            .union(if (higher and IDX.exists(i => isGrant(st.get(i), c) and st.get(i).key != k)) Set("oldGenPurged") else Set())
            .union(if (up and IDX.exists(i => isPub(st.get(i), c) and st.get(i).gen != g)) Set("genPurged") else Set())
            .union(if (raises and held(st, c).exists(no => no < f)) Set("floorPurged") else Set())),
    }
  }

  // ------------------------------------------------------- key and join requests
  // A key request of reader m for channel c; a new one replaces the held one
  // (R-REL-3, R-CH-16).
  action recvReq(l: int, m: int, c: int, n: int, ok: bool): bool = {
    val k = ("q", m, c)
    all {
      storable(l, m, ok), m != src(c), not(revoked.get(src(c))) or MUTANT == "accept_revoked",
      not(proof.get(src(c))) or MUTANT == "accept_stopped",
      place(freed(st, k), k, { ...NOOBJ, size: 1, nonce: n }, false, hi, dep, kg, fl, storeBad(l, m, ok), Set()),
    }
  }
  // A join request of acceptor m for introduction key i; a new one replaces
  // the held one, and one that does not fit evicts only join requests of the
  // same member (R-JOIN-7, R-REL-9).
  action recvJoin(l: int, m: int, i: int, ok: bool): bool = {
    val k = ("j", m, i)
    all {
      storable(l, m, ok),
      place(freed(st, k), k, { ...NOOBJ, size: 1 }, MUTANT != "join_evicts_any", hi, dep, kg, fl, storeBad(l, m, ok),
        Set()),
    }
  }

  // ------------------------------------------------------------------- serving
  // After a reader's hello, and again after its key request, the relay sends
  // it the grant of each channel and then the retained publications; a
  // channel's publications go only to a reader with a grant of it, or to its
  // source (R-REL-3, R-REL-5). A key request is deleted once a grant with
  // its nonce has been forwarded.
  action serve(x: int): bool = {
    val sent = CHS.filter(c => held(st, c) != Set() and (src(c) == x or hasGrant(st, c, x) or MUTANT == "serve_ungranted"))
    val answered = CHS.filter(c => if (asked(st, x, c) and hasGrant(st, c, x))
                                     objAt(st, ("g", c, x)).nonce == objAt(st, ("q", x, c)).nonce else false)
    val s2 = if (MUTANT == "req_kept") st
             else IDX.mapBy(i => if (st.get(i).on and st.get(i).key._1 == "q" and st.get(i).key._2 == x
                                     and answered.contains(st.get(i).key._3)) NOOBJ else st.get(i))
    all {
      listed or MUTANT == "keep_unserved", conn.get(x),
      commit(s2, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev,
        Set()
          .union(if (sent.exists(c => src(c) != x and not(hasGrant(st, c, x)))) Set("servedOnlyGranted") else Set())
          .union(if (revoked.get(x) or not(listed)) Set("revokedPurged") else Set())
          .union(if (answered.exists(c => asked(s2, x, c))) Set("reqDeleted") else Set()),
        Set().union(if (sent.exists(c => src(c) != x)) Set("served") else Set())
             .union(if (answered != Set()) Set("reqAnswered") else Set())),
    }
  }
  // A frame for another device: a call, a reply, a refusal or a call stream
  // chunk goes to the connected target; an unsigned frame (a Nonce answer
  // or a Refusal) goes only if it arrived on the link of the device it names
  // as its sender; a chunk of a live stream of channel ch (0 for none) goes
  // only if it arrived on the link of its source, and only to the connected
  // readers with a grant of the channel. A chunk is sent only between links
  // that both carry streams (R-REL-8, R-REL-12). Nothing is stored.
  action forward(l: int, sd: int, dst: int, chunk: bool, ch: int, unsigned: bool): bool = {
    val live = ch != 0
    val linkOk = not(chunk) or ((strm.get(l) and strm.get(dst)) or MUTANT == "chunk_no_streams")
    val liveOk = not(live) or ((l == sd or MUTANT == "chunk_any_link") and (hasGrant(st, ch, dst) or MUTANT == "live_ungranted"))
    val unsignedOk = not(unsigned) or l == sd or MUTANT == "unsigned_any_link"
    all {
      listed or MUTANT == "keep_unserved", conn.get(l), conn.get(dst), l != dst, sd != dst, linkOk, liveOk, unsignedOk,
      not(live) or (chunk and src(ch) == sd), not(unsigned and chunk),
      keepAll(
        Set()
          .union(if (chunk and not(strm.get(l) and strm.get(dst))) Set("streamLinks") else Set())
          .union(if (live and l != sd) Set("liveFromSource") else Set())
          .union(if (live and not(hasGrant(st, ch, dst))) Set("servedOnlyGranted") else Set())
          .union(if (unsigned and l != sd) Set("unsignedFromSender") else Set())
          .union(if (revoked.get(dst) or revoked.get(l) or not(listed)) Set("revokedPurged") else Set()),
        if (live) Set("liveForwarded") else if (chunk) Set("chunkForwarded") else if (unsigned) Set("unsignedForwarded")
        else Set("forwarded")),
    }
  }

  // --------------------------------------------------------------- membership
  // A device is revoked under the relay's checkpoint: what is stored from or
  // for it is deleted, its link is dropped, and nothing more is accepted for
  // or from it (R-REL-6).
  action revoke(x: int): bool = all {
    ev < MAX_EV, not(revoked.get(x)),
    val s1 = IDX.mapBy(i => if (st.get(i).on and ofDev(st.get(i).key, x)) NOOBJ else st.get(i))
    commit(if (MUTANT == "keep_revoked") st else s1, hi, dep, kg, fl, arr, conn.set(x, false), strm, revoked.set(x, true),
      listed, proof, ev + 1, Set(), if (IDX.exists(i => st.get(i).on and ofDev(st.get(i).key, x))) Set("revokedPurge") else Set()),
  }
  // The relay's own passport is revoked or reissued without the relay right:
  // it deletes everything it stores for the bus, join requests included, and
  // serves the bus no more (R-REL-6).
  action unlist: bool = all {
    ev < MAX_EV, listed,
    commit(if (MUTANT == "keep_unserved") st else IDX.mapBy(i => NOOBJ), hi, dep, kg, fl, arr, DEVS.mapBy(x => false), strm,
      revoked, false, proof, ev + 1, Set(), Set("unlisted")),
  }
  // A reboot of the relay: the links drop; the retained store is taken back.
  action reboot: bool = all {
    DEVS.exists(x => conn.get(x)),
    commit(st, hi, dep, kg, fl, arr, DEVS.mapBy(x => false), strm, revoked, listed, proof, ev, Set(), Set()),
  }

  // ---------------------------------------------------------------------- step
  action stepHello = { nondet x = DEVS.oneOf() nondet b = Set(false, true).oneOf() hello(x, b) }
  action stepDown = nondet x = DEVS.oneOf() down(x)
  action stepPub = {
    nondet l = DEVS.oneOf()
    nondet c = CHS.oneOf()
    nondet no = NOS.oneOf()
    nondet d = DEPTHS.oneOf()
    nondet z = SIZES.oneOf()
    nondet g = GENS.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvPub(l, c, no, d, z, g, ok)
  }
  action stepGrant = {
    nondet l = DEVS.oneOf()
    nondet c = CHS.oneOf()
    nondet r = DEVS.oneOf()
    nondet g = GENS.oneOf()
    nondet f = FLOORS.oneOf()
    nondet n = NONCES.oneOf()
    nondet cm = COMS.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvGrant(l, c, r, g, f, n, cm, ok)
  }
  action stepReq = {
    nondet l = DEVS.oneOf()
    nondet m = DEVS.oneOf()
    nondet c = CHS.oneOf()
    nondet n = NONCES1.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvReq(l, m, c, n, ok)
  }
  action stepJoin = {
    nondet l = DEVS.oneOf()
    nondet m = DEVS.oneOf()
    nondet i = IKS.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvJoin(l, m, i, ok)
  }
  action stepServe = nondet x = DEVS.oneOf() serve(x)
  action stepForward = {
    nondet l = DEVS.oneOf()
    nondet sd = DEVS.oneOf()
    nondet dst = DEVS.oneOf()
    nondet chunk = Set(false, true).oneOf()
    nondet ch = CHS0.oneOf()
    nondet unsigned = Set(false, true).oneOf()
    forward(l, sd, dst, chunk, ch, unsigned)
  }
  action stepRevoke = nondet x = DEVS.oneOf() revoke(x)
  action stepUnlist = unlist
  action stepReboot = reboot
  action step = any {
    stepHello, stepDown, stepPub, stepGrant, stepReq, stepJoin, stepServe, stepForward, stepRevoke, stepUnlist, stepReboot,
  }

  // ---------------------------------------------------------------- invariants
  // R-REL-2: an object is stored only with a valid signature, from the link
  // of its signer after the hello.
  val onlyVerified = not(broken.contains("onlyVerified"))
  // R-REL-8, R-CH-12: publications of depth 0 are never stored (calls and
  // chunks have no key at all).
  val nothingTransient = not(broken.contains("nothingTransient")) and IDX.forall(i => (st.get(i).on and st.get(i).key._1 == "p") implies st.get(i).depth > 0)
  // R-REL-5, N5: a channel's publications and live chunks go only to a reader
  // with a grant of the channel, or to its source.
  val servedOnlyGranted = not(broken.contains("servedOnlyGranted"))
  // R-REL-6, P5: nothing is stored from or for a revoked device, nothing is
  // accepted from or sent to it, and a relay without the relay right stores
  // nothing and serves no one.
  val revokedPurged = and {
    not(broken.contains("revokedPurged")),
    IDX.forall(i => st.get(i).on implies not(revoked.get(payer(st.get(i).key)) or revoked.get(other(st.get(i).key)))),
    DEVS.forall(x => conn.get(x) implies (not(revoked.get(x)) and listed)),
  }
  // R-MEM-19: a source proven to have signed two commitments under one
  // generation is stopped: nothing is stored from or for it and it has no
  // link; the proof survives any quota decision.
  val stoppedPurged = and {
    not(broken.contains("stoppedPurged")),
    IDX.forall(i => st.get(i).on implies not(proof.get(payer(st.get(i).key)) or proof.get(other(st.get(i).key)))),
    DEVS.forall(x => conn.get(x) implies not(proof.get(x))),
  }
  val unlistedEmpty = not(listed) implies (IDX.forall(i => not(st.get(i).on)) and DEVS.forall(x => not(conn.get(x))))
  // R-REL-4: no member exceeds its limit and the bus does not exceed its own.
  val quotasHold = not(broken.contains("quotasHold")) and total(st) <= BUS_BYTES and DEVS.forall(x => use(st, x) <= MEMBER_BYTES)
  // P14, B.10: a member that occupies no more than its equal share never
  // loses data because of another member's object; the bus phase takes only
  // from the largest member (the smaller identifier on a tie) above the
  // average.
  val fairShare = not(broken.contains("fairShare"))
  // R-REL-4, B.10 rule 2: each eviction takes the first of its member's
  // objects in the order publications (the channel of the oldest one, its
  // lowest number), join requests, key requests, grants, each oldest first.
  val evictOrder = not(broken.contains("evictOrder"))
  // R-REL-4, C1: arrival numbers are distinct, so every member with objects
  // has exactly one next victim, among all its objects and among its join
  // requests, however many channels it has.
  val oneVictim = DEVS.forall(x => Set(false, true).forall(jn =>
    IDX.filter(i => isFirst(st, ages(st), x, jn, i)).size() == (if (hasCand(st, x, jn)) 1 else 0)))
  // R-REL-4, B.10 rule 2, R-CH-10: a stored publication never evicts one of
  // its channel with a higher number; such a late publication is refused.
  val newestKept = not(broken.contains("newestKept"))
  // R-JOIN-7: a join request evicts only join requests of its member, in
  // the member phase and in the bus phase.
  val joinsOnly = not(broken.contains("joinsOnly"))
  // R-REL-4: an object that ends refused evicts nothing.
  val refusedNothing = not(broken.contains("refusedNothing"))
  // R-REL-3: a grant replaces the held one only with a generation not less
  // than its own, and not with a lower floor at equal generation.
  val latestGrant = not(broken.contains("latestGrant"))
  // R-REL-3, R-MEM-19: two commitments under one generation leave a proof.
  val proofKept = not(broken.contains("proofKept"))
  // R-REL-3: a grant of a higher generation than every held one leaves no
  // grant of a lower one for the channel; a grant that raises the floor
  // leaves nothing retained below it.
  val oldGenGone = not(broken.contains("oldGenGone"))
  val floorPurge = not(broken.contains("floorPurge"))
  // R-REL-3: every held grant of a channel is of the channel's highest
  // generation: a grant below it is dropped on arrival, and a grant above it
  // deletes the others.
  val grantsCurrent = IDX.forall(i => (st.get(i).on and st.get(i).key._1 == "g") implies st.get(i).gen == kg.get(st.get(i).key._2))
  // R-REL-4, B.10 rule 2: a member over its own limit evicts only its own
  // objects.
  val evictsOnlyOwn = not(broken.contains("evictsOnlyOwn"))
  // R-REL-3, R-CH-9, R-CH-10, R-CH-11: a channel keeps at most as many
  // publications as the depth of its newest, none above the newest, none
  // below its floor, and, once it holds a grant, none of another generation
  // than its highest grant; it accepts none below the floor or of another
  // generation.
  val retentionHolds = and {
    CHS.forall(c => heldCount(st, c) <= dep.get(c)),
    IDX.forall(i => (st.get(i).on and st.get(i).key._1 == "p") implies {
      val c = st.get(i).key._2
      val n = st.get(i).key._3
      n <= hi.get(c) and n >= fl.get(c) and (kg.get(c) == 0 or st.get(i).gen == kg.get(c))
    }),
  }
  val relayFloor = not(broken.contains("relayFloor"))
  // R-REL-3: a key request is deleted once a grant with its nonce has been
  // forwarded.
  val reqDeleted = not(broken.contains("reqDeleted"))
  // R-REL-4: an object that replaces its predecessor frees it first.
  val replaceFrees = not(broken.contains("replaceFrees"))
  // R-REL-12: no chunk over a link that does not carry streams.
  val streamLinks = not(broken.contains("streamLinks"))
  // R-REL-8: a live chunk only from the link of its source; an unsigned
  // frame only from the link of the device it names as its sender.
  val liveFromSource = not(broken.contains("liveFromSource"))
  val unsignedFromSender = not(broken.contains("unsignedFromSender"))

  val safety = and {
    onlyVerified, nothingTransient, servedOnlyGranted, revokedPurged, stoppedPurged, unlistedEmpty, quotasHold, fairShare,
    evictOrder, oneVictim, newestKept, joinsOnly, refusedNothing, latestGrant, proofKept, oldGenGone, floorPurge, evictsOnlyOwn,
    grantsCurrent, retentionHolds, relayFloor, reqDeleted, streamLinks, liveFromSource, unsignedFromSender, replaceFrees,
  }

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessOwnEvict = not(seen.contains("ownEvict"))
  val witnessBusEvict = not(seen.contains("busEvict"))
  val witnessBusTwice = not(seen.contains("busTwice"))
  val witnessRefused = not(seen.contains("refused"))
  val witnessBusRefused = not(seen.contains("busRefused"))
  val witnessLateRefused = not(seen.contains("lateRefused"))
  val witnessOnlyIncoming = not(seen.contains("onlyIncoming"))
  val witnessGenPurged = not(seen.contains("genPurged"))
  val witnessShrink = not(seen.contains("shrink"))
  val witnessLateKept = not(seen.contains("lateKept"))
  val witnessGrantReplaced = not(seen.contains("grantReplaced"))
  val witnessProofFound = not(seen.contains("proofFound"))
  val witnessOldGenPurged = not(seen.contains("oldGenPurged"))
  val witnessLateDropped = not(seen.contains("lateDropped"))
  val witnessFloorPurged = not(seen.contains("floorPurged"))
  val witnessServed = not(seen.contains("served"))
  val witnessReqAnswered = not(seen.contains("reqAnswered"))
  val witnessForwarded0 = not(seen.contains("forwarded0"))
  val witnessLiveForwarded = not(seen.contains("liveForwarded"))
  val witnessUnsignedForwarded = not(seen.contains("unsignedForwarded"))
  val witnessRevokedPurge = not(seen.contains("revokedPurge"))
  val witnessUnlisted = not(seen.contains("unlisted"))
}
