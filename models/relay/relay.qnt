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
//   reader of the other devices' channels; devices are numbered, so "the
//   smaller identifier" of rule 3 of Section B.10 is the smaller number. A
//   second label of one source shares nothing with the first, as two
//   sources share nothing.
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
module relay {
  // ---------------------------------------------------------------- parameters
  const MAX_NO: int       // highest publication number per channel
  const MAX_GEN: int      // highest channel key generation
  const MEMBER_BYTES: int // per-member limit
  const BUS_BYTES: int    // per-bus limit
  const MAX_ARR: int      // objects the relay may store over a run (its arrival counter)
  const MAX_EV: int       // revocations and the relay's own removal together
  const MUTANT: str       // "none", or a deliberate defect (R-VER-2)

  // --------------------------------------------------------------------- names
  val DEVS = Set(1, 2, 3)
  val DEVS0 = 0.to(3)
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
  val IKS = Set(1, 2)
  // Storage slots: a publication (source, number), the grant (source,
  // reader), the key request (reader, source) for the source's channel, the
  // join request (acceptor, introduction key). The second field is always
  // the member that signed the object and pays for it.
  val PSL = tuples(Set("p"), DEVS, NOS)
  val GSL = tuples(Set("g"), DEVS, DEVS).filter(k => k._2 != k._3)
  val QSL = tuples(Set("q"), DEVS, DEVS).filter(k => k._2 != k._3)
  val JSL = tuples(Set("j"), DEVS, IKS)
  val SL = PSL.union(GSL).union(QSL).union(JSL)
  pure val NOKEY: (str, int, int) = ("", 0, 0)

  // --------------------------------------------------------------------- types
  // A stored object: arrival number, size, and the header fields of its kind
  // (0 where a kind has none).
  type Obj = { on: bool, arr: int, size: int, depth: int, gen: int, floor: int, nonce: int, com: int }
  pure val NOOBJ: Obj = { on: false, arr: 0, size: 0, depth: 0, gen: 0, floor: 0, nonce: 0, com: 0 }
  // The outcome of the quota step: stored or refused, and the store after it.
  // s1 after the member phase, sa after the first eviction of the bus phase.
  type Dec = { ok: bool, s1: (str, int, int) -> Obj, sa: (str, int, int) -> Obj, s: (str, int, int) -> Obj }

  // ----------------------------------------------------------------- variables
  var st: (str, int, int) -> Obj  // what the relay stores
  var hi: int -> int              // highest publication number accepted per channel
  var dep: int -> int             // depth of that publication: it governs retention
  var kg: int -> int              // highest key generation of a grant accepted per channel (R-CH-9)
  var fl: int -> int              // the channel's floor: no publication below it is accepted (R-CH-9)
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
  // Rule 2 of Section B.10: stored chunks and publications, then join
  // requests, then key requests, then grants.
  pure def rank(k: (str, int, int)): int = if (k._1 == "p") 0 else if (k._1 == "j") 1 else if (k._1 == "q") 2 else 3
  pure def use(s: (str, int, int) -> Obj, x: int): int =
    SL.fold(0, (acc, k) => if (s.get(k).on and k._2 == x) acc + s.get(k).size else acc)
  pure def total(s: (str, int, int) -> Obj): int = SL.fold(0, (acc, k) => if (s.get(k).on) acc + s.get(k).size else acc)
  // The order of eviction: by kind, then oldest first; the publications of
  // one channel go lowest number first, so a late publication that arrived
  // after a newer one never outlives it (R-CH-10, R-CH-11).
  pure def before(s: (str, int, int) -> Obj, a: (str, int, int), b: (str, int, int)): bool =
    rank(a) < rank(b) or (rank(a) == rank(b) and (if (a._1 == "p" and b._1 == "p" and a._2 == b._2) a._3 < b._3
                                                    else s.get(a).arr < s.get(b).arr))
  // The order the relay applies; the mutants evict_newest and
  // evict_by_arrival break it.
  pure def evictsFirst(s: (str, int, int) -> Obj, a: (str, int, int), b: (str, int, int)): bool =
    if (MUTANT == "evict_newest") rank(a) < rank(b) or (rank(a) == rank(b) and before(s, b, a))
    else if (MUTANT == "evict_by_arrival") rank(a) < rank(b) or (rank(a) == rank(b) and s.get(a).arr < s.get(b).arr)
    else before(s, a, b)
  // The next victim among member x's objects (only its join requests if
  // `joins`), or NOKEY if it has none.
  pure def victim(s: (str, int, int) -> Obj, x: int, joins: bool): (str, int, int) =
    SL.fold(NOKEY, (b, k) =>
      if (not(s.get(k).on) or k._2 != x or (joins and k._1 != "j")) b
      else if (b == NOKEY) k
      else if (evictsFirst(s, k, b)) k else b)
  // Occupancy with the incoming object counted under its signer m.
  pure def occ(s: (str, int, int) -> Obj, m: int, z: int, x: int): int = use(s, x) + (if (x == m) z else 0)
  pure def members(s: (str, int, int) -> Obj, m: int, z: int): int = DEVS.filter(x => occ(s, m, z, x) > 0).size()
  // The member that occupies the most; the smaller identifier on a tie (the
  // mutant tie_larger takes the larger).
  pure def largest(s: (str, int, int) -> Obj, m: int, z: int): int =
    DEVS.fold(0, (b, x) => if (b == 0 or occ(s, m, z, x) > occ(s, m, z, b)
                               or (occ(s, m, z, x) == occ(s, m, z, b) and (if (MUTANT == "tie_larger") x > b else x < b))) x else b)
  // The source of the oldest stored publication (for the mutant unfair).
  pure def oldestSrc(s: (str, int, int) -> Obj): int =
    PSL.fold(NOKEY, (b, k) => if (s.get(k).on and (b == NOKEY or s.get(k).arr < s.get(b).arr)) k else b)._2

  // Rule 2: member m's object of size z that does not fit evicts m's own
  // objects in order, or only its join requests for a join request.
  pure def memberStep(s: (str, int, int) -> Obj, m: int, z: int, joins: bool): (str, int, int) -> Obj =
    if (use(s, m) + z <= MEMBER_BYTES) s
    else {
      val v = victim(s, m, joins)
      val w = if (MUTANT == "evict_other" and not(joins)) victim(s, if (m == 1) 2 else 1, false) else NOKEY
      if (w != NOKEY) s.set(w, NOOBJ) else if (v == NOKEY) s else s.set(v, NOOBJ)
    }
  // Rule 3: while the bus is over its limit, the member that occupies the
  // most loses its objects in the full order, as long as it is above the
  // average of the members with stored data; the incoming object is never
  // evicted here. A join request never evicts publications of its own
  // member (R-JOIN-7): when its signer is the largest member, only the
  // signer's other join requests go.
  pure def busStep(s: (str, int, int) -> Obj, m: int, z: int, joins: bool): (str, int, int) -> Obj =
    if (total(s) + z <= BUS_BYTES or MUTANT == "refuse_early") s
    else {
      val l = if (MUTANT == "unfair") oldestSrc(s) else largest(s, m, z)
      val above = occ(s, m, z, l) * members(s, m, z) > total(s) + z
      val v = if (l == 0) NOKEY else victim(s, l, joins and l == m and MUTANT != "join_bus_any")
      if ((above or MUTANT == "unfair") and v != NOKEY) s.set(v, NOOBJ) else s
    }
  // The whole quota step, decided before anything changes (rules 2 and 3).
  // Two victims per rule are enough: every object takes at least one unit,
  // the incoming one at most two, and the store is within both limits.
  pure def decide(s: (str, int, int) -> Obj, m: int, z: int, joins: bool): Dec = {
    val s1 = memberStep(memberStep(s, m, z, joins), m, z, joins)
    val sa = busStep(s1, m, z, joins)
    val s2 = busStep(sa, m, z, joins)
    { ok: z <= MEMBER_BYTES and use(s1, m) + z <= MEMBER_BYTES and total(s2) + z <= BUS_BYTES, s1: s1, sa: sa, s: s2 }
  }
  // The objects a step removed.
  pure def gone(a: (str, int, int) -> Obj, b: (str, int, int) -> Obj): Set[(str, int, int)] =
    SL.filter(k => a.get(k).on and not(b.get(k).on))

  // Retention by depth alone (R-CH-10, R-CH-11): the d highest numbers of a
  // channel are kept.
  pure def held(s: (str, int, int) -> Obj, x: int): Set[int] = NOS.filter(n => s.get(("p", x, n)).on)
  pure def keep(ns: Set[int], d: int): Set[int] =
    if (MUTANT == "retain_all") ns else ns.filter(n => ns.filter(y => y > n).size() < d)
  pure def lowest(ns: Set[int]): int = ns.fold(MAX_NO + 1, (b, n) => if (n < b) n else b)

  // One eviction of the bus phase from a to b is fair: what goes belongs to
  // the member that occupies the most (the smaller identifier on a tie), and
  // that member is above the average (rule 3, P14).
  pure def busOk(a: (str, int, int) -> Obj, b: (str, int, int) -> Obj, m: int, z: int): bool =
    gone(a, b).forall(k => and {
      DEVS.forall(x => occ(a, m, z, x) < occ(a, m, z, k._2) or (occ(a, m, z, x) == occ(a, m, z, k._2) and k._2 <= x)),
      occ(a, m, z, k._2) * members(a, m, z) > total(a) + z,
    })
  // The monitors of an eviction while member m's object is stored: the
  // member phase takes only m's objects in order (only join requests for a
  // join request); the bus phase takes only from the largest member above
  // the average, and a member within its fair share loses nothing to
  // another member's object (P14); a join request takes no publication of
  // its own member in either phase.
  pure def evictBad(s: (str, int, int) -> Obj, d: Dec, m: int, z: int, joins: bool): Set[str] = {
    val g1 = gone(s, d.s1)
    val g2 = gone(d.s1, d.s)
    val cnt = members(d.s1, m, z)
    Set()
      .union(if (g1.exists(k => k._2 != m)) Set("evictsOnlyOwn") else Set())
      .union(if (joins and g1.union(g2).exists(k => k._2 == m and k._1 != "j")) Set("joinsOnly") else Set())
      .union(if (g2.exists(k => k._2 != m and occ(d.s1, m, z, k._2) * cnt <= BUS_BYTES)
                 or not(busOk(d.s1, d.sa, m, z)) or not(busOk(d.sa, d.s, m, z))) Set("fairShare") else Set())
      .union(if (g1.exists(k => SL.exists(y => d.s1.get(y).on and y._2 == k._2 and (not(joins) or y._1 == "j") and before(s, y, k)))
                 or g2.exists(k => SL.exists(y => d.s.get(y).on and y._2 == k._2
                                                  and (not(joins and k._2 == m) or y._1 == "j") and before(s, y, k))))
             Set("evictOrder") else Set())
  }
  pure def evictTags(s: (str, int, int) -> Obj, d: Dec, m: int, z: int): Set[str] = {
    val g = gone(s, d.s)
    Set()
      .union(if (g.exists(k => k._2 == m)) Set("ownEvict") else Set())
      .union(if (g.exists(k => k._2 != m)) Set("busEvict") else Set())
      .union(if (not(d.ok)) Set("refused") else Set())
      .union(if (not(d.ok) and z <= MEMBER_BYTES and use(d.s1, m) + z <= MEMBER_BYTES) Set("busRefused") else Set())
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
  pure def ofDev(k: (str, int, int), x: int): bool = k._2 == x or (k._1 != "j" and k._1 != "p" and k._3 == x)

  action commit(s: (str, int, int) -> Obj, h: int -> int, dp: int -> int, g: int -> int, f: int -> int, a: int,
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
  action place(s1: (str, int, int) -> Obj, k: (str, int, int), o: Obj, joins: bool, h: int -> int, dp: int -> int,
               g: int -> int, f: int -> int, bad: Set[str], tags: Set[str]): bool = {
    val m = k._2
    val d = decide(s1, m, o.size, joins)
    // the evictions happen only if the object is stored
    val applied = d.ok or MUTANT == "refuse_after_evict"
    val bad2 = bad.union(if (applied) evictBad(s1, d, m, o.size, k._1 == "j") else Set())
      .union(if (not(d.ok) and applied and gone(st, d.s) != Set()) Set("refusedNothing") else Set())
    all {
      arr < MAX_ARR,
      if (d.ok)
        commit(d.s.set(k, { ...o, on: true, arr: arr + 1 }), h, dp, g, f, arr + 1, conn, strm, revoked, listed, proof, ev,
          bad2, tags.union(evictTags(s1, d, m, o.size)).union(Set("stored")))
      else if (MUTANT == "refuse_after_evict")
        commit(d.s, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev, bad2, evictTags(s1, d, m, o.size))
      else keepAll(bad2, evictTags(s1, d, m, o.size)),
    }
  }

  // -------------------------------------------------------------- initial state
  action init = all {
    st' = SL.mapBy(k => NOOBJ), hi' = DEVS.mapBy(x => 0), dep' = DEVS.mapBy(x => 0), kg' = DEVS.mapBy(x => 0),
    fl' = DEVS.mapBy(x => 0), arr' = 0, conn' = DEVS.mapBy(x => false), strm' = DEVS.mapBy(x => false),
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
  // A publication of source m with number no, depth d, size z and key
  // generation g arrives on link l. The relay applies the reader's rule to
  // what it stores (R-CH-9, R-REL-3): below the channel's floor, or of a
  // generation below the highest it holds a grant of, it is dropped. Depth
  // 0 is accepted only as a new one: it is forwarded to the connected
  // readers that hold a grant and never stored, and it raises the floor
  // above its number (R-CH-12, R-REL-8). Otherwise the relay keeps the d
  // highest numbers when the publication is the newest, or the window under
  // the governing depth when it is older; whatever leaves the window raises
  // the floor to the lowest number retained, and a repeat is not stored
  // (R-CH-10, R-CH-11).
  action recvPub(l: int, m: int, no: int, d: int, z: int, g: int, ok: bool): bool = {
    val k = ("p", m, no)
    val newest = no > hi.get(m)
    val fresh = (no >= fl.get(m) or MUTANT == "relay_no_floor") and (g >= kg.get(m) or MUTANT == "relay_old_gen")
    val ns = held(st, m).union(Set(no))
    val kept = keep(ns, if (newest) (if (d == 0 and MUTANT == "store_depth0") 1 else d) else dep.get(m))
    val out = ns.exists(n => not(kept.contains(n)))
    val f2 = if (out and lowest(kept) > fl.get(m)) lowest(kept) else fl.get(m)
    val s1 = NOS.fold(st, (acc, n) => if (held(st, m).contains(n) and not(kept.contains(n))) acc.set(("p", m, n), NOOBJ) else acc)
    val readers = DEVS.exists(y => y != m and conn.get(y) and st.get(("g", m, y)).on)
    val bad = storeBad(l, m, ok).union(if (no < fl.get(m) or g < kg.get(m)) Set("relayFloor") else Set())
    all {
      storable(l, m, ok),
      if (not(fresh)) keepAll(Set(), Set())
      else if (d == 0 and MUTANT != "store_depth0")
        // the newest publication now has depth 0: nothing of the channel is
        // retained any more (R-CH-10); an older one of depth 0 is dropped
        if (newest)
          commit(NOS.fold(st, (acc, n) => acc.set(("p", m, n), NOOBJ)), hi.set(m, no), dep.set(m, 0), kg, fl.set(m, no + 1),
            arr, conn, strm, revoked, listed, proof, ev, bad, if (readers) Set("forwarded0") else Set())
        else keepAll(Set(), Set())
      else if (st.get(k).on) keepAll(Set(), Set())
      else if (not(kept.contains(no)))
        // accepted and at once outside the window: the floor rises past it
        commit(st, hi, dep, kg, fl.set(m, f2), arr, conn, strm, revoked, listed, proof, ev, bad, Set())
      else
        place(s1, k, { ...NOOBJ, size: z, depth: d, gen: g }, false,
          if (newest) hi.set(m, no) else hi, if (newest) dep.set(m, d) else dep, kg, fl.set(m, f2),
          bad.union(if (d == 0) Set("nothingTransient") else Set()),
          if (newest and d < dep.get(m) and held(st, m).exists(n => not(kept.contains(n)))) Set("shrink")
          else if (not(newest)) Set("lateKept") else Set()),
    }
  }

  // ------------------------------------------------------------------- grants
  // A grant of source m to reader r arrives on link l (R-REL-3). Two
  // commitments under one generation, for any readers of the channel, the
  // held grant of the same reader included, are a proof against the source:
  // the relay keeps the proof outside the quotas and treats the source as
  // stopped, deleting what it stores from or for it and dropping its link
  // (R-MEM-19). Otherwise a grant of a generation not less than the held one
  // replaces it, except one of equal generation with a lower floor. A grant
  // of a higher generation than every held one of the channel deletes the
  // lower ones of the other readers; a grant that raises the channel's
  // floor deletes the publications below it.
  action recvGrant(l: int, m: int, r: int, g: int, f: int, n: int, c: int, ok: bool): bool = {
    val k = ("g", m, r)
    val h = st.get(k)
    val chan = GSL.filter(y => y._2 == m and st.get(y).on)
    val clash = chan.exists(y => st.get(y).gen == g and st.get(y).com != c)
    val drop = h.on and (g < h.gen or (g == h.gen and f < h.floor))
    val downgrade = drop and (MUTANT == "grant_downgrade")
    val higher = chan.forall(y => st.get(y).gen < g)
    val raises = f > fl.get(m)
    val s0 = st.set(k, NOOBJ)
    val s1 = GSL.fold(s0, (acc, y) => if (higher and y._2 == m and y != k and st.get(y).on and MUTANT != "keep_old_gen") acc.set(y, NOOBJ) else acc)
    val s2 = NOS.fold(s1, (acc, no) => if (raises and no < f and MUTANT != "floor_no_purge") acc.set(("p", m, no), NOOBJ) else acc)
    val stopped = SL.fold(st, (acc, y) => if (ofDev(y, m) and MUTANT != "keep_stopped") acc.set(y, NOOBJ) else acc)
    all {
      storable(l, m, ok), m != r, not(revoked.get(r)) or MUTANT == "accept_revoked",
      not(proof.get(r)) or MUTANT == "accept_stopped",
      if (clash and MUTANT != "no_commit_check")
        commit(stopped, hi, dep, kg, fl, arr, conn.set(m, false), strm, revoked, listed, proof.set(m, true), ev, Set(),
          Set("proofFound"))
      else if (drop and not(downgrade)) keepAll(if (clash) Set("proofKept") else Set(), Set())
      else
        place(s2, k, { ...NOOBJ, size: 1, gen: g, floor: f, nonce: n, com: c }, false, hi, dep,
          kg.set(m, if (g > kg.get(m)) g else kg.get(m)), fl.set(m, if (raises) f else fl.get(m)),
          storeBad(l, m, ok)
            .union(if (drop) Set("latestGrant") else Set())
            .union(if (clash) Set("proofKept") else Set())
            .union(if (revoked.get(r)) Set("revokedPurged") else Set())
            .union(if (proof.get(r)) Set("stoppedPurged") else Set())
            .union(if (higher and GSL.exists(y => y._2 == m and y != k and s2.get(y).on and s2.get(y).gen < g)) Set("oldGenGone") else Set())
            .union(if (raises and held(s2, m).exists(no => no < f)) Set("floorPurge") else Set()),
          Set()
            .union(if (h.on) Set("grantReplaced") else Set())
            .union(if (higher and chan.exists(y => y != k)) Set("oldGenPurged") else Set())
            .union(if (raises and held(st, m).exists(no => no < f)) Set("floorPurged") else Set())),
    }
  }

  // ------------------------------------------------------- key and join requests
  // A key request of reader m for source x's channel; a new one replaces the
  // held one (R-REL-3, R-CH-16).
  action recvReq(l: int, m: int, x: int, n: int, ok: bool): bool = {
    val k = ("q", m, x)
    all {
      storable(l, m, ok), m != x, not(revoked.get(x)) or MUTANT == "accept_revoked",
      not(proof.get(x)) or MUTANT == "accept_stopped",
      place(st.set(k, NOOBJ), k, { ...NOOBJ, size: 1, nonce: n }, false, hi, dep, kg, fl, storeBad(l, m, ok), Set()),
    }
  }
  // A join request of acceptor m for introduction key i; a new one replaces
  // the held one, and one that does not fit evicts only join requests of the
  // same member (R-JOIN-7, R-REL-9).
  action recvJoin(l: int, m: int, i: int, ok: bool): bool = {
    val k = ("j", m, i)
    all {
      storable(l, m, ok),
      place(st.set(k, NOOBJ), k, { ...NOOBJ, size: 1 }, MUTANT != "join_evicts_any", hi, dep, kg, fl, storeBad(l, m, ok),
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
    val sent = DEVS.filter(y => held(st, y) != Set()
                                and (y == x or (y != x and st.get(("g", y, x)).on) or MUTANT == "serve_ungranted"))
    val answered = DEVS.filter(y => y != x and st.get(("q", x, y)).on and st.get(("g", y, x)).on
                                    and st.get(("g", y, x)).nonce == st.get(("q", x, y)).nonce)
    val s2 = if (MUTANT == "req_kept") st else DEVS.fold(st, (acc, y) => if (answered.contains(y)) acc.set(("q", x, y), NOOBJ) else acc)
    all {
      listed or MUTANT == "keep_unserved", conn.get(x),
      commit(s2, hi, dep, kg, fl, arr, conn, strm, revoked, listed, proof, ev,
        Set()
          .union(if (sent.exists(y => y != x and not(st.get(("g", y, x)).on))) Set("servedOnlyGranted") else Set())
          .union(if (revoked.get(x) or not(listed)) Set("revokedPurged") else Set())
          .union(if (answered.exists(y => s2.get(("q", x, y)).on)) Set("reqDeleted") else Set()),
        Set().union(if (sent.exists(y => y != x)) Set("served") else Set())
             .union(if (answered != Set()) Set("reqAnswered") else Set())),
    }
  }
  // A frame for another device: a call, a reply, a refusal or a call stream
  // chunk goes to the connected target; an unsigned frame (a Nonce answer
  // or a Refusal) goes only if it arrived on the link of the device it names
  // as its sender; a chunk of a live channel stream goes only if it arrived
  // on the link of its source, and only to the connected readers with a
  // grant of the channel. A chunk is sent only between links that both
  // carry streams (R-REL-8, R-REL-12). Nothing is stored.
  action forward(l: int, src: int, dst: int, chunk: bool, live: bool, unsigned: bool): bool = {
    val linkOk = not(chunk) or ((strm.get(l) and strm.get(dst)) or MUTANT == "chunk_no_streams")
    val liveOk = not(live) or ((l == src or MUTANT == "chunk_any_link") and (st.get(("g", src, dst)).on or MUTANT == "live_ungranted"))
    val unsignedOk = not(unsigned) or l == src or MUTANT == "unsigned_any_link"
    all {
      listed or MUTANT == "keep_unserved", conn.get(l), conn.get(dst), l != dst, src != dst, linkOk, liveOk, unsignedOk,
      not(live) or chunk, not(unsigned and chunk),
      keepAll(
        Set()
          .union(if (chunk and not(strm.get(l) and strm.get(dst))) Set("streamLinks") else Set())
          .union(if (live and l != src) Set("liveFromSource") else Set())
          .union(if (live and not(st.get(("g", src, dst)).on)) Set("servedOnlyGranted") else Set())
          .union(if (unsigned and l != src) Set("unsignedFromSender") else Set())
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
    val s1 = SL.fold(st, (acc, k) => if (ofDev(k, x)) acc.set(k, NOOBJ) else acc)
    commit(if (MUTANT == "keep_revoked") st else s1, hi, dep, kg, fl, arr, conn.set(x, false), strm, revoked.set(x, true),
      listed, proof, ev + 1, Set(), if (SL.exists(k => st.get(k).on and ofDev(k, x))) Set("revokedPurge") else Set()),
  }
  // The relay's own passport is revoked or reissued without the relay right:
  // it deletes everything it stores for the bus, join requests included, and
  // serves the bus no more (R-REL-6).
  action unlist: bool = all {
    ev < MAX_EV, listed,
    commit(if (MUTANT == "keep_unserved") st else SL.mapBy(k => NOOBJ), hi, dep, kg, fl, arr, DEVS.mapBy(x => false), strm,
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
    nondet m = DEVS.oneOf()
    nondet no = NOS.oneOf()
    nondet d = DEPTHS.oneOf()
    nondet z = SIZES.oneOf()
    nondet g = GENS.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvPub(l, m, no, d, z, g, ok)
  }
  action stepGrant = {
    nondet l = DEVS.oneOf()
    nondet m = DEVS.oneOf()
    nondet r = DEVS.oneOf()
    nondet g = GENS.oneOf()
    nondet f = FLOORS.oneOf()
    nondet n = NONCES.oneOf()
    nondet c = COMS.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvGrant(l, m, r, g, f, n, c, ok)
  }
  action stepReq = {
    nondet l = DEVS.oneOf()
    nondet m = DEVS.oneOf()
    nondet x = DEVS.oneOf()
    nondet n = NONCES1.oneOf()
    nondet ok = Set(false, true).oneOf()
    recvReq(l, m, x, n, ok)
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
    nondet src = DEVS.oneOf()
    nondet dst = DEVS.oneOf()
    nondet chunk = Set(false, true).oneOf()
    nondet live = Set(false, true).oneOf()
    nondet unsigned = Set(false, true).oneOf()
    forward(l, src, dst, chunk, live, unsigned)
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
  // chunks have no slot at all).
  val nothingTransient = not(broken.contains("nothingTransient")) and PSL.forall(k => st.get(k).on implies st.get(k).depth > 0)
  // R-REL-5, N5: a channel's publications and live chunks go only to a reader
  // with a grant of the channel, or to its source.
  val servedOnlyGranted = not(broken.contains("servedOnlyGranted"))
  // R-REL-6, P5: nothing is stored from or for a revoked device, nothing is
  // accepted from or sent to it, and a relay without the relay right stores
  // nothing and serves no one.
  val revokedPurged = and {
    not(broken.contains("revokedPurged")),
    SL.forall(k => st.get(k).on implies not(revoked.get(k._2) or (k._1 != "j" and k._1 != "p" and revoked.get(k._3)))),
    DEVS.forall(x => conn.get(x) implies (not(revoked.get(x)) and listed)),
  }
  // R-MEM-19: a source proven to have signed two commitments under one
  // generation is stopped: nothing is stored from or for it and it has no
  // link; the proof survives any quota decision.
  val stoppedPurged = and {
    not(broken.contains("stoppedPurged")),
    SL.forall(k => st.get(k).on implies not(proof.get(k._2) or (k._1 != "j" and k._1 != "p" and proof.get(k._3)))),
    DEVS.forall(x => conn.get(x) implies not(proof.get(x))),
  }
  val unlistedEmpty = not(listed) implies (SL.forall(k => not(st.get(k).on)) and DEVS.forall(x => not(conn.get(x))))
  // R-REL-4: no member exceeds its limit and the bus does not exceed its own.
  val quotasHold = total(st) <= BUS_BYTES and DEVS.forall(x => use(st, x) <= MEMBER_BYTES)
  // P14, B.10: a member that occupies no more than its equal share never
  // loses data because of another member's object; the bus phase takes only
  // from the largest member (the smaller identifier on a tie) above the
  // average.
  val fairShare = not(broken.contains("fairShare"))
  // R-REL-4, B.10 rule 2: a member's objects are evicted in the order
  // publications, join requests, key requests, grants, each oldest first,
  // the publications of a channel lowest number first.
  val evictOrder = not(broken.contains("evictOrder"))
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
  // R-REL-4, B.10 rule 2: a member over its own limit evicts only its own
  // objects.
  val evictsOnlyOwn = not(broken.contains("evictsOnlyOwn"))
  // R-REL-3, R-CH-9, R-CH-10, R-CH-11: a channel keeps at most as many
  // publications as the depth of its newest, none above the newest and none
  // below its floor, and accepts none below the floor or of a generation
  // below its highest grant.
  val retentionHolds = DEVS.forall(x => held(st, x).size() <= dep.get(x)
                                        and held(st, x).forall(n => n <= hi.get(x) and n >= fl.get(x)))
  val relayFloor = not(broken.contains("relayFloor"))
  // R-REL-3: a key request is deleted once a grant with its nonce has been
  // forwarded.
  val reqDeleted = not(broken.contains("reqDeleted"))
  // R-REL-12: no chunk over a link that does not carry streams.
  val streamLinks = not(broken.contains("streamLinks"))
  // R-REL-8: a live chunk only from the link of its source; an unsigned
  // frame only from the link of the device it names as its sender.
  val liveFromSource = not(broken.contains("liveFromSource"))
  val unsignedFromSender = not(broken.contains("unsignedFromSender"))

  val safety = and {
    onlyVerified, nothingTransient, servedOnlyGranted, revokedPurged, stoppedPurged, unlistedEmpty, quotasHold, fairShare,
    evictOrder, joinsOnly, refusedNothing, latestGrant, proofKept, oldGenGone, floorPurge, evictsOnlyOwn, retentionHolds,
    relayFloor, reqDeleted, streamLinks, liveFromSource, unsignedFromSender,
  }

  // ------------------------------------------------- non-vacuity witnesses
  // Each witness is expected to be VIOLATED: the behaviour is reachable.
  val witnessOwnEvict = not(seen.contains("ownEvict"))
  val witnessBusEvict = not(seen.contains("busEvict"))
  val witnessRefused = not(seen.contains("refused"))
  val witnessBusRefused = not(seen.contains("busRefused"))
  val witnessShrink = not(seen.contains("shrink"))
  val witnessLateKept = not(seen.contains("lateKept"))
  val witnessGrantReplaced = not(seen.contains("grantReplaced"))
  val witnessProofFound = not(seen.contains("proofFound"))
  val witnessOldGenPurged = not(seen.contains("oldGenPurged"))
  val witnessFloorPurged = not(seen.contains("floorPurged"))
  val witnessServed = not(seen.contains("served"))
  val witnessReqAnswered = not(seen.contains("reqAnswered"))
  val witnessForwarded0 = not(seen.contains("forwarded0"))
  val witnessLiveForwarded = not(seen.contains("liveForwarded"))
  val witnessUnsignedForwarded = not(seen.contains("unsignedForwarded"))
  val witnessRevokedPurge = not(seen.contains("revokedPurge"))
  val witnessUnlisted = not(seen.contains("unlisted"))
}
