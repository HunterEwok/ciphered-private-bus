// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Membership and authority: the Root of each generation, root change by the
// recovery key, checkpoints, the slot table and its pages, passports, the
// halt on contradiction, and an adversary that may hold the root key of one
// generation. This is the first of the small models of gate G0 (see
// README.md): it carries the inductive proof of the membership axioms, and
// the core model (models/core) is linked to it by a monitor on every branch
// of its step.
//
// What it keeps of the specification: every rule of membership by slot
// table (Section 6), with the checkpoint as one frame, the target of rule 5'
// and pages taken by hash, and the halt of rule 10'.
//
// Abstractions (each stated so that a reader can judge what a green run
// shows):
// - Signatures are perfect: a checkpoint names its signer's chain `f` (1 the
//   honest Root, 2 a thief that holds the root key of generation THIEF_GEN).
//   A checkpoint a node holds is named by its pool key, so it is one that
//   was signed by construction. Hashes are perfect: an object is named by its content, so the table stands for
//   its root and a page for its hash, and a passport stands for its
//   identifier inside the entry.
// - Links are not modelled one by one. Every checkpoint, root change record
//   and halt proof ever signed is in a pool, and the adversary delivers any
//   of them, any passport an entry of a checkpoint names, and any page of a
//   checkpoint, to any node, any number of times, in any order, or never.
//   This is the network adversary above the link encryption, with every
//   link as weak as the worst one. A page of a checkpoint in the pool
//   can be delivered at any time (the adversary holds every page it has
//   seen); for A10 the helpful step takes the page from an honest holder,
//   see `Progress`.
// - Device keys, instances, suites, permits and the passport cache bound are
//   not membership: they belong to the enrollment and channel models and to
//   the core. A passport here carries its generation, slot, version, device
//   and its permits.
// - Invitations are one bit in the checkpoint: enough for a checkpoint that
//   changes only them (the fork case of P8).
// - The effects of a revocation or of a lost right (erasing keys, marking
//   channels) belong to the channel model; here they are the entries that
//   allow them.
// - Rights and permits have one value each for the honest Root (RIGHTS,
//   PERMS): no guard and no property here reads their value, and a change
//   of either raises the version, which is what protects against an old
//   passport. The thief of the root key signs rights of two values
//   (TRIGHTS), so a thief's change of the rights alone, at the version of
//   the honest entry, is a different entry (rule 10).
// - The adversary that holds a stolen recovery key installs its root change
//   record (variant 2) at the nodes it reaches first; it signs no
//   checkpoint of that variant here. A node of variant 2 is the adversary's
//   (N-class: a stolen recovery key takes over the nodes it reaches first);
//   a node that sees both records of a generation halts (R-MEM-13).
// - Stopped devices (R-MEM-19) are not modelled here: a stop is raised by
//   evidence of a contradiction of a device's own keys, which is the core
//   and relay models' (the relay model stops the source of a clash). A stop
//   only removes validity at the node that holds it and makes the root
//   device refuse to reissue that key; neither adds a checkpoint, a passport
//   or a root change record, so every property here, which bounds what a
//   node holds and accepts, holds with stops as without them.
// - The moving window of the specification's page design (first_page,
//   move_window) and its bounds checks do not exist in the slot table: the
//   table holds every slot of the generation. A node that cannot hold the
//   pages of a target stays at its checkpoint (R-MEM-14); here it is the
//   case of a page never delivered.
module membership {
  // ---------------------------------------------------------------- parameters
  const DEVICES: Set[str]   // honest devices; each is a node
  const ADV: str            // the compromised device
  const ROOT1: str          // the root device of generation 1
  const ROOTS: Set[str]     // devices the owner may make the root device of a later generation
  const MAX_GEN: int        // highest root generation
  const MAX_NO: int         // checkpoint numbers per generation
  const SLOTS: int          // slots per generation
  const PAGE: int           // slots per page
  const MAX_VER: int        // passport versions per slot
  const THIEF: bool         // the adversary holds the root key of generation THIEF_GEN
  const THIEF_GEN: int      // the generation whose root key the thief holds
  const STOLEN_RC: bool     // the adversary holds the recovery key (a second root change record per generation)
  const TK: int             // checkpoints the thief signs per number
  const MUTANT: str         // "none", or a deliberate defect (R-VER-2)
  const TRACK: bool         // keep the records each node processed (A7)

  // --------------------------------------------------------------------- types
  // A passport: generation, root change variant, slot, version, device,
  // permits. No Root signature and no rights.
  type Pp = { gen: int, v: int, slot: int, ver: int, dev: str, perm: int }
  // A slot entry: state (0 none, 1 valid, 2 revoked), rights (bit 1 read,
  // bit 2 publish), version, number of the checkpoint that last changed it,
  // and the passport it names.
  type Ent = { st: int, rights: int, ver: int, last: int, pp: Pp }
  // A checkpoint: generation and variant, number, signer chain, the number
  // and chain of the previous signed checkpoint, slot count, the table over
  // slots 1..SLOTS, the slot of its one change (0 none), invitations, and
  // its key in the thief's pool (0 for the honest Root's).
  type Cp = { gen: int, v: int, no: int, f: int, pno: int, pf: int, cnt: int, tab: int -> Ent, ch: int, inv: int, k: int }
  // A root change record: generation, variant, root device.
  type Rc = { gen: int, v: int, rk: str }
  // A halt proof: kind "cp" (two checkpoints of (gen, v)) or "rc" (two root
  // change records of gen); a proof is self-contained, so its content is
  // its kind and generation.
  type Hp = { kind: str, gen: int, v: int }
  // A page: its number and its entries (named by content, i.e. by hash).
  type Page = { k: int, es: int -> Ent }
  // Staged pages are kept as the page numbers of the target they hold: a
  // page is taken only if the target names it, and when the target rises
  // only the pages the new target names stay, so a staged page is always
  // the target's page of its number. This holds the room at one table by
  // construction.
  type View = {
    gen: int,           // root generation
    rv: int,            // variant of its root change record; 0 in generation 1; -1 halted by a root change proof
    cp: Cp,             // checkpoint held
    tgt: Cp,            // target (rule 5'); not persisted; none when tgt.no <= cp.no
    stage: Set[int],    // numbers of the target's pages held staged
    own: Pp,            // own passport; a candidate when own.gen < gen
    cache: int -> Pp,   // passports of other devices, by slot (NOPP: none)
    halt: Hp,           // halt proof held; kind "" when not halted
    rcp: Set[Cp], rrc: Set[Rc], rhp: Set[Hp],   // ghost: records processed (TRACK)
  }
  // A node as it is kept in the state: its checkpoint and target are named
  // by number, chain and pool key (a checkpoint a node holds is always one
  // of the pools, or genesis), and the reactions work on its view, where
  // they are the records themselves. One representation for the checks,
  // one for the rules; `view` and `store` are inverse on every node.
  type Node = {
    gen: int, rv: int,
    cno: int, cf: int, ck: int,   // checkpoint held: number (0 genesis), chain, pool key
    tno: int, tf: int, tk: int,   // target: number, chain (0 none), pool key
    stage: Set[int], own: Pp, cache: int -> Pp, halt: Hp,
    rcp: Set[Cp], rrc: Set[Rc], rhp: Set[Hp],
  }
  // The Root of one generation: its device and variant, whether it exists,
  // the last number used (signed or burned), the last signed number, slot
  // count, table and invitations.
  // R-MEM-20: `stop` is the persisted "halted" of the Root, `lim` the last
  // number it had signed when it stopped, `pno` the number of its proof
  // checkpoint (0 none).
  type Root = { dev: str, v: int, on: bool, no: int, last: int, cnt: int, tab: int -> Ent, inv: int, stop: bool, lim: int, pno: int }

  // ------------------------------------------------------------------- blanks
  val GENS = 1.to(MAX_GEN)
  val SLOTSET = 1.to(SLOTS)
  val PAGES = 0.to((SLOTS - 1) / PAGE)
  val NOS = 1.to(MAX_NO)
  // the honest numbers: the Root's proof checkpoint of R-MEM-20 may take the
  // number after the last one it signs otherwise
  val NOSX = 1.to(MAX_NO + 1)
  val HKEYS = tuples(GENS, NOSX)
  val TKEYS = tuples(NOS, 1.to(TK))
  // Rights and permits: no guard and no property of this model reads their
  // value (what rights allow is checked in the channel and relay models), and
  // a change of either bumps the version, which is what protects against an
  // old passport. One value each keeps that event without its variants.
  val RIGHTS = Set(1)
  val TRIGHTS = Set(1, 2)
  val PERMS = Set(0)
  val ALLDEV = DEVICES.union(Set(ADV))
  val NOPP: Pp = { gen: 0, v: 0, slot: 0, ver: 0, dev: "", perm: 0 }
  val NOENT: Ent = { st: 0, rights: 0, ver: 0, last: 0, pp: NOPP }
  val EMPTY: int -> Ent = SLOTSET.mapBy(s => NOENT)
  val NOCACHE: int -> Pp = SLOTSET.mapBy(s => NOPP)
  pure def genesis(g: int, v: int): Cp = { gen: g, v: v, no: 0, f: 1, pno: 0, pf: 1, cnt: 0, tab: EMPTY, ch: 0, inv: 0, k: 0 }
  // "no checkpoint" (chain 0) in the pools and as an absent target
  val NOCP: Cp = { ...genesis(0, 0), f: 0 }
  val NOHP: Hp = { kind: "", gen: 0, v: 0 }
  val NOROOT: Root = { dev: "", v: 0, on: false, no: 0, last: 0, cnt: 0, tab: EMPTY, inv: 0, stop: false, lim: 0, pno: 0 }
  pure def max(a: int, b: int): int = if (a > b) a else b
  // The variant of the honest root change record of a generation.
  pure def rootVar(g: int): int = if (g == 1) 0 else 1
  // Bus creation (R-JOIN-8, R-MEM-17): the first root device holds its own
  // passport in slot 1 and checkpoint 1 from the start. The mutant
  // root_no_passport leaves it without them.
  pure def firstEnt(g: int, v: int, dev: str): Ent =
    { st: 1, rights: 1, ver: 1, last: 1, pp: { gen: g, v: v, slot: 1, ver: 1, dev: dev, perm: 0 } }
  pure def firstCp(g: int, v: int, dev: str): Cp =
    { gen: g, v: v, no: 1, f: 1, pno: 0, pf: 1, cnt: 1, tab: EMPTY.set(1, firstEnt(g, v, dev)), ch: 1, inv: 0, k: 0 }
  pure def firstRoot(g: int, v: int, dev: str): Root =
    if (MUTANT == "root_no_passport") { ...NOROOT, dev: dev, v: v, on: true }
    else { ...NOROOT, dev: dev, v: v, on: true, no: 1, last: 1, cnt: 1, tab: EMPTY.set(1, firstEnt(g, v, dev)) }

  // The checkpoint named by (number, chain, key) at a node of (g, v).
  pure def cpAt(hm: (int, int) -> Cp, tm: (int, int) -> Cp, g: int, v: int, no: int, f: int, k: int): Cp =
    if (no == 0) genesis(g, v) else if (f == 1) hm.get((g, no)) else tm.get((no, k))
  pure def view(hm: (int, int) -> Cp, tm: (int, int) -> Cp, n: Node): View =
    { gen: n.gen, rv: n.rv, cp: cpAt(hm, tm, n.gen, n.rv, n.cno, n.cf, n.ck),
      tgt: if (n.tf == 0) NOCP else cpAt(hm, tm, n.gen, n.rv, n.tno, n.tf, n.tk),
      stage: n.stage, own: n.own, cache: n.cache, halt: n.halt, rcp: n.rcp, rrc: n.rrc, rhp: n.rhp }
  pure def store(w: View): Node =
    { gen: w.gen, rv: w.rv, cno: w.cp.no, cf: w.cp.f, ck: w.cp.k, tno: w.tgt.no, tf: w.tgt.f, tk: w.tgt.k,
      stage: w.stage, own: w.own, cache: w.cache, halt: w.halt, rcp: w.rcp, rrc: w.rrc, rhp: w.rhp }

  // ---------------------------------------------------------------- variables
  var nodes: str -> Node
  var roots: int -> Root      // the honest Root of each generation
  var hist: (int, int) -> Cp  // checkpoints the honest Roots signed, by (generation, number); NOCP: none
  var tpool: (int, int) -> Cp // checkpoints of generation THIEF_GEN the thief signed, by (number, k); NOCP: none
  var rcs: Set[Rc]            // root change records signed
  var hps: Set[Hp]            // halt proofs sent
  var broken: Set[str]        // monitor: violated single-step properties
  var seen: Set[str]          // ghost: behaviours that happened (witnesses)

  // The view of node d in the current state.
  def nv(d: str): View = view(hist, tpool, nodes.get(d))

  // ------------------------------------------------------------------ tables
  pure def ent(c: Cp, s: int): Ent = if (SLOTSET.contains(s)) c.tab.get(s) else NOENT
  // The table after the change a checkpoint names, applied to another table.
  pure def applyCh(t: int -> Ent, c: Cp): int -> Ent = if (c.ch == 0) t else t.set(c.ch, c.tab.get(c.ch))
  pure def pageSlots(k: int): Set[int] = SLOTSET.filter(s => (s - 1) / PAGE == k)
  pure def pageOf(c: Cp, k: int): Page = { k: k, es: pageSlots(k).mapBy(s => c.tab.get(s)) }
  // The pages of a checkpoint: those that hold a slot below its count.
  pure def pageNos(c: Cp): Set[int] = PAGES.filter(k => k * PAGE < c.cnt)
  pure def pagesOf(c: Cp): Set[Page] = pageNos(c).map(k => pageOf(c, k))
  // A node holds page k of its target: staged, or equal to page k of its
  // own table.
  pure def holds(n: View, k: int): bool = n.stage.contains(k) or pageOf(n.cp, k) == pageOf(n.tgt, k)
  pure def holdsAll(n: View): bool = pageNos(n.tgt).forall(k => holds(n, k))
  // Every checkpoint in the pools.
  pure def isIn(h: (int, int) -> Cp, t: (int, int) -> Cp, c: Cp): bool =
    c.f != 0 and c.no >= 1 and c.no <= (if (c.f == 1) MAX_NO + 1 else MAX_NO)
      and ((c.f == 1 and GENS.contains(c.gen) and h.get((c.gen, c.no)) == c) or (c.f == 2 and TKEYS.exists(k => k._1 == c.no and t.get(k) == c)))

  // Rule 1: a passport is valid iff the entry of its slot is valid and names
  // it with its version. Mutant "ignore_ver": the version is not compared.
  pure def validIn(p: Pp, c: Cp): bool =
    val e = ent(c, p.slot)
    p.gen == c.gen and p.v == c.v and e.st == 1
      and (if (MUTANT == "ignore_ver") e.pp.dev == p.dev else e.ver == p.ver and e.pp == p)
  // Rule 2: rights come from the entry.
  pure def rightsIn(c: Cp, p: Pp): int = if (validIn(p, c)) ent(c, p.slot).rights else 0

  pure def isHalted(n: View): bool = n.halt.kind != ""
  pure def hasTgt(n: View): bool = n.tgt.no > n.cp.no
  // The checkpoint a node holds or is obtaining.
  pure def target(n: View): Cp = if (hasTgt(n)) n.tgt else n.cp
  pure def isMember(d: str, n: View): bool =
    not(isHalted(n)) and n.own.dev == d and validIn(n.own, n.cp)

  // Rule 10 (iii): a slot changes from a to b in a way an honest Root cannot
  // produce.
  pure def impossibleEnt(a: Ent, b: Ent): bool =
    a.st != 0 and ((a.st == 2 and b != a) or b.ver < a.ver
      or (b.ver == a.ver and b != a) or (b.ver > a.ver and b.last <= a.last))
  pure def impossible(a: Cp, b: Cp): bool =
    b.cnt < a.cnt or SLOTSET.exists(s => impossibleEnt(a.tab.get(s), b.tab.get(s)))
  // Rule 10' (i), (ii): ranges (pno, no] overlap, or one names the other's
  // number as its previous one with another chain.
  // Two checkpoints are compared on their signed fields only; the chain
  // label `f` and the pool key `k` are not on the wire.
  pure def wire(c: Cp): Cp = { ...c, f: 0, k: 0 }
  pure def chainClash(a: Cp, b: Cp): bool =
    wire(a) != wire(b) and a.no > 0 and b.no > 0 and a.gen == b.gen and a.v == b.v
      and ((a.pno < b.no and b.pno < a.no) or (b.pno == a.no and b.pf != a.f) or (a.pno == b.no and a.pf != b.f))
  // Rule 10' for a received checkpoint: against the node's checkpoint and
  // target, and the change against the node's table.
  pure def forkWith(n: View, c: Cp): bool = forkWithRule(n, c, MUTANT != "no_lower_check")
  // `lower` enables the check of a lower checkpoint; the monitor of P8 uses
  // the full rule whatever the mutant.
  pure def forkWithRule(n: View, c: Cp, lower: bool): bool =
    chainClash(n.cp, c)
      or (hasTgt(n) and chainClash(n.tgt, c))
      or (n.cp.no > 0 and c.no > n.cp.no and (c.cnt < n.cp.cnt or (c.ch != 0 and impossibleEnt(ent(n.cp, c.ch), ent(c, c.ch)))))
      // a lower checkpoint is compared on its frame only, as its pages are
      // never fetched (rule 5'): its slot count and its one change against
      // the node's entry of that slot, the held one being the later (rule 10
      // iii); whether a Root-key thief is noticed may depend on the order
      // the records arrive in (N4)
      or (lower and c.no > 0 and c.no < n.cp.no
          and (c.cnt > n.cp.cnt or (c.ch != 0 and impossibleEnt(ent(c, c.ch), ent(n.cp, c.ch)))))
  // Rule 3: c names the node's checkpoint as its previous one, and its one
  // change applied to the node's table gives its table and count.
  pure def continues(n: View, c: Cp): bool =
    c.no > n.cp.no and c.pno == n.cp.no and c.pf == n.cp.f
      and applyCh(n.cp.tab, c) == c.tab and c.cnt == max(n.cp.cnt, c.ch)

  // ------------------------------------------------------------- reactions
  // The result of a reaction: the node, the halt proof it sends (or NOHP),
  // and tags for the witnesses.
  type Out = { n: View, hp: Hp, tags: Set[str] }
  pure def drop(n: View): Out = { n: n, hp: NOHP, tags: Set() }

  pure def haltWith(n: View, h: Hp): Out =
    { n: { ...n, halt: h, tgt: NOCP, stage: Set() }, hp: h, tags: Set("halt").union(if (h.kind == "cp") Set("cpHalt") else Set()) }
  // R-MEM-13: two root change records of the node's generation, or a proof
  // of them: the node moves to that generation halted, with no Root and none
  // of the generation's state, whichever way it learned it. The mutant
  // rc_halt_keeps keeps the state on the first way.
  pure def rcHalt(n: View, g: int): Out =
    { n: { ...newGen(n, g, -1), halt: { kind: "rc", gen: g, v: 0 } }, hp: { kind: "rc", gen: g, v: 0 }, tags: Set("halt") }
  pure def pruned(cache: int -> Pp, c: Cp): int -> Pp = SLOTSET.mapBy(s => if (validIn(cache.get(s), c)) cache.get(s) else NOPP)

  // Rule 12: a new generation starts an empty table; the own passport stays
  // as a candidate; everything of the old generation is erased.
  // The checkpoints processed in the old generation are erased with it.
  // The mutant keep_cache_on_gen keeps the cache.
  pure def newGen(n: View, g: int, v: int): View =
    { ...n, gen: g, rv: v, cp: genesis(g, v), tgt: NOCP, stage: Set(), cache: if (MUTANT == "keep_cache_on_gen") n.cache else NOCACHE,
      halt: NOHP, rcp: Set(), rhp: n.rhp.filter(h => h.kind == "rc") }

  // Accept a checkpoint: halt instead on an impossible slot change (rule
  // 10 iii); end the target if not above; keep the staged pages the target
  // still names; drop cached passports that are no longer valid (rule 8).
  pure def acceptOne(n: View, c: Cp): Out =
    if (impossible(n.cp, c) and MUTANT != "no_halt" and MUTANT != "skip_impossible") haltWith(n, { kind: "cp", gen: c.gen, v: c.v })
    else
      val t = if (n.tgt.no > c.no) n.tgt else NOCP
      { n: { ...n, cp: c, tgt: t,
             stage: if (t == NOCP) Set() else n.stage,
             cache: if (MUTANT == "no_prune") n.cache else pruned(n.cache, c) },
        hp: NOHP, tags: Set("accept") }
  // Rule 5' and amendment 5: the target is accepted in the first event
  // after which the node holds every page of it: when the target is set or
  // rises (`obtain`), when a page is taken (`onPage`), and when rule 3
  // accepts a checkpoint (here). A checkpoint accepted by rule 3 can complete the
  // pages of the target (its table may equal the target's on every page);
  // the target is then accepted in the same event (a finding of this model:
  // without it the node holds every page and waits for a higher checkpoint
  // that may never come, against A10; probe `no_complete`).
  pure def acceptCp(n: View, c: Cp): Out =
    val o = acceptOne(n, c)
    if (not(isHalted(o.n)) and hasTgt(o.n) and holdsAll(o.n) and MUTANT != "no_complete") acceptOne(o.n, o.n.tgt)
    else o

  // Rule 5': a checkpoint above the node's that does not continue it: a
  // higher one than the target becomes the target, keeping the staged pages
  // it names; any other never moves the target. A target whose pages the
  // node already holds (its table equals the held one, as after a skipped
  // number that changed only invitations) is accepted in the event that
  // sets it (amendment 5; probe `equal_wait`).
  pure def obtain(n: View, c: Cp): Out =
    if (not(hasTgt(n)) or c.no > n.tgt.no or MUTANT == "lower_moves")
      val n2 = { ...n, tgt: c, stage: n.stage.filter(k => hasTgt(n) and pageNos(c).contains(k) and pageOf(n.tgt, k) == pageOf(c, k)) }
      if (holdsAll(n2) and not(MUTANT == "equal_wait" and n2.stage == Set())) acceptOne(n2, c) else drop(n2)
    else drop(n)

  // Rules 3, 4, 5', 10': a checkpoint of the node's generation. (A Root
  // takes a checkpoint above its last signed one by R-MEM-20, `rootForeign`.)
  pure def onCheckpoint(n: View, c: Cp): Out =
    if ((isHalted(n) and MUTANT != "halted_accepts") or c.gen != n.gen or c.v != n.rv) drop(n)
    else if (forkWith(n, c) and MUTANT != "no_halt") haltWith(n, { kind: "cp", gen: c.gen, v: c.v })
    else if (continues(n, c)) acceptCp(n, c)
    else if (c.no > n.cp.no) obtain(n, c)
    else if (MUTANT == "accept_lower" and c.no > 0 and c.no < n.cp.no) acceptCp(n, c)
    else drop(n)

  // A page is taken iff the target names it and the node does not hold it;
  // the target is accepted in the event in which the last page arrives.
  pure def onPage(n: View, pg: Page): Out =
    if (isHalted(n) or not(hasTgt(n)) or not(pageNos(n.tgt).contains(pg.k)) or pg != pageOf(n.tgt, pg.k) or holds(n, pg.k)) drop(n)
    else
      val n2 = { ...n, stage: if (MUTANT == "page_lost") n.stage else n.stage.union(Set(pg.k)) }
      if (holdsAll(n2))
        val o = acceptOne(n2, n2.tgt)
        if (isHalted(o.n)) o else { ...o, tags: o.tags.union(Set("obtained")) }
      else drop(n2)

  // Rules 1 and 8: a passport its table names.
  pure def onPassport(d: str, n: View, p: Pp): Out =
    if (isHalted(n) or p.gen != n.gen or p.v != n.rv or not(validIn(p, n.cp))) drop(n)
    else if (p.dev == d) drop({ ...n, own: p })
    else drop({ ...n, cache: n.cache.set(p.slot, p) })

  // R-MEM-11..13: a root change record.
  pure def onRootChange(n: View, r: Rc): Out =
    if (r.gen > n.gen) { ...drop(newGen(n, r.gen, r.v)), tags: Set("rcAccepted") }
    else if (r.gen == n.gen and n.rv > 0 and r.v != n.rv and n.halt.kind != "rc" and MUTANT != "no_halt")
      (if (MUTANT == "rc_halt_keeps") haltWith(n, { kind: "rc", gen: r.gen, v: 0 }) else rcHalt(n, r.gen))
    else drop(n)

  // R-MEM-10, R-MEM-13: a halt proof.
  pure def onHaltProof(n: View, h: Hp): Out =
    if (h.kind == "rc" and (h.gen > n.gen or (h.gen == n.gen and n.halt.kind != "rc"))) rcHalt(n, h.gen)
    else if (h.kind == "cp" and not(isHalted(n)) and h.gen == n.gen and h.v == n.rv) haltWith(n, h)
    // the mutant unhalt lifts a halt of rule 10' on a second proof
    else if (h.kind == "cp" and MUTANT == "unhalt" and n.halt.kind == "cp" and h.gen == n.gen) drop({ ...n, halt: NOHP })
    else drop(n)

  // ------------------------------------------------------------ the monitor
  // Single-step properties of one node's change from a to b.
  // Within one generation the variant changes only when the node halts on
  // two root change records (`rcNow`), which erases the generation's state.
  pure def stepProblems(x: View, y: View): Set[str] =
    val sg = x.gen == y.gen and x.rv == y.rv
    val same = x.gen == y.gen
    val rcNow = y.halt.kind == "rc" and x.halt.kind != "rc"
    Set().union(if (y.gen < x.gen or (same and not(rcNow) and y.cp.no < x.cp.no)) Set("noRollback") else Set())
      .union(if (same and isHalted(x) and not(isHalted(y))) Set("haltIsSticky") else Set())
      .union(if (same and isHalted(x) and not(rcNow)
                 and (y.cp != x.cp or y.own != x.own or y.cache != x.cache or y.tgt != x.tgt or y.stage != x.stage)) Set("haltedIsInert") else Set())
      // P5: an entry revoked in the held checkpoint never changes again
      .union(if (sg and SLOTSET.exists(s => x.cp.tab.get(s).st == 2 and y.cp.tab.get(s) != x.cp.tab.get(s))) Set("revokedStays") else Set())
      // rule 5': the target never falls while it stays above the held checkpoint
      .union(if (sg and hasTgt(x) and hasTgt(y) and y.tgt.no < x.tgt.no) Set("targetNeverFalls") else Set())

  // Commit a reaction of node d to a record r of the pool.
  action commit(d: str, o: Out, rec: View => View): bool = {
    val a = nv(d)
    val b = if (TRACK) rec(o.n) else o.n
    all {
      nodes' = nodes.set(d, store(b)),
      hps' = if (o.hp != NOHP) hps.union(Set(o.hp)) else hps,
      broken' = broken.union(stepProblems(a, b)),
      seen' = seen.union(o.tags),
      roots' = roots, hist' = hist, tpool' = tpool, rcs' = rcs,
    }
  }

  // ------------------------------------------------------------ deliveries
  action deliverCp(d: str, c: Cp): bool = all {
    isIn(hist, tpool, c), not(isForeign(nodes, roots, d, c)) or MUTANT == "root_adopts",
    val a = nv(d)
    val o = onCheckpoint(a, c)
    // a fork the node can see must halt it (P8): forkMissed names a miss
    val missed = not(isHalted(a)) and c.gen == a.gen and c.v == a.rv and forkWithRule(a, c, true) and not(isHalted(o.n))
    all {
      // a checkpoint of another generation is dropped unprocessed (no wait
      // buffer); it counts as processed only in the node's generation
      commit(d, { ...o, tags: if (missed) o.tags.union(Set("forkMissedTag")) else o.tags },
             n => if (c.gen == a.gen and c.v == a.rv) { ...n, rcp: n.rcp.union(Set(c)) } else n),
    }
  }
  action deliverPage(d: str, c: Cp, k: int): bool = all {
    isIn(hist, tpool, c), pageNos(c).contains(k),
    commit(d, onPage(nv(d), pageOf(c, k)), n => n),
  }
  // A passport carries no signature: anyone may send any passport, and only
  // one that an entry names can be valid, so these are the ones delivered.
  action deliverPp(d: str, c: Cp, s: int): bool = all {
    isIn(hist, tpool, c), SLOTSET.contains(s), c.tab.get(s).pp != NOPP,
    commit(d, onPassport(d, nv(d), c.tab.get(s).pp), n => n),
  }
  action deliverRc(d: str, r: Rc): bool = all {
    rcs.contains(r),
    commit(d, onRootChange(nv(d), r), n => { ...n, rrc: n.rrc.union(Set(r)) }),
  }
  // As for checkpoints, the ghost set counts a proof of the rule-10' kind as
  // processed only when it is of the node's generation and variant: a proof
  // of a generation the node has not reached yet is dropped and may come again.
  action deliverHp(d: str, h: Hp): bool = all {
    hps.contains(h),
    val a = nv(d)
    commit(d, onHaltProof(a, h),
           n => if (h.kind == "rc" or (h.gen == a.gen and h.v == a.rv)) { ...n, rhp: n.rhp.union(Set(h)) } else n),
  }
  // Power loss of a node: the target and the staged pages are not
  // persisted, nor the cache of other devices' passports except at the root
  // device of the node's generation (R-CORE-6, R-MEM-15, Table 12.1); the
  // records above the held checkpoint count as not processed. The mutant
  // restart_keeps_cache keeps the cache everywhere.
  action restart(d: str): bool = {
    val a = nv(d)
    val rt = roots.get(a.gen)
    val isRoot = rt.on and rt.dev == d and rt.v == a.rv
    val b = { ...a, tgt: NOCP, stage: Set(), cp: if (MUTANT == "restart_rollback") genesis(a.gen, a.rv) else a.cp,
              cache: if (isRoot or MUTANT == "restart_keeps_cache") a.cache else NOCACHE,
              rcp: a.rcp.filter(c => c.gen != a.gen or c.v != a.rv or c.no <= a.cp.no) }
    all {
      nodes' = nodes.set(d, store(b)),
      hps' = hps,
      // the cache a power loss erases is checked by cacheNotPersisted; the
      // other monitors compare the rest (a halted node loses its cache too)
      broken' = broken.union(stepProblems(a, { ...b, cache: a.cache }))
                      .union(if (not(isRoot) and b.cache != NOCACHE) Set("cacheNotPersisted") else Set()),
      seen' = seen,
      roots' = roots, hist' = hist, tpool' = tpool, rcs' = rcs,
    }
  }

  // ----------------------------------------------------------- Root actions
  // The Root of generation g may sign while its device holds generation g
  // with its variant and is not halted.
  pure def rootLive(ns: str -> Node, rt: Root, g: int): bool =
    rt.on and not(rt.stop) and ns.get(rt.dev).gen == g and ns.get(rt.dev).rv == rt.v and ns.get(rt.dev).halt.kind == "" and rt.no < MAX_NO
  // R-MEM-20: at the root device of its generation, a checkpoint of the
  // generation with a number above the last one the Root signed (before it
  // stopped), other than its own proof checkpoint, cannot be its own.
  pure def isForeign(ns: str -> Node, rts: int -> Root, d: str, c: Cp): bool =
    val n = ns.get(d)
    val rt = rts.get(n.gen)
    rt.on and rt.dev == d and n.rv == rt.v and c.gen == n.gen and c.v == n.rv
      and c.no > (if (rt.stop) rt.lim else rt.last) and not(rt.pno > 0 and c.no == rt.pno and c.f == 1)

  // Rule 9: one signature, of the checkpoint, which names the last signed
  // one and carries at most one change; the passport goes with it.
  action issue(g: int, ch: int, e: Ent, inv: int): bool = {
    val rt = roots.get(g)
    val tab = if (ch == 0) rt.tab else rt.tab.set(ch, e)
    val cnt = max(rt.cnt, ch)
    val no = if (MUTANT == "sign_same_no" and rt.last > 0) rt.last else rt.no + 1
    val c = { gen: g, v: rt.v, no: no, f: 1, pno: if (no == rt.last) rt.last - 1 else rt.last, pf: 1, cnt: cnt, tab: tab, ch: ch, inv: inv, k: 0 }
    val p = if (ch == 0 or e.st != 1) NOPP else e.pp
    val dn = nv(rt.dev)
    // the root device holds what it signs (its node holds the last one it
    // signed: it never takes a higher one, rule R0)
    val dn2 = { ...dn, cp: c, tgt: NOCP, stage: Set(),
                own: if (p != NOPP and p.dev == rt.dev) p else dn.own,
                cache: pruned(if (p != NOPP and p.dev != rt.dev) dn.cache.set(p.slot, p) else dn.cache, c),
                rcp: if (TRACK) dn.rcp.union(Set(c)) else dn.rcp }
    all {
      rootLive(nodes, rt, g),
      // the first checkpoint of a generation carries the root device's own
      // passport (R-API-2, R-JOIN-8); the mutant root_no_passport skips that
      rt.last > 0 or (ch > 0 and e.st == 1 and e.pp.dev == rt.dev) or MUTANT == "root_no_passport",
      roots' = roots.set(g, { ...rt, no: c.no, last: c.no, cnt: cnt, tab: tab, inv: inv }),
      nodes' = nodes.set(rt.dev, store(dn2)),
      hist' = hist.set((g, c.no), c),
      broken' = broken.union(stepProblems(dn, dn2)).union(if (hist.get((g, c.no)) != NOCP) Set("oneUnderNumber") else Set()),
      seen' = seen.union(Set("issue")),
      tpool' = tpool, rcs' = rcs, hps' = hps,
    }
  }
  // Admission: the next slot, version 1, for a device that holds no valid
  // slot (R-JOIN-7, rule 6 of B.11). The mutant admit_twice skips the check.
  action rootAdmit(g: int, dev: str, r: int): bool = {
    val rt = roots.get(g)
    val s = rt.cnt + 1
    all {
      s <= SLOTS, ALLDEV.contains(dev), RIGHTS.contains(r),
      not(SLOTSET.exists(k => rt.tab.get(k).st == 1 and rt.tab.get(k).pp.dev == dev)) or MUTANT == "admit_twice",
      issue(g, s, { st: 1, rights: r, ver: 1, last: rt.no + 1, pp: { gen: g, v: rt.v, slot: s, ver: 1, dev: dev, perm: 0 } }, rt.inv),
    }
  }
  // Rule 8: a change of rights or permits keeps the slot, raises the version.
  action rootRights(g: int, s: int, r: int, perm: int): bool = {
    val rt = roots.get(g)
    val e = rt.tab.get(s)
    all {
      SLOTSET.contains(s), e.st == 1 or (MUTANT == "root_revive" and e.pp.slot == s), e.st != 0, e.ver < MAX_VER, RIGHTS.contains(r), PERMS.contains(perm),
      issue(g, s, { st: 1, rights: r, ver: e.ver + 1, last: rt.no + 1, pp: { ...e.pp, ver: e.ver + 1, perm: perm } }, rt.inv),
    }
  }
  // Rule 7: revocation; the entry never changes again.
  action rootRevoke(g: int, s: int): bool = {
    val rt = roots.get(g)
    val e = rt.tab.get(s)
    all {
      SLOTSET.contains(s), e.st == 1, e.pp.dev != rt.dev, e.ver < MAX_VER,
      issue(g, s, { ...e, st: 2, ver: e.ver + 1, last: rt.no + 1 }, rt.inv),
    }
  }
  // A checkpoint that changes only the invitations.
  action rootInvite(g: int): bool = issue(g, 0, NOENT, 1 - roots.get(g).inv)
  // Rule 9: a power loss after the counters are persisted and before the
  // signature: the number is skipped; with an admission the slot is burned
  // with a revoked entry from the start.
  action rootBurn(g: int, slot: bool): bool = {
    val rt = roots.get(g)
    val s = rt.cnt + 1
    all {
      rootLive(nodes, rt, g), not(slot) or s <= SLOTS,
      roots' = roots.set(g, if (slot) { ...rt, no: rt.no + 1, cnt: s, tab: rt.tab.set(s, { ...NOENT, st: 2, ver: 1, last: rt.no + 1 }) }
                            else { ...rt, no: rt.no + 1 }),
      seen' = seen.union(Set("burn")),
      nodes' = nodes, hist' = hist, tpool' = tpool, rcs' = rcs, hps' = hps, broken' = broken,
    }
  }
  // R-MEM-20: the Root never accepts a checkpoint. On a foreign one with
  // number N it (a) persists "halted", (b) signs one checkpoint without a
  // change, with its last one's slot count and table, previous = its last
  // signed, number max(N + 1, its next number), so its number differs from N
  // and its range contains N, and (c) halts its node with
  // the pair as a proof of rule 10' (i). A power loss may fall after (a)
  // (phase 1) or after (b) (phase 2); the foreign checkpoint arriving again
  // finishes the rest, and the Root signs at most one proof (pno).
  action rootForeign(d: str, c: Cp, phase: int): bool = {
    val n = nv(d)
    val g = n.gen
    val rt = roots.get(g)
    val l = if (rt.last == 0) genesis(g, rt.v) else hist.get((g, rt.last))
    // the mutant proof_at_n takes max(N, next), which may sign the foreign body
    val pn = max(if (MUTANT == "proof_at_n") c.no else c.no + 1, rt.no + 1)
    val p = { gen: g, v: rt.v, no: pn, f: 1, pno: rt.last, pf: 1, cnt: l.cnt, tab: l.tab, ch: 0, inv: l.inv, k: 0 }
    // a node already halted (rule 10') changes nothing: the Root only persists "halted"
    val signs = rt.pno == 0 and phase != 1 and not(isHalted(n))
    val rt2 = { ...rt, stop: true, lim: if (rt.stop) rt.lim else rt.last,
                no: if (signs) pn else rt.no, last: if (signs) pn else rt.last, pno: if (signs) pn else rt.pno }
    val n2 = if (signs) { ...n, cp: p, tgt: NOCP, stage: Set() } else n
    val halts = phase == 0 or rt.pno > 0
    val h = { kind: "cp", gen: g, v: rt.v }
    val n3 = if (halts and not(isHalted(n2))) { ...n2, halt: h, tgt: NOCP, stage: Set() } else n2
    all {
      isIn(hist, tpool, c), isForeign(nodes, roots, d, c), MUTANT != "root_adopts", Set(0, 1, 2).contains(phase),
      not(isHalted(n)) or rt.pno == 0,
      roots' = roots.set(g, rt2),
      hist' = if (signs) hist.set((g, pn), p) else hist,
      nodes' = nodes.set(d, store(n3)),
      hps' = if (halts) hps.union(Set(h)) else hps,
      // never two checkpoints under one number from the Root (R-MEM-20, rule 9)
      broken' = broken.union(stepProblems(n, n3)).union(if (signs and hist.get((g, pn)) != NOCP) Set("oneUnderNumber") else Set()),
      seen' = seen.union(Set("rootStop")),
      tpool' = tpool, rcs' = rcs,
    }
  }

  // Root change by the owner's recovery key: the record of generation g
  // names root device dev. The core of dev accepts it as from a link and
  // moves to generation g with an empty table (R-API-2, R-MEM-11); its
  // own passport and the first checkpoint come in a later event (rootAdmit
  // for the root device itself), so a power loss in between leaves the Root
  // with counters only, and a burned number or slot is not used again
  // (R-MEM-15). The core refuses a record whose generation is not above the
  // highest it knows (R-API-2); the mutant rc_no_gen_check completes it
  // anyway. A generation the honest owner never made may be skipped.
  action rootChange(g: int, dev: str): bool = {
    val r = { gen: g, v: 1, rk: dev }
    val a = nv(dev)
    val b = if (a.gen < g) newGen(a, g, 1) else a
    val b2 = if (TRACK) { ...b, rrc: b.rrc.union(Set(r)) } else b
    all {
      2 <= g, g <= MAX_GEN, not(roots.get(g).on), ROOTS.contains(dev),
      a.gen < g or MUTANT == "rc_no_gen_check",
      not(rcs.exists(x => x.gen == g and x.v == 1)),
      rcs' = rcs.union(Set(r)),
      roots' = roots.set(g, { ...NOROOT, dev: dev, v: 1, on: true }),
      hist' = hist,
      nodes' = nodes.set(dev, store(b2)), broken' = broken.union(stepProblems(a, b2)),
      seen' = seen.union(Set("rootChanged")),
      tpool' = tpool, hps' = hps,
    }
  }

  // ------------------------------------------------------------- adversary
  // A thief of the root key of generation THIEF_GEN signs any checkpoint of it:
  // from any checkpoint it knows, one change of one slot (or none), any
  // number, previous number and chain, and invitations. The passport an
  // entry names may be of any version up to the entry's (pver), a revoked
  // entry included.
  action thiefSigns(b: Cp, k: int, no: int, pno: int, pf: int, s: int, st: int, r: int, ver: int, pver: int, last: int, dev: str, perm: int, inv: int): bool = {
    val tg = THIEF_GEN
    val tv = rootVar(THIEF_GEN)
    val e = { st: st, rights: r, ver: ver, last: last, pp: { gen: tg, v: tv, slot: s, ver: pver, dev: dev, perm: perm } }
    val c = { gen: tg, v: tv, no: no, f: 2, pno: pno, pf: pf, cnt: max(b.cnt, s),
              tab: if (s == 0) b.tab else b.tab.set(s, e), ch: s, inv: inv, k: k }
    all {
      THIEF, roots.get(tg).on, b.gen == tg, b.v == tv, isIn(hist, tpool, b) or b == genesis(tg, tv),
      1 <= no, no <= MAX_NO, 1 <= k, k <= TK, tpool.get((no, k)) == NOCP, 0 <= pno, pno < no, Set(1, 2).contains(pf), 0 <= s, s <= SLOTS,
      Set(1, 2).contains(st), TRIGHTS.contains(r), 1 <= ver, ver <= MAX_VER, 1 <= pver, pver <= ver, 0 <= last, last <= MAX_NO,
      ALLDEV.contains(dev), PERMS.contains(perm), Set(0, 1).contains(inv),
      tpool' = tpool.set((no, k), c),
      nodes' = nodes, roots' = roots, hist' = hist, rcs' = rcs, hps' = hps, broken' = broken,
      seen' = seen.union(Set("thief")),
    }
  }
  // A second root change record of generation g, signed with a stolen
  // recovery key, naming the adversary's device.
  action stealRc(g: int): bool = all {
    STOLEN_RC, 2 <= g, g <= MAX_GEN,
    rcs' = rcs.union(Set({ gen: g, v: 2, rk: ADV })),
    nodes' = nodes, roots' = roots, hist' = hist, tpool' = tpool, hps' = hps, broken' = broken, seen' = seen,
  }
  // The adversary builds a halt proof from what it holds: two checkpoints
  // of generation THIEF_GEN (THIEF), or two root change records of one generation.
  action advProof(h: Hp): bool = all {
    (h.kind == "cp" and THIEF and roots.get(THIEF_GEN).on and h.gen == THIEF_GEN and h.v == rootVar(THIEF_GEN))
      or (h.kind == "rc" and h.v == 0 and rcs.exists(x => x.gen == h.gen and x.v == 1) and rcs.exists(x => x.gen == h.gen and x.v == 2)),
    hps' = hps.union(Set(h)),
    nodes' = nodes, roots' = roots, hist' = hist, tpool' = tpool, rcs' = rcs, broken' = broken, seen' = seen,
  }

  // ------------------------------------------------------------------ init
  // Bus creation: the root device of generation 1 holds its own passport
  // and checkpoint 1 (R-JOIN-8).
  action init = {
    val c = firstCp(1, 0, ROOT1)
    val made = MUTANT != "root_no_passport"
    all {
    nodes' = DEVICES.mapBy(d =>
      if (d == ROOT1 and made)
        store({ gen: 1, rv: 0, cp: c, tgt: NOCP, stage: Set(), own: c.tab.get(1).pp, cache: NOCACHE, halt: NOHP,
                rcp: if (TRACK) Set(c) else Set(), rrc: Set(), rhp: Set() })
      else store({ gen: 1, rv: 0, cp: genesis(1, 0), tgt: NOCP, stage: Set(), own: NOPP, cache: NOCACHE, halt: NOHP,
                   rcp: Set(), rrc: Set(), rhp: Set() })),
    roots' = GENS.mapBy(g => if (g == 1) firstRoot(1, 0, ROOT1) else NOROOT),
    hist' = HKEYS.mapBy(k => if (made and k == (1, 1)) c else NOCP), tpool' = TKEYS.mapBy(k => NOCP),
    rcs' = Set(), hps' = Set(), broken' = Set(), seen' = Set(),
    }
  }

  // ----------------------------------------------------------------- steps
  // One branch per kind of event, so that each obligation of the inductive
  // proof can be checked branch by branch.
  action stepAdmit = { nondet g = GENS.oneOf() nondet dev = ALLDEV.oneOf() nondet r = RIGHTS.oneOf() rootAdmit(g, dev, r) }
  action stepRights = { nondet g = GENS.oneOf() nondet s = SLOTSET.oneOf() nondet r = RIGHTS.oneOf() nondet p = PERMS.oneOf() rootRights(g, s, r, p) }
  action stepRevoke = { nondet g = GENS.oneOf() nondet s = SLOTSET.oneOf() rootRevoke(g, s) }
  action stepInvite = { nondet g = GENS.oneOf() rootInvite(g) }
  action stepBurn = { nondet g = GENS.oneOf() nondet sl = Set(false, true).oneOf() rootBurn(g, sl) }
  action stepRootChange = all { MAX_GEN > 1, nondet g = 2.to(MAX_GEN).oneOf() nondet dev = ROOTS.oneOf() rootChange(g, dev) }
  // A checkpoint of either pool, by its key.
  action stepCpH = { nondet d = DEVICES.oneOf() nondet k = HKEYS.oneOf() deliverCp(d, hist.get(k)) }
  action stepCpT = { nondet d = DEVICES.oneOf() nondet k = TKEYS.oneOf() deliverCp(d, tpool.get(k)) }
  action stepPageH = { nondet d = DEVICES.oneOf() nondet k = HKEYS.oneOf() nondet p = PAGES.oneOf() deliverPage(d, hist.get(k), p) }
  action stepPageT = { nondet d = DEVICES.oneOf() nondet k = TKEYS.oneOf() nondet p = PAGES.oneOf() deliverPage(d, tpool.get(k), p) }
  action stepPpH = { nondet d = DEVICES.oneOf() nondet k = HKEYS.oneOf() nondet s = SLOTSET.oneOf() deliverPp(d, hist.get(k), s) }
  action stepPpT = { nondet d = DEVICES.oneOf() nondet k = TKEYS.oneOf() nondet s = SLOTSET.oneOf() deliverPp(d, tpool.get(k), s) }
  action stepRc = all { rcs != Set(), nondet d = DEVICES.oneOf() nondet r = rcs.oneOf() deliverRc(d, r) }
  action stepHp = all { hps != Set(), nondet d = DEVICES.oneOf() nondet h = hps.oneOf() deliverHp(d, h) }
  action stepRestart = { nondet d = DEVICES.oneOf() restart(d) }
  action stepRootForeign = all {
    nondet d = DEVICES.oneOf() nondet ph = 0.to(2).oneOf() nondet hk = HKEYS.oneOf() nondet tk = TKEYS.oneOf() nondet src = Set(1, 2).oneOf()
    rootForeign(d, if (src == 1) hist.get(hk) else tpool.get(tk), ph),
  }
  // The base: genesis, an honest checkpoint of generation 1, or one of the
  // thief's (src 0, 1, 2).
  // Free pool keys and existing bases are picked first, so that every pick
  // is enabled (a disabled pick of 13 values makes the simulator search the
  // whole product once the pool is full).
  action stepThief = {
    val free = TKEYS.filter(x => tpool.get(x) == NOCP)
    val tb = genesis(THIEF_GEN, rootVar(THIEF_GEN))
    val bases = Set(tb).union(NOS.map(x => hist.get((THIEF_GEN, x)))).union(TKEYS.map(x => tpool.get(x))).filter(c => c == tb or c.f != 0)
    all {
      THIEF, free != Set(),
      nondet key = free.oneOf() nondet b = bases.oneOf()
      nondet pno = 0.to(key._1 - 1).oneOf() nondet pf = Set(1, 2).oneOf()
      nondet s = 0.to(SLOTS).oneOf() nondet st = Set(1, 2).oneOf() nondet r = TRIGHTS.oneOf()
      nondet ver = 1.to(MAX_VER).oneOf() nondet pver = 1.to(MAX_VER).oneOf() nondet last = 0.to(MAX_NO).oneOf() nondet dev = ALLDEV.oneOf()
      nondet perm = PERMS.oneOf() nondet inv = Set(0, 1).oneOf()
      thiefSigns(b, key._2, key._1, pno, pf, s, st, r, ver, pver, last, dev, perm, inv),
    }
  }
  action stepStealRc = { nondet g = GENS.oneOf() stealRc(g) }
  action stepAdvProof = { nondet g = GENS.oneOf() nondet k = Set("cp", "rc").oneOf() advProof({ kind: k, gen: g, v: if (k == "cp") rootVar(g) else 0 }) }

  action step = any {
    stepAdmit, stepRights, stepRevoke, stepInvite, stepBurn, stepRootChange,
    stepCpH, stepCpT, stepPageH, stepPageT, stepPpH, stepPpT, stepRc, stepHp, stepRestart, stepRootForeign,
    stepThief, stepStealRc, stepAdvProof,
  }

  // ------------------------------------------------------------- properties
  val noRollback = not(broken.contains("noRollback"))
  val haltIsSticky = not(broken.contains("haltIsSticky"))
  val haltedIsInert = not(broken.contains("haltedIsInert"))
  // P5: a revoked entry never comes back at a node.
  val revokedStays = not(broken.contains("revokedStays"))
  val targetNeverFalls = not(broken.contains("targetNeverFalls"))
  // Table 12.1: after a power loss a node other than the root device holds
  // no cached passport of another device.
  val cacheNotPersisted = not(broken.contains("cacheNotPersisted"))
  // P8: a fork a node is shown halts it.
  val forkHalts = not(seen.contains("forkMissedTag"))
  // Rules 0 and 9: the Root never signs two checkpoints under one number.
  val oneUnderNumber = not(broken.contains("oneUnderNumber"))

  // A2: a node holds only records of its generation.
  val currentGeneration = DEVICES.forall(d =>
    val n = nv(d)
    n.cp.gen == n.gen and n.cp.v == n.rv and SLOTSET.forall(s => n.cache.get(s) == NOPP or (n.cache.get(s).gen == n.gen and n.cache.get(s).v == n.rv))
      and (hasTgt(n) implies (n.tgt.gen == n.gen and n.tgt.v == n.rv)))

  // R-MEM-13: a node halted on two root change records of its generation
  // holds no Root and none of that generation's state, whichever way it
  // learned of them.
  val rcHaltErased = DEVICES.forall(d =>
    val n = nv(d)
    n.halt.kind == "rc" implies (n.rv == -1 and n.cp.no == 0 and n.cache == NOCACHE and not(hasTgt(n)) and n.stage == Set()))
  // R-API-2, R-MEM-13: the root device of a generation that has a Root holds
  // that generation with the Root's variant, or is halted in it, or has
  // moved past it.
  val liveRootHolds = GENS.forall(g =>
    val rt = roots.get(g)
    rt.on implies (val n = nv(rt.dev)
      n.gen > g or (n.gen == g and (n.rv == rt.v or isHalted(n)))))
  // R-JOIN-8, R-MEM-17: the root device of a generation, once its Root has
  // signed a checkpoint, while its Root is not stopped by R-MEM-20 and it
  // holds that generation unhalted, holds a valid passport of its own.
  val rootHasPassport = GENS.forall(g =>
    val rt = roots.get(g)
    (rt.on and rt.last > 0 and not(rt.stop)) implies (val n = nv(rt.dev)
      (n.gen == g and n.rv == rt.v and not(isHalted(n))) implies isMember(rt.dev, n)))
  // R-JOIN-7: the Root's table gives a device at most one valid slot.
  val oneSlotPerDevice = GENS.forall(g => SLOTSET.forall(i => SLOTSET.forall(j =>
    val a = roots.get(g).tab.get(i)
    val b = roots.get(g).tab.get(j)
    (i < j and a.st == 1 and b.st == 1) implies a.pp.dev != b.pp.dev)))

  // The honest Root never signs two checkpoints whose ranges overlap, nor a
  // slot change an honest Root cannot produce (rule 9, rule 10).
  val rootHonest = HKEYS.forall(ka => HKEYS.forall(kb =>
    val a = hist.get(ka)
    val b = hist.get(kb)
    (a.f != 0 and b.f != 0 and a.gen == b.gen and a.v == b.v and a.no < b.no) implies (not(chainClash(a, b)) and not(impossible(a, b)))))

  // P5 across nodes: a slot revoked in any honest checkpoint at or below the
  // honest checkpoint a node holds is revoked there.
  val revokedForever = DEVICES.forall(d =>
    val n = nv(d)
    (n.cp.f == 1) implies HKEYS.forall(k =>
      val h = hist.get(k)
      (h.f != 0 and h.gen == n.gen and h.v == n.rv and h.no <= n.cp.no)
        implies SLOTSET.forall(s => h.tab.get(s).st == 2 implies n.cp.tab.get(s).st == 2)))

  // Rule 8: a node that is not halted caches only passports valid under its
  // checkpoint, each under its own slot; stated without validIn, so that a
  // defect in rule 1 cannot weaken it
  val cacheValid = DEVICES.forall(d =>
    val n = nv(d)
    not(isHalted(n)) implies SLOTSET.forall(s => n.cache.get(s) == NOPP or (n.cp.tab.get(s).st == 1 and n.cache.get(s) == n.cp.tab.get(s).pp and n.cache.get(s).slot == s)))

  // A7: two nodes that processed the same records hold the same generation
  // and the same target, unless one halted on a contradiction the other has
  // not seen, with no halt proof of the generation among the records. The
  // target, not the checkpoint, is compared: which pages a node has fetched
  // is not a record, and a node with all pages of the target holds it.
  // A7 is stated for the records of an honest Root: with a Root-key thief,
  // a lower checkpoint is compared on its frame only, so whether a node
  // notices the thief may depend on the order of the records (N4); the
  // thief instances keep every other property.
  val convergence = not(TRACK) or THIEF or DEVICES.forall(a => DEVICES.forall(b =>
    val x = nv(a)
    val y = nv(b)
    (a != b and x.rcp == y.rcp and x.rrc == y.rrc and x.rhp == y.rhp and a != roots.get(x.gen).dev and b != roots.get(y.gen).dev) implies (
      x.gen == y.gen and (x.halt.kind == "rc") == (y.halt.kind == "rc")
        and (isHalted(x) or isHalted(y) or target(x) == target(y))
        and (isHalted(x) == isHalted(y) or x.rhp.forall(h => h.gen != x.gen)))))

  val safety = and {
    noRollback, haltIsSticky, haltedIsInert, revokedStays, targetNeverFalls, cacheNotPersisted, forkHalts, oneUnderNumber,
    currentGeneration, rcHaltErased, liveRootHolds, rootHasPassport, oneSlotPerDevice, rootHonest, revokedForever,
    cacheValid, convergence,
  }

  // ------------------------------------------------- non-vacuity witnesses
  val witnessAccept = not(seen.contains("accept"))
  val witnessHalt = not(seen.contains("halt"))
  val witnessCpHalt = not(seen.contains("cpHalt"))
  val witnessRootChanged = not(seen.contains("rcAccepted"))
  val witnessBurn = not(seen.contains("burn"))
  val witnessObtained = not(seen.contains("obtained"))
  // a node other than a root device holds a revoked entry that names a passport
  val witnessRevokedHeld = DEVICES.forall(d => GENS.exists(g => roots.get(g).dev == d) or
    SLOTSET.forall(s => nv(d).cp.tab.get(s).st != 2 or nv(d).cp.tab.get(s).pp == NOPP))
  // a node other than a root device is a member
  val witnessMember = DEVICES.forall(d => GENS.exists(g => roots.get(g).dev == d) or not(isMember(d, nv(d))))
  val witnessRootStop = not(seen.contains("rootStop"))
}
