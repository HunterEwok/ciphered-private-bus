// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// The core of Ciphered Private Bus as one state machine (gate G0, Section 14.3
// of the requirements): every input of R-CORE-1 in every state of a node,
// with the reaction of Table 12.3, an adversary, and host faults.
//
// What the model shows (Section 14.3, row G0):
// 1. under every order of events the reactions keep the axioms A1..A9
//    (invariants in `safety`; single-step properties through the monitor
//    `broken`);
// 2. every input has exactly one reaction in every state: the reaction of a
//    node is one pure function `react(node, input)`, chosen by the pair (row,
//    column) of Table 12.3; the columns are a partition of the node states
//    (`oneColumn`), and `TABLE` in table.qnt lists the rules of every cell,
//    compared with Table 12.3 by `tools/spec/check_core_table.py`;
// 3. no state is a dead end (A10): proved from the inductive invariant, which
//    implies that a helpful input is enabled for every permitted operation
//    that has not completed (see README).
//
// Abstractions (each is stated so that a reader can judge what a green run
// shows and what it does not):
// - Signatures, sealing and encryption are perfect (level V1, Tamarin). An
//   object is named by its content; two objects that differ in content are
//   different bodies. The adversary signs only with the keys it holds: every
//   key of the compromised device ADV, and the first device key of each
//   device in COPIED (a copied key or a storage that rolled back).
// - With THIEF the adversary also holds the root key of generation 1 (N4):
//   such instances check the safety properties, A8 and P8, not liveness
//   (A10 is checked with an adversary that holds no root key; see
//   README.md). The recovery key is the owner's: the owner may sign two
//   root change records of one generation (P8).
// - Frames are kept with their link (sender, receiver). The adversary
//   delivers any frame on its link, any number of times, in any order, or
//   never, and sends from ADV anything ADV can sign; with the copied key of
//   a device in COPIED it also sends as that device on a link whose hello
//   authenticated that key. Link records are not
//   protected against repetition (R-ARC-7), so this is the whole network
//   adversary above the link encryption, whose secrecy and authentication
//   Tamarin proves. A link is one per pair of devices; a new link replaces
//   the old one.
// - The device key operations of the host are executed in order and their
//   result arrives with the event that asked (R-CORE-7); a failure is an
//   input of its own (`hostKeyFail`). Operations with the root key need the
//   person and are asynchronous: at most one in flight (R-CORE-2).
// - Randomness is a counter (R-CORE-9): a fresh value never repeats.
// - Pages hold PAGE passport numbers instead of 256 (Section 13.1). The page
//   rules compare pages by content and do not read the number 256.
module core {
  // ---------------------------------------------------------------- parameters
  const DEVICES: Set[str]   // honest devices, the root device of generation 1 among them
  const ADV: str            // the compromised device: the adversary holds every key it has
  const ROOT1: str          // root device of generation 1
  const ROOTS: Set[str]     // devices that may become the root device of a later generation
  const COPIED: Set[str]    // honest devices whose first device key the adversary also holds
  const MAX_GEN: int        // highest root generation
  const MAX_PP: int         // slots per generation
  const MAX_CP: int         // checkpoint numbers per generation
  const PAGE: int           // slots per page of the table
  const STAGE: int          // room for staged pages: the pages of one table
  const THIEF: bool         // the adversary also holds the root key of generation 1 (P8)
  const ORDER: List[str]    // a fixed order of the devices (encoding of passport identifiers)
  const MAX_INC: int        // device keys (instances) per device
  const REINST: Set[str]    // devices that may become a new instance (the others keep their first device key)
  const MAX_EP: int         // sealing key epochs
  const KEEP_EP: int        // epochs whose private keys a node keeps (R-KEY-4)
  const CACHE: int          // passports of other devices a node caches
  const MAX_IK: int         // introduction keys
  const CHSRC: Set[str]     // sources of the one channel each of them has (R-CH-1)
  const MAX_KG: int         // channel key generations per source key
  const MAX_NO: int         // publication numbers per source key
  const MAX_DEPTH: int      // highest retention depth a source uses (R-CH-10)
  const CALLT: Set[str]     // call targets (R-CALL-1)
  const CMDRS: Set[str]     // devices the owner may name as commanders in a target's passport
  const MAX_N: int          // nonce values a target issues per device key
  const QM: int             // relay quota per member, in objects (R-REL-4)
  const QB: int             // relay quota of the bus, in objects
  const MAX_CH: int         // chunk numbers per stream, and the chunk count of a stored stream
  const SUITES: Set[int]    // suites a new instance may have (R-KEY-10); 3 is one only it knows
  const MUTANT: str         // "none", or the name of a deliberate defect (R-VER-2)
  const TRACK: bool         // keep the records each node processed (for convergence, A7, only)

  val ALL = DEVICES.union(Set(ADV))
  // The key of the compromised device: its first instance, classical suite.
  val ADVKEY = { dev: ADV, inc: 1, s: 1 }

  // --------------------------------------------------------------------- types
  // A device key: the device, its instance (R-CORE-10: a new instance has
  // a new key), and its signature suite (R-KEY-10): 1 ECDSA P-256, 2
  // ML-DSA-65, 3 an algorithm that only a newer core knows. A presence key
  // belongs to its device key and has its suite.
  type Key = { dev: str, inc: int, s: int }
  // A passport: generation, slot (`no`), version, device key, presence
  // key, permits (commanders). It carries no Root signature and no rights:
  // it is valid where the entry of its slot names it (slot table design).
  // Slots are numbered from 1 in the model; 0 marks "none".
  type Pp = { gen: int, v: int, no: int, ver: int, key: Key, pres: bool, cmd: Set[str] }
  // A slot entry: state (1 valid, 2 revoked), rights (bit 0 read, 1
  // publish, 2 relay), passport version, number of the checkpoint that last
  // changed it, and the passport identifier (the passport itself stands for
  // its hash). A revoked entry never changes again.
  type Ent = { no: int, st: int, rights: int, ver: int, last: int, pid: int }
  // A checkpoint (one frame signed by the Root): number; the number and
  // identifier of the previous signed checkpoint; slot count; the table
  // (it stands for its root over the pages); at most one change; open
  // invitations. `f` names the signer's chain: 1 for the honest Root, 2
  // for a thief holding the root key; (no, f) is the identifier, since a
  // signer makes one checkpoint per number and the thief makes none equal
  // in body to another.
  type Cp = { gen: int, v: int, no: int, f: int, pno: int, pf: int, cnt: int, tab: Set[Ent], ch: Ent, inv: Set[int] }
  // A root change record: generation, variant (which record of the
  // generation), and the device key of the root device (R-MEM-17). Its root
  // key is (gen, v), of the suite of that device key (R-KEY-10).
  type Rc = { gen: int, v: int, rk: Key }
  // A halt proof: kind "cp" (checkpoints of the Root (gen, v)) or "rc".
  type Hp = { kind: str, gen: int, v: int }
  // A device proof: two objects of one device key under one number.
  type Dp = { key: Key, gen: int, v: int }
  // Ghost: the records of the Root a node processed (A7).
  type Proc = { cp: Set[Cp], pp: Set[Pp], rc: Set[Rc], hp: Set[Hp] }
  // A sealing key claim; `sk` names the key: 1 for the one the device's core
  // made, 2 for one the adversary made with a copied or stolen key.
  type Claim = { key: Key, gen: int, v: int, ep: int, sk: int }
  // An introduction request inside a join request (Appendix B, Section
  // B.11): the introduction key, the generation it was made for, the device
  // key, and the root epoch it is sealed to.
  type IReq = { ik: int, gen: int, v: int, key: Key, pres: bool, ep: int }
  // at: the place of a waiting request among its acceptor's at the root
  // device, 1 the oldest (0 on the wire)
  type Join = { acc: Key, gen: int, v: int, cpNo: int, req: IReq, at: int }
  // What an introduction is: "none", "code" (a pairing code this device
  // made), "inv" (an invitation placed into it). `gen`/`v` are known once
  // learned (always for an invitation).
  type Intro = { kind: str, ik: int, gen: int, v: int, learned: bool }
  // One side of a link (R-ARC-7, R-REL-1): the host raised "link up", the
  // keys exist, the hello is complete, streams carried by this side.
  // `lh` is the last hello received and `ans` whether a hello equal to it
  // was answered since the last "reset nonces" (B.4 rule 4); `hs` counts the
  // hellos sent since the last event or change (monitor only).
  type Hl = { g: int, no: int, rcV: int, cpG: int, cpV: int, cpF: int, key: Key, streams: bool }
  type Link = { up: bool, init: bool, keyed: bool, ctx: int, done: bool, streams: bool, pstreams: bool,
                lh: Hl, ans: bool, hs: int, off: Cp }
  // An operation of the root device waiting for the root key (R-CORE-2).
  // fp is a ghost: the key whose fingerprint the owner gave in an admission
  type Op = { kind: str, key: Key, rights: int, pres: bool, ik: int, pp: Pp, cmd: Set[str], fp: Key }

  // Channels (Section 9). A channel key is named by its generation and
  // `kid`: 1 for the key the source's core made, 2 for one the adversary made
  // with a key of the source it holds; `body` 2 is a publication body the
  // adversary made (R-MEM-19). The header carries the source's pair.
  type Grant = { src: Key, g: int, v: int, cpNo: int, kg: int, kid: int, floor: int, rdr: Key, ep: int, rn: int }
  // `sk` 1 opens a live channel stream, 2 a stored one with `cnt` chunks (R-STR-8).
  type Pub = { src: Key, g: int, v: int, cpNo: int, kg: int, kid: int, no: int, depth: int, clear: bool, body: int, sk: int, cnt: int }
  // `rn`: the request nonce (R-CH-16); a grant that answers the request carries it.
  type KReq = { rdr: Key, g: int, v: int, src: str, ep: int, rn: int }
  // The own channel of a source (Table 12.1, R-CH-5, R-CH-8): key generation,
  // last publication number, key held, rotation mark, configured readers
  // (none: open), configured readers still to be granted the new key, and
  // what it retains with the depth of its latest publication.
  type SCh = { kg: int, no: int, key: bool, mark: bool, cfg: Set[str], todo: Set[str], ret: Set[Pub], depth: int }
  // A subscribed channel at a reader (R-CH-9): highest key generation and
  // its key, whether the key is held, highest number, floor, depth, what it
  // retains, and the latest accepted grant (the first half of a proof);
  // the nonce of the pending key request (0 none; not persisted), the
  // requests made so far, and the key generation that made the key invalid
  // (R-CH-9, R-CH-16).
  type RCh = { kg: int, kid: int, has: bool, hi: int, floor: int, depth: int, ret: Set[Pub], last: Grant, pend: int, cnt: int, needGen: int }
  // Ghost: a publication delivered to the application of a reader key.
  type Dl = { rdr: Key, g: int, src: Key, no: int, body: int }
  // Ghost: a channel key given to a reader key.
  type Got = { src: Key, kg: int, kid: int, rdr: Key }

  // Calls (Section 10.2). Actions: 1 automatic, 2 of the confirmation class
  // (R-CALL-4). `sk` is the signing key: "dev", "pres" or "root"; `body` 2
  // is a body the adversary made. A nonce request is a call with nonce 0.
  type Call = { cmdr: Key, tgt: str, nonce: int, g: int, v: int, cpNo: int, ep: int, act: int, sk: str, body: int,
                sreq: bool, som: bool, sot: bool }
  // A call in flight at the commander (R-CALL-8, R-CALL-13): the call (nonce
  // 0 while it waits for one), the device key of the target it is to, every
  // body of it sent (a reply to any of them ends it), idempotent, events
  // seen, retries made.
  type Fl = { call: Call, tk: Key, sent: Set[Call], idem: bool, age: int, rM: bool, rE: bool }
  // Ghost: an executed call.
  type Ex = { tgt: Key, call: Call }

  // Streams (Sections 10.3, 10.4). A chunk names its stream: a call stream
  // by the call, a channel stream by the source and the number of its
  // opening publication. `dir` of a call chunk: 1 from the commander, 2
  // from the target; `flag` 1 data, 2 credit, 3 end; `body` 2 is made by
  // the adversary with a key it holds.
  type Chunk = { id: Call, src: Key, sno: int, dir: int, no: int, flag: int, body: int }
  // A call stream at one party: its direction, the modes, the last number
  // sent, the highest accepted, the credit it may still use (ordered), the
  // credit it granted and not yet seen used, and traffic since the last
  // "reset nonces" (R-STR-2 .. R-STR-5).
  type CS = { id: Call, peer: str, mine: int, ordOut: bool, ordIn: bool, sent: int, hiIn: int, credOut: int, credIn: int, busy: bool }
  // A live channel stream at its source and at a reader (R-STR-9, R-STR-10).
  type LV = { no: int, sent: int, kg: int }
  type RLV = { src: Key, no: int, hi: int, lb: int }
  // A fetch of a stored stream (R-STR-12), and a stored chunk at a relay.
  // `req`: the chunk requests in flight, (chunk number, link) (R-STR-12).
  type FT = { src: Key, no: int, cnt: int, got: Set[int], req: Set[(int, str)] }
  type SC = { src: Key, no: int, cno: int, body: int }

  // One message kind per row of Table 12.3 that is a frame. Unused fields
  // keep their blank values.
  type Msg = {
    t: str, g: int, v: int, no: int, x: int, key: Key,
    pp: Pp, cp: Cp, page: Set[Ent], rc: Rc, hp: Hp, dp: Dp, cl: Claim, jr: Join, ir: IReq,
    streams: bool, cpG: int, cpV: int, cpF: int, rcV: int, ctxs: Set[int], gr: Grant, pub: Pub, kr: KReq, call: Call, ch: Chunk,
  }
  type Frame = { src: str, dst: str, m: Msg }

  // An input of R-CORE-1. `row` is the row of Table 12.3; the other fields
  // carry what the row needs.
  type Input = { row: str, peer: str, m: Msg, init: bool, streams: bool, op: str, key: Key, rights: int, ik: int, fail: bool, jr: Join, pp: Pp, v: int, s: int }

  type Node = {
    inc: int,              // instance: the device key is { dev, inc, suite }
    suite: int,            // signature suite of the instance (R-KEY-10, R-CORE-10)
    bus: bool,             // holds a bus
    gen: int,              // root generation (0 without a bus)
    rv: int,               // variant of the root change record held for gen; 0 for generation 1; -1 none (halted by a root change proof)
    cp: Cp, obt: Cp,       // checkpoint held; the target being obtained (rule 5')
    pages: Set[Set[Ent]],  // staged pages, taken by hash (the room is STAGE)
    own: Pp,               // own passport; a candidate when own.gen < gen (R-MEM-19)
    cache: Set[Pp],        // passports of other devices (R-MEM-3, R-MEM-7)
    halt: Hp,              // halt proof held; kind "" when not halted
    stopped: Set[Key],     // stopped device keys (R-MEM-20)
    proofs: Set[Dp],       // device proofs held
    ep: int,               // own sealing key epoch
    claims: Set[Claim],    // best claim known per device key
    failed: bool,          // storage failure until restart (R-CORE-7)
    rec: Proc,              // ghost: records processed, kept only when TRACK (A7)
    links: str -> Link,
    // root device (R-MEM-15, R-JOIN-9, R-JOIN-4)
    rNext: int, rCp: int, rTab: Set[Ent], rLast: int, rInv: Set[int], jq: Set[Join], rop: Op, cands: Set[Pp],
    // R-MEM-20: the Root stopped on a foreign checkpoint (persisted), the last
    // number it had signed then, the number of its proof checkpoint (0
    // none), and the highest foreign number still to answer (not persisted)
    rStop: bool, rLim: int, rPf: int, rFor: int,
    // introductions (Section 7)
    intro: Intro,          // as a device without a bus
    codes: Set[int],       // pairing codes read, as an acceptor
    fwd: Set[Join],        // join requests forwarded, as an acceptor (R-JOIN-7)
    idle: int -> int,      // per pairing code: "reset nonces" events since its last introduction frame (B.11 rule 3)
    // channels (Section 9)
    sch: SCh,              // own channel, at a source in CHSRC
    subs: Set[str],        // subscriptions (R-CH-17)
    rch: str -> RCh,       // per source: the subscribed channel
    // calls (Section 10.2); slots and calls do not survive a reboot
    slots: str -> int,     // target: nonce slot per commander device (0: none)
    slotKey: str -> Key,   // target: the commander device key the slot belongs to (R-KEY-1: a new instance is a new device)
    nc: int,               // target: nonces issued (stands for fresh randomness)
    held: str -> int,      // commander: nonce held per target
    heldKey: str -> Key,   // commander: the target device key the held nonce belongs to
    fl: str -> Fl,         // commander: call in flight per target
    // relay storage for others (Section 11), counted per signing member
    rg: Set[Grant],        // latest grant per (source, reader) (R-REL-3)
    rw: str -> RCh,        // per source: retained publications with floor and highest number
    rq: Set[KReq],         // one key request per (reader, source) (R-CH-16)
    rj: Set[Join],         // join requests for the Root, one per (acceptor, introduction key) (R-JOIN-7)
    // streams; none survives a reboot except a relay's stored chunks
    cs: Set[CS],           // call streams
    slv: Set[LV],          // own live channel streams
    opens: Set[Pub],       // opening publications accepted (live streams it may take)
    rlv: Set[RLV],         // live channel streams taken
    ft: Set[FT],           // fetches of stored streams
    rck: Set[SC],          // relay: chunks of stored streams it holds with their publication
    rk: Key,               // device key of the root device of the generation (R-MEM-17); its suite is the generation's (R-KEY-10)
  }

  // ------------------------------------------------------------------ blanks
  val NOKEY: Key = { dev: "", inc: 0, s: 0 }
  val NOPP: Pp = { gen: 0, v: 0, no: 0, ver: 0, key: NOKEY, pres: false, cmd: Set() }
  val NOENT: Ent = { no: 0, st: 0, rights: 0, ver: 0, last: 0, pid: 0 }
  val NOCP: Cp = { gen: 0, v: 0, no: 0, f: 0, pno: 0, pf: 0, cnt: 0, tab: Set(), ch: NOENT, inv: Set() }
  val NORC: Rc = { gen: 0, v: 0, rk: NOKEY }
  val NOHP: Hp = { kind: "", gen: 0, v: 0 }
  val NODP: Dp = { key: NOKEY, gen: 0, v: 0 }
  val NOCL: Claim = { key: NOKEY, gen: 0, v: 0, ep: 0, sk: 0 }
  val NOIR: IReq = { ik: 0, gen: 0, v: 0, key: NOKEY, pres: false, ep: 0 }
  val NOJR: Join = { acc: NOKEY, gen: 0, v: 0, cpNo: 0, req: NOIR, at: 0 }
  val NOINTRO: Intro = { kind: "none", ik: 0, gen: 0, v: 0, learned: false }
  val NOLINK: Link = { up: false, init: false, keyed: false, ctx: 0, done: false, streams: false, pstreams: false,
                       lh: helloOf(BLANK), ans: false, hs: 0, off: NOCP }
  val NOGR: Grant = { src: NOKEY, g: 0, v: 0, cpNo: 0, kg: 0, kid: 0, floor: 0, rdr: NOKEY, ep: 0, rn: 0 }
  val NOPUB: Pub = { src: NOKEY, g: 0, v: 0, cpNo: 0, kg: 0, kid: 0, no: 0, depth: 0, clear: false, body: 0, sk: 0, cnt: 0 }
  val NOKR: KReq = { rdr: NOKEY, g: 0, v: 0, src: "", ep: 0, rn: 0 }
  val NOSCH: SCh = { kg: 0, no: 0, key: false, mark: false, cfg: Set(), todo: Set(), ret: Set(), depth: 0 }
  val NORCH: RCh = { kg: 0, kid: 0, has: false, hi: 0, floor: 0, depth: 0, ret: Set(), last: NOGR, pend: 0, cnt: 0, needGen: 0 }
  val NOCALL: Call = { cmdr: NOKEY, tgt: "", nonce: 0, g: 0, v: 0, cpNo: 0, ep: 0, act: 0, sk: "", body: 0, sreq: false, som: false, sot: false }
  val NOREC: Proc = { cp: Set(), pp: Set(), rc: Set(), hp: Set() }
  val NOCH: Chunk = { id: NOCALL, src: NOKEY, sno: 0, dir: 0, no: 0, flag: 0, body: 0 }
  val NOCS: CS = { id: NOCALL, peer: "", mine: 0, ordOut: false, ordIn: false, sent: 0, hiIn: 0, credOut: 0, credIn: 0, busy: false }
  val NOLV: LV = { no: 0, sent: 0, kg: 0 }
  val NORLV: RLV = { src: NOKEY, no: 0, hi: 0, lb: 0 }
  val NOFT: FT = { src: NOKEY, no: 0, cnt: 0, got: Set(), req: Set() }
  val NOFL: Fl = { call: NOCALL, tk: NOKEY, sent: Set(), idem: false, age: 0, rM: false, rE: false }
  val NOOP: Op = { kind: "none", key: NOKEY, rights: 0, pres: false, ik: 0, pp: NOPP, cmd: Set(), fp: NOKEY }
  val BLANK: Msg = {
    t: "", g: 0, v: 0, no: 0, x: 0, key: NOKEY,
    pp: NOPP, cp: NOCP, page: Set(), rc: NORC, hp: NOHP, dp: NODP, cl: NOCL, jr: NOJR, ir: NOIR,
    streams: false, cpG: 0, cpV: 0, cpF: 0, rcV: 0, ctxs: Set(), gr: NOGR, pub: NOPUB, kr: NOKR, call: NOCALL, ch: NOCH,
  }
  pure def msg(t: str): Msg = { ...BLANK, t: t }
  val NOIN: Input = { row: "", peer: "", m: BLANK, init: false, streams: false, op: "", key: NOKEY, rights: 0, ik: 0, fail: false, jr: NOJR, pp: NOPP, v: 0, s: 0 }

  // Contexts of a link (Appendix B, Section B.4): 1 the bus, 100 + k the
  // code context of introduction key k.
  val BUSCTX = 1
  pure def codeCtx(ik: int): int = 100 + ik

  // Rights bits.
  val READ = 1
  val PUBLISH = 2
  val RELAY = 4
  pure def has(r: int, bit: int): bool = (r / bit) % 2 == 1
  val FULL = 7

  // ----------------------------------------------------------------- variables
  var nodes: str -> Node
  var net: Set[Frame]          // every frame ever sent, with its link
  var ikNext: int              // introduction keys made so far (randomness)
  var advIk: Set[int]          // introduction keys the adversary holds (a copied invitation, a code it read; N10)
  var rcs: Set[Rc]             // root change records the owner signed
  var history: Set[Cp]         // ghost: checkpoints the honest Roots issued
  var issued: Set[Pp]          // ghost: passports the honest Roots issued
  var named: Set[Key]          // ghost: device keys the owner named on a root device (fingerprint or invitation)
  var execd: Set[Ex]           // ghost: calls executed
  var got: Set[Got]            // ghost: channel keys given to reader keys
  var delivered: Set[Dl]       // ghost: publications delivered
  var broken: Set[str]         // monitor: names of violated single-step properties
  var seen: Set[str]           // ghost: behaviours that happened (witnesses)

  // ------------------------------------------------------------------- helpers
  pure def keyOf(d: str, n: Node): Key = { dev: d, inc: n.inc, s: n.suite }
  // The record of the generation the node holds.
  pure def rcOf(n: Node): Rc = { gen: n.gen, v: n.rv, rk: n.rk }
  // R-KEY-10: an instance makes and verifies the signatures of its own
  // suite only; a root key of another suite is to it a key of an algorithm
  // it does not know. The suite of a generation is that of its root key.
  pure def knows(n: Node, s: int): bool = s != 0 and s == n.suite
  pure def lexGt(g1: int, c1: int, g2: int, c2: int): bool = g1 > g2 or (g1 == g2 and c1 > c2)

  // The root key that signs passports and checkpoints of (gen, v); the
  // records of a generation are verified with the key of the root change
  // record the node holds (R-MEM-11).
  pure def rootDevOf(g: int, v: int, rs: Set[Rc]): str =
    if (g == 1) ROOT1 else rs.filter(r => r.gen == g and r.v == v).fold("", (a, r) => r.rk.dev)

  // Page p of the table: the entries of slots PAGE * p + 1 .. PAGE * p + PAGE
  // (slots are numbered from 1, so this is page p of slots 0 .. count - 1
  // of Section 13.1; the page is named by its content, standing for its
  // hash).
  pure def pageOf(c: Cp, p: int): Set[Ent] = c.tab.filter(e => (e.no - 1) / PAGE == p)
  // (ranges run over constant bounds, so that a symbolic checker can unfold
  // them from any state; a count never exceeds its constant: cnt <= MAX_PP
  // for a table, cnt <= MAX_CH for a stream, both part of the invariant)
  pure def chunkNos(cnt: int): Set[int] = 1.to(MAX_CH).filter(k => k <= cnt)
  pure def pageNos(c: Cp): Set[int] = if (c.cnt == 0) Set() else 0.to((MAX_PP - 1) / PAGE).filter(p => p <= (c.cnt - 1) / PAGE)
  pure def pagesOf(c: Cp): Set[Set[Ent]] = pageNos(c).map(p => pageOf(c, p))
  // The pages a node has for c: staged, or equal to a page of its own table.
  pure def holdsPages(n: Node, c: Cp): bool = pagesOf(c).forall(pg => n.pages.contains(pg) or pagesOf(n.cp).contains(pg))
  pure def lacks(n: Node, c: Cp): Set[int] = pageNos(c).filter(k => not(n.pages.contains(pageOf(c, k)) or pagesOf(n.cp).contains(pageOf(c, k))))
  pure def entryOf(c: Cp, slot: int): Ent = c.tab.fold(NOENT, (a, e) => if (e.no == slot) e else a)
  // The table after one change.
  pure def applyCh(t: Set[Ent], ch: Ent): Set[Ent] = if (ch == NOENT) t else t.filter(e => e.no != ch.no).union(Set(ch))
  // The passport identifier in an entry: an injective number of the
  // passport (it stands for the hash); 0 for none.
  pure def bitsOf(xs: Set[str]): int = ORDER.indices().fold(0, (a, i) => if (xs.contains(ORDER[i])) a + 2^i else a)
  pure def pidOf(p: Pp): int =
    if (p == NOPP) 0
    else 1 + (((((((p.gen * 4 + (p.v + 1)) * 16 + p.no) * 16 + p.ver) * 8 + (rank(p.key.dev) + 1)) * 4 + p.key.inc) * 4 + p.key.s) * 2
              + (if (p.pres) 1 else 0)) * 16 + bitsOf(p.cmd)
  pure def ppOf(i: int): Pp =
    if (i == 0) NOPP
    else
      val x = i - 1
      val cm = x % 16
      val pr = (x / 16) % 2
      val s = (x / 32) % 4
      val inc = (x / 128) % 4
      val dv = (x / 512) % 8
      val ver = (x / 4096) % 16
      val no = (x / 65536) % 16
      val v = (x / 1048576) % 4 - 1
      val gen = x / 4194304
      { gen: gen, v: v, no: no, ver: ver, key: { dev: if (dv == 0) "" else ORDER[dv - 1], inc: inc, s: s }, pres: pr == 1,
        cmd: ORDER.indices().filter(k => (cm / 2^k) % 2 == 1).map(k => ORDER[k]) }
  pure def validPps(c: Cp): Set[Pp] = c.tab.filter(e => e.st == 1).map(e => ppOf(e.pid))

  // Rule 1: a passport is valid for a verifier iff the entry of its slot in
  // the verifier's table is valid with the same version and identifier.
  // Mutant "ignore_ver": the version and identifier are not compared.
  pure def validIn(p: Pp, c: Cp): bool =
    val e = entryOf(c, p.no)
    p.gen == c.gen and p.v == c.v and p.no > 0 and e.st == 1
      and (MUTANT == "ignore_ver" and ppOf(e.pid).key == p.key or e.ver == p.ver and e.pid == pidOf(p))
  // Rule 2: rights come from the entry.
  pure def rightsIn(c: Cp, p: Pp): int = if (validIn(p, c)) entryOf(c, p.no).rights else 0

  pure def isHalted(n: Node): bool = n.halt.kind != ""

  // A device key is valid at a node: a passport of it that the node holds is
  // valid under its checkpoint, and the key is not stopped (R-MEM-2,
  // R-MEM-20).
  pure def passportOf(n: Node, k: Key): Set[Pp] =
    n.cache.union(Set(n.own)).filter(p => p.key == k and validIn(p, n.cp))
  pure def validKey(n: Node, k: Key): bool = passportOf(n, k) != Set() and not(n.stopped.contains(k))

  // Columns of Table 12.3 (R-CORE-10), plus the storage failure of R-CORE-7.
  pure def isMember(d: str, n: Node): bool =
    n.bus and not(isHalted(n)) and n.own.gen == n.gen and validIn(n.own, n.cp)
      and n.own.key == keyOf(d, n) and not(n.stopped.contains(keyOf(d, n)))
  pure def column(d: str, n: Node): str =
    if (n.failed) "Failed"
    else if (not(n.bus)) "NoBus"
    else if (isHalted(n)) "Halted"
    else if (isMember(d, n)) "Member"
    else "NotMember"
  // The predicates of the columns written on their own; `oneColumn` checks
  // that exactly one holds in every reachable state.
  pure def columns(d: str, n: Node): Set[str] =
    (if (n.failed) Set("Failed") else Set())
      .union(if (not(n.failed) and not(n.bus)) Set("NoBus") else Set())
      .union(if (not(n.failed) and n.bus and isHalted(n)) Set("Halted") else Set())
      .union(if (not(n.failed) and n.bus and not(isHalted(n)) and isMember(d, n)) Set("Member") else Set())
      .union(if (not(n.failed) and n.bus and not(isHalted(n)) and not(isMember(d, n))) Set("NotMember") else Set())

  pure def isRootDev(d: str, n: Node): bool = n.bus and n.rv >= 0 and n.rk.dev == d

  // ------------------------------------------------------------- output sets
  // Send on one link whose keys exist, or on every such link.
  pure def sendTo(d: str, n: Node, p: str, m: Msg): Set[Frame] =
    if (n.links.get(p).keyed) Set({ src: d, dst: p, m: m }) else Set()
  pure def sendAll(d: str, n: Node, m: Msg): Set[Frame] =
    ALL.exclude(Set(d)).filter(p => n.links.get(p).keyed).map(p => { src: d, dst: p, m: m })
  pure def sendDone(d: str, n: Node, m: Msg): Set[Frame] =
    ALL.exclude(Set(d)).filter(p => n.links.get(p).done).map(p => { src: d, dst: p, m: m })

  // The result of a reaction: the new node, the frames it sends, and what it
  // reports to the monitor.
  type Out = { n: Node, f: Set[Frame], bad: Set[str], tags: Set[str], dl: Set[Dl] }
  pure def out(n: Node, f: Set[Frame]): Out = { n: n, f: f, bad: Set(), tags: Set(), dl: Set() }
  pure def drop(n: Node): Out = out(n, Set())

  // ------------------------------------------------------------- hello view
  // A hello names the checkpoint it saw by its identifier (gen, v, no, f).
  pure def sawCp(m: Msg, c: Cp): bool = m.cpG == c.gen and m.cpV == c.v and m.no == c.no and m.cpF == c.f
  // What a link keeps of the last hello: every field a hello carries.
  pure def helloOf(m: Msg): Hl = { g: m.g, no: m.no, rcV: m.rcV, cpG: m.cpG, cpV: m.cpV, cpF: m.cpF, key: m.key, streams: m.streams }
  pure def hello(d: str, n: Node, p: str): Msg =
    { ...msg("Hello"), g: n.gen, no: n.cp.no, rcV: n.rv, cpG: n.cp.gen, cpV: n.cp.v, cpF: n.cp.f, key: keyOf(d, n),
      streams: n.links.get(p).streams }

  // ---------------------------------------------------------- state changes
  // Halt (R-MEM-8, R-MEM-9, R-MEM-10): keep the proof, send it on every link.
  pure def haltWith(d: str, n: Node, h: Hp): Out =
    // a halt ends streams and fetches (R-STR-5, R-STR-10, R-STR-12)
    val n2 = { ...n, halt: h, cs: Set(), slv: Set(), rlv: Set(), ft: Set() }
    out(n2, sendAll(d, n2, { ...msg("HaltProof"), hp: h }))

  // Move to a new generation (R-MEM-12): erase what belongs to the old one,
  // keep the own passport as a candidate and the cache as candidates.
  pure def newGen(d: str, n: Node, g: int, v: int, halted: Hp): Node =
    { ...n, gen: g, rv: v, cp: { ...NOCP, gen: g, v: v }, obt: NOCP, pages: Set(),
      cache: Set(), halt: halted, stopped: Set(), proofs: Set(),
      claims: Set(), intro: NOINTRO, codes: Set(), fwd: Set(),
      rNext: 1, rCp: 0, rTab: Set(), rLast: 0, rInv: Set(), jq: Set(), rop: NOOP,
      rStop: false, rLim: 0, rPf: 0, rFor: 0,
      sch: { ...n.sch, key: false, mark: false, todo: Set(), ret: Set(), depth: 0 },
      rch: n.rch.keys().mapBy(c => NORCH),
      slots: n.slots.keys().mapBy(c => 0), held: n.held.keys().mapBy(t => 0), fl: n.fl.keys().mapBy(t => NOFL),
      rg: Set(), rw: n.rw.keys().mapBy(c => NORCH), rq: Set(), rj: Set(),
      cs: Set(), slv: Set(), opens: Set(), rlv: Set(), ft: Set(), rck: Set(),
      // passports of the previous generation stay as candidates (R-MEM-18)
      cands: n.cache.union(n.cands).filter(x => x.key.dev != d),
      links: n.links.keys().mapBy(p => { ...n.links.get(p), done: false, off: NOCP }) }

  // Accept a checkpoint (rules 3 and 4): halt instead if a slot changed in a
  // way an honest Root cannot produce (rule 10); erase only on an entry that
  // is revoked or lost the right concerned (rule 7); drop a cached passport
  // whose entry names another version and ask for the new one (rule 8).
  pure def acceptCp(d: str, n: Node, c: Cp): Out =
    if (n.cp.no > 0 and impossible(n.cp, c) and MUTANT != "no_halt") haltWith(d, n, { kind: "cp", gen: c.gen, v: c.v })
    else acceptCp1(d, n, c)
  pure def acceptCp1(d: str, n: Node, c: Cp): Out =
    val wasMember = isMember(d, n)
    val endObt = n.obt.no <= c.no
    val n0 = { ...n, cp: c, obt: if (endObt) NOCP else n.obt }
    val n1 = { ...n0, pages: n0.pages.filter(pg => targets(n0).exists(t => pagesOf(t).contains(pg))) }
    // a link whose peer is no longer valid goes back to before the hello (B.4 rule 6)
    val n2 = { ...n1, links: n1.links.keys().mapBy(p =>
      val l = n1.links.get(p)
      if (l.done and not(validPeer(n1, p))) { ...l, done: false } else l) }
    val ch0 = chanOnCp(d, n, n2)
    val ch = { ...ch0, n: relayOnCp(d, callsOnCp(ch0.n)) }
    // rule 8: a passport whose valid entry names another version
    val stale = ch.n.cache.filter(q => q.gen == c.gen and entryOf(c, q.no).st == 1 and not(validIn(q, c)))
    val n3 = { ...ch.n, cache: ch.n.cache.filter(q => validIn(q, c) or (entryOf(c, q.no).st == 1 and MUTANT == "keep_stale")) }
    val f = sendAll(d, n3, { ...msg("Checkpoint"), cp: c })
      .union(if (not(isMember(d, n3))) sendAll(d, n3, { ...msg("Get"), x: 1, key: keyOf(d, n3) }) else Set())
      .union(stale.fold(Set(), (acc, q) => acc.union(sendAll(d, n3, { ...msg("Get"), x: 5, no: q.no }))))
    { ...out(n3, f.union(ch.f)), tags: if (wasMember and not(isMember(d, n3))) Set("revokedLearns") else Set() }

  // Rule 10: one slot changes from a to b (b in the higher checkpoint) in a
  // way an honest Root cannot produce.
  pure def impossibleEnt(a: Ent, b: Ent): bool =
    a != NOENT and ((a.st == 2 and b != a) or b.ver < a.ver
      or (b.ver == a.ver and b != a) or (b.ver > a.ver and b.last <= a.last))
  pure def impossible(a: Cp, b: Cp): bool =
    b.cnt < a.cnt or a.tab.exists(e => impossibleEnt(e, entryOf(b, e.no)))
  // Rule 10': the range of a checkpoint is (previous number, number]; an
  // honest Root never signs two checkpoints of a generation whose ranges
  // overlap, nor one that names the number of another as its previous one
  // with another identifier.
  pure def chainClash(a: Cp, b: Cp): bool =
    a != b and a.no > 0 and b.no > 0 and a.gen == b.gen and a.v == b.v
      and ((a.pno < b.no and b.pno < a.no) or (b.pno == a.no and b.pf != a.f) or (a.pno == b.no and a.pf != b.f))
  // Rule 10' for a received checkpoint: against the node's checkpoint and
  // its target, and the slot transitions against the node's checkpoint.
  pure def forkWith(n: Node, c: Cp): bool =
    chainClash(n.cp, c)
      or targets(n).exists(t => chainClash(t, c))
      or (n.cp.no > 0 and c.no > n.cp.no and (c.cnt < n.cp.cnt or (c.ch != NOENT and impossibleEnt(entryOf(n.cp, c.ch.no), c.ch))))

  // Rule 5': the node obtains one target, the highest checkpoint of its
  // generation above its own whose signature it verified.
  pure def targets(n: Node): Set[Cp] = if (n.obt.no > n.cp.no) Set(n.obt) else Set()
  // Ask link q for the pages of c the node lacks, by hash.
  pure def askPages(d: str, n: Node, q: str, c: Cp): Set[Frame] =
    lacks(n, c).map(k => { src: d, dst: q, m: { ...msg("Get"), x: 9, no: k, cp: c } }).filter(f => n.links.get(q).keyed)
  pure def rank(q: str): int = ORDER.indices().fold(99, (a, i) => if (ORDER[i] == q) i else a)
  // The last pair link q showed is at or above checkpoint t: by the
  // checkpoint it sent or by its hello.
  pure def atOrAbove(n: Node, q: str, t: Cp): bool =
    val l = n.links.get(q)
    l.keyed and ((l.off.gen == t.gen and l.off.no >= t.no) or (l.lh.g == t.gen and l.lh.no >= t.no))
  // Ask every link at or above the target for every page the node lacks.
  pure def askAll(d: str, n: Node): Set[Frame] =
    targets(n).fold(Set(), (acc, t) => n.links.keys().filter(q => atOrAbove(n, q, t))
      .fold(acc, (a, q) => a.union(askPages(d, n, q, t))))
  // A checkpoint above the node's that it cannot apply by rule 3: a higher
  // one becomes the target, keeping the staged pages it names; the target
  // itself from another link makes the node ask that link too; a lower one
  // never moves the target.
  pure def obtain(d: str, n: Node, p: str, c: Cp): Out =
    val l = n.links.get(p)
    val n1 = if (c.no > l.off.no or l.off.gen != c.gen) { ...n, links: n.links.set(p, { ...l, off: c }) } else n
    if (targets(n1) == Set() or c.no > n1.obt.no)
      val n2 = { ...n1, obt: c, pages: n1.pages.filter(pg => pagesOf(c).contains(pg)) }
      if (holdsPages(n2, c)) acceptAny(d, n2, c) else out(n2, askAll(d, n2))
    else if (c == n1.obt) out(n1, askPages(d, n1, p, c))
    else drop(n1)
  // A link answered "not found" or went down: the target stays; the node
  // asks again at the next "reset nonces" event.
  pure def obtainEnds(d: str, n: Node, p: str): Out = drop(n)
  // Acceptance as a member or as a device in an introduction.
  pure def acceptAny(d: str, n: Node, c: Cp): Out =
    if (n.bus) acceptCp(d, n, c)
    else out({ ...n, cp: c, obt: NOCP, gen: c.gen, rv: c.v,
               pages: Set(), links: n.links.keys().mapBy(q => { ...n.links.get(q), off: if (n.links.get(q).off.no > c.no) n.links.get(q).off else NOCP }) },
             sendAll(d, n, { ...msg("Get"), x: 1, key: keyOf(d, n) }))
  // A page arrives: taken if and only if the target names its hash and the
  // node does not hold it, whichever link sent it; room one table (STAGE).
  // The target is accepted in the event in which every page is held.
  pure def onPage(d: str, n: Node, p: str, pg: Set[Ent]): Out =
    val ts = targets(n)
    val named = ts.exists(t => pagesOf(t).contains(pg))
    if (not(named) or n.pages.contains(pg) or pagesOf(n.cp).contains(pg)) drop(n)
    else if (n.pages.size() >= STAGE) { ...drop(n), tags: Set("noRoom") }
    else
      val n2 = { ...n, pages: n.pages.union(Set(pg)) }
      if (holdsPages(n2, n2.obt)) acceptAny(d, n2, n2.obt) else drop(n2)

  // A peer is valid when the node holds a valid passport of some key of it.
  pure def validPeer(n: Node, p: str): bool =
    n.cache.union(Set(n.own)).exists(x => x.key.dev == p and validIn(x, n.cp) and not(n.stopped.contains(x.key)))

  // Stop a device key (R-MEM-20): keep the proof, send it on every link.
  pure def stopKey(d: str, n: Node, dp: Dp): Out =
    if (n.stopped.contains(dp.key)) drop(n)
    else
      val n2 = callsOnCp({ ...n, stopped: n.stopped.union(Set(dp.key)), proofs: n.proofs.union(Set(dp)) })
      out(n2, sendAll(d, n2, { ...msg("DeviceProof"), dp: dp }))

  // ------------------------------------------------------- persistent state
  // What survives a reboot (Table 12.1, R-CORE-5, R-CORE-6): links, the
  // cache of other passports, the checkpoint being obtained, join requests
  // waiting for the owner, candidates of others, pairing codes, and an
  // operation waiting for the root key do not.
  // The retained store of the host lost what it held (R-CH-11): the
  // windows start empty and nothing else changes.
  pure def storeLost(n: Node): Node =
    { ...n, sch: { ...n.sch, ret: Set() }, rch: n.rch.keys().mapBy(c => { ...n.rch.get(c), ret: Set() }),
      rg: Set(), rw: n.rw.keys().mapBy(c => { ...n.rw.get(c), ret: Set() }), rq: Set(), rj: Set(), rck: Set() }
  pure def persisted(n: Node): Node =
    { ...n, links: n.links.keys().mapBy(p => NOLINK), cache: Set(), obt: NOCP,
      rch: n.rch.keys().mapBy(c => { ...n.rch.get(c), pend: 0 }),
      slots: n.slots.keys().mapBy(c => 0), held: n.held.keys().mapBy(t => 0), fl: n.fl.keys().mapBy(t => NOFL),
      cs: Set(), slv: Set(), opens: Set(), rlv: Set(), ft: Set(),
      pages: Set(), jq: Set(), cands: Set(), codes: Set(), fwd: Set(), rop: NOOP, rFor: 0,
      intro: if (n.intro.kind == "inv") n.intro else NOINTRO, failed: false, idle: n.idle.keys().mapBy(k => 0) }

  // The node as a new instance with a new device key (R-CORE-10, R-KEY-1).
  pure def fresh(n: Node, inc: int, suite: int): Node =
    { ...n, inc: inc, suite: suite, bus: false, gen: 0, rv: 0, cp: NOCP, obt: NOCP, pages: Set(), own: NOPP, cache: Set(),
      halt: NOHP, stopped: Set(), proofs: Set(), ep: 1, claims: Set(), failed: false, rec: NOREC,
      links: n.links.keys().mapBy(p => NOLINK),
      rNext: 1, rCp: 0, rTab: Set(), rLast: 0, rInv: Set(), jq: Set(), rop: NOOP, cands: Set(),
      rStop: false, rLim: 0, rPf: 0, rFor: 0,
      intro: NOINTRO, codes: Set(), fwd: Set(), idle: n.idle.keys().mapBy(k => 0), rk: NOKEY,
      sch: NOSCH, subs: Set(), rch: n.rch.keys().mapBy(c => NORCH),
      slots: n.slots.keys().mapBy(c => 0), nc: 0, held: n.held.keys().mapBy(t => 0), fl: n.fl.keys().mapBy(t => NOFL),
      rg: Set(), rw: n.rw.keys().mapBy(c => NORCH), rq: Set(), rj: Set(), cs: Set(), slv: Set(), opens: Set(), rlv: Set(), ft: Set(), rck: Set() }

  // The own sealing key claim (R-KEY-2).
  pure def ownClaim(d: str, n: Node): Claim = { key: keyOf(d, n), gen: n.gen, v: n.rv, ep: n.ep, sk: 1 }

  // Contexts this node can use on a link (Appendix B, Section B.4, rule 1).
  pure def contexts(n: Node): Set[int] =
    (if (n.bus or n.intro.kind == "inv" or n.intro.learned) Set(BUSCTX) else Set())
      .union(if (n.intro.kind == "code") Set(codeCtx(n.intro.ik)) else Set())
      .union(n.codes.map(k => codeCtx(k)))
  pure def pickCtx(mine: Set[int], theirs: Set[int]): int =
    if (mine.contains(BUSCTX) and theirs.contains(BUSCTX)) BUSCTX
    else mine.intersect(theirs).fold(0, (a, c) => if (a == 0 or c < a) c else a)

  // What a node sends when the keys of a link come to exist.
  pure def onKeyed(d: str, n: Node, p: str): Set[Frame] =
    if (n.bus and n.links.get(p).ctx == BUSCTX) sendTo(d, n, p, hello(d, n, p))
    else if (not(n.bus) and n.intro.kind == "code" and n.links.get(p).ctx == codeCtx(n.intro.ik))
      if (n.intro.learned) introAsks(d, n, p) else sendTo(d, n, p, { ...msg("Get"), x: 6 })
    else if (not(n.bus) and n.intro.kind != "none" and n.links.get(p).ctx == BUSCTX) introAsks(d, n, p)
    else Set()

  // A device with an introduction asks for the open objects and sends its
  // request (R-JOIN-2, R-JOIN-10; Appendix B, Section B.11, steps 3, 4 and
  // rule 4).
  pure def introAsks(d: str, n: Node, p: str): Set[Frame] =
    // the checkpoint, the pages it lacks, the passports of the root device
    // and its own: it sends no hello, so no member learns that it is behind
    // (R-JOIN-10, R-MEM-6)
    val asks = Set({ ...msg("Get"), x: 6 }, { ...msg("Get"), x: 3 }, { ...msg("Get"), x: 2 },
                   { ...msg("Get"), x: 1, key: keyOf(d, n) })
      .union(if (n.rk != NOKEY) Set({ ...msg("Get"), x: 4, key: n.rk }, { ...msg("Get"), x: 1, key: n.rk }) else Set())
    val req = introRequest(d, n)
    asks.map(m => { src: d, dst: p, m: m })
      .union(targets(n).filter(t => atOrAbove(n, p, t)).fold(Set(), (acc, t) => acc.union(askPages(d, n, p, t))))
      .union(if (req.ik != 0) Set({ src: d, dst: p, m: { ...msg("IntroRequest"), ir: req } }) else Set())

  // The introduction request, once the device knows the bus and the sealing
  // key claim of the root device (Appendix B, Section B.11).
  pure def introRequest(d: str, n: Node): IReq =
    val rootClaims = n.claims.filter(c => c.key.dev == n.rk.dev and c.gen == n.intro.gen)
    if ((n.intro.kind == "code" or n.intro.kind == "inv") and (n.intro.kind == "inv" or n.intro.learned) and rootClaims != Set())
      { ik: n.intro.ik, gen: n.intro.gen, v: n.intro.v, key: keyOf(d, n), pres: true,
        ep: rootClaims.fold(0, (a, c) => if (c.ep > a) c.ep else a) }
    else NOIR

  // ----------------------------------------------------------- Root actions
  // The Root makes every admission, change and revocation with one
  // signature, of the checkpoint, which names the last signed one and
  // carries at most one change (rule 9); the passport goes with it as one
  // record. The Root holds its whole table.
  pure def rootIssue(d: str, n: Node, ch: Ent, inv: Set[int]): Out =
    val tab = applyCh(n.rTab, ch)
    val nx = if (ch != NOENT and ch.no >= n.rNext) ch.no + 1 else n.rNext
    val c = { gen: n.gen, v: n.rv, no: n.rCp + 1, f: 1, pno: n.rLast, pf: 1, cnt: nx - 1, tab: tab, ch: ch, inv: inv }
    val cp = ppOf(ch.pid)
    val own = if (cp.key == keyOf(d, n) and ch.st == 1) cp else n.own
    val n2 = { ...n, rNext: nx, rCp: c.no, rLast: c.no, rTab: tab, rInv: inv, own: own, cp: c,
               cache: n.cache.union(if (cp != NOPP and cp.key != keyOf(d, n)) Set(cp) else Set()).filter(x => validIn(x, c)) }
    val f = (if (cp != NOPP and ch.st == 1) sendAll(d, n2, { ...msg("Passport"), pp: cp }) else Set())
      .union(sendAll(d, n2, { ...msg("Checkpoint"), cp: c }))
    val o = ownRead(d, n, n2)
    { ...out(o.n, f.union(o.f)), tags: Set("issue") }
  // An admission: the next slot, version 1.
  pure def rootAdmit(d: str, n: Node, key: Key, rights: int, pres: bool, cmd: Set[str], inv: Set[int]): Out =
    val pp = { gen: n.gen, v: n.rv, no: n.rNext, ver: 1, key: key, pres: pres, cmd: cmd }
    rootIssue(d, n, { no: n.rNext, st: 1, rights: rights, ver: 1, last: n.rCp + 1, pid: pidOf(pp) }, inv)
  // The Root's own entry for a passport it holds valid.
  pure def rootEntry(n: Node, pp: Pp): Ent =
    n.rTab.fold(NOENT, (a, e) => if (e.no == pp.no and e.st == 1 and e.pid == pidOf(pp)) e else a)

  // R-MEM-20 (Root and foreign checkpoint): the Root never accepts a
  // checkpoint; it only signs. At the root device of its generation, a
  // checkpoint of the generation with a valid Root signature and a number
  // above the last one the Root had signed (when it stopped: the last one
  // before it stopped), other than its own proof checkpoint, cannot be its
  // own, since a signed checkpoint is persisted before it is sent (rule 9).
  pure def isForeign(d: str, n: Node, c: Cp): bool =
    isRootDev(d, n) and c.gen == n.gen and c.v == n.rv
      and c.no > (if (n.rStop) n.rLim else n.rLast) and not(n.rPf > 0 and c.no == n.rPf and c.f == 1)
  // (a) The Root persists that it stopped: it signs no admission, change or
  // revocation afterwards.
  pure def stopRoot(n: Node): Node = { ...n, rStop: true, rLim: if (n.rStop) n.rLim else n.rLast }
  // The number of the proof checkpoint: the higher of N + 1 and the Root's
  // next number, so it differs from N and its range (L, number] contains N.
  pure def proofNo(n: Node): int = if (n.rFor + 1 > n.rCp + 1) n.rFor + 1 else n.rCp + 1
  // On a foreign checkpoint c the Root stops (a); with its proof checkpoint
  // already signed the node halts with the pair at once (c); otherwise the
  // Root asks for the root key to sign the proof checkpoint (b), in place of
  // any operation not yet signed, and the node halts when it is signed.
  pure def rootStops(d: str, n: Node, c: Cp): Out =
    val n1 = { ...stopRoot(n), rFor: if (c.no > n.rFor) c.no else n.rFor }
    if (n1.rPf > 0) { ...haltWith(d, n1, { kind: "cp", gen: n1.gen, v: n1.rv }), tags: Set("rootStop") }
    else if (n1.rop.kind == "none") { ...drop({ ...n1, rop: { ...NOOP, kind: "proof" } }), tags: Set("rootStop") }
    else { ...drop(n1), tags: Set("rootStop") }
  // (b) and (c): one checkpoint without a change, with the slot count, table
  // and open invitations of the last one signed, naming it as the previous
  // one; the node takes it and halts with the pair (foreign checkpoint, this
  // checkpoint) as the proof of rule 10'.
  pure def rootProof(d: str, n: Node): Out =
    val pn = proofNo(n)
    val c = { gen: n.gen, v: n.rv, no: pn, f: 1, pno: n.rLast, pf: 1, cnt: n.cp.cnt, tab: n.cp.tab, ch: NOENT, inv: n.cp.inv }
    val n2 = { ...n, rCp: pn, rLast: pn, rPf: pn, cp: c }
    val h = haltWith(d, n2, { kind: "cp", gen: n2.gen, v: n2.rv })
    { ...h, f: h.f.union(sendAll(d, n2, { ...msg("Checkpoint"), cp: c })), tags: Set("issue", "rootStop", "rootProof") }

  // Whether the Root may issue now: numbers left (bounds of the model).
  pure def canIssue(n: Node, adds: int): bool = n.rCp < MAX_CP and n.rNext + adds <= MAX_PP + 1

  // Complete an operation of the root device once the root key has signed
  // (R-CORE-2).
  pure def rootComplete(d: str, n: Node): Out =
    val o = n.rop
    val n0 = { ...n, rop: NOOP }
    val e = rootEntry(n0, o.pp)
    if (o.kind == "proof") rootProof(d, n0)
    else if (o.kind == "admit" and canIssue(n0, 1) and not(n0.stopped.contains(o.key)) and (o.key.s == n0.rk.s or MUTANT == "any_suite"))
      rootAdmit(d, { ...n0, jq: n0.jq.filter(j => j.req.key != o.key) }, o.key, o.rights, o.pres, o.cmd, n0.rInv.exclude(Set(o.ik)))
    // rule 8: same slot, version one up, the new passport identifier
    else if (o.kind == "rights" and canIssue(n0, 0) and e != NOENT and not(n0.stopped.contains(o.pp.key)))
      val pp = { ...o.pp, ver: e.ver + 1, cmd: o.cmd }
      rootIssue(d, n0, { ...e, rights: o.rights, ver: e.ver + 1, last: n0.rCp + 1, pid: pidOf(pp) }, n0.rInv)
    // rule 7: the entry becomes revoked, for ever
    else if (o.kind == "revoke" and canIssue(n0, 0) and e != NOENT and o.pp.key.dev != d)
      rootIssue(d, n0, { ...e, st: 2, ver: e.ver + 1, last: n0.rCp + 1 }, n0.rInv)
    else if (o.kind == "invite" and canIssue(n0, 0))
      rootIssue(d, n0, NOENT, n0.rInv.union(Set(o.ik)))
    else if (o.kind == "cancel" and canIssue(n0, 0))
      rootIssue(d, n0, NOENT, n0.rInv.exclude(Set(o.ik)))
    else drop(n0)
  // Rule 9: a power loss after the counters are persisted and before the
  // signature is released: the number is skipped (the next checkpoint
  // names the last signed one); an admission's slot is burned, with a
  // revoked entry from the start.
  pure def rootBurn(n: Node): Node =
    val o = n.rop
    val burn = o.kind == "admit" and canIssue(n, 1)
    { ...n, rop: NOOP, rCp: if (n.rCp < MAX_CP) n.rCp + 1 else n.rCp,
      rNext: if (burn) n.rNext + 1 else n.rNext,
      rTab: if (burn) n.rTab.union(Set({ no: n.rNext, st: 2, rights: 0, ver: 1, last: n.rCp + 1, pid: 0 })) else n.rTab }

  // --------------------------------------------------------------- channels
  // A device is a reader of the channel of source d at d's node: a valid
  // key of it with the read right, among the configured readers if any
  // (R-CH-5, R-CH-6, R-CH-13).
  pure def readerKey(n: Node, k: Key): bool =
    validKey(n, k) and passportOf(n, k).exists(x => has(rightsIn(n.cp, x), READ))
      and (n.sch.cfg == Set() or n.sch.cfg.contains(k.dev))
  pure def readerKeys(n: Node): Set[Key] =
    n.cache.union(Set(n.own)).map(x => x.key).filter(k => readerKey(n, k))
  // A valid source with the publish right (R-CH-13).
  pure def srcValid(n: Node, k: Key): bool =
    validKey(n, k) and passportOf(n, k).exists(x => has(rightsIn(n.cp, x), PUBLISH))
  pure def hasRight(d: str, n: Node, bit: int): bool = isMember(d, n) and has(rightsIn(n.cp, n.own), bit)
  pure def minNo(ps: Set[Pub], dflt: int): int = ps.fold(dflt, (a, x) => if (x.no < a) x.no else a)
  // The floor of the source: lowest retained number, or the next one (R-CH-2).
  pure def sFloor(c: SCh): int = minNo(c.ret, c.no + 1)
  // The epoch of the reader's sealing key claim the source holds.
  pure def claimEp(n: Node, k: Key): int = n.claims.filter(c => c.key == k).fold(0, (a, c) => if (c.ep > a) c.ep else a)
  pure def ownEpoch(n: Node, ep: int): bool = ep > n.ep - KEEP_EP and ep <= n.ep

  // The window of R-CH-9, R-CH-10, R-CH-11: accept x into what is retained
  // with the floor.
  type Win = { ret: Set[Pub], floor: int, depth: int }
  pure def window(ret: Set[Pub], floor: int, hi: int, depth: int, x: Pub): Win =
    val isNew = x.no > hi
    val dep = if (isNew) x.depth else depth
    if (x.depth == 0) { ret: Set(), floor: x.no + 1, depth: dep }
    else
      val r1 = if (x.clear) ret.filter(q => q.no > x.no).union(Set(x)) else ret.union(Set(x))
      val f1 = if (x.clear and x.no > floor) x.no else floor
      val kept = r1.filter(q => r1.filter(r => r.no > q.no).size() < dep)
      { ret: kept, floor: if (kept != r1) minNo(kept, x.no) else f1, depth: dep }

  // A new key at the source (R-CH-5): generation up, mark cleared, window
  // empty, configured readers to be granted.
  pure def newKey(n: Node): Node =
    { ...n, sch: { ...n.sch, kg: n.sch.kg + 1, key: true, mark: false, ret: Set(), depth: 0, todo: n.sch.cfg } }
  pure def needKey(n: Node): bool = not(n.sch.key) or n.sch.mark
  // `rn`: the nonce of the request it answers, 0 unprompted (R-CH-16).
  pure def grantFor(d: str, n: Node, k: Key, rn: int): Grant =
    { src: keyOf(d, n), g: n.gen, v: n.rv, cpNo: n.cp.no, kg: n.sch.kg, kid: 1, floor: sFloor(n.sch), rdr: k, ep: claimEp(n, k), rn: rn }
  // The grant to reader key k on link p, followed by the retained
  // publications (R-CH-11); a missing claim is asked for (R-CH-16).
  pure def grantOn(d: str, n: Node, p: str, k: Key, rn: int): Set[Frame] =
    if (claimEp(n, k) == 0) sendTo(d, n, p, { ...msg("Get"), x: 4, key: k })
    else sendTo(d, n, p, { ...msg("KeyGrant"), g: n.gen, no: n.cp.no, gr: grantFor(d, n, k, rn) })
      .union(n.sch.ret.map(x => { src: d, dst: p, m: { ...msg("Publication"), g: n.gen, no: n.cp.no, pub: x } }).filter(f => n.links.get(p).keyed))
  // Grants of a new key to the configured readers on their own links; those
  // sent leave the persisted list (R-CH-5).
  pure def grantTodo(d: str, n: Node): Out =
    val ks = readerKeys(n).filter(k => n.sch.todo.contains(k.dev) and claimEp(n, k) > 0
                                       and sendFor(d, n, k.dev, msg("KeyGrant")) != Set())
    val n2 = { ...n, sch: { ...n.sch, todo: n.sch.todo.exclude(ks.map(k => k.dev)) } }
    out(n2, ks.fold(Set(), (acc, k) => acc.union(
      sendFor(d, n, k.dev, { ...msg("KeyGrant"), g: n.gen, no: n.cp.no, gr: grantFor(d, n, k, 0) }))))

  // The pair carried by a grant, a publication, a call or a join request
  // (R-MEM-6): a smaller own pair asks for the checkpoint and drops; a
  // larger one sends the checkpoint, and the record for a lower generation.
  pure def pairLow(n: Node, g: int, no: int): bool = lexGt(g, no, n.gen, n.cp.no)
  pure def pairHigh(d: str, n: Node, p: str, g: int, no: int): Set[Frame] =
    (if (lexGt(n.gen, n.cp.no, g, no) and n.cp.no > 0) sendTo(d, n, p, { ...msg("Checkpoint"), cp: n.cp }) else Set())
      .union(if (g < n.gen and n.rv > 0) sendTo(d, n, p, { ...msg("RootChange"), rc: rcOf(n) }) else Set())

  // The pending key request of channel c (R-CH-16).
  pure def keyReq(d: str, n: Node, c: str): Msg =
    { ...msg("KeyRequest"), kr: { rdr: keyOf(d, n), g: n.gen, v: n.rv, src: c, ep: n.ep, rn: n.rch.get(c).pend } }
  // A key request for channel c (R-CH-16): the pending one again, or a new
  // one with a fresh nonce; it stays pending until a grant with its nonce
  // arrives.
  pure def askKey(d: str, n: Node, c: str): Out =
    val rc = n.rch.get(c)
    val rc2 = if (rc.pend != 0) rc else { ...rc, pend: rc.cnt + 1, cnt: rc.cnt + 1 }
    val n2 = { ...n, rch: n.rch.set(c, rc2) }
    out(n2, sendFor(d, n2, c, keyReq(d, n2, c)))
  pure def askKeys(d: str, n: Node, cs: Set[str]): Out =
    cs.fold(drop(n), (o, c) => { val o2 = askKey(d, o.n, c) { ...o2, f: o.f.union(o2.f) } })
  pure def srcOkAt(n: Node, c: str): bool = n.cache.exists(x => x.key.dev == c and srcValid(n, x.key))
  // The pending key requests, and new ones for the channels without a key,
  // whose source is valid (R-CH-16).
  pure def pendingReqs(d: str, n: Node): Out =
    askKeys(d, n, n.subs.filter(c => (n.rch.get(c).pend != 0 or not(n.rch.get(c).has)) and srcOkAt(n, c) and hasRight(d, n, READ)))
  // The reader's own passport under its checkpoint (R-CH-13, R-CH-16):
  // without the read right it erases, in the same event, every channel key,
  // what it retains and its pending request; with it, a new version of its
  // own passport, or the right regained, sends the key request anew for
  // every subscribed channel, keeping the key it holds until the answer.
  pure def ownRead(d: str, before: Node, n: Node): Out =
    if (not(hasRight(d, n, READ)))
      drop({ ...n, rch: n.rch.keys().mapBy(c => { ...n.rch.get(c), has: false, ret: Set(), pend: 0 }) })
    else if (n.own != before.own or not(hasRight(d, before, READ)))
      askKeys(d, n, n.subs.filter(c => srcOkAt(n, c)))
    else drop(n)

  // Row KeyRequest (R-CH-16): the source answers its reader.
  pure def onKeyRequest(d: str, n: Node, p: str, r: KReq): Out =
    if (not(CHSRC.contains(d)) or r.src != d or r.g != n.gen or r.v != n.rv or not(readerKey(n, r.rdr))) drop(n)
    else if (claimEp(n, r.rdr) < r.ep) out(n, sendTo(d, n, p, { ...msg("Get"), x: 4, key: r.rdr }))
    else if (claimEp(n, r.rdr) > r.ep) drop(n)
    else if (needKey(n) and n.sch.kg >= MAX_KG) drop(n)
    else
      val fresh = needKey(n)
      val n1 = if (fresh) newKey(n) else n
      val o = grantTodo(d, n1)
      { ...out(o.n, o.f.union(grantOn(d, o.n, p, r.rdr, r.rn))), tags: if (fresh) Set("newKey") else Set() }

  // Row KeyGrant (R-CH-2, R-CH-7, R-CH-9, R-CH-13, R-CH-17, R-MEM-19).
  pure def onGrant(d: str, n: Node, p: str, m: Msg): Out =
    val g = m.gr
    val c = g.src.dev
    if (pairLow(n, m.g, m.no)) out(n, sendTo(d, n, p, { ...msg("Get"), x: 2 }))
    else
      val hi = pairHigh(d, n, p, m.g, m.no)
      val rc = n.rch.get(c)
      if (not(n.subs.contains(c)) or g.g != n.gen or g.v != n.rv or not(srcValid(n, g.src))
          or g.rdr != keyOf(d, n) or not(hasRight(d, n, READ)) or g.kg < rc.kg) out(n, hi)
      else if (g.kg == rc.last.kg and g.kid != rc.last.kid and MUTANT != "no_stop")
        val o = stopKey(d, n, { key: g.src, gen: g.g, v: g.v })
        { ...o, f: o.f.union(hi) }
      // sealed to an epoch it erased: the request brings the key (R-CH-16)
      else if (not(ownEpoch(n, g.ep))) { val o = askKey(d, n, c) { ...o, f: o.f.union(hi) } }
      // a grant below the generation that made the key invalid gives no
      // valid key; only one with the nonce of the pending request answers
      // it (R-CH-9, R-CH-16)
      else
        val ok = g.kg >= rc.needGen
        val answers = g.rn != 0 and g.rn == rc.pend and ok
        val newer = ok and (g.kg > rc.kg or not(rc.has))
        val fl = if (g.floor > rc.floor) g.floor else rc.floor
        val keep = if (g.kg > rc.kg) Set() else rc.ret
        val rc2 = { ...rc, kg: g.kg, kid: g.kid, has: ok, floor: fl, ret: keep.filter(x => x.no >= fl), last: g,
                    pend: if (answers) 0 else rc.pend }
        { ...out({ ...n, rch: n.rch.set(c, rc2) }, hi), tags: if (newer) Set("keyTaken") else Set() }

  // Row Publication (R-CH-9, R-CH-10, R-CH-13, R-MEM-19).
  pure def onPub(d: str, n: Node, p: str, m: Msg): Out =
    val x = m.pub
    val c = x.src.dev
    if (pairLow(n, m.g, m.no)) out(n, sendTo(d, n, p, { ...msg("Get"), x: 2 }))
    else
      val hi = pairHigh(d, n, p, m.g, m.no)
      val rc = n.rch.get(c)
      if (not(n.subs.contains(c)) or x.g != n.gen or x.v != n.rv or not(srcValid(n, x.src) or MUTANT == "accept_revoked")
          or not(hasRight(d, n, READ))) out(n, hi)
      // a higher key generation: the key held is no longer valid, and the
      // generation is kept (R-CH-9, R-CH-16)
      else if (x.kg > rc.kg)
        val n1 = { ...n, rch: n.rch.set(c, { ...rc, has: false, needGen: if (x.kg > rc.needGen) x.kg else rc.needGen }) }
        val o = askKey(d, n1, c)
        { ...o, f: o.f.union(hi) }
      else if (not(rc.has) or x.kg != rc.kg or x.kid != rc.kid or (x.no < rc.floor and MUTANT != "no_window")) out(n, hi)
      else if (rc.ret.exists(q => q.no == x.no and q != x) and MUTANT != "no_stop")
        val o = stopKey(d, n, { key: x.src, gen: x.g, v: x.v })
        { ...o, f: o.f.union(hi) }
      else if (rc.ret.contains(x) or (x.no <= rc.hi and x.depth == 0)) out(n, hi)
      else
        val w = window(rc.ret, rc.floor, rc.hi, rc.depth, x)
        val rc2 = { ...rc, ret: w.ret, floor: w.floor, depth: w.depth, hi: if (x.no > rc.hi) x.no else rc.hi }
        // a stream is opened only at depth 1 or more (R-STR-8, R-STR-12)
        val n2 = { ...n, rch: n.rch.set(c, rc2), opens: if (x.sk == 1) n.opens.union(Set(x)) else n.opens }
        // an opening at depth 0 is malformed (R-STR-8, B.8 field 11)
        if (x.sk != 0 and x.depth == 0) out(n, hi) else
        { ...out(n2, hi), dl: Set({ rdr: keyOf(d, n), g: n.gen, src: x.src, no: x.no, body: x.body }),
          tags: Set("delivered") }

  // An opening publication (R-STR-8, R-STR-12, B.8 field 11): a live or
  // stored stream only at depth 1 or more; a stored one complete with
  // MAX_CH chunks.
  pure def openStream(d: str, n: Node, sk: int, depth: int): Out =
    if (depth == 0) { ...drop(n), tags: Set("streamRefused") }
    else
      val o = publishWith(d, n, depth, false, sk, if (sk == 2) MAX_CH else 0)
      if (sk == 1 and o.tags.contains("published")) { ...o, n: { ...o.n, slv: o.n.slv.union(Set({ no: o.n.sch.no, sent: 0, kg: o.n.sch.kg })) } }
      else o
  pure def publish(d: str, n: Node, depth: int, clear: bool): Out = publishWith(d, n, depth, clear, 0, 0)

  // A publication of the source (R-CH-5, R-CH-8, R-CH-10): a marked channel
  // or one without a key gets a new key first.
  pure def publishWith(d: str, n: Node, depth: int, clear: bool, sk: int, cnt: int): Out =
    if (not(CHSRC.contains(d)) or n.sch.no >= MAX_NO or (needKey(n) and n.sch.kg >= MAX_KG)) { ...drop(n), tags: Set("pubRefused") }
    else
      val fresh = needKey(n)
      val n1 = if (fresh) newKey(n) else n
      val x = { src: keyOf(d, n1), g: n1.gen, v: n1.rv, cpNo: n1.cp.no, kg: n1.sch.kg, kid: 1, no: n1.sch.no + 1, depth: depth, clear: clear, body: 1, sk: sk, cnt: cnt }
      val w = window(n1.sch.ret, 0, n1.sch.no, n1.sch.depth, x)
      val n2 = { ...n1, sch: { ...n1.sch, no: x.no, ret: w.ret, depth: w.depth } }
      val o = grantTodo(d, n2)
      { ...out(o.n, o.f.union(sendDone(d, o.n, { ...msg("Publication"), g: n2.gen, no: n2.cp.no, pub: x }))),
        tags: Set("published").union(if (fresh) Set("newKey") else Set()) }

  // A checkpoint changes the channels (R-CH-5, R-CH-13): the source marks its
  // channel when a reader key leaves; a reader erases what it holds of a
  // source no longer valid and asks anew for one valid again.
  // Rule 7: on a new checkpoint a node erases keys and data, and marks its
  // channel, only for a key whose entry is revoked or lost the right
  // concerned; a passport waiting for its new version (rule 8) erases
  // nothing.
  pure def okKey(n: Node, k: Key, bit: int): bool =
    not(n.stopped.contains(k)) and n.cache.union(Set(n.own)).exists(q =>
      val e = entryOf(n.cp, q.no)
      q.key == k and q.gen == n.cp.gen and e.st == 1 and has(e.rights, bit))
  // The same without a right.
  pure def okKeyAny(n: Node, k: Key): bool =
    not(n.stopped.contains(k)) and n.cache.union(Set(n.own)).exists(q =>
      val e = entryOf(n.cp, q.no)
      q.key == k and q.gen == n.cp.gen and e.st == 1)
  pure def chanOnCp(d: str, before: Node, n: Node): Out =
    val leaves = readerKeys(before).exists(k => not(okKey(n, k, READ)))
    val n1 = if (n.sch.key and leaves and MUTANT != "no_mark") { ...n, sch: { ...n.sch, mark: true } } else n
    val gone = n1.subs.filter(c => not(n1.cache.union(Set(n1.own)).exists(x => x.key.dev == c and okKey(n1, x.key, PUBLISH))))
    val n2 = { ...n1, rch: n1.rch.keys().mapBy(c => if (gone.contains(c)) { ...n1.rch.get(c), has: false, ret: Set() } else n1.rch.get(c)) }
    val back = n2.subs.filter(c => gone.contains(c) == false and not(n2.rch.get(c).has)
      and not(before.cache.union(Set(before.own)).exists(x => x.key.dev == c and srcValid(before, x.key))))
    askKeys(d, n2, back)

  // ------------------------------------------------------------------ calls
  // The owner names the commanders of a target in its passport (R-CALL-7).
  pure def cmdFor(dev: str, v: int): Set[str] = if (CALLT.contains(dev) and v == 1) CMDRS else Set()
  // The right of a call under the target's own passport (R-CALL-4): the
  // root key has every right; otherwise a named commander, with the device
  // key for an automatic action and the presence key for a confirmation one.
  pure def callRight(n: Node, c: Call): bool =
    if (c.sk == "root") c.cmdr.dev == n.rk.dev
    else n.own.cmd.contains(c.cmdr.dev) and
      (if (c.act == 1) c.sk == "dev" else c.sk == "pres" and passportOf(n, c.cmdr).exists(x => x.pres))
  // The signature verifies (symbolically): a valid key of the generation's
  // suite, the presence key only where the passport has one, the root key
  // only on the root device.
  pure def callSigOk(n: Node, c: Call): bool =
    validKey(n, c.cmdr) and c.cmdr.s == n.rk.s
      and (if (c.sk == "pres") passportOf(n, c.cmdr).exists(x => x.pres) else if (c.sk == "root") c.cmdr.dev == n.rk.dev else true)
  // A target creates slots only for named commanders and the root device (R-CALL-7).
  pure def mayCommand(n: Node, k: Key): bool = validKey(n, k) and (n.own.cmd.contains(k.dev) or k.dev == n.rk.dev)
  pure def nonceMsg(k: Key, t: str, v: int): Msg = { ...msg("Nonce"), call: { ...NOCALL, cmdr: k, tgt: t }, x: v }

  // The answer to a nonce request (R-CALL-7): the slot, created if needed.
  pure def nonceAnswer(d: str, n: Node, p: str, k: Key): Out =
    if (not(CALLT.contains(d)) or not(mayCommand(n, k))) drop(n)
    else if (n.slots.get(k.dev) != 0 and n.slotKey.get(k.dev) == k) out(n, sendTo(d, n, p, nonceMsg(k, d, n.slots.get(k.dev))))
    else if (n.nc >= MAX_N) drop(n)
    else
      // a slot of an earlier key of the device does not carry over (K7)
      val n2 = { ...n, nc: n.nc + 1, slots: n.slots.set(k.dev, n.nc + 1), slotKey: n.slotKey.set(k.dev, k) }
      out(n2, sendTo(d, n2, p, nonceMsg(k, d, n.nc + 1)))

  // Row Call at the target (R-CALL-5, R-CALL-6, R-CALL-13): nonce, epoch,
  // signature, then a fresh slot, the right, and execution at most once.
  pure def onCall(d: str, n: Node, p: str, m: Msg): Out =
    val c = m.call
    if (not(CALLT.contains(d)) or c.tgt != d) drop(n)
    else if (pairLow(n, m.g, m.no)) out(n, sendTo(d, n, p, { ...msg("Get"), x: 2 }))
    else
      val hi = pairHigh(d, n, p, m.g, m.no)
      val slot = if (n.slotKey.get(c.cmdr.dev) == c.cmdr) n.slots.get(c.cmdr.dev) else 0
      if (c.g != n.gen or c.v != n.rv) out(n, hi)
      else if (slot == 0) { ...nonceAnswer(d, n, p, c.cmdr), f: nonceAnswer(d, n, p, c.cmdr).f.union(hi) }
      else if (c.nonce != slot and MUTANT != "no_nonce") out(n, hi.union(sendTo(d, n, p, { ...msg("Refusal"), call: c, x: 2, no: slot })))
      else if (not(ownEpoch(n, c.ep))) out(n, hi.union(sendTo(d, n, p, { ...msg("Refusal"), call: c, x: 1, cl: ownClaim(d, n) })))
      else if (not(callSigOk(n, c)) or n.nc >= MAX_N) out(n, hi)
      else
        val n2 = if (MUTANT == "keep_slot") n else { ...n, nc: n.nc + 1, slots: n.slots.set(c.cmdr.dev, n.nc + 1), slotKey: n.slotKey.set(c.cmdr.dev, c.cmdr) }
        // right, then streams carried, then a free stream place (R-CALL-5)
        val code = if (not(callRight(n2, c)) and MUTANT != "no_right") 1
                   else if (c.sreq and not(withStreams(n2, p))) 3
                   else if (c.sreq and n2.cs != Set()) 2
                   else 0
        val n3 = if (code == 0 and c.sreq) { ...n2, cs: n2.cs.union(Set(openCS(c, 2))) } else n2
        { ...out(n3, hi.union(sendTo(d, n3, p, { ...msg("Reply"), call: c, x: code, no: n3.slots.get(c.cmdr.dev) }))),
          tags: if (code == 0) Set("executed") else Set("refusedByTarget") }

  // The target's passport, if the commander holds it.
  pure def tgtPp(n: Node, t: str): Set[Pp] = n.cache.filter(x => x.key.dev == t and validKey(n, x.key))
  pure def sendCall(d: str, n: Node, c: Call): Set[Frame] = sendFor(d, n, c.tgt, { ...msg("Call"), call: c, g: n.gen, no: n.cp.no })

  // Invoke an action (R-CALL-4, R-CALL-8): one call in flight per target;
  // the signing key is chosen from the target's passport.
  // `sm` asks for a stream: 0 none, 1 both directions ordered, 2 ordered
  // from the commander and lossy from the target (R-CALL-3, R-STR-3).
  pure def invoke(d: str, n: Node, t: str, act: int, idem: bool, sm: int): Out =
    val tp = tgtPp(n, t)
    val named = tp.exists(x => x.cmd.contains(d))
    val sk = if (named and act == 1) "dev" else if (named and n.own.pres) "pres" else if (isRootDev(d, n)) "root" else ""
    // a stream needs a place and a path that carries streams (R-STR-6, R-STR-7)
    // places: the open streams and the calls in flight awaiting a reply
    // that opens one (R-STR-6)
    val used = n.cs.size() + CALLT.filter(u => n.fl.get(u).call.act != 0 and n.fl.get(u).call.sreq).size()
    val noStream = sm != 0 and (used >= 1 or streamFor(d, n, t, msg("CallChunk")) == Set())
    if (not(CALLT.contains(t)) or t == d or n.fl.get(t).call.act != 0 or tp == Set() or sk == "" or noStream) { ...drop(n), tags: Set("callRefused") }
    else
      val tk = tp.fold(NOKEY, (a, x) => x.key)
      val c0 = { cmdr: keyOf(d, n), tgt: t, nonce: 0, g: n.gen, v: n.rv, cpNo: n.cp.no, ep: claimEp(n, tk), act: act, sk: sk, body: 1,
                 sreq: sm != 0, som: sm != 0, sot: sm == 1 }
      if (c0.ep == 0) out({ ...n, fl: n.fl.set(t, { ...NOFL, call: c0, tk: tk, idem: idem }) }, sendDone(d, n, { ...msg("Get"), x: 4, key: tk }))
      // a nonce held for an earlier key of the target does not carry over (K7)
      else if (n.held.get(t) != 0 and n.heldKey.get(t) == tk)
        val c = { ...c0, nonce: n.held.get(t) }
        out({ ...n, held: n.held.set(t, 0), fl: n.fl.set(t, { ...NOFL, call: c, tk: tk, sent: Set(c), idem: idem }) }, sendCall(d, n, c))
      else out({ ...n, held: n.held.set(t, 0), fl: n.fl.set(t, { ...NOFL, call: c0, tk: tk, idem: idem }) }, sendFor(d, n, t, { ...msg("NonceRequest"), call: c0 }))

  // A call that waited for the target's sealing key claim continues (R-CALL-8).
  pure def callsResume(d: str, n: Node): Out =
    val ts = n.fl.keys().filter(t => n.fl.get(t).call.act != 0 and n.fl.get(t).call.ep == 0 and claimEp(n, n.fl.get(t).tk) > 0)
    val n2 = { ...n, fl: n.fl.keys().mapBy(t => if (ts.contains(t)) { ...n.fl.get(t), call: { ...n.fl.get(t).call, ep: claimEp(n, n.fl.get(t).tk) } } else n.fl.get(t)) }
    out(n2, ts.fold(Set(), (acc, t) => acc.union(sendFor(d, n2, t, { ...msg("NonceRequest"), call: n2.fl.get(t).call }))))

  // Row Nonce at the commander (R-CALL-8).
  pure def onNonce(d: str, n: Node, m: Msg): Out =
    val t = m.call.tgt
    if (not(CALLT.contains(t)) or m.call.cmdr != keyOf(d, n) or m.x == 0) drop(n)
    else
      val f = n.fl.get(t)
      // a commander with no call in flight to the target drops it (K3)
      if (f.call.act != 0 and f.call.nonce == 0 and claimEp(n, f.tk) > 0)
        val c = { ...f.call, nonce: m.x, ep: claimEp(n, f.tk) }
        out({ ...n, fl: n.fl.set(t, { ...f, call: c, sent: f.sent.union(Set(c)) }) }, sendCall(d, n, c))
      else drop(n)

  // Row Reply (R-CALL-9, R-CALL-10, R-CALL-13): for any body of the call in
  // flight (a retry does not hide the reply to an earlier body), only from
  // the target key the call is to.
  pure def onReply(d: str, n: Node, m: Msg): Out =
    val t = m.call.tgt
    val f = if (CALLT.contains(t)) n.fl.get(t) else NOFL
    if (not(CALLT.contains(t)) or f.call.act == 0 or not(f.sent.contains(m.call)) or m.call.nonce == 0 or not(validKey(n, f.tk))) drop(n)
    else
      val n2 = { ...n, fl: n.fl.set(t, NOFL), held: n.held.set(t, m.no), heldKey: n.heldKey.set(t, f.tk) }
      // a reply that opens a stream while no path to the target carries
      // streams delivers the result and opens no stream (R-STR-7)
      val carried = streamFor(d, n, t, msg("CallChunk")) != Set()
      { ...drop(if (m.x == 0 and m.call.sreq and carried) { ...n2, cs: n2.cs.union(Set(openCS(m.call, 1))) } else n2),
        tags: Set("replied").union(if (m.x == 0 and m.call.sreq and not(carried)) Set("replyNoStreams") else Set()) }

  // Row Refusal (R-CALL-13, B.6: code 1 stale key epoch, 2 nonce mismatch):
  // a hint about the current body of the call in flight; one automatic
  // retry per kind, only of an automatic call signed with the device key
  // (a root or presence key call is never repeated, R-CORE-2): after a
  // mismatch only when idempotent, after a stale epoch with the same nonce
  // when the claim is not below the epoch known and above the one sealed to.
  pure def onRefusal(d: str, n: Node, m: Msg): Out =
    val t = m.call.tgt
    val f = if (CALLT.contains(t)) n.fl.get(t) else NOFL
    val auto = f.call.act == 1 and f.call.sk == "dev"
    if (not(CALLT.contains(t)) or f.call.act == 0 or f.call != m.call or m.call.nonce == 0) drop(n)
    else if (m.x == 2 and f.idem and not(f.rM) and auto and m.no != 0)
      val c = { ...f.call, nonce: m.no }
      out({ ...n, fl: n.fl.set(t, { ...f, call: c, sent: f.sent.union(Set(c)), rM: true }) }, sendCall(d, n, c))
    else if (m.x == 1 and m.cl.key == f.tk and validKey(n, m.cl.key) and m.cl.gen == n.gen and m.cl.v == n.rv
             and m.cl.ep >= claimEp(n, m.cl.key) and m.cl.ep > f.call.ep)
      val n2 = { ...n, claims: n.claims.filter(k => k.key != m.cl.key).union(Set(m.cl)) }
      if (not(f.rE) and auto or MUTANT == "retry_conf" and not(f.rE))
        val c = { ...f.call, ep: m.cl.ep }
        out({ ...n2, fl: n2.fl.set(t, { ...f, call: c, sent: f.sent.union(Set(c)), rE: true }) }, sendCall(d, n2, c))
      else drop(n2)
    else drop(n)

  // "Reset nonces" (R-CALL-8): slots erased; calls in flight since the
  // previous event end, the outcome unknown if sent; idle held nonces go.
  pure def callsOnReset(n: Node): Out =
    val ended = n.fl.keys().filter(t => n.fl.get(t).call.act != 0 and n.fl.get(t).age >= 1)
    val n2 = { ...n, slots: n.slots.keys().mapBy(c => 0),
               // idle call streams close (R-STR-5)
               cs: n.cs.filter(c => c.busy).map(c => { ...c, busy: false }),
               fl: n.fl.keys().mapBy(t => if (ended.contains(t)) NOFL else if (n.fl.get(t).call.act != 0) { ...n.fl.get(t), age: 1 } else NOFL),
               held: n.held.keys().mapBy(t => if (n.fl.get(t).call.act != 0 and not(ended.contains(t))) n.held.get(t) else 0) }
    { ...drop(n2), tags: if (ended.exists(t => n.fl.get(t).call.nonce != 0)) Set("outcomeUnknown") else Set() }

  // A checkpoint ends calls to target keys no longer valid (a new instance
  // of the target is a new device: nothing carries over, R-KEY-1, R-MEM-19),
  // drops nonces held for them, and erases the slots of commander keys that
  // stopped being valid or commanders (R-CALL-7, R-CALL-8).
  pure def callsOnCp(n: Node): Node =
    { ...n, fl: n.fl.keys().mapBy(t => if (n.fl.get(t).call.act == 0 or okKeyAny(n, n.fl.get(t).tk)) n.fl.get(t) else NOFL),
            held: n.held.keys().mapBy(t => if (okKeyAny(n, n.heldKey.get(t))) n.held.get(t) else 0),
            cs: n.cs.filter(c => n.cache.exists(x => x.key.dev == c.peer and okKeyAny(n, x.key))),
            slots: n.slots.keys().mapBy(c => if (okKeyAny(n, n.slotKey.get(c)) and (n.own.cmd.contains(c) or c == n.rk.dev)) n.slots.get(c) else 0) }

  // ----------------------------------------------------------------- relays
  // A relay is a member whose passport carries the relay right (R-REL-1).
  pure def isRelay(d: str, n: Node): bool = hasRight(d, n, RELAY)
  pure def relayPeer(n: Node, p: str): bool =
    n.cache.exists(x => x.key.dev == p and validKey(n, x.key) and has(rightsIn(n.cp, x), RELAY))
  // A frame meant for device t goes to t, or to the relays among the peers
  // whose hello is complete (R-REL-8).
  pure def sendFor(d: str, n: Node, t: str, m: Msg): Set[Frame] =
    if (n.links.get(t).done) Set({ src: d, dst: t, m: m })
    else ALL.exclude(Set(d, t)).filter(p => n.links.get(p).done and relayPeer(n, p)).map(p => { src: d, dst: p, m: m })

  // The units a relay stores for member m (R-REL-4, B.10 rule 2): one per
  // object; a retained stored publication counts with its chunks (two units).
  pure def pubUnits(x: Pub): int = if (x.sk == 2) 2 else 1
  pure def usage(n: Node, m: str): int =
    n.rg.filter(g => g.src.dev == m).size() + (if (n.rw.keys().contains(m)) n.rw.get(m).ret.fold(0, (a, x) => a + pubUnits(x)) else 0)
      + n.rq.filter(r => r.rdr.dev == m).size() + n.rj.filter(j => j.acc.dev == m).size()
  pure def usageAll(n: Node): int = ALL.fold(0, (a, m) => a + usage(n, m))
  // Evict one object of member m, in the order of R-REL-4; `joinOnly` for
  // a join request (R-JOIN-7).
  pure def evictOne(n: Node, m: str, joinOnly: bool): Node =
    val pubs = if (n.rw.keys().contains(m)) n.rw.get(m).ret else Set()
    if (not(joinOnly) and pubs != Set())
      val old = pubs.fold(NOPUB, (a, x) => if (a.no == 0 or x.no < a.no) x else a)
      val w = n.rw.get(m)
      // a stored publication goes with its chunks (R-REL-4)
      { ...n, rw: n.rw.set(m, { ...w, ret: w.ret.exclude(Set(old)), floor: old.no + 1 }),
              rck: n.rck.filter(k => k.src != old.src or k.no != old.no) }
    else if (n.rj.exists(j => j.acc.dev == m))
      { ...n, rj: n.rj.exclude(Set(n.rj.filter(j => j.acc.dev == m).fold(NOJR, (a, j) => j))) }
    else if (not(joinOnly) and n.rq.exists(r => r.rdr.dev == m))
      { ...n, rq: n.rq.exclude(Set(n.rq.filter(r => r.rdr.dev == m).fold(NOKR, (a, r) => r))) }
    else if (not(joinOnly) and n.rg.exists(g => g.src.dev == m))
      { ...n, rg: n.rg.exclude(Set(n.rg.filter(g => g.src.dev == m).fold(NOGR, (a, g) => g))) }
    else n
  // Room for one more object of member m (R-REL-4): first its own quota,
  // then the bus quota by evicting from the member above the average.
  // Returns the node and whether the object is refused; `bad` names a
  // broken fair share.
  type Room = { n: Node, ok: bool, bad: Set[str] }
  pure def room(n: Node, m: str, joinOnly: bool): Room = roomFor(n, m, joinOnly, 1)
  // Room for `u` more units of member m.
  pure def roomFor(n: Node, m: str, joinOnly: bool, u: int): Room =
    val n0 = if (usage(n, m) + u > QM) evictOne(n, m, joinOnly) else n
    val n1 = if (usage(n0, m) + u > QM) evictOne(n0, m, joinOnly) else n0
    if (usage(n1, m) + u > QM) { n: n, ok: false, bad: Set() }
    else if (usageAll(n1) + u <= QB) { n: n1, ok: true, bad: Set() }
    else
      val users = ALL.filter(x => usage(n1, x) > 0 or x == m)
      val top = users.fold("", (a, x) => if (a == "" or usage(n1, x) + (if (x == m) u else 0) > usage(n1, a) + (if (a == m) u else 0)) x else a)
      val topUse = usage(n1, top) + (if (top == m) u else 0)
      // the member above the average loses an object, never the incoming one
      if (top == m or topUse * users.size() <= usageAll(n1) + u) { n: n, ok: false, bad: Set() }
      else
        val n2 = evictOne(n1, top, false)
        // fair share: a member at or below its equal share loses nothing (R-REL-4)
        { n: n2, ok: usage(n2, top) < usage(n1, top) and usageAll(n2) + u <= QB,
          bad: if (usage(n1, top) * users.size() <= QB) Set("fairShare") else Set() }

  pure def refusal(d: str, n: Node, p: str, code: int): Set[Frame] = sendTo(d, n, p, { ...msg("RelayRefusal"), x: code })

  // A relay serves a reader: the grant it holds for it and the retained
  // publications, only where it holds a grant for that reader (R-REL-3,
  // R-REL-5).
  pure def relayServe(d: str, n: Node, rd: Key): Set[Frame] =
    n.rg.filter(g => g.rdr == rd).fold(Set(), (acc, g) =>
      acc.union(sendTo(d, n, rd.dev, { ...msg("KeyGrant"), g: n.gen, no: n.cp.no, gr: g }))
         .union(n.rw.get(g.src.dev).ret.filter(x => x.kg == g.kg and x.kid == g.kid and (x.sk != 2 or allChunks(n, x) or MUTANT == "serve_partial"))
           .map(x => { src: d, dst: rd.dev, m: { ...msg("Publication"), g: n.gen, no: n.cp.no, pub: x } }).filter(f => n.links.get(rd.dev).keyed)))

  // A relay takes a grant from the link of its source (R-REL-2, R-REL-3).
  // A grant below the highest key generation the relay has seen for the
  // channel is dropped, for any reader: a reader that was not granted the
  // new key is served nothing more (R-REL-3). A key request the grant
  // answers (its nonce) is deleted (R-REL-3, R-CH-16).
  pure def relayGrant(d: str, n: Node, p: str, g: Grant): Out =
    val held = n.rg.filter(x => x.src == g.src and x.rdr == g.rdr)
    val seen = if (n.rw.keys().contains(g.src.dev)) n.rw.get(g.src.dev).kg else 0
    if (p != g.src.dev or not(srcValid(n, g.src)) or g.g != n.gen or g.v != n.rv or not(readerKeyAny(n, g.rdr))) drop(n)
    else if (g.kg < seen) drop(n)
    else if (n.rg.exists(x => x.src == g.src and x.kg == g.kg and x.kid != g.kid) and MUTANT != "no_stop")
      stopKey(d, n, { key: g.src, gen: g.g, v: g.v })
    else if (held.exists(x => x.kg > g.kg or (x.kg == g.kg and x.floor > g.floor)) or held.contains(g)) drop(n)
    else
      val n0 = { ...n, rg: n.rg.exclude(held)
                   // a higher generation removes the lower grants of the other readers
                   .filter(x => x.src != g.src or x.kg >= g.kg),
                 rq: n.rq.filter(r => not(g.rn != 0 and r.rdr == g.rdr and r.src == g.src.dev and r.rn == g.rn)) }
      val rm = room(n0, g.src.dev, false)
      if (not(rm.ok)) { ...out(n, refusal(d, n, p, 1)), bad: rm.bad }
      else
        val w = n.rw.get(g.src.dev)
        val fl = if (g.floor > w.floor) g.floor else w.floor
        val n2 = { ...rm.n, rg: rm.n.rg.union(Set(g)),
                   rw: rm.n.rw.set(g.src.dev, { ...rm.n.rw.get(g.src.dev), floor: fl, kg: if (g.kg > seen) g.kg else seen,
                         ret: rm.n.rw.get(g.src.dev).ret.filter(x => x.no >= fl and x.kg >= g.kg) }) }
        { ...out(n2, relayServe(d, n2, g.rdr)), bad: rm.bad, tags: Set("relayStored") }
  // A reader key of the channel at the relay: a valid member with the read right.
  pure def readerKeyAny(n: Node, k: Key): bool = validKey(n, k) and passportOf(n, k).exists(x => has(rightsIn(n.cp, x), READ))

  // A relay takes a publication from the link of its source and retains it
  // by depth (R-REL-2, R-REL-3, R-CH-12); it forwards it to the connected
  // readers it holds grants for.
  pure def relayPub(d: str, n: Node, p: str, x: Pub): Out =
    val c = x.src.dev
    val w = if (n.rw.keys().contains(c)) n.rw.get(c) else NORCH
    val readers = n.rg.filter(g => g.src == x.src and g.kg == x.kg and g.kid == x.kid).map(g => g.rdr.dev)
    val fwd = readers.filter(q => n.links.get(q).done).map(q => { src: d, dst: q, m: { ...msg("Publication"), g: n.gen, no: n.cp.no, pub: x } })
    if (p != c or not(CHSRC.contains(c)) or not(srcValid(n, x.src)) or x.g != n.gen or x.v != n.rv or x.no < w.floor) drop(n)
    // only a publication of the highest key generation granted for the
    // channel is kept (R-CH-9 at the relay, R-REL-3)
    else if (x.kg != w.kg) out(n, fwd)
    else if (w.ret.exists(q => q.no == x.no and q != x) and MUTANT != "no_stop") stopKey(d, n, { key: x.src, gen: x.g, v: x.v })
    else if (w.ret.contains(x) or (x.no <= w.hi and x.depth == 0)) drop(n)
    else if (x.depth == 0) { ...out({ ...n, rw: n.rw.set(c, { ...w, hi: if (x.no > w.hi) x.no else w.hi, floor: x.no + 1, ret: Set() }) }, fwd) }
    // a stored stream needs a link to the source that carries streams (R-STR-12)
    else if (x.sk == 2 and not(withStreams(n, p))) out(n, fwd)
    else
      val rm = roomFor(n, c, false, pubUnits(x))
      if (not(rm.ok)) { ...out(n, refusal(d, n, p, 1).union(fwd)), bad: rm.bad }
      else
        val w1 = rm.n.rw.get(c)
        val win = window(w1.ret, w1.floor, w1.hi, w1.depth, x)
        val n2 = { ...rm.n, rw: rm.n.rw.set(c, { ...w1, ret: win.ret, floor: win.floor, depth: win.depth, hi: if (x.no > w1.hi) x.no else w1.hi }) }
        val gets = if (x.sk == 2) chunkNos(x.cnt).map(k => { src: d, dst: p, m: { ...msg("ChunkGet"), ch: { ...NOCH, src: x.src, sno: x.no, no: k } } }) else Set()
        { ...out(n2, fwd.filter(f => x.sk != 2).union(gets)), bad: rm.bad, tags: Set("relayStored") }

  // A relay keeps one key request per (reader, source), forwards it to the
  // source when connected, and serves the reader what it holds (R-CH-16).
  pure def relayKeyReq(d: str, n: Node, p: str, r: KReq): Out =
    if (p != r.rdr.dev or r.g != n.gen or r.v != n.rv or not(readerKeyAny(n, r.rdr))) drop(n)
    else
      val n0 = { ...n, rq: n.rq.filter(x => x.rdr != r.rdr or x.src != r.src) }
      val rm = room(n0, r.rdr.dev, false)
      val n2 = if (rm.ok) { ...rm.n, rq: rm.n.rq.union(Set(r)) } else n
      { ...out(n2, (if (n.links.get(r.src).done) sendTo(d, n, r.src, { ...msg("KeyRequest"), kr: r }) else Set())
                     .union(relayServe(d, n2, r.rdr)).union(if (rm.ok) Set() else refusal(d, n, p, 1))), bad: rm.bad }

  // A relay holds a join request for the Root and sends it when the root
  // device is connected (R-JOIN-7, R-REL-9).
  pure def relayJoin(d: str, n: Node, p: str, m: Msg): Out =
    val j = m.jr
    if (p != j.acc.dev or j.gen != n.gen or j.v != n.rv or not(validKey(n, j.acc)) or n.rj.contains(j)) drop(n)
    else
      val n0 = { ...n, rj: n.rj.filter(x => x.acc != j.acc or x.req.ik != j.req.ik) }
      val rm = room(n0, j.acc.dev, true)
      if (not(rm.ok)) { ...out(n, refusal(d, n, p, 1)), bad: rm.bad }
      else
        val n2 = { ...rm.n, rj: rm.n.rj.union(Set(j)) }
        { ...out(n2, if (n.links.get(n.rk.dev).done) sendTo(d, n2, n.rk.dev, m) else Set()), bad: rm.bad, tags: Set("relayStored") }

  // A relay forwards what it cannot verify to a connected device, or
  // answers that the target is not connected (R-REL-8, R-CALL-12).
  // An unsigned frame (a Nonce answer or a Refusal) is forwarded only from
  // the link of the target it names (R-REL-8).
  pure def relayForward(d: str, n: Node, p: str, t: str, m: Msg): Out =
    if (t == p or t == d) drop(n)
    else if ((m.t == "Nonce" or m.t == "Refusal") and p != m.call.tgt) drop(n)
    else if (n.links.get(t).done) out(n, Set({ src: d, dst: t, m: m }))
    else if (m.t == "Call" or m.t == "NonceRequest") out(n, refusal(d, n, p, 4))
    else drop(n)

  // The relay's storage after a checkpoint: nothing for devices no longer
  // valid; everything goes when it is no longer a relay (R-REL-6).
  pure def relayOnCp(d: str, n: Node): Node =
    if (not(okKey(n, keyOf(d, n), RELAY)) or isHalted(n)) { ...n, rg: Set(), rw: n.rw.keys().mapBy(c => { ...n.rw.get(c), ret: Set() }), rq: Set(), rj: Set() }
    else { ...n, rg: n.rg.filter(g => okKey(n, g.src, PUBLISH) and okKey(n, g.rdr, READ)),
                 rw: n.rw.keys().mapBy(c => if (n.cache.exists(x => x.key.dev == c and okKey(n, x.key, PUBLISH))) n.rw.get(c) else { ...n.rw.get(c), ret: Set() }),
                 rq: n.rq.filter(r => okKey(n, r.rdr, READ)), rj: n.rj.filter(j => okKeyAny(n, j.acc)) }

  // ---------------------------------------------------------------- streams
  // Chunks go only over links whose both sides carry streams (R-REL-12):
  // to the device, or to relays on such links.
  pure def withStreams(n: Node, p: str): bool = n.links.get(p).done and n.links.get(p).streams and n.links.get(p).pstreams
  pure def streamFor(d: str, n: Node, t: str, m: Msg): Set[Frame] =
    if (withStreams(n, t)) Set({ src: d, dst: t, m: m })
    else ALL.exclude(Set(d, t)).filter(p => withStreams(n, p) and relayPeer(n, p)).map(p => { src: d, dst: p, m: m })
  pure def callChunk(c: CS, no: int, flag: int): Msg =
    { ...msg("CallChunk"), ch: { ...NOCH, id: c.id, dir: c.mine, no: no, flag: flag, body: 1 } }
  // The call stream a target opens with its reply, and the commander with
  // the reply it accepts (R-STR-1, R-STR-4): initial credit 1 per ordered
  // direction.
  pure def openCS(c: Call, mine: int): CS =
    val oo = if (mine == 1) c.som else c.sot
    val oi = if (mine == 1) c.sot else c.som
    { id: c, peer: if (mine == 1) c.tgt else c.cmdr.dev, mine: mine, ordOut: oo, ordIn: oi, sent: 0, hiIn: 0,
      credOut: if (oo) 1 else 0, credIn: if (oi) 1 else 0, busy: false }

  // Row "Chunk of a call stream" (R-STR-2, R-STR-3, R-STR-4).
  pure def onCallChunk(d: str, n: Node, ch: Chunk): Out =
    val mine = n.cs.filter(c => c.id == ch.id and c.mine != ch.dir)
    if (mine == Set()) drop(n)
    else
      val c = mine.fold(NOCS, (a, x) => x)
      val rest = n.cs.exclude(Set(c))
      val c1 = { ...c, busy: true, hiIn: ch.no }
      val broken = { ...drop({ ...n, cs: rest }), tags: Set("streamBroken") }
      // every chunk of a direction, data, credit or end, takes the next
      // number; the checks go in one order (R-STR-2, R-STR-3, R-STR-4):
      // credit for a lossy direction closes; a repeat or an older number is
      // dropped; a skipped number in an ordered direction, credit above the
      // bound, or data beyond the credit closes; "end" ends the stream
      if (ch.flag == 2 and not(c.ordOut)) broken
      else if (ch.no <= c.hiIn) drop(n)
      else if (c.ordIn and ch.no != c.hiIn + 1 and MUTANT != "skip_ok") broken
      else if (ch.flag == 2 and c.credOut >= MAX_CH) broken
      // an honest sender never writes beyond the credit (P14, R-STR-4)
      else if (ch.flag == 1 and c.ordIn and c.credIn == 0) { ...broken, bad: Set("creditOverrun") }
      else if (ch.flag == 3) { ...drop({ ...n, cs: rest }), tags: Set("streamEnded") }
      else if (ch.flag == 2) drop({ ...n, cs: rest.union(Set({ ...c1, credOut: c.credOut + 1 })) })
      else if (ch.flag == 1)
        { ...drop({ ...n, cs: rest.union(Set({ ...c1, credIn: if (c.ordIn) c.credIn - 1 else c.credIn })) }), tags: Set("chunkTaken"),
          bad: if (c.ordIn and ch.no != c.hiIn + 1) Set("orderBroken") else Set() }
      else broken

  // Operations on a call stream (R-STR-2, R-STR-4): write a chunk within
  // the credit, grant credit for an ordered incoming direction, end.
  pure def csOp(d: str, n: Node, op: str, peer: str): Out =
    val mine = n.cs.filter(c => c.peer == peer)
    if (mine == Set()) { ...drop(n), tags: Set("streamRefused") }
    else
      val c = mine.fold(NOCS, (a, x) => x)
      val rest = n.cs.exclude(Set(c))
      if (op == "write" and c.sent < MAX_CH and (not(c.ordOut) or c.credOut > 0 or MUTANT == "no_credit"))
        val c2 = { ...c, sent: c.sent + 1, credOut: if (c.ordOut and c.credOut > 0) c.credOut - 1 else c.credOut, busy: true }
        out({ ...n, cs: rest.union(Set(c2)) }, streamFor(d, n, peer, callChunk(c, c2.sent, 1)))
      // credit and "end" take the next number too; the last number is kept
      // for "end" (R-STR-2, R-LIM-3)
      else if (op == "credit" and c.ordIn and c.credIn < MAX_CH and c.sent < MAX_CH)
        out({ ...n, cs: rest.union(Set({ ...c, sent: c.sent + 1, credIn: c.credIn + 1, busy: true })) }, streamFor(d, n, peer, callChunk(c, c.sent + 1, 2)))
      else if (op == "end") out({ ...n, cs: rest }, streamFor(d, n, peer, callChunk(c, c.sent + 1, 3)))
      else { ...drop(n), tags: Set("streamRefused") }

  pure def chanChunk(src: Key, sno: int, no: int, flag: int): Msg =
    { ...msg("ChanChunk"), ch: { ...NOCH, src: src, sno: sno, no: no, flag: flag, body: 1 } }
  // Operations of a source on its live streams (R-STR-10): a chunk to the
  // links that carry streams, an end.
  pure def liveOp(d: str, n: Node, op: str, no: int): Out =
    val mine = n.slv.filter(l => l.no == no)
    if (mine == Set() or needKey(n)) { ...drop(n), tags: Set("streamRefused") }
    else
      val l = mine.fold(NOLV, (a, x) => x)
      val links = ALL.exclude(Set(d)).filter(p => withStreams(n, p))
      if (op == "write" and l.sent < MAX_CH)
        out({ ...n, slv: n.slv.exclude(Set(l)).union(Set({ ...l, sent: l.sent + 1 })) },
            links.map(p => { src: d, dst: p, m: chanChunk(keyOf(d, n), no, l.sent + 1, 1) }))
      else if (op == "end") out({ ...n, slv: n.slv.exclude(Set(l)) }, links.map(p => { src: d, dst: p, m: chanChunk(keyOf(d, n), no, l.sent, 3) }))
      else { ...drop(n), tags: Set("streamRefused") }
  // The mark ends every live stream of the channel with a signed end (R-STR-10).
  pure def endLive(d: str, n: Node): Out =
    val links = ALL.exclude(Set(d)).filter(p => withStreams(n, p))
    out({ ...n, slv: Set() }, n.slv.fold(Set(), (acc, l) => acc.union(links.map(p => { src: d, dst: p, m: chanChunk(keyOf(d, n), l.no, l.sent, 3) }))))

  // Row "Chunk of a channel stream" (R-STR-9, R-STR-11, R-STR-12, R-MEM-19).
  pure def onChanChunk(d: str, n: Node, p: str, ch: Chunk): Out =
    val c = ch.src.dev
    val live = n.rlv.filter(l => l.src == ch.src and l.no == ch.sno)
    val fetch = n.ft.filter(f => f.src == ch.src and f.no == ch.sno)
    // a relay forwards a live chunk from the link of its source to the
    // connected readers it holds grants for (R-REL-8, R-STR-11)
    val relayFwd = if (isRelay(d, n) and p == c and fetch == Set() and not(storedPub(n, ch.src, ch.sno)))
        n.rg.filter(g => g.src == ch.src).map(g => g.rdr.dev).filter(q => q != d and withStreams(n, q))
          .map(q => { src: d, dst: q, m: { ...msg("ChanChunk"), ch: ch } })
      else Set()
    if (not(srcValid(n, ch.src))) out(n, relayFwd)
    else if (live != Set())
      val l = live.fold(NORLV, (a, x) => x)
      if (ch.no == l.hi and ch.body != l.lb and ch.flag == 1 and MUTANT != "no_stop") stopKey(d, n, { key: ch.src, gen: n.gen, v: n.rv })
      else if (ch.flag == 3 and ch.no >= l.hi) { ...out({ ...n, rlv: n.rlv.exclude(Set(l)) }, relayFwd), tags: Set("streamEnded") }
      else if (ch.flag == 1 and ch.no > l.hi)
        { ...out({ ...n, rlv: n.rlv.exclude(Set(l)).union(Set({ ...l, hi: ch.no, lb: ch.body })) }, relayFwd), tags: Set("liveTaken") }
      else out(n, relayFwd)
    else if (fetch != Set())
      val f = fetch.fold(NOFT, (a, x) => x)
      // only a requested chunk within the count of the opening (R-STR-12)
      if (ch.no < 1 or (ch.no > f.cnt and MUTANT != "no_count") or f.got.contains(ch.no) or ch.flag != 1) drop(n)
      else
        val f2 = { ...f, got: f.got.union(Set(ch.no)), req: f.req.filter(r => r._1 != ch.no) }
        if (f2.got == chunkNos(f.cnt)) { ...drop({ ...n, ft: n.ft.exclude(Set(f)) }), tags: Set("fetched"),
                                      bad: if (ch.no > f.cnt) Set("chunkBeyondCount") else Set() }
        else { ...drop({ ...n, ft: n.ft.exclude(Set(f)).union(Set(f2)) }), bad: if (ch.no > f.cnt) Set("chunkBeyondCount") else Set() }
    // a relay stores a chunk of a stored stream it retains, from the link of
    // its source, verified (R-STR-12, R-REL-2)
    else if (isRelay(d, n) and p == c and storedPub(n, ch.src, ch.sno) and ch.flag == 1)
      val pb = n.rw.get(c).ret.filter(x => x.src == ch.src and x.no == ch.sno).fold(NOPUB, (a, x) => x)
      val same = n.rck.filter(k => k.src == ch.src and k.no == ch.sno and k.cno == ch.no)
      if (ch.no < 1 or ch.no > pb.cnt) drop(n)
      else if (same.exists(k => k.body != ch.body) and MUTANT != "no_stop") stopKey(d, n, { key: ch.src, gen: n.gen, v: n.rv })
      else drop({ ...n, rck: n.rck.union(Set({ src: ch.src, no: ch.sno, cno: ch.no, body: ch.body })) })
    else out(n, relayFwd)
  // A relay asks its source again for the chunks it lacks of the stored
  // publications it retains, after a hello on a link that carries streams
  // and after "reset nonces" (R-STR-12, R-REL-2).
  pure def relayAsks(d: str, n: Node, p: str): Set[Frame] =
    if (not(isRelay(d, n)) or not(n.rw.keys().contains(p)) or not(withStreams(n, p))) Set()
    else n.rw.get(p).ret.filter(x => x.sk == 2).fold(Set(), (acc, x) =>
      acc.union(chunkNos(x.cnt).filter(k => not(n.rck.exists(c => c.src == x.src and c.no == x.no and c.cno == k)))
        .map(k => { src: d, dst: p, m: { ...msg("ChunkGet"), ch: { ...NOCH, src: x.src, sno: x.no, no: k } } })))
  pure def storedPub(n: Node, src: Key, no: int): bool =
    n.rw.keys().contains(src.dev) and n.rw.get(src.dev).ret.exists(x => x.src == src and x.no == no and x.sk == 2)
  // A relay serves the opening of a stored stream only with all its chunks (R-STR-12).
  pure def allChunks(n: Node, x: Pub): bool = chunkNos(x.cnt).forall(k => n.rck.exists(c => c.src == x.src and c.no == x.no and c.cno == k))

  // Row ChunkGet (R-STR-12): the source while it retains the opening, a
  // relay with the chunk; otherwise NotFound.
  // Only a device it serves the publication to (a reader it holds a grant
  // for as a relay, a reader of its own channel as the source) or a valid
  // member with the relay right is answered (R-STR-12, R-REL-5).
  pure def servedAt(d: str, n: Node, p: str, src: Key): bool =
    val pk = n.links.get(p).lh.key
    or {
      n.rg.exists(g => g.src == src and g.rdr == pk),
      src == keyOf(d, n) and readerKeyAny(n, pk) and (n.sch.cfg == Set() or n.sch.cfg.contains(p)),
      okKey(n, pk, RELAY),
    }
  pure def onChunkGet(d: str, n: Node, p: str, ch: Chunk): Out =
    val own = ch.src == keyOf(d, n) and n.sch.ret.exists(x => x.no == ch.sno and x.sk == 2 and ch.no >= 1 and ch.no <= x.cnt)
    val held = n.rck.filter(k => k.src == ch.src and k.no == ch.sno and k.cno == ch.no)
    if (not(withStreams(n, p)) or not(servedAt(d, n, p, ch.src))) drop(n)
    else if (own) out(n, sendTo(d, n, p, chanChunk(ch.src, ch.sno, ch.no, 1)))
    else if (held != Set()) out(n, sendTo(d, n, p, { ...chanChunk(ch.src, ch.sno, ch.no, 1), ch: { ...NOCH, src: ch.src, sno: ch.sno, no: ch.no, flag: 1, body: held.fold(1, (a, k) => k.body) } }))
    else out(n, sendTo(d, n, p, { ...msg("NotFound"), x: 10, ch: ch }))

  // The chunk requests of a fetch (R-STR-12): one per chunk not yet taken
  // and with no request in flight, to the source or the relays on links
  // that carry streams; each request belongs to its link.
  type Ask = { ft: FT, f: Set[Frame] }
  pure def askChunks(d: str, n: Node, f: FT): Ask =
    chunkNos(f.cnt).filter(k => not(f.got.contains(k)) and not(f.req.exists(r => r._1 == k)))
      .fold({ ft: f, f: Set() }, (a, k) => {
        val fs = streamFor(d, n, f.src.dev, { ...msg("ChunkGet"), ch: { ...NOCH, src: f.src, sno: f.no, no: k } })
        { ft: { ...a.ft, req: a.ft.req.union(fs.map(x => (k, x.dst))) }, f: a.f.union(fs) }
      })
  // After "reset nonces" the reader asks again for every chunk without a
  // request in flight (R-STR-12).
  pure def refetch(d: str, n: Node): Out =
    val xs = n.ft.map(f => askChunks(d, n, f))
    out({ ...n, ft: xs.map(x => x.ft) }, xs.fold(Set(), (acc, x) => acc.union(x.f)))

  // Reader operations (R-STR-9, R-STR-12): take a live stream named in an
  // accepted opening, fetch a retained stored stream, release.
  pure def readerOp(d: str, n: Node, op: str, c: str, no: int): Out =
    val op1 = n.opens.filter(x => x.src.dev == c and x.no == no and x.sk == 1)
    val st = if (n.rch.keys().contains(c)) n.rch.get(c).ret.filter(x => x.no == no and x.sk == 2) else Set()
    // take: the opening still retained, and a path that carries streams
    // (R-STR-9)
    val kept = n.rch.keys().contains(c) and n.rch.get(c).ret.exists(x => x.no == no and x.sk == 1)
    val path = streamFor(d, n, c, msg("ChanChunk")) != Set()
    if (op == "take" and op1 != Set() and kept and path and not(n.rlv.exists(l => l.src.dev == c and l.no == no)))
      drop({ ...n, rlv: n.rlv.union(Set({ src: op1.fold(NOKEY, (a, x) => x.src), no: no, hi: 0, lb: 0 })) })
    else if (op == "fetch" and st != Set() and not(n.ft.exists(f => f.src.dev == c and f.no == no)))
      val x = st.fold(NOPUB, (a, y) => y)
      val o = askChunks(d, n, { src: x.src, no: no, cnt: x.cnt, got: Set(), req: Set() })
      out({ ...n, ft: n.ft.union(Set(o.ft)) }, o.f)
    else if (op == "release") drop({ ...n, rlv: n.rlv.filter(l => l.src.dev != c or l.no != no) })
    else { ...drop(n), tags: Set("streamRefused") }

  // -------------------------------------------------------------- reactions
  // The rules of every cell of Table 12.3, compared with the table by
  // tools/spec/check_core_table.py. A cell not listed here is not reachable
  // in the model's columns and is checked by `oneColumn`.
  val COLS = Set("NoBus", "NotMember", "Member", "Halted")

  // Receive a passport (R-MEM-3, R-MEM-8, R-MEM-10; Table 12.3 row Passport).
  pure def onPassport(d: str, n: Node, p: str, x: Pp): Out =
    val mine = x.key == keyOf(d, n)
    if (x.gen != n.gen or x.v != n.rv) drop(n)
    // R-KEY-10: nothing of a generation whose suite the core does not know,
    // and no key of another suite than the generation's
    else if (not(knows(n, n.rk.s)) or x.key.s != n.rk.s) drop(n)
    else if (mine and validIn(x, n.cp) and not(n.stopped.contains(x.key)))
      val n1 = { ...n, own: x, bus: true, intro: NOINTRO }
      val o = ownRead(d, n, n1)
      val n2 = o.n
      out(n2, o.f.union(sendAll(d, n2, { ...msg("SealClaim"), cl: ownClaim(d, n2) }))
               .union(ALL.exclude(Set(d)).filter(q => n2.links.get(q).keyed and n2.links.get(q).ctx == BUSCTX)
                 .map(q => { src: d, dst: q, m: hello(d, n2, q) })))
    // rule 1: only a passport its table names; no cache of passports not
    // valid yet
    else if (validIn(x, n.cp) and not(mine) and (n.cache.size() < CACHE or n.cache.exists(q => q.no == x.no)))
      drop({ ...n, cache: n.cache.filter(q => q.no != x.no).union(Set(x)) })
    else drop(n)

  // Receive a checkpoint (R-MEM-5, R-MEM-8; row Checkpoint).
  // Rules 3, 4 and 10, in every state of a node with a bus: a fork the
  // checkpoint shows halts; one that names the node's checkpoint as its
  // previous one and whose change gives its table is accepted at once;
  // any other above the node's is obtained.
  pure def onCheckpoint(d: str, n: Node, p: str, c: Cp): Out =
    if (c.gen != n.gen or c.v != n.rv or not(knows(n, n.rk.s))) drop(n)
    else if (isForeign(d, n, c) and MUTANT != "root_adopts") rootStops(d, n, c)
    else if (forkWith(n, c) and MUTANT != "no_halt") haltWith(d, n, { kind: "cp", gen: c.gen, v: c.v })
    else if (c.no > n.cp.no and c.pno == n.cp.no and c.pf == n.cp.f and applyCh(n.cp.tab, c.ch) == c.tab)
      acceptCp(d, n, c)
    else if (c.no > n.cp.no or (MUTANT == "accept_lower" and c.no < n.cp.no and c.no > 0 and holdsPages(n, c)))
      if (c.no < n.cp.no) acceptCp(d, n, c) else obtain(d, n, p, c)
    else drop(n)

  // Receive a root change record (R-MEM-11, R-MEM-12, R-MEM-13; row RootChange).
  pure def onRootChange(d: str, n: Node, r: Rc): Out =
    if (r.gen > n.gen)
      val n2 = newGen(d, n, r.gen, r.v, NOHP)
      val n3 = { ...n2, rk: r.rk, own: n.own }
      out(n3, sendAll(d, n3, { ...msg("RootChange"), rc: r }).union(
        ALL.exclude(Set(d)).filter(q => n3.links.get(q).keyed and n3.links.get(q).ctx == BUSCTX)
          .map(q => { src: d, dst: q, m: hello(d, n3, q) })))
    else if (r.gen == n.gen and n.rv > 0 and r.v != n.rv and MUTANT != "no_halt")
      if (MUTANT == "rc_halt_keeps") haltWith(d, n, { kind: "rc", gen: r.gen, v: 0 }) else rcHalt(d, n, r.gen)
    else drop(n)

  // R-MEM-13: a node halted by two root change records of generation g is
  // at g with no Root and no record of it; the move erases what accepting
  // a root change record erases, however the node learned of the records.
  pure def rcHalt(d: str, n: Node, g: int): Out =
    val h = { kind: "rc", gen: g, v: 0 }
    val n2 = { ...newGen(d, n, g, -1, h), rk: NOKEY, own: n.own }
    out(n2, sendAll(d, n2, { ...msg("HaltProof"), hp: h }))

  // Receive a halt proof (R-MEM-10, R-MEM-13; Appendix B, Section B.3).
  pure def onHaltProof(d: str, n: Node, h: Hp): Out =
    if (h.kind == "rc" and (h.gen > n.gen or (h.gen == n.gen and not(isHalted(n) and n.halt.kind == "rc"))))
      rcHalt(d, n, h.gen)
    else if (h.kind != "rc" and not(isHalted(n)) and h.gen == n.gen and h.v == n.rv)
      haltWith(d, n, h)
    else drop(n)

  // Receive a sealing key claim (R-KEY-3, R-MEM-20).
  pure def onClaim(d: str, n: Node, c: Claim): Out =
    val known = n.claims.filter(k => k.key == c.key)
    if (c.gen != n.gen or c.v != n.rv or not(validKey(n, c.key) or (not(isMember(d, n)) and c.key.dev == n.rk.dev))) drop(n)
    else if (known.forall(k => c.ep > k.ep))
      callsResume(d, { ...n, claims: n.claims.exclude(known).union(Set(c)) })
    else if (known.exists(k => k.ep == c.ep and k.sk != c.sk))
      stopKey(d, n, { key: c.key, gen: c.gen, v: c.v })
    else drop(n)

  // Receive a hello with its Auth (R-REL-1, R-MEM-6; Appendix B, Section B.4).
  pure def onHello(d: str, n: Node, p: str, m: Msg): Out =
    val l = n.links.get(p)
    // B.4 rule 4: a hello that differs from the last one is always
    // answered, one equal to it at most once between two "reset nonces";
    // a member answers only a hello of its own generation (Table 12.3)
    val same = helloOf(m) == l.lh
    val answers = (not(same) or not(l.ans) or MUTANT == "hello_loop") and (m.g == n.gen or not(isMember(d, n)))
    val answer = if (answers) sendTo(d, n, p, hello(d, n, p)) else Set()
    val cmp =
      (if (m.g == n.gen and m.rcV > 0 and n.rv > 0 and m.rcV != n.rv) sendTo(d, n, p, { ...msg("RootChange"), rc: rcOf(n) }) else Set())
        .union(if (m.g == n.gen and m.no == n.cp.no and not(sawCp(m, n.cp)) and n.cp.no > 0) sendTo(d, n, p, { ...msg("Checkpoint"), cp: n.cp }) else Set())
        .union(if (m.g < n.gen and n.gen > 1 and n.rv > 0) sendTo(d, n, p, { ...msg("RootChange"), rc: rcOf(n) }) else Set())
        .union(if (lexGt(n.gen, n.cp.no, m.g, m.no) and n.cp.no > 0) sendTo(d, n, p, { ...msg("Checkpoint"), cp: n.cp }) else Set())
        .union(if (m.g == n.gen and m.no > n.cp.no) sendTo(d, n, p, { ...msg("Get"), x: 2 }) else Set())
        .union(if (m.g > n.gen) sendTo(d, n, p, { ...msg("Get"), x: 3 }) else Set())
    val peerKnown = validKey(n, m.key)
    val complete = isMember(d, n) and m.g == n.gen and sawCp(m, n.cp) and peerKnown and m.key.dev == p
    val n2 = { ...n, links: n.links.set(p, { ...l, done: complete or l.done and peerKnown, pstreams: m.streams,
                                            lh: helloOf(m), ans: same and answers, hs: if (same) l.hs else 0 }) }
    // only a hello of its own generation is verified, and only in a suite
    // the node knows (R-MEM-6, R-KEY-10)
    val ask = if (not(peerKnown) and m.g == n.gen and knows(n, n.rk.s)) sendTo(d, n, p, { ...msg("Get"), x: 1, key: m.key }) else Set()
    // after the hello of a channel reader the source sends the grant and
    // what it retains; a reader sends its pending key requests (R-CH-11, R-CH-16)
    val first = complete and not(l.done)
    val chan = if (not(first)) Set()
      else (if (CHSRC.contains(d) and not(needKey(n2)) and readerKey(n2, m.key)) grantOn(d, n2, p, m.key, 0) else Set())
        .union(n2.subs.filter(c => n2.rch.get(c).pend != 0).map(c => { src: d, dst: p, m: keyReq(d, n2, c) }))
        // a relay serves the reader and passes the requests it holds (R-REL-3, R-JOIN-7)
        .union(if (isRelay(d, n2)) relayServe(d, n2, m.key)
                 .union(n2.rq.filter(r => r.src == p).map(r => { src: d, dst: p, m: { ...msg("KeyRequest"), kr: r } }))
                 .union(if (p == n2.rk.dev) n2.rj.map(j => { src: d, dst: p, m: { ...msg("JoinRequest"), jr: j, g: n2.gen, no: n2.cp.no } }) else Set())
                 .union(relayAsks(d, n2, p))
               else Set())
    // the new root device asks for candidates on a hello of the new
    // generation, without waiting for it to complete (R-MEM-18)
    val cands = if (m.g == n.gen and askCands(d, n, p)) sendTo(d, n, p, { ...msg("Get"), x: 7 }) else Set()
    { ...out(n2, answer.union(cmp).union(ask).union(chan).union(cands)), tags: if (first) Set("helloDone") else Set() }

  // A halted node answers with its proof (R-MEM-6, R-MEM-10).
  pure def haltAnswer(d: str, n: Node, p: str, g: int): Out =
    if (g < n.gen or (g == n.gen) or (n.halt.kind == "rc" and g <= n.gen))
      out(n, sendTo(d, n, p, { ...msg("HaltProof"), hp: n.halt })
        .union(if (g < n.gen and n.rv > 0) sendTo(d, n, p, { ...msg("RootChange"), rc: rcOf(n) }) else Set()))
    else out(n, sendTo(d, n, p, { ...msg("Get"), x: 3 }))

  // Answer a Get (R-MEM-7; Appendix B, Section B.3).
  pure def onGet(d: str, n: Node, p: str, m: Msg, rootPeer: bool): Out =
    val mine = keyOf(d, n)
    val pps = n.cache.union(Set(n.own)).union(n.cands).filter(x => x.gen > 0)
    val nf = sendTo(d, n, p, { ...m, t: "NotFound" })
    if (m.x == 1)
      val hit = pps.filter(x => x.key == m.key)
      if (hit != Set()) out(n, hit.map(x => { src: d, dst: p, m: { ...msg("Passport"), pp: x } }).filter(f => n.links.get(p).keyed)) else out(n, nf)
    else if (m.x == 5)
      val hit = pps.filter(x => x.no == m.no and x.gen == n.gen)
      if (hit != Set()) out(n, hit.map(x => { src: d, dst: p, m: { ...msg("Passport"), pp: x } }).filter(f => n.links.get(p).keyed)) else out(n, nf)
    else if (m.x == 2) (if (n.cp.no > 0) out(n, sendTo(d, n, p, { ...msg("Checkpoint"), cp: n.cp })) else out(n, nf))
    else if (m.x == 3) (if (n.rv > 0) out(n, sendTo(d, n, p, { ...msg("RootChange"), rc: rcOf(n) })) else out(n, nf))
    else if (m.x == 4)
      val hit = if (m.key == mine and n.bus) Set(ownClaim(d, n)) else n.claims.filter(c => c.key == m.key)
      if (hit != Set()) out(n, hit.map(c => { src: d, dst: p, m: { ...msg("SealClaim"), cl: c } }).filter(f => n.links.get(p).keyed)) else out(n, nf)
    else if (m.x == 6) (if (n.bus) out(n, sendTo(d, n, p, msg("BusKeys"))
                                     .union(n.codes.filter(k => n.links.get(p).ctx == codeCtx(k))
                                       .map(k => { src: d, dst: p, m: { ...msg("IntroHello"), x: k, g: n.gen, v: n.rv } })))
                        else out(n, nf))
    else if (m.x == 7)
      (if (rootPeer) out(n, n.cands.union(if (n.own.gen > 0 and n.own.gen < n.gen) Set(n.own) else Set())
                        .map(x => { src: d, dst: p, m: { ...msg("Passport"), pp: x } }).filter(f => n.links.get(p).keyed).union(nf))
       else drop(n))
    // rule 6: any page of its own table, to whoever asks
    else if (m.x == 9) (if (n.cp.no > 0 and pageNos(n.cp).contains(m.no)) out(n, sendTo(d, n, p, { ...msg("Page"), no: m.no, page: pageOf(n.cp, m.no) })) else out(n, nf))
    else drop(n)

  // ---------------------------------------------------- introduction cells
  // A joiner verifies the acceptor's IntroHello with its code (R-JOIN-2).
  pure def onIntroHello(d: str, n: Node, p: str, m: Msg): Out =
    if (n.intro.kind == "code" and m.x == n.intro.ik and not(n.intro.learned))
      val n2 = { ...n, intro: { ...n.intro, learned: true, gen: m.g, v: m.v } }
      out(n2, introAsks(d, n2, p))
    else drop(n)

  // A device checks the bus keys against the bus identifier and learns the
  // root device of generation 1 (R-FMT-9, R-JOIN-2). One bus in the model.
  // The first root key is of the suite of generation 1 (R-KEY-10); a device
  // introduced at generation 1 whose suite differs closes the introduction.
  pure def onBusKeys(d: str, n: Node, p: str): Out =
    if (n.intro.kind == "none" or n.intro.kind == "bus" or n.rk != NOKEY or n.intro.gen != 1) drop(n)
    else if (n.suite != 1) { ...drop({ ...n, intro: NOINTRO }), tags: Set("introClosed") }
    else drop({ ...n, rk: { dev: ROOT1, inc: 1, s: 1 } })

  // A halt proof of two root change records at a node with a begun root
  // change: the record is prepared one generation above it (R-MEM-13, R-API-2).
  pure def introHalt(d: str, n: Node, h: Hp): Out =
    if (n.intro.kind == "bus" and h.kind == "rc" and h.gen > n.intro.gen)
      drop({ ...n, intro: { ...n.intro, gen: h.gen, v: 0 } })
    else drop(n)

  // A device in an introduction takes the open objects of the generation it
  // was given (R-JOIN-2; Appendix B, Section B.11, rule 1).
  pure def introRc(d: str, n: Node, r: Rc): Out =
    if (n.intro.kind == "none" or not(n.intro.kind == "inv" or n.intro.learned)) drop(n)
    // a node that only knows the bus follows the newest record (R-API-2)
    else if (r.gen > n.intro.gen and n.intro.kind == "bus") drop({ ...n, rk: r.rk, intro: { ...n.intro, gen: r.gen, v: r.v } })
    else if (r.gen > n.intro.gen) { ...drop({ ...n, intro: NOINTRO }), tags: Set("introClosed") }
    // a root key of another suite at the given generation closes it (R-JOIN-2)
    else if (r.gen == n.intro.gen and n.intro.kind != "bus" and r.rk.s != n.suite)
      { ...drop({ ...n, intro: NOINTRO, rk: NOKEY }), tags: Set("introClosed") }
    else if (r.gen == n.intro.gen and n.rk == NOKEY) drop({ ...n, rk: r.rk, intro: { ...n.intro, v: r.v } })
    else drop(n)
  pure def introCp(d: str, n: Node, p: str, c: Cp): Out =
    if (n.intro.kind == "none" or n.intro.kind == "bus" or c.gen != n.intro.gen or c.v != n.intro.v or c.no <= n.cp.no
        or n.rk.s != n.suite) drop(n)
    else obtain(d, n, p, c)
  pure def introPage(d: str, n: Node, p: str, pg: Set[Ent]): Out =
    if (n.intro.kind != "none") onPage(d, n, p, pg) else drop(n)
  pure def introPassport(d: str, n: Node, x: Pp): Out =
    if (n.intro.kind != "none" and n.intro.kind != "bus" and x.key == keyOf(d, n) and n.cp.no > 0 and validIn(x, n.cp))
      val n2 = { ...n, bus: true, own: x, intro: NOINTRO }
      { ...out(n2, sendAll(d, n2, { ...msg("SealClaim"), cl: ownClaim(d, n2) })
               .union(ALL.exclude(Set(d)).filter(q => n2.links.get(q).keyed and n2.links.get(q).ctx == BUSCTX)
                 .map(q => { src: d, dst: q, m: hello(d, n2, q) }))), tags: Set("admitted") }
    else drop(n)
  pure def introClaim(d: str, n: Node, c: Claim): Out =
    if (n.intro.kind != "none" and c.key.dev == n.rk.dev and c.gen == n.intro.gen and c.v == n.intro.v
        and n.claims.forall(k => k.key != c.key or c.ep > k.ep))
      drop({ ...n, claims: n.claims.filter(k => k.key != c.key).union(Set(c)) })
    else drop(n)

  // A member checks an introduction request and forwards it to the Root
  // (R-JOIN-11, R-JOIN-3, R-JOIN-7). The root device as acceptor reports it
  // without a join request (Appendix B, Section B.11, rule 7).
  pure def onIntroRequest(d: str, n: Node, p: str, r: IReq, sigOk: bool): Out =
    // generation first, then the signature (a key of another suite is a
    // signature that does not verify), then the introduction (B.11 step 5)
    if (r.gen != n.gen or r.v != n.rv) out(n, sendTo(d, n, p, { ...msg("IntroAbort"), x: 2 }))
    else if (not(sigOk) or r.key.s != n.rk.s) out(n, sendTo(d, n, p, { ...msg("IntroAbort"), x: 1 }))
    else if (not(n.codes.contains(r.ik) or n.cp.inv.contains(r.ik))) out(n, sendTo(d, n, p, { ...msg("IntroAbort"), x: 3 }))
    else
      val j = { acc: keyOf(d, n), gen: n.gen, v: n.rv, cpNo: n.cp.no, req: r, at: 0 }
      if (isRootDev(d, n)) rootTakesJoin(d, n, j)
      else if (n.fwd.contains(j)) drop(n)
      else
        val n2 = { ...n, fwd: n.fwd.filter(x => x.req.ik != r.ik).union(Set(j)) }
        out(n2, sendFor(d, n2, n.rk.dev, { ...msg("JoinRequest"), jr: j, g: n.gen, no: n.cp.no }))

  // The root device checks a join request and reports it (R-JOIN-11,
  // R-JOIN-4, R-JOIN-7): a valid acceptor, a request of this generation
  // sealed to an epoch whose key the root device still holds (R-KEY-4), a
  // device key without a valid passport, and not stopped.
  pure def rootTakesJoin(d: str, n: Node, j: Join): Out =
    if (j.gen == n.gen and j.v == n.rv and (validKey(n, j.acc) or j.acc.dev == d)
        and (ownEpoch(n, j.req.ep) or MUTANT == "erased_epoch")
        and j.req.gen == n.gen and not(validKey(n, j.req.key)) and not(n.stopped.contains(j.req.key)))
      val q2 = if (MUTANT == "shared_queue") n.jq.filter(x => x.req.ik != j.req.ik or x.req.key != j.req.key).union(Set(j)) else queueJoin(n.jq, j)
      // R-JOIN-7: an acceptor's request removes no request of another acceptor
      val bad = if (n.jq.exists(x => x.acc != j.acc and not(q2.exists(y => sameJoin(x, y))))) Set("ownEvict") else Set()
      { ...drop({ ...n, jq: q2 }), bad: bad, tags: Set("joinReported") }
    else drop(n)

  // R-JOIN-7: the root device keeps one waiting request per (introduction
  // key, device key, acceptor), up to QJ per acceptor; a repeat replaces its
  // own entry, and a new request beyond QJ evicts the oldest of the same
  // acceptor. QJ is the profile's number (four per signing member); two
  // here, so that eviction is reachable in the checked instances.
  val QJ = 2
  pure def sameJoin(x: Join, y: Join): bool = x.acc == y.acc and x.req.ik == y.req.ik and x.req.key == y.req.key
  pure def queueJoin(q: Set[Join], j: Join): Set[Join] =
    val mine = q.filter(x => x.acc == j.acc and not(sameJoin(x, j)))
    val oldest = mine.filter(x => mine.forall(y => x.at <= y.at))
    val kept = if (mine.size() >= QJ) mine.exclude(oldest) else mine
    q.filter(x => x.acc != j.acc)
      .union(kept.map(x => { ...x, at: kept.filter(y => y.at < x.at).size() + 1 }))
      .union(Set({ ...j, at: kept.size() + 1 }))

  // The new root device asks a peer for its candidates while it has admitted
  // no checkpoint that covers the peer (R-MEM-18).
  pure def askCands(d: str, n: Node, p: str): bool =
    isRootDev(d, n) and n.gen > 1 and not(validPps(n.cp).exists(x => x.key.dev == p))

  // ------------------------------------------------------------ time events
  pure def onReset(d: str, n0: Node): Out =
    val n = { ...n0, links: n0.links.keys().mapBy(q => { ...n0.links.get(q), ans: false, hs: 0 }) }
    val col = column(d, n)
    val relink = ALL.exclude(Set(d)).filter(q => n.links.get(q).up and n.links.get(q).init and not(n.links.get(q).keyed))
      .map(q => { src: d, dst: q, m: { ...msg("LinkInit"), ctxs: contexts(n) } })
    val rehello = if (n.bus) ALL.exclude(Set(d)).filter(q => n.links.get(q).keyed and not(n.links.get(q).done) and n.links.get(q).ctx == BUSCTX)
      .map(q => { src: d, dst: q, m: hello(d, n, q) }) else Set()
    // rule 5': every link at or above the target is asked again
    val pages = askAll(d, n)
    if (col == "NoBus")
      val intro = ALL.exclude(Set(d)).filter(q => n.links.get(q).keyed)
        .fold(Set(), (acc, q) => acc.union(onKeyed(d, n, q)))
      out(n, relink.union(intro).union(pages))
    else if (col == "NotMember")
      // a node that does not know the suite of the root key asks for no
      // passport and no checkpoint (R-KEY-10)
      if (knows(n, n.rk.s)) out(callsOnReset(n).n, relink.union(rehello).union(pages).union(sendAll(d, n, { ...msg("Get"), x: 1, key: keyOf(d, n) })))
      else out(n, relink.union(rehello))
    else if (col == "Member")
      // a pairing code held as an acceptor expires at its own second event
      // with no introduction frame of that code in between (B.11 rule 3)
      val idle = n.idle.keys().mapBy(k => if (n.codes.contains(k)) n.idle.get(k) + 1 else 0)
      val gone = if (MUTANT == "codes_together" and n.codes.exists(k => idle.get(k) >= 2)) n.codes
                 else n.codes.filter(k => idle.get(k) >= 2)
      val n3 = { ...n, codes: n.codes.exclude(gone), idle: idle.keys().mapBy(k => if (gone.contains(k)) 0 else idle.get(k)) }
      val cands = ALL.exclude(Set(d)).filter(q => n.links.get(q).keyed and n.links.get(q).ctx == BUSCTX and askCands(d, n, q))
        .map(q => { src: d, dst: q, m: { ...msg("Get"), x: 7 } })
      val cr = callsOnReset(n3)
      val pr = pendingReqs(d, cr.n)
      val rf = refetch(d, pr.n)
      val ra = ALL.exclude(Set(d)).fold(Set(), (acc, q) => acc.union(relayAsks(d, rf.n, q)))
      { ...out(rf.n, relink.union(rehello).union(pages).union(cands).union(pr.f).union(rf.f).union(ra)), tags: cr.tags }
    else out(n, relink.union(rehello))

  pure def onRotate(d: str, n: Node): Out =
    if (n.ep >= MAX_EP) { ...drop(n), tags: Set("epochExhausted") }
    else
      val n2 = { ...n, ep: n.ep + 1 }
      if (column(d, n) == "Member") out(n2, sendAll(d, n2, { ...msg("SealClaim"), cl: ownClaim(d, n2) }))
      else drop(n2)

  // ------------------------------------------------------------ link cells
  pure def onLinkUp(d: str, n: Node, p: str, init: bool, streams: bool): Out =
    val n2 = { ...n, links: n.links.set(p, { ...NOLINK, up: true, init: init, streams: streams }) }
    val can = n.bus or n.intro.kind != "none"
    if (init and can) out(n2, sendTo(d, { ...n2, links: n2.links.set(p, { ...n2.links.get(p), keyed: true }) }, p,
                            { ...msg("LinkInit"), ctxs: contexts(n2) }))
    else drop(n2)

  // LinkInit at the responder, LinkReply at the initiator: the keys exist
  // under the context both sides can use (Appendix B, Section B.4).
  pure def onLinkMsg(d: str, n: Node, p: str, m: Msg): Out =
    val l = n.links.get(p)
    val c = pickCtx(contexts(n), m.ctxs)
    if (not(l.up) or c == 0 or (n.links.get(p).keyed and l.ctx != 0)) drop(n)
    else if (m.t == "LinkInit" and not(l.init))
      val n2 = { ...n, links: n.links.set(p, { ...l, keyed: true, ctx: c }) }
      out(n2, Set({ src: d, dst: p, m: { ...msg("LinkReply"), ctxs: contexts(n) } }).union(onKeyed(d, n2, p)))
    else if (m.t == "LinkReply" and l.init)
      val n2 = { ...n, links: n.links.set(p, { ...l, keyed: true, ctx: c }) }
      out(n2, onKeyed(d, n2, p))
    else drop(n)

  // ------------------------------------------------------- the reaction
  // The reaction of node d in state n to input i: one cell of Table 12.3
  // (R-CORE-10). It is a function: the same input in the same state gives
  // the same output (C1, R-CORE-9).
  // A reaction ends with what follows in the same event from the state it
  // leaves: a marked channel ends its live streams (R-STR-10); a fetch ends
  // when its opening is no longer retained, a live stream when its source
  // or subscription is gone (R-STR-9, R-STR-12); a relay holds chunks only
  // of the stored streams it retains (R-CH-11).
  pure def react(d: str, n: Node, i: Input): Out =
    val o = react0(d, n, i)
    val e = reactEnd(d, o)
    reactPost(d, n, i, o, e, reactKept(e.n))
  // The stages of `react` after the cell's own reaction, each a function of
  // the results before it, so that an action can bind each result once
  // (`takeOut`; a symbolic checker then computes each once).
  pure def reactEnd(d: str, o: Out): Out =
    if (o.n.sch.mark and o.n.slv != Set()) endLive(d, o.n) else drop(o.n)
  pure def reactKept(n2: Node): Node =
    { ...n2,
      ft: n2.ft.filter(f => n2.subs.contains(f.src.dev) and n2.rch.get(f.src.dev).ret.exists(x => x.no == f.no and x.src == f.src)),
      rlv: n2.rlv.filter(l => n2.subs.contains(l.src.dev) and n2.rch.get(l.src.dev).has
                              and n2.opens.exists(x => x.src == l.src and x.no == l.no and x.kg == n2.rch.get(l.src.dev).kg)),
      opens: n2.opens.filter(x => n2.subs.contains(x.src.dev) and n2.rch.get(x.src.dev).has and n2.rch.get(x.src.dev).kg == x.kg),
      rck: n2.rck.filter(c => n2.rw.keys().contains(c.src.dev) and n2.rw.get(c.src.dev).ret.exists(x => x.src == c.src and x.no == c.no and x.sk == 2)) }
  pure def reactPost(d: str, n: Node, i: Input, o: Out, e: Out, n3: Node): Out =
    // A8, R-MEM-19: an object that contradicts one the node holds, of the
    // same author under the same number, stops the author
    val missed = if (ALL.contains(i.peer) and n.links.get(i.peer).keyed) conflictOf(d, n, i) else NOKEY
    val bad = (if (missed != NOKEY and not(n3.stopped.contains(missed)) and n3.gen == n.gen and not(isHalted(n3))) Set("stopMissed") else Set())
      // R-CALL-13: a refusal never makes an action of the confirmation
      // class run again without the user
      .union(if (i.row == "Refusal" and o.f.exists(f => f.m.t == "Call" and f.m.call.act == 2)) Set("confirmRetried") else Set())
      // A8, rule 10, R-MEM-13: a checkpoint that shows a fork, or a second
      // root change record of the generation, halts the node
      .union(if (forkShown(n, i) and not(isHalted(n)) and not(isHalted(n3))) Set("forkMissed") else Set())
      // R-STR-12: a relay hands out the opening of a stored stream only
      // with every chunk of it
      .union(if (o.f.exists(f => f.m.t == "Publication" and f.m.pub.sk == 2 and f.m.pub.src.dev != d and not(allChunks(n3, f.m.pub))))
               Set("servedPartial") else Set())
    { ...o, n: { ...n3, rec: if (TRACK) recorded(n, i, o.tags, n3) else NOREC }, f: o.f.union(e.f), bad: o.bad.union(bad) }

  // The input shows a fork to a node with a bus: a checkpoint of its
  // generation and root that rule 10 names, or a root change record of its
  // generation from another root.
  pure def forkShown(n: Node, i: Input): bool =
    n.bus and not(n.failed) and knows(n, n.rk.s) and ALL.contains(i.peer) and n.links.get(i.peer).keyed and (
      (i.row == "Checkpoint" and i.m.cp.gen == n.gen and i.m.cp.v == n.rv
         and (forkWith(n, i.m.cp) or (n.cp.no > 0 and i.m.cp.no > n.cp.no and holdsPages(n, i.m.cp) and impossible(n.cp, i.m.cp))))
      or (i.row == "RootChange" and i.m.rc.gen == n.gen and n.rv > 0 and i.m.rc.v != n.rv))

  // The author an input contradicts in the state of a member, or NOKEY: a
  // grant of a key generation the reader or relay holds under another key,
  // a publication or a live chunk under a number held with another body.
  pure def conflictOf(d: str, n: Node, i: Input): Key =
    val m = i.m
    val cur = isMember(d, n) and not(pairLow(n, m.g, m.no))
    if (not(cur)) NOKEY
    else if (i.row == "KeyGrant")
      val g = m.gr
      val rc = if (n.rch.keys().contains(g.src.dev)) n.rch.get(g.src.dev) else NORCH
      val asReader = n.subs.contains(g.src.dev) and g.rdr == keyOf(d, n) and hasRight(d, n, READ)
        and rc.last != NOGR and rc.last.kg == g.kg and rc.last.kid != g.kid
      val asRelay = isRelay(d, n) and i.peer == g.src.dev and readerKeyAny(n, g.rdr)
        and n.rg.exists(x => x.src == g.src and x.kg == g.kg and x.kid != g.kid)
      if (g.g == n.gen and g.v == n.rv and srcValid(n, g.src) and (asReader or asRelay)) g.src else NOKEY
    else if (i.row == "Publication")
      val x = m.pub
      val c = x.src.dev
      val rc = if (n.rch.keys().contains(c)) n.rch.get(c) else NORCH
      val w = if (n.rw.keys().contains(c)) n.rw.get(c) else NORCH
      val asReader = n.subs.contains(c) and rc.has and x.kg == rc.kg and x.kid == rc.kid and rc.ret.exists(q => q.no == x.no and q != x)
      val asRelay = isRelay(d, n) and i.peer == c and w.ret.exists(q => q.no == x.no and q != x)
      if (x.g == n.gen and x.v == n.rv and srcValid(n, x.src) and (asReader or asRelay)) x.src else NOKEY
    else if (i.row == "ChanChunk")
      val ch = m.ch
      val held = n.rlv.exists(l => l.src == ch.src and l.no == ch.sno and l.hi == ch.no and l.lb != ch.body)
      if (ch.flag == 1 and srcValid(n, ch.src) and held) ch.src else NOKEY
    else NOKEY

  // A7: the records of the Root a node processed, as it verified them: a
  // checkpoint or passport of the generation it holds or introduces itself
  // to, a root change record not below its generation, a halt proof, and
  // the records its own root device made. A restart forgets a checkpoint
  // it was still obtaining (R-CORE-6), so that record counts as not
  // processed.
  pure def recorded(n: Node, i: Input, tags: Set[str], b: Node): Proc =
    val r = n.rec
    val m = i.m
    val ig = if (n.bus) n.gen else n.intro.gen
    val iv = if (n.bus) n.rv else n.intro.v
    val heard = ALL.contains(i.peer) and n.links.get(i.peer).keyed and knows(n, n.rk.s) and not(n.failed) and (n.bus or (n.intro.kind != "none" and n.intro.kind != "bus"))
    val r1 =
      if (i.row == "Checkpoint" and heard and m.cp.gen == ig and m.cp.v == iv) { ...r, cp: r.cp.union(Set(m.cp)) }
      else if (i.row == "Passport" and heard and m.pp.gen == ig and m.pp.v == iv) { ...r, pp: r.pp.union(Set(m.pp)) }
      else if (i.row == "RootChange" and not(n.failed) and m.rc.gen >= n.gen and n.bus) { ...r, rc: r.rc.union(Set(m.rc)) }
      else if (i.row == "HaltProof" and not(n.failed) and n.bus and (m.hp.gen > n.gen or (m.hp.gen == n.gen and (m.hp.kind == "rc" or m.hp.v == n.rv))))
        { ...r, hp: r.hp.union(Set(m.hp)) }
      else if (i.row == "Start" and not(i.fail)) { ...r, cp: r.cp.filter(c => c.gen != b.gen or c.no <= b.cp.no) }
      else r
    val r2 = if (tags.contains("issue")) { ...r1, cp: r1.cp.union(Set(b.cp)), pp: r1.pp.union(validPps(b.cp)) } else r1
    if (tags.contains("rootChanged")) { ...r2, rc: r2.rc.union(Set(rcOf(b))) } else r2
  // The checkpoint a node holds or is obtaining.
  pure def target(n: Node): Cp = if (n.obt.no > n.cp.no) n.obt else n.cp

  // The cell of every input row (Table 12.3), one function per row: the
  // column decides inside it. `react0` chooses the function by the row.
  pure def react0(d: str, n: Node, i: Input): Out =
    val r = i.row
    if (r == "Start") rowStart(d, n, i)
    else if (column(d, n) == "Failed") drop(n)
    else if (r == "LinkUp") onLinkUp(d, n, i.peer, i.init, i.streams)
    else if (r == "LinkDown") rowLinkDown(d, n, i)
    else if (r == "LinkInit") onLinkMsg(d, n, i.peer, i.m)
    else if (r == "TimeReset") onReset(d, n)
    else if (r == "TimeRotate") onRotate(d, n)
    else if (r == "WriteResult") (if (i.fail) drop({ ...n, failed: true }) else drop(n))
    else if (r == "KeyResult") rowKeyResult(d, n, i)
    else if (r == "OpNoBus" or r == "OpRootChange" or r == "OpMember" or r == "OpRoot") onOp(d, n, i)
    else if (r == "OpRead" or r == "RetainedRead") drop(n)
    else rowFrame(d, n, i)

  // Inputs other than frames.
  // After the start every subscribed channel has a new key request pending,
  // with the read right, sent once a link carries it; the key held stays
  // until the answer (R-CH-16).
  pure def startReqs(d: str, n: Node): Node =
    if (not(hasRight(d, n, READ))) n
    else { ...n, rch: n.rch.keys().mapBy(c => val rc = n.rch.get(c)
             if (n.subs.contains(c)) { ...rc, pend: rc.cnt + 1, cnt: rc.cnt + 1 } else rc) }
  pure def rowStart(d: str, n: Node, i: Input): Out =
    if (column(d, n) == "Failed") drop(persisted(n))
    else if (i.fail) drop(fresh(n, n.inc + 1, i.s))
    // v = 1: the retained store kept nothing (R-CH-11)
    else drop(startReqs(d, if (i.v == 1) storeLost(persisted(n)) else persisted(n)))
  pure def rowLinkDown(d: str, n: Node, i: Input): Out =
    val p = i.peer
    // the chunk requests sent on the link end; the fetches stay (R-STR-12)
    obtainEnds(d, { ...n, links: n.links.set(p, NOLINK), cs: n.cs.filter(c => c.peer != p), ft: n.ft.map(f => { ...f, req: f.req.filter(r => r._2 != p) }) }, p)
  pure def rowKeyResult(d: str, n: Node, i: Input): Out =
    if (n.rop.kind == "none") drop(n)
    // a halted node, or a root device that is no longer the Root, finishes
    // no operation
    else if ((isHalted(n) or not(isRootDev(d, n))) and MUTANT != "halted_signs") { ...drop({ ...n, rop: NOOP }), tags: Set("rootOpDropped") }
    // R-MEM-20: an operation of a stopped Root is not finished; its proof
    // checkpoint is asked for instead
    else if (n.rStop and n.rop.kind != "proof")
      { ...drop({ ...n, rop: if (n.rFor > 0 and n.rPf == 0) { ...NOOP, kind: "proof" } else NOOP }), tags: Set("rootOpDropped") }
    else if (i.fail) { ...drop({ ...n, rop: NOOP }), tags: Set("rootSignFailed") }
    // power loss after the number of the proof checkpoint is persisted
    else if (i.v == 1 and n.rop.kind == "proof") { ...drop({ ...n, rop: NOOP, rCp: proofNo(n) }), tags: Set("rootBurned") }
    // power loss of the Root after the counters, before the signature
    else if (i.v == 1) { ...drop(rootBurn(n)), tags: Set("rootBurned") }
    else rootComplete(d, n)

  // A frame arrives only on a link whose keys exist (R-ARC-7); the column
  // then chooses among the cells of its row.
  // A frame on the link of a pairing code the acceptor holds is an
  // introduction frame of that code: the code is not idle (B.11 rule 3).
  pure def introSeen(n: Node, p: str): Node =
    { ...n, idle: n.idle.keys().mapBy(k => if (n.codes.contains(k) and n.links.get(p).ctx == codeCtx(k)) 0 else n.idle.get(k)) }
  pure def rowFrame(d: str, n0: Node, i: Input): Out =
    val n = if (n0.links.get(i.peer).keyed) introSeen(n0, i.peer) else n0
    val col = column(d, n)
    if (not(n.links.get(i.peer).keyed)) drop(n)
    else if (col == "NoBus") frameNoBus(d, n, i)
    else if (col == "Halted") frameHalted(d, n, i)
    else frameRow(d, n, i, col == "Member")

  pure def frameNoBus(d: str, n: Node, i: Input): Out =
    val p = i.peer
    val m = i.m
    val r = i.row
    if (r == "Get") onGet(d, n, p, m, false)
    else if (r == "IntroHello") onIntroHello(d, n, p, m)
    else if (r == "BusKeys") onBusKeys(d, n, p)
    else if (r == "RootChange") introRc(d, n, m.rc)
    else if (r == "Checkpoint") introCp(d, n, p, m.cp)
    else if (r == "Page") introPage(d, n, p, m.page)
    else if (r == "Passport") introPassport(d, n, m.pp)
    else if (r == "SealClaim") introClaim(d, n, m.cl)
    // a hint; on code 2 the device asks for the latest record (B.11 rule 5)
    else if (r == "IntroAbort" and m.x == 2 and n.intro.kind != "none")
      { ...out(n, sendTo(d, n, p, { ...msg("Get"), x: 3 })), tags: Set("introHint") }
    else if (r == "NotFound" and m.x == 9) obtainEnds(d, n, p)
    else if (r == "IntroAbort" or r == "NotFound") { ...drop(n), tags: Set("introHint") }
    else if (r == "HaltProof") introHalt(d, n, m.hp)
    else drop(n)

  pure def frameHalted(d: str, n: Node, i: Input): Out =
    val p = i.peer
    val m = i.m
    val r = i.row
    if (r == "Hello") haltAnswer(d, n, p, m.g)
    else if (r == "Get") onGet(d, n, p, m, false)
    // R-MEM-20 at a halted node of the root device: the Root only persists
    // that it stopped; the node's proof stands
    else if (r == "Checkpoint" and m.cp.gen == n.gen and m.cp.v == n.rv and knows(n, n.rk.s) and isForeign(d, n, m.cp))
      drop(stopRoot(n))
    else if (r == "RootChange") onRootChange(d, n, m.rc)
    else if (r == "HaltProof") (if (m.hp.kind == "rc" and m.hp.gen > n.gen) onHaltProof(d, n, m.hp) else drop(n))
    else if (r == "JoinRequest" or r == "KeyGrant" or r == "Publication" or r == "NonceRequest" or r == "Call")
      haltAnswer(d, n, p, if (r == "NonceRequest") n.gen else m.g)
    else drop(n)

  // NotMember and Member: one function per row, so that a branch of the
  // step can name the cell of its row alone.
  pure def frameRow(d: str, n: Node, i: Input, mem: bool): Out =
    val r = i.row
    if (r == "Hello") onHello(d, n, i.peer, i.m)
    else if (r == "Get") onGet(d, n, i.peer, i.m, validPeer(n, i.peer) and i.peer == n.rk.dev and n.links.get(i.peer).done)
    else if (r == "Passport") onPassport(d, n, i.peer, i.m.pp)
    else if (r == "Checkpoint") onCheckpoint(d, n, i.peer, i.m.cp)
    else if (r == "Page") onPage(d, n, i.peer, i.m.page)
    else if (r == "RootChange") onRootChange(d, n, i.m.rc)
    else if (r == "HaltProof") onHaltProof(d, n, i.m.hp)
    else if (r == "DeviceProof") (if (i.m.dp.gen == n.gen and i.m.dp.v == n.rv) stopKey(d, n, i.m.dp) else drop(n))
    else if (r == "SealClaim") onClaim(d, n, i.m.cl)
    else if (r == "KeyGrant") rowKeyGrant(d, n, i, mem)
    else if (r == "KeyRequest") rowKeyRequest(d, n, i, mem)
    else if (r == "JoinRequest") rowJoinRequest(d, n, i, mem)
    else if (r == "Call" or r == "NonceRequest") rowToTarget(d, n, i, mem)
    else if (r == "Nonce" or r == "Reply" or r == "Refusal") rowToCommander(d, n, i, mem)
    else if (r == "Publication") rowPublication(d, n, i, mem)
    else if (r == "CallChunk" or r == "ChanChunk" or r == "ChunkGet") rowChunk(d, n, i, mem)
    else if (r == "NotFound") rowNotFound(d, n, i, mem)
    else if (r == "IntroRequest" and mem) onIntroRequest(d, n, i.peer, i.m.ir, i.fail == false)
    else drop(n)

  // a relay stores or forwards what is meant for others (R-REL-2, R-REL-8)
  pure def rowKeyGrant(d: str, n: Node, i: Input, mem: bool): Out =
    if (mem and isRelay(d, n) and i.m.gr.rdr != keyOf(d, n)) relayGrant(d, n, i.peer, i.m.gr)
    else if (mem) onGrant(d, n, i.peer, i.m)
    else drop(n)
  pure def rowKeyRequest(d: str, n: Node, i: Input, mem: bool): Out =
    if (mem and isRelay(d, n) and i.m.kr.src != d) relayKeyReq(d, n, i.peer, i.m.kr)
    else if (mem) onKeyRequest(d, n, i.peer, i.m.kr)
    else drop(n)
  pure def rowJoinRequest(d: str, n: Node, i: Input, mem: bool): Out =
    val p = i.peer
    val m = i.m
    if (mem and isRelay(d, n) and not(isRootDev(d, n))) relayJoin(d, n, p, m)
    else if (mem and isRootDev(d, n) and n.links.get(p).done)
      // the pair of the join request is handled as on every message that carries one (R-MEM-6)
      if (lexGt(m.g, m.no, n.gen, n.cp.no)) out(n, sendTo(d, n, p, { ...msg("Get"), x: 2 }))
      else rootTakesJoin(d, n, m.jr)
    else drop(n)
  pure def rowToTarget(d: str, n: Node, i: Input, mem: bool): Out =
    if (mem and isRelay(d, n) and i.m.call.tgt != d) relayForward(d, n, i.peer, i.m.call.tgt, i.m)
    else if (mem and i.row == "NonceRequest") nonceAnswer(d, n, i.peer, i.m.call.cmdr)
    else if (mem) onCall(d, n, i.peer, i.m)
    else drop(n)
  pure def rowToCommander(d: str, n: Node, i: Input, mem: bool): Out =
    if (mem and isRelay(d, n) and i.m.call.cmdr.dev != d) relayForward(d, n, i.peer, i.m.call.cmdr.dev, i.m)
    else if (mem and i.row == "Nonce") onNonce(d, n, i.m)
    else if (mem and i.row == "Reply") onReply(d, n, i.m)
    else if (mem) onRefusal(d, n, i.m)
    else drop(n)
  pure def rowPublication(d: str, n: Node, i: Input, mem: bool): Out =
    val p = i.peer
    val m = i.m
    if (mem and isRelay(d, n) and p == m.pub.src.dev and not(pairLow(n, m.g, m.no)))
      val o1 = onPub(d, n, p, m)
      val o2 = relayPub(d, o1.n, p, m.pub)
      { ...o2, f: o1.f.union(o2.f), dl: o1.dl, tags: o1.tags.union(o2.tags), bad: o1.bad.union(o2.bad) }
    else if (mem) onPub(d, n, p, m)
    else drop(n)
  // chunks only on links that carry streams (R-REL-12); a relay passes a
  // call chunk to the other party (R-STR-7)
  pure def rowChunk(d: str, n: Node, i: Input, mem: bool): Out =
    val p = i.peer
    val m = i.m
    if (not(withStreams(n, p))) drop(n)
    else if (mem and i.row == "CallChunk" and m.ch.id.tgt != d and m.ch.id.cmdr.dev != d)
      if (isRelay(d, n))
        val t = if (m.ch.dir == 1) m.ch.id.tgt else m.ch.id.cmdr.dev
        out(n, if (withStreams(n, t) and t != p) Set({ src: d, dst: t, m: m }) else Set())
      else drop(n)
    else if (mem and i.row == "CallChunk") onCallChunk(d, n, m.ch)
    else if (mem and i.row == "ChanChunk") onChanChunk(d, n, p, m.ch)
    else if (mem) onChunkGet(d, n, p, m.ch)
    else drop(n)
  pure def rowNotFound(d: str, n: Node, i: Input, mem: bool): Out =
    if (i.m.x == 9) obtainEnds(d, n, i.peer)
    // the holder does not hold the chunk: that request ends, the fetch
    // stays (R-STR-12)
    else if (mem and i.m.x == 10)
      { ...drop({ ...n, ft: n.ft.map(f => if (f.src == i.m.ch.src and f.no == i.m.ch.sno) { ...f, req: f.req.exclude(Set((i.m.ch.no, i.peer))) } else f) }),
        tags: Set("requestEnded") }
    else drop(n)

  // ------------------------------------------------------ application cells
  // An operation of the application or the owner (Table 12.2). Refused
  // operations change nothing (R-API-2).
  pure def onOp(d: str, n: Node, i: Input): Out =
    val col = column(d, n)
    if (i.row == "OpNoBus")
      if (col != "NoBus") drop(n)
      else if (i.op == "createBus" and d == ROOT1 and n.inc == 1)
        val n1 = { ...n, bus: true, gen: 1, rv: 0, rk: keyOf(d, n), intro: NOINTRO }
        { ...rootAdmit(d, n1, keyOf(d, n), FULL, true, Set(), Set()), tags: Set("issue", "busCreated") }
      else if (i.op == "makeCode") drop({ ...n, intro: { kind: "code", ik: i.ik, gen: 0, v: 0, learned: false }, rk: NOKEY })
      else if (i.op == "takeInvite" and i.s != n.suite) { ...drop(n), tags: Set("codeRefused") }
      else if (i.op == "knowBus") drop({ ...n, intro: { kind: "bus", ik: 0, gen: 1, v: 0, learned: true }, rk: { dev: ROOT1, inc: 1, s: 1 } })
      else if (i.op == "takeInvite") drop({ ...n, intro: { kind: "inv", ik: i.ik, gen: i.v / 10, v: i.v % 10, learned: true }, rk: NOKEY })
      else drop(n)
    else if (i.row == "OpRootChange")
      // begin and complete on the device that becomes the root device: the
      // owner signs the record with the recovery key (R-MEM-11, R-MEM-12,
      // R-MEM-17); generation one above the highest the core knows
      // a node without a bus that knows the bus begins it as well: a root
      // change to the other suite runs on a new instance (R-API-2, R-KEY-10)
      val g = if (n.bus) n.gen else n.intro.gen
      if (col == "Failed" or (col == "NoBus" and n.intro.kind != "bus") or not(ROOTS.contains(d)) or g >= MAX_GEN) drop(n)
      else
        val r = { gen: g + 1, v: i.v, rk: keyOf(d, n) }
        val o1 = onRootChange(d, n, r)
        val n1 = { ...o1.n, halt: NOHP, bus: true, intro: NOINTRO }
        val o2 = rootAdmit(d, n1, keyOf(d, n1), FULL, true, Set(), Set())
        { ...o2, f: o1.f.union(o2.f), tags: Set("issue", "rootChanged") }
    else if (i.row == "OpMember")
      if (col != "Member") drop(n)
      else if (i.op == "acceptCode" and i.s != n.suite) { ...drop(n), tags: Set("codeRefused") }
      else if (i.op == "acceptCode") drop({ ...n, codes: n.codes.union(Set(i.ik)), idle: n.idle.set(i.ik, 0) })
      // channels (Table 12.2): publish with depth v, clearing when `init`;
      // ask for a new key; change the configured readers; subscribe
      else if (i.op == "publish") publish(d, n, i.v, i.init)
      // invoke action v on target `peer`, idempotent when `init` (R-CALL-3)
      else if (i.op == "invoke") invoke(d, n, i.peer, i.v, i.init, i.rights)
      // streams: `v` names the opening publication of a channel stream
      else if (i.op == "write" or i.op == "credit" or i.op == "end") csOp(d, n, i.op, i.peer)
      else if (i.op == "liveWrite") liveOp(d, n, "write", i.v)
      else if (i.op == "liveEnd") liveOp(d, n, "end", i.v)
      else if (i.op == "take" or i.op == "fetch" or i.op == "release") readerOp(d, n, i.op, i.peer, i.v)
      else if (i.op == "openLive") openStream(d, n, 1, i.v)
      else if (i.op == "openStored") openStream(d, n, 2, i.v)
      else if (i.op == "newKey" and CHSRC.contains(d) and n.sch.key) drop({ ...n, sch: { ...n.sch, mark: true } })
      else if (i.op == "addReader" and CHSRC.contains(d))
        drop({ ...n, sch: { ...n.sch, cfg: n.sch.cfg.union(Set(i.peer)), mark: n.sch.key } })
      else if (i.op == "removeReader" and CHSRC.contains(d) and n.sch.cfg.contains(i.peer))
        drop({ ...n, sch: { ...n.sch, cfg: n.sch.cfg.exclude(Set(i.peer)), mark: n.sch.key } })
      else if (i.op == "subscribe" and CHSRC.contains(i.peer) and i.peer != d and not(n.subs.contains(i.peer)))
        askKey(d, { ...n, subs: n.subs.union(Set(i.peer)) }, i.peer)
      // the request count stays, so a nonce is never used twice (R-CH-16)
      else if (i.op == "unsubscribe" and n.subs.contains(i.peer))
        drop({ ...n, subs: n.subs.exclude(Set(i.peer)), rch: n.rch.set(i.peer, { ...NORCH, cnt: n.rch.get(i.peer).cnt }) })
      else if (i.op == "learn")
        out(n, validPps(n.cp).filter(x => not(n.cache.contains(x)) and x != n.own)
          .fold(Set(), (acc, x) => acc.union(sendAll(d, n, { ...msg("Get"), x: 5, no: x.no }))))
      else drop(n)
    else if (i.row == "OpRoot")
      if (col != "Member" or not(isRootDev(d, n))) drop(n)
      // R-MEM-20: a stopped Root signs no admission, change or revocation
      else if (n.rStop) { ...drop(n), tags: Set("rootStopped") }
      else if (n.rop.kind != "none") { ...drop(n), tags: Set("rootBusy") }
      else if (i.op == "admit")
        // a pairing code needs the fingerprint the owner gives; an open
        // invitation stands in for it (R-JOIN-6, R-JOIN-9)
        if (n.jq.contains(i.jr) and (n.rInv.contains(i.jr.req.ik) or i.key == i.jr.req.key or MUTANT == "no_fingerprint"))
          drop({ ...n, rop: { ...NOOP, kind: "admit", key: i.jr.req.key, rights: i.rights, pres: i.jr.req.pres, ik: i.jr.req.ik, cmd: cmdFor(i.jr.req.key.dev, i.v), fp: i.key } })
        else { ...drop(n), tags: Set("admitRefused") }
      else if (i.op == "decline") drop({ ...n, jq: n.jq.exclude(Set(i.jr)) })
      else if (i.op == "admitCand")
        if (n.cands.contains(i.pp) and i.key == i.pp.key and not(validKey(n, i.pp.key)) and (i.pp.key.s == n.rk.s or MUTANT == "any_suite"))
          drop({ ...n, rop: { ...NOOP, kind: "admit", key: i.pp.key, rights: i.rights, pres: i.pp.pres, cmd: cmdFor(i.pp.key.dev, i.v), fp: i.key } })
        else { ...drop(n), tags: Set("admitRefused") }
      else if (i.op == "rights" and rootEntry(n, i.pp) != NOENT)
        drop({ ...n, rop: { ...NOOP, kind: "rights", pp: i.pp, rights: i.rights, cmd: cmdFor(i.pp.key.dev, i.v) } })
      else if (i.op == "revoke" and rootEntry(n, i.pp) != NOENT and i.pp.key.dev != d)
        drop({ ...n, rop: { ...NOOP, kind: "revoke", pp: i.pp } })
      else if (i.op == "invite") drop({ ...n, rop: { ...NOOP, kind: "invite", ik: i.ik } })
      else if (i.op == "cancel" and n.rInv.contains(i.ik)) drop({ ...n, rop: { ...NOOP, kind: "cancel", ik: i.ik } })
      else drop(n)
    else drop(n)

  pure def rowOf(t: str): str = if (t == "LinkReply") "LinkInit" else t

  // ---------------------------------------------------- monitored properties
  // Properties of one transition of one node, from a to b.
  pure def stepProblems(d: str, a: Node, b: Node): Set[str] =
    // P6, R-MEM-5: (generation, checkpoint number) never decreases,
    // including across reboots, for one device key
    val same = a.inc == b.inc
    Set().union(if (not(same) or not(a.bus) or lexGt(b.gen, b.cp.no, a.gen, a.cp.no) or (b.gen == a.gen and b.cp.no == a.cp.no)) Set() else Set("noRollback"))
    // A8, R-MEM-9, R-MEM-13: only a record of a higher generation leaves a halt
      .union(if (not(same) or not(isHalted(a)) or isHalted(b) or b.gen > a.gen) Set() else Set("haltIsSticky"))
    // R-MEM-9: a halted node accepts no checkpoint
      .union(if (not(same) or not(isHalted(a)) or b.gen != a.gen or b.cp == a.cp) Set() else Set("haltedIsInert"))
    // R-MEM-19: a stop holds until the end of the generation
      .union(if (not(same) or b.gen != a.gen or a.stopped.subseteq(b.stopped)) Set() else Set("stopIsSticky"))
    // R-KEY-4: a join request is taken only if it is sealed to an epoch whose key is still held
      .union(if (b.jq.forall(j => a.jq.exists(x => sameJoin(x, j) and x.req == j.req) or ownEpoch(b, j.req.ep))) Set() else Set("joinErasedEpoch"))
    // B.11 rule 3: a pairing code the acceptor holds leaves only at its own
    // second "reset nonces" event with no introduction frame of that code in
    // between (or at the start, a new instance or a new generation)
      .union(if (not(same) or b.gen != a.gen or b.links.keys().forall(p => b.links.get(p) == NOLINK)
                 or a.codes.exclude(b.codes).forall(k => a.idle.get(k) >= 1)) Set() else Set("codeOwnExpiry"))

  // Channel keys an honest source gives in one reaction.
  pure def grantsOf(d: str, o: Out): Set[Got] =
    o.f.filter(f => f.m.t == "KeyGrant" and f.m.gr.src == keyOf(d, o.n))
      .map(f => { src: f.m.gr.src, kg: f.m.gr.kg, kid: f.m.gr.kid, rdr: f.m.gr.rdr })
  // Calls an honest target executes in one reaction: its replies with code 0.
  pure def execsOf(d: str, o: Out): Set[Ex] =
    o.f.filter(f => f.m.t == "Reply" and f.m.x == 0 and f.m.call.tgt == d).map(f => { tgt: keyOf(d, o.n), call: f.m.call })
  // Call properties of one reaction of an honest target d.
  def callProblems(d: str, o: Out): Set[str] =
    val ex = execsOf(d, o)
    // P10, R-CALL-5: one nonce of a target executes at most one action
    Set().union(if (ex.forall(e => execd.forall(x => x.tgt != e.tgt or x.call.nonce != e.call.nonce))) Set() else Set("execTwice"))
    // A1, R-CALL-4: an executed call has the right under the target's passport
      .union(if (ex.forall(e => callRight(o.n, e.call))) Set() else Set("execWithoutRight"))

  // Channel properties of one reaction of an honest node d.
  def chanProblems(d: str, o: Out): Set[str] =
    val n = o.n
    // R-CH-13, R-CH-5: a key only to a reader, and only an unmarked one
    Set().union(if (grantsOf(d, o).forall(g => readerKey(n, g.rdr) and n.sch.key and not(n.sch.mark) and g.kg == n.sch.kg)) Set() else Set("grantToReaders"))
    // P5, A9: nothing is published under a key given to a key of the
    // adversary once the adversary is no longer a reader at the source
      .union(if (o.f.forall(f => f.m.t != "Publication" or f.m.pub.src != keyOf(d, n)
                 or got.forall(g => g.rdr.dev != ADV or g.src != f.m.pub.src or g.kg != f.m.pub.kg or readerKey(n, g.rdr))))
             Set() else Set("pubAfterRevoke"))
    // R-REL-5: a relay serves a publication of another source only to a
    // device it holds a grant of the channel for
      .union(if (o.f.forall(f => f.m.t != "Publication" or f.m.pub.src.dev == d or f.dst == f.m.pub.src.dev
                 or o.n.rg.exists(g => g.src == f.m.pub.src and g.rdr.dev == f.dst) or nodes.get(d).rg.exists(g => g.src == f.m.pub.src and g.rdr.dev == f.dst)))
             Set() else Set("relayServesUngranted"))
    // P5, R-STR-10: no live chunk under a marked channel or an old key
      .union(if (o.f.forall(f => f.m.t != "ChanChunk" or f.m.ch.flag != 1 or f.m.ch.src != keyOf(d, n)
                 or (n.sch.key and not(n.sch.mark))))
             Set() else Set("liveAfterMark"))
    // R-VER-4: a node that has seen the checkpoint without the source
    // accepts no publication of it
      .union(if (o.dl.forall(x => srcValid(nodes.get(d), x.src))) Set() else Set("revokedPubAccepted"))
    // P12, R-CH-9: a publication reaches the application of a reader key at
    // most once in a generation
      .union(if (o.dl.forall(x => not(delivered.contains(x)) and delivered.forall(y => y.rdr != x.rdr or y.g != x.g or y.src != x.src or y.no != x.no)))
             Set() else Set("redelivered"))

  // --------------------------------------------------------------- variables update
  // The hellos a node sends are counted per link; a change of its own hello
  // starts the count again (monitor of B.4 rule 4).
  pure def countHellos(d: str, before: Node, o: Out): Node =
    val n = o.n
    { ...n, links: n.links.keys().mapBy(q =>
        val l = n.links.get(q)
        val sent = o.f.exists(f => f.dst == q and f.m.t == "Hello")
        val changed = hello(d, before, q) != hello(d, n, q)
        if (changed) { ...l, hs: if (sent) 1 else 0 } else if (sent) { ...l, hs: l.hs + 1 } else l) }
  action commit(d: str, o0: Out, extraNet: Set[Frame], extraBad: Set[str]): bool = {
    // the reaction is bound once; the variables update reads it many times
    nondet o = Set(o0).oneOf()
    nondet o1 = Set({ ...o, n: countHellos(d, nodes.get(d), o) }).oneOf()
    commitOut(d, o1, extraNet, extraBad)
  }
  action commitOut(d: str, o: Out, extraNet: Set[Frame], extraBad: Set[str]): bool = all {
    nodes' = nodes.set(d, o.n),
    net' = net.union(o.f).union(extraNet),
    broken' = broken.union(o.bad).union(extraBad).union(stepProblems(d, nodes.get(d), o.n)).union(chanProblems(d, o)).union(callProblems(d, o)),
    seen' = seen.union(o.tags),
    history' = if (o.tags.contains("issue")) history.union(Set(o.n.cp)) else history,
    issued' = if (o.tags.contains("issue") and o.n.cp.ch.pid != 0) issued.union(Set(ppOf(o.n.cp.ch.pid))) else issued,
    got' = got.union(grantsOf(d, o)),
    execd' = execd.union(execsOf(d, o)),
    delivered' = delivered.union(o.dl),
  }

  // Scenario helper: deliver a frame of kind t from src to dst.
  action deliver(src: str, dst: str, t: str): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }

  action deliverX(src: str, dst: str, t: str, x: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and f.m.x == x)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }

  // Scenario helper: deliver a frame of kind t that carries page pn.
  action deliverPage(src: str, dst: str, t: str, pn: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and f.m.no == pn and (t == "Page" or f.m.x == 9))
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }

  // Scenario helpers: a link set-up message with the bus context, the
  // newest hello, a passport of one device, a publication by number.
  action deliverCtx(src: str, dst: str, t: str, c: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and f.m.ctxs.contains(c))
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }
  action deliverHello(src: str, dst: str): bool = {
    val n = nodes.get(src)
    take(dst, { ...NOIN, row: "Hello", peer: src, m: hello(src, n, dst) })
  }
  action deliverPp(src: str, dst: str, who: str): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Passport" and f.m.pp.key.dev == who)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Passport", peer: src, m: f.m }) }
  }
  action deliverGetKey(src: str, dst: str, who: str): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Get" and f.m.x == 1 and f.m.key.dev == who)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Get", peer: src, m: f.m }) }
  }
  action deliverRc(src: str, dst: str, g: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "RootChange" and f.m.rc.gen == g)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "RootChange", peer: src, m: f.m }) }
  }
  action deliverCallNonce(src: str, dst: str, k: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Call" and f.m.call.nonce == k)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Call", peer: src, m: f.m }) }
  }
  action deliverClaim(src: str, dst: str, who: str): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "SealClaim" and f.m.cl.key.dev == who)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "SealClaim", peer: src, m: f.m }) }
  }
  // Scenario helpers: a checkpoint by number; a message the adversary can
  // send, chosen by a predicate, filled for the receiver.
  action deliverCp(src: str, dst: str, no: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Checkpoint" and f.m.cp.no == no)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Checkpoint", peer: src, m: f.m }) }
  }
  action deliverAdv(dst: str, ok: (Msg) => bool): bool = {
    val ms = advMsgs.filter(m => ok(advFit(m, nodes.get(dst))))
    all { ms != Set(), nondet m = ms.oneOf() take(dst, { ...NOIN, row: rowOf(m.t), peer: ADV, m: advFit(m, nodes.get(dst)) }) }
  }
  // a message the adversary sends as copied device c
  action deliverAdvAs(dst: str, c: str, ok: (Msg) => bool): bool = {
    val ms = advMsgs.filter(m => ok(advFit(m, nodes.get(dst))))
    all { ms != Set(), nodes.get(dst).links.get(c).lh.key == { dev: c, inc: 1, s: 1 },
          nondet m = ms.oneOf() take(dst, { ...NOIN, row: rowOf(m.t), peer: c, m: advFit(m, nodes.get(dst)) }) }
  }
  // a page request of page pn of checkpoint number no
  action deliverGetPg(src: str, dst: str, pn: int, no: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Get" and f.m.x == 9 and f.m.no == pn and f.m.cp.no == no)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Get", peer: src, m: f.m }) }
  }
  action deliverPg(src: str, dst: str, t: str, pg: Set[Ent]): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and f.m.page == pg)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }
  // The adversary reads pairing code or invitation k (N10).
  action leak(k: int): bool = all {
    nodes' = nodes, net' = net, broken' = broken, seen' = seen, history' = history, issued' = issued,
    got' = got, delivered' = delivered, execd' = execd,
    ikNext' = ikNext, advIk' = advIk.union(Set(k)), rcs' = rcs, named' = named }
  action deliverThief(dst: str, no: int): bool = {
    val fs = net.filter(f => f.src == ADV and f.dst == dst and f.m.t == "Checkpoint" and f.m.cp.f == 2 and f.m.cp.no == no)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Checkpoint", peer: ADV, m: f.m }) }
  }
  action deliverNo(src: str, dst: str, no: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == "Publication" and f.m.pub.no == no)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: "Publication", peer: src, m: f.m }) }
  }

  action deliverChunk(src: str, dst: str, t: str, sno: int, no: int, flag: int): bool = {
    val fs = net.filter(f => f.src == src and f.dst == dst and f.m.t == t and f.m.ch.sno == sno and f.m.ch.no == no and f.m.ch.flag == flag)
    all { fs != Set(), nondet f = fs.oneOf() take(dst, { ...NOIN, row: rowOf(t), peer: src, m: f.m }) }
  }

  // A node takes one input.
  action take(d: str, i: Input): bool = takeOut(d, i, react0(d, nodes.get(d), i))
  // The stages of `react`, each result bound once (`react` composes the same
  // functions); o0 is the reaction of the cell.
  action takeOut(d: str, i: Input, o0: Out): bool = takeSet(d, i, o0, ikNext, rcs, named)
  // The same, with the next values of the variables an operation of the
  // owner changes besides the node.
  action takeWith(d: str, i: Input, ik2: int, rcs2: Set[Rc], named2: Set[Key]): bool =
    takeSet(d, i, react0(d, nodes.get(d), i), ik2, rcs2, named2)
  action takeSet(d: str, i: Input, o0: Out, ik2: int, rcs2: Set[Rc], named2: Set[Key]): bool = {
    nondet o = Set(o0).oneOf()
    nondet e = Set(reactEnd(d, o)).oneOf()
    nondet n3 = Set(reactKept(e.n)).oneOf()
    all {
      commit(d, reactPost(d, nodes.get(d), i, o, e, n3), Set(), Set()),
      ikNext' = ik2, advIk' = advIk, rcs' = rcs2, named' = named2,
    }
  }

  // ----------------------------------------------------------- initial state
  pure def initNode(d: str): Node = {
    ...fresh({ inc: 1, suite: 1, bus: false, gen: 0, rv: 0, cp: NOCP, obt: NOCP, pages: Set(), own: NOPP, cache: Set(),
      halt: NOHP, stopped: Set(), proofs: Set(), ep: 1, claims: Set(), failed: false, rec: NOREC,
      links: ALL.mapBy(p => NOLINK), rNext: 1, rCp: 0, rTab: Set(), rLast: 0, rInv: Set(), jq: Set(), rop: NOOP, cands: Set(),
      rStop: false, rLim: 0, rPf: 0, rFor: 0,
      intro: NOINTRO, codes: Set(), fwd: Set(), idle: 1.to(MAX_IK).mapBy(k => 0), rk: NOKEY,
      sch: NOSCH, subs: Set(), rch: CHSRC.mapBy(c => NORCH),
      slots: ALL.mapBy(c => 0), slotKey: ALL.mapBy(c => NOKEY), nc: 0, held: CALLT.mapBy(t => 0), heldKey: CALLT.mapBy(t => NOKEY), fl: CALLT.mapBy(t => NOFL),
      rg: Set(), rw: CHSRC.mapBy(c => NORCH), rq: Set(), rj: Set(), cs: Set(), slv: Set(), opens: Set(), rlv: Set(), ft: Set(), rck: Set() }, 1, 1),
  }

  action init = all {
    nodes' = DEVICES.mapBy(d => initNode(d)),
    net' = Set(),
    ikNext' = 0,
    advIk' = Set(),
    rcs' = Set(),
    history' = Set(),
    issued' = Set(),
    got' = Set(),
    execd' = Set(),
    delivered' = Set(),
    // the owner names the honest devices; the compromised one only when
    // admitted with its fingerprint, or as the holder of an invitation
    named' = DEVICES.map(d => { dev: d, inc: 1, s: 1 }),
    broken' = Set(),
    seen' = Set(),
  }

  // A root change on device d; the owner signs the record with the
  // recovery key and thereby names the key of the new root device, and may
  // sign two records of one generation (P8).
  action rootChange(d: str, v: int): bool = {
    val n = nodes.get(d)
    val g = if (n.bus) n.gen else n.intro.gen
    all { ROOTS.contains(d), n.bus or n.intro.kind == "bus", g < MAX_GEN, rcs.forall(r => r.gen != g + 1 or r.v != v),
          v == 1 or rcs.exists(r => r.gen == g + 1),
          takeWith(d, { ...NOIN, row: "OpRootChange", v: v }, ikNext,
                   rcs.union(Set({ gen: g + 1, v: v, rk: keyOf(d, n) })), named.union(Set(keyOf(d, n)))) }
  }

  // ------------------------------------------------------------------ steps
  // The step is the disjunction of its branches (action step below); each
  // branch is one operation, one host event, or one row of input frames,
  // with only the choices it uses, so that an inductive proof checks the
  // branches one by one and an explicit-state checker does not enumerate
  // the product of all choices.

  // The application or the owner on device d.
  action opCreateBus(d: str): bool = take(d, { ...NOIN, row: "OpNoBus", op: "createBus" })
  action opMakeCode(d: str): bool =
    all { ikNext < MAX_IK, takeWith(d, { ...NOIN, row: "OpNoBus", op: "makeCode", ik: ikNext + 1 }, ikNext + 1, rcs, named) }
  // the owner places an invitation made on a root device into the device
  action opTakeInvite(d: str): bool = {
    nondet o = DEVICES.oneOf()
    nondet k = nodes.get(o).rInv.union(Set(0)).oneOf()
    all { k != 0, take(d, { ...NOIN, row: "OpNoBus", op: "takeInvite", ik: k, v: nodes.get(o).gen * 10 + nodes.get(o).rv, s: nodes.get(o).rk.s }) } }
  // the application gives the bus keys to a node without a bus, to begin a root change (R-API-2)
  action opKnowBus(d: str): bool = take(d, { ...NOIN, row: "OpNoBus", op: "knowBus" })
  // the application of an acceptor reads a joiner's code
  action opAcceptCode(d: str): bool = {
    nondet j = DEVICES.oneOf()
    all { nodes.get(j).intro.kind == "code", take(d, { ...NOIN, row: "OpMember", op: "acceptCode", ik: nodes.get(j).intro.ik, s: nodes.get(j).suite }) } }
  action opLearn(d: str): bool = take(d, { ...NOIN, row: "OpMember", op: "learn" })
  // channels
  action opPublish(d: str): bool = {
    nondet dep = 0.to(MAX_DEPTH).oneOf()
    nondet clr = Set(true, false).oneOf()
    all { CHSRC.contains(d), take(d, { ...NOIN, row: "OpMember", op: "publish", v: dep, init: clr }) } }
  action opNewKey(d: str): bool = all { CHSRC.contains(d), take(d, { ...NOIN, row: "OpMember", op: "newKey" }) }
  action opReaders(d: str): bool = {
    nondet rd = ALL.exclude(Set(d)).oneOf()
    nondet ro = Set("addReader", "removeReader").oneOf()
    all { CHSRC.contains(d), take(d, { ...NOIN, row: "OpMember", op: ro, peer: rd }) } }
  action opSubscribe(d: str): bool = {
    nondet cs = CHSRC.oneOf()
    nondet so = Set("subscribe", "unsubscribe").oneOf()
    take(d, { ...NOIN, row: "OpMember", op: so, peer: cs }) }
  // calls
  action opInvoke(d: str): bool = {
    nondet ct = CALLT.oneOf()
    nondet act = Set(1, 2).oneOf()
    nondet clr = Set(true, false).oneOf()
    nondet sm = Set(0, 1, 2).oneOf()
    take(d, { ...NOIN, row: "OpMember", op: "invoke", peer: ct, v: act, init: clr, rights: sm }) }
  // streams
  action opStream(d: str): bool = {
    nondet so = Set("write", "credit", "end").oneOf()
    nondet rd = ALL.exclude(Set(d)).oneOf()
    take(d, { ...NOIN, row: "OpMember", op: so, peer: rd }) }
  action opLive(d: str): bool = {
    nondet lo = Set("liveWrite", "liveEnd").oneOf()
    nondet pn = 1.to(MAX_NO).oneOf()
    all { CHSRC.contains(d), take(d, { ...NOIN, row: "OpMember", op: lo, v: pn }) } }
  action opRetained(d: str): bool = {
    nondet ro = Set("take", "fetch", "release").oneOf()
    nondet cs = CHSRC.oneOf()
    nondet pn = 1.to(MAX_NO).oneOf()
    take(d, { ...NOIN, row: "OpMember", op: ro, peer: cs, v: pn }) }
  action opOpen(d: str): bool = {
    nondet oo = Set("openLive", "openStored").oneOf()
    nondet dep = 0.to(MAX_DEPTH).oneOf()
    all { CHSRC.contains(d), take(d, { ...NOIN, row: "OpMember", op: oo, v: dep }) } }
  // the owner on the root device; the owner names a device by the
  // fingerprint of its key (L9)
  action opAdmit(d: str): bool = {
    val n = nodes.get(d)
    nondet jr = n.jq.oneOf()
    nondet fp = DEVICES.oneOf()
    nondet rights = Set(FULL, PUBLISH + RELAY).oneOf()
    nondet v = Set(1, 2).oneOf()
    val fk = keyOf(fp, nodes.get(fp))
    all { n.jq != Set(),
          takeWith(d, { ...NOIN, row: "OpRoot", op: "admit", jr: jr, key: fk, rights: rights, v: v }, ikNext, rcs,
                   if (n.rInv.contains(jr.req.ik)) named.union(Set(jr.req.key)) else named.union(Set(fk))) } }
  action opDecline(d: str): bool = {
    val n = nodes.get(d)
    nondet jr = n.jq.oneOf()
    all { n.jq != Set(), take(d, { ...NOIN, row: "OpRoot", op: "decline", jr: jr }) } }
  action opAdmitCand(d: str): bool = {
    val n = nodes.get(d)
    nondet c = n.cands.oneOf()
    nondet fp = DEVICES.oneOf()
    nondet rights = Set(FULL, PUBLISH + RELAY).oneOf()
    nondet v = Set(1, 2).oneOf()
    val fk = keyOf(fp, nodes.get(fp))
    all { n.cands != Set(),
          takeWith(d, { ...NOIN, row: "OpRoot", op: "admitCand", pp: c, key: fk, rights: rights, v: v }, ikNext, rcs,
                   named.union(Set(fk))) } }
  action opRights(d: str): bool = {
    val n = nodes.get(d)
    nondet x = validPps(n.cp).oneOf()
    nondet rights = Set(FULL, PUBLISH + RELAY).oneOf()
    nondet v = Set(1, 2).oneOf()
    all { isRootDev(d, n), validPps(n.cp) != Set(), take(d, { ...NOIN, row: "OpRoot", op: "rights", pp: x, rights: rights, v: v }) } }
  action opRevoke(d: str): bool = {
    val n = nodes.get(d)
    nondet x = validPps(n.cp).oneOf()
    all { isRootDev(d, n), validPps(n.cp) != Set(), take(d, { ...NOIN, row: "OpRoot", op: "revoke", pp: x }) } }
  action opInvite(d: str): bool =
    all { ikNext < MAX_IK, takeWith(d, { ...NOIN, row: "OpRoot", op: "invite", ik: ikNext + 1 }, ikNext + 1, rcs, named) }
  action opCancel(d: str): bool = {
    val n = nodes.get(d)
    nondet ki = n.rInv.oneOf()
    all { n.rInv != Set(), take(d, { ...NOIN, row: "OpRoot", op: "cancel", ik: ki }) } }
  action opRootChange(d: str): bool = {
    nondet v = Set(1, 2).oneOf()
    rootChange(d, v) }

  // The host of device d.
  action hostLinkUp(d: str): bool = {
    nondet p = ALL.exclude(Set(d)).oneOf()
    nondet init = Set(true, false).oneOf()
    nondet streams = Set(true, false).oneOf()
    take(d, { ...NOIN, row: "LinkUp", peer: p, init: init, streams: streams }) }
  action hostLinkDown(d: str): bool = {
    nondet p = ALL.exclude(Set(d)).oneOf()
    all { nodes.get(d).links.get(p).up, take(d, { ...NOIN, row: "LinkDown", peer: p }) } }
  action hostTime(d: str): bool = {
    nondet r = Set("TimeReset", "TimeRotate").oneOf()
    take(d, { ...NOIN, row: r }) }
  action hostKeyResult(d: str): bool = {
    nondet k = Set(0, 1, 2).oneOf()
    all { nodes.get(d).rop.kind != "none", take(d, { ...NOIN, row: "KeyResult", fail: k == 1, v: if (k == 2) 1 else 0 }) } }
  // reboot, and a new instance with a new device key (R-CORE-10)
  action hostStart(d: str): bool = {
    nondet k = Set(0, 1).oneOf()
    take(d, { ...NOIN, row: "Start", v: k }) }
  action hostNewInstance(d: str): bool = {
    nondet su = SUITES.oneOf()
    all { nodes.get(d).inc < (if (REINST.contains(d)) MAX_INC else 1), take(d, { ...NOIN, row: "Start", fail: true, s: su }) } }

  // The adversary delivers a frame on its link, or sends from ADV.
  def advMsgs: Set[Msg] =
    net.map(f => f.m)
      // a passport carries no signature: the adversary sends any it saw
      // with its own key or another presence key (rule 1 must refuse them)
      .union(net.filter(f => f.m.t == "Passport").fold(Set(), (acc, f) =>
         acc.union(Set({ ...msg("Passport"), pp: { ...f.m.pp, key: ADVKEY } }, { ...msg("Passport"), pp: { ...f.m.pp, pres: not(f.m.pp.pres) } }))))
      .union(tuples(1.to(MAX_EP), Set(1, 2)).map(t => { ...msg("SealClaim"), cl: { key: ADVKEY, gen: 0, v: 0, ep: t._1, sk: t._2 } }))
      .union(COPIED.map(c => { ...msg("SealClaim"), cl: { key: { dev: c, inc: 1, s: 1 }, gen: 0, v: 0, ep: 1, sk: 2 } }))
      .union(advIk.map(k => { ...msg("IntroRequest"), ir: { ik: k, gen: 0, v: 0, key: ADVKEY, pres: true, ep: 1 } }))
      .union(advChan)
      .union(advCalls)
      .union(ADVSRC.fold(Set(), (acc, c) =>
         val k = if (c == ADV) ADVKEY else { dev: c, inc: 1, s: 1 }
         acc.union(tuples(1.to(MAX_NO), 1.to(MAX_CH + 1), Set(1, 3)).map(t =>
           { ...msg("ChanChunk"), ch: { ...NOCH, src: k, sno: t._1, no: t._2, flag: t._3, body: 2 } }))))
      // a refusal is unsigned: any nonce for any call on the network (R-CALL-13)
      .union(net.filter(f => f.m.t == "Call").map(f => f.m.call).fold(Set(), (acc, c) =>
         acc.union(1.to(MAX_N).map(k => { ...msg("Refusal"), call: c, x: 2, no: k }))))
      .union(Set({ ...msg("LinkInit"), ctxs: Set(BUSCTX).union(advIk.map(k => codeCtx(k))) },
                 { ...msg("LinkReply"), ctxs: Set(BUSCTX).union(advIk.map(k => codeCtx(k))) }))

  // Grants and publications the adversary signs with a key of a source it
  // holds (R-MEM-19): its own channel, and the copied key of an honest
  // source with another key and other bodies. Generation, pair, reader and
  // epoch are filled for the receiver (advFit).
  val ADVSRC = CHSRC.filter(c => c == ADV or COPIED.contains(c))
  val advChan: Set[Msg] =
    ADVSRC.fold(Set(), (acc, c) =>
      val k = if (c == ADV) ADVKEY else { dev: c, inc: 1, s: 1 }
      val ids = if (c == ADV) Set(1, 2) else Set(2)
      acc.union(tuples(1.to(MAX_KG), ids, 1.to(MAX_NO + 1)).map(t =>
            { ...msg("KeyGrant"), gr: { src: k, g: 0, v: 0, cpNo: 0, kg: t._1, kid: t._2, floor: t._3, rdr: NOKEY, ep: 0, rn: 0 } }))
         .union(tuples(1.to(MAX_KG), ids, 1.to(MAX_NO), 0.to(MAX_DEPTH), Set(false, true)).map(t =>
            { ...msg("Publication"), pub: { ...NOPUB, src: k, kg: t._1, kid: t._2, no: t._3, depth: t._4, clear: t._5, body: 2 } })))

  // Calls and nonce requests the adversary signs with the device and
  // presence keys it holds (R-CALL-4); filled for the receiver (advFit).
  val advCalls: Set[Msg] =
    COPIED.map(c => { dev: c, inc: 1, s: 1 }).union(Set(ADVKEY)).fold(Set(), (acc, k) =>
      acc.union(tuples(CALLT, 1.to(MAX_N), Set(1, 2), Set("dev", "pres")).map(t =>
        { ...msg("Call"), call: { ...NOCALL, cmdr: k, tgt: t._1, nonce: t._2, act: t._3, sk: t._4, body: 2 } }))
       .union(CALLT.map(t => { ...msg("NonceRequest"), call: { ...NOCALL, cmdr: k, tgt: t } })))

  // Fill the generation fields of an object the adversary signs with the
  // generation of the receiver: every generation is open to it.
  pure def advFit(m: Msg, n: Node): Msg =
    if (m.t == "SealClaim" and m.cl.gen == 0) { ...m, cl: { ...m.cl, gen: n.gen, v: n.rv } }
    else if (m.t == "IntroRequest" and m.ir.gen == 0) { ...m, ir: { ...m.ir, gen: n.gen, v: n.rv } }
    else if (m.t == "KeyGrant" and m.gr.g == 0)
      { ...m, g: n.gen, no: n.cp.no, gr: { ...m.gr, g: n.gen, v: n.rv, cpNo: n.cp.no, rdr: n.own.key, ep: n.ep } }
    else if (m.t == "Call" and m.call.g == 0)
      { ...m, g: n.gen, no: n.cp.no, call: { ...m.call, g: n.gen, v: n.rv, cpNo: n.cp.no, ep: n.ep } }
    else if (m.t == "Publication" and m.pub.g == 0)
      { ...m, g: n.gen, no: n.cp.no, pub: { ...m.pub, g: n.gen, v: n.rv, cpNo: n.cp.no } }
    else m

  // The kinds of frame; every frame the model sends is of one of them
  // (framesListed), so the rows below together deliver every frame.
  val FRAMES: Set[str] = Set("BusKeys", "Call", "CallChunk", "ChanChunk", "Checkpoint", "ChunkGet", "DeviceProof", "Get", "HaltProof", "Hello", "IntroAbort", "IntroHello", "IntroRequest", "JoinRequest", "KeyGrant", "KeyRequest", "LinkInit", "LinkReply", "Nonce", "NonceRequest", "NotFound", "Page", "Passport", "Publication", "Refusal", "RelayRefusal", "Reply", "RootChange", "SealClaim")
  val framesListed = net.forall(f => FRAMES.contains(f.m.t)) and advMsgs.forall(m => FRAMES.contains(m.t))

  // A frame of kind t on the network reaches its honest receiver.
  action deliverRow(t: str): bool = {
    val fs = net.filter(f => f.m.t == t and DEVICES.contains(f.dst))
    all { fs != Set(),
      nondet f = fs.oneOf()
      take(f.dst, { ...NOIN, row: rowOf(t), peer: f.src, m: f.m }) } }
  // The adversary sends a frame of kind t from ADV.
  action advRow(t: str): bool = {
    val ms = advMsgs.filter(m => m.t == t)
    all { ms != Set(),
      nondet d = DEVICES.oneOf()
      nondet m = ms.oneOf()
      take(d, { ...NOIN, row: rowOf(t), peer: ADV, m: advFit(m, nodes.get(d)) }) } }
  // With a copied device key the adversary speaks as that device on a
  // link whose hello authenticated that key (it opens such a link itself).
  action copiedRow(t: str): bool = {
    val ms = advMsgs.filter(m => m.t == t)
    all { COPIED != Set(), ms != Set(),
      nondet d = DEVICES.oneOf()
      nondet c = COPIED.oneOf()
      nondet m = ms.oneOf()
      all { c != d, nodes.get(d).links.get(c).lh.key == { dev: c, inc: 1, s: 1 },
            take(d, { ...NOIN, row: rowOf(t), peer: c, m: advFit(m, nodes.get(d)) }) } } }
  // Host faults while a frame of kind t is taken: a storage write fails
  // (R-CORE-7), a power loss after the write and before the frames
  // (R-CORE-7), a device key signature fails (R-CORE-2).
  action faultRow(t: str): bool = {
    val fs = net.filter(f => f.m.t == t and DEVICES.contains(f.dst))
    all { fs != Set(),
      nondet f = fs.oneOf()
      val d = f.dst
      val i = { ...NOIN, row: rowOf(t), peer: f.src, m: f.m }
      nondet o0 = Set(react0(d, nodes.get(d), i)).oneOf()
      nondet e = Set(reactEnd(d, o0)).oneOf()
      nondet n3 = Set(reactKept(e.n)).oneOf()
      nondet o = Set(reactPost(d, nodes.get(d), i, o0, e, n3)).oneOf()
      all {
        any {
          commit(d, { ...o, n: { ...nodes.get(d), failed: true }, f: Set(), tags: Set("storeFailed") }, Set(), Set()),
          commit(d, { ...o, n: persisted(o.n), f: Set(), tags: Set("powerLoss") }, Set(), Set()),
          commit(d, { ...o, f: Set(), tags: Set("signFailed") }, Set(), Set()),
        },
        ikNext' = ikNext, advIk' = advIk, rcs' = rcs, named' = named,
      } } }
  action stepFrame(t: str): bool = any { deliverRow(t), advRow(t), copiedRow(t), faultRow(t) }

  // The adversary reads a pairing code or copies an invitation (N10).
  action stepLeak = {
    nondet k = 1.to(MAX_IK).oneOf()
    all { k <= ikNext, not(advIk.contains(k)),
          nodes' = nodes, net' = net, broken' = broken, seen' = seen, history' = history, issued' = issued,
          got' = got, delivered' = delivered, execd' = execd,
          ikNext' = ikNext, advIk' = advIk.union(Set(k)), rcs' = rcs, named' = named }
  }

  // The branches of the step, named for proofs by branch.
  action stepOpCreateBus = { nondet d = DEVICES.oneOf() opCreateBus(d) }
  action stepOpMakeCode = { nondet d = DEVICES.oneOf() opMakeCode(d) }
  action stepOpTakeInvite = { nondet d = DEVICES.oneOf() opTakeInvite(d) }
  action stepOpKnowBus = { nondet d = DEVICES.oneOf() opKnowBus(d) }
  action stepOpAcceptCode = { nondet d = DEVICES.oneOf() opAcceptCode(d) }
  action stepOpLearn = { nondet d = DEVICES.oneOf() opLearn(d) }
  action stepOpPublish = { nondet d = DEVICES.oneOf() opPublish(d) }
  action stepOpNewKey = { nondet d = DEVICES.oneOf() opNewKey(d) }
  action stepOpReaders = { nondet d = DEVICES.oneOf() opReaders(d) }
  action stepOpSubscribe = { nondet d = DEVICES.oneOf() opSubscribe(d) }
  action stepOpInvoke = { nondet d = DEVICES.oneOf() opInvoke(d) }
  action stepOpStream = { nondet d = DEVICES.oneOf() opStream(d) }
  action stepOpLive = { nondet d = DEVICES.oneOf() opLive(d) }
  action stepOpRetained = { nondet d = DEVICES.oneOf() opRetained(d) }
  action stepOpOpen = { nondet d = DEVICES.oneOf() opOpen(d) }
  action stepOpAdmit = { nondet d = DEVICES.oneOf() opAdmit(d) }
  action stepOpDecline = { nondet d = DEVICES.oneOf() opDecline(d) }
  action stepOpAdmitCand = { nondet d = DEVICES.oneOf() opAdmitCand(d) }
  action stepOpRights = { nondet d = DEVICES.oneOf() opRights(d) }
  action stepOpRevoke = { nondet d = DEVICES.oneOf() opRevoke(d) }
  action stepOpInvite = { nondet d = DEVICES.oneOf() opInvite(d) }
  action stepOpCancel = { nondet d = DEVICES.oneOf() opCancel(d) }
  action stepOpRootChange = { nondet d = DEVICES.oneOf() opRootChange(d) }
  action stepHostLinkUp = { nondet d = DEVICES.oneOf() hostLinkUp(d) }
  action stepHostLinkDown = { nondet d = DEVICES.oneOf() hostLinkDown(d) }
  action stepHostTime = { nondet d = DEVICES.oneOf() hostTime(d) }
  action stepHostKeyResult = { nondet d = DEVICES.oneOf() hostKeyResult(d) }
  action stepHostStart = { nondet d = DEVICES.oneOf() hostStart(d) }
  action stepHostNewInstance = { nondet d = DEVICES.oneOf() hostNewInstance(d) }
  action stepRowBusKeys = stepFrame("BusKeys")
  action stepRowCall = stepFrame("Call")
  action stepRowCallChunk = stepFrame("CallChunk")
  action stepRowChanChunk = stepFrame("ChanChunk")
  action stepRowCheckpoint = stepFrame("Checkpoint")
  action stepRowChunkGet = stepFrame("ChunkGet")
  action stepRowDeviceProof = stepFrame("DeviceProof")
  action stepRowGet = stepFrame("Get")
  action stepRowHaltProof = stepFrame("HaltProof")
  action stepRowHello = stepFrame("Hello")
  action stepRowIntroAbort = stepFrame("IntroAbort")
  action stepRowIntroHello = stepFrame("IntroHello")
  action stepRowIntroRequest = stepFrame("IntroRequest")
  action stepRowJoinRequest = stepFrame("JoinRequest")
  action stepRowKeyGrant = stepFrame("KeyGrant")
  action stepRowKeyRequest = stepFrame("KeyRequest")
  action stepRowLinkInit = any { stepFrame("LinkInit"), stepFrame("LinkReply") }
  action stepRowNonce = stepFrame("Nonce")
  action stepRowNonceRequest = stepFrame("NonceRequest")
  action stepRowNotFound = stepFrame("NotFound")
  action stepRowPage = stepFrame("Page")
  action stepRowPassport = stepFrame("Passport")
  action stepRowPublication = stepFrame("Publication")
  action stepRowRefusal = stepFrame("Refusal")
  action stepRowRelayRefusal = stepFrame("RelayRefusal")
  action stepRowReply = stepFrame("Reply")
  action stepRowRootChange = stepFrame("RootChange")
  action stepRowSealClaim = stepFrame("SealClaim")
  action stepLeakBranch = stepLeak
  action stepThiefBranch = all { THIEF, stepThief }

  action step = any {
    stepOpCreateBus,
    stepOpMakeCode,
    stepOpTakeInvite,
    stepOpKnowBus,
    stepOpAcceptCode,
    stepOpLearn,
    stepOpPublish,
    stepOpNewKey,
    stepOpReaders,
    stepOpSubscribe,
    stepOpInvoke,
    stepOpStream,
    stepOpLive,
    stepOpRetained,
    stepOpOpen,
    stepOpAdmit,
    stepOpDecline,
    stepOpAdmitCand,
    stepOpRights,
    stepOpRevoke,
    stepOpInvite,
    stepOpCancel,
    stepOpRootChange,
    stepHostLinkUp,
    stepHostLinkDown,
    stepHostTime,
    stepHostKeyResult,
    stepHostStart,
    stepHostNewInstance,
    stepRowBusKeys,
    stepRowCall,
    stepRowCallChunk,
    stepRowChanChunk,
    stepRowCheckpoint,
    stepRowChunkGet,
    stepRowDeviceProof,
    stepRowGet,
    stepRowHaltProof,
    stepRowHello,
    stepRowIntroAbort,
    stepRowIntroHello,
    stepRowIntroRequest,
    stepRowJoinRequest,
    stepRowKeyGrant,
    stepRowKeyRequest,
    stepRowLinkInit,
    stepRowNonce,
    stepRowNonceRequest,
    stepRowNotFound,
    stepRowPage,
    stepRowPassport,
    stepRowPublication,
    stepRowRefusal,
    stepRowRelayRefusal,
    stepRowReply,
    stepRowRootChange,
    stepRowSealClaim,
    stepLeakBranch,
    stepThiefBranch,
  }


  // P8: the adversary holds the root key of generation 1 and signs a
  // checkpoint of its own on top of any checkpoint of that generation it
  // has seen, with one change of its choice: its own admission, a
  // revocation, a change of rights, or only the invitations. It makes none
  // equal in body to a checkpoint that exists.
  val seenCps: Set[Cp] = net.filter(f => f.m.t == "Checkpoint" and f.m.cp.gen == 1 and f.m.cp.v == 0).map(f => f.m.cp)
  pure def thiefCh(b: Cp, no: int, k: int, s: int, r: int): Ent =
    val e = entryOf(b, s)
    if (k == 1) { no: b.cnt + 1, st: 1, rights: FULL, ver: 1, last: no,
                  pid: pidOf({ gen: 1, v: 0, no: b.cnt + 1, ver: 1, key: ADVKEY, pres: true, cmd: Set() }) }
    else if (k == 2 and e.st == 1) { ...e, st: 2, ver: e.ver + 1, last: no }
    else if (k == 3 and e.st == 1) { ...e, rights: r, ver: e.ver + 1, last: no, pid: pidOf({ ...ppOf(e.pid), ver: e.ver + 1 }) }
    else NOENT
  action stepThief = {
    nondet b = seenCps.oneOf()
    nondet no = Set(b.no + 1, b.no + 2).oneOf()
    nondet pno = Set(b.no, no - 1).oneOf()
    nondet k = 1.to(4).oneOf()
    nondet sl = 1.to(MAX_PP).oneOf()
    nondet r = Set(READ, PUBLISH + RELAY).oneOf()
    nondet ik = 1.to(MAX_IK).oneOf()
    thiefSignsAt(b, pno, no, k, sl, r, ik)
  }
  action thiefSigns(b: Cp, no: int, k: int, sl: int, r: int, ik: int): bool = thiefSignsAt(b, b.no, no, k, sl, r, ik)
  // The thief signs checkpoint no on the table of b, naming pno as its
  // previous one (b itself, or a number of its own making in between).
  action thiefSignsAt(b: Cp, pno: int, no: int, k: int, sl: int, r: int, ik: int): bool = {
    val ch = thiefCh(b, no, k, sl, r)
    val inv = if (k == 4) (if (b.inv.contains(ik)) b.inv.exclude(Set(ik)) else b.inv.union(Set(ik))) else b.inv
    val c = { gen: 1, v: 0, no: no, f: 2, pno: pno, pf: if (pno == b.no) b.f else 2, cnt: if (ch.no > b.cnt) ch.no else b.cnt,
              tab: applyCh(b.tab, ch), ch: ch, inv: inv }
    all { seenCps != Set(), no <= MAX_CP, b.no <= pno, pno < no, ch.no <= MAX_PP, k == 4 or ch != NOENT,
          seenCps.forall(x => x.no != no or x.tab != c.tab or x.inv != c.inv or x.cnt != c.cnt or x.ch != c.ch or x.pno != c.pno or x.pf != c.pf),
          nodes' = nodes, broken' = broken, seen' = seen.union(Set("thiefSigned")), history' = history, issued' = issued,
          net' = net.union(DEVICES.map(d => { src: ADV, dst: d, m: { ...msg("Checkpoint"), g: 1, no: no, cp: c } }))
                    .union(if (ch.pid != 0 and ch.st == 1) DEVICES.map(d => { src: ADV, dst: d, m: { ...msg("Passport"), pp: ppOf(ch.pid) } }) else Set()),
          got' = got, delivered' = delivered, execd' = execd,
          ikNext' = ikNext, advIk' = advIk, rcs' = rcs, named' = named }
  }

  // -------------------------------------------------------------- invariants
  // C1, R-CORE-10: the columns of Table 12.3 are a partition of the node
  // states, so every input meets exactly one cell.
  val oneColumn = DEVICES.forall(d => columns(d, nodes.get(d)).size() == 1)

  val noRollback = not(broken.contains("noRollback"))
  val haltIsSticky = not(broken.contains("haltIsSticky"))
  val haltedIsInert = not(broken.contains("haltedIsInert"))
  val stopIsSticky = not(broken.contains("stopIsSticky"))

  // A2, R-MEM-12: a node holds only records of its current generation.
  val currentGeneration = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.bus implies (n.cp.gen == n.gen and n.cache.forall(p => p.gen == n.gen)))

  // A1, R-JOIN-5: only the Root makes a member, and only of a key the owner
  // named. Every passport valid at any node was issued by a Root, for a key
  // the owner named on a root device (L9).
  val onlyNamedMembers = DEVICES.forall(d =>
    val n = nodes.get(d)
    (n.bus and n.cp.f != 2) implies validPps(n.cp).forall(p => issued.contains(p) and named.contains(p.key)))

  // A8, R-MEM-19: a stopped key is valid at no node that holds the stop, and
  // no Root issues a passport for a key stopped at the root device.
  val stoppedNeverValid = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.stopped.forall(k => not(validKey(n, k))))

  // R-MEM-7, R-MEM-8: a node that is not halted caches no two passports of
  // one number.
  val cacheConsistent = DEVICES.forall(d =>
    val n = nodes.get(d)
    isHalted(n) or n.cache.forall(p => n.cache.forall(q => (p.no == q.no and p.gen == q.gen and p.v == q.v) implies p == q)))

  val grantToReaders = not(broken.contains("grantToReaders"))
  val pubAfterRevoke = not(broken.contains("pubAfterRevoke"))
  val redelivered = not(broken.contains("redelivered"))

  // A5, P5, R-CH-5: the key of a source that is not marked was given only to
  // keys that are readers at the source now.
  val keyOnlyReaders = DEVICES.forall(d =>
    val n = nodes.get(d)
    (CHSRC.contains(d) and n.sch.key and not(n.sch.mark) and isMember(d, n)) implies
      got.forall(g => g.src != keyOf(d, n) or g.kg != n.sch.kg or g.kid != 1 or readerKey(n, g.rdr)))

  // A6, R-CH-13: a delivered publication with a body the adversary made is
  // signed with a key the adversary holds.
  val pubAuthentic = delivered.forall(x => x.body == 1 or x.src.dev == ADV or (COPIED.contains(x.src.dev) and x.src.inc == 1))

  // R-CH-9: a reader holds at most the depth of publications, all at or
  // above its floor and under its key.
  val windowHolds = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.subs.forall(c =>
      val rc = n.rch.get(c)
      rc.ret.forall(x => x.no >= rc.floor and x.no <= rc.hi and x.kg == rc.kg and x.kid == rc.kid and x.depth > 0)
        and rc.ret.size() <= rc.depth))

  // B.4 rule 4: a hello exchange ends; between two events that change
  // nothing a node sends at most three hellos on a link (its own, an
  // answer to a new hello, one answer to a repeat).
  val helloEnds = DEVICES.forall(d => nodes.get(d).links.keys().forall(q => nodes.get(d).links.get(q).hs <= 3))

  val execTwice = not(broken.contains("execTwice"))
  val execWithoutRight = not(broken.contains("execWithoutRight"))
  // A1, R-CALL-7: a device the owner did not name as a commander executes
  // nothing; a body the adversary made executes only under a key it holds.
  val unnamedExecNothing = execd.forall(e => e.call.cmdr.dev != ADV or CMDRS.contains(ADV))
  val callAuthentic = execd.forall(e => e.call.body == 1 or e.call.cmdr.dev == ADV or (COPIED.contains(e.call.cmdr.dev) and e.call.cmdr.inc == 1))

  val fairShare = not(broken.contains("fairShare"))
  val orderBroken = not(broken.contains("orderBroken"))
  val chunkBeyondCount = not(broken.contains("chunkBeyondCount"))
  val liveAfterMark = not(broken.contains("liveAfterMark"))
  // P14, R-STR-4: an ordered direction never holds more unspent credit
  // than the bound, and a sender never runs below zero.
  val creditBounded = DEVICES.forall(d => nodes.get(d).cs.forall(c => c.credOut >= 0 and c.credOut <= MAX_CH and c.credIn >= 0 and c.credIn <= MAX_CH))
  val relayServesUngranted = not(broken.contains("relayServesUngranted"))
  // P14, R-REL-4: a relay never holds more than the quotas.
  val quotaHolds = DEVICES.forall(d =>
    val n = nodes.get(d)
    usageAll(n) <= QB and ALL.forall(m => usage(n, m) <= QM))
  // R-REL-6: a relay holds nothing for a device that is not valid, and
  // nothing at all once it is not a relay.
  val relayClean = DEVICES.forall(d =>
    val n = nodes.get(d)
    (not(okKey(n, keyOf(d, n), RELAY)) and n.bus and not(isHalted(n))) implies (n.rg == Set() and n.rq == Set() and n.rj == Set()
      and n.rw.keys().forall(c => n.rw.get(c).ret == Set())))

  // R-VER-4: a revoked device that does not know it gets no channel key it
  // was not a reader for (keyOnlyReaders, grantToReaders), and no node that
  // has seen the checkpoint without it accepts its publications.
  val revokedPubAccepted = not(broken.contains("revokedPubAccepted"))
  val revokedUnaware = revokedPubAccepted and keyOnlyReaders and grantToReaders

  // A7, P7: two nodes that processed the same records of the Root hold the
  // same generation and the same checkpoint (held or being obtained), with
  // one exception: one saw two conflicting records and halted, the other
  // has not noticed, and no halt proof of the generation reached them.
  val convergence = not(TRACK) or DEVICES.forall(a => DEVICES.forall(b =>
    val x = nodes.get(a)
    val y = nodes.get(b)
    (a != b and x.rec == y.rec and x.bus and y.bus) implies (
      x.gen == y.gen and (x.halt.kind == "rc") == (y.halt.kind == "rc")
        and (isHalted(x) or isHalted(y) or target(x) == target(y))
        and (isHalted(x) == isHalted(y) or x.rec.hp.forall(h => h.gen != x.gen)))))

  val stopMissed = not(broken.contains("stopMissed"))
  val forkMissed = not(broken.contains("forkMissed"))
  val creditOverrun = not(broken.contains("creditOverrun"))
  val confirmRetried = not(broken.contains("confirmRetried"))
  val servedPartial = not(broken.contains("servedPartial"))

  // A3, R-MEM-2: a passport is verified only against the checkpoint above
  // it: a key a node takes as valid is named in the checkpoint it holds.
  val verifiedAgainstCp = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.cache.union(Set(n.own)).forall(p => validIn(p, n.cp) implies (validPps(n.cp).contains(p) and p.gen == n.cp.gen)))

  // Rule 8: a node caches only passports its table names as valid; one
  // whose entry moved on to another version is dropped with the checkpoint.
  val cacheValid = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.bus implies n.cache.forall(p => p.gen == n.cp.gen implies validIn(p, n.cp)))

  // The passport identifier is exact: every passport a node holds is the
  // one its identifier names (the encoding in pidOf is injective here).
  val pidExact = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.cache.union(Set(n.own)).forall(p => ppOf(pidOf(p)) == p))

  // R-KEY-10: every key valid in a generation is of the suite of the root
  // key of that generation.
  val oneSuite = DEVICES.forall(d =>
    val n = nodes.get(d)
    (n.bus and n.rk != NOKEY) implies validPps(n.cp).forall(p => p.key.s == n.rk.s))

  val joinHeldEpoch = not(broken.contains("joinErasedEpoch"))
  // B.11 rule 3: each pairing code expires at its own second idle reset
  val codeOwnExpiry = not(broken.contains("codeOwnExpiry"))
  val ownEvict = not(broken.contains("ownEvict"))
  // R-JOIN-7: at most QJ waiting requests per acceptor
  val queueBound = DEVICES.forall(d => nodes.get(d).jq.forall(j => nodes.get(d).jq.filter(x => x.acc == j.acc).size() <= QJ))

  // R-MEM-13: a node halted by two root change records holds nothing of
  // that generation.
  val rcHaltErased = DEVICES.forall(d =>
    val n = nodes.get(d)
    n.halt.kind == "rc" implies (n.rv == -1 and n.cp.no == 0 and n.cache == Set() and n.obt == NOCP and n.pages == Set() and n.rTab == Set()))

  // R-MEM-20: the Root never takes a checkpoint above the last one it
  // signed, as its own or as its target; it stops instead.
  val rootTakesNone = DEVICES.forall(d =>
    val n = nodes.get(d)
    (isRootDev(d, n) and not(isHalted(n)) and not(n.rStop)) implies (n.cp.no <= n.rLast and n.obt.no <= n.rLast))

  val safety = helloEnds and oneColumn and noRollback and haltIsSticky and haltedIsInert and stopIsSticky
    and currentGeneration and onlyNamedMembers and stoppedNeverValid and cacheConsistent
    and grantToReaders and pubAfterRevoke and redelivered and keyOnlyReaders and pubAuthentic and windowHolds
    and execTwice and execWithoutRight and unnamedExecNothing and callAuthentic
    and fairShare and relayServesUngranted and quotaHolds and relayClean
    and orderBroken and chunkBeyondCount and liveAfterMark and creditBounded
    and revokedUnaware and convergence and stopMissed and forkMissed and verifiedAgainstCp and cacheValid and pidExact and oneSuite
    and creditOverrun and confirmRetried and servedPartial and rootTakesNone and rcHaltErased and joinHeldEpoch and codeOwnExpiry and ownEvict and queueBound

  // Every count stays within its constant (the ranges over constants above
  // rely on it).
  val countsBounded =
    net.forall(f => f.m.cp.cnt <= MAX_PP and f.m.pub.cnt <= MAX_CH) and
    DEVICES.forall(d => val n = nodes.get(d) and { n.cp.cnt <= MAX_PP, n.obt.cnt <= MAX_PP, n.ft.forall(x => x.cnt <= MAX_CH),
      n.opens.forall(x => x.cnt <= MAX_CH) })

  // ------------------------------------------------- non-vacuity witnesses
  val witnessBus = not(seen.contains("busCreated"))
  val witnessAdmitted = not(seen.contains("admitted"))
  val witnessRootChanged = not(seen.contains("rootChanged"))
  val witnessHalt = DEVICES.forall(d => not(isHalted(nodes.get(d))))
  val witnessHello = not(seen.contains("helloDone"))
  val witnessDelivered = not(seen.contains("delivered"))
  val witnessKeyTaken = not(seen.contains("keyTaken"))
  val witnessExecuted = not(seen.contains("executed"))
  val witnessUnknown = not(seen.contains("outcomeUnknown"))
  val witnessRelayStored = not(seen.contains("relayStored"))
  val witnessChunk = not(seen.contains("chunkTaken"))
  val witnessLive = not(seen.contains("liveTaken"))
  val witnessFetched = not(seen.contains("fetched"))
}
