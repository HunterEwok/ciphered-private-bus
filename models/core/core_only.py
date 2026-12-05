# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Core-only properties of the links: properties of the core that the small
model of a link does not carry, because they depend on the link a frame
arrived on (R8, T6) or because the model permits the core's behaviour
(S6, S7, T3, T4), or because they bound the core's own resources (S1) or
its calls state (K1, K7).

Each property is a pure predicate of one core step: `a`, the step's actor
before the step (its device, its node, and for a frame row the arrival link
and the frame), the actor's node after the step, the frames the actor sent
in the step, and the step's tags (the ghost `seen`, empty before the step by
the precondition; the core never reads it). The obligation files check them
branch by branch (`co<branch>`), recording the actor in the auxiliary
variable `act` through restated copies of the core's step actions: the copy
of each action is checked against core.qnt and differs only by the added
assignment of `act`. The scenario files check them at a step of a scenario
with `coStep`, which applies the core's reaction to one input.

Used by make_link_relay.py, make_link_streams.py, make_link_calls.py and
their obligation scripts.
"""

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE / "core.qnt"

# the properties of each link instance
PROPS = {"relay": ["R8", "T6"], "streams": ["S1", "S6", "S7", "T3", "T4"], "calls": ["K1", "K7"]}

DEFS = '''  // ======================================================= core-only properties
  // The actor of a core step before it: its device and node; for a frame
  // row the arrival link and the frame, and whether a host fault struck
  // (the frames are lost, the node keeps or loses its unwritten state);
  // `br` names the step (the row of a frame, or the step action).
  type Act = { on: bool, d: str, n: Node, row: bool, fault: bool, br: str, peer: str, m: Msg }
  val NOACT: Act = { on: false, d: ROOT1, n: initNode(ROOT1), row: false, fault: false, br: "", peer: ROOT1, m: NOIN.m }
  pure def actRow(d: str, n: Node, peer: str, m: Msg, fault: bool): Act =
    { on: true, d: d, n: n, row: true, fault: fault, br: rowOf(m.t), peer: peer, m: m }
  pure def actStep(d: str, n: Node, br: str): Act = { ...NOACT, on: true, d: d, n: n, br: br }

  // R8 (R-REL-8): an unsigned frame (a Nonce answer or a Refusal) naming
  // another device as its sender is forwarded only if it arrived on the link
  // of that device: the actor sends it unchanged, and the frame it took came
  // on the link of the target the frame names.
  pure def pR8(a: Act, sent: Set[Frame]): bool =
    sent.forall(f => not(f.m.t == "Nonce" or f.m.t == "Refusal") or f.m.call.tgt == a.d
                     or (a.row and f.m == a.m and a.peer == a.m.call.tgt))
  // T6 (R-STR-12, R-REL-5): a holder answers a chunk request (a chunk or
  // NotFound) only to a device it serves the publication to (a reader it
  // holds a grant for as relay; a reader of its own channel as source) or to
  // a valid member with the relay right; the requester is the key of the
  // link the request arrived on.
  pure def serves(d: str, n: Node, p: str, src: Key): bool =
    val pk = n.links.get(p).lh.key
    or {
      n.rg.exists(g => g.src == src and g.rdr == pk),
      src == keyOf(d, n) and readerKeyAny(n, pk) and (n.sch.cfg == Set() or n.sch.cfg.contains(p)),
      okKey(n, pk, RELAY),
    }
  pure def pT6(a: Act, sent: Set[Frame]): bool =
    not(a.row and a.m.t == "ChunkGet")
      or sent.filter(f => f.dst == a.peer and (f.m.t == "ChanChunk" or f.m.t == "NotFound")).forall(f => serves(a.d, a.n, a.peer, a.m.ch.src))
  // S1 (R-STR-6): the open call streams of a node and the places its calls
  // in flight reserve for a stream stay within its places (one in the core).
  pure def s1Ok(n: Node): bool = n.cs.size() + CALLT.filter(t => n.fl.get(t).call.act != 0 and n.fl.get(t).call.sreq).size() <= 1
  // S6 (R-STR-7): a call stream opens only while a path to its peer (the
  // peer's link, or a relay's) carries streams at both ends.
  pure def pS6(a: Act, n1: Node): bool =
    n1.cs.forall(c => a.n.cs.exists(x => x.id == c.id and x.mine == c.mine) or streamFor(a.d, a.n, c.peer, msg("CallChunk")) != Set())
  // S7 (R-STR-2): the end chunk takes the next number of its direction, so
  // an end of an ordered direction whose number is not the one after the
  // highest taken never ends the stream (it is dropped or closes it as
  // broken).
  pure def pS7(a: Act, tags: Set[str]): bool =
    not(a.row and a.m.t == "CallChunk" and a.m.ch.flag == 3
        and a.n.cs.exists(c => c.id == a.m.ch.id and c.mine != a.m.ch.dir and c.ordIn and a.m.ch.no != c.hiIn + 1))
      or not(tags.contains("streamEnded"))
  // T3 (R-STR-12): the answer that a holder does not hold a chunk ends that
  // request, never a fetch.
  pure def pT3(a: Act, n1: Node): bool =
    not(a.row and not(a.fault) and a.m.t == "NotFound" and a.m.x == 10) or a.n.ft.forall(f => n1.ft.exists(g => g.src == f.src and g.no == f.no))
  // T4 (R-STR-12): a fetch belongs to no link; a link going down ends no
  // fetch and takes no chunk (only the requests sent on it end).
  pure def pT4(a: Act, n1: Node): bool =
    a.br != "HostLinkDown" or n1.ft.map(f => (f.src, f.no, f.cnt, f.got)) == a.n.ft.map(f => (f.src, f.no, f.cnt, f.got))
  // K1 (R-CALL-13, R-CORE-2): a call signed with the root key or the
  // user-presence key is never sent again automatically: no step sends the
  // call of a flight that was already sent (its nonce set) with such a key.
  pure def pK1(a: Act, sent: Set[Frame]): bool =
    sent.forall(f => not(f.m.t == "Call" and f.m.call.cmdr.dev == a.d and (f.m.call.sk == "root" or f.m.call.sk == "pres")
                         and CALLT.contains(f.m.call.tgt) and a.n.fl.get(f.m.call.tgt).call.nonce != 0))
  // K7 (R-MEM-19, R-KEY-1): the calls state belongs to a device key: after
  // every step, the actor's call in flight, held nonce and nonce slot are
  // each bound to a key that is still valid for it (a new instance of the
  // same device starts with no calls state).
  pure def pK7(a: Act, n1: Node): bool = and {
    CALLT.forall(t => n1.fl.get(t).call.act == 0 or okKeyAny(n1, n1.fl.get(t).tk)),
    CALLT.forall(t => n1.held.get(t) == 0 or okKeyAny(n1, n1.heldKey.get(t))),
    n1.slots.keys().forall(c => n1.slots.get(c) == 0 or okKeyAny(n1, n1.slotKey.get(c))),
  }
  // the property `p` of a step: the actor, its node after the step, the
  // frames it sent and the step's tags
  pure def coProp(p: str, a: Act, n1: Node, sent: Set[Frame], tags: Set[str]): bool =
    if (p == "R8") pR8(a, sent) else if (p == "T6") pT6(a, sent) else if (p == "S6") pS6(a, n1) else if (p == "S7") pS7(a, tags)
    else if (p == "T3") pT3(a, n1) else if (p == "T4") pT4(a, n1) else if (p == "K1") pK1(a, sent) else if (p == "K7") pK7(a, n1)
    else true
  // the reaction of the core to one input, as a step applies it
  pure def coOut(d: str, n: Node, i: Input): Out =
    val o0 = react0(d, n, i)
    val e = reactEnd(d, o0)
    reactPost(d, n, i, o0, e, reactKept(e.n))
  // scenario probe: property p for the input of frame m taken by d on the
  // link of peer, from the current state
  def coStep(p: str, d: str, peer: str, m: Msg): bool =
    val n = nodes.get(d)
    val o = coOut(d, n, { ...NOIN, row: rowOf(m.t), peer: peer, m: m })
    coProp(p, actRow(d, n, peer, m, false), o.n, o.f.filter(f => f.src == d), o.tags)
  // the same for an input that is not a frame
  def coStepIn(p: str, d: str, i: Input, br: str): bool =
    val n = nodes.get(d)
    val o = coOut(d, n, i)
    coProp(p, actStep(d, n, br), o.n, o.f.filter(f => f.src == d), o.tags)

'''


def _action(core, name):
    """The text of `action name...` in core.qnt up to the next blank line,
    comment or action at the same indentation."""
    m = re.search(r"^  action %s\b.*?(?=\n\n|\n  //|\n  action |\n  pure |\n  def |\n  val )" % re.escape(name), core, re.M | re.S)
    assert m, name
    return m.group(0)


def recorded():
    """Restated copies of the core's step actions that also record the actor
    in `act`; each differs from the core's text only by that assignment."""
    core = CORE.read_text()
    out = ["  // ----------------------------------- step actions recording the actor\n"]
    take = "take(f.dst, { ...NOIN, row: rowOf(t), peer: f.src, m: f.m })"
    t = _action(core, "deliverRow")
    assert t.count(take) == 1
    out.append(t.replace("action deliverRow(", "action deliverRowR(").replace(
        take, "all { %s, act' = actRow(f.dst, nodes.get(f.dst), f.src, f.m, false) }" % take) + "\n")
    take = "take(d, { ...NOIN, row: rowOf(t), peer: ADV, m: advFit(m, nodes.get(d)) })"
    t = _action(core, "advRow")
    assert t.count(take) == 1
    out.append(t.replace("action advRow(", "action advRowR(").replace(
        take, "all { %s, act' = actRow(d, nodes.get(d), ADV, advFit(m, nodes.get(d)), false) }" % take) + "\n")
    take = "take(d, { ...NOIN, row: rowOf(t), peer: c, m: advFit(m, nodes.get(d)) })"
    t = _action(core, "copiedRow")
    assert t.count(take) == 1
    out.append(t.replace("action copiedRow(", "action copiedRowR(").replace(
        take, "%s,\n            act' = actRow(d, nodes.get(d), c, advFit(m, nodes.get(d)), false)" % take) + "\n")
    tail = "ikNext' = ikNext, advIk' = advIk, rcs' = rcs, named' = named,"
    t = _action(core, "faultRow")
    assert t.count(tail) == 1
    out.append(t.replace("action faultRow(", "action faultRowR(").replace(
        tail, tail + "\n        act' = actRow(d, nodes.get(d), f.src, f.m, true),") + "\n")
    for name in re.findall(r"^  action (step(?:Op|Host)\w+) = ", core, re.M):
        t = _action(core, name)
        m = re.fullmatch(r"  action %s = \{ nondet d = DEVICES\.oneOf\(\) (\w+)\(d\) \}" % name, t)
        assert m, t
        out.append("  action %sR = { nondet d = DEVICES.oneOf() all { %s(d), act' = actStep(d, nodes.get(d), \"%s\") } }\n"
                   % (name, m.group(1), name[4:]))
    assert _action(core, "stepThiefBranch") == "  action stepThiefBranch = all { THIEF, stepThief }"
    out.append("  action stepThiefBranchR = all { THIEF, stepThief, act' = NOACT }\n")
    out.append("  action stepLeakR = all { stepLeak, act' = NOACT }\n")
    return "".join(out)


def rec_act(act):
    """The recording copy of a branch action of make_core_obligations.branches()."""
    r = re.sub(r"\b(deliver|adv|copied|fault)Row\(", r"\1RowR(", act)
    r = re.sub(r"^(step\w+)$", r"\1R", r)
    assert r != act, act
    return r


def obl_vars():
    return '''  // ------------------------------------------- core-only properties
  // the actor of the step (set by the recording step actions), the frames
  // on the network before the step
  var act: Act
  var coNet: Set[Frame]
  // The precondition of the core-only runs (conjoined by the run script's
  // initial predicate): the ghost `seen` is empty, so that after the step it
  // holds the step's tags, and every node keeps its stream places (S1).
  val coPre = seen == Set() and DEVICES.forall(d => s1Ok(nodes.get(d)))
'''


def co_val(link, name):
    """The core-only properties of a link, for one branch, read after the step."""
    s1 = "DEVICES.forall(d => s1Ok(nodes.get(d)))" if "S1" in PROPS[link] else "true"
    parts = ['coProp("%s", act, nodes.get(act.d), net.exclude(coNet).filter(f => f.src == act.d), seen)' % p
             for p in PROPS[link] if p != "S1"]
    return "  val co%s = not(taken) or (%s and (not(act.on) or and { %s }))\n" % (name, s1, ", ".join(parts))
