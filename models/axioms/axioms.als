-- SPDX-License-Identifier: MPL-2.0
-- Copyright (C) 2026 HunterEwok
--
-- The axioms of the Ciphered Private Bus (requirements specification,
-- Section 1.4) as predicates over one world of the bus.
--
-- The model answers three questions.
--   1. Consistency: is there a world in which all the axioms hold and
--      things happen (a publication is read, a call is executed, a device
--      is revoked, the Root is changed, a relay stores, an adversary acts)?
--   2. Independence: for every axiom, is there a world in which that axiom
--      fails and all the others hold?
--   3. Consequences: do the statements that were removed from the list of
--      axioms as derivable really follow from the ones that stayed?
--
-- A world has no time. `held` is what a node has accepted and still has in
-- force at the end; `received` is everything that reached it; `met` says
-- which nodes have had a link to each other. README.md says which axioms
-- the model expresses and which it cannot.

module axioms

open util/ordering[Gen] as G
open util/ordering[Num] as N

sig Gen {}                       -- root generations
sig Num {}                       -- numbers of checkpoints, passports, publications
sig Chan {}
sig Content {}
enum Right { Read, Publish, RelayRight }

abstract sig Party { knows: set Content }
one sig Recovery extends Party {}     -- the holder of the recovery key
one sig Outsider extends Party {}     -- a carrier, or anyone outside the bus
sig Device extends Party {
  received: set Object,               -- everything that reached the node
  held:     set Object,               -- accepted and in force
  from:     Object -> lone Party,     -- who handed the object to the node
  opens:    Publication -> lone Content, -- what the node decrypted
  met:      set Device                -- nodes it has had a link to
}

one sig Bus {
  firstRoot:   one Device,            -- the root device of the first generation
  compromised: set Device,
  confirmed:   set Record             -- what the owner confirmed on the root device
}

abstract sig Object {
  author: one Party,                  -- the signer the object names
  maker:  one Party,                  -- the party that produced it
  gen:    one Gen
}
abstract sig Record extends Object {}
sig RootChange extends Record { newRoot: one Device }
sig Checkpoint extends Record { cno: one Num, valid: set Passport }
sig Passport   extends Record { pno: one Num, dev: one Device,
                                rights: set Right, commanders: set Device }
abstract sig Message extends Object {}
sig Grant       extends Message { gchan: one Chan, reader: one Device }
sig Publication extends Message { pchan: one Chan, num: one Num, content: one Content }
sig Call        extends Message { target: one Device }

sig Execution { call: one Call }      -- the target of `call` executed it once

-- ---------------------------------------------------------------- frame
-- What every world has, whatever the axioms say.
fact Frame {
  all d: Device | d.held in d.received and d.from.Party = d.received
  -- An honest party signs only in its own name. An object whose maker is
  -- not its author is a forgery: bytes without a valid signature.
  all o: Object | o.maker in honest + Recovery implies o.author = o.maker
  maker.Recovery in RootChange        -- the recovery key signs nothing else
  no maker.Outsider & author.Outsider -- an outsider has no key of the bus
  no Recovery.knows
  met = ~met and no iden & met        -- a link has two ends
  all d: Device | d.opens[Publication] in d.knows
  all d: honest | d.opens.Content in d.held
}

fun honest: set Device { Device - Bus.compromised }

-- ------------------------------------------------- the view of one node
fun curGen[d: Device]: one Gen {
  let gs = (d.held & RootChange).gen | some gs implies G/max[gs] else G/first
}
fun root[d: Device]: set Device {
  curGen[d] = G/first implies Bus.firstRoot
  else { r: Device | some c: d.held & RootChange | c.gen = curGen[d] and c.newRoot = r }
}
fun cp[d: Device]: set Checkpoint { d.held & Checkpoint }
fun pass[d, x: Device]: set Passport { { p: d.held & Passport & cp[d].valid | p.dev = x } }

pred genuine[o: Object] { o.maker = o.author }

-- A node keeps a message for someone else when it is not its reader or target.
pred addressed[d: Device, m: Message] {
  m in Grant implies m.reader = d
  m in Publication implies (some g: d.held & Grant |
      g.author = m.author and g.gchan = m.pchan and g.reader = d)
  m in Call implies m.target = d
}

-- Two different objects of one author under one number.
pred clash[x, y: Object] {
  x != y and genuine[x] and genuine[y] and x.author = y.author and x.gen = y.gen
  and ( (x + y in RootChange)
     or (x + y in Checkpoint and x.cno = y.cno)
     or (x + y in Passport and x.pno = y.pno)
     or (x + y in Publication and x.pchan = y.pchan and x.num = y.num) )
}
pred recoveryStopped[d: Device] { some disj x, y: d.received & RootChange | clash[x, y] }
pred rootStopped[d: Device] {
  some disj x, y: d.received & (Checkpoint + Passport) |
    clash[x, y] and x.gen = curGen[d] and x.author in root[d]
}
fun stoppedDevices[d: Device]: set Device {
  { a: Device | some disj x, y: d.received & Publication |
      clash[x, y] and x.gen = curGen[d] and x.author = a }
}
pred halted[d: Device] { recoveryStopped[d] or rootStopped[d] }

-- Two records of the Root level that cannot both stand.
pred rootClash[x, y: Object] {
  clash[x, y] and x + y in RootChange + Checkpoint
}

-- Every check a message must pass at a node.
pred ok[d: Device, m: Message] {
  genuine[m]
  m.gen = curGen[d]
  some pass[d, m.author]
  not halted[d]
  m.author not in stoppedDevices[d]
  m in Publication + Grant implies Publish in pass[d, m.author].rights
  m in Grant implies Read in pass[d, m.reader].rights
  addressed[d, m] or d.from[m] = m.author
}
pred permitted[d: Device, c: Call] { c.target = d and c.author in pass[d, d].commanders }

-- ---------------------------------------------------------------- axioms
-- A5. There is one Root. It alone decides who is a member. Only the
-- recovery key stands above it. The Root signs only what the owner decided.
pred A5_Authority {
  all d: honest {
    lone root[d]
    all o: d.held & RootChange | o.author = Recovery
    all o: d.held & (Checkpoint + Passport) | o.author in root[d]
  }
  all o: Checkpoint + Passport |
    (o.maker in honest and genuine[o]) implies o in Bus.confirmed
}

-- A6. Everything signed belongs to a root generation. A past generation
-- has no force. Numbers only grow. An action is executed at most once.
pred A6_Generation {
  all d: honest {
    all o: d.held | o.gen = curGen[d]
    lone cp[d]
    all h: cp[d], c: d.received & Checkpoint |
      (genuine[c] and c.gen = curGen[d] and c.author in root[d])
        implies not N/lt[h.cno, c.cno]
  }
  all c: Call | c.target in honest implies lone call.c
}

-- A7. Root, checkpoint, passport, message: the lower is verified against
-- the upper.
pred A7_Direction {
  all d: honest {
    all p: d.held & Passport | p in cp[d].valid
    all m: d.held & Message | some pass[d, m.author]
    all e: Execution | e.call.target = d implies e.call in d.held
  }
}

-- A8. A relay stores only what it received from its author. A carrier
-- outside the bus learns no content.
pred A8_Intermediary {
  no Outsider.knows
  all d: honest, m: d.held & Message |
    not addressed[d, m] implies d.from[m] = m.author
}

-- A10. Content is learned only by the readers the sender named.
pred A10_Secrecy {
  all p: Party, c: p.knows | some pub: Publication {
    pub.content = c
    pub.maker = p or (some g: Grant |
      g.maker = pub.maker and g.gchan = pub.pchan and g.reader = p)
  }
}

-- A11. A recipient knows which device created a message. One signed
-- object opens to the same content for every reader of it.
pred A11_Authenticity {
  all d: honest, o: d.held | genuine[o]
  all d: honest, p: d.opens.Content | d.opens[p] = p.content
}

-- A12. Nodes that received the same records reach the same state.
pred A12_Convergence {
  all disj d1, d2: honest |
    d1.received & Record = d2.received & Record implies d1.held & Record = d2.held & Record
}

-- A13. Two nodes that meet compare their Root records, and different
-- records under one number halt. A node that receives two different
-- objects of one author under one number stops the author and everything
-- that rests on it.
pred A13_Contradiction {
  all disj d1, d2: honest | d2 in d1.met implies
    all x: d1.held, y: d2.held |
      (rootClash[x, y] and x.gen = curGen[d1] and y.gen = curGen[d2])
        implies (halted[d1] and halted[d2])
  all d: honest {
    halted[d] implies (no d.held & Message and no e: Execution | e.call.target = d)
    no m: d.held & Message | m.author in stoppedDevices[d]
  }
}

-- A14. A member does harm only within its rights.
pred A14_DamageLimit {
  all d: honest {
    all m: d.held & (Publication + Grant) | Publish in pass[d, m.author].rights
    all g: d.held & Grant | Read in pass[d, g.reader].rights
    all e: Execution | e.call.target = d implies permitted[d, e.call]
  }
}

-- A18. No refusal stays: what passes every check is accepted, and an
-- accepted permitted call is executed.
pred A18_NoDeadEnds {
  all d: honest {
    all m: d.received & Message | ok[d, m] implies m in d.held
    all c: d.held & Call | permitted[d, c] implies some call.c
  }
}

pred AllAxioms {
  A5_Authority and A6_Generation and A7_Direction and A8_Intermediary
  and A10_Secrecy and A11_Authenticity and A12_Convergence
  and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds
}

-- --------------------------------------------------------- 1. consistency
-- A world in which everything the bus exists for has happened.
pred Witness {
  AllAxioms
  -- the Root was changed, and something of the old generation is still around
  some d: honest | curGen[d] != G/first and some o: d.received | o.gen = G/first
  -- a publication was read by a reader the source named
  some disj s, r: honest, p: Publication |
    p.author = s and p in r.held and addressed[r, p] and p.content in r.knows
  -- a relay stores a publication it cannot read
  some x: honest, p: Publication |
    p in x.held and not addressed[x, p] and p.content not in x.knows
      and RelayRight in pass[x, x].rights
  -- a call was executed by an honest target
  some e: Execution | e.call.target in honest and e.call.author != e.call.target
  -- a device was revoked, and its publication is refused
  some d: honest, p: Passport, m: Publication |
    genuine[p] and p in d.received and p not in cp[d].valid and p.gen = curGen[d]
      and m.author = p.dev and genuine[m] and m in d.received and m not in d.held
  -- two honest nodes have met; a third node was shown two publications
  -- of one device under one number and stopped that device
  some disj d1, d2: honest | d2 in d1.met and not halted[d1] and not halted[d2]
  some d: honest | some stoppedDevices[d] and not halted[d]
  -- an adversary acts: a compromised member, a forgery, an outsider
  some Bus.compromised
  some d: honest, o: d.received | not genuine[o]
}
run Witness for 5 but 15 Object, 2 Gen, 3 Num, 2 Chan, 3 Content, 2 Execution

-- -------------------------------------------------------- 2. independence
-- For every axiom: a world where it fails and all the others hold.
pred Without_A5  { not A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A6  { A5_Authority and not A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A7  { A5_Authority and A6_Generation and not A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A8  { A5_Authority and A6_Generation and A7_Direction and not A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A10 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and not A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A11 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and not A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A12 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and not A12_Convergence and A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A13 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and not A13_Contradiction and A14_DamageLimit and A18_NoDeadEnds }
pred Without_A14 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and not A14_DamageLimit and A18_NoDeadEnds }
pred Without_A18 { A5_Authority and A6_Generation and A7_Direction and A8_Intermediary and A10_Secrecy and A11_Authenticity and A12_Convergence and A13_Contradiction and A14_DamageLimit and not A18_NoDeadEnds }

run Without_A5  for 4 but 8 Object, 2 Gen, 2 Num
run Without_A6  for 4 but 8 Object, 2 Gen, 2 Num
run Without_A7  for 4 but 8 Object, 2 Gen, 2 Num
run Without_A8  for 4 but 8 Object, 2 Gen, 2 Num
run Without_A10 for 4 but 8 Object, 2 Gen, 2 Num
run Without_A11 for 4 but 8 Object, 2 Gen, 2 Num
run Without_A12 for 4 but 8 Object, 2 Gen, 2 Num
run Without_A13 for 4 but 8 Object, 2 Gen, 2 Num
run Without_A14 for 4 but 8 Object, 2 Gen, 2 Num
run Without_A18 for 4 but 8 Object, 2 Gen, 2 Num

-- -------------------------------------------------------- 3. consequences
-- Statements that left the list of axioms because they follow from it.

-- "Only the source lets read": whoever knows a content was named by the
-- maker of a publication that carries it, or made such a publication.
assert OnlyTheSourceLetsRead {
  AllAxioms implies
    all d: Device, c: d.knows | some pub: Publication | pub.content = c and
      (pub.maker = d or some g: Grant | g.maker = pub.maker and g.reader = d)
}
-- "Only the Root changes membership": a device counts as a member at an
-- honest node only by a passport the Root of that node signed.
assert OnlyTheRootChangesMembership {
  AllAxioms implies
    all d: honest, x: Device, p: pass[d, x] | p.maker in root[d] and p in cp[d].valid
}
-- "Trust only what a signature covers": an honest node holds no forgery,
-- and no message of a device that is not a member in its view.
assert NothingUnsignedIsTrusted {
  AllAxioms implies
    all d: honest, m: d.held & Message | genuine[m] and some pass[d, m.maker]
}
-- A revoked device publishes in vain.
assert RevokedPublishesInVain {
  AllAxioms implies
    all d: honest, m: d.held & (Publication + Grant) |
      some p: cp[d].valid | p.dev = m.author and Publish in p.rights
}
-- A call is executed at most once, by a target that permits its commander.
assert ExecutedOnceAndPermitted {
  AllAxioms implies
    all c: Call | c.target in honest implies
      (lone call.c and (some call.c implies c.author in pass[c.target, c.target].commanders))
}

-- One membership: two honest nodes that have met, are not halted, and are
-- at the same generation and checkpoint number count the same devices as
-- members.
assert OneMembership {
  AllAxioms implies
    all disj d1, d2: honest | (d2 in d1.met and not halted[d1] and not halted[d2]
        and curGen[d1] = curGen[d2] and some cp[d1] and cp[d1].cno = cp[d2].cno
        and (all c: cp[d1] + cp[d2] | genuine[c] and c.gen = curGen[d1]))
      implies cp[d1] = cp[d2]
}
-- One content: two honest readers of one publication decrypt the same.
assert OneContent {
  AllAxioms implies
    all disj d1, d2: honest, p: Publication |
      (some d1.opens[p] and some d2.opens[p]) implies d1.opens[p] = d2.opens[p]
}

check OneMembership                for 5 but 10 Object, 2 Gen, 3 Num
check OneContent                   for 5 but 10 Object, 2 Gen, 3 Num
check OnlyTheSourceLetsRead        for 5 but 10 Object, 2 Gen, 3 Num
check OnlyTheRootChangesMembership for 5 but 10 Object, 2 Gen, 3 Num
check NothingUnsignedIsTrusted     for 5 but 10 Object, 2 Gen, 3 Num
check RevokedPublishesInVain       for 5 but 10 Object, 2 Gen, 3 Num
check ExecutedOnceAndPermitted     for 5 but 10 Object, 2 Gen, 3 Num

-- ------------------------------------------------------------- 4. probes
-- A check that passes proves nothing if its premise can never hold. Each
-- probe is a world in which a consequence fails once the axiom it rests on
-- is taken away; every probe must find a world.
pred Probe_TwoMemberships {
  Without_A13
  some disj d1, d2: honest | d2 in d1.met and not halted[d1] and not halted[d2]
    and curGen[d1] = curGen[d2] and some cp[d1] and cp[d1].cno = cp[d2].cno
    and (all c: cp[d1] + cp[d2] | genuine[c] and c.gen = curGen[d1])
    and cp[d1] != cp[d2]
}
pred Probe_TwoContents {
  Without_A11
  some disj d1, d2: honest, p: Publication |
    some d1.opens[p] and some d2.opens[p] and d1.opens[p] != d2.opens[p]
}
pred Probe_ReadWithoutGrant {
  Without_A10
  some d: Device, c: d.knows | no pub: Publication | pub.content = c and
    (pub.maker = d or some g: Grant | g.maker = pub.maker and g.reader = d)
}
pred Probe_ExecutedTwice {
  Without_A6
  some c: Call | c.target in honest and not lone call.c
}
run Probe_TwoMemberships   for 5 but 10 Object, 2 Gen, 3 Num
run Probe_TwoContents      for 5 but 10 Object, 2 Gen, 3 Num
run Probe_ReadWithoutGrant for 5 but 10 Object, 2 Gen, 3 Num
run Probe_ExecutedTwice    for 5 but 10 Object, 2 Gen, 3 Num
