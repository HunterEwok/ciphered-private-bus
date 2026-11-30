<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Membership model

A Quint [model](membership.qnt) of membership and authority by slot table: the Root of each
generation, root change by the recovery key, checkpoints, the slot table and its pages, passports,
the halt on contradiction, power loss of the Root and of the nodes, and an adversary that may hold
the root key of generation 1 or the recovery key. It is the first small model of gate G0: it
carries the inductive proof of the membership axioms, and the core model (`models/core`) is linked
to it by a monitor on every branch of the core's step. The header of `membership.qnt` lists every
abstraction.

## Roles

| Role | Device | What it is for |
| --- | --- | --- |
| Root of generation 1 | `r` | the only signer of checkpoints of generation 1 |
| Verifier | `a` | accepts checkpoints, pages and passports and decides who is a member; becomes the Root of generation 2 by root change |
| Member that changes | `b` | the device whose rights change and which is revoked (rules 7, 8, P5); the second node that A7 and P8 relate |
| Adversary | `x` | reorders, drops and replays every record; may be admitted as a member; with `THIEF` holds the root key of generation 1; with `STOLEN_RC` signs a second root change record of every later generation |

Every property relates at most the Root and two nodes at the same time:

- P5 and rule 7: one verifier and one revoked slot. The revoked slot may be the slot of the second
  node (`b`): a node's own revocation is still a slot of the table it verifies, and the rules read
  no other field of a slot than its entry, so `b` holding a node does not change what `a` decides
  about `b`'s slot.
- A7 (`convergence`) and P8: two nodes. After a root change `a` is the Root of generation 2, and
  `r` and `b` are the two nodes of generation 2, so every generation has a Root and two other
  nodes.
- Rule 0 (the Root sees a checkpoint of its key that it did not sign) needs only the Root.

A fourth device would repeat one of the two nodes. The proof covers them from every state of the
inductive invariant, not only reachable ones.

## Sizes

[`instances.qnt`](instances.qnt) fixes the sizes; `small` and `small_ind` are the agreed size.

| Parameter | Agreed | Why this is enough |
| --- | --- | --- |
| Generations | 3 | a root change record of generation 2, then 3, and a node that skips from 1 to 3; two records of one generation (stolen recovery key) |
| Checkpoint numbers | 0..4 | a number burned by a power loss of the Root (a range with a gap); two checkpoints out of order; a fork at one number followed by two honest checkpoints, the lag of the P8 boundary |
| Slots, page size | 4, 2 | slots of `r`, `a`, `b` and one burned slot; two pages, so that a rising target keeps one staged page and drops the other |
| Versions | 1..3 | admission, a change of rights, and a revocation of the same slot: the illegal transitions of rule 10 (a version that falls, a higher version with a "last changed" that does not rise, a revoked entry that changes) |
| Rights | 2 bits | losing one right while keeping the other differs from a revocation; a third bit repeats the second |
| Thief checkpoints per number | 2 | two different bodies at one number |

The rules compare numbers by order and equality, versions by order, and slots one by one, so a
larger value repeats one of these cases at a higher start.

## Properties

`safety` is the conjunction below. Properties of one step are checked by a monitor when the step
is taken (the variable `broken`).

| Invariant | Axiom | Property |
| --- | --- | --- |
| `noRollback` | A2 | a node's generation and checkpoint number never fall |
| `haltIsSticky`, `haltedIsInert` | A8 | a halted node stays halted in its generation and changes nothing |
| `revokedStays` | P5 | a revoked entry never changes again at a node |
| `targetNeverFalls` | rule 5' | the target never falls while it stays above the held checkpoint |
| `forkHalts` | A8, P8 | a fork a node is shown (rule 10') halts it |
| `oneUnderNumber` | A8, rule 0, rule 9 | the Root never signs two checkpoints under one number |
| `currentGeneration` | A2 | a node holds only records of its generation |
| `heldIsSigned` | A1, A3 | every held checkpoint is the honest Root's, or the thief's |
| `otherKeyIdle` | A1 | a node on the second root change record of a generation takes no checkpoint of it |
| `rootHonest` | rule 9, rule 10 | honest checkpoints never overlap and never make an illegal slot change |
| `revokedForever` | P5 | a slot revoked at or below a node's honest checkpoint is revoked there |
| `cacheValid` | rule 1, rule 8 | a node caches only the passport its entry names, one per slot |
| `convergence` | A7 | two nodes that processed the same records hold the same target |

`Progress` (A10) is checked as "the inductive invariant implies Progress": a node behind the last
checkpoint its Root signed always has a helpful input (that checkpoint, or a page of it it lacks),
and taking it lowers a rank that is 0 only when the node holds it.

## Rule 0 and the acceptance of the target

- **Rule 0 (amendments 4 and 6).** The Root never accepts a checkpoint. At the root device, a
  checkpoint of its generation above the last number the Root signed is foreign: the Root persists
  "halted", signs one checkpoint without a change (its last one's table and slot count, previous =
  its last, number = the larger of the foreign number and its next one) and halts its node with
  the pair, an ordinary proof of rule 10'. A power loss after "halted" or after the signature is
  finished by the next arrival; the Root signs at most one such checkpoint. If its node is already
  halted by rule 10', the Root only persists "halted". Scenarios `rootSeesThiefTest`,
  `rootSeesLowerThiefTest`, `rootStopPowerLossTest`; probe `root_adopts`.
- **Acceptance of the target is a state condition (amendment 5).** The target is accepted in the
  first event after which the node holds every page of it: when the target is set or rises, when a
  page is taken, and when rule 3 accepts a checkpoint. A target whose table equals the held one is
  accepted in the event that sets it. Scenario `equalTargetTest`; probes `no_complete` and
  `equal_wait` violate `Progress`.

## Non-guarantee: the boundary of P8 (N4)

A node holding a checkpoint T = (tp, t] of a second signer of the root key (a thief, or an honest
Root restored from an older state) halts when the first honest checkpoint H = (hp, h] that reaches
it has hp <= t: the ranges overlap, or H names t as its previous one with another chain. When the
node has skipped an honest number in (t, h), only the slot changes are compared, and the fork is
not noticed when T changed only the invitations, or a slot that the honest Root changed at least
twice after tp (its version and "last changed" are then above T's). Always noticed: a revocation,
a higher slot count, an equal version with other content, a lower version. The node then holds
the honest table. Scenarios `inviteForkLag1Test`, `inviteForkLag2Test`, `slotTwiceLag2Test`.

A restored Root halts by rule 0 as soon as it is shown a newer checkpoint of its key, in every
order: `restoredCopySignsFirstTest`, `restoredCopyMeetsFirstTest`, `restoredCopyMeetsLowerTest`.

## Checks

- [`check.py`](check.py) `simulate`: `safety` on every instance in `checks.json`, every probe
  violates `safety` (two by a fixed scenario that passes under the defect and fails on the model),
  every witness is reachable, the scenarios pass.
- [`inductive.qnt`](inductive.qnt): the inductive invariant without the thief, three obligations,
  the step split into its branches (`ind_<branch>`, one job each); the thief's branches and rule 0
  are checked to have no transition from it. `Progress` follows from it; its probes `page_lost`,
  `no_complete`, `equal_wait` violate it.
- State: every checkpoint record exists once, in the honest history or in the thief's pool; a
  node stores only the numbers of its checkpoint and target and where each lives (`cno`, `cf`, `ck`,
  `tno`, `tf`, `tk`), and reads the records through `view`. The inductive invariant therefore
  constrains numbers and single fields of the history, and looks up each record a node names once.
