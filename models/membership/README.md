<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Membership model

A Quint [model](membership.qnt) of membership and authority by slot table: the Root of each
generation, root change by the recovery key, checkpoints, the slot table and its pages, passports,
the halt on contradiction, power loss of the Root and of the nodes, and an adversary that may hold
the root key of one generation or the recovery key. It is the first small model of gate G0: it
carries the inductive proof of the membership axioms, and the core model (`models/core`) is linked
to it by a monitor on every branch of the core's step. The header of `membership.qnt` lists every
abstraction.

## Roles

| Role | Device | What it is for |
| --- | --- | --- |
| Root of generation 1 | `r` | the only signer of checkpoints of generation 1 |
| Verifier | `a` | accepts checkpoints, pages and passports and decides who is a member; may become the Root of a later generation by root change |
| Member that changes | `b` | the device whose rights change and which is revoked (rules 7, 8, P5); the second node that A7 and P8 relate; in `small` it may also become the Root of a later generation |
| Adversary | `x` | reorders, drops and replays every record; may be admitted as a member; with `THIEF` holds the root key of generation `THIEF_GEN` and signs rights of two values (`TRIGHTS`) and an entry that names a passport of any version up to its own, a revoked entry included; with `STOLEN_RC` signs a second root change record of every later generation |

The Root of generation 1 holds its own passport in slot 1 and signs checkpoint 1 when the bus is
created. A root change is two events, as Complete is (R-API-2): the root device accepts the record
and moves to the new generation with an empty table, and later issues its own passport with the
first checkpoint of the generation. A power loss between them may burn a number or a slot
(R-MEM-15); the passport then takes the next slot and the checkpoint the next number, and the Root
signs nothing else before it (scenarios `rootChangePowerLossTest`, `rootStartsWithOwnTest`). The
owner's record may skip a generation the honest owner never made, such as one a stolen recovery key
moved the root device to (scenario `rootSkipsStolenGenTest`).

Every property relates at most the Root and two nodes at the same time:

- P5 and rule 7: one verifier and one revoked slot. The revoked slot may be the slot of the second
  node (`b`): a node's own revocation is still a slot of the table it verifies, and the rules read
  no other field of a slot than its entry, so `b` holding a node does not change what `a` decides
  about `b`'s slot.
- A7 (`convergence`) and P8: two nodes. After a root change to `a`, `r` and `b` are the two nodes
  of the new generation (after one to `b`, `r` and `a`), so every generation has a Root and two
  other nodes.
- Rule 0 (the Root sees a checkpoint of its key that it did not sign) needs only the Root.

A fourth device would repeat one of the two nodes. The proof covers them from every state of the
inductive invariant, not only reachable ones.

## Sizes

[`instances.qnt`](instances.qnt) fixes the sizes; `small` and `small_ind` (in
[`inductive.qnt`](inductive.qnt)) are the agreed size.

| Parameter | Agreed | Why this is enough |
| --- | --- | --- |
| Generations | 3 | a root change record of generation 2, then 3, and a node that skips from 1 to 3; two records of one generation (stolen recovery key) |
| Root devices of later generations | `a`, `b` | the Roots of generations 2 and 3 on different devices, so that a device that was a Root becomes an ordinary node of the next generation |
| Generation of the stolen root key | 1 (`thief`), 2 (`thief_small`) | a Root created with the bus, and a Root created by root change, whose first checkpoint comes in a later event |
| Checkpoint numbers | 0..4 | a number burned by a power loss of the Root (a range with a gap); two checkpoints out of order; a fork at one number followed by two honest checkpoints, the lag of the P8 boundary |
| Slots, page size | 4, 2 | slots of `r`, `a`, `b` and one burned slot; two pages, so that a rising target keeps one staged page and drops the other |
| Versions | 1..3 | admission, a change of rights, and a revocation of the same slot: the illegal transitions of rule 10 (a version that falls, a higher version with a "last changed" that does not rise, a revoked entry that changes) |
| Rights, permits | one value each | no guard and no property here reads their value; a change of either raises the version, and the version is what an old passport is checked against |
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
| `cacheNotPersisted` | Table 12.1 | after a power loss a node other than the root device holds no cached passport of another device |
| `forkHalts` | A8, P8 | a fork a node is shown (rule 10') halts it, whichever of the two arrives first |
| `oneUnderNumber` | A8, rule 0, rule 9 | the Root never signs two checkpoints under one number |
| `currentGeneration` | A2 | a node holds only records of its generation |
| `rcHaltErased` | R-MEM-13 | a node halted on two root change records of its generation holds none of that generation's state, whichever way it learned of them |
| `liveRootHolds` | R-API-2, R-MEM-13 | the root device of a generation holds it with the Root's variant, is halted in it, or has moved past it |
| `rootHasPassport` | R-JOIN-8, R-MEM-17, R-API-2 | the root device, once its Root has signed a checkpoint, while its Root is not stopped by rule 0 and it holds its generation unhalted, holds a valid passport of its own |
| `oneSlotPerDevice` | R-JOIN-7 | the Root's table gives a device at most one valid slot |
| `rootHonest` | rule 9, rule 10 | honest checkpoints never overlap and never make an illegal slot change |
| `revokedForever` | P5 | a slot revoked at or below a node's honest checkpoint is revoked there |
| `cacheValid` | rule 1, rule 8 | a node caches only the passport its entry names, one per slot |
| `convergence` | A7 | two nodes that processed the same records of an honest Root hold the same target |

`Progress` (A10) is checked as "the inductive invariant implies Progress": a node behind the last
checkpoint its Root signed always has a helpful input (that checkpoint, or a page of it it lacks),
and taking it lowers a rank that is 0 only when the node holds it.

## Rule 0 and the acceptance of the target

- **Rule 0 (amendments 4 and 6).** The Root never accepts a checkpoint. At the root device, a
  checkpoint of its generation above the last number the Root signed is foreign: the Root persists
  "halted", signs one checkpoint without a change (its last one's table and slot count, previous =
  its last, number = the larger of the foreign number plus one and its next one) and halts its node
  with the pair, an ordinary proof of rule 10' (i): its number differs from the foreign one, so the
  two bodies differ even when the foreign one has no change, and its range contains the foreign
  number. Checkpoints are compared on their signed fields only. A power loss after "halted" or after the signature is
  finished by the next arrival; the Root signs at most one such checkpoint. If its node is already
  halted by rule 10', the Root only persists "halted". Scenarios `rootSeesThiefTest`,
  `rootSeesLowerThiefTest`, `rootStopPowerLossTest`, `sameBodyThiefTest`; probes `root_adopts`,
  `proof_at_n`.
- **Acceptance of the target is a state condition (amendment 5).** The target is accepted in the
  first event after which the node holds every page of it: when the target is set or rises, when a
  page is taken, and when rule 3 accepts a checkpoint. A target whose table equals the held one is
  accepted in the event that sets it. Scenario `equalTargetTest`; probes `no_complete` and
  `equal_wait` break the inductive invariant after one delivery of a checkpoint (a node is left
  with a target whose pages it all holds).

## Non-guarantee: the boundary of P8 (N4)

A node holding a checkpoint T = (tp, t] of a second signer of the root key (a thief, or an honest
Root restored from an older state) halts when the first honest checkpoint H = (hp, h] that reaches
it has hp <= t: the ranges overlap, or H names t as its previous one with another chain. When the
node has skipped an honest number in (t, h), only the slot entries are compared, and the fork is
not noticed when T changed only the invitations, or changed only slots whose version and "last
changed" in H are both above T's: one honest change of the slot after t suffices when T kept the
version, two when T raised it. Always noticed: a revocation, a higher slot count, an equal version
with other content, a lower version. The node then holds the honest table. A node that holds H
and is shown the lower T compares only T's frame, which carries its slot count and its one change
but not its table: a higher slot count, or a change of one slot that an honest Root cannot make
after T's entry, halts it (scenario `lowerForkTest`, probe `no_lower_check`); the whole tables are
compared only when a target is accepted. Whether the node notices T may therefore depend on the
order in which T and H reach it; this lies inside N4, so A7 (`convergence`) is checked for the
records of an honest Root, and the instances with the root-key thief check every other property. Scenarios `inviteForkLag1Test`, `inviteForkLag2Test`, `slotTwiceLag2Test`.

A restored Root halts by rule 0 as soon as it is shown a newer checkpoint of its key, in every
order: `restoredCopySignsFirstTest`, `restoredCopyMeetsFirstTest`, `restoredCopyMeetsLowerTest`.

## Checks

- [`check.py`](check.py) `simulate`: `safety` on every instance in `checks.json`, every probe
  violates `safety`, every witness is reachable, the scenarios pass.
- Probes, one deliberate defect each: `ignore_ver` (an old passport version is accepted), `no_halt`
  (a fork does not halt), `skip_impossible` (an impossible slot change is accepted), `no_prune`
  (a passport no longer valid stays cached), `lower_moves` (a lower checkpoint moves the target),
  `halted_accepts` (a halted node accepts a checkpoint), `accept_lower` (a lower checkpoint is
  accepted), `restart_rollback` (a power loss rolls the checkpoint back), `root_revive` (a revoked slot is changed
  again), `root_adopts` (the Root accepts a foreign checkpoint), `rc_halt_keeps` (a halt on two
  root change records keeps the generation's state), `rc_no_gen_check` (a root change completes
  at a device that already holds the new generation), `root_no_passport` (the Root signs checkpoints
  without a passport of its own device), `admit_twice` (a device gets a second valid slot), `restart_keeps_cache`,
  `keep_cache_on_gen` (the cache survives a generation change), `no_lower_check` (a lower
  checkpoint is not compared for a fork), `unhalt` (a second proof lifts a halt), `sign_same_no`
  (the Root signs twice under one number), `proof_at_n` (the Root's proof checkpoint takes the
  foreign number, so it may be the foreign record itself). `ignore_ver`, `skip_impossible`,
  `no_lower_check` and `proof_at_n` are found by fixed scenarios (`oldPassportProbe`,
  `revivedByPagesProbe`, `noLowerCheckProbe`, `proofAtNProbe`) that pass
  under the defect and fail on the model; the others by the simulator.
- Witnesses, each a behaviour that must be reachable: `witnessAccept`, `witnessHalt`,
  `witnessRootChanged`, `witnessBurn`, `witnessObtained` (a target obtained by pages),
  `witnessRevokedHeld`, `witnessMember` (scenario `memberWitnessTest`), `witnessRootStop` (scenario `rootStopWitnessTest`),
  `witnessCpHalt` (a halt by rule 10', scenario `cpHaltWitnessTest`).
- [`inductive.qnt`](inductive.qnt): the inductive invariant, three obligations, the step split
  into its branches (`ind_<branch>`, one job each).
  - Without the thief (`tiny_ind`, `small_ind`): the thief's branches and rule 0 are checked to
    have no transition from it. `Progress` follows from it; its probe `page_lost` violates it, and
    the probes `no_complete` and `equal_wait` break the invariant after one delivery of a
    checkpoint (`stepProbes` in `checks.json`).
  - With the thief (`thief_ind` at the size of `thief`, `thief_small_ind` at the size of
    `thief_small`; `inductive.thief` in `checks.json`): every branch is in the proof, the
    thief's own, the deliveries of its checkpoints, pages and passports, and rule 0 at the Root.
    The invariant adds the thief's pool, nodes that hold or target one of its checkpoints, halts
    by rule 10', and a Root stopped by rule 0 with at most its proof checkpoint. A10 is not
    claimed under the thief, since protection against a compromised root is a non-goal; there
    `Progress` holds trivially.
  - For the link to the core model: its obligation instance `obl_tiny` imports membership at the
    constants of `tiny_ind`; `link_ind` is the same size with the thief of generation 1 and a stolen
    recovery key, for the core branches only the thief enables; `link6_ind` has six nodes (two
    instances of each device, core `MAX_INC` 2), versions 1..4 and four thief checkpoints per number,
    as the link instance `link_thief`. Both are in `inductive.thief`.
- `convergence` (A7) is checked by the simulator only and is not part of the inductive
  invariant; with the thief it is not claimed (N4).
- State: every checkpoint record exists once, in the honest history or in the thief's pool; a
  node stores only the numbers of its checkpoint and target and where each lives (`cno`, `cf`, `ck`,
  `tno`, `tf`, `tk`), and reads the records through `view`. The inductive invariant therefore
  constrains numbers and single fields of the history, and looks up each record a node names once.
