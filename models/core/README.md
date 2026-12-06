# Core model

One state machine of the whole core of Ciphered Private Bus (gate G0):
every input of R-CORE-1 in every state of a node, the reaction of
Table 12.3, an adversary on the network, and host faults. The header of
`core.qnt` lists the abstractions.

| File | Content |
|---|---|
| `core.qnt` | The model: node state, `react(node, input)`, the adversary, invariants (`safety`), monitors |
| `instances.qnt` | Checked instances and one instance per deliberate defect (`probe_*`) |
| `scenarios.qnt` | Fixed scenarios that random simulation rarely produces, and the probe scenarios |
| `table.qnt` | Table 12.3 as the model implements it: the requirements of every cell, and the cells the model abstracts with the reason; `../../tools/spec/check_core_table.py` compares it with Table 12.3 and with the rows `react` dispatches on |
| `checks.json` | Instances, probes, witnesses and scenario probes the scripts run |
| `check.py` | Simulation, scenarios and probes |

## Non-vacuity

Each witness in `checks.json` names a behaviour the model must reach, so
that `safety` does not hold only because nothing happens. Bus creation and
root change are reached by random simulation of `small`. The others need
long, specific sequences (pairing, a hello, a delivered message, a call,
a stream, a call whose outcome stays unknown, a halt), so each is reached by
a fixed scenario of the correct model in `scenarios.qnt`, named after the
witness and ending in its negation (`"scenarioWitnesses"`); `check.py`
runs them with the other scenarios.

## Adversary and the assumption of each check

The network adversary delivers any frame on its link, any number of times,
in any order, or never, and sends from the compromised device `x`
anything `x` can sign. With `COPIED` it also holds the first device key of
an honest device.

The root key of generation 1 is held by the adversary only in instances
with `THIEF = true`. A stolen root key gives full control over the bus
until the Root is changed (N4): the thief can revoke every device with a
validly signed checkpoint, and it can delay a node until the honest Root's
numbering reaches a number of the thief's choosing (rule 10', scenario
`thiefGapDelayTest`). So the checks split as follows:

| Property | Adversary |
|---|---|
| Safety properties in `safety`, A8, P8 (forks of the Root noticed or within the stated boundary), P5 per node | With and without the root key (`THIEF` true and false) |
| A10, no dead ends (liveness), rules 5' and 10' | Without the root key (`THIEF = false`) |

Liveness of obtaining a checkpoint (rule 5') rests on this assumption: an
honest link that shows a pair at or above the node's target eventually
holds the target, and the Root issues finitely many checkpoints in the
interval considered.

## Instances and their sizes

Every size is the smallest that gives each role its own device.

| Role | Device |
|---|---|
| Root device of generation 1 | `r` |
| Member that may become the root device of a later generation; channel source; call target | `a` |
| Third device: commander in a's passport; a member that can fall behind or be introduced | `b` |
| Compromised device | `x` |

| Instance | Root key stolen | Generations | Slots | Checkpoints | Copied keys | Records kept (A7) | Check |
|---|---|---|---|---|---|---|---|
| `tiny` | no | 2 | 4 | 3 | none | yes | simulation |
| `thief` | yes | 2 | 4 | 3 | none | yes | simulation |
| `small` | yes | 3 | 6 | 3 | `a` | yes | simulation |
| `tiny_tlc` | no | 2 | 4 | 3 | none | no | exhaustive, TLC |

Two generations are the least that contain a root change; three in `small`
let a second change start from a generation that already had one. Four
slots hold the three honest devices and one more admission (a device admitted
again, or one the thief admits); six in `small` leave room for the second
root change.
Three checkpoint numbers give a checkpoint, its successor, and one that
skips a number. Pages hold two slots (`PAGE = 2`), so a table has pages
that change independently, and the room for staged pages is one table
(`STAGE = 3`). Slot s lies on page (s - 1) / `PAGE`. The scenarios use six
checkpoint numbers so a node can fall behind by more than one change, and
one slot per page (`PAGE = 1`) so that each slot change is a page of its
own.

## Translation to TLA+

The model's types make the intermediate representation larger than a
single JSON string can hold. `run-tlc.ps1` therefore compiles an instance
through `../stream-ir.js`, which writes the representation to a file, and
prints the TLA+ module with Apalache's `parse` (`"compile": "stream"` in
`checks.json`).

## Link to the small models

`link_membership.qnt` maps a state of the core to a state of the
membership model (`proj`) and checks every step of the core with the
monitor `linkMembership`: the pair of projected states is a stutter or one
step of the membership model, computed from that model's own reactions,
with none of its single-step properties broken. The core is not changed;
the link runs the core's `init` and `step` with auxiliary variables of
its own. The header of `link_membership.qnt` states every choice of the
projection. `link_instances.qnt` holds the link at the sizes of the
core's instances, each also with the second root change record of a
generation taken as the honest line (`_v2`). `make_link_scenarios.py`
writes `link_scenarios.qnt`: every scenario and probe of the core with
the monitor checked after each step.

A probe is caught by the link when its defect changes the state: the
probe `ignore_ver` changes only how its own property reads a passport in
`ignoreVerProbe`, and the link catches the same defect in `keepStaleProbe`,
where it leaves a stale passport in a cache.

`link_channels.qnt` links the core to the channels model. The channels
model keeps ghosts that no node holds (the nonce and floor of each key
request, the pending request of a reader, the generation that made its key
invalid), so the monitor `linkChannels` keeps the set of channels states
that agree with every core state so far, and accepts a core step when some
of them reaches, by a short sequence of channels steps, a state whose
observable part equals the projection of the new core state. One
publication with a new key is a rotation, the grants to the configured
readers and the publication; one checkpoint is the joins, departures and
passport versions it carries. The sequence is searched to length
`C_DEPTH` (4 in the link instances: a publication with a new key and two
configured readers is the longest, a rotation, two grants and the
publication), and a core event that needs a longer one is reported, not
passed (`depthBoundProbe` at length 2). Whether the channel is open is
fixed per instance, as in the channels model. The test module `ch_self` checks that the
restated channels steps accept every step of the channels model itself.
The link instance has one source, one root generation and one instance
per device, and publication numbers are persisted one by one (the channels
model's block of 1); the header of `link_channels.qnt` states every choice
of the projection.

The one-step obligations of the channels link (`make_link_ch_obligations.py`
writes `link_obl_channels.qnt`, one per branch of the core step) cannot
search: from a ghost channels state that shows the projection before the
step and satisfies the channels inductive invariant at the link instance,
a fixed order of channels steps (`canon`: the Root's versions, what the
source learns, the source's own steps, then the readers) must reach a
state that shows the projection after it. The fixed order is justified by
the monitor `linkChannelsFixed`, checked with `linkChannels` after every
step of the scenarios `channelTest`, `c1Revived`, `c3ReadLost`,
`c2NoRequestTest`, `c2NewPassportTest` (open channel) and `configuredCfg`
(configured channel): wherever the search finds a successor, the fixed
order finds one too. In the obligations whether the channel is open is a
free choice of the starting state, kept by the step, so one instance covers
open and configured channels; that instance enables the root-key thief and
a copied device key, so the thief and copied-key branches are taken.

The calls link (`make_link_calls.py` writes `link_calls.qnt`) restates the
steps of the calls model as functions of a state and keeps, after every core
step, the set of calls states that agree with what the core shows (`cBel`,
`linkCalls`): the target's slots, epoch, nonces issued, passport classes and
validity, each commander's phase, held nonce, known epoch, retries, resets,
the action, idempotence and key of the call in flight, its view of the
classes, and the bodies executed per commander. Nonce numbering, what was
shown in the open, call and body numbering and replies are found by a search
of `C_DEPTH` calls steps (3). The core sends a reply in the step of the call,
so every reply due is sent at once. The link starts when the target is
admitted and it and each admitted commander hold each other's passports.
Two instances: `lcall_scen_named` names r as a commander (CMDRS = {b, r});
the root's passport carries a user-presence key, so r is the calls commander
a, and b is b. `lcall_scen_unnamed` keeps r unnamed (CMDRS = {b}); r is the
calls root device with no class in the starting passport and signs with the
root key. The scenarios start from the core's own admission path, in which
the owner names the target's commanders, and compare the core's call
reactions with the calls rules: a call signed with the root key is not
retried (`k1RootRetryTest`, `k1RootMismatchTest`, `k1MonitorTest`, unnamed
instance), a stale-epoch refusal is taken when its claim reached the
commander first (`k2ClaimFirstTest`), an idle commander drops a nonce answer
(`k3IdleNonceTest`, `k3MonitorTest`), a reply to an earlier body of the
call in flight ends the call (`k6EarlierReplyTest`), and a call in flight to
the target ends when the target becomes a new instance with a new device key
(`k7NewInstanceTest`). Probes: under the core
mutants `keep_slot` and `no_nonce` (`replayProbe`) and `retry_conf`
(`confRetryProbe`) the monitor reports the step.

The one-step obligations of the calls link (`make_link_calls_obligations.py`
writes `link_obl_calls.qnt`, one per branch of the core step, at both
instances) cannot search either: from a ghost calls state that shows the
projection of a core state in which the link has started, a fixed order of
calls steps (`kCanon`: the target's passports, the target's host, each
commander's view and resets, each commander's own steps, what the target
receives, a call nobody may make) must reach a state that shows the
projection after the step. The monitor `linkCallsFixed`, checked after
every step of every calls scenario, justifies the order: wherever the
search finds a successor, the fixed order finds one too. A second
obligation per branch covers the start of the link: a step after which the
link has started shows the projection of the calls model's initial state.
The core runs at the obligation sizes with the root-key thief and a copied
device key.

## Running the obligations

One script runs one check of one branch for any link: `run-obl.sh` (Linux)
and `run-obl.ps1` (Windows), with the link, the obligation instance, the
mode and the branch. Every core variable starts as Apalache's `Gen(G)`; the
link's own variables hold the ghost state of the small model and the
projection; the precondition of the mode holds. Every map of a ghost
state of a small model starts as a map over its full domain (the domain of
the model's initial value) with an arbitrary value per key: `Gen(G)` makes a
function of at most G pairs, which no precondition that names a larger
domain admits. The modes and the verdict each one expects:

| Mode | Checks | Expected |
| --- | --- | --- |
| `init` | the precondition has a state at all (no step) | SATISFIABLE |
| `taken` | a step of the branch exists from it | ENABLED |
| `unchanged` | a step of the branch leaves the projection unchanged | UNCHANGED, or CHANGES THE PROJECTION (then the obligation runs) |
| `witness` | a step of the branch changes the projection | WITNESS FOUND |
| `obligation` | the step is a step of the small model (or a stutter) | HOLDS |
| `start`, `witstart` | from a state where the link has not started, the step starts it in the small model's initial state; such a step exists | HOLDS, WITNESS FOUND |
| `co` | the core-only properties of the step (calls, relay, streams) | HOLDS |
| `gap` | the gap property of the streams link | HOLDS |
| `progress` | A10 through the link, no step: the named input of the stage lowers the measure (below) | HOLDS |
| `initpre` | as `init`, with the named value of the instance as the precondition: finds which part of a precondition makes the check heavy | SATISFIABLE |

The precondition of the channels, calls, relay and enrollment obligations
includes the small model's inductive invariant at the link's size
(`link_ind`, `link_named_ind`, `link_unnamed_ind` of the small models); the
membership obligations use `tiny_ind` (`obl_tiny`) and `link_ind`
(`obl_thief`). The streams link checks three separate parts of the streams
model, to which the streams invariant does not apply: its obligations start
from every ghost state that shows the projection.

The queue (`run-obl-queue.sh`, `run-obl-queue.ps1`) runs the units of a
plan file one job at a time, with no time limit, and starts again where it
stopped: a job whose output holds a verdict is not run again. Per unit:
`init` once per link, instance and size; then `unchanged`; a branch that
leaves the projection unchanged then needs only `taken`, one that changes it
needs the `obligation`, whose witness is the violation of `unchanged`. A
`NO WITNESS`, `NEVER ENABLED` or `PRECONDITION EMPTY` is a gap to close with
a larger instance, never a pass. `make_obl_plan.py` writes the plan for two
machines.

## No dead ends (A10) through the link

A10 asks that from every reachable state some sequence of inputs completes
every permitted operation. Each small model proves it as `IndInv implies
Progress`: in every state a helpful input exists, and its outcome, computed
by the reaction (a pure function), lowers a rank. The core inherits it per
helpful input: from every state of the obligation precondition where the
small model's Progress premise holds, a named core input taken by a named
node lowers the lexicographic measure (failed nodes involved, the small
model's rank of the projection, minus the stage of the core path that
carries the helpful input). A strictly decreasing measure gives the
sequence, so no fairness is assumed (the method of helpful directions with
a ranking function, Manna and Pnueli). Each check is one reaction evaluated
in the state itself (`progress`, length 0), so Apalache, which has no
`ENABLED`, checks it as an invariant.

Membership (`link_obl_membership.qnt`, `obl_tiny`): a current instance with
a bus behind the last checkpoint L of its Root is served by the live Root:
LinkUp at the Root as responder, LinkUp at the node, LinkInit, LinkReply,
the node's hello below L, the Root's checkpoint L, then while the node
obtains L its page request and the page (`prog_<device>_<stage>`); a failed
node of the pair first starts. `progRoot_<device>` checks the core premise
`cpRootHolds`: a live Root holds the checkpoint L it signed last.

## Properties of the core alone

Some properties of the core concern state that no small model holds.
`make_core_obligations.py` writes `core_obl.qnt`: for each such property a
one-step obligation per branch of the core step, from an arbitrary state in
which the property holds, each with its witness (run by the link queue
below, link `core`).

| Property | Statement |
| --- | --- |
| `genChan` | a node holds no channel state of a lower root generation: every publication it retains as source, reader or relay, every grant and key request it holds as relay, and the latest grant it accepted as reader carry its generation (R-MEM-12, R-CH-9) |
