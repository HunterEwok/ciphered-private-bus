<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Relay model

A Quint [model](relay.qnt) of a member relay (Section 11 of the
[specification](../../docs/spec/requirements.md) and Appendix B, Section B.10): one relay serving
one bus, and what it accepts on which link, stores, replaces, evicts, refuses, serves, forwards and
forgets. Publications with their retention depth, key grants with generation, floor, request nonce
and key commitment, key requests, join requests, calls and stream chunks arrive from a network that
also delivers forged objects and objects on the wrong link. The relay keeps quotas per member and per
bus with the eviction order and the fair share of R-REL-4, links with and without streams, and
forgets a revoked device and, when its own relay right ends, the whole bus. It is the fifth of the
small models of gate G0. [Abstractions](#abstractions) lists every abstraction.

This model checks the honest relay. That a relay behaving arbitrarily cannot break the properties of
Section 3.2 (R-REL-10) is checked in the other models: their network is a pool that delivers any
object any number of times, in any order, or never, which is what a hostile relay can do.

## Instances

| Instance | Devices | Channels | Numbers | Depth | Sizes | Generations | Member limit | Bus limit | Arrivals | Revocations | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | 1, 2, 3 | one per device, a second of device 1 | 3 | 0..2 | 1, 2 | 2 | 3 | 4 | 12 | 3 | Simulator in CI, witnesses |
| `tiny` | as `small` | as `small` | 3 | 0..2 | 1, 2 | 2 | 3 | 4 | 8 | 2 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

A grant, a key request and a join request take one unit. "Revocations" counts the revocations of
devices and the end of the relay's own relay right together. The inductive instances `tiny_ind` and
`small_ind` have the sizes of `tiny` and `small`.

### Why `small` is large enough

Every property relates at most the following roles at the same time, and `small` holds each:

- three devices, each a possible source of one channel and a reader of the others: a source, a reader
  that holds its grant and one that does not (`servedOnlyGranted`); two readers of one source, so that
  a grant of a higher generation for one deletes the lower one of the other, and two commitments under
  one generation meet (`oldGenGone`, `proofKept`); or three members that share the bus, so that the
  largest is above the average while a third is within its share (`fairShare`, scenario
  `fairShareTest`). A device revoked while two others keep exchanging objects needs three as well
  (`revokedPurged`). A fourth device repeats one of these roles: three members already give a largest,
  a member above the average and one within its share, and two largest members tied above the average
  (2, 2 and 1 units with the incoming object, scenario `tieTest`);
- a second channel of device 1: all channels of one source share its member limit and meet in one
  eviction order, so the order across channels (the channel of the oldest publication loses its lowest
  number) has both outcomes against the order within a channel (`evictOrder`, `oneVictim`, scenario
  `twoChannelsTest`, probe `evict_lowest_any`), and a proof against the source stops both channels
  (scenario `stopTest`). A third channel of one source repeats the comparison of two: the order reads
  one oldest publication per channel;
- three publication numbers and depths 0 to 2: a third publication at depth 2 drops the oldest, a
  newer one at depth 1 shrinks the window, an older one arrives inside the window or outside it, and a
  newest one at depth 0 empties it (`retentionHolds`, `nothingTransient`, witnesses `witnessShrink`,
  `witnessLateKept`); a late publication below a stored one of its channel can be stored, or refused
  because it would evict the newer one (`newestKept`, witness `witnessLateRefused`);
- sizes 1 and 2, so that one arriving object can need two victims in each phase (witness
  `witnessBusTwice`), and the largest member and the member of the oldest publication can differ
  (probe `unfair`);
- a member limit of 3 and a bus limit of 4: since 4 is less than twice 3, two members each within its
  own limit can fill the bus (rule 3), and since 4 is more than 3, a single member reaches its own limit
  first (rule 2). With 4 every outcome of rule 3 is reachable: a largest member above the average loses
  objects; no member is above the average (2, 2 and 2 units with the incoming object); and the incoming
  object is all that is left of the largest member (1 sends 2 units while 2 holds 2 and 3 holds 1,
  scenario `onlyIncomingTest`), which needs a bus limit below twice the largest size. An object within
  its member's equal share still overflows the bus at either size (`Progress`: one unit from a third
  member while the others hold 3 and 1, two units from a second member while the other holds 3);
- two generations, floors from the first number to one above the last, two commitments, and nonces 1
  and 2 for key requests and 0 to 2 for grants, so that a grant answers the request, answers another
  one, or answers none: every comparison of R-REL-3 has both outcomes (`latestGrant`, `floorPurge`,
  `reqDeleted`, `proofKept`, `relayFloor`); a publication of the lower and of the higher generation
  meets a grant of the other (`relayFloor`, `retentionHolds`, scenarios `newGenTest`, `genPurgeTest`);
- three introduction keys, so that a member holds two join requests and a third request of the member
  evicts the older one, not the member's publication (`joinsOnly`, scenario `joinOverflowTest`). Two
  join requests of one introduction key from two acceptors are two keys of two members and never
  compete: each pays for its own;
- twelve arrivals: the store holds at most four objects (the bus holds four units and each object takes
  at least one), and the rules read arrival numbers only through their order, which `indInit` draws
  freely.

Further devices, numbers, generations or arrivals repeat one of these sequences, and the proof covers
them from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `onlyVerified` | R-REL-2, B.10 rule 1 | an object is stored only with a valid signature, from the link of its signer, which is neither revoked nor stopped, while the relay serves the bus |
| `nothingTransient` | R-REL-8, R-CH-12 | publications of depth 0 are never stored; calls, replies and chunks have no storage at all |
| `servedOnlyGranted` | R-REL-5, R-REL-8, N5 | a channel's publications and live chunks go only to a reader with a grant of it, or to its source |
| `revokedPurged` | R-REL-6, P5 | nothing is stored from or for a revoked device, nothing is accepted from or sent to it |
| `stoppedPurged` | R-MEM-19 | a source proven to have signed two commitments under one generation is stopped: nothing stored from or for it, no link to it |
| `unlistedEmpty` | R-REL-6 | a relay without the relay right stores nothing and has no link |
| `quotasHold` | R-REL-4 | no member exceeds its limit and the bus does not exceed its own |
| `fairShare` | R-REL-4, P14, B.10 rule 3 | a member within its equal share never loses an object to another member's object; each eviction of the bus phase takes from the member that occupies the most (the smaller identifier on a tie), above the average |
| `evictsOnlyOwn` | R-REL-4, B.10 rule 2 | a member over its own limit evicts only its own objects |
| `evictOrder` | R-REL-4, B.10 rules 2, 3 | each eviction takes the first of its member's objects in the order publications, join requests, key requests, grants; among publications the channel of the oldest one loses its lowest number, the other kinds go oldest first |
| `oneVictim` | R-REL-4, C1 | arrival numbers are distinct, so every member with objects has exactly one next victim, among all its objects and among its join requests, however many channels it has |
| `newestKept` | R-REL-4, B.10 rule 2, R-CH-10 | a stored publication never evicts one of its channel with a higher number: a late publication that would have to is refused |
| `joinsOnly` | R-JOIN-7, B.10 rule 3 | a join request evicts only join requests of its own member, in the member phase and in the bus phase |
| `refusedNothing` | R-REL-4 | an object that ends refused evicts nothing |
| `latestGrant` | R-REL-3 | a grant replaces the held one only with a generation not less, and not with a lower floor at equal generation |
| `proofKept` | R-REL-3, R-MEM-19 | two commitments under one generation of a channel, the held grant of the same reader included, leave a proof against the source, whatever the quotas |
| `oldGenGone` | R-REL-3 | a grant of a higher generation than the channel's highest deletes the grants of the other readers |
| `grantsCurrent` | R-REL-3 | every held grant is of its channel's highest generation: a grant below it is dropped on arrival, whoever its reader is |
| `floorPurge` | R-REL-3 | a grant that raises the channel's floor deletes what is retained below it |
| `retentionHolds` | R-REL-3, R-CH-9, R-CH-10, R-CH-11 | a channel keeps at most as many publications as the depth of its newest, none above the newest, none below its floor, and, once it holds a grant, none of another generation than its highest grant |
| `relayFloor` | R-CH-9, R-REL-3 | no publication below the channel's floor, or of another generation than its highest grant, is accepted |
| `reqDeleted` | R-REL-3 | a key request is deleted once a grant with its nonce was forwarded |
| `replaceFrees` | R-REL-4 | an object that replaces its predecessor enters the quota step with the predecessor freed |
| `streamLinks` | R-REL-12 | no chunk over a link that does not carry streams |
| `liveFromSource` | R-REL-8 | a live chunk goes on only if it arrived on the link of its source |
| `unsignedFromSender` | R-REL-8, B.1 | an unsigned frame (a Nonce answer or a Refusal) goes on only if it arrived on the link of the device it names as its sender |

Step properties are checked by a monitor when the step is taken.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_verify` | Objects without a valid signature are stored |
| `any_link` | Objects are stored from any link, not only the signer's |
| `accept_revoked` | Objects from and for a revoked device are accepted, and its hello completes |
| `keep_revoked` | What is stored for a revoked device stays |
| `keep_unserved` | A relay without the relay right keeps its data and serves on |
| `store_depth0` | A newest publication of depth 0 is stored |
| `serve_ungranted` | Publications go to every connected device |
| `evict_other` | A member over its own limit evicts another member's object |
| `evict_newest` | A member's newest object of a kind is evicted first |
| `evict_by_arrival` | A channel's publications are evicted in arrival order, so a late older one outlives a newer one |
| `evict_lowest_any` | A member's publications are evicted lowest number first across its channels, not from the channel of the oldest one |
| `late_evicts` | A late publication evicts a newer one of its channel instead of being refused |
| `arr_reuse` | Objects are stored without advancing the arrival counter, so two objects tie and a member has no single next victim |
| `over_bus` | An object is stored although the bus stays over its limit |
| `replace_late` | A replacing object keeps its predecessor in the quota step, so it evicts other objects or is refused |
| `tie_larger` | On a tie for the largest member the larger identifier loses |
| `join_bus_any` | On a full bus a join request evicts its own member's publications |
| `join_evicts_any` | A join request evicts in the full order, publications first |
| `unfair` | On a full bus the victim is the member of the oldest publication, not the largest one above the average |
| `refuse_after_evict` | A refused object still evicts |
| `grant_downgrade` | A grant of a lower generation or a lower floor replaces the held one |
| `late_grant` | A grant of a generation below the channel's highest is stored for a reader that holds none |
| `no_commit_check` | Two commitments under one generation pass without a proof |
| `keep_stopped` | What is stored from or for a stopped source stays |
| `accept_stopped` | Objects from and for a stopped source are accepted, and its hello completes |
| `keep_old_gen` | A grant of a higher generation leaves the other readers' lower grants |
| `floor_no_purge` | A grant that raises the floor leaves the publications below it |
| `retain_all` | Retention depth is ignored |
| `relay_no_floor` | A publication below the channel's floor is stored again |
| `relay_old_gen` | A publication of another generation than the highest grant is stored |
| `grant_keeps_pubs` | A grant of a higher generation leaves the publications of another generation |
| `req_kept` | A key request stays after the grant with its nonce was forwarded |
| `chunk_no_streams` | A chunk is sent over a link that does not carry streams |
| `chunk_any_link` | A live chunk is forwarded from any link |
| `live_ungranted` | A live chunk is forwarded to a reader without a grant |
| `unsigned_any_link` | An unsigned frame is forwarded from any link |

`unfair`, `join_evicts_any`, `chunk_any_link`, `relay_no_floor`, `relay_old_gen`, `evict_by_arrival`,
`evict_lowest_any`, `join_bus_any`, `tie_larger`, `no_commit_check`, `replace_late` and `req_kept` need a specific
sequence and are checked by the fixed scenarios `unfairProbe`, `joinEvictsAnyProbe`,
`chunkAnyLinkProbe`, `relayNoFloorProbe`, `relayOldGenProbe`, `evictByArrivalProbe`,
`evictLowestAnyProbe`, `joinBusAnyProbe`, `tieLargerProbe`, `noCommitCheckProbe`, `replaceLateProbe`
and `reqKeptProbe` in [`scenarios.qnt`](scenarios.qnt): each passes under its defect and cannot
complete, or ends otherwise, on the correct model. The other scenarios show the largest member above
the average losing its oldest publication while a member within its share keeps its own; a tie for
the largest member; the incoming object refused as all that is left of the largest member; a member
over its limit evicting its own oldest publication, a late publication evicted before a newer one, and
a late publication refused, over its member's limit and on a full bus, rather than evicting a newer
one; two channels of one member, where the channel of the oldest publication loses its lowest number;
a join request evicting only the member's older join request, and on a full bus refused rather than
evicting its member's publication; a replacing grant taking its predecessor's place on a full bus; a
live chunk forwarded to a granted reader and an unsigned frame forwarded from its sender's link; a
request answered by a grant with its nonce; a higher generation deleting lower grants and stopping
lower publications, a publication of a newer generation than the grant not stored, and a grant of a
higher generation deleting publications of another; a floor that keeps a purged publication out; two
commitments stopping the source on both its channels; and revocation of a reader and of a source.
`witnessLiveForwarded`, `witnessBusRefused` and `witnessOnlyIncoming` are shown by the scenarios
`liveForwardWitnessTest`, `busRefusedWitnessTest` and `onlyIncomingWitnessTest`.

Non-vacuity witnesses, each expected to be violated: `witnessOwnEvict`, `witnessBusEvict`,
`witnessBusTwice` (two evictions in the bus phase of one step), `witnessRefused`, `witnessBusRefused`,
`witnessLateRefused`, `witnessOnlyIncoming`, `witnessShrink`, `witnessLateKept`, `witnessGrantReplaced`,
`witnessProofFound`, `witnessOldGenPurged`, `witnessFloorPurged`, `witnessGenPurged`, `witnessServed`,
`witnessReqAnswered`,
`witnessForwarded0` (a publication of depth 0 with a connected granted reader), `witnessLiveForwarded`,
`witnessUnsignedForwarded`, `witnessRevokedPurge`, `witnessUnlisted`.

## Abstractions

- Signatures are perfect: an arriving object either carries a valid signature of the device it names
  or not, and the relay can tell. The network delivers any object, forged or not, on any link, at any
  time, any number of times; a dishonest source may sign two commitments under one generation.
- Each device is a source of one channel label and a reader of the others, and device 1 has a second
  label; the channels of one source share its member limit and its eviction order. Devices are
  numbered, so "the smaller identifier" of rule 3 is the smaller number.
- Sizes are small units. Stored stream chunks are counted and evicted with their publication (R-CH-11,
  B.10 rule 2); how a relay fetches them on a link with streams from any holder, verified under the
  stream key, that it serves the opening publication only when it holds them all, and how a reader
  fetches them are the streams model's (R-STR-12).
- A proof against a source (two commitments under one generation) is kept outside the quotas and stops
  the source at the relay (R-MEM-19). The other kinds of proof reach the relay as proof objects, which
  the membership model carries; here they are the same stop.
- The relay's checkpoint is reduced to which devices are revoked and whether its own passport carries
  the relay right. Control-plane objects are stored outside `bus_bytes` and are not modelled; their
  exchange and the hello itself belong to the membership and Tamarin models.
- What the relay sends is checked by a monitor when it is sent. The order of what is served (grant
  first, then publications by number) is a delivery property for the simulator.
- Calls, replies, refusals and call stream chunks are one kind of frame for a target; live channel
  stream chunks and publications of depth 0 are another, for the readers of a channel.
- A reboot takes back the retained store; revocation has already deleted what no longer passes the
  checks, so a reboot only drops the links.
- The store is a table of `BUS_BYTES` entries, each empty or holding one object with its key. Every
  object takes at least one unit and the store stays within the bus limit, so the table holds every
  store the relay can have. Which entry holds an object means nothing: every rule reads an object by
  its key, kind and arrival number, a replacing object takes its predecessor's entry, and a new one
  takes the first empty entry.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-REL-1 | a node drops every other frame from a peer whose passport is not valid | `revokedPurged`; probe `accept_revoked` |
| R-REL-1 | the hello states whether the side carries streams | `hello`; `streamLinks` |
| R-REL-2 | the relay verifies the author's signature on every object it stores | `onlyVerified`; probe `no_verify` |
| R-REL-2 | it stores an object only if it arrived on the link of its signer | `onlyVerified`; probe `any_link` |
| R-REL-2, R-CH-9 | it applies the reader's rule to what it stores: nothing below the floor, nothing of another generation than the grant it holds | `relayFloor`, `retentionHolds`; probes `relay_no_floor`, `relay_old_gen`, `grant_keeps_pubs`; scenarios `floorTest`, `generationsTest`, `newGenTest`, `genPurgeTest`; witness `witnessGenPurged` |
| R-REL-2 | it forwards without storing what it cannot verify | `forward` stores nothing |
| R-REL-3 | publications retained per channel by the depth in the header | `retentionHolds`; probe `retain_all`; witnesses `witnessShrink`, `witnessLateKept` |
| R-REL-3 | the latest grant per (source, label, reader) | one object per key (`IndInv`); a replacing grant takes its predecessor's entry |
| R-REL-3 | a grant with a generation not less replaces the held one; at equal generation a lower floor is dropped | `latestGrant`; probe `grant_downgrade` |
| R-REL-3, R-MEM-19 | two commitments under one generation are a proof against the source, which is then stopped | `proofKept`, `stoppedPurged`; probes `no_commit_check`, `keep_stopped`, `accept_stopped`; scenario `stopTest`; witness `witnessProofFound` |
| R-REL-3 | a higher generation deletes the lower grants of the other readers | `oldGenGone`; probe `keep_old_gen`; scenario `generationsTest` |
| R-REL-3 | a grant of a generation below the channel's highest is dropped, so a reader that was not granted the new key is served nothing more | `grantsCurrent`; probe `late_grant`; scenario `lateGrantTest`; witness `witnessLateDropped` |
| R-REL-3 | a grant that raises the floor deletes what is retained below it | `floorPurge`; probe `floor_no_purge` |
| R-REL-3 | served after the reader's hello and after its key request | `serve` is enabled whenever the reader is linked |
| R-REL-3 | a key request is deleted when a grant with its nonce was forwarded or a new request arrives | `reqDeleted`; probe `req_kept`; one object per key; scenario `answeredTest` |
| R-REL-4 | quotas per bus and per member; whoever signed an object pays | `quotasHold`; probe `over_bus`; `payer` of each key |
| R-REL-4 | a replacing object frees its predecessor first | `replaceFrees`; scenario `replaceTest`; probe `replace_late` |
| R-REL-4 | eviction of the member's own objects in the fixed order, oldest first; the channel of the oldest publication loses its lowest number | `evictOrder`, `oneVictim`, `evictsOnlyOwn`; probes `evict_newest`, `evict_other`, `evict_by_arrival`, `evict_lowest_any`, `arr_reuse`; scenarios `ownLimitTest`, `byNumberTest`, `twoChannelsTest` |
| R-REL-4 | a publication that would evict a higher number of its own channel is refused | `newestKept`; probe `late_evicts`; scenarios `lateRefusedTest`, `lateBusTest`; witness `witnessLateRefused` |
| R-REL-4 | if nothing of the member is left, the object is refused | `decide`; witness `witnessRefused` |
| R-REL-4 | over the bus quota the member occupying most, above the average, loses objects; tie to the smaller identifier | `fairShare`; probes `unfair`, `tie_larger`; scenarios `fairShareTest`, `tieTest`; witness `witnessBusEvict` |
| R-REL-4 | the incoming object is never evicted; refused if it is all that is left of the largest or no one is above the average | `busStep`; scenarios `joinBusTest`, `onlyIncomingTest`; witnesses `witnessBusRefused`, `witnessOnlyIncoming` |
| R-REL-4, A10 | an object within its member's limit and equal share is stored | `Progress`; probes `probe_refuse_early_ind`, `probe_member_no_evict_ind` |
| R-REL-4 | the step is decided before anything changes | `refusedNothing`; probe `refuse_after_evict` |
| R-REL-5 | publications only to granted devices and the source | `servedOnlyGranted`; probe `serve_ungranted` |
| R-REL-6 | what is stored for a revoked device is deleted, nothing more accepted | `revokedPurged`; probes `keep_revoked`, `accept_revoked`; scenario `revokeTest` |
| R-REL-6 | a relay without the relay right deletes everything and serves no more | `unlistedEmpty`, `revokedPurged`; probe `keep_unserved` |
| R-REL-8 | calls, replies and stream chunks are forwarded to connected devices and not stored | `forward`, `nothingTransient` |
| R-REL-8 | a live chunk only from its source's link, only to granted readers | `liveFromSource`, `servedOnlyGranted`; probes `chunk_any_link`, `live_ungranted` |
| R-REL-8 | an unsigned frame only from the link of the device it names as its sender | `unsignedFromSender`; probe `unsigned_any_link`; scenario `unsignedTest`; witness `witnessUnsignedForwarded` |
| R-REL-9, R-JOIN-7 | join requests held, one per (acceptor, introduction key), evicting only join requests | `joinsOnly`; probes `join_evicts_any`, `join_bus_any`; scenarios `joinOverflowTest`, `joinBusTest` |
| R-REL-12 | no chunk over a link where either side carries no streams | `streamLinks`; probe `chunk_no_streams` |
| R-CH-10 | the depth of the newest publication governs; depth 0 is never retained | `retentionHolds`, `nothingTransient`; probe `store_depth0`; witness `witnessForwarded0` |
| R-CH-12 | depth 0 is forwarded to connected readers and not retained | `recvPub`; witness `witnessForwarded0` |

R-REL-7 (control-plane objects), R-REL-10 (an arbitrary relay, checked in the other models) and
R-REL-11 (several relays, simulator) are outside this model.

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states: an empty entry holds nothing, a stored object carries a
key and the fields of its kind and an arrival number already counted; no two objects share a key and
arrival numbers are distinct; both limits hold; nothing is
stored from or for a revoked device and no revoked device is linked; the same for a stopped source; a
relay without the relay right holds nothing and has no link; and a channel holds at most as many
publications as its governing depth, none above its newest number, none below its floor and, once it
holds a grant, none of another generation.

The eviction monitors of the quota step (`evictsOnlyOwn`, `joinsOnly`, `fairShare`, `evictOrder`,
`newestKept`) are proved as a lemma, not inside the step. The inductive instance sets
`STEP_MONITORS = false`. Every other monitor stays in the step. The lemma is ten parts of `evictPart`,
whose union is `evictBad`. Each part `ind_quota_<part>` shows, for every store of `IndInv` and every key
it does not hold, that the quota step `decide` does not violate that part. `ind_remove` shows that a
store of `IndInv` with any one entry removed is again a store of `IndInv`. That covers every store a
quota step starts from: the current one with its predecessor, publications below a floor or older
generations removed. Each part has a witness (`lemmaProbes` in `checks.json`): a mutant of the quota
step for which that part fails.

`Progress` (A10): an object of a member that may store, whose own limit leaves room for it once the
member phase has evicted what it may evict (for a join request, the member's other objects leave room
for it), and whose member stays within its equal share of the bus even at its limit, is stored,
whatever the other members hold. The premise reads only the store before the step, so a member phase
that refuses instead of evicting breaks it (`probe_member_no_evict_ind`), as does a relay that refuses
on a full bus without evicting (`probe_refuse_early_ind`). It covers publications newer than every
held one of their channel (a late one may be refused), grants, key requests and join requests; a
replacing object frees its predecessor first. `place` stores exactly when `decide` says so, given a
free arrival number.

`indInit` draws every variable one entry and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/relay/check.py simulate               # CI run
bash models/run-inductive.sh -M relay -m small_ind   # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model relay -Split -WorkDir <folder> -Java <path to java>
```
