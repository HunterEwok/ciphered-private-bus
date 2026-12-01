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

| Instance | Devices | Numbers | Depth | Sizes | Generations | Member limit | Bus limit | Arrivals | Revocations | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | 1, 2, 3 | 3 | 0..2 | 1, 2 | 2 | 3 | 5 | 12 | 3 | Simulator in CI, witnesses |
| `tiny` | as `small` | 3 | 0..2 | 1, 2 | 2 | 3 | 5 | 8 | 2 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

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
  a member above the average and one within its share, and a tie between two of them;
- three publication numbers and depths 0 to 2: a third publication at depth 2 drops the oldest, a
  newer one at depth 1 shrinks the window, an older one arrives inside the window or outside it, and a
  newest one at depth 0 empties it (`retentionHolds`, `nothingTransient`, witnesses `witnessShrink`,
  `witnessLateKept`);
- sizes 1 and 2, so that one arriving object can need two victims, and the largest member and the
  member of the oldest publication can differ (probe `unfair`);
- a member limit of 3 and a bus limit of 5: since 5 is less than twice 3, two members each within its
  own limit can fill the bus (rule 3), and since 5 is more than 3, a single member reaches its own limit
  first (rule 2); three members with 1, 3 and 2 units make the bus overflow by one while the first is
  within its share (`fairShare`, `evictsOnlyOwn`);
- two generations, two floors above the first number, two nonces (none and one) and two commitments:
  every comparison of R-REL-3 has both outcomes (`latestGrant`, `floorPurge`, `reqDeleted`,
  `proofKept`); two introduction keys, so that a member holds two join requests and a third evicts the
  older one (`joinsOnly`);
- twelve arrivals: the store holds at most five objects (the bus holds five units and each object takes
  at least one), and the rules read arrival numbers only through their order, which `indInit` draws
  freely.

Further devices, numbers, generations or arrivals repeat one of these sequences, and the proof covers
them from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `onlyVerified` | R-REL-2, B.10 rule 1 | an object is stored only with a valid signature, from the link of its signer after the hello |
| `nothingTransient` | R-REL-8, R-CH-12 | publications of depth 0 are never stored; calls, replies and chunks have no storage at all |
| `servedOnlyGranted` | R-REL-5, R-REL-8, N5 | a channel's publications and live chunks go only to a reader with a grant of it, or to its source |
| `revokedPurged` | R-REL-6, P5 | nothing is stored from or for a revoked device, nothing is accepted from or sent to it |
| `unlistedEmpty` | R-REL-6 | a relay without the relay right stores nothing and has no link |
| `quotasHold` | R-REL-4 | no member exceeds its limit and the bus does not exceed its own |
| `fairShare` | R-REL-4, P14 | a member within its equal share never loses an object to another member's object |
| `evictsOnlyOwn` | R-REL-4, B.10 rule 2 | a member over its own limit evicts only its own objects |
| `evictOrder` | R-REL-4, B.10 rules 2, 3 | a member's objects go in the order publications, join requests, key requests, grants, each oldest first |
| `joinsOnly` | R-JOIN-7 | a join request over its member's limit evicts only that member's join requests |
| `refusedNothing` | R-REL-4 | an object that ends refused evicts nothing |
| `latestGrant` | R-REL-3 | a grant replaces the held one only with a generation not less, and not with a lower floor at equal generation |
| `proofKept` | R-REL-3, R-MEM-19 | two commitments under one generation of a channel leave a proof against the source |
| `oldGenGone` | R-REL-3 | a grant of a higher generation than every held one deletes the lower ones of the other readers |
| `floorPurge` | R-REL-3 | a grant that raises the floor deletes what is retained below it |
| `retentionHolds` | R-REL-3, R-CH-10, R-CH-11 | a channel keeps at most as many publications as the depth of its newest, none above the newest |
| `reqDeleted` | R-REL-3 | a key request is deleted once a grant with its nonce was forwarded |
| `streamLinks` | R-REL-12 | no chunk over a link that does not carry streams |
| `liveFromSource` | R-REL-8 | a live chunk goes on only if it arrived on the link of its source |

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
| `join_evicts_any` | A join request evicts in the full order, publications first |
| `unfair` | On a full bus the victim is the member of the oldest publication, not the largest one above the average |
| `refuse_after_evict` | A refused object still evicts |
| `grant_downgrade` | A grant of a lower generation or a lower floor replaces the held one |
| `no_commit_check` | Two commitments under one generation pass without a proof |
| `keep_old_gen` | A grant of a higher generation leaves the other readers' lower grants |
| `floor_no_purge` | A grant that raises the floor leaves the publications below it |
| `retain_all` | Retention depth is ignored |
| `req_kept` | A key request stays after the grant with its nonce was forwarded |
| `chunk_no_streams` | A chunk is sent over a link that does not carry streams |
| `chunk_any_link` | A live chunk is forwarded from any link |

`unfair`, `join_evicts_any` and `chunk_any_link` need a specific sequence and are checked by the fixed
scenarios `unfairProbe`, `joinEvictsAnyProbe` and `chunkAnyLinkProbe` in
[`scenarios.qnt`](scenarios.qnt): each passes under its defect and cannot complete, or ends otherwise,
on the correct model. The other scenarios show the largest member above the average losing its oldest
publication while a member within its share keeps its own; a member over its limit evicting its own
oldest publication; a join request evicting only the member's older join request; a live chunk
forwarded to a granted reader; a request answered by a grant with its nonce; generations and
commitments of grants; and revocation of a reader and of a source.

Non-vacuity witnesses, each expected to be violated: `witnessOwnEvict`, `witnessBusEvict`,
`witnessRefused`, `witnessShrink`, `witnessLateKept`, `witnessGrantReplaced`, `witnessProofFound`,
`witnessOldGenPurged`, `witnessFloorPurged`, `witnessServed`, `witnessReqAnswered`,
`witnessForwarded0`, `witnessLiveForwarded`, `witnessRevokedPurge`, `witnessUnlisted`.

## Abstractions

- Signatures are perfect: an arriving object either carries a valid signature of the device it names
  or not, and the relay can tell. The network delivers any object, forged or not, on any link, at any
  time, any number of times; a dishonest source may sign two commitments under one generation.
- Each device is a source of one channel label and a reader of the others; a second label of one source
  shares nothing with the first. Devices are numbered, so "the smaller identifier" of rule 3 is the
  smaller number.
- Sizes are small units; stored stream chunks travel with their publication (R-CH-11).
- The relay's checkpoint is reduced to which devices are revoked and whether its own passport carries
  the relay right. Control-plane objects are stored outside `bus_bytes` and are not modelled; their
  exchange and the hello itself belong to the membership and Tamarin models.
- What the relay sends is checked by a monitor when it is sent. The order of what is served (grant
  first, then publications by number) is a delivery property for the simulator.
- Calls, replies, refusals and call stream chunks are one kind of frame for a target; live channel
  stream chunks and publications of depth 0 are another, for the readers of a channel.
- A reboot takes back the retained store; revocation has already deleted what no longer passes the
  checks, so a reboot only drops the links.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-REL-1 | a node drops every other frame from a peer whose passport is not valid | `revokedPurged`; probe `accept_revoked` |
| R-REL-1 | the hello states whether the side carries streams | `hello`; `streamLinks` |
| R-REL-2 | the relay verifies the author's signature on every object it stores | `onlyVerified`; probe `no_verify` |
| R-REL-2 | it stores an object only if it arrived on the link of its signer | `onlyVerified`; probe `any_link` |
| R-REL-2 | it forwards without storing what it cannot verify | `forward` stores nothing |
| R-REL-3 | publications retained per channel by the depth in the header | `retentionHolds`; probe `retain_all`; witnesses `witnessShrink`, `witnessLateKept` |
| R-REL-3 | the latest grant per (source, label, reader) | one slot per grant key |
| R-REL-3 | a grant with a generation not less replaces the held one; at equal generation a lower floor is dropped | `latestGrant`; probe `grant_downgrade` |
| R-REL-3 | two commitments under one generation are a proof against the source | `proofKept`; probe `no_commit_check`; scenario `generationsTest` |
| R-REL-3 | a higher generation deletes the lower grants of the other readers | `oldGenGone`; probe `keep_old_gen`; scenario `generationsTest` |
| R-REL-3 | a grant that raises the floor deletes what is retained below it | `floorPurge`; probe `floor_no_purge` |
| R-REL-3 | served after the reader's hello and after its key request | `serve` is enabled whenever the reader is linked |
| R-REL-3 | a key request is deleted when a grant with its nonce was forwarded or a new request arrives | `reqDeleted`; probe `req_kept`; one slot per request key; scenario `answeredTest` |
| R-REL-4 | quotas per bus and per member; whoever signed an object pays | `quotasHold`; the slot's second field is the payer |
| R-REL-4 | a replacing object frees its predecessor first | `place` starts from the store without the predecessor |
| R-REL-4 | eviction of the member's own objects in the fixed order, oldest first | `evictOrder`, `evictsOnlyOwn`; probes `evict_newest`, `evict_other`; scenario `ownLimitTest` |
| R-REL-4 | if nothing of the member is left, the object is refused | `decide`; witness `witnessRefused` |
| R-REL-4 | over the bus quota the member occupying most, above the average, loses objects; tie to the smaller identifier | `fairShare`; probe `unfair`; scenario `fairShareTest`; witness `witnessBusEvict` |
| R-REL-4 | the incoming object is never evicted; refused if it is all that is left of the largest or no one is above the average | `busStep`; `Progress` |
| R-REL-4 | the step is decided before anything changes | `refusedNothing`; probe `refuse_after_evict` |
| R-REL-5 | publications only to granted devices and the source | `servedOnlyGranted`; probe `serve_ungranted` |
| R-REL-6 | what is stored for a revoked device is deleted, nothing more accepted | `revokedPurged`; probes `keep_revoked`, `accept_revoked`; scenario `revokeTest` |
| R-REL-6 | a relay without the relay right deletes everything and serves no more | `unlistedEmpty`, `revokedPurged`; probe `keep_unserved` |
| R-REL-8 | calls, replies and stream chunks are forwarded to connected devices and not stored | `forward`, `nothingTransient` |
| R-REL-8 | a live chunk only from its source's link, only to granted readers | `liveFromSource`, `servedOnlyGranted`; probe `chunk_any_link` |
| R-REL-9, R-JOIN-7 | join requests held, one per (acceptor, introduction key), evicting only join requests | `joinsOnly`; probe `join_evicts_any`; scenario `joinOverflowTest` |
| R-REL-12 | no chunk over a link where either side carries no streams | `streamLinks`; probe `chunk_no_streams` |
| R-CH-10 | the depth of the newest publication governs; depth 0 is never retained | `retentionHolds`, `nothingTransient`; probe `store_depth0`; witness `witnessForwarded0` |
| R-CH-12 | depth 0 is forwarded to connected readers and not retained | `recvPub`; witness `witnessForwarded0` |

R-REL-7 (control-plane objects), R-REL-10 (an arbitrary relay, checked in the other models) and
R-REL-11 (several relays, simulator) are outside this model.

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states: a stored object carries the fields of its
kind and an arrival number already counted; both limits hold; nothing is stored from or for a revoked
device and no revoked device is linked; a relay without the relay right holds nothing and has no link;
and a channel holds at most as many publications as its governing depth, none above its newest number.

`Progress` (A10): an object of a member that, with the object, stays within its own limit and within
its equal share of the bus is stored, whatever the other members hold. The probe
`probe_refuse_early_ind`, whose relay refuses on a full bus without evicting, breaks it.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/relay/check.py simulate               # CI run
bash models/run-inductive.sh -M relay -m small_ind   # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model relay -Split -WorkDir <folder> -Java <path to java>
```
