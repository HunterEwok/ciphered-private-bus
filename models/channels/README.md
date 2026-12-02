<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Channels model

A Quint [model](channels.qnt) of channels and publications (Section 9 of the
[specification](../../docs/spec/requirements.md)): one source and one channel; the channel key, its
rotation mark and grants; configured readers or an open channel; key requests and their answers;
publication numbers reserved in blocks; the window of every holder with its floor and retention
depth; the clearing publication; the source becoming invalid at a reader; subscriptions; and reboots.
It is the third of the small models of gate G0: it carries the inductive proof of the channel
properties, and the core model ([`models/core`](../core)) is linked to it by a monitor on every
branch of its step. [Abstractions](#abstractions) lists every abstraction.

## Instances

| Instance | Devices | Keys | Numbers | Depth | Block | Requests per reader | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | `a`, `b` (late), `n` (no read right at the start) | 3 | 5 | 0..2 | 2 | 2 | Simulator in CI, witnesses |
| `tiny` | as `small` | 2 | 4 | 0..2 | 2 | 1 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

The initial state chooses whether the channel has configured readers or is open, so every instance
covers both. In every instance the read right of each device may change twice (`MAX_RCH` = 2: taken away and given back). The inductive instances `tiny_ind` and `small_ind` have the sizes of `tiny` and `small`.

### Why `small` is large enough

The safety proof runs at `small_ind`. One source and one channel are enough: the source keeps its
numbers per channel (R-CH-8) and a reader keeps its values per channel (R-CH-9), so two channels share
no key, number or window, and a second source is a second channel. Within the channel every property
relates at most the following roles at the same time, and `small` holds a copy of each:

- three devices: a reader that leaves while it keeps running with what it holds (`rotateOnRemove`), a
  late device that joins once and in an open channel is a reader at once (`newReaderNew`, witness
  `witnessJoinedOpen`), and a device without the read right (`grantsToReaders`, `noReadNoKey`, probes
  `grant_no_read`, `read_unchecked`). The Root may reissue the passport of any device twice
  (`MAX_RCH` = 2 versions per device), with or without the read right: the right taken away and given
  back, or kept with other permits. Two versions are what a reader needs to skip the one without the
  right. A reader that loses the right erases its key and keeps its record, and a reader that passes to
  a version with the right asks anew and reads under the current key (`noReadNoKey`, probes
  `read_lost_keeps`, `request_on_return_only`, witnesses `witnessReadRegained`, `witnessReissueAsks`,
  scenarios `readRegainedTest`, `reissueJumpTest`, `permitReissueTest`, `readerFirstTest`). Two readers with the read right are what `grantBeforePublish` needs: granting one
  must not take the other off the list still to be granted. No property relates more than two
  readers;
- three keys: a key, its rotation after a removal, and a second rotation, so that a grant of a lower
  generation arrives after a higher one (`freshness`, probe `accept_old_grant`) and a reboot that
  loses the generation reuses it (`uniqueKeys`, probe `gen_not_persisted`);
- five numbers in blocks of 2, so that a reboot inside the first block skips to the second and the
  source still has numbers after it (`uniqueNumbers`, probe `no_block_skip`), and the sequence 1, 3, 2
  at depth 2 followed by a reboot fits (`windowFloor`, scenario `floorAfterEvictionTest`), and so does
  3, 4, 2, where trim removes the late 2 at once (scenario `lateTrimmedTest`);
- depths 0 to 2: three publications at depth 2 make trim evict one, a later one of depth 1 shrinks the
  window, and depth 0 is never retained (`retention`, probes `no_trim`, `late_depth0`);
- two requests per reader: one answered and one made after it, so that an old answer cannot end a newer
  request (`freshAnswer`, probe `any_answer`), or one lost in a reboot and the one made again
  (`rebootDropsPend`, scenarios `rebootPendTest`, `rebootAsksTest`).

Further devices repeat one of these roles, further keys repeat a rotation, and further numbers repeat a
block or a trim. The proof covers these from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `freshness` | R-CH-9 | P12: a reader's highest number and generation never fall while it is subscribed, also across reboots |
| `windowFloor` | R-CH-2, R-CH-9, R-CH-10 | P12: the floor never falls, and everything that leaves the window is below the new floor |
| `uniqueNumbers` | R-CH-8 | publication numbers increase strictly over the device key's life |
| `uniqueKeys` | R-CH-8 | a key generation is never used for two keys |
| `rotateOnRemove` | R-CH-5 | P5: nobody outside the readers holds the key of a new publication |
| `grantsToReaders` | R-CH-13 | P1: keys are granted only to readers: valid, with the read right, configured unless the channel is open |
| `noMarkedGrant` | R-CH-5 | while the mark is set, the marked key is granted to no one |
| `grantBeforePublish` | R-CH-5 | in a configured channel, a publication under a new key comes after its grant to every reader that was a reader when the key was made and still is |
| `newReaderNew` | R-CH-6 | P1: a reader added to a configured channel is granted only a key made after it was added |
| `acceptUnderHeldKey` | R-CH-9 | a publication is accepted only under the key the reader holds |
| `freshAnswer` | R-CH-16 | N7: the grant that ends a key request carries a floor not below the source's floor when the request was made |
| `noMarkedPublish` | R-CH-5 | the source publishes nothing while it has no key or the mark is set |
| `rebootDropsPend` | R-CORE-5, Table 12.1 | a reboot of a reader drops its pending key request |
| `keyPersisted` | R-CORE-5, Table 12.1 | a reboot of the source keeps the channel key it holds |
| `openAnswersOnly` | R-CH-5, R-CH-6 | in an open channel the source grants only in answer to a key request |
| `retention` | R-CH-7, R-CH-9, R-CH-10, R-CH-11 | at most `depth` retained publications, all in the window and under the key held, none of depth 0, none below a retained clearing publication |
| `noReadNoKey` | R-CH-13, Table 12.1 | a device whose own passport has no read right holds no key, nothing retained and no pending request |
| `srcErase` | R-CH-13 | a reader at which the source is not valid holds no key, nothing retained and no pending request |
| `subscribedOnly` | R-CH-17 | a reader that is not subscribed holds no channel record: no key, numbers, floor, depth, request or due key |
| `keyDue` | R-CH-9, R-CH-16 | a reader that saw a generation above the key it was last granted keeps its key due until a grant of that generation, across a replayed older grant and a reboot |

Step properties are checked by a monitor when the step is taken, as in the membership model.

`Progress` (A10) is proved from the inductive invariant: a reader of the channel with a pending key
request always has a helpful input, in order: a new key while the source must rotate, after which the
source may answer the request; the source's grant of the current key with the request's nonce; and the
reader accepting it, which ends the request because the current key's generation is not below the one
that made the reader's key due.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_rotate_on_remove` | A device leaves the readers and the source does not mark the channel |
| `mark_not_persisted` | The mark is lost in a reboot |
| `grant_removed` | The source grants the key to a device that had an earlier key and left or was removed from the configured readers |
| `grant_no_read` | The source grants the key to a device without the read right |
| `no_block_skip` | After a reboot the source reuses numbers of the reserved block |
| `gen_not_persisted` | A reboot loses the latest key generation |
| `accept_old_grant` | A reader accepts a grant of a lower generation |
| `accept_without_key` | A reader accepts a publication under a key it does not hold |
| `refill_moves_high` | A refill moves the highest number back |
| `high_not_persisted` | A reader loses its highest number in a reboot |
| `no_trim` | A reader retains more publications than the depth |
| `grant_marked` | The source grants a marked key |
| `floor_stays` | The floor stays where it is when trim evicts or a late clearing publication arrives |
| `publish_before_grant` | The source publishes under a new key before granting it to the configured readers |
| `grant_list_not_persisted` | A reboot loses the configured readers still to be granted the new key |
| `add_no_rotate` | Adding a configured reader does not mark the channel |
| `src_gone_keeps` | A reader keeps the key and the window when the source stops being valid |
| `any_answer` | Any grant ends the pending key request |
| `late_depth0` | A publication of depth 0 is accepted late into the window |
| `need_cleared_any` | Any accepted grant, also a replayed one of an older generation, ends a due key and the pending request |
| `read_unchecked` | Both the source and the reader skip the read right check |
| `unsub_keeps` | Unsubscribing keeps the channel record |
| `publish_marked` | The source publishes while the mark is set |
| `clear_keeps_lower` | A clearing publication keeps the lower ones |
| `reboot_keeps_pend` | A reader's reboot keeps the pending key request |
| `sub_unchecked` | A reader accepts a grant for a channel it has not subscribed to |
| `grant_keeps_old_window` | A grant of a new key keeps what was retained under the old one, without the floor |
| `key_not_persisted` | A reboot of the source loses its channel key |
| `open_unprompted` | In an open channel the source grants without a key request |
| `read_lost_keeps` | A reader that loses the read right keeps its key and what it retains |
| `request_on_return_only` | A reader asks anew only when its previous passport version lacked the read right, so one that skipped that version stays on the old key |
| `reboot_no_request` | After a start a reader asks anew only when it holds no valid key, so a request left pending by an unprompted grant is lost with a stale floor |

`accept_old_grant`, `refill_moves_high`, `no_trim`, `floor_stays`, `late_depth0`, `need_cleared_any`,
`clear_keeps_lower`, `read_unchecked`, `grant_keeps_old_window`, `request_on_return_only` and
`reboot_no_request` need a specific sequence and are checked by fixed scenarios in
[`scenarios.qnt`](scenarios.qnt). `read_unchecked` removes both checks, the source's and the reader's,
since the honest source never sends a grant the reader's own check could catch; the scenario shows that
`noReadNoKey` then fails. A new key's floor lies above every number of the old key, so the floor alone
already empties the old window; `grant_keeps_old_window` keeps the old window and skips the floor, and
the scenario shows that `retention` then fails.

Probes of `Progress`, each expected to violate it from the inductive invariant:

| Probe | Defect |
| --- | --- |
| `probe_reject_equal_gen_ind` | A reader rejects a grant of its own generation and key, so an answer never ends its request |
| `probe_answer_wrong_nonce_ind` | The source answers a key request without its nonce |
| `probe_rotate_blocked_ind` | The source cannot make a new key while the channel is marked |

The witnesses show that acceptance, refill, a late clearing publication, a clearing publication, a
shrinking depth, a rotation after a removal, an answered request, a new key accepted, a publication of
a higher key seen by a reader holding a key, a late member reading an open channel, a reader given
the read right back, and a reader that holds a key and asks anew on a reissued passport are reachable.
Four witnesses are reached by fixed scenarios ending in their negation: a new key accepted
(`newKeyWitnessTest`), a refill (`refillWitnessTest`), a shrinking depth (`shrinkWitnessTest`) and a
late clearing publication (`lateClearWitnessTest`), and so is the reissue (`reissueJumpWitnessTest`);
the others are reached by the simulator. The scenarios also show a
new key emptying the window, an open channel answering a late member, the source becoming invalid
and valid again, a late publication trimmed at once and not accepted again, a key made due by a newer
publication staying due across a replayed older grant and a reboot until the new key's answer, and a
pending request lost in a reboot and made again, and a request made anew after a start by a reader
that holds a key.

A reader that accepts a grant of a new key erases the window of the old key (R-CH-7). The floor rule
alone would remove it too: the grant of a new key carries a floor at or above the first number under
that key, and every publication of an older key is below it.

## Abstractions

What a green run of this model does and does not show:

- Signatures, the key commitment and sealing are perfect: a reader opens exactly the grants made to
  it, and nobody forges a publication, a grant or a key request. The network and every relay are a
  pool of every publication, grant and key request ever made; any of them reaches any node at any
  time, any number of times, or never. This is a relay that behaves arbitrarily except that it cannot
  forge (A4), and it serves old grants with the publications of their time (N7). A holder's sending of
  the latest grant and its retained publications after a hello (R-CH-11) is covered by the pool.
- One source and one channel (see above). Membership is two facts: a device is a valid member with the
  read right under the source's checkpoint (it leaves once, a late device joins once), and the source
  is valid at a reader (it may stop and start being valid). The membership model proves how these
  facts change. The Root's versions of a device's passport (`rrAt`, `rch`) are kept apart from the
  version the source holds (`srcV`, `rr`) and the one the reader holds (`pv`, its `rr`): each learns a
  later version on its own (`rightChange`, `srcRight`, `rdRight`), either one first, and either may skip
  versions, since a node holds only its latest checkpoint (R-MEM-5). The reader's record survives a
  reissue as it does on a real device.
- Whether the channel is open or has configured readers is fixed for a run and drawn at the start, so
  every instance covers both. Switching between the two (`set_readers`) goes through the same mark as
  adding or removing a configured reader, which the model covers.
- The key requests a reader made form a pool (`reqs`) that the source may answer at any later step. It
  stands for the reader sending a pending request again after every "reset nonces" event (R-CH-16):
  a request the source dropped because the reader was not yet a reader under its checkpoint is
  answered after the source accepts the later one.
- A key is named by its generation and a ghost identity, new for every key made. A grant carries the
  key, the reader, the floor and the nonce of the request it answers. Sealing epochs belong to the
  enrollment and core models: a grant the reader cannot open is one that never arrives, and the
  source's request for a newer sealing key claim (R-CH-16) is such a delay.
- Two keys under one generation from the source are a contradiction that R-MEM-19 handles; the honest
  source never makes them here.
- Data, padding and streams are not modelled; a publication is data or the publication without data,
  with a depth from 0 to 2.
- The source's own window follows the same rules as a reader's; its floor is the lowest number it
  retains or its next number.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-CH-2 | a grant carries the floor of the source | `grantTo` puts the source's floor; `windowFloor`; scenario `newKeyTest` |
| R-CH-5 | the mark on a removal, a reader no longer valid, a configured reader added or removed, or the application's ask; persisted | `leave`, `cfgAdd`, `cfgRemove`, `newKey`; `rotateOnRemove`, `newReaderNew`; probes `no_rotate_on_remove`, `add_no_rotate`, `mark_not_persisted` |
| R-CH-5 | while the mark is set the source grants and publishes nothing under the marked key | guards in `grantTo`, `publish`; `noMarkedGrant`, `noMarkedPublish`; probes `grant_marked`, `publish_marked` |
| R-CH-5 | the new key is granted to every configured reader at once; the list is persisted | `rotate`, `toGrant`; `grantBeforePublish`; probes `publish_before_grant`, `grant_list_not_persisted` |
| R-CH-5 | in an open channel the new key goes to each reader when its key request arrives | guard in `grantTo` (nonce of a request); `openAnswersOnly`; probe `open_unprompted`; scenario `openJoinTest` |
| R-CH-5 | a new key starts a new window; holders drop what is below its floor | `rotate` (the source's window), `onGrant`; scenario `newKeyTest` |
| R-CH-6 | an added configured reader gets only the new key; in an open channel a late member gets the current key | `newReaderNew`; probe `add_no_rotate`; witness `witnessJoinedOpen` |
| R-CH-7 | a reader erases the previous key and its window on a grant of a higher generation | `onGrant`; `retention`; probe `grant_keeps_old_window` |
| R-CH-8 | the generation and the number increase strictly; numbers reserved in blocks | `uniqueKeys`, `uniqueNumbers`; probes `gen_not_persisted`, `no_block_skip` |
| R-CH-9 | a grant only with a generation not below the reader's; at equal generation the same key | `grantOk`; `freshness`; probe `accept_old_grant` |
| R-CH-9 | the floor starts at the first grant's, rises with a higher grant floor and when publications leave; a reboot does not move it | `onGrant`, `onNew`, `onLate`, `rdReboot`; `windowFloor`; probe `floor_stays`; scenario `floorAfterEvictionTest` |
| R-CH-9 | a publication only under the key held, new or missing in the window; depth 0 only as new | `recvPub`; `acceptUnderHeldKey`, `retention`; probes `accept_without_key`, `late_depth0`, `refill_moves_high` |
| R-CH-9 | a publication of a higher key makes the key request due; the generation is persisted and only a grant of it ends that | `recvPub`, `onGrant`, `rdReboot`; `keyDue`; probe `need_cleared_any`; witness `witnessHigherSeen`; scenario `keyDueTest` |
| R-CH-9 | the values survive reboots and the source's invalidity | `rdReboot`, `srcGone`; probe `high_not_persisted`; scenario `srcGoneTest` |
| R-CH-10 | the depth of the latest publication governs; a clearing publication clears the lower ones and is retained | `onNew`, `onLate`; `retention`; probes `no_trim`, `clear_keeps_lower`; scenarios `shrinkTest`, `lateClearTest` |
| R-CH-13 | grants only to valid members with the read right; a recipient without the right rejects; when the source is not valid, keys, window and requests are erased, the values stay | `grantsToReaders`, `noReadNoKey`, `srcErase`; probes `grant_removed`, `grant_no_read`, `read_unchecked`, `src_gone_keeps` |
| R-CH-13 | a node whose own passport loses the read right erases its keys, window and requests, the values and the subscription stay; on every new own passport with the read right it asks anew, keeping its key, and reads what is retained under the current key | `rightChange`, `srcRight`, `rdRight`; `noReadNoKey`; probes `read_lost_keeps`, `request_on_return_only`; witnesses `witnessReadRegained`, `witnessReissueAsks`; scenarios `readRegainedTest`, `reissueJumpTest`, `permitReissueTest`, `readerFirstTest` |
| R-CH-16 | a key request stays pending until a grant with its nonce, which alone ends it; the answer's floor is fresh | `request`, `onGrant`; `freshAnswer`; probe `any_answer`; scenario `unpromptedKeepsRequestTest`; `Progress`; probes `reject_equal_gen_ind`, `answer_wrong_nonce_ind`, `rotate_blocked_ind` |
| R-CH-16 | the pending request is not persisted; after a start a reader with the read right asks anew for its subscribed channel, valid key or not | `rdReboot`; `rebootDropsPend`; probes `reboot_keeps_pend`, `reboot_no_request`; scenarios `rebootPendTest`, `rebootAsksTest` |
| R-CH-17 | grants only for a subscribed channel; unsubscribing erases the key and the record | `grantOk`, `unsubscribe`; `subscribedOnly`; probes `sub_unchecked`, `unsub_keeps` |
| R-CORE-5 | the source keeps its channel key across a reboot (Table 12.1) | `srcReboot`; `keyPersisted`; probe `key_not_persisted` |

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states these lemmas: key i has generation i, keys are
made in order and the first number under each is not below the one before, and a mark needs a key; a publication is under a
key made, below the next number, from the first number of its key and below the next key's first; the
source retains only publications of its current key; while the channel is not marked, a reader of
the current key in a configured channel is granted it or still to be, and only a key made and, for a
late device, only after it joined, makes a device a reader of it; a reader when the current key was made stays one
until the channel is marked; a device that is no longer a reader holds the current key only
while the channel is marked; a configured reader added after the current key was made waits for a new
key; the source and the reader each hold a version of the device's passport that the Root made, with
its read right; a grant is of a key made, never to a device without the read right, with a floor between the
first number of its key and the source's floor, and the answer to a request has a floor not below the
source's floor when the request was made; a reader that is not subscribed holds nothing, one at which
the source is not valid holds no key, window or request, and one that holds a key holds the key of its
latest grant with a floor at or above that key's first number; the generation that made a reader's key
due is one the source made, and the key stays due until a grant of it; and the window is as
`retention` says, with the floor at or above a retained clearing publication.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/channels/check.py simulate               # CI run
bash models/run-inductive.sh -M channels -m small_ind   # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model channels -Split -WorkDir <folder> -Java <path to java>
```
