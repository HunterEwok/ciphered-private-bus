<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 HunterEwok -->
# Streams model

A Quint [model](streams.qnt) of the one stream mechanism of the bus in its three uses (Sections 10.3
and 10.4 of the [specification](../../docs/spec/requirements.md)). A call stream between a commander
and a target: opened by the reply to a call, with a mode and a credit per direction, the rules whose
breach closes it, the limit on open streams with the commander's reservation, links with and without
streams, and every event that closes it. A live channel stream from a source to a reader: taken after
its opening publication, ended when the channel is marked for a new key. A stored channel stream:
complete before its opening publication, fetched by a relay and by a reader in a window. It is the
sixth of the small models of gate G0. [Abstractions](#abstractions) lists every abstraction.

## Instances

| Instance | Stream limit | Calls | Chunk numbers | Credit | Closing events | Stored chunks | Window | Purpose |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `small` | 2 | 3 | 4 | 2 | 3 | 3 | 2 | Simulator in CI, witnesses |
| `tiny` | 1 | 2 | 3 | 2 | 2 | 2 | 1 | Simulator in CI, TLC |
| `probe_*` | as `small` | | | | | | | One deliberate defect each; `safety` must fail (R-VER-2) |

"Credit" is the largest unspent credit of a direction, in units of one data chunk. The inductive
instances `tiny_ind` and `small_ind` have the sizes of `tiny` and `small`.

### Why `small` is large enough

Every property relates at most the following roles at the same time, and `small` holds each:

- a commander and a target, the two roles of a call stream; a chunk of each direction can be reflected
  back to its sender (`chunkBinding`, probe `no_dir`);
- a stream limit of 2: one open stream and one reservation fill the commander's places, so a third
  call is refused locally (`withinLimit`, scenario `limitTest`); after the commander's reboot the
  target still holds two streams and answers "too many" without closing either (`openKeepsStreams`,
  scenario `tooManyTest`); and the target closing one of two streams lets it reuse that number while
  the commander's side is still open (witness `witnessSidClash`). A third place repeats one of these;
- three calls: two that open streams and a third that meets the limit;
- four chunk numbers per direction: two data chunks accepted in order, a repeat, and a number that
  skips ahead (`orderedInOrder`, scenarios `orderedTest`, `skipTest`); in a lossy direction a higher
  number that replaces the chunk not taken and a lower one that is dropped (`lossyIncreasing`,
  scenario `lossyTest`); and the last number, kept for "end" (`lastForEnd`, scenario `lastNumberTest`);
- a credit of 2: two ordered chunks wait for the application at once, credit is granted for one while
  the other waits, and a credit chunk can raise the unspent credit above the largest value
  (`bufferBound`, `breakCloses`, scenario `creditTest`);
- three closing events: two "reset nonces" events close an idle stream while one with traffic stays,
  plus a halt, reboot, root change, invalid peer or link down (`resetOnlyIdle`, scenario `resetTest`);
- three stored chunks with a window of 2: a chunk arrives ahead of its turn and waits inside the
  window while the third is not yet requested (`windowBound`, scenario `storedTest`).

Every other node is a relay that
forwards chunks without storing them, which the relay model checks, and a network that delivers any
chunk any number of times, in any order, or never. Further streams, numbers or chunks repeat one of
these sequences, and the proof covers them from every state of `IndInv`, not only from reachable ones.

## Properties

| Invariant | Requirement | Property |
| --- | --- | --- |
| `withinLimit` | R-STR-6 | open streams and the commander's reservations stay within the limit at each node |
| `openKeepsStreams` | R-STR-6 | opening beyond the limit closes no stream |
| `streamsCarried` | R-STR-7 | the commander sends a call that requests a stream only while its link carries streams; each end of a call stream opens only while its own link carries streams; a reply that opens a stream after the commander's link came back without streams opens no side |
| `chunkBinding` | R-STR-1, R-STR-2 | a side accepts only chunks of its own call, sent by its peer |
| `orderedInOrder` | R-STR-3 | an ordered direction accepts only the number one greater than the previous |
| `lossyIncreasing` | R-STR-3 | a lossy direction accepts only a number greater than the highest accepted |
| `noLossyCredit` | R-STR-3 | no credit is accepted for a lossy direction |
| `creditRespected` | R-STR-4 | an honest sender sends, and a recipient accepts, ordered data only within the credit granted |
| `breakCloses` | R-STR-2, R-STR-5 | an authenticated chunk that breaks a rule closes the stream, whatever the branch the recipient takes; a chunk that breaks a rule of its own form closes it even with an older number |
| `endCloses` | R-STR-2, R-STR-5 | an accepted "end" closes the stream |
| `lastForEnd` | R-STR-2, R-LIM-3 | an honest sender keeps the last chunk number for "end" |
| `orderedNoLoss` | R-STR-3 | each accepted ordered data chunk adds one to what waits for the application |
| `bufferBound` | R-STR-4, R-CORE-4 | in an ordered direction, what waits for the application and the unspent credit fit in the credit granted |
| `chunkNumbersUnique` | R-STR-2, R-KEY-9 | an honest sender never uses a chunk number twice in a direction of a call, so the cipher nonce never repeats |
| `resetOnlyIdle` | R-STR-5 | "reset nonces" closes exactly the streams with no traffic since the previous such event |
| `eventCloses` | R-STR-5 | link down, a halt, a root change, an invalid peer and a reboot leave no stream of the node open |
| `callsEnd` | R-CALL-8, R-STR-6, R-MEM-9, R-MEM-12 | a halt, a root change, an invalid peer and a reboot end the commander's calls in flight and free their places; link down ends no call |
| `haltCloses` | R-STR-5 | a halted node has no open stream |
| `invalidCloses` | R-STR-5 | a node that knows its peer is no longer valid has no open stream with it |
| `endOnMark` | R-STR-10 | no data chunk of a live stream is sent after the channel is marked, and the source no longer holds a stream of a marked channel |
| `liveEndCloses` | R-STR-10 | a reader that accepts "end" no longer holds the stream |
| `liveOnce` | R-STR-10 | the source opens its live stream once; after a reboot of the source it is over |
| `openDepth` | R-STR-8 | the source opens a live stream only with depth 1 or more; depth 0 is refused |
| `takeRetained` | R-STR-9 | the reader takes a live stream only while it retains the opening publication |
| `liveForgets` | R-STR-9, R-CORE-6 | a reader keeps live stream state only while it holds the stream; a reboot of the reader forgets it |
| `liveGenuine` | R-STR-9, R-STR-11 | a reader accepts only live chunks signed under the stream key |
| `liveFromValid` | R-STR-9 | a reader accepts live chunks, "end" included, only from a valid source |
| `liveNewer` | R-STR-9 | a reader accepts a live chunk only with a number above the highest accepted, "end" included |
| `depthNonZero` | R-STR-12 | the relay rejects an opening publication with a count and depth 0 |
| `storedFromStreams` | R-STR-12 | the relay accepts a stored stream's opening publication only on a link with streams |
| `relayStoresVerified` | R-STR-12, R-REL-2 | a relay stores only chunks it requested, from any holder, that verify under the stream key |
| `servedComplete` | R-STR-12 | a relay serves the opening publication only when it holds every chunk |
| `chunksWithPub` | R-STR-12, R-CH-11 | a relay holds chunks only while it retains the opening publication |
| `fetchVerified` | R-STR-12 | a reader accepts only chunks it requested and that verify |
| `chunkGetChecked` | R-STR-12, R-REL-5, R-REL-12 | a holder answers a ChunkGet only after the hello, over a link with streams, to a device it serves the publication or to a valid member with the relay right |
| `windowBound` | R-STR-12 | a reader's requests in flight stay within its window |
| `fetchOrdered` | R-STR-12 | a reader delivers the chunks in number order |
| `hintOnly` | R-STR-12, R-JOIN-10 | a NotFound for a chunk, a lost link to a holder and an invalid holder end only the requests sent to it, never the fetch |

Step properties are checked by a monitor when the step is taken.

Probes, each expected to violate `safety`:

| Probe | Defect |
| --- | --- |
| `no_reserve` | The commander sends a call requesting a stream without a free place |
| `evict` | At the limit the target opens the stream by closing another |
| `reuse_sid` | The target opens a stream under a number already open with this commander |
| `overrun` | An honest sender sends ordered data without credit |
| `reuse_no` | A credit chunk does not consume a chunk number, so the next chunk reuses its nonce |
| `id_only` | A chunk is accepted by its stream number alone, from another call |
| `no_dir` | The recipient does not check the direction, so its own chunks reflected back are accepted |
| `lossy_any` | A lossy direction accepts a stale number |
| `no_credit_check` | A recipient accepts ordered data beyond the credit it granted (scenario `noCreditCheckProbe`) |
| `ordered_any` | An ordered direction accepts a number that skips ahead |
| `keep_on_break` | A chunk that breaks a rule leaves the stream open |
| `ordered_replace` | A newer ordered chunk replaces the one the application has not taken (scenario `orderedReplaceProbe`) |
| `reset_keeps_idle` | "Reset nonces" never closes an idle stream |
| `reset_closes_busy` | "Reset nonces" closes streams with traffic |
| `halt_keeps` | A halt leaves the node's streams open |
| `invalid_keeps` | A node that learns its peer is no longer valid leaves its streams open |
| `no_end_on_mark` | The source sends data on a live stream after the mark |
| `live_no_verify` | A reader accepts a live chunk without checking the stream key signature |
| `live_any_source` | A reader accepts live chunks from a source that is no longer valid |
| `accept_depth0` | A relay accepts a stored stream's opening publication of depth 0 |
| `relay_unrequested` | A relay stores a chunk it did not request |
| `relay_no_verify` | A relay stores a chunk without verifying it |
| `serve_incomplete` | A relay serves the opening publication before it holds every chunk |
| `keep_chunks` | A relay keeps the chunks after the publication leaves its window |
| `no_window` | A reader requests beyond its window |
| `accept_unrequested` | A reader accepts a chunk it did not request |
| `fetch_no_verify` | A reader accepts a chunk without verifying it |
| `amount_unchecked` | A data or "end" chunk that carries an amount of credit is accepted (scenario `amountUncheckedProbe`) |
| `stale_first` | A chunk with an older number is dropped before its form is checked (scenario `staleFirstProbe`) |
| `end_keeps` | An accepted "end" leaves the stream open |
| `no_end_reserve` | An honest sender spends the last chunk number on data (scenario `noEndReserveProbe`) |
| `open_without_streams` | The target opens a stream over a link without streams |
| `send_without_streams` | The commander sends a call that requests a stream while its link carries no streams |
| `answer_unchecked` | A holder answers a ChunkGet before the hello, over a link without streams, or to a requester that is neither served the publication nor a member with the relay right |
| `linkdown_keeps` | "Link down" leaves streams open |
| `rc_keeps` | A root change leaves the node's streams open |
| `keep_reserved` | A halt leaves the commander's call in flight and its place reserved (scenario `keepReservedProbe`) |
| `live_stale` | A reader accepts a live chunk with a number not above the highest accepted (scenario `liveStaleProbe`) |
| `store_without_streams` | The relay accepts a stored stream's opening publication on a link without streams |
| `lossy_credit` | A credit chunk for a lossy direction is accepted (scenario `lossyCreditProbe`) |
| `open_on_reply` | The commander opens its side on a reply that arrives after its link came back without streams (scenario `openOnReplyProbe`) |
| `live_end_keeps` | A reader that accepts "end" keeps holding the stream |
| `reopen_live` | The source opens its live stream again after a reboot |
| `open_depth0` | The source opens a live stream with depth 0 |
| `take_unretained` | The reader takes a live stream after its opening publication left the window |
| `close_keeps_high` | A reader keeps the highest accepted number after it stops holding the stream |
| `deliver_any` | A reader delivers a later chunk before the next one (scenario `deliverAnyProbe`) |
| `notfound_ends` | A NotFound for a chunk ends the fetch (scenario `notfoundEndsProbe`) |

`witnessReplaced`, `witnessFetchDone`, `witnessReplyNoStreams`, `witnessNotFoundHint`,
`witnessRequestLost`, `witnessLiveRedelivered` and `witnessLiveReplaced` need a specific sequence
and are shown by the scenarios `replacedWitnessTest`,
`fetchDoneWitnessTest`, `replyNoStreamsWitnessTest`, `notFoundWitnessTest`,
`requestLostWitnessTest`, `liveRedeliveredWitnessTest` and `liveReplacedWitnessTest`; the scenarios `openRefusedWitnessTest`
and `heldSurvivesWitnessTest` show two more. The
fixed scenarios in [`scenarios.qnt`](scenarios.qnt) show ordered data accepted in order with a
repeat dropped; a skip closing the stream; credit granted as the application takes data; lossy data
replaced and stale data dropped; a link without streams on either side; the commander's reservation
and the target's "too many"; "reset nonces" closing only the idle stream; a halt; a root change that
ends the commander's call and voids the target's; a data chunk carrying credit and an older chunk of a
bad form, each closing the stream; the last number kept for "end"; a live stream with a stale and a
made-up chunk, and the mark ending it with "end"; the stream taken anew after "end" and closed again;
a take anew after a close, and after a reboot once the opening publication is accepted again, each
accepting again a chunk accepted before (N13); no take after a reboot until then; a live stream
refused at depth 0; no take before the opening publication is accepted or after it left the window,
and no second acceptance once it left; a held stream that stays open when its opening publication
leaves the window and is not taken again after it closes; a
reboot of the reader forgetting the live stream; a reboot of the source ending its live stream before
a chunk was sent; a reply that opens a stream reaching the commander after its link came back without
streams, which delivers the result and opens no side; a stored stream fetched through a relay in a
window; and a NotFound and a lost link ending only their request while the fetch goes on.

Non-vacuity witnesses, each expected to be violated: `witnessOpened`, `witnessTooMany`,
`witnessNotCarried`, `witnessRefusedNoStreams`, `witnessRefusedLimit`, `witnessCredited`, `witnessReplaced`,
`witnessRuleClosed`, `witnessEndClosed`, `witnessIdleClosed`, `witnessLiveReplaced`,
`witnessLiveEnded`, `witnessFetchDone`, `witnessRelayServed`, `witnessCallEnded`, `witnessSidClash`,
`witnessReplyNoStreams`, `witnessNotFoundHint`, `witnessRequestLost`, `witnessLiveRdReboot`,
`witnessLiveRedelivered`, `witnessOpenRefusedDepth0`, `witnessHeldSurvives`.

## Abstractions

- Keys are perfect. Each call has its own HPKE context, named by its number, so a chunk of another
  call never authenticates in a stream. The network keeps chunks by direction, call and number and
  delivers any of them to either party at any time, any number of times, or never; it cannot forge a
  call stream chunk. A live channel chunk may be made up by a relay or the network; it then fails the
  stream key signature.
- The call and its reply are the calls model's: each is executed and accepted at most once. The target
  may be faulty and send any authenticated chunk that breaks a rule of R-STR-2.
- Bytes are units: a data chunk carries one unit, credit is counted in units, and the largest credit
  stands for 2^32 - 1 bytes. The recipient grants credit only for room it has, so ordered data that
  waits for the application never exceeds the credit it granted.
- Taking a live stream is an act of the application. Every close, "end" included, discards all state
  of the stream at the reader, so on every take the highest accepted chunk number starts anew, and a
  reader that takes the stream anew may be given again, in increasing order, chunks it was given
  before (N13, witness `witnessLiveRedelivered`), as long as it retains the opening publication.
- The live opening publication is one record at the reader: its depth (1 stands for any depth of 1
  or more; 0 is refused at the source), whether the reader retains it, and whether it is below the
  floor. The reader accepts it as a new one or, after a start lost its store, as a missing one, only
  while it is not below the floor; newer publications push it out of the window (`liveLeave`), and
  then it is never accepted again (R-CH-9). It is never accepted as a new one twice. Which newer
  publications push it out is the channels model's; here any step may.
- Membership, halt and root change are events. For call streams each closes what R-STR-5 says. The
  live stream has its own events: the mark at the source ends it with "end" in the same event, and the
  reader's closing events of R-STR-10 (a grant of a higher generation, the source no longer valid,
  its own passport without the read right, unsubscribe, a halt, a root change) are one step and a reboot of the reader another. A fetch belongs to no link and
  no holder: it ends by its own step (delivered, cancelled, the source no longer valid, a halt, the
  opening publication no longer retained), and a lost link, an invalid holder or a NotFound ends only
  a request. A holder, the source or a relay, answers a relay's chunk request as it answers a reader's
  (R-STR-12). The channel key and its mark are the channels model's.
- One commander and one target. The commander may have several calls in flight with the target at
  once; they stand for calls to several targets (R-CALL-8 allows one per target), each opening a
  stream at the commander. Whether the target's link carries streams is fixed for a run; "link down"
  closes the streams at both ends at once, and the commander's link may come back without streams
  while its calls are in flight (`linkNoStreams`).
- One live stream and one stored stream, each named by its opening publication; a second stream of a
  channel shares nothing with the first. Relays that forward call stream and live chunks are the
  relay model's; here the network stands for them.

## Requirement coverage

| Requirement | Sentence | Checked by |
| --- | --- | --- |
| R-STR-1 | a call stream is opened by the reply to a call; its keys come from the call's HPKE context | `chunkBinding`; probe `id_only` |
| R-STR-2 | the target chooses a stream number not open with this commander | `openKeepsStreams`; probe `reuse_sid` |
| R-STR-2 | the cipher nonce equals the chunk number; the direction is part of the chunk | `chunkNumbersUnique`, `chunkBinding`; probes `reuse_no`, `no_dir` |
| R-STR-2 | a chunk of a stream the recipient does not have is dropped and changes no state | `recv` without an authentic side changes nothing |
| R-STR-2 | an authenticated chunk that breaks a rule closes the stream; credit without the credit flag is such a rule; the form is checked before a repeat is dropped | `breakCloses`; probes `keep_on_break`, `amount_unchecked`, `stale_first`; scenarios `amountTest`, `staleFormTest`; witness `witnessRuleClosed` |
| R-STR-2 | a sender keeps the last chunk number for "end" | `lastForEnd`; probe `no_end_reserve`; scenario `lastNumberTest` |
| R-STR-3 | ordered accepts only the next number, drops repeats, closes on a skip | `orderedInOrder`; probe `ordered_any`; scenarios `orderedTest`, `skipTest` |
| R-STR-3 | lossy accepts a higher number and drops the rest without closing | `lossyIncreasing`; probe `lossy_any`; scenario `lossyTest`; witness `witnessReplaced` |
| R-STR-3 | no credit for a lossy direction | `noLossyCredit`; probe `lossy_credit` |
| R-STR-4 | a sender sends no more ordered data than its credit; exceeding it closes the stream | `creditRespected`; probes `overrun`, `no_credit_check` |
| R-STR-4 | initial credits travel in the call and the reply; credit chunks are applied on arrival | `tgtCall`, `cmdReply`; scenario `creditTest`; witness `witnessCredited` |
| R-STR-5 | "end", a broken rule, link down, idle "reset nonces", halt, root change, an invalid party close a stream | `endCloses`, `eventCloses`, `resetOnlyIdle`, `haltCloses`, `invalidCloses`; probes `end_keeps`, `linkdown_keeps`, `rc_keeps`, `reset_keeps_idle`, `reset_closes_busy`, `halt_keeps`, `invalid_keeps`; witnesses `witnessEndClosed`, `witnessIdleClosed` |
| R-STR-6 | the limit is kept by refusal, not by tearing down streams | `withinLimit`, `openKeepsStreams`; probe `evict`; witness `witnessTooMany` |
| R-STR-6 | the commander reserves a place per call and frees it when the call ends without a stream | `withinLimit`, `callsEnd`, `Progress`; probes `no_reserve`, `keep_reserved`; scenario `rootChangeTest`; witnesses `witnessRefusedLimit`, `witnessCallEnded` |
| R-STR-7 | a call stream opens only if both links carry streams; otherwise refused or "not carried" | `streamsCarried`; probes `open_without_streams`, `send_without_streams`; scenario `notCarriedTest`; witnesses `witnessNotCarried`, `witnessRefusedNoStreams` |
| R-STR-7 | a reply that opens a stream while the commander's link carries no streams delivers the result, and the stream is closed at once, freeing the place | `streamsCarried`, `withinLimit`; probe `open_on_reply`; scenario `replyNoStreamsTest`; witness `witnessReplyNoStreams` |
| R-STR-8 | a channel stream is opened by a publication; chunks are signed under the stream key | `liveGenuine`, `relayStoresVerified`, `fetchVerified` |
| R-STR-9 | a reader accepts only a newer, genuine chunk from a valid source; a newer one replaces the one not taken | `liveGenuine`, `liveFromValid`, `liveNewer`; probes `live_no_verify`, `live_any_source`, `live_stale`; witness `witnessLiveReplaced` |
| R-STR-10 | setting the mark ends every live stream in the same event; a reader closes on "end", which discards all state of the stream as every close does | `endOnMark`, `liveEndCloses`; probes `no_end_on_mark`, `live_end_keeps`; scenarios `liveTest`, `liveEndedTest`; witness `witnessLiveEnded` |
| R-STR-10 | a reboot of the source ends the live stream | `liveOnce`; probe `reopen_live`; scenario `liveReopenTest` |
| R-STR-9, R-CORE-6 | live stream state lives only while the reader holds the stream and does not survive a reboot | `liveForgets`; probe `close_keeps_high`; scenario `liveRebootTest`; witness `witnessLiveRdReboot` |
| N13 | a reader that takes a live stream anew, after a close or a reboot, may accept again chunks it accepted before, in increasing order, only while it retains the opening publication | `takeRetained`; probe `take_unretained`; scenarios `liveRetakeTest`, `liveRetakeRebootTest`, `liveRetakeRebootRefillTest`, `liveTakeAfterLeaveTest`; witness `witnessLiveRedelivered` |
| R-STR-8 | the opening publication of a live stream has depth 1 or more | `openDepth`; probe `open_depth0`; scenario `liveOpenDepth0Test`; witness `witnessOpenRefusedDepth0` |
| R-STR-9 | a take needs the retained opening publication; a held stream does not depend on it staying retained | `takeRetained`; probe `take_unretained`; scenarios `liveTakeUnacceptedTest`, `liveTakeAfterLeaveTest`, `liveAcceptAfterLeaveTest`, `liveHeldSurvivesTest`; witness `witnessHeldSurvives` |
| R-STR-11 | a relay forwards live chunks without verifying; a made-up chunk is rejected by the reader | `liveRecv` with a made-up chunk; `liveGenuine` |
| R-STR-12 | a stored stream is opened only at depth 1 or more | `depthNonZero`, `storedFromStreams`; probes `accept_depth0`, `store_without_streams` |
| R-STR-12 | a relay stores only requested chunks, from any holder, that verify under the stream key, and serves only when complete | `relayStoresVerified`, `servedComplete`; probes `relay_unrequested`, `relay_no_verify`, `serve_incomplete`; witness `witnessRelayServed` |
| R-STR-12, R-REL-5, R-REL-12 | a holder answers a ChunkGet only after the hello, over a link with streams, to a served device or a valid member with the relay right | `relayGet`, `fetchGet`; `chunkGetChecked`; probe `answer_unchecked` |
| R-STR-12 | holders keep the chunks exactly as long as the opening publication | `chunksWithPub`; probe `keep_chunks` |
| R-STR-12 | a reader accepts only requested, verified chunks, within its window, and delivers them in order | `fetchVerified`, `windowBound`, `fetchOrdered`; probes `accept_unrequested`, `fetch_no_verify`, `no_window`, `deliver_any`; scenario `storedTest`; witness `witnessFetchDone` |
| R-STR-12 | a fetch belongs to no link: a lost link, an invalid holder or a NotFound ends only its request, reported as a hint | `hintOnly`; probe `notfound_ends`; scenarios `notFoundTest`, `requestLostTest`; witnesses `witnessNotFoundHint`, `witnessRequestLost` |

The cryptographic binding of chunks to their keys (R-STR-1, R-STR-8) is the Tamarin models'.

## Inductive invariant

[`inductive.qnt`](inductive.qnt) holds an inductive invariant `IndInv`; Apalache proves the same three
obligations as for the other models, and `IndInv` implies `Progress`. Besides the bounds of every
variable and the monitor staying empty, `IndInv` states: a closed side is empty and an open one has
its fields in range, with no credit in a lossy direction and, in an ordered receive direction, what
waits for the application and the unspent credit within the largest credit; the commander's
reservations equal its calls awaiting a reply, and with its open streams stay within the limit; the
commander's side is open only while its link carries streams; an open side belongs to a call whose reply
opened it under this number, in the modes of the call, the commander's side included; an ordered
direction starts with a credit of at least one; no chunk was sent at or above an open side's
next number, and none in the direction of a side still to open; a halted node and one that knows its
peer is no longer valid have no open stream; no live data
chunk was sent after the mark, the source holds no stream of a marked channel, an open or used live
stream was opened once, with depth 1, and the reader retains its opening publication only if it was
opened and is not below the floor, a reader that does not hold the stream keeps no number of it, and
an open live stream has a number left; and a relay without the opening publication holds no chunk and no
request.

`Progress` (A10): a commander with no call awaiting its reply and fewer open streams than the limit,
on a link with streams, has a place for a call that requests a stream, so no reservation leaks. The
probe `probe_strict_limit_ind`, whose commander refuses one place early, breaks it.

`indInit` draws every variable one key and one field at a time, so no powerset of records is built.

## Running

```sh
python3 models/streams/check.py simulate               # CI run
bash models/run-inductive.sh -M streams -m small_ind   # inductive invariant on a Linux machine
```

```powershell
powershell -ExecutionPolicy Bypass -File models\run-inductive.ps1 -Model streams -Split -WorkDir <folder> -Java <path to java>
```
