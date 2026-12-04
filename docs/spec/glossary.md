<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Ciphered Private Bus (CPB): Glossary and Code Identifiers

- **Status:** Draft, baseline for gate G0. Companion to the
  [Protocol Requirements Specification](requirements.md),
  [Appendix B, Wire Format](appendix-b-wire-format.md), and
  [Appendix C, CDDL Schema and Size Analysis](appendix-c-cddl.md).
- **Date:** 2026-11-28
- **Author:** HunterEwok

This glossary lists every entity of the bus with the identifier used for it in code and the place where
it is defined. "Section N" refers to the requirements specification; "B.N" refers to Appendix B.

Naming rules: types are `UpperCamelCase`, fields and functions `snake_case`, constants
`UPPER_SNAKE_CASE`. Established cryptographic terms are kept as they are: `enc`, `aad`, `info`, `alg`,
`sig`, `nonce`. The core's input type is `In`, its output type `Out`, and the bus `Bus`. The field
names of wire objects are fixed by Appendix B; the remaining identifiers are recommendations for
implementations.

## 1. Authorities and Devices

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Root | `Root` | The only authority that admits and revokes devices and grants rights. It lives on one device | Section 2, R-MEM-17 |
| Root device | `root_device` | The node that holds the root key; named in the bus identifier for generation 1 and in the root change record afterwards | R-MEM-17 |
| Node | `Node` | Any device of the bus | Section 2 |
| Member | `Member` | A node with a valid passport | R-MEM-2 |
| Candidate | `Candidate` | A device whose passport belongs to the previous root generation, until the new Root admits it | R-MEM-18 |
| Stopped device | `Stopped` | A device proved to have signed two different objects under one number; treated as a device without a valid passport until the end of the root generation | R-MEM-19 |
| Recovery key | `Recovery` | The only authority that replaces the Root: one offline SLH-DSA key, fixed for the life of the bus | Section 2, R-MEM-11 |

## 2. Environment

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Owner | `Owner` (documentation only) | The person or organization with authority over the bus, exercised through the Root | Section 2 |
| Relay | `Relay` | A member with the relay right: stores and forwards what it cannot read | R-REL-1 |
| Application | `App` | A program that uses the bus. One application is one bus | R-ARC-4 |
| Retained store | `RetainedStore` | The host's second store, for what a node retains; the host may lose it | R-ARC-8, R-CH-11 |
| Host | `Host` | The program in which the core is embedded: transport, storage, randomness, time events, keys | R-ARC-8..10 |
| Link | `Link` | One transport connection, encrypted by the bus, over which frames travel | R-ARC-6, R-ARC-7 |
| Link with streams | field `streams` | A link on which both sides carry chunks | R-REL-12 |

## 3. Identifiers and Numbers

| Term | Identifier | Size or range | Defined in |
| --- | --- | --- | --- |
| Bus identifier | `BusId` | 32 bytes | R-FMT-9 |
| Device identifier | `DeviceId` | 32 bytes | R-FMT-9, B.8 |
| Signed object identifier | `ObjectId` | 32 bytes | R-FMT-7, B.1 |
| Key fingerprint | `KeyFingerprint` | 32 bytes; of a device key in a pairing code, of an introduction key in a checkpoint | R-JOIN-6, R-JOIN-9, B.8 |
| Channel number | `ChannelNo` | 0..65535, all of them the application's | Section 13.1 |
| Channel label | `ChannelLabel` | 16 bytes | Section 9.1, B.8 |
| Channel key commitment | `KeyCommit` | 32 bytes | R-CH-1, B.8 |
| Root generation | `RootGen` | 1..2^31 - 1 | R-MEM-11 |
| Slot | `Slot` | 1..32768. The place of one admitted device in the membership table of a root generation | R-MEM-1 |
| Passport version | `PassportVer` | 1..2^24 - 1. The version of a slot entry and of the passport it names | R-MEM-1 |
| Checkpoint number | `CheckpointNo` | 1..2^31 - 1 | R-MEM-1 |
| Sealing key epoch | `SealEpoch` | 1..2^31 - 1 | R-KEY-2 |
| Channel key generation | `KeyGen` | 1..2^31 - 1 | R-CH-8 |
| Publication number | `PubNo` | 1..2^53 - 2 | R-CH-8, R-LIM-3 |
| Floor of the source | `floor` | 1..2^53 - 1: the lowest publication number the source retains, or its next number | R-CH-2 |
| Reader window floor | `pub_floor` | Publication number; it only rises | R-CH-9 |
| Retention depth | `depth` | 0..1024 | R-CH-10 |
| Action number | `ActionNo` | 1..64 | R-CALL-3 |
| Call nonce | `CallNonce` | 16 bytes | R-CALL-1 |
| Call identifier | `call_id` | 32 bytes | B.6 |
| Stream identifier | `StreamId` | 1..2^31 - 1 | R-STR-2 |
| Chunk number | `ChunkNo` | 1..2^31 - 1 | R-STR-2, R-STR-8 |
| Chunk count of a stored stream | `chunks` | 1..2^31 - 1 | R-STR-12, B.5 |
| Channel stream name | `source`, `label`, `open_no` | The source, the channel label, and the number of the opening publication | R-STR-8, B.7 |
| Link record counter | `counter` | 8 bytes, per direction | B.4 |

## 4. Keys and Algorithms

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Root key | `RootKey` | Signs checkpoints and the calls of the root device. Held by the host | R-KEY-1, R-CALL-4 |
| Device key | `DeviceKey` | Signs everything a node creates. Held by the host | R-KEY-1 |
| User-presence key | `PresenceKey` | Signs actions that require user confirmation. Held by the host | R-CALL-4 |
| Recovery key | `RecoveryKey` | SLH-DSA-SHA2-128s key that signs root change records; part of the bus identifier. Kept offline by the owner | Section 2, R-MEM-11 |
| First root device | `first_root_device` | Device identifier of the root device of generation 1, part of the bus identifier | R-FMT-9 |
| First root key | `first_root_key` | Key of the Root of generation 1, part of the bus identifier | R-FMT-9 |
| Sealing key | `SealKey` | X-Wing key, rotated by epoch. Held by the core | R-KEY-2..4 |
| Introduction key | `IntroKey`, `intro_private` | One-time signing key pair of one introduction, of the signature suite; its private half travels in a pairing code or an invitation | R-JOIN-1 |
| Link keys | `link_key_i2r`, `link_key_r2i` | One per direction, from the one-time key exchange of the link | R-ARC-7, B.4 |
| Channel key | `ChannelKey` | 32 bytes per pair (source, channel) | R-CH-1 |
| Content key | `content_key` | Derived from the channel key and the publication header | R-CH-3, B.8 |
| Reply key | `reply_key` | Exported from the HPKE context of the call | R-CALL-9, B.8 |
| Call stream keys | `stream_key_c2t`, `stream_key_t2c` | One per direction, exported from the HPKE context of the call | R-STR-1, B.8 |
| Stream key | `stream_key` | One-time signing key of a channel stream, of the signature suite; signs every chunk. Its public half is in the open header of the opening publication | R-STR-8 |
| Stream secret | `stream_secret` | 32 random bytes in the opening publication; the cipher key of the chunks is derived from it | R-STR-8, B.8 |
| Key encoding | `Key { alg, bytes }` | The pair (algorithm, bytes) | R-FMT-11 |
| ECDSA P-256 algorithm identifier | `ALG_ES256 = 1` | | R-FMT-11 |
| X-Wing algorithm identifier | `ALG_XWING = 2` | | R-FMT-11 |
| SLH-DSA-SHA2-128s algorithm identifier | `ALG_SLH_DSA_128S = 3` | | R-FMT-11 |
| ML-DSA-65 algorithm identifier | `ALG_ML_DSA_65 = 4` | | R-FMT-11 |
| Signature suite | `SignatureSuite` | The one algorithm of the root key and of every device, user-presence, stream, and introduction key of a root generation: classical, ECDSA P-256, or post-quantum, ML-DSA-65. Chosen when the bus is created and changed by a root change | R-KEY-10 |
| Domain separation label | `Label` | One per use of a signature or key derivation | R-KEY-8, B.8 |

## 5. Control-Plane Objects

Public signed objects. Every member verifies them; a relay stores them for the bus.

| Term | Identifier | Signed by | Defined in |
| --- | --- | --- | --- |
| Passport | `Passport` | Root, not signed | Section 6.1, B.3 |
| Checkpoint | `Checkpoint` | Root | Section 6.1, B.3 |
| Root change record | `RootChange` | Recovery key | R-MEM-11, B.3 |
| Head and rest of a record | `head`, `rest` | Parts of a checkpoint or root change record | B.1 |
| Sealing key claim | `SealClaim` | Device | R-KEY-2, B.3 |
| Join request | `JoinRequest` | Acceptor | R-JOIN-3, B.3 |
| Channel key request | `KeyRequest` | Reader | R-CH-16, B.3 |
| Halt proof | `HaltProof` | Contains the signatures of two records of the Root or of the recovery key | R-MEM-10, B.3 |
| Device proof | `DeviceProof` | Contains the device key and two signatures of that device under one number: publications, key grants, sealing key claims, or chunks of a channel stream | R-MEM-19, B.3 |
| Control-plane object request | `Get` | Unsigned | R-MEM-7, B.3 |
| Answer "not held" | `NotFound` | Unsigned | B.3 |
| Bus keys | `BusKeys` | Unsigned; verified against the bus identifier | B.11 |
| Read right | `RIGHT_READ` | | Section 6.1 |
| Publish right | `RIGHT_PUBLISH` | | Section 6.1 |
| Relay right | `RIGHT_RELAY` | | Section 6.1 |
| Permit | `Permit { commander, auto, confirm }` | Part of a passport | Section 6.1 |
| Action set | `ActionSet` | 8 bytes, one bit per action | R-FMT-5 |
| Slot entry | `Entry` | 40 bytes: state and rights, version, number of the checkpoint that last changed it, passport identifier | Section 6.1, B.1 |
| Membership table | `Table` | The entries of the slots 1 to the slot count of a checkpoint; every node holds it whole | R-MEM-2, R-MEM-14 |
| Page | `Page` | The entries of 128 slots in a row; not signed, named by its hash under the table root | R-MEM-2, B.3 |
| Page hashes | `PageList` | The hashes of the pages of a table, in slot order | R-MEM-5, B.3 |
| Table root | `table` | Checkpoint field: the Merkle tree hash over the entries of the table | R-MEM-2, B.1 |
| Slot count | `slots` | Checkpoint field | R-MEM-1 |
| Previous checkpoint | `prev_no`, `prev` | Checkpoint fields: the number and the identifier of the previous checkpoint the Root signed | R-MEM-1, R-MEM-8 |
| Change | `change` | Checkpoint field: the one slot and its new entry | R-MEM-4 |
| Target | | The highest verified checkpoint above the node's own that does not continue it; the node stages its pages and acts under the checkpoint it holds | R-MEM-5 |
| Root device | `root_device` | Root change record field | R-MEM-17, B.3 |
| Open invitations | `invites` | Checkpoint field: fingerprints of the introduction keys of the open invitations | R-JOIN-9, B.3 |

## 6. Introduction

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Introduction | `Intro` | The exchange by which a device that is not a member presents itself to a member; it grants nothing | R-JOIN-1, B.11 |
| Device | `device` | The device that is joining | Section 7 |
| Acceptor | `acceptor` | The member that receives the introduction and signs the join request | Section 7 |
| Pairing code | `PairingCode` | 66 bytes made by the joining device: the algorithm and the private half of an introduction key and the fingerprint of its device key | R-JOIN-1, B.11 |
| Invitation | `Invitation` | 70 bytes made by the root device: the algorithm and the private half of an introduction key, the bus identifier, and the root generation | R-JOIN-9, B.11 |
| Fingerprint for the admission | `AdmissionFingerprint` | 33 bytes read from the joining device and given to the root device: a kind byte and the `KeyFingerprint` of the device key | R-JOIN-6, B.11 |
| Introduction messages | `IntroHello`, `IntroRequest`, `IntroAbort` | | B.11 |
| Sealed part of an introduction request | `IntroSealed` | Device key, name, user-presence key with the device key signature over it, device signature; sealed to the root device | B.11 |
| Admission | `admit` | The owner's decision on a join request, with rights and permits | R-JOIN-4, R-JOIN-6 |

## 7. Channels and Publications

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Channel | `Channel` | Addressed by source and number | Section 9 |
| Source | `source` | The member that publishes to its own channel | Section 9 |
| Reader | `reader` | A member that holds the key of a channel | R-CH-2 |
| Publication | `Publication` | Header, content, signature | Section 9.1, B.5 |
| Publication header | `PubHeader` | The public part | Section 9.1 |
| Publication content | `PubContent` | Channel number, data, padding, and the stream secret of an opening publication | Section 9.1 |
| Channel key grant | `KeyGrant` | The channel key sealed to a reader, with the floor of the source | R-CH-2, B.5 |
| Rotation mark | `rotate` | Set on an own channel whose key must change | R-CH-5 |
| Clearing publication | (no field) | A publication of depth 1 or more without data that opens no stream | R-CH-10 |
| Content padding | `pad` | Up to a padding bucket | R-CH-14 |
| Subscription | `Subscription` | The node holds a channel key only while subscribed | R-CH-17 |

## 8. Calls and Streams

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Call | `Call` | A signed request for an action | R-CALL-2, B.6 |
| Commander | `commander` | The device that calls | Section 10 |
| Target | `target` | The device that executes | Section 10 |
| Command | `Command` | The sealed part of a call: action and arguments | R-CALL-3, B.6 |
| Reply | `Reply` | The encrypted result | R-CALL-10, B.6 |
| Open refusal | `Refusal` | Refusal before decapsulation, a hint | R-CALL-13, B.6 |
| Nonce request and nonce | `NonceRequest`, `Nonce` | The first step of a call | Section 10.1, B.6 |
| Nonce slot | `NonceSlot` | One per pair (commander, target), in memory only | R-CALL-1 |
| Relay refusal | `RelayRefusal` | A relay's hint; code 4 reports a call target that is not connected | R-CALL-12, B.10 |
| Stream | `Stream` | One capability with three uses: call stream, live channel stream, stored stream | Section 1.5 |
| Call stream | `CallStream` | Bidirectional, opened by the reply to a call | R-STR-1 |
| Call stream chunk | `StreamChunk` | One binary frame | R-STR-2, B.7 |
| Mode of a direction | `mode_out`, `mode_in` | Each direction of a call stream has its own mode | R-STR-3, B.6 |
| Ordered mode | `StreamMode::Ordered` | Value 1 | R-STR-3, B.6 |
| Lossy mode | `StreamMode::Lossy` | Value 2 | R-STR-3, B.6 |
| Credit | `credit` | How many bytes the peer may send | R-STR-4 |
| Chunk direction | `dir` | From the commander or from the target | R-STR-2 |
| Channel stream | `ChannelStream` | One-way, from a source to the readers of a channel, opened by a publication | R-STR-8 |
| Opening publication | header field `stream_key`, content field `stream_secret` | The publication that opens a channel stream | R-STR-8, B.5 |
| Live channel stream | (no `chunks` field) | Chunks are forwarded as they are written and are not stored | R-STR-9..11 |
| Stored stream | field `chunks` | A payload larger than a publication, retained with its opening publication and fetched by chunk | R-STR-12 |
| Channel stream chunk | `ChannelStreamChunk` | One signed binary frame, the same for a live and a stored stream | R-STR-8, B.7 |
| Chunk request | `ChunkGet` | Asks for one chunk of a stored stream | R-STR-12, B.5 |

## 9. Wire Format

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Frame | `Frame` | 2-byte length and body | R-FMT-12 |
| Chunk flag | `FRAME_CHUNK_BIT` | High bit of the length: the frame is a chunk, not a CBOR message | R-FMT-12, B.7 |
| Link record | `LinkRecord` | Counter and the encrypted frame | R-ARC-7, B.4 |
| Envelope | `[body, sig]` | A signed object | R-FMT-6 |
| Record | `[head, rest, sig]` | A checkpoint or root change record | B.1 |
| Message kind | field `t` | Kind number in the message map | R-FMT-12, B.2 |
| Link key exchange | `LinkInit`, `LinkReply` | The first two messages on a link | R-ARC-7, B.4 |
| Hello | `Hello` | The first message inside the encrypted link. It names the root change record and the checkpoint the node holds by their identifiers | R-REL-12, R-MEM-6, B.4 |
| Hello authentication | `Auth` | Device key signature over the key exchange and both hellos | B.4 |
| Critical field range | `0..=255` | An unknown field rejects the object | R-FMT-14 |
| Extension field range | `256..=65535` | An unknown field is preserved | R-FMT-14 |
| Protocol version | `version` | Announced in the hello and covered by the signature | R-FMT-15 |

## 10. Core State Machine

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Core | `Core` | A pure state machine | R-ARC-1 |
| Input: start | `In::Start` | With restored state | R-CORE-1 |
| Input: link up | `In::LinkUp` | With the role of this side: it opened the link or accepted it | R-CORE-1 |
| Input: frame received | `In::Frame` | | R-CORE-1 |
| Input: link down | `In::LinkDown` | | R-CORE-1 |
| Input: application operation | `In::App` | One of the operations of Table 12.2 | R-CORE-1, R-API-2 |
| Input: reset nonces | `In::ResetNonces` | Time event | R-CORE-3 |
| Input: rotate key epoch | `In::RotateEpoch` | Time event | R-CORE-3 |
| Input: storage result | `In::StoreResult` | | R-CORE-7 |
| Input: retained store read result | `In::RetainedRead` | An object the retained store still has, or a chunk for a fetch | R-CH-11, R-STR-12 |
| Input: host key operation result | `In::KeyResult` | A public key, a signature, or a failure | R-ARC-9 |
| Output: send a frame | `Out::Send` | | R-CORE-2 |
| Output: persist and erase records | `Out::Store` | One batch per event | R-CORE-2, R-ARC-8 |
| Output: store, read, delete a retained object | `Out::Retained` | A retained publication, a chunk of a stored stream, or what a relay holds for others | R-CORE-2, R-CH-11 |
| Output: host key operation | `Out::KeyOp` | Generate, export the public key, sign; a presence or root key signature needs user confirmation | R-CORE-2, R-API-3 |
| Output: deliver to the application | `Out::Deliver` | Publication, call, reply, stream data, chunk | R-CORE-2 |
| Output: report to the application | `Out::Report` | Membership change, join request, candidate, proof of a stopped device, result of an introduction, end of a stream or fetch, a channel of its own with a new key, a path without streams, a link with no common version, a relay refusal as a hint, exhaustion of a counter, a checkpoint whose pages do not fit, result of an operation | R-CORE-2 |
| Output: hand over a secret | `Out::Secret` | Pairing code, invitation, recovery key, root change record to be signed | R-CORE-2 |
| Output: rejection with a rule code | `Out::Reject` | | R-CORE-2, R-ERR-1 |
| State: no bus | `State::NoBus` | The node holds no passport; it may hold an introduction | R-CORE-10 |
| State: not a member | `State::NotMember` | The node holds a bus but no passport that is valid under its checkpoint | R-CORE-10 |
| State: member | `State::Member` | The node holds a valid passport | R-CORE-10 |
| State: halted | `State::Halted` | Observed two histories of the Root, or two root change records of one generation; ends with a root change record of a higher generation | R-MEM-8, R-MEM-9, R-MEM-13 |
| State: storage failed | `State::StoreFailed` | Until restart | R-CORE-7 |
| Persistent state | Table 12.1 | Every value that survives a reboot | R-CORE-5, R-CORE-6 |

## 11. Interfaces

The operations are those of Table 12.2 of the requirements specification; the table is normative, and
the names below are recommendations.

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Create an instance | `cpb_new` | In memory supplied by the caller | R-API-1 |
| Submit an event | `cpb_step` | One input, processed to completion | R-API-1, R-CORE-7 |
| Take effects | `cpb_next_out` | In emission order | R-API-1 |
| Read the identity | `device_id`, `admission_fingerprint` | Every node | R-JOIN-6 |
| Read the bus state | `bus_state` | A snapshot without side effects and without secrets | R-API-2 |
| Create a bus | `create_bus` | On a node without a bus; makes it the root device and hands over the recovery key | R-JOIN-8 |
| Make a pairing code | `make_pairing_code`, `cancel_pairing_code` | On a node without a bus | R-JOIN-1 |
| Take an invitation | `take_invitation`, `withdraw_invitation` | On a node without a bus | R-JOIN-10 |
| Accept a pairing code | `accept_pairing_code`, `cancel_introduction` | On a member | R-JOIN-1, R-JOIN-11 |
| Admit or decline a join request | `admit`, `decline` | On the root device, with the fingerprint for a pairing code, rights, and permits | R-JOIN-4, R-JOIN-6 |
| Admit a candidate | `admit_candidate` | On the root device after a root change | R-MEM-18 |
| Change rights, revoke | `set_rights`, `revoke` | On the root device | R-MEM-4 |
| Make and cancel an invitation | `make_invitation`, `cancel_invitation` | On the root device | R-JOIN-9 |
| Change the root | `root_change_begin`, `root_change_complete` | On the device that becomes the new root device | R-MEM-11, R-MEM-12 |
| Publish | `publish` | With a depth and data; without data it clears the channel | R-CH-10 |
| Set the readers of a channel | `set_readers` | A list of devices, or all valid members with the read right | R-API-2 |
| Ask for a new channel key | `rotate_channel_key` | Sets the rotation mark on an own channel | R-CH-5, R-CH-6 |
| Subscribe to a channel | `subscribe`, `unsubscribe` | Subscribing delivers the retained publications at once | R-CH-17 |
| Read a channel | `read` | The retained publications | R-CH-11 |
| Write a stored stream | `stored_begin`, `stored_write`, `stored_complete`, `stored_abandon` | Written in pieces of any size and encrypted into host storage | R-STR-12 |
| Fetch a stored stream | `stored_fetch`, `stored_cancel` | Any range of chunks | R-STR-12 |
| Open and write a live channel stream | `chan_stream_open`, `chan_stream_write`, `chan_stream_end` | On the node's own channel | R-STR-8, R-STR-10 |
| Take and read a live channel stream | `chan_stream_take`, `chan_stream_read`, `chan_stream_release` | A stream named in an accepted opening publication | R-STR-9 |
| Register an action handler | `on_action` | | R-CALL-11 |
| Invoke an action | `call` | With the idempotence flag and an optional stream request | R-CALL-3, R-CALL-4, R-CALL-13 |
| Reply to a call | `reply` | | R-CALL-10 |
| Use a call stream | `stream_write`, `stream_grant`, `stream_end`, `stream_read` | | R-STR-2, R-STR-4 |

## 12. Errors and Codes

| Term | Identifier | Definition | Defined in |
| --- | --- | --- | --- |
| Rule code | `RuleCode`, of the form `area/rule` | For example `sig/low-s`, `pub/commit`, `store/failed` | R-ERR-1 |
| Result: executed | `RESULT_OK = 0` | Set by the handler | R-CALL-11, B.6 |
| Result: no right | `RESULT_NO_RIGHT = 1` | Set by the core | R-CALL-11, B.6 |
| Result: denied by the user | `RESULT_DENIED = 2` | Set by the handler | R-CALL-11, B.6 |
| Result: bad arguments | `RESULT_BAD_ARGS = 3` | Set by the handler | R-CALL-11, B.6 |
| Result: action not served | `RESULT_NO_ACTION = 4` | Set by the core | R-CALL-11, B.6 |
| Result: too many streams | `RESULT_TOO_MANY_STREAMS = 5` | Set by the core | R-STR-6, B.6 |
| Result: streams not carried | `RESULT_NO_STREAMS = 6` | Set by the core | R-STR-7, B.6 |
| Application result codes | `256..=65535` | | R-CALL-11 |
| Refusal: stale key epoch | `REFUSAL_STALE_EPOCH = 1` | Open, carries the sealing key claim | R-CALL-13, B.6 |
| Refusal: nonce mismatch | `REFUSAL_NONCE = 2` | Open, carries the current nonce | R-CALL-13, B.6 |
| Relay refusal codes | `RELAY_QUOTA_EXHAUSTED = 1`, `RELAY_TOO_LARGE = 2`, `RELAY_BUS_NOT_SERVED = 3`, `RELAY_TARGET_NOT_CONNECTED = 4`, `RELAY_BUS_QUOTA_EXHAUSTED = 5` | | B.10 |
| Introduction abort codes | `INTRO_BAD_SIGNATURE = 1`, `INTRO_OTHER_GENERATION = 2`, `INTRO_NOT_OPEN = 3` | | B.11 |
| Error detail mode | `ErrorDetail::Debug`, `ErrorDetail::Release` | Full and short | R-ERR-2 |
| Error detail switch | `CPB_ERROR_DETAIL` | Environment variable or setting | R-ERR-3 |

A halted target does not answer with a refusal or a result code; it answers with a `HaltProof`
(B.3, B.9).

## 13. Format Constants

| Term | Identifier | Value |
| --- | --- | --- |
| Bus identifier length | `BUS_ID_LEN` | 32 |
| Device identifier length | `DEVICE_ID_LEN` | 32 |
| Channel label length | `CHANNEL_LABEL_LEN` | 16 |
| Call nonce length | `CALL_NONCE_LEN` | 16 |
| Channel key length | `CHANNEL_KEY_LEN` | 32 |
| Stream secret length | `STREAM_SECRET_LEN` | 32 |
| Maximum frame body, classical suite | `FRAME_BODY_MAX_CLASSICAL` | 16384 |
| Maximum frame body, post-quantum suite | `FRAME_BODY_MAX_PQ` | 32767 |
| Maximum link record, classical suite | `LINK_RECORD_MAX_CLASSICAL` | 16410 |
| Maximum link record, post-quantum suite | `LINK_RECORD_MAX_PQ` | 32793 |
| Maximum nesting depth | `NESTING_MAX` | 4 |
| Maximum container items | `ITEMS_MAX` | 128 |
| Maximum integer | `INT_MAX` | 2^53 - 1 |
| Maximum number | `NUMBER_MAX` | 2^31 - 1 |
| Publication data and call arguments | `DATA_MAX` | 4096 |
| Actions per device | `ACTIONS_MAX` | 64 |
| Device name | `NAME_MAX` | 64 bytes |
| Key fingerprint length | `FINGERPRINT_LEN` | 32 |
| Admission fingerprint length | `ADMISSION_FINGERPRINT_LEN` | 33 |
| Pairing code length | `PAIRING_CODE_LEN` | 66 |
| Invitation length | `INVITATION_LEN` | 70 |
| Open invitations in a checkpoint | `INVITES_MAX` | 32 |
| Slots in a membership table | `SLOTS_MAX` | 32768 |
| Slots in a page | `PAGE_SLOTS` | 128 |
| Slot entry length | `ENTRY_LEN` | 40 |
| Permits in a passport | `PERMITS_MAX` | 128 |
| Retention depth in a publication | `DEPTH_MAX` | 1024 |
| Smallest chunk of a stored stream but the last, ciphertext bytes | `STORED_CHUNK_MIN` | 1024 |

## 14. Profile Parameters

| Term | Identifier | Range | Default |
| --- | --- | --- | --- |
| Slots the Root gives out | `slots_max` | 1..32768 | 2048 |
| Permits per passport the Root creates | `permits_max` | 0..128 | 32 |
| Channel retention depth a source uses | `depth_max` | 0..1024 | 16 |
| Publications of one channel a recipient retains | `retain_max` | 1..1024 | 16 |
| Configured readers of an own channel | `readers_max` | 0..128 | 0 |
| Retained sealing key epochs | `seal_epochs` | 2..16 | 4 |
| Open streams per node | `streams_max` | 0..256 | 8 |
| Channel streams held per node | `chan_streams_max` | 0..256 | 8 |
| Stored stream fetch window | `fetch_window` | 1 and up, chunks | 4 |
| Chunk, including header | `chunk_len` | up to 16384 | 4096 in the classical suite, 8192 in the post-quantum suite |
| Initial stream credit | `initial_credit` | up to 1 MiB | 16 KiB |
| Content padding buckets | `pad_steps` | chosen by the source | 64, 256, 1024, 4096 |
| Join requests kept per signing member | `join_keep` | 1..16 | 4 |
| "Reset nonces" period | `nonce_reset_period` | set by the host | 30 s |
| "Rotate key epoch" period | `epoch_period` | set by the host | 24 h |
| Relay quotas | `bus_bytes`, `member_bytes` | local to the relay | none |
