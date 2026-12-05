<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Ciphered Private Bus (CPB): Appendix B, Wire Format

- **Status:** Draft, baseline for gate G0. Companion to the
  [Protocol Requirements Specification](requirements.md).
- **Date:** 2026-11-28
- **Author:** HunterEwok

## Abstract

This appendix defines the message kinds, the fields of every object with their numbers and sizes, the
chunks, the link record, the list of domain separation labels, and the size analysis of the CPB wire
format. Field and type names follow the [Glossary](glossary.md). The appendix introduces no new
mechanisms: every rule here refines a requirement of the
[Protocol Requirements Specification](requirements.md) and names it.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here. The references cited in this appendix are listed in Section 16 of the requirements specification.

## B.1. Conventions

- Field types: `uint` unsigned integer, `bstr(n)` byte string of length n, `bstr(≤n)` byte string of at
  most n bytes, `tstr` UTF-8 text string, `array`, `map`.
- Every object is a map with integer keys. Field numbers are local to each object and start at 1. Key 0
  holds the message kind `t`.
- A field marked "optional" is absent when it has no value. An empty value is never written. Version 1
  has no field with a default value (R-FMT-2): a field that is present is written even when it is
  zero, for example `Reply.code = 0`.
- A key is encoded as `Key = [alg, bytes]`. The algorithms are 1 ECDSA P-256 (65 bytes), 2 X-Wing
  (1216 bytes), 3 SLH-DSA-SHA2-128s (32 bytes), and 4 ML-DSA-65 (1952 bytes) (R-FMT-11).
- Every root generation has one signature suite, the algorithm of its root key: the classical
  suite, ECDSA P-256, or the post-quantum suite, ML-DSA-65 (R-KEY-10). In the tables `SuiteKey` is a
  key of the suite and `Sig` a signature of the suite: 65 and 64 bytes in the classical suite, 1952
  and 3309 in the post-quantum one. The root key, the device, user-presence, stream, and
  introduction keys, and every signature but that of the recovery key are of the suite. An object
  in which one of them has another algorithm than the root key of the generation the object names is
  rejected, as one whose signature does not verify (R-KEY-10). `first_root_key` of `BusKeys` is the
  root key of generation 1 and is of the suite of generation 1 in every generation. The byte sizes in
  the tables and under them are those of the classical suite; Section B.9 gives both.
- A signature of either suite covers the same bytes. An ECDSA signature is taken over their
  SHA-256 and is carried as `r || s` with low `s` (R-FMT-8). An ML-DSA signature is `ML-DSA.Sign`
  of [FIPS204] over these bytes as the message, with the empty context string.
- A signed object is an envelope `[body, sig]`. The signature is computed over
  `label || 0x00 || encode(body)`.
- An object with a public and a sealed part (key grant, publication) is a triple `[header, sealed, sig]`.
  The signature is computed over `label || 0x00 || SHA-256(encode(header)) || SHA-256(sealed)`.
- A signed object inside a message is carried as a byte string: `{0: t, 1: bstr(object)}`. Nesting depth
  is therefore counted afresh for the object (R-FMT-4).
- Sizes are given in bytes of the encoded form, rounded up.

**Records with a head.** A checkpoint and a root change record are triples `[head, rest, sig]`
(R-FMT-6). The `head` of a checkpoint carries the bus, the generation, and the number; the `head` of
a root change record carries the bus and the generation, which is its number. `rest` carries
everything else. The signature is computed over
`label || 0x00 || SHA-256(encode(head)) || SHA-256(encode(rest))`, the same construction as for a
publication. Rationale: two root change records of one generation are then proven by one short
`HaltProof` message (Section B.3), which needs neither full body and does not depend on delivery
order. Equivocation evidence in Certificate Transparency [RFC6962] (the signed tree head) works the
same way.

**The membership table.** A slot entry is 40 bytes: one byte of state and rights, the version in 3
bytes, the number of the checkpoint that last changed the entry in 4 bytes, and the identifier of
the passport in 32 bytes. In the first byte bit 0 is the read right, bit 1 publish, bit 2 relay, and
bit 7 says that the entry is revoked; a revoked entry has bits 0..2 zero, and bits 3..6 are always
zero. A slot lost to a power loss (R-MEM-15) has a revoked entry of version 1 whose passport
identifier is 32 zero bytes. The table of a checkpoint is the entries of the slots 1 to its slot
count. Its root is the Merkle tree hash of [RFC6962], Section 2.1, over these entries as leaves:
the hash of a leaf is `SHA-256(0x00 || entry)`, the hash of a node is
`SHA-256(0x01 || left || right)`, and a list of n > 1 leaves is split at the largest power of two
below n. A page is the entries of 128 slots in a row, slots 128p + 1 to 128p + 128 for page p from
0, the last page shorter when the slot count is not a multiple of 128. Every page is one subtree of
this tree, and the hash of a page is the hash of that subtree. The table root is therefore computed
from the page hashes alone, by the same rule with the page hashes in place of leaf hashes, and one
entry is proven against the table root by its audit path ([RFC6962], Section 2.1.1): at most 15
hashes, for 32768 slots.

**Identifiers.** The identifier of an envelope `[body, sig]` is `SHA-256(encode(body))`. The
identifier of a passport, which is not signed, is `SHA-256(encode(passport))`. The
identifier of a triple, whether `[head, rest, sig]` or `[header, sealed, sig]`, is SHA-256 of the two
hashes that the signature covers, in that order (R-FMT-7). The signature is never part of an
identifier.

Encoding rules common to all sections:

- An unsigned message places its fields directly in the top-level map next to `0: t`. A signed object
  is carried as a byte string in field 1.
- In every hash and fingerprint formula a key is taken in its encoded form,
  `encode(Key) = encode([alg, bytes])`. The algorithm is thereby part of the identifier, and keys of
  different algorithms with identical bytes never collide.
- "The map of fields i..j" is the object's map with only the fields of those numbers retained and
  without key 0. For map objects, the AEAD associated data is always `SHA-256(encode(that map))`.
- HKDF-SHA256 is always invoked with an empty salt (per [RFC5869], equivalent to 32 zero bytes). What
  the formulas call "key" is the input keying material.
- Every integer written outside CBOR is big-endian and of the stated width: in a binary header, in the
  input of a hash or a signature, and when it is assembled from hash bytes. The
  ChaCha20-Poly1305 nonce is 12 bytes: the number or counter is written into the trailing bytes,
  big-endian, and the remaining bytes are zero. In a chunk (Section B.7) the associated data is the
  header bytes as they are, without hashing.
- Bit i of a bit set is bit i mod 8 of byte i div 8, counted from the least significant bit (R-FMT-5).
  Bits the format does not define MUST be zero, otherwise the object is rejected: bits 3..6 of
  the first byte of a slot entry, bits 4..7 of the flags of a call stream chunk, bits 2..7 of the flags of a
  channel stream chunk.
- Extension fields (R-FMT-14) are allowed exactly where the schema of Appendix C writes `* ext`: in the
  body or header of every signed object, in `Hello` and `Reply`, and in the messages that are only
  hints (`Get`, `NotFound`, `ChunkGet`, `NonceRequest`, `Nonce`, `Refusal`, `RelayRefusal`,
  `IntroAbort`). A head and a sealed plaintext have none in version 1: two records are compared by
  their heads, and the size of a plaintext is fixed by the frame budget. `LinkInit`, `LinkReply`,
  `Auth`, `HaltProof`, `DeviceProof`, `Page`, `PageList`, and `BusKeys` have none either: each of them is checked as a
  whole against something else, and a field outside that check would be covered by nothing. An
  extension field therefore always lies inside a signature or an authenticated cipher, or in a
  message that is only a hint (R-FMT-16). The extension fields of one object take at most 512
  bytes in encoded form (R-FMT-14), so an object that carries another one still fits a frame.
- The CDDL [RFC8610] schema of all objects, the exact maximum sizes, and the script that checks them are
  in [Appendix C](appendix-c-cddl.md). Where numbers disagree, the script's numbers are correct.

**Unsigned messages.** R-FMT-16 requires that a forged copy of an unsigned message cause nothing but
what a lost frame causes. After the hello every frame is authenticated by the link (Section B.4), so
only the peer of the link, in practice a relay, can forge one. The table lists every unsigned message
with what a forged copy causes.

| Message | What a forged copy causes |
| --- | --- |
| `LinkInit`, `LinkReply` | The two sides derive different keys, or a party that fails the hello signature gets a key; nothing but control-plane objects crosses the link before the hello (R-ARC-7) |
| `Hello` | Nothing: it is covered by the signature in `Auth` |
| `Auth` | Nothing: it is a signature |
| `Get` | The answer: an open object or `NotFound` |
| `NotFound` | The asker asks again on another link or later. A device with an introduction keeps it (R-JOIN-10); a fetch stays and the asker reports a hint (R-STR-12) |
| `ChunkGet` | The answer, given only after the hello over a link with streams, to a device the holder serves the publication to or to a valid member with the relay right |
| `NonceRequest`, `Nonce` | A nonce is not secret. A false one makes the next call a mismatch, which is a refusal (R-CALL-13) |
| `Reply` | Nothing: it is authenticated by the reply key |
| `Refusal`, code 1 | The commander verifies the signed claim it carries and, if the epoch is newer, seals the same call to the new key, once. A forged claim does not verify (R-CALL-13) |
| `Refusal`, code 2 | A call that is not marked idempotent stays in flight until its reply or the second "reset nonces" event, which ends it with an unknown outcome; a call marked idempotent is repeated once over a new nonce (R-CALL-13) |
| `RelayRefusal`, `IntroAbort` | A report to the application. The core repeats and executes nothing on them (R-JOIN-11) |
| `HaltProof`, `DeviceProof` | Nothing: they are verified by the signatures they carry |
| `BusKeys` | Nothing: it is checked against the bus identifier (R-FMT-9) |
| `Passport` | Nothing: it is taken only when the entry of its slot names its identifier (R-MEM-2) |
| `Page`, `PageList` | Nothing: each is taken only when its hash leads to the table root of a signed checkpoint (R-MEM-5) |

## B.2. Message Kinds

A message is a map in a frame whose length field has the high bit 0 (R-FMT-12). Field 0 is the kind
`t`.

| `t` | Name | Carries | Layer |
| --- | --- | --- | --- |
| 1 | `Hello` | Versions, random value, bus, generation, checkpoint number, device, streams, identifiers of the Root records held | Link |
| 2 | `Auth` | Signature over the key exchange and both hellos | Link |
| 3 | `Get` | Request for a control-plane object | Control |
| 4 | `Passport` | Passport | Control |
| 5 | `Checkpoint` | Checkpoint | Control |
| 6 | `RootChange` | Root change record | Control |
| 7 | `SealClaim` | Sealing key claim | Control |
| 8 | `JoinRequest` | Join request | Control |
| 9 | `KeyRequest` | Channel key request | Control |
| 10 | `NotFound` | The answer to a request for what the node does not hold | Control |
| 11 | `RelayRefusal` | A relay's refusal to accept or forward an object, Section B.10 | Control |
| 12 | `HaltProof` | Two checkpoints that the Root cannot both have signed, or two recovery key signatures over one head and different bodies | Control |
| 13 | `DeviceProof` | Two signatures of one device under one number | Control |
| 14 | `LinkInit` | One-time key of the link key exchange | Link |
| 15 | `LinkReply` | Ciphertext of the link key exchange | Link |
| 16 | `KeyGrant` | Channel key grant | Data |
| 17 | `Publication` | Publication | Data |
| 18 | `ChunkGet` | Request for a chunk of a stored stream | Data |
| 20 | `Page` | A page of the membership table: the entries of 128 slots in a row | Control |
| 21 | `PageList` | The page hashes of a membership table, in slot order | Control |
| 24 | `NonceRequest` | Request for a call nonce | Data |
| 25 | `Nonce` | The target's current nonce | Data |
| 26 | `Call` | Call | Data |
| 27 | `Reply` | Reply | Data |
| 28 | `Refusal` | Open refusal of a call | Data |
| 40 | `IntroHello` | The bus, signed with the introduction key of a pairing code, Section B.11 | Control |
| 41 | `IntroRequest` | Introduction request, Section B.11 | Control |
| 42 | `IntroAbort` | Abort of an introduction, Section B.11 | Control |
| 43 | `BusKeys` | The recovery key, the first root key, and the first root device | Control |

Kinds 22, 23, 29..39, and 44..255 are unassigned. Kind 19 is not a message: it names a chunk of a
channel stream inside a `DeviceProof` (Section B.3). An unknown kind is rejected with code
`fmt/kind`.

## B.3. Control-Plane Objects

### Passport (`Passport`)

A map, not signed: the entry of its slot names it by its identifier (R-MEM-2). It travels as a byte
string in field 1 of the message.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | Root generation |
| 3 | `slot` | uint | ≤ 4 | 1..32768 |
| 4 | `device_key` | SuiteKey | 70 | |
| 5 | `ver` | uint | ≤ 6 | 1..2^24 - 1. The version of the entry that names this passport |
| 6 | `presence_key` | SuiteKey | 70 | Optional |
| 7 | `permits` | array of 1..128 | ≤ 6787 | Optional: absent when the device has no permit. Element `[commander bstr(32), auto bstr(8), confirm bstr(8)]`, 53 bytes |
| 8 | `presence_sig` | Sig | 67 | Present exactly when field 6 is: the device key signature over `cpb presence v1 \|\| 0x00 \|\| encode(presence_key)`, copied by the Root from the introduction request (R-JOIN-11) |

The permits are in strictly ascending order of `commander`, so a commander appears once. A permit
whose two sets are both zero is rejected. An action whose bit is set in both sets is of the
confirmation class (R-CALL-4). A passport whose `presence_sig` does not verify under its
`device_key` is rejected, so nobody attaches another presence key to a device key (R-MEM-18). A
passport carries no rights: the entry of its slot does (R-MEM-2). A node takes a passport of its
generation only if the entry of slot `slot` in its table is valid, has the version `ver`, and names
the identifier of the passport; a passport of a past generation is a candidate (R-MEM-18).

Largest passport: 7053 bytes (6.9 KiB) in the classical suite and 14075 bytes (13.7 KiB) in the
post-quantum suite.

### Checkpoint (`Checkpoint`)

A triple `[head, rest, sig]`, signed by the Root, label `cpb checkpoint v1`. Fields 1–3 form `head`;
fields 4–9 form `rest`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | |
| 3 | `no` | uint | ≤ 6 | Checkpoint number |
| 4 | `prev_no` | uint | ≤ 6 | The number of the previous checkpoint the Root signed; 0 in the first one |
| 5 | `prev` | bstr(32) | 35 | The identifier of that checkpoint; 32 zero bytes when `prev_no` is 0 |
| 6 | `slots` | uint | ≤ 4 | 1..32768. The slot count |
| 7 | `table` | bstr(32) | 35 | The table root (Section B.1) |
| 8 | `change` | `[slot, entry bstr(40)]` | 47 | Optional: the one change of this checkpoint, a slot and its new entry. Absent when the checkpoint changes only the invitations or is the checkpoint the Root signs when it stops itself (R-MEM-20) |
| 9 | `invites` | array of 1..32 bstr(32) | ≤ 1091 | Optional. The `KeyFingerprint` (Section B.8) of the public half of the introduction key of every open invitation (R-JOIN-9), in strictly ascending byte order. Absent when no invitation is open |

A checkpoint is rejected if `prev_no` is not below `no`, if `prev_no` is 0 and `prev` is not 32 zero
bytes, if the slot of `change` is above `slots`, or if the entry of `change` is malformed (Section
B.1). A node accepts every slot count from 1 to 32768 (R-MEM-14). The checkpoint has no list of
relays: a relay is a device whose valid entry carries the relay right (R-REL-1). It does not name
the root device either: the bus identifier and the root change record do (R-MEM-17).

Largest checkpoint: 1341 bytes (1.3 KiB) in the classical suite and 4587 bytes (4.5 KiB) in the
post-quantum suite.

### Page (`Page`) and Page Hashes (`PageList`)

Two unsigned messages. `Page`, `t = 20`: field 1 `entries` is a bstr of 40 to 5120 bytes, 1 to 128
slot entries of 40 bytes each. `PageList`, `t = 21`: field 1 `hashes` is a bstr of 32 to 8192 bytes,
the hashes of the 1 to 256 pages of one table, in slot order.

Rules:

1. A node takes a page list only if it has a target, the list has as many hashes as the slot count
   of the target needs, and the table root computed from the list (Section B.1) is that of the
   target (R-MEM-5). It needs no other check: the signature of the checkpoint covers the root.
2. A node takes a page only if the list of its target names its hash, the node does not hold the
   page, and every entry is well formed (Section B.1). The page with the last slot has as many
   entries as the slot count leaves for it; every other page has 128.
3. A page whose entries did not change keeps its hash in the next checkpoint. A node asks, with
   `Get`, only for the pages it does not hold.
4. A node keeps the page list of the checkpoint it holds, or computes it from its table, and returns
   it on request (R-MEM-7).

Largest page: 5127 bytes. Largest page list: 8199 bytes, half a frame of the classical suite.

### Root Change Record (`RootChange`)

A triple `[head, rest, sig]`, signed by the recovery key, label `cpb root change v1`. Fields 1–2 form
`head`; fields 3–4 form `rest`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | New generation, 2..2^31 - 1 |
| 3 | `root_key` | Key | 70 | Key of the new Root, P-256 or ML-DSA-65; its algorithm is the signature suite of the generation (R-KEY-10). Here alone the algorithm identifier may be one the node does not know, 5..15, with a key of 1 to 4096 bytes (R-FMT-11) |
| 4 | `root_device` | bstr(32) | 35 | The root device of the new generation (R-MEM-17) |

A node compares `root_key` with no key (R-MEM-11). The recovery key is the SLH-DSA-SHA2-128s key
fixed in the bus identifier (R-FMT-9); its signature is 7856 bytes.

Size: 8015 bytes (7.8 KiB), of which 7856 bytes are the signature; 9903 bytes with an ML-DSA-65 root
key, and 12047 bytes with a key of an unknown algorithm at its largest.

### Halt Proof (`HaltProof`)

An unsigned message, `t = 12`. It is verified by the signatures it contains, so it depends neither on
who sent it nor on delivery order. It has two forms, by `kind`.

Kind 5, two checkpoints (R-MEM-8):

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | uint | 5 |
| 2 | `a` | bstr | The first checkpoint, encoded whole |
| 3 | `b` | bstr | The second checkpoint, encoded whole. Its identifier MUST differ from that of `a` |
| 4 | `entry_a` | `[slot, entry bstr(40), path bstr]` | Optional: an entry of the table of `a`, with the hashes of its audit path to the table root of `a`, 0 to 15 of them (Section B.1) |
| 5 | `entry_b` | `[slot, entry bstr(40), path bstr]` | Optional: the same for `b` |

Kind 6, two root change records (R-MEM-13):

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | uint | 6 |
| 2 | `head` | bstr | The encoded head shared by both records |
| 3 | `rest_a` | bstr(32) | SHA-256 of `encode(rest)` of the first record |
| 4 | `sig_a` | bstr | Signature of the recovery key over the first record |
| 5 | `rest_b` | bstr(32) | The same for the second record. MUST differ from `rest_a` |
| 6 | `sig_b` | bstr | Signature of the recovery key over the second record |

Rules:

1. A proof of kind 5 is valid if `a` and `b` are checkpoints of one bus and one generation, both
   signatures verify under the root key of that generation, their identifiers differ, and one of
   the following holds (R-MEM-8). (i) The ranges overlap: with `a` the one of the lower `no`, or
   either when the numbers are equal, `b.prev_no` is below `a.no`. (ii) One names the number of the
   other as its previous one with another identifier: `b.prev_no` equals `a.no` and `b.prev` is not
   the identifier of `a`. (iii) `a.no` is below `b.no` and `b.slots` is below `a.slots`; or `a.no`
   is below `b.no` and, for one slot, the entry of that slot in the table of `a` and the entry of
   that slot in the table of `b` are a change the Root cannot produce: the first is revoked and the
   second differs, the version falls, the versions are equal and the entries differ, or the version
   is higher and the "last changed" number is not higher. In this last case the entry of a
   checkpoint is taken from its `change` when that names the slot, and otherwise from `entry_a` or
   `entry_b`, whose audit path MUST lead to the table root of its checkpoint.
2. A node that receives a valid proof of kind 5 for its bus and its generation MUST enter the
   halted state (R-MEM-8), whatever checkpoint it is at. A proof for checkpoints of a
   generation lower than the current one has no effect: that generation has no force. A proof of a
   generation higher than the current one cannot be verified yet and is dropped; the node obtains
   the root change record as for any object of a new generation, and once it has moved to that
   generation, its next message to a halted peer brings the proof again (R-MEM-6). The core keeps no
   proof waiting.
3. A proof of kind 6 is valid if `rest_a` and `rest_b` differ and both signatures are valid for the
   same `head`. It is verified with the recovery key alone, so a node verifies it at whatever
   generation it is. If the generation in `head` is not lower than the node's, the node moves to
   that generation in the halted state (R-MEM-13); if it is lower, the proof has no effect.
4. A halted node stores the proof and sends it on every link (R-MEM-10). It answers with this same
   message a call, a nonce request, a join request, and every message that carries a pair (`gen`,
   `cp_no`) of its generation; a node halted by a proof of kind 6 answers so to a pair of any
   generation not higher than its own (R-MEM-6). A root change record of a higher generation ends
   the halt (R-MEM-12, R-MEM-13).
5. A node constructs a proof of kind 5 itself from the two checkpoints that halt it, adding the
   entries and audit paths from its own table where case (iii) needs them, and a proof of kind 6
   when it receives a record with a valid signature and the same `head` as the record it stores,
   but with a different `rest`. The root device constructs the proof of R-MEM-20 from the received
   checkpoint and the one it signs; that is case (i).
6. A relay verifies the proof, stores one per bus outside the quotas, and sends it like any node.

Size: for two checkpoints at most 3741 bytes in the classical suite and 10233 bytes in the
post-quantum suite; for two root change records 15840 bytes in both, 544 bytes below the smaller
frame (R-FMT-12). It therefore always fits in a frame, at a node of either suite.

### Device Proof (`DeviceProof`)

An unsigned message, `t = 13`: two objects of one device under one number (R-MEM-19).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | uint | 17 publication, 16 key grant, 7 sealing key claim, 19 chunk of a channel stream |
| 2 | `a` | bstr | The encoded header of the publication or grant, the encoded body of the claim, or the 62-byte header of the chunk (Section B.7) |
| 3 | `content_a` | bstr(32) | SHA-256 of the sealed part: the content of the publication, the `wrap` of the grant, or the ciphertext of the chunk. Absent for a claim |
| 4 | `sig_a` | Sig | The signature of the first object: by the device key, or for a chunk by the stream key |
| 5 | `b` | bstr | The same for the second object |
| 6 | `content_b` | bstr(32) | |
| 7 | `sig_b` | Sig | |
| 8 | `open` | bstr | Chunk only: the encoded header of the opening publication of the stream |
| 9 | `open_content` | bstr(32) | Chunk only: SHA-256 of the content of the opening publication |
| 10 | `open_sig` | Sig | Chunk only: the device key signature of the opening publication |
| 11 | `device_key` | SuiteKey | The device key. Its `DeviceId` (Section B.8) is the device that both objects name |

Rules:

1. Both objects name the same bus, the same root generation, and the device whose identifier is the
   `DeviceId` of `device_key`, and both signatures verify. In addition:
   - kind 17: both headers name the same channel label and publication number, and the pairs (header,
     content hash) differ;
   - kind 16: both headers name the same channel label and key generation, and their commitments
     differ. Two grants of one key to two readers carry one commitment and prove nothing;
   - kind 7: both bodies name the same epoch and different sealing keys;
   - kind 19: `open` carries a stream key and is signed by the device key of its source; both chunk
     headers name the source, the channel label, and the publication number of `open` and the same
     chunk number; both chunk signatures verify under that stream key; and the pairs (header,
     ciphertext hash) differ. The stream key is made and used only by the core of the source
     (R-STR-8), so the two chunks are the source's.
2. The proof carries the device key, so a node verifies it without a passport, whether or not the
   device has a valid one, and at any time in the generation (R-MEM-19).
3. A node that holds a valid proof, built by itself or received, stops the device as R-MEM-19 states
   and persists the stop with the device identifier until the end of the root generation: no
   passport of the generation brings that device key back. A proof belongs to the root generation
   that its objects name and has no effect in another.
4. A relay stores one proof per stopped device outside the quotas.

Size: at most 749 bytes for publications, grants, and chunks and 2827 bytes for claims in the
classical suite; at most 14261 bytes, for chunks, in the post-quantum suite.

### Sealing Key Claim (`SealClaim`)

An envelope `[body, sig]`, signed by the device key, label `cpb seal claim v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `device` | bstr(32) | 35 | |
| 3 | `gen` | uint | ≤ 6 | Root generation |
| 4 | `epoch` | uint | ≤ 6 | |
| 5 | `seal_key` | Key | 1222 | X-Wing, 1216 bytes |

A claim belongs to its root generation: after a root change a node signs its claim again for the new
generation (R-KEY-2). Size: 1379 bytes (1.3 KiB).

### Join Request (`JoinRequest`)

An envelope `[body, sig]`, signed by the acceptor, label `cpb join request v1` (R-JOIN-3).

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `acceptor` | bstr(32) | 35 | |
| 3 | `gen` | uint | ≤ 6 | |
| 4 | `cp_no` | uint | ≤ 6 | The acceptor's checkpoint |
| 5 | `request` | bstr | ≤ 1671; ≤ 17073 in the post-quantum suite | The encoded `IntroRequest` envelope the acceptor received (Section B.11) |

The Root accepts a join request only of its current generation and only from a valid member; the pair
(`gen`, `cp_no`) is handled as on every message that carries one (R-MEM-6). The join request does not
say how the introduction was made: the Root treats a request whose introduction key is open among its
invitations as made with an invitation, and admits any other only with the fingerprint the owner
gives (R-JOIN-6).

Size: 1828 bytes (1.8 KiB) in the classical suite and 20476 bytes (20.0 KiB) in the post-quantum
suite.

### Channel Key Request (`KeyRequest`)

An envelope `[body, sig]`, signed by the reader, label `cpb key request v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(32) | 35 | |
| 3 | `reader` | bstr(32) | 35 | |
| 4 | `label` | bstr(16) | 18 | Channel label |
| 5 | `gen` | uint | ≤ 6 | Root generation |
| 6 | `epoch` | uint | ≤ 6 | The reader's current sealing key epoch |
| 7 | `nonce` | bstr(16) | 18 | |

Size: 227 bytes.

### Control-Plane Object Request (`Get`) and `NotFound`

Unsigned messages. The bus is that of the link (Section B.4).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `what` | uint | 1 passport of a device, 2 checkpoint, 3 latest root change record, 4 sealing key claim of a device, 5 passport by slot, 6 bus keys, 7 candidates, 9 page of a table, 10 page hashes of a table |
| 2 | `device` | bstr(32) | For 1 and 4 |
| 3 | `slot` | uint | For 5: 1..32768 |
| 4 | `id` | bstr(32) | For 9: the hash of the page. For 10: the table root |

Rules:

1. A `Get` is answered on every link, before or after the hello: with the object in its own message
   (`Passport`, `Checkpoint`, `Page`, `PageList`, `RootChange`, `SealClaim`, `BusKeys`), or with `NotFound`, which repeats
   the fields of the request (R-MEM-7). The objects are open, and whoever shares a link key knows the
   bus identifier or holds an introduction (Section B.4). An acceptor answers every `Get` with
   `what` = 6 that arrives under the code context of a pairing code it holds with `IntroHello` and
   `BusKeys`, a repeated one as the first (Section B.11).
2. A passport is returned whatever its generation and validity: a passport of a past generation is
   as public as any passport, so a candidate is returned under `what` = 1 as well (R-MEM-18). The
   asker verifies what it gets.
3. `what` = 7 is answered only to a peer whose hello and `Auth` verify under a valid passport of the
   root device of the node's generation (R-MEM-17). The answer is every candidate the node holds, each in a
   `Passport` message, followed by `NotFound` with `what` = 7.
4. `NotFound` with `what` = 8 answers a `ChunkGet` (Section B.5) and carries the four fields of that
   request in fields 4 to 7.
5. A node returns the page hashes of the table whose root is that of the checkpoint it holds, every
   page of that table (R-MEM-5), and any other page it still holds. It sends a checkpoint only when
   it has accepted it, so the peer that receives a checkpoint from it can complete it on the same
   link.

## B.4. Link

A link starts with a key exchange. Everything after it travels in link records (R-ARC-7).

### Key Exchange (`LinkInit`, `LinkReply`)

The side that opened the link is the initiator; the host states the role with the "link up" event.

| `t` | Name | From | Fields |
| --- | --- | --- | --- |
| 14 | `LinkInit` | Initiator | 1 `kem_key` Key, a one-time X-Wing key |
| 15 | `LinkReply` | Responder | 1 `ct` bstr(1120): the X-Wing ciphertext for `kem_key` |

Both messages travel as plain frames. The shared secret `ss` of the exchange gives two keys for a
context:

- `link_key_i2r = HKDF-SHA256(key = ss, info = "cpb link i2r v1" || 0x00 || context_value || T, length 32)`
- `link_key_r2i = HKDF-SHA256(key = ss, info = "cpb link r2i v1" || 0x00 || context_value || T, length 32)`

where `T = SHA-256(encode(LinkInit)) || SHA-256(encode(LinkReply))`. There are two kinds of context.
In the bus context, `context_value` is the bus identifier. In the code context of a pairing code it is
`SHA-256("cpb link code v1" || 0x00 || private half of the introduction key)`: a joiner with a pairing
code does not know the bus yet, and the acceptor that read the code knows the same value
(Section B.11). No message names the context: a record authenticates under a context or under none.

Rules of the exchange:

1. A node can use the bus context of its bus, or of the bus it was given in an invitation or at the
   begin of a root change, and the code context of every pairing code it holds, as a joiner or as an
   acceptor.
2. A node tries a record it receives under the bus context and then under each code context it can
   use. A record that authenticates under none is dropped. The first record that authenticates fixes
   the context of the link at this node: from then on it tries and sends only under that context.
3. Until the context is fixed, a node that can use a bus context sends under it. A joiner that cannot
   yet, because it has not verified an `IntroHello`, sends under its code context: its first record
   is `Get` with `what` = 6, which it sends again after every "reset nonces" event until an
   `IntroHello` verifies. A joiner that has verified one uses the bus context on every link that
   comes up later, so it can reach any member (R-JOIN-10).
4. The initiator sends the same `LinkInit` again after every "reset nonces" event until a record of
   the peer authenticates, and derives the keys from the latest `LinkReply` it received. The
   responder keeps the `LinkReply` it sent: it answers a `LinkInit` equal to the one it answered with
   the same `LinkReply`, and drops any other `LinkInit` on this link. A new exchange needs a new
   link. A record that arrives before the keys exist is dropped; the repetitions of rule 4 and of the
   hello bring it again, so a transport that loses or reorders frames does not leave a link hanging
   (R-ARC-6).

### Link Record

After the exchange each side sends link records:

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 8 | `counter` | From 0, one greater with every record this side sends on the link |
| 8 | 18..16402 in the classical suite, 18..32785 in the post-quantum suite | ciphertext | ChaCha20-Poly1305 under the link key of the direction, nonce `counter`, no associated data. The plaintext is one frame: the 2-byte length field and the body (R-FMT-12) |

The transport carries a record whole or not at all (R-ARC-6); the largest record is 16410 bytes in
the classical suite and 32793 bytes in the post-quantum suite. A node drops a record longer than the
largest of the suite its instance was created for (R-FMT-12). A
record that does not authenticate is dropped. The receiver does not order records by `counter` and
does not reject a repeated one: every object carries its own protection against repetition
(R-ARC-7). What kind of frame a record holds is inside the ciphertext.

### Hello (`Hello`)

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `versions` | array of uint, each 1..65535 | Supported versions. The list MUST be non-empty and strictly increasing; otherwise the hello is rejected |
| 2 | `nonce` | bstr(16) | |
| 3 | `bus` | bstr(32) | |
| 4 | `gen` | uint | |
| 5 | `cp_no` | uint | 0 when the node holds no checkpoint of its generation |
| 6 | `device` | bstr(32) | |
| 7 | `streams` | uint | 1 if this side carries streams on this link, otherwise 0 (R-REL-12) |
| 8 | `root_change` | bstr(32) | The identifier (Section B.1) of the root change record of the node's generation that the node holds; 32 zero bytes when it holds none, as at generation 1 |
| 9 | `checkpoint` | bstr(32) | The identifier of the checkpoint the node holds; 32 zero bytes when `cp_no` is 0 |

### Authentication (`Auth`)

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `sig` | Sig | Device key signature over `cpb hello v1 \|\| 0x00 \|\| T \|\| SHA-256(own hello) \|\| SHA-256(peer's hello)`, with `T` of the key exchange |

Rules:

1. The selected version is the highest version common to both lists. The lists, the `streams` fields,
   and the key exchange are covered by the signature. If the lists share no version, the hello does
   not complete, and the node reports "no common version" to its host once for the link.
2. A node rejects a peer's hello that carries its own `device` or its own `nonce` (R-REL-1).
3. The link is with streams if both hellos carry `streams` = 1; otherwise it is without streams, no
   chunk is sent on it, and a chunk that arrives is dropped (R-REL-12).
4. A node sends its hello when the keys of the link exist, or, on a link set up before it had a
   passport, when it becomes a member; it sends its `Auth` when it has a hello of the peer. The `nonce` of a
   hello is chosen once for the link. Until the hello is complete the node builds its hello anew
   when its generation, its checkpoint, or its root change record changes, sends its hello and its
   `Auth` again after every "reset nonces" event, and sends a new `Auth` whenever either hello
   changes. A node answers a hello of the peer with its own hello and `Auth`, also when its own
   hello is complete: the peer may have lost its state of the link. It answers a hello that differs
   from the last one it received from the peer always, and a hello equal to that one at most once
   between two "reset nonces" events, so two nodes do not answer each other without end and a lost
   answer is given again in the next period.
5. The hello is complete for a node when an `Auth` of the peer verifies over the latest hello of the
   peer and the node's own current hello, under a passport of the peer that is valid under the node's
   checkpoint. Until then the node sends and accepts on the link only `Hello`, `Auth`, `Get`,
   `NotFound`, `Passport`, `Checkpoint`, `Page`, `PageList`, `RootChange`, `SealClaim`, `BusKeys`,
   `HaltProof`, `DeviceProof`, and the messages of an introduction (Section B.11); every other frame is dropped
   (R-REL-1). When the generations or checkpoint numbers of the two hellos differ, the sides
   exchange these objects, and the side that moved sends its new hello (R-MEM-6). When the
   generations are equal and the `root_change` fields differ, and neither is zero, the two nodes
   hold two root change records of one generation: each side sends its record, and the node that
   receives it halts (R-MEM-13). When the generations and the checkpoint numbers are equal and the
   `checkpoint` fields differ, the two nodes hold two checkpoints under one number: each side sends
   its checkpoint, and the node that receives it halts (R-MEM-8). A node makes the comparison in
   every state in which it holds a bus, a member or not, with a complete hello or not. Nodes
   compare what they hold, not only its number, so two versions of a record cannot stay at two
   connected nodes.
6. A complete hello stays complete until the link goes down or the passport of the peer stops being
   valid at the node. In the second case the node treats the link as before the hello, and the sides
   exchange hellos again. Later changes of generation and checkpoint are carried by the objects
   themselves (R-MEM-6).

## B.5. Channels

### Channel Key Grant (`KeyGrant`)

A triple `[header, wrap, sig]`, signed by the source, label `cpb key grant v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(32) | 35 | |
| 3 | `key_gen` | uint | ≤ 6 | Channel key generation |
| 4 | `gen` | uint | ≤ 6 | |
| 5 | `cp_no` | uint | ≤ 6 | |
| 6 | `label` | bstr(16) | 18 | |
| 7 | `reader` | bstr(32) | 35 | |
| 8 | `epoch` | uint | ≤ 6 | The reader's sealing key epoch |
| 9 | `commit` | bstr(32) | 35 | Channel key commitment |
| 10 | `floor` | uint | ≤ 10 | 1..2^53 - 1. The floor of the source: the lowest publication number of the channel it retains, or its next number if it retains none (R-CH-2, R-CH-9) |
| 11 | `req_nonce` | bstr(16) | 18 | Optional, taken from the key request |

`wrap` is a bstr(1168): the 1120-byte X-Wing ciphertext, the 32-byte channel key, and the 16-byte
authentication tag. HPKE info `"cpb grant seal v1" || 0x00`; associated data
`SHA-256(encode(header))`. Grant size: 1456 bytes (1.4 KiB).

### Publication (`Publication`)

A triple `[header, content, sig]`, signed by the source, label `cpb publication v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(32) | 35 | |
| 3 | `key_gen` | uint | ≤ 6 | |
| 4 | `pub_no` | uint | ≤ 10 | 1..2^53 - 2. The last value of the integer range is left for the floor of a grant (R-LIM-3) |
| 5 | `gen` | uint | ≤ 6 | |
| 6 | `cp_no` | uint | ≤ 6 | |
| 7 | `label` | bstr(16) | 18 | |
| 8 | `commit` | bstr(32) | 35 | |
| 9 | `depth` | uint | ≤ 4 | 0..1024 |
| 10 | `chunks` | uint | ≤ 6 | Optional: the publication opens a stored stream of this many chunks, 1..2^31 - 1 (R-STR-12). A publication with this field and `depth` = 0, or with this field and without field 11, is rejected |
| 11 | `stream_key` | SuiteKey | 70 | Optional: the publication opens a channel stream, and this is the public half of its stream key (R-STR-8). A publication with this field and `depth` = 0 is rejected |

`content` is the ChaCha20-Poly1305 ciphertext with an all-zero nonce and associated data
`SHA-256(encode(header))`. The plaintext:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `channel` | uint | Channel number, 0..65535 |
| 2 | `data` | bstr(≤ 4096) | Optional |
| 3 | `pad` | bstr | Optional: absent when its length would be zero. Zero bytes. The length of `data` plus `pad` equals a padding bucket and does not exceed 4096: the largest bucket equals the largest data. A publication with a greater length or with a non-zero padding byte is rejected |
| 4 | `stream_secret` | bstr(32) | Present exactly when the header carries `stream_key` (R-STR-8) |

Rules:

1. After decryption the recipient computes `ChannelLabel` (Section B.8) from `bus`, `source`, and
   `channel` and rejects the publication if it differs from `label` (R-CH-4).
2. With `stream_key` and `chunks` a publication opens a stored stream; with `stream_key` alone, a
   live stream. A reader rejects a publication whose header carries `stream_key` and whose content
   carries no `stream_secret`, or the reverse.
3. A publication with neither `data` nor `stream_key`, at depth 1 or more, clears the channel
   (R-CH-10).

Largest publication: 4469 bytes (4.4 KiB) in the classical suite and 9603 bytes (9.4 KiB) in the
post-quantum suite.

### Chunk Request (`ChunkGet`)

An unsigned message: a request for one chunk of a stored stream (R-STR-12).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `source` | bstr(32) | |
| 2 | `label` | bstr(16) | |
| 3 | `open_no` | uint | The publication number of the opening publication, 1..2^53 - 2 |
| 4 | `chunk_no` | uint | 1..`chunks` |

A holder, the source or a relay, answers on any link with streams, after the hello, to a device to
which it serves the publication and to a valid member with the relay right (R-REL-5): with the chunk
(Section B.7), or with `NotFound`, `what` = 8, if it does not hold it. The source pushes no chunks. A
reader or a relay sends a request that has no answer again after every "reset nonces" event; a
`NotFound` ends only that request, which goes again on another link with streams to a holder
(R-STR-12).

## B.6. Calls

### Nonce Request and Nonce (`NonceRequest`, `Nonce`)

Unsigned messages. `NonceRequest`: 1 `bus`, 2 `commander` bstr(32), 3 `target` bstr(32). `Nonce`: the
same three fields and 4 `nonce` bstr(16).

### Call (`Call`)

An envelope `[body, sig]`, signed by the device key, the user-presence key, or the root key. Label
`cpb call v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `signer` | bstr(32) | 35 | SHA-256 of `encode(Key)` of the signing key |
| 3 | `commander` | bstr(32) | 35 | The commander's device |
| 4 | `target` | bstr(32) | 35 | |
| 5 | `nonce` | bstr(16) | 18 | |
| 6 | `gen` | uint | ≤ 6 | |
| 7 | `cp_no` | uint | ≤ 6 | |
| 8 | `epoch` | uint | ≤ 6 | The target's sealing key epoch |
| 9 | `enc` | bstr | ≤ 5254 | HPKE info `"cpb call seal v1" \|\| 0x00`. Associated data: SHA-256 of the encoded map of fields 1..8 |

The command (`Command`) is sealed in `enc`:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `action` | uint | 1..64 |
| 2 | `args` | bstr(≤ 4096) | Optional |
| 3 | `mode_out` | uint | Optional: a stream is requested. The mode of the direction from the commander: 1 ordered, 2 lossy |
| 4 | `mode_in` | uint | Present exactly when field 3 is. The mode of the direction from the target: 1 ordered, 2 lossy |
| 5 | `credit` | uint | The commander's initial credit in bytes, 1..2^32 - 1, for the direction from the target. Present exactly when field 4 is 1 |

Largest call: 5506 bytes (5.4 KiB) in the classical suite and 8752 bytes (8.5 KiB) in the
post-quantum suite. The call identifier `call_id` is `SHA-256(encode(body))`.

### Reply (`Reply`)

An unsigned message.

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | |
| 2 | `target` | bstr(32) | |
| 3 | `commander` | bstr(32) | |
| 4 | `call_id` | bstr(32) | |
| 5 | `ct` | bstr | ChaCha20-Poly1305 under the reply key, all-zero nonce, associated data: SHA-256 of the encoded map of all fields but 0 and 5, that is of fields 1..4 and the extension fields. Length 19..4411 bytes: plaintext 3..4395 and a 16-byte tag |

Reply plaintext:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `code` | uint | Required, 0..65535 (R-CALL-11). Result code, 0 means executed |
| 2 | `msg` | tstr ≤ 256 bytes | Optional |
| 3 | `data` | bstr(≤ 4096) | Optional |
| 4 | `stream_id` | uint | Optional: a stream is open, in the modes the command asked for |
| 5 | `credit` | uint | The target's initial credit in bytes, 1..2^32 - 1, for the direction from the commander. Present exactly when field 4 is and that direction is ordered |
| 6 | `next_nonce` | bstr(16) | The value of the slot when the reply is sent; absent if the slot was erased since the call (R-CALL-5) |

Bus result codes: 0 executed, 1 no right, 2 denied by the user, 3 bad arguments, 4 action not served,
5 too many streams, 6 streams not carried. The core sets 1, 4, 5, and 6; the handler of the
application sets 0, 2, and 3 (R-CALL-11).

### Open Refusal (`Refusal`)

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | |
| 2 | `target` | bstr(32) | |
| 3 | `commander` | bstr(32) | |
| 4 | `call_id` | bstr(32) | |
| 5 | `code` | uint | 1 stale key epoch, 2 nonce mismatch. The target checks the nonce first and the epoch second, so code 1 means the nonce matched and is still valid (R-CALL-13). A halted target answers with a `HaltProof` message instead of a refusal |
| 6 | `claim` | bstr | Code 1 only: the target's sealing key claim, as the encoded envelope |
| 7 | `nonce` | bstr(16) | Code 2 only |

## B.7. Chunks

A chunk is a frame whose length field has the high bit 1 (R-FMT-12). Its header is binary, of fixed
length, with big-endian integers. The entire header is the associated data. Chunks travel only on
links with streams (Section B.4).

### Call Stream Chunk

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | `kind` | 1 |
| 1 | 1 | `flags` | Bit 0 direction (0 from the commander, 1 from the target), bit 1 data, bit 2 credit, bit 3 end. Exactly one of bits 1 to 3 is set |
| 2 | 32 | `target` | |
| 34 | 32 | `commander` | |
| 66 | 4 | `stream_id` | 1..2^31 - 1 |
| 70 | 4 | `chunk_no` | AEAD nonce, 1..2^31 - 1 |
| 74 | 4 | `credit` | Added credit in bytes; 0 without the credit flag |
| 78 | ≤ 16306 | ciphertext | ChaCha20-Poly1305, ending with the 16-byte authentication tag |

Each direction has its own key and its own chunk counter; the first chunk is number 1 and the last
number is kept for the end chunk. A chunk without
the data flag also consumes a number; its ciphertext is just the 16-byte authentication tag. A data
chunk carries at least one byte of data, and a credit chunk adds at least one byte of credit. A
recipient authenticates a chunk before it applies any other rule; an authenticated chunk that breaks a
rule closes the stream (R-STR-2).

### Channel Stream Chunk

One format serves a live and a stored channel stream (R-STR-8).

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | `kind` | 2 |
| 1 | 1 | `flags` | Bit 0 data, bit 1 end. Exactly one of them is set. A stored stream has no end chunk |
| 2 | 32 | `source` | The source device |
| 34 | 16 | `label` | The channel label |
| 50 | 8 | `open_no` | The publication number of the opening publication, 1..2^53 - 2 |
| 58 | 4 | `chunk_no` | AEAD nonce, from 1, one greater with every chunk of the stream, at most 2^31 - 1 |
| 62 | 16..16258 in the classical suite, 16..13013 in the post-quantum suite | ciphertext | ChaCha20-Poly1305 under the channel stream key, ending with the 16-byte authentication tag. The associated data is the 62-byte header |
| end - 64 in the classical suite, end - 3309 in the post-quantum suite | 64 or 3309 | `sig` | Signature of the stream key, of the suite of the stream key, over `cpb chan stream chunk v1 \|\| 0x00 \|\| header \|\| SHA-256(ciphertext)` |

The stream is named by `source`, `label`, and `open_no`. The `stream_key` is in the open header of the
opening publication (Section B.5). The reader verifies `sig` with it before it decrypts. A relay
verifies `sig` of every chunk of a stored stream before it stores it (R-REL-2); it routes a chunk of
a live stream by `source` and `label` as it routes a publication of depth 0, without storing it. Two
chunks of one stream with one number, different bytes, and valid signatures stop the source
(`DeviceProof`, Section B.3). A chunk with the end flag carries no data: its ciphertext is the
16-byte authentication tag. The largest data in a chunk is 16384 - 62 - 16 - 64 = 16242 bytes in the classical suite and
16384 - 62 - 16 - 3309 = 12997 bytes in the post-quantum suite: a chunk is at most 16384 bytes in
both suites (Section 13.1). A
chunk whose number in the header lies outside the stated range is rejected.

For a stored stream, a reader accepts a chunk only if it requested it and `chunk_no` is not above
`chunks` of the opening publication. A chunk with `chunk_no` below `chunks` carries at least 1024
bytes of ciphertext, and the last chunk at least 17; a chunk that is shorter is rejected. The lower
bound keeps a source from cutting a stream into one-byte chunks that readers and relays would have to
serve by the million.

## B.8. Labels and Derivations

A label is an ASCII string. It is always followed by the byte 0x00, so no label is a prefix of another
labelled input. No label is used in two places (R-KEY-8).

| Label | Used for |
| --- | --- |
| `cpb bus v1` | Bus identifier (R-FMT-9) |
| `cpb passport v1` | Passport signature |
| `cpb checkpoint v1` | Checkpoint signature |
| `cpb root change v1` | Recovery key signature of a root change record |
| `cpb seal claim v1` | Sealing key claim signature |
| `cpb join request v1` | Join request signature |
| `cpb key request v1` | Key request signature |
| `cpb key grant v1` | Key grant signature |
| `cpb publication v1` | Publication signature |
| `cpb call v1` | Call signature |
| `cpb hello v1` | Hello signature |
| `cpb link i2r v1` | Link key, initiator to responder |
| `cpb link r2i v1` | Link key, responder to initiator |
| `cpb link code v1` | Link context of a pairing code |
| `cpb intro hello v1` | Signature of the introduction key in `IntroHello` |
| `cpb intro request v1` | Signature of the introduction key in `IntroRequest` |
| `cpb intro device v1` | The device's signature in `IntroSealed` |
| `cpb presence v1` | Device key signature over the presence key, in `IntroSealed` and in the passport |
| `cpb intro seal v1` | HPKE info of the introduction request |
| `cpb grant seal v1` | HPKE info of the key grant |
| `cpb call seal v1` | HPKE info of the call |
| `cpb reply v1` | Reply key exported from the HPKE context |
| `cpb stream c2t v1` | Call stream key, commander to target |
| `cpb stream t2c v1` | Call stream key, target to commander |
| `cpb chan label v1` | Channel label |
| `cpb chan commit v1` | Channel key commitment |
| `cpb content v1` | Content key |
| `cpb chan stream v1` | Channel stream key |
| `cpb chan stream chunk v1` | Channel stream chunk signature, by the stream key |
| `cpb fingerprint v1` | Key fingerprint |

Formulas:

- `DeviceId = SHA-256(encode(device_key))`, 32 bytes
- `ChannelLabel = SHA-256("cpb chan label v1" || 0x00 || bus || source || channel as 2 bytes)[0..16]`,
  with the channel number big-endian
- `KeyCommit = HKDF-SHA256(key = K, info = "cpb chan commit v1" || 0x00, length 32)`
- `content_key = HKDF-SHA256(key = K, info = "cpb content v1" || 0x00 || pub_id, length 32)`, where
  `pub_id = SHA-256(encode(header))`
- `reply_key` and the call stream keys: `Context.Export(label || 0x00, 32)` per [RFC9180], Section 5.3
- `chan_stream_key = HKDF-SHA256(key = stream_secret, info = "cpb chan stream v1" || 0x00, length 32)`
- The HPKE info of a key grant, a call, and an introduction request is the label followed by the byte
  0x00, like every labelled input: `"cpb grant seal v1" || 0x00`, `"cpb call seal v1" || 0x00`,
  `"cpb intro seal v1" || 0x00`
- The link keys and the link context: Section B.4
- `KeyFingerprint = SHA-256("cpb fingerprint v1" || 0x00 || encode(Key))`, 32 bytes. It names a
  device key in a pairing code and at the admission, and the public half of an introduction key in a
  checkpoint. The fingerprint carried outside the bus is these 32 bytes after a kind byte, 33 bytes
  (Section B.11)

## B.9. Size Analysis

| Object | Classical suite | Post-quantum suite | Frame of the suite |
| --- | --- | --- | --- |
| Join request | 1828 bytes, 1.8 KiB | 20476 bytes, 20.0 KiB | Fits |
| Passport | 7053 bytes, 6.9 KiB | 14075 bytes, 13.7 KiB | Fits |
| Introduction request | 1675 bytes | 17077 bytes, 16.7 KiB | Fits |
| Device proof | 2827 bytes, for two claims | 14261 bytes, 13.9 KiB, for two chunks | Fits |
| Root change record | 8015 bytes, 7.8 KiB | 9903 bytes, 9.7 KiB | Fits |
| Publication | 4469 bytes, 4.4 KiB | 9603 bytes, 9.4 KiB | Fits |
| Call | 5506 bytes, 5.4 KiB | 8752 bytes, 8.5 KiB | Fits |
| Halt proof for two checkpoints | 3741 bytes, 3.7 KiB | 10233 bytes, 10.0 KiB | Fits |
| Checkpoint | 1341 bytes, 1.3 KiB | 4587 bytes, 4.5 KiB | Fits |
| Key grant, sealing key claim, refusal with a claim | up to 1522 bytes | up to 4768 bytes | Fits |
| `Auth` | 70 bytes | 3316 bytes | Fits |

The frame of the classical suite is 16384 bytes and that of the post-quantum suite 32767 bytes
(R-FMT-12). The following do not depend on the suite: a halt proof for two root change records, 15840 bytes
(15.5 KiB); a root change record with a key of an unknown algorithm, 12047 bytes; a list of page hashes, 8199 bytes
(8.0 KiB); a page, 5127 bytes; a reply, 4559 bytes; `LinkInit` and `LinkReply`, 1225 and 1127 bytes. They travel in both suites, and all fit the
smaller frame.

No object is nested deeper than 3: a passport, for example, is a map with a permit list of permits.
The longest arrays are the 128 permits of a passport and the 128 versions of a hello.

The extension fields of one object take at most 512 bytes (R-FMT-14), and an object that carries
another carries the extension fields of both. The tightest of the post-quantum suite is the join request
with its introduction request: 20476 + 2 × 512 = 21500 bytes, which leaves 11267 bytes of the
frame of that suite. The largest passport of that suite takes 14075 + 512 = 14587 bytes, a device
proof of two publications 12907 + 2 × 512 = 13931. Of the objects that travel in the frame of
16384 bytes, the tightest that carries extension fields is the root change record with a key of an
unknown algorithm: 12047 + 512 = 12559 bytes. All fit, and the script that builds the largest
instances checks it (Appendix C).

Notes on sizes:

1. The halt proof carries not two whole records but the shared head, two hashes of the rest, and the
   signatures. Two largest checkpoints would not fit in one frame together, so passports, checkpoints,
   and root change records are signed over the hashes of the head and the rest (Section B.1).
2. A permit takes 53 bytes.
3. The reply message `msg` is at most 256 bytes. It is text for a log, not data.
4. The nonce request and the nonce are unsigned: the nonce is not secret, and nonce slots are created
   only for commanders named in a passport (R-CALL-7).
5. There is no "bus halted" result code and no such open refusal: a target reports a halt with a
   `HaltProof`, which can be verified, rather than with a word that has to be trusted.

The list of rule codes (`area/rule`) is fixed at gate G2, with one vector per code (R-ERR-1).

## B.10. Relay Storage and Quotas

A relay is a member (R-REL-1) and speaks the formats of the other sections. This section gives the
accounting of what it stores and the one message in which it speaks for itself.

### Quota Accounting

The unit of accounting is a byte of the encoded object as it appears in the frame. The chunks of a
stored stream are counted as they arrive. There is one principle: whoever signed a stored object pays
for it (R-REL-4). A relay has two local parameters per bus: `bus_bytes` for the whole bus and
`member_bytes` for one member.

| What is stored | Charged to | Limit |
| --- | --- | --- |
| Latest checkpoint with its table, latest root change record, passports of valid devices, one halt proof, one device proof per stopped device | The bus, outside `bus_bytes` | Bounded by the slot count of the checkpoint |
| Latest sealing key claim of each device | The bus, outside `bus_bytes` | One per device |
| Publications and the chunks of their stored streams | The source | `member_bytes` |
| Latest channel key grant per tuple (bus, source, label, reader) | The source | `member_bytes` |
| Channel key request | The reader that signed it | One per pair (reader, label), within the reader's `member_bytes` |
| Join request | The acceptor that signed it | One per pair (acceptor, introduction key), within the acceptor's `member_bytes` |
| Calls, replies, refusals, nonces, chunks of call streams and of live channel streams | Not stored | |

Control-plane objects are not counted in `bus_bytes` because their number is bounded by the Root, not
by the members: a relay sees the slot count and knows the maximum volume in advance. A relay that
does not accept that volume does not serve the bus (N3).

Rules:

1. A relay stores an object only if it arrived on the link of the device that signed it, after the
   hello. Checkpoints, pages, passports, root change records, sealing key claims, halt proofs, and
   device proofs are taken from any link: each is verified by its own signatures and ordered by its own
   numbers (R-REL-2). A candidate is verified by no one, so a relay stores none for others: it keeps
   candidates only in its own passport cache, as every node does (R-MEM-18). A chunk of a stored
   stream is taken from any link with streams on which it answers the relay's own request, from the
   source or from another holder, and stored only if its signature verifies under the stream key
   (R-STR-12).
2. An object that replaces its predecessor frees the predecessor first. A join request that still
   does not fit `member_bytes` evicts only join requests of that member, oldest first. Any other
   object that does not fit evicts that member's own objects in the order of R-REL-4: publications
   with their stored chunks, then join requests, then key requests, then grants, each kind oldest
   first. Among publications, the one with the lowest arrival counter picks the channel, and the
   publication of that channel with the lowest number goes, with its chunks; this repeats while
   needed. Arrival counters are distinct, so the next victim is always one object. An incoming
   publication whose storing would evict a publication of its own channel with a higher number is
   refused, so a late publication never outlives a newer one of its channel (R-CH-10, R-CH-11). If
   nothing of the member is left to evict, or the object alone exceeds `member_bytes`, the object is
   refused.
3. When storing an object would take the total of a bus above `bus_bytes`, the relay counts the
   object as stored under its signer and evicts objects of the member that occupies the most, as long
   as that member occupies more than the average of the members that have stored data; on a tie, of
   the member with the smaller identifier. That member's objects go in the full order of rule 2, with
   one exception: when the incoming object is a join request and that member is its signer, only the
   signer's other join requests go, and the join request is refused when none is left, so a join
   request never evicts its signer's publications (R-JOIN-7). An incoming publication that would evict
   a publication of its own channel with a higher number is refused here as well. The incoming object itself is never
   evicted in this step: if it is all that is left of the largest member, or if no member is above the average, the object
   is refused. The relay decides the whole step before it changes anything: an object that ends
   refused evicts nothing.
4. Arrival order is a local counter of the relay. No clock is needed for accounting.

Fair share invariant (R-REL-4, property P14): a member that occupies no more than `bus_bytes` divided
by the number of members with stored data never loses data because of other members' objects. It
follows from rule 3: eviction happens only while the total, with the incoming object, is above
`bus_bytes`, so the average is then above the equal share, and only a member above the average
loses anything. This is max-min fair allocation, as in fair queueing [DEMERS]. The invariant is
verified in the relay model.

### Relay Refusal (`RelayRefusal`)

An unsigned message, `t = 11`. It is the only message in which a relay speaks for itself. The sender
treats it as a hint and draws no conclusion from it about the fate of the object.

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `ref` | bstr(32) | Identifier of the refused object (Section B.1); for a call that is `call_id`. For a chunk of a stored stream, SHA-256 of its 62-byte header |
| 2 | `code` | uint | 1 the member's quota is exhausted, 2 the object is larger than the quota, 3 the bus is not served, 4 the call target is not connected (R-CALL-12), 5 the quota of the bus is exhausted |

## B.11. Introduction Step by Step

This section specifies the messages of an introduction and refines R-JOIN-1 to R-JOIN-11.
Participants: the device; the acceptor, which is any valid member of the bus, the root device
included; and the Root.

### Secrets Carried Outside the Bus

They are carried as bytes: one byte for the kind, then the fields at fixed lengths.

| Kind | Fields | Made by | Given to |
| --- | --- | --- | --- |
| 1, pairing code | `alg` (1), `intro_private` (32), `key_fingerprint` (32) | The core of a joiner | The core of the acceptor |
| 2, fingerprint | `key_fingerprint` (32) | The core of any node | The core of the root device, for the admission (R-JOIN-6) |
| 3, invitation | `alg` (1), `intro_private` (32), `bus` (32), `gen` (4, big-endian) | The core of the root device | The core of the device |

`alg` is the algorithm identifier of the introduction key, 1 or 4, which is the signature suite of
the bus the introduction is for. `intro_private` is the private half of that key: for P-256 the
scalar, big-endian; for ML-DSA-65 the 32-byte seed from which `ML-DSA.KeyGen_internal` of [FIPS204]
makes the key pair. A core refuses a code or an invitation whose `alg` is not the algorithm of its
own device key (R-JOIN-1).
`key_fingerprint` is the `KeyFingerprint` of the device key (Section B.8). A core ignores bytes of an
unknown kind. A pairing code given to the root device gives it the fingerprint as well. How the bytes
travel between the two applications is outside the bus. The bus has no short code and no code that an
acceptor presents.

### Messages

| `t` | Name | From, to | Carries |
| --- | --- | --- | --- |
| 40 | `IntroHello` | Acceptor to joiner, pairing code only | An envelope `[body, sig]`, signed by the introduction key, label `cpb intro hello v1`. Body: 1 `bus` bstr(32); 2 `gen` uint |
| 41 | `IntroRequest` | Device to acceptor | An envelope `[body, sig]`, signed by the introduction key, label `cpb intro request v1`; fields below |
| 42 | `IntroAbort` | Acceptor to device | 1 `code` uint: 1 signature invalid, 2 the bus is at another generation, 3 the introduction is not open at this acceptor |
| 43 | `BusKeys` | Member to device | 1 `bus` bstr(32); 2 `recovery_key` Key, SLH-DSA-SHA2-128s; 3 `first_root_key` SuiteKey, of the suite of generation 1; 4 `first_root_device` bstr(32). The answer to `Get` with `what` = 6 |

The `IntroRequest` body:

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | The root generation the device was given |
| 3 | `intro_key` | SuiteKey | 70 | The public half of the introduction key |
| 4 | `epoch` | uint | ≤ 6 | Sealing key epoch of the root device |
| 5 | `enc` | bstr | ≤ 1482; ≤ 11750 in the post-quantum suite | HPKE to the sealing key of the root device, info `"cpb intro seal v1" \|\| 0x00`: the 1120-byte X-Wing ciphertext and the sealed `IntroSealed`. Associated data: SHA-256 of the encoded map of fields 1..4 |

The `IntroSealed` body:

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `device_key` | SuiteKey | 70 | The device key, generated in the device |
| 2 | `name` | tstr, 1..64 bytes | ≤ 67 | The name shown to the owner |
| 3 | `presence_key` | SuiteKey | 70 | Optional |
| 4 | `sig` | Sig | 67 | Device key signature over `cpb intro device v1 \|\| 0x00 \|\| bus \|\| gen \|\| KeyFingerprint(intro_key) \|\| SHA-256(encode(map of fields 1..3))`, with `gen` of the request as 4 bytes |
| 5 | `presence_sig` | Sig | 67 | Present exactly when field 3 is: the device key signature over `cpb presence v1 \|\| 0x00 \|\| encode(presence_key)`. The Root copies it into the passport (R-JOIN-11) |

The signature of the introduction key proves that the sender holds the introduction. The device's own
signature proves that it holds the device key and binds that key to this introduction, this bus, and
this root generation, so nobody who sees the request can move it to another introduction, another
key, or another generation.

### Steps

| Step | With a pairing code | With an invitation |
| --- | --- | --- |
| 1 | The joiner's application asks its core for a code and presents it. The acceptor's application reads it and gives it to its core | The owner makes an invitation on the root device; the next checkpoint lists its fingerprint. The owner places the invitation into the device |
| 2 | A link comes up between the acceptor and the joiner. The joiner sends `Get` for the bus keys under the code context, which puts the link into that context at the acceptor (Section B.4). The acceptor sends `IntroHello`, and sends it again on every repeated `Get` for the bus keys, so a lost one arrives with the next. The joiner verifies it with its introduction key and so learns `bus` and `gen` | A link comes up between the device and any member, in the bus context: the device knows the bus identifier |
| 3 | The device asks with `Get` for the bus keys, the latest root change record, the checkpoint with its page hashes and pages, and the passport and sealing key claim of the root device, and verifies them (R-JOIN-2) | The same |
| 4 | The device sends `IntroRequest` | The same |
| 5 | The acceptor checks, in this order, that `gen` is its own generation, that the signature verifies, and that `intro_key` is the key of a code its application gave it whose device holds no valid passport under its checkpoint; at the first check that fails it answers `IntroAbort` with that code: 2, 1, or 3. A request whose `enc` has a length outside the range of the suite is dropped as malformed | The same, where the third check is that the fingerprint of `intro_key` is in the `invites` of its checkpoint |
| 6 | The acceptor puts the request into a `JoinRequest`, signs it, and sends it to the Root directly or through a relay | The same |
| 7 | The core of the root device makes the checks of R-JOIN-11 and reports the request to its application. The owner admits it with the fingerprint, rights, and permits, or declines | The same, without a fingerprint |
| 8 | The Root signs a checkpoint that admits the device and names its passport. The device asks for its own passport with `Get` (rule 4), verifies it, erases the introduction, and sends its sealing key claim | The same; the checkpoint no longer lists the invitation |

### Rules

1. The device takes the current root key from the root change record of the generation it was given;
   at generation 1 that is `first_root_key`, after it has checked that `bus` is computed from
   `first_root_key`, `recovery_key`, and `first_root_device` (R-FMT-9). The current root key travels
   in no message of the introduction: only a record signed by the recovery key names it. If the
   latest root change record has a higher generation than the device was given, the device reports
   that the introduction is closed (R-JOIN-2), and likewise if the root key of the generation it was
   given is not of the algorithm of its own device key. These are the only ways a device concludes by
   itself that an introduction is closed, and both rest on a key it has verified.
2. An `IntroHello` and an `IntroRequest` carry no fresh value. Replaying either gives the replayer only
   open objects of the bus, or a second copy of a request for the same device key: from the same
   acceptor it replaces that acceptor's entry at the root device, from another acceptor it is that
   acceptor's own entry for the same key (R-JOIN-7).
3. An acceptor keeps the introduction key of a pairing code until its application cancels the
   introduction, until it accepts a root change record of a higher generation than the one the code
   was given in (the introduction is then closed, rule 1), or until two "reset nonces" events pass with
   no frame of the introduction between them. Once it holds a valid passport whose device key has the
   fingerprint of the code, it forwards no request of the code and reports to its application, once per
   code, that the device is admitted (the mark is kept with the code and ends with it; an acceptor given
   a code while it already holds that passport reports in the same event), but it still answers `Get` for the bus keys with `IntroHello` and `BusKeys`, so
   a joiner that rebooted before it verified its passport learns the bus and fetches the passport
   (R-JOIN-10). It reports the end to its application with the result: cancelled, closed, or expired. It keeps the join
   request it made: a request that equals the one it forwarded is not forwarded again, and a request
   that differs replaces it (R-JOIN-7).
4. A device keeps its introduction until its own passport verifies or its application withdraws it; a
   joiner also until its application asks for a new code or the device reboots. While it keeps it,
   after every "reset nonces" event and on every link that comes up, the device asks for the
   checkpoint, for its page hashes and the pages it lacks, for the passport of the root device while it holds none, and
   for the sealing key claim of the root device, seals its request again if the claim has a newer epoch than the one
   the request was sealed to, sends `IntroRequest`, and asks for its own passport with `Get`. It also
   asks for its passport after every checkpoint it verifies (R-JOIN-10).
5. On `IntroAbort` or `NotFound` the device reports the code to its application and keeps the
   introduction: the message is a hint (Section B.1). On code 2 it asks for the latest root change
   record, which settles the matter (rule 1).
6. The Root admits one device key per invitation. A join request whose introduction key is neither an
   open invitation nor admitted with a matching fingerprint is never admitted. The same device key
   presented again under the same introduction by the same acceptor is the same request, and by
   another acceptor that acceptor's own entry for the key (R-JOIN-7); a request for a device key that
   already holds a valid passport is dropped.
7. If the root device itself is the acceptor, it makes the same checks and reports the request without
   a `JoinRequest` on the wire (R-JOIN-11).
8. A halted acceptor forwards nothing (R-MEM-9). After a root change no invitation is open
   (R-JOIN-9).

### Notes

1. The checkpoint lists a fingerprint, not the public key: 32 bytes instead of 65 or 1952, and the key is in
   every message that needs it.
2. The rights travel in no message. The owner sets them at the admission, so nobody between the owner
   and the Root can change them.
3. The acceptor checks the introduction before it forwards. A device without a known introduction
   costs a member one signature check and no storage, and a join request is charged to the member
   that forwarded it (R-JOIN-7).
4. There is no key exchange between the device and the acceptor beyond that of the link. Everything
   the device receives is open and verified from the bus identifier, and everything it sends is
   sealed to the root device.
