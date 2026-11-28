<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Ciphered Private Bus (CPB): Appendix B, Wire Format

- **Status:** Draft, baseline for gate G0. Companion to the
  [Protocol Requirements Specification](requirements.md).
- **Date:** 2026-11-28
- **Author:** Evgenii Russkikh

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
- A key is encoded as `Key = [alg, bytes]`.
- A signed object is an envelope `[body, sig]`. The signature is computed over
  `label || 0x00 || encode(body)`.
- An object with a public and a sealed part (key grant, publication) is a triple `[header, sealed, sig]`.
  The signature is computed over `label || 0x00 || SHA-256(encode(header)) || SHA-256(sealed)`.
- A signed object inside a message is carried as a byte string: `{0: t, 1: bstr(object)}`. Nesting depth
  is therefore counted afresh for the object (R-FMT-4).
- Sizes are given in bytes of the encoded form, rounded up.

**Records with a head.** A passport and a checkpoint are triples `[head, rest, sig]`, and a root
change record is a quadruple `[head, rest, sig, sig2]` (R-FMT-6). The `head` of a passport and of a
checkpoint carries the bus, the generation, and the number; the `head` of a root change record carries
the bus and the generation, which is its number. `rest` carries everything else. The signature is
computed over `label || 0x00 || SHA-256(encode(head)) || SHA-256(encode(rest))`, the same construction
as for a publication. The identifier of such a record is
`SHA-256(SHA-256(encode(head)) || SHA-256(encode(rest)))` (R-FMT-7). Rationale: two conflicting
records with the same number are then proven by one short `HaltProof` message (Section B.3), which
needs neither full body and does not depend on delivery order. Equivocation evidence in Certificate
Transparency [RFC6962] (the signed tree head) works the same way.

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
- Integers assembled from hash bytes, and all integers in binary headers, are big-endian. The
  ChaCha20-Poly1305 nonce is 12 bytes: the number or counter is written into the trailing bytes,
  big-endian, and the remaining bytes are zero. In a chunk (Section B.7) the associated data is the
  header bytes as they are, without hashing.
- The signature length is determined by the key algorithm. `bstr(64)` in the tables refers to ES256.
- Bit i of a bit set is bit i mod 8 of byte i div 8, counted from the least significant bit (R-FMT-5).
  Bits the format does not define MUST be zero, otherwise the object is rejected: bits 3..7 of
  `Passport.rights`, bits 4..7 of the flags of a call stream chunk, bits 2..7 of the flags of a
  channel stream chunk, and the bits of `Checkpoint.valid_bits` at and above `next_passport_no`.
- Extension fields (R-FMT-14) are allowed exactly where the schema of Appendix C writes `* ext`: in the
  body or header of every signed object and in every unsigned message. A head and a sealed plaintext
  have none in version 1: two records are compared by their heads, and the size of a plaintext is
  fixed by the frame budget. An extension field therefore always lies inside a signature, or in a
  message that is only a hint (R-FMT-16).
- The CDDL [RFC8610] schema of all objects, the exact maximum sizes, and the script that checks them are
  in [Appendix C](appendix-c-cddl.md). Where numbers disagree, the script's numbers are correct.

**Unsigned messages.** R-FMT-16 requires that a forged copy of an unsigned message cause nothing but
what a lost frame causes. The table lists every unsigned message with the reason.

| Message | Why a forged copy is harmless |
| --- | --- |
| `LinkInit`, `LinkReply` | A forged exchange gives the two sides different keys, or gives a key to a party that fails the hello signature; nothing but control-plane objects crosses the link before the hello (R-ARC-7) |
| `Hello` | Covered by the signature in `Auth` |
| `Auth` | It is a signature |
| `Get` | The answer is an open object or `NotFound` |
| `NotFound` | A hint: the asker asks again on another link or later. A device with an invitation that reports it closed keeps it (R-JOIN-12) |
| `ChunkGet` | Answered only after the hello, to a device the holder serves the publication to |
| `NonceRequest`, `Nonce` | A nonce is not secret. A false one makes the next call a mismatch, which is a refusal (R-CALL-13) |
| `Reply` | Authenticated by the reply key |
| `Refusal`, `RelayRefusal`, `IntroAbort` | Hints: none of them makes the core repeat or execute anything (R-CALL-13, R-JOIN-13) |
| `HaltProof`, `DeviceProof` | Verified by the signatures they carry |
| `BusKeys` | Checked against the bus identifier (R-FMT-9) |

## B.2. Message Kinds

A message is a map in a frame whose length field has the high bit 0 (R-FMT-12). Field 0 is the kind
`t`.

| `t` | Name | Carries | Layer |
| --- | --- | --- | --- |
| 1 | `Hello` | Versions, random value, bus, generation, checkpoint number, device, streams | Link |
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
| 12 | `HaltProof` | Two root signatures, or two pairs of recovery key signatures, over one head and different bodies | Control |
| 13 | `DeviceProof` | Two signatures of one device key under one number | Control |
| 14 | `LinkInit` | One-time key of the link key exchange | Link |
| 15 | `LinkReply` | Ciphertext of the link key exchange | Link |
| 16 | `KeyGrant` | Channel key grant | Data |
| 17 | `Publication` | Publication | Data |
| 18 | `ChunkGet` | Request for a chunk of a stored stream | Data |
| 24 | `NonceRequest` | Request for a call nonce | Data |
| 25 | `Nonce` | The target's current nonce | Data |
| 26 | `Call` | Call | Data |
| 27 | `Reply` | Reply | Data |
| 28 | `Refusal` | Open refusal of a call | Data |
| 40 | `IntroHello` | The bus, signed with the introduction key of a pairing code, Section B.11 | Control |
| 41 | `IntroRequest` | Introduction request, Section B.11 | Control |
| 42 | `IntroAbort` | Abort of an introduction, Section B.11 | Control |
| 43 | `BusKeys` | The first root key, K1, and K2 | Control |

Kinds 19..23, 29..39, and 44..255 are unassigned. An unknown kind is rejected with code `fmt/kind`.

## B.3. Control-Plane Objects

### Passport (`Passport`)

A triple `[head, rest, sig]`, signed by the Root, label `cpb passport v1`. Fields 1–3 form `head`;
fields 4–7 form `rest`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | Root generation |
| 3 | `no` | uint | ≤ 6 | Passport number |
| 4 | `device_key` | Key | 70 | P-256, 65 bytes |
| 5 | `rights` | bstr(1) | 3 | Bit 0 read, 1 publish, 2 relay |
| 6 | `presence_key` | Key | 70 | Optional |
| 7 | `permits` | array ≤ 128 | ≤ 4611 | Element `[commander bstr(16), auto bstr(8), confirm bstr(8)]`, 36 bytes |

The permits are in strictly ascending order of `commander`, so a commander appears once. A permit
whose two sets are both zero is rejected. An action whose bit is set in both sets is of the
confirmation class (R-CALL-4).

Largest passport: 4877 bytes (4.8 KiB) with an ES256 signature.

### Checkpoint (`Checkpoint`)

A triple `[head, rest, sig]`, signed by the Root, label `cpb checkpoint v1`. Fields 1–3 form `head`;
fields 4–8 form `rest`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | |
| 3 | `no` | uint | ≤ 6 | Checkpoint number |
| 4 | `window_start` | uint | ≤ 6 | Passport number that bit 0 of the bitmap refers to |
| 5 | `valid_bits` | bstr(8..4096) | ≤ 4100 | Bit i refers to passport `window_start + i` |
| 6 | `next_passport_no` | uint | ≤ 6 | 1..2^31; one above the highest passport number issued |
| 7 | `root_device` | bstr(16) | 18 | The same in every checkpoint of a root generation (R-MEM-18) |
| 8 | `invites` | array of 1..32 bstr(32) | ≤ 1091 | Optional. The `KeyFingerprint` (Section B.8) of the public half of the introduction key of every open invitation (R-JOIN-11), in strictly ascending byte order. Absent when no invitation is open |

A node accepts `valid_bits` of every length from 8 to 4096 bytes (R-MEM-14). A checkpoint is rejected
if a bit for a number at or above `next_passport_no` is 1, or if
`window_start + 8 × length(valid_bits) - 1` exceeds 2^31 - 1 (R-MEM-2). The checkpoint has no list of
relays: a relay is a device whose valid passport carries the relay right (R-REL-1).

Largest checkpoint: 5344 bytes (5.2 KiB) with an ES256 signature.

### Root Change Record (`RootChange`)

A quadruple `[head, rest, sig, sig2]`: `sig` is by K1, `sig2` is by K2. Label `cpb root change v1`.
Fields 1–2 form `head`; field 3 forms `rest`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | New generation, 2..2^31 - 1 |
| 3 | `root_key` | Key | 70 | Key of the new Root. Here alone the algorithm identifier may be one the node does not know, 4..15, with a key of 1 to 4096 bytes (R-FMT-11, R-KEY-10) |

A node compares `root_key` with no key (R-MEM-11).

Size: 8046 bytes (7.9 KiB), of which 7856 bytes are the K2 signature; 12078 bytes with a key of an
unknown algorithm at its largest.

### Halt Proof (`HaltProof`)

An unsigned message, `t = 12`. It is verified by the signatures it contains, so it depends neither on
who sent it nor on delivery order.

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | uint | Kind of the records: 4 passport, 5 checkpoint, 6 root change record |
| 2 | `head` | bstr | The encoded head shared by both records |
| 3 | `rest_a` | bstr(32) | SHA-256 of `encode(rest)` of the first record |
| 4 | `sigs_a` | array of bstr | Signatures of the first record: one, or two (K1 and K2) for a root change record |
| 5 | `rest_b` | bstr(32) | The same for the second record. MUST differ from `rest_a` |
| 6 | `sigs_b` | array of bstr | Signatures of the second record |

Rules:

1. A proof is valid if `rest_a` and `rest_b` differ and all signatures are valid for the same `head`. A
   passport and a checkpoint are verified with the root key of the generation named in `head`; a root
   change record with K1 and K2.
2. A node that receives a valid proof for its bus MUST enter the halted state (R-MEM-8, R-MEM-13),
   whatever checkpoint it is at. It stores the proof and sends it on every link (R-MEM-10). A halted
   node answers a call, a nonce request, and every message that carries a pair of its generation with
   this same message (R-MEM-6). A permanently halted node (a proof of kind 6) answers every message that
   carries a pair, of any generation, in the same way.
3. A proof of kind 6 is verified with K1 and K2 and takes effect at any generation (R-MEM-13). A proof
   for a passport or checkpoint of a generation lower than the current one has no effect: that
   generation has no force. A proof of a generation higher than the current one cannot be verified
   yet and is dropped; the node obtains the root change record as for any object of a new generation,
   and once it has moved to that generation, its next message to a halted peer brings the proof again
   (R-MEM-6). The core keeps no proof waiting.
4. A node constructs a proof itself when it receives a record with a valid signature and the same `head`
   as a record it stores, but with a different `rest`.
5. A relay verifies the proof, stores one per bus outside the quotas, and sends it like any node.

Size: about 260 bytes with ES256 signatures, and 15974 bytes (410 bytes of headroom) with post-quantum
signatures; it therefore always fits in a frame.

### Device Proof (`DeviceProof`)

An unsigned message, `t = 13`: two objects signed by one device key under one number (R-MEM-20).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `kind` | uint | 17 publication, 7 sealing key claim |
| 2 | `a` | bstr | The encoded publication header, or the encoded body of the claim |
| 3 | `content_a` | bstr(32) | Publication only: SHA-256 of the encrypted content |
| 4 | `sig_a` | bstr(64) | The device key signature of the first object |
| 5 | `b` | bstr | The same for the second object |
| 6 | `content_b` | bstr(32) | Publication only |
| 7 | `sig_b` | bstr(64) | |

Rules:

1. A proof of kind 17 is valid if both headers name the same bus, source, channel label, and
   publication number, the pairs (header, content hash) differ, and both signatures verify under the
   device key of the source. A proof of kind 7 is valid if both bodies name the same bus, device, and
   epoch, the sealing keys differ, and both signatures verify under the key of the device.
2. The device key is taken from the passport of the device that the node holds or requests (R-MEM-7).
   A proof for a device without a valid passport has no effect.
3. A node that holds a valid proof, built by itself or received, stops the device as R-MEM-20 states.
   A publication proof belongs to the root generation in its headers and has no effect in another.
4. A relay stores one proof per stopped passport outside the quotas.

Size: 505 bytes for publications, 2711 bytes for claims.

### Sealing Key Claim (`SealClaim`)

An envelope `[body, sig]`, signed by the device key, label `cpb seal claim v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `device` | bstr(16) | 18 | |
| 3 | `epoch` | uint | ≤ 6 | |
| 4 | `seal_key` | Key | 1222 | X-Wing, 1216 bytes |

A claim belongs to the device key, not to a root generation: it stays valid across a root change, as
the device key does (R-MEM-12). Size: 1356 bytes (1.3 KiB).

### Join Request (`JoinRequest`)

An envelope `[body, sig]`, signed by the acceptor, label `cpb join request v1` (R-JOIN-4).

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `acceptor` | bstr(16) | 18 | |
| 3 | `gen` | uint | ≤ 6 | |
| 4 | `cp_no` | uint | ≤ 6 | The acceptor's checkpoint |
| 5 | `request` | bstr | ≤ 1608 | The encoded `IntroRequest` envelope the acceptor received (Section B.11) |

The Root accepts a join request only of its current generation and only from a valid member; the pair
(`gen`, `cp_no`) is handled as on every message that carries one (R-MEM-6). The join request does not
say in which direction the introduction went: the Root treats a request whose introduction key is open
among its invitations as made with an invitation, and any other as made with a pairing code, for
which the owner must give the fingerprint (R-JOIN-7).

Size: 1744 bytes (1.7 KiB).

### Channel Key Request (`KeyRequest`)

An envelope `[body, sig]`, signed by the reader, label `cpb key request v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(16) | 18 | |
| 3 | `reader` | bstr(16) | 18 | |
| 4 | `label` | bstr(16) | 18 | Channel label |
| 5 | `epoch` | uint | ≤ 6 | The reader's current sealing key epoch |
| 6 | `nonce` | bstr(16) | 18 | |

### Control-Plane Object Request (`Get`) and `NotFound`

Unsigned messages. The bus is that of the link (Section B.4).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `what` | uint | 1 passport of a device, 2 checkpoint, 3 latest root change record, 4 sealing key claim of a device, 5 passport by number, 6 bus keys, 7 candidates |
| 2 | `device` | bstr(16) | For 1 and 4 |
| 3 | `no` | uint | For 5 |

Rules:

1. A `Get` is answered on every link, before or after the hello: with the object in its own message
   (`Passport`, `Checkpoint`, `RootChange`, `SealClaim`, `BusKeys`), or with `NotFound`, which repeats
   the fields of the request (R-MEM-7). The objects are open, and whoever shares a link key knows the
   bus identifier or holds an introduction (Section B.4).
2. A passport is returned whatever its generation and validity: a candidate of the previous generation
   is returned under `what` = 1 as well (R-MEM-19). The asker verifies what it gets.
3. `what` = 7 is answered only to a peer whose hello and `Auth` verify under a valid passport of the
   root device named in the node's checkpoint. The answer is every candidate the node holds, each in a
   `Passport` message, followed by `NotFound` with `what` = 7.
4. `NotFound` with `what` = 8 answers a `ChunkGet` (Section B.5) and carries the four fields of that
   request in fields 4 to 7.

## B.4. Link

A link starts with a key exchange. Everything after it travels in link records (R-ARC-7).

### Key Exchange (`LinkInit`, `LinkReply`)

The side that opened the link is the initiator; the host states the role with the "link up" event.

| `t` | Name | From | Fields |
| --- | --- | --- | --- |
| 14 | `LinkInit` | Initiator | 1 `context` uint: 1 bus, 2 pairing code; 2 `kem_key` Key, a one-time X-Wing key |
| 15 | `LinkReply` | Responder | 1 `ct` bstr(1120): the X-Wing ciphertext for `kem_key` |

Both messages travel as plain frames. The shared secret `ss` of the exchange gives two keys:

- `link_key_i2r = HKDF-SHA256(key = ss, info = "cpb link i2r v1" || 0x00 || context_value || T, length 32)`
- `link_key_r2i = HKDF-SHA256(key = ss, info = "cpb link r2i v1" || 0x00 || context_value || T, length 32)`

where `T = SHA-256(encode(LinkInit)) || SHA-256(encode(LinkReply))`. The `context_value` is the bus
identifier for `context` = 1. For `context` = 2 it is
`SHA-256("cpb link code v1" || 0x00 || private half of the introduction key)`: a joiner with a pairing
code does not know the bus yet, and the acceptor that read the code knows the same value
(Section B.11). A node without a bus that holds a pairing code uses context 2; every other node uses
context 1. A responder that cannot use the context the initiator names sends no `LinkReply`.

### Link Record

After the exchange each side sends link records:

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 8 | `counter` | From 0, one greater with every record this side sends on the link |
| 8 | 18..16402 | ciphertext | ChaCha20-Poly1305 under the link key of the direction, nonce `counter`, no associated data. The plaintext is one frame: the 2-byte length field and the body (R-FMT-12) |

The transport carries a record whole or not at all (R-ARC-6); the largest record is 16410 bytes. A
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
| 6 | `device` | bstr(16) | |
| 7 | `streams` | uint | 1 if this side carries streams on this link, otherwise 0 (R-REL-21) |

### Authentication (`Auth`)

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `sig` | bstr(64) | Device key signature over `cpb hello v1 \|\| 0x00 \|\| T \|\| SHA-256(own hello) \|\| SHA-256(peer's hello)`, with `T` of the key exchange |

Rules:

1. The selected version is the highest version common to both lists. The lists, the `streams` fields,
   and the key exchange are covered by the signature.
2. A node rejects a peer's hello that carries its own `device` or its own `nonce` (R-REL-1).
3. The link is with streams if both hellos carry `streams` = 1; otherwise it is without streams, no
   chunk is sent on it, and a chunk that arrives is dropped (R-REL-21).
4. The hello is complete for a node when the peer's `Auth` verifies under a passport of the peer that
   is valid under the node's checkpoint. Until then the node sends and accepts on the link only
   `Get`, `NotFound`, `Passport`, `Checkpoint`, `RootChange`, `SealClaim`, `BusKeys`, `HaltProof`,
   `DeviceProof`, and the messages of an introduction (Section B.11); every other frame is dropped
   (R-REL-1). When the generations or checkpoint numbers of the two hellos differ, the sides exchange
   these objects and repeat the hello (R-MEM-6).

## B.5. Channels

### Channel Key Grant (`KeyGrant`)

A triple `[header, wrap, sig]`, signed by the source, label `cpb key grant v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(16) | 18 | |
| 3 | `key_gen` | uint | ≤ 6 | Channel key generation |
| 4 | `gen` | uint | ≤ 6 | |
| 5 | `cp_no` | uint | ≤ 6 | |
| 6 | `label` | bstr(16) | 18 | |
| 7 | `reader` | bstr(16) | 18 | |
| 8 | `epoch` | uint | ≤ 6 | The reader's sealing key epoch |
| 9 | `commit` | bstr(32) | 35 | Channel key commitment |
| 10 | `floor` | uint | ≤ 10 | The floor of the source: the lowest publication number of the channel it retains, or its next number if it retains none (R-CH-2, R-CH-9) |
| 11 | `req_nonce` | bstr(16) | 18 | Optional, taken from the key request |

`wrap` is a bstr(1168): the 1120-byte X-Wing ciphertext, the 32-byte channel key, and the 16-byte
authentication tag. HPKE info `cpb grant seal v1`; associated data `SHA-256(encode(header))`. Grant
size: 1422 bytes (1.4 KiB).

### Publication (`Publication`)

A triple `[header, content, sig]`, signed by the source, label `cpb publication v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `source` | bstr(16) | 18 | |
| 3 | `key_gen` | uint | ≤ 6 | |
| 4 | `pub_no` | uint | ≤ 10 | Up to 2^53 - 1 |
| 5 | `gen` | uint | ≤ 6 | |
| 6 | `cp_no` | uint | ≤ 6 | |
| 7 | `label` | bstr(16) | 18 | |
| 8 | `commit` | bstr(32) | 35 | |
| 9 | `depth` | uint | ≤ 4 | 0..1024 |
| 10 | `chunks` | uint | ≤ 6 | Optional: the publication opens a stored stream of this many chunks, 1..2^31 - 1 (R-STR-12). A publication with this field and `depth` = 0 is rejected |

`content` is the ChaCha20-Poly1305 ciphertext with an all-zero nonce and associated data
`SHA-256(encode(header))`. The plaintext:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `channel` | uint | Channel number, 0..65535 |
| 2 | `data` | bstr(≤ 4096) | Optional |
| 3 | `pad` | bstr | Optional: absent when its length would be zero. Zero bytes. The length of `data` plus `pad` equals a padding bucket and does not exceed 4096: the largest bucket equals the largest data. A publication with a greater length or with a non-zero padding byte is rejected |
| 4 | `stream_key` | Key | P-256. Present in an opening publication: the public half of the stream key (R-STR-8) |
| 5 | `stream_secret` | bstr(32) | Present exactly when field 4 is |

Rules:

1. After decryption the recipient computes `ChannelLabel` (Section B.8) from `bus`, `source`, and
   `channel` and rejects the publication if it differs from `label` (R-CH-4).
2. A publication with `chunks` and without `stream_key` is rejected. With `stream_key` and `chunks` it
   opens a stored stream; with `stream_key` alone, a live stream.
3. A publication with neither `data` nor `stream_key`, at depth 1 or more, clears the channel
   (R-CH-10).

Largest publication: 4452 bytes (4.3 KiB).

### Chunk Request (`ChunkGet`)

An unsigned message: a request for one chunk of a stored stream (R-STR-12).

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `source` | bstr(16) | |
| 2 | `label` | bstr(16) | |
| 3 | `open_no` | uint | The publication number of the opening publication |
| 4 | `chunk_no` | uint | 1..`chunks` |

A holder answers after the hello, to a device to which it serves the publication (R-REL-5; a source
answers the readers of the channel): with the chunk (Section B.7), or with `NotFound`, `what` = 8, if
it does not hold it.

## B.6. Calls

### Nonce Request and Nonce (`NonceRequest`, `Nonce`)

Unsigned messages. `NonceRequest`: 1 `bus`, 2 `commander` bstr(16), 3 `target` bstr(16). `Nonce`: the
same three fields and 4 `nonce` bstr(16).

### Call (`Call`)

An envelope `[body, sig]`, signed by the device key, the user-presence key, or the root key. Label
`cpb call v1`.

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `signer` | bstr(32) | 35 | SHA-256 of `encode(Key)` of the signing key |
| 3 | `commander` | bstr(16) | 18 | The commander's device |
| 4 | `target` | bstr(16) | 18 | |
| 5 | `nonce` | bstr(16) | 18 | |
| 6 | `gen` | uint | ≤ 6 | |
| 7 | `cp_no` | uint | ≤ 6 | |
| 8 | `epoch` | uint | ≤ 6 | The target's sealing key epoch |
| 9 | `enc` | bstr | ≤ 5254 | HPKE info `cpb call seal v1`. Associated data: SHA-256 of the encoded map of fields 1..8 |

The command (`Command`) is sealed in `enc`:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `action` | uint | 1..64 |
| 2 | `args` | bstr(≤ 4096) | Optional |
| 3 | `mode_out` | uint | Optional: a stream is requested. The mode of the direction from the commander: 1 ordered, 2 lossy |
| 4 | `mode_in` | uint | Present exactly when field 3 is. The mode of the direction from the target: 1 ordered, 2 lossy |
| 5 | `credit` | uint | The commander's initial credit in bytes, 1..2^32 - 1, for the direction from the target. Present exactly when field 4 is 1 |

Largest call: 5472 bytes (5.3 KiB) with an ES256 signature, and 13265 bytes if the call is signed by a
post-quantum root key. The call identifier `call_id` is `SHA-256(encode(body))`.

### Reply (`Reply`)

An unsigned message.

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | |
| 2 | `target` | bstr(16) | |
| 3 | `commander` | bstr(16) | |
| 4 | `call_id` | bstr(32) | |
| 5 | `ct` | bstr | ChaCha20-Poly1305 under the reply key, all-zero nonce, associated data: SHA-256 of the encoded map of fields 1..4. Length 19..4411 bytes: plaintext 3..4395 and a 16-byte tag |

Reply plaintext:

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `code` | uint | Required, 0..65535 (R-CALL-11). Result code, 0 means executed |
| 2 | `msg` | tstr ≤ 256 bytes | Optional |
| 3 | `data` | bstr(≤ 4096) | Optional |
| 4 | `stream_id` | uint | Optional: a stream is open, in the modes the command asked for |
| 5 | `credit` | uint | The target's initial credit in bytes, 1..2^32 - 1. for the direction from the commander. Present exactly when field 4 is and that direction is ordered |
| 6 | `next_nonce` | bstr(16) | The value of the slot when the reply is sent; absent if the slot was erased since the call (R-CALL-5) |

Bus result codes: 0 executed, 1 no right, 2 denied by the user, 3 bad arguments, 4 action not served,
5 too many streams, 6 streams not carried. The core sets 1, 4, 5, and 6; the handler of the
application sets 0, 2, and 3 (R-CALL-11).

### Open Refusal (`Refusal`)

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | |
| 2 | `target` | bstr(16) | |
| 3 | `commander` | bstr(16) | |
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
| 2 | 16 | `target` | |
| 18 | 16 | `commander` | |
| 34 | 4 | `stream_id` | |
| 38 | 4 | `chunk_no` | AEAD nonce |
| 42 | 4 | `credit` | Added credit in bytes; 0 without the credit flag |
| 46 | ≤ 16338 | ciphertext | ChaCha20-Poly1305, ending with the 16-byte authentication tag |

Each direction has its own key and its own chunk counter; the first chunk is number 1. A chunk without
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
| 2 | 16 | `source` | The source device |
| 18 | 16 | `label` | The channel label |
| 34 | 8 | `open_no` | The publication number of the opening publication |
| 42 | 4 | `chunk_no` | AEAD nonce, from 1, one greater with every chunk of the stream |
| 46 | 16..16274 | ciphertext | ChaCha20-Poly1305 under the channel stream key, ending with the 16-byte authentication tag. The associated data is the 46-byte header |
| end - 64 | 64 | `sig` | ECDSA P-256 signature of the stream key, `r \|\| s` with low `s`, over `cpb chan stream chunk v1 \|\| 0x00 \|\| header \|\| SHA-256(ciphertext)` |

The stream is named by `source`, `label`, and `open_no`. The reader verifies `sig` with the
`stream_key` of the opening publication before it decrypts. A relay routes a chunk of a live stream by
`source` and `label` as it routes a publication of depth 0, and cannot verify `sig`. A chunk with the
end flag carries no data: its ciphertext is the 16-byte authentication tag. The largest data in a
chunk is 16384 - 46 - 16 - 64 = 16258 bytes.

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
| `cpb root change v1` | K1 and K2 signatures |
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

- `DeviceId = SHA-256(encode(device_key))[0..16]`
- `ChannelLabel = SHA-256("cpb chan label v1" || 0x00 || bus || source || channel as 2 bytes)[0..16]`
- `KeyCommit = HKDF-SHA256(key = K, info = "cpb chan commit v1" || 0x00, length 32)`
- `content_key = HKDF-SHA256(key = K, info = "cpb content v1" || 0x00 || pub_id, length 32)`, where
  `pub_id = SHA-256(encode(header))`
- `reply_key` and the call stream keys: `Context.Export(label || 0x00, 32)` per [RFC9180], Section 5.3
- `chan_stream_key = HKDF-SHA256(key = stream_secret, info = "cpb chan stream v1" || 0x00, length 32)`
- The link keys and the link context: Section B.4
- `KeyFingerprint = SHA-256("cpb fingerprint v1" || 0x00 || encode(Key))`, 32 bytes. It names a
  device key in a pairing code and at the admission, and the public half of an introduction key in a
  checkpoint

## B.9. Size Analysis

| Object | Largest size now | With a post-quantum root signature (7856 bytes) | Frame of 16384 bytes |
| --- | --- | --- | --- |
| Passport | 4877 bytes, 4.8 KiB | 12670 bytes, 12.4 KiB | Fits |
| Checkpoint | 5344 bytes, 5.2 KiB | 13137 bytes, 12.8 KiB | Fits |
| Root change record | 8046 bytes, 7.9 KiB; 12078 bytes with a key of an unknown algorithm | unchanged | Fits |
| Halt proof | 262 bytes | 15974 bytes, 15.6 KiB, for two root change records | Fits |
| Call | 5472 bytes, 5.3 KiB | 13265 bytes, 13.0 KiB, if the call is signed by the root key | Fits |
| Publication | 4452 bytes, 4.3 KiB | unchanged | Fits |
| Device proof | 2711 bytes | unchanged | Fits |
| Key grant, sealing key claim, join request | up to 1744 bytes | unchanged | Fits |
| `LinkInit`, `LinkReply` | 1227 and 1127 bytes | unchanged | Fits |

The most deeply nested object is the passport: triple, `rest`, permit list, permit. That is depth 4.
The longest arrays are the 128 permits of a passport and the 128 versions of a hello.

The largest checkpoint with a post-quantum root signature takes 13137 bytes with 32 open invitations
and leaves 3247 bytes of the frame for extension fields.

Notes on sizes:

1. The halt proof carries not two whole records but the shared head, two hashes of the rest, and the
   signatures. Two largest checkpoints would not fit in one frame together, so passports, checkpoints,
   and root change records are signed over the hashes of the head and the rest (Section B.1).
2. A permit takes 36 bytes.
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
| Latest checkpoint, latest root change record, passports of valid devices, candidates, one halt proof, one device proof per stopped passport | The bus, outside `bus_bytes` | Bounded by the bitmap size in the checkpoint |
| Latest sealing key claim of each device | The bus, outside `bus_bytes` | One per device |
| Publications and the chunks of their stored streams | The source | `member_bytes` |
| Latest channel key grant per tuple (bus, source, label, reader) | The source | `member_bytes` |
| Channel key request | The reader that signed it | One per pair (reader, label), within the reader's `member_bytes` |
| Join request | The acceptor that signed it | `member_bytes` |
| Calls, replies, refusals, nonces, chunks of call streams and of live channel streams | Not stored | |

Control-plane objects are not counted in `bus_bytes` because their number is bounded by the Root, not
by the members: a relay sees the bitmap size and knows the maximum volume in advance. A relay that
does not accept that volume does not serve the bus (L3).

Rules:

1. A relay stores an object only if it arrived on the link of the device that signed it, after the
   hello. Checkpoints, passports, and root change records are taken from any link (R-REL-2).
2. An object that replaces its predecessor frees the predecessor first. An object of a member that
   does not fit `member_bytes` evicts that member's own objects in the order of R-REL-4: stored chunks
   and publications, then join requests, then key requests, then grants, each oldest first. The chunks
   of a stored stream are evicted with their publication. If nothing of the member is left to evict,
   or the object alone exceeds `member_bytes`, the object is refused.
3. When the total of a bus exceeds `bus_bytes`, the relay applies rule 2 to the member that occupies
   the most, as long as that member occupies more than the average of the members that have stored
   data; on a tie, to the member with the smaller identifier. If no member is above the average, the
   new object is refused.
4. Arrival order is a local counter of the relay. No clock is needed for accounting.

Fair share invariant (R-REL-4, property S14): a member that occupies no more than `bus_bytes` divided
by the number of members with stored data never loses data because of other members' objects. It
follows from rule 3. This is max-min fair allocation, as in fair queueing [DEMERS]. The invariant is
verified in the relay model.

### Relay Refusal (`RelayRefusal`)

An unsigned message, `t = 11`. It is the only message in which a relay speaks for itself. The sender
treats it as a hint and draws no conclusion from it about the fate of the object.

| No. | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | `ref` | bstr(32) | Identifier of the refused object: SHA-256(encode(body)) for an envelope, SHA-256(encode(header)) for a publication and a grant, `call_id` for a call |
| 2 | `code` | uint | 1 the member's quota is exhausted, 2 the object is larger than the quota, 3 the bus is not served, 4 the call target is not connected (R-CALL-12) |

## B.11. Introduction Step by Step

This section specifies the messages of an introduction and refines R-JOIN-1 to R-JOIN-13.
Participants: the device; the acceptor, which is any valid member of the bus, the root device
included; and the Root.

### Secrets Carried Outside the Bus

They are carried as bytes: one byte for the kind, then the fields at fixed lengths.

| Kind | Fields | Made by | Given to |
| --- | --- | --- | --- |
| 1, pairing code | `intro_private` (32), `key_fingerprint` (32) | The core of a joiner | The core of the acceptor |
| 2, fingerprint | `key_fingerprint` (32) | The core of any node | The core of the root device, for the admission (R-JOIN-7) |
| 3, invitation | `intro_private` (32), `bus` (32), `gen` (4, big-endian) | The core of the root device | The core of the device |

`intro_private` is the private half of an introduction key, a P-256 scalar, big-endian.
`key_fingerprint` is the `KeyFingerprint` of the device key (Section B.8). A core ignores bytes of an
unknown kind. A pairing code given to the root device gives it the fingerprint as well. How the bytes
travel between the two applications is outside the bus. The bus has no short code and no code that an
acceptor presents.

### Messages

| `t` | Name | From, to | Carries |
| --- | --- | --- | --- |
| 40 | `IntroHello` | Acceptor to joiner, pairing code only | An envelope `[body, sig]`, signed by the introduction key, label `cpb intro hello v1`. Body: 1 `bus` bstr(32); 2 `gen` uint |
| 41 | `IntroRequest` | Device to acceptor | An envelope `[body, sig]`, signed by the introduction key, label `cpb intro request v1`; fields below |
| 42 | `IntroAbort` | Acceptor to device | 1 `code` uint: 1 introduction not known to the acceptor, 2 invitation not open, 3 signature invalid, 4 the bus is at another generation |
| 43 | `BusKeys` | Member to device | 1 `bus` bstr(32); 2 `k1` Key; 3 `k2` Key; 4 `first_root_key` Key. The answer to `Get` with `what` = 6 |

The `IntroRequest` body:

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `bus` | bstr(32) | 35 | |
| 2 | `gen` | uint | ≤ 6 | The root generation the device was given |
| 3 | `intro_key` | Key | 70 | The public half of the introduction key |
| 4 | `epoch` | uint | ≤ 6 | Sealing key epoch of the root device |
| 5 | `enc` | bstr | ≤ 1415 | HPKE to the sealing key of the root device, info `cpb intro seal v1`: the 1120-byte X-Wing ciphertext and the sealed `IntroSealed`. Associated data: SHA-256 of the encoded map of fields 1..4 |

The `IntroSealed` body:

| No. | Field | Type | Size | Notes |
| --- | --- | --- | --- | --- |
| 1 | `device_key` | Key | 70 | The device key, generated in the device |
| 2 | `name` | tstr, 1..64 bytes | ≤ 67 | The name shown to the owner |
| 3 | `presence_key` | Key | 70 | Optional |
| 4 | `sig` | bstr(64) | 67 | Device key signature over `cpb intro device v1 \|\| 0x00 \|\| bus \|\| KeyFingerprint(intro_key) \|\| SHA-256(encode(map of fields 1..3))` |

The signature of the introduction key proves that the sender holds the introduction. The device's own
signature proves that it holds the device key and binds that key to this introduction and this bus, so
nobody who sees the request can move it to another introduction or another key.

### Steps

| Step | With a pairing code | With an invitation |
| --- | --- | --- |
| 1 | The joiner's application asks its core for a code and presents it. The acceptor's application reads it and gives it to its core | The owner makes an invitation on the root device; the next checkpoint lists its fingerprint. The owner places the invitation into the device |
| 2 | A link comes up between the acceptor and the joiner, with link context 2 (Section B.4). The acceptor sends `IntroHello`. The joiner verifies it with its introduction key and so learns `bus` and `gen` | A link comes up between the device and any member, with link context 1: the device knows the bus identifier |
| 3 | The device asks with `Get` for the bus keys, the latest root change record, the checkpoint, and the passport and sealing key claim of the root device, and verifies them (R-JOIN-2) | The same |
| 4 | The device sends `IntroRequest` | The same |
| 5 | The acceptor checks that the signature verifies and that `intro_key` is the key of the code its application gave it; otherwise it answers `IntroAbort` | The acceptor checks that the signature verifies and that the fingerprint of `intro_key` is in the `invites` of its checkpoint; otherwise it answers `IntroAbort` |
| 6 | The acceptor puts the request into a `JoinRequest`, signs it, and sends it to the Root directly or through a relay | The same |
| 7 | The core of the root device makes the checks of R-JOIN-13 and reports the request to its application. The owner admits it with the fingerprint, rights, and permits, or declines | The same, without a fingerprint |
| 8 | The Root issues the passport and a checkpoint that admits the device. The device asks for its own passport with `Get`, verifies it, erases the introduction, and sends its sealing key claim | The same; the checkpoint no longer lists the invitation |

### Rules

1. The device takes the current root key from the root change record of the generation it was given;
   at generation 1 that is `first_root_key`, after it has checked that `bus` is computed from
   `first_root_key`, `k1`, and `k2` (R-FMT-9). The current root key travels in no message of the
   introduction: only a record signed by K1 and K2 names it. If the latest root change record has a
   higher generation than the device was given, the device reports that the introduction is closed
   (R-JOIN-2).
2. An `IntroHello` and an `IntroRequest` carry no fresh value. Replaying either gives the replayer only
   open objects of the bus, or a second copy of a request for the same device key, which the Root
   treats as the same request.
3. An acceptor keeps a pairing code until it has forwarded a request made with it, until its
   application cancels the introduction, or until two "reset nonces" events pass with no frame of the
   introduction between them. It reports the end to its application with the result: forwarded,
   cancelled, or expired.
4. A joiner keeps its pairing code until its own passport verifies, until its application cancels the
   code or asks for a new one, or until it reboots. While the code is active the joiner sends
   `IntroRequest` again after every "reset nonces" event on the link of the introduction: the request
   is the same object, so repeating it is harmless (rule 2). A device with an invitation sends its
   request on every link that comes up, and again after every "reset nonces" event, until its passport
   verifies or the invitation is closed (R-JOIN-12).
5. On `IntroAbort` the device reports the code to its application and keeps the introduction: the
   message is a hint (Section B.1).
6. The Root admits one device key per invitation. A join request whose introduction key is neither an
   open invitation nor admitted with a matching fingerprint is never admitted. The same device key
   presented again under the same introduction is the same request.
7. If the root device itself is the acceptor, it makes the same checks and reports the request without
   a `JoinRequest` on the wire (R-JOIN-13).
8. A halted acceptor answers nothing (R-MEM-9). After a root change no invitation is open
   (R-JOIN-11).

### Notes

1. The checkpoint lists a fingerprint, not the public key: 32 bytes instead of 70, and the key is in
   every message that needs it.
2. The rights travel in no message. The owner sets them at the admission, so nobody between the owner
   and the Root can change them.
3. The acceptor checks the introduction before it forwards. A device without a known introduction
   costs a member one signature check and no storage, and a join request is charged to the member
   that forwarded it (R-JOIN-8).
4. There is no key exchange between the device and the acceptor beyond that of the link. Everything
   the device receives is open and verified from the bus identifier, and everything it sends is
   sealed to the root device.
