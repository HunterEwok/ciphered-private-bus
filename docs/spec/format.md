<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Message Format

## 1. Introduction

This document defines the bytes of every message of the Ciphered Private Bus (CPB): the session
announcements, the group state and everything the group owner approves, the certified group state,
the messages of bootstrapping and the packets. It defines the two cipher suites of the bus, the
inputs of every key, hash and signature, and the limits of every number.

The document does not define when a CPB logical device sends or accepts a message, beyond the checks
that belong to reading its bytes; the goals of the bus [GOALS] and its rules do. It does not define how a
transport carries a bus message (Section 12) or how an application reads the payload.

This document is part of specification version 1.0.0 (Glossary, Specification version). On the wire
it is `major_version = 1`, `minor_version = 0`; the patch number is not carried (Section 3.2).

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus (group, group member, group owner, host, group state, epoch, owner key, owner
key update, group closure, session, session announcement, session key pair, session lifetime, boot
count, bootstrapping, suspension, cipher suite, packet, setup packet, transfer, payload,
end-of-transfer flag, application protocol, display name, specification version, transport) are used
as the Glossary [GLOSSARY] defines them. This document adds the following terms for parts of messages.

- **Key reference.** The hash of the public key of a device (Section 10.4).
- **Session reference.** The hash of the public key of a session key pair (Section 10.4).
- **Group state line.** The part of a group state that names one group member: its public key and
  its permissions. The group owner signs the root of a hash tree over the lines (Section 6.2).
- **Line index.** The position of a group state line in the tree; inside one group state a group
  member is referred to by its line index.
- **Inclusion proof.** The hashes that connect a group state line to the root [RFC9162].
- **Full group state.** The group state with all its lines and the display names, as the host holds
  it.
- **Alternate group state.** A group state with another host that the group owner approves in
  advance.
- **Owner key update record.** The message, signed with the old owner key, that names the new owner
  key. **Owner key update confirmation.** The message, signed with the new owner key, that names the
  group it takes over. The two together are an owner key update.
- **Certified group state.** The suspensions and the evidence of copied keys that the host records
  in a group state, signed by the host. **Host number.** The number of a certified group state within
  its group state.
- **Copied key evidence.** Two session announcements of one device with the same boot count and
  different session key pairs.
- **State packet.** A packet from the host to one session of a group member that carries a certified
  group state or a new group state.
- **Bootstrapping code.** What makes one bootstrapping possible: a one-time secret for one device and
  a limited time, issued by the host or by the new device and carried to the other side outside the
  bus (Section 8.1).
- **Code secret, code number, binder.** The secret a bootstrapping code carries, its hash that
  names the code on the wire, and the value with which a new device shows that it knows the
  secret.
- **Admission request.** The message in which the host gives the group owner's tool a device it has
  bootstrapped.
- **Key pointer.** The value in the clear at the start of a packet by which the receiver finds the
  key of the packet. **Sequence number.** The number in the clear from which the nonce of a packet is
  made. Neither is the packet number of the Glossary, which numbers a packet within its transfer.

### 1.3. Overview

The table shows who sends what to whom. Every message is a bus message of Section 3; a packet is one
of them (Section 9).

| From | To | Messages | Protection |
| --- | --- | --- | --- |
| group owner's tool | host; device named as host of an alternate group state | OwnerRequest with FullGroupState, owner key update record and confirmation, GroupClosure, OwnerRequestAuthorization (Section 11) | owner signatures; sealed to the recipient's session (HPKE) |
| host | group owner's tool | HostResponse with AdmissionRequest values (Sections 8.5, 11.4) | host signature; sealed with a key exported from the request |
| any device | other devices | SessionAnnouncement, AddressedSessionAnnouncement, CopiedKeyEvidence (Section 7) | device signatures; in the clear |
| anyone | any group member | GroupClosure (Section 6.6) | owner signature; in the clear |
| host | group member | certified_state, group_state_update and update_unavailable packets (Sections 9.6-9.8) | sealed with the key of the pair of sessions |
| sender | receiver | setup and data packets (Section 9.5) | sealed with the key of the pair of sessions |
| new device and host | each other | NewDeviceAnnouncement, BootstrapHostAnnouncement, BootstrapDeviceAnnouncement, bootstrap and bootstrap_ack packets (Sections 8.2-8.4, 9.9) | device signatures and binder; packets sealed with a key derived with the code secret |
| host or new device | the other side, outside the bus | bootstrapping code (Section 8.1) | none; the means of conveying outside the bus keeps it |
| group owner and host of the first group state | each other, outside the bus, at creation | the Group and the device's public key (Section 11.1) | none; integrity is an assumption of the goals |

## 2. Presentation Language

Messages are written in a subset of the presentation language of TLS [RFC8446], Section 3. Only what
this section lists is used. The declarations of this document are also given in machine-readable
form in [format-schema.json](format-schema.json), which is built from them; where the two differ,
this document takes precedence.

### 2.1. Byte Order

The basic unit is one byte of 8 bits. Every number of more than one byte is written with the most
significant byte first (network byte order, big-endian), as in [RFC8446], Sections 3.1 and 3.3, and
[RFC9420], Section 2.1.2. There is no byte order flag: one value has one encoding, which a signature
needs.

### 2.2. Field Kinds

A message has four kinds of field and nothing else.

1. **Number of a fixed width.** `uint8`, `uint16`, `uint24`, `uint32`, `uint64`: an unsigned
   integer of 1, 2, 3, 4 or 8 bytes ([RFC8446], Section 3.3). A named number is written as an
   enumeration with its width given by its largest value, as in [RFC8446], Section 3.5:
   `enum { a(1), b(2), (255) } T;` is one byte.
2. **Byte string of a fixed length.** `opaque name[n];` is exactly `n` bytes, with no length on the
   wire ([RFC8446], Section 3.4). `n` is either a number or a length that the cipher suite sets
   (Section 4).
3. **List.** `T name<floor..ceiling>;` is a length followed by that many bytes of elements of type
   `T`. The length counts bytes, not elements, and is a number just wide enough to hold `ceiling`
   ([RFC8446], Section 3.4): `<1..255>` has a 1-byte length, `<0..2^16-1>` 2 bytes,
   `<0..2^24-1>` 3 bytes, `<0..2^32-1>` 4 bytes. Each list also has a named maximum number of
   elements, given beside it. A list whose length is not a whole number of elements, or exceeds its
   ceiling or its maximum, is malformed.
4. **Structure.** `struct { ... } T;` is its fields, in the order written, with nothing between
   them ([RFC8446], Section 3.6).

A field of a structure may itself be a whole message, with its own header (Section 3.1).

### 2.3. What the Notation Does Not Have

There are no optional fields, no variants ([RFC8446], Section 3.8), no numbers of variable width
([RFC9420], Section 2.1.2), no lists of extensions inside messages ([RFC8446], Section 4.2;
[RFC9420], Section 13.4) and no reserved fields ([RFC9170], Section 3). Where the content of a
message can take two forms, the two forms are two message kinds. A field that could take only one
value is left out and implied by the kind.

## 3. Message Framing

### 3.1. Message Header

Every message except a packet begins with this header.

```
enum {
    group_state(0x01),
    full_group_state(0x02),
    display_names(0x03),
    group_closure(0x04),
    owner_key_update_record(0x05),
    owner_key_update_confirmation(0x06),
    certified_group_state(0x07),
    session_announcement(0x08),
    addressed_session_announcement(0x09),
    copied_key_evidence(0x0A),
    bootstrapping_code(0x0B),
    bootstrapping_code_named_device(0x0C),
    bootstrapping_code_from_device(0x0D),
    new_device_announcement(0x0E),
    bootstrap_host_announcement(0x0F),
    bootstrap_device_announcement(0x10),
    admission_request(0x11),
    packet(0x12),
    owner_request(0x13),
    host_response(0x14),
    group_closure_approval(0x15),
    owner_request_authorization(0x16),
    (255)
} MessageKind;

struct {
    uint8 major_version;
    uint8 minor_version;
    MessageKind kind;
    uint32 length;
} MessageHeader;
```

`length` is the number of bytes of the message after the `length` field. A packet has no `length`
(Section 9.1). The value 0 of `MessageKind` is not assigned.

The header follows [RFC9420], Section 6, where every message begins with the protocol version and
the content type, and D-Bus, where the header begins with the major protocol version and the message
type [DBUS]. The length follows USB 2.0, Section 9.5 ("Each descriptor begins with a byte-wide field
that contains the total number of bytes in the descriptor") and [RFC8446], Section 4
(`uint24 length; /* remaining bytes in message */`). It is 4 bytes, not 3 as in TLS, because a full
group state in suite 0x0002 with 65 535 group members carries more than 85 MB of device keys alone
(65 535 × 1312 bytes), above the 16 777 215 bytes of a 3-byte length.

### 3.2. Specification Version on the Wire

The specification version is three numbers (Glossary). The message carries the major and minor
versions, one byte each; the patch number does not change any byte and is not carried. USB 2.0,
Section 9.6.1, writes the version as `bcdUSB` in two bytes; D-Bus carries the major protocol version
in one byte [DBUS].

A CPB logical device discards a message whose `major_version` differs from its own. Rights and
protection change only with a major version; a minor version only adds fields at the end of a
message (Section 3.3).

### 3.3. Length and the Tail of a Later Minor Version

A later minor version may add fields to a message only at its end; for a signed message, the end is
the place immediately before the signature. Such added fields are the tail.

- If the message's `minor_version` is greater than the receiver's, the receiver reads the fields it
  knows, skips the bytes up to the signature (or up to the end of an unsigned message), and checks the
  signature over the whole signed part, tail included. USB 2.0, Section 9.5, does the same with a
  descriptor longer than defined ("the extra bytes are ignored by the host"); X.509 does the same with
  a non-critical extension ([RFC5280], Section 4.2).
- If the message's `minor_version` is equal to or less than the receiver's, the receiver knows every
  field, and a message with bytes beyond them is malformed.

The signature is the last field of a signed message and its length is set by the cipher suite, so
the receiver finds it from `length` without reading the tail. Packets have no tail (Section 9.1).

### 3.4. Signatures

Every signature covers the cipher suite and the group in which it is made, and the to-be-signed
bytes of the message: everything from `major_version` up to the last byte before the signature, the
tail included.

```
struct {
    CipherSuite cipher_suite;
    Group group;
    opaque to_be_signed[...];  /* the rest of the signed input */
} SignatureContent;
```

`to_be_signed` has no length of its own: it runs to the end of the signed input.
`cipher_suite` and `group` are those of the group in which the message is made: for a message that
carries them, the same values again; for a session announcement, an addressed session announcement
and a bootstrap device announcement, which do not carry them, the values the signer and the
verifier both hold. The one exception is the new device announcement, which signs another content
(Section 8.2). A message that carries a large list, the group closure, keeps the list out of its
signed message and signs its hash (Section 6.6), so the rule has no further exception.

The label of a signature is the first three bytes of `to_be_signed`: `major_version`,
`minor_version` and `kind`. Each signed message has its own kind, so a signature of one kind is never
taken for a signature of another ([RFC8446], Section 4.4.3, the context string; [RFC9420],
Section 5.1.2, `SignWithLabel`). The signing keys of a device and of the group owner serve only the
bus, so no further protocol string is prefixed.

The signer and the verifier use the signature algorithm of the cipher suite on `SignatureContent`
(Section 4.5). The hash of a signed message, where one is needed (Sections 6.1 and 10.4), is taken
over `to_be_signed` only, without the signature: an ECDSA signature can be changed into another
valid one without the key (s into n - s), so a hash over the signature could tell one message from
itself.

### 3.5. Reading a Message

A CPB logical device discards, without further processing, a message that:

- has a `major_version` other than its own, or a `kind` it does not know;
- has a `length` that does not match the bytes the transport delivered (Section 12) or, for a message
  inside another message, runs past the end of the enclosing field;
- has a list that is malformed (Section 2.2), a number outside the values its field allows, or bytes
  beyond its last field when its `minor_version` is not greater than the receiver's (Section 3.3);
- has a signature that does not verify.

The bus has no error messages: a device that discards a message sends nothing in answer, and the
sender learns of the discard only through its application, if at all (goals, Outside the Bus).

### 3.6. Invariants

Every major version of the specification keeps the following, so that a device can apply
Section 3.5 to a message of a major version it does not know, as TLS keeps its protocol invariants
([RFC8446], Section 9.3):

- Every bus message, a packet included, begins with `major_version` (1 byte), `minor_version`
  (1 byte) and `kind` (1 byte), in this order.
- A CPB logical device discards a message whose `major_version` differs from its own after reading
  these three bytes, and sends nothing in answer.

## 4. Cipher Suites

### 4.1. Values

```
enum {
    cpb_p256_chacha20poly1305_sha256(0x0001),
    cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256(0x0002),
    /* 0xF000-0xFFFF: private use */
    (65535)
} CipherSuite;
```

A cipher suite is one number that sets every algorithm of the group: the signature of a device, the
signature of the group owner, the key encapsulation mechanism of the session key pairs, the
authenticated encryption of packets, the hash and the key derivation function. A group uses one
cipher suite (goal 1); there is no negotiation. The width and the private range are those of
[RFC9420], Section 17.1 ("uint16 CipherSuite", "0xF000 - 0xFFFF | Reserved for Private Use"). The
value 0x0000 and the values from 0x0003 to 0xEFFF are not assigned.

### 4.2. Lengths That a Cipher Suite Sets

| Name | Meaning | 0x0001 | 0x0002 |
| --- | --- | --- | --- |
| Nkd | public key of a device | 65 | 1312 |
| Nsd | signature of a device | 64 | 2420 |
| Nko | public owner key | 65 | 48 |
| Nso | signature of the group owner | 64 | 16 224 |
| Nks | public key of a session key pair | 65 | 1216 |
| Nenc | encapsulation | 65 | 1120 |
| Nss | shared secret of the key encapsulation | 32 | 32 |
| Nh | output of the hash | 32 | 32 |
| Nk | key of the authenticated encryption | 32 | 32 |
| Nn | nonce of the authenticated encryption | 12 | 12 |
| Nt | authentication tag | 16 | 16 |
| Nfail | packets that may fail authentication under one key (a count, not a length) | 2^36 | 2^36 |

All lengths are in bytes. Sources: Section 4.3 and Section 4.4. Nfail is the limit of Section 9.10.

### 4.3. Suite 0x0001

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature, owner signature | ECDSA over P-256 with SHA-256 [FIPS186-5] | public key: uncompressed point, 65; signature: r and s concatenated, 32 + 32 = 64 |
| Key encapsulation | DHKEM(P-256, HKDF-SHA256) [RFC9180], Section 4.1, KEM 0x0010 | public key 65, encapsulation 65, shared secret 32 ([RFC9180], Section 7.1, Table 2) |
| Authenticated encryption | ChaCha20-Poly1305 [RFC8439], Section 2.8 | key 32, nonce 12, tag 16; Nfail 2^36 ([RFC9147], Section 4.5.3) |
| Hash | SHA-256 [FIPS180-4] | 32 |
| Key derivation | HKDF with SHA-256 [RFC5869] | |

The public key is written as an uncompressed point, as [RFC9180], Section 7.1.1, writes the public
key of DHKEM(P-256): one encoding of a point for the signature and the key encapsulation. The
signature is the pair (r, s), each as a 32-byte big-endian number, as in [RFC9053], Section 2.1
("Signature = I2OSP(R, n) | I2OSP(S, n)"), and not in DER as in [RFC8446], Section 4.2.3: DER gives a
length from 8 to 72 bytes, and the notation has no fields of variable length (Section 2.3).

This suite does not protect against an attacker with a quantum computer, including one who records
packets now and reads them later.

### 4.4. Suite 0x0002

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature | ML-DSA-44 [FIPS204] | public key 1312, signature 2420 ([FIPS204], Section 4, Table 2) |
| Owner signature | SLH-DSA-SHA2-192s [FIPS205] | public key 48, signature 16 224 ([FIPS205], Section 11, Table 2) |
| Key encapsulation | X-Wing [XWING], ML-KEM-768 with X25519 | public key 1216, encapsulation 1120, shared secret 32 ([XWING], Section 5.1) |
| Authenticated encryption | ChaCha20-Poly1305 [RFC8439], Section 2.8 | key 32, nonce 12, tag 16; Nfail 2^36 ([RFC9147], Section 4.5.3) |
| Hash | SHA-256 [FIPS180-4] | 32 |
| Key derivation | HKDF with SHA-256 [RFC5869] | |

ML-DSA and SLH-DSA are used in their pure form with an empty context string ([FIPS204], Section 5.2;
[FIPS205], Section 10.2), so the signed bytes are the same in both suites.

### 4.5. Use of the Algorithms

- **Sign and verify.** `Sign(private_key, SignatureContent)` and
  `Verify(public_key, SignatureContent, signature)` of the signature algorithm the suite gives for the
  signer: the device signature for a device, the owner signature for the group owner.
- **Encapsulate and decapsulate.** `Encap(public_key)` returns a shared secret of Nss bytes and an
  encapsulation of Nenc bytes; `Decap(encapsulation, private_key)` returns the shared secret.
- **Seal and open.** `AEAD-Seal(key, nonce, associated_data, plaintext)` returns the ciphertext with
  the tag at its end; `AEAD-Open` returns the plaintext or fails.
- **Hash.** `Hash(bytes)` returns Nh bytes.
- **Key derivation.** `HKDF-Extract` and `HKDF-Expand` with the hash of the suite ([RFC5869],
  Sections 2.2 and 2.3); `HMAC` with the same hash [RFC2104].

### 4.6. Private-Use Suites

A cipher suite in the range 0xF000-0xFFFF is defined by whoever uses it. It MUST give every value
of Section 4.2 as a fixed number, Nfail included. The notation has no field of variable length, so
an algorithm whose keys or signatures vary in length cannot be used
unless it is padded to a fixed length by the suite's own rule. It MUST give a hash, an HKDF over
that hash, and an authenticated encryption with a nonce of at least 8 bytes, because the key
schedule (Section 10) and the nonce (Section 9.2) are built from them. It MUST give the HPKE
identifiers of its KEM, KDF and AEAD (Section 11.2), and its KEM MUST satisfy the HPKE KEM interface
([RFC9180], Section 4). Two developers may choose the same private value; the bus does not tell
their suites apart ([RFC9420], Section 17.1, has no registry for the private range either).

### 4.7. Mandatory-to-Implement Cipher Suites

An implementation MUST support at least one of the cipher suites 0x0001 and 0x0002, and MUST state
which cipher suites it supports. A general-purpose implementation SHOULD support both, so that it
can become a member of a group of either cipher suite. A device that supports one cipher suite
becomes a member only of groups of that cipher suite, because a group uses one cipher suite
(Section 4.1). TLS states in the same place which cipher suites an implementation MUST and SHOULD
implement ([RFC8446], Section 9.1).

## 5. Common Structures

```
uint16 LineIndex;                  /* position of a line in the group state tree */
opaque KeyRef[Nh];                 /* Section 10.4 */
opaque SessionRef[Nh];             /* Section 10.4 */

struct {
    opaque owner_key[Nko];
    uint16 epoch;
} Group;

struct {
    LineIndex list<0..2^16-1>;      /* at most 4096 entries */
    opaque bitmap<0..2^16-1>;       /* empty or ceil(line_count / 8) bytes */
} LineSet;

opaque DisplayName<1..255>;        /* UTF-8 */

enum { (65535) } ApplicationProtocol;
```

- **Group.** A group is named by its owner key together with the number of its epoch. Epochs are
  numbered from zero (Glossary). Everything the group owner approves names its group.
- **Group state number.** A group state is ordered by the pair (epoch, `group_state_number`),
  epoch first. `group_state_number` is a `uint32` within the epoch; the value 2^32 - 1 belongs to the
  group closure, which is the greatest group state of its epoch, and no other group state uses it.
- **Key reference and session reference.** Outside a group state, a device is referred to by its
  key reference and a session by its session reference. Inside one group state, a group member is
  referred to by its line index; the same device can stand at another index in another group state.
- **Line set.** A set of line indexes of one group state, written in the shorter of two forms. Let
  `k` be the number of indexes and `b = ceil(line_count / 8)`. If `2k <= b`, the set is written as
  `list`: the indexes in increasing order, without repetition, and `bitmap` is empty. Otherwise it is
  written as `bitmap` of exactly `b` bytes, where line `i` is bit `7 - (i mod 8)` of byte
  `floor(i / 8)` (the most significant bit first), bits at and above `line_count` are zero, and
  `list` is empty. An empty set has both fields empty. The form is not chosen by the writer: one set
  has one encoding, and a LineSet in any other form, or with both fields non-empty, is malformed.
  Since `b` is at most 8192, `list` holds at most 4096 indexes. Roaring bitmaps choose between a
  sorted array of 16-bit integers and a bitmap by the same threshold of 4096 per 2^16 values
  [ROARING]. The two fields take the place of a form tag, which the notation does not have
  (Section 2.3).
- **Display name.** UTF-8 [RFC3629], 1 to 255 bytes. The bus neither checks nor interprets it
  (Glossary).
- **Application protocol.** The number that tells the application how to read the payload of a
  transfer. The bus does not interpret it (goal 3). Values 0xF000-0xFFFF are for private use within a
  group; other values are assigned as Section 16.4 says; 0x0000 is not assigned. This document
  assigns none.

## 6. Group State Messages

### 6.1. Group State

Made and signed by the group owner with the owner key of the epoch it names.

```
struct {
    MessageHeader header;               /* kind = group_state */
    CipherSuite cipher_suite;
    Group group;
    uint32 group_state_number;          /* 0 .. 2^32-2 */
    LineIndex host;
    uint32 max_session_lifetime;        /* seconds */
    opaque display_names_hash[Nh];
    uint16 line_count;                  /* 1 .. 65535 */
    opaque root[Nh];
    opaque owner_signature[Nso];
} GroupState;
```

- `host` is the line index of the host; it is less than `line_count`.
- `max_session_lifetime` is the longest session lifetime in the group (goal 8), in seconds.
- `display_names_hash` is `RefHash("CPB display names", display_names)` over the whole
  DisplayNames message of this group state (Sections 6.3 and 10.4).
- `line_count` is the number of lines, the tree size that an inclusion proof needs
  ([RFC9162], Section 2.1.3.2).
- `root` is the root of the tree of lines (Section 6.2).

Two group states with the same group and `group_state_number` are the same group state if their
`to_be_signed` bytes are equal; a device that keeps only a hash keeps
`RefHash("CPB group state", to_be_signed)`.

An alternate group state that the group owner approves in advance (goal 10; Group Life Cycle,
step 1) takes the number next above the group state it stands in for: with group state N the group
owner approves alternate group state N + 1, and the next group state is N + 2, with its own alternate
group state N + 3. A group member takes the alternate group state only while it holds no later group
state, as it takes any newer group state. The tool sends the alternate group state to the device it
names as host (Section 11).

### 6.2. Group State Lines and Inclusion Proofs

```
struct {
    opaque member_key[Nkd];
    LineSet permissions;
} GroupStateLine;

struct {
    LineIndex line_index;
    opaque path<0..2^16-1>;             /* at most 16 hashes of Nh bytes */
} InclusionProof;

struct {
    GroupStateLine line;
    InclusionProof proof;
} ProvenLine;
```

- `member_key` is the public key of the group member.
- `permissions` is the set of line indexes of the receivers to which this group member may send
  transfers (Section 5); it does not contain the member's own index. The host sends to every group member without an entry (Glossary, Permission).
- The tree is the Merkle tree of [RFC9162], Section 2.1.1, over the encoded lines in order of
  line index, with the hash of the cipher suite: a leaf is `Hash(0x00 || line)`, a node is
  `Hash(0x01 || left || right)`.
- An inclusion proof is checked as in [RFC9162], Section 2.1.3.2, with `line_index` as the leaf
  index and `line_count` of the signed GroupState as the tree size. A device takes a line only with
  a proof that leads to the signed root.

A line has no signature of its own. The number and the host of the group state are in the signed
GroupState and are not repeated in the line.

### 6.3. Display Names

Made by the group owner; protected by `display_names_hash` in the signed GroupState; sent on the
network only inside a packet (Section 9.7) or over the exchange of Section 11.

```
struct {
    MessageHeader header;               /* kind = display_names */
    opaque salt[32];
    DisplayName group_display_name;
    DisplayName member_display_names<0..2^32-1>;   /* one per line, in order of line index */
} DisplayNames;
```

`salt` is a random value chosen by the group owner for each DisplayNames, so that the names cannot be
found by trying candidates against `display_names_hash`. `member_display_names` has exactly
`line_count` entries.

### 6.4. Full Group State

What the host holds and the group owner's tool sends to it (Section 11). An alternate group state is
sent in the same form to the device it names as host.

```
struct {
    MessageHeader header;               /* kind = full_group_state */
    GroupState group_state;
    GroupStateLine lines<0..2^32-1>;    /* line_count lines, in order of line index */
    DisplayNames display_names;
} FullGroupState;
```

The message has no signature of its own: the receiver computes the root over `lines` and the hash of
`display_names` and compares them with the signed GroupState.

### 6.5. Owner Key Update

The owner key update record is signed with the owner key of epoch w; the confirmation is signed with
the new owner key in epoch w + 1. The record does not state w + 1: the device counts it.

```
struct {
    MessageHeader header;               /* kind = owner_key_update_record */
    CipherSuite cipher_suite;
    Group group;                        /* old owner key, epoch w */
    CipherSuite new_cipher_suite;
    opaque new_owner_key[Nko];          /* Nko of new_cipher_suite */
    opaque owner_signature[Nso];        /* with the old owner key */
} OwnerKeyUpdateRecord;

struct {
    MessageHeader header;               /* kind = owner_key_update_confirmation */
    CipherSuite cipher_suite;
    Group group;                        /* new owner key, epoch w + 1 */
    Group previous_group;               /* old owner key, epoch w */
    opaque owner_signature[Nso];        /* with the new owner key */
} OwnerKeyUpdateConfirmation;

struct {
    OwnerKeyUpdateRecord record;
    OwnerKeyUpdateConfirmation confirmation;
} OwnerKeyUpdate;
```

- `new_cipher_suite` stands before `new_owner_key` because it sets the key's length. In this version
  of the specification it MUST equal `cipher_suite`, and a device does not move into a group whose
  owner key update names another suite.
- In the confirmation, `cipher_suite` is the suite with which the new owner key signs,
  `group.epoch` is `previous_group.epoch + 1`, and `previous_group` is written with the lengths of
  the suite of the record.
- An OwnerKeyUpdate is a link: a device in epoch w that holds a valid one moves into epoch w + 1. A
  list of OwnerKeyUpdate values is in order of epoch, each confirmation's `group` equal to the next
  record's `group`.

### 6.6. Group Closure

```
struct {
    MessageHeader header;               /* kind = group_closure_approval */
    CipherSuite cipher_suite;
    Group group;                        /* the last epoch */
    opaque owner_key_updates_hash[Nh];
    opaque owner_signature[Nso];        /* with the owner key of group.epoch */
} GroupClosureApproval;

struct {
    MessageHeader header;               /* kind = group_closure */
    GroupClosureApproval approval;
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from epoch 0, at most 65 535 */
} GroupClosure;
```

The group closure is the group state with number 2^32 - 1 of its epoch; the number is implied by the
kind. It carries every owner key update of the group, from epoch 0 to `group.epoch`.

- `approval` is what the group owner signs. It is an ordinary signed message (Section 3.4) and
  comes first; it is small, and it already holds the whole signature.
- `owner_key_updates_hash` is `Hash` of the cipher suite over the encoded `owner_key_updates`
  field, its 4-byte length included (SHA-256 in both suites). The signature covers the list through
  this hash, so the list need not be held to check the signature: a verifier whose algorithm hashes
  the message only after reading part of the signature, as SLH-DSA does (Section 13.3), still
  checks a group closure as a stream. FIPS 205 recommends the same for large content, "signing a
  digest of the content rather than signing the content directly" ([FIPS205], Section 10.2).
- `GroupClosure` itself has no signature. The signature of `approval` is made with the owner key of
  `approval.group`, which a device in an earlier epoch does not hold yet. A device therefore keeps
  `approval`, reads the list as a stream, computing the hash over the whole field and moving through
  the updates from its own epoch onward, one at a time (Section 13.3), and only when it holds the
  owner key of `approval.group` checks the signature of `approval` and compares the hash. A device
  already in the epoch of `approval.group` needs no update from the list, but still computes and
  compares the hash. It takes the group closure only if the signature verifies, the hash matches and
  it has reached `approval.group`.

The signature covering the list means that each owner key update requires a new group closure
approval with the new owner key; a closure approved in advance is approved again after each owner key
update.

### 6.7. Certified Group State

Made and signed by the host of a group state with its device key, as a whole.

```
struct {
    MessageHeader header;               /* kind = certified_group_state */
    CipherSuite cipher_suite;
    Group group;
    uint32 group_state_number;
    LineIndex host;
    uint32 host_number;
    LineSet suspended;
    CopiedKeyEvidence copied_keys<0..2^32-1>;   /* at most 65 535 entries */
    opaque host_signature[Nsd];
} CertifiedGroupState;
```

- `group_state_number` names the group state the host certifies, and `host` is the host's line index
  in that group state.
- `host_number` grows with each certified group state of the same group state; a group member does
  not accept the same group state with a lower host number than that of the last one it accepted
  (goal 9).
- `suspended` is the set of line indexes of group members whose outgoing transfers are suspended
  (Section 5).
- `copied_keys` carries the copied key evidence the host holds about group members of this group
  state (goal 8). A group member checks each one itself (Section 7.3).

## 7. Session Messages

### 7.1. Session Announcement

Made by a device at the start of each session; signed with its device key. Sent in the clear
(goals, Outside the Bus).

```
struct {
    MessageHeader header;               /* kind = session_announcement */
    KeyRef device;
    opaque session_key[Nks];
    uint32 boot_count;
    opaque device_signature[Nsd];
} SessionAnnouncement;
```

The cipher suite and the group are not on the wire: they are in the signed `SignatureContent`
(Section 3.4), and the receiver uses those of its own group. The receiver finds the key of `device`
in the group state lines it holds.

### 7.2. Addressed Session Announcement

Made once by a device in answer to a session announcement of a group member it shares a permission
with; it addresses one session of one device.

```
struct {
    MessageHeader header;               /* kind = addressed_session_announcement */
    KeyRef device;
    opaque session_key[Nks];
    uint32 boot_count;
    KeyRef addressee;
    SessionRef addressee_session;
    opaque encapsulation[Nenc];         /* Encap(addressee's session public key) */
    opaque device_signature[Nsd];
} AddressedSessionAnnouncement;
```

A device does not take an addressed session announcement addressed to another session. The two
kinds take the place of one announcement with an optional addressee (Section 2.3).

### 7.3. Copied Key Evidence

Made by whoever holds two session announcements of one device (goal 8). It has no signature of its
own: the two announcements carry theirs, and who brings the evidence does not matter. It travels as a
message of its own, not inside a packet.

```
struct {
    CipherSuite cipher_suite;
    Group group;
    opaque announcement[...];           /* a whole SessionAnnouncement or
                                           AddressedSessionAnnouncement */
} AnnouncedSession;

struct {
    MessageHeader header;               /* kind = copied_key_evidence */
    CipherSuite cipher_suite;           /* the suite of device_key */
    opaque device_key[Nkd];
    AnnouncedSession first;
    AnnouncedSession second;
} CopiedKeyEvidence;
```

- Each `AnnouncedSession` carries the cipher suite and group in which that announcement was signed,
  because the announcement does not carry them (Section 7.1); `announcement` is read by its own header
  and `length`.
- The evidence is valid if both announcements name `RefHash("CPB key reference", device_key)` as
  `device`, have the same `boot_count`, have different `session_key` values, and both signatures
  verify with `device_key` over their own `SignatureContent`. The cipher suites and groups of the two
  announcements may differ: a device has its own key in each group, so two announcements under one
  key are evidence whichever groups they name.

A group member that receives a session announcement of a device with a lower `boot_count` than an
announcement of that device it already holds sends the announcement it holds, as it is, to that
device (goal 8): the announcement keeps the device's own signature, and nothing new is signed. A
device that receives a SessionAnnouncement or AddressedSessionAnnouncement whose signature verifies
with its own device key and whose `boot_count` is above its own raises its boot count in nonvolatile
memory to that value and announces a session with it. The two announcements with that boot count
are then the evidence of this section. The device acts as a monitor of Certificate Transparency
does, which watches the log "for correct behavior, for certificates of interest, or for both"
([RFC9162], Section 8.2), with its own key as the entry of interest.

## 8. Bootstrapping Messages

### 8.1. Bootstrapping Codes

A bootstrapping code reaches the other side outside the bus (goals, System Components). It is not
signed. The three kinds give the three forms a bootstrapping code can take; a code issued by the host
names its group and itself, and may name the new device; a code issued by the new device names only the
new device.

```
struct {
    MessageHeader header;               /* kind = bootstrapping_code */
    opaque code_secret[32];
    CipherSuite cipher_suite;
    Group group;
    KeyRef host;
} BootstrappingCode;

struct {
    MessageHeader header;               /* kind = bootstrapping_code_named_device */
    opaque code_secret[32];
    CipherSuite cipher_suite;
    Group group;
    KeyRef host;
    KeyRef new_device;
} BootstrappingCodeNamedDevice;

struct {
    MessageHeader header;               /* kind = bootstrapping_code_from_device */
    opaque code_secret[32];
    KeyRef new_device;
} BootstrappingCodeFromDevice;
```

`code_secret` is 32 random bytes. The bootstrapping code carries no expiry time: the host keeps the
code and its time limit and closes it when the limit passes or when bootstrapping succeeds.

### 8.2. New Device Announcement

The first message of bootstrapping, from the new device. The host answers only if `binder` is right.

```
struct {
    MessageHeader header;               /* kind = new_device_announcement */
    opaque device_key[Nkd];
    opaque session_key[Nks];
    uint32 boot_count;
    opaque code_number[Nh];
    opaque binder[Nh];
    opaque device_signature[Nsd];
} NewDeviceAnnouncement;
```

- `device_key` is the whole public key: the host may not know it yet.
- `code_number` is `RefHash("CPB code number", code_secret)`; `binder` is defined in
  Section 10.3.
- The new device may not yet know the group, so the signature does not cover the `SignatureContent`
  of Section 3.4 but what the bootstrapping code names of the group:

```
struct {
    MessageKind code_kind;              /* bootstrapping_code or
                                           bootstrapping_code_named_device */
    CipherSuite cipher_suite;
    Group group;
    opaque to_be_signed[...];
} NewDeviceContentNamed;

struct {
    MessageKind code_kind;              /* bootstrapping_code_from_device */
    opaque to_be_signed[...];
} NewDeviceContentUnnamed;
```

  The host and the new device hold the same bootstrapping code and build the same bytes. The lengths
  of `device_key`, `session_key` and `device_signature` are those of the cipher suite the code names
  or, for a code issued by the new device, of the suite of the new device's own key.

### 8.3. Bootstrap Host Announcement

The host's answer. It carries the cipher suite, the group and the host's whole public key in the
clear, because the new device may not know them yet.

```
struct {
    MessageHeader header;               /* kind = bootstrap_host_announcement */
    CipherSuite cipher_suite;
    Group group;
    opaque device_key[Nkd];             /* the host's key */
    opaque session_key[Nks];
    uint32 boot_count;
    opaque code_number[Nh];
    KeyRef addressee;                   /* the new device */
    SessionRef addressee_session;
    opaque encapsulation[Nenc];
    opaque device_signature[Nsd];
} BootstrapHostAnnouncement;
```

### 8.4. Bootstrap Device Announcement

The new device's answer to the host. The cipher suite and the group are in the signed
`SignatureContent` and not on the wire; the host already knows the new device's key from
Section 8.2.

```
struct {
    MessageHeader header;               /* kind = bootstrap_device_announcement */
    KeyRef device;                      /* the new device */
    opaque session_key[Nks];
    uint32 boot_count;
    opaque code_number[Nh];
    KeyRef addressee;                   /* the host */
    SessionRef addressee_session;
    opaque encapsulation[Nenc];
    opaque device_signature[Nsd];
} BootstrapDeviceAnnouncement;
```

The two answers are two kinds because their fields differ (Section 2.3). After them, the host and the
new device exchange the two bootstrap packets (Section 9.9).

### 8.5. Admission Request

After the bootstrap acknowledgement, the host gives the group owner's tool the new device, so that
the group owner can approve a group state naming it (goal 2; Group Life Cycle, step 3). The host
holds the admission request until the tool asks, and sends it inside a HostResponse (Section 11.4).

```
struct {
    MessageHeader header;               /* kind = admission_request */
    CipherSuite cipher_suite;
    Group group;
    KeyRef host;
    opaque code_number[Nh];
    opaque new_device_key[Nkd];
    DisplayName proposed_display_name;
    opaque host_signature[Nsd];
} AdmissionRequest;
```

The proposed display name decides nothing: the display name in force is the one the group owner
approves with the group state (Section 6.3).

## 9. Packets

### 9.1. Packet Framing

Every packet is sealed with the key of one direction between two sessions (Section 10.2). Only the
start of the packet is in the clear.

```
struct {
    uint8 major_version;
    uint8 minor_version;
    MessageKind kind;                   /* packet */
    opaque key_pointer[8];
    uint64 sequence_number;
} PacketHeader;

struct {
    PacketHeader header;
    opaque sealed[...];                 /* AEAD-Seal(key, nonce, header, content) */
} Packet;
```

- `sealed` is the ciphertext of the packet content (Section 9.4) followed by the tag of Nt bytes. The
  associated data is the 19 bytes of `PacketHeader`.
- A packet has no length: the transport delivers it whole with its length (Section 12), and the
  authenticated encryption covers the lengths of the associated data and the ciphertext
  ([RFC8439], Section 2.8). The plaintext is at least 1 byte.
- One value of `kind` serves every packet, so the kind of a packet is seen only after it is opened.
- A packet has no tail. A field is added to a packet only with a new major version.

The key pointer and the sequence number are in the clear, and the rest of the header is sealed, as in
IPsec ESP, where the Security Parameters Index and the sequence number are in the clear
([RFC4303], Sections 2.1 and 2.2).

### 9.2. Sequence Number and Nonce

`sequence_number` is 0 for the first packet sealed with a key and grows by 1 with each packet sealed
with that key; a sender MUST NOT seal two packets with the same key and sequence number. The nonce is
the sequence number in network byte order, padded on the left with zeros to Nn bytes and XORed with
the IV of the key (Section 10.2), as in [RFC8446], Section 5.3. The receiver uses the sequence number
only to build the nonce; it does not decide acceptance, which goes by the numbers inside the packet.
A sender that would need a sequence number above 2^64 - 1 begins a new session.

### 9.3. Key Pointer

`key_pointer` is derived from the key schedule of the direction (Section 10.2) by both sides, so
nothing more is announced. The receiver looks the pointer up among the keys of its sessions. Two keys
may share a pointer by chance; the receiver then tries each, and a wrong key fails to open the packet.
With at most 65 535 keys at a receiver (one session of each other group member), the expected number
of pairs of 8-byte pointers that coincide is about 65 535^2 / 2 / 2^64, about 1.2 × 10^-10; with 4 bytes it
would be about 0.5.

### 9.4. Packet Kinds

The content of a packet begins with its kind.

```
enum {
    setup(0x01),
    data(0x02),
    certified_state(0x03),
    group_state_update(0x04),
    bootstrap(0x05),
    bootstrap_ack(0x06),
    update_unavailable(0x07),
    (255)
} PacketKind;
```

| Kind | From | To | Key |
| --- | --- | --- | --- |
| setup, data | sender | receiver | pair exchange |
| certified_state, group_state_update | host | group member | pair exchange |
| bootstrap | host | new device | bootstrapping exchange |
| bootstrap_ack | new device | host | bootstrapping exchange |
| update_unavailable | host | group member | pair exchange |

A receiver discards a packet whose kind does not belong to the exchange of its key or to the
direction of the key. The value 0 is not assigned.

### 9.5. Setup Packet and Data Packet

```
struct {
    PacketKind packet_kind;             /* setup */
    uint32 group_state_number;
    uint32 transfer_number;
    uint32 max_transfer_length;         /* 1 .. 2^32-1 packets */
    ApplicationProtocol application_protocol;
} SetupPacketContent;

struct {
    PacketKind packet_kind;             /* data */
    uint32 group_state_number;
    uint32 transfer_number;
    uint32 packet_number;               /* 1 .. max_transfer_length */
    uint8 end_of_transfer;              /* 0 or 1 */
    opaque payload[...];                /* 0 .. 1024 bytes, to the end of the plaintext */
} DataPacketContent;
```

- `group_state_number` is the number of the group state under which the sender made the packet; the
  epoch is that of the key.
- `transfer_number` is at least 1 and greater than every transfer number the sender used before in
  the same session and group state; the receiver does not accept a transfer at or below its threshold
  (goal 4).
- The setup packet is packet 0 of its transfer and is never the last one; these values are implied by
  its kind. It carries no payload.
- `end_of_transfer` is 1 on the last packet of a transfer; any value other than 0 or 1 makes the packet
  malformed.
- `payload` is what remains of the plaintext: at most 1024 bytes in every group (Section 13.1).
- The receiver does not tell the sender its own limit for a transfer (goal 4), and the bus does not
  tell the sender that a packet beyond it was not accepted.

A setup packet is 19 + 15 + 16 = 50 bytes. A data packet is 19 + 14 + 16 = 49 bytes plus the
payload, at most 1073 bytes.

### 9.6. Certified State Packet

```
struct {
    PacketKind packet_kind;             /* certified_state */
    uint32 group_state_number;
    CertifiedGroupState certified_group_state;
} CertifiedStatePacketContent;
```

Sent by the host to one session of a group member, among other times in answer to its session
announcement. `group_state_number` is that of the group state the receiver holds and equals the one in
`certified_group_state`. A group member takes a certified group state only from such a packet, made by
a session of the host of the group state it holds for its own session.

### 9.7. Group State Update Packet

Sent by the host to one session of a group member that holds an earlier group state, or an earlier
epoch.

```
struct {
    PacketKind packet_kind;             /* group_state_update */
    uint32 group_state_number;          /* of the group state the receiver holds */
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from the receiver's epoch on */
    GroupState group_state;
    ProvenLine lines<0..2^32-1>;
    DisplayNames display_names;
    CertifiedGroupState certified_group_state;
} GroupStateUpdatePacketContent;
```

- `owner_key_updates` holds every owner key update from the receiver's epoch to the epoch of
  `group_state`, in order; it is empty within one epoch. The receiver reads it one link at a time
  (Section 13.3). A host that no longer holds the updates from the receiver's epoch sends an
  update unavailable packet instead (Section 9.8).
- `lines` holds, with their inclusion proofs, the receiver's own line, the host's line, and the line of
  every group member that a permission links to the receiver in either direction: the lines that the
  receiver's own steps read.
- `certified_group_state` is the host's certified group state for `group_state`.

The certified state packet and the group state update packet are two kinds, so that the host does not
send a GroupState with an owner signature (16 359 bytes in suite 0x0002) in answer to every session
announcement (Section 2.3).

### 9.8. Update Unavailable Packet

```
struct {
    PacketKind packet_kind;             /* update_unavailable */
} UpdateUnavailablePacketContent;
```

Sent by the host to one session of a group member in an earlier epoch when the host no longer holds
the owner key updates from that epoch on (Section 13.3). It has no other content: the kind alone
tells the receiver that the host cannot bring it to the current epoch. The packet is 19 + 1 + 16 =
36 bytes. A group member takes it only from the session of the host of the group state it holds,
and discards it under the key of any other session.

### 9.9. Bootstrap Packets

```
struct {
    PacketKind packet_kind;             /* bootstrap */
    GroupState group_state;
    GroupStateLine host_line;
    InclusionProof host_line_proof;
} BootstrapPacketContent;

struct {
    PacketKind packet_kind;             /* bootstrap_ack */
    DisplayName proposed_display_name;
} BootstrapAckPacketContent;
```

The host sends the bootstrap packet; it shows that the host knows the code secret, because only
a key derived with the secret opens it, and gives the new device the group state the host holds and
the host's line. The new device checks the owner signature and the proof, and answers with the
bootstrap acknowledgement, which carries only the display name it proposes. Nothing else is taken
under the key of a bootstrapping exchange.

### 9.10. Failed Authentication

A receiver counts, for each key, the packets that fail `AEAD-Open` under it; a packet whose key
pointer matches several keys and opens under none counts against each of them. When the count for a
key reaches Nfail of the cipher suite, the receiver drops the key, takes no further packet under it,
reports this to the application, and waits for a new session of the sender, which brings a new key.

This is the rule of DTLS 1.3, which ignores packets that fail authentication instead of closing the
connection and so has to limit forgery attempts: "Implementations MUST count the number of received
packets that fail authentication with each key" ([RFC9147], Section 4.5.3). For ChaCha20-Poly1305 the
limit there is 2^36 (same section).

## 10. Key Derivation

### 10.1. Expand with a Label

```
struct {
    uint16 length;
    opaque label<1..255>;               /* "CPB " + Label */
    opaque context<0..2^16-1>;
} KDFLabel;

ExpandWithLabel(Secret, Label, Context, Length) =
    HKDF-Expand(Secret, KDFLabel, Length)
```

This is the construction of [RFC8446], Section 7.1 (`HkdfLabel`) and [RFC9420], Section 8
(`KDFLabel`). The context has a 2-byte length because the key context below holds an owner key, which
can exceed 255 bytes in a private-use suite.

### 10.2. Packet Keys

A pair exchange begins when two sessions have each encapsulated a secret to the other: the secret of a
session A is the shared secret of the encapsulation in A's addressed session announcement to B, and
the other way round. In bootstrapping the encapsulations are those of the bootstrap host
announcement and the bootstrap device announcement.

For the direction from session A of device A to session B of device B:

```
enum { pair(1), bootstrapping(2), (255) } Exchange;

struct {
    Exchange exchange;
    CipherSuite cipher_suite;
    Group group;
    KeyRef sender;
    SessionRef sender_session;
    uint32 sender_boot_count;
    KeyRef receiver;
    SessionRef receiver_session;
    uint32 receiver_boot_count;
} KeyContext;

ikm = secret_A || secret_B                        (pair exchange)
ikm = secret_A || secret_B || code_secret          (bootstrapping exchange)

prk         = HKDF-Extract("", ikm)
key         = ExpandWithLabel(prk, "packet key", KeyContext, Nk)
iv          = ExpandWithLabel(prk, "packet iv", KeyContext, Nn)
key_pointer = ExpandWithLabel(prk, "key pointer", KeyContext, 8)
```

`secret_A` is the secret that A encapsulated to B's session and `secret_B` the one B encapsulated to
A's session; each is Nss bytes. The salt is empty, which HKDF takes as Nh zero bytes ([RFC5869],
Section 2.2). The direction from B to A swaps A and B in `ikm` and in `KeyContext`, so the two
directions have different keys, IVs and pointers. Every value that names the exchange, the group,
the two devices, their sessions and their boot counts is in the key: a packet is opened only by the
session it was made for.

### 10.3. Binder

```
struct {
    opaque label<1..255>;               /* "CPB binder" */
    opaque device_key[Nkd];
    opaque session_key[Nks];
    uint32 boot_count;
} BinderInput;

binder = HMAC(code_secret, BinderInput)
```

The binder shows that the new device knows the code secret and binds the secret to the key,
the session and the boot count it announces, without sending the secret. TLS computes its pre-shared
key binder as an HMAC in the same way ([RFC8446], Section 4.2.11.2).

### 10.4. References

```
struct {
    opaque label<1..255>;
    opaque value<0..2^32-1>;
} RefHashInput;

RefHash(label, value) = Hash(RefHashInput)
```

This is the hash-based identifier of [RFC9420], Section 5.2, with lengths of fixed width.

| Value | Label | Input |
| --- | --- | --- |
| key reference | "CPB key reference" | the device's public key, Nkd bytes |
| session reference | "CPB session reference" | the session public key, Nks bytes |
| code number | "CPB code number" | the code secret |
| display names hash | "CPB display names" | the whole DisplayNames message |
| group state hash | "CPB group state" | `to_be_signed` of a GroupState |

The hash is that of the cipher suite of the group. A new device that does not yet know the group uses
the suite of its own device key.

## 11. Exchange with the Group Owner's Tool

The group owner approves group states with a tool of its own (goals, System Components). The tool
holds no session and takes no part in packets. It exchanges bus messages with the host, and with a
device that an alternate group state names as host, as requests and responses that the bus seals
itself, in the manner of Oblivious HTTP ([RFC9458], Sections 4.3 and 4.4) over HPKE in base mode
([RFC9180], Section 5.1.1).

| From | To | Content |
| --- | --- | --- |
| tool | host, including the host of the first group state of the group | FullGroupState for each new group state; for an owner key update, the OwnerKeyUpdateRecord, the OwnerKeyUpdateConfirmation and the FullGroupState of the first group state of the new epoch; GroupClosure; an OwnerRequestAuthorization, to ask for admission requests |
| tool | device named as host of an alternate group state | FullGroupState of the alternate group state |
| host or that device | tool | AdmissionRequest values the host holds (none from a device that is not the host) |

Everything the tool sends is signed with an owner key, and every AdmissionRequest is signed by the
host (Section 8.5); the sealing adds secrecy, so that the display names these messages carry are
hidden from network observers (goal 2), and ties each response to its request.

### 11.1. Recipient Key

The tool seals a request to the session public key of the recipient. It takes that key from the
recipient's latest SessionAnnouncement and checks the announcement's signature with the
`member_key` of the recipient's line in the group state the tool approved, over the
`SignatureContent` of that group (Section 3.4). Session announcements are in the clear (goals,
Outside the Bus), so the tool can obtain one over any transport. A sealed request does not outlive
the recipient's session: after a restart the recipient cannot open it, and the tool seals the request
again to the new session.

The host of the first group state of a group holds no group state when the tool first seals to it.
At the creation of the group, outside the bus, the group owner gives that device the cipher suite and
the Group (the owner key and epoch zero), and the tool takes the whole public key of that device
(goals, Assumptions). The tool writes that key into the host's line of the first group state. The
device makes a SessionAnnouncement for that group, the tool checks it with the key of the host's
line as above, and seals the FullGroupState of the first group state to its session public key. The bus
does not define the form in which the two keys cross outside the bus.

### 11.2. HPKE Identifiers

The KEM, KDF and AEAD of the exchange are those of the cipher suite of the group, with these HPKE
identifiers ([RFC9180], Section 7):

| Cipher suite | kem_id | kdf_id | aead_id |
| --- | --- | --- | --- |
| 0x0001 | 0x0010, DHKEM(P-256, HKDF-SHA256) | 0x0001, HKDF-SHA256 | 0x0003, ChaCha20Poly1305 |
| 0x0002 | 0x647A, X-Wing | 0x0001, HKDF-SHA256 | 0x0003, ChaCha20Poly1305 |

X-Wing defines its use as an HPKE KEM in [XWING], Section 5.6, and asks for the value 0x647A in
Section 7. X-Wing has no authenticated mode, and none is used: the request is authenticated by the
owner signatures inside it, those of the messages it carries and, in a request for admission
requests, that of the OwnerRequestAuthorization, which binds the signature to the request
(Section 11.3).

### 11.3. Owner Request

```
struct {
    MessageHeader header;               /* kind = owner_request */
    KeyRef recipient;
    SessionRef recipient_session;
    opaque enc[Nenc];
    opaque ciphertext[...];             /* to the end of the message */
} OwnerRequest;

struct {
    opaque label<1..255>;               /* "CPB owner request" */
    CipherSuite cipher_suite;
    Group group;
    KeyRef recipient;
    SessionRef recipient_session;
} OwnerRequestInfo;

struct {
    opaque messages<0..2^32-1>;         /* whole messages, in order */
} OwnerRequestContent;

struct {
    MessageHeader header;               /* kind = owner_request_authorization */
    KeyRef recipient;
    SessionRef recipient_session;
    opaque request_ref[Nh];             /* RefHash("CPB owner request", enc) */
    opaque owner_signature[Nso];        /* with the owner key of the group's current epoch */
} OwnerRequestAuthorization;
```

The tool seals `OwnerRequestContent`:

```
info        = OwnerRequestInfo
enc, sctxt  = SetupBaseS(pkR, info)
aad         = the bytes of OwnerRequest from major_version to the end of enc
ciphertext  = sctxt.Seal(aad, OwnerRequestContent)
```

The recipient opens it with `SetupBaseR(enc, skR, info)` and `rctxt.Open(aad, ciphertext)` and keeps
`rctxt` for its response. `messages` holds whole FullGroupState, OwnerKeyUpdateRecord,
OwnerKeyUpdateConfirmation, GroupClosure and OwnerRequestAuthorization messages, each read by its
own header; a message of another kind, or more than one OwnerRequestAuthorization, makes the
request malformed.

The OwnerRequestAuthorization asks for the admission requests the recipient holds. The cipher suite
and the group are not on the wire: they are in the signed `SignatureContent` (Section 3.4), and the
recipient uses those of its own group. The tool computes `enc` first, signs the authorization over
the recipient, its session and `request_ref`, and then seals the content that carries it. The
recipient takes the authorization only if the signature verifies with the owner key of the epoch it
holds and the three fields equal `recipient` and `recipient_session` of this OwnerRequest and
`RefHash("CPB owner request", enc)` of its `enc`. A copied authorization therefore serves no other
request, since another request has another `enc`, and a replayed request gets a response that only
the holder of `sctxt` can open (Section 11.4). Each request of ACME is signed in the same way, a
request that only reads included, and is bound to a one-time value ([RFC8555], Sections 6.2, 6.3
and 6.5); here `enc` is that value.

Unlike
Oblivious HTTP, which seals with empty associated data, the clear part of the message is associated
data, so a change to the version, the kind or the recipient fails to open. Like a packet, an OwnerRequest
and a HostResponse have no tail.

### 11.4. Host Response

The recipient answers each OwnerRequest it opens with exactly one HostResponse.

```
struct {
    MessageHeader header;               /* kind = host_response */
    opaque request_ref[Nh];             /* RefHash("CPB owner request", enc) */
    opaque response_nonce[32];          /* max(Nn, Nk) bytes */
    opaque ciphertext[...];             /* to the end of the message */
} HostResponse;

struct {
    AdmissionRequest admission_requests<0..2^32-1>;   /* at most 65 535 */
} HostResponseContent;
```

```
secret         = rctxt.Export("CPB host response", max(Nn, Nk))
response_nonce = random(max(Nn, Nk))
prk            = HKDF-Extract(enc || response_nonce, secret)
key            = ExpandWithLabel(prk, "response key", "", Nk)
nonce          = ExpandWithLabel(prk, "response nonce", "", Nn)
aad            = the bytes of HostResponse from major_version to the end of response_nonce
ciphertext     = AEAD-Seal(key, nonce, aad, HostResponseContent)
```

The tool finds its request by `request_ref`, derives the same values from its sending context
`sctxt`, and opens the response. Only the holder of the recipient's session private key can derive
the key, so an opened response comes from the recipient's session. The steps follow [RFC9458],
Section 4.4, with the labels of Section 10.1 and with associated data as in Section 11.3. The host
puts its admission requests into the response only when the request carries an
OwnerRequestAuthorization that it takes (Section 11.3); to any other request it answers with an
empty list. A device that is not the host answers with an empty list.

## 12. Transport Requirements

The transport carries bus messages between devices and is outside the bus.

- The transport delivers a bus message whole, together with its length. The bus does not fragment
  or reassemble messages. Documents that bind the bus to a datagram transport, which has to carry a
  message larger than one datagram, are separate from this one; the fragmentation of handshake
  messages in DTLS ([RFC9147], Section 5.5) and the block-wise transfer of CoAP [RFC7959] are
  examples of such mechanisms.
- For a message other than a packet, the delivered length is 7 + `length`; a message where it is not
  is discarded (Section 3.5). A packet ends where the delivered bytes end.
- The transport may lose, delay, duplicate and reorder messages and is treated as under the attacker's
  control (goals, System Components).

A data packet of the largest payload is 1073 bytes, below 1232 bytes, the room for a UDP payload in the
minimum IPv6 MTU of 1280 bytes ([RFC8200], Section 5) less 40 bytes of IPv6 header and 8 bytes of
UDP header, and below the 1200 bytes QUIC requires of every path ([RFC9000], Section 8.2.1). Other
messages may be larger; Section 13.4 gives their sizes.

## 13. Limits

### 13.1. Widths and Their Reasons

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `major_version`, `minor_version` | uint8 each | 0..255 | the major and minor numbers of the specification version (Glossary); one byte each, as D-Bus carries the major protocol version [DBUS]; the patch number changes no byte |
| `kind`, `packet_kind` | uint8 | 22 and 7 values used | as `HandshakeType` in [RFC8446], Section 4, and the message type in D-Bus [DBUS]; new kinds come only with a major version |
| `length` | uint32 | up to 2^32 - 1 | 3 bytes (16 777 215) is less than the device keys alone of a full group state of 65 535 members in suite 0x0002 (Section 3.1) |
| `cipher_suite` | uint16 | 0x0001, 0x0002, private 0xF000-0xFFFF | [RFC9420], Section 17.1 |
| `application_protocol` | uint16 | private 0xF000-0xFFFF | one byte as the IP Protocol field ([RFC791], Section 3.1) gives 256 values for every project on the bus; CoAP content formats also use two bytes with a range for experiments ([RFC7252], Section 12.3) |
| `epoch` | uint16 | 0..65 535 | 65 535 owner key updates; the epoch does not wrap ([RFC9147], Section 4.2.1; goal 10); DTLS 1.3 also carries a 2-byte epoch in its record ([RFC9147], Section 4); how many a host stores is a build parameter (Section 13.3) |
| `group_state_number` | uint32 | 0..2^32 - 2; 2^32 - 1 is the group closure | one group state a second lasts about 136 years within an epoch; 2 bytes, at ten group states a day, about 18 years |
| `line_index`, `host` of GroupState and of CertifiedGroupState, `line_count` | uint16 | up to 65 535 lines | the leaf index of [RFC9162], Section 4.12, narrowed to the size of a group; a line index is 2 bytes against Nh = 32 bytes of a key reference; a set of lines is at most 8192 bytes (Section 5) |
| `host_number` | uint32 | | certifying once a second lasts about 136 years within one group state; the CRL number of [RFC5280], Section 5.2.3, is the same kind of monotonically increasing number |
| `boot_count` | uint32 | | a new session every second lasts about 136 years; every 10 seconds, about 1361 years |
| `max_session_lifetime` | uint32, seconds | | as `ticket_lifetime` in [RFC8446], Section 4.6.1, a 32-bit number of seconds; the group owner sets the value |
| `transfer_number` | uint32 | 1..2^32 - 1 | restarts in each session and group state; at 1000 transfers a second it lasts about 49.7 days; a sender that needs more begins a new session, as a TLS endpoint rekeys or ends the connection ([RFC8446], Section 5.3) |
| `packet_number`, `max_transfer_length` | uint32 | 1..2^32 - 1 | a transfer of 2^32 - 1 packets of 1024 bytes carries up to 4 TiB |
| `end_of_transfer` | uint8 | 0, 1 | a field of its own, read by the bus |
| `key_pointer` | 8 bytes | | collision estimate in Section 9.3 |
| `sequence_number` | uint64 | | at 10^9 packets a second it lasts about 584 years; uint32 at 100 000 packets a second would end in about 11.9 hours, within a session; as the record sequence number of [RFC8446], Section 5.3 |
| `code_secret` | 32 bytes | | a code secret is not shorter than 128 bits; the binder is in the clear, so the secret can be searched offline without any limit on attempts, and 256 bits keeps the bootstrapping code from being the weakest part of suite 0x0002 |
| `code_number`, `binder` | Nh bytes | | the output of the hash; [RFC8446], Section 4.2.11, has binders of at least 32 bytes |
| `response_nonce` | 32 bytes | | max(Nn, Nk) of the AEAD, as the nonce of an encapsulated response in [RFC9458], Section 4.2 |
| `salt` of DisplayNames | 32 bytes | | random, as long as the hash output, so that the names cannot be tried against `display_names_hash` |
| display names | 1..255 bytes | | the 255-byte maximum of names in D-Bus [DBUS]; USB string descriptors have a 1-byte length (USB 2.0, Section 9.6.7) |
| payload | 0..1024 bytes | | one maximum for the whole bus, so that the smallest group member can take a packet from any sender; 1024 is the largest data payload of a high-speed USB endpoint (USB 2.0, Section 5.7.3); the whole packet then fits one datagram on any IPv6 path (Section 12) |

Lists:

| List | Maximum elements | Length width | Reason |
| --- | --- | --- | --- |
| `list` of a LineSet | 4096 | uint16 | above 4096 indexes the bitmap of at most 8192 bytes is shorter (Section 5) |
| `bitmap` of a LineSet | 8192 bytes | uint16 | ceil(65 535 / 8) |
| `lines` of FullGroupState and of a group state update packet | 65 535 | uint32 | one per group member |
| `member_display_names` | 65 535 | uint32 | at most 65 535 × 256 = 16 776 960 bytes |
| `path` of an inclusion proof | 16 | uint16 | ceil(log2 65 535) = 16 hashes, 512 bytes |
| `copied_keys` | 65 535 | uint32 | one per group member |
| `messages` of OwnerRequest | by bytes, up to 2^32 - 1 | uint32 | the largest message it carries is a GroupClosure or a FullGroupState |
| `admission_requests` of HostResponse | 65 535 | uint32 | at most one per possible group member |
| `owner_key_updates` | 65 535 | uint32 | one per epoch; 65 535 × 32 666 = 2 140 766 310 bytes in suite 0x0002 |
| display name | 255 bytes | uint8 | as above |

A message is at most 2^32 - 1 bytes. The largest FullGroupState, 65 535 group members each of
which may send to every other, with display names of 255 bytes, is 639 900 409 bytes in suite
0x0002 (lines 65 535 × (1312 + 4 + 8192); the bitmaps alone 536 862 720) and 558 162 121 bytes in
suite 0x0001, well within the limit.

### 13.2. Numbers That Do Not Wrap

No number of this document wraps. An epoch, a group state number, a host number and a boot count only
grow (goals 2, 9 and 10; Assumptions 4). A transfer number, a packet number and a sequence number
restart only with a new session or a new key.

When a number reaches its largest value, nothing continues past it, as TLS rekeys or ends the
connection rather than wrap a sequence number ([RFC8446], Section 5.3):

- **Group state number** at 2^32 - 2 in an epoch: the group owner approves no further group state in
  that epoch; the group goes on only by an owner key update or a group closure.
- **Host number** at 2^32 - 1: the host certifies nothing more until a new group state.
- **Boot count** at 2^32 - 1: the device stops, as when it holds evidence of a copy of its own key,
  and returns only by bootstrapping with a new key.
- **Epoch**: Section 13.3. **Transfer number and sequence number**: Sections 13.1 and 9.2.

### 13.3. Owner Key Updates: Memory and the Build Parameter

A group member keeps only the current owner key and the number of its epoch. It checks a list of
owner key updates, in a group closure (Section 6.6) or in a group state update packet
(Section 9.7), one link at a time: it holds one OwnerKeyUpdate and one owner key, checks the record
with the key it holds and the confirmation with the new key, takes the new key and drops the link.
Each record and confirmation is signed on its own and is at most 16 333 bytes, so the list can be
read as a stream, without holding the whole message. A group member has no build parameter for the
number of owner key updates.

- **Group state update packet.** A group member learns of an owner key update from the host (Group
  Life Cycle, step 8), so it takes the key and epoch it reaches while reading the list only once the
  tag of the packet verifies; until then it holds them as a candidate beside its current key.
- **Group closure.** The owner signature is over the small GroupClosureApproval and covers the list
  through its hash (Section 6.6). A device keeps the approval, reads the list as a stream and checks
  the signature once it holds the owner key of the approval's group, so in both suites it never
  holds the whole group closure. This matters for SLH-DSA in suite 0x0002, which hashes the message
  only after `R`, the first n bytes of the signature: `R <- SIG.getR()` and then
  `digest <- H_msg(R, PK.seed, PK.root, M)` ([FIPS205], Algorithm 20, lines 5 and 8), where for
  SLH-DSA-SHA2-192s `H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed
  || PK.root || M), m)` ([FIPS205], Section 11.2.2); a signature over the list itself would make the
  device hold the whole group closure, up to 2 140 782 636 bytes. ECDSA in suite 0x0001 uses the
  message only to compute `H = Hash(M)` ([FIPS186-5], Section 6.4.2, step 2) and would stream
  either way.

The host keeps only the latest owner key updates of its group. How many is a build parameter of the
implementation, with a default value of 255; in suite 0x0002 an update is 32 666 bytes, so 255
updates are 8 329 830 bytes. A group member whose epoch is older than the oldest update the host
holds cannot be brought to the current epoch by the host: the host answers it with an update
unavailable packet (Section 9.8), the member reports this to the application, and it returns to the
group only by bootstrapping again. MLS has the same way back for a member that has fallen out of
step, a "resync" Commit "that replaces a member's prior appearance with a new one" ([RFC9420],
Section 12.4.3.2). A group closure does not depend on the host: the group owner's tool makes it with
every owner key update from epoch 0, and anyone can deliver it.

Mbed TLS sizes its input buffer the same way, by a compile-time option with a default
(`MBEDTLS_SSL_IN_CONTENT_LEN`, "Maximum length (in bytes) of incoming plaintext fragments", default
16384) [MBEDTLS].

### 13.4. Sizes

Sizes in bytes; `n` is the length of a display name, `p` the number of permissions, `N` the number of
group members.

| Message | Suite 0x0001 | Suite 0x0002 |
| --- | --- | --- |
| GroupState | 216 | 16 359 |
| GroupStateLine | 69 + min(2p, ceil(N/8)), at most 8261 | 1316 + min(2p, ceil(N/8)), at most 9508 |
| InclusionProof | 4 + 32 · ceil(log2 N), at most 516 | the same |
| OwnerKeyUpdateRecord | 207 | 16 333 |
| OwnerKeyUpdateConfirmation | 207 | 16 333 |
| OwnerKeyUpdate | 414 | 32 666 |
| GroupClosureApproval | 172 | 16 315 |
| GroupClosure | 183 + 414 per owner key update | 16 326 + 32 666 per owner key update |
| CertifiedGroupState with empty sets and lists | 158 | 2497 |
| SessionAnnouncement | 172 | 3679 |
| AddressedSessionAnnouncement | 301 | 4863 |
| CopiedKeyEvidence | 556 to 814 | 8783 to 11 151 |
| BootstrappingCode | 140 | 123 |
| BootstrappingCodeNamedDevice | 172 | 155 |
| BootstrappingCodeFromDevice | 71 | 71 |
| NewDeviceAnnouncement | 269 | 5023 |
| BootstrapHostAnnouncement | 435 | 6227 |
| BootstrapDeviceAnnouncement | 333 | 4895 |
| AdmissionRequest | 270 + n | 3856 + n |
| OwnerRequest | 156 + the messages it carries | 1211 + the messages it carries |
| OwnerRequestAuthorization | 167 | 16 327 |
| OwnerRequest that asks only for admission requests | 323 | 17 538 |
| HostResponse | 91 + the admission requests it carries | the same |
| Setup packet | 50 | 50 |
| Data packet | 49 + payload, at most 1073 | the same |
| Update unavailable packet | 36 | 36 |

## 14. Extensibility

The format can be extended in exactly three places, and in no other:

1. **The major specification version.** New message kinds, new fields that change rights or
   protection, and any change to a packet come with a new major version; a device discards a message
   of another major version. Within a major version, a minor version adds fields at the end of a
   message (Section 3.3), which an older device skips.
2. **The cipher suite.** A new suite, including a private-use one (Section 4.6), changes the
   algorithms and the lengths of Section 4.2, not the structure of messages.
3. **The application protocol number.** It names the protocol by which applications read the
   payload; the bus does not interpret it.

There are no reserved fields and no extension lists inside messages ([RFC9170], Sections 3 and 4.1).

## 15. Security Considerations

- **One encoding.** Every value has one encoding (one byte order, one form for each set of lines, no
  optional fields, no variable widths, signatures of a fixed length), so a signature or a hash over
  the bytes covers exactly one meaning.
- **Signed context.** Every signature covers the cipher suite and the group and begins with the
  version and the kind (Section 3.4); a message signed in one group or as one kind is not valid in
  another.
- **ECDSA malleability.** Equality of signed messages is judged by their `to_be_signed` bytes, never
  on bytes that include a signature (Section 3.4).
- **Values in the clear.** The key pointer is the same for every packet of one direction, so a
  network observer can link the packets of a pair of sessions; the sequence number shows how many
  packets were sealed. Session announcements, bootstrapping codes carried outside the bus and copied key
  evidence are in the clear; the bus does not hide who exchanges data with whom (goals, What the bus
  does not protect against). The payload, the display names and every field inside a packet are
  sealed.
- **Exchange with the group owner's tool.** Requests and responses are sealed to the recipient's
  session key pair (Section 11), so their secrecy ends with the session, as that of packets does.
  A request is not authenticated by the sealing, only by the owner signatures it carries, and the
  recipient checks those as for any other copy of the messages. The admission requests go only to
  a request that carries an owner signature bound to that request (Section 11.3), so a party that
  has seen the host's session announcement cannot obtain them. A response opens only with the
  context of its request, so it cannot be moved to another request.
- **Display names.** The hash of the display names in the signed group state is salted, so the names
  cannot be found from the hash by trying candidates.
- **Code secret.** The binder and the code number are in the clear and allow an offline
  search of the secret; its 256 bits make that search infeasible (Section 13.1).
- **Forgery attempts.** A receiver discards a packet that fails authentication and goes on, so an
  attacker may try many forgeries under one key; the count of Section 9.10 bounds them by Nfail per
  key, as in DTLS 1.3 ([RFC9147], Section 4.5.3).
- **Nonces.** A nonce never repeats under one key because the sequence number never repeats under one
  key (Section 9.2), and each direction of each pair of sessions has its own key and IV
  (Section 10.2).
- **Limits on key usage.** For ChaCha20-Poly1305, "the record sequence number would wrap before the
  safety limit is reached" ([RFC8446], Section 5.5); the sequence number of a packet is 64 bits and
  does not wrap (Section 13.2), so suites 0x0001 and 0x0002 need no other limit on the packets sealed
  under one key. A sender whose private-use suite has a lower limit starts a new session before it,
  which brings a new key.
- **No downgrade.** Neither the specification version nor the cipher suite is negotiated: a device
  discards a message of another major version (Sections 3.5 and 3.6), and a group lives in one cipher
  suite, which everything signed names (Section 3.4). An attacker therefore cannot make two devices
  agree on an older version or another suite; exchange between different major versions or suites
  is outside the bus (goals, Outside the Bus).
- **Large messages.** A group closure can be 2 140 782 636 bytes and a full group state
  639 900 409 bytes (Section 13.4). A device learns the length of a message from its header before
  it reads the rest and checks it against the length the transport delivered (Section 3.5). A group
  member reads a group closure and the owner key updates of a group state update packet as a stream
  (Sections 6.6 and 13.3) and does not hold them whole; a full group state goes only to the host and
  to the host of an alternate group state (Section 6.4).
- **Non-extractable device keys.** An implementation SHOULD keep the device key in storage from
  which it cannot be extracted, such as a secure element or a TPM. The bus detects a copied device
  key only when the device can reach at least one group member (goal 8); a copied key together with
  the whole network between the device and the group is not detected.
- **Traffic analysis.** A network observer sees the session announcements, the copied key evidence
  and the group closure, the key pointer and sequence number of every packet, and the length of every
  message; the length of a data packet shows the length of its payload, which is not padded. The bus
  does not conceal when and how much data is exchanged, or who exchanges data with whom; that is the
  work of the transport (goals, Outside the Bus).

## 16. Registries

The specification keeps its own registries; there is no IANA registration. Each registry below
names its policy in the terms of [RFC8126], Section 4, as TLS and MLS do for theirs ([RFC8446],
Section 11; [RFC9420], Section 17). Where a policy names a designated expert, the maintainers of the
specification act as one. The initial values are in Appendix A.

### 16.1. Message Kinds

| Range | Policy |
| --- | --- |
| 0x00 | not assigned |
| 0x01-0xFF | assigned only by this specification, with a new major version (Section 14); the role of Standards Action ([RFC8126], Section 4.9) |

A registration gives the value, the name of the kind and the section that defines it.

### 16.2. Packet Kinds

| Range | Policy |
| --- | --- |
| 0x00 | not assigned |
| 0x01-0xFF | assigned only by this specification, with a new major version (Section 9.1) |

### 16.3. Cipher Suites

| Range | Policy |
| --- | --- |
| 0x0000 | not assigned |
| 0x0001-0xEFFF | Specification Required ([RFC8126], Section 4.6) |
| 0xF000-0xFFFF | Private Use ([RFC8126], Section 4.1) |

The specification of a cipher suite gives everything that Section 4.6 asks of a private-use suite.

### 16.4. Application Protocols

| Range | Policy |
| --- | --- |
| 0x0000 | not assigned |
| 0x0001-0xEFFF | Specification Required ([RFC8126], Section 4.6) |
| 0xF000-0xFFFF | Private Use ([RFC8126], Section 4.1) |

The specification of an application protocol says how an application reads the payload of the
packets of a transfer; the bus does not interpret it (goal 3).

### 16.5. Labels

The labels of Appendix A.4 begin with "CPB " and are assigned only by this specification. A label is
never used for two purposes, so that a signature, key or hash made for one purpose is not valid for
another ([RFC9420], Section 5.1.2).

## 17. References

### 17.1. Normative References

- [FIPS180-4] NIST, Secure Hash Standard (SHS), FIPS 180-4.
- [FIPS186-5] NIST, Digital Signature Standard (DSS), FIPS 186-5.
- [FIPS204] NIST, Module-Lattice-Based Digital Signature Standard, FIPS 204.
- [FIPS205] NIST, Stateless Hash-Based Digital Signature Standard, FIPS 205.
- [GLOSSARY] Ciphered Private Bus: Glossary, [glossary.md](glossary.md).
- [GOALS] Ciphered Private Bus: Goals, [goals.md](goals.md).
- [XWING] X-Wing: general-purpose hybrid post-quantum KEM, draft-connolly-cfrg-xwing-kem-11.
- [RFC2104] HMAC: Keyed-Hashing for Message Authentication.
- [RFC2119] Key words for use in RFCs to Indicate Requirement Levels.
- [RFC3629] UTF-8, a transformation format of ISO 10646.
- [RFC5869] HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
- [RFC8126] Guidelines for Writing an IANA Considerations Section in RFCs.
- [RFC8174] Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words.
- [RFC8439] ChaCha20 and Poly1305 for IETF Protocols.
- [RFC8446] The Transport Layer Security (TLS) Protocol Version 1.3.
- [RFC9162] Certificate Transparency Version 2.0.
- [RFC9180] Hybrid Public Key Encryption.
- [RFC9458] Oblivious HTTP.

### 17.2. Informative References

- [DBUS] D-Bus Specification, version 0.43, Message Protocol: Message Format; Valid Names.
- [MBEDTLS] Mbed TLS, `include/mbedtls/mbedtls_config.h`, `MBEDTLS_SSL_IN_CONTENT_LEN`.
- [ROARING] Chambi, S., Lemire, D., Kaser, O., Godin, R., "Better bitmap performance with Roaring
  bitmaps", arXiv:1402.6407v10, 2016, Section 2.
- [USB2] Universal Serial Bus Specification, Revision 2.0.
- [RFC791] Internet Protocol.
- [RFC4303] IP Encapsulating Security Payload (ESP).
- [RFC5280] Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- [RFC7252] The Constrained Application Protocol (CoAP).
- [RFC7959] Block-Wise Transfers in the Constrained Application Protocol (CoAP).
- [RFC8200] Internet Protocol, Version 6 (IPv6) Specification.
- [RFC8555] Automatic Certificate Management Environment (ACME).
- [RFC9000] QUIC: A UDP-Based Multiplexed and Secure Transport.
- [RFC9053] CBOR Object Signing and Encryption (COSE): Initial Algorithms.
- [RFC9147] The Datagram Transport Layer Security (DTLS) Protocol Version 1.3.
- [RFC9170] Long-Term Viability of Protocol Extension Mechanisms.
- [RFC9420] The Messaging Layer Security (MLS) Protocol.

## Appendix A. Values

### A.1. Message Kinds

| Value | Kind | Signed by | Travels |
| --- | --- | --- | --- |
| 0x00 | not assigned | | |
| 0x01 | group_state | group owner | inside other messages and packets |
| 0x02 | full_group_state | (its GroupState) | inside an OwnerRequest |
| 0x03 | display_names | (hash in GroupState) | inside other messages and packets |
| 0x04 | group_closure | (its approval) | on its own, from anyone; inside an OwnerRequest |
| 0x05 | owner_key_update_record | group owner, old key | inside other messages and packets |
| 0x06 | owner_key_update_confirmation | group owner, new key | inside other messages and packets |
| 0x07 | certified_group_state | host | inside state packets |
| 0x08 | session_announcement | device | on its own |
| 0x09 | addressed_session_announcement | device | on its own |
| 0x0A | copied_key_evidence | (its announcements) | on its own |
| 0x0B | bootstrapping_code | none | outside the bus |
| 0x0C | bootstrapping_code_named_device | none | outside the bus |
| 0x0D | bootstrapping_code_from_device | none | outside the bus |
| 0x0E | new_device_announcement | new device | on its own |
| 0x0F | bootstrap_host_announcement | host | on its own |
| 0x10 | bootstrap_device_announcement | new device | on its own |
| 0x11 | admission_request | host | inside a HostResponse |
| 0x12 | packet | sealed | on its own |
| 0x13 | owner_request | sealed (HPKE) | tool to host, or to the host of an alternate group state |
| 0x14 | host_response | sealed (key exported from the request) | back to the tool |
| 0x15 | group_closure_approval | group owner | inside a GroupClosure |
| 0x16 | owner_request_authorization | group owner | inside an OwnerRequest |
| 0x17-0xFF | not assigned | | |

### A.2. Packet Kinds

| Value | Kind |
| --- | --- |
| 0x00 | not assigned |
| 0x01 | setup |
| 0x02 | data |
| 0x03 | certified_state |
| 0x04 | group_state_update |
| 0x05 | bootstrap |
| 0x06 | bootstrap_ack |
| 0x07 | update_unavailable |
| 0x08-0xFF | not assigned |

### A.3. Cipher Suites and Application Protocols

| Value | Cipher suite |
| --- | --- |
| 0x0000 | not assigned |
| 0x0001 | ECDSA P-256, DHKEM(P-256, HKDF-SHA256), ChaCha20-Poly1305, SHA-256 |
| 0x0002 | ML-DSA-44 (device), SLH-DSA-SHA2-192s (owner), X-Wing, ChaCha20-Poly1305, SHA-256 |
| 0x0003-0xEFFF | not assigned |
| 0xF000-0xFFFF | private use |

Application protocol numbers: 0x0000 not assigned; 0x0001-0xEFFF assigned under the policy of
Section 16.4, none yet; 0xF000-0xFFFF private use.

### A.4. Labels

| Label | Use |
| --- | --- |
| "CPB packet key", "CPB packet iv", "CPB key pointer" | ExpandWithLabel, Section 10.2 |
| "CPB binder" | BinderInput, Section 10.3 |
| "CPB owner request" | OwnerRequestInfo, Section 11.3; RefHash for `request_ref`, Sections 11.3 and 11.4 |
| "CPB host response" | HPKE Export, Section 11.4 |
| "CPB response key", "CPB response nonce" | ExpandWithLabel, Section 11.4 |
| "CPB key reference", "CPB session reference", "CPB code number", "CPB display names", "CPB group state" | RefHash, Section 10.4 |

## Appendix B. Correspondence with the Symbolic Model

The symbolic model of the keys and messages of the bus
([`models/keys/keys.spthy`](../../models/keys/keys.spthy)) names each signed or sealed
value by a label. The table gives the message kind for each label. Where the model has one label with
two forms, the format has two kinds (Section 2.3). The model calls the bootstrapping code an
invitation: its secret is `inv` and its number is labelled `'invitation'`. Fields that the model
keeps in a packet header or a tree leaf and that the format leaves to the key or to the signed group
state are listed in the last column.

| Model label | Format | Difference |
| --- | --- | --- |
| `'state'` | GroupState (0x01) | the format adds `max_session_lifetime`, `display_names_hash` and `line_count` |
| tree leaf `<e, H, D>` | GroupStateLine, ProvenLine | number and host are in the signed GroupState, not in the leaf; the line adds the permissions |
| `'closure'` | GroupClosureApproval (0x15) inside GroupClosure (0x04) | the number is implied by the kind; in the model the closure signature covers the records, here it covers them through their hash |
| `'update'` | OwnerKeyUpdateRecord (0x05) | |
| `'confirm'` | OwnerKeyUpdateConfirmation (0x06) | |
| `'cstate'` (entry) | CertifiedGroupState (0x07) | one signature over all group members, with the suspensions and the copied key evidence, instead of one per member |
| `'announcement'`, addressee nobody | SessionAnnouncement (0x08) | suite and group signed, not sent |
| `'announcement'`, addressee a session | AddressedSessionAnnouncement (0x09) | as above |
| evidence (two announcements) | CopiedKeyEvidence (0x0A) | carries the suite and group of each announcement |
| invitation `<fN, fH, fG>` | BootstrappingCode (0x0B), BootstrappingCodeNamedDevice (0x0C), BootstrappingCodeFromDevice (0x0D) | three kinds for the forms that occur |
| `'invitation'` (hash) | `code_number`, RefHash "CPB code number" | |
| `'newdevice'` | NewDeviceAnnouncement (0x0E) | |
| `'binder'` | `binder`, Section 10.3 | |
| `'bootstrapannouncement'`, from the host | BootstrapHostAnnouncement (0x0F) | |
| `'bootstrapannouncement'`, from the new device | BootstrapDeviceAnnouncement (0x10) | suite and group signed, not sent |
| application of the host | AdmissionRequest (0x11) | the model has no message for it |
| `'key'`, `'pair'`, `<'bootstrap', inv>` | KeyContext, Section 10.2 | |
| packet `'setup'` | setup (0x01) | sender, receiver and sessions are given by the key; no packet number |
| packet `'data'` | data (0x02) | sender, receiver and sessions are given by the key |
| packet `'statepacket'`, body `'cstate'` | certified_state (0x03) | no transfer or packet number |
| packet `'statepacket'`, body `'move'` | group_state_update (0x04) | also carries the new group state, its lines and display names |
| packet `'bootstrap'` | bootstrap (0x05) | |
| packet `'bootstrapack'` | bootstrap_ack (0x06) | |
| none | update_unavailable (0x07) | not in the model |
| none | FullGroupState (0x02), DisplayNames (0x03) | not in the model |
| none | OwnerRequest (0x13), HostResponse (0x14), OwnerRequestAuthorization (0x16), sealing of Section 11 | not in the model |
