<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Message Format

## Abstract

This document defines the bytes of every message of the Ciphered Private Bus (CPB), a bus on which
devices of a group exchange packets under keys of their own sessions: the session announcements, the
group state and the messages that the group owner approves, the certified group state, the messages
of bootstrapping, the exchange with the group owner's tool, and the packets. It defines two cipher
suites, the inputs of every key, hash and signature, the limits of every number, and the registries
of the numbers it assigns.

## Status of This Document

This document is part of specification version 1.0.0 of the Ciphered Private Bus
([GLOSSARY], Specification version). Its normative parts are Sections 1 to 17 and Appendix A;
Appendix B is informative.

## Contents

- 1\. Introduction
  - 1.1. Requirements Language
  - 1.2. Terminology
  - 1.3. Overview
- 2\. Presentation Language
  - 2.1. Byte Order
  - 2.2. Field Kinds
  - 2.3. What the Notation Does Not Have
  - 2.4. Named Numbers
- 3\. Message Framing
  - 3.1. Message Header
  - 3.2. Specification Version on the Wire
  - 3.3. Length and the Tail of a Later Minor Version
  - 3.4. Signatures
  - 3.5. Reading a Message
  - 3.6. Invariants
- 4\. Cipher Suites
  - 4.1. Values
  - 4.2. Lengths That a Cipher Suite Sets
  - 4.3. Suite 0x0001
  - 4.4. Suite 0x0002
  - 4.5. Use of the Algorithms
  - 4.6. Private-Use Suites
  - 4.7. Mandatory-to-Implement Cipher Suites
- 5\. Common Structures
- 6\. Group State Messages
  - 6.1. Group State
  - 6.2. Group State Lines and Inclusion Proofs
  - 6.3. Display Names
  - 6.4. Full Group State
  - 6.5. Owner Key Update
  - 6.6. Group Closure
  - 6.7. Certified Group State
- 7\. Session Messages
  - 7.1. Session Announcement
  - 7.2. Addressed Session Announcement
  - 7.3. Copied Key Evidence
  - 7.4. Host Line
- 8\. Bootstrapping Messages
  - 8.1. Bootstrapping Codes
  - 8.2. New Device Announcement
  - 8.3. Bootstrap Host Announcement
  - 8.4. Bootstrap Device Announcement
  - 8.5. Admission Request
- 9\. Packets
  - 9.1. Packet Framing
  - 9.2. Sequence Number and Nonce
  - 9.3. Key Pointer
  - 9.4. Packet Kinds
  - 9.5. Setup Packet and Data Packet
  - 9.6. Certified State Packet
  - 9.7. Group State Update Packet
  - 9.8. Update Unavailable Packet
  - 9.9. Bootstrap Packets
  - 9.10. Failed Authentication
  - 9.11. State Request Packet
  - 9.12. Packets Without a Number of Their Own
- 10\. Key Derivation
  - 10.1. Expand with a Label
  - 10.2. Packet Keys
  - 10.3. Binder
  - 10.4. References
- 11\. Exchange with the Group Owner's Tool
  - 11.1. Recipient Key
  - 11.2. HPKE Identifiers
  - 11.3. Owner Request
  - 11.4. Host Response
- 12\. Transport Requirements
- 13\. Limits
  - 13.1. Widths and Their Reasons
  - 13.2. Numbers That Do Not Wrap
  - 13.3. Owner Key Updates: Memory and the Build Parameter
  - 13.4. Sizes
- 14\. Extensibility
- 15\. Security Considerations
- 16\. Registries
  - 16.1. Message Kinds
  - 16.2. Packet Kinds
  - 16.3. Cipher Suites
  - 16.4. Application Protocols
  - 16.5. Labels
  - 16.6. Key Exchanges
  - 16.7. Specification Versions
- 17\. References
  - 17.1. Normative References
  - 17.2. Informative References
- Appendix A. Values (normative)
- Appendix B. Correspondence with the Symbolic Model (informative)

## 1. Introduction

This document defines the bytes of every message of the Ciphered Private Bus (CPB): the session
announcements, the group state and everything the group owner approves, the certified group state,
the messages of bootstrapping and the packets. It defines the two cipher suites of the bus, the
inputs of every key, hash and signature, and the limits of every number.

The document defines how a CPB logical device reads each message, and the rules that belong to a
message: whom it goes to, what a device checks before it takes it, and what a device does in answer.
When a device sends a message, and what the group does with it, is defined by the goals of the bus
[GOALS]. The document does not define how a transport carries a bus message (Section 12) or how an
application reads the payload.

On the wire this document is `major_version = 1`, `minor_version = 0`; the patch number is not
carried (Section 3.2).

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
as the Glossary [GLOSSARY] defines them. The structure `Group` (Section 5) names a group in one
epoch, by its owner key and epoch number; the word group keeps the meaning of the Glossary. This
document adds the following terms for parts of messages.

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
| host | group owner's tool | HostResponse with AdmissionRequest values (Sections 8.5, 11.4) | host signature on each AdmissionRequest; sealed with a key exported from the request |
| any device | other devices | SessionAnnouncement (Section 7.1) | device signature; in the clear |
| device | one session of a device it exchanges packets with (Section 7.2) | AddressedSessionAnnouncement | device signature; in the clear |
| anyone | any device | CopiedKeyEvidence (Section 7.3) | the device signatures of the two announcements; in the clear |
| anyone | any group member | GroupClosure (Section 6.6), HostLine (Section 7.4) | owner signature; in the clear |
| host | group member | certified_state, group_state_update and update_unavailable packets (Sections 9.6-9.8) | sealed with the key of the pair of sessions |
| group member | host | state_request packet (Section 9.11) | sealed with the key of the pair of sessions |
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
   integer of 1, 2, 3, 4 or 8 bytes ([RFC8446], Section 3.3). A field whose values have names is
   an enumeration, written with its width: `enum : uint8 { a(1), b(2) } T;` is one byte. TLS gives
   the width by an unnamed largest value, `(255)` ([RFC8446], Section 3.5); here the width is
   written as a type, so that no number in the notation stands without a name. The two ends of a
   range of values are named `<range>_first` and `<range>_last`, such as `private_use_first` and
   `private_use_last`.
2. **Byte string of a fixed length.** `opaque name[n];` is exactly `n` bytes, with no length on the
   wire ([RFC8446], Section 3.4). `n` is either a number or a length that the cipher suite sets
   (Section 4). `opaque name[...];` is a byte string whose length the enclosing value gives: as the
   last field, it runs to the end of the message, of the signed input or of the plaintext that holds
   it; where it holds a whole message (Section 3.1), it ends where that message's `length` says,
   and may stand before other fields (Section 7.3).
3. **List.** `T name<floor..ceiling>;` is a length followed by that many bytes of elements of type
   `T`. The length counts bytes, not elements, and is a number just wide enough to hold `ceiling`
   ([RFC8446], Section 3.4); `ceiling` is either the largest value of a width, written `2^k-1`, or
   a named number (Section 2.4): `<1..2^8-1>` has a 1-byte length, `<0..2^16-1>` 2 bytes,
   `<0..2^24-1>` 3 bytes, `<0..2^32-1>` 4 bytes. Each list also has a named maximum, a number of
   elements or of bytes, given in a comment beside it or in the list table of Section 13.1. A list
   whose length is not a whole number of elements, is below its floor, or exceeds its ceiling or its
   maximum, is malformed.
4. **Structure.** `struct { ... } T;` is its fields, in the order written, with nothing between
   them ([RFC8446], Section 3.6).

A field of a structure may itself be a whole message, with its own header (Section 3.1). Such a field
is typed by the kind in its header, and the comment beside it names the kinds it may hold; this is
the only place where one field holds more than one structure, and the header, which every message
has, takes the place of the tag of a variant.

### 2.3. What the Notation Does Not Have

There are no optional fields, no variants ([RFC8446], Section 3.8), no numbers of variable width
([RFC9420], Section 2.1.2), no lists of extensions inside messages ([RFC8446], Section 4.2;
[RFC9420], Section 13.4) and no reserved fields ([RFC9170], Section 3). Where the content of a
message can take two forms, the two forms are two message kinds. A field that could take only one
value is left out and implied by the kind, except a field that states the kind itself: the `kind` of
a packet header (Section 9.1) and the `code_kind` of a new device announcement's signed content
(Section 8.2).

### 2.4. Named Numbers

A number that means something is written by its name, in the structures and in the rules; its
value is given once, in the table below. The lengths that a cipher suite sets are named in
Section 4.2; the numbers in this table are the same in every cipher suite.

| Name | Value | Meaning |
| --- | --- | --- |
| `Nsalt` | 32 | length in bytes of the salt of the display names (Section 6.3) |
| `Ncode` | 32 | length in bytes of the secret of a bootstrapping code (Section 8.1) |
| `Nkp` | 8 | length in bytes of a key pointer (Section 9.3) |
| `max_members` | 65 535 | the most lines of a group state, and so the most group members (Section 13.1) |
| `max_epoch` | 65 535 | the greatest epoch number (Section 13.2) |
| `closure_state_number` | 2^32 - 1 | the group state number of a group closure (Section 5) |
| `max_line_list_entries` | 4096 | the most line indexes in the `list` form of a line set (Section 5) |
| `max_path_hashes` | 16 | the most hashes in the path of an inclusion proof (Section 6.2) |
| `max_display_name_length` | 255 | the longest display name, in bytes (Section 5) |
| `max_payload_length` | 1024 | the longest payload of a data packet, in bytes (Section 9.5) |
| `default_kept_owner_key_updates` | 255 | the default of the build parameter of Section 13.3 |

## 3. Message Framing

### 3.1. Message Header

Every message except a packet begins with this header.

```
enum : uint8 {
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
    host_line(0x17)
} MessageKind;

struct {
    uint8 major_version;
    uint8 minor_version;
    MessageKind kind;
    uint32 length;
} MessageHeader;
```

`length` is the number of bytes of the message after the `length` field. A packet has no `length`
(Section 9.1). The value 0 of `MessageKind` is reserved.

The header follows [RFC9420], Section 6, where every MLSMessage begins with the protocol version and
the wire format, and D-Bus, whose header holds the message type and the major protocol version in
its first four bytes, after the byte-order flag and before the flags [DBUS]. The length follows
[RFC8446], Section 4 (`uint24 length; /* remaining bytes in message */`) and counts the bytes after
it; a USB descriptor also begins with its length, which there counts the whole descriptor ([USB2],
Section 9.5, "Each descriptor begins with a byte-wide field that contains the total number of bytes
in the descriptor"). It is 4 bytes, not 3 as in TLS, because a full
group state in suite 0x0002 with 65 535 group members carries more than 85 MB of device keys alone
(65 535 × 1312 bytes), above the 16 777 215 bytes of a 3-byte length.

### 3.2. Specification Version on the Wire

The specification version is three numbers ([GLOSSARY]). The message carries the major and minor
versions, one byte each; the patch number does not change any byte and is not carried. [USB2],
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
  signature over the whole signed part, tail included. [USB2], Section 9.5, does the same with a
  descriptor longer than defined ("the extra bytes are ignored by the host"); X.509 does the same with
  a non-critical extension ([RFC5280], Section 4.2).
- If the message's `minor_version` is equal to or less than the receiver's, the receiver knows every
  field, and a message with bytes beyond them is malformed.

The signature is the last field of a signed message and its length is set by the cipher suite, so
the receiver finds it from `length` without reading the tail. Packets, OwnerRequest and HostResponse
have no tail: their last field runs to the end of the message, so a tail could not be told from it
(Sections 9.1 and 11.3).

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
carries them, the same values again; for a session announcement and an addressed session
announcement, which carry only the epoch, the cipher suite and the Group of that epoch, which the
signer and the verifier both hold (Section 7.1); for a bootstrap device announcement and an owner
request authorization, which carry neither, the values the signer and the verifier both hold. The one exception is the new device announcement, which signs another content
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

A CPB logical device MUST discard, without further processing, a message that:

- has a `major_version` other than its own, or a `kind` it does not know;
- names a cipher suite that the device does not implement (Section 4.7);
- has a `length` that does not match the bytes the transport delivered (Section 12) or, for a message
  inside another message, runs past the end of the enclosing field;
- has a list that is malformed (Section 2.2), a number outside the values its field allows, or bytes
  beyond its last field when its `minor_version` is not greater than the receiver's (Section 3.3);
- has a signature that does not verify, or an encapsulation that `Decap` rejects (Section 4.5).

Every value of a `uint16` application protocol number is allowed: the bus does not interpret it
(Section 5).

The bus has no error messages: a device that discards a message sends nothing in answer, and the
sender learns of the discard only through its application, if at all ([GOALS], Outside the Bus).

### 3.6. Invariants

Every major version of the specification keeps the following, so that a device can apply
Section 3.5 to a message of a major version it does not know, as TLS keeps its protocol invariants
([RFC8446], Section 9.3):

- Every bus message, a packet included, begins with `major_version` (1 byte), `minor_version`
  (1 byte) and `kind` (1 byte), in this order.
- A CPB logical device MUST discard a message whose `major_version` differs from its own after
  reading these three bytes, and sends nothing in answer.

## 4. Cipher Suites

### 4.1. Values

```
enum : uint16 {
    cpb_p256_chacha20poly1305_sha256(0x0001),
    cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256(0x0002),
    private_use_first(0xF000),
    private_use_last(0xFFFF)
} CipherSuite;
```

A cipher suite is one number that sets every algorithm of the group: the signature of a device, the
signature of the group owner, the key encapsulation mechanism of the session key pairs, the
authenticated encryption of packets, the hash and the key derivation function. A group uses one
cipher suite ([GOALS], goal 1); there is no negotiation. The width and the private range are those of
[RFC9420], Section 17.1 ("uint16 CipherSuite", "0xF000 - 0xFFFF | Reserved for Private Use"). The
value 0x0000 is reserved, and the values from 0x0003 to 0xEFFF are unassigned (Section 16.3).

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
| Nr | response nonce, max(Nn, Nk) | 32 | 32 |
| Nfail | blocks of failed packets allowed under one key (a count, not a length) | 2^46 | 2^46 |

All lengths are in bytes. Sources: Section 4.3 and Section 4.4. Nfail is the limit of Section 9.10.

### 4.3. Suite 0x0001

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature, owner signature | ECDSA over P-256 with SHA-256 [FIPS186-5] | public key: uncompressed point, 65; signature: r and s concatenated, 32 + 32 = 64 |
| Key encapsulation | DHKEM(P-256, HKDF-SHA256) [RFC9180], Section 4.1, KEM 0x0010 | public key 65, encapsulation 65, shared secret 32 ([RFC9180], Section 7.1, Table 2) |
| Authenticated encryption | ChaCha20-Poly1305 [RFC8439], Section 2.8 | key 32, nonce 12, tag 16; Nfail 2^46 (Section 9.10) |
| Hash | SHA-256 [FIPS180-4] | 32 |
| Key derivation | HKDF with SHA-256 [RFC5869] | |

The public key is written as an uncompressed point, as [RFC9180], Section 7.1.1, writes the public
key of DHKEM(P-256): one encoding of a point for the signature and the key encapsulation. The
signature is the pair (r, s), each as a 32-byte big-endian number, as in [RFC9053], Section 2.1
("Signature = I2OSP(R, n) | I2OSP(S, n)"), and not in DER as in [RFC8446], Section 4.2.3: DER gives a
length from 8 to 72 bytes, and a field whose length the cipher suite sets has one length
(Section 2.2).

This suite does not protect against an attacker with a quantum computer, including one who records
packets now and reads them later.

### 4.4. Suite 0x0002

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature | ML-DSA-44 [FIPS204] | public key 1312, signature 2420 ([FIPS204], Section 4, Table 2) |
| Owner signature | SLH-DSA-SHA2-192s [FIPS205] | public key 48, signature 16 224 ([FIPS205], Section 11, Table 2) |
| Key encapsulation | X-Wing [XWING], ML-KEM-768 with X25519 | public key 1216, encapsulation 1120, shared secret 32 ([XWING], Section 5.1) |
| Authenticated encryption | ChaCha20-Poly1305 [RFC8439], Section 2.8 | key 32, nonce 12, tag 16; Nfail 2^46 (Section 9.10) |
| Hash | SHA-256 [FIPS180-4] | 32 |
| Key derivation | HKDF with SHA-256 [RFC5869] | |

ML-DSA and SLH-DSA are used in their pure form with an empty context string ([FIPS204], Section 5.2;
[FIPS205], Section 10.2): the message they sign is `SignatureContent` itself, with no hash of it
taken first, as ECDSA in suite 0x0001 signs `SignatureContent` with the hashing that ECDSA defines.

### 4.5. Use of the Algorithms

- **Sign and verify.** `Sign(private_key, SignatureContent)` and
  `Verify(public_key, SignatureContent, signature)` of the signature algorithm the suite gives for the
  signer: the device signature for a device, the owner signature for the group owner.
- **Encapsulate and decapsulate.** `Encap(public_key)` returns a shared secret of Nss bytes and an
  encapsulation of Nenc bytes; `Decap(encapsulation, private_key)` returns the shared secret or
  fails, as DHKEM fails on an encapsulation that is not a valid point ([RFC9180], Section 7.1.4). A
  message whose encapsulation `Decap` rejects is discarded (Section 3.5).
- **Seal and open.** `AEAD-Seal(key, nonce, associated_data, plaintext)` returns the ciphertext with
  the tag at its end; `AEAD-Open` returns the plaintext or fails.
- **Hash.** `Hash(bytes)` returns Nh bytes.
- **Key derivation.** `HKDF-Extract` and `HKDF-Expand` with the hash of the suite ([RFC5869],
  Sections 2.2 and 2.3); `HMAC` with the same hash [RFC2104].

### 4.6. Private-Use Suites

A cipher suite in the range 0xF000-0xFFFF is defined by whoever uses it. It MUST give every value
of Section 4.2 as a fixed number, Nfail included. A field whose length the cipher suite sets has one
length, so an algorithm whose keys or signatures vary in length cannot be used unless it is padded to
a fixed length by the suite's own rule. Its lengths MUST keep every message within its fields: a
KeyContext (Section 10.2), of 13 + Nko + 4 × Nh bytes, MUST fit the 2-byte length of a context
(Section 10.1), and a GroupClosure with 65 535 owner key updates, each of 26 + 4 × Nko + 2 × Nso
bytes, MUST fit the 4-byte length of a message (Section 3.1). It MUST give a hash, an HKDF over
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
    LineIndex list<0..2^16-1>;      /* at most max_line_list_entries entries */
    opaque bitmap<0..2^16-1>;       /* empty or ceil(line_count / 8) bytes */
} LineSet;

opaque DisplayName<1..max_display_name_length>;   /* UTF-8 */

enum : uint16 {
    private_use_first(0xF000),
    private_use_last(0xFFFF)
} ApplicationProtocol;             /* Section 16.4 */

opaque TreeHash[Nh];               /* a node of the tree of lines, Section 6.2 */
```

- **Group.** The structure `Group` names a group in one epoch: the owner key of that epoch and the
  number of the epoch. Epochs are numbered from zero ([GLOSSARY], Epoch). Everything the group owner
  approves names the group and epoch it is made in.
- **Group state number.** A group state is ordered by the pair (epoch, `group_state_number`),
  epoch first. `group_state_number` is a `uint32` within the epoch; the value `closure_state_number`
  belongs to the group closure, which is the greatest group state of its epoch, and no other group state uses it.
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
  Since `b` is at most 8192, `list` holds at most `max_line_list_entries` indexes. Roaring bitmaps choose between a
  sorted array of 16-bit integers and a bitmap by the same threshold of 4096 per 2^16 values
  [ROARING]. The two fields take the place of a form tag, which the notation does not have
  (Section 2.3).
- **Display name.** UTF-8 [RFC3629], 1 to `max_display_name_length` bytes. The bus neither checks nor interprets it
  ([GLOSSARY], Display name).
- **Application protocol.** The number that tells the application how to read the payload of a
  transfer. The bus does not interpret it ([GOALS], goal 3) and takes every value. Values
  0xF000-0xFFFF are for private use within a group; other values are assigned as Section 16.4 says;
  0x0000 is reserved. This document assigns none.

## 6. Group State Messages

### 6.1. Group State

Made and signed by the group owner with the owner key of the epoch it names.

```
struct {
    MessageHeader header;               /* kind = group_state */
    CipherSuite cipher_suite;
    Group group;
    uint32 group_state_number;          /* below closure_state_number */
    LineIndex host;
    uint32 max_session_lifetime;        /* seconds */
    opaque display_names_hash[Nh];
    uint16 line_count;                  /* 1 .. max_members */
    opaque root[Nh];
    opaque owner_signature[Nso];
} GroupState;
```

- `host` is the line index of the host; it is less than `line_count`.
- `max_session_lifetime` is the longest session lifetime in the group ([GOALS], goal 8), in seconds.
- `display_names_hash` is `RefHash("CPB display names", display_names)` over the whole
  DisplayNames message of this group state (Sections 6.3 and 10.4).
- `line_count` is the number of lines, the tree size that an inclusion proof needs
  ([RFC9162], Section 2.1.3.2).
- `root` is the root of the tree of lines (Section 6.2).

Two group states with the same group and `group_state_number` are the same group state if their
`to_be_signed` bytes are equal; a device that keeps only a hash keeps
`RefHash("CPB group state", to_be_signed)`.

An alternate group state that the group owner approves in advance ([GOALS], goal 10; Group Life Cycle,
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
    TreeHash path<0..2^16-1>;           /* at most max_path_hashes */
} InclusionProof;

struct {
    GroupStateLine line;
    InclusionProof proof;
} ProvenLine;
```

- `member_key` is the public key of the group member. No two lines of a group state have the same
  `member_key`: the group owner's tool does not approve such a group state, and a device discards a
  FullGroupState or a group state update packet in which two lines have the same key.
- `permissions` is the set of line indexes of the receivers to which this group member may send
  transfers (Section 5); it does not contain the member's own index. The host sends to every group
  member without an entry ([GLOSSARY], Permission).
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
    opaque salt[Nsalt];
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
    GroupStateLine lines<0..2^32-1>;    /* line_count lines, in order of line index;
                                           at most max_members */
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
  of the specification it MUST equal `cipher_suite`, and a device MUST NOT take an owner key update
  that names another suite.
- In the confirmation, `cipher_suite` is the suite with which the new owner key signs,
  `group.epoch` is `previous_group.epoch + 1`, and `previous_group` is written with the lengths of
  the suite of the record.
- An OwnerKeyUpdate is a link: a device in epoch w that holds a valid one moves into epoch w + 1. A
  list of OwnerKeyUpdate values is in order of epoch, each confirmation's `group` equal to the next
  record's `group`.
- An owner key update changes neither the host, nor the group members, nor the permissions
  ([GOALS], Group Life Cycle, step 8). The first group state of epoch w + 1 therefore has the same
  `host`, `line_count` and `root` as the group state of epoch w it follows, and a device takes it
  only if they are equal.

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
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from epoch 0, at most max_epoch */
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
  it has reached `approval.group`. Until then the owner keys and epochs it reaches while reading the
  list are candidates, held beside its current owner key and epoch; if the check fails, it drops
  them and keeps its current ones (Section 13.3).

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
    CopiedKeyEvidence copied_keys<0..2^32-1>;   /* at most max_members */
    opaque host_signature[Nsd];
} CertifiedGroupState;
```

- `group_state_number` names the group state the host certifies, and `host` is the host's line index
  in that group state.
- `host_number` grows with each certified group state of the same group state; a group member does
  not accept the same group state with a lower host number than that of the last one it accepted
  ([GOALS], goal 9).
- `suspended` is the set of line indexes of group members whose outgoing transfers are suspended
  (Section 5). The host suspends only other group members ([GOALS], goal 9): a CertifiedGroupState
  whose `suspended` holds `host` is malformed.
- `copied_keys` carries the copied key evidence the host holds about group members of this group
  state ([GOALS], goal 8), at most one for each group member, which the host chooses, in order of the
  line index of the device it names. A group member checks each one itself (Section 7.3).

## 7. Session Messages

### 7.1. Session Announcement

Made by a device at the start of each session; signed with its device key. Sent in the clear
([GOALS], Outside the Bus).

```
struct {
    MessageHeader header;               /* kind = session_announcement */
    uint16 epoch;                       /* of the Group it is signed over */
    KeyRef device;
    opaque session_key[Nks];
    uint32 boot_count;
    opaque device_signature[Nsd];
} SessionAnnouncement;
```

The cipher suite and the owner key are not on the wire; the epoch is. All three are in the signed
`SignatureContent` (Section 3.4). A device signs its announcement over the Group of the epoch it
holds and writes that epoch in `epoch`. The receiver checks the signature over exactly one Group, the
one of `epoch`, and discards the announcement if it keeps no Group of that epoch; a group member
keeps only the Group of the epoch it holds. The epoch in the clear lets the receiver choose the
Group without trying each one, as the epoch in a DTLS 1.3 record lets the receiver choose the keys:
"the epoch determines the keys" and "the epoch bits unambiguously indicate the correct key to use"
([RFC9147], Section 4.2.2). Since `epoch` is also in the Group under the signature, a changed
`epoch` makes the signature fail. The receiver finds the key of `device` in the group state lines it
holds, or, for the host of a group state whose host line it does not hold, in a HostLine
(Section 7.4).

The host also serves group members of earlier epochs: it keeps the Group of every epoch in which it
has been the host (Section 13.3), and checks the announcement of a group member over the Group of
its `epoch`. For that group member, the host's SessionAnnouncement is the same bytes, with that
epoch, signed over that Group, and the host's addressed session announcement to it and the key of
the pair (Section 10.2) use that Group. The host brings the group member to its current epoch if it
holds the owner key updates from that epoch on (Section 9.7), and otherwise sends it an update
unavailable packet (Section 9.8).

### 7.2. Addressed Session Announcement

Made once by a device in answer to a session announcement of a device it exchanges packets with; it
addresses one session of that device. Two devices exchange packets, and so make addressed session
announcements to each other, if, in the group state they hold:

- a permission links them in either direction;
- one of them is the host of that group state: the host sends state packets to every group member
  (Sections 9.6-9.8); or
- one of them is a new device that the other, the host, has bootstrapped (Section 9.9), with the
  group state of the bootstrap packet, until the new device holds a group state that names it.

```
struct {
    MessageHeader header;               /* kind = addressed_session_announcement */
    uint16 epoch;                       /* of the Group it is signed over */
    KeyRef device;
    opaque session_key[Nks];
    uint32 boot_count;
    KeyRef addressee;
    SessionRef addressee_session;
    opaque encapsulation[Nenc];         /* Encap(addressee's session public key) */
    opaque device_signature[Nsd];
} AddressedSessionAnnouncement;
```

A device MUST NOT take an addressed session announcement addressed to another session, except as
Section 7.3 says for an announcement signed with its own device key. The two kinds take the place of
one announcement with an optional addressee (Section 2.3).

### 7.3. Copied Key Evidence

Made by whoever holds two session announcements of one device ([GOALS], goal 8). It has no signature
of its own: the two announcements carry theirs, and who brings the evidence does not matter. It
travels as a message of its own and inside a CertifiedGroupState (Section 6.7).

```
struct {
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

- Each `AnnouncedSession` carries the group in which that announcement was signed, because the
  announcement carries only its epoch, not the owner key (Section 7.1); `announcement` is read by its own header and
  `length`. Both announcements are of the cipher suite `cipher_suite`: a device key belongs to one
  cipher suite, and each SignatureContent takes that suite.
- The evidence is valid if both announcements name `RefHash("CPB key reference", device_key)` as
  `device`, each has the `epoch` of the `group` beside it, have the same `boot_count`, have different `session_key` values, and both signatures
  verify with `device_key` over their own `SignatureContent`. The groups of the two announcements may
  differ, for example in epoch: a device has its own key in each group, so two announcements under one
  key are evidence whichever epochs they name.

A group member that receives a session announcement of a device with a lower `boot_count` than an
announcement of that device it already holds MUST send the announcement it holds, as it is, to that
device ([GOALS], goal 8), unless it holds valid copied key evidence about that device, in which case
it sends the device nothing: the announcement keeps the device's own signature, and nothing new is
signed. A device that receives a SessionAnnouncement or AddressedSessionAnnouncement whose signature
verifies with its own device key and whose `boot_count` is above its own MUST raise its boot count in
nonvolatile memory to that value and announce a session with it. The two announcements with that boot count
are then the evidence of this section. The device acts as a monitor of Certificate Transparency
does, which watches the log "for correct behavior, for certificates of interest, or for both"
([RFC9162], Section 8.2), with its own key as the entry of interest.

### 7.4. Host Line

Tells a group member the line of the host of a group state, where the member does not hold that
line. After the former host is lost, the host of a later group state can be a group member whose line
the receiver never got ([GOALS], goal 10), and the receiver needs that line to check the host's
session announcements before the host can send it anything (Section 7.1).

```
struct {
    MessageHeader header;               /* kind = host_line */
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from the receiver's epoch on;
                                                      at most max_epoch */
    GroupState group_state;
    ProvenLine host_line;
} HostLine;
```

The group state can be of a later epoch than the one the receiver holds. `owner_key_updates` then
holds every owner key update from the receiver's epoch to the epoch of `group_state`, in order, as
in a group state update packet (Section 9.7); it is empty when both are of one epoch. The host makes
a HostLine only for a receiver whose epoch is not older than the oldest owner key update it holds
(Section 13.3); a receiver of an earlier epoch gets an update unavailable packet instead
(Section 9.8).

The message has no signature of its own: every record, confirmation and group state in it carries
the owner signature, so anyone may deliver it, as a group closure. The receiver checks it in this
order, and discards the whole message at the first check that fails:

1. It reads `owner_key_updates` one link at a time (Section 13.3). The `group` of the first record
   is the Group it holds. Each record verifies with the owner key of its own epoch: the first with
   the owner key the receiver holds, each later one with the new owner key of the link before it.
   Each confirmation verifies with the new owner key of its record.
2. The owner signature of `group_state` verifies over the Group reached by the last link, or over
   the Group the receiver holds if the list is empty.
3. `host_line.proof.line_index` equals `group_state.host`, and the inclusion proof leads to
   `group_state.root` (Section 6.2).

The receiver then takes the line of the host only. It does not move to the epoch it reached: it
keeps that Group and owner key only to check this message, and takes them only from a group state
update packet of that host (Sections 9.7 and 13.3). It checks the session announcements of that
host with `host_line.line.member_key` and exchanges addressed session announcements with it
(Section 7.2), and takes the group state itself only from a group state update packet of that host.
With `default_kept_owner_key_updates` owner key updates, the default number the host keeps, a
HostLine is at most 114 574 bytes in suite 0x0001 and 8 356 224 bytes in suite 0x0002.

## 8. Bootstrapping Messages

### 8.1. Bootstrapping Codes

A bootstrapping code reaches the other side outside the bus ([GOALS], System Components). It is not
signed. The three kinds give the three forms a bootstrapping code can take; a code issued by the host
names its group and itself, and may name the new device; a code issued by the new device names only the
new device.

```
struct {
    MessageHeader header;               /* kind = bootstrapping_code */
    opaque code_secret[Ncode];
    CipherSuite cipher_suite;
    Group group;
    KeyRef host;
} BootstrappingCode;

struct {
    MessageHeader header;               /* kind = bootstrapping_code_named_device */
    opaque code_secret[Ncode];
    CipherSuite cipher_suite;
    Group group;
    KeyRef host;
    KeyRef new_device;
} BootstrappingCodeNamedDevice;

struct {
    MessageHeader header;               /* kind = bootstrapping_code_from_device */
    opaque code_secret[Ncode];
    KeyRef new_device;
} BootstrappingCodeFromDevice;
```

`code_secret` is 32 random bytes. The bootstrapping code carries no expiry time: the host keeps the
code and its time limit and closes it when the limit passes or when bootstrapping succeeds.

### 8.2. New Device Announcement

The first message of bootstrapping, from the new device. The host MUST answer only if `binder` is
right (Section 10.3) and, for a code that names the new device, `RefHash("CPB key reference",
device_key)` equals the code's `new_device`.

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
  of `device_key`, `session_key`, `code_number`, `binder` and `device_signature` are those of the
  cipher suite the code names or, for a code issued by the new device, of the suite of the new
  device's own key.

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

The new device takes the answer only if `code_number` is that of its code, `addressee` and
`addressee_session` name it and its session, and, for a code issued by the host,
`RefHash("CPB key reference", device_key)` equals the code's `host`.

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
the group owner can approve a group state naming it ([GOALS], goal 2; Group Life Cycle, step 3). The
host holds the admission request until the tool asks, and sends it inside a HostResponse
(Section 11.4). How many admission requests a host holds is a build parameter of the implementation,
at most `max_members`; a host that holds that many answers no new device announcement until the tool has
taken them.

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

Every packet is sealed with the key of one direction between two sessions (Section 10.2). Its header is
in the clear; its content is sealed.

```
struct {
    uint8 major_version;
    uint8 minor_version;
    MessageKind kind;                   /* packet */
    opaque key_pointer[Nkp];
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

The whole header is in the clear and is the associated data; only the content is sealed. The key
pointer and the sequence number take the places of the Security Parameters Index and the sequence
number of IPsec ESP, which are in the clear ([RFC4303], Sections 2.1 and 2.2).

### 9.2. Sequence Number and Nonce

`sequence_number` is 0 for the first packet sealed with a key and grows by 1 with each packet sealed
with that key; a sender MUST NOT seal two packets with the same key and sequence number. The nonce is
the sequence number in network byte order, padded on the left with zeros to Nn bytes and XORed with
the IV of the key (Section 10.2), as in [RFC8446], Section 5.3. The receiver uses the sequence number
to build the nonce, and to take at most once a packet whose content has no number of its own
(Section 9.12); otherwise acceptance goes by the numbers inside the packet.
A sender that would need a sequence number above 2^64 - 1 begins a new session.

### 9.3. Key Pointer

`key_pointer` is derived from the key schedule of the direction (Section 10.2) by both sides, so
nothing more is announced. The receiver looks the pointer up among the keys of its sessions. Two keys
may share a pointer by chance; the receiver then tries each, and a wrong key fails to open the packet.
A receiver holds a key for each session it exchanges packets with and for each bootstrapping exchange
in progress. For k keys the expected number of pairs of 8-byte pointers that coincide is about
k^2 / 2 / 2^64: for k = 65 535, about 1.2 × 10^-10; with 4 bytes it would be about 0.5.

### 9.4. Packet Kinds

The content of a packet begins with its kind.

```
enum : uint8 {
    setup(0x01),
    data(0x02),
    certified_state(0x03),
    group_state_update(0x04),
    bootstrap(0x05),
    bootstrap_ack(0x06),
    update_unavailable(0x07),
    state_request(0x08)
} PacketKind;
```

| Kind | From | To | Key |
| --- | --- | --- | --- |
| setup, data | sender | receiver | pair exchange |
| certified_state, group_state_update | host | group member | pair exchange |
| bootstrap | host | new device | bootstrapping exchange |
| bootstrap_ack | new device | host | bootstrapping exchange |
| update_unavailable | host | group member | pair exchange |
| state_request | group member | host | pair exchange |

A receiver MUST discard a packet whose kind does not belong to the exchange of its key or to the
direction of the key. The value 0 is reserved.

### 9.5. Setup Packet and Data Packet

```
struct {
    PacketKind packet_kind;             /* setup */
    uint32 group_state_number;
    uint32 transfer_number;
    uint32 max_transfer_length;         /* 1 .. 2^32-1 data packets */
    ApplicationProtocol application_protocol;
} SetupPacketContent;

struct {
    PacketKind packet_kind;             /* data */
    uint32 group_state_number;
    uint32 transfer_number;
    uint32 packet_number;               /* 1 .. max_transfer_length */
    uint8 end_of_transfer;              /* 0 or 1 */
    opaque payload[...];                /* 0 .. max_payload_length bytes, to the end of the
                                           plaintext */
} DataPacketContent;
```

- `group_state_number` is the number of the group state under which the sender made the packet; the
  epoch is that of the key.
- `transfer_number` is at least 1 and greater than every transfer number the sender used before in
  the same session and group state; the receiver does not accept a transfer at or below its threshold
  ([GOALS], goal 4).
- `max_transfer_length` is the largest number of data packets of the transfer; the setup packet is
  not counted.
- The setup packet is packet 0 of its transfer and is never the last one; these values are implied by
  its kind. It carries no payload.
- `end_of_transfer` is 1 on the last packet of a transfer; any value other than 0 or 1 makes the packet
  malformed.
- `payload` is what remains of the plaintext: at most `max_payload_length` bytes in every group
  (Section 13.1).
- The receiver does not tell the sender its own limit for a transfer ([GOALS], goal 4), and the bus does not
  tell the sender that a packet beyond it was not accepted.

A setup packet is 19 + 15 + 16 = 50 bytes. A data packet is 19 + 14 + 16 = 49 bytes plus the
payload, at most 1073 bytes.

### 9.6. Certified State Packet

```
struct {
    PacketKind packet_kind;             /* certified_state */
    CertifiedGroupState certified_group_state;
} CertifiedStatePacketContent;
```

Sent by the host to one session of a group member: in answer to its session announcement, once the
two have exchanged addressed session announcements, and whenever the host certifies its group state
again. It carries the host's latest certified group state; the host does not know which group state
the receiver holds, and the packet does not say. The host sends it only to a session of an epoch
from which on it holds every owner key update (Section 13.3), so that it can answer the state request
that may follow; to a session of an earlier epoch it sends an update unavailable packet instead
(Section 9.8).

- If the receiver holds the group state that `certified_group_state` names, it takes the certified
  group state if its `host_number` is above that of the last one it took for that group state
  ([GOALS], goal 9).
- If `certified_group_state` names a later group state or a later epoch than the receiver holds, the
  receiver asks the host for it with a state request packet (Section 9.11).
- Otherwise the receiver keeps what it holds.

A group member takes a certified group state only from a certified state packet or a group state
update packet, made for its own session by a session of the host of the group state that the
certified group state names.

### 9.7. Group State Update Packet

Sent by the host to one session of a group member in answer to its state request packet
(Section 9.11), when the member holds an earlier group state or an earlier epoch than the host.

```
struct {
    PacketKind packet_kind;             /* group_state_update */
    uint32 group_state_number;          /* of the group state the receiver holds */
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from the receiver's epoch on;
                                                      at most max_epoch */
    GroupState group_state;
    ProvenLine lines<0..2^32-1>;        /* in order of line index; at most max_members */
    DisplayNames display_names;
    CertifiedGroupState certified_group_state;
} GroupStateUpdatePacketContent;
```

- `owner_key_updates` holds every owner key update from the receiver's epoch to the epoch of
  `group_state`, in order; it is empty within one epoch. The receiver reads it one link at a time
  (Section 13.3). A host that no longer holds the updates from the receiver's epoch sends an
  update unavailable packet instead (Section 9.8).
- `group_state_number` is the number the receiver named in its state request.
- `lines` holds, with their inclusion proofs, the receiver's own line, the host's line, and the line of
  every group member that a permission links to the receiver in either direction: the lines that the
  receiver's own steps read. They are in order of line index, each once.
- The receiver takes `display_names` only if `RefHash("CPB display names", display_names)` equals
  `display_names_hash` of `group_state` (Section 6.3); otherwise it discards the packet.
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
the owner key updates from that epoch on (Section 13.3). The host sends it in a pair exchange under
the Group of the group member's epoch, which it keeps after it has dropped the owner key updates of
that epoch (Sections 7.1 and 13.3). It has no other content: the kind alone tells the receiver that
the host cannot bring it to the current epoch. The packet is 19 + 1 + 16 = 36 bytes. A group member
takes it only from a session of the host of the group state it holds, under the key of a pair whose
Group is the Group it holds, and discards it under the key of any other session.

A group member that takes an update unavailable packet MUST record in nonvolatile memory that it took
it, report this to the application and take no further step of the bus in that group, also after a
restart: it announces no session, sends and takes no packet and takes no group state, group closure,
HostLine or copied key evidence there. It returns to the group only by bootstrapping again with a
new device key (Section 13.3).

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
the host's line. The new device takes it only if the owner signature of `group_state` verifies over
the Group of the bootstrapping code or of the bootstrap host announcement,
`host_line_proof.line_index` equals `group_state.host`, `host_line.member_key` equals `device_key` of
the bootstrap host announcement, and the proof leads to `group_state.root`. It then answers with the
bootstrap acknowledgement, which carries only the display name it proposes. Nothing else is taken
under the key of a bootstrapping exchange. After the acknowledgement, the host and the new device
exchange addressed session announcements as Section 7.2 says, and the host sends the new device its
first group state that names it in a group state update packet, as to any group member.

### 9.10. Failed Authentication

A receiver MUST count, for each key, the packets that fail `AEAD-Open` under it, each weighted by its
length: a failed packet adds L + 1, where L is the number of 16-byte blocks of its associated data and
of its plaintext, each rounded up (2 + ceil((length of `sealed` - Nt) / 16) for a packet). A packet
whose key pointer matches several keys and opens under none counts against each of them. When the
count for a key reaches Nfail of the cipher suite, the receiver MUST drop the key, take no further
packet under it and report this to the application; it waits for a new session of the sender, which
brings a new key.

This is the rule of DTLS 1.3, which ignores packets that fail authentication instead of closing the
connection and so has to limit forgery attempts: "Implementations MUST count the number of received
packets that fail authentication with each key" ([RFC9147], Section 4.5.3). DTLS counts packets,
because its records are at most 2^14 bytes; a CPB packet that carries a group state can be far
longer, so the count is in blocks. For ChaCha20-Poly1305 the chance that one of v forgeries of L
blocks succeeds is at most v × (L + 1) / 2^103 ([AEAD-LIMITS], Section 6.3.2), so a count of
2^46 = 2^-57 × 2^103 keeps it at or below 2^-57, the target of [RFC9001], Appendix B. A data packet
of the largest payload adds 68, so a key takes more than 2^39 failed data packets before it is
dropped. The same section gives no limit on the packets sealed under one key ("CA <= 0",
[AEAD-LIMITS], Section 6.3.1).

### 9.11. State Request Packet

```
struct {
    PacketKind packet_kind;             /* state_request */
    uint32 group_state_number;          /* of the group state the sender holds */
} StateRequestPacketContent;
```

Sent by a group member to one session of the host when a certified state packet names a later group
state or a later epoch than the member holds (Section 9.6). `group_state_number` is the number of the
group state the member holds; its epoch is that of the key (Section 10.2). The host answers with a
group state update packet from that group state to its own (Section 9.7), or with an update
unavailable packet (Section 9.8). The number is sealed: a network observer does not learn which
group state a member holds. A state request packet is 19 + 5 + 16 = 40 bytes.

### 9.12. Packets Without a Number of Their Own

The content of an update unavailable packet, a bootstrap acknowledgement and a state request
packet holds no number that tells one such packet from another, and the transport may duplicate
packets (Section 12). A receiver therefore takes a packet of these kinds only if its
`sequence_number` is above that of every packet of the same kind it took under the same key, and
MUST discard it otherwise, so that it takes each such packet at most once ([GOALS], goal 7). The
other kinds carry numbers of their own (Sections 9.5-9.7 and 9.9).

## 10. Key Derivation

### 10.1. Expand with a Label

```
struct {
    uint16 length;
    opaque label<1..2^8-1>;               /* "CPB " + Label */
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

`group` in KeyContext is the Group over which the two sessions signed their addressed session
announcements: the epoch both hold, or, between the host and a group member of an earlier epoch,
the epoch of the group member (Section 7.1). In bootstrapping it is the Group of the bootstrap host
announcement.

For the direction from session A of device A to session B of device B:

```
enum : uint8 { pair(1), bootstrapping(2) } Exchange;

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
directions derive their keys, IVs and pointers from different inputs; two pointers coincide only by
chance (Section 9.3). Every value that names the exchange, the group,
the two devices, their sessions and their boot counts is in the key: a packet is opened only by the
session it was made for.

### 10.3. Binder

```
struct {
    opaque label<1..2^8-1>;               /* "CPB binder" */
    opaque device_key[Nkd];
    opaque session_key[Nks];
    uint32 boot_count;
} BinderInput;

binder = HMAC(code_secret, BinderInput)
```

The binder shows that the new device knows the code secret and binds the secret to the key,
the session and the boot count it announces, without sending the secret. TLS also shows knowledge
of a pre-shared key with an HMAC binder ([RFC8446], Section 4.2.11.2); there the HMAC key is derived
from the pre-shared key, and the input is a hash of the partial handshake.

### 10.4. References

```
struct {
    opaque label<1..2^8-1>;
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
| request reference | "CPB request reference" | `enc` of an OwnerRequest |

The hash is that of the cipher suite of the group. A new device that does not yet know the group uses
the suite of its own device key.

## 11. Exchange with the Group Owner's Tool

The group owner approves group states with a tool of its own ([GOALS], System Components). The tool
holds no session and takes no part in packets. It exchanges bus messages with the host, and with a
device that an alternate group state names as host, as requests and responses that the bus seals
itself, in the manner of Oblivious HTTP ([RFC9458], Sections 4.3 and 4.4) over HPKE in base mode
([RFC9180], Section 5.1.1).

| From | To | Content |
| --- | --- | --- |
| tool | host, including the host of the first group state of the group | FullGroupState for each new group state; for an owner key update, the OwnerKeyUpdateRecord, the OwnerKeyUpdateConfirmation and the FullGroupState of the first group state of the new epoch; GroupClosure; an OwnerRequestAuthorization, to ask for admission requests |
| tool | device named as host of an alternate group state | FullGroupState of the alternate group state |
| host or that device | tool | AdmissionRequest values the host holds (none from a device that is not the host) |

Every message the tool sends is signed with an owner key or carries a signed part that covers the
rest (Sections 6.4 and 6.6), and every AdmissionRequest is signed by the host (Section 8.5). The
request as a whole, the choice and order of its messages, is not signed: the recipient checks each
message on its own, as it would a copy from anywhere else. The sealing adds secrecy, so that the
display names these messages carry are hidden from network observers ([GOALS], goal 2), and ties
each response to its request.

### 11.1. Recipient Key

The tool seals a request to the session public key of the recipient. It takes that key from the
recipient's latest SessionAnnouncement and checks the announcement's signature with the
`member_key` of the recipient's line, over the `SignatureContent` of the Group of the epoch the
recipient holds (Section 3.4): the epoch of the latest group state the recipient has taken. While an
owner key update that the tool sends is not yet taken, that is the old epoch. Session announcements
are in the clear ([GOALS], Outside the Bus), so the tool can obtain one over any transport. A sealed request does not outlive
the recipient's session: after a restart the recipient cannot open it, and the tool seals the request
again to the new session.

The host of the first group state of a group holds no group state when the tool first seals to it.
At the creation of the group, outside the bus, the group owner gives that device the cipher suite and
the Group (the owner key and epoch zero), and the tool takes the whole public key of that device
([GOALS], Assumptions). The tool writes that key into the host's line of the first group state. The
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
    opaque label<1..2^8-1>;               /* "CPB owner request" */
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
    opaque request_ref[Nh];             /* RefHash("CPB request reference", enc) */
    opaque owner_signature[Nso];        /* with the owner key of the epoch the recipient holds */
} OwnerRequestAuthorization;
```

`group` in OwnerRequestInfo is the Group of the epoch the recipient holds, over which the tool checked
its session announcement (Section 11.1). The tool seals `OwnerRequestContent`:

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
request malformed. A request that carries an owner key update is sealed, and its authorization
signed, in the old epoch. Once the recipient has taken the update, it ends its session and begins a
new one in the new epoch, as a group member does at an owner key update ([GLOSSARY], Session), and
the tool seals its next request to that session.

The OwnerRequestAuthorization asks for the admission requests the recipient holds. The cipher suite
and the group are not on the wire: they are in the signed `SignatureContent` (Section 3.4), and the
recipient uses those of its own group. The tool computes `enc` first, signs the authorization over
the recipient, its session and `request_ref`, and then seals the content that carries it. The
recipient takes the authorization only if the signature verifies with the owner key of the epoch it
holds and the three fields equal `recipient` and `recipient_session` of this OwnerRequest and
`RefHash("CPB request reference", enc)` of its `enc`. A copied authorization therefore serves no
other request, since another request has another `enc`, and a replayed request gets a response that
only the holder of `sctxt` can open (Section 11.4). ACME binds each signed request to a nonce that
the server issues and accepts once ([RFC8555], Section 6.5); here the binding is to `enc`, which the
tool makes anew for each request, and a replayed request is answered again but gains its sender
nothing.

Unlike
Oblivious HTTP, which seals with empty associated data, the clear part of the message is associated
data, so a change to the version, the kind or the recipient fails to open. Like a packet, an OwnerRequest
and a HostResponse have no tail.

### 11.4. Host Response

The recipient MUST answer each OwnerRequest that it opens and that is not malformed with exactly one
HostResponse; a request that fails to open, or is malformed (Section 11.3), is discarded without an
answer (Section 3.5).

```
struct {
    MessageHeader header;               /* kind = host_response */
    opaque request_ref[Nh];             /* RefHash("CPB request reference", enc) */
    opaque response_nonce[Nr];          /* max(Nn, Nk) bytes */
    opaque ciphertext[...];             /* to the end of the message */
} HostResponse;

struct {
    AdmissionRequest admission_requests<0..2^32-1>;   /* at most max_members */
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
`sctxt`, opens the response and then deletes `sctxt`. It takes an AdmissionRequest from the response
only if `cipher_suite` and `group` are those of `OwnerRequestInfo` of its request, `host` is the
`recipient` of the request, and `host_signature` verifies with the `member_key` of the recipient's
line over its `SignatureContent` (Section 3.4); it discards any other. Only the tool, which holds `sctxt`, and the
holder of the recipient's session private key can derive the key, so a response the tool opens comes
from the recipient's session. The steps follow [RFC9458], Section 4.4, with the labels of Section 10.1 and with associated data as in Section 11.3. The host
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
  control ([GOALS], System Components).

A data packet of the largest payload is 1073 bytes, below 1232 bytes, the room for a UDP payload in the
minimum IPv6 MTU of 1280 bytes ([RFC8200], Section 5) less 40 bytes of IPv6 header and 8 bytes of
UDP header, and below the 1200 bytes QUIC requires of every path ([RFC9000], Section 8.2.1). IPv6
extension headers ([RFC8200], Section 4) take from the remaining 159 bytes; a path whose extension
headers need more fragments the packet or needs a transport binding. Other messages may be larger;
Section 13.4 gives their sizes.

## 13. Limits

### 13.1. Widths and Their Reasons

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `major_version`, `minor_version` | uint8 each | 0..255 | the major and minor numbers of the specification version ([GLOSSARY]); one byte each, as D-Bus carries the major protocol version [DBUS]; the patch number changes no byte |
| `kind`, `packet_kind` | uint8 | 23 and 8 values used | as `HandshakeType` in [RFC8446], Section 4, and the message type in D-Bus [DBUS]; new kinds come only with a major version |
| `length` | uint32 | up to 2^32 - 1 | 3 bytes (16 777 215) is less than the device keys alone of a full group state of 65 535 members in suite 0x0002 (Section 3.1) |
| `cipher_suite` | uint16 | Section 16.3 | [RFC9420], Section 17.1 |
| `application_protocol` | uint16 | any; Section 16.4 | one byte as the IP Protocol field ([RFC791], Section 3.1) gives 256 values for every project on the bus; CoAP content formats also use two bytes with a range for experiments ([RFC7252], Section 12.3) |
| `epoch` | uint16 | 0..65 535 | 65 535 owner key updates; the epoch does not wrap ([RFC9147], Section 4.2.1; [GOALS], goal 10); the DTLSPlaintext record of DTLS 1.3 also carries a 2-byte epoch, while its encrypted record carries only the low two bits of the epoch ([RFC9147], Section 4); how many a host stores is a build parameter (Section 13.3) |
| `group_state_number` | uint32 | 0..2^32 - 2; 2^32 - 1 is the group closure | one group state a second lasts about 136 years within an epoch; 2 bytes, at ten group states a day, about 18 years |
| `line_index`, `host` of GroupState and of CertifiedGroupState, `line_count` | uint16 | up to 65 535 lines | the leaf index of [RFC9162], Section 4.12, narrowed to the size of a group; a line index is 2 bytes against Nh = 32 bytes of a key reference; a set of lines is at most 8196 bytes with its two lengths (Section 5) |
| `host_number` | uint32 | | certifying once a second lasts about 136 years within one group state; the CRL number of [RFC5280], Section 5.2.3, is the same kind of monotonically increasing number |
| `boot_count` | uint32 | | a new session every second lasts about 136 years; every 10 seconds, about 1361 years |
| `max_session_lifetime` | uint32, seconds | | as `ticket_lifetime` in [RFC8446], Section 4.6.1, a 32-bit number of seconds; the group owner sets the value |
| `transfer_number` | uint32 | 1..2^32 - 1 | restarts in each session and group state; at 1000 transfers a second it lasts about 49.7 days; a sender that needs more begins a new session, as a TLS endpoint rekeys or ends the connection ([RFC8446], Section 5.3) |
| `packet_number`, `max_transfer_length` | uint32 | 1..2^32 - 1 | a transfer of 2^32 - 1 packets of 1024 bytes carries up to 4 TiB |
| `end_of_transfer` | uint8 | 0, 1 | a field of its own, read by the bus |
| `key_pointer` | Nkp bytes | | collision estimate in Section 9.3 |
| `sequence_number` | uint64 | | at 10^9 packets a second it lasts about 584 years; uint32 at 100 000 packets a second would end in about 11.9 hours, within a session; as the record sequence number of [RFC8446], Section 5.3 |
| `code_secret` | Ncode bytes | | a code secret is not shorter than 128 bits; the binder is in the clear, so the secret can be searched offline without any limit on attempts, and 256 bits keeps the bootstrapping code from being the weakest part of suite 0x0002 |
| `code_number`, `binder` | Nh bytes | | the output of the hash; [RFC8446], Section 4.2.11, has binders of at least 32 bytes |
| `response_nonce` | Nr bytes | | max(Nn, Nk) of the AEAD, as the nonce of an encapsulated response in [RFC9458], Section 4.2 |
| `salt` of DisplayNames | Nsalt bytes | | random, 32 bytes in every suite, the length of the hash output of suites 0x0001 and 0x0002, so that the names cannot be tried against `display_names_hash` |
| display names | 1..255 bytes | | the 255-byte maximum of names in D-Bus [DBUS]; USB string descriptors have a 1-byte length ([USB2], Section 9.6.7) |
| payload | 0..1024 bytes | | one maximum for the whole bus, so that the smallest group member can take a packet from any sender; 1024 is the largest data payload of a high-speed USB endpoint ([USB2], Section 5.7.3); the whole packet then fits one UDP datagram at the minimum IPv6 MTU with up to 159 bytes of extension headers (Section 12) |

Lists:

| List | Maximum elements | Length width | Reason |
| --- | --- | --- | --- |
| `list` of a LineSet | 4096 | uint16 | above 4096 indexes the bitmap of at most 8192 bytes is shorter (Section 5) |
| `bitmap` of a LineSet | 8192 bytes | uint16 | ceil(65 535 / 8) |
| `lines` of FullGroupState and of a group state update packet | 65 535 | uint32 | one per group member |
| `member_display_names` | 65 535 | uint32 | at most 65 535 × 256 = 16 776 960 bytes |
| `path` of an inclusion proof | 16 | uint16 | ceil(log2 65 535) = 16 hashes, 512 bytes |
| `copied_keys` | 65 535 | uint32 | at most one per group member, which the host chooses (Section 6.7) |
| `messages` of OwnerRequest | by bytes, as many as the `length` of the OwnerRequest allows | uint32 | the largest message it carries is a GroupClosure or a FullGroupState |
| `admission_requests` of HostResponse | 65 535 | uint32 | a build parameter of the host, at most 65 535 (Section 8.5) |
| `owner_key_updates` | 65 535 | uint32 | one per epoch; 65 535 × 32 666 = 2 140 766 310 bytes in suite 0x0002 |
| display name | 255 bytes | uint8 | as above |

`length` is at most 2^32 - 1, so a message other than a packet is at most 2^32 + 6 bytes. The
largest FullGroupState, 65 535 group members each of
which may send to every other, with display names of 255 bytes, is 639 900 409 bytes in suite
0x0002 (lines 65 535 × (1312 + 4 + 8192); the bitmaps alone 536 862 720) and 558 162 121 bytes in
suite 0x0001, well within the limit.

### 13.2. Numbers That Do Not Wrap

No number of this document wraps. An epoch, a group state number, a host number and a boot count only
grow ([GOALS], goals 2, 9 and 10; Assumptions 4). A sequence number restarts only with a new key
(Section 9.2); a transfer number restarts with a new session or a new group state, and a packet number
with each transfer (Section 9.5).

When a number reaches its largest value, nothing continues past it, as TLS rekeys or ends the
connection rather than wrap a sequence number ([RFC8446], Section 5.3):

- **Group state number** at 2^32 - 2 in an epoch: the group owner approves no further group state in
  that epoch; the group goes on only by an owner key update or a group closure.
- **Host number** at 2^32 - 1: the host certifies nothing more until a new group state.
- **Boot count** at 2^32 - 1: a device that reaches it, by its own start or by raising its count
  (Section 7.3), MUST announce its session with that count and MUST NOT start another session; when
  that session ends, the device stops, as when it holds evidence of a copy of its own key, and
  returns only by bootstrapping with a new device key.
- **Epoch** at `max_epoch`: the owner key no longer changes ([GOALS], goal 10); the group goes on in that
  epoch or ends by a group closure. How many owner key updates a host keeps is in Section 13.3.
- **Transfer number and sequence number**: Sections 13.1 and 9.2.

### 13.3. Owner Key Updates: Memory and the Build Parameter

A group member keeps only the current owner key and the number of its epoch. It checks a list of
owner key updates, in a group closure (Section 6.6) or in a group state update packet
(Section 9.7), one link at a time: it holds one OwnerKeyUpdate and one owner key, checks the record
with the key it holds and the confirmation with the new key, takes the new key and drops the link.
Each record and confirmation is signed on its own, so the list can be read as a stream, without
holding the whole message. In this version each record and confirmation is at most 16 333 bytes; a
tail of a later minor version (Section 3.3) makes it longer, and a device that reads such a link
holds that link, not the list. A group member has no build parameter for the
number of owner key updates.

- **Group state update packet.** A group member learns of an owner key update from the host ([GOALS], Group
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
implementation, with a default value of `default_kept_owner_key_updates`. The host keeps the epoch
of the oldest update it holds in nonvolatile memory; that epoch only rises, and an update once
dropped is not taken back; in suite 0x0002 an update is 32 666 bytes, so 255 updates are
8 329 830 bytes. A group member whose epoch is older than the oldest update the host holds cannot be
brought to the current epoch by the host: the host answers it with an update unavailable packet
(Section 9.8), the member reports this to the application, and it returns to the group only by
bootstrapping again with a new device key. MLS has the same way back for a member that has fallen
out of step, a "resync" Commit "that replaces a member's prior appearance with a new one"
([RFC9420], Section 12.4.3.2). A group closure does not depend on the host: the group owner's tool
makes it with every owner key update from epoch 0, and anyone can deliver it.

The host does not drop the Group of an epoch together with its owner key update: it keeps the Group
of every epoch in which it has been the host, so that it can serve a group member of that epoch
(Sections 7.1 and 9.8). All Groups of a group are of its one cipher suite (Section 6.5). A Group is
`Nko` + 2 bytes: 67 bytes in suite 0x0001 and 50 bytes in suite 0x0002. A host of every epoch from 0
to `max_epoch` keeps 65 536 Groups: 4 390 912 bytes in suite 0x0001 and 3 276 800 bytes in suite
0x0002.

Mbed TLS sizes its input buffer the same way, by a compile-time option with a default
(`MBEDTLS_SSL_IN_CONTENT_LEN`, "Maximum length (in bytes) of incoming plaintext fragments", default
16384) [MBEDTLS].

### 13.4. Sizes

Sizes in bytes; `n` is the length of a display name, `p` the number of permissions, `N` the number of
group members and `d` the number of hashes in the path of an inclusion proof, at most ceil(log2 N);
leaves of a tree whose last level is not full have paths of different lengths ([RFC9162],
Section 2.1.3).

| Message | Suite 0x0001 | Suite 0x0002 |
| --- | --- | --- |
| GroupState | 216 | 16 359 |
| GroupStateLine | 69 + min(2p, ceil(N/8)), at most 8261 | 1316 + min(2p, ceil(N/8)), at most 9508 |
| InclusionProof | 4 + 32 · d, at most 516 | the same |
| OwnerKeyUpdateRecord | 207 | 16 333 |
| OwnerKeyUpdateConfirmation | 207 | 16 333 |
| OwnerKeyUpdate | 414 | 32 666 |
| GroupClosureApproval | 172 | 16 315 |
| GroupClosure | 183 + 414 per owner key update | 16 326 + 32 666 per owner key update |
| CertifiedGroupState with empty sets and lists | 158 | 2497 |
| SessionAnnouncement | 174 | 3681 |
| AddressedSessionAnnouncement | 303 | 4865 |
| CopiedKeyEvidence | 556 to 814 | 8783 to 11 151 |
| HostLine | 300 + 414 per owner key update + min(2p, ceil(N/8)) + 32 · d | 17 690 + 32 666 per owner key update + min(2p, ceil(N/8)) + 32 · d |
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
| State request packet | 40 | 40 |

## 14. Extensibility

The format can be extended in exactly three places, and in no other:

1. **The major specification version.** New message kinds, new packet kinds, new key exchanges,
   new fields that change rights or protection, and any change to a packet come with a new major
   version; a device discards a message of another major version. Within a major version, a minor
   version adds fields at the end of a message other than a packet, an OwnerRequest and a
   HostResponse (Section 3.3), which an older device skips.
2. **The cipher suite.** A new suite, including a private-use one (Section 4.6), changes the
   algorithms and the lengths of Section 4.2, not the structure of messages.
3. **The application protocol number.** It names the protocol by which applications read the
   payload; the bus does not interpret it.

There are no reserved fields and no extension lists inside messages ([RFC9170], Sections 3 and 4.1).
The values each place assigns are kept in the registries of Section 16.

## 15. Security Considerations

- **One encoding.** Every value has one encoding (one byte order, one form for each set of lines, no
  optional fields, no variable widths, signatures of a fixed length), so a signature or a hash over
  the bytes covers exactly one meaning.
- **Signed context.** Every signature covers the cipher suite and the group, except that of a new
  device announcement made with a code the new device issued (Section 8.2), and its `to_be_signed`
  bytes begin with the version and the kind (Section 3.4); a message signed in one group or as one
  kind is not valid in another.
- **ECDSA malleability.** Equality of signed messages is judged by their `to_be_signed` bytes, never
  on bytes that include a signature (Section 3.4).
- **Values in the clear.** The key pointer is the same for every packet of one direction, so a
  network observer can link the packets of a pair of sessions; the sequence number shows how many
  packets were sealed. Session announcements, bootstrapping codes carried outside the bus and copied key
  evidence are in the clear; a session announcement shows the epoch, that is, how many times the
  owner key has changed, but not the cipher suite or the owner key (Section 7.1); the bus does not hide who exchanges data with whom ([GOALS], What the
  bus does not protect against). The payload, the display names and every field of a packet's
  content are sealed; the packet header is in the clear (Section 9.1).
- **Exchange with the group owner's tool.** Requests and responses are sealed to the recipient's
  session key pair (Section 11). A recipient cannot open a request sealed to an earlier session
  (Section 11.1), and the tool deletes its sending context once it opens the response (Section 11.4);
  a party that later obtains a session private key or a sending context can still open what was
  sealed under it, as for packets.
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
  attacker may try many forgeries under one key; the count of Section 9.10 bounds them by Nfail
  blocks per key, computed for ChaCha20-Poly1305 ([AEAD-LIMITS], Section 6.3.2), as DTLS 1.3 bounds
  them by packets ([RFC9147], Section 4.5.3).
- **Nonces.** A nonce never repeats under one key because the sequence number never repeats under one
  key (Section 9.2), and each direction of each pair of sessions has its own key and IV
  (Section 10.2).
- **Limits on key usage.** For ChaCha20-Poly1305 the confidentiality limit is "CA <= 0", that is,
  no limit beyond the security of the ChaCha20 block function, whatever the length of the packets
  ([AEAD-LIMITS], Section 6.3.1); the integrity limit is kept by the count of Section 9.10. Suites
  0x0001 and 0x0002 therefore need no limit on the packets sealed under one key. A sender whose
  private-use suite has a lower limit starts a new session before it, which brings a new key.
- **No downgrade.** Neither the specification version nor the cipher suite is negotiated: a device
  discards a message of another major version (Sections 3.5 and 3.6), and a group lives in one cipher
  suite, which every signature but that of a new device announcement made with a code the new device
  issued covers (Section 3.4). An attacker therefore cannot make two devices agree on an older version
  or another suite; exchange between different major versions or suites is outside the bus ([GOALS],
  Outside the Bus).
- **Large messages.** A group closure can be 2 140 782 636 bytes and a full group state
  639 900 409 bytes (Sections 13.1 and 13.3). A device learns the length of a message from its header before
  it reads the rest and checks it against the length the transport delivered (Section 3.5). A group
  member reads a group closure and the owner key updates of a group state update packet as a stream
  (Sections 6.6 and 13.3) and does not hold them whole; a full group state goes only to the host and
  to the host of an alternate group state (Section 6.4).
- **Non-extractable device keys.** An implementation SHOULD keep the device key in storage from
  which it cannot be extracted, such as a secure element or a TPM. The bus detects a copied device
  key only when the device can reach at least one group member ([GOALS], goal 8); a copied key together with
  the whole network between the device and the group is not detected.
- **A group member left behind.** A group member whose epoch is older than the oldest owner key
  update the host holds, and whose group state names a host that is lost, receives nothing from the
  bus: it takes an update unavailable packet only from the host of the group state it holds
  (Section 9.8), and it cannot check a HostLine without the owner key updates from its own epoch
  (Section 7.4). Its application notices this only by its own timeout ([GOALS], Outside the Bus),
  and the device returns to the group only by bootstrapping again with a new device key
  (Section 13.3).
- **Traffic analysis.** A network observer sees the session announcements with their epochs, the copied key evidence
  and the group closure, the key pointer and sequence number of every packet, and the length of every
  message; the length of a data packet shows the length of its payload, which is not padded. The bus
  does not conceal when and how much data is exchanged, or who exchanges data with whom; that is the
  work of the transport ([GOALS], Outside the Bus).

## 16. Registries

The specification keeps its own registries; there is no IANA registration. Each registry gives its
policy and what a registration contains, as TLS and MLS do for theirs ([RFC8446], Section 11;
[RFC9420], Section 17). Message kinds, packet kinds, labels, key exchanges and specification
versions are assigned only by a version of this specification; this is a policy of the specification
itself, not one of [RFC8126]. Cipher suites and application protocols use the Specification Required
and Private Use policies of [RFC8126], Sections 4.6 and 4.1; for Specification Required the
maintainers of the specification act as the designated expert. As in [RFC8126], Section 6, a
reserved value is never assigned, and an unassigned value is available under the policy of its
registry. The initial values are in Appendix A.

### 16.1. Message Kinds

| Range | Policy |
| --- | --- |
| 0x00 | reserved |
| 0x01-0xFF | assigned only by this specification, with a new major version (Section 14) |

A registration gives the value, the name of the kind, what signs it, how it travels and the section
that defines it (Appendix A.1).

### 16.2. Packet Kinds

| Range | Policy |
| --- | --- |
| 0x00 | reserved |
| 0x01-0xFF | assigned only by this specification, with a new major version (Section 14) |

A registration gives the value, the name of the kind and the section that defines it
(Appendix A.2).

### 16.3. Cipher Suites

| Range | Policy |
| --- | --- |
| 0x0000 | reserved |
| 0x0001-0xEFFF | Specification Required ([RFC8126], Section 4.6) |
| 0xF000-0xFFFF | Private Use ([RFC8126], Section 4.1) |

A registration gives the value, the name of the suite, its algorithms and the specification that
defines it (Appendix A.3). The designated expert registers a suite only if its specification is
publicly available and stable, gives everything that Section 4.6 asks of a private-use suite, and
does not repeat a registered suite under another value.

### 16.4. Application Protocols

| Range | Policy |
| --- | --- |
| 0x0000 | reserved |
| 0x0001-0xEFFF | Specification Required ([RFC8126], Section 4.6) |
| 0xF000-0xFFFF | Private Use ([RFC8126], Section 4.1) |

A registration gives the value, the name of the protocol and the specification that defines it
(Appendix A.4). The specification of an application protocol says how an application reads the
payload of the packets of a transfer; the bus does not interpret it ([GOALS], goal 3). The designated
expert registers a protocol only if its specification is publicly available and stable and its name
is not already registered.

### 16.5. Labels

The labels of Appendix A.5 begin with "CPB " and are assigned only by this specification. A label is
never used for two purposes, so that a signature, key or hash made for one purpose is not valid for
another ([RFC9420], Section 5.1.2). A registration gives the label, the construction that uses it
and the section that defines it.

### 16.6. Key Exchanges

| Range | Policy |
| --- | --- |
| 0x00 | reserved |
| 0x01-0xFF | assigned only by this specification, with a new major version (Section 14) |

The value names the exchange whose keys a KeyContext derives (Section 10.2). A registration gives the
value, the name of the exchange and the section that defines it (Appendix A.6).

### 16.7. Specification Versions

A specification version is assigned only by this specification. Each published version names the
major and minor numbers it carries on the wire (Section 3.2) and the document that defines it
(Appendix A.7), as QUIC keeps a registry of its versions ([RFC9000], Section 22.2). The patch number
is not carried and changes no byte (Section 3.2).

## 17. References

### 17.1. Normative References

- [FIPS180-4] National Institute of Standards and Technology, "Secure Hash Standard (SHS)", FIPS
  180-4, DOI 10.6028/NIST.FIPS.180-4, August 2015.
- [FIPS186-5] National Institute of Standards and Technology, "Digital Signature Standard (DSS)",
  FIPS 186-5, DOI 10.6028/NIST.FIPS.186-5, February 2023.
- [FIPS204] National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature
  Standard", FIPS 204, DOI 10.6028/NIST.FIPS.204, August 2024.
- [FIPS205] National Institute of Standards and Technology, "Stateless Hash-Based Digital Signature
  Standard", FIPS 205, DOI 10.6028/NIST.FIPS.205, August 2024.
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [XWING] Connolly, D., Schwabe, P., and B. E. Westerbaan, "X-Wing: general-purpose hybrid
  post-quantum KEM", Work in Progress, Internet-Draft, draft-connolly-cfrg-xwing-kem-11,
  23 September 2026.
- [RFC2104] Krawczyk, H., Bellare, M., and R. Canetti, "HMAC: Keyed-Hashing for Message
  Authentication", RFC 2104, DOI 10.17487/RFC2104, February 1997.
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC3629] Yergeau, F., "UTF-8, a transformation format of ISO 10646", STD 63, RFC 3629,
  DOI 10.17487/RFC3629, November 2003.
- [RFC5869] Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function
  (HKDF)", RFC 5869, DOI 10.17487/RFC5869, May 2010.
- [RFC8126] Cotton, M., Leiba, B., and T. Narten, "Guidelines for Writing an IANA Considerations
  Section in RFCs", BCP 26, RFC 8126, DOI 10.17487/RFC8126, June 2017.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.
- [RFC8439] Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439,
  DOI 10.17487/RFC8439, June 2018.
- [RFC8446] Rescorla, E., "The Transport Layer Security (TLS) Protocol Version 1.3", RFC 8446,
  DOI 10.17487/RFC8446, August 2018.
- [RFC9162] Laurie, B., Messeri, E., and R. Stradling, "Certificate Transparency Version 2.0",
  RFC 9162, DOI 10.17487/RFC9162, December 2021.
- [RFC9180] Barnes, R., Bhargavan, K., Lipp, B., and C. Wood, "Hybrid Public Key Encryption",
  RFC 9180, DOI 10.17487/RFC9180, February 2022.
- [RFC9458] Thomson, M. and C. A. Wood, "Oblivious HTTP", RFC 9458, DOI 10.17487/RFC9458,
  January 2024.

### 17.2. Informative References

- [AEAD-LIMITS] Guenther, F., Thomson, M., and C. A. Wood, "Usage Limits on AEAD Algorithms", Work in
  Progress, Internet-Draft, draft-irtf-cfrg-aead-limits-13, 3 September 2026.
- [DBUS] "D-Bus Specification", version 0.43, sections Message Protocol: Message Format and Valid
  Names, <https://dbus.freedesktop.org/doc/dbus-specification.html>.
- [MBEDTLS] Mbed TLS, `include/mbedtls/mbedtls_config.h`, `MBEDTLS_SSL_IN_CONTENT_LEN`.
- [ROARING] Chambi, S., Lemire, D., Kaser, O., and R. Godin, "Better bitmap performance with Roaring
  bitmaps", arXiv:1402.6407v10, 2016, Section 2.
- [USB2] USB Implementers Forum, "Universal Serial Bus Specification", Revision 2.0,
  27 April 2000.
- [RFC791] Postel, J., "Internet Protocol", STD 5, RFC 791, DOI 10.17487/RFC0791, September 1981.
- [RFC4303] Kent, S., "IP Encapsulating Security Payload (ESP)", RFC 4303, DOI 10.17487/RFC4303,
  December 2005.
- [RFC5280] Cooper, D., Santesson, S., Farrell, S., Boeyen, S., Housley, R., and W. Polk, "Internet
  X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile",
  RFC 5280, DOI 10.17487/RFC5280, May 2008.
- [RFC7252] Shelby, Z., Hartke, K., and C. Bormann, "The Constrained Application Protocol (CoAP)",
  RFC 7252, DOI 10.17487/RFC7252, June 2014.
- [RFC7959] Bormann, C. and Z. Shelby, Ed., "Block-Wise Transfers in the Constrained Application
  Protocol (CoAP)", RFC 7959, DOI 10.17487/RFC7959, August 2016.
- [RFC8200] Deering, S. and R. Hinden, "Internet Protocol, Version 6 (IPv6) Specification", STD 86,
  RFC 8200, DOI 10.17487/RFC8200, July 2017.
- [RFC8555] Barnes, R., Hoffman-Andrews, J., McCarney, D., and J. Kasten, "Automatic Certificate
  Management Environment (ACME)", RFC 8555, DOI 10.17487/RFC8555, March 2019.
- [RFC9000] Iyengar, J., Ed. and M. Thomson, Ed., "QUIC: A UDP-Based Multiplexed and Secure
  Transport", RFC 9000, DOI 10.17487/RFC9000, May 2021.
- [RFC9001] Thomson, M., Ed. and S. Turner, Ed., "Using TLS to Secure QUIC", RFC 9001,
  DOI 10.17487/RFC9001, May 2021.
- [RFC9053] Schaad, J., "CBOR Object Signing and Encryption (COSE): Initial Algorithms", RFC 9053,
  DOI 10.17487/RFC9053, August 2022.
- [RFC9147] Rescorla, E., Tschofenig, H., and N. Modadugu, "The Datagram Transport Layer Security
  (DTLS) Protocol Version 1.3", RFC 9147, DOI 10.17487/RFC9147, April 2022.
- [RFC9170] Thomson, M. and T. Pauly, "Long-Term Viability of Protocol Extension Mechanisms",
  RFC 9170, DOI 10.17487/RFC9170, December 2021.
- [RFC9420] Barnes, R., Beurdouche, B., Robert, R., Millican, J., Omara, E., and K. Cohn-Gordon,
  "The Messaging Layer Security (MLS) Protocol", RFC 9420, DOI 10.17487/RFC9420, July 2023.

## Appendix A. Values (normative)

### A.1. Message Kinds

| Value | Kind | Signed by | Travels |
| --- | --- | --- | --- |
| 0x00 | reserved | | |
| 0x01 | group_state | group owner | inside other messages and packets |
| 0x02 | full_group_state | (its GroupState) | inside an OwnerRequest |
| 0x03 | display_names | (hash in GroupState) | inside other messages and packets |
| 0x04 | group_closure | (its approval) | on its own, from anyone; inside an OwnerRequest |
| 0x05 | owner_key_update_record | group owner, old key | inside other messages and packets |
| 0x06 | owner_key_update_confirmation | group owner, new key | inside other messages and packets |
| 0x07 | certified_group_state | host | inside state packets |
| 0x08 | session_announcement | device | on its own; inside a CopiedKeyEvidence |
| 0x09 | addressed_session_announcement | device | on its own; inside a CopiedKeyEvidence |
| 0x0A | copied_key_evidence | (its announcements) | on its own; inside a CertifiedGroupState |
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
| 0x17 | host_line | (its GroupState) | on its own, from anyone |
| 0x18-0xFF | unassigned | | |

### A.2. Packet Kinds

| Value | Kind |
| --- | --- |
| 0x00 | reserved |
| 0x01 | setup |
| 0x02 | data |
| 0x03 | certified_state |
| 0x04 | group_state_update |
| 0x05 | bootstrap |
| 0x06 | bootstrap_ack |
| 0x07 | update_unavailable |
| 0x08 | state_request |
| 0x09-0xFF | unassigned |

### A.3. Cipher Suites

| Value | Name | Algorithms | Specification |
| --- | --- | --- | --- |
| 0x0000 | reserved | | |
| 0x0001 | cpb_p256_chacha20poly1305_sha256 | ECDSA P-256, DHKEM(P-256, HKDF-SHA256), ChaCha20-Poly1305, SHA-256 | Section 4.3 |
| 0x0002 | cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256 | ML-DSA-44 (device), SLH-DSA-SHA2-192s (owner), X-Wing, ChaCha20-Poly1305, SHA-256 | Section 4.4 |
| 0x0003-0xEFFF | unassigned | | |
| 0xF000-0xFFFF | private use | | Section 4.6 |

### A.4. Application Protocols

| Value | Name | Specification |
| --- | --- | --- |
| 0x0000 | reserved | |
| 0x0001-0xEFFF | unassigned | |
| 0xF000-0xFFFF | private use | |

### A.5. Labels

| Label | Use |
| --- | --- |
| "CPB packet key", "CPB packet iv", "CPB key pointer" | ExpandWithLabel, Section 10.2 |
| "CPB binder" | BinderInput, Section 10.3 |
| "CPB owner request" | OwnerRequestInfo, Section 11.3 |
| "CPB request reference" | RefHash for `request_ref`, Sections 11.3 and 11.4 |
| "CPB host response" | HPKE Export, Section 11.4 |
| "CPB response key", "CPB response nonce" | ExpandWithLabel, Section 11.4 |
| "CPB key reference", "CPB session reference", "CPB code number", "CPB display names", "CPB group state" | RefHash, Section 10.4 |

### A.6. Key Exchanges

| Value | Exchange | Section |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | pair | 10.2 |
| 0x02 | bootstrapping | 10.2 |
| 0x03-0xFF | unassigned | |

### A.7. Specification Versions

| Major | Minor | Specification version | Document |
| --- | --- | --- | --- |
| 1 | 0 | 1.0.0 | this document, with [GOALS] and [GLOSSARY] |

## Appendix B. Correspondence with the Symbolic Model (informative)

The symbolic model of the keys and messages of the bus
([`models/keys/keys.spthy`](../../models/keys/keys.spthy)) names each signed or sealed
value by a label. The table gives the message kind for each label. Where the model has one label with
two forms, the format has two kinds (Section 2.3). The model names the secret of a bootstrapping code
`code_secret` and labels its number `'code_number'`. Fields that the model keeps in a packet header or
a tree leaf and that the format leaves to the key or to the signed group state are listed in the last
column. The update unavailable packet and the state request packet are in the state model
([`models/bus/bus.pyv`](../../models/bus/bus.pyv)) or in neither, as the table says.

| Model label | Format | Difference |
| --- | --- | --- |
| `'state'` | GroupState (0x01) | the format adds `max_session_lifetime`, `display_names_hash` and `line_count` |
| tree leaf `<e, H, D>` | GroupStateLine, ProvenLine | number and host are in the signed GroupState, not in the leaf; the line adds the permissions |
| `'closure'` | GroupClosureApproval (0x15) inside GroupClosure (0x04) | the number is implied by the kind; in the model the signature covers the group and the number only, and a device passes the epochs by the records beside it (`PassEpoch`); here the signature also covers the records through their hash |
| `'update'` | OwnerKeyUpdateRecord (0x05) | |
| `'confirm'` | OwnerKeyUpdateConfirmation (0x06) | |
| `'update'` and `'confirm'` of each epoch, from anybody (`PassEpoch`), then `'state'` (`LearnState`) | HostLine (0x17) | in the model a device passes the epochs by the chain, belongs to the later group and may take a group state there, which is more than the format allows; here the receiver takes only the line of the host and moves to the later epoch only with a group state update packet (Section 7.4) |
| `'cstate'` (entry) | CertifiedGroupState (0x07) | one signature over all group members, with the suspensions and the copied key evidence, instead of one per member |
| `'announcement'`, addressee nobody | SessionAnnouncement (0x08) | suite and group signed; of the group, only the epoch is also sent |
| `'announcement'`, addressee a session | AddressedSessionAnnouncement (0x09) | as above |
| `'announcement'`, sent back (`SendBack`) | SessionAnnouncement or AddressedSessionAnnouncement sent back as it is (Section 7.3) | the model sends back for any other boot count, the format only for a lower one |
| `'announcement'` signed with the receiver's own key (`Raise`) | the same kinds, with a higher `boot_count` (Section 7.3) | |
| evidence (two announcements) | CopiedKeyEvidence (0x0A) | carries the suite and group of each announcement |
| bootstrapping code `<fN, fH, fG>` | BootstrappingCode (0x0B), BootstrappingCodeNamedDevice (0x0C), BootstrappingCodeFromDevice (0x0D) | three kinds for the forms that occur |
| `'code_number'` (hash) | `code_number`, RefHash "CPB code number" | |
| `'newdevice'` | NewDeviceAnnouncement (0x0E) | |
| `'binder'` | `binder`, Section 10.3 | |
| `'bootstrapannouncement'`, from the host | BootstrapHostAnnouncement (0x0F) | |
| `'bootstrapannouncement'`, from the new device | BootstrapDeviceAnnouncement (0x10) | suite and group signed, not sent |
| `'admission'` | AdmissionRequest (0x11) | in the model what it says of the new device is one fresh secret, not tied to the bootstrapping; the format names the code number, the key and the proposed display name |
| `'key'`, `'pair'`, `<'bootstrap', code_secret>` | KeyContext, Section 10.2 | |
| packet `'setup'` | setup (0x01) | sender, receiver and sessions are given by the key; no packet number |
| packet `'data'` | data (0x02) | sender, receiver and sessions are given by the key |
| packet `'statepacket'`, body `'cstate'` | certified_state (0x03) | no transfer or packet number |
| packet `'statepacket'`, body `'move'` | group_state_update (0x04) | also carries the new group state, its lines and display names |
| packet `'bootstrap'` | bootstrap (0x05) | |
| packet `'bootstrapack'` | bootstrap_ack (0x06) | |
| none | update_unavailable (0x07) | not in the keys model; in the state model, steps `host_unavailable` and `take_unavailable`: a packet of a pair exchange whose kind is its whole content |
| none | state_request (0x08) | not in the models: there the host answers each session announcement of a group member with its certified state, and the member takes the group state update it needs |
| `'owner_request'` (key of the request) | OwnerRequest (0x13): `enc`, OwnerRequestInfo, "CPB owner request" (Section 11.3) | the model encrypts a fresh secret to the session key pair and hashes it with the suite, the group, the host and its session, in place of the HPKE setup |
| `'owner_request_authorization'` | OwnerRequestAuthorization (0x16) | |
| `'request_ref'` (hash) | `request_ref`, RefHash "CPB request reference" | |
| `'request'` | OwnerRequestContent | in the model the messages of the group owner are public and one fresh secret stands for the display names the request hides |
| `'host_response'` (key of the response) | HostResponse (0x14): Export "CPB host response" (Section 11.4) | the format also derives the key from `enc` and `response_nonce` |
| `'response'` | HostResponseContent | one admission request per response |
| none | FullGroupState (0x02), DisplayNames (0x03) | not in the model as messages: a request stands for them with one fresh secret |
