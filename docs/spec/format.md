<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Message Format

## Abstract

This document defines the bytes of every message of the Ciphered Private Bus (CPB), a bus on which
devices of a group exchange packets under keys of their own sessions: the session announcements, the
group state and the messages that the group owner approves, the group state certificate, the
messages of bootstrapping, the copy of the group for a new host, and the packets. It defines six
cipher suites, the inputs of every key, hash and signature, the limits of every number, and the
registries of the numbers it assigns.

## Status of This Document

This document is part of specification version 1.0.0 of the Ciphered Private Bus
([GLOSSARY], Specification version). Its normative parts are Sections 1 to 17, Appendices A and C
and the files [format.toml](format.toml) and [format-rules.toml](format-rules.toml) (Section 2);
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
  - 4.5. Suite 0x0003
  - 4.6. Suite 0x0004
  - 4.7. Suite 0x0005
  - 4.8. Suite 0x0006
  - 4.9. Use of the Algorithms
  - 4.10. Private-Use Suites
  - 4.11. Mandatory-to-Implement Cipher Suites
- 5\. Common Structures
- 6\. Group State Messages
  - 6.1. Group State
  - 6.2. Group State Lines and Inclusion Proofs
  - 6.3. Display Names
  - 6.4. Full Group State
  - 6.5. Owner Key Update
  - 6.6. Group Closure
  - 6.7. Group State Certificate
  - 6.8. Key Tree and Proof of Absence
  - 6.9. Recovery Key Proof
  - 6.10. Owner Key Confirmation
- 7\. Session Messages
  - 7.1. Session Announcement
  - 7.2. Addressed Session Announcement
  - 7.3. Copied Key Evidence
  - 7.4. Host Line
  - 7.5. Announcement with Line
  - 7.6. Removal Notice
- 8\. Bootstrapping Messages
  - 8.1. Bootstrapping Codes
  - 8.2. New Device Announcement
  - 8.3. Bootstrap Host Announcement
  - 8.4. Bootstrap Device Announcement
  - 8.5. Admission Requests
  - 8.6. Short Bootstrapping Code
- 9\. Packets
  - 9.1. Packet Framing
  - 9.2. Sequence Number and Nonce
  - 9.3. Key Pointer
  - 9.4. Packet Kinds
  - 9.5. Setup Packet and Data Packet
  - 9.6. Certificate Packet
  - 9.7. Group State Update Packet
  - 9.8. Update Unavailable Packet
  - 9.9. Bootstrap Packets
  - 9.10. Failed Authentication
  - 9.11. State Request Packet
  - 9.12. Packets Without a Number of Their Own
  - 9.13. Line Packet
  - 9.14. Evidence Packet
- 10\. Key Derivation
  - 10.1. Expand with a Label
  - 10.2. Packet Keys
  - 10.3. Binder
  - 10.4. References
- 11\. Group Management on the Host
  - 11.1. Owner Signatures
  - 11.2. Creation of the Group
  - 11.3. Approval of a Group State
  - 11.4. Owner Key Update
  - 11.5. Group Copy
  - 11.6. Change of the Host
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
- Appendix B. Correspondence with the Models (informative)
- Appendix C. Device States (normative)

## 1. Introduction

This document defines the bytes of every message of the Ciphered Private Bus (CPB): the session
announcements, the group state and everything the group owner approves, the group state certificate,
the messages of bootstrapping, the copy of the group for a new host and the packets. It defines the
six cipher suites of the bus, the inputs of every key, hash and signature, and the limits of every
number.

The document defines how a CPB logical device reads each message, and the rules that belong to a
message: when a device sends it, whom it goes to, what a device checks before it takes it, and what
a device does in answer; Appendix C gathers these rules into the states of a device and the outcome
of every input in each state. The goals of the bus [GOALS] say what the group achieves, and the
interface of the bus [API] how an application drives a device and what the device reports to it. The
document does not define how a transport carries a bus message (Section 12) or how an application
reads the payload.

On the wire this document is `major_version = 1`, `minor_version = 0`; the patch number is not
carried (Section 3.2).

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus (group, group member, group owner, host, group state, group state certificate,
epoch, owner key, owner key update, group closure, session, session announcement, session key pair,
session lifetime, pipe, boot count, bootstrapping, stop, suspension, key revocation, cipher suite,
packet, setup packet, transfer, payload, end-of-transfer flag, application protocol, application
data hash, display name, specification version, transport) are used as the Glossary [GLOSSARY]
defines them. The structure `Group` (Section 5) names a group in one epoch, by its confirming key,
its epoch number and the hash of the recovery key; the word group keeps the meaning of the
Glossary. This document adds the following terms for parts of messages.

- **Key reference.** The hash of the public key of a device (Section 10.4).
- **Session reference.** The hash of the public key of a session key pair (Section 10.4).
- **Group state line.** The part of a group state that names one group member: its public key, its
  permissions and the hash of its display name. The group owner signs the root of a hash tree over the lines (Section 6.2).
- **Line index.** The position of a group state line in the tree; inside one group state a group
  member is referred to by its line index.
- **Inclusion proof.** The hashes that connect a group state line to the root [RFC9162].
- **Key tree, proof of absence.** A second hash tree of a group state, over the key references of its
  lines in increasing order, and the one or two neighboring leaves of that tree that show that a key
  is not in the group state (Section 6.8).
- **Removal notice.** The HostLine in which the host shows a device that the group owner has
  removed it from the group, with the proof that its key is not in the group state (Section 7.6).
- **Full group state.** The group state with all its lines and the display names, as the host holds
  it.
- **Recovery key.** The key that begins the next epoch and confirms its owner key; the Group of an
  epoch names it by its hash before it is used. **Owner key update.** The message in which the
  recovery key reveals itself, names the hash of the recovery key after it and signs the move to the
  next epoch (Section 6.5).
- **Confirming key.** The key that began an epoch: the recovery key that made the owner key update
  into it, or in epoch 0 a key made for this alone. **Owner key confirmation.** The message with
  which the confirming key of an epoch signs, once, the owner key of that epoch (Section 6.10).
- **Recovery key proof.** The signature of a recovery key, made once, over the Group that names
  it (Section 6.9).
- **Group copy.** The message in which the host gives the application the full group state, with the
  owner key updates it keeps and the recovery key proof, for a device that becomes the host
  (Section 11.5).
- **Host number.** The number of a group state certificate within its group state.
- **Copied key evidence.** Two session announcements of one device with the same boot count and
  different session key pairs.
- **State packet.** A packet from the host to one session of a group member that carries a group state
  certificate or a new group state.
- **Bootstrapping code.** In this document, a bootstrapping code of Section 8.1: a one-time secret
  for one device and a limited time, issued by the host or by the new device and carried to the other
  side outside the bus. The short number that the Glossary also calls a bootstrapping code is a short
  bootstrapping code here.
- **Code secret, code number, binder.** The secret a bootstrapping code carries, its hash that
  names the code on the wire, and the value with which a new device shows that it knows the
  secret.
- **Short bootstrapping code.** A number of eight decimal digits, eleven in suite 0x0005,
  that a person enters on the host, directly or through a group member that conveys it, issued by
  the new device and checked with SPAKE2+, or with SESPAKE in suite 0x0005 (Section 8.6).
- **Admission request.** What the host holds about a new device it has bootstrapped until the group
  owner decides on it: its code number, its key and the display name it proposes (Section 8.5).
- **Key pointer.** The value in the clear at the start of a packet by which the receiver finds the
  key of the packet. **Sequence number.** The number in the clear from which the nonce of a packet is
  made. Neither is the packet number of the Glossary, which numbers a packet within its transfer.

### 1.3. Overview

The table shows who sends what to whom. Every message is a bus message of Section 3; a packet is one
of them (Section 9).

| From | To | Messages | Protection |
| --- | --- | --- | --- |
| any device | other devices | SessionAnnouncement inside an AnnouncementWithLine, or on its own (Sections 7.1, 7.5) | device signature; the line by the owner signature over the root; in the clear |
| device | one session of a device it exchanges packets with (Section 7.2) | AddressedSessionAnnouncement inside an AnnouncementWithLine, or on its own (Section 7.5) | as above |
| anyone | any device | CopiedKeyEvidence (Section 7.3) | the device signatures of the two announcements; in the clear |
| anyone | any group member | OwnerKeyUpdate (Section 6.5), GroupClosure (Section 6.6), HostLine (Section 7.4) | owner signature; in the clear |
| host | a device whose key its group state does not name | KeyNotInGroup, then a HostLine with the proof of absence (Section 7.6) | none; then the owner signature; in the clear |
| that device | the device that sent the KeyNotInGroup | AnnouncementWithState (Section 7.6) | device signature; the line and group state by the owner signature; in the clear |
| host | group member | certificate, group_state_update and update_unavailable packets (Sections 9.6-9.8), evidence packets (Section 9.14) | sealed with the key of their pipe |
| group member | host | state_request packet (Section 9.11) | sealed with the key of their pipe |
| sender | receiver | setup and data packets (Section 9.5) | sealed with the key of their pipe |
| device | one session of a device it exchanges packets with | line packet with its line and display name (Section 9.13) | sealed with the key of their pipe |
| new device and host | each other | NewDeviceAnnouncement, BootstrapHostAnnouncement, BootstrapDeviceAnnouncement, bootstrap and bootstrap_ack packets (Sections 8.2-8.4, 9.9) | device signatures and binder; packets sealed with a key derived with the code secret |
| new device and host | each other | ShortCodeAnnouncement, ShortCodeHostAnnouncement, ShortCodeDeviceAnnouncement, ShortCodeConfirmation, in suite 0x0005 also ShortCodeDeviceConfirmation, bootstrap and bootstrap_ack packets (Sections 8.6, 9.9) | device signatures, also over MAC_B of SESPAKE, and the key confirmation of SPAKE2+ or SESPAKE; packets sealed with a key derived with its shared key |
| host or new device | the other side, outside the bus | bootstrapping code (Section 8.1) | none; the means of conveying outside the bus keeps it |
| host | a device that is to become the host, through the application, outside the bus | GroupCopy (Section 11.5) | the owner signatures in it and the RecoveryKeyProof |

## 2. Presentation Language

Messages are written in a subset of the presentation language of TLS [RFC8446], Section 3. Only what
this section lists is used. The declarations, numbers, cipher suites, labels and registries of this
document are also given in machine-readable form in [format.toml](format.toml), a normative part of
this specification; where this document and format.toml differ, format.toml takes precedence.
[format-schema.json](format-schema.json), which adds the size of every structure, is built from it.

What a device checks, takes, keeps, sends and reports (Sections 3 to 13 and Appendix C) is given in
machine-readable form in [format-rules.toml](format-rules.toml), also a normative part of this
specification; where this document and format-rules.toml differ, format-rules.toml takes precedence.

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
   also as the last field, so that a tail of the enclosing message (Section 3.3) is not read into it,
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
is typed by the kind in its header, and the comment beside it names the kinds it may hold; a message
of any other kind there makes the enclosing message malformed. This is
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
| `Nsalt` | 32 | length in bytes of the salt of a display name (Section 5) |
| `Ncode` | 32 | length in bytes of the secret of a bootstrapping code (Section 8.1) |
| `Nkp` | 8 | length in bytes of a key pointer (Section 9.3) |
| `max_members` | 65 535 | the most lines of a group state, and so the most group members (Section 13.1) |
| `max_epoch` | 65 535 | the greatest epoch number (Section 13.2) |
| `min_session_lifetime` | 1 | the smallest `max_session_lifetime`, in seconds (Section 6.1) |
| `first_group_state_number` | 1 | the group state number of the first group state of each epoch (Section 6.1) |
| `closure_state_number` | 2^32 - 1 | the group state number of a group closure (Section 5) |
| `max_line_list_entries` | 4096 | the most line indexes in the `list` form of a line set (Section 5) |
| `max_line_runs` | 2047 | the most runs in the `runs` form of a line set (Section 5) |
| `max_path_hashes` | 16 | the most hashes in the path of an inclusion proof (Section 6.2) |
| `max_display_name_length` | 255 | the longest display name, in bytes (Section 5) |
| `max_payload_length` | 1024 | the longest payload of a data packet, in bytes (Section 9.5) |
| `default_kept_owner_key_updates` | 255 | the default of the build parameter of Section 13.3 |
| `min_pbkdf_iterations` | 1000 | the fewest PBKDF2 iterations for a short bootstrapping code (Section 8.6) |
| `max_pbkdf_iterations` | 100 000 | the most PBKDF2 iterations for a short bootstrapping code (Section 8.6) |
| `max_short_code_failures` | 20 | the failed attempts after which a short bootstrapping code closes (Section 8.6) |
| `max_short_code_failures_in_a_row` | 5 | the failed attempts in a row after which a window of a short bootstrapping code closes in suite 0x0005 (Section 8.6) |
| `max_short_code_window` | 900 | the longest time a new device takes a short bootstrapping code, in seconds (Section 8.6) |

## 3. Message Framing

### 3.1. Message Header

Every message except a packet begins with this header.

```
enum : uint8 {
    group_state(0x01),
    full_group_state(0x02),
    display_names(0x03),
    group_closure(0x04),
    owner_key_update(0x05),
    group_state_certificate(0x07),
    session_announcement(0x08),
    addressed_session_announcement(0x09),
    copied_key_evidence(0x0A),
    bootstrapping_code(0x0B),
    bootstrapping_code_named_device(0x0C),
    bootstrapping_code_from_device(0x0D),
    new_device_announcement(0x0E),
    bootstrap_host_announcement(0x0F),
    bootstrap_device_announcement(0x10),
    packet(0x12),
    host_line(0x17),
    announcement_with_line(0x18),
    short_code_announcement(0x19),
    short_code_host_announcement(0x1A),
    short_code_device_announcement(0x1B),
    short_code_confirmation(0x1C),
    key_not_in_group(0x1D),
    announcement_with_state(0x1E),
    short_code_device_confirmation(0x1F),
    group_copy(0x20),
    recovery_key_proof(0x21),
    owner_key_confirmation(0x22)
} MessageKind;

struct {
    uint8 major_version;
    uint8 minor_version;
    MessageKind kind;
    uint32 length;
} MessageHeader;
```

`length` is the number of bytes of the message after the `length` field. A packet has no `length`
(Section 9.1). The values 0x00, 0x06, 0x11 and 0x13 to 0x16 of `MessageKind` are
reserved.

The header follows [RFC9420], Section 6, where every MLSMessage begins with the protocol version and
the wire format, and D-Bus, whose header holds the message type and the major protocol version in
its first four bytes: the byte-order flag, the message type, the flags and the major protocol
version, in this order [DBUS]. The length follows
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
the receiver finds it from `length` without reading the tail. A packet has no
tail: its last field runs to the end of the message, so a tail could not be told from it
(Section 9.1).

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

`to_be_signed` has no length of its own: it runs to the end of the signed input. `cipher_suite` and
`group` are those of the group in which the message is made: for a message that carries them, the
same values again, which a group state holds in its owner key confirmation (Section 6.1); for a
session announcement and an addressed session announcement, which carry only the epoch, the cipher
suite and the Group of that epoch, which the signer and the verifier both hold (Section 7.1); for a
bootstrap device announcement, a short code device announcement and a short code device
confirmation, which carry neither, the values the signer and the verifier both hold. The exceptions
are the new device announcement and the short code announcement, which sign another content
(Sections 8.2 and 8.6). That content begins with the reserved cipher suite 0x0000, which no
SignatureContent has, so the two are never read as one another. The rule has no further exception.

The label of a signature is the first three bytes of `to_be_signed`: `major_version`,
`minor_version` and `kind`. Each signed message has its own kind, so a signature of one kind is never
taken for a signature of another ([RFC8446], Section 4.4.3, the context string; [RFC9420],
Section 5.1.2, `SignWithLabel`). The signing keys of a device and of the group owner serve only the
bus, so no further protocol string is prefixed.

The signer and the verifier use the signature algorithm of the cipher suite on `SignatureContent`
(Section 4.9). The hash of a signed message, where one is needed (Sections 6.1 and 10.4), is taken
over `to_be_signed` only, without the signature: an ECDSA signature can be changed into another
valid one without the key (s into n - s), so a hash over the signature could tell one message from
itself. The signature of the owner key confirmation inside a group state is part of the
`to_be_signed` of that group state, so a change to it makes the owner signature fail.

### 3.5. Reading a Message

A CPB logical device MUST discard, without further processing, a message that:

- has a `major_version` other than its own, or a `kind` it does not know;
- names a cipher suite that the device does not implement (Section 4.11);
- is not a packet and has a `length` that does not match the bytes the transport delivered
  (Section 12) or, for a message
  inside another message, runs past the end of the enclosing field;
- has a list that is malformed (Section 2.2), a number outside the values its field allows, or bytes
  beyond its last field when its `minor_version` is not greater than the receiver's (Section 3.3);
  the content of a packet has no tail, and bytes beyond its last field make it malformed in any
  minor version;
- has a signature that does not verify, or an encapsulation that `Decap` rejects (Section 4.9).

It checks a message in this order, unless a section gives another: the first three bytes with the
major version; the form of the message, that is, its kind, cipher suite, length, lists, numbers and
tail; what depends on the state the device holds; and last the signature and the encapsulation.
Which check a message fails first makes no difference outside the device.

Every value of a `uint16` application protocol number is allowed: the bus does not interpret it
(Section 5).

The bus has no error messages: a device that discards a message sends nothing in answer, and the
sender learns of the discard only through its application, if at all ([GOALS], Outside the Bus). The
exceptions are the cases for which Sections 7.3, 7.5, 7.6, 9.9 and 9.11 say what the device then
sends.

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
    cpb_mldsa65_mldsa87_xwing_chacha20poly1305_sha256(0x0003),
    cpb_mldsa87_mlkem1024_aes256gcm_sha384(0x0004),
    cpb_gost256_gost512_kuznyechikmgm_streebog256(0x0005),
    cpb_sm2_sm4gcm_sm3(0x0006),
    private_use_first(0xF000),
    private_use_last(0xFFFF)
} CipherSuite;
```

A cipher suite is one number that sets every algorithm of the group: the signature of a device, the
signature of the group owner, the key encapsulation mechanism of the session key pairs, the
authenticated encryption of packets, the hash and the key derivation function. A group uses one
cipher suite ([GOALS], goal 1); there is no negotiation. The width and the private range are those of
[RFC9420], Section 17.1 ("uint16 CipherSuite", "0xF000 - 0xFFFF | Reserved for Private Use"). The
value 0x0000 is reserved, and the values from 0x0007 to 0xEFFF are unassigned (Section 16.3).

### 4.2. Lengths That a Cipher Suite Sets

| Name | Meaning | 0x0001 | 0x0002 | 0x0003 | 0x0004 | 0x0005 | 0x0006 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Nkd | public key of a device | 65 | 1312 | 1952 | 2592 | 64 | 65 |
| Nsd | signature of a device | 64 | 2420 | 3309 | 4627 | 64 | 64 |
| Nko | public key of the group owner: owner key, recovery key or confirming key | 65 | 48 | 2592 | 2592 | 128 | 65 |
| Nso | signature of the group owner | 64 | 16 224 | 4627 | 4627 | 128 | 64 |
| Nks | public key of a session key pair | 65 | 1216 | 1216 | 1568 | 64 | 65 |
| Nenc | encapsulation | 65 | 1120 | 1120 | 1568 | 64 | 65 |
| Nss | shared secret of the key encapsulation | 32 | 32 | 32 | 32 | 32 | 32 |
| Nh | output of the hash | 32 | 32 | 32 | 48 | 32 | 32 |
| Nk | key of the authenticated encryption | 32 | 32 | 32 | 32 | 32 | 16 |
| Nn | nonce of the authenticated encryption | 12 | 12 | 12 | 12 | 16 | 12 |
| Nt | authentication tag | 16 | 16 | 16 | 16 | 16 | 16 |
| Ncs | salt of a short bootstrapping code (Section 8.6) | 32 | 32 | 32 | 32 | 16 | none |
| Npe | element of the group of the password-authenticated key exchange: SPAKE2+, or SESPAKE in suite 0x0005 (Section 8.6) | 65 | 65 | 65 | 97 | 64 | none |
| Npc | key confirmation tag of the host and shared key of that exchange (Section 8.6) | 32 | 32 | 32 | 64 | 32 | none |
| Nvc | key confirmation tag in the short code device announcement: confirmV of SPAKE2+, none with SESPAKE (Section 8.6) | 32 | 32 | 32 | 64 | 0 | none |
| Ndc | key confirmation tag of the short code device confirmation, sent only with SESPAKE (Section 8.6) | none | none | none | none | 32 | none |
| Nfail | failed packets allowed under one key, in blocks, in suite 0x0005 in packets (a count, not a length) | 2^46 | 2^46 | 2^46 | 2^63 | 2^21 | 2^63 |
| Nseal | blocks sealed under one key (a count, not a length) | none | none | none | 2^36 - 1 | 2^42 | 2^36 - 1 |

All lengths are in bytes. Sources: Sections 4.3 to 4.8 and 8.6. A length given as none is not
defined in that suite, and neither is anything that uses it: suite 0x0006 defines no short
bootstrapping code in this version, and only suite 0x0005 has the short code device confirmation
(Section 8.6). A device discards a message of a kind that the suite of its group does not define as
one of a kind it does not know (Section 3.5). Nfail is the limit of Section 9.10 and Nseal
that of Section 9.2. Every length that holds a hash is Nh, so it is 48 bytes in suite 0x0004: a key
reference, a session reference, a node of the tree of lines, a code number, a binder and the hashes
in a group state and its lines. The salt of a display name and the secret of a bootstrapping code are
random values, not hashes, and are 32 bytes in every suite (Section 13.1).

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

### 4.5. Suite 0x0003

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature | ML-DSA-65 [FIPS204] | public key 1952, signature 3309 ([FIPS204], Section 4, Table 2) |
| Owner signature | ML-DSA-87 [FIPS204] | public key 2592, signature 4627 ([FIPS204], Section 4, Table 2) |
| Key encapsulation | X-Wing [XWING], ML-KEM-768 with X25519 | public key 1216, encapsulation 1120, shared secret 32 ([XWING], Section 5.1) |
| Authenticated encryption | ChaCha20-Poly1305 [RFC8439], Section 2.8 | key 32, nonce 12, tag 16; Nfail 2^46 (Section 9.10) |
| Hash | SHA-256 [FIPS180-4] | 32 |
| Key derivation | HKDF with SHA-256 [RFC5869] | |

Both signatures use ML-DSA, so that both private keys can be kept in the key storage of a device's
hardware: the Secure Enclave of Apple devices makes ML-DSA-65 and ML-DSA-87 private keys from iOS
and macOS 26 (`SecureEnclave.MLDSA65` and `SecureEnclave.MLDSA87` [APPLE-PQ]), and the Android
Keystore supports ML-DSA-65 and ML-DSA-87 from Android 17 [ANDROID-PQ]. The device key is ML-DSA-65,
of security category 3, and the keys of the group owner, which sign for the whole group, are
ML-DSA-87, of category 5 ([FIPS204], Section 4, Table 1). ML-DSA is used as in suite 0x0002 (Section
4.4). The key encapsulation, the authenticated encryption and the hash are those of suite 0x0002.

### 4.6. Suite 0x0004

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature, owner signature | ML-DSA-87 [FIPS204] | public key 2592, signature 4627 ([FIPS204], Section 4, Table 2) |
| Key encapsulation | ML-KEM-1024 [FIPS203] | public key 1568, encapsulation 1568, shared secret 32 ([FIPS203], Section 8, Table 3) |
| Authenticated encryption | AEAD_AES_256_GCM [RFC5116], Section 5.2 | key 32, nonce 12, tag 16; Nfail 2^63 (Section 9.10), Nseal 2^36 - 1 (Section 9.2) |
| Hash | SHA-384 [FIPS180-4] | 48 |
| Key derivation | HKDF with SHA-384 [RFC5869] | |

The suite uses only algorithms of the Commercial National Security Algorithm Suite 2.0, at the
parameters it names: "ML-DSA-87 and ML-KEM-1024 together with SHA-384, SHA-512, AES-256, LMS, and
XMSS comprise the CNSA Suite 2.0" ([CNSA2-TLS], Section 3; [CNSA2]). ML-DSA is used as in suite
0x0002 (Section 4.4). ML-KEM-1024 is used alone, with no classical component, where suites 0x0002
and 0x0003 combine ML-KEM-768 with X25519; a hybrid keeps its security against an attacker without
a quantum computer if ML-KEM fails, and a pure ML-KEM does not ([HPKE-PQ], Section 7.1). ML-KEM-1024
takes the place of X-Wing unchanged: `Encap` and `Decap` are ML-KEM.Encaps and ML-KEM.Decaps
([FIPS203], Sections 7.2 and 7.3), and each encapsulation travels in a signed addressed session
announcement or bootstrap announcement, as X-Wing's does.

### 4.7. Suite 0x0005

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature | GOST R 34.10-2012 [RFC7091] with a 256-bit key, scheme gostr34102012_256a, curve id-tc26-gost-3410-2012-256-paramSetA ([RFC9367], Sections 5.1 and 5.2) | public key 64 ([RFC9215], Section 4.3); signature 64 ([RFC9367], Section 5.3) |
| Owner signature | GOST R 34.10-2012 [RFC7091] with a 512-bit key, scheme gostr34102012_512a, curve id-tc26-gost-3410-12-512-paramSetA ([RFC9367], Sections 5.1 and 5.2) | public key 128 ([RFC9215], Section 4.3); signature 128 ([RFC9367], Section 5.3) |
| Key encapsulation | DHKEM of [RFC9180], Section 4.1, over the ECDHE of [RFC9367], Section 6.1.1, on GC256A | public key 64, encapsulation 64 ([RFC9367], Section 6.1.1.3), shared secret 32 |
| Authenticated encryption | Kuznyechik [RFC7801] in MGM [RFC9058], as in [RFC9367], Section 4.1.1, with the keys of TLSTREE ([RFC9367], Section 4.1.2) | key 32, nonce 16, tag 16; Nfail 2^21, in packets (Section 9.10), Nseal 2^42 (Section 9.2) |
| Hash | GOST R 34.11-2012 with a 256-bit output [RFC6986] | 32 |
| Key derivation | HKDF over HMAC with GOST R 34.11-2012, 256-bit ([RFC7836], Section 4.1.1) | |

The suite is that of the TLS 1.3 GOST cipher suite TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S
[RFC9367]. Public keys are the x and y coordinates of the point, each little-endian ([RFC9215],
Section 4.3); a verification key is a multiple of the base point ([RFC7091], Section 5.2), so a
point outside the subgroup that the base point generates is no verification key; and a signature is
r and s, each little-endian ([RFC9367], Section 5.3). The hash of the signed content is read as a
little-endian number too, its first byte the least significant, to sign and to verify, with the
device key and with the keys of the group owner, as in the example of [RFC9367], Appendix A.1.2; e
is that number modulo q, or 1 if the result is 0 ([RFC7091], Section 6.1). The key encapsulation is
DHKEM ([RFC9180], Section 4.1) with `DH` the ECDHE of [RFC9367], Section 6.1.1: the x coordinate,
little-endian, of the point (h × d) × Q, where h is the cofactor, and a public key that is not on
the curve or a shared point at infinity makes `Encap` or `Decap` fail; the KDF of DHKEM is the HKDF
of this suite, and its `kem_id` is the number of the suite, 0x0005, because HPKE assigns no number
to this curve. A packet is sealed and opened with the key `TLSTREE(key, sequence_number)`, with the
constants C_1, C_2 and C_3 of TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S ([RFC9367], Section 4.1.2),
so that each key of MGM seals at most 8 packets, and with the first bit of the nonce of Section 9.2
set to zero ([RFC9367], Section 4.1.1, step 1). The limits Nfail and Nseal are derived from the
bounds of MGM in [RFC9058], Section 6 (Sections 9.2 and 9.10); [RFC9367] gives limits only for TLS
records of at most 2^14 bytes, and a packet can be longer. This suite does not protect against an
attacker with a quantum computer.

### 4.8. Suite 0x0006

| Purpose | Algorithm | Lengths |
| --- | --- | --- |
| Device signature, owner signature | SM2 with SM3 on curveSM2 ([RFC8998], Section 3.2.1) | public key 65, signature 64 |
| Key encapsulation | DHKEM of [RFC9180], Section 4.1, over ECDHE on curveSM2 ([RFC8998], Section 3.3) | public key 65, encapsulation 65, shared secret 32 |
| Authenticated encryption | AEAD_SM4_GCM ([RFC8998], Section 3.5.1) | key 16, nonce 12, tag 16; Nfail 2^63 (Section 9.10), Nseal 2^36 - 1 (Section 9.2) |
| Hash | SM3 ([RFC8998], Section 3.5) | 32 |
| Key derivation | HKDF with SM3 ([RFC8998], Section 3.4) | |

The suite is that of the TLS 1.3 cipher suite TLS_SM4_GCM_SM3 [RFC8998]. The SM2 identifier of
every signature is the default value of [RFC8998], Section 3.2.1, the ASCII string
"1234567812345678". [RFC8998] does not fix the encodings, so this suite gives them as suite 0x0001
does: a public key is the uncompressed point, 0x04 followed by x and y, 65 bytes, and a signature is
r and s, each as a 32-byte big-endian number, 64 bytes. The key encapsulation is DHKEM ([RFC9180],
Section 4.1) with `DH` the x coordinate of the shared point on curveSM2, 32 bytes, the KDF of this
suite, and `kem_id` 0x0006, the number of the suite, because HPKE assigns no number to this curve;
the key exchange of SM2 itself is not used, as in [RFC8998], Section 3.4. The limits of AES-256-GCM
(Sections 9.2 and 9.10) apply to SM4-GCM only on the assumption that SM4 behaves as a random
permutation, the assumption under which [AEAD-LIMITS], Section 6.2, states them for AES; there is no
separate source for SM4. A packet is far shorter than the longest plaintext of AEAD_SM4_GCM,
2^36 - 31 bytes ([RFC8998], Section 3.5.1). This suite does not protect against an attacker with a
quantum computer.

### 4.9. Use of the Algorithms

- **Sign and verify.** `Sign(private_key, SignatureContent)` and
  `Verify(public_key, SignatureContent, signature)` of the signature algorithm the suite gives for the
  signer: the device signature for a device, the owner signature for the group owner. A public key
  that is no key of its algorithm, such as a point that is not on the curve, is not checked on its
  own: `Verify` fails under it. A signature made with a device key MUST take fresh randomness: it is
  the hedged variant of ML-DSA ([FIPS204], Section 3.4), and in suites 0x0001, 0x0005 and 0x0006 the
  secret number of each signature is made with fresh randomness.
- **Encapsulate and decapsulate.** `Encap(public_key)` returns a shared secret of Nss bytes and an
  encapsulation of Nenc bytes; `Decap(encapsulation, private_key)` returns the shared secret or
  fails, as DHKEM fails on an encapsulation that is not a valid point ([RFC9180], Section 7.1.4). A
  message whose encapsulation `Decap` rejects is discarded (Section 3.5). ML-KEM, alone or inside
  X-Wing, does not reject an encapsulation of the right length: it returns another shared secret
  ("implicit rejection", [FIPS203], Section 6.3), so a forged encapsulation gives keys that open no
  packet. `Encap` of ML-KEM fails on a public key that does not pass its check ([FIPS203],
  Section 7.2), and a session announcement whose session key pair has a public key that `Encap`
  rejects is discarded before it replaces a session the device holds (Section 7.5).
- **Seal and open.** `AEAD-Seal(key, nonce, associated_data, plaintext)` returns the ciphertext with
  the tag at its end; `AEAD-Open` returns the plaintext or fails.
- **Hash.** `Hash(bytes)` returns Nh bytes.
- **Key derivation.** `HKDF-Extract` and `HKDF-Expand` with the hash of the suite ([RFC5869],
  Sections 2.2 and 2.3); `HMAC` with the same hash [RFC2104].

### 4.10. Private-Use Suites

A cipher suite in the range 0xF000-0xFFFF is defined by whoever uses it. It MUST give every value of
Section 4.2 as a fixed number, Nfail included, or as none where Section 4.2 allows it: Nseal for a
suite whose authenticated encryption needs no limit on what one key seals, and the lengths of the
short bootstrapping code for a suite without one. Its Nfail is in blocks, unless the suite says that
it is in packets, as in suite 0x0005 (Section 9.10). A field whose length the cipher suite sets has
one length, so an algorithm whose keys or signatures vary in length cannot be used unless it is padded
to a fixed length by the suite's own rule. Its lengths MUST keep every message within its fields: a
KeyContext (Section 10.2), of 13 + Nko + 7 × Nh bytes, MUST fit the 2-byte length of a context
(Section 10.1), and a GroupCopy with 65 535 owner key updates, each of 13 + 2 × Nko + 2 × Nh + Nso
bytes, and the largest FullGroupState (Section 13.1) MUST fit the 4-byte length of a message
(Section 3.1). It MUST give a hash, an HKDF over that hash, and an authenticated encryption with a
nonce of at least 8 bytes, because the key schedule (Section 10) and the nonce (Section 9.2) are
built from them. Its KEM MUST satisfy the KEM interface of [RFC9180], Section 4. A suite with a
short bootstrapping code MUST name its password-authenticated key exchange, the group of that
exchange, the function that stretches the code and whether the short code device confirmation is
sent, as Section 8.6 does for suites 0x0001 to 0x0005. Two developers may choose the same private
value; the bus does not tell their suites apart ([RFC9420], Section 17.1, has no registry for the
private range either).

### 4.11. Mandatory-to-Implement Cipher Suites

An implementation MUST support at least one of the cipher suites 0x0001 to 0x0006, and MUST state
which cipher suites it supports. A general-purpose implementation SHOULD support the suites 0x0001
to 0x0004, so that it can become a member of a group of any of them; suites 0x0005 and 0x0006 serve
groups that the national standards of their algorithms apply to. A device that supports one cipher suite
becomes a member only of groups of that cipher suite, because a group uses one cipher suite
(Section 4.1). TLS states in the same place which cipher suites an implementation MUST and SHOULD
implement ([RFC8446], Section 9.1).

## 5. Common Structures

```
uint16 LineIndex;                  /* position of a line in the group state tree */
opaque KeyRef[Nh];                 /* Section 10.4 */
opaque SessionRef[Nh];             /* Section 10.4 */
opaque EncapsulationRef[Nh];       /* Section 10.4 */

struct {
    opaque confirming_key[Nko];        /* Section 6.10 */
    uint16 epoch;
    opaque recovery_key_hash[Nh];      /* Section 6.5 */
} Group;

struct {
    LineIndex first;
    uint16 count;
} LineRun;

struct {
    LineIndex list<0..2^16-1>;      /* at most max_line_list_entries entries */
    LineRun runs<0..2^16-1>;        /* at most max_line_runs runs */
    opaque bitmap<0..2^16-1>;       /* empty or ceil(line_count / 8) bytes */
} LineSet;

opaque DisplayName<1..max_display_name_length>;   /* UTF-8 */

struct {
    opaque salt[Nsalt];
    DisplayName name;
} SaltedName;

enum : uint16 {
    echo(0x0001),
    device_description(0x0002),
    transfer_receipt(0x0003),
    object_transfer(0x0004),
    membership_request(0x0005),
    private_use_first(0xF000),
    private_use_last(0xFFFF)
} ApplicationProtocol;             /* Section 16.4 */

opaque TreeHash[Nh];               /* a node of the tree of lines, Section 6.2 */
```

- **Group.** The structure `Group` names a group in one epoch: the confirming key of that epoch, the
  number of the epoch and the hash of the recovery key (Section 6.5). It does not name the owner
  key of the epoch, which the confirming key confirms (Section 6.10). Epochs are numbered from zero
  ([GLOSSARY], Epoch). Everything the group owner approves names the group and epoch it is made in.
- **Group state number.** A group state is ordered by the pair (epoch, `group_state_number`), epoch
  first. `group_state_number` is a `uint32` within the epoch and begins at
  `first_group_state_number` in each epoch, so 0 is no group state number, as the serial number of a
  D-Bus message "must not be zero" ([DBUS], Message Protocol: Message Format). The value
  `closure_state_number` belongs to the group closure, which is the greatest group state of its
  epoch, and no other group state uses it. A message or packet with either value in a field
  `group_state_number` is malformed.
- **Key reference and session reference.** Outside a group state, a device is referred to by its
  key reference and a session by its session reference. Inside one group state, a group member is
  referred to by its line index; the same device can stand at another index in another group state.
- **Line set.** A set of line indexes of one group state, written in the shortest of three forms.
  Let `k` be the number of indexes, `r` the number of runs, the longest sequences of consecutive
  indexes in the set, and `b = ceil(line_count / 8)`. If `2k <= 4r` and `2k <= b`, the set is
  written as `list`: the indexes in increasing order, without repetition. Otherwise, if `4r < b`, it
  is written as `runs`: each run as its first index and its number of indexes, in increasing order;
  a run has `count` at least 1, ends below `line_count`, and the index after it, if there is one,
  is outside the set. Otherwise it is written as `bitmap` of exactly `b` bytes, where line `i` is bit
  `7 - (i mod 8)` of byte `floor(i / 8)` (the most significant bit first) and bits at and above
  `line_count` are zero. The other fields are empty, and an empty set has all three fields empty.
  The form is not chosen by the writer: one set has one encoding, and a LineSet in any other form,
  or with more than one field non-empty, is malformed. A receiver that does not know the
  `line_count` checks at once what is malformed for every `line_count` up to `max_members`, and the
  rest once it knows it. Since `b` is at most 8192, `list` holds at
  most `max_line_list_entries` indexes and `runs` at most `max_line_runs` runs. The set of every
  line is one run, and the set of every line but one is at most two. Roaring bitmaps keep each
  container as a sorted array of 16-bit integers, a bitmap or a list of runs, whichever is smallest
  [ROARING] [ROARING-RUNS]. The three fields take the place of a form tag, which the notation does
  not have (Section 2.3).
- **Display name.** UTF-8 [RFC3629], 1 to `max_display_name_length` bytes. The bus does not
  interpret it ([GLOSSARY], Display name): a device refuses a name that is not UTF-8 in a draft
  (Section 11.3), and does not check a name that it receives or proposes (Section 9.9). A SaltedName
  is a display name with a random salt that the group owner chooses for it, so that the name cannot
  be found by trying candidates against its hash.
- **Application data hash.** Nh bytes that the application gives the group owner to approve with the
  group state ([GLOSSARY], Application data hash). The bus neither computes nor interprets them and
  accepts any value. The application protocol defines what the data is, how it is hashed and how it
  reaches the devices.
- **Application protocol.** The number that tells the application how to read the payload of a
  transfer. The bus does not interpret it ([GOALS], goal 3) and takes every value. Values
  0xF000-0xFFFF are for private use within a group; other values are assigned as Section 16.4 says;
  0x0000 is reserved. [Application Protocols](application-protocols.md)
  defines 0x0001 to 0x0003, [Object Transfer](object-transfer.md) defines 0x0004, and [Membership
  Request](membership-request.md) defines 0x0005.

## 6. Group State Messages

### 6.1. Group State

Made and signed by the group owner with the owner key of its epoch.

```
struct {
    MessageHeader header;               /* kind = group_state */
    OwnerKeyConfirmation owner_key_confirmation;   /* of the epoch of the group state */
    uint32 group_state_number;          /* from first_group_state_number, below closure_state_number */
    LineIndex host;
    uint32 max_session_lifetime;        /* seconds */
    opaque group_name_hash[Nh];
    opaque application_data_hash[Nh];
    uint16 line_count;                  /* 1 .. max_members */
    opaque root[Nh];
    opaque key_root[Nh];
    opaque owner_signature[Nso];        /* with owner_key_confirmation.owner_key */
} GroupState;
```

- `owner_key_confirmation` holds the cipher suite of the group, the Group of the epoch and the owner
  key of the epoch (Section 6.10).
- `host` is the line index of the host; it is less than `line_count`.
- `max_session_lifetime` is the longest session lifetime in the group ([GOALS], goal 8), in seconds,
  at least `min_session_lifetime`; a GroupState with a smaller value is malformed (Section 3.5).
- `group_name_hash` is `RefHash("CPB group name", group_name)` over the SaltedName of the display
  name of the group (Sections 6.3 and 10.4).
- `application_data_hash` is the hash of the data of the applications that the group owner approves
  with the group state (Section 5). The bus neither computes nor interprets it: the application
  gives the value, and a device accepts any. Nh zero bytes mean that there is no such data.
- `line_count` is the number of lines, the tree size that an inclusion proof needs
  ([RFC9162], Section 2.1.3.2).
- `root` is the root of the tree of lines (Section 6.2).
- `key_root` is the root of the key tree, over the key references of the same lines (Section 6.8).

A group state verifies over a Group if its `owner_key_confirmation` verifies over that Group
(Section 6.10) and `owner_signature` verifies with `owner_key_confirmation.owner_key`. An epoch has
one owner key: the group owner confirms no second one ([GOALS], Assumptions, 1), and the first group
state of an epoch that a device takes, or that the group owner approves on it (Section 11.3), gives
it the owner key of that epoch. From then on it takes no group state of that epoch with another
`owner_key`. It compares the keys, not the confirmations.

Two group states with the same group and `group_state_number` are the same group state if their
`to_be_signed` bytes are equal; a device that keeps only a hash keeps
`RefHash("CPB group state", to_be_signed)`.

The group states of an epoch are numbered one after another: the first has the number
`first_group_state_number`, and the group state approved after group state N has the number N + 1.
The numbers begin anew in each epoch, so a number names a group state only together with its epoch.
In an AnnouncementWithLine the epoch stands beside the number (Section 7.5); in a setup, data or
line packet it is the epoch of the key (Sections 9.5 and 9.13); and the number in a state request
packet is only given back in the answer (Sections 9.7 and 9.11). All group states of one epoch name
the same device key as host: the group owner approves each of them on that host, and the host
changes only with the epoch (Section 11.6). Two devices on which the first group state of the same
epoch was approved would have one number approved twice, which the group owner does not do ([GOALS],
Assumptions, 1). A device that holds a group state takes no group state of the same epoch with
another host (Section 7.4). The first group state of an epoch that a device takes may name any host.

### 6.2. Group State Lines and Inclusion Proofs

```
struct {
    opaque member_key[Nkd];
    LineSet permissions;
    opaque display_name_hash[Nh];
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
  `member_key`: the host gives the group owner no such group state to sign, and a FullGroupState or
  a group state update packet in which two lines have the same key is malformed.
- `permissions` is the set of line indexes of the receivers to which this group member may send
  transfers (Section 5); a message with a line whose set contains the member's own index is
  malformed. The host sends to every group
  member without an entry ([GLOSSARY], Permission), so the `permissions` of the host's line MUST be
  empty: a FullGroupState, a group state update packet, a HostLine or a bootstrap packet whose host
  line has any other is malformed.
- `display_name_hash` is `RefHash("CPB display name", name)` over the SaltedName of the group
  member's display name (Sections 6.3 and 10.4).
- The tree is the Merkle tree of [RFC9162], Section 2.1.1, over the encoded lines in order of
  line index, with the hash of the cipher suite: a leaf is `Hash(0x00 || line)`, a node is
  `Hash(0x01 || left || right)`.
- An inclusion proof is checked as in [RFC9162], Section 2.1.3.2, with `line_index` as the leaf
  index and `line_count` of the signed GroupState as the tree size. A device takes a line only with
  a proof that leads to the signed root.

A line has no signature of its own. The number and the host of the group state are in the signed
GroupState and are not repeated in the line.

### 6.3. Display Names

Made by the group owner; each name is protected by its hash, that of the group in the signed
GroupState and that of a group member in its line. A DisplayNames is never sent on the network: it
is part of the full group state (Section 6.4). A group member gets the name of the group and its own
name from the host (Section 9.7) and the name of each device it exchanges packets with from that
device (Section 9.13).

```
struct {
    MessageHeader header;               /* kind = display_names */
    SaltedName group_name;
    SaltedName member_names<0..2^32-1>;   /* one per line, in order of line index */
} DisplayNames;
```

`member_names` has exactly `line_count` entries. The receiver takes a DisplayNames only if the hash
of `group_name` equals `group_name_hash` of the GroupState and the hash of each entry equals
`display_name_hash` of the line of the same index (Section 6.2).

### 6.4. Full Group State

What the host holds of the group state it hosts, and what a group copy carries (Section 11.5). It is
never sent on the network: a device takes it only from a group copy that the application gives it,
or makes it itself when the group owner approves a group state on it (Section 11.3).

```
struct {
    MessageHeader header;               /* kind = full_group_state */
    GroupState group_state;
    GroupStateLine lines<0..2^32-1>;    /* line_count lines, in order of line index;
                                           at most max_members */
    DisplayNames display_names;
} FullGroupState;
```

The message has no signature of its own: the receiver computes the root and the key root over
`lines`, compares them with the signed GroupState, and checks `display_names` as Section 6.3 says.
The host keeps the FullGroupState of the group state it hosts in nonvolatile memory, so that after a
restart it still checks each announcement with the line it holds (Section 7.5) and makes a HostLine
(Section 7.4); Section 13.3 gives its size.

### 6.5. Owner Key Update

Every Group names, by its hash, the recovery key before that key is used, and only that key moves
the group to the next epoch: it reveals itself in the owner key update and signs it, and is then the
confirming key of that epoch (Section 6.10). The update names in its turn the hash of the recovery
key after it.

```
struct {
    CipherSuite cipher_suite;
    opaque public_key[Nko];             /* Nko of cipher_suite */
} RecoveryKey;

struct {
    MessageHeader header;               /* kind = owner_key_update */
    CipherSuite cipher_suite;
    Group group;                        /* epoch w */
    RecoveryKey confirming_key;         /* of epoch w + 1, named by group.recovery_key_hash */
    opaque recovery_key_hash[Nh];       /* names the confirming key of epoch w + 2 */
    opaque owner_signature[Nso];        /* with confirming_key */
} OwnerKeyUpdate;
```

- The recovery key hash is `RefHash("CPB recovery key", recovery_key)` over the encoded RecoveryKey
  (Section 10.4), so it covers the cipher suite of the key as well as the key. `cipher_suite` stands
  before `public_key` in RecoveryKey because it sets the key's length. In this version of the
  specification `confirming_key.cipher_suite` MUST equal `cipher_suite`, and a device MUST NOT take
  an owner key update that names another suite.
- The recovery key of an epoch is another key than its confirming key. A device MUST NOT take a Group,
  whatever message it comes with, whose `recovery_key_hash` equals
  `RefHash("CPB recovery key", recovery_key)` over the RecoveryKey of the suite of the group and the
  `confirming_key` of that Group. A recovery key is not open before the owner key update that reveals
  it, while a confirming key is; and a key named again after its update would sign two owner key
  updates ([GOALS], Assumptions, 1).
- The update is signed with `confirming_key.public_key` over the `SignatureContent` of the cipher
  suite and the Group of epoch w (Section 3.4). It does not state w + 1: the device counts it.
- An OwnerKeyUpdate is a link. A device that holds the Group G of epoch w takes a link only if the
  link's `group` equals G, `G.epoch` is below `max_epoch`, the link's `cipher_suite` and
  `confirming_key.cipher_suite` are the suite of its group,
  `RefHash("CPB recovery key", confirming_key)` equals `G.recovery_key_hash`, the link's
  `recovery_key_hash` differs from `G.recovery_key_hash`, and the signature verifies with
  `confirming_key.public_key`. It then holds the Group of epoch w + 1, made of
  `confirming_key.public_key`, `G.epoch + 1` and the link's `recovery_key_hash`, and moves into
  that epoch. A list of OwnerKeyUpdate values is in order of epoch, each link's `group` equal to the
  Group that the link before it reached.
- By itself an owner key update changes neither the host, nor the group members, nor the permissions
  ([GOALS], Group Life Cycle, step 8). It does not name the owner key of epoch w + 1: every group
  state of that epoch brings that key with its confirmation (Section 6.10).

A device takes an owner key update from anyone, on its own in the clear or inside another message,
since its owner signature does not depend on who delivers it. A group member that takes one on its
own holds the Group of the next epoch, ends its session and begins a new one in that epoch
(Section 7.1), and obtains the group state of that epoch from the host as after any later epoch
(Sections 9.6 and 9.11). A host that takes one from the network, which was not made on it, stops
being the host at once (Section 11.6).

The group owner makes the first recovery key at the creation of the group and a new one at each
owner key update, and keeps each recovery key apart from the current owner key ([GOALS], System
Components). A recovery key signs at most four things: once, when it is made, the proof that it is
the recovery key of its Group (Section 6.9); the group closure of its epoch, if the group owner
closes the group or signs a closure in advance (Section 6.6); the owner key update that reveals it;
and once, as the confirming key of the epoch it begins, the confirmation of the owner key of that
epoch (Section 6.10). The bus holds none of these keys. The group owner destroys the owner key of an
epoch that has ended, and the confirming key of an epoch once a group copy made after its
confirmation, or after the end of that epoch, is saved outside the host ([GOALS], goal 10). In KERI
each key ends the same way: "Finally on the following rotation that keypair is discarded" ([KERI],
Section 4.2). This is the pre-rotation of KERI: each establishment event "cryptographically commits
to a new set of rotation keys but without exposing them", and a rotation event "MUST include a list
of the set of pre-rotated public keys (not their digests) thereby exposing them and MUST be signed
by a set of private keys from these newly exposed newly controlling but pre-rotated keypairs"
([KERI], Sections 1.3 and 1.5.2). A party that holds the owner key of an epoch but not the recovery
key can approve group states of that epoch only, until the update, and can neither move the group to
a key of its own nor close it (Section 15).

### 6.6. Group Closure

```
struct {
    MessageHeader header;               /* kind = group_closure */
    CipherSuite cipher_suite;
    Group group;                        /* the last epoch */
    RecoveryKey closing_key;            /* named by group.recovery_key_hash */
    opaque owner_signature[Nso];        /* with closing_key */
} GroupClosure;
```

The group closure is the group state with number 2^32 - 1 of its epoch; the number is implied by the
kind. It carries the group, through the kind the number, and the recovery key that signs it.

- It is an ordinary signed message (Section 3.4), signed with the recovery key of `group`, which
  it reveals in `closing_key`, as an owner key update is signed (Section 6.5). A group closure is
  thus an owner key update to no further key, as KERI removes the transferability of an identifier
  "via a rotation event that rotates to a null set (empty list) of pre-rotated public keys"
  ([KERI], Section 1.5.2).
- A device takes the group closure only in the epoch of `group`: when it holds that Group,
  `RefHash("CPB recovery key", closing_key)` equals its `recovery_key_hash`,
  `closing_key.cipher_suite` is the suite of the group and the signature verifies with
  `closing_key.public_key`. A device of an earlier epoch first passes the epochs it missed by the
  owner key updates (Section 6.5), which it takes from the host or from anyone, and discards a group
  closure of a later epoch until then. This holds too for a group member that waits for owner key
  updates the host no longer keeps (Section 9.8): without them it does not learn from the bus that
  the group is closed. Anyone may deliver the group closure and the owner key updates that lead to
  it.
- A device that takes the group closure stops ([GOALS], goal 10), whether it is a group member or a
  device that has been bootstrapped: it records in nonvolatile memory that it took the group
  closure, ends its session at once, erases its session private key and the keys of its pipes, and
  takes no further step of the bus in that group, also after a restart.
- The host is the one exception. It too records in nonvolatile memory
  that it took the group closure and ends its session, but from then on, also after a restart, it
  only brings group members that fell behind to the epoch of the group closure and gives them the
  group closure ([GOALS], goal 10). It announces sessions and answers the session announcements of
  group members (Section 7.1); to a session of a group member it sends, in the clear, the owner key
  updates it keeps from that group member's epoch on, none to one of the epoch of the group closure,
  and then the group closure, or an update unavailable packet when it does not keep them
  (Section 9.8). It certifies no group state and takes no group state, HostLine or packet. It stops
  as any device does when it holds evidence that its own key is copied (Section 7.3), or as
  Section 13.2 says when its boot count reaches its largest value; nothing else ends this.

The group owner signs the group closure on the host, or on a device that is to become the host
(Section 11.6), with the recovery key of the current epoch (Section 11.1), when it closes the
group or in advance. That device gives the finished message to the application, does not keep it and
does not take it by making it: the group closes when that message is delivered to the host or to any
group member. A closure signed in advance names the epoch it was signed in, and an owner key update
leaves it behind. A group member that has passed an epoch takes no closure of that epoch; a device
still in it takes it, since the group owner approved it (Section 15).

### 6.7. Group State Certificate

Made and signed by the host of a group state with its device key, as a whole.

```
struct {
    MessageHeader header;               /* kind = group_state_certificate */
    CipherSuite cipher_suite;
    Group group;
    uint32 group_state_number;
    LineIndex host;
    uint32 host_number;
    LineSet suspended;
    LineSet revoked;
    opaque host_signature[Nsd];
} GroupStateCertificate;
```

- `group_state_number` names the group state the host certifies, and `host` is the host's line index
  in that group state.
- `host_number` grows with each group state certificate of the same group state. A group member keeps
  in nonvolatile memory the `host_number` of the last group state certificate it accepted and
  `RefHash("CPB group state certificate", to_be_signed)` of it. For the group state it holds, it
  takes a group state certificate only if its `host_number` is above that number, or equals it with
  the same hash while it has taken none in its current session, so that no host can swap one
  group state certificate for another under the same number. For a group state it has just taken, it
  takes the first group state certificate whatever its number. A group state certificate it does not
  take applies neither its suspensions nor its key revocations; evidence packets are taken as
  Section 7.3 says, whatever group state certificate they follow (Section 9.14).
- The host keeps in nonvolatile memory the last group state certificate it issued, with its
  `host_number`, and writes it there before it sends it, so that after a restart it certifies only
  under a higher `host_number` ([GOALS], Assumptions, 5).
- A host that takes a group state that names it as host issues the first group state certificate of
  it at once, before it answers any session announcement or state request: with no line in
  `suspended`, and in `revoked` the line of each device of that group state whose key it keeps as
  copied (Section 7.3). If it lost power before it had stored that certificate, it issues it at its
  next startup in the same way.
- `suspended` is the set of line indexes of group members whose outgoing transfers are suspended
  (Section 5). The host suspends only other group members ([GOALS], goal 9): a GroupStateCertificate
  whose `suspended` holds `host` is malformed.
- `revoked` is the set of line indexes of group members whose key the host revokes because it keeps
  it as copied, by copied key evidence or by the key reference alone ([GOALS], goal 8; Section 7.3).
  It carries no evidence: the host sends the evidence that it holds to each group member that
  exchanges packets with that device, in evidence packets (Section 9.14). A revocation holds a group
  member back from that device for as long as it stands: while the group state certificate it holds
  lists a line in `revoked`, the group member exchanges no packets with that device (Section 7.5),
  and when a later group state certificate no longer lists the line, it deals with the device again,
  as with a suspension that the host lifts. A group member refuses a device for good only on
  evidence it has taken and checked itself about the key of a line it holds (Section 7.3); the
  revocation also tells it that the host owes it that evidence, if it holds it. The host revokes
  only the keys of other group members: a GroupStateCertificate whose `revoked` holds `host` is
  malformed, and a host that holds evidence about its own key stops (Section 7.3).

### 6.8. Key Tree and Proof of Absence

The key tree of a group state shows that a key is not in it. It is the Merkle tree of [RFC9162],
Section 2.1.1, with the hash of the cipher suite, over the key references
`RefHash("CPB key reference", member_key)` of all `line_count` lines, sorted in increasing order as
unsigned big-endian numbers: a leaf is `Hash(0x00 || key reference)`. No two lines have the same key
(Section 6.2), so no two leaves are equal. The order of the leaves is not that of the lines, which
is free. The host computes the key tree from the lines; a group member does not need it.

```
struct {
    KeyRef key;
    InclusionProof proof;               /* line_index is the position in the key tree */
} ProvenKey;

struct {
    ProvenKey neighbors<0..2^16-1>;     /* none, one or two */
} KeyAbsenceProof;
```

A KeyAbsenceProof shows that a key reference K is not a leaf of the key tree of a group state if each
inclusion proof leads to its `key_root` with its `line_count` as the tree size ([RFC9162],
Section 2.1.3.2) and the neighbors are one of:

- two leaves at positions i and i + 1 whose keys are below and above K;
- one leaf at position 0 whose key is above K; or
- one leaf at position `line_count` - 1 whose key is below K.

A KeyAbsenceProof that shows an absence has one of these shapes, and any other shape is malformed;
one that stands beside a line the message carries has no neighbors (Sections 7.4 and 9.7). DNSSEC denies the existence of a name in the same
way: the NSEC records of a zone "form a chain of authoritative owner names in the zone", which "is used
to provide authenticated denial of existence for DNS data" ([RFC4034], Section 4), and the last record
of the chain names the first name of the zone ([RFC4034], Section 4.1.1). Here the first and the last
leaf stand alone, since the tree size shows that no leaf lies before the first or after the last.

### 6.9. Recovery Key Proof

```
struct {
    MessageHeader header;               /* kind = recovery_key_proof */
    CipherSuite cipher_suite;
    Group group;                        /* the Group whose recovery_key_hash names the signing key */
    opaque owner_signature[Nso];        /* with the recovery key of group */
} RecoveryKeyProof;
```

- It is an ordinary signed message (Section 3.4), signed with the recovery key of `group`. Its
  kind is in the signed bytes, so it is never taken for an owner key update, a group closure or an
  owner key confirmation, which the same key signs.
- It is made once for each Group, when the recovery key of that Group is made: at the creation of
  the group for the Group of epoch 0 (Section 11.2), and at each owner key update for the Group of
  the new epoch, with the new recovery key (Section 11.4). It shows that the group owner holds the
  private key that `recovery_key_hash` names, as a proof of possession shows that a subject holds
  "the private key corresponding to the public key for which a certificate is requested" ([RFC4211],
  Section 4).
- It does not carry the public key. The verifier gets the public recovery key from the application
  and takes the proof only if `cipher_suite` is the suite of the group,
  `RefHash("CPB recovery key", recovery_key)` over the RecoveryKey of that suite and key equals
  `group.recovery_key_hash`, and the signature verifies with that key.
- It is never sent on the network: it travels inside a group copy (Section 11.5), where it shows a
  device that is to become the host that the copy belongs to the group of whoever holds that
  recovery key.

### 6.10. Owner Key Confirmation

```
struct {
    MessageHeader header;               /* kind = owner_key_confirmation */
    CipherSuite cipher_suite;
    Group group;                        /* of the epoch of owner_key */
    opaque owner_key[Nko];              /* the owner key of that epoch */
    opaque confirming_signature[Nso];   /* with group.confirming_key */
} OwnerKeyConfirmation;
```

- It is an ordinary signed message (Section 3.4), signed with the confirming key of `group`. It
  verifies over a Group if `cipher_suite` is the suite of the group, `group` equals that Group and
  `confirming_signature` verifies with `group.confirming_key`.
- It is made once in each epoch, with the first approval of a group state in that epoch (Section
  11.3), for an owner key that serves that epoch alone. The Group does not name that key, so the
  same owner key update made on another device leads to the same Group (Section 11.4).
- It is never sent on its own: every group state of the epoch carries it (Section 6.1), so whoever
  takes a group state has with it the key that verifies it. DNSSEC divides its keys in the same way:
  "the private key corresponding to a key signing key will sign a zone signing key, which in turn
  has a corresponding private key that will sign other zone data" ([RFC4033], Section 2).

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

Of the cipher suite and the Group only the epoch is on the wire; the signed `SignatureContent` holds
them whole (Section 3.4). A device signs its announcement over the Group of the epoch it holds and
writes that epoch in `epoch`. The receiver checks the signature over exactly one Group, the one of
`epoch`, and discards the announcement if it keeps no Group of that epoch; a group member keeps only
the Group of the epoch it holds. The epoch in the clear lets the receiver choose the Group without
trying each one, as the epoch in a DTLS 1.3 record lets the receiver choose the keys: "the epoch
determines the keys" and "the epoch bits unambiguously indicate the correct key to use" ([RFC9147],
Section 4.2.2). Since `epoch` is also in the Group under the signature, a changed `epoch` makes the
signature fail. The receiver finds the key of `device` in the line that comes with the announcement
(Section 7.5) or, for a host, in the host's line it holds (Sections 7.4 and 9.7).

A device ends each session at the latest when `max_session_lifetime` of the group state it holds has
passed since the session began, and then begins a new one; the application may end it sooner
([GOALS], goal 8). A session also ends when the device restarts, at an owner key update (Section
6.5), when a key of the session reaches its limit (Section 9.2), when the device raises its boot
count (Section 7.3), when it begins a new one for lack of room for one more device (Section 7.5),
when the device stops, and when the host takes the group closure, which ends its session and does
not stop it (Section 6.6). When its session ends, a device MUST erase its session private key and
the keys of its pipes (Section 7.2); it keeps the session key pair only in volatile memory. In the
new session it exchanges packets with devices other than the host only as Section 9.5 says.

The host also serves group members of earlier epochs: it keeps the Group of every epoch whose
owner key update it holds, which names that Group, and Groups of earlier epochs in which it has been
the host, as many as it has room for (Section 13.3), and checks the announcement of a group member
over the Group of its `epoch`. The host sends one SessionAnnouncement for its session, of its own
epoch and signed over the Group of that epoch. A group member of an earlier epoch keeps no Group of
that epoch and discards it. The host answers the announcement of such a group member with an
addressed session announcement of the group member's epoch, signed over the Group of that epoch, and
the keys of their pipe (Section 10.2) use that Group. The group member therefore learns of a new
session of the host only when it announces a session of its own. The host brings the group member to
its current epoch if it holds the owner key updates from that epoch on (Section 9.7), and otherwise
sends it an update unavailable packet (Section 9.8).

### 7.2. Addressed Session Announcement

Made once for each pipe by a device in answer to a session announcement of a device it exchanges
packets with; it addresses one session of that device. Two devices exchange packets, and so make addressed session
announcements to each other, if, in the group state they hold:

- a permission links them in either direction;
- one of them is the host of that group state: the host sends every group member its state packets
  (Sections 9.6 and 9.7) and, to one of an earlier epoch, an update unavailable packet
  (Section 9.8); or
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
Section 7.3 says for an announcement signed with its own device key. It draws no answer either,
neither the announcement the device holds (Section 7.3) nor a KeyNotInGroup (Section 7.6). The two
kinds take the place of one announcement with an optional addressee (Section 2.3).

A pipe ends when either of its sessions ends (Section 7.1), when the device takes a later session
announcement of the other device (Section 7.5), and when a group state it takes no longer lets the
two exchange packets (above). The host holds every line and ends such a pipe at once. A group member
that takes a group state holds no line of the other devices in it yet: in a pipe with a device other
than the host of that group state it sends nothing, and takes nothing but a line packet, until it
holds the line of that device in that group state (Sections 7.5 and 9.13), and then it ends the pipe
if no permission links the two. When a pipe ends, the device MUST erase its keys and the shared
secrets of both encapsulations (Section 10.2), so that no packet sealed under them is taken again;
if it takes an announcement of that session of the other device again, it answers it as for a new
pipe, with a new encapsulation. The highest boot count it has taken from that device it remembers
beyond the end of the pipe (Section 7.5).

### 7.3. Copied Key Evidence

Made by whoever holds two session announcements of one device ([GOALS], goal 8). It has no signature
of its own: the two announcements carry theirs, and who brings the evidence does not matter. It
travels as a message of its own and inside an evidence packet (Section 9.14).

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
  announcement carries only its epoch, not the Group (Section 7.1); `announcement` is read by its own header and
  `length`. Both announcements are of the cipher suite `cipher_suite`: a device key belongs to one
  cipher suite, and each SignatureContent takes that suite.
- The evidence is valid if both announcements name `RefHash("CPB key reference", device_key)` as
  `device`, each has the `epoch` of the `group` beside it, have the same `boot_count`, have different `session_key` values, and both signatures
  verify with `device_key` over their own `SignatureContent`. The Groups of the two announcements may
  differ, for example in epoch: a device keeps its key in every epoch, so two announcements under one
  key are evidence whichever epochs they name.

A group member that receives a session announcement of a device with a lower `boot_count` than an
announcement of that device it already holds MUST send the announcement it holds, as it is, to that
device ([GOALS], goal 8), unless it keeps that device's key as copied, in which case it sends the
device nothing: the announcement keeps the device's own signature, and nothing new is signed. The
announcement sent back travels alone, without a line (Section 7.5). A device that receives a
SessionAnnouncement or AddressedSessionAnnouncement whose signature verifies with its own device key
and whose `boot_count` is above its own MUST raise its boot count in nonvolatile memory to that
value and announce a session with it. The two announcements with that boot count are then the
evidence of this section, as are its own announcement and one under its own key with the same
`boot_count` and another `session_key`, which needs no higher boot count; the device holds it in
nonvolatile memory and stops: it ends its session at once, erases its session private key and the
keys of its pipes, and takes no further step of the bus in that group, also after a restart. It
returns only by bootstrapping with a new device key ([GOALS], goal 8). The device acts as a monitor
of Certificate Transparency does, which watches the log "for correct behavior, for certificates of
interest, or for both" ([RFC9162], Section 8.2), with its own key as the entry of interest. A device
takes an announcement that makes such evidence, and has room for evidence about its own key at all
times.

A group member takes copied key evidence only about the key of a line it holds: its own, that of the
host, or that of a device whose session it holds (Section 7.5); the host takes it about the key of
any line of its group state. A device discards other evidence without checking it. A group member
that takes evidence reports it to the application and, unless the evidence came from the host in an
evidence packet (Section 9.14), sends it at once to the host as a message of its own; from then on
it keeps in nonvolatile memory only the key reference of the copied key, not the evidence ([GOALS],
goal 8; Assumptions, 5). A group member that still holds evidence it has not sent to the host of the
group state it holds, as after a restart or as a former host (Section 11.6), sends it in the same
way once it takes an announcement of that host. The host does not confirm it. A group member accepts
nothing from a device whose key it keeps as copied and sends it nothing. The host does not bootstrap
a device whose key it keeps as copied: it answers no announcement of a new device with that key and
holds no admission request for it (Sections 8.2 to 8.6). The host keeps the evidence itself, beside
the key reference if it has kept that as a group member, or only the key reference if it holds no
evidence any more; in each case it revokes
the key of that device, listing its line in `revoked` of the group state certificates it makes
(Section 6.7), and sends the evidence to each group member that exchanges packets with that device
(Section 9.14). It keeps the evidence as long as the group state it hosts has a line of that key.

### 7.4. Host Line

Delivers a group state that the group owner has approved to a device that does not hold it, with the
line of its host and the receiver's own line or the proof that its key is not in it. It carries the
owner key updates up to that group state, so that a receiver of an earlier epoch reaches it, and it
needs no session: anyone can bring a group member the group state that names a new host ([GOALS],
goal 10), and the host of a group state shows a removed device its removal
with it (Section 7.6).

```
struct {
    MessageHeader header;               /* kind = host_line */
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from the receiver's epoch on;
                                                      at most max_epoch */
    GroupState group_state;
    ProvenLine host_line;
    ProvenLine own_line<0..2^16-1>;     /* the receiver's, if group_state names it */
    KeyAbsenceProof own_absence;        /* of the receiver's key, if group_state does not name it */
} HostLine;
```

The group state can be of a later epoch than the one the receiver holds. `owner_key_updates` then
holds every owner key update from the receiver's epoch to the epoch of `group_state`, in order, as
in a group state update packet (Section 9.7); it is empty when both are of one epoch. The host makes
a HostLine only for a receiver whose epoch is not older than the oldest owner key update it holds
(Section 13.3). A receiver of an earlier epoch gets nothing from it: it takes an update unavailable
packet only from the host of the group state it holds (Section 9.8), and Section 15 says what
follows for it.

`own_line` holds the receiver's line with its inclusion proof if `group_state` names it, and is
empty otherwise. `own_absence` has no neighbors if `own_line` is not empty, and is otherwise the
proof that the receiver's key reference is not in `group_state` (Section 6.8); any other combination
makes the message malformed. The message is in the clear, so it carries no display name
(Section 6.3).

The message has no signature of its own: every owner key update and group state in it carries an
owner signature, so anyone may deliver it, as a group closure. The receiver checks it in this
order, and discards the whole message at the first check that fails:

1. It reads `owner_key_updates` one link at a time and checks each link as Section 6.5 says, the
   first over the Group it holds, each later one over the Group the link before it reached, which it
   holds as a candidate only (Section 13.3).
2. `group_state` verifies over the Group reached by the last link, or over the Group the receiver
   holds if the list is empty. If the receiver has the owner key of that epoch, `group_state` has
   the same `owner_key` (Section 6.1).
3. `group_state` is later than the group state the receiver holds. The receiver MUST NOT take
   another group state (Section 6.1) with the epoch and number of the one it holds, and MUST report
   it to the application, whatever the rest of the message holds.
4. `host_line.proof.line_index` equals `group_state.host`, and the inclusion proof leads to
   `group_state.root` (Section 6.2). If `group_state` is of the epoch of the group state the
   receiver holds, `host_line.member_key` is the device key of the host of that group state (Section
   6.1).
5. If `own_line` is not empty, its `member_key` is the receiver's device key and its inclusion proof
   leads to `group_state.root`; otherwise `own_absence` shows that the receiver's key reference is
   not in `group_state` (Section 6.8).

The receiver then moves into the epoch it reached and takes `group_state`, the line of its host and
its own line, as from a group state update packet (Section 9.7); its transfers end, as with any new
group state ([GOALS], goal 3), and if it has reached a later epoch, it begins a new session there
([GLOSSARY], Session). It takes the group state certificate, the group name and its own display name
from the host of `group_state` (Sections 9.6 and 9.11). A HostLine whose group state is not later
than the one the receiver holds changes nothing: the receiver keeps its group state certificate, its
transfers and its session. The group owner does not approve two group states with the same number
([GOALS], Assumptions, 1), so another group state under the number of the one the receiver holds
shows that the owner key of that epoch is stolen or that the group owner has made an error; the next
owner key update ends the use of that owner key (Section 11.4). A receiver whose key `own_absence`
shows absent is removed, unless it is a new device that no group state it held has named, as Section
9.7 says. A device that `group_state` names as host takes that group state only by an approval of the
group owner on it (Section 11.3), and discards a HostLine whose `group_state` names it as host. A host that takes a HostLine whose
`group_state` names another host, which check 4 lets it do only while it holds no group state of the
epoch the message reaches, stops being the host at once and goes on as Section 11.6 says of the
former host. With `default_kept_owner_key_updates` owner key updates, the default number the host
keeps, and the receiver's line, a HostLine is at most 78 998 bytes in suite 0x0001 and 4 225 908
bytes in suite 0x0002.

The host itself sends a HostLine in two cases besides that of Section 7.6, each only once it has
stored a group state certificate of its group state (Section 6.7):

- A device that becomes the host of a group state, not having been the host before, sends one to
  each other group member of that group state, with that group member's line. `owner_key_updates` is
  the owner key updates made on that device, from the latest Group of the group copy it took on
  (Section 11.6). To a group member whose session the host holds in a later epoch than that of its
  group state, it owes this HostLine as in the case below.
- A host sends one to a group member whose announcement does not come with its line in the group
  state the host holds, once for each session of that group member, before it answers the
  announcement. The announcement comes with that line if (`group_state_epoch`, `group_state_number`)
  is the pair of the host's group state and the inclusion proof leads to its root (Section 7.5); an
  announcement of an earlier epoch that comes with it draws no HostLine, since the group member
  holds all that one would bring. An announcement without a line may be that of a former host that
  has not learned of the change (Section 11.6). In this HostLine `owner_key_updates` holds the
  updates from the epoch of the announcement on. While the host's group state is of an earlier epoch
  than the announcement, the group member could not check it (check 2), and the host answers the
  announcement and owes the HostLine until it holds a group state of that epoch or a later one;
  Section 15 says what this means for the group member. A host that has not stored a certificate yet
  answers the announcement and sends the HostLine once it has. It owes the HostLine no longer once
  the group member has shown its line in the host's group state or its session has been replaced or
  has ended. A new device that the host has bootstrapped announces itself without a line too, and
  gets its first group state in a group state update packet instead (Section 9.9).

A group member that both cases reach gets one HostLine, not two, and a device whose key the host has
revoked or keeps as copied gets none. If the group member then sends the announcement of the same
session again with its line in the host's group state, the host sends it the same addressed session
announcement again, byte for byte, since the group member may have discarded it before it knew the
host. The host keeps in volatile memory to whom it still owes a HostLine; after a restart the next
announcement of the group member brings it up again. A device that stays the host when its group
state changes tells the group members of it with packets, as Sections 9.6 and 9.7 say.

### 7.5. Announcement with Line

Carries a session announcement or an addressed session announcement together with the line of its
sender, so that a group member need not keep the lines of other group members.

```
struct {
    MessageHeader header;               /* kind = announcement_with_line */
    uint16 group_state_epoch;           /* of the group state of `line` */
    uint32 group_state_number;          /* of the group state of `line` */
    ProvenLine line;                    /* the sender's */
    opaque announcement[...];           /* a whole SessionAnnouncement or
                                           AddressedSessionAnnouncement */
} AnnouncementWithLine;
```

A device sends each session announcement and addressed session announcement inside an
AnnouncementWithLine with its own line in the group state it holds, which (`group_state_epoch`,
`group_state_number`) names. The epoch of that group state is that of the announcement or, after an
owner key update that the device took on its own, an earlier one (Section 6.5); an
AnnouncementWithLine whose `group_state_epoch` is above `epoch` of its `announcement` is malformed.
The line stands beside the signed announcement and not under its signature: the owner signature over
the root of the tree authenticates it (Section 6.2), as a certificate in TLS is authenticated by its
issuer and not by the key it names ([RFC8446], Section 4.4.2). An announcement sent back (Section
7.3) or carried as evidence travels alone. A new device that no group state names yet sends its
announcements to its host alone; the host checks them with the key of the new device announcement
(Section 8.2). The host sends its own announcements alone too: a group member checks them with the
host's line it holds, and a group member of an earlier epoch (Section 7.1) could not use a line of
the host's latest group state.

A group member that has taken and stored a later group state of the epoch of its session sends the
SessionAnnouncement of its session once more to all devices, the same bytes, in an
AnnouncementWithLine with its line in that group state. So does a new device that has taken the
first group state that names it, and a former host that the new group state names as a group member;
in a later epoch the announcement of the new session takes its place (Section 7.1). A receiver that
has a pipe with that session takes the line and keeps the pipe; it sends no addressed session
announcement, except the host as Section 7.4 says.

A device holds at most one session of each other device. It takes a session announcement or an
addressed session announcement of a device whose session it holds only if it is of that same
session, with the same `boot_count` and `session_key`, or has a higher `boot_count`; with the same
`boot_count` and another `session_key` the two are copied key evidence, and with a lower
`boot_count` the device sends back the one it holds (Section 7.3). An announcement with a higher
`boot_count` replaces the session it holds and ends the pipe with the earlier one (Section 7.2).

For each device key from which it has taken such an announcement in its current session, a device
remembers the highest `boot_count` it has taken. It keeps that in volatile memory until its own
session ends (Section 7.1), also when the pipe has ended for another reason (Section 7.2) and when
the group state it holds no longer links the two or no longer names that key. While it holds no
session of that device, it discards an announcement with a lower `boot_count` than the one it
remembers and sends nothing back, since it holds no announcement to send; one with the same or a
higher `boot_count` it takes by the checks of this section, as for a new pipe. A boot count it
remembers is no copied key evidence (Section 7.3). When its own session ends without a restart or an
owner key update, its pipes end (Section 7.2), but the device keeps the announcements it holds of
other devices, except those that a lack of room makes it forget (below), and the paragraph above
goes on applying to them; it forgets every boot count it remembers, which matters only for the
devices whose session it holds no longer. At a restart and at an owner key update it forgets the
announcements it holds too: a session does not outlast its epoch (Section 7.1). How many keys a
device remembers is a build parameter of the implementation, no less than the number of devices
whose sessions it can hold at once; it never drops one silently. When there is no room to remember
one more device key, the device discards the announcement and begins a new session, in which it
remembers none yet.

A group member that has no room for the session of one more device discards the announcement of a
device whose session it does not hold. If that announcement has passed the checks of this section
and `Encap` accepts its `session_key` (Section 4.9), and the group member holds sessions of devices,
other than the host, that have not shown their line in the group state it holds since it took that
group state, in an AnnouncementWithLine or a line packet (Section 9.13), it MUST forget all those
sessions, with their announcements and lines, and begin a new session. The device that found no room
answers the announcement of that session, and then there is room for it; a device whose session it
forgot sees a higher `boot_count`, ends its pipe and answers too. If the group member holds no such
session, it sends nothing and goes on with its own session.

A group member checks the announcement of the host of the group state it holds with the line of that
host it holds (Sections 7.4 and 9.7), and takes it only if it does not keep the host's key as copied
(Section 7.3). For any other device it takes the announcement only if:

1. (`group_state_epoch`, `group_state_number`) is the pair of the group state it holds; with a later
   pair (Section 5) it discards the message and asks the host for that group state with a state
   request packet (Section 9.11), and with an earlier one it discards the message;
2. `RefHash("CPB key reference", line.line.member_key)` equals `device` of the announcement, and the
   inclusion proof leads to the root of that group state (Section 6.2);
3. a permission in that line or in its own links the two (Section 7.2);
4. it does not keep that key as copied, holds no evidence about it that it has checked
   (Section 7.3), and the group state certificate it holds does not list that line in `revoked`
   (Section 6.7); and
5. the signature of the announcement verifies with `line.line.member_key` (Section 7.1).

An announcement of an epoch other than its own never meets these conditions, since the group member
keeps no Group of that epoch (Section 7.1). One of an earlier epoch draws no state request packet
either, whatever its pair.

It holds that line, and the announcement it may have to send back (Section 7.3), only for the
session of that device; a later group state takes the line from it, but neither the session nor the
announcement, even if it does not name that device. It neither checks nor holds the announcements of
devices it does not exchange packets with. Of lines, a group member keeps in nonvolatile memory only
its own line and the host's line, with the group state it holds (Section 6.1) and the host number
and hash of the last group state certificate it accepted (Section 6.7); Appendix C lists all it
keeps there. The host holds every line of its group state and checks each announcement with the line
it holds.

### 7.6. Removal Notice

Shows a device that the group owner has removed it from the group: a HostLine (Section 7.4) whose
group state, approved by the group owner and of a later number than the one the device holds, does
not name its key, with the proof of absence. The host has no pipe with a device that its
group state does not name, other than a new device it has bootstrapped (Section 7.2), so the exchange is in the clear, and it takes two steps, so
that a device that is still a group member never carries its group state with its announcement.

```
struct {
    MessageHeader header;               /* kind = key_not_in_group */
    KeyRef device;
    SessionRef session;
} KeyNotInGroup;

struct {
    MessageHeader header;               /* kind = announcement_with_state */
    GroupState group_state;             /* the latest the sender holds */
    ProvenLine line;                    /* the sender's, in group_state */
    opaque announcement[...];           /* a whole SessionAnnouncement */
} AnnouncementWithState;
```

1. A host that takes a session announcement of an epoch it serves (Section 7.1) whose `device` is
   neither the key reference of a line of its latest group state nor that of a new device it has
   bootstrapped answers with a KeyNotInGroup that names
   `device` and the session reference of `session_key`. It has nothing to check the announcement
   with, so the message has no signature: a forged one makes a device send one AnnouncementWithState
   and leads to nothing else.
2. A device that takes a KeyNotInGroup naming its key and its current session answers its sender, at
   most once in a session, with an AnnouncementWithState: its latest group state, its line in it
   with the inclusion proof, and its session announcement. The host of its group state may no longer
   be the host, so the answer goes to the device that asked; for the same reason a device that is
   the host itself answers too, since the group owner may have made another device the host (Section
   11.6). A new device that no group state it held has named, a host without a group state and a
   host that has taken the group closure discard a KeyNotInGroup.
3. The host checks the AnnouncementWithState: the epoch of `group_state` is one it serves (Section
   7.1), and `group_state` verifies over the Group of that epoch (Section 6.1); the epoch of the
   announcement is one from which on it holds every owner key update (Section 13.3); `group_state`
   is not later than the host's latest group state; the inclusion proof of `line` leads to its
   `root`; `RefHash("CPB key reference", line.line.member_key)` equals `device` of the announcement,
   which is not the key reference of a line of the host's latest group state; and the signature of
   the announcement verifies with `line.line.member_key` over the Group of its epoch. It then
   answers with a HostLine: the owner key updates from the epoch of the announcement, which is that
   of the device, to that of its latest group state, its latest group state, its own line as
   `host_line`, an empty `own_line` and, in `own_absence`, the proof of absence of the device's key
   reference in that group state (Section 6.8). A device of an epoch older than the oldest update
   the host holds gets nothing from it (Section 7.4).

The host answers no session of a key again, in either step, while it remembers that it has answered
it. It keeps for that only the key reference and the session reference of what it has answered in
its own session, in volatile memory; it stores nothing else for a device it does not name. It
remembers a bounded number of them: when there is no room for one more, it forgets the one it
answered first and may answer it again. A device that begins a new session is so answered again, and
an announcement given again is not.

The device takes the HostLine as Section 7.4 says. It then reports to the application that the group
owner has removed it, keeps that in nonvolatile memory, takes no further step in the group, even after
a restart, and returns to the group only by bootstrapping with a new device key. The owner
signature and the proof of absence show the removal, whoever delivers them.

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
code and its time limit in volatile memory only and closes it when the limit passes or when
bootstrapping succeeds. After a restart the host holds no open code. A code issued by the host names
the Group of one epoch, so the host closes such codes when it takes an owner key update. A code
issued by the new device names no Group and serves in any epoch.

### 8.2. New Device Announcement

The first message of bootstrapping, from the new device. The host MUST answer only if `binder` is
right (Section 10.3) and, for a code that names the new device,
`RefHash("CPB key reference", device_key)` equals the code's `new_device`. It answers no device
whose key its group state already names: such a device is bootstrapped again only once the group
owner has removed that key from the group, or with a new device key. It answers no new device either
while it holds no group state of its epoch (Section 11.4), since the bootstrap packet carries one
(Section 9.9); the code stays open. The same holds for a ShortCodeAnnouncement (Section 8.6).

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
    CipherSuite no_suite;               /* 0x0000, reserved (Section 16.3) */
    MessageKind code_kind;              /* bootstrapping_code or
                                           bootstrapping_code_named_device */
    CipherSuite cipher_suite;
    Group group;
    opaque to_be_signed[...];
} NewDeviceContentNamed;

struct {
    CipherSuite no_suite;               /* 0x0000, reserved (Section 16.3) */
    MessageKind code_kind;              /* bootstrapping_code_from_device or
                                           short_code_announcement */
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
`RefHash("CPB key reference", device_key)` equals the code's `host` and `cipher_suite` and `group`
equal those of the code.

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

The host takes it only if `code_number` is that of an open bootstrapping code of its own, `device`,
`session_key` and `boot_count` are those of the new device announcement it answered for that code,
`addressee` and `addressee_session` name the host and the session of its bootstrap host
announcement, and `device_signature` verifies with the new device's key over the cipher suite and
the Group of its bootstrap host announcement; it takes one for each new device announcement it
answered, and none of a device whose key it keeps as copied (Section 7.3). The two answers are two
kinds because their fields differ (Section 2.3). After them, the host and the new device exchange
the two bootstrap packets (Section 9.9).

### 8.5. Admission Requests

After the bootstrap acknowledgement, the host shows the new device to the application, so that the
group owner can approve a group state naming it ([GOALS], goal 2; Group Life Cycle, step 3). An
admission request is what the host holds about that device: its code number, its public key and the
display name it proposes in the bootstrap acknowledgement (Section 9.9). It is no message and does
not leave the host. The host holds it in nonvolatile memory until the group owner decides: until the
host takes a group state that names the key (Section 11.3), or the group owner refuses the device.
An owner key update does not change it. The host holds no admission request for a key that its group
state already names: it discards the bootstrap acknowledgement of a bootstrapping exchange with that
key, begun before the group state named it, and MAY end the exchange earlier. How many admission
requests a host holds is a build parameter of the implementation, at most `max_members`; a host that
holds that many answers no new device announcement and no short code announcement until the group
owner has decided on one of them.

The code number is that of the bootstrapping code (Section 8.2); after a short bootstrapping code,
which has no code number, it is `RefHash("CPB code number", pbkdf_salt)` over the salt of the new
device's ShortCodeAnnouncement (Section 8.6), which differs for each code the device issues. The
proposed display name decides nothing: the display name in force is the one the group owner
approves with the group state (Section 6.3).

### 8.6. Short Bootstrapping Code

A short bootstrapping code is a number that a person reads off a new device and enters on the host,
directly or through a group member that conveys it, as the setup passcode of Matter: eight decimal
digits, from 00000001 to 99999998, other than 11111111, 22222222, 33333333, 44444444, 55555555,
66666666, 77777777, 88888888, 12345678 and 87654321, which Matter also excludes ([MATTER-SDK],
`IsValidSetupPIN`: "SHALL be restricted to the values 0x0000001 to 0x5F5E0FE (00000001 to 99999998
in decimal), excluding the invalid Passcode values"). That leaves 99 999 988 codes; suite 0x0005 has
codes of eleven digits (below). The new device issues the code, chosen at random from them, and
shows it or has it printed on it; the code names neither the group nor the new device. It stands
beside the bootstrapping codes of Section 8.1, which it does not replace.

The code is checked with SPAKE2+ ([RFC9383]), and in suite 0x0005 with SESPAKE ([RFC8133], below).
The host is the Prover, which knows the code, and the new device the Verifier, which keeps only the
registration record made from the code, `w0` and `L`, not the code. The shared key of SPAKE2+ takes
the place of the code secret in the key of the bootstrapping exchange, beside the two encapsulations
of the suite (Section 10.2), so the packets of the exchange are as secret as those of any
bootstrapping exchange of the suite; the check of the code itself rests on the elliptic curve of
SPAKE2+ (Section 15).

```
struct {
    MessageHeader header;               /* kind = short_code_announcement */
    opaque device_key[Nkd];
    opaque session_key[Nks];
    uint32 boot_count;
    opaque pbkdf_salt[Ncs];
    uint32 pbkdf_iterations;
    opaque device_signature[Nsd];
} ShortCodeAnnouncement;

struct {
    MessageHeader header;               /* kind = short_code_host_announcement */
    CipherSuite cipher_suite;
    Group group;
    opaque device_key[Nkd];             /* the host's key */
    opaque session_key[Nks];
    uint32 boot_count;
    KeyRef addressee;                   /* the new device */
    SessionRef addressee_session;
    opaque encapsulation[Nenc];
    opaque share_p[Npe];                /* shareP of SPAKE2+, u_1 of SESPAKE */
    opaque device_signature[Nsd];
} ShortCodeHostAnnouncement;

struct {
    MessageHeader header;               /* kind = short_code_device_announcement */
    KeyRef device;                      /* the new device */
    opaque session_key[Nks];
    uint32 boot_count;
    KeyRef addressee;                   /* the host */
    SessionRef addressee_session;
    opaque encapsulation[Nenc];
    opaque share_v[Npe];                /* shareV of SPAKE2+, u_2 of SESPAKE */
    opaque confirm_v[Nvc];              /* confirmV of SPAKE2+; empty with SESPAKE */
    opaque device_signature[Nsd];
} ShortCodeDeviceAnnouncement;

struct {
    MessageHeader header;               /* kind = short_code_confirmation */
    KeyRef addressee;                   /* the new device */
    SessionRef addressee_session;
    opaque confirm_p[Npc];              /* confirmP of SPAKE2+, MAC_A of SESPAKE */
} ShortCodeConfirmation;

struct {
    MessageHeader header;               /* kind = short_code_device_confirmation */
    KeyRef addressee;                   /* the host */
    SessionRef addressee_session;
    opaque confirm_b[Ndc];              /* MAC_B of SESPAKE */
    opaque device_signature[Nsd];
} ShortCodeDeviceConfirmation;

struct {
    opaque label<1..2^8-1>;             /* "CPB short code" */
    CipherSuite cipher_suite;
    Group group;
} ShortCodeContext;
```

The SPAKE2+ ciphersuite, with its points M and N ([RFC9383], Section 4), follows the cipher suite of
the group:

| Cipher suite | SPAKE2+ ciphersuite | PBKDF2 | w0s and w1s |
| --- | --- | --- | --- |
| 0x0001, 0x0002, 0x0003 | P-256, SHA256, HKDF-SHA256, HMAC-SHA256 | HMAC-SHA256 | 80 bytes |
| 0x0004 | P-384, SHA512, HKDF-SHA512, HMAC-SHA512 | HMAC-SHA512 | 112 bytes |
| 0x0005 | SESPAKE in its place, below | | |
| 0x0006 | none in this version | | |

- **Registration.** The new device makes `w0s || w1s = PBKDF2(len(pw) || pw || len(nil) ||
  len(nil), pbkdf_salt, pbkdf_iterations)` ([RFC8018], Section 5.2), where `pw` is the eight digits
  in ASCII and `len` is the eight-byte little-endian length of [RFC9383], Section 3.2. The two
  identities are empty there, because neither key is known when the code is printed; they are in the
  transcript instead (below). Each half is `ceil(log2(p)) + 64` bits, so the output is the length in
  the table, and `w0 = w0s mod p`, `w1 = w1s mod p`, `L = w1*P`. `pbkdf_salt` is random and
  `pbkdf_iterations` is from `min_pbkdf_iterations` to `max_pbkdf_iterations`, as Matter allows
  ([MATTER-SDK], `kSpake2p_Min_PBKDF_Iterations` and `kSpake2p_Max_PBKDF_Iterations`). [RFC9383],
  Section 3.2, recommends a memory-hard function; PBKDF2 is the one that every cipher suite has, with
  the HMAC of the table above, and the count of failed attempts below, not the cost of the function, is what bounds
  online guessing.
- **Exchange.** The new device sends ShortCodeAnnouncement; its signature covers
  `NewDeviceContentUnnamed` (Section 8.2) with `code_kind` = `short_code_announcement`. The host,
  which a person has given the code, answers with ShortCodeHostAnnouncement, carrying shareP; its
  signature covers the `SignatureContent` of its group (Section 3.4). The new device answers with
  ShortCodeDeviceAnnouncement, carrying shareV and confirmV in one message, as [RFC9383],
  Section 3.1, allows; its signature covers the `SignatureContent` of the Group of the host
  announcement. The host checks confirmV and answers with ShortCodeConfirmation, carrying confirmP,
  which has no signature: the tag itself shows that the host computed the same keys. The new device
  sends nothing under the keys of the exchange before it has checked confirmP, as [RFC9383],
  Section 3.3, asks of the Verifier. Then the two
  exchange the bootstrap packets (Section 9.9). Each side takes the other's message only if its
  `addressee` and `addressee_session` name it and its session, `device`, `session_key` and
  `boot_count` of a ShortCodeDeviceAnnouncement repeat those of the ShortCodeAnnouncement, and its signature, where
  it has one, verifies; and it checks every element
  it receives as [RFC9383], Section 6, says. It ends the attempt too if Z or V is the identity
  element.
- **Transcript.** `Context` is the encoded ShortCodeContext, with the cipher suite and the Group of
  the host announcement; `idProver` is the key reference of the host and `idVerifier` that of the
  new device; elements are uncompressed points, as [RFC9180], Section 7.1.1, writes a public key
  (`Npe` bytes), and `w0` is a big-endian integer of `(Npe - 1) / 2` bytes. `K_main`,
  `K_confirmP`, `K_confirmV` and `K_shared` are those of [RFC9383], Section 3.4, each of `Npc` bytes.
- **Count of failed attempts.** The new device takes one attempt at a time. With SPAKE2+ a wrong
  code shows first at the host, whose check of confirmV fails and which sends nothing, so the new
  device does not learn of that failure: the attempt stays in progress until it ends as the window
  does (below). Before it sends ShortCodeDeviceAnnouncement it raises its count of failed attempts
  in nonvolatile memory, and it lowers it again only when it has taken a valid confirmP; an attempt
  that ends in any other way, including a restart, stays counted. After `max_short_code_failures`
  failed attempts it takes no further attempt until a person opens a new window on the device:
  connectedhomeip closes its window there, "As per specifications (Section 13.3), Nodes SHALL exit
  commissioning mode after 20 failed commission attempts" ([MATTER-SDK],
  `kMaxFailedCommissioningAttempts`). The count is in nonvolatile memory because a count in memory
  that a restart clears gives an attacker who can restart the device `max_short_code_failures`
  attempts after each restart.
- **Window.** The new device takes the attempts of a short code only within a window that a person
  opens on the device, outside the bus, and for at most `max_short_code_window` seconds from then,
  the longest time that connectedhomeip lets a device announce itself for commissioning
  ("Specification section 5.4.2.3. Announcement Duration says 15 minutes", [MATTER-SDK],
  `MaxCommissioningTimeout`). The window closes at the end of that time, after the last failed
  attempt, at a restart of the new device, or once the bootstrapping succeeds, when the new device
  takes the bootstrap packet (Section 9.9). An attempt ends in success at that moment, and otherwise
  when a check fails, at a restart or when the window closes: an attempt that has not ended when the
  window closes ends with it, the count of failed attempts stays as the attempt left it, and the new
  device takes no further message of it, the bootstrap packet included. Only a person who opens a
  new window on the device sets the count back to zero.
- **The host.** The host takes the code for one bootstrapping and for a limited time, as any
  bootstrapping code (Section 8.1), and closes it after `max_short_code_failures` failed checks of
  confirmV: an attacker who poses as a new device also makes one guess for each attempt. The host
  keeps a short bootstrapping code and its counts only in volatile memory: a restart of the host
  closes the code, and a person enters it on the host again, directly or through a group member that
  conveys it, as a person opens a new window on the device, so that no restart gives an attacker
  further attempts.
- **End of the registration.** When the new device takes the bootstrap packet (Section 9.9), with
  whichever bootstrapping code, creates a group (Section 11.2) or takes a group copy (Section 11.5),
  it MUST delete the registration and the count of failed attempts from nonvolatile memory and erase
  the registration from volatile memory. It first stores what makes it a new device no more
  (Appendix C) and then deletes them. If the deletion fails or is interrupted, the device does not
  use what is left and deletes it after its next startup. A window that closes in any other way
  leaves both as they are, unless the code is spent (suite 0x0005, below).

In suite 0x0005 the code is checked with SESPAKE ([RFC8133]), a password-authenticated key exchange
with points for the GOST curves, since no ciphersuite of SPAKE2+ uses a GOST curve ([RFC9383],
Section 4). The rules above hold, with the registration, the elements and the transcript of SPAKE2+
replaced as follows:

- **Code.** SESPAKE takes a password "uniformly randomly chosen from a subset of cardinality 10^10
  or greater" ([RFC8133], Section 4.1), so the code has eleven digits: from 00000000001 to
  99999999998, other than the eight numbers whose eleven digits are all the same from 1 to 8,
  12345678901 and 10987654321, values of the kinds that Matter excludes. That leaves
  99 999 999 988 codes. `PW` is the eleven digits in ASCII.
- **Parameters.** The host is subject A, which knows the password, and the new device subject B,
  which keeps `ind`, `salt` and `Q_PW`, not the code ([RFC8133], Section 4.1). The curve is
  id-tc26-gost-3410-2012-256-paramSetA, that of the device signature of the suite (Section 4.7),
  with N = 1, `ind` = 1 and the point Q_1 of [RFC8133], Appendix A.1.6. HASH is GOST R 34.11-2012
  with a 256-bit output, HMAC is HMAC_GOSTR3411_2012_256, and the PRF of F is
  HMAC_GOSTR3411_2012_512 ([RFC7836], Section 4.1.1), with len = 256, as in [RFC8133], Appendix A.2.
  `salt` is `pbkdf_salt`, of Ncs bytes, which is not all zero, since `salt` is in {1, ...,
  2^128 - 1}; `pbkdf_iterations` is 2000, the count that F has in [RFC8133], Section 4.1. The new
  device makes `Q_PW = int(F(PW, salt, 2000))*Q_1` when it issues the code.
- **Exchange.** u_1 travels as `share_p` in ShortCodeHostAnnouncement, u_2 as `share_v` in
  ShortCodeDeviceAnnouncement, whose `confirm_v` is empty, MAC_A as `confirm_p` in
  ShortCodeConfirmation, and MAC_B as `confirm_b` in ShortCodeDeviceConfirmation, whose signature
  covers the `SignatureContent` of the Group of the host announcement, as that of
  ShortCodeDeviceAnnouncement does (Section 15). The host takes ShortCodeDeviceConfirmation only if
  its signature and MAC_B verify, and a signature that fails is a failed check of MAC_B. The new
  device sends ShortCodeDeviceConfirmation only after MAC_A has verified,
  in the order of Steps 20 to 28 of [RFC8133], Section 4.3. A point is BYTES of [RFC8133],
  Section 3, the x and y coordinates each little-endian, uncompressed as its Note 7 recommends;
  each side quits on a point that is not on the curve and on the case z = 1 of the small-order point,
  as Steps 10 to 29 say. The host sends nothing under the keys of the exchange before MAC_B has
  verified, and the new device nothing before MAC_A has.
- **Transcript.** `ID_A` is the key reference of the host and `ID_B` that of the new device; `ind` is
  the single byte 0x01 and `salt` its Ncs bytes, as in the test examples of [RFC8133],
  Appendix A.2.6; `ID_ALG` is the encoded ShortCodeContext, which [RFC8133], Section 4.3, Note 4,
  recommends to put in the HMAC; DATA_A and DATA_B are empty. The key K, Npc bytes, takes the place
  of `K_shared` (Section 10.2).
- **Counts.** [RFC8133], Section 4.2, keeps three counters on each side. CLim_2, the failed attempts
  with one code, is `max_short_code_failures`, within the {7, ..., 20} it allows; CLim_1, the failed
  attempts in a row, is `max_short_code_failures_in_a_row`; CLim_3, all attempts, is 1000, the least
  it allows, which a one-time code does not reach. The new device raises its counts before it sends
  ShortCodeDeviceAnnouncement and lowers them once MAC_A has verified (Steps 4 and 25). After
  `max_short_code_failures_in_a_row` failed attempts in a row the window closes, and a person may
  open a new window with the same code, as Note 5 allows; a new window sets back only that count.
  After `max_short_code_failures` failed attempts the code is spent, as Note 6 requires: a device
  that shows its code issues a new one, and a device whose code is printed on it is bootstrapped
  with a bootstrapping code of Section 8.1. The new device MUST delete the registration of a spent
  code, which serves no further attempt, again after its next startup if that fails, and keeps the
  count until it issues a new code. The host counts in the same way: MAC_A lets whoever receives it
  test one guess, so the host raises its counts when it takes ShortCodeDeviceAnnouncement, before it
  sends ShortCodeConfirmation, and lowers them only once MAC_B has verified (Steps 2 and 30); an
  exchange that ends in any other way stays counted. The host closes the code after
  `max_short_code_failures_in_a_row` failed attempts in a row, until a person types it again, and
  after `max_short_code_failures` in all: at once if it saw the last of them fail, by a check of its
  own, and otherwise when it takes the next ShortCodeDeviceAnnouncement for that code, which it
  discards before it makes another MAC_A.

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
  ([RFC8439], Section 2.8). The plaintext is at least 1 byte: a packet whose `sealed` is not longer
  than Nt bytes is malformed, is discarded before its key is looked up and does not count as a
  failed packet (Section 9.10).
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
(Section 9.12); otherwise acceptance goes by the numbers inside the packet. It does not hold the
sequence number against any limit before it opens the packet.
A sender that would need a sequence number above 2^64 - 1 begins a new session.

A sender also counts, for each key, the packets it seals under it, each weighted by its length, with
L + 1 of Section 9.10 in every suite, and MUST NOT seal a packet that would bring the count above
Nseal of the cipher suite; it begins a new session instead, which brings new keys. In suite 0x0005 it also
begins a new session before the sequence number exceeds 2^42 - 1, SNMAX of
TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S ([RFC9367], Section 4.1.3). For AES-256-GCM the chance of
telling q packets of s blocks in all from random data is at most (s + q + 1)^2 / 2^129
([AEAD-LIMITS], Section 6.2.1); the weighted count is s + q, and Nseal = 2^36 - 1 keeps that chance
at or below 2^-57, the target of [RFC9001], Appendix B; the same holds for SM4-GCM in suite 0x0006
(Section 4.8). For MGM in suite 0x0005 the chance is at most 3(s + 4q)^2 / 2^128 for each key of
TLSTREE ([RFC9058], Section 6), and a key of TLSTREE seals at most 8 packets (Section 4.7). With P
blocks in the longest packet, 1 889 940 in that suite (a group state update packet), the sum over
the keys of TLSTREE is at most 3 × (8P + 32) × (s + 4q) / 2^128, where s + 4q now counts every
packet sealed under the key of the direction; every packet has at least 2 blocks of associated data,
so s + 4q is at most twice the weighted count, and Nseal = 2^42 keeps that chance at or below 2^-57.
This is a derivation from the bounds of [RFC9058], not a limit that [RFC9367] states.
ChaCha20-Poly1305 has no such limit ("CA <= 0", [AEAD-LIMITS], Section 6.3.1), and the suites that
use it have no Nseal.

### 9.3. Key Pointer

`key_pointer` is derived from the key schedule of the direction (Section 10.2) by both sides, so
nothing more is announced. The receiver looks the pointer up among the keys of its sessions. Two keys
may share a pointer by chance; the receiver then tries each, and a wrong key fails to open the packet.
A receiver holds a key for each pipe it has and for each bootstrapping exchange in progress. Only
the host sends packets that carry a group state (Sections 9.7 and 9.9), so a receiver tries a packet
longer than the memory it has for the packets of other devices only under a key of the host; if the
pointer is that of no such key, it discards the packet unopened, and the packet does not count as a
failed packet (Section 9.10). For k keys the expected number of pairs of 8-byte pointers that
coincide is about k^2 / 2 / 2^64: for k = 65 535, about 1.2 × 10^-10; with 4 bytes it would be about
0.5.

### 9.4. Packet Kinds

The content of a packet begins with its kind.

```
enum : uint8 {
    setup(0x01),
    data(0x02),
    certificate(0x03),
    group_state_update(0x04),
    bootstrap(0x05),
    bootstrap_ack(0x06),
    update_unavailable(0x07),
    state_request(0x08),
    line(0x09),
    evidence(0x0A)
} PacketKind;
```

| Kind | From | To | Key |
| --- | --- | --- | --- |
| setup, data | sender | receiver | pair exchange |
| certificate, group_state_update | host | group member | pair exchange |
| bootstrap | host | new device | bootstrapping exchange or short code exchange |
| bootstrap_ack | new device | host | bootstrapping exchange or short code exchange |
| update_unavailable | host | group member | pair exchange |
| line | either device of a pipe | the other | pair exchange |
| state_request | group member | host | pair exchange |
| evidence | host | group member | pair exchange |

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
  epoch of that group state is that of the key (Section 6.1). A receiver takes a setup or data
  packet only if the epoch of the key and `group_state_number` are the pair of the group state the
  receiver holds (Section 9.13). A device whose group state is of an earlier epoch than the key, as
  after an owner key update that it took on its own (Section 6.5), therefore neither sends nor takes
  a setup, data or line packet under that key until it holds a group state of that epoch.
- `transfer_number` is at least 1 and greater than every transfer number the sender used before in
  the same session and group state; the receiver does not accept a transfer at or below its threshold
  for that sender ([GOALS], goal 4), and takes a setup packet at most once for each `transfer_number`
  of the sender. A threshold is of one session of the sender and one group state, as the numbers
  are. A receiver that needs room for a new transfer forgets one that it has taken whole and raises
  the threshold to its number; a transfer of a lower number that is still open goes on.
- `max_transfer_length` is the largest number of data packets of the transfer; the setup packet is
  not counted.
- The setup packet is packet 0 of its transfer and is never the last one; these values are implied by
  its kind. It carries no payload.
- `end_of_transfer` is 1 on the last packet of a transfer; any value other than 0 or 1 makes the
  packet malformed. The `packet_number` of that packet is above every one the sender has sent in the
  transfer, and once the sender has sent it, it sends no further packet of the transfer, not even a
  repeated one.
- `payload` is what remains of the plaintext: at most `max_payload_length` bytes in every group
  (Section 13.1).
- The receiver does not tell the sender its own limit for a transfer ([GOALS], goal 4), and the bus does not
  tell the sender that a packet beyond it was not accepted.

A group member MUST NOT send any packet to a device other than the host, and MUST discard a setup
packet from such a device, while it holds no group state certificate of the group state it holds
taken in its current session (Section 9.6): after its start, after it takes a new group state, and
in the new session it begins when the session lifetime runs out (Section 7.1; [GOALS], goal 9). It
takes a line packet from such a device even then (Section 9.13), since it checks the line against
the root of a group state the group owner approved and sends nothing in answer. The host, until it
has stored the first group state certificate of the group state it hosts (Section 6.7), opens no
transfer either, but takes one that a group member opens to it: the suspensions and key revocations
in force are its own.

A group member MUST NOT send a setup or data packet, to the host too, while the group state
certificate it holds names its own line in `suspended`, whichever session it took that certificate
in, and MUST discard a setup or data packet from a sender whose line that group state certificate
names in `suspended` (Section 6.7); a suspension that a later group state certificate lifts no
longer holds it back. While that group state certificate names the line of a device in `revoked`,
the group member sends that device no packet and takes none from it, in an open transfer too; the
pipe stays (Section 6.7).

A receiver takes a data packet only after the setup packet of its transfer, at most once for each
`packet_number`, only if `packet_number` is not above `max_transfer_length` of that setup packet or
the receiver's own limit for the transfer, and not if it is at or below the threshold the receiver
keeps for that transfer ([GOALS], goals 4 and 7). It takes no data packet with a number above that
of the packet it took with `end_of_transfer` 1, and no packet with `end_of_transfer` 1 whose number
is below that of a data packet of the transfer it has already taken. The transport may reorder
packets, so it still takes the packets below the last one after it.

A setup packet is 19 + 15 + 16 = 50 bytes. A data packet is 19 + 14 + 16 = 49 bytes plus the
payload, at most 1073 bytes.

### 9.6. Certificate Packet

```
struct {
    PacketKind packet_kind;             /* certificate */
    GroupStateCertificate group_state_certificate;
} CertificatePacketContent;
```

Sent by the host to one session of a group member: in answer to its session announcement, once the
two have exchanged addressed session announcements, and whenever the host certifies its group state
again. It carries the host's latest group state certificate; the host does not know which group state
the receiver holds, and the packet does not say. The host sends it only to a session of an epoch
from which on it holds every owner key update (Section 13.3), so that it can answer the state request
that may follow; to a session of an earlier epoch it sends an update unavailable packet instead
(Section 9.8).

- If `group_state_certificate` names the group state the receiver holds, and it is of the epoch the
  receiver holds, the receiver takes the group state certificate as Section 6.7 says.
- If `group_state_certificate` names a later group state or a later epoch than the receiver holds, the
  receiver asks the host for it with a state request packet (Section 9.11). It does not hold the
  `line_count` of that group state, so it checks `host`, `suspended` and `revoked` (Section 5) only
  when it takes the group state certificate from the group state update packet, and discards that
  packet if any of them is malformed.
- Otherwise the receiver keeps what it holds. So does a group member that has taken an owner key
  update on its own (Section 6.5) with a group state certificate of the group state it holds: that
  group state is of an earlier epoch than the member, which takes no group state certificate until
  it holds a group state of its own epoch.

A group member takes a group state certificate only from a certificate packet or a group state
update packet, made for its own session by a session of the host of the group state that the
group state certificate names.

### 9.7. Group State Update Packet

Sent by the host of `group_state` to one session of a group member in answer to its state request packet
(Section 9.11), when the member holds an earlier group state or an earlier epoch than the host, or
holds the host's group state without its names (Section 7.4).

```
struct {
    PacketKind packet_kind;             /* group_state_update */
    uint32 group_state_number;          /* of the group state the receiver holds */
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* from the receiver's epoch on;
                                                      at most max_epoch */
    GroupState group_state;
    SaltedName group_name;
    ProvenLine host_line;
    NamedLine own_line<0..2^16-1>;      /* the receiver's, if group_state names it */
    KeyAbsenceProof own_absence;        /* of the receiver's key, if group_state does not name it */
    GroupStateCertificate group_state_certificate;
} GroupStateUpdatePacketContent;

struct {
    ProvenLine line;
    SaltedName name;
} NamedLine;
```

- `owner_key_updates` holds every owner key update from the receiver's epoch to the epoch of
  `group_state`, in order; it is empty within one epoch. The receiver reads it one link at a time
  (Section 13.3). A host that no longer holds the updates from the receiver's epoch sends an
  update unavailable packet instead (Section 9.8).
- `group_state_number` is the number the receiver named in its state request. In a packet that
  answers no request, to a device the host has bootstrapped (Section 9.9), it is the number of the
  group state the host held before `group_state`, and the receiver does not check it.
- `host_line` is the line of the host of `group_state`, with its inclusion proof. `own_line` holds
  the receiver's own line with its inclusion proof and its display name if `group_state` names it,
  and is empty otherwise. `own_absence` has no neighbors if `own_line` is not empty, and is otherwise
  the proof that the receiver's key reference is not in `group_state` (Section 6.8); any other
  combination makes the packet malformed. A receiver whose key `own_absence` shows absent keeps of
  that group state only that the group owner has removed it, reports this to the application, and
  takes no further step in the group, as after a removal notice (Section 7.6); without that proof
  nothing removes it, so a host cannot remove a group member that the group state names. A new
  device that no group state it held has named (Section 9.9) is not removed: it discards the packet
  and waits for a group state that names it. The receiver takes the lines and names of other devices
  from those devices (Sections 7.5 and 9.13).
- The receiver takes `group_name` and `own_line` only if their hashes equal `group_name_hash` of
  `group_state` and `display_name_hash` of the line (Section 6.3); otherwise it discards the
  packet.
- The receiver takes the packet only if `owner_key_updates`, `group_state`, `host_line`, `own_line`
  and `own_absence` pass the checks of a HostLine (Section 7.4), except that `group_state` need not
  be later than the group state it holds, and discards the whole packet otherwise.
- `group_state_certificate` is the host's group state certificate for `group_state`. A receiver that
  the packet takes to a later epoch begins a new session there (Section 7.1), in which it waits for
  a certificate packet as after a startup (Section 9.5).
- If `group_state` is the group state the receiver holds, the packet brings it the names of that
  group state: it takes `group_name` and the name in `own_line`. A new device that no group state it
  held before has named takes `host_line` and the line in `own_line` too, and is then a group
  member. It takes `group_state_certificate` as Section 6.7 says; one it does not take is neither an
  error nor a second acceptance. If `group_state` is earlier than the one the receiver holds, it
  takes nothing from the packet. If it is another group state with the epoch and number of the one
  the receiver holds, the receiver MUST discard the packet and MUST report it to the application,
  whatever `host_line`, `own_line` and `own_absence` hold (Section 7.4).

The certificate packet and the group state update packet are two kinds, so that the host does not
send a GroupState with an owner signature (32 734 bytes in suite 0x0002) in answer to every session
announcement (Section 2.3).

### 9.8. Update Unavailable Packet

```
struct {
    PacketKind packet_kind;             /* update_unavailable */
} UpdateUnavailablePacketContent;
```

Sent by the host to one session of a group member in an earlier epoch when the host no longer holds
the owner key updates from that epoch on (Section 13.3). The host sends it in a pair exchange under
the Group of the group member's epoch, which it can still hold after it has dropped the owner key
updates of that epoch (Sections 7.1 and 13.3). It has no other content: the kind alone tells the
receiver that the host cannot bring it to the current epoch. The packet is 19 + 1 + 16 = 36 bytes. A
group member takes it only from a session of the host of the group state it holds, under the key of
a pipe whose Group is the Group it holds, and discards it under the key of any other session.

The host sends it at most once to each session of a group member in answer to its announcement, and
once in answer to each state request packet (Section 9.11).

A group member that takes an update unavailable packet reports this to the application and waits for
the missing owner key updates ([GOALS], goal 10). It cannot tell whether the host really lacks them,
so the packet changes nothing else: the group member keeps its epoch, its group state and group
state certificate, its session, its pipes and its transfers, begins new sessions as before (Section
7.1) and exchanges packets with other group members under the same conditions as before (Section
9.5). It takes the missing owner key updates from anyone: on their own (Section 6.5), in a HostLine
(Section 7.4), in a group state update packet of the host (Section 9.7) or in a group copy (Section
11.5). It waits until it moves to a later epoch or takes a later group state. Without the missing
updates it returns to the group only by bootstrapping again with a new device key (Section 13.3).

The packet calls for no answer. While the group member waits, a further update unavailable packet
changes nothing and is not reported again, and in the session in which it took one the group member
sends that host no state request packet. That it waits is kept in volatile memory only: after a
restart it learns it again from the host.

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

The host sends the bootstrap packet; it shows that the host knows the code secret, or with a short
bootstrapping code the shared key of SPAKE2+ or SESPAKE, because only a key derived with it opens
it, and gives the new device the group state the host holds and the host's line. The new device
takes it only if `group_state` verifies (Section 6.1) over the Group of the bootstrap host
announcement or of the short code host announcement (for a code issued by the host, the Group of the
code, Section 8.3), `host_line_proof.line_index` equals `group_state.host`, `host_line.member_key`
equals `device_key` of the bootstrap host announcement or the short code host announcement, and the
proof leads to `group_state.root`. It then answers with the bootstrap acknowledgement, which carries
only the display name it proposes. Nothing else is taken under the key of a bootstrapping exchange.
After the acknowledgement, the host and the new device exchange addressed session announcements as
Section 7.2 says, and the host sends the new device its first group state that names it in a group
state update packet, as to any group member but without a state request. Until the host has taken a
packet from that device, it does not know whether the device holds that group state, and sends the
group state update packet again beside each certificate packet; the device takes the one it can use
and discards the other.

The keys of a bootstrapping exchange belong to the two sessions (Section 10.2), so a new session of
the host ends an exchange that has not ended yet. The code stays open, unless an owner key update
closes it (Section 8.1), and the new device begins the bootstrapping again when its application says
so. If the new device's answer comes to the host again, the host discards it and sends the bootstrap
packet again; a new device that has taken the bootstrap packet takes nothing from another one of the
same exchange but sends its acknowledgement again, since the first one may have been lost. If the
new device restarts before the host has taken the acknowledgement, the exchange is over, the host
holds no admission request, and the device, which holds the group state it was shown, waits for a
group state that names it. Its application then erases what the device holds, with its device key
and boot count ([GOALS], Assumptions, 4), and begins the bootstrapping again as that of a new
device.

### 9.10. Failed Authentication

A receiver MUST count, for each key, the packets that fail `AEAD-Open` under it: a failed packet adds
L + 1 to the count, where L is the number of 16-byte blocks of its associated data and of its
plaintext, each rounded up (2 + ceil((length of `sealed` - Nt) / 16) for a packet), but in suite
0x0005, whose Nfail is in packets, it adds 1, whatever its length. A packet whose key pointer matches
several keys and opens under none counts against each of them. When the count for a key reaches Nfail
of the cipher suite, the receiver MUST drop the key, take no further packet under it and report this
to the application; it waits for a new session of the sender, which brings a new key.

In suite 0x0005, with P = 1 889 940 blocks in the longest packet (Section 9.2), a receiver MUST
discard a packet whose L is above P before `AEAD-Open`, and does not count it as a failed packet.
No sender makes such a packet, and a later minor version does not make a packet of
that suite longer than P blocks.

This is the rule of DTLS 1.3, which ignores packets that fail authentication instead of closing the
connection and so has to limit forgery attempts: "Implementations MUST count the number of received
packets that fail authentication with each key" ([RFC9147], Section 4.5.3). DTLS counts packets,
because its records are at most 2^14 bytes; a CPB packet that carries a group state can be far
longer, so the count is in blocks, except in suite 0x0005. For ChaCha20-Poly1305 the chance that one
of v forgeries of L blocks succeeds is at most v × (L + 1) / 2^103 ([AEAD-LIMITS], Section 6.3.2), so a count of
2^46 = 2^-57 × 2^103 keeps it at or below 2^-57, the target of [RFC9001], Appendix B. A data packet
of the largest payload adds 68, so a key takes more than 2^39 failed data packets before it is
dropped. For AES-256-GCM the chance is at most 2 × v × (L + 1) / 2^128 while s + q + v stays below
2^64, where s and q are the blocks and packets sealed under the key ([AEAD-LIMITS], Section 6.2.2).
The count is 2^63 there: with at most 2^36 - 1 sealed (Section 9.2) it keeps s + q + v below 2^64,
and the chance at or below 2^-64; suite 0x0006 takes the same count for SM4-GCM (Section 4.8). For
MGM in suite 0x0005 one forgery of l blocks under a key of TLSTREE that has sealed s blocks in q
packets succeeds with chance at most (3(s + 4q + l + 3)^2 + 2) / 2^128 ([RFC9058], Section 6). A
key of TLSTREE seals at most 8 packets, so each failed packet, of at most P blocks, has a chance of
at most 3(9P + 35)^2 / 2^128 + 2^-127, below 2^-78.37, and 2^21 of them keep the chance at or below
2^-57. This bound grows with the square of the length, so the length has the limit P and the count
is in packets. This too is a derivation from [RFC9058], not a limit of [RFC9367].

### 9.11. State Request Packet

```
struct {
    PacketKind packet_kind;             /* state_request */
    uint32 group_state_number;          /* of the group state the sender holds */
} StateRequestPacketContent;
```

Sent by a group member to one session of the host when a certificate packet names a later group
state or a later epoch than the member holds (Section 9.6), when an AnnouncementWithLine of a device
other than the host names a later group state (Section 7.5), and once after it has taken a later
group state from a HostLine, which carries no display names (Section 7.4), in the session in which
it exchanges packets with the host of that group state. A group member that waits for owner key
updates sends none in the session in which the host told it so (Section 9.8). `group_state_number`
is the number of the group state the member holds. The epoch of that group state can be earlier than
that of the key, after an owner key update that the member took on its own (Section 6.5). The host
therefore does not compare the number with that of its own group state, but only gives it back in
its answer: a group state update packet with its own group state, also when the member holds it
already (Section 9.7), or an update unavailable packet (Section 9.8). A host whose group state is of
an earlier epoch than the key discards the packet: no owner key update leads from the epoch of the
member to that group state. The number is sealed: a network observer does not learn which group
state a member holds. A state request packet is 19 + 5 + 16 = 40 bytes.

### 9.12. Packets Without a Number of Their Own

The content of an update unavailable packet, a bootstrap packet, a bootstrap acknowledgement, a
state request packet, a line packet and an evidence packet holds no number that tells one such packet from another, and the transport may duplicate
packets (Section 12). A receiver therefore takes a packet of these kinds only if its
`sequence_number` is above that of every packet of the same kind it took under the same key, and
MUST discard it otherwise, so that it takes each such packet at most once. The
other kinds carry numbers of their own (Sections 9.5 to 9.7).

### 9.13. Line Packet

```
struct {
    PacketKind packet_kind;             /* line */
    uint32 group_state_number;          /* of the group state of the line */
    NamedLine named_line;               /* the sender's */
} LinePacketContent;
```

Sent by a device to one session of each device it exchanges packets with, once the two have
exchanged addressed session announcements and again each time it takes a new group state, in both
cases to a device other than the host only once the sender holds the group state certificate of the
group state it holds, taken in its current session (Section 9.5), and the receiver's line in that
group state, from its announcement or its line packet (Section 7.5), so that its display name goes
only to a device that the group state still names. The receiver then holds the sender's line in the
group state it holds and its display name. A new device that no group state
names yet sends none. The receiver takes it only if the epoch of the key and `group_state_number`
are the pair of the group state it holds (Section 9.5),
`RefHash("CPB key reference", named_line.line.line.member_key)` is `sender` of the key of the packet
(Section 10.2), the inclusion proof leads to the root of that group state (Section 6.2), and the
hash of `named_line.name` equals the line's `display_name_hash` (Section 6.3). It then holds that
line and name for the sender's session in that group state.

When a device takes the first line packet of a session in a group state and has already sent that
session its own line packet of that group state, it sends it once more, under the conditions above:
the first one may have reached the receiver while the receiver held an earlier group state, which
discards it. A device thus sends at most two line packets of one group state in one pipe, and the
exchange ends: two devices that begin a pipe in the same group state send two to four line packets
in all, and after a new group state of either of them at most four.

A receiver takes a setup or data packet only if its `group_state_number` is that of the group state
it holds (Section 9.5), only once it holds the sender's line in that group state, and only if the
sender is the host or that line's `permissions` contain the receiver's line index ([GLOSSARY],
Permission).

### 9.14. Evidence Packet

```
struct {
    PacketKind packet_kind;             /* evidence */
    CopiedKeyEvidence evidence;
} EvidencePacketContent;
```

Sent by the host to one session of a group member, one for each line listed in `revoked` of the
group state certificate it sends about whose key the host holds the evidence (Section 7.3) and that
is the line of a device, other than the receiver and the host, that the receiver exchanges packets
with (Section 7.2), after the certificate packet or group state update packet that carries the
revocation. The host sends no evidence about other lines, so a group member receives evidence only
about the devices it deals with, whatever the size of the group. The host sends nothing to a device
whose own key it revokes, and a host whose own key is copied stops (Section 7.3), so it sends no
evidence about the receiver or itself. The receiver checks the evidence and takes it as Section 7.3
says; the host does not know which sessions the receiver holds, so the receiver may discard evidence
about a device whose session it does not hold; until it has done so, the revocation holds it back
from that device only while the revocation stands (Section 6.7). A host that revokes a key and does
not send the evidence keeps the receiver from that device only for as long as it revokes it, as it
can with a suspension; a host that does not revoke the key lets the receiver go on as if no copy
were known, which a compromised host can also bring about by keeping evidence to itself ([GOALS],
goal 8).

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
(`KDFLabel`). The context has a 2-byte length because the key context below holds a public key of
the group owner, which can exceed 255 bytes in a private-use suite.

### 10.2. Packet Keys

A pair exchange begins when two sessions have each encapsulated a secret to the other: the secret of a
session A is the shared secret of the encapsulation in A's addressed session announcement to B, and
the other way round. In bootstrapping the encapsulations are those of the bootstrap host
announcement and the bootstrap device announcement, and with a short bootstrapping code those of the
short code host announcement and the short code device announcement.

`group` in KeyContext is the Group over which the two sessions signed their addressed session
announcements: the epoch both hold, or, between the host and a group member of an earlier epoch,
the epoch of the group member (Section 7.1). In bootstrapping it is the Group of the bootstrap host
announcement or of the short code host announcement.

For the direction from session A of device A to session B of device B:

```
enum : uint8 { pair(1), bootstrapping(2), short_code(3) } Exchange;

struct {
    Exchange exchange;
    CipherSuite cipher_suite;
    Group group;
    KeyRef sender;
    SessionRef sender_session;
    uint32 sender_boot_count;
    EncapsulationRef sender_encapsulation;
    KeyRef receiver;
    SessionRef receiver_session;
    uint32 receiver_boot_count;
    EncapsulationRef receiver_encapsulation;
} KeyContext;

ikm = secret_A || secret_B                        (pair exchange)
ikm = secret_A || secret_B || code_secret          (bootstrapping exchange)
ikm = secret_A || secret_B || K_shared             (short code exchange)

prk         = HKDF-Extract("", ikm)
key         = ExpandWithLabel(prk, "packet key", KeyContext, Nk)
iv          = ExpandWithLabel(prk, "packet iv", KeyContext, Nn)
key_pointer = ExpandWithLabel(prk, "key pointer", KeyContext, Nkp)
```

`secret_A` is the secret that A encapsulated to B's session and `secret_B` the one B encapsulated to
A's session; each is Nss bytes. `sender_encapsulation` is the encapsulation reference (Section 10.4)
of the encapsulation that carries `secret_A`, and `receiver_encapsulation` that of the one that
carries `secret_B`. The salt is empty, which HKDF takes as Nh zero bytes ([RFC5869],
Section 2.2). The direction from B to A swaps A and B in `ikm` and in `KeyContext`, so the two
directions derive their keys, IVs and pointers from different inputs; two pointers coincide only by
chance (Section 9.3). `K_shared` is the shared key of SPAKE2+, or K of SESPAKE in suite 0x0005 (Section 8.6), used only
once the key confirmation has passed on the side that uses it. Every value that names the exchange, the group,
the two devices, their sessions, their boot counts and the two encapsulations is in the key: a packet
is opened only by the session it was made for, and the keys depend on both encapsulations whether or
not the key encapsulation mechanism binds a shared secret to its encapsulation.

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
| encapsulation reference | "CPB encapsulation reference" | the `encapsulation` field, Nenc bytes |
| code number | "CPB code number" | the code secret; after a short bootstrapping code, `pbkdf_salt` (Section 8.5) |
| display name hash | "CPB display name" | the SaltedName of a group member |
| group name hash | "CPB group name" | the SaltedName of the group |
| group state hash | "CPB group state" | `to_be_signed` of a GroupState |
| group state certificate hash | "CPB group state certificate" | `to_be_signed` of a GroupStateCertificate |
| recovery key hash | "CPB recovery key" | a RecoveryKey, 2 + Nko bytes |

The hash is that of the cipher suite of the group. A new device that does not yet know the group uses
the suite of its own device key.

## 11. Group Management on the Host

The group owner manages the group on the host ([GOALS], System Components): creates the group,
approves group states, updates the owner key and closes the group, through the application of that
device. The bus has no message between the group owner and the host. What the group owner approves
reaches the group members as Sections 6.5, 6.6, 7.4 and 9.7 say, and a device that is to become the
host as a group copy (Section 11.5).

### 11.1. Owner Signatures

The bus holds no private key of the group owner. For each signature of the group owner the device
gives the application the content to sign, which is the `SignatureContent` of the message (Section
3.4), the kind of the message and the key that signs it, and the application gives back the
signature. Where the group owner keeps the owner keys is outside the bus ([GOALS], System
Components).

| Signed with | Message | When |
| --- | --- | --- |
| owner key of the current epoch | GroupState | the approval of a group state (Section 11.3) |
| confirming key of the current epoch | OwnerKeyConfirmation | the first approval of a group state in the epoch (Section 11.3) |
| recovery key, once it is made | RecoveryKeyProof of the Group that names it | the creation of the group (Section 11.2); an owner key update (Section 11.4) |
| recovery key of the current epoch | OwnerKeyUpdate, which reveals it | an owner key update (Section 11.4) |
| recovery key of the current epoch | GroupClosure, which reveals it | the closure of the group, or its preparation in advance (Section 6.6) |

Of the recovery key the device holds only the hash that the Group names. The application gives the
public recovery key each time one is needed, and the device takes it only if
`RefHash("CPB recovery key", recovery_key)` over the RecoveryKey equals `recovery_key_hash` of the
Group it holds (Section 6.5). The device MUST verify each signature it asked for before it stores or
sends anything made with it; a signature that does not verify, or that the group owner does not
give, changes nothing.

### 11.2. Creation of the Group

The group is created on the device that will be its first host ([GOALS], Group Life Cycle, step 1).
The application gives a new device the cipher suite, the public confirming key of epoch 0 and the
public recovery key. The confirming key of epoch 0 signs nothing but the confirmation of the owner
key of that epoch (Section 6.10). If the two are one key, the device refuses to create the group
(Section 6.5) and asks for no signature. The device makes the Group of epoch 0 from them and asks for
the RecoveryKeyProof of that Group (Section 6.9). Once the proof verifies, the device keeps the
cipher suite, the Group and the proof in nonvolatile memory. It is then a host without a group state
(Appendix C): it holds no session, announces nothing and takes nothing from the network.

The first group state has one line, that of the device itself, and names it as host. The group owner
approves it as Section 11.3 says, and with it the device becomes the host. Every other device enters
the group by bootstrapping (Section 8). Before the first group state there is no full group state to
put into a group copy, so the device makes no owner key update before it.

### 11.3. Approval of a Group State

A draft is a group state that the group owner has not approved yet. The host makes it from the group
state it hosts, and the group owner changes in it the lines, their permissions and display names,
the maximum session lifetime, the name of the group and the application data hash. A draft begins
with the `application_data_hash` of the group state it is made from, and the draft of the first
group state with Nh zero bytes. The host of a draft is the device that makes it, so its own line
stays in the draft. A draft can add the devices whose admission requests the host holds (Section
8.5), and has no more lines than the device can hold.

With each approval the application gives the device the public owner key of the epoch. If the device
holds a group state of that epoch, the key is the `owner_key` of that group state. Otherwise the
approval is the first of the epoch and the key is a new one: the device takes neither the confirming
key of its Group, nor the recovery key that the Group names, nor the owner key of the group state
from which the draft is made. The approval gives the group state its number (Section 6.1) and goes
in this order, each step only once what the one before it stores is in nonvolatile memory:

1. In the first approval of an epoch the host asks for the signature of the OwnerKeyConfirmation
   with the confirming key and verifies it; in a later one it uses the confirmation of the group
   state it holds. It then asks for the owner signature of the GroupState, verifies it and stores
   the group state as approved and not yet taken, with its number.
2. The host gives the application the group copy that carries the group state (Section 11.5) and
   waits until the application confirms that the copy is saved.
3. The host takes the group state, issues the first group state certificate of it at once (Section
   6.7) and deletes the admission requests of the devices it names. Only now does the device send
   anything of that group state.

A device that starts with a group state approved and not yet taken gives the same group copy again
and goes on from step 2. Until step 3 is done it begins no draft, no owner key update and no group
closure. It drops what was approved, a group state or an owner key update, only when it moves to
another epoch by an owner key update that was not made on it, stops being the host (Section 11.6),
takes the group closure or stops. A device that has stopped being the host approves group states
again only after an owner key update on it (Section 11.6), in an epoch with numbers of its own. The
group owner has approved a group state once step 1 is done, and a device never asks for the approval
of a second group state with that number ([GOALS], Assumptions, 1), also after a loss of power. A
loss of power before the end of step 1 leaves nothing behind: a signature that was made has left the
device in no message, and the next draft that the group owner approves gets the same number and, in
the first approval of an epoch, the same owner key ([GOALS], Assumptions, 1). If the group owner has
lost the owner key of an epoch, they update the owner key again (Section 11.4) and confirm a new one
in the epoch that begins. No group member learns of a change before the application has a copy that
holds it.

### 11.4. Owner Key Update

The application gives the host, or a device that is to become the host (Section 11.6), the public
recovery key, which the update reveals, and the public key of the new recovery key. If the two are
one key, the device refuses the update (Section 6.5) and asks for no signature. The device
asks for two signatures: that of the OwnerKeyUpdate with the recovery key (Section 6.5), and that
of the RecoveryKeyProof of the Group of the new epoch with the new recovery key (Section 6.9).
The order is that of Section 11.3: once both signatures verify, the device stores the update and the
proof as approved and not yet taken; it gives the application the group copy, whose last owner key
update is the new one, and waits until the copy is saved; it then takes the update as any device
does (Section 6.5), keeps it (Section 13.3), and sends it in the clear to all devices. After a
restart it goes on as Section 11.3 says, and as long as it holds the approved update it asks for no
other. If it has dropped an update without taking it (Section 11.3) and the group is still in the
epoch of that Group, the group owner names the same new recovery key again, on whichever device
the next update is made: it is then the same owner key update, and the group has one from this Group
([GOALS], Assumptions, 1; Section 11.6, step 2). If the same update comes from the network before
the copy is saved, the device discards it and takes the update in this order.

The update changes only the owner key: the group owner confirms the new one with the approval of the
first group state of the new epoch (Section 11.3). Owner key updates may follow one another with no
group state between them, as many as Section 13.3 allows; the device refuses a further one.

### 11.5. Group Copy

Made by the host for the application, which carries it outside the bus to the device that becomes
the host. It is never sent on the network, and a device takes it only when its application gives it.

```
struct {
    MessageHeader header;                          /* kind = group_copy */
    CipherSuite cipher_suite;
    OwnerKeyUpdate owner_key_updates<0..2^32-1>;   /* those the host keeps, in order of epoch;
                                                      at most max_epoch */
    FullGroupState full_group_state;
    RecoveryKeyProof recovery_key_proof;           /* of the latest Group of the copy */
} GroupCopy;
```

- `owner_key_updates` holds the owner key updates that the host keeps (Section 13.3), each link's
  `group` equal to the Group that the link before it reached. Those before the Group of
  `full_group_state` lead to it; those from that Group on lead further, when the group owner has
  updated the owner key and has not yet approved a group state of the new epoch. The latest Group of
  the copy is the Group of `full_group_state` or, if links go on from it, the Group that the last of
  them reaches.
- `recovery_key_proof` is the proof of the latest Group of the copy (Section 6.9).
- The message has no signature of its own: everything in it is signed by the group owner with an
  owner key, a confirming key or a recovery key, or is covered by such a signature (Section 6.4),
  except the minor version and the tail (Section 3.3) of the GroupCopy, the FullGroupState and the
  DisplayNames. A device keeps a FullGroupState and a DisplayNames as they came, tail included, and
  puts them so into the group copy it makes at an owner key update; the group state that the group
  owner approves on it is written anew, without a tail. It does not keep the header of the
  GroupCopy.
- It carries no private key, random seed or boot count, no group state certificate, suspension, key
  revocation or copied key evidence, no group closure, no admission request and none of the data
  that `application_data_hash` stands for.

The host makes a group copy at each approval of a group state and at each owner key update (Sections
11.3 and 11.4). A copy that is only on the host is lost with it.

A device takes a group copy to become the host (Section 11.6): a group member, a device that has
been bootstrapped or a new device. The host and a host without a group state take none. The
application gives the device the public recovery key together with the copy.

A device checks a group copy in this order and takes nothing of it at the first check that fails:

1. `cipher_suite` is the suite of the device key and, if the device holds a Group, of that Group.
2. Every link of `owner_key_updates` passes the checks of Section 6.5 over its own `group`, those
   before the Group of `full_group_state` too; each link's `group` equals the Group that the link
   before it reached; and, if there is any link, one begins at the Group of `full_group_state` or
   the last one reaches it.
3. The GroupState in `full_group_state` verifies over its Group (Section 6.1), and the lines and the
   display names agree with it (Sections 6.3 and 6.4). Its `owner_key` may differ from that of the
   group state the device holds, which the copy does not replace.
4. `recovery_key_proof` is of the latest Group of the copy and passes the checks of Section 6.9
   with the public recovery key that the application gave.
5. If the device holds a Group, that Group is the latest Group of the copy, or the links lead from
   it to that one.
6. If a group state that the device has held named it, and the group state of the copy is later than
   the one it holds, `lines` has a line of its device key. If that later group state has no such line,
   the group owner has removed the device, which returns to the group only with a new device key
   (Section 7.6).

The device then holds in nonvolatile memory the latest Group of the copy and its proof, the full
group state, from which it makes its draft, and the owner key updates. A new device is then a host
without a group state (Appendix C). A device that held a Group takes the links that lead from it as
Section 6.5 says and otherwise goes on as before, with its device key, its group state and, if there
was no such link, its session. The copy makes neither of them the host.

A device that held a Group drops what it holds of the copy, and what the group owner approved on it
and it has not yet taken (Section 11.4), when it moves to another epoch by an owner key update that
was not made on it, or stops. A later group state of the same epoch changes nothing of them. A later
copy replaces the one before; while the device holds something approved and not yet taken, it takes
none.

### 11.6. Change of the Host

The group owner makes any other device the host in one way, whether the current host works or is
lost ([GOALS], goal 10): on a group member, on a device that has been bootstrapped or on a new
device, from the group copy that the application saved last.

1. The application gives the device the copy and the public recovery key (Section 11.5).
2. The group owner updates the owner key on it (Section 11.4). Until then the device begins no
   draft: the copy may lag behind the last group state of its epoch, and in the new epoch the group
   state numbers are its own. A device that held a Group before the copy ends its session when it
   takes the update, erases its session private key and the keys of its pipes and drops the group
   state it held; it keeps the copied key evidence and the key references it holds (Section 7.3). It
   is from then on a host without a group state, as a new device is from step 1 on. If the group
   owner has already signed an owner key update from this Group, on a device that was lost before
   the copy with it was saved, the group owner names the same new recovery key again: it is then
   the same owner key update, and the group has one from this Group ([GOALS], Assumptions, 1).
3. The group owner approves a group state on it (Section 11.3), which names this device as host, and
   with it confirms the owner key of the new epoch. The draft is made from the full group state of
   the copy; the group owner adds this device to it, unless it has a line of this device already,
   and may remove the former host.

The device sends nothing of the owner key update in step 2, since it has no session then. With step
3 it becomes the host and tells the group members of itself with a HostLine (Section 7.4). The group
owner may also close the group on the device, before step 2 or after it (Section 6.6). A group
member that becomes the host keeps its device key.

The former host takes no part in this. It learns of the change from an owner key update that was not
made on it (Section 6.5) or from a HostLine whose group state names another host (Section 7.4),
which anyone may deliver, and stops being the host at once: it bootstraps no device, certifies and
sends no group state, drops what the group owner approved on it and it has not yet taken (Section
11.3), and deletes what it held as host. The admission requests it held and its suspensions do not
pass to the new host. Copied key evidence it keeps, as a group member does, until it has sent it to
the new host, and from then on only the key reference (Section 7.3), so that it still accepts
nothing from that device. D-Bus tells a connection the same way that it is no longer the owner of a
name: the NameLost signal "is sent to a specific application when it loses ownership of a name"
([DBUS], Message Bus Interface: org.freedesktop.DBus).

After an owner key update the former host goes on as a group member of the epoch it reached, which
holds the group state of the epoch before (Section 6.5). That group state still names it as host,
but the device does nothing of a host any more, and takes the first group state of the new epoch
from a HostLine. If a HostLine names the former host as a group member, it goes on as a group member
of that group state; if it does not, which the former host learns once it announces a session
(Section 7.6), it reports to the application that the group owner has removed it and takes no
further step in the group, as after a removal notice (Section 7.6). It deletes what it held as host
before it stops, and after a restart in between it first finishes deleting it. A group member that
holds an earlier group state takes the new one from a HostLine too, so the group does not depend on
the former host being reached.

A host that has begun an epoch by an owner key update made on it, and holds no group state of that
epoch yet, takes the first one that names another host from a HostLine as any group member does,
under the owner key of the epoch if it has one (Section 7.4), and is then the former host. This is
so when the device was lost before the copy with that update was saved, the group owner made the
same update on another device (step 2), and the first device is found later. A host that holds a
group state of its epoch discards one of the same epoch with another host. A group state that names
the device itself as host it takes only by an approval on it (Section 11.3).

A host without a group state takes nothing from the network and no other group copy (Section 11.5).
If the group owner continues the group on another device instead, this device has no further part in
it, and enters the group only by bootstrapping as a new device with a new device key (Section 8).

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
UDP header, and below the 1200 bytes QUIC requires of every path ([RFC9000], Section 14). IPv6
extension headers ([RFC8200], Section 4) take from the remaining 159 bytes; a path whose extension
headers need more fragments the packet or needs a transport binding. Other messages may be larger;
Section 13.4 gives their sizes.

## 13. Limits

### 13.1. Widths and Their Reasons

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `major_version`, `minor_version` | uint8 each | 0..255 | the major and minor numbers of the specification version ([GLOSSARY]); one byte each, as D-Bus carries the major protocol version [DBUS]; the patch number changes no byte |
| `kind`, `packet_kind` | uint8 | 28 and 10 values used | as `HandshakeType` in [RFC8446], Section 4, and the message type in D-Bus [DBUS]; new kinds come only with a major version |
| `length` | uint32 | up to 2^32 - 1 | 3 bytes (16 777 215) is less than the device keys alone of a full group state of 65 535 members in suite 0x0002 (Section 3.1) |
| `cipher_suite` | uint16 | Section 16.3 | [RFC9420], Section 17.1 |
| `application_protocol` | uint16 | any; Section 16.4 | one byte as the IP Protocol field ([RFC791], Section 3.1) gives 256 values for every project on the bus; CoAP content formats also use two bytes with a range for experiments ([RFC7252], Section 12.3) |
| `epoch` | uint16 | 0..65 535 | 65 535 owner key updates; the epoch does not wrap ([RFC9147], Section 4.2.1; [GOALS], goal 10); the DTLSPlaintext record of DTLS 1.3 also carries a 2-byte epoch, while its encrypted record carries only the low two bits of the epoch ([RFC9147], Section 4); how many a host stores is a build parameter (Section 13.3) |
| `group_state_number` | uint32 | 1..2^32 - 2; 2^32 - 1 is the group closure | one group state a second lasts about 136 years within an epoch; 2 bytes, at ten group states a day, about 18 years |
| `line_index`, `host` of GroupState and of GroupStateCertificate, `line_count` | uint16 | up to 65 535 lines | the leaf index of [RFC9162], Section 4.12, narrowed to the size of a group; a line index is 2 bytes against Nh = 32 to 48 bytes of a key reference; a set of lines is at most 8198 bytes with its three lengths (Section 5) |
| `host_number` | uint32 | | certifying once a second lasts about 136 years within one group state; the CRL number of [RFC5280], Section 5.2.3, is the same kind of monotonically increasing number |
| `boot_count` | uint32 | | a new session every second lasts about 136 years; every 10 seconds, about 1361 years |
| `max_session_lifetime` | uint32, seconds | | as `ticket_lifetime` in [RFC8446], Section 4.6.1, a 32-bit number of seconds; the group owner sets the value |
| `transfer_number` | uint32 | 1..2^32 - 1 | restarts in each session and group state; at 1000 transfers a second it lasts about 49.7 days; a sender that needs more begins a new session, as a TLS endpoint rekeys or ends the connection ([RFC8446], Section 5.3) |
| `packet_number`, `max_transfer_length` | uint32 | 1..2^32 - 1 | a transfer of 2^32 - 1 packets of 1024 bytes carries up to 4 TiB |
| `end_of_transfer` | uint8 | 0, 1 | a field of its own, read by the bus |
| `key_pointer` | Nkp bytes | | collision estimate in Section 9.3 |
| `sequence_number` | uint64 | | at 10^9 packets a second it lasts about 584 years; uint32 at 100 000 packets a second would end in about 11.9 hours, within a session; as the record sequence number of [RFC8446], Section 5.3 |
| `code_secret` | Ncode bytes | | a code secret is not shorter than 128 bits; the binder is in the clear, so the secret can be searched offline without any limit on attempts, and 256 bits keeps the bootstrapping code from being the weakest part of any suite; it is a secret, not a hash output, so it stays 32 bytes where the hash is longer (suite 0x0004) |
| `code_number`, `binder` | Nh bytes | | the output of the hash; [RFC8446], Section 4.2.11, has binders of at least 32 bytes |
| `pbkdf_salt` | Ncs bytes | | the longest salt that Matter allows for its passcode ([MATTER-SDK], `kSpake2p_Max_PBKDF_Salt_Length`); in suite 0x0005 the salt of SESPAKE, which is in {1, ..., 2^128 - 1} ([RFC8133], Section 4.1) |
| `pbkdf_iterations` | uint32 | 1000..100 000; 2000 in suite 0x0005 | as Matter ([MATTER-SDK], `kSpake2p_Min_PBKDF_Iterations` and `kSpake2p_Max_PBKDF_Iterations`); SESPAKE fixes F(PW, salt, 2000) ([RFC8133], Section 4.1) |
| `share_p`, `share_v` | Npe bytes | | an uncompressed point of the curve of SPAKE2+, or BYTES of a point for SESPAKE ([RFC8133], Section 3) |
| `confirm_p` | Npc bytes | | the output of the HMAC of SPAKE2+, as [RFC9383], Section 3.4, recommends for its keys, or of HMAC_GOSTR3411_2012_256 for SESPAKE |
| `confirm_v` | Nvc bytes | | as `confirm_p`; empty with SESPAKE, whose new device sends its tag only after it has checked that of the host ([RFC8133], Section 4.3) |
| `confirm_b` | Ndc bytes | | as `confirm_p`, with SESPAKE only |
| `salt` of a SaltedName | Nsalt bytes | | random, so that a name cannot be tried against `group_name_hash` or `display_name_hash`; a salt is not a hash output, and 32 random bytes, as the salts of [RFC8446], Section 4.1.2 (`Random`), suffice in every suite, suite 0x0004 with its 48-byte hash included |
| display names | 1..255 bytes | | the 255-byte maximum of names in D-Bus [DBUS]; USB string descriptors have a 1-byte length ([USB2], Section 9.6.7) |
| payload | 0..1024 bytes | | one maximum for the whole bus, so that the smallest group member can take a packet from any sender; 1024 is the largest data payload of a high-speed USB endpoint ([USB2], Section 5.7.3); the whole packet then fits one UDP datagram at the minimum IPv6 MTU with up to 159 bytes of extension headers (Section 12) |

Lists:

| List | Maximum elements | Length width | Reason |
| --- | --- | --- | --- |
| `list` of a LineSet | 4096 | uint16 | above 4096 indexes the bitmap of at most 8192 bytes is shorter (Section 5) |
| `runs` of a LineSet | 2047 | uint16 | a run is 4 bytes, and from 2048 runs on the bitmap is not longer (Section 5) |
| `bitmap` of a LineSet | 8192 bytes | uint16 | ceil(65 535 / 8) |
| `lines` of FullGroupState | 65 535 | uint32 | one per group member |
| `own_line` of a HostLine and of a group state update packet | 1 | uint16 | the receiver's own line, or none (Sections 7.4 and 9.7) |
| `member_names` of DisplayNames | 65 535 | uint32 | one per line; at most 65 535 × 288 = 18 874 080 bytes |
| `neighbors` of a KeyAbsenceProof | 2 | uint16 | none beside a line the message carries; otherwise two neighboring leaves, or the first or last leaf alone (Section 6.8) |
| `path` of an inclusion proof | 16 | uint16 | ceil(log2 65 535) = 16 hashes, 512 to 768 bytes |
| `owner_key_updates` | 65 535 | uint32 | one per epoch; 65 535 × 16 397 = 1 074 577 395 bytes in suite 0x0002 |
| display name | 255 bytes | uint8 | as above |

`length` is at most 2^32 - 1, so a message other than a packet is at most 2^32 + 6 bytes. The
largest FullGroupState, 65 535 group members whose permissions are each written as a bitmap, with
display names of 255 bytes, is 729 149 236 bytes in suite 0x0004 (lines 65 535 × (2592 + 6 + 8192 +
48), less the 8192 bytes of the host's line, which has no permissions (Section 6.2); the bitmaps
alone 536 854 528) and 562 479 471 bytes in suite 0x0001, well within the limit. A GroupCopy adds to
its FullGroupState at most the 65 535 owner key updates of the table above (Section 11.5) and stays
within the limit too. Where every group member may send to every other, each set of permissions is
at most two runs, 8 bytes (Section 5).

### 13.2. Numbers That Do Not Wrap

No number of this document wraps. An epoch, a group state number, a host number and a boot count
only grow ([GOALS], goals 2, 9 and 10; Assumptions 4). A group state number restarts with each epoch
(Section 6.1), and a sequence number only with a new key (Section 9.2); a transfer number restarts
with a new session or a new group state, and a packet number with each transfer (Section 9.5).

When a number reaches its largest value, nothing continues past it, as TLS rekeys or ends the
connection rather than wrap a sequence number ([RFC8446], Section 5.3):

- **Group state number** at 2^32 - 2 in an epoch: the group owner approves no further group state in
  that epoch; the group goes on only by an owner key update or a group closure.
- **Host number** at 2^32 - 1: the host certifies nothing more until a new group state.
- **Boot count** at 2^32 - 1: a device that reaches it by its own start MUST announce its session
  with that count and MUST NOT start another session; when that session ends, the device stops, as
  when it holds evidence of a copy of its own key, and returns only by bootstrapping with a new
  device key. A device that reaches it by raising its count holds that evidence and stops at once
  (Section 7.3).
- **Epoch** at `max_epoch`: the owner key no longer changes ([GOALS], goal 10), and so the host does
  not change either (Section 11.6); the group goes on in that epoch or ends by a group closure. How
  many owner key updates a host keeps is in Section 13.3.
- **Transfer number and sequence number**: Sections 13.1 and 9.2.

### 13.3. Owner Key Updates: Memory and the Build Parameter

A group member keeps only the Group of its epoch: the confirming key, the number of the epoch and
the recovery key hash; the owner key of the epoch is in the group state it holds. It checks a list
of owner key updates, in a group state update packet (Section 9.7) or a HostLine (Section 7.4), one
link at a time: it holds one OwnerKeyUpdate and one Group, checks the hash of the link's
`confirming_key` against the Group it holds and the signature with that key, takes the Group the
link reaches and drops the link. Each link is signed on its own, so the list can be read as a
stream, without holding the whole message. In this version each link is at most 16 397 bytes; a tail
of a later minor version (Section 3.3) makes it longer, and a device that reads such a link holds
that link, not the list. In suite 0x0005 such tails do not make a group state update packet longer
than P blocks (Section 9.10). A group member has no build parameter for the number of owner key
updates.

- **Group state update packet.** A group member takes the key and epoch it reaches while reading the
  list only once the tag of the packet verifies; until then it holds them as a candidate beside its
  current key.
- **HostLine.** A group member holds the Group the list reaches as a candidate beside its current
  one, and takes it once the group state verifies over it and the other checks of the message pass
  (Section 7.4).

The host keeps only the owner key updates that were made on it (Section 11.4) and those that came in
the group copy it took (Section 11.5), and of those only the latest. How many is a build parameter
of the implementation, with a default value of `default_kept_owner_key_updates`. The host keeps the
epoch of the oldest update it holds in nonvolatile memory; as long as the device is the host that
epoch only rises, and an update once dropped is not taken back, while a device that becomes the host
again with a group copy begins from the oldest update of that copy; in suite 0x0002 an update is 16
397 bytes, so 255 updates are 4 181 235 bytes. A group copy leads from its group state through the owner key
updates made after it (Section 11.5), and a device that takes it makes one more before it is the
host (Section 11.6). The host therefore makes one fewer of them after the group state it holds in
full than it keeps, and a device that took a group copy makes its one update unless that is more
than it keeps: each refuses a further one until the group owner approves a group state of the
epoch reached, and a device that can be the host keeps at least two. If a device that became the
host this way is lost after its update and before that approval, its copy holds as many updates
after its group state as such a device keeps; a device takes that copy, and only one that keeps
more makes the update on it. A group member whose epoch is older than the oldest
update the host holds cannot be brought to the current epoch by the host: while the host holds the
Group of that epoch, it answers with an update unavailable packet (Section 9.8), and the member
reports this to the application and waits for the missing updates, which anyone who holds them may
deliver, and without them it returns to the group only by bootstrapping again with a new device key.
MLS has the same way back for a member that has fallen out of step, a "resync" Commit "that replaces
a member's prior appearance with a new one" ([RFC9420], Section 12.4.3.2). A group member of an
earlier epoch takes the group closure only once it has passed the epochs it missed (Section 6.6):
the host brings it there with the updates it keeps, also after the group closure, and anyone who
holds the updates may deliver them together with the group closure (Section 6.6).

The host does not drop the Group of an epoch together with its owner key update: it keeps Groups of
earlier epochs in which it has been the host, so that it can serve a group member of such an epoch
(Sections 7.1 and 9.8); the Group of an epoch whose update it holds it reads from that update. How
many it keeps is a build parameter of the implementation. When there is no room for one more, it
drops the Group of the earliest epoch whose owner key update it still holds or, if there is none, of
the earliest epoch. A group member of an epoch whose Group and owner key update the host no longer
holds gets nothing from it, no update unavailable packet either: the host cannot check its
announcement and discards it. All Groups of a group are of its one cipher suite (Section 6.5). A
Group is `Nko` + 2 + `Nh` bytes: 99, 82, 2626, 2642, 162 and 99 bytes in suites 0x0001 to 0x0006. A
host with room for every epoch from 0 to `max_epoch` keeps 65 536 Groups: 6 488 064, 5 373 952, 172
097 536, 173 146 112, 10 616 832 and 6 488 064 bytes in suites 0x0001 to 0x0006.

The host also keeps the FullGroupState of the group state it hosts in nonvolatile memory (Section
6.4): the GroupState, every GroupStateLine and the DisplayNames (Section 13.4), at most the largest
FullGroupState (Section 13.1): 562 479 471 bytes in suite 0x0001 and 729 149 236 bytes in suite
0x0004.

Mbed TLS sizes its input buffer the same way, by a compile-time option with a default
(`MBEDTLS_SSL_IN_CONTENT_LEN`, "Maximum length (in bytes) of incoming plaintext fragments", default
16384) [MBEDTLS].

### 13.4. Sizes

Sizes in bytes; `n` is the length of a display name, `p` the number of permissions, `r` the number of
runs they form (Section 5), `N` the number of group members and `d` the number of hashes in the path
of an inclusion proof, at most ceil(log2 N);
leaves of a tree whose last level is not full have paths of different lengths ([RFC9162],
Section 2.1.3), so for a message with several paths the table gives the size with each of them as
long as the longest.

| Message | Suite 0x0001 | Suite 0x0002 | Suite 0x0003 | Suite 0x0004 | Suite 0x0005 | Suite 0x0006 |
| --- | --- | --- | --- | --- | --- | --- |
| GroupState | 448 | 32 734 | 14 628 | 14 708 | 702 | 448 |
| OwnerKeyConfirmation | 237 | 16 363 | 9854 | 9870 | 427 | 237 |
| GroupStateLine | 103 + min(2p, 4r, ceil(N/8)), at most 8295 | 1350 + min(2p, 4r, ceil(N/8)), at most 9542 | 1990 + min(2p, 4r, ceil(N/8)), at most 10 182 | 2646 + min(2p, 4r, ceil(N/8)), at most 10 838 | 102 + min(2p, 4r, ceil(N/8)), at most 8294 | 103 + min(2p, 4r, ceil(N/8)), at most 8295 |
| InclusionProof | 4 + 32 · d, at most 516 | the same | the same | 4 + 48 · d, at most 772 | 4 + 32 · d, at most 516 | the same |
| OwnerKeyUpdate | 271 | 16 397 | 9888 | 9920 | 461 | 271 |
| GroupClosure | 239 | 16 365 | 9856 | 9872 | 429 | 239 |
| AnnouncementWithLine with a SessionAnnouncement | 294 + min(2p, 4r, ceil(N/8)) + 32 · d | 5048 + min(2p, 4r, ceil(N/8)) + 32 · d | 6577 + min(2p, 4r, ceil(N/8)) + 32 · d | 8919 + min(2p, 4r, ceil(N/8)) + 48 · d | 292 + min(2p, 4r, ceil(N/8)) + 32 · d | 294 + min(2p, 4r, ceil(N/8)) + 32 · d |
| GroupStateCertificate with empty sets | 194 | 2533 | 5966 | 7300 | 257 | 194 |
| SessionAnnouncement | 174 | 3681 | 4570 | 6256 | 173 | 174 |
| AddressedSessionAnnouncement | 303 | 4865 | 5754 | 7920 | 301 | 303 |
| CopiedKeyEvidence | 620 to 878 | 8847 to 11 215 | 16 353 to 18 721 | 20 397 to 23 725 | 743 to 999 | 620 to 878 |
| HostLine with the receiver's line | 677 + 271 per owner key update + min(2p, 4r, ceil(N/8)) + 64 · d | 35 457 + 16 397 per owner key update + min(2p, 4r, ceil(N/8)) + 64 · d | 18 631 + 9888 per owner key update + min(2p, 4r, ceil(N/8)) + 64 · d | 20 023 + 9920 per owner key update + min(2p, 4r, ceil(N/8)) + 96 · d | 929 + 461 per owner key update + min(2p, 4r, ceil(N/8)) + 64 · d | 677 + 271 per owner key update + min(2p, 4r, ceil(N/8)) + 64 · d |
| KeyNotInGroup | 71 | the same | the same | 103 | 71 | the same |
| AnnouncementWithState with a SessionAnnouncement | 736 + min(2p, 4r, ceil(N/8)) + 32 · d | 37 776 + min(2p, 4r, ceil(N/8)) + 32 · d | 21 199 + min(2p, 4r, ceil(N/8)) + 32 · d | 23 621 + min(2p, 4r, ceil(N/8)) + 48 · d | 988 + min(2p, 4r, ceil(N/8)) + 32 · d | 736 + min(2p, 4r, ceil(N/8)) + 32 · d |
| HostLine with two neighbors | 642 + 271 per owner key update + 96 · d | 34 175 + 16 397 per owner key update + 96 · d | 16 709 + 9888 per owner key update + 96 · d | 17 477 + 9920 per owner key update + 144 · d | 895 + 461 per owner key update + 96 · d | 642 + 271 per owner key update + 96 · d |
| BootstrappingCode | 172 | 155 | 2699 | 2731 | 235 | 172 |
| BootstrappingCodeNamedDevice | 204 | 187 | 2731 | 2779 | 267 | 204 |
| BootstrappingCodeFromDevice | 71 | the same | the same | 87 | 71 | the same |
| NewDeviceAnnouncement | 269 | 5023 | 6552 | 8894 | 267 | 269 |
| BootstrapHostAnnouncement | 467 | 6259 | 10 332 | 13 154 | 527 | 467 |
| BootstrapDeviceAnnouncement | 333 | 4895 | 5784 | 7966 | 331 | 333 |
| ShortCodeAnnouncement | 241 | 4995 | 6524 | 8834 | 223 | none |
| ShortCodeHostAnnouncement | 500 | 6292 | 10 365 | 13 203 | 559 | none |
| ShortCodeDeviceAnnouncement | 398 | 4960 | 5849 | 8079 | 363 | none |
| ShortCodeConfirmation | 103 | the same | the same | 167 | 103 | none |
| ShortCodeDeviceConfirmation | none | none | none | none | 167 | none |
| RecoveryKeyProof | 172 | 16 315 | 7262 | 7278 | 299 | 172 |
| GroupCopy | 185 + 271 per owner key update + the full group state | 16 328 + 16 397 per owner key update + the full group state | 7275 + 9888 per owner key update + the full group state | 7291 + 9920 per owner key update + the full group state | 312 + 461 per owner key update + the full group state | 185 + 271 per owner key update + the full group state |
| Setup packet | 50 | the same | the same | the same | the same | the same |
| Data packet | 49 + payload, at most 1073 | the same | the same | the same | the same | the same |
| Update unavailable packet | 36 | the same | the same | the same | the same | the same |
| State request packet | 40 | the same | the same | the same | the same | the same |
| Line packet | 180 + min(2p, 4r, ceil(N/8)) + 32 · d + n | 1427 + min(2p, 4r, ceil(N/8)) + 32 · d + n | 2067 + min(2p, 4r, ceil(N/8)) + 32 · d + n | 2723 + min(2p, 4r, ceil(N/8)) + 48 · d + n | 179 + min(2p, 4r, ceil(N/8)) + 32 · d + n | 180 + min(2p, 4r, ceil(N/8)) + 32 · d + n |
| Evidence packet | 656 to 914 | 8883 to 11 251 | 16 389 to 18 757 | 20 433 to 23 761 | 779 to 1035 | 656 to 914 |

## 14. Extensibility

The format can be extended in exactly three places, and in no other:

1. **The major specification version.** New message kinds, new packet kinds, new key exchanges,
   new fields that change rights or protection, and any change to a packet come with a new major
   version; a device discards a message of another major version. Within a major version, a minor
   version adds fields at the end of a message other than a packet (Section 3.3), which an older
   device skips.
2. **The cipher suite.** A new suite, including a private-use one (Section 4.10), changes the
   algorithms and the lengths of Section 4.2, and with the lengths which fields are empty and which
   messages of the short bootstrapping code it uses (Section 8.6); it adds no other message or field.
3. **The application protocol number.** It names the protocol by which applications read the
   payload; the bus does not interpret it.

There are no reserved fields and no extension lists inside messages ([RFC9170], Sections 3 and 4.1).
The values each place assigns are kept in the registries of Section 16.

## 15. Security Considerations

- **One encoding.** Every value has one encoding (one byte order, one form for each set of lines, no
  optional fields, no variable widths, signatures of a fixed length), so a signature or a hash over
  the bytes covers exactly one meaning.
- **Signed context.** Every signature covers the cipher suite and the group, except those of a new
  device announcement made with a code the new device issued and of a short code announcement
  (Sections 3.4, 8.2 and 8.6), and its `to_be_signed`
  bytes begin with the version and the kind (Section 3.4); a message signed in one group or as one
  kind is not valid in another.
- **ECDSA malleability.** Equality of signed messages is judged by their `to_be_signed` bytes, never
  on bytes that include the signature of the message itself (Section 3.4).
- **Values in the clear.** The key pointer is the same for every packet of one direction, so a
  network observer can link the packets of a pipe; the sequence number shows how many packets were
  sealed. Session announcements, bootstrapping codes carried outside the bus and copied key evidence
  are in the clear; a session announcement shows the epoch, that is, how many times the owner key
  has changed, but neither the cipher suite nor a key of the group owner (Section 7.1). The line
  that comes with an announcement is in the clear too: it shows the sender's key, its line index,
  the line indexes it may send to, the hash of its display name and the number of the group state
  (Section 7.5); the salt keeps the name itself hidden (Section 6.3). The bus does not hide who
  exchanges data with whom ([GOALS], What the bus does not protect against). The payload, the
  display names and every field of a packet's content are sealed; the packet header is in the clear
  (Section 9.1).
- **Replay.** An attacker may record any message, a packet included, and deliver it again, as RFC 3552
  describes: it "records a sequence of messages off of the wire and plays them back" ([RFC3552],
  Section 3.3.1). A device takes a packet at most once, by the numbers in its content or, for the
  kinds that have none, by its sequence number (Sections 9.2, 9.5 and 9.12), and no packet sealed in a
  pipe that has ended opens again, since its keys are erased (Section 7.2). A signed message delivered
  again changes nothing: a device takes a group state only if it is later than the one it holds
  (Sections 7.4 and 9.7), a session announcement of a session it does not hold only with a higher
  boot count (Section 7.5), a group state certificate only as Section 6.7 says, and an owner key
  update or a group closure only in the epoch it names (Sections 6.5 and 6.6).
- **Intermediaries.** Every device and transport on the path, the host included, can see, drop,
  delay and change what it carries (Section 12). It cannot change a signed message without the
  signature failing, or a packet without `AEAD-Open` failing. It cannot pose as one side of a pipe
  to the other, the attack that RFC 3552 calls a man-in-the-middle, which "attacks the identity of the
  communicating parties" ([RFC3552], Section 3.3.5): each side encapsulates to the session public
  key in an announcement that the other signed with its device key, and the keys of the pipe depend on both
  encapsulations (Sections 7.2 and 10.2).
- **Group copy.** A group copy holds every line of the group state and all display names in the
  clear (Section 11.5), so whoever reads a saved copy learns the group members and their names. It
  holds no secret key, and nobody can change it without an owner signature failing. The signature in
  its recovery key proof may reveal the public recovery key to whoever reads the copy, before
  the update or the group closure does: from an ECDSA signature and the signed content "it is
  generally possible to determine the public key" ([SEC1], Section 4.1.6). The public key signs
  nothing by itself.
- **A group copy that lags behind.** A group copy may be older than the last change of the group. It
  then names a device that has been removed since, or lacks one that has been admitted since, so the
  group owner looks through the list of devices on the new host and approves it anew (Section 11.6).
  If the former host has made an owner key update that the copy does not hold, the recovery key
  that the group owner keeps is no longer the one the copy names, the recovery key proof does not
  verify with it, and no device takes the copy (Section 11.5). The application
  may also hold a copy with a group state that the host never took (Section 11.3); the group goes on
  from it only through an owner key update, and the group owner sees the list of devices again.
- **Approval on a captured device.** The device on which the group owner approves can show one thing
  and give another to sign. The bus cannot detect this: it relies on that device not being captured
  at that moment ([GOALS], Assumptions, 9). A device that is captured but does not obtain an owner
  signature changes neither the group members nor their permissions.
- **Removal notice and delivery.** A KeyNotInGroup has no signature, so anyone can make a device
  send its AnnouncementWithState, once a session: a forged one uses up the one answer of that
  session, and the device then learns of its removal only in a later session. The removal does not
  wait for that: the group members that hold the new group state exchange nothing with a device it
  does not name. The device reveals nothing by its answer that its announcement and a HostLine do
  not already show, apart from the number of its group state. A removal cannot be shown without the
  owner key of the group state that shows it, and a group state that names the device cannot be made
  to deny it, since the proof of absence leads to the signed key root (Section 6.8); a group state
  update packet removes a device only with the same proof (Section 9.7). What the group owner has
  approved does not depend on who delivers it, so a captured host or one whose key is revoked does
  not hold back a new group state that anyone else delivers (Section 7.4). A network observer of a
  HostLine learns the group state, the line of its host and the line of its receiver, or, for a
  removed device, that it has been removed and two key references of group members with their
  positions in the key tree; the suspensions and the key revocations of the group state certificate
  are not in it (Sections 7.4 and 7.6).
- **Display names.** Each display name is hashed with a salt of its own, in the signed group state
  and in the lines, so a name cannot be found from its hash by trying candidates. A group member
  learns the names of the devices it exchanges packets with, its own and that of the group, and no
  other.
- **Application data hash.** It is under the owner signature, so it is the same for every device
  that has taken the same group state, and the host cannot replace it. The bus does not check that
  the application has compared the data it received with the hash: that is the work of the
  application protocol. The hash is in the clear wherever a group state is, so data that can be
  guessed stays hidden only if it is hashed with a random salt, as the display names are.
- **Code secret.** The binder and the code number are in the clear and allow an offline
  search of the secret; its 256 bits make that search infeasible (Section 13.1).
- **Short bootstrapping code.** SPAKE2+ derives "a strong shared key with no risk of disclosing the
  password" ([RFC9383], Section 1), so an attacker on the network learns nothing it can test the
  code against offline; each attempt tests one guess, against the new device or against the host,
  and each of them counts its attempts and closes the code after `max_short_code_failures` failed
  attempts (Section 8.6). A code chosen at random from 99 999 988 is guessed within one window with
  probability at most 2 × `max_short_code_failures` / 99 999 988, about 4.0 x 10^-7, since the new
  device and the host each allow `max_short_code_failures` failed attempts, and within k windows at
  most k times that. Whoever reads the code off the device and reaches it while the window is open
  can bootstrap a device of its own, since the code names no device; the admission request then
  names that device's key, and only the group owner makes it a group member (Section 8.5). Whoever
  obtains the registration record of a new device can search the 99 999 988 codes offline, slowed
  only by PBKDF2; the device holds that record only while it is a new device and, in suite 0x0005,
  until the code is spent (Section 8.6). The check of the code rests on the discrete logarithm of
  P-256 or P-384: an attacker with a quantum computer who records the exchange can test codes
  offline afterward; in suites 0x0002 to 0x0004 it cannot read the packets, whose key also depends
  on the two encapsulations of the suite (Section 10.2), while in suite 0x0001 those rest on P-256
  too and it reads them (Section 4.3). P-384 is not among the algorithms of CNSA 2.0 ([CNSA2]), so a
  system that must use only CNSA 2.0 algorithms uses the bootstrapping codes of Section 8.1 in suite
  0x0004. In suite 0x0005, with SESPAKE, "an active adversary who has access to a channel is not
  able to obtain any information that can be used to find a key in offline mode" ([RFC8133], Section
  4); a code chosen at random from 99 999 999 988 is guessed with the `max_short_code_failures`
  attempts of each side with probability at most about 4.0 x 10^-10, whoever obtains `Q_PW` and
  `salt` of a new device can search the codes offline, slowed only by the 2000 iterations of F, and
  the check rests on the discrete logarithm of the GOST curve of the suite. SESPAKE gives the new
  device no tag in its announcement, and the signed ShortCodeDeviceAnnouncement binds neither u_1
  nor the code, so the new device signs ShortCodeDeviceConfirmation, which carries MAC_B: without
  that signature an attacker that has captured the session of the host, alpha of [RFC8133], Section
  4.3, included, and knows another short code given to that host could send the signed u_2 of a new
  device again in an exchange under that code, compute K_A and MAC_B itself, and the host would take
  an admission request for the key of that device by a code the device never used. Suite 0x0006 has
  no short bootstrapping code in this version and uses the bootstrapping codes of Section 8.1.
- **Forgery attempts.** A receiver discards a packet that fails authentication and goes on, so an
  attacker may try many forgeries under one key; the count of Section 9.10 bounds them by Nfail
  per key: in blocks, computed for ChaCha20-Poly1305 and AES-256-GCM ([AEAD-LIMITS], Sections 6.3.2
  and 6.2.2), and in suite 0x0005 in packets, as DTLS 1.3 bounds them ([RFC9147], Section 4.5.3).
- **Nonces.** A nonce never repeats under one key because the sequence number never repeats under one
  key (Section 9.2), and each direction of each pipe has its own key and IV
  (Section 10.2).
- **Randomness and secrets.** Every key pair and every value this document calls random, the code
  secret and the salts of display names and of a short bootstrapping code, MUST come from a
  cryptographically secure random number generator, as TLS requires "a cryptographically secure
  pseudorandom number generator (CSPRNG)" ([RFC8446], Appendix C.1); [RFC4086] gives the
  requirements for one. A device keeps a random seed in nonvolatile memory ([GLOSSARY], Random
  seed), as systems "save the state of the pool on system shutdown and ... restore it on
  re-starting" ([RFC4086], Section 6.3). A device with a random number generator of its own makes
  its first random seed at its first startup; a device without one is given it when it is made, from
  a random number generator outside it ([GOALS], Attacker and Assumptions, 10), as NIST seeds the
  generator of "a device that has no internal randomness source" once from one "that resides outside
  of the device" ([SP800-90C], Section 4). Two devices MUST NOT be given the same random seed. At
  each startup a device MUST read its random seed, mix it with all the random input the application
  gives, from the device's own random number generator if it has one, and write a new random seed
  from which the one before cannot be recovered; it MUST NOT make any key or random value before the
  new random seed is written, as such a generator "shall verify that the internal state has been
  updated before the generated output is provided" ([SP800-90C], Section 4.3.1). A device that holds
  no random seed and whose application gives no input from a random number generator MUST NOT make
  any key or random value, so that no two devices start from the same random seed. A device MUST NOT
  derive a key or random value that this document names from its device key; what a signature
  algorithm computes within one signature is no such value (Section 4.9). The values that stay
  secret are the private keys of the device, of the group owner and of each session, the random seed
  of each device, the keys and IVs of the pipes (Section 10.2), the code secret, the short
  bootstrapping code, and what a new device keeps to check it and the shared key derived from it
  (Section 8.6); none of them is sent in the clear. RFC 3552 asks for this list: "Data which should
  be held secret (keying material, random seeds, etc.) should be clearly labeled" ([RFC3552],
  Section 5).
- **Limits on key usage.** For ChaCha20-Poly1305 the confidentiality limit is "CA <= 0", that is,
  no limit beyond the security of the ChaCha20 block function, whatever the length of the packets
  ([AEAD-LIMITS], Section 6.3.1); the integrity limit is kept by the count of Section 9.10. Suites
  0x0001 to 0x0003 therefore need no limit on the packets sealed under one key. AES-256-GCM in suite
  0x0004 has one, Nseal, and a sender starts a new session, which gives it a new key, instead of
  sealing a packet beyond it (Section 9.2), as it does with the lower limit of a private-use suite.
- **Classical suites.** Suites 0x0001, 0x0005 and 0x0006 use only elliptic curves and do not
  protect against an attacker with a quantum computer, including one who records packets now and
  reads them later (Sections 4.3, 4.7 and 4.8).
- **Limits of suites 0x0005 and 0x0006.** Nfail and Nseal of suite 0x0005 are derived from the bounds
  of MGM ([RFC9058], Section 6) with the length of the longest packet of the suite, and a receiver
  opens no longer one. A key there is dropped after 2^21 failed packets of any length, where the
  other suites allow more than 2^39 failed data packets (Section 9.10); an attacker who can
  send packets can make a sender begin new sessions more often, as it can by any forgery. The limits
  of suite 0x0006 rest on the assumption that SM4 behaves as a random permutation, and no source
  states them for SM4 (Section 4.8).
- **Pure ML-KEM.** Suite 0x0004 has no classical key exchange beside ML-KEM-1024 (Section 4.6): if
  ML-KEM were broken, its packets would be open to an attacker without a quantum computer, where
  those of suites 0x0002 and 0x0003 would still need X25519 broken too ([HPKE-PQ], Section 7.1).
- **No downgrade.** Neither the specification version nor the cipher suite is negotiated: a device
  discards a message of another major version (Sections 3.5 and 3.6), and a group lives in one cipher
  suite, which every signature but those of a new device announcement made with a code the new device
  issued and of a short code announcement covers (Section 3.4). An attacker therefore cannot make two devices agree on an older version
  or another suite; exchange between different major versions or suites is outside the bus ([GOALS],
  Outside the Bus).
- **Large messages.** A full group state can be 729 149 236 bytes, and the owner key updates of a
  HostLine or a group state update packet up to 1 074 577 395 bytes (Section 13.1). A device learns
  the length of a message from its header before it reads the rest and checks it against the length
  the transport delivered (Section 3.5). A group member reads the owner key updates of a HostLine or
  a group state update packet as a stream (Section 13.3) and does not hold them whole; a full group
  state is never sent on the network, and a device takes one only from a group copy that its
  application gives it (Section 11.5).
- **Denial of service.** An attacker that controls the network can stop any exchange ([GOALS], What
  the bus does not protect against); the bus keeps small what it does for one message. A host
  answers a session of an unknown key with one KeyNotInGroup and one HostLine, and again only once
  it has forgotten that it did; it keeps only the key references and the session references it has
  answered, a bounded number of them, in volatile memory (Section 7.6). An announcement of a group
  member without a line in the host's group state draws at most one HostLine for each session of
  that group member that the host takes (Section 7.4): at most 9893 bytes in suite 0x0001 and 44 673
  bytes in suite 0x0002 for an announcement of the current epoch, whose SessionAnnouncement is 174
  and 3681 bytes, and up to the 78 998 and 4 225 908 bytes of Section 7.4 for one of an earlier
  epoch. Only the device key signs such an announcement, so an attacker can draw a HostLine only by
  delivering one that the group member made. The host holds at most a build parameter's number of
  admission requests, answering no new device while it holds that many (Section 8.5). A device
  checks copied key evidence only about the keys of lines it holds and discards the rest unchecked
  (Section 7.3), and reads the owner key updates of a HostLine or a group state update packet as a
  stream (Section 13.3). A forged packet costs the receiver one failed authentication; at Nfail the
  key is dropped until the sender's next session (Section 9.10). A short bootstrapping code takes at
  most `max_short_code_failures` attempts (Section 8.6). RFC 3552 asks for this: "Potential denial
  of service attacks MUST be identified as well" ([RFC3552], Section 5).
- **Timing of a long packet.** A group member reads and checks the owner key updates of a group
  state update packet before the tag of the packet verifies (Section 13.3), so the time it takes to
  discard a forged packet can show how far the reading came. What it reads so is no secret: owner
  key updates are sent in the clear too (Section 6.5).
- **A code issued by the new device.** Whoever sees the new device announcement can answer it with a
  bootstrap host announcement under a key of its own, since a code issued by the new device names no
  host (Section 8.3). It does not derive the keys of the exchange, which depend on the code secret
  (Section 10.2), but the new device then waits in that exchange until its application begins the
  bootstrapping anew: this is a denial of service.
- **Owner key pre-rotation.** The owner key of an epoch approves only the group states of that
  epoch; the move to the next epoch and the group closure are signed by the recovery key, which
  the Group names by its hash before it is used (Sections 6.5 and 6.6) and which then confirms the
  owner key of the epoch it begins (Section 6.10). A party that obtains the owner key of an epoch
  approves group states of that epoch, for the group members in it and for those that reach it from
  an earlier one, until they take the next owner key update; it can neither move the group to a key
  of its own nor close it, nor make another device the host for a device that holds a group state of
  that epoch (Section 7.4). A device that has followed that party goes on with the group once it
  takes the next owner key update, unless that party has removed it with a group state that does not
  name it (Section 7.6).

  A party that obtains the confirming key of an epoch, which has already made its owner key update,
  can confirm an owner key of its own in that epoch for a device that has no owner key of it yet
  (Section 6.1). That device then refuses the group states of the group owner until the next owner
  key update. A host that has just begun the epoch is such a device too: that party can end its
  role, and stop it as removed with a group state that does not name it (Section 11.6). The next
  owner key update, on the device that the group owner then makes the host, moves the group out of
  the reach of both keys. To a group member still in the epoch before or in an earlier one that
  party can do more: it signs another owner key update from the epoch before and so leads the group
  member into a branch of the group of its own, with any key as host there, or closes the group for
  it, without capturing the host. The confirming key of epoch 0 has made no owner key update and
  gives none of this. The group owner destroys the keys they need no more (Section 6.5), but a copy
  obtained before still serves whoever holds it.

  A group member that has been removed in this way, or led into a branch, does not return by itself;
  it returns only by bootstrapping with a new device key ([GOALS], Assumptions). In a branch it
  takes no group copy of the group, whose Groups are not those of the branch (Section 11.5), so the
  group owner is asked on it for no signature of the recovery key; such a signature covers the
  Group it is made for (Section 3.4) and is taken in no other. A party that obtains the recovery
  key controls the group from the next epoch on, as a stolen owner key does without pre-rotation
  ([GOALS], Assumptions). A closure signed in advance reveals the recovery key of its epoch to
  whoever holds it, before the update does; the hash hides the recovery key from everyone else, and
  no key that an owner key update has revealed is the recovery key of the epoch it begins (Section
  6.5). A device that stays in an epoch the group has left takes the closure signed in advance for that
  epoch, if someone delivers it, and stops; the group owner can keep such closures from being
  delivered only by keeping them to itself.
- **Non-extractable device keys.** An implementation SHOULD keep the device key in storage from
  which it cannot be extracted, such as a secure element or a TPM. The bus detects a copied device
  key only when the device can reach at least one group member ([GOALS], goal 8); a copied key together with
  the whole network between the device and the group is not detected.
- **Keys of an earlier session.** A device erases the keys of a session when the session ends
  (Section 7.1). An attacker that obtained them before that, without the device key, and recorded
  the announcements of that session can deliver these again later. A device takes none of a session
  older than the one it holds or, while it holds none, as when a permission has been withdrawn and
  given again, older than the last one it took from that key (Section 7.5): the pipe with the
  earlier session does not come back. It remembers this only until its own session ends, because the
  recorded addressed session announcement names that session of its own and is not taken in the next
  one (Section 7.2), and without it the two have no packet keys (Section 10.2).
- **A group member left behind.** A group member whose epoch is older than the oldest owner key
  update the host holds waits in its epoch until someone delivers the missing updates (Section 9.8).
  While it waits, it is as exposed as a device that has been switched off in that epoch: it follows
  the group state and the suspensions it holds, takes a group closure signed in advance for its
  epoch, and is exposed to a party that has obtained the owner key or the confirming key of its
  epoch or of a later one (Owner key pre-rotation, above). If its group state names a host that is
  lost, it is not told that it waits: it takes an update unavailable packet only from the host of
  the group state it holds (Section 9.8), and it cannot check a HostLine without the owner key
  updates from its own epoch (Section 7.4). Its application notices this only by its own timeout
  ([GOALS], Outside the Bus), and without the missing updates the device returns to the group only
  by bootstrapping again with a new device key (Section 13.3).
- **A group member ahead of its group state.** A group member that has missed the group state that
  names a new host, and has since taken owner key updates on their own past the epoch of that group
  state, keeps only the Group of its own epoch and cannot check that group state any more (Section
  7.4). It learns of the new host only with a group state of its own epoch or a later one. Until the
  group owner approves one, it takes the former host for the host and holds no group state
  certificate in its session, so it neither sends nor takes transfers (Section 9.5).
- **Captured host.** A party that captures the host, with its device key, can suspend group members,
  leave out a key revocation or keep evidence to itself, issue no group state certificate, which
  keeps group members from exchanging packets with each other (Section 9.5), and withhold the group
  states it is to deliver, until the group owner makes another device the host ([GOALS], goal 10;
  Section 11.6). It can tell a group member that it cannot bring it to the current epoch when it
  can; the group member then waits, keeps its session and takes the owner key updates from anyone
  else, the new host included (Section 9.8), so this holds it back no longer than withholding them
  does. It also learns the admission requests and the full group state with the display names
  (Sections 6.4 and 8.5). It cannot approve a group state or an owner key update, remove a group
  member, which takes the proof of absence under the owner signature (Section 7.6), open the packets
  of a pipe of which it is not one side (Section 10.2), or hold back a later group state that anyone
  else delivers (Section 7.4). MLS treats a compromised Delivery Service in the same way: "While it
  cannot forge messages, it can selectively delay or remove them" ([RFC9420], Section 16.9).
- **Lost nonvolatile memory.** A device whose nonvolatile memory is erased or overwritten from
  outside, as by a backup put back on it, loses what it keeps there (Appendix C): its boot count,
  its random seed, the group state it holds, the host number it accepted, the keys it keeps as
  copied, that it has stopped, and the count of failed attempts of a short code. It may then
  announce a boot count it has used, which other devices take as evidence that its key is copied
  (Section 7.3), follow a group state or suspensions that have been replaced, take more attempts
  with a short code than `max_short_code_failures`, or act after a stop. A device without a random
  number generator of its own that has lost its random seed makes no key or random value until it is
  given a new one (Randomness and secrets, above). The bus does not detect this; [GOALS], Outside
  the Bus and Assumptions, 4, leave the integrity of that memory to the device.
- **Traffic analysis.** A network observer sees the session announcements with their epochs and lines, the copied key evidence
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
maintainers of the specification act as the designated expert. A reserved value is "not assigned
and not available for assignment" and an unassigned value is available under the policy of its
registry ([RFC8126], Section 6); this specification never releases a reserved value for
assignment. The initial values are in Appendix A.

### 16.1. Message Kinds

| Range | Policy |
| --- | --- |
| 0x00 | reserved |
| 0x01-0x05 | assigned only by this specification, with a new major version (Section 14) |
| 0x06 | reserved |
| 0x07-0x10 | assigned only by this specification, with a new major version (Section 14) |
| 0x11 | reserved |
| 0x12 | assigned only by this specification, with a new major version (Section 14) |
| 0x13-0x16 | reserved |
| 0x17-0xFF | assigned only by this specification, with a new major version (Section 14) |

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
publicly available and stable, gives everything that Section 4.10 asks of a private-use suite, and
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
never used for two purposes, so that a key, hash or sealed message made for one purpose is not valid
for another ([RFC9420], Section 5.1.2); a signature is bound to its purpose by the kind of its
message instead (Section 3.4). A registration gives the label, the construction that uses it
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

- [API] "Ciphered Private Bus: C Interface", [api.md](api.md).
- [FIPS180-4] National Institute of Standards and Technology, "Secure Hash Standard (SHS)", FIPS
  180-4, DOI 10.6028/NIST.FIPS.180-4, August 2015.
- [FIPS186-5] National Institute of Standards and Technology, "Digital Signature Standard (DSS)",
  FIPS 186-5, DOI 10.6028/NIST.FIPS.186-5, February 2023.
- [FIPS203] National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation
  Mechanism Standard", FIPS 203, DOI 10.6028/NIST.FIPS.203, August 2024.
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
- [RFC4086] Eastlake 3rd, D., Schiller, J., and S. Crocker, "Randomness Requirements for
  Security", BCP 106, RFC 4086, DOI 10.17487/RFC4086, June 2005.
- [RFC5116] McGrew, D., "An Interface and Algorithms for Authenticated Encryption", RFC 5116,
  DOI 10.17487/RFC5116, January 2008.
- [RFC5869] Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function
  (HKDF)", RFC 5869, DOI 10.17487/RFC5869, May 2010.
- [RFC6986] Dolmatov, V., Ed. and A. Degtyarev, "GOST R 34.11-2012: Hash Function", RFC 6986,
  DOI 10.17487/RFC6986, August 2013.
- [RFC7091] Dolmatov, V., Ed. and A. Degtyarev, "GOST R 34.10-2012: Digital Signature Algorithm",
  RFC 7091, DOI 10.17487/RFC7091, December 2013.
- [RFC7801] Dolmatov, V., Ed., "GOST R 34.12-2015: Block Cipher "Kuznyechik"", RFC 7801,
  DOI 10.17487/RFC7801, March 2016.
- [RFC7836] Smyshlyaev, S., Ed., Alekseev, E., Oshkin, I., Popov, V., Leontiev, S., Podobaev, V., and
  D. Belyavsky, "Guidelines on the Cryptographic Algorithms to Accompany the Usage of Standards GOST
  R 34.10-2012 and GOST R 34.11-2012", RFC 7836, DOI 10.17487/RFC7836, March 2016.
- [RFC8018] Moriarty, K., Ed., Kaliski, B., and A. Rusch, "PKCS #5: Password-Based Cryptography
  Specification Version 2.1", RFC 8018, DOI 10.17487/RFC8018, January 2017.
- [RFC8126] Cotton, M., Leiba, B., and T. Narten, "Guidelines for Writing an IANA Considerations
  Section in RFCs", BCP 26, RFC 8126, DOI 10.17487/RFC8126, June 2017.
- [RFC8133] Smyshlyaev, S., Ed., Alekseev, E., Oshkin, I., and V. Popov, "The Security Evaluated
  Standardized Password-Authenticated Key Exchange (SESPAKE) Protocol", RFC 8133,
  DOI 10.17487/RFC8133, March 2017.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.
- [RFC8439] Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439,
  DOI 10.17487/RFC8439, June 2018.
- [RFC8446] Rescorla, E., "The Transport Layer Security (TLS) Protocol Version 1.3", RFC 8446,
  DOI 10.17487/RFC8446, August 2018.
- [RFC8998] Yang, P., "ShangMi (SM) Cipher Suites for TLS 1.3", RFC 8998, DOI 10.17487/RFC8998,
  March 2021.
- [RFC9058] Smyshlyaev, S., Ed., Nozdrunov, V., Shishkin, V., and E. Griboedova, "Multilinear Galois
  Mode (MGM)", RFC 9058, DOI 10.17487/RFC9058, June 2021.
- [RFC9162] Laurie, B., Messeri, E., and R. Stradling, "Certificate Transparency Version 2.0",
  RFC 9162, DOI 10.17487/RFC9162, December 2021.
- [RFC9180] Barnes, R., Bhargavan, K., Lipp, B., and C. Wood, "Hybrid Public Key Encryption",
  RFC 9180, DOI 10.17487/RFC9180, February 2022.
- [RFC9215] Baryshkov, D., Ed., Nikolaev, V., and A. Chelpanov, "Using GOST R 34.10-2012 and GOST
  R 34.11-2012 Algorithms with the Internet X.509 Public Key Infrastructure", RFC 9215,
  DOI 10.17487/RFC9215, March 2022.
- [RFC9367] Smyshlyaev, S., Ed., Alekseev, E., Griboedova, E., Babueva, A., and L. Nikiforova, "GOST
  Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3", RFC 9367,
  DOI 10.17487/RFC9367, February 2023.
- [RFC9383] Taubert, T. and C. A. Wood, "SPAKE2+, an Augmented Password-Authenticated Key Exchange
  (PAKE) Protocol", RFC 9383, DOI 10.17487/RFC9383, September 2023.

### 17.2. Informative References

- [AEAD-LIMITS] Guenther, F., Thomson, M., and C. A. Wood, "Usage Limits on AEAD Algorithms", Work in
  Progress, Internet-Draft, draft-irtf-cfrg-aead-limits-13, 3 September 2026.
- [ANDROID-PQ] Lynch, E. and D. Elliott, "Security for the quantum era: implementing post-quantum
  cryptography in Android", Google, 25 March 2026,
  <https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/>.
- [APPLE-PQ] Apple, "Enhancing your app's privacy and security with quantum-secure workflows",
  CryptoKit documentation,
  <https://developer.apple.com/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows>.
- [CNSA2] National Security Agency, "The Commercial National Security Algorithm Suite 2.0 and Quantum
  Computing FAQ", December 2024,
  <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>.
- [CNSA2-TLS] Becker, A. and M. Jenkins, "Commercial National Security Algorithm (CNSA) Suite 2.0
  Profile for TLS", Work in Progress, Internet-Draft, draft-becker-cnsa2-tls-profile-05,
  19 July 2026.
- [DBUS] "D-Bus Specification", version 0.43, sections Message Protocol: Message Format and Valid
  Names, and Message Bus Interface: org.freedesktop.DBus,
  <https://dbus.freedesktop.org/doc/dbus-specification.html>.
- [HPKE-PQ] Barnes, R. and D. Connolly, "Post-Quantum and Post-Quantum/Traditional Hybrid
  Algorithms for HPKE", Work in Progress, Internet-Draft, draft-ietf-hpke-pq-05, 6 July 2026.
- [KERI] Smith, S., "Key Event Receipt Infrastructure (KERI)", Work in Progress, Internet-Draft,
  draft-ssmith-keri-00, 27 July 2023.
- [MATTER-SDK] Project CHIP, "connectedhomeip", the open-source implementation of Matter, files
  `src/app/server/CommissioningWindowManager.cpp`, `src/setup_payload/SetupPayload.cpp` and
  `src/crypto/CHIPCryptoPAL.h`, branch master as of 14 December 2026,
  <https://github.com/project-chip/connectedhomeip>.
- [MBEDTLS] Mbed TLS, `include/mbedtls/mbedtls_config.h`, `MBEDTLS_SSL_IN_CONTENT_LEN`.
- [ROARING] Chambi, S., Lemire, D., Kaser, O., and R. Godin, "Better bitmap performance with Roaring
  bitmaps", arXiv:1402.6407v10, 2016, Section 2.
- [ROARING-RUNS] Lemire, D., Ssi-Yan-Kai, G., and O. Kaser, "Consistently faster and smaller
  compressed bitmaps with Roaring", Software: Practice and Experience 46(11), 1547-1569,
  DOI 10.1002/spe.2402, 2016.
- [SEC1] Certicom Research, "SEC 1: Elliptic Curve Cryptography", Standards for Efficient
  Cryptography, Version 2.0, 21 May 2009.
- [SP800-90C] Barker, E., Kelsey, J., McKay, K., Roginsky, A., and M. S. Turan, "Recommendation for
  Random Bit Generator (RBG) Constructions", NIST SP 800-90C, DOI 10.6028/NIST.SP.800-90C,
  September 2025.
- [USB2] USB Implementers Forum, "Universal Serial Bus Specification", Revision 2.0,
  27 April 2000.
- [RFC791] Postel, J., "Internet Protocol", STD 5, RFC 791, DOI 10.17487/RFC0791, September 1981.
- [RFC3552] Rescorla, E. and B. Korver, "Guidelines for Writing RFC Text on Security
  Considerations", BCP 72, RFC 3552, DOI 10.17487/RFC3552, July 2003.
- [RFC4033] Arends, R., Austein, R., Larson, M., Massey, D., and S. Rose, "DNS Security Introduction
  and Requirements", RFC 4033, DOI 10.17487/RFC4033, March 2005.
- [RFC4034] Arends, R., Austein, R., Larson, M., Massey, D., and S. Rose, "Resource Records for the
  DNS Security Extensions", RFC 4034, DOI 10.17487/RFC4034, March 2005.
- [RFC4211] Schaad, J., "Internet X.509 Public Key Infrastructure Certificate Request Message Format
  (CRMF)", RFC 4211, DOI 10.17487/RFC4211, September 2005.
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

| Value | Kind | Signed by | Travels | Section |
| --- | --- | --- | --- | --- |
| 0x00 | reserved | | | |
| 0x01 | group_state | group owner, owner key | inside other messages, packets included | 6.1 |
| 0x02 | full_group_state | (its GroupState) | inside a GroupCopy | 6.4 |
| 0x03 | display_names | (hashes in GroupState and lines) | inside a FullGroupState | 6.3 |
| 0x04 | group_closure | group owner, recovery key | on its own, from anyone | 6.6 |
| 0x05 | owner_key_update | group owner, recovery key | on its own, from anyone; inside other messages, packets included | 6.5 |
| 0x06 | reserved | | | |
| 0x07 | group_state_certificate | host | inside state packets | 6.7 |
| 0x08 | session_announcement | device | on its own; inside an AnnouncementWithLine, an AnnouncementWithState or a CopiedKeyEvidence | 7.1 |
| 0x09 | addressed_session_announcement | device | on its own; inside an AnnouncementWithLine or a CopiedKeyEvidence | 7.2 |
| 0x0A | copied_key_evidence | (its announcements) | on its own; inside an evidence packet | 7.3 |
| 0x0B | bootstrapping_code | none | outside the bus | 8.1 |
| 0x0C | bootstrapping_code_named_device | none | outside the bus | 8.1 |
| 0x0D | bootstrapping_code_from_device | none | outside the bus | 8.1 |
| 0x0E | new_device_announcement | new device | on its own | 8.2 |
| 0x0F | bootstrap_host_announcement | host | on its own | 8.3 |
| 0x10 | bootstrap_device_announcement | new device | on its own | 8.4 |
| 0x11 | reserved | | | |
| 0x12 | packet | sealed | on its own | 9.1 |
| 0x13-0x16 | reserved | | | |
| 0x17 | host_line | (its GroupState) | on its own, from anyone | 7.4 |
| 0x18 | announcement_with_line | (its announcement; its line through the GroupState) | on its own | 7.5 |
| 0x19 | short_code_announcement | new device | on its own | 8.6 |
| 0x1A | short_code_host_announcement | host | on its own | 8.6 |
| 0x1B | short_code_device_announcement | new device | on its own | 8.6 |
| 0x1C | short_code_confirmation | (its key confirmation tag) | on its own | 8.6 |
| 0x1D | key_not_in_group | none | on its own | 7.6 |
| 0x1E | announcement_with_state | (its announcement; its line and group state by the owner signature) | on its own | 7.6 |
| 0x1F | short_code_device_confirmation | new device | on its own | 8.6 |
| 0x20 | group_copy | (its GroupState, its owner key updates and its recovery key proof) | outside the bus | 11.5 |
| 0x21 | recovery_key_proof | group owner, recovery key | inside a GroupCopy | 6.9 |
| 0x22 | owner_key_confirmation | group owner, confirming key | inside a GroupState | 6.10 |
| 0x23-0xFF | unassigned | | | |

### A.2. Packet Kinds

| Value | Kind | Section |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | setup | 9.5 |
| 0x02 | data | 9.5 |
| 0x03 | certificate | 9.6 |
| 0x04 | group_state_update | 9.7 |
| 0x05 | bootstrap | 9.9 |
| 0x06 | bootstrap_ack | 9.9 |
| 0x07 | update_unavailable | 9.8 |
| 0x08 | state_request | 9.11 |
| 0x09 | line | 9.13 |
| 0x0A | evidence | 9.14 |
| 0x0B-0xFF | unassigned | |

### A.3. Cipher Suites

| Value | Name | Algorithms | Specification |
| --- | --- | --- | --- |
| 0x0000 | reserved | | |
| 0x0001 | cpb_p256_chacha20poly1305_sha256 | ECDSA P-256, DHKEM(P-256, HKDF-SHA256), ChaCha20-Poly1305, SHA-256 | Section 4.3 |
| 0x0002 | cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256 | ML-DSA-44 (device), SLH-DSA-SHA2-192s (owner), X-Wing, ChaCha20-Poly1305, SHA-256 | Section 4.4 |
| 0x0003 | cpb_mldsa65_mldsa87_xwing_chacha20poly1305_sha256 | ML-DSA-65 (device), ML-DSA-87 (owner), X-Wing, ChaCha20-Poly1305, SHA-256 | Section 4.5 |
| 0x0004 | cpb_mldsa87_mlkem1024_aes256gcm_sha384 | ML-DSA-87 (device and owner), ML-KEM-1024, AES-256-GCM, SHA-384 | Section 4.6 |
| 0x0005 | cpb_gost256_gost512_kuznyechikmgm_streebog256 | GOST R 34.10-2012 256-bit (device), 512-bit (owner), ECDHE on GC256A, Kuznyechik-MGM, GOST R 34.11-2012 256-bit | Section 4.7 |
| 0x0006 | cpb_sm2_sm4gcm_sm3 | SM2, ECDHE on curveSM2, SM4-GCM, SM3 | Section 4.8 |
| 0x0007-0xEFFF | unassigned | | |
| 0xF000-0xFFFF | private use | | Section 4.10 |

The key derivation function of every suite is HKDF with the hash of the suite (Section 4.9). The
short bootstrapping code is checked with SPAKE2+ on P-256 in suites 0x0001 to 0x0003, on P-384 in
suite 0x0004, and with SESPAKE on id-tc26-gost-3410-2012-256-paramSetA in suite 0x0005; suite
0x0006 has none (Section 8.6).

### A.4. Application Protocols

| Value | Name | Specification |
| --- | --- | --- |
| 0x0000 | reserved | |
| 0x0001 | echo | [Application Protocols](application-protocols.md), Section 4 |
| 0x0002 | device_description | [Application Protocols](application-protocols.md), Section 5 |
| 0x0003 | transfer_receipt | [Application Protocols](application-protocols.md), Section 6 |
| 0x0004 | object_transfer | [Object Transfer](object-transfer.md) |
| 0x0005 | membership_request | [Membership Request](membership-request.md) |
| 0x0006-0xEFFF | unassigned | |
| 0xF000-0xFFFF | private use | |

### A.5. Labels

| Label | Use |
| --- | --- |
| "CPB packet key", "CPB packet iv", "CPB key pointer" | ExpandWithLabel, Section 10.2 |
| "CPB binder" | BinderInput, Section 10.3 |
| "CPB short code" | ShortCodeContext, Section 8.6 |
| "CPB key reference", "CPB session reference", "CPB encapsulation reference", "CPB code number", "CPB display name", "CPB group name", "CPB group state", "CPB group state certificate", "CPB recovery key" | RefHash, Section 10.4 |

### A.6. Key Exchanges

| Value | Exchange | Section |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | pair | 10.2 |
| 0x02 | bootstrapping | 10.2 |
| 0x03 | short_code | 10.2 |
| 0x04-0xFF | unassigned | |

### A.7. Specification Versions

| Major | Minor | Specification version | Document |
| --- | --- | --- | --- |
| 1 | 0 | 1.0.0 | this document, with [GOALS], [GLOSSARY] and [API] |

## Appendix B. Correspondence with the Models (informative)

### B.1. Labels of the Symbolic Model

The symbolic model of the keys and messages of the bus
([`models/keys/keys.spthy`](../../models/keys/keys.spthy)) names each signed or sealed value by a
label. It says where a message comes from and who can read it; whether a device takes it, as a
member of the group state it holds now and in which order, is said by the state model, so a packet
there comes from a device whose line the receiver learned in some group state of the group, and a
removal is taken by any device bound to the group. The table gives the message kind for each label.
Where the model has one label with two forms, the format has two kinds (Section 2.3). The model
names the secret of a bootstrapping code `code_secret` and labels its number `'code_number'`. Fields
that the model keeps in a packet header or a tree leaf and that the format leaves to the key or to
the signed group state are listed in the last column. The state request packet is in neither model,
as the table says; the state model ([`models/bus/bus.pyv`](../../models/bus/bus.pyv)) has the steps
named in the table. In the code of the models the recovery key is named `next_owner_key`.

| Model label | Format | Difference |
| --- | --- | --- |
| `'state'` (`ApproveRoot`; lemma `group_state_is_signed_by_a_confirmed_owner_key`) | GroupState (0x01) | signed with the owner key of the epoch, as in the model; the format adds the owner key confirmation, `max_session_lifetime`, `application_data_hash`, `line_count` and `key_root`; the model holds the hash of the name of the group as a leaf of the tree of another form than a line (`<'gname', e, h(gn)>`), the format as `group_name_hash` |
| `'ownerkey'` (`ConfirmOwnerKey`, `TakeOwnerKey`; restriction `OneOwnerKeyInAnEpoch`; lemmas `device_holds_one_owner_key_in_an_epoch`, `owner_key_of_an_epoch_is_the_same_for_all_group_members` and `confirming_key_does_not_mislead_a_holder_of_the_owner_key`; run `owner_key_update_cures_a_stolen_confirming_key`) | OwnerKeyConfirmation (0x22) inside a GroupState (Sections 6.1 and 6.10) | signed once in each epoch with the key that began it, over the group and the owner key; in the model a device takes the confirmation from anybody, apart from a group state, where in the format every group state carries it; state model properties `group_state_is_taken_only_under_a_confirmed_owner_key` and `device_takes_one_owner_key_in_an_epoch` |
| tree leaf `<e, H, D, h(dn)>` (`Approve`) | GroupStateLine, ProvenLine | number and host are in the signed GroupState, not in the leaf; the line adds the permissions; as in the format, the leaf holds the hash of the display name (`display_name_hash`), and a tree holds one line of a key |
| `'closure'` (`ApproveClosure`, `LearnClosure`) | GroupClosure (0x04) | the number is implied by the kind; the signature covers the group, the number and the recovery key, which the closure carries (`closing_key`) and with which it is made, where in the model the group holds the hash of that key; as in the model, a device takes it only in its epoch, after it has passed the epochs it missed by owner key updates it takes from anybody (`PassEpoch`; lemmas `group_closure_is_signed_with_the_next_owner_key`, `group_closure_is_taken_only_in_its_own_group`, `group_member_takes_the_group_closure` and `member_behind_passes_an_epoch_and_takes_the_closure`); the host that took the group closure only brings group members that fell behind and tells one it cannot bring that it cannot (`host_of_a_closed_group_still_answers_a_member_behind`; state model `closing` and `closed_from`, properties `only_the_host_goes_on_after_group_closure` and `host_after_group_closure_only_brings_members_that_fell_behind`); state model property `group_is_closed_only_by_the_group_owner_or_a_stolen_next_key`; in the symbolic model the host takes no step at all in the group it closed, not even a session announcement, which Section 6.6 allows so that a group member that fell behind finds it: there a group member of an earlier epoch announces and the host answers, and a group member of the epoch of the closure takes the owner key updates and the closure from anybody (`PassEpoch`, `LearnClosure`) |
| `'update'` (`ApproveUpdate`) | OwnerKeyUpdate (0x05) | as in the format, it names the group it leaves with its epoch and no new epoch, which a device counts from the epoch it leaves (`next_epoch`); signed with the recovery key that the update reveals; as in the model, it names the hash of the owner key after it; state model property `epoch_begins_only_by_the_group_owner_or_a_stolen_next_key`; a group member that takes an update on its own passes into the next epoch with the group state it holds (Section 6.5; state model `pass_epoch`, property `no_transfer_until_the_group_state_is_of_the_current_epoch`, run `host_and_group_member_pass_to_the_next_epoch`) |
| `'nextkey'` (`ProveNextKey`, `TakeCopy`; restriction `OwnGroupProved`; lemma `group_copy_gives_only_a_group_of_the_owner_key_named` and run `new_device_becomes_the_host_from_a_group_copy`) | RecoveryKeyProof (0x21) of a GroupCopy (Sections 6.9, 11.5 and 11.6) | signed once by the recovery key of a group over that group; the model has the group owner make it for a group it created or moved to; a new device takes the group of a copy if the proof is signed with the public recovery key its application gives it, and takes the owner key updates and the group states of the copy as from anybody (`PassEpoch`, `LearnState`); a group member that takes a copy needs no other rule in the model, and becomes the host by the run `group_member_becomes_the_host_in_a_new_epoch`; the state model has no group copy |
| `'update'` of each epoch, from anybody (`PassEpoch`), then `'state'` (`LearnState`; lemmas `group_member_takes_a_new_state_from_any_device` and `member_behind_takes_a_new_state_without_any_host`) | HostLine (0x17); an OwnerKeyUpdate (0x05) on its own | as in the model, a device passes the epochs by the chain and takes the later group state from anybody, with its own line or the proof that its key is absent (Sections 6.5 and 7.4); in the state model `take_state` |
| `'cstate'` (entry) | GroupStateCertificate (0x07) | one signature over all group members, with the suspensions and the key revocations, instead of one per member; the symbolic model takes one entry at a time and ties no two entries of one certificate together (`certificate_entry_is_signed_by_the_host`), and that a device takes a certificate whole is the state model's (`take_cstate`) |
| what an entry says of a member (`what`): suspended, or its key revoked (`l_copied`) | `suspended` and `revoked` of GroupStateCertificate (Sections 6.7 and 7.5) | in the state model a key revocation holds a device back as a suspension does: while the group state certificate a device holds revokes the key of a device, it takes no announcement of that device and sends it no packet and accepts none from it (`marked`, property `no_packet_to_or_from_a_device_with_a_revoked_key`), but still sends back to it the announcement it holds (Section 7.3; state model `answer`); it refuses that device for good only by evidence it has checked itself; a group state certificate that revokes the key of its own host is malformed and taken by no device (Section 6.7; properties `certificate_that_revokes_the_key_of_its_host_is_refused` and `held_certificate_never_revokes_the_key_of_its_host`) |
| `'announcement'`, addressee nobody | SessionAnnouncement (0x08) | suite and group signed; of the group, only the epoch is also sent |
| `'announcement'`, addressee a session | AddressedSessionAnnouncement (0x09) | as above |
| `'announcement'`, sent back (`SendBack`) | SessionAnnouncement or AddressedSessionAnnouncement sent back as it is (Section 7.3) | the model sends back for any boot count, an equal one too, and with a line of the sender in place of a session of it; the format sends back the announcement it holds only when the one it takes has a lower boot count |
| `'announcement'` signed with the receiver's own key (`Raise`) | the same kinds, with a higher `boot_count` (Section 7.3) | in the model the device's session under that count is drawn by `Start`, and `Raise` checks that the announcement taken is under the count of that session with another session key pair, and sends the announcement of its session under the raised count in the same step (run `member_with_a_copied_key_raises_its_boot_count`) |
| tree leaf from anybody, checked against the owner's root (`LearnState`) | AnnouncementWithLine (0x18): the sender's ProvenLine beside its announcement (Section 7.5) | the model takes a line from any message; the format carries it beside the announcement, outside its signature |
| evidence (two announcements) | CopiedKeyEvidence (0x0A) | one cipher suite, that of the device key, and the group of each announcement; in the model each announcement has its own suite and group |
| two announcements from anybody (`TakeEvidence`); state model `host_send_evidence` and `take_evidence`; a group state certificate brings no evidence (Section 6.7) | evidence packet (0x0A, Section 9.14) | the symbolic model has no evidence packet: a device takes the two announcements from anybody and checks them itself, so who brings them changes nothing it reads; in the state model the host sends evidence only to a group member other than itself that has a permission to or from that device (`allowed`), a device takes evidence from anybody, keeps it only of a key whose line it holds and refuses that device for good only by evidence it has checked itself; properties `evidence_is_taken_only_about_a_device_whose_entry_is_held`, `host_sends_only_real_evidence`, `evidence_goes_only_to_members_that_exchange_with_the_device` and `key_is_held_as_copied_only_on_evidence` |
| a removal: a later group state without the device's key, with the proof that the key is absent, from anybody (`TakeRemoved`; lemmas `removal_follows_a_state_the_group_owner_approved`, `removed_member_learns_of_its_removal_from_any_device` and `stolen_owner_key_removes_a_group_member`), absence from a tree (`ApproveAbsent`, `AdvAbsent`, restrictions `PresentOrAbsent` and `Absent`) | KeyNotInGroup (0x1D), AnnouncementWithState (0x1E), `own_absence` of a HostLine (0x17) or of a group state update packet, KeyAbsenceProof (Sections 6.8, 7.4, 7.6 and 9.7) | the model proves a key absent from the tree of the group state by a step of the group owner; the format answers an unknown key first with KeyNotInGroup, takes the device's AnnouncementWithState, and proves absence by two neighbors in a tree of its own, `key_root`; in the state model step `take_state` and properties `member_is_removed_only_by_a_group_state_without_its_key` and `removed_member_stops` |
| a group state of the group owner that names another host, taken by the former host as by any group member (`LearnState`); state model `take_state`, property `replaced_host_certifies_nothing_a_member_holds` | the group state that names another host, which the former host takes from a HostLine (Section 11.6) | in the symbolic model any group member takes such a state from anybody, also within one epoch, where the format takes no other host (Section 7.4), and the owner key updates come by `PassEpoch`; in the state model the former host is the host no more, stays a group member if the state names it, and otherwise stops as a removed device (`removed_member_stops`) |
| short bootstrapping code `<fN, fH, fG>` of kind `'short'` (`IssueShortCode`, `GuessCode`, `CloseWindow`, `BootstrapAnnounceShort`, `BootstrapAnswerHostShort`, `BootstrapAnswerNewShort`, `BootstrapAcceptHostShort`, `OfflineTest`, `OfflineNumber`; restriction `WindowShut`; lemmas `short_code_is_learned_only_by_reading_or_an_attempt` and `no_guess_of_a_short_code_after_its_time_is_over`) | ShortCodeAnnouncement (0x19), ShortCodeHostAnnouncement (0x1A), ShortCodeDeviceAnnouncement (0x1B), ShortCodeConfirmation (0x1C), ShortCodeDeviceConfirmation (0x1F) (Section 8.6) | the model runs a short code through the exchange of a long one, with the key confirmation of the new device (`confirmv`), which its addressed announcement carries under its signature, as ShortCodeDeviceAnnouncement carries confirmV, and which the host checks; in suite 0x0005 that confirmation is MAC_B in ShortCodeDeviceConfirmation, which the new device also signs; the model has no code number and no tag, and lets the adversary learn it by one guess while its window is open, or by a value made from it that is sent (`OfflineTest`, `OfflineNumber`), which the format never sends; an attempt ends with the window (`WindowShut`, `no_guess_of_a_short_code_after_its_time_is_over`), where the model is wider in two ways: its host side goes on after the window closes, and a new device that has sent its last message before the window closed may take the bootstrap packet after it (`BootstrapTake`); the password-authenticated key exchange, the count of failed attempts and the length of the window are in the format only |
| bootstrapping code `<fN, fH, fG>` | BootstrappingCode (0x0B), BootstrappingCodeNamedDevice (0x0C), BootstrappingCodeFromDevice (0x0D) | three kinds for the forms that occur |
| `'code_number'` (hash) | `code_number`, RefHash "CPB code number" | |
| `'newdevice'` | NewDeviceAnnouncement (0x0E) | |
| `'binder'` | `binder`, Section 10.3 | |
| `'bootstrapannouncement'`, from the host | BootstrapHostAnnouncement (0x0F) | |
| `'bootstrapannouncement'`, from the new device | BootstrapDeviceAnnouncement (0x10) | |
| `'key'`, `'pair'`, `<'bootstrap', code_secret>` | KeyContext, Section 10.2 | the model makes the key from both secrets and has no references to the encapsulations |
| packet `'setup'` | setup (0x01) | sender, receiver and sessions are given by the key; no packet number |
| packet `'data'` | data (0x02) | sender, receiver and sessions are given by the key |
| packet `'data'` (`SendData`, `ReceiveData`) | line (0x09) | a packet of the pair exchange whose content is the sender's line and display name (Section 9.13); no new rule in the model, which sends it any number of times, so the line packet sent once more (Section 9.13) is within it |
| packet `'statepacket'`, body `'cstate'` | certificate (0x03) | no transfer or packet number; in the model the packet also carries the display name of the member it names and the name of the group, which the receiver compares with their hashes (`NameTaken`; lemmas `display_name_is_given_by_the_group_owner` and `display_name_is_the_same_for_all_group_members`), and one fresh secret for the other display names (`display_names_from_the_host_are_hidden_from_the_network`); the format carries the name of the group and the receiver's own display name in the group state update packet (Section 9.7), and the display name of another device in its line packet (Section 9.13), each compared with its hash |
| none | group_state_update (0x04) | not in the symbolic model as a packet: there a device takes a later group state and the owner key updates up to it from anybody (`LearnState`, `PassEpoch`), and the packet of the host is one way to deliver them; the format carries every owner key update from the receiver's epoch, the number of the group state the receiver holds, the new group state with the host's line, the receiver's own line and the names, and its group state certificate; in the state model `take_state` |
| packet `'bootstrap'` | bootstrap (0x05) | as in the format, it carries the host's own line under the root of the group state (Section 9.9); both sides record the number and the root of that group state (lemma `new_device_takes_a_group_only_from_a_holder_of_the_code`) |
| packet `'bootstrapack'` | bootstrap_ack (0x06) | in the model one fresh secret stands for the proposed display name (`proposed_display_name_is_read_only_by_the_host`); the application the host files from it (`BootstrapDone`, lemma `host_admits_only_a_new_device_that_took_its_group`) is the admission request it keeps, which is no message |
| packet `'statepacket'`, body `<'unavailable'>` (`SendUnavailable`, `ReceiveUnavailable`) | update_unavailable (0x07) | a packet whose kind is its whole content; in the state model, steps `host_unavailable` and `take_unavailable`, and property `update_unavailable_goes_only_to_an_announced_session`; as in the format, a group member told so waits for the owner key updates it lacks and goes on by them, whoever brings them (run `member_told_so_waits_and_goes_on_by_the_missing_records`) |
| none | state_request (0x08) | not in the models: there the host answers each session announcement of a group member with its group state certificate, and the member takes the group state update it needs |
| none | FullGroupState (0x02), DisplayNames (0x03) | not in the model as messages |

### B.2. Steps of the State Model

The state model of the bus ([`models/bus/bus.pyv`](../../models/bus/bus.pyv)) takes one step at a time. The table gives, for each step, the rows of Appendix C.3 it does; a step of the group owner or of the adversary is no input of a device.

| Model step | Rows of Appendix C | Note |
| --- | --- | --- |
| `owner_decide` | none | a step of the group owner, which approves a group state; a device sees its result in the rows that take a group state |
| `owner_close` | none | a step of the group owner, which approves the group closure |
| `owner_update` | none | a step of the group owner, which makes an owner key update |
| `adv_steal` | none | a step of the adversary |
| `adv_decide` | none | a step of the adversary |
| `adv_confirm` | none | a step of the adversary |
| `adv_update` | none | a step of the adversary |
| `adv_close` | none | a step of the adversary |
| `adv_update_current` | none | a step of the adversary |
| `adv_close_current` | none | a step of the adversary |
| `bind` | none | the device of a new member learns the Group before the group owner names it; how it learns it is in `bootstrap` |
| `create_group` | New device: `cpb_core_create_group`, `cpb_core_take_group_copy` | the device then holds the Group and is a host without a group state; a group copy brings also the full group state and the owner key updates, and the owner key update on the device is in this step or in `host_update` |
| `continue_group` | Bootstrapped, Group member without a group state certificate, Group member: `cpb_core_take_group_copy`, `cpb_core_update_owner_key` | a bootstrapped device or a group member on which the group owner updates the owner key is then a host without a group state and has no session until the group owner approves a group state on it |
| `host_update` | Host without a group state, Host without a group state certificate, Host: `cpb_core_update_owner_key` | the host stays the host in the epoch the group owner begins on it |
| `confirm_key` | Host without a group state, Host without a group state certificate, Host: `cpb_core_approve_draft` | in the first approval of an epoch; the model confirms the owner key in a step of its own before `take_state` |
| `bootstrap` | New device: `bootstrap`; Host without a group state certificate, Host: `bootstrap_device_announcement` | the whole bootstrapping in one step: the host sends the bootstrap packet and the new device takes it; the announcements and short code messages before it are not in the model |
| `take_state` | Bootstrapped, Group member without a group state certificate: `host_line`; Bootstrapped, Group member without a group state certificate, Group member: `group_state_update`; Group member without a group state certificate, Group member: `group_closure`; Host without a group state certificate, Host: `group_closure`, `host_line`; Group member: `host_line`; Host without a group state, Host without a group state certificate, Host: `cpb_core_approve_draft` | covers taking a later group state, a removal and the group closure; for the host, the group state that the group owner approves on it, and the group state that names another host, with which it is the host no more |
| `pass_epoch` | Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host: `owner_key_update`; Bootstrapped, Group member without a group state certificate, Group member: `cpb_core_take_group_copy` | a host that takes an owner key update from the network is the host no more |
| `expire` | Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure: `session_lifetime_end`, `packet_key_limit` | only the end of the session; the new session is `restart` |
| `restart` | New device, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure: `startup`; Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure: `cpb_core_start_session` | a new session with a higher boot count, after a restart or not; the model keeps no session across it. A host without a group state has no session in the model and begins one once it has taken the group state approved on it, so its `startup` is no step; a stopped device begins no session, so its row is not named here |
| `announce` | Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure: `cpb_core_start_session` | the announcement of the session begun |
| `adv_announce` | none | a step of the adversary |
| `take_announce` | Bootstrapped: `session_announcement`, `addressed_session_announcement`; Group member without a group state certificate, Group member: `session_announcement`, `addressed_session_announcement`, `announcement_with_line`; Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only the case in which the device takes the session |
| `answer` | Group member without a group state certificate, Group member, Host: `session_announcement`, `announcement_with_line` | only the case in which the device sends back the announcement it holds |
| `take_own` | Bootstrapped, Group member without a group state certificate, Group member, Host, Host after the group closure: `session_announcement`, `addressed_session_announcement` | only an announcement signed with the device's own key above its boot count |
| `adv_evidence` | none | a step of the adversary |
| `take_evidence` | Group member without a group state certificate, Group member: `copied_key_evidence`, `evidence` | a group member that keeps evidence of its own key stops; the model gives that stop no step of its own |
| `host_evidence` | Host without a group state certificate, Host: `copied_key_evidence` | the model certifies the group state anew in the same step |
| `host_send_evidence` | Host: `cpb_core_certify_group_state`, `cpb_core_suspend_member`, `cpb_core_cancel_suspension` | only the evidence packets that follow a group state certificate |
| `host_suspend` | Host without a group state certificate, Host: `cpb_core_suspend_member` | a host that has not stored the first group state certificate of its group state issues that one first, with no line suspended |
| `host_cancel` | Host without a group state certificate, Host: `cpb_core_cancel_suspension` | |
| `host_certify` | Host without a group state certificate, Host: `cpb_core_certify_group_state` | |
| `adv_certify` | none | a step of the adversary |
| `host_send_state` | Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line`, `state_request` | only the certificate packet or group state update packet the host sends |
| `adv_send_state` | none | a step of the adversary |
| `take_cstate` | Group member without a group state certificate, Group member: `certificate`, `group_state_update` | only the group state certificate; the group state of a group state update packet is `take_state` |
| `host_trim` | Host without a group state certificate, Host: `cpb_core_update_owner_key` | the host drops its earliest owner key updates; the model lets it at any time |
| `host_unavailable` | Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line`, `state_request`; Host after the group closure: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only the update unavailable packet |
| `adv_unavailable` | none | a step of the adversary |
| `take_unavailable` | Group member without a group state certificate, Group member: `update_unavailable` | |
| `setup` | Group member without a group state certificate, Group member, Host: `cpb_core_open_transfer` | |
| `send` | Group member without a group state certificate, Group member, Host: `cpb_core_send_data` | |
| `adv_send_setup` | none | a step of the adversary |
| `adv_send_d` | none | a step of the adversary |
| `adv_send_dl` | none | a step of the adversary |
| `compromise` | none | a step of the adversary, which captures a device |
| `recv_setup` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `setup` | |
| `forget_t` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `cpb_core_forget_transfers` | |
| `forget_q` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `cpb_core_forget_packets` | |
| `recv_d` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `data` | |

## Appendix C. Device States (normative)

This appendix gives the device as a Mealy machine ([GOALS], goal 6), as USB 2.0 gives its visible device states ([USB2], Section 9.1): C.1 lists the states, C.2 the inputs, and C.3, for each pair of a state and an input, the outcome and the next state. A row reads: in this state, on this input, the device does this and enters that state. Each row cites the sections it follows and adds no rule of its own. Where a row and a section it cites differ, the section governs. The outcomes of [format-rules.toml](format-rules.toml) (Section 2) are the same rows, with the cases of each outcome in the order in which a device tries them.

### C.1. States

| State | What the device holds | Enters it by |
| --- | --- | --- |
| New device | its device key, boot count and random seed, in nonvolatile memory; after it issues a short bootstrapping code, the registration made from it, until the code is spent, and its count of failed attempts, in nonvolatile memory; in volatile memory its session, a bootstrapping code it began with, an open window and the keys of a bootstrapping exchange in progress (Sections 7.1, 8.1 and 8.6) | starting outside any group |
| Host without a group state | its device key, boot count and random seed; the cipher suite, the Group and its recovery key proof; after a group copy, also the full group state of the copy, from which it makes its draft, and the owner key updates of the copy; if it was a group member or bootstrapped before, the copied key evidence and the key references it held; and what the group owner approved and the device has not yet taken, all in nonvolatile memory; it holds no session (Sections 11.2, 11.3 and 11.5) | creating a group (Section 11.2); taking a group copy as a new device (Section 11.5); an owner key update that the group owner approves on a bootstrapped device or a group member (Section 11.6) |
| Bootstrapped | its device key, boot count and random seed; the group state of the bootstrap packet, the host's line and the Group of its epoch ([GOALS], Assumptions, 5); after a group copy, the full group state, the recovery key proof and the owner key updates of the copy, and an owner key update that the group owner approved and it has not yet taken (Sections 11.4 and 11.5); in volatile memory its session, its pipe with the host and the highest boot count it has taken from the host in that session (Sections 7.5 and 9.9) | taking a bootstrap packet (Section 9.9) |
| Group member without a group state certificate | in nonvolatile memory its device key, boot count and random seed, the group state it holds with its own line and the host's line, the Group of its epoch, the host number and hash of the last group state certificate it accepted, the key references of copied keys and the evidence it has not yet passed to the host (Sections 6.7, 7.3, 7.5 and 13.3); after a group copy, the full group state, the recovery key proof and the owner key updates of the copy, and an owner key update that the group owner approved and it has not yet taken (Sections 11.4 and 11.5); in volatile memory its session, its pipes, the sessions and lines of the devices it exchanges packets with, the highest boot count it has taken from each device key in its session, its transfers, and whether it waits for owner key updates that the host no longer keeps (Sections 7.1, 7.5 and 9.8) | taking a group state that names it (Sections 7.4 and 9.7); taking an owner key update on its own (Section 6.5), also as the host, which it then is no more (Section 11.6); beginning a session (Section 7.1) |
| Group member | in addition, a group state certificate of the group state it holds, taken in its current session, with its suspensions and key revocations (Sections 6.7 and 9.5) | taking that group state certificate (Sections 6.7, 9.6 and 9.7) |
| Host without a group state certificate | what a group member holds, and the full group state it hosts, every line of it, in nonvolatile memory, the owner key updates it keeps, the Group of every epoch it serves, the evidence it keeps, the admission requests it holds, the recovery key proof of its Group and what the group owner approved and it has not yet taken, with no group state certificate of that group state yet (Sections 6.4, 6.7, 7.5, 8.5, 11.3 and 13.3) | taking a group state that names it as host, by an approval of the group owner on it, until the first group state certificate of it is stored (Sections 6.7 and 11.3) |
| Host | in addition, the last group state certificate it issued for that group state, with its host number, in nonvolatile memory (Section 6.7) | issuing a group state certificate of the group state it hosts (Section 6.7) |
| Host after the group closure | that it took the group closure, the owner key updates it keeps and the Group of every epoch it serves, in nonvolatile memory (Sections 6.6 and 13.3) | taking the group closure as the host of the group state it holds (Section 6.6) |
| Stopped | in nonvolatile memory, that it stopped (Sections 6.6, 7.3 and 7.6); what else it held it may still hold there, without using it | a group state that the group owner approved without its key (Sections 7.6 and 9.7), the group closure as a group member or as a device that has been bootstrapped (Section 6.6), evidence that its own key is copied (Section 7.3), or the end of a session under the largest boot count (Section 13.2) |

### C.2. Inputs

An input of kind `carried` reaches a device only inside another message or outside the bus, and has no row of its own in C.3. A command is named as [API] names it.

| Input | Kind | Section |
| --- | --- | --- |
| `group_closure` | message | Section 6.6 |
| `owner_key_update` | message | Section 6.5 |
| `session_announcement` | message | Section 7.1 |
| `addressed_session_announcement` | message | Section 7.2 |
| `copied_key_evidence` | message | Section 7.3 |
| `host_line` | message | Section 7.4 |
| `announcement_with_line` | message | Section 7.5 |
| `key_not_in_group` | message | Section 7.6 |
| `announcement_with_state` | message | Section 7.6 |
| `new_device_announcement` | message | Section 8.2 |
| `bootstrap_host_announcement` | message | Section 8.3 |
| `bootstrap_device_announcement` | message | Section 8.4 |
| `short_code_announcement` | message | Section 8.6 |
| `short_code_host_announcement` | message | Section 8.6 |
| `short_code_device_announcement` | message | Section 8.6 |
| `short_code_confirmation` | message | Section 8.6 |
| `short_code_device_confirmation` | message | Section 8.6 |
| `setup` | packet | Section 9.5 |
| `data` | packet | Section 9.5 |
| `certificate` | packet | Section 9.6 |
| `group_state_update` | packet | Section 9.7 |
| `bootstrap` | packet | Section 9.9 |
| `bootstrap_ack` | packet | Section 9.9 |
| `update_unavailable` | packet | Section 9.8 |
| `state_request` | packet | Section 9.11 |
| `line` | packet | Section 9.13 |
| `evidence` | packet | Section 9.14 |
| `group_state` | carried | inside a FullGroupState, a HostLine, an AnnouncementWithState and the bootstrap and group state update packets (Sections 6.1, 6.4, 7.4, 7.6, 9.7 and 9.9) |
| `full_group_state` | carried | inside a GroupCopy (Sections 6.4 and 11.5) |
| `display_names` | carried | inside a FullGroupState (Section 6.3) |
| `group_state_certificate` | carried | inside the certificate packet and the group state update packet (Sections 9.6 and 9.7) |
| `bootstrapping_code` | carried | outside the bus (Section 8.1) |
| `bootstrapping_code_named_device` | carried | outside the bus (Section 8.1) |
| `bootstrapping_code_from_device` | carried | outside the bus (Section 8.1) |
| `packet` | carried | the packet kinds of Appendix A.2 |
| `group_copy` | carried | outside the bus, taken with `cpb_core_take_group_copy` (Section 11.5) |
| `recovery_key_proof` | carried | inside a GroupCopy (Sections 6.9 and 11.5) |
| `owner_key_confirmation` | carried | inside a GroupState (Sections 6.1 and 6.10) |
| `startup` | event | the device starts, after power-up or a restart (Section 7.1) |
| `session_lifetime_end` | event | the session lifetime ends (Section 7.1) |
| `packet_key_limit` | event | a key of the session would seal a packet beyond its limit (Section 9.2) |
| `failed_packet_limit` | event | the count of failed packets under a key reaches Nfail (Section 9.10) |
| `short_code_window_end` | event | the window of a short bootstrapping code reaches its end (Section 8.6) |
| `bootstrapping_code_end` | event | the time limit of a bootstrapping code the host keeps passes (Sections 8.1 and 8.6) |
| `cpb_core_create_group` | event | command: create a group on this device (Section 11.2) |
| `cpb_core_take_group_copy` | event | command: take a group copy (Section 11.5) |
| `cpb_core_draft_begin` | event | command: begin a draft of the next group state (Section 11.3) |
| `cpb_core_draft_add_member` | event | command: add a device to the draft (Section 11.3) |
| `cpb_core_draft_remove_member` | event | command: remove a device from the draft (Section 11.3) |
| `cpb_core_draft_set_permissions` | event | command: change permissions in the draft (Section 11.3) |
| `cpb_core_draft_set_session_lifetime` | event | command: change the maximum session lifetime in the draft (Section 11.3) |
| `cpb_core_draft_set_group_name` | event | command: change the display name of the group in the draft (Section 11.3) |
| `cpb_core_draft_set_application_data_hash` | event | command: change the application data hash in the draft (Section 11.3) |
| `cpb_core_approve_draft` | event | command: the group owner approves the draft (Section 11.3) |
| `cpb_core_drop_admission_request` | event | command: the group owner refuses a new device (Section 8.5) |
| `cpb_core_update_owner_key` | event | command: update the owner key (Section 11.4) |
| `cpb_core_sign_group_closure` | event | command: make the group closure of the current epoch (Section 6.6) |
| `cpb_core_start_session` | event | command: end the session and begin a new one (Section 7.1) |
| `cpb_core_set_session_lifetime` | event | command: shorten the session lifetime (Section 7.1) |
| `cpb_core_open_transfer` | event | command: open a transfer (Section 9.5) |
| `cpb_core_send_data` | event | command: send a data packet (Section 9.5) |
| `cpb_core_cancel_transfer` | event | command: give up a transfer the device opened (Section 9.5) |
| `cpb_core_set_receive_limit` | event | command: the receiver's own limit for transfers (Section 9.5) |
| `cpb_core_forget_transfers` | event | command: raise the threshold of transfer numbers of a sender (Section 9.5) |
| `cpb_core_forget_packets` | event | command: raise the threshold of packet numbers of a transfer (Section 9.5) |
| `cpb_core_suspend_member` | event | command: suspend a group member (Section 6.7) |
| `cpb_core_cancel_suspension` | event | command: lift a suspension (Section 6.7) |
| `cpb_core_certify_group_state` | event | command: issue a group state certificate (Section 6.7) |
| `cpb_core_issue_bootstrapping_code` | event | command: the host issues a bootstrapping code (Section 8.1) |
| `cpb_core_accept_bootstrapping_code` | event | command: the host takes a code a new device issued (Section 8.1) |
| `cpb_core_revoke_bootstrapping_code` | event | command: the host closes a bootstrapping code it keeps (Sections 8.1 and 8.6) |
| `cpb_core_enter_short_code` | event | command: the host takes a short bootstrapping code a person entered, directly or through a group member that conveys it (Section 8.6) |
| `cpb_core_issue_device_bootstrapping_code` | event | command: a new device issues a bootstrapping code (Section 8.1) |
| `cpb_core_start_bootstrapping` | event | command: a new device begins bootstrapping with a code (Section 8.2) |
| `cpb_core_issue_short_code` | event | command: a new device makes a short bootstrapping code (Section 8.6) |
| `cpb_core_open_short_code_window` | event | command: a person opens the window of a short bootstrapping code (Section 8.6) |
| `cpb_core_close_short_code_window` | event | command: close that window before its end (Section 8.6) |

### C.3. Transitions

| State | Input | Outcome | Next state | Section |
| --- | --- | --- | --- | --- |
| New device | `group_closure`, `owner_key_update`, `session_announcement`, `addressed_session_announcement`, `announcement_with_line`, `host_line`, `key_not_in_group` | discards it: it holds no Group to check it against (Sections 6.5, 6.6 and 7.1) and no group state (Sections 7.4, 7.5 and 7.6) | the same | 3.5, 6.5, 6.6, 7.1, 7.4, 7.5, 7.6 |
| Host without a group state | `group_closure`, `owner_key_update`, `session_announcement`, `addressed_session_announcement`, `copied_key_evidence`, `host_line`, `announcement_with_line`, `key_not_in_group`, `announcement_with_state`, `new_device_announcement`, `bootstrap_host_announcement`, `bootstrap_device_announcement`, `short_code_announcement`, `short_code_host_announcement`, `short_code_device_announcement`, `short_code_confirmation`, `short_code_device_confirmation`, `setup`, `data`, `certificate`, `group_state_update`, `bootstrap`, `bootstrap_ack`, `update_unavailable`, `state_request`, `line`, `evidence` | discards it: it takes nothing from the network until it hosts a group state | the same | 11.2, 11.5 |
| Bootstrapped | `group_closure` | if it is of the epoch it holds and passes the checks of Section 6.6, it records in nonvolatile memory that it took the group closure, ends its session at once, erases its session private key and the keys of its pipes and reports `CPB_EVENT_STOPPED`; otherwise it discards it | Stopped, the same | 6.6 |
| Group member without a group state certificate, Group member | `group_closure` | if it is of the epoch it holds and passes the checks of Section 6.6, it records in nonvolatile memory that it took the group closure, ends its session at once, erases its session private key and the keys of its pipes and reports `CPB_EVENT_STOPPED`; a group closure of a later epoch it discards until it has passed the epochs it missed, and any other it discards | Stopped, the same | 6.6 |
| Host without a group state certificate, Host | `group_closure` | if it is of the epoch it holds and passes the checks of Section 6.6, it records in nonvolatile memory that it took the group closure, ends its session and reports `CPB_EVENT_GROUP_CLOSED`; otherwise it discards it | Host after the group closure, the same | 6.6 |
| Host after the group closure | `copied_key_evidence` | if it is about its own key and is valid, it holds it, reports `CPB_EVENT_STOPPED` and stops (Sections 6.6 and 7.3); any other it discards | Stopped, the same | 6.6, 7.3 |
| Host after the group closure | `group_closure`, `owner_key_update`, `host_line`, `key_not_in_group`, `announcement_with_state`, `new_device_announcement`, `bootstrap_device_announcement`, `short_code_announcement`, `short_code_device_announcement`, `short_code_device_confirmation` | discards it: it only brings group members that fell behind, and takes no group state, HostLine or packet (Section 6.6) | the same | 6.6 |
| Stopped | `group_closure`, `owner_key_update`, `session_announcement`, `addressed_session_announcement`, `copied_key_evidence`, `host_line`, `announcement_with_line`, `key_not_in_group`, `announcement_with_state`, `new_device_announcement`, `bootstrap_host_announcement`, `bootstrap_device_announcement`, `short_code_announcement`, `short_code_host_announcement`, `short_code_device_announcement`, `short_code_confirmation`, `short_code_device_confirmation` | discards it: it takes no further step of the bus in that group, also after a restart | the same | 6.6, 7.3, 7.6, 13.2 |
| Bootstrapped | `owner_key_update` | takes it as a link if it passes the checks of Section 6.5, holds the Group of the next epoch, reports `CPB_EVENT_EPOCH_CHANGED`, ends its session and begins a new one in that epoch (Section 7.1), and drops what it holds of a group copy and what the group owner approved on it; the one approved on it and not yet taken, and any that fails a check, it discards | the same | 6.5, 7.1, 11.4, 11.5 |
| Group member without a group state certificate, Group member | `owner_key_update` | takes it as a link if it passes the checks of Section 6.5, holds the Group of the next epoch in nonvolatile memory, keeps the group state of the epoch before, reports `CPB_EVENT_EPOCH_CHANGED`, ends its session and begins a new one in that epoch, and obtains the group state of that epoch from the host (Sections 9.6 and 9.11), and drops what it holds of a group copy and what the group owner approved on it; the one approved on it and not yet taken, and any that fails a check, it discards | Group member without a group state certificate, the same | 6.5, 7.1, 9.6, 9.11, 11.4, 11.5 |
| Host without a group state certificate, Host | `owner_key_update` | if it passes the checks of Section 6.5 and is not the one approved on it and not yet taken, it takes it as a link, holds the Group of the next epoch in nonvolatile memory, keeps the group state of the epoch before with its own line, stops being the host at once, reports `CPB_EVENT_HOST_LOST` and `CPB_EVENT_EPOCH_CHANGED`, drops what the group owner approved on it, deletes what it held as host, keeping the copied key evidence until it has sent it to the new host and the references of copied keys, and goes on as a group member: it ends its session and begins a new one in that epoch (Section 7.1); otherwise it discards it | Group member without a group state certificate, the same | 6.5, 7.1, 7.3, 11.3, 11.4, 11.6 |
| Bootstrapped | `session_announcement` | if it is the announcement of its host: it checks the announcement with the host's line it holds and takes it unless it keeps the host's key as copied (Section 7.5); with a higher `boot_count` than the session it holds it replaces that session and ends the pipe with it, with the same `boot_count` and another `session_key` it holds copied key evidence (Section 7.3), and with a lower one it sends back the announcement it holds (Section 7.3); while it holds no session of the host, it discards one with a lower `boot_count` than the one it remembers (Section 7.5); with no room to remember the key of the host it discards it and begins a new session (Section 7.5), and it answers a session it takes with an addressed session announcement once for that pipe (Section 7.2); if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); any other it discards (Section 7.5) | the same, Stopped | 7.2, 7.3, 7.5, 9.9 |
| Group member without a group state certificate, Group member | `session_announcement` | if it is the announcement of the host of the group state it holds: it checks the announcement with the host's line it holds and takes it unless it keeps the host's key as copied (Section 7.5); with a higher `boot_count` than the session it holds it replaces that session and ends the pipe with it, with the same `boot_count` and another `session_key` it holds copied key evidence (Section 7.3), and with a lower one it sends back the announcement it holds (Section 7.3); while it holds no session of the host, it discards one with a lower `boot_count` than the one it remembers (Section 7.5); with no room for the session of the host it discards it and, if it holds sessions of devices other than the host that have not shown their line in the group state it holds, forgets them and begins a new session (Section 7.5); with no room to remember the key of the host it discards it and begins a new session (Section 7.5); once it has taken the announcement, it sends that host the copied key evidence it has not yet sent to it and then keeps only the key reference (Section 7.3), and it answers a session it takes with an addressed session announcement inside an AnnouncementWithLine once for that pipe (Section 7.2); if it is the announcement it sent and the receiver sent back, or another one, signed with its own key: if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); any other it discards: an announcement of another device comes with its line (Section 7.5) | Group member without a group state certificate, the same, Stopped | 7.2, 7.3, 7.5 |
| Bootstrapped, Group member without a group state certificate, Group member | `addressed_session_announcement` | if it is addressed to its current session and is the announcement of the host of the group state it holds, it takes it as an announcement of the host (Section 7.5), sends that host the copied key evidence it has not yet sent to it and then keeps only the key reference (Section 7.3), answers with an addressed session announcement of its own if it has not made one for that pipe (Section 7.2), and then holds the keys of the pipe (Section 10.2); a group member with no room for the session of the host discards it and, if it holds sessions of devices other than the host that have not shown their line in the group state it holds, forgets them and begins a new session (Section 7.5); with no room to remember the key of the host it discards it and begins a new session (Section 7.5); if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); one addressed to another session it discards (Section 7.2), and any other too (Section 7.5) | Group member without a group state certificate, the same, Stopped | 7.2, 7.3, 7.5, 10.2 |
| Bootstrapped | `announcement_with_line` | discards it: the group state it holds names no line of its own, so no permission links it with the sender (Sections 7.2 and 7.5) | the same | 7.2, 7.5 |
| Group member without a group state certificate, Group member | `announcement_with_line` | takes the announcement as Section 7.5 says: the host's by the host's line it holds, after which it sends that host the copied key evidence it has not yet sent to it and then keeps only the key reference (Section 7.3), any other by the five checks of Section 7.5; one of its own epoch or a later one with a later pair (`group_state_epoch`, `group_state_number`) it discards and sends the host a state request packet (Section 9.11); it holds the session and the line of the sender, answers with an addressed session announcement inside an AnnouncementWithLine once for that pipe (Section 7.2), sends back the announcement it holds for a lower `boot_count` and holds copied key evidence for the same `boot_count` with another `session_key` (Section 7.3); while it holds no session of the sender, it discards one with a lower `boot_count` than the one it remembers (Section 7.5); with no room for the session of the sender it discards it and, if it holds sessions of devices other than the host that have not shown their line in the group state it holds, forgets them and begins a new session (Section 7.5); with no room to remember the key of the sender it discards it and begins a new session (Section 7.5); if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); it discards any other | Group member without a group state certificate, the same, Stopped | 7.2, 7.3, 7.5, 9.11 |
| Host without a group state certificate | `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | it holds no group state certificate only until it has stored the first one of the group state it has just taken (Section 6.7): it takes and answers the announcement as the Host does, but sends no certificate packet and no HostLine, which it owes until it has a certificate (Section 7.4), and the group waits as while a host is unavailable | the same | 6.7, 7.1, 7.4, 7.5, 9.6 |
| Host | `session_announcement`, `announcement_with_line` | if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); if `device` is the key of a line of its group state, of an epoch it serves, it checks the announcement with that line over the Group of its epoch (Sections 7.1 and 7.5), holds the session as Section 7.5 says, sends back the announcement it holds for a lower `boot_count` (Section 7.3), sends a HostLine first, once for that session, if the announcement does not come with the line of its own group state, or owes it as long as its group state is of an earlier epoch than the announcement (Section 7.4), answers with an addressed session announcement once for that pipe (Section 7.2), and with the same bytes again if the announcement comes again with the line of its own group state (Section 7.4), and, once the two have exchanged addressed session announcements, sends a certificate packet with its latest group state certificate to a session of an epoch from which it holds every owner key update and an update unavailable packet to one of an earlier epoch (Sections 9.6 and 9.8); if it is the key of a new device it has bootstrapped, it checks it with the key of the new device announcement and answers it in the same way (Sections 7.5 and 9.9); if it is neither, it answers with a KeyNotInGroup, unless it remembers that it has answered that session of that key (Section 7.6); it discards one of an epoch it does not serve (Section 7.1) and, while it holds no session of `device`, one with a lower `boot_count` than the one it remembers (Section 7.5); with no room to remember the key of the sender it discards it and begins a new session (Section 7.5) | the same, Stopped | 6.7, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 9.6, 9.8, 9.9 |
| Host | `addressed_session_announcement` | if it is addressed to its current session and comes from a group member or a new device whose session it holds, it takes it as Section 7.5 says, answers with an addressed session announcement of its own if it has not made one for that pipe (Section 7.2), holds the keys of the pipe (Section 10.2), and then sends the certificate packet or the update unavailable packet as for a session announcement (Sections 9.6 and 9.8), or, to a new device it has bootstrapped, its first group state that names it in a group state update packet once it holds one (Section 9.9); if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); it discards any other (Section 7.2) | the same, Stopped | 7.2, 7.3, 7.5, 9.6, 9.8, 9.9, 10.2 |
| Host after the group closure | `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | if the signature verifies with its own device key and `boot_count` is above its own, or is its own with another `session_key`, it holds the two announcements as evidence that its own key is copied, after it has raised a lower boot count to that value in nonvolatile memory and announced a session with it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); it answers the announcements of group members as a host does (Section 7.1), and to a session of a group member sends, in the clear, the owner key updates it keeps from that group member's epoch on and then the group closure, or an update unavailable packet when it does not keep them (Sections 6.6 and 9.8); it discards any other | the same, Stopped | 6.6, 7.1, 7.3, 9.8 |
| Bootstrapped | `copied_key_evidence` | discards it without checking it: only a group member and the host take copied key evidence | the same | 7.3 |
| Group member without a group state certificate, Group member | `copied_key_evidence` | if it is about its own key and is valid, it holds it, reports `CPB_EVENT_STOPPED` and stops (Section 7.3); if it is about the key of the host or of a device whose session it holds and is valid, it reports `CPB_EVENT_COPIED_KEY_EVIDENCE`, sends it at once to the host, keeps the key reference in nonvolatile memory, drops that session and accepts nothing more from that device; any other it discards without checking it | Stopped, the same | 7.3 |
| Host without a group state certificate, Host | `copied_key_evidence` | if it is about its own key and is valid, it stops (Sections 6.7 and 7.3); if it is about the key of a line of its group state and is valid, it keeps the evidence in nonvolatile memory, lists that line in `revoked` of the group state certificates it makes, and sends the evidence in evidence packets, after the certificate packet that carries the revocation, to each group member that exchanges packets with that device (Sections 6.7 and 9.14); any other it discards | Stopped, the same | 6.7, 7.3, 9.14 |
| Bootstrapped | `host_line` | checks it as Section 7.4 says; if it passes and `own_line` names it, it moves into the epoch it reached, takes the group state, the host's line and its own line in nonvolatile memory, reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, announces its session again with its line (Section 7.5), or begins a new session if it reached a later epoch and then drops what it holds of a group copy, and sends the host a state request packet (Section 9.11); if `own_absence` shows its key absent, it is not removed: it discards the HostLine and waits for a group state that names it (Section 9.7); a group state not later than its own changes nothing; another group state with the epoch and number of its own it reports with `CPB_EVENT_CONFLICTING_GROUP_STATE` (Section 7.4); one that fails a check it discards | Group member without a group state certificate, the same | 7.4, 9.7, 9.11, 11.5 |
| Group member without a group state certificate, Group member | `host_line` | checks it as Section 7.4 says; if it passes and `own_line` names it, it moves into the epoch it reached, takes the group state, the host's line and its own line in nonvolatile memory, reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, ends its transfers, announces its session again with its new line (Section 7.5), or begins a new session if it reached a later epoch and then drops what it holds of a group copy, and sends the host of that group state a state request packet (Section 9.11); if `own_absence` shows its key absent, it keeps in nonvolatile memory that it was removed, reports `CPB_EVENT_STOPPED` and stops (Section 7.6); a group state not later than its own changes nothing; another group state with the epoch and number of its own it reports with `CPB_EVENT_CONFLICTING_GROUP_STATE` (Section 7.4); one that fails a check it discards | Group member without a group state certificate, Stopped, the same | 7.4, 7.6, 9.11, 11.5 |
| Host without a group state certificate, Host | `host_line` | checks it as Section 7.4 says; one whose `group_state` names it as host it discards (Section 7.4); if it passes and names another host, it stops being the host at once, reports `CPB_EVENT_HOST_LOST`, drops what the group owner approved on it, deletes what it held as host, keeping the copied key evidence until it has sent it to the new host and the references of copied keys, and goes on as Section 11.6 says: as a group member of that group state if `own_line` names it, which announces its session again with its line (Section 7.5), and otherwise, once it has deleted what it held as host, it stops as removed; a group state not later than its own changes nothing; another group state with the epoch and number of its own it reports with `CPB_EVENT_CONFLICTING_GROUP_STATE` (Section 7.4); one that fails a check it discards | Group member without a group state certificate, Stopped, the same | 7.3, 7.4, 11.6 |
| Bootstrapped | `key_not_in_group` | discards it: a new device that no group state it held has named discards a KeyNotInGroup | the same | 7.6 |
| Group member without a group state certificate, Group member, Host without a group state certificate, Host | `key_not_in_group` | if it names its key and its current session, it answers its sender, at most once in the session, with an AnnouncementWithState: its group state, its line with the inclusion proof and its session announcement; otherwise it discards it | the same | 7.6 |
| New device, Bootstrapped, Group member without a group state certificate, Group member | `announcement_with_state`, `new_device_announcement`, `bootstrap_device_announcement`, `short_code_announcement`, `short_code_device_announcement`, `short_code_device_confirmation` | discards it: only the host takes it | the same | 7.6, 8.2, 8.4, 8.6 |
| Host without a group state certificate, Host | `announcement_with_state` | if it passes the checks of step 3 of Section 7.6, it answers with a HostLine that holds the owner key updates from the epoch of the announcement on and whose own_absence proves the device's key absent from its latest group state, unless it remembers that it has answered that session of that key; a device of an epoch older than the oldest owner key update it holds gets nothing; any other it discards | the same | 7.4, 7.6, 13.3 |
| Host without a group state certificate, Host | `new_device_announcement` | if `code_number` is that of an open bootstrapping code of its own, `binder` is right and, for a code that names the new device, the key is the one it names, it answers with a BootstrapHostAnnouncement (Sections 8.2 and 8.3), unless its group state names the key or is not of its epoch (Section 8.2), it holds as many admission requests as its build allows (Section 8.5) or it keeps the key of the new device as copied (Section 7.3); otherwise it discards it | the same | 7.3, 8.2, 8.3, 8.5, 10.3 |
| Host without a group state certificate, Host | `bootstrap_device_announcement` | if it passes the checks of Section 8.4, it takes it, holds the keys of the bootstrapping exchange (Section 10.2) and sends the bootstrap packet with the group state it holds and its line (Section 9.9); one that comes again in the same exchange it discards, and sends the bootstrap packet again (Section 9.9); otherwise it discards it | the same | 7.3, 8.4, 9.9, 10.2 |
| Host without a group state certificate, Host | `short_code_announcement` | if a person has entered a short bootstrapping code on it, directly or through a group member that conveys it, and the code is still open, it answers with a ShortCodeHostAnnouncement carrying shareP, unless its group state names the key or is not of its epoch (Section 8.2), it holds as many admission requests as its build allows (Section 8.5) or it keeps the key of the new device as copied (Section 7.3); otherwise it discards it | the same | 7.3, 8.2, 8.5, 8.6 |
| Host without a group state certificate, Host | `short_code_device_announcement` | if it answers its ShortCodeHostAnnouncement, it checks confirmV and, if it verifies, answers with a ShortCodeConfirmation carrying confirmP; in suite 0x0005 it raises its counts first and answers with MAC_A, or, if a count is at its limit already, closes the code and discards it; a failed check counts against the code, which it closes after `max_short_code_failures` failed checks, and in suite 0x0005 also after `max_short_code_failures_in_a_row` in a row; otherwise it discards it | the same | 8.6 |
| Host without a group state certificate, Host | `short_code_device_confirmation` | in suite 0x0005, if its device signature and MAC_B verify, it lowers its counts and sends the bootstrap packet (Section 9.9); a failed check, of the signature or of MAC_B, stays counted; in other suites, and if it awaits none, it discards it | the same | 8.6, 9.9 |
| New device | `copied_key_evidence` | discards it without checking it: only a group member and the host take copied key evidence | the same | 7.3 |
| New device | `bootstrap_host_announcement` | if it began bootstrapping with a code and the answer passes the checks of Section 8.3, it takes it and answers with a BootstrapDeviceAnnouncement (Section 8.4); otherwise it discards it | the same | 8.3, 8.4 |
| Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `bootstrap_host_announcement`, `short_code_host_announcement`, `short_code_confirmation` | discards it: it holds no bootstrapping of its own as a new device in which to take it | the same | 8.3, 8.6 |
| New device | `short_code_host_announcement` | if a window is open and the answer names its ShortCodeAnnouncement and passes the checks of Section 8.6, it raises its count of failed attempts in nonvolatile memory and answers with a ShortCodeDeviceAnnouncement carrying shareV and confirmV; after `max_short_code_failures` failed attempts it takes no further attempt in that window; otherwise it discards it | the same | 8.6 |
| New device | `short_code_confirmation` | if it answers its ShortCodeDeviceAnnouncement and confirmP is valid, it lowers its count of failed attempts again, and in suite 0x0005 sends a ShortCodeDeviceConfirmation with MAC_B under its device signature; if confirmP is not valid, the attempt fails and stays counted, and it reports `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED`; if that spends the code in suite 0x0005, it deletes the registration; otherwise it discards it | the same | 8.6 |
| New device | `setup`, `data`, `certificate`, `group_state_update`, `bootstrap_ack`, `update_unavailable`, `state_request`, `line`, `evidence` | discards it: it holds no key of a pipe under which a packet opens (Section 9.3), and nothing but the bootstrap packet is taken under the key of a bootstrapping exchange (Section 9.9) | the same | 9.3, 9.4, 9.9 |
| New device | `bootstrap` | if it opens under the key of its bootstrapping exchange, after a valid confirmP with a short code, and passes the checks of Section 9.9, it takes the group state and the host's line, reports `CPB_EVENT_BOOTSTRAPPED`, answers with a bootstrap acknowledgement carrying its proposed display name, the window of a short code closes, and it deletes the registration of a short code and its count of failed attempts (Section 8.6); otherwise it discards it | Bootstrapped, the same | 8.6, 9.9, 9.12 |
| Bootstrapped | `setup`, `data`, `certificate`, `update_unavailable`, `state_request`, `evidence`, `bootstrap`, `bootstrap_ack` | discards it: it is no group member, the host gives it its first group state that names it in a group state update packet, and nothing else is taken under the key of a bootstrapping exchange; to a bootstrap packet that comes again in the exchange in which it was bootstrapped it sends its bootstrap acknowledgement again (Section 9.9) | the same | 9.4, 9.5, 9.6, 9.8, 9.9, 9.12, 9.13 |
| Bootstrapped | `group_state_update` | checks it as Section 9.7 says; if `own_line` names it, it takes the group state, a later one or the one it was shown in bootstrapping, with the host's line, its own line and name and the group name in nonvolatile memory, reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, takes the group state certificate as the first of that group state (Section 6.7), reports `CPB_EVENT_READY` and announces its session again with its line (Section 7.5); if `own_absence` shows its key absent, it discards the packet and waits for a group state that names it; any other it discards; another group state with the epoch and number of its own it reports with `CPB_EVENT_CONFLICTING_GROUP_STATE` (Section 9.7) | Group member, the same | 6.7, 9.7, 9.9 |
| Bootstrapped | `line` | takes the host's line and name if they pass the checks of Section 9.13; otherwise it discards it | the same | 9.13 |
| Group member without a group state certificate | `setup`, `data` | from the host, as a group member does (below); from any other device it discards a setup packet, and so has no transfer in which to take a data packet | the same | 9.5, 9.13 |
| Group member | `setup` | takes it if the epoch of its key and its `group_state_number` are the pair of the group state it holds, it holds the sender's line in that group state, the sender is the host or that line's `permissions` contain its line index, the transfer number is above its threshold for that sender and not taken before, and the sender's line is neither suspended nor revoked nor of a key it keeps as copied; it then reports `CPB_EVENT_TRANSFER_OPENED`; otherwise it discards it | the same | 6.7, 7.3, 9.5, 9.13 |
| Group member | `data` | takes it after the setup packet of its transfer, at most once for each `packet_number`, not above `max_transfer_length` or its own limit, not above the last packet of the transfer once it has taken that one, not marked last below a packet it has taken, not at or below its threshold for the transfer, and not from a sender whose line is suspended or revoked or whose key it keeps as copied, and reports `CPB_EVENT_PACKET_ACCEPTED`; otherwise it discards it | the same | 9.5 |
| Host without a group state certificate, Host | `setup` | takes it as a group member does: from a group member whose line it holds, whose `permissions` contain its line index, under the other checks of Section 9.5, and reports `CPB_EVENT_TRANSFER_OPENED`; otherwise it discards it | the same | 9.5, 9.13 |
| Host without a group state certificate, Host | `data` | takes it as a group member does, under the checks of Section 9.5, and reports `CPB_EVENT_PACKET_ACCEPTED`; otherwise it discards it | the same | 9.5 |
| Group member without a group state certificate, Group member | `certificate` | if the group state certificate names the group state it holds, and that is of its epoch, it takes it as Section 6.7 says, reports `CPB_EVENT_READY` with the first one of that group state that it takes in the session, and `CPB_EVENT_SUSPENSION_CHANGED` or `CPB_EVENT_KEY_REVOCATION_CHANGED` where they change, and keeps its host number and hash in nonvolatile memory; if it names a later group state or epoch, it sends the host a state request packet (Section 9.11); otherwise it keeps what it holds | Group member, the same | 6.7, 9.6, 9.11 |
| Group member without a group state certificate, Group member | `group_state_update` | checks it as Section 9.7 says and discards the whole packet at a failed check; a later group state with `own_line` it takes with the host's line, its own line and name and the group name, reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, ends its transfers, takes the group state certificate as the first of that group state, reports `CPB_EVENT_READY` and announces its session again with its new line (Section 7.5); at a later epoch it begins a new session there (Section 7.1) and drops what it holds of a group copy; with `own_absence` it keeps in nonvolatile memory that it was removed, reports `CPB_EVENT_STOPPED` and stops; for the group state it holds it takes the names and the group state certificate as Section 6.7 says; for an earlier one it takes nothing; another group state with the epoch and number of its own it reports with `CPB_EVENT_CONFLICTING_GROUP_STATE` (Section 9.7) | Group member, Group member without a group state certificate, Stopped, the same | 6.7, 7.1, 7.6, 9.7, 11.5 |
| Group member without a group state certificate, Group member | `update_unavailable` | if it comes from a session of the host of the group state it holds, under the key of a pipe whose Group is the Group it holds, it waits for the missing owner key updates and reports `CPB_EVENT_UPDATE_UNAVAILABLE`, and keeps everything else it holds, its session and its transfers included; if it waits already, the packet changes nothing; otherwise it discards it | the same | 9.8 |
| Group member without a group state certificate, Group member | `bootstrap`, `bootstrap_ack` | discards it: the kind does not belong to the pair exchange of its key | the same | 9.4 |
| Group member without a group state certificate, Group member | `state_request` | discards it: a state request goes only from a group member to the host | the same | 9.4 |
| Group member without a group state certificate, Group member | `line` | takes the sender's line and name if they pass the checks of Section 9.13, also before it holds a group state certificate (Section 9.5); if it is the first line packet of that session in that group state and it has already sent that session its own, it sends its own once more (Section 9.13); a line packet whose key and `group_state_number` do not name the group state it holds (Section 9.5), or that fails another check, it discards | the same | 9.5, 9.13 |
| Group member without a group state certificate, Group member | `evidence` | takes the evidence in it from the host as Section 7.3 says, without sending it back to the host; evidence about a device whose session it does not hold it discards | the same | 7.3, 9.14 |
| Host without a group state certificate, Host | `certificate`, `group_state_update`, `update_unavailable`, `evidence` | discards it: these kinds go only from the host to a group member | the same | 9.4 |
| Host | `state_request` | answers with a group state update packet from the group state the member names to its own, also when the two are the same, with its line, the member's own line and name, the group name and its group state certificate, or, when it no longer holds the owner key updates from the member's epoch on, with an update unavailable packet; if its group state is of an earlier epoch than the key of the packet, it discards it (Section 9.11) | the same | 9.7, 9.8, 9.11, 13.3 |
| Host without a group state certificate | `state_request` | discards it: it holds no group state certificate to put in a group state update packet (Sections 6.7 and 9.7) | the same | 6.7, 9.7, 9.11 |
| Host without a group state certificate, Host | `line` | takes the sender's line and name if they pass the checks of Section 9.13; if it is the first line packet of that session in that group state and it has already sent that session its own, it sends its own once more (Section 9.13); otherwise it discards it | the same | 9.13 |
| Host after the group closure | `setup`, `data`, `certificate`, `group_state_update`, `bootstrap`, `bootstrap_ack`, `update_unavailable`, `state_request`, `line`, `evidence` | discards it: it takes no packet | the same | 6.6 |
| Stopped | `setup`, `data`, `certificate`, `group_state_update`, `bootstrap`, `bootstrap_ack`, `update_unavailable`, `state_request`, `line`, `evidence` | discards it: it takes no further step of the bus in that group | the same | 6.6, 7.3, 7.6 |
| Host without a group state certificate, Host | `bootstrap` | discards it: a bootstrap packet goes only from the host to a new device | the same | 9.4 |
| Host without a group state certificate, Host | `bootstrap_ack` | if it opens under the key of a bootstrapping exchange of its own, is the first such packet and comes from a key that its group state does not name (Section 8.5), it holds the admission request in nonvolatile memory until the group owner decides, reports `CPB_EVENT_ADMISSION_REQUEST_HELD` and `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`, closes the code, and then exchanges addressed session announcements with the new device (Section 9.9); otherwise it discards it | the same | 8.1, 8.5, 9.9, 9.12 |
| New device | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps its device key, boot count, random seed, the registration of a short bootstrapping code and its count of failed attempts in nonvolatile memory, and loses its session, a bootstrapping code it began with and the keys of a bootstrapping exchange in progress; an open window of a short code closes, and an attempt in progress ends and stays counted; it deletes the registration of a code spent in suite 0x0005, if it still holds it (Section 8.6) | the same | 8.6, 15 |
| Host without a group state | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps what it holds in nonvolatile memory, loses its draft and begins no session; it deletes what is left of the registration of a short code and its count of failed attempts (Section 8.6); if it holds something approved and not yet taken, it gives the application the same group copy again (Sections 11.3 and 11.4) | the same | 8.6, 11.2, 11.3, 11.4, 15 |
| Bootstrapped | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps what it holds in nonvolatile memory and loses its session, its pipes, the sessions and lines of other devices, the boot counts it remembers of them and its transfers (Section 7.1); it deletes what is left of the registration of a short code and its count of failed attempts (Section 8.6); it begins a new session; if it holds an owner key update approved and not yet taken, it gives the application the same group copy again (Section 11.4) | the same | 7.1, 8.6, 9.5, 11.4, 15 |
| Host after the group closure | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps what it holds in nonvolatile memory and loses its session, its pipes, the sessions and lines of other devices, the boot counts it remembers of them and its transfers (Section 7.1); it begins a new session | the same | 7.1, 9.5, 15 |
| Group member without a group state certificate, Group member | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps what it holds in nonvolatile memory and loses its session, its pipes, the sessions and lines of other devices, the boot counts it remembers of them and its transfers (Section 7.1); it deletes what is left of the registration of a short code and its count of failed attempts (Section 8.6); it begins a new session, in which it holds no group state certificate yet (Section 6.7); if it holds an owner key update approved and not yet taken, it gives the application the same group copy again (Section 11.4) | Group member without a group state certificate | 6.7, 7.1, 8.6, 9.5, 11.4, 15 |
| Host without a group state certificate, Host | `startup` | it writes a new random seed before it makes any key or random value (Section 15); it keeps what it holds in nonvolatile memory, the FullGroupState and the last group state certificate it issued included (Sections 6.4 and 6.7), loses its session, its pipes, the sessions and lines of other devices, the boot counts it remembers of them, its transfers, its draft and its open bootstrapping codes (Sections 7.1 and 8.1), and begins a new session; if it holds no group state certificate of the group state it hosts, it issues the first one at once (Section 6.7); if it had stopped being the host as removed and not yet deleted all that it held as host, it deletes the rest and then stops instead (Section 11.6); if it holds something approved and not yet taken, it gives the application the same group copy again (Sections 11.3 and 11.4) | the same, Stopped | 6.4, 6.7, 7.1, 8.1, 11.3, 11.4, 11.6, 15 |
| Stopped | `startup` | it keeps that it stopped and announces no session | the same | 6.6, 7.3, 7.6 |
| New device | `session_lifetime_end`, `packet_key_limit` | changes nothing: it holds no group state that bounds a session, and no key of a pipe | the same | 7.1, 9.2 |
| Bootstrapped, Host without a group state certificate, Host, Host after the group closure | `session_lifetime_end`, `packet_key_limit` | ends its session, erases its session private key and the keys of its pipes, keeps the announcements it holds of other devices, forgets the boot counts it remembers (Section 7.5), and begins a new session; a device whose session was under the largest boot count stops instead (Section 13.2) | the same, Stopped | 7.1, 7.5, 9.2, 13.2 |
| Group member without a group state certificate, Group member | `session_lifetime_end`, `packet_key_limit` | ends its session, erases its session private key and the keys of its pipes, keeps the announcements it holds of other devices, forgets the boot counts it remembers (Section 7.5), and begins a new session; a device whose session was under the largest boot count stops instead (Section 13.2); in the new session it holds no group state certificate yet (Section 6.7) | Group member without a group state certificate, Stopped | 6.7, 7.1, 7.5, 9.2, 13.2 |
| New device, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `failed_packet_limit` | drops the key, takes no further packet under it, reports `CPB_EVENT_KEY_DROPPED` and waits for a new session of the sender | the same | 9.10 |
| New device | `short_code_window_end` | closes the window: an attempt in progress ends and stays counted, and if that spends the code in suite 0x0005, it deletes the registration; it takes no further message of it, and it reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`; with no window open it changes nothing | the same | 8.6 |
| Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `short_code_window_end` | changes nothing: only a new device opens such a window | the same | 8.6 |
| Host without a group state certificate, Host, Host after the group closure | `bootstrapping_code_end` | closes the code and reports `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` | the same | 8.1, 8.6 |
| New device, Bootstrapped, Group member without a group state certificate, Group member | `bootstrapping_code_end` | changes nothing: only the host keeps the time limit of a code | the same | 8.1 |
| Stopped | `session_lifetime_end`, `packet_key_limit`, `failed_packet_limit`, `short_code_window_end`, `bootstrapping_code_end` | changes nothing: it holds no session | the same | 6.6, 7.3, 7.6 |
| Host without a group state | `session_lifetime_end`, `packet_key_limit`, `failed_packet_limit`, `short_code_window_end`, `bootstrapping_code_end` | changes nothing: it holds no session | the same | 11.2, 11.5 |
| Stopped | `cpb_core_create_group`, `cpb_core_take_group_copy`, `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash`, `cpb_core_approve_draft`, `cpb_core_drop_admission_request`, `cpb_core_update_owner_key`, `cpb_core_sign_group_closure`, `cpb_core_start_session`, `cpb_core_set_session_lifetime`, `cpb_core_open_transfer`, `cpb_core_send_data`, `cpb_core_cancel_transfer`, `cpb_core_set_receive_limit`, `cpb_core_forget_transfers`, `cpb_core_forget_packets`, `cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state`, `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`, `cpb_core_revoke_bootstrapping_code`, `cpb_core_enter_short_code`, `cpb_core_issue_device_bootstrapping_code`, `cpb_core_start_bootstrapping`, `cpb_core_issue_short_code`, `cpb_core_open_short_code_window`, `cpb_core_close_short_code_window` | refuses it: it takes no further step of the bus in that group | the same | 6.6, 7.3, 7.6, 13.2 |
| New device | `cpb_core_create_group` | makes the Group of epoch 0 from the cipher suite and the two public keys, asks for the signature of the recovery key proof and, once it verifies, keeps the cipher suite, the Group and the proof in nonvolatile memory, ends a session it has and deletes the registration of a short code and its count of failed attempts (Section 8.6); without that signature it keeps nothing | Host without a group state, the same | 6.9, 8.6, 11.1, 11.2 |
| New device | `cpb_core_take_group_copy` | checks it as Section 11.5 says, with the public recovery key given with it; if every check passes, it keeps in nonvolatile memory the latest Group of the copy with its recovery key proof, the full group state and the owner key updates, ends a session it has and deletes the registration of a short code and its count of failed attempts (Section 8.6); otherwise it refuses it | Host without a group state, the same | 6.9, 8.6, 11.5, 11.6 |
| New device | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash`, `cpb_core_approve_draft`, `cpb_core_drop_admission_request`, `cpb_core_update_owner_key`, `cpb_core_sign_group_closure` | refuses it: it holds no group | the same | 6.6, 8.5, 11.3, 11.4 |
| Host without a group state, Host without a group state certificate, Host, Host after the group closure | `cpb_core_take_group_copy` | refuses it: it already continues a group or is the host, or its group is closed | the same | 6.6, 11.5 |
| Bootstrapped, Group member without a group state certificate, Group member | `cpb_core_take_group_copy` | checks it as Section 11.5 says, with the public recovery key given with it; if every check passes, it takes the owner key updates that lead from its Group as the row of `owner_key_update` says, reports `CPB_EVENT_EPOCH_CHANGED` for each of them, and keeps in nonvolatile memory the full group state of the copy, its recovery key proof and its owner key updates; otherwise it refuses it. A device that holds something approved and not yet taken refuses it (Section 11.5) | Group member without a group state certificate, the same | 6.5, 6.9, 7.1, 11.5, 11.6 |
| Host without a group state | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash` | changes its draft of the group state it is to host; one that holds the full group state of a group copy refuses it until it has updated the owner key (Section 11.6); it refuses to remove its own line. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 11.2, 11.3, 11.6 |
| Host without a group state certificate, Host | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash` | begins a draft from the group state it hosts, or changes the draft it has begun; it adds only a device whose admission request it holds, and refuses to remove its own line. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 8.5, 11.3 |
| Host without a group state | `cpb_core_approve_draft` | asks for the signature of the owner key confirmation and for the owner signature, stores the group state as approved, gives the application the group copy and, once it is saved, takes the group state as its host: it begins a session, issues the first group state certificate at once (Section 6.7), reports `CPB_EVENT_GROUP_STATE_ACCEPTED` and sends each other group member a HostLine (Section 7.4); a draft that has no line of it it refuses, and an owner key that Section 11.3 excludes too; without both signatures or a confirmed copy it takes nothing. A device that holds something approved and not yet taken refuses it (Section 11.3) | Host, Host without a group state certificate, the same | 6.7, 6.10, 7.1, 7.4, 11.2, 11.3, 11.5, 11.6 |
| Host without a group state certificate, Host | `cpb_core_approve_draft` | asks, in the first approval of an epoch, for the signature of the owner key confirmation, asks for the owner signature, stores the group state as approved and gives the application the group copy; once the copy is saved, it takes the group state, ends its transfers, reports `CPB_EVENT_GROUP_STATE_ACCEPTED`, issues the first group state certificate of it at once (Section 6.7) and deletes the admission requests of the devices it names, and then sends each HostLine it owes to a group member that can now check it (Section 7.4); an owner key that Section 11.3 excludes it refuses; without the signatures or a confirmed copy it takes nothing. A device that holds something approved and not yet taken refuses it (Section 11.3) | Host, Host without a group state certificate, the same | 6.1, 6.7, 6.10, 7.4, 8.5, 11.3, 11.5 |
| Host without a group state | `cpb_core_update_owner_key` | with the full group state of a group copy, asks for the two signatures, stores the owner key update and the recovery key proof as approved, gives the application the group copy and, once it is saved, holds the Group of the next epoch, keeps the update and reports `CPB_EVENT_EPOCH_CHANGED`; without a full group state it refuses it, since it has none to put into a group copy. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 6.5, 6.9, 11.2, 11.4, 11.6 |
| Host without a group state certificate, Host | `cpb_core_update_owner_key` | asks for the two signatures, stores the owner key update and the recovery key proof as approved, gives the application the group copy and, once it is saved, takes the update, keeps it among the owner key updates it holds, dropping the earliest beyond the number its build allows (Section 13.3), holds the Group of the next epoch, ends its session and begins a new one in that epoch (Section 7.1), closes the open bootstrapping codes that it has issued (Section 8.1), reports `CPB_EVENT_EPOCH_CHANGED` and, for each code it closed, `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`, and sends the update to all devices. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 6.5, 6.9, 7.1, 8.1, 11.3, 11.4, 13.3 |
| Host without a group state, Host without a group state certificate, Host | `cpb_core_sign_group_closure` | asks for the signature of the group closure of the current epoch with the recovery key, gives the application the finished message, and neither keeps it nor takes it. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 6.6, 11.1 |
| Host without a group state certificate, Host | `cpb_core_drop_admission_request` | deletes the admission request; the request of a device named by a group state approved and not yet taken it keeps, and refuses the call (Section 11.3) | the same | 8.5, 11.3 |
| Host without a group state | `cpb_core_drop_admission_request` | refuses it: it holds no admission request | the same | 8.5 |
| Bootstrapped, Group member without a group state certificate, Group member | `cpb_core_update_owner_key` | with a group copy, asks for the two signatures, stores the owner key update and the recovery key proof as approved, gives the application the group copy and, once it is saved, holds the Group of the next epoch, keeps the update, reports `CPB_EVENT_EPOCH_CHANGED`, ends its session and its transfers, erases its session private key and the keys of its pipes and drops the group state it held, keeping the copied key evidence and the key references; without such a copy it refuses it. A device that holds something approved and not yet taken refuses it (Section 11.3) | Host without a group state, the same | 6.5, 6.9, 7.1, 7.3, 11.3, 11.4, 11.6 |
| Bootstrapped, Group member without a group state certificate, Group member | `cpb_core_sign_group_closure` | with a group copy, asks for the signature of the group closure of the current epoch with the recovery key, gives the application the finished message, and neither keeps it nor takes it; without such a copy it refuses it. A device that holds something approved and not yet taken refuses it (Section 11.3) | the same | 6.6, 11.1, 11.6 |
| Bootstrapped, Group member without a group state certificate, Group member | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash`, `cpb_core_approve_draft`, `cpb_core_drop_admission_request` | refuses it: the group owner approves a group state only on the host, or on a host without a group state after an owner key update | the same | 11.3, 11.6 |
| Host after the group closure | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash`, `cpb_core_approve_draft`, `cpb_core_drop_admission_request`, `cpb_core_update_owner_key`, `cpb_core_sign_group_closure` | refuses it: the group is closed | the same | 6.6 |
| Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `cpb_core_create_group` | refuses it: only a new device, which holds no group, creates one | the same | 11.2 |
| New device | `cpb_core_start_session` | raises its boot count in nonvolatile memory and begins a session; it announces it only within bootstrapping (Sections 8.2 and 8.6); at the largest boot count it begins no further session (Section 13.2) | the same | 7.1, 13.2 |
| Host without a group state | `cpb_core_start_session` | refuses it: it begins its first session when it takes a group state as its host | the same | 11.2, 11.5 |
| Bootstrapped, Host without a group state certificate, Host, Host after the group closure | `cpb_core_start_session` | ends its session, erases its session private key and the keys of its pipes, keeps the announcements it holds of other devices, forgets the boot counts it remembers (Section 7.5), raises its boot count in nonvolatile memory and announces the new session: a group member inside an AnnouncementWithLine, the host and a new device alone (Section 7.5); at the largest boot count it begins no further session (Section 13.2) | the same | 7.1, 7.5, 13.2 |
| Group member without a group state certificate, Group member | `cpb_core_start_session` | ends its session, erases its session private key and the keys of its pipes, keeps the announcements it holds of other devices, forgets the boot counts it remembers (Section 7.5), raises its boot count in nonvolatile memory and announces the new session: a group member inside an AnnouncementWithLine, the host and a new device alone (Section 7.5); at the largest boot count it begins no further session (Section 13.2); in the new session it holds no group state certificate yet (Section 6.7) | Group member without a group state certificate | 6.7, 7.1, 7.5, 13.2 |
| New device, Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `cpb_core_set_session_lifetime` | ends its sessions sooner than `max_session_lifetime` from then on | the same | 7.1 |
| New device, Host without a group state, Bootstrapped, Host after the group closure | `cpb_core_open_transfer`, `cpb_core_send_data` | refuses it: it holds no group state that permits a transfer, or as the host after the group closure sends none | the same | 6.6, 9.5, 9.13 |
| Group member without a group state certificate | `cpb_core_open_transfer`, `cpb_core_send_data` | sends a setup or data packet only to the host, under the checks of the group member below; to any other device it refuses it | the same | 9.5 |
| Host without a group state certificate | `cpb_core_open_transfer`, `cpb_core_send_data` | refuses it: it opens no transfer until it has stored the first group state certificate of the group state it hosts, and its transfers ended when it took that group state | the same | 6.7, 9.5 |
| Group member, Host | `cpb_core_open_transfer` | sends a setup packet with a transfer number above every one it used in the session and group state, to a session it holds, of the epoch of its group state (Section 9.5), of a receiver its line permits, or as the host of any group member, unless the group state certificate it holds names its own line in `suspended` or the receiver's line is revoked or its key copied; otherwise it refuses it | the same | 6.7, 7.3, 9.5, 9.13 |
| Group member, Host | `cpb_core_send_data` | sends a data packet of a transfer it opened, not beyond its declared length, none once it has sent the packet marked last, not even a repeated one, and none while its own line is suspended; otherwise it refuses it | the same | 9.5 |
| New device, Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `cpb_core_set_receive_limit` | sets its own limit for transfers it will accept | the same | 9.5 |
| New device, Host without a group state, Bootstrapped, Host after the group closure | `cpb_core_forget_transfers`, `cpb_core_forget_packets` | changes nothing: it takes no transfer | the same | 6.6, 9.5 |
| New device, Host without a group state, Bootstrapped, Host after the group closure | `cpb_core_cancel_transfer` | refuses it: it has opened no transfer | the same | 6.6, 9.5 |
| Group member without a group state certificate, Group member, Host without a group state certificate, Host | `cpb_core_cancel_transfer` | forgets a transfer it opened and has not ended, with its data packets not yet sent, and sends nothing: the receiver keeps the transfer until it forgets it or the transfer ends; one it does not hold it refuses | the same | 9.5 |
| Group member without a group state certificate, Group member, Host without a group state certificate, Host | `cpb_core_forget_transfers` | raises its threshold of transfer numbers of that sender and drops the transfers at or below it | the same | 9.5 |
| Group member without a group state certificate, Group member, Host without a group state certificate, Host | `cpb_core_forget_packets` | raises its threshold of packet numbers of that transfer and drops what it remembers at or below it | the same | 9.5 |
| Host without a group state certificate, Host | `cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state` | issues a group state certificate of the group state it hosts under the next host number, with the suspension added or lifted and the key revocations in force, writes it in nonvolatile memory, and sends it in certificate packets to the sessions it holds, followed by the evidence packets of its revocations; at the largest host number it certifies nothing more until a new group state (Section 13.2); it suspends only other group members, and refuses a command about its own line; a host that has not stored the first group state certificate of its group state issues that one first, with no line suspended (Section 6.7) | Host, the same | 6.7, 9.6, 9.14, 13.2 |
| New device, Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host after the group closure | `cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state` | refuses it: only the host certifies a group state, and the host after the group closure certifies none | the same | 6.6, 6.7 |
| Host without a group state certificate, Host | `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`, `cpb_core_enter_short_code` | keeps the code and its time limit, for one bootstrapping, in volatile memory for a short code | the same | 8.1, 8.6 |
| New device, Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host after the group closure | `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`, `cpb_core_revoke_bootstrapping_code`, `cpb_core_enter_short_code` | refuses it: only the host bootstraps a device, and the host after the group closure bootstraps none | the same | 6.6, 8.1 |
| Host without a group state certificate, Host | `cpb_core_revoke_bootstrapping_code` | closes the code at once, as at the end of its time limit, with a bootstrapping begun with it and not yet ended, and reports `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`; a number of no open code it refuses | the same | 8.1, 8.6 |
| New device | `cpb_core_issue_device_bootstrapping_code` | makes a BootstrappingCodeFromDevice that names it, for the application to carry outside the bus | the same | 8.1 |
| New device | `cpb_core_start_bootstrapping` | begins a session and sends a NewDeviceAnnouncement for the code | the same | 8.2 |
| New device | `cpb_core_issue_short_code` | makes a code at random and keeps only its registration in nonvolatile memory | the same | 8.6 |
| New device | `cpb_core_open_short_code_window` | with a registration, opens a window for at most `max_short_code_window` seconds, sets back the count the format lets a person set back and sends a ShortCodeAnnouncement; without one it refuses it | the same | 8.6 |
| New device | `cpb_core_close_short_code_window` | closes the open window at once, as the row of `short_code_window_end` says, leaves the counts of failed attempts as they are and reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`; without an open window it refuses it | the same | 8.6 |
| Host without a group state, Bootstrapped, Group member without a group state certificate, Group member, Host without a group state certificate, Host, Host after the group closure | `cpb_core_issue_device_bootstrapping_code`, `cpb_core_start_bootstrapping`, `cpb_core_issue_short_code`, `cpb_core_open_short_code_window`, `cpb_core_close_short_code_window` | refuses it: only a new device is bootstrapped | the same | 8.1, 8.6 |
