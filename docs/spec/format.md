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
  - 9.15. Display Name Packet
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

The Ciphered Private Bus is specified in three layers: the goals of the bus [GOALS] say what a group
achieves, this document and its data files define what the devices send each other and what they do
with it, and the interface of the bus [API] says how an application drives a device and what the
device reports to it.

The definitions are data, not prose. [format.toml](format.toml) holds the bytes: numbers, cipher
suites, structures, labels, key derivation and registries. [format-rules.toml](format-rules.toml)
holds the rules: what a device checks before it takes a message, what it keeps, sends and reports,
and the outcome of every input in every state. This document says how to read the two files, keeps
the numbers of the sections by which the parts of the format are cited, and holds the security
considerations and the references. It does not define how a transport carries a bus message (Section
12) or how an application reads the payload.

On the wire this version of the format is `major_version = 1`, `minor_version = 0`; the patch number
is not carried (Section 3.2).

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document and in its data files are to
be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all
capitals, as shown here.

### 1.2. Terminology

The terms of the bus are used as the Glossary [GLOSSARY] defines them. The structure `Group`
(Section 5) names a group in one epoch; the word group keeps the meaning of the Glossary. This
document adds the following terms for parts of messages.

- **Key reference.** The hash of the public key of a device (Section 10.4).
- **Session reference.** The hash of the public key of a session key pair (Section 10.4).
- **Group state line.** The part of a group state that names one group member: its public key, its
  permissions and the hash of its display name (Section 6.2).
- **Line index.** The position of a group state line in the tree over the lines.
- **Inclusion proof.** The hashes that connect a group state line to the root [RFC9162].
- **Key tree, proof of absence.** A second hash tree of a group state, over the key references of its
  lines, and the one or two neighboring leaves of it that show that a key is not in the group state
  (Section 6.8).
- **Removal notice.** The HostLine in which the host shows a device that the group owner has
  removed it from the group (Section 7.6).
- **Full group state.** The group state with all its lines and the display names, as the host holds
  it.
- **Recovery key.** The key that begins the next epoch and confirms its owner key. **Owner key
  update.** The message in which the recovery key reveals itself and signs the move to the next epoch
  (Section 6.5).
- **Confirming key.** The key that began an epoch: the recovery key that made the owner key update
  into it, or in epoch 0 a key made for this alone. **Owner key confirmation.** The message with
  which the confirming key of an epoch signs, once, the owner key of that epoch (Section 6.10).
- **Recovery key proof.** The signature of a recovery key, made once, over the Group that names
  it (Section 6.9).
- **Group copy.** The message in which the host gives the application the full group state, for a
  device that becomes the host (Section 11.5).
- **Host number.** The number of a group state certificate within its group state.
- **Copied key evidence.** Two session announcements of one device with the same boot count and
  different session key pairs.
- **State packet.** A packet from the host to one session of a group member that carries a group state
  certificate or a new group state.
- **Bootstrapping code.** In this document, a bootstrapping code of Section 8.1: a one-time secret
  for one device and a limited time, carried outside the bus. The short number that the Glossary also
  calls a bootstrapping code is a **short bootstrapping code** here (Section 8.6).
- **Code secret, code number, binder.** The secret a bootstrapping code carries, its hash that
  names the code on the wire, and the value with which a new device shows that it knows the
  secret.
- **Admission request.** What the host holds about a new device it has bootstrapped until the group
  owner decides on it (Section 8.5).
- **Key pointer.** The value in the clear at the start of a packet by which the receiver finds the
  key of the packet. **Sequence number.** The number in the clear from which the nonce of a packet is
  made. Neither is the packet number of the Glossary, which numbers a packet within its transfer.

### 1.3. Overview

The table shows who sends what to whom. Every message is a bus message of Section 3; a packet is one
of them (Section 9). What signs or seals each of them is in the data of its section.

| From | To | Messages |
| --- | --- | --- |
| any device | other devices | SessionAnnouncement inside an AnnouncementWithLine, or on its own (Sections 7.1, 7.5) |
| device | one session of a device it exchanges packets with (Section 7.2) | AddressedSessionAnnouncement inside an AnnouncementWithLine, or on its own (Section 7.5) |
| anyone | any device | CopiedKeyEvidence (Section 7.3) |
| anyone | any group member | OwnerKeyUpdate (Section 6.5), GroupClosure (Section 6.6), HostLine (Section 7.4) |
| host | a device whose key its group state does not name | KeyNotInGroup, then a HostLine with the proof of absence (Section 7.6) |
| that device | the device that sent the KeyNotInGroup | AnnouncementWithState (Section 7.6) |
| host | group member | certificate, group_state_update and update_unavailable packets (Sections 9.6-9.8), evidence packets (Section 9.14), display_name packets with the names of the group and of the receiver (Section 9.15) |
| group member | host | state_request packet (Section 9.11) |
| sender | receiver | setup and data packets (Section 9.5) |
| device | one session of a device it exchanges packets with | line packet with its line (Section 9.13), display_name packet with its name (Section 9.15) |
| new device and host | each other | NewDeviceAnnouncement, BootstrapHostAnnouncement, BootstrapDeviceAnnouncement, bootstrap and bootstrap_ack packets (Sections 8.2-8.4, 9.9) |
| new device and host | each other | ShortCodeAnnouncement, ShortCodeHostAnnouncement, ShortCodeDeviceAnnouncement, ShortCodeConfirmation, in suite 0x0005 also ShortCodeDeviceConfirmation, bootstrap and bootstrap_ack packets (Sections 8.6, 9.9) |
| host or new device | the other side, outside the bus | bootstrapping code (Section 8.1) |
| host | a device that is to become the host, through the application, outside the bus | GroupCopy (Section 11.5) |

## 2. Presentation Language

The format is given in two data files, both written in TOML 1.0 and both normative:

- [format.toml](format.toml) gives the bytes. `[types]` holds what is written on the wire; `[numbers]`,
  `[lengths]`, `[limits]`, `[suites]` and `[quantities]` give the values that the types name;
  `[functions]`, `[labels]`, `[references]`, `[trees]`, `[derivations]` and `[short_code]` say what is
  computed from the bytes; `[registries]` says who assigns the values that are not used yet.
  [format-schema.json](format-schema.json) is built from it and adds the least and the greatest size
  of every type in every cipher suite.
- [format-rules.toml](format-rules.toml) gives the rules. `[topics]` holds the rules of one subject:
  its `faults`, with any one of which a message is discarded, its `checks` and `steps`, which go in
  the order written, and its `rules`, which hold together. `[states]`, `[inputs]` and `[[outcomes]]`
  say what a device in each state does with each input (Appendix C). The `id` of a statement or an
  outcome names a requirement and never changes its meaning.

The comment at the head of each file says what its keys mean. `says` states a definition or a rule;
`origin` says where a number comes from; `why` gives a reason and adds no rule.

From Section 3 on, each section says what it is for and names its data: under *Types* the entries of
`[types]`, under *Topics* the entries of `[topics]`, and under *Tables* any other table of the two
files. An entry of `[types]` or `[topics]` names its section in `section`. Where this document and
the data files differ, the data files take precedence.

### 2.1. Byte Order

The basic unit is one byte of 8 bits. Every number of more than one byte is written with the most
significant byte first (network byte order, big-endian), as in [RFC8446], Sections 3.1 and 3.3.
There is no byte order flag: one value has one encoding, which a signature needs.

### 2.2. Field Kinds

A message has four kinds of field and nothing else. The other documents of the specification write
them in a subset of the presentation language of TLS [RFC8446], Section 3, which is given beside the
form of format.toml.

1. **Number of a fixed width.** A field with only a `type`: `uint8`, `uint16`, `uint24`, `uint32` or
   `uint64`, an unsigned integer of 1, 2, 3, 4 or 8 bytes. Its `quantity` says what it means and which
   values it takes. A type of `kind = "enum"` is a number whose `values` have names, in notation
   `enum : uint8 { a(1), b(2) } T;`; `<range>_first` and `<range>_last` name the two ends of a range.
2. **Byte string.** With `length`, exactly that many bytes, with no length on the wire: a named number
   or a length that the cipher suite sets (Section 4.2); in notation `opaque name[n];`. With `extent`,
   a byte string whose length the enclosing value gives, in notation `opaque name[...];`: "to the end"
   runs to the end of the message, of the signed input or of the plaintext that holds it, and "a whole
   message" ends where the `length` of that message says, so that a tail of the enclosing message
   (Section 3.3) is not read into it. `holds` names the messages it may be; a message of any other
   kind there makes the enclosing message malformed.
3. **List.** With `list`, a number of the type `size` that counts bytes, not elements, followed by
   that many bytes of elements; in notation `T name<floor..ceiling>;`, where the length is a number
   just wide enough to hold `ceiling`. `floor` names the fewest bytes and `most` the greatest number of
   elements or bytes. A list whose length is not a whole number of elements, is below its floor, or
   exceeds its ceiling or its maximum, is malformed.
4. **Structure.** A type of `kind = "struct"` is its `fields`, in the order written, with nothing
   between them; in notation `struct { ... } T;`.

### 2.3. What the Notation Does Not Have

There are no optional fields, no variants ([RFC8446], Section 3.8), no numbers of variable width
([RFC9420], Section 2.1.2), no lists of extensions inside messages ([RFC8446], Section 4.2;
[RFC9420], Section 13.4) and no reserved fields ([RFC9170], Section 3). Where the content of a
message can take two forms, the two forms are two message kinds. A field that could take only one
value is left out and implied by the kind, except a field that states the kind itself: the `kind` of
a packet header (Section 9.1) and the `code_kind` of a new device announcement's signed content
(Section 8.2).

### 2.4. Named Numbers

A number that means something is written by its name, in the types and in the rules, and its value is
given once, with its unit and its origin. The lengths and limits that a cipher suite sets are in
Section 4.2; the numbers here are the same in every cipher suite.

*Tables:* `[numbers]`.

## 3. Message Framing

This section gives what all messages share: their first bytes, their signature and the order in which
a device reads them.

### 3.1. Message Header

Every message begins with its version and its kind, as an MLSMessage ([RFC9420], Section 6) and a
message of D-Bus [DBUS] do; every message except a packet then gives its length.

*Types:* `MessageKind`, `MessageHeader`. *Topics:* `message_header`.

### 3.2. Specification Version on the Wire

A message carries the major and minor numbers of the specification version, not the patch number.

*Topics:* `specification_version`. *Tables:* `[format]`.

### 3.3. Length and the Tail of a Later Minor Version

A later minor version may add fields at the end of a message, before its signature; an older device
skips them. They are called the tail, and their length is bounded, so that a device can keep memory
for them.

*Topics:* `tail`.

### 3.4. Signatures

A signature covers the cipher suite and the Group in which it is made, so that a message signed in one
group or as one kind is not valid in another.

*Types:* `SignatureContent`. *Topics:* `signatures`.

### 3.5. Reading a Message

These are the checks of every message, before those of its kind. A device that discards a message
sends nothing in answer: the bus has no error messages.

*Topics:* `reading_a_message`.

### 3.6. Invariants

These bytes and this rule stay the same in every major version, so that a device can discard a message
of a version it does not know.

*Topics:* `invariants`.

## 4. Cipher Suites

One number sets every algorithm of a group. A group uses one cipher suite, and nothing is negotiated.

### 4.1. Values

The number of a cipher suite is written in each message that sets one.

*Types:* `CipherSuite`.

### 4.2. Lengths That a Cipher Suite Sets

A length or limit is named once and has a value in each cipher suite. The derivation of each limit
from its source stands beside it.

*Topics:* `cipher_suites`. *Tables:* `[lengths]`, `[limits]`.

### 4.3. Suite 0x0001

ECDSA and DHKEM over P-256, with ChaCha20-Poly1305 and SHA-256. The suite does not protect against an
attacker with a quantum computer.

*Tables:* `[suites.0x0001]`, `[encodings]`.

### 4.4. Suite 0x0002

ML-DSA-44 for devices, SLH-DSA-SHA2-192s for the group owner and X-Wing, with ChaCha20-Poly1305 and
SHA-256.

*Tables:* `[suites.0x0002]`.

### 4.5. Suite 0x0003

ML-DSA-65 for devices, ML-DSA-87 for the group owner and X-Wing, with ChaCha20-Poly1305 and SHA-256:
both private keys can be kept in the key storage of common hardware.

*Tables:* `[suites.0x0003]`.

### 4.6. Suite 0x0004

ML-DSA-87 and ML-KEM-1024, with AES-256-GCM and SHA-384: only algorithms of the Commercial National
Security Algorithm Suite 2.0 [CNSA2].

*Tables:* `[suites.0x0004]`.

### 4.7. Suite 0x0005

The GOST algorithms of TLS 1.3 [RFC9367]. The suite does not protect against an attacker with a
quantum computer.

*Topics:* `suite_0x0005`. *Tables:* `[suites.0x0005]`.

### 4.8. Suite 0x0006

The SM algorithms of TLS 1.3 [RFC8998]. The suite does not protect against an attacker with a quantum
computer and has no short bootstrapping code in this version.

*Topics:* `suite_0x0006`. *Tables:* `[suites.0x0006]`.

### 4.9. Use of the Algorithms

The rest of the format calls the algorithms of a suite by the names of the operations given here.

*Topics:* `algorithms`. *Tables:* `[functions]`.

### 4.10. Private-Use Suites

Whoever uses a suite in the range for private use defines it; these are the requirements on it.

*Topics:* `private_use_suites`.

### 4.11. Mandatory-to-Implement Cipher Suites

Which suites an implementation has, and that it says so.

*Topics:* `supported_cipher_suites`.

## 5. Common Structures

These are the parts that several messages use: the name of a group in one epoch, the references to
devices and sessions, a set of lines, and a display name.

*Types:* `LineIndex`, `KeyRef`, `SessionRef`, `EncapsulationRef`, `Group`, `LineRun`, `LineSet`,
`DisplayName`, `SaltedName`, `ApplicationProtocol`, `TreeHash`. *Topics:* `group`,
`group_state_order`, `references_to_devices`, `line_set`, `display_name`, `application_data_hash`,
`application_protocol`.

## 6. Group State Messages

These messages carry what the group owner approves, and what the host adds to it.

### 6.1. Group State

The group owner signs one short message for the whole group: it names the host and the roots of two
hash trees over the group members.

*Types:* `GroupState`. *Topics:* `group_state`.

### 6.2. Group State Lines and Inclusion Proofs

A line names one group member and whom it may send to. A device receives only the lines it needs, each
with the hashes that lead to the signed root.

*Types:* `GroupStateLine`, `InclusionProof`, `ProvenLine`. *Topics:* `group_state_line`. *Tables:*
`[trees]`.

### 6.3. Display Names

The names of the group and of its members, which the host keeps beside the group state; the signed
parts hold only their salted hashes.

*Types:* `DisplayNames`. *Topics:* `display_names`.

### 6.4. Full Group State

The group state with every line and every name, which only the host holds.

*Types:* `FullGroupState`. *Topics:* `full_group_state`.

### 6.5. Owner Key Update

The recovery key, named by its hash before it is used, moves the group to the next epoch and names the
hash of the one after it. A stolen owner key therefore cannot move or close the group.

*Types:* `RecoveryKey`, `OwnerKeyUpdate`. *Topics:* `owner_key_update`.

### 6.6. Group Closure

The recovery key ends the group; it may sign the closure in advance.

*Types:* `GroupClosure`. *Topics:* `group_closure`.

### 6.7. Group State Certificate

The host certifies its latest group state to each session, with the suspensions and key revocations in
force.

*Types:* `GroupStateCertificate`. *Topics:* `group_state_certificate`.

### 6.8. Key Tree and Proof of Absence

A second tree, over the key references in increasing order, shows a device that its key is not in a
group state.

*Types:* `ProvenKey`, `KeyAbsenceProof`. *Topics:* `key_absence_proof`.

### 6.9. Recovery Key Proof

The recovery key signs once the Group that names it, so that a device that is to become the host sees
that the group owner holds that key.

*Types:* `RecoveryKeyProof`. *Topics:* `recovery_key_proof`.

### 6.10. Owner Key Confirmation

The key that began an epoch signs once the owner key of that epoch; every group state of the epoch
carries this signature.

*Types:* `OwnerKeyConfirmation`. *Topics:* `owner_key_confirmation`.

## 7. Session Messages

These messages begin the sessions of devices and the pipes between them, and bring a device what it
needs to do so. They travel in the clear.

### 7.1. Session Announcement

A device announces the key pair of a new session to all others, under its boot count.

*Types:* `SessionAnnouncement`. *Topics:* `session_announcement`, `session`.

### 7.2. Addressed Session Announcement

The answer to one session, with a secret encapsulated to it. When both sides have sent one, they have
a pipe.

*Types:* `AddressedSessionAnnouncement`. *Topics:* `addressed_session_announcement`, `pipe`.

### 7.3. Copied Key Evidence

Two announcements of one device with one boot count and different session key pairs show that its
device key is copied.

*Types:* `AnnouncedSession`, `CopiedKeyEvidence`. *Topics:* `copied_key_evidence`.

### 7.4. Host Line

The group state with the lines of its host and its receiver, and the owner key updates that lead to
it. Anyone may deliver it, so a group member learns of a new host without the former one.

*Types:* `HostLine`. *Topics:* `host_line`, `host_line_from_the_host`.

### 7.5. Announcement with Line

A device shows its own line with its announcement, so that a receiver that has not seen the line can
check both at once. The topics also say when a device takes, keeps and forgets the sessions of others.

*Types:* `AnnouncementWithLine`. *Topics:* `announcement_with_line`, `sessions_of_other_devices`.

### 7.6. Removal Notice

How a removed device learns of its removal: the host says that it does not know the key, the device
shows the group state it holds, and the host answers with the proof of absence.

*Types:* `KeyNotInGroup`, `AnnouncementWithState`. *Topics:* `removal_notice`,
`announcement_with_state`.

## 8. Bootstrapping Messages

These messages bring a new device to the host, with a secret carried outside the bus.

### 8.1. Bootstrapping Codes

What is carried outside the bus: a one-time secret with the names of the group and the host, of the new
device, or of both. The host or the new device issues it.

*Types:* `BootstrappingCode`, `BootstrappingCodeNamedDevice`, `BootstrappingCodeFromDevice`. *Topics:*
`bootstrapping_code`.

### 8.2. New Device Announcement

The new device announces its key and its session, bound to the secret of the code.

*Types:* `NewDeviceAnnouncement`, `NewDeviceContentNamed`, `NewDeviceContentUnnamed`. *Topics:*
`new_device_announcement`.

### 8.3. Bootstrap Host Announcement

The host answers with its session and a secret encapsulated to the new device.

*Types:* `BootstrapHostAnnouncement`. *Topics:* `bootstrap_host_announcement`.

### 8.4. Bootstrap Device Announcement

The new device encapsulates its own secret to the host, and both derive the keys of the exchange.

*Types:* `BootstrapDeviceAnnouncement`. *Topics:* `bootstrap_device_announcement`.

### 8.5. Admission Requests

What the host holds about a bootstrapped device until the group owner admits or refuses it.

*Topics:* `admission_request`.

### 8.6. Short Bootstrapping Code

A code short enough for a person to enter, checked with a password-authenticated key exchange: SPAKE2+
[RFC9383], or SESPAKE [RFC8133] in suite 0x0005. Each side counts the failed attempts.

*Types:* `ShortCodeAnnouncement`, `ShortCodeHostAnnouncement`, `ShortCodeDeviceAnnouncement`,
`ShortCodeConfirmation`, `ShortCodeDeviceConfirmation`, `ShortCodeContext`. *Topics:* `short_code`,
`short_code_attempts`, `short_code_on_the_host`, `short_code_registration`,
`short_code_in_suite_0x0005`. *Tables:* `[short_code]`.

## 9. Packets

A packet is a message sealed with a key of one direction of one pipe or of a bootstrapping exchange.

### 9.1. Packet Framing

The header of a packet is in the clear and authenticated; everything else is sealed.

*Types:* `PacketHeader`, `Packet`. *Topics:* `packet`.

### 9.2. Sequence Number and Nonce

The sequence number gives each packet its own nonce, and ends the use of a key before a limit of its
suite is reached.

*Topics:* `sequence_number`.

### 9.3. Key Pointer

The receiver finds the key of a packet by a pointer derived with it.

*Topics:* `key_pointer`.

### 9.4. Packet Kinds

The content of a packet begins with its kind. Each content says who sends it to whom and in which
exchange.

*Types:* `PacketKind`. *Topics:* `packet_checks`, `packet_kinds`.

### 9.5. Setup Packet and Data Packet

A transfer is one setup packet and the data packets after it, one way from sender to receiver.

*Types:* `SetupPacketContent`, `DataPacketContent`. *Topics:* `transfers`, `setup_packet`,
`data_packet`.

### 9.6. Certificate Packet

The host sends its group state certificate to a session of a group member.

*Types:* `CertificatePacketContent`. *Topics:* `certificate`.

### 9.7. Group State Update Packet

The host sends a group member the whole of a later group state that concerns it, or the proof that its
key is absent.

*Types:* `GroupStateUpdatePacketContent`, `NamedLine`. *Topics:* `group_state_update`.

### 9.8. Update Unavailable Packet

The host says that it no longer holds the owner key updates that a group member needs.

*Types:* `UpdateUnavailablePacketContent`. *Topics:* `update_unavailable`.

### 9.9. Bootstrap Packets

The host gives a new device the group state, and the new device answers with its proposed name.

*Types:* `BootstrapPacketContent`, `BootstrapAckPacketContent`. *Topics:* `bootstrap`.

### 9.10. Failed Authentication

A receiver counts the packets that fail authentication under a key and drops the key at the limit of
its suite.

*Topics:* `failed_packets`.

### 9.11. State Request Packet

A group member asks the host for a later group state that it has been told of.

*Types:* `StateRequestPacketContent`. *Topics:* `state_request`.

### 9.12. Packets Without a Number of Their Own

How a receiver takes a packet at most once when its content carries no number.

*Topics:* `packets_without_a_number`.

### 9.13. Line Packet

The two devices of a pipe give each other their lines in a new group state.

*Types:* `LinePacketContent`. *Topics:* `line`.

### 9.14. Evidence Packet

The host passes the evidence of a copied key to the group members.

*Types:* `EvidencePacketContent`. *Topics:* `evidence`.

### 9.15. Display Name Packet

A device tells another its display name, and the host gives a group member the names of the group and
of the member. No other step of the bus waits for a name.

*Types:* `DisplayNamePacketContent`, `NamedParty`. *Topics:* `display_name_packet`.

## 10. Key Derivation

Every key, hash and identifier is made with a label of its own (Section 16.5).

### 10.1. Expand with a Label

The HKDF-Expand-Label of [RFC8446], Section 7.1, with the labels of the bus.

*Types:* `KDFLabel`. *Tables:* `[functions.ExpandWithLabel]`.

### 10.2. Packet Keys

The keys of one direction depend on the secrets that both sides encapsulated and on everything that
names the exchange.

*Types:* `Exchange`, `KeyContext`. *Topics:* `key_schedule`. *Tables:* `[derivations]`.

### 10.3. Binder

The binder shows that a new device knows the secret of its code without sending it.

*Types:* `BinderInput`. *Tables:* `[derivations.binder]`.

### 10.4. References

A reference is a hash with a label, as in [RFC9420], Section 5.2.

*Types:* `RefHashInput`. *Tables:* `[functions.RefHash]`, `[references]`.

## 11. Group Management on the Host

The group owner approves changes on the host. These rules say what the host asks, stores and sends,
and in which order.

### 11.1. Owner Signatures

The device asks for each signature of the group owner and checks it before it uses it.

*Topics:* `owner_signatures`.

### 11.2. Creation of the Group

How the group begins, on the device that will be its first host.

*Topics:* `creation_of_the_group`.

### 11.3. Approval of a Group State

A draft becomes a group state only once what it needs is stored and a group copy is saved elsewhere.

*Topics:* `approval`.

### 11.4. Owner Key Update

How the group owner changes the owner key, in the same order.

*Topics:* `making_an_owner_key_update`.

### 11.5. Group Copy

What the host gives the application at each approval, so that another device can become the host when
this one is lost.

*Types:* `GroupCopy`. *Topics:* `group_copy`.

### 11.6. Change of the Host

How the group owner makes another device the host, and what the former host does.

*Topics:* `change_of_the_host`, `former_host`.

## 12. Transport Requirements

The transport is outside the bus and under the control of the attacker. It delivers a message whole
with its length. Documents that bind the bus to a datagram transport are separate from this one.

*Topics:* `transport`.

## 13. Limits

Every number has a limit, and the limit a reason.

### 13.1. Widths and Their Reasons

What each number of a field means, which values it takes and why its width is enough. The origin of
each named number is in Section 2.4.

Numbers count from 1, and 0 stands for none: a message with such a number 0 is malformed (Section
3.5). Only the epoch, the line index and the sequence number count from 0, and for them 0 never
stands for none.

*Tables:* `[quantities]`.

### 13.2. Numbers That Do Not Wrap

What a device does when a number reaches its largest value; nothing continues past it.

*Topics:* `largest_values`.

### 13.3. Owner Key Updates: Memory and the Build Parameter

How many owner key updates and Groups a device keeps, and how it reads a long list of updates as a
stream.

*Topics:* `kept_owner_key_updates`.

### 13.4. Sizes

[format-schema.json](format-schema.json) gives the least and the greatest size of every type in every
cipher suite. They follow from the types alone; a rule can keep a message below the greatest size.

## 14. Extensibility

The format can be extended in exactly three places, and in no other:

1. **The major specification version.** New message kinds, packet kinds and key exchanges, fields that
   change rights or protection, and any change to a packet come with a new major version. Within a
   major version, a minor version adds fields at the end of a message other than a packet (Section
   3.3).
2. **The cipher suite.** A new suite, including a private-use one (Section 4.10), changes algorithms
   and lengths; it adds no message or field.
3. **The application protocol number.** It names the protocol by which applications read the payload;
   the bus does not interpret it.

*Tables:* `[registries]`.

## 15. Security Considerations

What this section requires of a device is also in the data.

*Topics:* `randomness`, `protection_of_a_device`.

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
  search of the secret; its 256 bits make that search infeasible.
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
  HostLine or a group state update packet up to 1 074 577 395 bytes. A device learns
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
  and 3681 bytes, and up to 78 998 and 4 225 908 bytes with
  `default_kept_owner_key_updates` owner key updates for one of an earlier epoch. Only the device key signs such an announcement, so an attacker can draw a HostLine only by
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
- **Attempts with a short code.** Whoever reaches the host can keep an open short code in use with
  announcements of its own, which count as failed only once a check fails, and in suite 0x0005 can
  end the attempt of another device with a forged ShortCodeDeviceConfirmation, since a signature that
  fails counts as a failed check (Section 8.6). Both are a denial of service and give no guess
  beyond the counted ones: a person types the code again, or takes a bootstrapping code of Section
  8.1.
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
  older than the one it holds or, while it holds none, older than the last one it took from that key
  (Section 7.5): the pipe with the earlier session does not come back. It remembers this only until its own session ends, because the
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

The specification keeps its own registries; there is no IANA registration. The policies of
[RFC8126] are used where they fit; the others are policies of this specification. Appendix A names the
values assigned so far.

*Tables:* `[policies]`.

### 16.1. Message Kinds

*Tables:* `[registries.message_kinds]`.

### 16.2. Packet Kinds

*Tables:* `[registries.packet_kinds]`.

### 16.3. Cipher Suites

*Tables:* `[registries.cipher_suites]`.

### 16.4. Application Protocols

The specification of an application protocol says how an application reads the payload of a transfer.
[Application Protocols](application-protocols.md), [Object Transfer](object-transfer.md) and
[Membership Request](membership-request.md) define the protocols assigned so far.

*Tables:* `[registries.application_protocols]`.

### 16.5. Labels

A label begins with "CPB ", is assigned only by this specification and serves one purpose, so that a
key, a hash or a sealed message made for one purpose is not valid for another ([RFC9420], Section
5.1.2). A signature is bound to its purpose by the kind of its message instead (Section 3.4).

*Tables:* `[labels]`.

### 16.6. Key Exchanges

*Tables:* `[registries.key_exchanges]`.

### 16.7. Specification Versions

A specification version is assigned only by this specification.

*Tables:* `[[specification_versions]]`.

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
- [RFC3552] Rescorla, E. and B. Korver, "Guidelines for Writing RFC Text on Security
  Considerations", BCP 72, RFC 3552, DOI 10.17487/RFC3552, July 2003.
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
- [RFC8200] Deering, S. and R. Hinden, "Internet Protocol, Version 6 (IPv6) Specification", STD 86,
  RFC 8200, DOI 10.17487/RFC8200, July 2017.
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

The values assigned by this version of the specification.

### A.1. Message Kinds

*Tables:* `[types.MessageKind.values]`.

### A.2. Packet Kinds

*Tables:* `[types.PacketKind.values]`.

### A.3. Cipher Suites

*Tables:* `[types.CipherSuite.values]`.

### A.4. Application Protocols

*Tables:* `[types.ApplicationProtocol.values]`.

### A.5. Labels

*Tables:* `[labels]`.

### A.6. Key Exchanges

*Tables:* `[types.Exchange.values]`.

### A.7. Specification Versions

*Tables:* `[[specification_versions]]`.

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
named in the table. In the code of the models of the keys the recovery key is named
`next_owner_key`.

| Model label | Format | Difference |
| --- | --- | --- |
| `'state'` (`ApproveRoot`; lemma `group_state_is_signed_by_a_confirmed_owner_key`) | GroupState (0x01) | signed with the owner key of the epoch, as in the model; the format adds the owner key confirmation, `max_session_lifetime`, `application_data_hash`, `line_count` and `key_root`; the model holds the hash of the name of the group as a leaf of the tree of another form than a line (`<'gname', e, h(gn)>`), the format as `group_name_hash` |
| `'ownerkey'` (`ConfirmOwnerKey`, `TakeOwnerKey`; restriction `OneOwnerKeyInAnEpoch`; lemmas `device_holds_one_owner_key_in_an_epoch`, `owner_key_of_an_epoch_is_the_same_for_all_group_members` and `confirming_key_does_not_mislead_a_holder_of_the_owner_key`; run `owner_key_update_cures_a_stolen_confirming_key`) | OwnerKeyConfirmation (0x22) inside a GroupState (Sections 6.1 and 6.10) | signed once in each epoch with the key that began it, over the group and the owner key; in the model a device takes the confirmation from anybody, apart from a group state, where in the format every group state carries it; state model properties `group_state_is_taken_only_under_a_confirmed_owner_key` and `device_takes_one_owner_key_in_an_epoch` |
| tree leaf `<e, H, D, h(dn)>` (`Approve`) | GroupStateLine, ProvenLine | number and host are in the signed GroupState, not in the leaf; the line adds the permissions; as in the format, the leaf holds the hash of the display name (`display_name_hash`), and a tree holds one line of a key |
| `'closure'` (`ApproveClosure`, `LearnClosure`) | GroupClosure (0x04) | the number is implied by the kind; the signature covers the group, the number and the recovery key, which the closure carries (`closing_key`) and with which it is made, where in the model the group holds the hash of that key; as in the model, a device takes it only in its epoch, after it has passed the epochs it missed by owner key updates it takes from anybody (`PassEpoch`; lemmas `group_closure_is_signed_with_the_next_owner_key`, `group_closure_is_taken_only_in_its_own_group`, `group_member_takes_the_group_closure` and `member_behind_passes_an_epoch_and_takes_the_closure`); the host that took the group closure only brings group members that fell behind and tells one it cannot bring that it cannot (`host_of_a_closed_group_still_answers_a_member_behind`; state model `closing` and `closed_from`, properties `only_the_host_goes_on_after_group_closure` and `host_after_group_closure_only_brings_members_that_fell_behind`); state model property `group_is_closed_only_by_the_group_owner_or_a_stolen_recovery_key`; in the symbolic model the host takes no step at all in the group it closed, not even a session announcement, which Section 6.6 allows so that a group member that fell behind finds it: there a group member of an earlier epoch announces and the host answers, and a group member of the epoch of the closure takes the owner key updates and the closure from anybody (`PassEpoch`, `LearnClosure`) |
| `'update'` (`ApproveUpdate`) | OwnerKeyUpdate (0x05) | as in the format, it names the group it leaves with its epoch and no new epoch, which a device counts from the epoch it leaves (`next_epoch`); signed with the recovery key that the update reveals; as in the model, it names the hash of the owner key after it; state model property `epoch_begins_only_by_the_group_owner_or_a_stolen_recovery_key`; a group member that takes an update on its own passes into the next epoch with the group state it holds (Section 6.5; state model `pass_epoch`, property `no_transfer_until_the_group_state_is_of_the_current_epoch`, run `host_and_group_member_pass_to_the_next_epoch`) |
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
| packet `'data'` (`SendData`, `ReceiveData`) | line (0x09), display_name (0x0B) | a packet of the pair exchange whose content is the sender's line (Section 9.13) or a display name (Section 9.15); no new rule in the model, which sends it any number of times, so the line packet sent once more (Section 9.13) is within it |
| packet `'statepacket'`, body `'cstate'` | certificate (0x03) | no transfer or packet number; in the model the packet also carries the display name of the member it names and the name of the group, which the receiver compares with their hashes (`NameTaken`; lemmas `display_name_is_given_by_the_group_owner` and `display_name_is_the_same_for_all_group_members`), and one fresh secret for the other display names (`display_names_from_the_host_are_hidden_from_the_network`); the format carries the name of the group and the receiver's own display name in the group state update packet (Section 9.7), and the display name of another device in a display name packet of that device (Section 9.15), each compared with its hash |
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
| `take_announce_again` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only the announcement of the session the device holds already: it sends the answer it keeps again (R-105) |
| `adv_answer` | none | a step of the adversary, which sends an answer of a captured device |
| `take_answer` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `addressed_session_announcement` | only the announcement that answers the device's own and completes the keys of the pipe |
| `open_first_packet` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `setup`, `data` | only the first packet of a pipe that opens, after which the device erases the answer it keeps |
| `see_line` | Group member without a group state certificate, Group member: `line` | only a line of a device to which no permission links this one: the pipe with it ends |
| `drop_announcement` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only an announcement the device discards |
| `drop_answer` | Group member without a group state certificate, Group member, Host without a group state certificate, Host: `addressed_session_announcement` | only an answer the device discards |
| `answer` | Group member without a group state certificate, Group member, Host: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only the case in which the device sends back the announcement it holds |
| `take_own` | Bootstrapped, Group member without a group state certificate, Group member, Host, Host after the group closure: `session_announcement`, `addressed_session_announcement`, `announcement_with_line` | only an announcement signed with the device's own key above its boot count |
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

A CPB logical device is a state machine: in every state, each input has one outcome, which says what
the device does and which state follows ([GOALS], goal 6). An outcome adds no rule to the topics that
it names; where they differ, the topic is right.

### C.1. States

What the device holds in each state, and what brings it there.

*Tables:* `[states]`.

### C.2. Inputs

The messages, packets, events and commands that reach a device. A command is named as [API] names it.

*Tables:* `[inputs]`.

### C.3. Transitions

Each pair of a state and an input is in exactly one outcome. Several outcomes share the sequences and
the cases that stand in tables of their own.

*Tables:* `[[outcomes]]`, `[actions]`, `[reactions]`.
