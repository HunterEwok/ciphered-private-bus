<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Ciphered Private Bus (CPB): Protocol Requirements Specification

- **Status:** Draft, baseline for gate G0 (Section 14.3). Not frozen: the format may still change
  until the first release (R-FMT-15).
- **Date:** 2026-11-28
- **Author:** HunterEwok
- **Companion documents:** [Appendix B, Wire Format](appendix-b-wire-format.md);
  [Appendix C, CDDL Schema and Size Analysis](appendix-c-cddl.md); [Glossary](glossary.md).

## Abstract

Ciphered Private Bus (CPB) is an open, transport-independent message bus for the devices of a single
owner. It provides end-to-end encryption, untrusted relays, and operation on any operating system and
hardware class down to microcontrollers. This document states the numbered requirements of the
protocol. Each requirement names the security property it serves and the method by which it is
verified.

## Status of This Document

This is a working draft of the CPB requirements. Closing gate G0 records this text, Appendix B, and
Appendix C as the reference baseline. It does not freeze the wire format: the formal models (gate G1)
and the test vectors (gate G2) exist precisely to find errors in it. The format is frozen when version 1
is released (R-FMT-15).

## Table of Contents

1. [Introduction](#1-introduction)
2. [Participants and Terminology](#2-participants-and-terminology)
3. [Threat Model, Security Properties, and Non-Guarantees](#3-threat-model-security-properties-and-non-guarantees)
4. [Architecture](#4-architecture)
5. [Wire Format](#5-wire-format)
6. [Membership](#6-membership)
7. [Device Enrollment](#7-device-enrollment)
8. [Keys and Cryptography](#8-keys-and-cryptography)
9. [Channels and Publications](#9-channels-and-publications)
10. [Calls and Streams](#10-calls-and-streams)
11. [Relays](#11-relays)
12. [Core State Machine, Interfaces, and Errors](#12-core-state-machine-interfaces-and-errors)
13. [Limits and Parameters](#13-limits-and-parameters)
14. [Verification, Acceptance, and Work Plan](#14-verification-acceptance-and-work-plan)
15. [Security Considerations](#15-security-considerations)
16. [References](#16-references)

Appendix A. [Design Decisions and Open Items](#appendix-a-design-decisions-and-open-items)

## 1. Introduction

CPB connects the devices of one owner so that an application can carry state, an event, a remote call,
or a stream from one device to another without trusting the network or any server in between.

Vendor ecosystems offer such connectivity, but only inside the ecosystem and only through the vendor's
servers. CPB provides the same across any operating system and any hardware. The bus knows nothing
about applications. No requirement in this document exists for the benefit of a particular
application.

### 1.1. Scope

This specification covers:

- the wire format and the rules for parsing it;
- membership: who belongs to a bus, how a device is enrolled and revoked, and how the root of trust is
  replaced;
- the capabilities of Section 1.5: a group of devices, channels, calls, streams, and relays;
- the core as a pure state machine, with two interfaces to it: the library interface and the local
  interface for applications;
- a conformance suite sufficient to build a second, independent implementation.

### 1.2. Non-Goals

| Non-goal | Rationale |
| --- | --- |
| Transport | The core consumes and produces frames. TCP, TLS, BLE, UART, wake-up, and nearby discovery are attached from outside as adapters. |
| Payload semantics | Clipboard, file transfer, home automation, or an AI bridge are profiles on top of the bus, specified in their own documents. |
| Federation between buses of different owners | Not in version 1. The bus identifier is part of every signed object, but permits and key grants name a device without a bus. Federation therefore requires new message kinds and extension fields (R-FMT-14); it does not arise by itself. |
| Metadata privacy against one's own relay | A relay sees who sends to whom and how much. Nobody sees content. |
| Anonymity of the owner against the network | The bus is not a replacement for Tor or a VPN. |
| Protection against a compromised root | Whoever holds the root key controls the bus until it is recovered with the recovery key. |

### 1.3. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here. A deviation from a SHOULD is documented by the implementation.

Every requirement has an identifier of the form `R-AREA-N`, the security property of Section 3 that it
serves, and the verification method of Section 14. A requirement that follows from the statements
of Section 1.4 names them. Requirements are written as:

> **R-AREA-N.** Requirement text.
> *Serves:* property. *Verified by:* method.
> *Follows from:* identifiers of Section 1.4.

Every series of identifiers is numbered from 1 without gaps, and a script checks it (Section 14.3).
The letter of an identifier says what the statement is; Section 2 lists the letters.

### 1.4. Hypotheses, Axioms, and Constraints

The bus is built on the statements below. A requirement that follows from them names them in a
third line, *Follows from:*. Such a requirement is not changed on its own: to change it, the
statement is changed. The choices that these statements leave open are the set of capabilities (Section 1.5) and the
formats and algorithms; each such choice is recorded with its origin in Section 13 or in Appendix A.
A requirement on the project rather than on the protocol (how the bus is built, verified, and
reports errors) carries the line *Origin:* project requirement instead. Every requirement has one of
the two lines, and a script checks it (Section 14.3).

The statements are of three kinds, from the top down. A hypothesis says what the bus takes as given.
An axiom says how the bus behaves; a model states the axioms and checks that they are consistent,
that none follows from the others, and that the statements derived from them hold (`models/axioms`).
A constraint says how the bus and this text are built; the scripts of Section 14.3 and the schema
check the constraints.

**Hypotheses.**

| ID | Name | Statement |
| --- | --- | --- |
| H1 | Host assumptions | The core relies on the host alone. The host provides: atomic storage without rollback and with irreversible erasure, a source of randomness, time events, the operations on the device, presence, and root keys, and delivery of a frame whole or not at all. The private parts of these keys are not available to the core. The host obtains the person's confirmation for a signature. |

**Axioms.**

| ID | Name | Statement |
| --- | --- | --- |
| A1 | Authority | A bus has one Root, placed on one device. Only the Root determines who is a member. The Root is replaced only by the recovery key. |
| A2 | Generation | Every object signed by a member is bound to a root generation. Objects of past generations are invalid. Numbers strictly increase. An action is executed at most once. |
| A3 | Direction of dependencies | The order of dependencies is: Root, checkpoint, passport, channel key, message. An object is verified only against objects above it. |
| A4 | Intermediary | A relay and a transport cannot read, forge, or authorize the objects they carry. A relay stores only objects whose author signature it has verified. An observer outside the bus obtains only the volume and the timing of traffic. |
| A5 | Confidentiality | Content is available only to the readers the sender named. The property holds against an adversary that records traffic and later obtains a quantum computer. |
| A6 | Authenticity | A recipient determines unambiguously which device created a message. One signed object opens to the same content for every reader of it. A reply is bound to its call. |
| A7 | Convergence | Nodes that processed the same set of records reach the same state whatever the order of processing. A proof of a contradiction propagates to all nodes. |
| A8 | Contradiction | Two nodes that meet compare their Root records, and different records under one number halt the bus. A node that receives two different objects of one author under one number stops the author and everything that depends on it. A stop is lifted only by a record of the one above the author, and for the recovery key by its own record of a higher generation. |
| A9 | Damage limit | A compromised member acts only within its rights and its quota and discloses only the data it holds. Sealing keys are replaced periodically. Every replaced key is destroyed. |
| A10 | No dead ends | From every reachable state of an honest node every permitted operation can be completed by some sequence of input events. No order of arrival leads to a permanent refusal. The one exception is a stop by a contradiction (A8). |

**Constraints.**

| ID | Name | Statement |
| --- | --- | --- |
| C1 | Determinism | The core is a deterministic state machine. The sets of input events, output effects, and interface operations are closed. For every pair (state, event) exactly one reaction is defined. |
| C2 | Safety by construction | Every sequence of operations the bus permits preserves all its security properties. The only external source of trust is the owner's decisions on who is a member and with which rights. |
| C3 | Boundary | The bus contains only mechanisms that the core or the node at the other end of a link enforces, that do not depend on the purpose of the group of devices, and that every group needs. |
| C4 | Once | Every job is done by one mechanism. Every fact is defined in one place. |
| C5 | Boundedness | Every size is bounded by the format. The core works within the memory it was given. Every constant has a stated origin. Every message has exactly one byte representation. |
| C6 | Upgradability | The signature algorithms of the Root and of devices and the protocol version are replaced without creating a new bus. |
| C7 | Compatibility | A node treats as valid every object the format allows. A node that has no room for an object does not accept it and does not treat it as invalid. |

### 1.5. Capabilities

The statements of Section 1.4 say what every capability must be like. The set of capabilities is a choice, measured
against established device buses (Section 4.1). Version 1 has five.

| Capability | What it does |
| --- | --- |
| Group | Create a bus. Introduce a device and a bus to each other by a secret carried outside the bus in either direction. Admit the device when the owner confirms it on the root device. Revoke a device and change its rights. Enumerate the members. Change the Root. |
| Channel | Publications with a retention depth of 0, 1, or N. The source decides who reads. |
| Call | A command with a reply, executed at most once, by a right in the target's passport. An action of the confirmation class requires the user-presence key or, on the root device, the root key. |
| Stream | A sequence of chunks under a key set by the message that opens it. Three uses: with a call, between two devices in both directions; with a publication, live, from the source to all readers; with a publication, stored, fetched by the readers. |
| Relay | A role of a member: it stores and forwards what it cannot read. |

## 2. Participants and Terminology

A bus has exactly three kinds of authority keys and one kind of device.

| Term | Definition | Keys |
| --- | --- | --- |
| Owner | The person or organization acting as the single authority over a bus. | Holds no key itself; acts through the Root. |
| Bus | The set of devices admitted by one Root. Has a bus identifier. | The identifier is derived from the first root key, the recovery key, and the first root device. |
| Root | The only authority that admits and revokes devices and grants rights. | The root key. The bus does not know where it is kept: the core asks the host for a signature. |
| Recovery key | The only authority that replaces the Root. Kept offline. | One key with a post-quantum signature (SLH-DSA), the same for the whole life of the bus: it is part of the bus identifier (R-FMT-9). Its security rests on SHA-256 alone, as every identifier and derivation of the bus does. |
| Node | Any device of the bus: phone, computer, server, microcontroller. The root device is the one node that additionally holds the root key; it does not change within a root generation (R-MEM-17). | Device key, optional user-presence key, rotating sealing key. |
| Relay | A role of a node: stores and forwards what it cannot read. | A relay is a member whose valid passport carries the relay right (R-REL-1). A party that only carries frames between two nodes is transport and has no role in the bus (R-ARC-7). |
| Application | A program that uses the bus. The bus knows nothing about the application; one application is one bus. | None. |
| Host | The program in which the core is embedded. Provides the transport, storage, randomness, and time events. | Keeps the device, user-presence, and root keys and signs with them at the core's request (R-ARC-9). |

Further terms:

- **Slot.** The place of one admitted device in the membership table of a root generation. Its entry
  says whether the device is a member, with which rights, and which passport is its own.
- **Passport.** The record of an admitted device: its keys and the permits granted to it. It is not
  signed: the entry of its slot names it by its hash. (With that entry, the equivalent of a
  membership certificate.)
- **Checkpoint.** A Root-signed record of the membership table: its slot count, its root hash, and
  the one change that led to it. Every node holds the whole table of its checkpoint.
- **Page.** The entries of a fixed number of slots in a row. The table root names a page by its
  hash.
- **Root change record.** A record signed by the recovery key that designates a new root key.
- **Channel.** A numbered place to which a node publishes data. A channel is addressed by its source
  device and channel number.
- **Publication.** One signed and encrypted message in a channel. It is readable by the devices to which
  the source has granted the channel key.
- **Call.** A request for another node to perform an action, with a reply.
- **Stream.** A sequence of chunks under keys set by the message that opens it. A call stream runs
  between the two nodes of a call in both directions. A channel stream runs one way from a source to
  the readers of one of its channels and is opened by a publication; it is either live or stored
  (Section 10).
- **Message and chunk.** A frame carries either a message (a publication, a call, a reply, or a
  control-plane object) or a chunk of a stream. A link is with streams or without streams (R-REL-12).
- **Introduction key.** A one-time signing key that is carried outside the bus between a device and a
  bus: in a pairing code from the device to a member, in an invitation from the root device to the
  device (Section 7).
- **Halt.** A state in which a node stops executing calls and accepting membership changes because it
  has observed two conflicting histories (a fork).

The full list of terms and their code identifiers is in the [Glossary](glossary.md).

The statements of this specification carry identifiers. The letter says what a statement is, and the
order of the table is the order of derivation: each kind rests on the kinds above it.

| Letter | Kind | What it states | Defined in |
| --- | --- | --- | --- |
| H | Hypothesis | What the bus takes as given | Section 1.4 |
| A | Axiom | How the bus behaves | Section 1.4 |
| C | Constraint | How the bus and this text are built | Section 1.4 |
| P | Property | A security property the bus has | Section 3.2 |
| N | Non-guarantee | What the bus does not guarantee | Section 3.3 |
| D | Decision | A design decision with the alternative it rejects | Appendix A |
| R-AREA | Requirement | What an implementation does | Sections 4 to 14 |
| G | Gate | A point at which the work is accepted | Section 14 |
| V | Verification level | A method of verification | Section 14.1 |

The letters E (error), T (test vector), M (model), and X (extension) are reserved for series that
later gates introduce. Messages, states, events, capabilities, and result codes are named, not
numbered.

## 3. Threat Model, Security Properties, and Non-Guarantees

### 3.1. Adversary

The adversary controls the entire network and every relay: it can read, delay, reorder, replay, modify,
and drop any frame. It can compromise any number of nodes and obtain everything stored on them. It
records traffic today and may obtain a cryptographically relevant quantum computer later. It cannot
obtain the private root key and does not hold the recovery key. How the host protects the root key is
outside the bus; what follows when this assumption fails is stated in N4.

### 3.2. Security Properties

| ID | Property | Statement |
| --- | --- | --- |
| P1 | Confidentiality | The content of a publication, call, reply, or stream is learned only by the readers named by the sender. This holds also against an adversary that records traffic and later obtains a quantum computer (harvest now, decrypt later). |
| P2 | Source authenticity | A recipient knows which device created a message. A reader of a publication or of a channel stream cannot present its own content to another reader as the source's content. |
| P3 | Content agreement | All readers of one publication decrypt the same content or all reject it. |
| P4 | Membership | A node accepts anything only from a device holding a passport of the current Root that is valid under that node's checkpoint. The exceptions give no rights: the objects that verify by themselves (records of the Root and of the recovery key, sealing key claims, proofs of a contradiction) and the messages of an introduction. |
| P5 | Revocation | From the moment a node learns a checkpoint without device X, it accepts nothing from X and seals nothing to it. |
| P6 | No rollback | The pair (root generation, checkpoint number) on a node never decreases, including across reboots. A revoked device does not come back through an old record. |
| P7 | Convergence | Two nodes that processed the same set of records in any order are in the same membership state. A record a node drops because it is not yet valid for it, such as a checkpoint of a root generation the node has not reached, is not processed; it reaches the node again through the exchange of control-plane objects when the generations differ (R-MEM-6, R-REL-1). There is one exception: one node saw two conflicting records and halted, while the other received them already outdated, one per link, and did not notice the conflict. The halt then reaches the second node through the proof that the first node sends on every link (R-MEM-10). |
| P8 | Single history | Two connected nodes hold the same Root records under one number, or they halt. A node that receives two different objects of one device under one number stops that device and everything that rests on it; this detects a copied device key or a storage that rolled back, when the objects of the two copies reach one node, and it is not an agreement between readers on what a source said. A device is ignored until the Root revokes it and admits it anew. A contradiction of the Root halts the node until a root change. A contradiction of the recovery key halts the bus until a root change of a higher generation. |
| P9 | Root change | The root key changes only through a record signed by the recovery key. After the change nothing of the previous generation has any force. |
| P10 | Call integrity | An action is executed at most once, and only if the call is signed by a permitted key over a fresh nonce issued by the target. An action of the confirmation class requires the user-presence key or the root key. |
| P11 | Reply and stream binding | A reply and a call stream belong to exactly the call that created them. The reply and the direction from the target originate from its target, and the direction from the commander from its commander. |
| P12 | Channel freshness | A node never replaces a channel value with an older one, including across reboots. |
| P13 | Forward secrecy | After the sealing key is rotated and the old one erased, a compromise of the node does not disclose the envelopes sealed to the erased key: call commands and those channel keys the node has already erased. Channel publications are protected by channel key rotation: a compromised reader discloses publications only under the channel keys it still holds (R-CH-5, R-CH-7). A channel key is replaced when the readers change or when the application asks, not by time. |
| P14 | Damage containment | A single compromised node cannot impersonate another device, cannot halt the bus, and cannot evict other devices' data from a relay beyond its own quota. |
| P15 | Untrusted relay | A relay cannot read, forge, or modify content. It learns only what N5 lists. |
| P16 | Instance isolation | Bus instances in one process share no state. The private device, user-presence, and root keys never leave the host, and the sealing and channel keys never leave the core. The only secrets an application receives are those made to be carried outside the bus (R-CORE-2). |
| P17 | Parser robustness | On any input bytes the core does not crash and does not exceed its memory budget. An accepted message has exactly one byte representation. |

### 3.3. Non-Guarantees

The bus does not guarantee what the list below names. Each item is accepted as part of this
specification.

| ID | Non-guarantee |
| --- | --- |
| N1 | A node that the adversary has cut off from everyone who knows a newer checkpoint operates under the old one. A revocation arrives with the first message from any honest device that knows of it. |
| N2 | While a node is in a root generation of the classical signature suite, an adversary with a working quantum computer forges every signature of the Root and of the devices of that generation, and no property that rests on a signature holds for that node: the adversary admits and revokes devices, issues calls, stops devices, halts the bus, and is granted the keys in use, so it reads what is sent from then on and what is still retained under those keys. Calls and replies already delivered and publications under channel keys replaced before stay confidential (P1), and the recovery key keeps its authority. This ends for a node when it accepts a root change record that moves the bus to the post-quantum suite (R-KEY-10). |
| N3 | The network and relays can deny service. The bus guarantees safety, not delivery. |
| N4 | A compromised root key gives full control over the bus until the Root is changed. A node halts when the checkpoints of the thief and of the Root that reach it overlap or are linked (R-MEM-8), and the root device stops itself when a checkpoint of the thief above its own reaches it (R-MEM-20). A node that received a checkpoint of the thief and then missed one or more checkpoints of the Root above it may accept the next one without halting, if the thief changed only the invitations, or changed a slot that the Root changed afterwards: once, if the thief kept the version of the slot, twice, if it raised it. Until then the node acted under the table of the thief. Whether a node notices the thief may depend on the order in which the checkpoints reach it. A revocation by the thief, and a slot count of the thief above that of the Root, are always noticed. |
| N5 | A relay sees: the bus identifier, the source device, the opaque channel label, the devices to which a channel key was granted, which device calls which, the retention depth, the padding bucket, publication numbers, key generations and floors, the stream key and the chunk count of a stream, the hash of the key that signed a call and so its class, call identifiers and refusal codes, the exact sizes of calls and chunks, which devices are linked to it, the arrival time, and the control-plane objects: passports (keys, rights, permits), checkpoints, sealing key claims, key requests, and who submitted a join request. The device name is not in the passport: it travels in the sealed join request. A carrier outside the bus sees only volume and timing, and whatever the transport itself reveals, such as network addresses (R-ARC-7). |
| N6 | A call is executed at most once, but a commander that received no reply does not know whether it was executed. |
| N7 | A reader that receives a channel for the first time or anew, and only through a relay, may receive a state of the channel that is not the newest: a relay can serve an older grant of the same key with the publications of that time. Nothing below the floor of the grant is accepted (R-CH-9), and the source's answer to the reader's key request (R-CH-16) provides freshness immediately. |
| N8 | The bus does not know which physical device a key belongs to. The owner names a device to the root device by the fingerprint of its key; the bus admits that key and no other. |
| N9 | The recovery key can name any key as the Root of a new generation, including a key that was the Root before. A node knows only the current root key and does not compare (R-MEM-11). |
| N10 | An introduction is a bearer secret until the owner confirms. Whoever holds a copy of an invitation can ask to be admitted in place of the device it was meant for; the bus cannot tell a copy from the original. The root device shows the owner every request before anything is signed. Whoever reads a pairing code before the intended member can take the device into a bus of its own; that admits nobody to the owner's bus, and the device reports to its application the identifier of the bus it joined. |
| N11 | A valid member can send, and repeat what others sent, as fast as its links allow. What it can occupy is bounded: at a relay by its quota (R-REL-4), at a reader by the channels that reader subscribed to (R-CH-17), at a target by one nonce slot (R-CALL-7), at a source by one grant for each key request it is shown (R-CH-16). The bus does not limit its rate; the remedy is revocation. |
| N12 | Rights have no expiry. The bus has no clock (R-ARC-10), so a right holds until the Root revokes the device or changes its entry. An application that wants a right to end at a certain time revokes it at that time. |
| N13 | A node keeps the highest accepted chunk number of a live channel stream only while it holds the stream (R-STR-9). A reader that takes the stream anew, after it closed the stream or after a start, can be given authentic chunks of that stream that it was given before, in increasing order of their numbers. This is possible only while the reader retains the opening publication; after a start that lost the store, it accepts that publication again only while its number is at or above the floor (R-CH-9). The bus has no clock (R-ARC-10) and does not bound the age of a chunk. |

## 4. Architecture

The CPB standard consists of three contracts and a conformance suite, not of one code base.

| Contract | What it fixes | Who needs it |
| --- | --- | --- |
| Wire format | The bytes on the wire and the rules for accepting them; test vectors. | Every implementation. |
| Core state machine | Input events, output effects, and the state between them. | Whoever embeds the core. |
| Local interface | The operations an application requests from the bus. | Application authors. |

> **R-ARC-1.** The core MUST be a pure state machine: `(state, event) -> (state, effects)`. It MUST NOT
> read the clock, open connections, access storage, or allocate memory on its own.
> *Serves:* P7, P17. *Verified by:* model, code review, bare-metal build.
> *Follows from:* C1, C5.

> **R-ARC-2.** The core MUST NOT know any application. A payload is bytes whose format is unknown to the
> core.
> *Serves:* scope. *Verified by:* code review.
> *Follows from:* C3.

> **R-ARC-3.** The core MUST run as several independent instances in one process. There MUST be no
> global variables, fixed paths, or shared resources.
> *Serves:* P16. *Verified by:* test with 100 instances in one process.
> *Follows from:* C1, C2.

> **R-ARC-4.** The core is a library that the application embeds. One application is one bus. A service
> that serves several programs is built as an ordinary application on top of the library and is outside
> this standard.
> *Serves:* scope. *Verified by:* code review.
> *Follows from:* C3, C4.

> **R-ARC-5.** No property of Section 3.2 may depend on transport security. The transport is assumed
> to be fully controlled by the adversary.
> *Serves:* P1–P17. *Verified by:* Tamarin; model with an on-path adversary.
> *Follows from:* C2.

> **R-ARC-6.** The transport MUST deliver a frame whole or not at all. Ordering and reliability are
> not required by the core, with one exception: a call stream with an ordered direction (R-STR-3)
> requires ordered, reliable delivery from the link it uses.
> *Serves:* delivery. *Verified by:* simulator with reordering and loss.
> *Follows from:* H1.

> **R-ARC-7.** The bus encrypts every link itself. A link starts with a one-time key exchange, and the
> link keys, one for each direction, are derived from its result and a value that both sides know: the
> bus identifier, or, on the link where a joiner presents a pairing code, a value derived from the
> code. No message names which of the two is used: a frame authenticates under one of them or is
> dropped. The messages that set a link up are sent again on the "reset nonces" event until the link
> is set up, so loss and reordering never leave a link hanging. Every frame after the exchange, the
> hello included, is encrypted and authenticated under the link key of its direction, with an explicit
> frame counter as the nonce, so loss and reordering by the transport do not break the link. The hello
> signatures cover the key exchange (R-REL-1), so a party in the middle that knows the bus identifier
> is detected before anything but control-plane objects has crossed the link; such a party does read
> the hello, and so learns which device identifier answers at which address (N5). A carrier that does
> not know the bus identifier learns nothing but volume and timing; it has no objects, no rights, and
> no storage in the bus. The bus identifier is known to every device that was ever a member; against
> such a party the link hides only what it could not ask for anyway (R-MEM-7). A frame is not
> protected against repetition on the link: every object carries its own protection, as on any
> transport. The formats are in Appendix B, Section B.4.
> *Serves:* P15, N5. *Verified by:* Tamarin, vectors.
> *Follows from:* A4, A10, C2.

> **R-ARC-8.** The host MUST provide storage with three properties. Atomic: the records that one event
> persists are replaced together, so after a power loss either all previous versions or all new
> versions remain, and a corrupted record is detected and never presented as valid. No rollback: the
> storage never returns to the core a version older than the last acknowledged one. Erasure: an erased
> record cannot be recovered from the storage. This is the assumption the bus makes about the host: a
> device whose storage breaks it loses P1, P5, P6, P8, P12, and P13 for what that device signs, seals,
> and holds, and other devices are affected only through what that device signs: a root device whose
> storage rolls back signs two records under one number, which halts the bus (R-MEM-8), and a source
> whose storage rolls back loses a rotation mark (R-CH-5). The host also provides a second store, the
> retained store, for what a node retains: publications, the chunks of stored streams, and what a
> relay holds for others (R-CH-11). The host MAY lose anything in this store at any time, a reboot
> included, and need not make it atomic: the core verifies every object it takes back from it, and
> losing a retained object is no different from never having received it. A host on a small device can
> keep this store in memory. What survives a reboot is listed in R-CORE-5.
> *Serves:* P1, P6, P12, P13. *Verified by:* simulator with power loss.
> *Follows from:* H1.

> **R-ARC-9.** The host MUST provide a cryptographically secure random number generator and three
> operations on the device, presence, and root keys: generate, export the public key, sign. The core
> never sees the private parts of these keys. An operation on these keys is an effect whose result
> arrives as an event (R-CORE-1, R-CORE-2), because it may need hardware or the person; nothing else
> reaches these keys. Sealing keys, channel keys, introduction keys, link keys, the signing keys of
> channel streams, and all key derivations are computed and stored by the core itself, with the
> primitives of the cryptography table that the host passes at start (R-API-1). An ECDSA signature
> made by the core is deterministic [RFC6979]; an ML-DSA signature made by the core is hedged with
> random bytes of the host [FIPS204].
> *Serves:* P1, P10. *Verified by:* code review, vectors.
> *Follows from:* H1.

> **R-ARC-10.** Time enters the core only as host events (R-CORE-3). No property relies on wall-clock
> time.
> *Serves:* P10. *Verified by:* time-free model.
> *Follows from:* H1, C1.

> **R-ARC-11.** Wake-up of a sleeping device and nearby discovery are host adapters. The core knows of
> them only through the events "link up" and "link down". Carrying a pairing code or an invitation to
> the core is also the host's part; the exchanges that use them run in the core (Section 7).
> *Serves:* scope. *Verified by:* code review.
> *Follows from:* C3.

Layers from bottom to top: transport and adapters (outside the standard), wire format, membership,
communication (channels, calls, streams), local interface, application profiles (outside the standard).

Bus objects belong to two planes. The **control plane** consists of objects that every participant
and every relay verifies without a channel key: passport, checkpoint, root change record, sealing
key claim, join request, key request, and the proofs of a contradiction (R-MEM-10, R-MEM-19). They
are open, except the body of a join request, which is sealed to the Root inside its signed envelope.
A relay distinguishes them by object kind, and no "publish" right is needed for them. The **data
plane** consists of encrypted channels, calls, and streams. A control-plane object never travels as
a channel publication.

### 4.1. Selection Principles and Comparison with Established Systems

A mechanism enters the bus core only if it passes the principles below. Every decision to remove or
keep a mechanism cites a principle, not an opinion.

| Principle | Source | What it decided in this specification |
| --- | --- | --- |
| End-to-end argument: a lower layer does only what cannot be done correctly at the endpoints | Saltzer, Reed, Clark, "End-to-End Arguments in System Design", 1984 [SALTZER-E2E] | The core does not know the data format; the format tag was removed. The "secret" class was removed: the source decides who reads a channel. Frame padding on the link is left to the transport. The "link silent" event was removed: link liveness is the transport's knowledge. |
| Economy of mechanism: one simple mechanism per job | Saltzer, Schroeder, "The Protection of Information in Computer Systems", 1975 [SALTZER-PROT] | A channel key instead of a wrap per reader. One frame limit for every node of a signature suite. One tool for the cryptographic lemmas. Device wake-up is not part of the relay requirements. |
| Least common mechanism: as little shared between users as possible | Ibid. | No shared service for several applications and no application identifier. One application is one bus. |
| Least privilege and fail-safe defaults | Ibid. | Passport rights are kept, including the read right: a device without it receives no channel keys, whatever the source decides. A new device without permits cannot invoke any action. |
| Separation of privilege: a critical action requires two independent keys | Ibid. | The user-presence key and confirmation-class actions are kept. A root change requires the recovery key, which is kept apart from the root key. |
| Complete mediation: every access is checked | Ibid. | Every message is checked against the recipient's current checkpoint; no decisions are cached. |
| Open design: security does not depend on secrecy of the design | Ibid. | Format, models, and conformance suite are public. |
| Narrow waist: the smaller the common layer, the more systems can build on it | Beck, "On the Hourglass Model", 2019 [BECK] | A small, stable core; applications are described by profiles outside it. |
| Application-level framing: each transmission unit is processed independently of its neighbours | Clark, Tennenhouse, "Architectural Considerations for a New Generation of Protocols", 1990 [CLARK] | A publication and a stream chunk are decrypted independently. The lossy stream mode rests on this. |

The set of transfer patterns was compared with established device buses and real-time middleware. A
pattern found in none of them does not enter the core. A pattern found in them and needed by devices
MUST be in the core.

| Transfer pattern | USB | IEEE 1394 | DDS | D-Bus | CPB |
| --- | --- | --- | --- | --- | --- |
| Command with response | control | asynchronous | request/reply | method call | call |
| Short event | interrupt | asynchronous | topic, no history | signal | channel, depth 0 |
| Current state | none | none | topic, keep last | property | channel, depth 1 |
| History of last N | none | none | topic history depth | none | channel, depth N |
| Bulk, reliable | bulk | asynchronous | none | file descriptor passing | stored stream, ordered stream |
| Live stream, loss tolerated | isochronous | isochronous | best-effort topic | none | lossy stream; channel stream for many readers |
| Device description | descriptors | Configuration ROM | participant and topic discovery | introspection | passport: keys, rights, permits; a name is application data |

## 5. Wire Format

All bus structures are encoded with one strict CBOR profile in which every value has exactly one byte
representation.

> **R-FMT-1.** The CBOR profile [RFC8949] admits five types: unsigned integer up to 2^53 - 1, byte
> string, UTF-8 text string, array, and map with integer keys 0..65535 in strictly ascending order.
> Everything else MUST be rejected.
> *Serves:* P17. *Verified by:* vectors, fuzzing.
> *Follows from:* C5.

> **R-FMT-2.** Lengths and integers MUST use the shortest form. Indefinite lengths MUST NOT be used. A
> field holding its default value MUST be omitted, and an explicit encoding of it MUST be rejected. A
> default value exists only for a field for which the schema of Appendix C [RFC8610] names one;
> version 1 names none.
> *Serves:* P17. *Verified by:* vectors, one per violation.
> *Follows from:* C5.

> **R-FMT-3.** For every accepted byte string `b`, `encode(decode(b)) = b` MUST hold.
> *Serves:* P17. *Verified by:* Kani, fuzzing, a second decoder.
> *Follows from:* C5.

> **R-FMT-4.** Nesting depth MUST NOT exceed 4, and a container MUST NOT hold more than 128 items. A
> signed object inside another object is carried as a byte string and decoded on its own; its depth
> count starts afresh, and such embedding is allowed at most two levels deep. Decoding is non-recursive
> and does not allocate. Appendix B MUST show the deepest object and the longest list of the format.
> *Serves:* P17. *Verified by:* Kani, fuzzing.
> *Follows from:* C5.

> **R-FMT-5.** Bit sets (rights, actions) MUST be encoded as byte strings of a fixed length, not as
> integers. Bit i of a set is bit i mod 8 of byte i div 8, counted from the least significant bit. A
> bit the format does not define MUST be zero, and an object in which it is not MUST be rejected.
> *Serves:* P17. *Verified by:* vectors.
> *Follows from:* C5.

> **R-FMT-6.** A signed object is an envelope `[body, sig]`. The signature is computed over `label ||
> 0x00 || body`. The labels of different object kinds are distinct, and none is a prefix of another.
> Passport, checkpoint, and root change record are records with a head: the envelope is `[head, rest,
> sig]`; the root change record is signed by the recovery key. The head holds the bus, the root
> generation, and the number of the record; the generation of a root change record is its number. The
> signature of a record is computed over the label, the hash of the head, and the hash of the rest, as
> for a publication. Two conflicting records with the same number are then proven by one short message
> (R-MEM-10); this is how equivocation evidence works in Certificate Transparency [RFC6962].
> *Serves:* P2, P4. *Verified by:* Tamarin, vectors.
> *Follows from:* A1, A6, A8, C4.

> **R-FMT-7.** The identifier of a signed object is SHA-256 of `body`. The signature is not part of
> the identifier. For an object in two parts, a record with a head or an object with a header and a
> sealed part, it is SHA-256 of the two hashes that the signature covers. The identifier of a passport
> and of a page of the table, which are not signed, is SHA-256 of its bytes.
> *Serves:* P8. *Verified by:* model, vectors.
> *Follows from:* A8.

> **R-FMT-8.** An ECDSA P-256 signature MUST be accepted only in the 64-byte form `r || s` with low `s`.
> An ML-DSA-65 signature is the 3309 bytes of [FIPS204]: it is made by `ML-DSA.Sign` and verified by
> `ML-DSA.Verify` with the empty context string, over the same labelled bytes that an ECDSA signature
> covers (Appendix B, Section B.1).
> *Serves:* P17. *Verified by:* vectors.
> *Follows from:* A6, C5.

> **R-FMT-9.** The bus identifier is SHA-256 of `"cpb bus v1" || 0x00 || first root key || recovery
> key || first root device`, 32 bytes. The device identifier is SHA-256 of the device key, 32 bytes.
> Keys in both formulas are taken in encoded form, including the algorithm identifier (Appendix B,
> Section B.1). The first root device is the device identifier of the root device of generation 1. The
> generation of the first Root is 1.
> *Serves:* P4, P9. *Verified by:* vectors, Tamarin.
> *Follows from:* A1.

> **R-FMT-10.** Every signed and every sealed object MUST contain the bus identifier. An object of
> another bus MUST be rejected before signature verification. There is one exception: a chunk carries
> no bus identifier. The keys of a call stream are derived from the call in which the bus is named,
> and the keys of a channel stream travel in the opening publication in which the bus is named, the
> public stream key in its header and the stream secret in its content (R-STR-8), so a chunk of
> another bus neither verifies nor decrypts.
> *Serves:* P4. *Verified by:* model, test.
> *Follows from:* A6, C2.

> **R-FMT-11.** Every key is encoded as a pair `[algorithm, bytes]`. Algorithm identifiers: 1 ECDSA
> P-256, 2 X-Wing, 3 SLH-DSA-SHA2-128s, 4 ML-DSA-65. Identifiers 5..15 are reserved for further
> signature algorithms, 5 for ML-DSA-87. An unknown identifier MUST be rejected, with one exception: the new root key
> in a root change record may carry an identifier 5..15 with 1..4096 key bytes (R-KEY-10).
> *Serves:* N2. *Verified by:* vectors.
> *Follows from:* C6.

> **R-FMT-12.** A frame is a 2-byte big-endian length followed by a body. The
> body is either a message, a map with the kind field `t`, or a chunk in binary form: a chunk of a
> call stream or of a channel stream. The
> most significant bit of the length field distinguishes them: 0 for a map, 1 for a binary chunk. The
> length itself occupies the low 15 bits. A body is at most 16384 bytes at an instance of the
> classical signature suite and at most 32767 bytes at an instance of the post-quantum suite
> (R-KEY-10); a node drops a longer frame. The limit is the same for all participants of a suite, and
> every object that carries no key and no signature of a suite fits the smaller limit (Appendix B,
> Section B.9).
> *Serves:* P17. *Verified by:* vectors, fuzzing.
> *Follows from:* C5, C7.

> **R-FMT-13.** The bus does not define frame padding on the link; that is the transport's concern. The
> bus pads only the publication content (R-CH-14), so that a relay does not see the exact data size.
> *Serves:* N5. *Verified by:* vectors, relay test.
> *Follows from:* A4, C3.

> **R-FMT-14.** Extension rule. Fields 0..255 are critical: an unknown field in this range MUST cause
> the object to be rejected. Fields 256..65535 are optional: an unknown field MUST be preserved when
> forwarding and MUST NOT affect any decision. The extension fields of one object take at most 512
> bytes in encoded form, and an object with more MUST be rejected: objects travel inside other
> objects, and each of those must still fit a frame (Section 13.1).
> *Serves:* versioning. *Verified by:* vectors, model.
> *Follows from:* C5, C6.

> **R-FMT-15.** The version 1 format is frozen at release. A change to the critical range requires a new
> signature label and a new protocol version, announced in the hello message. The list of versions a
> party supports is covered by the hello signature, so the network and relays cannot force a downgrade.
> *Serves:* versioning. *Verified by:* release process.
> *Follows from:* C6.

> **R-FMT-16.** A node uses a field of an object for a decision only if a signature or an
> authenticated cipher that the node has verified covers that field. The coverage of every object
> includes its kind, through the label (R-FMT-6, R-KEY-8), the bus identifier (R-FMT-10), the root
> generation where the object belongs to one, and the sender and the recipient where the object has
> them. Extension fields (R-FMT-14) lie inside the coverage. An unsigned message is only a hint:
> Appendix B lists every unsigned message and shows that a forged copy of it causes nothing but what a
> lost frame causes.
> *Serves:* P2, P4. *Verified by:* Tamarin, vectors, review of Appendix B.
> *Follows from:* A6, C2.

The table of message kinds and the field tables of every object are specified in Appendix B. They
are derived from the requirements of Sections 6 to 11.

## 6. Membership

The membership state is defined by a table that every node holds whole. The table has one slot for
every device admitted in the root generation, and the entry of a slot says whether the device is a
member, with which rights, and under which passport. Checkpoints are signed only by the Root; root
change records only by the recovery key; entries, pages, and passports carry no signature and are
named by hash. The records depend on each other in one direction (A3): the root change record is
verified from the bus identifier, the checkpoint from the root key, a page from the table root in
the checkpoint, the passport from the entry of its slot. Two nodes that hold the same checkpoint
therefore hold the same membership, slot for slot, and the comparison of checkpoints when two nodes
meet (R-MEM-6) covers the rights and the passports as well. Every operation of the Root is one
checkpoint with one change and one signature.

### 6.1. Records

| Record | Author | Contents |
| --- | --- | --- |
| Slot entry | Root, not signed | State, valid or revoked; the rights, when valid; the passport version; the number of the checkpoint that last changed the entry; the passport identifier. |
| Passport | Root, not signed | Bus, root generation, slot, version, device key, optional user-presence key with the signature of the device key over it, list of permits. It carries no rights: the entry of its slot does. |
| Checkpoint | Root, signed | Bus, root generation, checkpoint number; the number and the identifier of the previous checkpoint the Root signed; slot count; table root; at most one change, a slot and its new entry; list of open invitations. |
| Page | Root, not signed | The entries of a fixed number of slots in a row. The table root names it by its hash. |
| Root change record | The recovery key | Bus, generation number, new root key, root device of the generation. |

Passport rights: read, publish, and relay. A permit is a triple: commander, set of
automatic actions, set of actions requiring confirmation. An action set is an 8-byte string; bit i - 1
corresponds to action i.

### 6.2. Requirements

> **R-MEM-1.** Checkpoint numbers start at 1 and MUST increase strictly within one root generation.
> Every checkpoint names the number and the identifier of the previous checkpoint the Root signed;
> the first one names number 0. A device gets the next slot of the generation when it is admitted;
> slots are numbered from 1. A slot is never given to another device, and a revoked entry never
> changes again. The version of a slot starts at 1 and rises by one with every change of its entry.
> *Serves:* P8. *Verified by:* model.
> *Follows from:* A2.

> **R-MEM-2.** A passport is valid for a verifier if and only if it carries the verifier's root
> generation and, in the table of the checkpoint the verifier holds, the entry of its slot is valid,
> has the version of the passport, and names the identifier of the passport (R-FMT-7). The rights of
> the device are those of the entry; its permits are those of the passport. A passport carries no
> signature: a node takes a passport only by this comparison, and one that no entry of its table
> names is dropped and not stored. The table of a checkpoint is the entries of the slots 1 to its
> slot count, cut into pages of a fixed number of slots; the table root in the checkpoint is the
> Merkle tree hash over the entries, in slot order, and the hash of a page is the hash of its
> subtree (Appendix B). A node takes the page hashes of its target only when they lead to its table
> root, and a page only by its hash among them (R-MEM-5).
> *Serves:* P4, P5, P8. *Verified by:* model.
> *Follows from:* A3, A8, C2, C5.

> **R-MEM-3.** A node asks for the passport that a valid entry of its table names and that it does
> not hold: for its own after every checkpoint it accepts, on every link whose keys are set, and
> again after every "reset nonces" event; for another device's when it needs it. A message of a
> device whose passport the node does not hold is dropped, and the node asks for that passport
> (R-MEM-7): the core has no wait buffer. The order in which a checkpoint and a passport arrive
> therefore never leads to a refusal that stays. When a checkpoint changes an entry and the device
> keeps a right, the device stays a member with the rights of the new entry at every moment; the
> node drops the passport it held for that slot and asks for the new one. Passports of the previous
> root generation are kept apart, as candidates that give no rights (R-MEM-18).
> *Serves:* P4. *Verified by:* model.
> *Follows from:* A3, A10.

> **R-MEM-4.** An admission, a change of rights or permits, and a revocation are each one checkpoint
> with one change. An admission gives the next slot a valid entry of version 1. A change of rights
> or permits keeps the slot, raises the version by one, and names the new passport identifier. A
> revocation sets the entry to revoked. A node erases keys and data of or for a device, and marks
> its channels for a new key, only when the entry of the device is revoked or has lost the right
> concerned.
> *Serves:* P5. *Verified by:* model.
> *Follows from:* A1, A2.

> **R-MEM-5.** A node that is not halted handles a checkpoint of its root generation with a valid
> signature of the Root of that generation in five steps. (a) It compares the checkpoint with the
> one it holds and with its target for the halt rules (R-MEM-8). (b) If the number is above the
> node's own and the checkpoint names the node's checkpoint as its previous one, the node applies
> the one change to its table, computes the table root, and, if the root and the slot count are
> those of the checkpoint, accepts the checkpoint in that event. (c) Any other checkpoint with a
> number above the node's own and above the node's target becomes the target. A checkpoint that is
> not above the target never changes it. When the target rises, the node keeps the staged pages
> whose hashes the new target names and drops the others, so the pages it stages never take more
> room than one table. (d) The node asks for the page hashes of its target and for every page it
> lacks, by hash, on every link whose last pair is at or above the target: when the target is set,
> when such a link comes up, and after every "reset nonces" event. It takes a page if and only if
> the target names its hash and the node does not hold it, whichever link sent it. The pages of its
> own table count as held, so a node that is behind asks only for the pages that changed. (e) The
> node accepts the target in the first event after which the table root of the target equals the
> root over the pages it holds. This is evaluated when the target is set or rises, when its page
> hashes arrive, when a page is taken, and when a checkpoint is accepted by (b). On accepting a
> checkpoint the node checks the slot transitions of R-MEM-8 over the whole table, clears a target
> that is not above the accepted checkpoint, and drops the passports that are no longer valid. Until
> it accepts the target the node acts under the checkpoint it holds, and its pair (R-MEM-6) is that
> of the checkpoint it holds. A node sends only a checkpoint it has accepted and MUST return its
> page hashes and every page of it to whoever asks (R-MEM-7): whoever gives a checkpoint can give
> its table, so no node is left with a checkpoint it cannot complete. A checkpoint depends on no
> passport. The accepted checkpoint, with its signature and its table, MUST be persisted before the
> node acts on it. The target and the staged pages are not persisted. A halted node accepts no
> checkpoint (R-MEM-9), and the root device accepts none either (R-MEM-20).
> *Serves:* P6. *Verified by:* model, power loss.
> *Follows from:* H1, A1, A2, A3, A10, C1, C2.

> **R-MEM-6.** The hello message, every publication, every key grant, every call, and every join
> request carry the sender's pair (generation, checkpoint number). A recipient with a smaller pair
> MUST request the checkpoint on that link and drop the message itself: the core has no wait buffer.
> The generations are compared first, on the pair as it stands in the message and before any
> signature of the message is checked: a message of another generation is never verified, because
> its signatures may be of a suite, and are under a Root, that the recipient does not hold (R-KEY-10).
> The hello also carries the identifiers of the two Root records the sender holds: of the root change
> record of its generation and of its checkpoint (Appendix B, Section B.4). Two nodes at one
> generation whose root change record identifiers differ hold two records of one generation: each MUST
> send its record, and the receiving node halts (R-MEM-13). Two nodes at one generation and one
> checkpoint number whose checkpoint identifiers differ hold two checkpoints under one number: each
> MUST send its checkpoint, and the receiving node halts (R-MEM-8). The comparison is made in every
> state in which a node holds a bus. A recipient with a larger pair MUST send its checkpoint, and one
> of a higher generation, whether or not it is a member, the root change record. A node or relay that
> accepts a new checkpoint MUST immediately send it on all its links, so dropping happens only when
> frames are reordered, and the loss is recovered like any loss on the link. A halted node ranks its
> pair above every checkpoint of its generation: to a sender with a pair of the same generation it
> MUST answer with its halt proof (R-MEM-10) in place of a checkpoint, and it does so again on every
> such message, so a proof that was lost or dropped arrives with the next one. It answers a nonce
> request, which carries no pair, in the same way. A node halted by two root change records (R-MEM-13)
> answers so to a pair of any generation not higher than its own.
> *Serves:* P5, N1. *Verified by:* model, simulator.
> *Follows from:* A7, A8, A10.

> **R-MEM-7.** A node MUST return, to a link that requests them: its checkpoint; the page hashes of
> its checkpoint; a page of its table, by hash; its own passport; and a passport it holds, by device
> identifier or by slot. The table shows every slot, so a member learns the whole membership from
> the table it holds and asks only for the passports. A request for something the node does not hold
> is answered "not found". Who is answered on an unsigned request is defined by Appendix B (message
> `Get`). Other devices' passports are kept in a bounded cache; when a node accepts a new
> checkpoint, the passports that are no longer valid under it are removed from the cache.
> *Serves:* P5. *Verified by:* model.
> *Follows from:* A7, A10.

> **R-MEM-8.** The range of a checkpoint is the numbers above the number of its previous checkpoint
> up to its own number. An honest Root never signs two checkpoints whose ranges overlap. A node MUST
> halt, with the two checkpoints as the proof, on two different checkpoints of its root generation
> with valid signatures of the Root such that (i) their ranges overlap; or (ii) one names the number
> of the other as its previous one with another identifier; or (iii) the later one has a smaller
> slot count, or a slot changes between them in a way the Root cannot produce: a revoked entry
> differs, the version falls, the versions are equal and the entries differ, or the version is
> higher and the "last changed" number is not higher. A node compares every checkpoint it receives
> with the checkpoint it holds and with its target. For (iii) it compares a received checkpoint by
> its slot count and its one change against the entry of that slot in its own table, and the whole
> table only when it accepts a checkpoint (R-MEM-5): it never fetches the pages of a checkpoint that
> is not above its own. Two checkpoints are compared on their signed fields only; records with the
> same body and different signatures are one record.
> *Serves:* P8. *Verified by:* model, test.
> *Follows from:* A8.

> **R-MEM-9.** In the halted state a node MUST NOT execute or send calls, MUST end its open calls,
> streams, and fetches with a reason, MUST NOT accept passports or checkpoints, MUST NOT publish, MUST
> NOT grant channel keys, and MUST NOT accept new publications or grants. Channel values accepted
> before the halt remain readable by the application. Only a root change record leaves the halted
> state.
> *Serves:* P8. *Verified by:* model.
> *Follows from:* A3, A8.

> **R-MEM-10.** A node MUST keep the halt proof (for two checkpoints the two records and, where the
> contradiction is between entries of their tables, those entries with their paths to the table
> roots; for two root change records the shared head, the two hashes of the rest, and the
> signatures), send it on every link as one `HaltProof` message (Appendix B,
> Section B.3) when it halts, and from then on send it to every sender that is behind it (R-MEM-6). The proof is self-contained and does not depend on delivery order (R-ARC-6). On
> receiving a valid proof for its bus, a node MUST halt whatever checkpoint it is at: a node that has
> moved ahead by number would otherwise drop the records themselves as old.
> *Serves:* P8. *Verified by:* model (the halt propagates).
> *Follows from:* A7, A8.

> **R-MEM-11.** A root change record MUST be accepted if it is signed by the recovery key of the bus
> (R-FMT-9) and its generation is greater than the node's current one. The node moves to that
> generation directly: intermediate records are not needed, because each record is signed by the
> recovery key, not by the previous Root. A record of the current generation with the same body is
> ignored; one with a different body halts the node (R-MEM-13). A record of a lower generation is
> ignored. The record names the root key and the root device of its generation (R-MEM-17). The node
> applies no other check and does not compare the root key the record names with any key: a node skips
> generations and does not know the keys of the generations it skipped (N9). That an honest root
> change names a fresh key is ensured where the record is made: the core of the new root device has
> the host generate the key (R-API-2). Every participant, including the root device and the relay,
> stores the one most recent accepted record and returns it on request.
> *Serves:* P9. *Verified by:* Tamarin, model.
> *Follows from:* A1, A2, A7, A8.

> **R-MEM-12.** A node accepts an object that carries a root generation only if it is the node's
> current generation. The two exceptions are the root change record and the halt proof of two root
> change records (R-MEM-13). On accepting a root change record the node, in one event: moves to the
> new generation; erases its checkpoint with its table, its target and the staged pages, the channel
> keys and rotation marks it holds as a source, the channel keys, highest numbers, and floors it holds
> as a reader, the retained publications and stored streams, the stopped devices, its introduction,
> the halt proof, the call nonce slots, the sealing key claims of other devices, its pending key
> requests, the join requests it holds or has prepared, the introduction keys it holds as an acceptor,
> and the readers still to be granted a key; on the root device also the checkpoint
> number, the slot count, and the open invitations; keeps its own passport and the passports in its cache as
> candidates (R-MEM-18); ends every open call, stream, and fetch with one result code; and leaves the
> halted state. It keeps its device key and sealing keys, its own channel key generations and
> publication numbers (R-CH-8), its subscriptions and configured readers, the bus identifier with the
> first root key, the recovery key, and the first root device, and the record. A relay erases
> everything it stores for the bus but the record. The node sends the accepted record on all its
> links. A root change starts an empty table: the checkpoint numbers and the slots of the new Root start at 1. A member of the previous
> generation is not a member of the new one until it holds a passport of the new generation
> (R-MEM-18).
> *Serves:* P9. *Verified by:* model.
> *Follows from:* A1, A2, A8, C1.

> **R-MEM-13.** Two root change records with the same generation and different bodies halt the node
> (P8). Their halt proof is verified with the recovery key alone, so it does not depend on the
> generation the node is at. A node whose generation is not higher than that of the proof moves to the
> generation of the proof in the halted state, in which it has no Root and holds no root change record
> of that generation; the move erases what the acceptance of a root change record erases (R-MEM-12),
> and a node that has begun a root change accepts the proof as any node does, so the record it
> prepares is of a generation above the halted one; a proof of a generation lower than the node's has
> no effect. A root change record of a higher generation leaves the halt as it leaves any halt
> (R-MEM-12): the owner corrects a root change made twice by making one more.
> *Serves:* P8. *Verified by:* model.
> *Follows from:* A8, A10.

> **R-MEM-14.** A node MUST accept a checkpoint with any slot count the format allows (Appendix B).
> The profile limit bounds only the slots that the Root itself gives out. Every node holds the whole
> table of its checkpoint, one entry for every slot of the generation, valid or revoked: a slot is
> not given out again (R-MEM-1), so the table shrinks only with a root change (R-MEM-12). A node
> whose memory does not hold the table of a checkpoint does not accept it and does not treat it as
> invalid: it stays at the checkpoint it holds, reports this to its application (R-CORE-2), and is
> brought up to date like any node that is behind once it has the room. Until then its pair is below
> that of its peers, so it takes none of their messages (R-MEM-6) and acts on no table that it knows
> to be old.
> *Serves:* P5, P7. *Verified by:* model, Root test.
> *Follows from:* A2, A10, C7.

> **R-MEM-15.** The Root makes every admission, change, and revocation with one signature, that of
> the checkpoint. Its counters, the checkpoint number and the slot count, MUST be persisted before
> the signature is released, and the signed checkpoint with the passport it names MUST be persisted
> as one record before it is sent. With the storage contract (R-ARC-8) the Root therefore never
> signs two checkpoints with one number. A number lost to a power loss is skipped: the next
> checkpoint names the last signed one as its previous. A slot lost to a power loss has a revoked
> entry from the start. The counters are never taken from a copy of the root device (R-MEM-17). The
> root device keeps every valid passport, so a passport that only the Root held is not lost in a
> reboot.
> *Serves:* P8. *Verified by:* model, power loss.
> *Follows from:* H1, A2, A8, C1, C2.

> **R-MEM-16.** A device revoked by the Root may continue to consider itself a member. The properties
> require only that members reject it.
> *Serves:* P5. *Verified by:* model (separate invariant).
> *Follows from:* A1.

> **R-MEM-17.** The Root lives on one device, the root device. It is named once for a root generation,
> where the generation begins: in the bus identifier for generation 1 (R-FMT-9) and in the root change
> record for every later generation (R-MEM-11). A checkpoint does not name it, so no two records of
> the Root can disagree about it, and it does not change within a root generation. The core of the
> root device refuses an operation that would leave the root device without a valid passport, so the
> Root cannot revoke itself; its own entry changes like any other (R-MEM-4). Loss or
> theft of the root key, and loss, replacement, or restoring from a copy of the root device, are
> remedied only by a root change (R-MEM-11): the new generation has a new root key, a new root device,
> and counters that start over (R-MEM-12).
> *Serves:* P8, N4. *Verified by:* model, scenario test.
> *Follows from:* A1.

> **R-MEM-18.** After a root change the group is reassembled by the new Root. A node keeps the
> passports of the previous generation that it holds, its own and those in its cache, as candidates;
> its own it persists (R-CORE-5), so a reboot does not leave it without one. A candidate gives no
> rights and is verified by no one. The node returns candidates on request (R-MEM-7) and drops the
> candidate of another device when it accepts a passport of the new generation for that device, when
> the cache needs the place, or at the next root change. Its own candidate is its last valid passport:
> it keeps it through any number of root changes until it accepts a passport of its own, so the order
> in which root change records arrive does not matter. The new root device collects candidates from
> its links and reports them to its application. Because a candidate is verified by no one, the core
> of the root device admits one only by the fingerprint of its device key, which the application
> passes to the admission exactly as for a pairing code (R-JOIN-6): a candidate saves the device a new
> introduction and offers its previous rights and permits, and nothing else. A presence key is taken
> from a candidate only with the signature of the device key over it that every passport carries
> (R-JOIN-11), so a forged candidate cannot attach another presence key to a device key. The root
> device asks every peer for its candidates when it receives a hello of that peer in the new
> generation and again after every "reset nonces" event while it has admitted no checkpoint that
> covers that peer. It does not wait for the hello to complete: with a peer that holds no passport
> of the new generation the hello never completes (R-REL-1). To its application it reports a candidate by a handle, with the device identifier,
> the rights, and the permits it offers, and never the key or its fingerprint; an admission whose
> fingerprint matches no candidate, or whose candidate has a device key that is not of the suite of
> the new generation (R-KEY-10), is refused with a result code. The Root admits the device
> into the new generation with the rights and permits the owner sets (R-MEM-4). Checkpoints, passports, and the root
> change record are sent on any link and returned to whoever asks (R-MEM-7), so a device receives its
> new passport before it is a member again. When it is, it signs and announces its sealing key claim
> for the new generation (R-KEY-2).
> *Serves:* P9. *Verified by:* model, scenario test.
> *Follows from:* A1, A2, A10.

> **R-MEM-19.** Two different objects of one device under one number stop that device at every node
> that sees them: two publications of one channel with the same publication number, two sealing key
> claims with the same epoch and different keys, two key grants of one channel with the same key
> generation and different commitments, or two chunks of one channel stream with the same chunk
> number. A node treats a stopped device as a device without a valid passport: it accepts nothing from
> it, whichever of its keys signed, seals and sends nothing to it, and ends what it has open with it
> (R-CH-13, R-CALL-4, R-STR-5, R-STR-10). It keeps the two signed objects as the proof as long as its
> memory allows, sends the proof on every link once, then on every link whose hello completes later,
> and afterwards to every sender of an object of that device. A node that receives a valid proof does
> the same. The proof carries the device key; the device identifier in the two objects is the hash of
> that key, so a proof is verified without a passport, by any node and at any time in the generation.
> The stop is persisted with the device identifier and holds for that device key until the end of the
> root generation at every node: no entry of the generation brings the key back, whatever its
> slot, and the core of the root device refuses to admit it. The stop covers what the device signs
> as a member, with its device key, its presence key, and its stream keys; the records of the Root
> stay under R-MEM-5, R-MEM-8, and R-MEM-20, also when the stopped device is the root device. A node that learns
> that it is stopped itself acts as a node without a valid passport (R-CORE-10). The root device
> reports the proof to its application. The device comes back as a new device: with a new device key,
> whose numbers start anew, and a new admission (R-CORE-10). If the stopped device is the root device,
> the remedy is a root change (R-MEM-17). A proof requires two signatures that only the stopped device
> can make, so a compromised member can stop itself and no one else. The stop is what tells the owner
> that a device key has been copied or that the storage of a device rolled back: the two copies
> continue from the same numbers. It acts when objects of both copies reach one node that still holds
> the first when the second arrives, and it promises no more: a publication of depth 0 and a chunk of
> a live stream are not kept, so a second one under the same number is dropped as old; a source that
> sends different readers different content under different numbers is within its rights (A9).
> *Serves:* P8, P14. *Verified by:* model, Tamarin.
> *Follows from:* A8, A9.

> **R-MEM-20.** The Root never accepts a checkpoint; it only signs. A checkpoint of its root
> generation with a valid signature of the Root and a number N above the number L of the last
> checkpoint it signed is not its own. On receiving one, the root device (a) persists that the Root
> is stopped: it signs no admission, change, or revocation afterwards; (b) if its node is not
> halted, signs one checkpoint without a change, with the slot count and the table root of its last
> one, that names L as its previous one and whose number is the higher of N + 1 and its own next
> number; and (c) halts with the received checkpoint and this one as the proof (R-MEM-8, case (i)).
> If its node is already halted, it does only (a). After a power loss between these steps the root
> device completes them when the checkpoint arrives again, and it signs at most one such checkpoint.
> A checkpoint under the root key that the Root did not sign means that the key has been copied: the
> Root stops itself and gives every node a proof it can verify, and the remedy is a root change
> (R-MEM-17).
> *Serves:* P8, N4. *Verified by:* model.
> *Follows from:* A8, A10.

## 7. Device Enrollment

A device and a bus are introduced to each other by an introduction key: a one-time key pair whose
private half is carried outside the bus, in one of two directions. With a pairing code, the device
makes the key and presents it, and any valid member reads it. With an invitation, the root device
makes the key and the owner places it into the device. Whoever made the key sends with it who it is:
the device sends the fingerprint of its device key, the Root sends the bus identifier and the root
generation. Whoever received the key signs its own data with it for the maker. From there the two
directions are one: the device sends a request to the Root through a member, and the owner admits it
on the root device. Only a Root signature makes a device a member. There is no right to accept join
requests: admission depends only on the checks the root device makes (R-JOIN-4, R-JOIN-6,
R-JOIN-11), so such a right would guard nothing.

> **R-JOIN-1.** An introduction key is a one-time signing key pair of one signature suite (R-KEY-10),
> generated by a core. A pairing code is made by the joiner's core: the algorithm and the private half
> of a fresh introduction key and the fingerprint of the joiner's device key (Appendix B, Section
> B.11). The joiner's application gets the code from its core, and the application of any valid
> member, the acceptor, gives it to its core. A joiner has at most one active code: a new code cancels
> the previous one. An invitation is made by the core of the root device (R-JOIN-9) and carries the
> algorithm as well. A core that is given a code or an invitation of another algorithm than that of
> its device key refuses it with a result code. The bus has no other way to introduce a device. How a
> code or an invitation travels between the applications is outside the bus (Section 15.7).
> *Serves:* P4. *Verified by:* Tamarin, model.
> *Follows from:* A1, C2, C4, C5.

> **R-JOIN-2.** The device learns the bus from the other side of the introduction. With an invitation,
> the bus identifier and the root generation are in the invitation. With a pairing code, the acceptor,
> which has read the code, sends the first message: the bus identifier and the root generation, signed
> with the introduction key. A joiner without an active code, or whose code does not verify the
> signature, drops the message and stores nothing. In both directions the device then asks the member
> for the open objects of the bus: the first root key with the recovery key and the first root device,
> the latest root change record, the checkpoint with its table, and the passport and sealing key claim
> of the root device. It checks that the bus identifier is derived from these three (R-FMT-9), takes
> the current root key from the root change record of the generation it was given (at generation 1
> that is the first root key), and accepts only objects of that generation. If the bus has moved to a
> higher generation, or if the root key of the generation it was given is not of the algorithm of its
> own device key (R-KEY-10), the device reports to its application that the introduction is closed.
> *Serves:* P4, P9. *Verified by:* Tamarin, vectors.
> *Follows from:* A2, A3, A6, C2.

> **R-JOIN-3.** The device sends an introduction request: an open part with the bus identifier, the
> root generation, the public half of the introduction key, and the sealing key epoch of the root
> device; a body sealed to the sealing key of the root device; and the signature of the introduction
> key over all of it. The sealed body holds the device key, an optional user-presence key, the name,
> and the device's own signature over these, the bus identifier, the root generation, and the
> fingerprint of the introduction key (Appendix B, Section B.11). The member that receives the request
> checks the introduction (R-JOIN-11) and sends the request to the Root inside a join request that it
> signs. The Root takes a join request only from a valid member (R-MEM-2). A join request is a
> control-plane object, not a publication: an open header (bus, root generation, acceptor, its
> checkpoint number) and the request. The acceptor and a relay see who submitted the request but not
> the keys or the name in the body.
> *Serves:* P4. *Verified by:* model.
> *Follows from:* A5, A6, C2.

> **R-JOIN-4.** The root device reports every join request whose checks hold (R-JOIN-11) to its
> application, with the identifier of the request, the name, the acceptor, whether the device has a
> user-presence key, and whether its introduction key is an open invitation. The passport is issued
> only after the owner has admitted the request on the root device, with the rights and permits of the
> device, and the host has confirmed the signature with the root key. Declining signs nothing.
> *Serves:* P4. *Verified by:* model, scenario test.
> *Follows from:* A1.

> **R-JOIN-5.** No sequence of messages without a Root signature makes a device a member. An acceptor
> cannot make a passport valid: only the entry of a slot in a signed checkpoint does (R-MEM-2).
> *Serves:* P4. *Verified by:* model, Tamarin.
> *Follows from:* A1.

> **R-JOIN-6.** For a request introduced by a pairing code, the core of the root device admits only
> the device key whose fingerprint the application passed to the admission. The fingerprint is the
> 32-byte hash of the device key and has no shorter form; outside the bus it is carried after a kind
> byte, 33 bytes (Appendix B, Section B.11). The core compares it with the device key in the request
> and refuses a mismatch. The local interface has no operation that admits such a request without a
> fingerprint, and it does not give out the fingerprint of the key in a request, so the fingerprint
> cannot be taken from the request. Otherwise a compromised acceptor, or anyone who has seen the code,
> substitutes its own key for the joiner's. For a request introduced by an invitation, the
> introduction key stands in place of the fingerprint: the owner placed it into the device. The
> interface gives every node the fingerprint of its device key. The fingerprint is how the owner names
> a device to the bus. The guarantee has no condition: the key that becomes a member is the key that
> was named on the root device, whatever anyone else does. Which key the owner names is the owner's
> input, like the rights; the bus does not know which physical device a key belongs to (N8).
> *Serves:* P4. *Verified by:* model, Tamarin, scenario test.
> *Follows from:* A1, C2.

> **R-JOIN-7.** A relay holds join requests for the Root while it is offline. It recognizes them by
> object kind and stores each against the quota of the member that signed it (R-REL-4). It keeps one
> join request per pair of acceptor and introduction key: a new one replaces the previous one. A join
> request that does not fit the quota evicts only join requests of the same member, oldest first,
> never its publications, also when the quota of the bus is exceeded (R-REL-4). An acceptor likewise
> keeps one join request per introduction key and forwards a request again only when it differs from
> the one it forwarded. The root device keeps the requests that wait for the owner, one per triple of
> introduction key, device key, and acceptor, up to the number the profile sets (Section 13.2): a
> repeat from the same acceptor replaces its own entry, and a new request beyond the number evicts the
> oldest of the same acceptor, so no acceptor removes another acceptor's request. Admitting a device
> key drops every request for that key; declining a request drops that request alone, and the other
> acceptors' requests for the key stay reported. The root device drops a request for a device key that
> holds a valid passport. The owner's decision is not stored (R-CORE-6): a repeat of a declined
> request is reported again. An acceptor and a relay send the join
> requests they hold to the root device when its hello completes. The relay makes no decisions about
> requests.
> *Serves:* P14. *Verified by:* relay model.
> *Follows from:* A4, A9, C5.

> **R-JOIN-8.** Bus creation: the root device asks the host to generate the root key, of the signature
> suite of its device key, which is thereby the suite of generation 1 (R-KEY-10), generates the
> recovery key, computes the bus identifier, issues its own passport and the first checkpoint, and
> signs its first sealing key claim, which the first joining device asks for (R-JOIN-2). The first
> root device in the bus identifier is its own device identifier. The private recovery key is then
> handed to the owner for offline storage and erased from the device.
> *Serves:* P9. *Verified by:* scenario test.
> *Follows from:* A1.

> **R-JOIN-9.** An invitation is made on the root device at the owner's request. The core of the root
> device generates an introduction key, gives the application the invitation, which is the algorithm
> of the key, the private half, the bus identifier, and the root generation, and erases the private half. It keeps the
> fingerprint of the public half, and the next checkpoint lists it among the open invitations. The
> format bounds the number of open invitations (Appendix B); the operation is refused when the list is
> full. The owner cancels an invitation on the root device: the next checkpoint no longer lists it.
> The checkpoint that admits a device introduced by an invitation no longer lists that invitation, so
> one invitation admits one device key. Open invitations belong to one root generation: after a root
> change none is open.
> *Serves:* P4. *Verified by:* model, Tamarin.
> *Follows from:* A1, A2.

> **R-JOIN-10.** A device holds at most one introduction: a new invitation or a new code replaces the
> previous one. It erases the introduction when it has verified its own passport. While it holds one,
> after every checkpoint it verifies and every "reset nonces" event it asks for its own passport
> (R-MEM-7), and after every "reset nonces" event and on every link that comes up also for the
> checkpoint, its page hashes, and the pages it lacks, because it sends no hello and so no member learns from a
> pair that it is behind (R-MEM-6), seals its request again if the root device has announced a newer sealing key, and sends
> the request again (Appendix B, Section B.11). An abort and the answer "not found" are hints: the
> device reports them to its application and keeps the introduction until the application withdraws
> it. Only a verified root change record of a higher generation, or a verified root key of another
> suite than that of the device, closes an introduction by itself (R-JOIN-2). A joiner admitted by a
> code that reboots before it verifies its passport loses the code (R-CORE-6); a new code with the same
> device key reaches an acceptor that holds its passport, which answers it with the bus and forwards
> nothing (Appendix B, Section B.11, rule 3), and the device fetches its passport. A joiner that has learned the bus from its acceptor reaches every member (R-ARC-7), so
> it does not depend on the acceptor that read its code.
> *Serves:* P4. *Verified by:* Tamarin, model.
> *Follows from:* A3, A10, C1.

> **R-JOIN-11.** A member that receives an introduction request MUST check that the signature of the
> introduction key verifies and that the key is one it may forward: for an invitation, that the
> fingerprint of the key is open in the member's own checkpoint; for a pairing code, that it is the
> key of the code the member's application gave it and that the device of the code holds no valid
> passport under the member's checkpoint. If both hold, it sends the request to the Root in
> a join request (R-JOIN-3), which is stored against this member's quota (R-JOIN-7). Otherwise it
> answers with an abort that names the reason and stores nothing. It makes the checks in one order:
> the root generation, the signature, the introduction (Appendix B, Section B.11); the generation
> comes first because a request of another generation may be signed in a suite the member does not
> verify (R-KEY-10). A request whose sealed part has a length outside the range of the suite is
> dropped as malformed. The core of the
> root device checks that the acceptor is a valid member and its signature verifies, that the
> signature of the introduction key verifies, and that the device's own signature verifies; where the
> request carries a presence key, also that the signature of the device key over that key verifies.
> The Root copies this signature into the passport, so every passport with a presence key carries the
> device key's signature over it, and nobody can attach another presence key to a device key. It does
> not learn how the introduction was made: a request whose introduction key is an open invitation of
> the Root is admitted as an invitation (R-JOIN-9), and any other only with the fingerprint
> (R-JOIN-6). A request that fails a check is dropped; one that passes is reported (R-JOIN-4). The
> device key is generated in the device and never travels with an introduction, so a copy of an
> introduction is not a copy of a member. Whoever holds a copy can send a request; the owner sees
> every request before anything is signed (N10).
> *Serves:* P4. *Verified by:* model, Tamarin, scenario test.
> *Follows from:* A1, A6, C2.

## 8. Keys and Cryptography

Confidentiality is post-quantum in every bus. The signatures of a root generation are of one
signature suite, classical or post-quantum; the owner chooses it when the bus is created and changes
it by a root change (R-KEY-10). The recovery key is post-quantum in both.

| Purpose | Algorithm | Reference |
| --- | --- | --- |
| Root, device, user-presence, stream, and introduction signatures in the classical suite | ECDSA P-256 with SHA-256 | [FIPS186-5] |
| The same signatures in the post-quantum suite | ML-DSA-65 | [FIPS204] |
| Recovery key signature | SLH-DSA-SHA2-128s | [FIPS205] |
| Sealing a key to a reader | HPKE, base mode, KEM X-Wing (ML-KEM-768 and X25519), HKDF-SHA256, ChaCha20-Poly1305 | [RFC9180], [FIPS203], [XWING] |
| Content encryption | ChaCha20-Poly1305 | [RFC8439] |
| Key derivation | HKDF-SHA256 | [RFC5869] |
| Hash | SHA-256 | [FIPS180-4] |
| Link key exchange | X-Wing with one-time keys, HKDF-SHA256, ChaCha20-Poly1305 | [XWING], [RFC5869], [RFC8439] |

> **R-KEY-1.** The core MUST NOT store or see the private root, presence, and device keys. It uses the
> host interface: generate a key, export the public key, sign. Decapsulation is done by the core itself:
> the private sealing keys and the channel keys are kept in the core's storage (R-CORE-5), because the
> core needs the HPKE context for the reply and stream keys. Where and how the host stores keys is not
> defined by the bus. A start without the device key is the start of a new instance, a node without a
> bus (R-CORE-10).
> *Serves:* P4, P10. *Verified by:* review of the host implementation.
> *Follows from:* H1.

> **R-KEY-2.** Every node has a sealing key with an epoch number. The node announces it with a sealing
> key claim signed by the device key: bus, root generation, device, epoch, key. A claim belongs to its
> root generation (A2): after a root change a node signs its claim again for the new generation and
> announces it when it is a member again (R-MEM-18). A member signs the claim of its current epoch
> when it starts, when it becomes a member, and at every epoch change; a node that is not a member
> signs none; the claim itself is not persisted. The claim is a control-plane object: it is public,
> not encrypted, and requires no publish right.
> *Serves:* P1. *Verified by:* Tamarin.
> *Follows from:* A2, A5, A6, A9.

> **R-KEY-3.** A sender MUST seal to a reader using the key from the claim with the highest epoch
> known to it. A claim is compared only with claims of the same root generation (R-MEM-12). A claim
> whose epoch is not greater than the known one is not accepted: with the same key it is a repeat, and
> at the same epoch with another key it stops the device (R-MEM-19).
> *Serves:* P13. *Verified by:* model.
> *Follows from:* A2.

> **R-KEY-4.** A node keeps the private keys of at most the N most recent epochs; N is set by the profile
> and is at least 2. An evicted key MUST be erased so that it cannot be recovered from storage.
> *Serves:* P13. *Verified by:* storage test, code review.
> *Follows from:* H1, A9, C5.

> **R-KEY-5.** An epoch change is triggered by a host event. The core never changes the epoch on its
> own. At the largest epoch number of the format the core ignores the event and reports the exhaustion
> to the application; the device continues only with a new device key (R-LIM-3).
> *Serves:* R-ARC-10. *Verified by:* code review.
> *Follows from:* C1.

> **R-KEY-6.** The only sealing algorithm in version 1 is X-Wing. Sealing with a classical algorithm alone
> MUST NOT be used.
> *Serves:* P1. *Verified by:* vectors.
> *Follows from:* A5.

> **R-KEY-7.** Secret values MUST be zeroized after use. Secrets MUST be compared in constant time.
> *Serves:* P1. *Verified by:* code review, tooling.
> *Follows from:* A5.

> **R-KEY-8.** Every key derivation and every signature uses its own label. The list of labels is part of
> Appendix B, and no label is used in two places.
> *Serves:* P2, P11. *Verified by:* Tamarin; CI check of the label list.
> *Follows from:* A6, C4.

> **R-KEY-9.** A cipher key with nonce zero is used for exactly one message. For a sequence of messages
> under one key, the nonce equals the message number and never repeats.
> *Serves:* P1. *Verified by:* Tamarin, code review.
> *Follows from:* A5.

> **R-KEY-10.** Every root generation has one signature suite: the algorithm of its root key. The
> root key, the device keys, the user-presence keys, the stream keys, and the introduction keys of a
> generation are all of that algorithm. A node MUST reject, in that generation, a key or a signature
> of another algorithm wherever one of these keys is named or signs. The rule is applied to an object
> of the node's own generation only, after the generations have been compared (R-MEM-6), and such a
> key or signature is treated exactly as a signature that does not verify, at the place where the
> rule of the object checks that signature, so the reaction is the one that rule defines. The first
> root key, which every node keeps with the bus identifier (R-FMT-9), is of the suite of generation 1
> in every generation. There are two suites: the
> classical one, ECDSA P-256, and the post-quantum one, ML-DSA-65. The suite of generation 1 is chosen
> when the bus is created (R-JOIN-8). A root change record names the root key of its generation
> (R-MEM-11) and thereby its suite, so a root change moves the bus from one suite to the other without
> creating a new bus. The recovery key, sealing, and the link key exchange are post-quantum in every
> generation.
>
> A device key has one algorithm for its whole life, and an instance of the core is created for one
> suite (R-CORE-10): it makes and verifies the signatures of that suite only, and a root key of the
> other suite is to it a key of an algorithm it does not know (below). A root change that keeps the
> suite keeps the device keys (R-MEM-18). A root
> change to the other suite is begun on an instance of that suite (R-API-2). In the new generation
> a device of the previous suite is not a member and its candidate is not admitted (R-MEM-18): it
> comes back as a new instance, with a device key of the new suite and a new introduction.
>
> The record itself is verified with the recovery key, so a node verifies it whatever the algorithm
> of the new root key is, also one it does not know (R-FMT-11). The node MUST accept the record, move
> to the new generation, store the record, and return it on request, exactly as for a key of its own
> suite (R-MEM-11, R-MEM-12). A node that does not know the algorithm can verify no passport and no
> checkpoint of the new Root, so in the new generation it has no valid member, asks for no passport
> and no checkpoint, accepts nothing, and nothing it sends is accepted, as on any node between a root change and its first checkpoint. It
> stays so until it is updated or accepts a root change record of a higher generation whose key it
> knows. It obeys the previous Root no longer. The bus state shows the application the suite of the
> generation and whether it is the suite of this device (R-API-2).
> *Serves:* P9, N2. *Verified by:* model, Tamarin, scenario test.
> *Follows from:* C4, C6.

## 9. Channels and Publications

A node publishes data to a channel, and the channel itself determines how many publications are
retained: the latest one, the latest N, or none.

### 9.1. Structure of a Publication

The key belongs to the channel, not to the publication. The source grants the channel key to each
reader once; after that, publications are encrypted under this key and carry nothing per reader.

| Object | Part | Visible to | Contains |
| --- | --- | --- | --- |
| Key grant | Header | Everyone, including relays | Bus, source device, root generation and source checkpoint number, channel key generation, floor of the source, channel label, request nonce if the grant answers a key request, reader and the epoch of its sealing key, channel key commitment. |
| Key grant | Wrapped key | Everyone; only the reader can open it | The channel key, sealed to this reader. |
| Key grant | Signature | Everyone | Source signature over the header hash and the wrapped-key hash. |
| Publication | Header | Everyone, including relays | Bus, source device, root generation and source checkpoint number, channel key generation and publication number, channel label, channel key commitment, retention depth, and, if the publication opens a stream, the stream key and, for a stored stream, the chunk count (R-STR-8). |
| Publication | Content | Channel key holders only | Channel number, data, padding, and, if the publication opens a stream, the stream secret (R-STR-8). |
| Publication | Signature | Everyone | Source signature over the header hash and the hash of the encrypted content. |

The channel label is 16 bytes of a hash over the bus, the source device, and the channel number. A relay
distinguishes channels by it but does not know which channel it is.

### 9.2. Requirements

> **R-CH-1.** The channel key K is 32 random bytes generated by the source for the pair (source,
> channel). The key commitment is `HKDF(K, "cpb chan commit v1" || 0x00)`, 32 bytes. The commitment
> serves as the name of the key in headers.
> *Serves:* P3. *Verified by:* Tamarin, vectors.
> *Follows from:* A5, A6.

> **R-CH-2.** The source grants K to each reader in a separate signed message: HPKE sealing of K to
> the reader's sealing key, with the hash of the grant header as associated data. A reader that opened
> K MUST check the commitment. The grant header carries the floor of the source: the lowest
> publication number of the channel that the source retains, or its next publication number if it
> retains none (R-CH-9). The format does not limit the number of readers of a channel.
> *Serves:* P1, P3, P12. *Verified by:* Tamarin, vectors, model.
> *Follows from:* A3, A5, A6.

> **R-CH-3.** The content key is derived from K and the publication header hash. The header contains
> the publication number, so every publication has its own key. Content is encrypted with nonce zero.
> *Serves:* P1. *Verified by:* Tamarin, vectors.
> *Follows from:* A5.

> **R-CH-4.** The source signature covers the header hash and the hash of the encrypted content; for a
> grant, the header hash and the wrapped-key hash. A message without a valid signature MUST be
> rejected before decryption. After decryption the recipient MUST check that the channel label in the
> header is the label of the bus, the source, and the channel number in the content (Section 9.1), and
> reject the publication otherwise: the channel a publication belongs to is then covered by the
> source's signature and not only by the cipher that every reader can compute. Publications and grants
> are not modified in transit.
> *Serves:* P2, P15. *Verified by:* Tamarin, relay test, vectors.
> *Follows from:* A6, C2.

> **R-CH-5.** The source sets the rotation mark on a channel that has a key when: a reader of the
> channel is no longer valid under the source's checkpoint or no longer has the read right; the
> application removed or added a reader (R-CH-6); or the application asked for a new key. A time event
> does not mark a channel: the key of a channel whose readers do not change lives until the
> application asks for a new one. When a device leaves the readers, the source marks every own channel
> that has a key in the same event. The mark is persisted (R-CORE-5): after a reboot the source no
> longer knows whom it granted the key, so the condition cannot be recomputed. While the mark is set,
> the source grants the marked key to no one and publishes nothing under it. Setting the mark ends
> every live channel stream of the channel (R-STR-10). Before its next publication or grant in a
> marked channel the source generates a new key, raises the key generation, clears the mark, and
> grants the new key: to every configured reader at once, and, where the application configured no
> readers, to each valid member with the read right when its key request arrives (R-CH-16). A removed
> reader does not receive it. A new key starts a new window: the grant of the new key carries as its
> floor the number of the first publication under it (R-CH-2), every holder drops what it retains of
> the channel below that floor (R-CH-9), and the source reports to its application that the channel
> has a new key and is empty. The application publishes its state again. The source persists the
> configured readers still to be granted the new key until each grant is sent, so a reboot between the
> new key and its grants does not skip them.
> *Serves:* P5. *Verified by:* model, Tamarin.
> *Follows from:* A5, A9, C1, C2.

> **R-CH-6.** Adding a reader to the configured readers of a channel starts a new key: the source
> marks the channel as in R-CH-5, and the new reader is granted only the new key. A reader therefore
> learns nothing that was published before the source named it, neither from what holders retain nor
> from recorded traffic. A channel without configured readers is open: the source has named as its
> readers every member with the read right, present and future. A member admitted later, or given the
> read right later, is granted the current key when it asks (R-CH-16) and reads what the holders
> retain; its admission starts no new key. An application that does not want this configures the
> readers. What the new reader should know of the past, the application publishes again.
> *Serves:* P1. *Verified by:* model.
> *Follows from:* A5, C2.

> **R-CH-7.** A reader erases the previous channel key, and what it retains of the channel under it,
> in the event in which it accepts a grant of a higher key generation. A compromised reader discloses
> only publications under the key it still holds.
> *Serves:* P1, P13. *Verified by:* storage test, model.
> *Follows from:* A9.

> **R-CH-8.** The source keeps two numbers per channel. The channel key generation increases with every
> new key. The publication number increases with every publication of the channel and is not reset when
> the key changes. Both MUST increase strictly over the whole lifetime of the device key, and the source
> MUST persist the new value before sending. Publication numbers MAY be reserved in blocks: the source
> persists the upper bound of the block, hands out numbers up to it without writing, and after a reboot
> continues from the next block. Numbers may therefore have gaps, and the recipient does not wait for
> them (as with a PostgreSQL sequence cache). This removes one flash write per publication. A grant
> carries the generation; a publication carries the generation and the number.
> *Serves:* P12. *Verified by:* model, power loss.
> *Follows from:* A2, C1, C2.

> **R-CH-9.** For every channel it is subscribed to, a reader stores the highest accepted key
> generation, the highest accepted publication number, and the floor. It MUST accept a grant only with
> a generation not less than its own; at equal generation the commitment MUST match, and a grant with
> another commitment is the second half of a proof against the source (R-MEM-19). The reader persists,
> with the three values, the header of the latest grant it accepted, the hash of its wrapped key, and
> its signature: they are the first half of that proof. The floor only rises: it starts at the floor
> of the first grant the reader accepts, and every accepted grant that carries a higher floor raises
> it. The reader MUST accept a publication only under the key it holds and only with a number not
> below the floor: as a new one if the number is greater than its highest, or as a missing one if the
> number is not greater than its highest and the reader does not hold that publication. The window is
> counted, not computed from numbers, because numbers have gaps (R-CH-8): the reader retains the N
> latest publications it has accepted, where N is the depth of the latest accepted one (R-CH-10) or
> what its memory holds if that is less, and when accepting a publication leaves it with more, it
> deletes the oldest and raises the floor to the lowest number it still retains. A publication of
> depth 0 is accepted only as a new one, and accepting it raises the floor above its number. Losing
> the retained publications in a reboot does not move the floor, so a publication that once left the
> window is never accepted again, and a rebooted reader refills its retained publications, as the
> reader history cache of DDS/RTPS does [DDS-RTPS]. A repeat of a publication the reader holds changes
> nothing. The three values change only after full verification and decryption, and are persisted
> before the publication is delivered (R-CORE-7). A publication under a key the reader does not hold
> is dropped and changes none of the three values. If its signature verifies and its key generation is
> above the one the reader holds, the key the reader holds is no longer valid: the reader persists
> the highest such generation it has seen, its key request becomes pending, and only a grant of at least that generation makes
> its key valid again (R-CH-16). Whoever sends or forwards a grant
> follows it immediately with the retained publications of the channel (R-CH-11), so what was dropped
> arrives again. The core has no choice between "hold or drop": the reaction is single. The reader
> keeps the three values as long as it is subscribed, until the end of the root generation: they
> outlive the channel key, a change of the source's entry or passport, and a time in which the source is not
> valid (R-CH-13), so nothing that was accepted once is accepted again. A relay keeps the same three
> values for every channel of which it holds a grant, and applies the same rule to what it stores
> (R-REL-3).
> *Serves:* P12. *Verified by:* model, power loss.
> *Follows from:* A2, C1, C2.

> **R-CH-10.** Channel retention is set by a single number in the publication header, the depth: from
> 0 to the limit of the format (Appendix B). There are no separate modes: "no retention" is depth 0,
> "latest" is depth 1, "log of N" is depth N. The profile bounds only the depth a node uses as a
> source. A recipient or relay MUST accept a publication of any depth the format allows; if its memory
> holds fewer than N publications of the channel, it retains as many of the latest as it holds. The
> depth of the latest accepted publication of the channel governs: when it decreases, the excess old
> publications are deleted immediately; the depth of a publication accepted in the window does not
> change it. A publication of depth 0 is never retained. At depth 1 or more, a publication without
> data that opens no stream clears the channel: a recipient that accepts it deletes the retained
> publications of the channel with lower numbers and raises the floor to its number. The clearing
> publication itself is retained like any other, and the source applies the same to what it retains
> itself. A publication of depth 0 without data is delivered as an empty publication and clears
> nothing. A holder serves retained publications in number order (R-CH-11), so
> a reader that receives publications which a later one clears ends in the same state as a reader that
> was connected all along. A relay does not know that a publication clears, because the absence of
> data is inside the ciphertext, and it does not need to: it retains by depth alone.
> *Serves:* P12. *Verified by:* model.
> *Follows from:* A4, C1, C7.

> **R-CH-11.** At depth N ≥ 1 the source, the recipient, and the relay retain the N latest
> publications of the channel in number order. At depth 1 a new publication replaces the previous one.
> A holder, that is the source or a relay, after the hello of a channel reader sends it the latest key
> grant of the channel followed by the retained publications in number order (for a relay this is
> R-REL-3). State thus reaches a reader also on a direct link without a relay. Every holder, a reader
> included, keeps what it retains in the retained store of the host (R-ARC-8): the retained
> publications, the chunks of stored streams, and, at a relay, the key grants, key requests, and join
> requests it holds for others. With them it keeps in the store the passport of the author of every
> object it retains, because the passports of other devices do not survive a reboot otherwise
> (R-CORE-6). When the core starts, it first takes back the passports and verifies them against its
> checkpoint (R-MEM-3), then takes back the rest in the order key grants, publications, chunks,
> requests, and treats each object as one that has just arrived on the link of its author: an object
> that passes the checks and still belongs to what the node retains is kept, and the core has the host
> delete every other one. A node whose store kept nothing starts with an empty window, and nothing
> else changes. The chunks of a stored stream (R-STR-12) are held exactly as long as its opening
> publication: when a holder stops retaining the publication, the core has the host delete the chunks,
> and at start it has the host delete every chunk whose opening publication it does not retain.
> *Serves:* P12. *Verified by:* model.
> *Follows from:* A4, C5.

> **R-CH-12.** Depth 0: a relay forwards the publication only to connected readers and does not retain
> it. The recipient delivers it to the application and does not retain it.
> *Serves:* P15. *Verified by:* relay model.
> *Follows from:* A4, A9.

> **R-CH-13.** A recipient MUST accept publications and grants only from a valid member (R-MEM-2) with
> the publish right. The source grants a channel key only to a valid member with the read right, and a
> recipient without this right MUST reject the grant. When a source is no longer valid under a node's
> checkpoint, the node in the same event erases what it holds of that source: the channel keys, the
> retained publications and their stored chunks, and the pending key requests; the highest accepted
> numbers and the floors stay (R-CH-9); it ends the fetches and live streams of that source's channels
> with a reason. The subscriptions stay: they are the application's, and when the device is valid
> again, for example under a passport with changed rights (R-MEM-4), the node sends its key requests
> anew (R-CH-16). When the node's own passport no longer carries the read right, the node in the same
> event erases its channel keys, the retained publications of the channels it reads and their stored
> chunks, and its pending key requests; the highest accepted numbers, the floors, and the
> subscriptions stay, and it ends the fetches and live streams of those channels with a reason. In
> every event in which the node passes to a new passport of its own that carries the read right, it
> sends its key requests anew for its subscribed channels and keeps the keys it holds until the
> answers (R-CH-16), so a node that skipped the checkpoint in which its passport lacked the right
> asks as well. A consequence: a reader that regains the read right is granted the current key and
> reads the publications retained under it, including those published while it lacked the right, as
> every new reader reads the retained history (R-CH-11).
> *Serves:* P4, P5. *Verified by:* model.
> *Follows from:* A1, A2, C1.

> **R-CH-14.** Content is padded to a padding bucket. The source chooses the buckets; the defaults are in
> Section 13. The reader's core does not check the buckets. Data plus padding MUST NOT exceed 4096 bytes,
> and the padding MUST consist of zero bytes; otherwise the publication MUST be rejected.
> *Serves:* N5. *Verified by:* vectors.
> *Follows from:* A4, A5.

> **R-CH-15.** Data is up to 4096 bytes inside the publication. A larger payload is carried by a
> stored stream that the publication opens (R-STR-12). The core does not parse data and does not know
> its format.
> *Serves:* R-ARC-2. *Verified by:* code review.
> *Follows from:* C3, C5.

> **R-CH-16.** A reader that has no valid channel key sends a key request. It has none when the
> subscription is new, when the key is lost, when a grant it receives is sealed to an epoch it has
> erased, and when a publication of the channel with a valid signature of the source carries a key
> generation above the one it holds (R-CH-9). The request carries: bus, root generation, source
> device, reader, channel label, current sealing key epoch, 16 random bytes, device key signature. The
> source answers with a grant of the current key carrying these bytes in its header, if the reader is
> still a reader of the channel; a grant that carries the bytes of the reader's own request was made
> after the request, so its floor is fresh (N7). A source that does not hold the reader's claim of the
> epoch the request names asks for it (R-MEM-7) and drops the request; the repeated request finds it.
> The request stays pending until the reader accepts such a grant, of at least the key generation that
> made its key invalid (R-CH-9), and the reader sends it again after every "reset nonces" event. The
> request itself is not persisted: after a start a reader sends its key request anew for every
> subscribed channel on which it holds the read right, whether or not it holds a valid key, and keeps
> the keys it holds until the answers; it does so as well when it passes to a new passport of its own
> that carries the read right (R-CH-13). A request from a reader that holds the current key is answered
> with a grant of that key; nothing rotates. The request is a control-plane object: a relay keeps one request per
> pair (reader, channel label), delivers it to the source when it connects, and at once serves the
> reader the grant and the retained publications it holds for it (R-REL-3).
> *Serves:* P1, P12, P13. *Verified by:* model, Tamarin.
> *Follows from:* A5, A10, C1.

> **R-CH-17.** A node MUST accept a key grant only for a pair (source, channel) to which its
> application has subscribed; it computes the label of the pair itself and compares it with the label
> in the grant. Any other grant is dropped and changes no state. When the application subscribes, the
> node sends the key request (R-CH-16). When the application unsubscribes, the node erases the channel
> key and the channel record. The memory a node spends on channels is thus bounded by what its own
> application asked for: no member can fill another node's memory with grants.
> *Serves:* P14. *Verified by:* model, low-memory test.
> *Follows from:* A9, C5.

The cost of this design compared with a key per publication: a reader stores 32 bytes per channel, and
a compromised reader discloses the publications of the channel since the last key rotation. The gain: a
publication carries about 200 bytes of overhead besides its signature instead of 1168 bytes per reader, the expensive X-Wing
operation is performed per grant rather than per publication, and there is no limit on the number of
readers.

## 10. Calls and Streams

A call is executed only if the commander signed it over a random nonce that the target issued to it and
has not yet consumed.

### 10.1. Call Flow

1. The commander requests a nonce from the target. The target answers with the current value of its
   nonce slot for this commander, creating the slot on the first request.
2. The commander signs the call with this nonce and seals the command to the target's sealing key.
3. The target checks the nonce against the slot and the key epoch, and verifies the signature
   (R-CALL-5). If both hold, it opens the command, replaces the nonce in the slot with a fresh one,
   checks the permission, executes the action, and replies. The reply carries the next nonce, so the
   next call takes a single round trip.
4. On a mismatch the target executes nothing, leaves the slot unchanged, and returns the current nonce.
   If the commander has no slot yet (for example after "reset nonces"), the refusal is the answer to a
   nonce request: the target creates the slot and returns its value.

### 10.2. Call Requirements

> **R-CALL-1.** A nonce slot exists per pair (commander, target), is kept in RAM only, and holds 16
> random bytes.
> *Serves:* P10. *Verified by:* Tamarin, model.
> *Follows from:* A2.

> **R-CALL-2.** The call body contains: the bus, the hash of the signing key, the commander device, the
> target, the nonce, the commander's root generation and checkpoint number, the epoch of the target's
> key, and the sealed command. The signature covers the whole body.
> *Serves:* P10. *Verified by:* Tamarin.
> *Follows from:* A6, C2.

> **R-CALL-3.** The command contains the action number 1..64, the arguments, and, if the commander
> requests a stream, the mode of each of its two directions and, if the direction from the target is
> ordered, the commander's initial credit. It is sealed with HPKE to the target's key; the other body
> fields are associated data.
> *Serves:* P1, P10. *Verified by:* Tamarin.
> *Follows from:* A5, A6.

> **R-CALL-4.** The target MUST execute the action only if the nonce matched the slot and the signing
> key has the right to this action under the target's passport. The class of an action is the
> target's: it comes from the permits in the target's passport, never from the call. An action that a
> permit names in both of its sets is of the confirmation class. An automatic action is signed by the
> commander's device key. A confirmation-class action is signed by the commander's user-presence key
> or by the root key. The root key has the right to every action; the device and user-presence keys of
> the root device have only the rights the target's passport gives that device. The commander's core
> chooses the signing key from the target's passport, which it holds or requests (R-MEM-7): the device
> key for an automatic action, the user-presence key for a confirmation-class action, and, on the root
> device only, the root key for an action that no other key of this device may sign: an action the
> permits do not give this device, or a confirmation-class action when the device has no user-presence
> key. If none applies, the core refuses the operation with a result code and sends nothing.
> *Serves:* P10. *Verified by:* Tamarin, model.
> *Follows from:* A1, A9, C1.

> **R-CALL-5.** The target checks a call in one order: the nonce against the slot, the key epoch
> (R-CALL-13), the signature, and the opening of the command; then it replaces the value of the slot
> with fresh random bytes; then it checks, in this order, the right (R-CALL-4), that a handler is
> registered for the action, that the link carries streams if the call asks for one (R-STR-7), and
> that a stream slot is free (R-STR-6), answers with the result code of the first check that fails
> (R-CALL-11), and otherwise executes. A call that fails the signature or does not open is dropped and
> leaves the slot unchanged, so nobody but the commander consumes its nonce. One nonce therefore
> executes at most one action, and the slot is never empty: the reply carries the value the slot holds
> when the reply is sent. If the slot was erased between the call and the reply (R-CALL-7, R-CALL-8),
> the reply carries no next nonce, and the commander starts its next call with a nonce request.
> *Serves:* P10. *Verified by:* model.
> *Follows from:* A2, C1.

> **R-CALL-6.** On a nonce mismatch the slot MUST NOT change. The answer to a mismatch requires neither
> decapsulation nor a signature from the target. If there is no slot for the commander, the answer is
> that to a nonce request: the slot is created under the conditions of R-CALL-7, so a call that a reset
> made stale costs one round trip, not two.
> *Serves:* P14. *Verified by:* model, load test.
> *Follows from:* A9, A10.

> **R-CALL-7.** The target creates slots only for commander devices named in its passport and for the
> root device of the generation (R-MEM-17). A call signed by the root key comes from the root device.
> A nonce request from anyone else is not answered. When a device stops being a commander of the
> target (a new passport of the target, or the device's revocation), its slot is erased in the same
> event, and the target sends no reply to a device that is no longer valid.
> *Serves:* P14. *Verified by:* model.
> *Follows from:* A9, C5.

> **R-CALL-8.** The host event "reset nonces" erases all slots. The host raises it from its own uptime
> counter with the period set by the profile. A reboot erases the slots by itself. In the same event a
> node, as a commander, forgets the nonces it holds for targets with no call in flight, so its next
> call starts with a nonce request: a held nonce older than the period has most likely been erased at
> the target, and a call over it would end with the outcome unknown (R-CALL-13). A commander has one
> call in flight per target: an invocation for a target with a call in flight is refused with a result
> code. A call waits in flight while the core asks for the target's passport, sealing key claim, or
> nonce. A call that was already in flight at the previous "reset nonces" event ends at this one: with
> a result code if it was never sent, otherwise with the outcome unknown (N6). A call ends in the same
> way when its target is no longer valid under the commander's checkpoint, and a reply is accepted
> only from a valid target.
> *Serves:* P10. *Verified by:* model (nondeterministic event), simulator.
> *Follows from:* A2.

> **R-CALL-9.** The reply is encrypted with a key exported from the HPKE context of this call
> ([RFC9180], Section 5.3), with the hash of the open fields of the reply, which include the call
> identifier, as associated data (Appendix B, Section B.6). The reply carries no separate signature:
> only the target can open the context.
> *Serves:* P11. *Verified by:* Tamarin.
> *Follows from:* A5, A6.

> **R-CALL-10.** The reply contains the result code, an optional message, data, and stream number, and
> the next nonce. A reply that opens a stream also carries the target's initial credit, if the
> direction from the commander is ordered. The open header of the reply is: bus, target, commander
> device, and the hash of the call body without the signature (one body can carry
> more than one valid signature, so a hash of the envelope would not be unique). The relay routes the reply
> by it, and the commander finds its call by it. The execution result is never sent outside the
> ciphertext.
> *Serves:* P1, P11. *Verified by:* vectors.
> *Follows from:* A5, A6.

> **R-CALL-11.** Result codes 0..255 belong to the bus, 256..65535 to the application. The core of the
> target sets: no right (R-CALL-4), action not served (no handler is registered for the action), too
> many streams (R-STR-6), and streams not carried (R-STR-7). The handler of the application sets:
> done, denied by the user, and bad arguments, or a code of its own. A target reports a halted bus
> with a halt proof (R-MEM-10), not with a result code.
> *Serves:* interface. *Verified by:* vectors.
> *Follows from:* C1.

> **R-CALL-12.** A relay informs the commander that the target is unreachable with its unsigned refusal
> (Appendix B, `RelayRefusal`, code 4). The commander treats it as a hint and does not conclude from it
> that the call was not executed.
> *Serves:* N6. *Verified by:* interface test.
> *Follows from:* A4.

> **R-CALL-13.** There are two open refusals before decapsulation, and the target checks them in this
> order: first "nonce mismatch" (carrying the current nonce), then "stale key epoch" (carrying the
> target's current sealing key claim). A halted target answers not with a refusal but with a halt
> proof (R-MEM-10), which can be verified. The refusals are unsigned, do not consume the nonce, and
> require neither decapsulation nor a signature from the target. The commander treats them as hints.
> After "stale key epoch" it retries the call automatically, with the same nonce and the new key: this
> refusal means the nonce matched and was not consumed, so the action is executed at most once. After
> "nonce mismatch" it does not retry automatically: a network adversary obtains such a refusal by
> replaying an already executed call and withholding the reply, and an automatic retry would execute
> the action twice. A call that is not marked as idempotent stays in flight until its reply arrives or
> it ends at the second "reset nonces" event after it went in flight (R-CALL-8), so a reply that the
> refusal of a repeated frame overtook is
> still accepted; then the core reports to the application that the outcome of the call is unknown
> (N6). It retries only a call that the application marked as idempotent when sending it. Only the
> party that knows the meaning of an action knows whether to repeat it ([BIRRELL]; the end-to-end
> argument of Section 4.1). A "no right" refusal can only be given after decapsulation; it travels in
> the encrypted reply, and the nonce is then consumed. Per call the commander makes at most one
> automatic retry per kind of open refusal. A call signed with the user-presence key or the root key is
> never retried automatically: every such signature requires a new user confirmation (R-CORE-2). A
> "stale key epoch" refusal is accepted only if the attached claim is signed by the target's key, its
> epoch is not below the one known to the commander, and it is strictly greater than the epoch the call
> was sealed to: a claim that reached the commander on its own may already have raised the known
> epoch.
> *Serves:* P10. *Verified by:* model.
> *Follows from:* A2, C1.

### 10.3. Stream Requirements

A stream is a sequence of chunks under keys set by the message that opens it. There is one stream
mechanism with three uses. A call stream runs between the two parties of a call in both directions
(this section). A channel stream runs from a source to the readers of a channel, either live or
stored (Section 10.4). Chunks travel only over links with streams (R-REL-12).

> **R-STR-1.** A call stream is opened by the reply to a call. The keys of the two directions are
> derived from the HPKE context of this call with different labels.
> *Serves:* P11. *Verified by:* Tamarin.
> *Follows from:* A5, A6, C4.

> **R-STR-2.** A chunk of a call stream contains: target and commander, a direction bit (from the
> commander or from the target), the stream number, the chunk number, flags (data, credit, end), the
> amount of added credit in bytes if the credit flag is set, and the ciphertext. The cipher nonce
> equals the chunk number; the chunk header is associated data. The target chooses the stream number
> in the reply; it differs from the numbers of the streams the target has open with this commander. A
> recipient first authenticates a chunk: a chunk of a stream it does not have, or one that fails
> authentication, is dropped, changes no state, and causes no answer (R-STR-3). It then checks an
> authenticated chunk in three stages, in this order. First the form: a flag combination other than
> exactly one of the three, a data chunk without data, a credit chunk that adds nothing or grants
> credit for a lossy direction, or an amount of credit without the credit flag closes the stream.
> Second the repeat: a chunk whose number is not above the highest one accepted in its direction is
> dropped and does not close the stream, in either mode (R-STR-3), since links do not filter repeated
> frames (R-ARC-7). Third the state: in an ordered direction a number that skips ahead or data beyond
> the granted credit (R-STR-4), and a credit chunk that would raise the unspent credit of its
> direction above 2^32 - 1 bytes, close the stream. Only this order gives both: a repeat of an
> accepted chunk never closes a stream, and a chunk of a wrong form always does. Chunk numbers run from 1
> to 2^31 - 1: a chunk with a number outside this range is rejected, and a sender keeps the last
> number for the end chunk.
> *Serves:* P1, P11. *Verified by:* vectors, Tamarin, model.
> *Follows from:* A6, C1, C2.

> **R-STR-3.** Each direction of a call stream has one of two modes, and the call names both; the two
> directions may differ, so one stream carries, for example, video one way and input the other.
> Ordered: the recipient MUST accept a chunk only with a number one greater than the previous one; a
> chunk with a number it has already accepted is a repeat and is dropped, and a number that skips
> ahead closes the stream. Lossy: the recipient accepts a chunk with a number greater than the highest
> accepted, neither waits for nor requests the missing ones, and silently drops a chunk with a lower
> or equal number. There is no credit for a lossy direction. The recipient's core holds at most one
> accepted chunk that the application has not yet taken, and a newer accepted chunk replaces it. A
> chunk of a stream the recipient does not have (the stream is closed or the recipient rebooted) is
> dropped in either mode, changes no state, and causes no answer: there is no stream key to answer
> with, and an open refusal would let an outsider probe which streams are alive.
> *Serves:* P11. *Verified by:* model.
> *Follows from:* A9, C1, C5.

> **R-STR-4.** In an ordered direction a sender MUST NOT send more data than the credit granted to it.
> Each ordered direction has its own credit, granted by its recipient. The commander's initial credit,
> for the direction from the target, travels in the command; the target's initial credit, for the
> direction from the commander, travels in the reply; after that the recipient adds credit with chunks
> carrying the credit flag. A credit chunk travels in the direction opposite to the one it credits,
> whatever the mode of the direction it travels in, and the core applies it on arrival: it is not held
> for the application. The reply opens the stream in the modes the command asked for; the target
> cannot change them. A chunk with its header fits in one frame. Exceeding the credit closes the
> stream.
> *Serves:* P14. *Verified by:* model.
> *Follows from:* A9, C5.

> **R-STR-5.** A call stream is closed by an "end" chunk, by a chunk that breaks a rule (R-STR-2), by
> the host event "link down", by the event "reset nonces" when there has been no traffic since the
> previous such event, by a halt of the bus, by a root change (R-MEM-12), and when either party is no
> longer valid under the node's checkpoint. The core reports the reason to the application.
> *Serves:* P5, P8. *Verified by:* model.
> *Follows from:* A1, A2, A8, C1.

> **R-STR-6.** The number of open streams is bounded by the profile. Opening beyond the limit is
> rejected with a result code, not by tearing down existing streams. A commander reserves one of its
> places when it sends a call that requests a stream and frees it when the call ends without one; with
> no place free, the core refuses the invocation with a result code and sends nothing.
> *Serves:* P14. *Verified by:* model.
> *Follows from:* A9, C5.

> **R-STR-7.** A relay forwards the chunks of a call stream without modification over links with
> streams (R-REL-12) and does not store them. A call stream is opened only if the links at both of its
> ends carry streams. The core of a commander whose link toward the target carries no streams refuses
> the request for a stream and sends nothing. A target that receives a call requesting a stream on a
> link without streams does not deliver the call to the application: it consumes the nonce and replies
> with the result code "streams not carried" (R-CALL-11). A reply that opens a stream may reach a
> commander whose link toward the target no longer carries streams, for example after the link went
> down and came back without them: the core delivers the result of the call, closes the stream at once
> with a reason, and frees its place (R-STR-6); the target's end closes when it is idle (R-STR-5) or
> when its link goes down.
> *Serves:* P15. *Verified by:* relay test, model.
> *Follows from:* A4, C1.

### 10.4. Channel Stream Requirements

A channel stream carries data from one source to the readers of a channel. It rides on the channel:
the readers and the revocation are those of the channel, and nothing is granted per stream. It has
two uses. A live stream is pushed by the source as the data appears; a chunk may be lost, and
nothing is stored. A stored stream is complete before it is announced; holders keep its chunks as
long as they retain the opening publication, and a reader fetches the chunks it wants.

> **R-STR-8.** A channel stream is opened by a publication in the channel, the opening publication.
> Its header carries the stream key, the public half of a one-time signing key of the suite
> (R-KEY-10), and its content carries the stream secret, 32 random bytes; the source's core generates
> both for this
> stream. The header also states the use: for a stored stream it carries the chunk count, for a live
> stream it carries none. The stream is named by the source, the channel label, and the number of the
> opening publication. A chunk carries this name, the chunk number, flags, and the ciphertext. The
> cipher key is derived from the stream secret; the nonce equals the chunk number, and the chunk
> header is associated data. Every chunk is signed with the stream key over the chunk header and the
> hash of the ciphertext, so a reader, who knows the cipher key, cannot pass its own chunk as the
> source's, and a relay, which sees the stream key in the header, verifies a chunk before it stores it
> (R-REL-2). Two chunks of one stream with the same number and different bytes stop the source
> (R-MEM-19). Chunk numbers start at 1 and increase by one. A chunk with its header and signature fits
> in one frame. The stream key and the stream secret are made before the opening publication: the
> source can therefore prepare the chunks of a stored stream before the header that counts them
> exists. The opening publication of a channel stream, live or stored, has depth 1 or more: the
> source's core refuses to open a stream with depth 0, with a result code, and a publication of depth
> 0 that carries a stream key is rejected as malformed (Appendix B, Section B.5).
> *Serves:* P1, P2. *Verified by:* Tamarin, vectors.
> *Follows from:* A5, A6, C4.

> **R-STR-9.** A node keeps the state of a live channel stream only after its application has taken
> the stream named in an opening publication it retains (R-CH-9); the number of streams a node holds
> is bounded by its memory, and taking one beyond it is refused with a result code, as is taking a
> stream whose opening publication the node does not retain, and taking one when no link to the source
> or to a relay carries streams. A stream the node holds does not depend on its opening publication
> staying retained: it closes only by R-STR-10. A chunk of a stream the node does not hold is
> dropped and changes no state. For a stream it holds, the node MUST accept a chunk only if its number
> is greater than the highest accepted one, the signature verifies under the stream key, and the
> source is a valid member with the publish right (R-CH-13); it verifies the signature before it
> decrypts. It delivers the data to the application with the chunk number, so the application sees
> gaps. The node neither waits for nor requests a missing chunk. There is one mode and no credit: the
> core holds at most one accepted chunk that the application has not yet taken, and a newer accepted
> chunk replaces it, so a slow reader loses chunks and delays no one. A reader that accepts a retained
> opening publication takes the stream at the chunk that arrives next.
> *Serves:* P2, P4, P14, N13. *Verified by:* model, Tamarin.
> *Follows from:* A6, A8, A9, C5.

> **R-STR-10.** A live channel stream carries the flags "data" and "end". The private stream key and
> the chunk number live only in the memory of the source's core: a reboot of the source ends the
> stream. The source ends a live stream with a signed "end" chunk. It MUST end every live stream of a
> channel when the channel is marked for a new key (R-CH-5), so a removed reader, who knows the cipher
> key of the stream, reads nothing sent after its removal. A reader closes a stream it holds when it
> accepts the "end" chunk, when it accepts a key grant of a higher generation for the channel, when
> the source is no longer valid under its checkpoint, when its own passport no longer carries the read
> right (R-CH-13), when the bus halts, at a root change (R-MEM-12), when the application
> unsubscribes from the channel or releases the stream, and when the node reboots. The application
> opens a new stream with a new opening publication under the new key.
> *Serves:* P5, P8. *Verified by:* model.
> *Follows from:* A2, A5, A8.

> **R-STR-11.** A relay forwards the chunks of a live channel stream as R-REL-8 states, over links
> with streams (R-REL-12), and stores none of them. It forwards them without verifying, as it forwards
> a call (R-REL-2): a relay may hold fewer publications of the channel than the depth (R-CH-10), so
> it cannot count on holding the opening publication and its stream key. A chunk that a relay or the network altered or made up is rejected
> by every reader (R-STR-9).
> *Serves:* P15. *Verified by:* relay model, relay test.
> *Follows from:* A4.

> **R-STR-12.** A stored stream carries a payload larger than a publication. The source reserves the
> number of the opening publication when the application begins the stream (R-CH-8), because the
> chunks carry it in their name. The core cuts what the application writes into chunks, encrypts and
> signs each, and has the host store it; when the application completes the stream, the source
> discards the private stream key and publishes the opening publication with the chunk count in its
> header. A stored stream is opened only at depth 1 or more: a publication whose header carries a
> chunk count and depth 0 MUST be rejected. The source and the relays hold the chunks exactly as long
> as they retain the opening publication (R-CH-11). A relay that accepted the opening publication on
> the link of its source fetches the chunks as a reader does, from the source or from another holder
> over a link with streams, and stores only the chunks that arrive in answer to its own requests and
> whose signature verifies under the stream key in the header (R-REL-2): the signature, not the link,
> shows that the source made a chunk. A relay that does not yet hold all the chunks asks for
> the missing ones again whenever a hello completes on a link with streams to the source or to another
> holder, and after every "reset nonces" event; it deletes the publication and its chunks when the
> publication leaves the window. A relay serves the opening publication of a stored stream to readers
> only when it holds all its chunks, and one whose link to the source carries no streams does not
> store such a publication at all. A reader requests a chunk by the stream name and the chunk number,
> in any order, over any link with streams to a holder, that is to the source or to a relay; a request
> without an answer is sent again after every "reset nonces" event. It MUST accept only a chunk that
> it requested, whose number is not above the chunk count in the header, and whose signature verifies
> under the stream key; it verifies the signature before it decrypts. The count is covered by the
> source's signature on the publication, so a truncated stream is detected. The application asks for
> any range of chunks, several ranges at once if it wants, and may cancel a request. The core delivers
> the verified chunks of a range in order. It keeps several requests in flight: the window is the
> number of chunks the core memory holds for this fetch, a local value that no peer sees and that is
> at least 1. A chunk that arrives ahead of its turn waits inside the window. The core requests
> further chunks as the application takes the delivered ones (R-API-2), so nothing accumulates beyond
> the window (R-CORE-4) and the application sets the pace. A holder, that is the source or a relay,
> keeps no state for a fetch: it answers every request on its own, after the hello and over a link with
> streams, with the chunk or with the answer that it does not hold it, to a device to which it serves
> the publication and to a valid member with the relay right (R-REL-5); the source pushes no chunks. A
> fetch belongs to no link and no holder. It ends, and the core reports the reason, when the range is
> delivered, when the application cancels it, when the source stops being valid or is stopped, when the
> bus halts, and when the node stops retaining the opening publication. When a link goes down, or a
> holder stops being valid or is stopped, only the requests sent to it end, and the core sends them
> again on a link with streams to a holder; when no such link is left, it reports that to the
> application as a hint. The answer that a holder does not hold a chunk ends only that request: the
> core reports it to the application as a hint, as in an introduction (R-JOIN-10), and asks for the
> chunk again on another link with streams to a holder or after the next "reset nonces" event.
> *Serves:* P2, P14. *Verified by:* vectors, fuzzing, model.
> *Follows from:* A4, A6, A10, C1, C4, C5.

## 11. Relays

A relay stores and forwards what it cannot read; its honesty is needed only for delivery, not for
security.

A relay is a node of the bus with the relay right. It sees the bus as a member does (N5). There is
no relay outside the membership: a party that only carries frames between two nodes is transport
(R-ARC-7).

> **R-REL-1.** A relay is a member whose passport is valid and carries the relay right. There is no
> other list of relays: a device stops being a relay when its entry is revoked or changed to one without
> the right. A node accepts a link after the key exchange (R-ARC-7) and a hello in which each side
> signs with its device key the hellos of both sides; a hello covers the key exchange, a nonce, the
> list of versions, and whether the side carries streams on this link (R-REL-12). A node rejects a
> hello that carries its own device identifier or its own nonce. Before the hello, and when root
> generations differ, the sides exchange control-plane objects: the latest root change record, the
> checkpoint, passports, sealing key claims, the bus keys, and proofs of a contradiction (Appendix B,
> Section B.4). A hello that is not complete is sent again on the "reset nonces" event; if the two
> sides share no version, it does not complete, and the core reports that once for the link. These
> objects are self-verifying, so a node with an old passport receives a new one and repeats the hello.
> They are returned to whoever asks on a link (R-MEM-7). A node drops every other frame from a peer
> whose passport is not valid under its checkpoint, except the messages of an introduction (Section
> 7).
> *Serves:* P4, P14. *Verified by:* Tamarin, model.
> *Follows from:* A3, A10, C4, C6.

> **R-REL-2.** A relay MUST verify the Root signature on checkpoints, a page against the table root of
> its target and a passport against the entry of its slot (R-MEM-2, R-MEM-5), and the signature of the author on every object it
> stores. It stores an object only if the object arrived on the link of the device that signed it.
> Checkpoints, pages, passports, root change records, sealing key claims, halt proofs, and device
> proofs are the exception: they are taken from any link, because each is verified by its own
> signatures and ordered by its own numbers. A relay forwards without storing what it cannot verify,
> namely calls, replies, refusals, and the chunks of call streams and of live channel streams; their
> recipient verifies them (R-REL-8). A chunk of a stored stream is a further exception: it is taken
> from any link with streams on which it answers the relay's own request, and stored only if it
> verifies under the stream key in the header of the opening publication (R-STR-12). A candidate (R-MEM-18) is verified by
> no one, so a relay does not store candidates for others: it keeps those in its own passport cache,
> as every node does.
> *Serves:* P2, P14. *Verified by:* relay model.
> *Follows from:* A4, A6, C2.

> **R-REL-3.** A relay retains publications keyed by (bus, source, channel label) according to the
> retention depth in the header, with the chunks of their stored streams (R-STR-12), and serves them
> to a reader in publication number order. It keeps the latest key grant for each quadruple (bus,
> source, channel label, reader), whether or not there are publications, and serves it before the
> publications. A grant with a generation not less than the held one replaces it. At equal generation
> it may carry the nonce of a key request (R-CH-16), and one with a lower floor than the held one is
> dropped. The relay compares the commitment of a grant with that of every grant of the same key
> generation it holds for the channel, for any reader: two commitments under one generation are a
> proof against the source (R-MEM-19). When the relay accepts a grant of a higher key generation, it
> deletes the grants of lower generations it holds for the other readers of the channel, so a reader
> that was not granted the new key is served nothing more. A grant that raises the floor makes the
> relay delete what it retains of the channel below it (R-CH-5, R-CH-9). The opening publication of a
> stored stream is served only when the relay holds all its chunks (R-STR-12). The relay serves a
> reader after the reader's hello and again when it receives a key request from that reader. A key
> request is deleted once the relay has forwarded to the reader a grant with the same nonce or has
> received a new request from the reader for the same channel label.
> *Serves:* delivery. *Verified by:* relay model, simulator.
> *Follows from:* A4, A9, C5.

> **R-REL-4.** Relay memory is divided into quotas: per bus and per member within a bus. Every stored
> object counts against the quota of the member that signed it: publications with their stored chunks
> and key grants against the source, a key request against the reader, a join request against the
> acceptor. An object that replaces its predecessor (R-REL-3, R-CH-11) frees the predecessor first. If
> the object still does not fit the member's quota, the relay evicts objects of the same member in one
> order: first its publications with their stored chunks, where the publication that arrived first
> picks the channel and the publication of that channel with the lowest number goes, and this repeats
> while needed (R-CH-10); then its join requests, oldest first; then its key requests, oldest first;
> then its grants, oldest first. A join request evicts only join requests (R-JOIN-7). A publication
> whose storing would evict a publication of its own channel with a higher number is refused, in this
> step and in the next, so a late publication never outlives a newer one (R-CH-11). If
> nothing of that member is left to evict, the relay refuses the object
> (Appendix B, `RelayRefusal`). When storing an object would exceed the bus quota, the relay counts
> the object as stored and evicts in the same order from the member that occupies the most, as long as
> that member occupies more than the average of the members with stored data. A join request evicts
> no publication of its own signer here either: if the signer is that member, only its other join
> requests are evicted, and the join request is refused when none is left. The incoming object
> itself is not evicted: if it is all that is left of the largest member, or if no member is above the
> average, it is refused (Appendix B, Section B.10). The relay decides this before it changes
> anything, so an object that ends refused evicts nothing. A member that occupies no more than its
> equal share of the bus quota therefore never loses an object because of another member [DEMERS]. The
> quotas are local parameters of the relay.
> *Serves:* P14. *Verified by:* model (fair-share invariant).
> *Follows from:* A9, C5.

> **R-REL-5.** A relay serves a publication only to devices for which it has seen a key grant of this
> channel, and to the source itself. It answers a request for a chunk of a stored stream from those
> devices and also from a valid member with the relay right, after the hello and over a link with
> streams (R-STR-12), so relays fetch chunks from one another; a chunk is readable only with the
> channel key.
> *Serves:* N5. *Verified by:* relay model.
> *Follows from:* A4, A5, A9.

> **R-REL-6.** A relay deletes what it stores for a device that is revoked under its checkpoint, and
> accepts nothing more for or from it. A relay whose own entry is revoked, or changed to one without the
> relay right, deletes everything it stores for the bus, including the join requests it holds, and
> serves the bus no more.
> *Serves:* P5. *Verified by:* relay model.
> *Follows from:* A1, C4.

> **R-REL-7.** A relay stores and returns on request the latest checkpoint it knows with its table,
> passports, sealing key claims, and the latest root change record. These are open objects of the bus.
> *Serves:* P5, N1. *Verified by:* model.
> *Follows from:* A7.

> **R-REL-8.** A relay forwards calls, replies, and stream chunks to connected devices and does not
> store them. A node sends a frame that is meant for another device only to that device or to a peer
> whose valid passport carries the relay right, and a node without the relay right drops such a frame.
> It forwards a channel stream chunk as it forwards a publication of depth 0 (R-CH-12): only if the
> chunk arrives on the link of the source it names, only to the connected readers of the channel
> (R-REL-5), and without storing it. It forwards an unsigned `Nonce` or `Refusal` only if it arrived
> on the link of the target it names, so that only the peer of a link can forge one (Appendix B,
> Section B.1). A `NonceRequest` changes nothing at the target and a `Reply` is authenticated by the
> reply key, so these are forwarded from any link. A relay sends no `Refusal` for a call of which it is
> not the target: it speaks for itself only in `RelayRefusal` (R-CALL-12).
> *Serves:* P15. *Verified by:* relay model.
> *Follows from:* A4.

> **R-REL-9.** A relay holds join requests for the Root (R-JOIN-7).
> *Serves:* P14. *Verified by:* relay model.
> *Follows from:* A4, A10.

> **R-REL-10.** Every property of Section 3.2 holds when the relay behaves arbitrarily. Delivery
> (R-REL-3) requires an honest relay and connectivity.
> *Serves:* P15. *Verified by:* model with a malicious relay.
> *Follows from:* A4, C2.

> **R-REL-11.** A node is connected to any number of relays at once. The same publication arriving
> over different paths is accepted once (R-CH-9). A node passes a newer checkpoint and a newer root
> change record from one relay to another (R-MEM-6), so a lagging relay catches up without the Root.
> *Serves:* P12. *Verified by:* simulator.
> *Follows from:* A7.

> **R-REL-12.** In its hello a node states whether it carries streams on this link. Over a link on
> which either side does not, no chunk is sent, whether of a live or of a stored stream, and a chunk
> that arrives on such a link is dropped. The core reports to the application that a path carries no
> streams (R-API-4). A relay that is willing to carry messages but not streams states so on its links,
> and so does a node on a transport too narrow for streams.
> *Serves:* P17, delivery. *Verified by:* relay model, vectors.
> *Follows from:* C1, C5, C7.

## 12. Core State Machine, Interfaces, and Errors

### 12.1. Core State Machine

> **R-CORE-1.** The input events of the core are: start with restored state; link up, with the role of
> this side (it opened the link or accepted it) and whether this side carries streams on the link
> (R-REL-12); frame received; link down; application operation (R-API-2); time event (R-CORE-3);
> storage write result; retained store read result (R-CH-11, R-STR-12); and host key operation result
> (a public key, a signature, or a failure). There are no other inputs.
> *Serves:* R-ARC-1. *Verified by:* code review, model.
> *Follows from:* C1.

> **R-CORE-2.** The output effects of the core are: send a frame on a link; persist records and erase
> records, as one batch per event (R-ARC-8); have the host store, read, and delete an object of the
> retained store (R-CH-11, R-STR-12); request a host operation with the device, presence, or root key
> (the host produces a presence or root key signature only after user confirmation; the result arrives
> as an event, and the core does not wait for it); deliver to the application a publication, a call, a
> reply, stream data, or a chunk; report to the application a membership change, a join request, a
> candidate (R-MEM-18), the proof of a stopped device (R-MEM-19), the result of an introduction, the
> end of a stream or of a fetch with its reason, a channel of its own that has a new key and is empty
> (R-CH-5), a path that carries no streams (R-REL-12), a link with no common version (R-REL-1), a
> refusal of a relay as a hint (R-REL-4), the exhaustion of a counter (R-LIM-3), a checkpoint whose
> table its memory does not hold (R-MEM-14), and the result of an operation with its code; hand the
> application a secret that is carried outside the bus, namely a pairing code, an invitation, the
> private recovery key when a bus is created, and a root change record to be signed (R-API-2); and log
> a rejection with its rule code. There are no other outputs. The core has no effect that closes a
> link: frames it must not accept are dropped (R-REL-1). The core has at most one operation in flight
> with the presence key and one with the root key, because each of them needs the person; an operation
> of the application that needs a busy one is refused with a result code. Operations with the device
> key are executed by the host in the order the core emits them (R-CORE-7); each belongs to a link, a
> call, a channel, or a claim, so their number is bounded by the state the node holds. A failure
> result ends the operation that asked for the signature with a result code: nothing is sent, and a
> number persisted for it is not used again (R-MEM-15).
> *Serves:* R-ARC-1. *Verified by:* code review, model.
> *Follows from:* C1, C2.

> **R-CORE-3.** Time events are "reset nonces" and "rotate key epoch". The host raises them from its own
> uptime counter. The core makes no assumptions about the intervals between them.
> *Serves:* R-ARC-10. *Verified by:* model.
> *Follows from:* C1.

> **R-CORE-4.** The core operates in the memory that the host passed at start and allocates no other.
> The capacity of caches and the number of streams and nonce slots are determined by the size of this
> memory. When memory is short, the core refuses new work rather than destroying existing state. The
> memory for one frame and for the records of Table 12.1 is set aside at start; retained data,
> streams, and caches never take it, so a valid proof is never refused for lack of room, and a valid
> checkpoint only when its table exceeds what the host passed (R-MEM-14).
> *Serves:* P14, P17. *Verified by:* Kani, low-memory test.
> *Follows from:* C5.

> **R-CORE-5.** Table 12.1 lists every value that survives a reboot, the node that holds it, and the
> event that erases it. Nothing else is required to survive. What a node retains may survive in the
> retained store of the host and is verified again at start (R-ARC-8, R-CH-11). The device, presence,
> and root keys are stored by the host (R-KEY-1).
> *Serves:* P6, P12. *Verified by:* simulator with power loss; script check of the table against the requirements.
> *Follows from:* C4, C5.

Table 12.1. Persistent state.

| Value | Held by | Erased or replaced when |
| --- | --- | --- |
| Bus identifier with the first root key, the recovery key, and the first root device | Every member | Never |
| Root generation and the latest accepted root change record | Every member | A record of a higher generation is accepted (R-MEM-11) |
| Checkpoint, with its signature and its table | Every member | A newer checkpoint is accepted (R-MEM-5); a root change (R-MEM-12) |
| Own passport | Every member | A newer own passport is accepted. After a root change it is the node's own candidate until a passport of the new generation is accepted (R-MEM-18) |
| Halt proof | A halted node | A root change (R-MEM-12) |
| Stopped devices: device identifier | Every member | A root change (R-MEM-19) |
| Private sealing keys of the retained epochs and the current epoch number | Every node | The epoch is evicted (R-KEY-4) |
| Per own channel: key generation and the upper bound of the reserved publication numbers | A source | Never during the lifetime of the device key (R-CH-8) |
| Per own channel: channel key, rotation mark, configured readers still to be granted the new key | A source | A new key (R-CH-5); a root change (R-MEM-12) |
| Per own channel: configured readers | A source | The application changes them (R-API-2) |
| Subscriptions | A reader | The application unsubscribes (R-CH-17) |
| Per subscribed channel: highest accepted key generation and publication number, floor, depth of the latest accepted publication, the key generation that made the held key invalid, and of the latest accepted grant the header, the hash of the wrapped key, and the signature (R-CH-9) | A reader | The application unsubscribes (R-CH-17); a root change (R-MEM-12) |
| Per subscribed channel with a key: channel key | A reader | A grant of a higher key generation is accepted (R-CH-7); the application unsubscribes; the source is no longer valid, or the reader's own passport no longer carries the read right (R-CH-13); a root change (R-MEM-12) |
| Next checkpoint number and slot count | The root device | A root change (R-MEM-12) |
| Passports of the valid devices | The root device | The entry of the passport is empty in a new checkpoint (R-MEM-4); a root change (R-MEM-12) |
| Fingerprints of the open invitations | The root device | The invitation is used or cancelled; a root change (R-JOIN-9) |
| The introduction it holds, if it is an invitation | A device that is not yet a member | Its own passport is verified; the application withdraws it; a new one replaces it (R-JOIN-10) |

> **R-CORE-6.** Nothing but the values of Table 12.1 and the objects of the retained store (R-CH-11)
> survives a reboot. In particular these do not: call nonce slots, open calls, live streams and
> fetches, a pairing code and a running introduction, the join requests that wait for the owner on the
> root device, the candidates of other devices, and the cache of other devices' passports.
> *Serves:* P10. *Verified by:* model.
> *Follows from:* A2, C4.

> **R-CORE-7.** The core releases no result before the value it depends on is persisted: the storage
> write of an event is acknowledged before any other effect of that event that depends on it. A power
> loss between them leaves a state from which the core continues without violating any property. An
> event is processed to completion: the host executes the effects of one event strictly in the order
> produced and delivers the next event only after executing all of them, including the write. A frame
> that depends on a write waits for it in the host's buffer; the core needs no second buffer. The host
> reports the result of a write with the "storage write result" event. On a failure the host discards
> the effects of that event that follow the write, and the core halts the instance with code
> `store/failed`, which the bus state shows; after a restart it continues from the persisted state.
> *Serves:* P6, P12. *Verified by:* simulator with a failure at every step.
> *Follows from:* C1, C2.

> **R-CORE-8.** The core MUST work without the operating system's standard library and without unsafe
> code in its own modules.
> *Serves:* P17. *Verified by:* microcontroller build, CI check.
> *Origin:* project requirement.

> **R-CORE-9.** The same input in the same state produces the same output. The only source of
> nondeterminism is the host's randomness, and it is substituted in tests.
> *Serves:* verifiability. *Verified by:* simulator, trace replay.
> *Follows from:* C1.

> **R-CORE-10.** Table 12.3 gives the reaction of the core to every input of R-CORE-1 in every state
> of the node. The states are: no bus (the node holds no passport; it may hold an introduction); not a
> member (the node holds a bus but no passport that is valid under its checkpoint: a revoked device,
> or a member of a previous generation, R-MEM-18); member; and halted (R-MEM-8, R-MEM-13). A cell
> names the rule that defines the reaction. Where the checks of that rule do not hold, the input is
> dropped (R-ERR-6). "Drop" changes no state and sends nothing. After a storage failure (R-CORE-7)
> every input is dropped until the restart, except the reading of the identity and of the bus state. A
> revoked device returns to the bus as a new instance of the core, which is a node without a bus. A
> new instance is created for one signature suite and has the host generate a new device key of that
> suite (R-KEY-1, R-KEY-10): no instance starts with the device
> key of another, so numbers never start over under a key that has used them.
> *Serves:* R-ARC-1. *Verified by:* script check that no cell is empty and that the rows are the message kinds of Appendix B; model.
> *Follows from:* A8, A10, C1.

Table 12.3. Reactions of the core.

| Input | No bus | Not a member | Member | Halted |
| --- | --- | --- | --- | --- |
| Start with restored state | A new instance: have the host generate the device key (R-CORE-10, R-KEY-1). Otherwise start with the invitation it holds, if any (R-CORE-5) | Restore the state of Table 12.1 (R-CORE-5) | Restore the state of Table 12.1 (R-CORE-5); ask the host for the retained store (R-CH-11); sign the sealing key claim (R-KEY-2) | Restore the state and the halt proof; stay halted (R-MEM-10); ask the host for the retained store (R-CH-11) |
| Link up | With an introduction or a begun root change: exchange keys (R-ARC-7). Without either: nothing is sent | Exchange keys and send the hello (R-ARC-7, R-REL-1) | Exchange keys and send the hello (R-ARC-7, R-REL-1) | Exchange keys and send the hello (R-ARC-7) |
| Link down | Erase the link keys; an introduction stays (R-JOIN-10) | Erase the link keys | Erase the link keys; end the streams on the link with a reason (R-STR-5); end the chunk requests sent on it and send them again on a link with streams to a holder, or report a hint when none is left; a fetch stays (R-STR-12) | Erase the link keys |
| `LinkInit`, `LinkReply` | With an introduction or a begun root change: complete the exchange. Otherwise no answer (R-ARC-7) | Complete the exchange (R-ARC-7) | Complete the exchange (R-ARC-7) | Complete the exchange (R-ARC-7) |
| `Hello`, `Auth` | Drop | Compare the generations and the record identifiers (R-MEM-6); verify a hello of its own generation; exchange control-plane objects with the peer; answer a hello of the peer with its own hello and `Auth` (Appendix B, Section B.4, rule 4); no peer completes the hello with this node (R-REL-1) | Compare the generations: for a lower one send the root change record, for a higher one ask for it (R-MEM-6). For its own generation: verify (R-REL-1); answer a hello of the peer with its own hello and `Auth` (Appendix B, Section B.4, rule 4); compare pairs and send or ask for the checkpoint; compare the record identifiers and send the root change record or the checkpoint where they differ (R-MEM-6) | Same or lower generation: answer with the halt proof, and with the root change record it holds if the peer is at a lower generation (R-MEM-6). Higher generation: ask for the root change record (R-REL-1) |
| `Get` | Answer with the object if held, otherwise `NotFound` (R-MEM-7) | Answer with the object if held, otherwise `NotFound` (R-MEM-7); candidates only to the root device (R-MEM-18) | Answer with the object if held, otherwise `NotFound` (R-MEM-7); candidates only to the root device (R-MEM-18) | Answer with the object if held, otherwise `NotFound` (R-MEM-7) |
| `NotFound` | In an introduction: report it to the application as a hint; the introduction stays open (R-JOIN-10). Otherwise no change | No change | For a chunk: report it to the application as a hint; the request ends and goes again on another link with streams to a holder or after the next "reset nonces" event; the fetch stays (R-STR-12). Otherwise no change | Drop |
| `Passport` | In an introduction: verify; its own valid passport makes the node a member (R-JOIN-10) | Compare with the entry of its slot; its own valid passport makes the node a member (R-MEM-3, R-MEM-18); one that no entry names is dropped (R-MEM-2) | Compare with the entry of its slot and cache (R-MEM-3); one that no entry names is dropped (R-MEM-2); an acceptor holding a pairing code for this device key reports "admitted" once (Appendix B, Section B.11, rule 3) | Drop (R-MEM-9) |
| `Checkpoint` | In an introduction: verify, ask for its page hashes and the pages it lacks, and keep it when it holds its table (R-JOIN-2, R-MEM-5) | If above its own: accept it at once when it continues its own, otherwise make it the target and ask for the pages it lacks; on accepting, ask for its own passport (R-MEM-5, R-MEM-3); two checkpoints that the Root cannot both have signed halt (R-MEM-8) | If above its own: accept it at once when it continues its own, otherwise make it the target and ask for the pages it lacks; on accepting, send it on every link (R-MEM-5, R-MEM-6); two checkpoints that the Root cannot both have signed halt (R-MEM-8); the root device accepts none and stops itself on one above its own (R-MEM-20) | Drop (R-MEM-9) |
| `Page` | In an introduction: keep a page that its target names by hash; the last one completes the checkpoint (R-MEM-5). Otherwise drop | Keep a page that its target names by hash and that it does not hold; the node accepts the target when it holds its table (R-MEM-5). Otherwise drop | Keep a page that its target names by hash and that it does not hold; the node accepts the target when it holds its table (R-MEM-5). Otherwise drop | Drop (R-MEM-9) |
| `PageList` | In an introduction: keep the page hashes that lead to the table root of its target (R-MEM-5). Otherwise drop | Keep the page hashes that lead to the table root of its target and that it does not hold, and ask for the pages it lacks (R-MEM-5). Otherwise drop | Keep the page hashes that lead to the table root of its target and that it does not hold, and ask for the pages it lacks (R-MEM-5). Otherwise drop | Drop (R-MEM-9) |
| `RootChange` | In an introduction: verify; a generation above the one it was given, or a root key of another suite at that generation, closes the introduction (R-JOIN-2). With a begun root change: verify; if its generation is not below that of the prepared record, prepare a record of a generation above it (R-API-2). Otherwise drop | Accept a higher generation (R-MEM-11, R-MEM-12); two bodies of one generation halt (R-MEM-13) | Accept a higher generation (R-MEM-11, R-MEM-12); two bodies of one generation halt (R-MEM-13) | Accept a higher generation and leave the halted state (R-MEM-12); two bodies of one generation halt (R-MEM-13) |
| `HaltProof` | With a begun root change, for two root change records: verify and prepare a record of a generation above it (R-MEM-13). Otherwise drop | Verify and halt (R-MEM-10, R-MEM-13) | Verify and halt (R-MEM-10, R-MEM-13) | For two root change records of a higher generation, or of its own generation when no such proof halted it: verify and move to it, halted (R-MEM-13). Otherwise drop |
| `DeviceProof` | Drop | Verify; stop the device and pass the proof on (R-MEM-19) | Verify; stop the device and pass the proof on (R-MEM-19) | Drop (R-MEM-9) |
| `SealClaim` | In an introduction: keep the claim of the root device (R-JOIN-2) | Accept a higher epoch of a valid member (R-KEY-3); two claims of one epoch with different keys stop the device (R-MEM-19) | Accept a higher epoch of a valid member (R-KEY-3); two claims of one epoch with different keys stop the device (R-MEM-19) | Drop (R-MEM-9) |
| `JoinRequest` | Drop | Drop | The root device checks and reports it (R-JOIN-11, R-JOIN-4); a relay holds it for the Root (R-JOIN-7); any other node drops it | Answer with the halt proof (R-MEM-6) |
| `KeyRequest` | Drop | Drop | The source answers its reader with a grant (R-CH-16); a relay keeps one per reader and label (R-CH-16); any other node drops it | Drop (R-MEM-9) |
| `KeyGrant` | Drop | Drop | Compare pairs (R-MEM-6); accept for a subscribed channel from a valid source (R-CH-17, R-CH-13); a relay stores it (R-REL-3); two grants of one key generation with different commitments stop the source (R-MEM-19) | Answer with the halt proof (R-MEM-6) |
| `Publication` | Drop | Drop | Compare pairs (R-MEM-6); accept inside the window from a valid source (R-CH-9, R-CH-13); a relay retains by depth (R-REL-3); two bodies under one number stop the source (R-MEM-19) | Answer with the halt proof (R-MEM-6) |
| `ChunkGet` | Drop | Drop | A holder answers with the chunk or `NotFound`, after the hello and over a link with streams, to a device that is served the publication and to a valid member with the relay right (R-STR-12, R-REL-5) | Drop (R-MEM-9) |
| `NonceRequest` | Drop | Drop | The target answers a commander named in its passport, or the root device, with the nonce of the slot (R-CALL-7); a relay forwards (R-REL-8) | Answer with the halt proof (R-MEM-6) |
| `Nonce` | Drop | Drop | The commander uses it for its call in flight (R-CALL-8); a relay forwards (R-REL-8) | Drop |
| `Call` | Drop | Drop | Compare pairs (R-MEM-6); the target checks the nonce, the epoch, and the signature, opens the command, replaces the nonce, checks the right, and executes at most once (R-CALL-5, R-CALL-4, R-CALL-13); a relay forwards (R-REL-8) | Answer with the halt proof (R-CALL-13) |
| `Reply` | Drop | Drop | The commander authenticates it and delivers the result of its call in flight (R-CALL-9, R-CALL-10); a reply that opens a stream while no link toward the target carries streams closes the stream at once with a reason and frees its place (R-STR-7); a relay forwards (R-REL-8) | Drop |
| `Refusal` | Drop | Drop | A hint for the call in flight: one retry after a stale epoch; after a mismatch an automatic call marked idempotent is retried once over a new nonce, and any other call stays in flight until its reply or the second "reset nonces" event (R-CALL-13); a relay forwards (R-REL-8) | Drop |
| `RelayRefusal` | Drop | Drop | A hint; no object is repeated because of it (R-CALL-12) | Drop |
| `IntroHello` | With an active pairing code whose key verifies the signature: learn the bus and continue (R-JOIN-2). Otherwise drop | Drop | Drop | Drop |
| `IntroRequest` | Drop | Drop | Check the introduction key; forward the request in a `JoinRequest` or answer `IntroAbort` (R-JOIN-11) | Drop (R-MEM-9) |
| `IntroAbort` | Report the code to the application; keep the introduction (R-JOIN-11) | Drop | Drop | Drop |
| `BusKeys` | In an introduction or a root change: check against the bus identifier (R-FMT-9, R-JOIN-2) | Drop | Drop | Drop |
| Chunk of a call stream | Drop | Drop | Authenticate; deliver in an open stream (R-STR-2); a relay forwards over links with streams (R-STR-7) | Drop (R-MEM-9) |
| Chunk of a channel stream | Drop | Drop | Live: accept for a stream the node holds (R-STR-9). Stored: accept a chunk it requested (R-STR-12). A relay forwards a live chunk and stores a requested one (R-STR-11, R-STR-12). A verified chunk with the number and other bytes than one the node holds stops the source (R-MEM-19) | Drop (R-MEM-9) |
| Time event "reset nonces" | Send again what sets a link up, the request for the bus keys, and the introduction request; in an introduction also ask for the checkpoint, for its page hashes and the pages it lacks, and for the passport of the root device and its own (R-JOIN-10); with a begun root change, the request for the latest root change record (R-ARC-7, R-JOIN-3, R-API-2; Appendix B, Sections B.4 and B.11) | Erase the nonce slots (R-CALL-8); send again what sets a link up and an incomplete hello (R-ARC-7, R-REL-1); ask for its own passport and for the pages it lacks (R-MEM-3, R-MEM-5), unless it does not know the algorithm of the root key (R-KEY-10) | Erase the nonce slots and the idle held nonces and end the calls in flight since the previous event (R-CALL-8); close idle call streams (R-STR-5); send again what sets a link up, an incomplete hello, pending key requests, chunk requests without an answer, and requests for the pages it lacks (R-ARC-7, R-REL-1, R-CH-16, R-STR-12, R-MEM-5); let a pairing code it holds as an acceptor expire at the second event (Appendix B, Section B.11, rule 3); on the root device ask for candidates (R-MEM-18) | Erase the nonce slots (R-CALL-8); send again what sets a link up and an incomplete hello (R-ARC-7, R-REL-1) |
| Time event "rotate key epoch" | New sealing key epoch (R-KEY-5) | New sealing key epoch (R-KEY-5) | New sealing key epoch, announced with a claim (R-KEY-5, R-KEY-2); channel keys are not touched (R-CH-5) | New sealing key epoch (R-KEY-5); nothing is sent (R-MEM-9) |
| Storage write result | Success: no effect of the core; the host releases the effects that waited. Failure: stop until restart (R-CORE-7) | Success: no effect of the core; the host releases the effects that waited. Failure: stop until restart (R-CORE-7) | Success: no effect of the core; the host releases the effects that waited. Failure: stop until restart (R-CORE-7) | Success: no effect of the core; the host releases the effects that waited. Failure: stop until restart (R-CORE-7) |
| Retained store read result | Have the host delete the object (R-CH-11) | Keep a publication the node still holds for reading (R-CH-13); have the host delete any other object (R-CH-11) | At start: passports first, then the rest; keep the object if it passes the checks of an arriving one, otherwise have the host delete it (R-CH-11). For a fetch: send the chunk to the asker or `NotFound`, or deliver it to the application (R-STR-12) | At start: keep a publication accepted before the halt for reading (R-MEM-9); have the host delete any other object |
| Host key operation result | Continue the operation that asked: generation of the device or presence key, the signatures of an introduction, bus creation, root change (R-CORE-2) | Continue the operation that asked: the `Auth` of a link, a root change (R-REL-1, R-MEM-11); end any other with a result code (R-CORE-2) | Continue the operation that asked; on a failure end it with a result code (R-CORE-2) | Continue the operation that asked: the `Auth` of a link, a root change (R-REL-1, R-MEM-11); end any other with a result code (R-MEM-9) |
| Operation: read the identity, read the bus state | Answer (R-API-2) | Answer (R-API-2) | Answer (R-API-2) | Answer (R-API-2) |
| Operation of a node without a bus: create a bus, pairing code, invitation | Perform (R-JOIN-8, R-JOIN-1, R-JOIN-10) | Refuse with a result code (R-API-2) | Refuse with a result code (R-API-2) | Refuse with a result code (R-API-2) |
| Operation: begin and complete a root change | Perform, with the keys of the bus given by the application (R-MEM-11) | Perform (R-MEM-11, R-MEM-12) | Perform (R-MEM-11, R-MEM-12) | Perform (R-MEM-11, R-MEM-12) |
| Operation: read the retained publications | Refuse with a result code (R-API-2) | Answer with what the node still holds (R-CH-13) | Answer (R-CH-11) | Answer (R-MEM-9) |
| Any other operation of a member | Refuse with a result code (R-API-2) | Refuse with a result code (R-API-2) | Perform by the rule of Table 12.2 | Refuse with a result code (R-MEM-9) |
| Operation of the root device | Refuse with a result code (R-API-2) | Refuse with a result code (R-API-2) | On the root device: perform after the root key has signed (R-CORE-2); declining a join request signs nothing (R-JOIN-4). Elsewhere: refuse with a result code (R-API-2) | Refuse with a result code (R-MEM-9) |

### 12.2. Library and Local Interfaces

> **R-API-1.** The library interface is callable from C: create an instance in caller-provided memory
> for one signature suite (R-KEY-10),
> submit an event, collect effects. No function blocks or calls back into the host, except through the
> table of cryptographic primitives and randomness that the host passes at start: hash, key
> derivation, cipher, KEM, signature verification, one-time signing, generation of the recovery key at
> bus creation, and random bytes. The device, presence, and root keys are not in that table (R-ARC-9).
> *Serves:* R-ARC-1. *Verified by:* binding tests.
> *Origin:* project requirement.

> **R-API-2.** The local interface gives the application exactly the operations of Table 12.2. An
> operation that is not available to the node in its present state is refused with a result code and
> changes nothing: a node without a bus has only the operations of its group, a node that is not a
> member and a halted node (R-MEM-9) read and take part in a root change only (Table 12.3), and the
> owner's operations exist on the root device only, and each of them that signs is confirmed through
> the root key (R-CORE-2); declining a join request signs nothing (R-JOIN-4). Until the application
> sets them, the readers of a channel are all valid members with the read right; the application
> configures at most 128 readers for a channel (Section 13.2), and a key request from a device outside
> the configured readers is not answered. Subscribing delivers the channel's retained publications at
> once. Stream data and chunks reach the application in one way: the core delivers them as an effect
> (R-CORE-2), and the take operation tells the core that the application has consumed what was
> delivered, which makes room for the next. With a call the core delivers the key that signed it: the
> device key, the user-presence key, or the root key (R-CALL-4). The bus state is a snapshot without
> side effects and without secrets: bus identifier, root generation, checkpoint number, root device,
> halted flag, the storage failure flag (R-CORE-7), the signature suite of the generation and
> whether it is the suite of this device (R-KEY-10), the known valid members
> with their rights, permits, and whether they have a
> user-presence key, the stopped devices (R-MEM-19), the candidates (R-MEM-18), on the root device the
> open invitations and the join requests that wait for the owner, the connected links and whether each
> carries streams, and core memory usage. A node learns the members it has not met by asking for
> passports by number (R-MEM-7): the operation that learns the members asks its links for every number
> that is valid in the checkpoint, and the bus state then shows them. Reading the bus state sends
> nothing. What the core reports to the application without being asked is listed in R-CORE-2.
> *Serves:* scope. *Verified by:* interface test; script check of the table against the requirements.
> *Follows from:* C1, C2, C4.

Table 12.2. Operations of the local interface.

| Group | Operation | Rule |
| --- | --- | --- |
| Every node | Read the device identifier and the fingerprint of the device key | R-JOIN-6 |
| Every node | Read the bus state | R-API-2 |
| Node without a bus | Create a bus, with the rights of the root device's own passport; the core hands the private recovery key to the application | R-JOIN-8 |
| Node without a bus | Make a pairing code, with the name of the device and whether it has a user-presence key; cancel it | R-JOIN-1 |
| Node without a bus | Take an invitation, with the name of the device and whether it has a user-presence key; withdraw it | R-JOIN-10 |
| Node without a bus | Begin and complete a root change, as below, of a bus whose first root key, recovery key, and first root device the application gives | R-MEM-11, R-MEM-12 |
| Member | Accept a pairing code read from a joiner; cancel the introduction | R-JOIN-1, R-JOIN-11 |
| Member | Publish to an own channel, with a depth and data; without data the publication clears the channel | R-CH-10 |
| Member | Set the readers of an own channel; ask for a new key of an own channel | R-CH-5, R-CH-6 |
| Member | Subscribe to a channel and unsubscribe from it; read the retained publications of a channel | R-CH-17, R-CH-11 |
| Node that is not a member, halted node | Read the retained publications the node still holds | R-MEM-9 |
| Member | Learn the members: read the table it holds and ask the links for the passports its entries name | R-MEM-7 |
| Member | Begin a stored stream on an own channel, write to it in pieces of any size, complete it, or abandon it | R-STR-12 |
| Member | Fetch any range of chunks of a stored stream; take the delivered chunks; cancel the fetch | R-STR-12 |
| Member | Open a live channel stream on an own channel, with a depth of 1 or more, write a chunk to it, end it | R-STR-8, R-STR-10 |
| Member | Take a live channel stream named in an opening publication it retains, take the chunks delivered from it with their numbers, release it | R-STR-9 |
| Member | Register an action handler | R-CALL-11 |
| Member | Invoke an action, with a flag stating whether it is idempotent and optionally a request for a stream with the mode of each direction and the initial credit | R-CALL-3, R-CALL-4, R-CALL-13 |
| Member | Reply to a call with a result code, an optional message and data, and, if it opens the requested stream, the initial credit | R-CALL-10, R-STR-4 |
| Member | Write to a call stream, grant credit on it, end it, take the data delivered on it | R-STR-2, R-STR-4 |
| Member, node that is not a member, halted node | Begin a root change on the device that becomes the new root device; complete it, with the rights of its own passport | R-MEM-11, R-MEM-12 |
| Root device | Admit a join request, with the fingerprint for a pairing code, rights, and permits; decline it | R-JOIN-4, R-JOIN-6 |
| Root device | Admit a candidate after a root change, with the fingerprint, rights, and permits | R-MEM-18 |
| Root device | Change the rights and permits of a device; revoke a device | R-MEM-4 |
| Root device | Make an invitation; cancel an invitation | R-JOIN-9 |

A root change has two operations. Begin has the host generate the new root key, of the signature
suite of this device, and gives the application the root change record to be signed with the
recovery key outside the bus. A root change to the other suite is therefore begun on an instance of
that suite, as a rule a new one, which is a node without a bus (R-KEY-10). The record names the new root key and this
device as the root device; its generation is one above the highest the core knows. On a node without
a bus the application first gives the first root key, the recovery key, and the first root device,
from which the core computes the bus identifier; the node then links under that bus and asks its
links for the latest root change record, on every link that comes up and again after every "reset
nonces" event. When the core verifies a root change record, or a halt proof of two such records
(R-MEM-13), whose generation is not below that of the record it has prepared, it prepares the record
anew, one generation above, and gives it to the application in place of the previous one. The bus
state shows the generation the core knows and its links, so the owner signs the record after the
node has reached the bus. Complete takes the signed record and the rights of this
device's own passport. It checks that the record names this device and a root key the host holds
and that its generation is above the highest the core knows, or that it is the record a previous
Complete has accepted; a record that fails a check is refused with a result code. It then
accepts the record as from a link (R-MEM-11) and issues this device's passport and the first
checkpoint of the new generation (R-MEM-12, R-MEM-17). Complete may be repeated with the same record
until that checkpoint is issued, so a power loss in between leaves nothing stuck; a number persisted
for an attempt that did not finish is not used again (R-MEM-15).

> **R-API-3.** A confirmation-class action always goes through the effect "sign with the presence key"
> on the device that holds the presence key, or, on the root device, through "sign with the root key"
> (R-CALL-4, R-CORE-2); the host produces either signature only after the person has confirmed. A
> software confirmation flag does not exist.
> *Serves:* P10. *Verified by:* code review, Tamarin.
> *Follows from:* C2.

> **R-API-4.** The local interface is the same on every delivery path: direct link, local network, or
> relay. One thing differs by path, and the interface reports it: whether the path carries streams
> (R-REL-12).
> *Serves:* scope. *Verified by:* path compatibility test.
> *Follows from:* C1, C4.

### 12.3. Errors

> **R-ERR-1.** Every rejection by the core has a stable rule code of the form `area/rule`, for example
> `sig/low-s` or `pub/commit`. The list of codes is part of the format and is covered by vectors.
> *Serves:* verifiability. *Verified by:* vectors, one per code.
> *Origin:* project requirement.

> **R-ERR-2.** Error reporting has two modes. Debug: under the human-readable message, the rule code, the
> error kind, and the underlying message are shown, and every shown error is logged. Release: only the
> short message is shown; the details go to the log.
> *Serves:* usability. *Verified by:* interface test.
> *Origin:* project requirement.

> **R-ERR-3.** The mode follows the build type (debug or release) and is switched by one obvious
> override: a setting, an environment variable, or a launch flag.
> *Serves:* usability. *Verified by:* interface test.
> *Origin:* project requirement.

> **R-ERR-4.** An unexpected error MUST NOT be hidden behind a generic message without a way to see its
> cause.
> *Serves:* usability. *Verified by:* code review.
> *Origin:* project requirement.

> **R-ERR-5.** Logs and error messages MUST NOT contain keys or anything the bus decrypted:
> publication content, call arguments, reply data, stream data, and the sealed part of an
> introduction, the device name included.
> *Serves:* P1. *Verified by:* code review, log test.
> *Follows from:* A5.

> **R-ERR-6.** A message that the core rejects is dropped without an answer, except where a rule names
> the answer: the open refusals of a call (R-CALL-13), a reply with a result code the core sets
> (R-CALL-11), the abort of an introduction (R-JOIN-11), "not found" for an object or a chunk
> (R-MEM-7, R-STR-12), a relay refusal (R-REL-4, R-CALL-12), a request for the checkpoint or the root
> change record that the sender is ahead by (R-MEM-6), and a proof of a contradiction (R-MEM-10,
> R-MEM-19). The rule code of the rejection stays in the local log; the peer does not learn which rule
> was violated.
> *Serves:* P1. *Verified by:* code review, vectors.
> *Follows from:* A5, C1.

## 13. Limits and Parameters

Limits are either format constants, identical for everyone, or profile parameters, chosen by a
deployment within the given bounds.

### 13.1. Format Constants

Every number is of one of three kinds, given in the last column. **Derived**: the number follows from a
standard or from other numbers; there is no choice. **Computed**: the number is obtained by a stated
rule. **Chosen**: the number is assigned; the rationale and the cost of getting it wrong are given.

| Constant | Value | Origin | Kind |
| --- | --- | --- | --- |
| Bus identifier, hash, record identifier | 32 bytes | Full SHA-256 output. The adversary chooses the content of records, so collision resistance is needed: 128 bits today, about 85 bits against quantum collision search. Truncation lowers this. | Derived |
| Device identifier | 32 bytes | SHA-256 of the key, whole. Finding two keys with one identifier costs 2^128, the level of the rest of the bus, so an identifier names one key for the whole life of the bus: a permit that names a device can never pass to another key, and the Root keeps no list of the identifiers it issued. A 16-byte identifier would cost 2^64. | Computed |
| Channel label | 16 bytes | A relay distinguishes channels only by label. A label collision mixes storage but enables no forgery: the channel number is inside the content, and the reader checks the label against it (R-CH-4). 16 bytes make an accidental collision unreachable. | Computed |
| Call nonce | 16 bytes | Random. It cannot be guessed (2^-128) and repeats by chance only after 2^64 issues. With 8 bytes a repeat would occur after 2^32 issues, which is reachable. | Computed |
| P-256 signature | 64 bytes | r and s of 32 bytes each, fixed by the curve. | Derived |
| P-256 public key | 65 bytes | SEC1 uncompressed form. Hardware keystores and platform APIs export keys in this form, and the verifier needs no modular square root. Cost: 32 bytes per key compared with the compressed form. | Chosen |
| ML-DSA-65 public key | 1952 bytes | Fixed by [FIPS204], Table 2. | Derived |
| ML-DSA-65 signature | 3309 bytes | Fixed by [FIPS204], Table 2. ML-DSA-65 is claimed in security category 3, the category of ML-KEM-768 [FIPS203], which seals and protects links in both suites inside X-Wing, so the signatures of the suite are not weaker than its encryption. The key stores in secure hardware of phones offer ML-DSA-65 and ML-DSA-87 and not the smallest set, ML-DSA-44 ([CRYPTOKIT], [ANDROID-PQC]), so a device key of this suite can stay in hardware (R-KEY-1). The next set, ML-DSA-87, adds 1318 bytes to every signature and 640 to every key; identifier 5 and the frame of this suite leave room for it (R-FMT-11, R-FMT-12). The recovery key, SLH-DSA-SHA2-128s, is in category 1 ([FIPS205], Table 2). | Chosen |
| X-Wing public key | 1216 bytes | 1184 (ML-KEM-768) + 32 (X25519). | Derived |
| Wrapped channel key | 1168 bytes | 1120 (X-Wing ciphertext) + 32 (channel key) + 16 (authentication tag). | Derived |
| Recovery key signature (SLH-DSA-SHA2-128s) | 7856 bytes | Fixed by FIPS 205. The "s" variant was chosen because its signature is half the size of the "f" variant, and slow signing during recovery does no harm. | Derived |
| Integer in the format | up to 2^53 - 1 | Exactly representable in all widespread languages, including JavaScript. No field needs more. | Computed |
| Numbers: passport, checkpoint, root generation, key epoch, channel key generation, stream, chunk; chunk count of a stored stream | 1 .. 2^31 - 1 | Fits a signed 32-bit integer on any platform. Unreachable: one checkpoint per second exhausts the number in 68 years, a stream of 4 KiB chunks after 8 TiB, after which the stream is reopened. | Computed |
| Source publication counter | 1 .. 2^53 - 2 | The last value of the integer range is left for the floor of a grant (R-LIM-3). Exhaustion costs a new passport, that is, owner confirmation. At 10 publications per second 2^31 runs out in 6.8 years, less than a device lifetime. 2^53 does not run out. | Computed |
| Nesting depth | 4 | The deepest object the format defines has depth 3: a signed object, its body, a list in the body. The fourth level lets an extension field of a body (R-FMT-14) carry a list of structured items. An embedded signed object travels as a byte string. Confirmed by Appendix B. | Computed |
| Items per container | 128 | Equal to the longest legitimate list of the format: the permits in a passport. | Computed |
| Map keys | 0 .. 65535, critical 0 .. 255 | Keys up to 255 encode in one or two bytes and are given to mandatory fields. Above that keys take three bytes; optional fields go there. | Computed |
| Extension fields of one object | up to 512 bytes encoded | Objects travel inside others: two in a device proof, one in a refusal, one in a join request. The limit bounds what fields unknown to a node can cost it: 512 bytes hold thirteen fields of 32 bytes each. Every object fits its frame with them: in the frame of 16384 bytes the tightest is the root change record naming a key of an unknown algorithm, 12047 bytes, and in the post-quantum suite the join request, 20476 bytes with room for those of two objects (Appendix B, Section B.9). | Chosen |
| Publication data, call arguments, and call result | up to 4096 bytes | The smallest participant holds such a message in memory whole and decrypts it in place. State or a command fits with room to spare; anything larger goes as a stored stream. Cost of error: smaller would push ordinary JSON data into stored streams; larger would raise the smallest frame. | Chosen |
| Actions per device | 64 | An action set is exactly 8 bytes, so a permit has a constant size. An application with more commands uses arguments. The set is not encoded as an integer: 64 bits do not fit the integer limit. | Chosen |
| Device name in a join request | up to 64 bytes of UTF-8 | The owner sees the name when confirming; it must fit one line on screen. 64 bytes are 64 Latin letters, 32 Cyrillic letters, or 21 CJK characters. The bus keeps no name after admission. | Chosen |
| Channel number | 0 .. 65535 | Every number belongs to the application. The number is not visible outside, only its hash in the label, so its size costs nothing. Every retained channel occupies recipient memory; an application needs no more than 65 thousand. | Chosen |
| Frame | body up to 16384 bytes in the classical suite and up to 32767 bytes in the post-quantum suite, 2-byte big-endian length | In the classical suite, and for every object that travels in both suites, the largest is a halt proof over two root change records (15840 bytes, about 15.5 KiB, because of the two signatures of the recovery key); the nearest power of two is 16384, the size of a TLS record. In the post-quantum suite the largest is the join request, 21500 bytes with its extension fields, and the largest passport takes 14075 bytes (all computed in Appendix B, Section B.9); the limit is 32767, the largest length the 15 bits of the length field carry, so a later suite with larger signatures needs no other frame format: with ML-DSA-87 the largest join request would take 28692 bytes. An instance is created for one suite (R-KEY-10), so it knows its limit from the start, and the limit is not part of the passport. Streams are cut into chunks. | Computed |
| Link record | up to 16410 bytes in the classical suite and up to 32793 bytes in the post-quantum suite | The frame, 2 + 16384 or 2 + 32767 bytes, the 8-byte record counter, and the 16-byte authentication tag (Appendix B, Section B.4). | Derived |
| Introduction key | 32 bytes private; public 65 bytes in the classical suite and 1952 bytes in the post-quantum suite | A one-time key of the suite. The private half is carried as 32 bytes in both: a P-256 scalar, or the seed from which ML-DSA generates the key pair ([FIPS204], Section 3.6.3). Guessing it is infeasible, so attempts are not counted. | Derived |
| Device key fingerprint | 32 bytes; 33 with the kind byte when carried outside the bus | The whole output of the labelled SHA-256 of the encoded key (Appendix B, Section B.8): a camera or a reader carries it at no cost to the person, and finding another key with the same fingerprint is infeasible. | Computed |
| Slots in a membership table | 1 .. 32768 | 256 pages. The page hashes of a table travel in one message, which then takes 8199 bytes, half a frame of the classical suite, and the table takes at most 1280 KiB. Every node accepts every count in these bounds (R-MEM-14). A slot is not given out again before a root change (R-MEM-1), so this is also the number of admissions in one root generation. | Computed |
| Slots in a page | 128 | A slot entry takes 40 bytes, so a page takes at most 5120 bytes, a third of a frame. After a change of membership a node that is behind fetches the page hashes and one page. A smaller page would shorten that fetch and lengthen the list of page hashes, and with it lower the largest table. | Chosen |
| Version of a slot | 1 .. 2^24 - 1 | Three bytes of the entry. A slot changes once for every change of the rights or permits of one device; a counter that runs out is handled by R-LIM-3. | Chosen |
| Permits in a passport | 0 .. 128 | A permit takes 53 bytes (Appendix B, Section B.9). 128 permits give the largest passport, 7053 bytes in the classical suite and 14075 bytes in the post-quantum suite, which fits the frame together with its extension fields. Every node accepts every count in these bounds. | Computed |
| Retention depth in a publication | 0 .. 1024 | The depth occupies two bytes of the header. Every recipient accepts every depth in these bounds and retains what its memory holds (R-CH-10). | Chosen |
| Invitation | 70 bytes | The kind byte, the algorithm of the introduction key, 1 byte, its private half, 32 bytes, the bus identifier, 32 bytes, and the root generation, 4 bytes. | Derived |
| Pairing code | 66 bytes | The kind byte, the algorithm of the introduction key, 1 byte, its private half, 32 bytes, and the fingerprint of the joiner's device key, 32 bytes. | Derived |
| Fingerprint of an introduction key | 32 bytes | The labelled SHA-256 of the encoded public half, as for a device key fingerprint (Appendix B, Section B.8). | Derived |
| Open invitations in a checkpoint | 0 .. 32 | A fingerprint takes 34 bytes in a checkpoint, and every node holds and fetches the checkpoint: 32 open invitations bound that addition at 1.1 KiB. An owner who prepares more devices at once makes the invitations in turns. | Chosen |
| Reply message | up to 256 bytes | Text for a log, not data: four lines of a terminal. With it the largest reply stays below the largest call. | Chosen |
| Stream credit: initial, added by one chunk, and the unspent total of a direction | 1 .. 2^32 - 1 bytes | The width of the credit field in a chunk header; one quantity has one width. | Derived |
| Chunk of a stored stream other than the last | at least 1024 bytes of ciphertext | A source cannot make readers and relays serve millions of tiny chunks: a stream of the largest chunk count then carries about 2 TiB or more. | Chosen |
| Versions in a hello | 1 .. 128 items, each 1 .. 65535 | The container limit, and two bytes for a version. | Derived |
| Recovery key, public | 32 bytes | Fixed by FIPS 205 for SLH-DSA-SHA2-128s. | Derived |
| Root key of an algorithm this version does not know | identifiers 5 .. 15, 1 .. 4096 bytes | The largest standardized post-quantum signature key, ML-DSA-87, takes 2592 bytes, and a hybrid with a classical key still fits (R-KEY-10). | Computed |
| Relay refusal and introduction abort codes | 1 .. 5 and 1 .. 3 | The codes of Appendix B, Sections B.10 and B.11. | Derived |

### 13.2. Profile Parameters

| Parameter | Bounds | Default | Origin | Kind |
| --- | --- | --- | --- | --- |
| Slots the Root gives out | 1 .. 32768 | 2048 | The bounds are those of the format (Section 13.1). The default covers 2048 admissions in one root generation, the devices of one owner; a node then holds at most 80 KiB of table. | Default chosen |
| Permits per passport the Root creates | 0 .. 128 | 32 | The bounds are those of the format. 128 permits give a passport of 7053 bytes (6.9 KiB), and of 14075 bytes (13.7 KiB) in the post-quantum suite. | Default chosen |
| Channel retention depth a source uses | 0 .. 1024 | 16 | Recipient and relay memory grows as depth times publication size. There is no basis for exactly 16; it is a starting value pending measurement. | Chosen |
| Publications of one channel a recipient retains | 1 .. 1024 | 16 | A recipient accepts any depth and retains the latest publications up to this number (R-CH-10). The same starting value as the depth a source uses. | Chosen |
| Configured readers of an own channel | 0 .. 128 | 0 | With 0 the readers are all valid members with the read right, and each is granted the key when it asks. A configured list is granted at once at every new key and is persisted until then (R-CH-5), so it has a bound: 128 is the container limit of the format (R-FMT-4). | Derived |
| Retained sealing key epochs | 2 .. 16 | 4 | Minimum 2: while a new claim propagates, senders still seal to the previous epoch. Each extra epoch extends the window in which a device compromise discloses old messages, and takes 32 bytes of storage: an X-Wing private key is a 32-byte seed; the full key is expanded from it for the duration of an operation and takes about 2.4 KiB of working memory. Four epochs tolerate a sender three rotations behind. | Lower bound computed; rest chosen |
| Open streams per node | 0 .. 256 | 8 | A stream takes about 128 bytes of state, and a lossy direction also holds one chunk that the application has not yet taken, up to 16 KiB by the format. Eight such streams take 128 KiB, so the smallest participant (R-LIM-4) sets a lower number. 0 is allowed for devices without streams. | Chosen |
| Channel streams held per node | 0 .. 256 | 8 | A held channel stream takes about 128 bytes of state in the classical suite and about 2.0 KiB in the post-quantum suite: the stream key, the cipher key, and the highest chunk number. It also holds one chunk that the application has not yet taken, up to 16 KiB by the format, so the smallest participant (R-LIM-4) sets a lower number. 0 is allowed for devices without channel streams. | Chosen |
| Stored stream fetch window | 1 .. what the core memory holds | 4 chunks | Each chunk of the window occupies one chunk of core memory. Four chunks of the default size are 16 KiB in the classical suite, as the initial stream credit, and 32 KiB in the post-quantum suite, so the link does not idle during one round trip. | Chosen |
| Chunk, including header | up to 16384 bytes in both suites | 4096 bytes in the classical suite, 8192 bytes in the post-quantum suite | A quarter of a frame: a short chunk does not occupy the link for long, and other messages pass between chunks. The largest chunk is the same in both suites, so the larger frame of the post-quantum suite does not raise the memory a stream holds. A chunk of a stored stream other than the last carries at least 1024 bytes of ciphertext, so a source cannot make readers and relays serve millions of tiny chunks (Appendix B, Section B.7). A chunk of a channel stream also carries the signature of the stream key, 64 or 3309 bytes, so the smallest stored stream chunk other than the last is 1150 and 4395 bytes; the default of the post-quantum suite is therefore the next power of two above it. At the default a chunk holds 3954 bytes of data in the classical suite and 4805 in the post-quantum suite. Starting values pending measurement. | Chosen |
| Initial stream credit | up to 1 MiB | 16 KiB | The recipient grants credit and must have that much memory. 64 KiB would take half of the memory of the smallest participant. 16 KiB is four chunks, so the link does not idle during one round trip. | Computed; default chosen |
| Content padding buckets | chosen by the sender | 64, 256, 1024, 4096 | The source chooses the buckets; the recipient does not care. A factor of four leaves the relay four size classes and inflates content at most fourfold. A factor of two would give eight classes and twofold inflation. | Chosen |
| Join requests kept per signing member | 1 .. 16 | 4 | On the member that prepared them until the introduction ends, and on the root device until the owner answers (R-JOIN-7). A new request of a member evicts that member's oldest one. Devices are added one at a time; four leaves room for a few that wait for the owner. | Chosen |
| "Reset nonces" period | set by the host | 30 s | The longest delay with which a network adversary can deliver an intercepted call. It cannot be made shorter without cost: a nonce issued just before a reset is lost, and the share of such refusals equals the round-trip time divided by the period; at 0.3 s that is 1%. | Chosen |
| "Rotate key epoch" period | set by the host | 24 h | A compromise of a device discloses the messages sealed to the epochs it retains, that is, of the last few periods (R-KEY-4). One claim per device per day is negligible traffic, and a device that sleeps longer loses nothing: senders seal to the newest claim they know. Starting value. | Chosen |
| Relay quotas for a bus and for one member of it | set by the relay | none | Local to the relay (R-REL-4); a relay that will not hold the control-plane objects of a bus does not serve it (N3). | Chosen |

The memory of the smallest participant, 128 KiB in R-LIM-4, is chosen: about half of the 264 KiB of
memory of the reference device [RP2040], which leaves the rest to the network stack and the
application; larger microcontrollers of the same kind, such as the ESP32, have more. The frame and the records for which R-CORE-4 sets memory aside (the root change
record, the checkpoint with a table of one page, the own passport, the bus keys, and the largest halt proof)
take at their largest 60 KiB in the classical suite and 93 KiB in the post-quantum suite; the rest
is for X-Wing, signature verification, and state. A root change record is verified in place in the
frame buffer, without a copy. The figure is to be confirmed by measurement on the reference device,
in each signature suite, by gate G4. If it is not confirmed, this number changes; the format does
not.

The numbers in verification methods (100 instances per process, 1000 buses per relay) are not
constants: they are test sizes sufficient to expose a shared resource that grows with the number of
instances.

> **R-LIM-1.** A message that violates a format constant MUST be rejected by every participant.
> *Serves:* P17. *Verified by:* vectors.
> *Follows from:* C5.

> **R-LIM-2.** All profile parameters are local. None of them makes a valid object invalid. Where a
> node has no room for a valid object, it refuses it explicitly or drops it, and the object stays
> valid for everyone else: the number of streams, the retained epochs, the join requests kept, and the
> quotas of a relay are of this kind.
> *Serves:* P17. *Verified by:* model.
> *Follows from:* C7.

> **R-LIM-3.** Exhaustion of a counter leads to a refusal of the operation that needs the next number,
> never to a reuse. A source that exhausts its publication numbers or key generations, and a node that
> exhausts its key epochs, continues with a new device key and a new passport. A Root that exhausts
> its passport or checkpoint numbers continues after a root change. A stream that exhausts its chunk
> numbers ends. The last publication number is not used, so a floor above every publication exists.
> The limits are chosen so that none of this happens within the life of a device: the 8-byte counter
> of a link record lasts 584 years at 10^9 records per second.
> *Serves:* P12. *Verified by:* test.
> *Follows from:* A2, C5.

> **R-LIM-4.** The smallest full participant is a 32-bit microcontroller with 264 KiB of memory, the
> class of the RP2040, of which the bus takes at most 128 KiB, in either signature suite. A weaker
> device connects through a gateway node and is not itself a node.
> *Serves:* scope. *Verified by:* build and run on a microcontroller.
> *Origin:* project requirement.

> **R-LIM-5.** For every property of Section 3, the verification report states for which parameter
> values it was verified.
> *Serves:* verifiability. *Verified by:* report.
> *Origin:* project requirement.

## 14. Verification, Acceptance, and Work Plan

Every requirement in this document has an identifier, the property it serves, and a verification
method. A requirement whose verification has not passed is considered unmet, however obvious it may
seem.

### 14.1. Verification Levels

| Level | What is verified | Tools | What is claimed, and no more |
| --- | --- | --- | --- |
| V1. Cryptographic protocol | Link key exchange and hello, introduction by code and by invitation, publication and key grant, key request, sealing key claim, call and reply, call stream, channel stream live and stored, root change, proofs of a contradiction: secrecy, authenticity, absence of replay, binding to the bus | Tamarin prover [TAMARIN] | A symbolic model: primitives are assumed perfect. The quantum adversary is described by separate lemmas (reading recorded traffic); limitations N1 and N2 remain limitations. |
| V2. State machine | Membership, checkpoints, revocation, halting, root change and reassembly, introduction and admission, nonce slots, channel keys and rotation, the window floor, retention depth, subscriptions and key requests, streams of every use, relay storage and quotas, links with and without streams | A new, small model in Quint [QUINT], its simulator, TLC [TLA], Apalache [APALACHE] | TLC: exhaustive state exploration for small N, with the sizes stated. Apalache: inductive invariants for fixed N, with the sizes stated. The claim "for all sizes" is not made. |
| V3. Code-to-model conformance | The core takes the same transitions as the model; the format parses unambiguously | Replay of model traces in the Informal Trace Format (ITF) [ITF] against the core, a second, independently written decoder, a test vector for every error code | Conformance is tested on a set of traces, not proven. |
| V4. Code | Absence of panics, overflows, and out-of-bounds reads; behaviour under faults | Kani model checker [KANI] on parsing and arithmetic, fuzzing, a deterministic fault simulator, mutation testing | Kani bounds and fuzzing time are recorded next to each result. |

### 14.2. Verification Requirements

> **R-VER-1.** For every requirement, the repository MUST hold a verification record: the method, the
> commit, the bounds, and the result.
> *Serves:* traceability. *Verified by:* the build fails if a requirement has no record.
> *Origin:* project requirement.

> **R-VER-2.** Every property P1–P17 MUST have at least one lemma or invariant and at least one probe: a
> deliberately broken model on which the verification is required to fail.
> *Serves:* non-vacuous verification. *Verified by:* probes run in CI; a probe that does not fire is a
> *Origin:* project requirement.
> defect.

> **R-VER-3.** The state machine model is written anew and kept small. Verification for small N MUST
> complete within one hour and runs in CI on every change. Long runs are executed separately, and their
> outcome is recorded with the number of states and the running time.
> *Serves:* reproducibility. *Verified by:* CI; log of long runs.
> *Origin:* project requirement.

> **R-VER-4.** The model MUST contain an explicit invariant for a revoked device that does not know it
> has been revoked: it receives no new keys, and its publications are not accepted by any node that has
> seen the new checkpoint.
> *Serves:* P5, P6. *Verified by:* TLC, Apalache, simulator scenario.
> *Origin:* project requirement.

> **R-VER-5.** An incomplete or interrupted run is not a result and MUST NOT be cited as evidence.
> *Serves:* honest reporting. *Verified by:* review of R-VER-1 records.
> *Origin:* project requirement.

> **R-VER-6.** The format MUST be checked by two independently written decoders. A disagreement on any
> input is a format defect.
> *Serves:* unambiguous parsing. *Verified by:* differential fuzzing.
> *Origin:* project requirement.

> **R-VER-7.** The simulator is deterministic: a run is fully determined by its seed. It models power
> loss between any two storage writes and in the middle of a write; reordering, duplication, and loss of
> messages; and a hostile relay.
> *Serves:* fault tolerance. *Verified by:* every failing seed becomes a permanent test.
> *Origin:* project requirement.

> **R-VER-8.** The core is subjected to mutation testing. A surviving mutant in a signature check, a
> counter, a checkpoint number, or a bounds check blocks the release.
> *Serves:* tests that detect defects. *Verified by:* CI report.
> *Origin:* project requirement.

> **R-VER-9.** A conformance suite is published separately from the implementation: vectors, traces, and
> scenarios with which a third-party implementation demonstrates interoperability.
> *Serves:* open standard. *Verified by:* a second decoder implementation passes the suite.
> *Origin:* project requirement.

### 14.3. Phases and Gates

Work proceeds to the next phase only after the gate of the previous phase has passed.

| Gate | Deliverable | Exit criterion |
| --- | --- | --- |
| G0 | This specification and its threat model agreed; Appendix B written | No open questions that would change the format. The script that checks the tables of this specification, `tools/spec/check_spec.py`, passes (every requirement names its origin; the persistent state, the operations, and the reactions are closed). The axioms of Section 1.4 are checked by machine to be consistent and independent. One model of the whole core passes: under every order of events its reactions keep the axioms, every event has exactly one reaction in every state, and no state is a dead end; a script compares Table 12.3 with the model. An independent review of the text has passed. |
| G1 | State machine model and cryptographic models | TLC and Apalache pass at the stated sizes, all Tamarin lemmas are proven, all probes fire. An independent review of the models has passed. |
| G2 | Format: description, vectors, two decoders | R-VER-6 is met; every error code has a vector. |
| G3 | Core | Passes the model traces, the simulator, Kani, fuzzing, and mutation testing. |
| G4 | Application library and relay | End-to-end scenarios on two platforms, one of them of the ESP32 class. |
| G5 | First application profile outside this repository | The application is built on the public interfaces only; nothing was added to the bus for its sake. |

Closing G0 records this specification and Appendix B as the reference baseline but does not freeze the
format: the model (G1) and the vectors (G2) exist to find errors in it. After G0 the format changes only
through an entry in the change log that states the reason, and it is frozen at release (R-FMT-15). The
core is written after G1 and follows the model. Proven solutions from other projects are carried over
only as designs: each one passes the same verification again.

### 14.4. Acceptance

Version 1.0 is complete when gates G0–G4 have passed, all R-VER-1 records are green, the non-guarantees
of Section 3.3 are stated in the user documentation in the same words as in this document, and the
conformance suite is published.

## 15. Security Considerations

This section collects, in one place, the assumptions on which the security properties of Section 3
rest and the residual risks that remain when every requirement is met. It adds no requirements; where
it refers to a requirement, the requirement governs.

### 15.1. Trust Assumptions

The properties of Section 3.2 hold only under the following assumptions. An implementation or a
deployment that violates one of them loses the properties that depend on it.

- **The root key is not compromised.** The bus does not define how the host protects the root key
  (R-KEY-1). A compromised root key gives full control over the bus until the Root is replaced with the
  recovery key (N4).
- **The recovery key is kept offline.** A root change requires it (P9). Two conflicting root change
  records of the same generation halt the bus until a record of a higher generation (P8); using the
  recovery key from two places at once produces exactly that.
- **Host storage is atomic, does not roll back, and erases for good** (R-ARC-8). Without this, a
  power loss or a storage rollback can return a node to an earlier checkpoint or channel value, and
  P6 and P12 do not hold. A source that is rolled back repeats a publication number with new
  content; if the whole header repeats, the content key repeats too, which discloses both contents
  (P1), and other nodes stop that device (R-MEM-19). An erased key that can be recovered removes
  P13.
- **The host random number generator is cryptographically secure** (R-ARC-9). Channel keys, nonces,
  sealing keys, introduction keys, stream keys, and link keys are drawn from it. ECDSA additionally
  needs an unpredictable per-signature value; a repeated or biased value discloses the signing key.
  The device, user-presence, and root keys sign in the host. Introduction keys and stream keys sign in
  the core: deterministically in the classical suite, so these signatures do not depend on the
  generator, and hedged in the post-quantum suite, where a weak generator leaves the signature as
  strong as a deterministic one (R-ARC-9).
- **Implementations do not leak secrets through side channels.** Secrets are compared in constant time
  and zeroized after use (R-KEY-7). Timing, power, and electromagnetic side channels of a particular
  platform are outside the scope of the formal models (Section 14.1, level V1).

### 15.2. Network Adversary and Relays

The adversary controls the network and every relay (Section 3.1). Content confidentiality and
authenticity (P1, P2, P3) and the untrusted-relay property (P15) do not depend on transport
security.

The bus encrypts every link itself (R-ARC-7). A carrier between two nodes, whatever it is called by
its operator, sees volume, timing, and what its own transport reveals, such as network addresses. A
party that knows the bus identifier, which every present and former member does, can put itself in
the middle of the key exchange; the hello signatures detect it, and before the hello only
control-plane objects cross a link, which such a party could ask for anyway.

A relay is a member and learns the metadata listed in N5: who publishes, to whom channel keys were
granted, who calls whom, sizes by padding bucket, and timing. Padding buckets (Section 13.2) reduce,
but do not remove, what sizes reveal. A bus that wants no third party to see this metadata gives the
relay right only to its own devices: delivery to sleeping devices then needs one device of the owner
that is always on.

The bus guarantees safety, not delivery (N3). A relay or the network can withhold messages
indefinitely. In particular, a node cut off from every device that knows a newer checkpoint
continues to operate under the old one (N1), and a reader that first receives a channel only through
a relay may receive an older state (N7). Revocation latency is bounded only by connectivity.

### 15.3. Replay and Call Execution

A call is executed at most once, and only over a fresh nonce issued by the target (P10). The window
in which an intercepted call can be delivered late is bounded by the "reset nonces" period, chosen
by the host (Section 13.2). A shorter period narrows the window at the cost of more refusals for
calls in flight. A commander that receives no reply cannot tell whether the action was executed
(N6). The bus repeats a call on its own only when the application marked it idempotent (R-CALL-13).

The open refusals of a call and the refusal of a relay are unsigned hints (R-CALL-12, R-CALL-13).
The network adversary can forge them. A forged "stale key epoch" refusal is not accepted without a
newer claim signed by the target. A forged "nonce mismatch" refusal leaves a call that is not marked
idempotent in flight until its reply arrives or the second "reset nonces" event ends it with an
unknown outcome (R-CALL-13), and makes the core repeat a call, once, only if the application marked
it idempotent; the repeat is then a new call over a new nonce, which is what the mark permits. A nonce is consumed when it
matches, whether the action is then executed or refused inside the encrypted reply for lack of a
right, so no refusal leads to a second execution over the same nonce.

### 15.4. Compromised Nodes

A compromised node discloses everything stored on it: its private sealing keys of retained epochs, the
channel keys it still holds, and the content it has received. Damage containment (P14) limits what it
can do to others: it cannot impersonate another device, halt the bus, or evict other devices' data from
a relay beyond its own quota.

Forward secrecy (P13) is bounded:

- envelopes sealed to an erased sealing key epoch stay protected; the number of retained epochs
  (Section 13.2) is the window of exposure;
- channel publications are protected by channel key rotation, not by a per-publication ratchet (D14
  in Appendix A). A compromised reader discloses every publication under the channel keys it still
  holds (R-CH-7). The channel key is not replaced by time, because a new key empties the channel
  (R-CH-5): an application that wants a shorter window asks for a new key and publishes its state
  again.

Revoking a compromised node takes effect at a given node only when that node learns the new checkpoint
(P5, N1). Until then, the revoked node can still exchange messages with nodes that have not learned it.

### 15.5. Contradictions and Halting

The rule on contradictions does two jobs (P8). For the records of the Root it keeps one membership
history: two nodes that meet compare the identifiers of the root change record and of the checkpoint
they hold (R-MEM-6), and a checkpoint names every valid passport by its content (R-MEM-2). Two
versions of a record under one number therefore cannot stay at two connected nodes, whichever of the
three kinds it is, and the node that holds both halts. The halt is
bus-wide: the halt proof is forwarded on every link (R-MEM-10), which turns equivocation by the Root
into a detectable failure rather than a silent split. The cost is availability: a halted bus
executes no calls and accepts no membership changes until a root change record is accepted. An
adversary that does not hold the root key cannot produce a valid halt proof. For the recovery key
the halt lasts until a root change record of a higher generation (P8).

For a device the stop is local to that device (R-MEM-19): a proof needs two signatures of its own
key, so a compromised member can stop itself and no one else. Here the rule is a tripwire for a
copied device key and for a storage that rolled back, not an agreement between readers: it acts when
the objects of both copies reach one node. A compromised source can in any case send different
readers different content under different numbers, so no rule on numbers could give such an
agreement.

### 15.6. Post-Quantum Considerations

Confidentiality uses the X-Wing hybrid KEM (ML-KEM-768 with X25519) in every bus, so traffic
recorded today stays confidential against a future quantum adversary (P1). Signatures are of the
suite of the root generation (R-KEY-10). In the classical suite, ECDSA P-256, an adversary with a
cryptographically relevant quantum computer can forge what the Root and the devices sign (N2). In
the post-quantum suite, ML-DSA-65, every signature of the bus resists such an adversary, at the
price of 3309 bytes for a signature, 1952 bytes for a key, and a larger frame (R-FMT-12). The suite is one for the whole
generation, so no signature of a bus is weaker than another.

The recovery key is SLH-DSA in both suites, and its security rests on a hash function alone. It
moves a bus from the classical suite to the post-quantum one without creating a new bus, and it
would move a bus to a later suite in the same way if ML-DSA were weakened (C6). A move to another
suite gives every device a new device key and therefore a new identifier: the owner admits every
device anew, and a device that cannot sign in the new suite does not come back (R-KEY-10).

### 15.7. Introduction

An introduction does not admit a device. It only tells the bus that a request comes from the device,
or the place, the secret was meant for. Admission requires a Root signature after the owner has
confirmed the request on the root device (R-JOIN-4).

The introduction key has 256 bits; guessing it is infeasible, so attempts are not counted. Its
private half is a bearer secret (N10): a code shown on a screen is known to everyone who sees the
screen, and an invitation is known to everyone on the path it took. Two checks of the bus do not
depend on that secrecy. For a pairing code, the core of the root device admits only the device key
whose fingerprint the owner gave it (R-JOIN-6). For an invitation, the owner sees every request
before anything is signed, one invitation admits one device key, and the device it was meant for
then finds it closed (R-JOIN-9, R-JOIN-10).

The fingerprint is how the owner names a device to the bus, and the bus admits the named key and no
other; that holds without conditions. Which physical device a key belongs to is outside the bus
(N8): no protocol can know it, and how the fingerprint reaches the root device is the application's
part.

A device learns the bus from the other side of the introduction and verifies everything else from
the bus identifier (R-JOIN-2). With an invitation the identifier and the root generation come from
the owner, so the device cannot be taken into another bus or into a generation that a replaced Root
still signs. With a pairing code the identifier comes from whoever read the code: someone who saw
the code and answered first can take the device into a bus of its own. That admits nobody to the
owner's bus, and the owner's acceptor finds no joiner. The device key never leaves the device, so
nobody who saw an introduction can act as the admitted device, and a member or a relay that carries
the request learns neither the device key nor the name.

### 15.8. Parsing Untrusted Input

Every byte a node receives is untrusted. The strict canonical encoding (Section 5) gives every accepted
message exactly one byte representation, which prevents signature malleability and disagreement between
implementations (P17). Implementations are verified against this by bounded model checking, fuzzing,
and a second independent decoder (R-VER-6).

### 15.9. Data from the Owner

The root key signs only objects of the bus: passports, checkpoints, and calls of the root device
(R-CALL-4). It does not sign application data. An application that needs its nodes to know that some data
comes from the owner has two ways, and neither adds a mechanism to the bus.

- Inside the bus, the application on the root device publishes the data to a channel of its own or
  sends it in a call. Every node learns from its bus state which device is the root device
  (R-API-2), and the bus tells the recipient the source of every publication and call (P2). The
  chain is: the bus identifier, or the root change record signed by the recovery key, names the root
  device (R-MEM-17), and the root device signed the data. Channel freshness (P12) orders the data,
  and retention delivers it to nodes that were offline. After a root change the new root device
  publishes the data again.
- Outside the bus, for data that is carried as a file or checked by a device that is not a member, the
  application makes a signing key of its own and publishes the public half from the root device as
  above. Members then know that this key speaks for the owner. The key belongs to the application:
  its loss or theft does not touch the bus.

## 16. References

### 16.1. Normative References

- **[FIPS180-4]** National Institute of Standards and Technology, "Secure Hash Standard (SHS)",
  FIPS PUB 180-4, August 2015.
- **[FIPS186-5]** National Institute of Standards and Technology, "Digital Signature Standard (DSS)",
  FIPS PUB 186-5, February 2023.
- **[FIPS203]** National Institute of Standards and Technology, "Module-Lattice-Based
  Key-Encapsulation Mechanism Standard", FIPS PUB 203, August 2024.
- **[FIPS204]** National Institute of Standards and Technology, "Module-Lattice-Based Digital
  Signature Standard", FIPS PUB 204, August 2024.
- **[FIPS205]** National Institute of Standards and Technology, "Stateless Hash-Based Digital
  Signature Standard", FIPS PUB 205, August 2024.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, March 1997.
- **[RFC5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function
  (HKDF)", RFC 5869, May 2010.
- **[RFC6979]** Pornin, T., "Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic
  Curve Digital Signature Algorithm (ECDSA)", RFC 6979, August 2013.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, May 2017.
- **[RFC8439]** Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439,
  June 2018.
- **[RFC8610]** Birkholz, H., Vigano, C., and C. Bormann, "Concise Data Definition Language (CDDL): A
  Notational Convention to Express Concise Binary Object Representation (CBOR) and JSON Data
  Structures", RFC 8610, June 2019.
- **[RFC8949]** Bormann, C. and P. Hoffman, "Concise Binary Object Representation (CBOR)", STD 94,
  RFC 8949, December 2020.
- **[RFC9180]** Barnes, R., Bhargavan, K., Lipp, B., and C. Wood, "Hybrid Public Key Encryption",
  RFC 9180, February 2022.
- **[XWING]** Connolly, D., Schwabe, P., and B. E. Westerbaan, "X-Wing: general-purpose hybrid
  post-quantum KEM", draft-connolly-cfrg-xwing-kem-11, Work in Progress, Internet-Draft,
  September 2026.

The X-Wing specification is an Internet-Draft. This specification pins the cited revision; moving to
a later revision or to the resulting RFC is a format change recorded in the change log.

### 16.2. Informative References

- **[ANDROID-PQC]** Google, "Security for the Quantum Era: Implementing Post-Quantum Cryptography in
  Android", March 2026.
- **[APALACHE]** Konnov, I., Kukovec, J., and T.-H. Tran, "TLA+ Model Checking Made Symbolic",
  Proceedings of the ACM on Programming Languages, Vol. 3, OOPSLA, 2019.
- **[BIRRELL]** Birrell, A. and B. Nelson, "Implementing Remote Procedure Calls", ACM Transactions on
  Computer Systems, Vol. 2, No. 1, 1984.
- **[BECK]** Beck, M., "On the Hourglass Model", Communications of the ACM, Vol. 62, No. 7, 2019.
- **[CLARK]** Clark, D. and D. Tennenhouse, "Architectural Considerations for a New Generation of
  Protocols", ACM SIGCOMM, 1990.
- **[CRYPTOKIT]** Apple Inc., "SecureEnclave", Apple CryptoKit documentation.
- **[DDS-RTPS]** Object Management Group, "The Real-time Publish-Subscribe Protocol DDS
  Interoperability Wire Protocol (DDSI-RTPS)", Version 2.5, 2022.
- **[DEMERS]** Demers, A., Keshav, S., and S. Shenker, "Analysis and Simulation of a Fair Queueing
  Algorithm", ACM SIGCOMM, 1989.
- **[ITF]** Informal Systems, "The Informal Trace Format", Apalache documentation.
- **[KANI]** The Kani Rust Verifier, https://github.com/model-checking/kani.
- **[QUINT]** Informal Systems, "Quint: a specification language based on the temporal logic of
  actions", https://github.com/informalsystems/quint.
- **[RFC6962]** Laurie, B., Langley, A., and E. Kasper, "Certificate Transparency", RFC 6962,
  June 2013.
- **[RP2040]** Raspberry Pi Ltd, "RP2040 Datasheet".
- **[SALTZER-E2E]** Saltzer, J., Reed, D., and D. Clark, "End-to-End Arguments in System Design", ACM
  Transactions on Computer Systems, Vol. 2, No. 4, 1984.
- **[SALTZER-PROT]** Saltzer, J. and M. Schroeder, "The Protection of Information in Computer
  Systems", Proceedings of the IEEE, Vol. 63, No. 9, 1975.
- **[TAMARIN]** Meier, S., Schmidt, B., Cremers, C., and D. Basin, "The TAMARIN Prover for the Symbolic
  Analysis of Security Protocols", CAV 2013.
- **[TLA]** Lamport, L., "Specifying Systems: The TLA+ Language and Tools for Hardware and Software
  Engineers", Addison-Wesley, 2002.

## Appendix A. Design Decisions and Open Items

### A.1. Replaceable Design Decisions

Each decision below lives in one place in this document; changing it does not break the rest. A
decision is challenged by citing its number.

| ID | Decision | Rationale | Consequence of reversing it |
| --- | --- | --- | --- |
| D1 | A relay sees an opaque 16-byte channel label. | Without the label a relay cannot keep the latest value and a bounded history without reading content. | The relay becomes a plain carrier, retention moves to the devices, and sleeping devices stop receiving what they missed. |
| D2 | After a root change nothing of the previous generation has force; the new Root admits every device anew, for the same device keys while the signature suite stays (R-KEY-10), each after the owner has given the fingerprint of that device (R-MEM-18). | Old signatures cannot be treated as valid if the old key may have been stolen. While the suite stays the device keys stay, so no device is paired again (R-MEM-18). | Carrying the table over without a new admission is faster, but a stolen Root keeps the members it admitted. |
| D3 | Sealing uses X-Wing only; there is no X25519-only profile. | One profile instead of two, with protection against harvest-now-decrypt-later by default. | The wrapped key shrinks by about 1.1 KiB, and a second profile with its own verification appears. |
| D4 | A call reply carries no separate signature; it is protected by a key from the HPKE context. | Reply authenticity already follows from the key, and a signature is expensive on a microcontroller. | 64 more bytes, or 3309 in the post-quantum suite, and one more signature per reply. |
| D5 | Up to 64 actions per device; rights are granted to the commander. | The action set takes exactly 8 bytes, a permit has a constant size, and the range suffices for a typical application. | A different mask size, or a list of action numbers instead of a mask. |
| D6 | A root generation has one signature suite for every signing key, ECDSA P-256 or ML-DSA-65, chosen by the owner; algorithm identifiers 5–15 are reserved for further algorithms. | Hardware support for P-256 is nearly universal, including secure elements, and its signature takes 64 bytes; ML-DSA-65 resists a quantum computer and takes 3309. Within one bus no signature is weaker than another, so a bus is described by one word. | One algorithm for every bus: either no bus resists a quantum forger, or the smallest device carries 3.2 KiB in every signature. |
| D7 | The default profile values of Section 13. | Tuned for an ESP32-class device. | The numbers change; the format does not. |
| D8 | The core has no timers or clocks; time arrives as host events. | The state machine is deterministic and verifiable, with no dependence on clock accuracy. | Expiry times appear in records, and every device needs a clock. |

The following decisions were taken when the design was checked against the selection principles of
Section 4.1:

| ID | Decision | Rationale | Consequence of reversing it |
| --- | --- | --- | --- |
| D9 | Each direction of a call stream has one of two modes: ordered and lossy. | Every reference system has streaming with tolerated loss: isochronous transfers in USB and IEEE 1394, best-effort topics in DDS. Without it, live video and audio accumulate latency. | One mode remains, and live data must be sent as publications without retention. |
| D10 | The core does not know the data format or a "secret" class. | End-to-end argument: only the endpoints know what the data means. The source decides who reads a channel through key grants. | The format tag, the "secret" flag, and the "receive secrets" right return, with their checks. |
| D11 | One application is one bus; there is no application identifier. | Least common mechanism: a shared service makes one process trusted by every program. | A shared service, client identification, and an application field in every address and permit return. |
| D12 | The bus defines no frame padding on the link and no message that probes whether a link is alive. The transport notices a silent link and the host raises "link down"; the core only ends its own waiting exchanges at the time event "reset nonces". | End-to-end argument and the hourglass model: the core is narrow; the transport knows the properties of the link. | A padding field and a probe message appear in the format. |
| D13 | The protocol is proven with one tool, Tamarin. | Economy of mechanism: a second model of the same protocol doubles maintenance and adds no properties. | A ProVerif model appears, together with the obligation to keep two models consistent. |
| D14 | A channel key is constant within a generation; there is no per-publication ratchet. | Economy of mechanism. The transport may reorder frames, so a ratchet would require storing skipped keys and a window for depth-N history: state on every reader and separate lemmas. The disclosure window is bounded by a new channel key, which the source makes when the readers change or the application asks (R-CH-5). | The key of the next publication is derived from the previous one, and a reader compromise no longer discloses publications already read. The publication format does not change. |
| D15 | There is no relay outside the membership; the bus encrypts every link itself. | A store that is not a member needs its own tickets, quotas, aliases, and epochs: a second bus inside the bus. A carrier that only forwards frames needs none of that and learns only volume and timing (R-ARC-7). | Delivery to sleeping devices through a third party that is not a member returns, together with the objects that such a store needs. |
| D16 | Every chunk of a channel stream, live or stored, is signed with a one-time stream key. | A key shared by all readers proves only that some reader made the chunk; P2 requires that a reader cannot pass its own data for the source's. The stream key lives in the core, so the device key, which may sit in slow hardware, signs only the opening publication. | Chunks carry no signature and cost no verification, and any reader of the channel can forge the stream for the others. |
| D17 | An introduction is a one-time signing key carried outside the bus in either direction; the device key is generated in the device; the Root always confirms. | One mechanism for a device that can show a code and for one that cannot. A copy of an introduction is not a copy of a member, and nothing is signed before the owner has seen the request. | A ready passport with a device key inside the invitation: admission needs no Root online, and every copy of the invitation is an undetectable clone of the member. |
| D18 | The Root lives on one device; the root device changes only with a root change. | One mechanism for every loss of the Root. The Root's counters never come from a copy, so the Root cannot sign two records with one number after a restore. | A checkpoint may name a new root device: replacing hardware is cheaper, and a restored copy of the root device can halt the bus. |
| D19 | A stream is one mechanism with three uses; a stored stream replaces a separate large-object transfer. | One chunk format, one signature scheme, and one rule for links instead of two of each. | A second transfer mechanism with its own keys, its own frames, and its own checks returns. |
| D20 | A device declares in its hello whether a link carries streams. | A relay or a narrow transport can carry messages without carrying streams, and every node knows it before it sends a chunk. | Either every relay must carry every stream, or a relay refuses chunks one at a time and the sender learns it late. |
| D21 | Membership is a table with one slot per admitted device, which every node holds whole; a checkpoint signs its root and the one change that led to it, and the entry of a slot carries the rights and names the passport. | Two nodes with one checkpoint have one membership, slot for slot, so the comparison of checkpoints when nodes meet covers rights and passports. Every operation of the Root is one signature. A change of rights never passes through a moment without a passport. Two small nodes verify each other with no third one. | Pages of passport identifiers under a moving window: a second counter, a second signature per operation, and a change of rights as two records whose order of arrival matters. A proof per passport: after every change a node needs new proofs from a node that holds the whole table. |

### A.2. Open Items

1. **Profile guide.** Separate from this specification, a guide to writing profiles is needed. It
   covers a deferred job queue built on channels in place of long-running calls, and deriving the
   recovery keys of several buses from a single owner secret.


### A.3. Provenance

This specification merges two earlier requirement documents. The line-by-line analysis of their
differences, with the evidence for each decision, is kept outside this repository. This text replaces
both of them.
