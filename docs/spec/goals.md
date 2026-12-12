<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Goals

## Purpose and Scope

The bus connects the devices of a single group owner in a private group over any transport and any network. Group members exchange data directly under permissions the group owner approves, and the bus trusts neither the network nor intermediaries.

The purpose of the specification is to let devices from different manufacturers and ecosystems operate in the same group when implemented from the specification alone.

The specification describes how the bus handles the group and its permissions, sessions, transfers and their protection, and bootstrapping a new device for the group. The transport below the bus and the applications above it are outside the scope of the specification.

*USB 2.0: 1.1, 1.2, 1.3.*

## Application Space

The bus is designed for groups in which devices of different sizes operate together, from a microcontroller without an operating system to a server. The smallest device can be a group member under the same rules as the others, with its memory and timing limits stated on the basis of measurements.

The bus has one kind of transfer, which is finite and has a maximum length stated at the beginning. The bus does not distinguish between types of data. The application builds everything else from transfers, using two transfers for a command and response, which the application protocol relates to each other, one long transfer for a file, and a series of finite transfers for a stream. The bus makes no guarantees about bandwidth or delivery time.

*USB 2.0: 3.2, 4.7; RFC 8216: 1, 2 (a stream as a series of finite segments).*

## System Components

- Group owner. The person to whom the group belongs. The group owner holds the owner key and approves group states with a tool of their own. The group owner does not participate in data exchange.
- Host. A group member designated by the group owner. It bootstraps new devices into the group, suspends and replaces group members, and informs group members of suspensions and replacements.
- Group member. A device named in the group state. A group member trusts only the owner key it learned during bootstrapping.
- Device outside the group. A device outside the group can go through bootstrapping for the group with an invitation and has no permissions.
- Application. An application operates above the bus on a group member, starts transfers, and receives packets the bus accepts and messages from the bus.
- Transport. The transport operates below the bus and carries bus messages. The bus treats the transport as being under the attacker's control.
- Means of conveying an invitation. The means of conveying an invitation to a new device is outside the bus.

*USB 2.0: 4.1; RFC 9750: 2.*

## Topology

The bus is a logical network over any transport.

The data plane is a directed graph. The vertices are group members and the edges are permissions. Each permission is a one-way, end-to-end link from a sender to a receiver. Depending on the permissions, the graph can take any shape, from a single star topology to full connectivity, in which N members have N × (N - 1) one-way links.

The control plane is a star topology around the host: a group member learns about suspensions and replacements only from the host.

*Topology names: RFC 4110, 4.2.3 (hub and spoke, partial mesh, full mesh).*

## Bus Properties

These properties follow from the bus topology.

1. There is no intermediary in the data path, so data goes directly from sender to receiver.
2. Data exchange has no single point of failure because a group member's failure does not disrupt transfers for which it is neither sender nor receiver, and exchange continues in current sessions while the host is unavailable.
3. Compromising one group member exposes only that member's own links.
4. A permission is one-way, so permission to send does not grant permission to send in response.
5. Removing a group member does not require the remaining group members to exchange keys again.

*USB 2.0: 3.3 (properties listed in a separate section).*

## Axiom

The CPB logical device performs only permitted actions.

*Saltzer and Schroeder, 1975 (fail-safe defaults).*

## Goals

### 1. Interoperability

The specification is open and self-contained, so an implementation based on it alone provides the same bus. Any two independent implementations of the same major specification version and the same cipher suite can exchange data. The entire group uses one cipher suite.

*USB 2.0: 1.2, 3.1.*

### 2. Group Integrity

Only the group owner approves the group state. A group member accepts a group state only if the group owner has approved it and its number exceeds that of the state the group member last accepted, regardless of who supplied it. An accepted state does not revert to an earlier one, even after a restart. The group owner approves only one state under a given number, and a group member does not accept a state that differs from the one it accepted under the same number, and reports it to the application.

A permission is one-way, so permission for one group member to send to another does not give the other permission to send in response. The host has permission to send to every group member.

A new device is bootstrapped into the group with an invitation from the host. Only a group state that the group owner approves makes it a group member. An invitation is valid for one device and for a limited time. Bootstrapping grants the device no permissions because only a group state that the group owner approves grants permissions.

A device in groups belonging to two group owners acts as two independent group members with no shared state.

The group owner gives the group and each group member a display name for people to use. The group owner approves the display names with the group state, and the names are the same for all group members. The bus does not use display names to determine its behavior, and a group member is identified by its key. The display names are hidden from network observers.

*USB 2.0: 4.6.3, 5.2.1. The group owner provisions are specific to this bus.*

### 3. Direct Exchange and Transfer Independence

Data goes directly from the sender to the receiver. Neither the host nor any other group member is in the data path.

Transfers proceed concurrently. The outcome of a transfer depends only on the transfer itself, the group state, and the sessions of its sender and receiver. A change in the group state or a restart of the sender or receiver ends the transfer, and the application starts it again.

The bus reports the packet number and the end-of-transfer flag to the application when it accepts a packet. The setup packet states the number of the application protocol by which the application reads the payload of the packets of the transfer. The bus interprets neither this number nor the payload.

*USB 2.0: 3.3, 4.5, 5.3.2, 5.4; RFC 791: 3.1 (the Protocol field indicates the next level protocol); RFC 9293: 3.5.1 (a party that learns of the other party's restart ends the old connection).*

### 4. Flow Control

The sender sets the maximum length of the transfer in packets at the beginning of the transfer. The receiver sets the maximum number of packets it will accept for the transfer. The receiver does not accept a packet beyond the transfer length or its own limit.

A receiver with finite memory may forget old information and does not accept a packet or transfer whose number is less than or equal to the number it has forgotten.

*USB 2.0: 3.3; RFC 4303: 3.4.3.*

### 5. Resilience

A group member's failure does not disrupt transfers for which it is neither sender nor receiver.

While the host is unavailable, group members continue to exchange data in current sessions. After each startup and at least once per session lifetime, a group member obtains the list of suspensions and replacements from the host, and until it does so, it sends no transfers and accepts only transfers from the host.

Removing a group member does not require the remaining group members to exchange keys again.

*USB 2.0: 4.5.*

### 6. State Machine

The CPB logical device is a Mealy finite-state machine: for each pair of state and input signal, exactly one next state and exactly one output are defined. The host and the other group members operate under the same rules.

*Mealy, 1955; USB 2.0: 8.5, 9.1.*

### 7. Confidentiality and Authenticity

A group member sends packets only to group members to which the group state gives it permission to send.

A group member accepts a packet at most once and only if all of the following hold.

1. The packet is addressed to the group member.
2. The group state that the group member has accepted gives the sender permission for this transfer.
3. The sender created the packet in its current session for the receiver's current session.
4. The packet has not been modified.

Only the sender and receiver of a packet can read its payload.

A group member does not exchange data with itself.

*RFC 3552: 3; Dolev and Yao, 1983; Canetti and Krawczyk, 2001.*

### 8. Limiting Damage

An attacker who controls devices in the group can act through them only within their permissions and can learn through them only what they store or receive. Compromising one group member exposes only that member's own links.

Compromising a device does not expose sessions that it ended before the compromise, and the attacker cannot create or read packets for those sessions. The session lifetime is bounded by the maximum that the group owner sets in the group state, and the application may shorten it.

A compromised host does not grant permissions to a device outside the group or make a group member a receiver if no one has permission to send to that member.

A group member that receives two session announcements from the same device with the same boot count and different session key pairs keeps both and reports them to the application. A device that learns of such announcements about itself stops until it goes through bootstrapping again.

*RFC 3552: 3; Dolev and Yao, 1983; RFC 8446: Appendix E.1.*

### 9. Suspension and Replacement

Without involving the group owner, the host can suspend a group member's outgoing transfers or replace that member with another group member, and can cancel either action. The replacing group member sends in place of the replaced group member. The host adds no permissions, and the only receivers remain those to which the suspended or replaced group member had permission to send.

Suspensions and replacements are numbered. A group member learns of them only from the host, in a single list of all suspensions and replacements in effect, and does not accept a list older than the one it last accepted.

*USB 2.0: 7.1.7.6.2 (suspending an individual device); RFC 5280: 3.3 (signed, numbered list), 5.3.1 (temporary suspension, certificateHold); D-Bus specification (name owner replacement).*

### 10. Recovery, Owner Key Update and Group Closure

With a new group state, the group owner makes any device that the state names as a group member the host, even if the former host is lost entirely. The group owner may approve such a state in advance.

The group owner can update the owner key, moving the group to a new key with its group members making the transition without going through bootstrapping again. Both the old and new keys approve the owner key update. An owner key update begins a new epoch. Everything the group owner approves states the epoch number, and a group member accepts only what was approved in its epoch. There is no return to an earlier epoch, even when a former key becomes the owner key again. A group member that was absent passes through the epochs it missed in order, however many they are. The number of epochs of a group is finite: when the epoch numbers are exhausted, the owner key of this group no longer changes.

The group owner can close the group. Group closure is the final group state, after which a group member accepts no further states or packets. The group owner may approve group closure in advance.

*RFC 6781: 4.2.4 (standby key signed in advance); RFC 9147: 2 and 4.2 (an epoch is one set of keys, and its number grows with each change of keys), 4.2.1 (the epoch number does not wrap).*

## Outside the Bus

- Delivery, responses, their timing, and bandwidth. The application determines how long to wait for a response.
- Beginning an exchange after startup or after the session lifetime expires while the host is unavailable.
- Storing packets and retransmitting lost ones. These are the responsibility of the transport below the bus and the application above it (Saltzer, Reed, and Clark, 1984).
- Packets arriving in the order in which they were sent, which the application restores using the packet numbers (RFC 8085: 3.3).
- Acceptance of a packet that arrives later than the window the receiver remembers (RFC 4303: 3.4.3).
- Accepting a transfer beyond the number of concurrent transfers the receiver can accept.
- Concealing from a network observer when and how much data is exchanged, which devices belong to the group, and who exchanges data with whom. The bus conceals the payload, and session announcements and the group state are sent in the clear. Concealing this information is the responsibility of the transport below the bus (RFC 9750, Section 8).
- Protection against a compromised host beyond goal 8, since the host can suspend group members, replace them with other group members, and conceal its earlier suspensions and replacements until the group owner approves a new state.
- Protection against group states approved with a stolen owner key.
- Protection of a device whose nonvolatile memory has been restored to its former contents.
- Erasure of data that the attacker has already stored.
- Exchange between implementations of different major specification versions or different cipher suites.
- Protection of a group using a classical cipher suite against an attacker with a quantum computer, including recording exchanges now for reading in the future.

## Attacker and Assumptions

**Attacker.** The attacker controls the network and can read, delay, replay, modify, create, and suppress any message. The attacker can compromise any number of devices, including the host, and can obtain everything a compromised device stores and act on its behalf.

**What the bus protects against.** The bus protects against outsiders reading the payload, packet modification, injection of another party's packets, packet replay, sender impersonation, and intermediaries between sender and receiver, as stated in goals 7 and 8. The receiver can detect that a transfer has been cut short by checking the end-of-transfer flag.

**What the bus does not protect against.** The bus does not protect against nondelivery because the attacker controlling the network can stop any exchange. It does not protect against observation of who sends data to whom, when, or how much. The other exclusions appear in the Outside the Bus section.

**Assumptions.** The bus meets its goals as long as the following conditions hold.

1. The owner key has not been stolen. The group owner does not approve two states with the same number and does not forget the last number.
2. The cipher suite's algorithms are secure, so signatures cannot be forged and encrypted data cannot be read without the key.
3. An uncompromised device keeps its keys secret. The session key pair is kept only in volatile memory and is erased on restart.
4. The contents of a device's nonvolatile memory are never restored to an earlier state, and the device's boot count only increases.
5. The host stores its suspensions and replacements and their numbers in nonvolatile memory.
6. A group member that retains the group state number knows that state, even after a restart.
7. Within a session, a device does not lose anything it has not chosen to forget.
8. An invitation reaches only the device for which it was issued.

**Residual risk.** A compromised host can suspend group members and replace them with other group members until there is a new group state from the group owner. A stolen owner key gives the attacker control of the entire group. A device whose nonvolatile memory has been restored to its former contents may reuse its numbers.

*RFC 3552: 3, 5; RFC 9750: 8; Dolev and Yao, 1983.*

## Group Life Cycle

1. Creation. The group owner creates the owner key and approves the first group state with a host. At the same time, the group owner may approve both group closure and an alternate state with a different host in advance.
2. Bootstrapping. The host issues an invitation. The new device and the host perform bootstrapping: the device learns the group and its owner key, and the host learns the device.
3. Admission. The group owner approves a new state in which the device is named as a group member and has permissions. The group members accept that state.
4. Session. At each startup, a group member begins a session, announces it, and receives session announcements from group members linked to it by a permission. It obtains the list of suspensions and replacements from the host.
5. Transfer. The sender begins the transfer with a setup packet stating the maximum length of the transfer, sends the packets, and marks the last one. The receiver accepts packets under the conditions in goal 7 and within the limits in goal 4.
6. Restart. The session ends and its transfers stop. The group member begins a new session at step 4.
7. Change. Permissions, membership, and the host change only through a new state from the group owner, and all transfers start again. Between states, the host can suspend a group member or replace it with another group member.
8. Owner key update. The new group owner approves the first state under the new key, and the former group owner identifies the new key and that state in the owner key update record. A group member transitions after verifying both records.
9. Group closure. The group owner makes the group closure known, after which group members accept nothing further.

*USB 2.0: 4.6; RFC 9750: 3.*

## Conformance

An implementation conforms to the specification if it follows all of its rules and passes its test vectors. Conformance is claimed for a major specification version and a cipher suite. The rules of the specification are written using requirement keywords as defined in BCP 14.

*USB 2.0: 1.4; RFC 2119 and RFC 8174 (BCP 14).*
