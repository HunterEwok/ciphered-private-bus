<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Goals

## Purpose and Scope

The bus connects the devices of a single group owner in a private group over any transport and any network. Group members exchange data directly under permissions the group owner approves. The bus trusts neither the network nor intermediaries.

The specification aims to let devices from different manufacturers and ecosystems work together in the same group when implemented from the specification alone.

The specification describes how the bus handles the group and its permissions, sessions, transfers and their protection, and bootstrapping a new device for the group. Its scope excludes the transport below the bus and the applications above it. The specification consists of these goals, the glossary, which defines the terms they use, the message format and the interface of the bus.

*USB 2.0: 1.1, 1.2, 1.3.*

## Application Space

The bus is designed for groups in which devices of different sizes work together, from a microcontroller without an operating system to a server. The smallest device can be a group member under the same rules as the other group members, with its memory and timing limits stated on the basis of measurements.

The bus has one kind of transfer. Each transfer is finite and has a maximum length stated at the start. The bus does not distinguish between types of data or guarantee bandwidth or delivery time.

The application builds everything else from transfers. For a command and response, it uses two transfers linked by the application protocol. It uses one long transfer for a file and a series of finite transfers for a stream.

*USB 2.0: 3.2, 4.7; RFC 8216: 1, 2 (a stream as a series of finite segments).*

## System Components

- Group owner. The group owner is the person to whom the group belongs. They manage the group on the host and approve each change with a signature. They keep the owner key and, apart from it, the next owner key with themselves, outside the bus. The bus does not store these keys. The group owner does not take part in data exchange.
- Host. The group owner designates a group member as the host. It keeps the full group state, performs bootstrapping with new devices for the group and shows them to the group owner, suspends group members, informs group members of suspensions, brings group members of earlier epochs to the current one with the owner key updates it keeps, and shows a device that the group owner has removed that it is no longer a group member.
- Group member. A group member is a device named in the group state. It trusts only the owner key it received when it entered the group and the owner keys that next owner keys confirmed after it, each next owner key named in advance by the epoch before it.
- Device outside the group. It has no permissions and can go through bootstrapping for the group with a bootstrapping code.
- Application. An application runs above the bus on a group member. It starts transfers and receives the packets the bus accepts and what the bus reports to it.
- Transport. The transport carries bus messages below the bus, which treats it as under the attacker's control.
- Means of conveying outside the bus. It carries a bootstrapping code from one side of the bootstrapping to the other, the content to sign and the finished signature between the host and what the group owner keeps the keys on, and the signed copy of the full group state to a new host. How they get there is outside the bus.

*USB 2.0: 4.1; RFC 9750: 2.*

## Topology

The bus is a logical network over any transport.

The data plane is a directed graph with group members as vertices and permissions as edges. Each permission is a one-way, end-to-end link from a sender to a receiver. Depending on the permissions, the graph can take any shape, from a single star topology to full connectivity, where N group members have N × (N - 1) one-way links.

The control plane has a star topology with the host at the center. A group member learns of suspensions only from the host.

*Topology names: RFC 4110, 4.2.3 (hub and spoke, partial mesh, full mesh).*

## Bus Properties

These five properties follow from the bus topology.

1. Data goes directly from sender to receiver because there is no intermediary in the data path.
2. Data exchange has no single point of failure because a group member's failure does not disrupt transfers for which it is neither sender nor receiver, and because data exchange continues in current sessions while the host is unavailable.
3. Compromising one group member exposes only its own links.
4. A permission is one-way, so permission to send does not grant permission to send in response.
5. Removing a group member does not require the remaining group members to exchange keys again.

*USB 2.0: 3.3 (properties listed in a separate section).*

## Axioms

1. Permitted. The CPB logical device performs only permitted actions.
2. Membership. Only group members exchange packets. The one exception is the host: it may exchange packets with a device outside the group to go through bootstrapping with a new device or to bring a group member that fell behind to the current epoch.
3. Hierarchy (from the highest level to the lowest): the group owner, the host, the other group members.
4. Subordination. A device accepts a signature of one above it if and only if the signature is current.
5. No rollback. A device never replaces what it has accepted with anything new under a lower or the same number.
6. Pipe. A device accepts a packet only if it belongs to its current pipe with the sender, and at most once.

*Saltzer and Schroeder, 1975 (fail-safe defaults); USB 2.0: 9.1.1.5 (a device's function is used only once the device is configured), 4.6.1 (the host addresses a newly attached device through its control pipe at the default address), 5.3.2 (a pipe is an association between two ends that moves data); RFC 5280: 6 (valid paths begin with certificates issued by a trust anchor); TUF 1.0.37: 2.1.1 (the root role delegates trust to the keys of the other roles), 5.4, step 3 (a version number lower than the trusted one is a rollback attack, and an equal one changes nothing); RFC 4303: 3.4.3 (the receiver verifies that a packet does not duplicate any packet received during the life of the security association).*

## Goals

### 1. Interoperability

The specification is open and self-contained, so an implementation based on it alone provides the same bus. Any two independent implementations of the same major specification version and the same cipher suite can exchange data over a transport they share, and the entire group uses one cipher suite.

*USB 2.0: 1.2, 3.1.*

### 2. Group Integrity

The group owner approves a group state, which is given a unique number. The host issues a group state certificate for it with the suspensions and key revocations, signs it with its key and distributes it to group members.

A new device goes through bootstrapping for the group with a bootstrapping code. The bootstrapping code is valid for one device and for a limited time. It is either a secret of at least 128 bits or a short number that the new device issues and a person enters on the host, directly or through a group member that conveys it; each attempt with a short code tests one guess, and after a limited number of failed attempts the new device takes no more until a person allows it again. During bootstrapping, the new device learns the group state the host holds and afterward accepts no earlier group state. Only a group state that the group owner approves makes the new device a group member. Bootstrapping grants the device no permissions because only a group state that the group owner approves grants permissions.

A group member is removed if a new group state that the group owner approved does not name its key. The host shows the device the new group state, and the device reports the removal to the application and stops.

A device in groups belonging to two group owners acts as two independent group members, each with its own key and with no shared state.

The group owner gives the group and each group member a display name for people to use and approves the names with the group state. The display names are the same for all group members and are hidden from network observers. The bus does not use them to determine its behavior. A group member is identified by its key.

*USB 2.0: 4.6.3, 5.2.1. The group owner provisions are specific to this bus.*

### 3. Direct Exchange and Transfer Independence

Data goes directly from the sender to the receiver. Neither the host nor any other group member is in the data path. A group member does not exchange data with itself.

Transfers proceed concurrently. The outcome of a transfer depends only on the transfer itself, the group state, and the sessions of its sender and receiver. If the group state changes or the sender or receiver restarts, the transfer ends and the application starts it again.

When the bus accepts a packet, it reports the packet number and the end-of-transfer flag to the application. The setup packet states the application protocol number, and the application uses that application protocol to read the payload of the packets in the transfer. The bus interprets neither the application protocol number nor the payload.

*USB 2.0: 3.3, 4.5, 5.3.2, 5.4; RFC 791: 3.1 (the Protocol field indicates the next level protocol); RFC 9293: 3.5.1 (a party that learns of the other party's restart ends the old connection).*

### 4. Flow Control

At the start of a transfer, the sender sets its maximum length in packets. The receiver sets the maximum number of packets it will accept for that transfer and does not accept any packet beyond the transfer length or its own limit.

A receiver with finite memory may forget old information. It then remembers a threshold, the highest number it has forgotten, and does not accept a packet or transfer whose number is at or below that threshold.

*USB 2.0: 3.3; RFC 4303: 3.4.3.*

### 5. Resilience

A group member's failure does not disrupt transfers for which it is neither sender nor receiver, and removing a group member does not require the others to exchange keys again.

While the host is unavailable, group members continue to exchange data in current sessions.

*USB 2.0: 4.5.*

### 6. State Machine

The CPB logical device is a Mealy finite-state machine. For each pair of state and input signal, it has exactly one defined next state and exactly one defined output. The host and the other group members operate under the same rules.

*Mealy, 1955; USB 2.0: 8.5, 9.1.*

### 7. Confidentiality and Authenticity

A group member sends transfers only to group members to which the group state gives it permission to send. A permission is one-way, so permission for one group member to send to another does not give the other group member permission to send in response. The host has permission to send to every group member.

A group member accepts a packet only if it has not been modified, and a transfer only if the group state it has accepted gives the sender permission for it.

Only the sender and receiver of a packet can read its payload.

*RFC 3552: 3; Dolev and Yao, 1983; Canetti and Krawczyk, 2001.*

### 8. Limiting Damage

An attacker who controls devices in the group can act through them only within their permissions and can learn through them only what they store or receive. Compromising one group member exposes only its own links.

Compromising a device does not expose sessions it ended before the compromise, and the attacker cannot create or read packets for those sessions. The session lifetime cannot exceed the maximum that the group owner sets in the group state. The application may shorten it.

A compromised host can send to any group member but cannot grant permissions to a device outside the group.

At each startup a device announces a new session and states its boot count, which only increases, in the announcement. Two session announcements from the same device with the same boot count but different session key pairs are evidence that the device's key has been copied: an uncompromised device does not make them.

A group member that receives a session announcement from a device with a lower boot count than the announcement of that device it already holds sends the announcement it holds to that device. A device that receives an announcement signed with its own key and a boot count it has not reached knows that someone else is using its key. It then announces a session with that boot count, and the group has the evidence.

A group member that receives evidence that its own key, the host's key or the key of a device it exchanges packets with is copied reports this to the application, passes the evidence to the host and from then on keeps only a reference to that key. The host keeps the evidence, revokes the device's key in every group state certificate it issues while the device is in the group, and sends the evidence to those that exchange packets with that device.

A key revocation by the current host closes the exchange of packets with a device for as long as the host keeps the revocation. Evidence of a copied key that the group member has checked itself closes the exchange for good, if the group member holds that device's entry. A device that holds evidence that its own key is copied stops.

*RFC 3552: 3; Dolev and Yao, 1983; RFC 8446: Appendix E.1.*

### 9. Suspension

Without involving the group owner, the host can suspend another group member's outgoing transfers and cancel the suspension. A new group state approved by the group owner starts with no suspensions. The host adds no permissions.

The host records suspensions in the group state certificate under a host number. After each startup, update of the group state and expiry of the session lifetime, a group member begins an exchange with devices other than the host only once it has obtained the group state certificate from the host.

*USB 2.0: 7.1.7.6.2 (suspending an individual device); RFC 5280: 3.3 (signed, numbered list), 5.3.1 (temporary suspension, certificateHold).*

### 10. Recovery, Owner Key Update and Group Closure

The group owner makes any device the host, a new device included. The device receives the full group state as a copy that the group owner signed. On that device the group owner moves the group to a new epoch with the next owner key, confirms the new owner key with it and approves a group state that names it as host. The former host, once it learns of the new one, is no longer the host.

The group owner can move the group to a new owner key through an owner key update. Each epoch names, by its hash, the next owner key. That key signs only four things: once, when it is made, the confirmation that it is the next owner key of this group; the owner key update into the next epoch; once, the confirmation of the owner key of that next epoch; and group closure, which the group owner may sign with it in advance. The owner key of an epoch approves only the group states of that epoch, and each epoch has a new one. The group owner destroys the owner key of an epoch that has ended, and a next owner key that has made its owner key update once a group copy made after its confirmation of the new owner key, or after the end of the epoch it began, is saved outside the host.

Everything the group owner approves states the epoch number. A group member that was absent passes through the epochs it missed in order, using the records of the owner key updates that the host keeps; the host keeps only the latest of those it has taken, as many as the implementation allows. To a group member that fell further behind, the host reports that it cannot bring it to the current epoch; the group member reports this to the application and waits for the missing records; without them it returns only by going through bootstrapping with a new device key. The number of epochs is finite: once the epoch numbers run out, the owner key no longer changes.

A group member that takes the group closure stops, and from then on the host only brings group members that fell behind to the epoch of the group closure and gives them the group closure.

*draft-ssmith-keri-00: 1.3, 1.5.2 (pre-rotation: the next key is committed to by its hash and signs the rotation; a rotation to no next key ends the identifier); RFC 9147: 2 and 4.2 (an epoch is one set of keys, and its number grows with each change of keys), 4.2.1 (the epoch number does not wrap).*

## Outside the Bus

- Delivery, responses, their timing, and bandwidth. The application determines how long to wait for a response.
- Beginning an exchange after startup, after an update of the group state or after the session lifetime expires while the host is unavailable.
- Storing packets and retransmitting lost ones. Both are the responsibility of the transport below the bus and the application above it (Saltzer, Reed, and Clark, 1984).
- Packets arriving in the order in which they were sent. The application restores that order using packet numbers (RFC 8085: 3.3).
- Acceptance of a packet that arrives after the window the receiver remembers (RFC 4303: 3.4.3).
- Acceptance of a transfer beyond the number of concurrent transfers the receiver can accept.
- Concealing from a network observer when and how much data is exchanged, which devices belong to the group, and who exchanges data with whom. The bus conceals the payload and the display names; it does not conceal session announcements or the rest of the group state. The transport below the bus is responsible for concealing this information (RFC 9750, Section 8).
- Protection against a compromised host beyond goal 8, because the host can suspend group members, conceal its earlier suspensions until the group owner approves a new group state, and give the group owner something other than what it shows to sign.
- Protection against group states approved with a stolen owner key, or with a key that a stolen next owner key confirmed, in its own epoch, before the owner key update.
- Protection of a device's nonvolatile memory against erasure or overwriting.
- Erasure of data the attacker has already stored.
- Exchange between implementations of different major specification versions or different cipher suites.
- Protection of a group using a classical cipher suite against an attacker with a quantum computer, including an attacker who records exchanges now to read them in the future.

## Attacker and Assumptions

**Attacker.** The attacker has complete control of the network that carries bus messages. The attacker can monitor the entire network and read everything sent in the clear. The attacker can delay, delete, or replay any message and can inject a new or modified message into the network. The attacker can compromise any number of devices, including the host, and can obtain everything a compromised device stores and act on its behalf.

**What the bus protects against.** The bus protects against outsiders reading the payload, packet modification, injection of another party's packets, packet replay, sender impersonation, and intermediaries between sender and receiver. The receiver can detect that a transfer has been cut short by checking the end-of-transfer flag.

**What the bus does not protect against.** The bus does not protect against nondelivery because the attacker controlling the network can stop any exchange. The bus also does not protect against observation of who sends data to whom, when, or how much. The other exclusions appear in Outside the Bus.

**Assumptions.** The bus meets its goals as long as all ten conditions hold.

1. No next owner key has been stolen before the owner key update that reveals it, and neither the owner key of the current epoch nor the next owner key that confirmed it has been stolen. If one of them is stolen, the bus meets its goals again from the next owner key update on for the group members that have taken it. The group owner does not approve two group states with the same number or two owner key updates with the same next owner key, does not confirm two owner keys with the same next owner key or one owner key in two epochs, and does not forget the last group state number.
2. The cipher suite's algorithms are secure, so signatures cannot be forged and encrypted data cannot be read without the key.
3. An uncompromised device keeps its keys secret. The session key pair is kept only in volatile memory and is erased on restart.
4. The data in a device's nonvolatile memory keeps its integrity. The device's boot count only increases.
5. The following are stored in nonvolatile memory:
   - by every device: its boot count and its random seed;
   - by the host: the group state certificate it issues, stored before it sends it; the owner key update records it keeps and the epoch they start from; the group of every earlier epoch it serves; the evidence of copied keys; the new devices waiting for the group owner's decision; the full group state, a copy of which is saved before an owner key update or a new group state goes to group members; the group closure it has taken;
   - by a group member: the last group state it accepted (at first, the one it was shown during bootstrapping); the host number and the hash of the last group state certificate it accepted; the evidence of a copied key until it has passed it to the host, and from then on a reference to the copied key; that it has stopped.
6. A group member that retains the group state number knows the corresponding group state, even after a restart.
7. Within a session, a device does not lose anything it has not chosen to forget.
8. A bootstrapping code is known only to the host and the new device whose bootstrapping it is issued for, and a short bootstrapping code is not guessed within the attempts the new device and the host allow.
9. The device on which the group owner approves a change is not compromised at that moment: the group owner signs exactly what it shows.
10. The first random seed of a device comes from a random number generator fit for making keys, and no copy of it is kept outside the device: a device with a random number generator of its own makes it at its first startup, and a device without one is given it when it is made.

**Residual risk.** A compromised host can suspend group members until there is a new group state from the group owner. If the host is compromised at the moment the group owner approves something on it, the group owner may sign group membership that the attacker chose. Without the group owner's signature, a compromised host does not change group membership. A copy of the full group state may lag behind the last change; it then names a device that the group owner has already removed, and the group owner removes it again. A stolen owner key of the current epoch gives the attacker control of the group states of that epoch until the group owner makes an owner key update; a stolen next owner key gives the attacker control of the entire group. A stolen owner key of an epoch the group has left gives the attacker the group members still in that epoch: it can lead them into a branch of the group of its own, naming any key as host there, and it does not need to capture the host. A stolen next owner key that has made its owner key update, including one taken from a copy kept outside the bus, gives the attacker the group members still in the epoch before that update: it can lead them into a branch of its own or close the group for them. A group member led away in this way does not return by itself; it returns only by going through bootstrapping with a new device key. A device whose nonvolatile memory has been erased or overwritten from outside the device may not know the latest group state or the suspensions in effect, and may follow earlier ones that have been replaced. An attacker that has once copied the nonvolatile memory of a device without a random number generator of its own computes every key and random value that the device makes from its next startup on, and so reads the device's exchanges without sending anything; the detection of copied keys does not see this. From a device with a random number generator of its own, such a copy gives the attacker none of the keys and random values that the device makes after its next startup. An attacker that holds a copied device key and the whole network between that device and the group is not detected and acts as that device until the group owner removes the device from the group.

*RFC 3552: 3, 5; RFC 9750: 8; Dolev and Yao, 1983.*

## Group Life Cycle

1. Creation. On the device that will be the first host, the group owner creates the group: makes the owner key and the next owner key, confirms the owner key with a key made for that alone, takes them away and approves the first group state with this host. At the same time, the group owner may approve group closure in advance.
2. Bootstrapping. The host performs bootstrapping with the new device using a bootstrapping code. During bootstrapping, the device learns the group and its owner key, and the host learns the device.
3. Admission. The host shows the new device to the group owner. The group owner, on the host, approves a new group state naming the device as a group member with permissions. The group members accept that state.
4. Session. At each startup, a group member begins a session, announces it, and receives session announcements from group members linked to it by a permission. In response, it obtains the group state certificate from the host.
5. Transfer. The sender begins the transfer with a setup packet that states the maximum transfer length, then sends the packets and marks the last one. The receiver accepts packets as goal 7 says and within the limits in goal 4.
6. Restart. The group member begins a new session at step 4.
7. Change. Permissions and group membership change only through a new group state from the group owner, and all transfers start again. The host changes only together with an owner key update, on the device that becomes the host (goal 10). Between group states, the host can suspend a group member.
8. Owner key update. The group owner can replace the owner key with a new owner key, which the next owner key confirms; the group received the hash of the next owner key in advance: when the group was created or in the record of the previous owner key update. The next owner key signs the record of the update. At each update the group owner at once creates the next owner key and names its hash in the record of the update. The update begins a new epoch and changes only the owner key: the host, the group members and their permissions stay as they were, and the new owner key approves the group states from then on. A group member verifies the record of the update and passes into the new epoch without going through bootstrapping again. If it has missed several updates, the host gives it their records as long as it keeps them from that group member's epoch on (goal 10).
9. Group closure. The group owner makes group closure known, signed with the next owner key, and it ends the group (goal 10).

*USB 2.0: 4.6; RFC 9750: 3.*

## Conformance

An implementation conforms to the specification if it follows all its rules. Conformance is claimed for a major specification version and a cipher suite. The specification uses requirement keywords as defined in BCP 14 for its rules.

*USB 2.0: 1.4; RFC 2119 and RFC 8174 (BCP 14).*
