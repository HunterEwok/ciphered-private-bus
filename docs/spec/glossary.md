<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Glossary

The goals, the message format and the interface of the bus use the terms as defined here. The parentheses give the terms that USB 2.0 and D-Bus use for the concept, and `approx.` marks the closest term when there is no exact equivalent.

- **Acceptance of a packet.** The CPB logical device gives the payload to the application and applies a group state from the host to the information it holds about the group. If the CPB logical device discards a packet, it does not accept it. (USB: approx. accept as opposed to discard; D-Bus: approx. delivered)
- **Application.** A program on a group member that uses the bus through the CPB logical device. (USB: approx. client software; D-Bus: application)
- **Application protocol.** The rules by which applications read the payload of the packets of a transfer. The setup packet identifies the application protocol by a number. The bus does not interpret this number. (USB: approx. device class; D-Bus: approx. interface; RFC 791: approx. protocol)
- **Attacker.** A party that acts against the group from outside or through devices in the group. The attacker can receive any bus message on the network and can delete, modify, create, delay, and replay bus messages, including in another party's name. The attacker can control any number of devices in the group and send and receive bus messages on their behalf. The attacker cannot break the cryptography the bus uses. (Dolev and Yao, 1983: saboteur; RFC 3552: attacker; USB: none; D-Bus: approx. attacker)
- **Boot count.** A number that a device increases each time it begins a session. A device that sees its own key used with a higher boot count raises its own count to that one.
- **Bootstrapping.** An exchange between a new device and the host, after which the device knows the group and the host knows the device.
- **Bootstrapping code.** A one-time secret for one bootstrapping exchange, issued by the host or by the new device itself, or a short number that the new device issues and a person types on the host.
- **Bus.** The CPB logical devices of the group members as described by the specification. The transport below them and the applications above them are outside the bus. (USB: bus; D-Bus: bus)
- **Cipher suite.** A number that specifies all algorithms for the group.
- **CPB logical device.** The part of the bus that is the same for all group members and that sends and receives transfers. (USB: approx. USB logical device; D-Bus: approx. one-to-one protocol)
- **Current signature.** A signature with a key that is in force for the device: the owner key of its epoch (an owner key update and group closure are signed with the next owner key of that epoch), or the key of the host named in the last group state it accepted, in a packet of the device's current pipe with that host. A device that has stopped has no key in force, and neither has the host that has taken the group closure. (D-Bus: approx. a message from the primary owner of a well-known name)
- **Device.** The entity on which the CPB logical device operates. A device named in the group state is a group member. (USB: device; D-Bus: approx. connection)
- **Display name.** A name for the group or a group member for people to use. The group owner supplies it with the group state. The bus does not use the display name to determine its behavior. (USB: approx. string descriptor)
- **End-of-transfer flag.** A marker on the last packet of a transfer.
- **Epoch.** The period during which one owner key is in use. Epochs are numbered from zero, and an owner key update begins the next epoch. Everything the group owner approves states the epoch number. (RFC 9147: epoch)
- **Failure.** A device behaves differently from what the CPB logical device defines. For example, one device sends two contradictory packets. (USB: approx. faulty device; D-Bus: none; Avizienis et al., 2004: approx. service failure)
- **Flow control.** The means by which the receiver sets how many packets it accepts for a transfer. (USB: flow control; D-Bus: none)
- **Group.** The group members named in the group state that the group owner has approved. (USB: approx. devices attached to a bus; D-Bus: approx. connections)
- **Group closure.** The end of the group, approved with the next owner key.
- **Group member.** A device named in the group state. (USB: approx. host and devices; D-Bus: approx. connection)
- **Group owner.** The person who determines which devices belong to the group and what permissions they have. (USB: approx. End User; D-Bus: approx. system administrator)
- **Group state.** The number, host, group members, permissions, display names and maximum session lifetime that the group owner approves. (USB: approx. result of bus enumeration; D-Bus: approx. ListNames and security policy)
- **Group state certificate.** The suspensions and key revocations that the host records, under a host number, for a group state that the group owner approved, and signs.
- **Host.** The group member that the group owner designates as host in the group state. It bootstraps new devices into the group and passes them to the group owner's tool, suspends group members, revokes copied keys, informs group members of suspensions and key revocations, brings group members of earlier epochs to the current one with the owner key updates it keeps, and shows a device that the group owner has removed that it is no longer a group member. A group has one host. (USB: host; D-Bus: approx. message bus)
- **Interface.** The input signals the CPB logical device accepts and the outputs it produces. Applications and transports interact with the bus only through the interface. All group members share the same interface. (USB: approx. USBDI; D-Bus: none)
- **Key revocation.** The host's record, in the group state certificate, that the key of a group member is copied, made on copied key evidence that the host keeps. While the host keeps it, group members exchange no packets with that device. (RFC 5280: approx. revocation with reason keyCompromise; USB: none; D-Bus: none)
- **Message.** A unit of bus exchange. Its kind is named in its header. (USB: approx. packet; D-Bus: message)
- **Owner key.** The key with which the group owner approves group states. A device receives it when it enters the group: the host of the first group state receives it from the group owner when the group is created, any other device receives it during bootstrapping. The group also names, by its hash, the next owner key, which the group owner keeps apart and uses only for the owner key update and group closure.
- **Owner key update.** The group's transition to the next owner key, which the group named by its hash in advance and which approves the transition itself. It begins a new epoch. (RFC 4210: approx. root CA key update; draft-ssmith-keri: rotation)
- **Packet.** A message sent within a pipe and sealed with its keys. It holds control information that the bus reads, the content, and data for verification. The content is the setup or the payload of a transfer, a group state, a request for one or the report that the host cannot give one, the sender's entry in the group state with its display name, evidence that a key is copied, or bootstrapping. A packet of a transfer is identified by the transfer and the packet's number within it. (USB: packet; D-Bus: approx. message)
- **Payload.** Application data inside a packet. (USB: data payload; D-Bus: message body)
- **Permission.** A grant from the group owner that allows a group member to send transfers to a specific receiver. A permission is one-way. The host has permission to send to every group member. (USB: none; D-Bus: approx. security policy)
- **Pipe.** A pair of current sessions of two devices and their shared keys; it ends when either session ends or when the group state no longer lets the two devices exchange packets. (USB: approx. pipe)
- **Receiver.** The device that a message is made for; in a transfer, the group member that the sender names. (USB: approx. sink; D-Bus: approx. destination)
- **Sender.** The device that makes a message; in a transfer, the group member that begins it with a setup packet. (USB: approx. source; D-Bus: approx. sender)
- **Session.** The operation of a device between two successive events of these kinds: a startup, an owner key update, the end of the session lifetime, a key of the session reaching its limit, a raise of its boot count.
- **Session announcement.** A message from a device about its new session.
- **Session key pair.** A key pair that a device generates for one session and keeps only in volatile memory.
- **Session lifetime.** The maximum duration of operation within a single session.
- **Setup packet.** The first packet of a transfer, in which the sender tells the receiver the maximum transfer length in packets and the application protocol number. (USB: approx. Setup stage; TLS: approx. handshake)
- **Specification version.** Three numbers separated by periods, giving the major version, minor version, and patch number. A change to the major version carries no guarantee of compatibility with earlier versions. A change to the minor version or patch number does not disrupt exchange. (SemVer 2.0.0: MAJOR.MINOR.PATCH; USB: approx. bcdUSB; D-Bus: approx. major protocol version)
- **Stop.** The device leaves the group and from then on behaves as a new device: it returns to the group only by going through bootstrapping with a new device key.
- **Suspension.** The host stops a group member's outgoing transfers. The host can cancel the suspension. (USB: approx. selective suspend; RFC 5280: approx. certificateHold; D-Bus: none)
- **Transfer.** A sequence of numbered packets from one sender, with a maximum length specified in the setup packet. (USB: approx. transfer; D-Bus: none)
- **Transport.** The means of carrying bus messages between devices. The transport is outside the bus.
