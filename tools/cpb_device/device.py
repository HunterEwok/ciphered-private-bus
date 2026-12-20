# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A device of the bus written from the text alone, whose keys the tests hold: a captured device in
the sense of the attacker of the goals. It takes part in a group as any device does, through the
messages of format.md, Sections 7 to 11, as a new device, a group member or the host, and on a
command of the test it seals, signs and sends what an honest device never sends.

It checks what it takes only as far as it needs to go on: it is the device of the attacker, not a
second implementation of the core. Every message it sends goes out through `outputs`, with where
it goes, and every step it takes is told in `events`, for the test to wait on and to report.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from cpb_format import codec, rules, samples
from cpb_format.errors import FormatError

from cpb_device import tree
from cpb_device.wire import (
    CODE_NUMBER,
    ENCAPSULATION_REFERENCE,
    HOST_RESPONSE_LABEL,
    OWNER_REQUEST_LABEL,
    REQUEST_REFERENCE,
    RESPONSE_KEY,
    RESPONSE_NONCE,
    RandomSource,
    Wire,
)

PAIR = "pair"
# The pair keys of the sessions before the current one, which an honest device erases and the
# attacker who holds the device still has (format.md, Section 7.1).
ENDED = "ended"
# What a test asks of the sealing of a content, where the keys model has a variant that leaves out a
# check (models/keys/keys.spthy): the content in the clear; the packet key of the sender's secret
# alone, or of a context with another group; the header left out of the associated data; a group
# state certificate signed by the device itself.
CLEAR = "clear"
SENDER_ONLY = "sender_only"
OTHER_GROUP = "other_group"
HEADER_OPEN = "header_open"
SIGNED_BY_SENDER = "signed_by_sender"
# The keys of a bootstrapping exchange derived without the code secret, which only the tag of the
# new device's announcement then binds (format.md, Sections 8.2 and 10.2).
TAG_ONLY_KEYS = "tag_only_keys"
# What a test asks of the host responses a captured host makes (format.md, Section 11.4): the key
# derived without the secret exported from the request, the keys of the request before under the
# reference of this one, the host signature of each admission request broken.
RESPONSE_NOT_EXPORTED = "response_not_exported"
RESPONSE_OTHER_REQUEST = "response_other_request"
ADMISSION_UNSIGNED = "admission_unsigned"
# What a test asks of copied key evidence about the device's own key, where the keys model has a
# variant that leaves out a check (format.md, Section 7.3): the second signature broken, the two boot
# counts apart, the same session public key twice, the second announcement signed by another device.
ONE_SIGNED = "one_signed"
TWO_BOOT_COUNTS = "two_boot_counts"
SAME_SESSION_KEY = "same_session_key"
SECOND_SIGNER = "second_signer"
# The change that flips the last bit of bytes (`merge`).
FLIP = {"flip": True}
LAST_BIT = 0x01
BOOTSTRAPPING = "bootstrapping"
ALL_DEVICES = {"kind": "all"}
EMPTY_LINE_SET = {"list": [], "runs": [], "bitmap": b""}
NO_NEIGHBORS = {"neighbors": []}
FIRST_HOST_NUMBER = 1
FIRST_TRANSFER_NUMBER = 1
FIRST_PACKET_NUMBER = 1
LAST_PACKET = 1
SAMPLE_APPLICATION_PROTOCOL = 0xF000
# A line packet goes out once, and once more when the first one of the other side comes after it
# (format.md, Section 9.13).
MOST_LINE_PACKETS = 2
SALT_LENGTH_NAME = "Nsalt"
CODE_LENGTH_NAME = "Ncode"
# Packet kinds that come only from the host (Section 9.4).
# The messages of the group owner that anyone may deliver in the clear (format.md, Sections 6.5 and 6.6).
OWNER_MESSAGES_IN_THE_CLEAR = frozenset({"GroupClosure", "OwnerKeyUpdate"})
FROM_HOST = frozenset({"certificate", "group_state_update", "update_unavailable", "evidence"})


def device_for(destination_reference: bytes, address: bytes = b"") -> dict[str, Any]:
    return {"kind": "device", "key_reference": destination_reference, "address": address}


def reply_to(address: bytes) -> dict[str, Any]:
    return {"kind": "reply", "address": address}


def split_messages(data: bytes) -> list[bytes]:
    """Whole messages one after another, each read by its own header (format.md, Section 11.3)."""
    messages = []
    while data:
        length = int.from_bytes(data[codec.HEADER_PREFIX_LENGTH : codec.HEADER_LENGTH], codec.BYTE_ORDER)
        messages.append(data[: codec.HEADER_LENGTH + length])
        data = data[codec.HEADER_LENGTH + length :]
    return messages


def line_set_holds(line_set: dict[str, Any], index: int) -> bool:
    return index in rules.line_set_members(line_set)


def merge(value: Any, changes: Any) -> Any:
    """`value` with `changes` laid over it: a dictionary changes field by field, anything else is
    replaced whole, but a list of as many changes as the list has items changes item by item;
    {"flip": true} over bytes changes the last bit of the bytes."""
    if isinstance(value, bytes) and changes == FLIP:
        return value[:-1] + bytes((value[-1] ^ LAST_BIT,))
    if isinstance(value, list) and isinstance(changes, list) and len(value) == len(changes):
        return [merge(item, change) for item, change in zip(value, changes, strict=True)]
    if isinstance(value, dict) and isinstance(changes, dict):
        merged = dict(value)
        for name, change in changes.items():
            merged[name] = merge(value.get(name), change)
        return merged
    return copy.deepcopy(changes)


@dataclass
class OwnSession:
    private_key: bytes
    public_key: bytes
    boot_count: int
    reference: bytes


@dataclass
class PeerSession:
    """The session of another device that this device holds (format.md, Section 7.5)."""

    device: bytes
    session_key: bytes
    boot_count: int
    reference: bytes
    member_key: bytes | None
    address: bytes = b""


@dataclass
class Direction:
    key: bytes
    iv: bytes
    pointer: bytes
    next_sequence_number: int = 0
    # The highest sequence number taken of each kind without a number of its own (Section 9.12).
    taken: dict[str, int] = field(default_factory=dict)


@dataclass
class Pipe:
    """Two sessions that exchange packets, in one exchange (format.md, Sections 7.2 and 10.2)."""

    peer: PeerSession
    exchange: str
    group: dict[str, Any]
    third: bytes = b""
    sent_secret: bytes | None = None
    sent_encapsulation: bytes | None = None
    taken_secret: bytes | None = None
    taken_encapsulation: bytes | None = None
    send: Direction | None = None
    receive: Direction | None = None
    line_packets_sent: int = 0
    line_packets_taken: int = 0

    @property
    def ready(self) -> bool:
        return self.send is not None and self.receive is not None


@dataclass
class HostState:
    """What the host holds of the group state it hosts (format.md, Sections 6.4 and 6.7)."""

    full: dict[str, Any]
    lines: list[dict[str, Any]]
    certificate: dict[str, Any] | None = None
    host_number: int = 0


@dataclass
class IssuedCode:
    secret: bytes
    number: bytes


class Device:
    """One captured device of one cipher suite."""

    def __init__(self, suite_number: int, seed: bytes, name: bytes) -> None:
        self.wire = Wire(suite_number)
        self.random = RandomSource(seed)
        self.name = name
        self.address = b""
        scheme = self.wire.suite.device_signature
        self.private_key, self.public_key = scheme.key_pair(self.random.take("device key", scheme.seed_length))
        self.reference = self.wire.key_reference(self.public_key)
        self.boot_count = 0
        self.session: OwnSession | None = None
        # The group this device holds: its Group, group state, lines, names and certificate.
        self.group: dict[str, Any] | None = None
        self.group_state: dict[str, Any] | None = None
        self.own_line: dict[str, Any] | None = None
        self.own_name: dict[str, Any] | None = None
        self.host_line: dict[str, Any] | None = None
        self.group_name: dict[str, Any] | None = None
        self.certificate: dict[str, Any] | None = None
        self.certificate_in_session = False
        self.host: HostState | None = None
        self.peers: dict[bytes, PeerSession] = {}
        self.pipes: dict[tuple[bytes, str], Pipe] = {}
        self.ended_pipes: dict[tuple[bytes, str], Pipe] = {}
        # As a new device: the code it took and what the bootstrap packet gave.
        self.code: dict[str, Any] | None = None
        self.proposed_name = name
        # As the host: the codes it issued, the new devices it bootstraps and their admission requests.
        self.issued: dict[bytes, IssuedCode] = {}
        self.new_devices: dict[bytes, dict[str, Any]] = {}
        self.admission_requests: list[bytes] = []
        # Answer the session announcement of every device, whatever the group state says: the
        # attacker's device deals with anyone who answers.
        self.answer_everyone = False
        # Send each group member the group state certificate when a pipe with it is ready; a test
        # turns this off to hold members without one.
        self.send_certificates = True
        # Answer a session it takes with an addressed session announcement; a test turns this off
        # to make the addressed announcement itself.
        self.answer_announcements = True
        # As the host: send new devices their group state update packet, and the bootstrap packet
        # when a bootstrapping exchange is ready; a test turns these off to send its own.
        self.send_updates = True
        self.send_bootstrap = True
        # As a new device, acknowledge the bootstrap packet at once; a test turns this off to send
        # the acknowledgment itself.
        self.send_bootstrap_ack = True
        # Changes a test makes to the announcements of bootstrapping it signs, by message type:
        # "changes" before the signature, "signed_changes" after it.
        self.message_changes: dict[str, dict[str, Any]] = {}
        # How it answers the group owner's tool: empty for the format, else one of the variants above.
        self.response_variant = ""
        # The receiving context and `enc` of the request it answered last.
        self.last_request: tuple[Any, bytes] | None = None
        # The group states it hosted before the one it hosts, by number.
        self.hosted: dict[int, HostState] = {}
        # Every message of the group owner it took, as the reader of the format reads it.
        self.owner_messages: list[tuple[str, dict[str, Any]]] = []
        self.transfer_number = FIRST_TRANSFER_NUMBER - 1
        self.outputs: list[tuple[dict[str, Any], bytes]] = []
        self.events: list[dict[str, Any]] = []

    # What goes out.

    def send(self, destination: dict[str, Any], data: bytes) -> None:
        self.outputs.append((destination, data))

    def tell(self, event: str, **details: Any) -> None:
        self.events.append({"event": event, **details})

    def take_outputs(self) -> list[tuple[dict[str, Any], bytes]]:
        outputs, self.outputs = self.outputs, []
        return outputs

    def take_events(self) -> list[dict[str, Any]]:
        events, self.events = self.events, []
        return events

    # Sessions (format.md, Sections 7.1, 7.2 and 7.5).

    @property
    def epoch(self) -> int:
        return self.group["epoch"] if self.group else 0

    def new_session(self) -> OwnSession:
        """A new session key pair under a boot count above every one before (Section 7.5); the
        keys of every pipe end with the session before it (Section 7.1)."""
        self.boot_count += 1
        kem = self.wire.suite.kem
        private_key, public_key = kem.key_pair(self.random.take("session key pair", kem.seed_length))
        self.session = OwnSession(private_key, public_key, self.boot_count, self.wire.session_reference(public_key))
        self.ended_pipes.update(self.pipes)
        self.pipes.clear()
        self.certificate_in_session = False
        return self.session

    def session_announcement(self) -> bytes:
        session = self.require_session()
        value = {
            "header": {},
            "epoch": self.epoch,
            "device": self.reference,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "device_signature": b"",
        }
        return self.wire.signed("SessionAnnouncement", value, self.private_key, self.require_group())

    def with_line(self, announcement: bytes) -> bytes:
        """An announcement inside an AnnouncementWithLine with this device's line (Section 7.5), or
        alone for the host and for a new device that no group state names."""
        if self.own_line is None or self.is_host or self.group_state is None:
            return announcement
        value = {
            "header": {},
            "group_state_number": self.group_state["group_state_number"],
            "line": self.own_line,
            "announcement": announcement,
        }
        return self.wire.write("AnnouncementWithLine", value)

    def start_session(self) -> None:
        self.new_session()
        self.send(ALL_DEVICES, self.with_line(self.session_announcement()))
        self.tell("session_started", boot_count=self.boot_count)

    def require_session(self) -> OwnSession:
        if self.session is None:
            raise ValueError("the device has no session")
        return self.session

    def require_group(self) -> dict[str, Any]:
        if self.group is None:
            raise ValueError("the device holds no group")
        return self.group

    @property
    def is_host(self) -> bool:
        return self.host is not None

    def addressed_announcement(self, pipe: Pipe) -> bytes:
        """This session's addressed session announcement to the session of the pipe, with a new
        encapsulation to it (Section 7.2)."""
        session = self.require_session()
        secret, encapsulation = self.encapsulate(pipe.peer.session_key)
        pipe.sent_secret, pipe.sent_encapsulation = secret, encapsulation
        value = {
            "header": {},
            "epoch": pipe.group["epoch"],
            "device": self.reference,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "addressee": pipe.peer.device,
            "addressee_session": pipe.peer.reference,
            "encapsulation": encapsulation,
            "device_signature": b"",
        }
        return self.wire.signed("AddressedSessionAnnouncement", value, self.private_key, pipe.group)

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        kem = self.wire.suite.kem
        return kem.encap(public_key, self.random.take("encapsulation", kem.randomness_length))

    def exchanges_with(self, peer: PeerSession, line: dict[str, Any] | None) -> bool:
        """Whether the group state this device holds lets it exchange packets with that device
        (Section 7.2)."""
        if self.answer_everyone:
            return True
        if self.is_host:
            return self.line_of(peer.device) is not None or peer.device in self.new_devices
        if self.host_line is not None and peer.member_key == self.host_line["line"]["member_key"]:
            return True
        if line is None or self.own_line is None:
            return False
        own_index = self.own_line["proof"]["line_index"]
        their_index = line["proof"]["line_index"]
        return line_set_holds(line["line"]["permissions"], own_index) or line_set_holds(
            self.own_line["line"]["permissions"], their_index
        )

    def key_of(self, device: bytes, line: dict[str, Any] | None) -> bytes | None:
        """The public key that checks an announcement of `device`: from the line beside it, the
        host's line, the lines the host holds, or the new device announcement (Section 7.5)."""
        if line is not None:
            return line["line"]["member_key"]
        if self.host_line is not None and self.wire.key_reference(self.host_line["line"]["member_key"]) == device:
            return self.host_line["line"]["member_key"]
        own = self.line_of(device)
        if own is not None:
            return own["member_key"]
        if device in self.new_devices:
            return self.new_devices[device]["device_key"]
        return None

    def take_announcement(self, data: bytes, line: dict[str, Any] | None, from_address: bytes) -> None:
        type_name, value = self.wire.read_any(data)
        if type_name not in rules.ANNOUNCEMENTS or value["device"] == self.reference or self.session is None:
            return
        member_key = self.key_of(value["device"], line)
        if (
            member_key is not None
            and self.group is not None
            and not self.wire.verifies(type_name, data, member_key, self.group)
        ):
            self.tell("announcement_signature_refused", device=value["device"])
            return
        peer = PeerSession(
            value["device"],
            value["session_key"],
            value["boot_count"],
            self.wire.session_reference(value["session_key"]),
            member_key,
            from_address,
        )
        held = self.peers.get(peer.device)
        if held is not None and held.boot_count > peer.boot_count:
            return
        if held is None or held.session_key != peer.session_key:
            self.peers[peer.device] = peer
        else:
            peer = held
            peer.address = from_address or peer.address
        self.tell("announcement_taken", device=peer.device, boot_count=peer.boot_count)
        if not self.exchanges_with(peer, line):
            return
        pipe = self.pipe_for(peer, PAIR, self.require_group())
        addressed = type_name == "AddressedSessionAnnouncement"
        if addressed and value["addressee"] == self.reference and value["addressee_session"] == self.session.reference:
            secret = self.wire.suite.kem.decap(value["encapsulation"], self.session.private_key)
            if secret is None:
                self.tell("encapsulation_refused", device=peer.device)
                return
            pipe.taken_secret, pipe.taken_encapsulation = secret, value["encapsulation"]
        if pipe.sent_encapsulation is None and self.answer_announcements:
            self.send(device_for(peer.device, from_address), self.with_line(self.addressed_announcement(pipe)))
        self.complete(pipe)

    def pipe_for(self, peer: PeerSession, exchange: str, group: dict[str, Any], third: bytes = b"") -> Pipe:
        key = (peer.device, exchange)
        pipe = self.pipes.get(key)
        if pipe is None or pipe.peer.session_key != peer.session_key:
            pipe = Pipe(peer, exchange, group, third)
            self.pipes[key] = pipe
        return pipe

    def complete(self, pipe: Pipe) -> None:
        """Derives the keys of both directions once each side has encapsulated to the other
        (Section 10.2)."""
        if pipe.ready or pipe.sent_secret is None or pipe.taken_secret is None:
            return
        pipe.send = self.direction(pipe, sending=True)
        pipe.receive = self.direction(pipe, sending=False)
        self.tell("pipe_ready", device=pipe.peer.device, exchange=pipe.exchange)
        self.on_pipe_ready(pipe)

    def direction(self, pipe: Pipe, *, sending: bool, variant: str = "") -> Direction:
        session = self.require_session()
        own = {
            "device": self.reference,
            "session": session.reference,
            "boot_count": session.boot_count,
            "encapsulation": self.wire.ref(ENCAPSULATION_REFERENCE, pipe.sent_encapsulation or b""),
            "secret": pipe.sent_secret or b"",
        }
        other = {
            "device": pipe.peer.device,
            "session": pipe.peer.reference,
            "boot_count": pipe.peer.boot_count,
            "encapsulation": self.wire.ref(ENCAPSULATION_REFERENCE, pipe.taken_encapsulation or b""),
            "secret": pipe.taken_secret or b"",
        }
        sender, receiver = (own, other) if sending else (other, own)
        group = {**pipe.group, "epoch": pipe.group["epoch"] + 1} if variant == OTHER_GROUP else pipe.group
        context = self.wire.key_context(
            {
                "exchange": pipe.exchange,
                "cipher_suite": self.wire.suite_number,
                "group": group,
                "sender": sender["device"],
                "sender_session": sender["session"],
                "sender_boot_count": sender["boot_count"],
                "sender_encapsulation": sender["encapsulation"],
                "receiver": receiver["device"],
                "receiver_session": receiver["session"],
                "receiver_boot_count": receiver["boot_count"],
                "receiver_encapsulation": receiver["encapsulation"],
            }
        )
        secrets = sender["secret"] if variant == SENDER_ONLY else sender["secret"] + receiver["secret"]
        third = b"" if variant == TAG_ONLY_KEYS else pipe.third
        keys = self.wire.direction_keys(secrets + third, context)
        return Direction(keys["key"], keys["iv"], keys["key_pointer"])

    def on_pipe_ready(self, pipe: Pipe) -> None:
        if pipe.exchange != PAIR:
            return
        if self.is_host and self.host is not None and self.host.certificate is not None:
            if self.send_certificates and self.line_of(pipe.peer.device) is not None:
                self.seal_content(pipe, self.certificate_packet())
            return
        self.send_line_packet(pipe)

    # Packets (format.md, Section 9).

    def seal_content(self, pipe: Pipe, content: bytes, sequence_number: int | None = None) -> bytes:
        """Seals a packet content under the sending key of a pipe and sends it to that session."""
        if pipe.send is None:
            raise ValueError("the pipe has no keys yet")
        number = pipe.send.next_sequence_number if sequence_number is None else sequence_number
        pipe.send.next_sequence_number = max(pipe.send.next_sequence_number, number + 1)
        packet = self.wire.seal(pipe.send.key, pipe.send.iv, pipe.send.pointer, number, content)
        self.send(device_for(pipe.peer.device, pipe.peer.address), packet)
        return packet

    def take_packet(self, data: bytes) -> None:
        pointer = self.wire.packet_pointer(data)
        for pipe in list(self.pipes.values()):
            if pipe.receive is None or pipe.receive.pointer != pointer:
                continue
            content = self.wire.open(pipe.receive.key, pipe.receive.iv, data)
            if content is None:
                continue
            try:
                type_name, value = self.wire.read_packet_content(content)
            except FormatError as error:
                self.tell("packet_malformed", device=pipe.peer.device, detail=str(error))
                return
            kind = value["packet_kind"]
            self.tell("packet_taken", device=pipe.peer.device, kind=kind, exchange=pipe.exchange)
            self.handle_packet(pipe, type_name, value, data)
            return
        self.tell("packet_not_opened")

    def handle_packet(self, pipe: Pipe, type_name: str, value: dict[str, Any], data: bytes) -> None:
        handlers = {
            "BootstrapPacketContent": self.take_bootstrap,
            "BootstrapAckPacketContent": self.take_bootstrap_ack,
            "CertificatePacketContent": self.take_certificate_packet,
            "GroupStateUpdatePacketContent": self.take_group_state_update,
            "StateRequestPacketContent": self.take_state_request,
            "LinePacketContent": self.take_line_packet,
        }
        handler = handlers.get(type_name)
        if handler is not None:
            handler(pipe, value)
        else:
            self.tell("content", device=pipe.peer.device, type=type_name, length=len(data))

    def send_line_packet(self, pipe: Pipe) -> None:
        """This device's line to a device other than the host, once it holds the group state
        certificate of its group state taken in its session (Section 9.13)."""
        if (
            not pipe.ready
            or self.own_line is None
            or self.own_name is None
            or self.group_state is None
            or not self.certificate_in_session
            or pipe.line_packets_sent >= MOST_LINE_PACKETS
            or (self.host_line is not None and pipe.peer.member_key == self.host_line["line"]["member_key"])
        ):
            return
        content = {
            "packet_kind": "line",
            "group_state_number": self.group_state["group_state_number"],
            "named_line": {"line": self.own_line, "name": self.own_name},
        }
        pipe.line_packets_sent += 1
        self.seal_content(pipe, self.wire.write("LinePacketContent", content))

    def line_packet_to(self, device: bytes, lender: Device | None = None, *, change_proof: bool = False) -> bytes:
        """Seals to `device` a line packet of the group state it holds whose named line is the one
        `lender` holds as its own in place of this device's, or whose inclusion proof has its first
        hash changed (Section 9.13), without keeping it."""
        source = lender or self
        if self.group_state is None or source.own_line is None or source.own_name is None:
            raise ValueError("the device holds no line of its own to send")
        line = copy.deepcopy(source.own_line)
        if change_proof:
            path = line["proof"]["path"]
            if not path:
                raise ValueError("the inclusion proof has no hash to change")
            path[0] = merge(path[0], FLIP)
        content = {
            "packet_kind": "line",
            "group_state_number": self.group_state["group_state_number"],
            "named_line": {"line": line, "name": source.own_name},
        }
        return self.seal_content(self.pipe_with(device), self.wire.write("LinePacketContent", content))

    def take_line_packet(self, pipe: Pipe, _value: dict[str, Any]) -> None:
        pipe.line_packets_taken += 1
        if pipe.line_packets_taken == 1 and pipe.line_packets_sent == 1:
            self.send_line_packet(pipe)

    # As a group member (Sections 7.4, 9.6, 9.7).

    def take_certificate_packet(self, pipe: Pipe, value: dict[str, Any]) -> None:
        certificate = value["group_state_certificate"]
        if self.group_state is None:
            return
        if certificate["group_state_number"] == self.group_state["group_state_number"]:
            self.take_certificate(certificate)
        elif certificate["group_state_number"] > self.group_state["group_state_number"]:
            self.state_request(pipe)

    def take_certificate(self, certificate: dict[str, Any]) -> None:
        self.certificate = certificate
        self.certificate_in_session = True
        self.tell("certificate_taken", host_number=certificate["host_number"])
        for pipe in self.pipes.values():
            self.send_line_packet(pipe)

    def state_request(self, pipe: Pipe) -> None:
        number = self.group_state["group_state_number"] if self.group_state else 0
        content = {"packet_kind": "state_request", "group_state_number": number}
        self.seal_content(pipe, self.wire.write("StateRequestPacketContent", content))

    def take_group_state_update(self, _pipe: Pipe, value: dict[str, Any]) -> None:
        state = value["group_state"]
        if self.group_state is not None and state["group_state_number"] < self.group_state["group_state_number"]:
            return
        self.group_state = state
        self.host_line = value["host_line"]
        self.group_name = value["group_name"]
        if value["own_line"]:
            named = value["own_line"][0]
            self.own_line, self.own_name = named["line"], named["name"]
            self.tell("group_state_taken", group_state_number=state["group_state_number"], named=True)
        else:
            self.own_line = None
            self.tell("group_state_taken", group_state_number=state["group_state_number"], named=False)
        self.take_certificate(value["group_state_certificate"])

    # As a new device (Sections 8.1 to 8.4 and 9.9).

    def accept_code(self, code: bytes, proposed_name: bytes) -> None:
        type_name, value = self.wire.read_any(code)
        self.code = {"type": type_name, "kind": value["header"]["kind"], **value}
        self.proposed_name = proposed_name
        if "group" in value:
            self.group = value["group"]
        session = self.new_session()
        secret = value["code_secret"]
        announcement = {
            "header": {},
            "device_key": self.public_key,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "code_number": self.wire.ref(CODE_NUMBER, secret),
            "binder": self.wire.binder(secret, self.public_key, session.public_key, session.boot_count),
            "device_signature": b"",
        }
        data = self.signed_message(
            "NewDeviceAnnouncement", announcement, value.get("group", {}), code_kind=self.code["kind"]
        )
        destination = device_for(value["host"]) if "host" in value else ALL_DEVICES
        self.send(destination, data)
        self.tell("new_device_announced")

    def signed_message(self, type_name: str, value: dict[str, Any], group: dict[str, Any], **signing: Any) -> bytes:
        """A message of bootstrapping signed with its device key over `group`, with the changes a
        test asked for that type (`message_changes`): a Group changed before the signature is the
        one it signs over."""
        changes = self.message_changes.get(type_name, {})
        value = merge(value, changes.get("changes", {}))
        if "group" in changes.get("changes", {}):
            group = value["group"]
        data = self.wire.signed(type_name, value, self.private_key, group, **signing)
        if changes.get("signed_changes"):
            data = self.wire.write(type_name, merge(self.wire.read(type_name, data), changes["signed_changes"]))
        return data

    def take_bootstrap_host_announcement(self, value: dict[str, Any], from_address: bytes) -> None:
        if self.code is None or self.session is None:
            return
        secret = self.code["code_secret"]
        if value["code_number"] != self.wire.ref(CODE_NUMBER, secret):
            return
        if value["addressee"] != self.reference or value["addressee_session"] != self.session.reference:
            return
        taken = self.wire.suite.kem.decap(value["encapsulation"], self.session.private_key)
        if taken is None:
            self.tell("encapsulation_refused", device=self.wire.key_reference(value["device_key"]))
            return
        self.group = value["group"]
        peer = PeerSession(
            self.wire.key_reference(value["device_key"]),
            value["session_key"],
            value["boot_count"],
            self.wire.session_reference(value["session_key"]),
            value["device_key"],
            from_address,
        )
        self.peers[peer.device] = peer
        pipe = self.pipe_for(peer, BOOTSTRAPPING, value["group"], secret)
        pipe.taken_secret, pipe.taken_encapsulation = taken, value["encapsulation"]
        pipe.sent_secret, pipe.sent_encapsulation = self.encapsulate(peer.session_key)
        answer = {
            "header": {},
            "device": self.reference,
            "session_key": self.session.public_key,
            "boot_count": self.session.boot_count,
            "code_number": value["code_number"],
            "addressee": peer.device,
            "addressee_session": peer.reference,
            "encapsulation": pipe.sent_encapsulation,
            "device_signature": b"",
        }
        data = self.signed_message("BootstrapDeviceAnnouncement", answer, value["group"])
        self.send(device_for(peer.device, from_address), data)
        self.complete(pipe)

    def take_bootstrap(self, pipe: Pipe, value: dict[str, Any]) -> None:
        if pipe.exchange != BOOTSTRAPPING:
            return
        self.group_state = value["group_state"]
        line_index = value["host_line_proof"]["line_index"]
        self.host_line = {"line": value["host_line"], "proof": value["host_line_proof"]}
        ack = {"packet_kind": "bootstrap_ack", "proposed_display_name": self.proposed_name}
        if self.send_bootstrap_ack:
            self.seal_content(pipe, self.wire.write("BootstrapAckPacketContent", ack))
        self.tell("bootstrapped", host_line=line_index)
        # The host and the new device then exchange addressed session announcements (Section 9.9).
        pair = self.pipe_for(pipe.peer, PAIR, pipe.group)
        if pair.sent_encapsulation is None:
            self.send(device_for(pipe.peer.device, pipe.peer.address), self.addressed_announcement(pair))

    # As the host (Sections 6.7, 7.4, 8, 9.6 to 9.9, 11).

    def bind_group(self, group: dict[str, Any]) -> None:
        """The cipher suite and Group the group owner gives the host of the first group state
        outside the bus (Section 11.1)."""
        self.group = group

    def line_of(self, device: bytes) -> dict[str, Any] | None:
        if self.host is None:
            return None
        return next((line for line in self.host.lines if self.wire.key_reference(line["member_key"]) == device), None)

    def index_of(self, device: bytes) -> int | None:
        if self.host is None:
            return None
        return next(
            (
                index
                for index, line in enumerate(self.host.lines)
                if self.wire.key_reference(line["member_key"]) == device
            ),
            None,
        )

    def line_index_of(self, device: bytes) -> int:
        """The index of the line of the key reference `device` in the group state it hosts."""
        index = self.index_of(device)
        if index is None:
            raise ValueError(f"the group state it hosts has no line of {device.hex()}")
        return index

    def encoded_lines(self) -> list[bytes]:
        if self.host is None:
            return []
        return [self.wire.write("GroupStateLine", line) for line in self.host.lines]

    def proven_line(self, index: int) -> dict[str, Any]:
        if self.host is None:
            raise ValueError("the device is not the host")
        path = tree.inclusion_path(self.wire.digest, self.encoded_lines(), index)
        return {"line": self.host.lines[index], "proof": {"line_index": index, "path": path}}

    def sorted_key_references(self) -> list[bytes]:
        if self.host is None:
            return []
        return sorted(self.wire.key_reference(line["member_key"]) for line in self.host.lines)

    def absence_proof(self, device: bytes) -> dict[str, Any]:
        keys = self.sorted_key_references()
        positions = tree.absence_neighbors(keys, device) or []
        neighbors = [
            {
                "key": keys[position],
                "proof": {"line_index": position, "path": tree.inclusion_path(self.wire.digest, keys, position)},
            }
            for position in positions
        ]
        return {"neighbors": neighbors}

    def take_full_group_state(self, data: bytes) -> None:
        value = self.wire.read("FullGroupState", data)
        state = value["group_state"]
        own_index = next(
            (index for index, line in enumerate(value["lines"]) if line["member_key"] == self.public_key), None
        )
        self.group = state["group"]
        self.group_state = state
        self.group_name = value["display_names"]["group_name"]
        if own_index is None or own_index != state["host"]:
            self.host = None
            self.tell("group_state_taken", group_state_number=state["group_state_number"], named=own_index is not None)
            return
        earlier = self.host
        if earlier is not None:
            self.hosted[earlier.full["group_state"]["group_state_number"]] = earlier
        self.host = HostState(value, value["lines"])
        self.own_line = self.proven_line(own_index)
        self.own_name = value["display_names"]["member_names"][own_index]
        self.host_line = self.own_line
        self.tell("group_state_taken", group_state_number=state["group_state_number"], named=True, host=True)
        self.certify(earlier)
        for pipe in list(self.pipes.values()):
            if pipe.exchange == PAIR and pipe.ready and self.line_of(pipe.peer.device) is not None:
                if pipe.peer.device in self.new_devices:
                    if self.send_updates:
                        held = self.new_devices[pipe.peer.device].get("group_state_number", 0)
                        self.seal_content(pipe, self.group_state_update(pipe.peer.device, held))
                elif self.send_certificates:
                    self.seal_content(pipe, self.certificate_packet())

    def certify(self, earlier: HostState | None, changes: dict[str, Any] | None = None) -> None:
        """Issues a group state certificate of the group state it hosts (Section 6.7)."""
        if self.host is None or self.group_state is None:
            return
        same = earlier is not None and earlier.full["group_state"] == self.host.full["group_state"]
        self.host.host_number = (earlier.host_number + 1) if same and earlier is not None else FIRST_HOST_NUMBER
        self.host.certificate = self.make_certificate(changes or {})
        self.certificate = self.host.certificate
        self.certificate_in_session = True
        self.tell("certificate_issued", host_number=self.host.host_number)

    def make_certificate(self, changes: dict[str, Any]) -> dict[str, Any]:
        if self.host is None or self.group_state is None:
            raise ValueError("the device is not the host")
        value = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group_state["group"],
            "group_state_number": self.group_state["group_state_number"],
            "host": self.group_state["host"],
            "host_number": self.host.host_number,
            "suspended": EMPTY_LINE_SET,
            "revoked": EMPTY_LINE_SET,
            "host_signature": b"",
        }
        value = merge(value, self.with_line_sets(changes))
        data = self.wire.signed("GroupStateCertificate", value, self.private_key, value["group"])
        return self.wire.read("GroupStateCertificate", data)

    def with_line_sets(self, changes: dict[str, Any]) -> dict[str, Any]:
        """`changes` with each {"lines": [...]} written as the one encoding of that set of line
        indexes under the line count of the group state it hosts (Section 5), and each
        {"devices": [...]} as the set of the lines of those key references."""
        line_count = self.group_state["line_count"] if self.group_state else 0
        written = {}
        for name, change in changes.items():
            value = change
            if isinstance(value, dict) and set(value) == {"devices"}:
                value = {"lines": [self.line_index_of(device) for device in value["devices"]]}
            if isinstance(value, dict) and set(value) == {"lines"}:
                value = rules.line_set_of(value["lines"], line_count)
            written[name] = value
        return written

    def certificate_packet(self, certificate: dict[str, Any] | None = None) -> bytes:
        if self.host is None or self.host.certificate is None:
            raise ValueError("the host holds no group state certificate")
        content = {"packet_kind": "certificate", "group_state_certificate": certificate or self.host.certificate}
        return self.wire.write("CertificatePacketContent", content)

    def group_state_update_value(self, device: bytes, held_number: int) -> dict[str, Any]:
        if self.host is None or self.group_state is None or self.host.certificate is None:
            raise ValueError("the device is not the host")
        index = self.index_of(device)
        own_line = []
        absence = NO_NEIGHBORS
        if index is None:
            absence = self.absence_proof(device)
        else:
            own_line = [
                {"line": self.proven_line(index), "name": self.host.full["display_names"]["member_names"][index]}
            ]
        return {
            "packet_kind": "group_state_update",
            "group_state_number": held_number,
            "owner_key_updates": [],
            "group_state": self.group_state,
            "group_name": self.host.full["display_names"]["group_name"],
            "host_line": self.proven_line(self.group_state["host"]),
            "own_line": own_line,
            "own_absence": absence,
            "group_state_certificate": self.host.certificate,
        }

    def group_state_update(self, device: bytes, held_number: int) -> bytes:
        return self.wire.write("GroupStateUpdatePacketContent", self.group_state_update_value(device, held_number))

    def take_state_request(self, pipe: Pipe, value: dict[str, Any]) -> None:
        self.tell("state_request_taken", device=pipe.peer.device, group_state_number=value["group_state_number"])
        if self.is_host:
            self.seal_content(pipe, self.group_state_update(pipe.peer.device, value["group_state_number"]))

    def issue_code(self) -> bytes:
        """A bootstrapping code the host issues (Section 8.1)."""
        group = self.require_group()
        secret = self.random.take("code secret", self.wire.schema.numbers[CODE_LENGTH_NAME])
        value = {
            "header": {},
            "code_secret": secret,
            "cipher_suite": self.wire.suite_number,
            "group": group,
            "host": self.reference,
        }
        number = self.wire.ref(CODE_NUMBER, secret)
        self.issued[number] = IssuedCode(secret, number)
        return self.wire.write("BootstrappingCode", value)

    def take_new_device_announcement(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        issued = self.issued.get(value["code_number"])
        if issued is None or self.session is None or self.group is None:
            return
        binder = self.wire.binder(issued.secret, value["device_key"], value["session_key"], value["boot_count"])
        if binder != value["binder"]:
            self.tell("binder_refused")
            return
        if not self.wire.verifies(
            "NewDeviceAnnouncement", data, value["device_key"], self.group, code_kind="bootstrapping_code"
        ):
            self.tell("signature_refused")
            return
        device = self.wire.key_reference(value["device_key"])
        peer = PeerSession(
            device,
            value["session_key"],
            value["boot_count"],
            self.wire.session_reference(value["session_key"]),
            value["device_key"],
            from_address,
        )
        self.peers[device] = peer
        held_number = self.group_state["group_state_number"] if self.group_state else 0
        self.new_devices[device] = {
            "device_key": value["device_key"],
            "code_number": issued.number,
            "group_state_number": held_number,
        }
        pipe = self.pipe_for(peer, BOOTSTRAPPING, self.group, issued.secret)
        pipe.sent_secret, pipe.sent_encapsulation = self.encapsulate(peer.session_key)
        answer = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "device_key": self.public_key,
            "session_key": self.session.public_key,
            "boot_count": self.session.boot_count,
            "code_number": issued.number,
            "addressee": device,
            "addressee_session": peer.reference,
            "encapsulation": pipe.sent_encapsulation,
            "device_signature": b"",
        }
        self.send(reply_to(from_address), self.signed_message("BootstrapHostAnnouncement", answer, self.group))
        self.tell("new_device_answered", device=device)

    def take_bootstrap_device_announcement(self, data: bytes, value: dict[str, Any]) -> None:
        pipe = self.pipes.get((value["device"], BOOTSTRAPPING))
        if pipe is None or self.session is None:
            return
        if value["addressee"] != self.reference or value["addressee_session"] != self.session.reference:
            return
        if not self.wire.verifies("BootstrapDeviceAnnouncement", data, pipe.peer.member_key or b"", pipe.group):
            self.tell("signature_refused")
            return
        taken = self.wire.suite.kem.decap(value["encapsulation"], self.session.private_key)
        if taken is None:
            self.tell("encapsulation_refused", device=value["device"])
            return
        pipe.taken_secret, pipe.taken_encapsulation = taken, value["encapsulation"]
        self.complete(pipe)
        if self.send_bootstrap:
            self.seal_content(pipe, self.bootstrap_packet())

    def bootstrap_packet(self, changes: dict[str, Any] | None = None) -> bytes:
        if self.group_state is None or self.host is None:
            raise ValueError("the host holds no group state")
        host_line = self.proven_line(self.group_state["host"])
        value = {
            "packet_kind": "bootstrap",
            "group_state": self.group_state,
            "host_line": host_line["line"],
            "host_line_proof": host_line["proof"],
        }
        return self.wire.write("BootstrapPacketContent", merge(value, changes or {}))

    def take_bootstrap_ack(self, pipe: Pipe, value: dict[str, Any]) -> None:
        if pipe.exchange != BOOTSTRAPPING or self.group is None:
            return
        new_device = self.new_devices.get(pipe.peer.device)
        if new_device is None:
            return
        request = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "host": self.reference,
            "code_number": new_device["code_number"],
            "new_device_key": new_device["device_key"],
            "proposed_display_name": value["proposed_display_name"],
            "host_signature": b"",
        }
        self.admission_requests.append(self.wire.signed("AdmissionRequest", request, self.private_key, self.group))
        self.tell("admission_request_held", device=pipe.peer.device)

    def take_owner_request(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        """Opens a request of the group owner's tool, takes its messages and answers it (Sections
        11.3 and 11.4)."""
        if self.session is None or self.group is None or value["recipient"] != self.reference:
            return
        info = self.wire.write(
            "OwnerRequestInfo",
            {
                "label": OWNER_REQUEST_LABEL,
                "cipher_suite": self.wire.suite_number,
                "group": self.group,
                "recipient": self.reference,
                "recipient_session": self.session.reference,
            },
        )
        receiver = self.wire.suite.hpke.setup_base_receiver(value["enc"], self.session.private_key, info)
        aad = data[: len(data) - len(value["ciphertext"])]
        try:
            content = receiver.open(aad, value["ciphertext"])
        except Exception:
            self.tell("owner_request_not_opened")
            return
        messages = split_messages(self.wire.read("OwnerRequestContent", content)["messages"])
        authorized = False
        for message in messages:
            kind = codec.read_header(message, self.wire.schema)["kind"]
            self.tell("owner_message", kind=kind)
            self.owner_messages.append(self.wire.read_any(message))
            if kind == "full_group_state":
                self.take_full_group_state(message)
            elif kind == "owner_request_authorization":
                authorized = True
        self.host_response(receiver, value["enc"], from_address, authorized)

    def host_response(self, receiver: Any, enc: bytes, from_address: bytes, authorized: bool) -> None:
        lengths = self.wire.lengths
        variant = self.response_variant
        keyed_by = (receiver, enc)
        if variant == RESPONSE_OTHER_REQUEST and self.last_request is not None:
            keyed_by = self.last_request
        self.last_request = (receiver, enc)
        secret = keyed_by[0].export(HOST_RESPONSE_LABEL, lengths["Nr"])
        if variant == RESPONSE_NOT_EXPORTED:
            secret = bytes(lengths["Nr"])
        response_nonce = self.random.take("response nonce", lengths["Nr"])
        prk = self.wire.suite.hkdf_extract(keyed_by[1] + response_nonce, secret)
        key = self.wire.suite.expand_with_label(prk, RESPONSE_KEY, b"", lengths["Nk"])
        nonce = self.wire.suite.expand_with_label(prk, RESPONSE_NONCE, b"", lengths["Nn"])
        requests = (
            [self.wire.read("AdmissionRequest", request) for request in self.admission_requests]
            if authorized and self.is_host
            else []
        )
        if variant == ADMISSION_UNSIGNED:
            requests = [merge(request, {"host_signature": FLIP}) for request in requests]
        if authorized and not variant:
            self.admission_requests = []
        content = self.wire.write("HostResponseContent", {"admission_requests": requests})
        placeholder = bytes(len(content) + lengths["Nt"])
        unsealed = self.wire.write(
            "HostResponse",
            {
                "header": {},
                "request_ref": self.wire.ref(REQUEST_REFERENCE, enc),
                "response_nonce": response_nonce,
                "ciphertext": placeholder,
            },
        )
        aad = unsealed[: len(unsealed) - len(placeholder)]
        self.send(reply_to(from_address), aad + self.wire.suite.aead.seal(key, nonce, aad, content))
        self.tell("host_response_sent", admission_requests=len(requests))

    # Every message that comes in.

    def receive(self, from_address: bytes, data: bytes) -> None:
        try:
            type_name, value = self.wire.read_any(data)
        except FormatError as error:
            self.tell("message_discarded", detail=str(error))
            return
        if type_name == rules.PACKET_TYPE:
            self.take_packet(data)
        elif type_name in rules.ANNOUNCEMENTS:
            self.take_announcement(data, None, from_address)
        elif type_name == "AnnouncementWithLine":
            self.take_announcement(value["announcement"], value["line"], from_address)
        elif type_name == "NewDeviceAnnouncement":
            self.take_new_device_announcement(data, value, from_address)
        elif type_name == "BootstrapHostAnnouncement":
            self.take_bootstrap_host_announcement(value, from_address)
        elif type_name == "BootstrapDeviceAnnouncement":
            self.take_bootstrap_device_announcement(data, value)
        elif type_name == "OwnerRequest":
            self.take_owner_request(data, value, from_address)
        elif type_name in OWNER_MESSAGES_IN_THE_CLEAR:
            self.owner_messages.append((type_name, value))
            self.tell("message_ignored", type=type_name)
        else:
            self.tell("message_ignored", type=type_name)

    # What the test asks for beyond the honest steps.

    def announcement(
        self,
        device: bytes | None,
        changes: dict[str, Any],
        signed_changes: dict[str, Any] | None = None,
        *,
        fresh_session_key: bool = False,
    ) -> bytes:
        """A session announcement of its current session with `changes`, signed with its device key,
        and with its line around it as `with_line` says; addressed to the session of `device` it
        took (Section 7.2) when `device` is given, with a new encapsulation to it. With
        `fresh_session_key` it names a new session public key it keeps nothing of, and
        `signed_changes` are made after the signature."""
        session = self.require_session()
        group = self.require_group()
        value: dict[str, Any] = {
            "header": {},
            "epoch": self.epoch,
            "device": self.reference,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "device_signature": b"",
        }
        type_name = "SessionAnnouncement"
        if device is not None:
            pipe = self.pipe_for(self.peers[device], PAIR, group)
            pipe.sent_secret, pipe.sent_encapsulation = self.encapsulate(pipe.peer.session_key)
            addressed = {
                "addressee": device,
                "addressee_session": pipe.peer.reference,
                "encapsulation": pipe.sent_encapsulation,
            }
            value = {**value, **addressed, "device_signature": b""}
            type_name = "AddressedSessionAnnouncement"
        if fresh_session_key:
            kem = self.wire.suite.kem
            value["session_key"] = kem.key_pair(self.random.take("session key pair", kem.seed_length))[1]
        data = self.wire.signed(type_name, merge(value, changes), self.private_key, group)
        if signed_changes:
            data = self.wire.write(type_name, merge(self.wire.read(type_name, data), signed_changes))
        return self.with_line(data)

    def evidence(self, variant: str = "", signer: bytes | None = None) -> bytes:
        """Copied key evidence about its own key (Section 7.3): an announcement of its current session
        and one of another session public key under the same boot count, both in its group; with
        `variant` the evidence leaves out what the variant names, and SECOND_SIGNER signs the second
        announcement with the private device key `signer`."""
        session, group = self.require_session(), self.require_group()
        kem = self.wire.suite.kem
        _, other_session_key = kem.key_pair(self.random.take("session key pair", kem.seed_length))
        first = {
            "header": {},
            "epoch": self.epoch,
            "device": self.reference,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "device_signature": b"",
        }
        second = dict(first, session_key=other_session_key)
        if variant == TWO_BOOT_COUNTS:
            second["boot_count"] = session.boot_count + 1
        elif variant == SAME_SESSION_KEY:
            second["session_key"] = session.public_key
        second_key = signer if variant == SECOND_SIGNER and signer is not None else self.private_key
        announced = [
            self.wire.signed("SessionAnnouncement", first, self.private_key, group),
            self.wire.signed("SessionAnnouncement", second, second_key, group),
        ]
        if variant == ONE_SIGNED:
            announced[1] = merge(announced[1], FLIP)
        evidence = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "device_key": self.public_key,
            "first": {"group": group, "announcement": announced[0]},
            "second": {"group": group, "announcement": announced[1]},
        }
        return self.wire.write("CopiedKeyEvidence", evidence)

    def evidence_of(self, device_key: bytes, messages: list[bytes]) -> bytes:
        """Copied key evidence about `device_key` made of the session announcements inside the first
        two of `messages`, as the network carried them, each in the group this device holds: what
        anyone who saw them can make (Section 7.3)."""
        announced = []
        for message in messages[:2]:
            type_name, value = self.wire.read_any(message)
            announcement = value["announcement"] if type_name == "AnnouncementWithLine" else message
            announced.append({"group": self.require_group(), "announcement": announcement})
        evidence = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "device_key": device_key,
            "first": announced[0],
            "second": announced[1],
        }
        return self.wire.write("CopiedKeyEvidence", evidence)

    def certificate_to(
        self, device: bytes, changes: dict[str, Any], signed_changes: dict[str, Any] | None = None
    ) -> bytes:
        """Seals to `device` a certificate packet with a group state certificate of the group state
        it hosts with `changes`, signed with its device key, and with `signed_changes` made after
        the signature, without keeping it."""
        certificate = merge(self.make_certificate(changes), signed_changes or {})
        content = {"packet_kind": "certificate", "group_state_certificate": certificate}
        return self.seal_content(self.pipe_with(device), self.wire.write("CertificatePacketContent", content))

    def update_to(
        self,
        device: bytes,
        changes: dict[str, Any],
        certificate_changes: dict[str, Any],
        held_number: int = 0,
    ) -> bytes:
        """Seals to `device` a group state update packet with `changes`, whose group state certificate
        has `certificate_changes` and is signed with its device key."""
        value = self.group_state_update_value(device, held_number)
        value["group_state_certificate"] = self.make_certificate(certificate_changes)
        content = self.wire.write("GroupStateUpdatePacketContent", merge(value, changes))
        return self.seal_content(self.pipe_with(device), content)

    def earlier_update_to(self, device: bytes, number: int) -> bytes:
        """Seals to `device` the group state update packet of a group state it hosted before, under
        the group state certificate it issued for it."""
        current, current_state = self.host, self.group_state
        self.host = self.hosted[number]
        self.group_state = self.host.full["group_state"]
        try:
            content = self.group_state_update(device, number)
        finally:
            self.host, self.group_state = current, current_state
        return self.seal_content(self.pipe_with(device), content)

    def host_line_message(
        self,
        device: bytes,
        changes: dict[str, Any],
        absent: bytes | None = None,
        *,
        carry_updates: bool = False,
    ) -> bytes:
        """A HostLine for `device` with `changes` (Section 7.4): the group state it hosts, its line
        and the device's own line, or the proof that its key is absent. With `absent`, no own line and
        the proof that the key reference `absent` is absent in its place, whatever `device` is. With
        `carry_updates`, it carries the owner key updates the group owner's tool sent it, in order."""
        updates = [value for type_name, value in self.owner_messages if type_name == "OwnerKeyUpdate"]
        value = self.group_state_update_value(device, 0)
        own = value["own_line"][0]["line"] if value["own_line"] else None
        message = {
            "header": {},
            "owner_key_updates": updates if carry_updates else [],
            "group_state": value["group_state"],
            "host_line": value["host_line"],
            "own_line": [own] if own and absent is None else [],
            "own_absence": value["own_absence"] if absent is None else self.absence_proof(absent),
        }
        return self.wire.write("HostLine", merge(message, changes))

    def sign(self, content: bytes) -> bytes:
        """A signature with the device key over `content`, for a core that holds this key outside
        itself (api.md 5.4)."""
        return self.wire.suite.device_signature.sign(self.private_key, content)

    def certify_with(self, changes: dict[str, Any]) -> dict[str, Any]:
        """Issues the next group state certificate of the group state it hosts with `changes`, signed
        with its device key, and sends it to every group member it holds a pipe with."""
        if self.host is None:
            raise ValueError("the device is not the host")
        self.host.host_number += 1
        self.host.certificate = self.make_certificate(changes)
        self.certificate = self.host.certificate
        self.tell("certificate_issued", host_number=self.host.host_number)
        for pipe in list(self.pipes.values()):
            if pipe.exchange == PAIR and pipe.ready and self.line_of(pipe.peer.device) is not None:
                self.seal_content(pipe, self.certificate_packet())
        return self.host.certificate

    def pipe_with(self, device: bytes, exchange: str = PAIR) -> Pipe:
        pipe = self.ended_pipes.get((device, PAIR)) if exchange == ENDED else self.pipes.get((device, exchange))
        if pipe is None or not pipe.ready:
            raise ValueError(f"no {exchange} pipe with {device.hex()}")
        return pipe

    def honest_content(self, type_name: str, device: bytes) -> dict[str, Any]:
        """The content an honest device of this one's role would seal to `device`, before the
        changes of the test."""
        number = self.group_state["group_state_number"] if self.group_state else 0
        if type_name == "SetupPacketContent":
            self.transfer_number += 1
            return {
                "packet_kind": "setup",
                "group_state_number": number,
                "transfer_number": self.transfer_number,
                "max_transfer_length": LAST_PACKET,
                "application_protocol": SAMPLE_APPLICATION_PROTOCOL,
            }
        if type_name == "DataPacketContent":
            return {
                "packet_kind": "data",
                "group_state_number": number,
                "transfer_number": self.transfer_number,
                "packet_number": FIRST_PACKET_NUMBER,
                "end_of_transfer": LAST_PACKET,
                "payload": b"",
            }
        if type_name == "StateRequestPacketContent":
            return {"packet_kind": "state_request", "group_state_number": number}
        if type_name == "UpdateUnavailablePacketContent":
            return {"packet_kind": "update_unavailable"}
        if type_name == "BootstrapAckPacketContent":
            return {"packet_kind": "bootstrap_ack", "proposed_display_name": self.proposed_name}
        if type_name == "CertificatePacketContent":
            return {"packet_kind": "certificate", "group_state_certificate": self.certificate}
        if type_name == "GroupStateUpdatePacketContent":
            return self.group_state_update_value(device, number)
        if type_name == "BootstrapPacketContent":
            return self.wire.read_packet_content(self.bootstrap_packet())[1]
        if type_name == "LinePacketContent":
            return {
                "packet_kind": "line",
                "group_state_number": number,
                "named_line": {"line": self.own_line, "name": self.own_name},
            }
        raise ValueError(f"no honest content of {type_name}")

    def send_content(
        self,
        device: bytes,
        type_name: str,
        changes: dict[str, Any],
        exchange: str = PAIR,
        sequence_number: int | None = None,
        raw: bytes | None = None,
        *,
        sample: bool = False,
        variant: str = "",
    ) -> bytes:
        """Seals to the session of `device` a content of `type_name` with `changes`, or `raw`
        bytes as they are, whatever its kind and its key (Section 9.4). With `sample`, the content
        is a well-formed sample of its structure (tools/cpb_format/samples.py) in place of what an
        honest device would send: for a test of a kind that a key does not carry. `variant` names one
        of the changes to the sealing above (CLEAR, SENDER_ONLY, ...)."""
        pipe = self.pipe_with(device, exchange)
        if raw is None:
            base = (
                samples.sample(type_name, self.wire.suite_number) if sample else self.honest_content(type_name, device)
            )
            if variant == SIGNED_BY_SENDER:
                base = {**base, "group_state_certificate": self.signed_by_self(base["group_state_certificate"])}
            raw = self.wire.write(type_name, merge(base, changes))
        if variant == CLEAR:
            return raw
        if variant in {SENDER_ONLY, OTHER_GROUP, HEADER_OPEN, TAG_ONLY_KEYS}:
            return self.seal_variant(pipe, raw, variant)
        return self.seal_content(pipe, raw, sequence_number)

    def signed_by_self(self, certificate: dict[str, Any]) -> dict[str, Any]:
        """A group state certificate as `certificate`, signed with this device's own key."""
        data = self.wire.signed("GroupStateCertificate", certificate, self.private_key, certificate["group"])
        return self.wire.read("GroupStateCertificate", data)

    def seal_variant(self, pipe: Pipe, content: bytes, variant: str) -> bytes:
        """Seals a content as a variant of the keys model would: under the key it derives, or with
        the header left out of the associated data; sends it as `seal_content` does."""
        if pipe.send is None:
            raise ValueError("the pipe has no keys yet")
        number = pipe.send.next_sequence_number
        pipe.send.next_sequence_number += 1
        if variant == HEADER_OPEN:
            header = self.wire.packet_header(pipe.send.pointer, number)
            sealed = self.wire.suite.packet_aead.seal(pipe.send.key, pipe.send.iv, number, b"", content)
            packet = header + sealed
        else:
            keys = self.direction(pipe, sending=True, variant=variant)
            packet = self.wire.seal(keys.key, keys.iv, keys.pointer, number, content)
        self.send(device_for(pipe.peer.device, pipe.peer.address), packet)
        return packet
