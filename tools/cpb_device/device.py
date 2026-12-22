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
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from cpb_format import codec, rules, samples
from cpb_format.errors import FormatError

from cpb_device import short_code, tree
from cpb_device.wire import (
    CODE_NUMBER,
    DISPLAY_NAME,
    ENCAPSULATION_REFERENCE,
    GROUP_NAME,
    HOST_RESPONSE_LABEL,
    NEXT_OWNER_KEY,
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
# check (models/keys/keys.spthy): the content in the clear between the right header and a filler in
# place of the authentication tag; the right packet with another authentication tag; the packet key of
# the sender's secret alone, or of a context with another group; the header left out of the associated
# data; a group state certificate signed by the device itself.
CLEAR = "clear"
TAG_CHANGED = "tag_changed"
SENDER_ONLY = "sender_only"
OTHER_GROUP = "other_group"
HEADER_OPEN = "header_open"
SIGNED_BY_SENDER = "signed_by_sender"
# The keys that a second addressed session announcement to the same session gives, which a receiver
# that keeps the pipe it has never derives (format.md, Section 7.2).
SECOND_ANNOUNCEMENT = "second_announcement"
# The keys of a bootstrapping exchange derived without the code secret, or of a short code exchange
# without K_shared, which only the tags of its messages then bind (format.md, Sections 8.2, 8.6, 10.2).
TAG_ONLY_KEYS = "tag_only_keys"
# What a test asks of the host responses a captured host makes (format.md, Section 11.4): the key
# derived without the secret exported from the request, the keys of the request before under the
# reference of this one, the host signature of each admission request broken.
RESPONSE_NOT_EXPORTED = "response_not_exported"
RESPONSE_OTHER_REQUEST = "response_other_request"
ADMISSION_UNSIGNED = "admission_unsigned"
# The honest response with one byte beyond the last field of its HostResponseContent.
RESPONSE_TAIL = "response_tail"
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
SHORT_CODE = "short_code"
# The exchanges that carry the bootstrap packet and its acknowledgment (format.md, Section 9.4).
NEW_DEVICE_EXCHANGES = frozenset({BOOTSTRAPPING, SHORT_CODE})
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
CODE_LENGTH_NAME = "Ncode"
# Packet kinds that come only from the host (Section 9.4).
# The messages of the group owner that anyone may deliver in the clear (format.md, Sections 6.5 and 6.6).
OWNER_MESSAGES_IN_THE_CLEAR = frozenset({"GroupClosure", "OwnerKeyUpdate"})
FROM_HOST = frozenset({"certificate", "group_state_update", "update_unavailable", "evidence"})
# A group state among the others of its group: its epoch, then its number (format.md, Section 6.1).
StateOrder = tuple[int, int]


def order_of(group_state: dict[str, Any]) -> StateOrder:
    return group_state["group"]["epoch"], group_state["group_state_number"]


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
    # The session announcement by the epoch it is signed in: the same bytes each time it goes out.
    announcements: dict[int, bytes] = field(default_factory=dict)


@dataclass
class PeerSession:
    """The session of another device that this device holds (format.md, Section 7.5)."""

    device: bytes
    session_key: bytes
    boot_count: int
    reference: bytes
    member_key: bytes | None
    address: bytes = b""
    # The line of that device and the group state it is a line of (Sections 7.5 and 9.13).
    line: dict[str, Any] | None = None
    line_of_state: StateOrder | None = None
    # As the host: whether this session was sent a HostLine for an announcement of an earlier group
    # state, and whether the addressed announcement went out again after it.
    host_line_sent: bool = False
    answered_again: bool = False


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
    # The addressed session announcement of this device, as it was sent.
    sent_announcement: bytes = b""
    # What a second addressed announcement to the session of a ready pipe encapsulates.
    second_secret: bytes | None = None
    second_encapsulation: bytes | None = None
    send: Direction | None = None
    receive: Direction | None = None
    # The line packets of each group state this pipe carried, each way (Section 9.13).
    line_packets_sent: Counter[StateOrder] = field(default_factory=Counter)
    line_packets_taken: Counter[StateOrder] = field(default_factory=Counter)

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
        # The short bootstrapping code it issued as a new device, or was given as the host, and the
        # attempts under way by the other device (Section 8.6).
        self.short_code_digits = b""
        self.short_code_salt = b""
        self.host_attempts: dict[bytes, short_code.HostAttempt] = {}
        self.new_device_attempt: tuple[bytes, short_code.NewDeviceAttempt] | None = None
        # As the host: the codes it issued, the new devices it bootstraps and their admission requests.
        self.issued: dict[bytes, IssuedCode] = {}
        self.new_devices: dict[bytes, dict[str, Any]] = {}
        # What it keeps of each admission request: what the request says of the new device. The Group and
        # the signature it gives in its answer to the tool (Section 11.4).
        self.admission_requests: list[dict[str, Any]] = []
        # Answer the session announcement of every device, whatever the group state says: the
        # attacker's device deals with anyone who answers.
        self.answer_everyone = False
        # Send each group member the group state certificate when a pipe with it is ready; a test
        # turns this off to hold members without one.
        self.send_certificates = True
        # Answer a session it takes with an addressed session announcement; a test turns this off
        # to make the addressed announcement itself.
        self.answer_announcements = True
        # As the host: send new devices their group state update packet and answer state requests,
        # and send the bootstrap packet when a bootstrapping exchange is ready; a test turns these
        # off to send its own.
        self.send_updates = True
        # As the host: bring the group members to a group state it has become the host of, and one
        # that announces itself under an earlier group state to the latest, with a HostLine.
        self.send_host_lines = True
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
        # The owner key updates it took, in order of epoch (Section 13.3).
        self.owner_key_updates: list[dict[str, Any]] = []
        # The boot count of the session in which it asked the host for the names a HostLine leaves out.
        self.names_asked_in: int | None = None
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

    @property
    def state_order(self) -> StateOrder | None:
        return order_of(self.group_state) if self.group_state else None

    def group_of(self, epoch: int) -> dict[str, Any] | None:
        """The Group of `epoch` this device keeps: a group member keeps its own epoch's alone, the
        host also that of every epoch whose owner key update it holds (Section 7.1)."""
        if self.group is not None and self.group["epoch"] == epoch:
            return self.group
        if not self.is_host:
            return None
        return next((update["group"] for update in self.owner_key_updates if update["group"]["epoch"] == epoch), None)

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
        if self.epoch in session.announcements:
            return session.announcements[self.epoch]
        value = {
            "header": {},
            "epoch": self.epoch,
            "device": self.reference,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "device_signature": b"",
        }
        announcement = self.wire.signed("SessionAnnouncement", value, self.private_key, self.require_group())
        session.announcements[self.epoch] = announcement
        return announcement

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

    def announce_again(self) -> None:
        """Sends the session announcement of its session again, the same bytes, with its line in the
        group state it has just taken: the other devices then hold that line."""
        if self.session is None or self.own_line is None or self.is_host:
            return
        self.send(ALL_DEVICES, self.with_line(self.session_announcement()))
        self.tell("session_announced_again", boot_count=self.boot_count)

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
        pipe.sent_announcement = self.wire.signed("AddressedSessionAnnouncement", value, self.private_key, pipe.group)
        return pipe.sent_announcement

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

    def is_held_host(self, device: bytes) -> bool:
        """Whether `device` is the host of the group state this device holds."""
        return self.host_line is not None and self.wire.key_reference(self.host_line["line"]["member_key"]) == device

    def passes_over_line_of(self, group_state_number: int, device: bytes) -> bool:
        """Whether a group member discards an announcement whose line is of `group_state_number`: it
        takes a line of the group state it holds alone, and asks the host for a later one (Section
        7.5)."""
        if self.is_host or self.answer_everyone or self.own_line is None or self.group_state is None:
            return False
        held = self.group_state["group_state_number"]
        if group_state_number == held or self.is_held_host(device):
            return False
        self.tell("announcement_of_another_state", device=device, group_state_number=group_state_number)
        if group_state_number > held:
            self.ask_host()
        return True

    def take_announcement(
        self, data: bytes, line: dict[str, Any] | None, from_address: bytes, line_state_number: int | None = None
    ) -> None:
        type_name, value = self.wire.read_any(data)
        if type_name not in rules.ANNOUNCEMENTS or value["device"] == self.reference or self.session is None:
            return
        if line_state_number is not None and self.passes_over_line_of(line_state_number, value["device"]):
            return
        member_key = self.key_of(value["device"], line)
        if member_key is None and self.group_state is not None and not self.answer_everyone:
            self.tell("announcement_of_an_unknown_key", device=value["device"])
            return
        group = self.group_of(value["epoch"])
        if (
            member_key is not None
            and self.group is not None
            and (group is None or not self.wire.verifies(type_name, data, member_key, group))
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
        if line is not None and self.group_state is not None:
            peer.line, peer.line_of_state = line, (value["epoch"], line_state_number or 0)
        self.tell("announcement_taken", device=peer.device, boot_count=peer.boot_count)
        if not self.exchanges_with(peer, line):
            if line is not None and (peer.device, PAIR) in self.pipes:
                # A group state that no longer lets the two exchange packets ends their pipe (Section 7.2).
                self.ended_pipes[(peer.device, PAIR)] = self.pipes.pop((peer.device, PAIR))
            return
        pipe = self.pipe_for(peer, PAIR, group or self.require_group())
        self.bring_forward(pipe, value["epoch"], line_state_number)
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
        self.offer_line(pipe)

    def bring_forward(self, pipe: Pipe, epoch: int, line_state_number: int | None) -> None:
        """As the host that has issued its certificate: brings a group member that announces itself
        with its line in an earlier group state, or in an earlier epoch, to the latest one with a
        HostLine, once for each of its sessions, before it answers. When the member then announces the
        same session with its line in the latest group state, sends it the same addressed announcement
        again: it may have discarded the first one, not knowing yet that this device is the host."""
        peer = pipe.peer
        if (
            self.host is None
            or self.host.certificate is None
            or self.group_state is None
            or not self.send_host_lines
            or self.keeps_from(peer.device)
        ):
            return
        held = self.group_state["group_state_number"]
        behind = epoch < self.epoch or (line_state_number is not None and line_state_number < held)
        if behind and not peer.host_line_sent:
            self.send_host_line(peer.device, peer.address, epoch)
            peer.host_line_sent = True
        elif not behind and peer.host_line_sent and not peer.answered_again and pipe.sent_announcement:
            self.send(device_for(peer.device, peer.address), pipe.sent_announcement)
            peer.answered_again = True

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
        if variant == SECOND_ANNOUNCEMENT:
            own["encapsulation"] = self.wire.ref(ENCAPSULATION_REFERENCE, pipe.second_encapsulation or b"")
            own["secret"] = pipe.second_secret or b""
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
        if self.is_host:
            if self.send_certificates and self.line_of(pipe.peer.device) is not None:
                self.send_certificate(pipe)
            return
        self.offer_line(pipe)
        self.ask_for_names()

    def send_certificate(self, pipe: Pipe) -> None:
        """The certificate packet, or for a session of an epoch it holds no owner key updates from,
        the update unavailable packet (Sections 9.6 and 9.8)."""
        if self.host is None or self.host.certificate is None:
            return
        if self.updates_from(pipe.group["epoch"]) is None:
            self.seal_content(pipe, self.update_unavailable())
        else:
            self.seal_content(pipe, self.certificate_packet())

    def update_unavailable(self) -> bytes:
        return self.wire.write("UpdateUnavailablePacketContent", {"packet_kind": "update_unavailable"})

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

    def may_send_line(self, pipe: Pipe) -> bool:
        """Whether this group member sends its line packet over `pipe`: to a device other than the
        host, once it holds the group state certificate of its group state taken in its session, only
        when it holds the line of that device in the same group state, so that a device the group
        state no longer names gets no name of it, and at most MOST_LINE_PACKETS times in one group
        state (Section 9.13). The captured host sends none: a test that needs its name sends one."""
        return (
            pipe.ready
            and not self.is_host
            and self.own_line is not None
            and self.own_name is not None
            and self.certificate_in_session
            and not self.is_held_host(pipe.peer.device)
            and pipe.peer.line_of_state == self.state_order
            and self.exchanges_with(pipe.peer, pipe.peer.line)
            and pipe.line_packets_sent[self.state_order] < MOST_LINE_PACKETS
        )

    def offer_line(self, pipe: Pipe) -> None:
        """Sends the first line packet of the group state it holds over `pipe`, once it may."""
        if self.state_order is not None and not pipe.line_packets_sent[self.state_order]:
            self.send_line_packet(pipe)

    def send_line_packet(self, pipe: Pipe) -> None:
        if self.group_state is None or self.state_order is None or not self.may_send_line(pipe):
            return
        content = {
            "packet_kind": "line",
            "group_state_number": self.group_state["group_state_number"],
            "named_line": {"line": self.own_line, "name": self.own_name},
        }
        pipe.line_packets_sent[self.state_order] += 1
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

    def take_line_packet(self, pipe: Pipe, value: dict[str, Any]) -> None:
        state = self.state_order
        if state is None or self.group_state is None:
            return
        if value["group_state_number"] != self.group_state["group_state_number"]:
            self.tell("line_packet_of_another_state", device=pipe.peer.device)
            return
        pipe.peer.line, pipe.peer.line_of_state = value["named_line"]["line"], state
        pipe.line_packets_taken[state] += 1
        first_after_its_own = pipe.line_packets_taken[state] == 1 and pipe.line_packets_sent[state] == 1
        if first_after_its_own or not pipe.line_packets_sent[state]:
            self.send_line_packet(pipe)

    # Owner key updates and group states (Sections 6.2, 6.4, 6.5 and 7.4).

    def next_group(self, group: dict[str, Any], update: dict[str, Any]) -> dict[str, Any] | None:
        """The Group an owner key update moves `group` to, or None if it is not a link from it
        (Section 6.5)."""
        new_owner_key = update["new_owner_key"]
        named = self.wire.ref(NEXT_OWNER_KEY, self.wire.write("NextOwnerKey", new_owner_key))
        data = self.wire.write("OwnerKeyUpdate", update)
        if (
            update["group"] != group
            or named != group["next_owner_key_hash"]
            or not self.wire.verifies("OwnerKeyUpdate", data, new_owner_key["owner_key"], group, by_owner=True)
        ):
            return None
        return {
            "owner_key": new_owner_key["owner_key"],
            "epoch": group["epoch"] + 1,
            "next_owner_key_hash": update["next_owner_key_hash"],
        }

    def group_reached(self, updates: list[dict[str, Any]]) -> dict[str, Any] | None:
        """The Group the links `updates` lead to from the one this device holds, or None at the first
        that is no link (Section 7.4, check 1)."""
        group: dict[str, Any] | None = self.group
        for update in updates:
            if group is None:
                return None
            group = self.next_group(group, update)
        return group

    def approved(self, group_state: dict[str, Any], group: dict[str, Any]) -> bool:
        """Whether the group owner signed `group_state` in `group`."""
        data = self.wire.write("GroupState", group_state)
        return group_state["group"] == group and self.wire.verifies(
            "GroupState", data, group["owner_key"], group, by_owner=True
        )

    def leads_to_root(self, proven_line: dict[str, Any], group_state: dict[str, Any]) -> bool:
        proof = proven_line["proof"]
        leaf = self.wire.write("GroupStateLine", proven_line["line"])
        root = tree.root_from_path(
            self.wire.digest, leaf, proof["line_index"], group_state["line_count"], proof["path"]
        )
        return root == group_state["root"]

    def updates_from(self, epoch: int) -> list[dict[str, Any]] | None:
        """The owner key updates from `epoch` to the epoch of the group state it holds, or None if it
        no longer holds, or never held, one of them (Sections 9.7 and 9.8)."""
        last = self.group_state["group"]["epoch"] if self.group_state else self.epoch
        updates = [update for update in self.owner_key_updates if epoch <= update["group"]["epoch"] < last]
        return updates if len(updates) == last - epoch else None

    def hold_group_state(
        self,
        updates: list[dict[str, Any]],
        group: dict[str, Any],
        group_state: dict[str, Any],
        host_line: dict[str, Any],
        own_line: dict[str, Any] | None,
    ) -> None:
        """Moves into the epoch of `group` and holds `group_state` with the lines given; its names
        and its certificate are those of the group state before, and go."""
        self.owner_key_updates.extend(updates)
        self.group = group
        self.group_state = group_state
        self.host_line = host_line
        self.own_line = own_line
        self.own_name = None
        self.group_name = None
        self.certificate = None
        self.certificate_in_session = False
        self.tell(
            "group_state_taken",
            group_state_number=group_state["group_state_number"],
            epoch=group["epoch"],
            named=own_line is not None,
        )

    def take_host_line(self, value: dict[str, Any]) -> None:
        """Takes a later group state from a HostLine, whoever brings it (Section 7.4). One that names
        this device as host it leaves to the group owner's tool."""
        state = value["group_state"]
        group = self.group_reached(value["owner_key_updates"])
        own_line = value["own_line"][0] if value["own_line"] else None
        lines = [value["host_line"], *value["own_line"]]
        if (
            group is None
            or self.state_order is None
            or not self.approved(state, group)
            or value["host_line"]["proof"]["line_index"] != state["host"]
            or not all(self.leads_to_root(line, state) for line in lines)
            or (own_line is not None and own_line["line"]["member_key"] != self.public_key)
            or value["host_line"]["line"]["member_key"] == self.public_key
            or (own_line is None and self.own_line is None)
        ):
            self.tell("host_line_refused")
            return
        if order_of(state) <= self.state_order:
            self.tell("host_line_passed_over")
            return
        self.host = None
        moved = group["epoch"] > self.epoch
        self.hold_group_state(value["owner_key_updates"], group, state, value["host_line"], own_line)
        if own_line is None:
            return
        self.show_group_state(new_epoch=moved)
        self.ask_for_names()

    def show_group_state(self, *, new_epoch: bool) -> None:
        """What a group member does once it holds a later group state that names it: in a new epoch
        it begins a new session, in the same epoch it announces its session again (Section 7.1)."""
        if new_epoch:
            self.start_session()
        else:
            self.announce_again()

    # As a group member (Sections 9.6, 9.7 and 9.11).

    def take_certificate_packet(self, pipe: Pipe, value: dict[str, Any]) -> None:
        certificate = value["group_state_certificate"]
        if self.group_state is None:
            return
        named = (certificate["group"]["epoch"], certificate["group_state_number"])
        if named == self.state_order:
            self.take_certificate(certificate)
        elif self.state_order is not None and named > self.state_order:
            self.state_request(pipe)

    def take_certificate(self, certificate: dict[str, Any]) -> None:
        self.certificate = certificate
        self.certificate_in_session = True
        self.tell(
            "certificate_taken",
            host_number=certificate["host_number"],
            revoked=rules.line_set_members(certificate["revoked"]),
        )
        for pipe in self.pipes.values():
            self.offer_line(pipe)

    def host_pipe(self) -> Pipe | None:
        """Its pipe with the host of the group state it holds, once it is ready."""
        if self.host_line is None:
            return None
        host = self.wire.key_reference(self.host_line["line"]["member_key"])
        pipe = self.pipes.get((host, PAIR))
        return pipe if pipe is not None and pipe.ready else None

    def ask_host(self) -> None:
        pipe = self.host_pipe()
        if pipe is not None:
            self.state_request(pipe)

    def ask_for_names(self) -> None:
        """Asks the host once in a session for the display names that a HostLine leaves out (Section
        9.11)."""
        if self.is_host or self.own_line is None or self.own_name is not None:
            return
        if self.names_asked_in != self.boot_count and self.host_pipe() is not None:
            self.names_asked_in = self.boot_count
            self.ask_host()

    def state_request(self, pipe: Pipe) -> None:
        number = self.group_state["group_state_number"] if self.group_state else 0
        content = {"packet_kind": "state_request", "group_state_number": number}
        self.seal_content(pipe, self.wire.write("StateRequestPacketContent", content))

    def take_group_state_update(self, _pipe: Pipe, value: dict[str, Any]) -> None:
        state = value["group_state"]
        if self.state_order is not None and order_of(state) < self.state_order:
            return
        group = self.group_reached(value["owner_key_updates"])
        if group is None or not self.approved(state, group):
            self.tell("group_state_update_refused")
            return
        named = value["own_line"][0] if value["own_line"] else None
        later = self.state_order is None or order_of(state) > self.state_order
        moved = group["epoch"] > self.epoch
        if named is None and self.own_line is None:
            # A new device that no group state named yet waits for one that names it (Section 9.7).
            self.tell("group_state_update_passed_over")
            return
        if later:
            own_line = named["line"] if named else None
            self.hold_group_state(value["owner_key_updates"], group, state, value["host_line"], own_line)
        if named:
            self.group_name, self.own_name = value["group_name"], named["name"]
        if later and named:
            self.show_group_state(new_epoch=moved)
        if not moved:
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

    def peer_of(self, value: dict[str, Any], from_address: bytes) -> PeerSession:
        """Holds the session of the device whose public key an announcement of bootstrapping carries."""
        peer = PeerSession(
            self.wire.key_reference(value["device_key"]),
            value["session_key"],
            value["boot_count"],
            self.wire.session_reference(value["session_key"]),
            value["device_key"],
            from_address,
        )
        self.peers[peer.device] = peer
        return peer

    def is_for_this_session(self, value: dict[str, Any]) -> bool:
        return (
            self.session is not None
            and value["addressee"] == self.reference
            and value["addressee_session"] == self.session.reference
        )

    def decapsulated(self, value: dict[str, Any], device: bytes) -> bytes | None:
        taken = self.wire.suite.kem.decap(value["encapsulation"], self.require_session().private_key)
        if taken is None:
            self.tell("encapsulation_refused", device=device)
        return taken

    def take_bootstrap_host_announcement(self, value: dict[str, Any], from_address: bytes) -> None:
        if self.code is None or self.session is None:
            return
        secret = self.code["code_secret"]
        if value["code_number"] != self.wire.ref(CODE_NUMBER, secret):
            return
        if not self.is_for_this_session(value):
            return
        taken = self.decapsulated(value, self.wire.key_reference(value["device_key"]))
        if taken is None:
            return
        self.group = value["group"]
        peer = self.peer_of(value, from_address)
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

    # The short bootstrapping code, as the new device (Section 8.6).

    def announce_short_code(self, digits: bytes, proposed_name: bytes) -> None:
        """Issues the short code `digits` with a new salt and announces its session under it."""
        self.proposed_name = proposed_name
        self.short_code_digits, self.short_code_salt = digits, short_code.new_salt(self.wire, self.random)
        session = self.new_session()
        announcement = {
            "header": {},
            "device_key": self.public_key,
            "session_key": session.public_key,
            "boot_count": session.boot_count,
            "pbkdf_salt": self.short_code_salt,
            "pbkdf_iterations": short_code.iterations_of(self.wire),
            "device_signature": b"",
        }
        kind = rules.MESSAGE_KINDS["ShortCodeAnnouncement"]
        self.send(ALL_DEVICES, self.signed_message("ShortCodeAnnouncement", announcement, {}, code_kind=kind))
        self.tell("short_code_announced")

    def take_short_code_host_announcement(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        if not self.short_code_digits or self.session is None or not self.is_for_this_session(value):
            return
        if not self.wire.verifies("ShortCodeHostAnnouncement", data, value["device_key"], value["group"]):
            self.tell("signature_refused")
            return
        peer = self.peer_of(value, from_address)
        taken = self.decapsulated(value, peer.device)
        if taken is None:
            return
        self.group = value["group"]
        attempt = short_code.NewDeviceAttempt(
            self.wire, self.short_code_salt, value["group"], peer.device, self.reference
        )
        iterations = short_code.iterations_of(self.wire)
        share_v, confirm_v = attempt.answer(self.short_code_digits, iterations, value["share_p"], self.random)
        self.new_device_attempt = (peer.device, attempt)
        pipe = self.pipe_for(peer, SHORT_CODE, value["group"], attempt.shared)
        pipe.taken_secret, pipe.taken_encapsulation = taken, value["encapsulation"]
        pipe.sent_secret, pipe.sent_encapsulation = self.encapsulate(peer.session_key)
        answer = {
            "header": {},
            "device": self.reference,
            "session_key": self.session.public_key,
            "boot_count": self.session.boot_count,
            "addressee": peer.device,
            "addressee_session": peer.reference,
            "encapsulation": pipe.sent_encapsulation,
            "share_v": share_v,
            "confirm_v": confirm_v,
            "device_signature": b"",
        }
        message = self.signed_message("ShortCodeDeviceAnnouncement", answer, value["group"])
        self.send(device_for(peer.device, from_address), message)

    def take_short_code_confirmation(self, value: dict[str, Any]) -> None:
        """The keys of the exchange serve only once confirmP has verified; with SESPAKE the new device
        then sends its own confirmation."""
        if self.new_device_attempt is None or not self.is_for_this_session(value):
            return
        host, attempt = self.new_device_attempt
        if value["confirm_p"] != attempt.expected:
            self.tell("confirmation_refused")
            return
        pipe = self.pipes[host, SHORT_CODE]
        confirm_b = attempt.device_confirmation()
        if confirm_b is not None:
            answer = {
                "header": {},
                "addressee": host,
                "addressee_session": pipe.peer.reference,
                "confirm_b": confirm_b,
                "device_signature": b"",
            }
            message = self.signed_message("ShortCodeDeviceConfirmation", answer, pipe.group)
            self.send(device_for(host, pipe.peer.address), message)
        self.complete(pipe)

    def take_bootstrap(self, pipe: Pipe, value: dict[str, Any]) -> None:
        if pipe.exchange not in NEW_DEVICE_EXCHANGES:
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

    def proven_line(self, index: int) -> dict[str, Any]:
        if self.host is None:
            raise ValueError("the device is not the host")
        return self.proven_among(self.host.lines, index)

    def proven_among(self, lines: list[dict[str, Any]], index: int) -> dict[str, Any]:
        encoded = [self.wire.write("GroupStateLine", line) for line in lines]
        path = tree.inclusion_path(self.wire.digest, encoded, index)
        return {"line": lines[index], "proof": {"line_index": index, "path": path}}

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

    def full_group_state_holds(self, value: dict[str, Any]) -> bool:
        """Whether a FullGroupState is what the group owner signed in the epoch this device holds: the
        signature, the two roots over the lines and the hash of each name (Sections 6.1 to 6.4 and
        6.8)."""
        state, lines, names = value["group_state"], value["lines"], value["display_names"]
        encoded = [self.wire.write("GroupStateLine", line) for line in lines]
        keys = sorted({self.wire.key_reference(line["member_key"]) for line in lines})
        return (
            self.group is not None
            and self.approved(state, self.group)
            and len(keys) == len(lines) == len(names["member_names"]) == state["line_count"]
            and tree.root(self.wire.digest, encoded) == state["root"]
            and tree.root(self.wire.digest, keys) == state["key_root"]
            and self.name_hash(GROUP_NAME, names["group_name"]) == state["group_name_hash"]
            and all(
                self.name_hash(DISPLAY_NAME, name) == line["display_name_hash"]
                for line, name in zip(lines, names["member_names"], strict=True)
            )
        )

    def name_hash(self, label: bytes, salted_name: dict[str, Any]) -> bytes:
        return self.wire.ref(label, self.wire.write("SaltedName", salted_name))

    def take_owner_key_update(self, update: dict[str, Any]) -> bool:
        """Takes the next owner key update of an owner request (Section 11); gives whether it did."""
        group = self.group_reached([update])
        if group is None:
            self.tell("owner_message_refused", type="OwnerKeyUpdate")
            return False
        self.owner_key_updates.append(update)
        self.group = group
        self.tell("owner_key_update_taken", epoch=group["epoch"])
        return True

    def take_full_group_state(self, value: dict[str, Any]) -> bool:
        """Takes a later full group state of an owner request (Sections 6.4 and 11), as the host it
        names, as a former host or as a removed one; gives whether it did."""
        state, lines = value["group_state"], value["lines"]
        if not self.full_group_state_holds(value):
            self.tell("owner_message_refused", type="FullGroupState")
            return False
        if self.group_state is not None and order_of(state) <= order_of(self.group_state):
            self.tell("owner_message_passed_over", type="FullGroupState")
            return False
        own_index = next((index for index, line in enumerate(lines) if line["member_key"] == self.public_key), None)
        own_line = None if own_index is None else self.proven_among(lines, own_index)
        host_line = self.proven_among(lines, state["host"])
        self.hold_group_state([], self.require_group(), state, host_line, own_line)
        names = value["display_names"]
        self.group_name = names["group_name"]
        self.own_name = None if own_index is None else names["member_names"][own_index]
        if own_index != state["host"]:
            self.host = None
            return True
        former = self.host
        if former is not None:
            self.hosted[former.full["group_state"]["group_state_number"]] = former
        self.host = HostState(value, lines)
        self.certify()
        if former is None and self.send_host_lines:
            for line in lines:
                device = self.wire.key_reference(line["member_key"])
                if device != self.reference and not self.keeps_from(device):
                    self.send_host_line(device, b"", self.epoch)
        self.send_to_pipes()
        return True

    def send_to_pipes(self) -> None:
        """What the host of a new group state sends over the pipes of its session: a new device it
        bootstraps takes its first group state from a group state update packet, a group member asks
        for it after the certificate packet (Sections 9.6, 9.7 and 9.9). The pipes of an earlier epoch
        end with the session, and that of a device the group state does not name ends at once."""
        for key, pipe in list(self.pipes.items()):
            if pipe.exchange == PAIR and self.line_of(pipe.peer.device) is None and key[0] not in self.new_devices:
                self.ended_pipes[key] = self.pipes.pop(key)
        for pipe in list(self.pipes.values()):
            device = pipe.peer.device
            if pipe.exchange != PAIR or not pipe.ready or pipe.group != self.group or self.line_of(device) is None:
                continue
            if device not in self.new_devices:
                if self.send_certificates:
                    self.send_certificate(pipe)
            elif self.send_updates:
                held = self.new_devices.pop(device).get("group_state_number", 0)
                self.seal_content(pipe, self.group_state_update(device, held))

    def keeps_from(self, device: bytes) -> bool:
        """Whether the host sends `device` nothing: its latest group state does not name it, or its
        certificate revokes its key (Section 6.7)."""
        index = self.index_of(device)
        certificate = self.host.certificate if self.host else None
        return index is None or (certificate is not None and line_set_holds(certificate["revoked"], index))

    def certify(self) -> None:
        """Issues the first group state certificate of the group state it hosts (Section 6.7)."""
        if self.host is None:
            return
        self.host.host_number = FIRST_HOST_NUMBER
        self.host.certificate = self.make_certificate({})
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

    def epoch_of(self, device: bytes) -> int:
        """The epoch of the session of `device` it exchanges packets with, or its own."""
        pipe = self.pipes.get((device, PAIR))
        return pipe.group["epoch"] if pipe is not None else self.epoch

    def line_held_by(self, device: bytes) -> int:
        index = self.index_of(device)
        if index is None:
            raise ValueError(f"no line of {device.hex()}")
        return index

    def own_named_line(self, index: int) -> dict[str, Any]:
        """The line `index` of the group state it hosts with its proof and its display name."""
        if self.host is None:
            raise ValueError("the device is not the host")
        return {"line": self.proven_line(index), "name": self.host.full["display_names"]["member_names"][index]}

    def group_state_update_value(self, device: bytes, held_number: int) -> dict[str, Any]:
        if self.host is None or self.group_state is None or self.host.certificate is None:
            raise ValueError("the device is not the host")
        index = self.index_of(device)
        own_line = []
        absence = NO_NEIGHBORS
        if index is None:
            absence = self.absence_proof(device)
        else:
            own_line = [self.own_named_line(index)]
        return {
            "packet_kind": "group_state_update",
            "group_state_number": held_number,
            "owner_key_updates": self.updates_from(self.epoch_of(device)) or [],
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
        if not self.is_host or not self.send_updates:
            return
        if self.updates_from(pipe.group["epoch"]) is None:
            self.seal_content(pipe, self.update_unavailable())
        else:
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
        peer = self.peer_of(value, from_address)
        self.hold_new_device(peer, issued.number)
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
            "addressee": peer.device,
            "addressee_session": peer.reference,
            "encapsulation": pipe.sent_encapsulation,
            "device_signature": b"",
        }
        self.send(reply_to(from_address), self.signed_message("BootstrapHostAnnouncement", answer, self.group))
        self.tell("new_device_answered", device=peer.device)

    def hold_new_device(self, peer: PeerSession, code_number: bytes) -> None:
        """What the host keeps of a new device it answers, for its admission request (Section 8.5)."""
        self.new_devices[peer.device] = {
            "device_key": peer.member_key,
            "code_number": code_number,
            "group_state_number": self.group_state["group_state_number"] if self.group_state else 0,
        }

    # The short bootstrapping code, as the host (Section 8.6).

    def enter_short_code(self, digits: bytes) -> None:
        self.short_code_digits = digits

    def take_short_code_announcement(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        if not self.short_code_digits or self.session is None or self.group is None:
            return
        kind = value["header"]["kind"]
        if not self.wire.verifies("ShortCodeAnnouncement", data, value["device_key"], {}, code_kind=kind):
            self.tell("signature_refused")
            return
        peer = self.peer_of(value, from_address)
        self.hold_new_device(peer, self.wire.ref(CODE_NUMBER, value["pbkdf_salt"]))
        attempt = short_code.HostAttempt(self.wire, value["pbkdf_salt"], self.group, self.reference, peer.device)
        share_p = attempt.begin(self.short_code_digits, value["pbkdf_iterations"], self.random)
        self.host_attempts[peer.device] = attempt
        pipe = self.pipe_for(peer, SHORT_CODE, self.group)
        pipe.sent_secret, pipe.sent_encapsulation = self.encapsulate(peer.session_key)
        answer = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "device_key": self.public_key,
            "session_key": self.session.public_key,
            "boot_count": self.session.boot_count,
            "addressee": peer.device,
            "addressee_session": peer.reference,
            "encapsulation": pipe.sent_encapsulation,
            "share_p": share_p,
            "device_signature": b"",
        }
        self.send(reply_to(from_address), self.signed_message("ShortCodeHostAnnouncement", answer, self.group))
        self.tell("new_device_answered", device=peer.device)

    def take_short_code_device_announcement(self, data: bytes, value: dict[str, Any]) -> None:
        pipe = self.pipes.get((value["device"], SHORT_CODE))
        attempt = self.host_attempts.get(value["device"])
        if pipe is None or attempt is None or not self.is_for_this_session(value):
            return
        if not self.wire.verifies("ShortCodeDeviceAnnouncement", data, pipe.peer.member_key or b"", pipe.group):
            self.tell("signature_refused")
            return
        taken = self.decapsulated(value, value["device"])
        if taken is None:
            return
        confirm_p = attempt.confirm(value["share_v"], value["confirm_v"])
        if confirm_p is None:
            self.tell("confirmation_refused")
            return
        pipe.third = attempt.shared
        pipe.taken_secret, pipe.taken_encapsulation = taken, value["encapsulation"]
        confirmation = {
            "header": {},
            "addressee": pipe.peer.device,
            "addressee_session": pipe.peer.reference,
            "confirm_p": confirm_p,
        }
        self.send(
            device_for(pipe.peer.device, pipe.peer.address), self.wire.write("ShortCodeConfirmation", confirmation)
        )
        if attempt.spake2plus is not None:
            self.finish_short_code(pipe)

    def take_short_code_device_confirmation(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        """MAC_B of SESPAKE: the message names no sender, so the host knows it by its address."""
        if not self.is_for_this_session(value):
            return
        for device, attempt in self.host_attempts.items():
            pipe = self.pipes[device, SHORT_CODE]
            if pipe.peer.address != from_address or pipe.taken_secret is None:
                continue
            signed = self.wire.verifies("ShortCodeDeviceConfirmation", data, pipe.peer.member_key or b"", pipe.group)
            if signed and attempt.takes_device_confirmation(value["confirm_b"]):
                self.finish_short_code(pipe)
            else:
                self.tell("confirmation_refused")

    def finish_short_code(self, pipe: Pipe) -> None:
        self.complete(pipe)
        if self.send_bootstrap:
            self.seal_content(pipe, self.bootstrap_packet())

    def take_bootstrap_device_announcement(self, data: bytes, value: dict[str, Any]) -> None:
        pipe = self.pipes.get((value["device"], BOOTSTRAPPING))
        if pipe is None or self.session is None:
            return
        if not self.is_for_this_session(value):
            return
        if not self.wire.verifies("BootstrapDeviceAnnouncement", data, pipe.peer.member_key or b"", pipe.group):
            self.tell("signature_refused")
            return
        taken = self.decapsulated(value, value["device"])
        if taken is None:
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
        if pipe.exchange not in NEW_DEVICE_EXCHANGES or self.group is None:
            return
        new_device = self.new_devices.get(pipe.peer.device)
        if new_device is None:
            return
        self.admission_requests.append(
            {
                "code_number": new_device["code_number"],
                "new_device_key": new_device["device_key"],
                "proposed_display_name": value["proposed_display_name"],
            }
        )
        self.tell("admission_request_held", device=pipe.peer.device)

    def signed_admission_request(self, kept: dict[str, Any], group: dict[str, Any]) -> dict[str, Any]:
        """The AdmissionRequest of what it keeps of a new device, in the Group of the request it
        answers, whatever epoch the new device bootstrapped in (Sections 8.5 and 11.4)."""
        request = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": group,
            "host": self.reference,
            **kept,
            "host_signature": b"",
        }
        return self.wire.read("AdmissionRequest", self.signed_message("AdmissionRequest", request, group))

    def take_owner_request(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        """Opens a request of the group owner's tool, takes its messages and answers it (Sections
        11.3 and 11.4)."""
        if self.session is None or self.group is None or value["recipient"] != self.reference:
            return
        opened_in = self.group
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
        taken_state = False
        for message in messages:
            type_name, content_value = self.wire.read_any(message)
            self.tell("owner_message", kind=codec.read_header(message, self.wire.schema)["kind"])
            self.owner_messages.append((type_name, content_value))
            if type_name == "OwnerKeyUpdate":
                self.take_owner_key_update(content_value)
            elif type_name == "FullGroupState":
                taken_state = self.take_full_group_state(content_value) or taken_state
            elif type_name == "OwnerRequestAuthorization":
                authorized = self.authorizes(message, content_value, value, opened_in)
        held = self.admission_requests if authorized and self.is_host else []
        requests = [self.signed_admission_request(kept, opened_in) for kept in held]
        if authorized and not self.response_variant and "AdmissionRequest" not in self.message_changes:
            self.admission_requests = []
        self.host_response(receiver, value["enc"], from_address, requests)
        # It answers in the session the request was sealed to, and only then begins the new one
        # (Section 11.3).
        if self.group != opened_in:
            self.start_session()
        elif taken_state:
            self.announce_again()

    def authorizes(self, data: bytes, value: dict[str, Any], request: dict[str, Any], group: dict[str, Any]) -> bool:
        """Whether an OwnerRequestAuthorization is of this request and signed in `group`, the epoch the
        request was opened in (Section 11.3)."""
        holds = (
            value["recipient"] == request["recipient"]
            and value["recipient_session"] == request["recipient_session"]
            and value["request_ref"] == self.wire.ref(REQUEST_REFERENCE, request["enc"])
            and self.wire.verifies("OwnerRequestAuthorization", data, group["owner_key"], group, by_owner=True)
        )
        if not holds:
            self.tell("owner_message_refused", type="OwnerRequestAuthorization")
        return holds

    def host_response(self, receiver: Any, enc: bytes, from_address: bytes, requests: list[dict[str, Any]]) -> None:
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
        if variant == ADMISSION_UNSIGNED:
            requests = [merge(request, {"host_signature": FLIP}) for request in requests]
        content = self.wire.write("HostResponseContent", {"admission_requests": requests})
        if variant == RESPONSE_TAIL:
            content += bytes(1)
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
            self.take_announcement(value["announcement"], value["line"], from_address, value["group_state_number"])
        elif type_name == "HostLine":
            self.take_host_line(value)
        elif type_name == "NewDeviceAnnouncement":
            self.take_new_device_announcement(data, value, from_address)
        elif type_name == "BootstrapHostAnnouncement":
            self.take_bootstrap_host_announcement(value, from_address)
        elif type_name == "BootstrapDeviceAnnouncement":
            self.take_bootstrap_device_announcement(data, value)
        elif type_name == "ShortCodeAnnouncement":
            self.take_short_code_announcement(data, value, from_address)
        elif type_name == "ShortCodeHostAnnouncement":
            self.take_short_code_host_announcement(data, value, from_address)
        elif type_name == "ShortCodeDeviceAnnouncement":
            self.take_short_code_device_announcement(data, value)
        elif type_name == "ShortCodeConfirmation":
            self.take_short_code_confirmation(value)
        elif type_name == "ShortCodeDeviceConfirmation":
            self.take_short_code_device_confirmation(data, value, from_address)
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
        took (Section 7.2) when `device` is given, with a new encapsulation to it; if their pipe has
        its keys, it keeps them, and seals under those of this second encapsulation only what the test
        asks for with SECOND_ANNOUNCEMENT. With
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
            secret, encapsulation = self.encapsulate(pipe.peer.session_key)
            if pipe.ready:
                pipe.second_secret, pipe.second_encapsulation = secret, encapsulation
            else:
                pipe.sent_secret, pipe.sent_encapsulation = secret, encapsulation
            addressed = {
                "addressee": device,
                "addressee_session": pipe.peer.reference,
                "encapsulation": encapsulation,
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

    def evidence_packet_to(self, device: bytes, evidence: bytes) -> bytes:
        """Seals to `device` an evidence packet with the CopiedKeyEvidence `evidence` (Section 9.14)."""
        content = {"packet_kind": "evidence", "evidence": self.wire.read("CopiedKeyEvidence", evidence)}
        return self.seal_content(self.pipe_with(device), self.wire.write("EvidencePacketContent", content))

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
        *,
        absent: bytes | None = None,
        own_line_of: bytes | None = None,
    ) -> bytes:
        """Seals to `device` a group state update packet with `changes`, whose group state certificate
        has `certificate_changes` and is signed with its device key. With `absent`, no own line and
        the proof that the key reference `absent` is absent in its place; with `own_line_of`, the
        line and the name of that device, with a right proof, in place of the receiver's."""
        value = self.group_state_update_value(device, held_number)
        if absent is not None:
            value |= {"own_line": [], "own_absence": self.absence_proof(absent)}
        if own_line_of is not None:
            value["own_line"] = [self.own_named_line(self.line_held_by(own_line_of))]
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

    def key_not_in_group(self, announcement: bytes) -> bytes:
        """The KeyNotInGroup a host answers `announcement` with whose device it does not know (Section
        7.6): it has no signature, so anyone can make it."""
        _, value = self.wire.read_any(announcement)
        message = {
            "header": {},
            "device": value["device"],
            "session": self.wire.session_reference(value["session_key"]),
        }
        return self.wire.write("KeyNotInGroup", message)

    def host_line_message(
        self,
        device: bytes,
        changes: dict[str, Any],
        absent: bytes | None = None,
        *,
        carry_updates: bool = False,
        own_line_of: bytes | None = None,
    ) -> bytes:
        """A HostLine for `device` with `changes` (Section 7.4): the group state it hosts, its line
        and the device's own line, or the proof that its key is absent. With `absent`, no own line and
        the proof that the key reference `absent` is absent in its place, whatever `device` is. With
        `carry_updates`, it carries every owner key update it holds, in order. With `own_line_of`, the
        line of that device, with a right proof, stands in place of the receiver's."""
        value = self.group_state_update_value(device, 0)
        own = value["own_line"][0]["line"] if value["own_line"] else None
        if own_line_of is not None:
            own = self.proven_line(self.line_held_by(own_line_of))
        message = {
            "header": {},
            "owner_key_updates": self.owner_key_updates if carry_updates else [],
            "group_state": value["group_state"],
            "host_line": value["host_line"],
            "own_line": [own] if own and absent is None else [],
            "own_absence": value["own_absence"] if absent is None else self.absence_proof(absent),
        }
        return self.wire.write("HostLine", merge(message, changes))

    def host_line_of(self, full_group_state: bytes, device: bytes) -> bytes:
        """The HostLine for `device` of any full group state that names it (Section 7.4), whoever is
        its host: anyone who holds the lines can make it, since only the group owner signs in it."""
        value = self.wire.read("FullGroupState", full_group_state)
        state, lines = value["group_state"], value["lines"]
        keys = [self.wire.key_reference(line["member_key"]) for line in lines]
        message = {
            "header": {},
            "owner_key_updates": [],
            "group_state": state,
            "host_line": self.proven_among(lines, state["host"]),
            "own_line": [self.proven_among(lines, keys.index(device))],
            "own_absence": NO_NEIGHBORS,
        }
        return self.wire.write("HostLine", message)

    def pass_epoch(self, update: bytes) -> None:
        """Takes an owner key update on its own, whoever delivers it: it moves to the next epoch with
        the group state it holds and begins a new session there (Section 6.5)."""
        if self.take_owner_key_update(self.wire.read("OwnerKeyUpdate", update)):
            self.start_session()

    def send_host_line(self, device: bytes, address: bytes, epoch: int) -> None:
        """Brings the group member `device`, of `epoch`, to the group state it hosts, if it holds the
        owner key updates from there on (Section 7.4)."""
        updates = self.updates_from(epoch)
        if updates is None:
            return
        self.send(device_for(device, address), self.host_line_message(device, {"owner_key_updates": updates}))
        self.tell("host_line_sent", device=device)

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
        lender: Device | None = None,
    ) -> bytes:
        """Seals to the session of `device` a content of `type_name` with `changes`, or `raw`
        bytes as they are, whatever its kind and its key (Section 9.4). With `sample`, the content
        is a well-formed sample of its structure (tools/cpb_format/samples.py) in place of what an
        honest device would send: for a test of a kind that a key does not carry. With `lender`, the
        content is what that device would send `device`, passed on by this one. `variant` names one of
        the changes to the sealing above (CLEAR, SENDER_ONLY, ...)."""
        pipe = self.pipe_with(device, exchange)
        if raw is None:
            base = (
                samples.sample(type_name, self.wire.suite_number)
                if sample
                else (lender or self).honest_content(type_name, device)
            )
            if variant == SIGNED_BY_SENDER:
                base = {**base, "group_state_certificate": self.signed_by_self(base["group_state_certificate"])}
            raw = self.wire.write(type_name, merge(base, changes))
        if variant in {CLEAR, TAG_CHANGED, SENDER_ONLY, OTHER_GROUP, HEADER_OPEN, TAG_ONLY_KEYS, SECOND_ANNOUNCEMENT}:
            return self.seal_variant(pipe, raw, variant)
        return self.seal_content(pipe, raw, sequence_number)

    def signed_by_self(self, certificate: dict[str, Any]) -> dict[str, Any]:
        """A group state certificate as `certificate`, signed with this device's own key."""
        data = self.wire.signed("GroupStateCertificate", certificate, self.private_key, certificate["group"])
        return self.wire.read("GroupStateCertificate", data)

    def seal_variant(self, pipe: Pipe, content: bytes, variant: str) -> bytes:
        """Seals a content as a variant of the keys model would: under the key it derives, with the
        header left out of the associated data, or in a packet only its authentication tag shows to
        be wrong; sends it as `seal_content` does."""
        if pipe.send is None:
            raise ValueError("the pipe has no keys yet")
        number = pipe.send.next_sequence_number
        pipe.send.next_sequence_number += 1
        if variant == HEADER_OPEN:
            header = self.wire.packet_header(pipe.send.pointer, number)
            sealed = self.wire.suite.packet_aead.seal(pipe.send.key, pipe.send.iv, number, b"", content)
            packet = header + sealed
        elif variant == CLEAR:
            filler = bytes(self.wire.suite.aead.tag_length)
            packet = self.wire.packet_header(pipe.send.pointer, number) + content + filler
        elif variant == TAG_CHANGED:
            sealed = self.wire.seal(pipe.send.key, pipe.send.iv, pipe.send.pointer, number, content)
            packet = merge(sealed, FLIP)
        else:
            keys = self.direction(pipe, sending=True, variant=variant)
            packet = self.wire.seal(keys.key, keys.iv, keys.pointer, number, content)
        self.send(device_for(pipe.peer.device, pipe.peer.address), packet)
        return packet
