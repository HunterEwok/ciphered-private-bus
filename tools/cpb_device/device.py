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

from cpb_crypto.signatures import key_pair_of, signature_of
from cpb_format import rules, samples
from cpb_format.errors import FormatError

from cpb_device import short_code, tree
from cpb_device.wire import (
    CERTIFICATE,
    CODE_NUMBER,
    DISPLAY_NAME,
    ENCAPSULATION_REFERENCE,
    GROUP_NAME,
    RECOVERY_KEY,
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
# The occasions on which a device sends an answer it keeps again (format.md, Section 7.2).
STATE_TAKEN = "state_taken"
SESSION_ANNOUNCED_AGAIN = "session_announced_again"
BOOTSTRAPPING = "bootstrapping"
SHORT_CODE = "short_code"
# The exchanges that carry the bootstrap packet and its acknowledgment (format.md, Section 9.4).
NEW_DEVICE_EXCHANGES = frozenset({BOOTSTRAPPING, SHORT_CODE})
ALL_DEVICES = {"kind": "all"}
EMPTY_LINE_SET = {"list": [], "runs": [], "bitmap": b""}
NO_NEIGHBORS = {"neighbors": []}
FIRST_TRANSFER_NUMBER = 1
FIRST_PACKET_NUMBER = 1
LAST_PACKET = 1
SAMPLE_APPLICATION_PROTOCOL = 0xF000
# A line packet goes out once, and once more when the first one of the other side comes after it
# (format.md, Section 9.13).
MOST_LINE_PACKETS = 2
CODE_LENGTH_NAME = "Ncode"
# The messages of the group owner that anyone may deliver in the clear (format.md, Sections 6.5 and 6.6).
OWNER_MESSAGES_IN_THE_CLEAR = frozenset({"GroupClosure", "OwnerKeyUpdate"})
# Whose name a display name packet brings: the values of NamedParty (Section 9.15).
SENDER = "sender"
RECEIVER = "receiver"
GROUP = "group"
# Packet kinds that come only from the host (Section 9.4).
FROM_HOST = frozenset({"certificate", "group_state_update", "update_unavailable", "evidence"})
# A group state among the others of its group: its epoch, then its number (format.md, Section 6.1).
StateOrder = tuple[int, int]


def group_of(group_state: dict[str, Any]) -> dict[str, Any]:
    """The Group a group state is of, which its owner key confirmation names (format.md, Section 6.1)."""
    return group_state["owner_key_confirmation"]["group"]


def order_of(group_state: dict[str, Any]) -> StateOrder:
    return group_of(group_state)["epoch"], group_state["group_state_number"]


def device_for(destination_reference: bytes, address: bytes = b"") -> dict[str, Any]:
    return {"kind": "device", "key_reference": destination_reference, "address": address}


def reply_to(address: bytes) -> dict[str, Any]:
    return {"kind": "reply", "address": address}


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
    # state.
    host_line_sent: bool = False
    # As the host: the epoch of the announcement it owes a HostLine for, while the group state it holds
    # is of an earlier epoch, which the device could not check (Section 7.4).
    host_line_owed_from: int | None = None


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
    # The addressed session announcement of this device, as it was sent: its answer, which it keeps until it
    # opens the first packet (Section 7.2).
    sent_announcement: bytes = b""
    opened: bool = False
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
    # The kind of the code, which a new device signs its announcement for (Section 8.2).
    kind: str = "bootstrapping_code"


class Device:
    """One captured device of one cipher suite."""

    def __init__(self, suite_number: int, seed: bytes, name: bytes) -> None:
        self.wire = Wire(suite_number)
        self.random = RandomSource(seed)
        self.name = name
        self.address = b""
        scheme = self.wire.suite.device_signature
        self.private_key, self.public_key = key_pair_of(scheme, self.random.take("device key", scheme.seed_length))
        self.reference = self.wire.key_reference(self.public_key)
        self.boot_count = rules.FIRST_BOOT_COUNT - 1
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
        # Whether a pipe for which it made an answer in its session ended because no permission links the two
        # devices any more.
        self.lost_a_permission = False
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
        # What it keeps of each new device until the group owner decides on it (Section 8.5).
        self.admission_requests: list[dict[str, Any]] = []
        # Answer the session announcement of every device, whatever the group state says: the
        # attacker's device deals with anyone who answers.
        self.answer_everyone = False
        # Send each group member the group state certificate when a pipe with it is ready; a test
        # turns this off to hold members without one.
        self.send_certificates = True
        # As the host: send the display names after each certificate packet; a test turns this off to send
        # them itself.
        self.send_display_names = True
        # Answer a session it takes, and the host that has bootstrapped it, with an addressed session
        # announcement; a test turns this off to make the addressed announcement itself.
        self.answer_announcements = True
        # As the host: send new devices their group state update packet and answer state requests,
        # and send the bootstrap packet when a bootstrapping exchange is ready; a test turns these
        # off to send its own.
        self.send_updates = True
        # As the host: bring the group members to a group state it has become the host of, and one
        # that announces itself under an earlier group state to the latest, with a HostLine.
        self.send_host_lines = True
        # As the host: answer a device its group state does not name in the two steps of the removal
        # notice (Section 7.6); a test turns this on. What it answered in its session: the type of the
        # message answered, the key reference and the session reference in it.
        self.answer_unknown_keys = False
        self.answered_sessions: set[tuple[str, bytes, bytes]] = set()
        self.send_bootstrap = True
        # As a new device, acknowledge the bootstrap packet at once; a test turns this off to send
        # the acknowledgment itself.
        self.send_bootstrap_ack = True
        # Changes a test makes to the announcements of bootstrapping it signs, by message type:
        # "changes" before the signature, "signed_changes" after it.
        self.message_changes: dict[str, dict[str, Any]] = {}
        # The group states it hosted before the one it hosts, by number.
        self.hosted: dict[int, HostState] = {}
        # Every message of the group owner that came in the clear, as the reader of the format reads it.
        self.owner_messages: list[tuple[str, dict[str, Any]]] = []
        # The owner key updates it took, in order of epoch (Section 13.3).
        self.owner_key_updates: list[dict[str, Any]] = []
        # Whether it has yet to ask the host for the certificate that a HostLine leaves out (Section 9.11).
        self.asks_after_host_line = False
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
        self.lost_a_permission = False
        self.answered_sessions.clear()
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
        if self.own_line is None or self.is_host or self.state_order is None:
            return announcement
        epoch, number = self.state_order
        value = {
            "header": {},
            "group_state_epoch": epoch,
            "group_state_number": number,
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
        group state it has just taken: the other devices then hold that line. If a group state ended a pipe
        for which it made an answer in the session, it begins a new one instead: the other device may hold the
        keys made with that answer (Section 7.1)."""
        if self.session is None or self.own_line is None or self.is_host:
            return
        if self.lost_a_permission:
            self.start_session()
            return
        self.send(ALL_DEVICES, self.with_line(self.session_announcement()))
        self.tell("session_announced_again", boot_count=self.boot_count)
        for pipe in list(self.pipes.values()):
            # What a device sends its host, and the host it, is discarded for no group state number.
            if not self.is_held_host(pipe.peer.device):
                self.send_answer_again(pipe, STATE_TAKEN)

    def send_answer_again(self, pipe: Pipe, occasion: str) -> None:
        """Sends the addressed session announcement it keeps for `pipe` once more, the same bytes with its
        line in the group state it holds, as often as an `occasion` comes (Section 7.2)."""
        if pipe.exchange != PAIR or not pipe.sent_announcement or pipe.opened:
            return
        self.send(device_for(pipe.peer.device, pipe.peer.address), self.with_line(pipe.sent_announcement))
        self.tell("answer_sent_again", device=pipe.peer.device, occasion=occasion)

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

    def passes_over_line_of(self, line_state: StateOrder, device: bytes) -> bool:
        """Whether a group member discards an announcement whose line is of the group state
        `line_state`: it takes a line of the group state it holds alone, and asks the host for a later
        one (Section 7.5)."""
        held = self.state_order
        if self.is_host or self.answer_everyone or self.own_line is None or held is None:
            return False
        if line_state == held or self.is_held_host(device):
            return False
        epoch, number = line_state
        self.tell("announcement_of_another_state", device=device, epoch=epoch, group_state_number=number)
        if line_state > held:
            self.ask_host()
        return True

    def take_announcement(
        self, data: bytes, line: dict[str, Any] | None, from_address: bytes, line_state: StateOrder | None = None
    ) -> None:
        type_name, value = self.wire.read_any(data)
        if type_name not in rules.ANNOUNCEMENTS or value["device"] == self.reference or self.session is None:
            return
        if line_state is not None and self.passes_over_line_of(line_state, value["device"]):
            return
        self.answer_unknown_key(type_name, data, value, from_address)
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
            peer.line, peer.line_of_state = line, line_state
        self.tell("announcement_taken", device=peer.device, boot_count=peer.boot_count)
        if not self.exchanges_with(peer, line):
            if line is not None and (peer.device, PAIR) in self.pipes:
                # A group state that no longer lets the two exchange packets ends their pipe (Section 7.2).
                ended = self.pipes.pop((peer.device, PAIR))
                self.ended_pipes[(peer.device, PAIR)] = ended
                self.lost_a_permission |= ended.sent_encapsulation is not None
                self.tell("pipe_ended_by_a_group_state", device=peer.device)
            return
        pipe = self.pipe_for(peer, PAIR, group or self.require_group())
        self.bring_forward(peer, value["epoch"], line_state)
        addressed = type_name == "AddressedSessionAnnouncement"
        if not addressed:
            self.send_answer_again(pipe, SESSION_ANNOUNCED_AGAIN)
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

    def answers_first(self, type_name: str, value: dict[str, Any]) -> bool:
        """Whether this host has not answered a message of `type_name` with the session in the announcement
        `value` yet: it answers each session of a key once in each of its own, in both steps of the removal
        notice, and remembers which (Section 7.6)."""
        answered = (type_name, value["device"], self.wire.session_reference(value["session_key"]))
        if answered in self.answered_sessions:
            return False
        self.answered_sessions.add(answered)
        return True

    def is_unknown(self, device: bytes) -> bool:
        """Whether the group state this host holds does not name `device`, nor has it bootstrapped it."""
        return (
            self.is_host
            and self.group_state is not None
            and self.line_of(device) is None
            and device not in self.new_devices
        )

    def answer_unknown_key(self, type_name: str, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        """Step 1 of the removal notice: the host answers the announcement of a device it does not know with a
        KeyNotInGroup, if it serves the epoch of the announcement (Section 7.6)."""
        session = self.require_session()
        is_for_another = type_name == "AddressedSessionAnnouncement" and (
            (value["addressee"], value["addressee_session"]) != (self.reference, session.reference)
        )
        if (
            self.answer_unknown_keys
            and self.is_unknown(value["device"])
            and self.group_of(value["epoch"]) is not None
            and not is_for_another
            and self.answers_first("SessionAnnouncement", value)
        ):
            self.send(reply_to(from_address), self.key_not_in_group(data))
            self.tell("unknown_key_answered", device=value["device"])

    def take_announcement_with_state(self, message: dict[str, Any], from_address: bytes) -> None:
        """Step 3 of the removal notice: the host answers a device it does not name, which shows the group
        state it holds, with the HostLine that proves its key absent (Section 7.6)."""
        held, state, line = self.state_order, message["group_state"], message["line"]
        type_name, value = self.wire.read_any(message["announcement"])
        member_key = line["line"]["member_key"]
        state_group, group = self.group_of(order_of(state)[0]), self.group_of(value["epoch"])
        updates = self.updates_from(value["epoch"])
        if (
            not self.answer_unknown_keys
            or not self.is_unknown(value["device"])
            or held is None
            or state_group is None
            or group is None
            or updates is None
            or order_of(state) > held
            or not self.approved(state, state_group, of_a_copy=True)
            or not self.leads_to_root(line, state)
            or self.wire.key_reference(member_key) != value["device"]
            or not self.wire.verifies(type_name, message["announcement"], member_key, group)
        ):
            self.tell("announcement_with_state_refused", device=value["device"])
            return
        if self.answers_first("AnnouncementWithState", value):
            self.send(reply_to(from_address), self.host_line_message(value["device"], {"owner_key_updates": updates}))
            self.tell("removal_shown", device=value["device"])

    def bring_forward(self, peer: PeerSession, epoch: int, line_state: StateOrder | None) -> None:
        """As the host that has issued its certificate: brings a group member that announces itself
        with its line in an earlier group state, or without a line, to the latest one with a HostLine,
        once for each of its sessions, before it answers. A new device that this host bootstrapped gets
        its first group state in an update packet instead (Section 9.9)."""
        held = self.state_order
        if (
            self.host is None
            or self.host.certificate is None
            or held is None
            or not self.send_host_lines
            or self.keeps_from(peer.device)
        ):
            return
        if line_state is not None:
            behind = line_state < held
        else:
            behind = epoch < self.epoch or not (peer.device in self.new_devices or self.is_held_host(peer.device))
        if not behind:
            peer.host_line_owed_from = None
        if behind and not peer.host_line_sent:
            self.send_owed_host_line(peer, epoch)

    def send_owed_host_line(self, peer: PeerSession, epoch: int) -> None:
        """Sends the session `peer`, which announced itself in `epoch`, the HostLine this host owes it.
        While the group state it holds is of an earlier epoch it owes it still: that device keeps the
        Group of its own epoch alone and could not check the group state (Section 7.4)."""
        if self.state_order is None:
            return
        state_epoch, _ = self.state_order
        if state_epoch < epoch:
            peer.host_line_owed_from = epoch
            return
        peer.host_line_owed_from = None
        self.send_host_line(peer.device, peer.address, epoch)
        peer.host_line_sent = True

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
        self.ask_after_host_line()

    def send_certificate(self, pipe: Pipe) -> None:
        """The certificate packet, or for a session of an epoch it holds no owner key updates from,
        the update unavailable packet (Sections 9.6 and 9.8)."""
        if self.host is None or self.host.certificate is None:
            return
        if self.updates_from(pipe.group["epoch"]) is None:
            self.seal_content(pipe, self.update_unavailable())
        else:
            self.seal_content(pipe, self.certificate_packet())
            self.send_names(pipe)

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
            pipe.opened = True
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
            "DisplayNamePacketContent": self.take_display_name,
        }
        handler = handlers.get(type_name)
        if handler is not None:
            handler(pipe, value)
        else:
            self.tell("content", device=pipe.peer.device, type=type_name, length=len(data))

    def may_send_line(self, pipe: Pipe) -> bool:
        """Whether this group member sends its line packet over `pipe`, whose keys are of the epoch of the
        group state it holds (Section 9.5): to the host at once, to another
        device once it holds the group state certificate of its group state taken in its session, only
        when it holds the line of that device in the same group state, and at most MOST_LINE_PACKETS times
        in one group state (Section 9.13). The captured host sends none: a test that needs one sends it."""
        holds_what_it_needs = self.is_held_host(pipe.peer.device) or (
            self.certificate_in_session
            and pipe.peer.line_of_state == self.state_order
            and self.exchanges_with(pipe.peer, pipe.peer.line)
        )
        return (
            pipe.ready
            and self.holds_a_state_of(pipe)
            and not self.is_host
            and self.own_line is not None
            and holds_what_it_needs
            and pipe.line_packets_sent[self.state_order] < MOST_LINE_PACKETS
        )

    def holds_a_state_of(self, pipe: Pipe) -> bool:
        """Whether the group state it holds is of the epoch of the keys of `pipe`: after an owner key
        update taken on its own it is of the epoch before (Sections 6.5 and 9.5)."""
        return self.state_order is not None and self.state_order[0] == pipe.group["epoch"]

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
            "line": self.own_line,
        }
        pipe.line_packets_sent[self.state_order] += 1
        self.seal_content(pipe, self.wire.write("LinePacketContent", content))
        self.send_own_name(pipe)

    # Display names (Section 9.15).

    def display_name_value(self, named_party: str, name: dict[str, Any]) -> dict[str, Any]:
        number = self.group_state["group_state_number"] if self.group_state else 0
        return {
            "packet_kind": "display_name",
            "group_state_number": number,
            "named_party": named_party,
            "name": name,
        }

    def send_name(self, pipe: Pipe, named_party: str, name: dict[str, Any]) -> None:
        content = self.wire.write("DisplayNamePacketContent", self.display_name_value(named_party, name))
        self.seal_content(pipe, content)

    def send_own_name(self, pipe: Pipe) -> None:
        """Sends its own name after a line packet, if it holds the name."""
        if self.own_name is not None:
            self.send_name(pipe, SENDER, self.own_name)

    def send_names(self, pipe: Pipe) -> None:
        """What the host sends after a certificate packet: the name of the group and that of the receiver."""
        index = self.index_of(pipe.peer.device)
        if self.host is None or index is None or not self.send_display_names:
            return
        names = self.host.full["display_names"]
        self.send_name(pipe, GROUP, names["group_name"])
        self.send_name(pipe, RECEIVER, names["member_names"][index])

    def hold_own_name(self, name: dict[str, Any]) -> None:
        """Holds its own name; one that it did not hold goes to the sessions that have its line of the group
        state it holds."""
        is_new = self.own_name is None
        self.own_name = name
        if not is_new or self.state_order is None:
            return
        for pipe in self.pipes.values():
            if pipe.ready and self.holds_a_state_of(pipe) and pipe.line_packets_sent[self.state_order]:
                self.send_own_name(pipe)

    def take_display_name(self, pipe: Pipe, value: dict[str, Any]) -> None:
        state, named_party, name = self.group_state, value["named_party"], value["name"]
        if state is None or (pipe.group["epoch"], value["group_state_number"]) != self.state_order:
            self.tell("display_name_of_another_state", device=pipe.peer.device)
            return
        line_of_sender = pipe.peer.line if pipe.peer.line_of_state == self.state_order else None
        proven_line = line_of_sender if named_party == SENDER else self.own_line
        if named_party == GROUP:
            is_the_name = self.name_hash(GROUP_NAME, name) == state["group_name_hash"]
        else:
            is_the_name = (
                proven_line is not None
                and self.name_hash(DISPLAY_NAME, name) == proven_line["line"]["display_name_hash"]
            )
        if not is_the_name:
            self.tell("display_name_refused", device=pipe.peer.device, named_party=named_party)
            return
        self.tell("display_name_taken", device=pipe.peer.device, named_party=named_party, name=name["name"])
        if named_party == GROUP:
            self.group_name = name
        elif named_party == RECEIVER:
            self.hold_own_name(name)

    def display_name_to(self, device: bytes, named_party: str, changes: dict[str, Any]) -> bytes:
        """Seals to `device` a display name packet of the group state it holds with the name of `named_party`
        and `changes`, without keeping it (Section 9.15). Only the host holds the name of a receiver."""
        if named_party == RECEIVER:
            name = self.own_named_line(self.line_held_by(device))["name"]
        else:
            name = self.group_name if named_party == GROUP else self.own_name
        if name is None:
            raise ValueError("the device does not hold that name")
        content = merge(self.display_name_value(named_party, name), changes)
        return self.seal_content(self.pipe_with(device), self.wire.write("DisplayNamePacketContent", content))

    def line_packet_to(self, device: bytes, lender: Device | None = None, *, change_proof: bool = False) -> bytes:
        """Seals to `device` a line packet of the group state it holds whose line is the one
        `lender` holds as its own in place of this device's, or whose inclusion proof has its first
        hash changed (Section 9.13), without keeping it."""
        source = lender or self
        if self.group_state is None or source.own_line is None:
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
            "line": line,
        }
        return self.seal_content(self.pipe_with(device), self.wire.write("LinePacketContent", content))

    def take_line_packet(self, pipe: Pipe, value: dict[str, Any]) -> None:
        state = self.state_order
        if state is None or self.group_state is None:
            return
        if (pipe.group["epoch"], value["group_state_number"]) != state:
            self.tell("line_packet_of_another_state", device=pipe.peer.device)
            return
        # A device that sends its line is a group member and no longer a new device (Section 9.9).
        self.new_devices.pop(pipe.peer.device, None)
        pipe.peer.line, pipe.peer.line_of_state = value["line"], state
        pipe.line_packets_taken[state] += 1
        first_after_its_own = pipe.line_packets_taken[state] == 1 and pipe.line_packets_sent[state] == 1
        if first_after_its_own or not pipe.line_packets_sent[state]:
            self.send_line_packet(pipe)

    # Owner key updates and group states (Sections 6.2, 6.4, 6.5 and 7.4).

    def next_group(self, group: dict[str, Any], update: dict[str, Any]) -> dict[str, Any] | None:
        """The Group an owner key update moves `group` to, or None if it is not a link from it
        (Section 6.5)."""
        confirming_key = update["confirming_key"]
        named = self.wire.ref(RECOVERY_KEY, self.wire.write("RecoveryKey", confirming_key))
        data = self.wire.write("OwnerKeyUpdate", update)
        if (
            update["group"] != group
            or named != group["recovery_key_hash"]
            or not self.wire.verifies("OwnerKeyUpdate", data, confirming_key["public_key"], group, by_owner=True)
        ):
            return None
        return {
            "confirming_key": confirming_key["public_key"],
            "epoch": group["epoch"] + 1,
            "recovery_key_hash": update["recovery_key_hash"],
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

    def approved(self, group_state: dict[str, Any], group: dict[str, Any], *, of_a_copy: bool = False) -> bool:
        """Whether the group owner signed `group_state` in `group`: the confirming key of `group` confirmed the
        owner key in it, that key signed the state (Sections 6.1 and 6.10), and it is the owner key of that
        epoch where this device has one, unless the state is `of_a_copy` (Sections 7.4 and 11.5)."""
        confirmation = group_state["owner_key_confirmation"]
        owner_key = confirmation["owner_key"]
        confirmed = self.wire.write("OwnerKeyConfirmation", confirmation)
        data = self.wire.write("GroupState", group_state)
        return (
            confirmation["cipher_suite"] == self.wire.suite_name
            and confirmation["group"] == group
            and self.wire.verifies("OwnerKeyConfirmation", confirmed, group["confirming_key"], group, by_owner=True)
            and self.wire.verifies("GroupState", data, owner_key, group, by_owner=True)
            and (of_a_copy or self.owner_key_of(group["epoch"]) in {None, owner_key})
        )

    def owner_key_of(self, epoch: int) -> bytes | None:
        """The owner key of `epoch` that the group state it holds fixed (Section 6.1), or None."""
        if self.group_state is None or self.epoch_of_state() != epoch:
            return None
        return self.group_state["owner_key_confirmation"]["owner_key"]

    def leads_to_root(self, proven_line: dict[str, Any], group_state: dict[str, Any]) -> bool:
        proof = proven_line["proof"]
        leaf = self.wire.write("GroupStateLine", proven_line["line"])
        root = tree.root_from_path(
            self.wire.digest, leaf, proof["line_index"], group_state["line_count"], proof["path"]
        )
        return root == group_state["root"]

    def epoch_of_state(self) -> int:
        """The epoch of the group state it holds, or its own while it holds none."""
        return group_of(self.group_state)["epoch"] if self.group_state else self.epoch

    def updates_from(self, epoch: int) -> list[dict[str, Any]] | None:
        """The owner key updates from `epoch` to the epoch of the group state it holds, or None if it
        no longer holds, or never held, one of them (Sections 9.7 and 9.8)."""
        last = self.epoch_of_state()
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
        this device as host it leaves to the group owner, who gives it the group copy."""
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
        self.asks_after_host_line = True
        self.ask_after_host_line()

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
            if self.is_held_host(pipe.peer.device):
                self.take_certificate(certificate)
        elif self.state_order is not None and named > self.state_order:
            self.state_request(pipe)

    def take_certificate(self, certificate: dict[str, Any]) -> None:
        self.certificate = certificate
        self.certificate_in_session = True
        signed = self.wire.to_be_signed("GroupStateCertificate", self.wire.write("GroupStateCertificate", certificate))
        self.tell(
            "certificate_taken",
            host_number=certificate["host_number"],
            reference=self.wire.ref(CERTIFICATE, signed),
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

    def ask_after_host_line(self) -> None:
        """Asks the host once for its group state after a HostLine brought it, which carries no group state
        certificate (Section 9.11)."""
        if self.is_host or self.own_line is None or not self.asks_after_host_line:
            return
        if self.host_pipe() is not None:
            self.asks_after_host_line = False
            self.ask_host()

    def state_request(self, pipe: Pipe) -> None:
        number = self.group_state["group_state_number"] if self.group_state else 0
        content = {"packet_kind": "state_request", "group_state_number": number}
        self.seal_content(pipe, self.wire.write("StateRequestPacketContent", content))

    def take_group_state_update(self, pipe: Pipe, value: dict[str, Any]) -> None:
        state = value["group_state"]
        self.tell("group_state_update_came", names_number=value["group_state_number"])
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
            self.group_name = value["group_name"]
            self.hold_own_name(named["name"])
        if later and named:
            self.show_group_state(new_epoch=moved)
        if not moved and self.is_held_host(pipe.peer.device):
            # A certificate comes from a session of the host it names alone (Section 9.6).
            self.take_certificate(value["group_state_certificate"])

    # As a new device (Sections 8.1 to 8.4 and 9.9).

    def accept_code(self, code: bytes, proposed_name: bytes) -> None:
        type_name, value = self.wire.read_any(code)
        self.code = {"type": type_name, "kind": value["header"]["kind"], **value}
        self.proposed_name = proposed_name
        if "group" in value:
            self.bootstrap_into(value["group"])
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

    def bootstrap_into(self, group: dict[str, Any]) -> None:
        """Holds the Group `group` it is bootstrapped into. The owner key updates it kept of a Group that it
        held before do not lead to this one."""
        if group != self.group:
            self.owner_key_updates = []
        self.group = group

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
        self.bootstrap_into(value["group"])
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

    def announce_short_code(self, digits: bytes, proposed_name: bytes, salt: bytes | None = None) -> None:
        """Issues the short code `digits` with a new salt, or with the `salt` a test gives, and announces its
        session under it."""
        self.proposed_name = proposed_name
        self.short_code_digits = digits
        self.short_code_salt = salt or short_code.new_salt(self.wire, self.random)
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
        self.bootstrap_into(value["group"])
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
        if pair.sent_encapsulation is None and self.answer_announcements:
            self.send(device_for(pipe.peer.device, pipe.peer.address), self.addressed_announcement(pair))

    # As the host (Sections 6.7, 7.4, 8, 9.6 to 9.9, 11).

    def bind_group(self, group: dict[str, Any]) -> None:
        """The cipher suite and Group the group owner gives the host of the first group state
        with which it creates the group (Section 11.2)."""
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
        return self.absence_among(self.sorted_key_references(), device)

    def absence_among(self, keys: list[bytes], device: bytes) -> dict[str, Any]:
        """The proof that `device` is not among the sorted key references `keys` (Section 6.2)."""
        positions = tree.absence_neighbors(keys, device) or []
        neighbors = [
            {
                "key": keys[position],
                "proof": {"line_index": position, "path": tree.inclusion_path(self.wire.digest, keys, position)},
            }
            for position in positions
        ]
        return {"neighbors": neighbors}

    def full_group_state_holds(
        self, value: dict[str, Any], group: dict[str, Any] | None, *, of_a_copy: bool = False
    ) -> bool:
        """Whether a FullGroupState is what the group owner signed in `group`: the signatures, the two
        roots over the lines and the hash of each name (Sections 6.1 to 6.4 and 6.8)."""
        state, lines, names = value["group_state"], value["lines"], value["display_names"]
        encoded = [self.wire.write("GroupStateLine", line) for line in lines]
        keys = sorted({self.wire.key_reference(line["member_key"]) for line in lines})
        return (
            group is not None
            and self.approved(state, group, of_a_copy=of_a_copy)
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
        """Takes the recovery key update the group owner gives it (Section 11.4); gives whether it did."""
        group = self.group_reached([update])
        if group is None:
            self.tell("owner_message_refused", type="OwnerKeyUpdate")
            return False
        self.owner_key_updates.append(update)
        self.group = group
        self.tell("owner_key_update_taken", epoch=group["epoch"])
        return True

    def take_full_group_state(self, value: dict[str, Any]) -> bool:
        """Takes a later full group state the group owner gives it (Sections 6.4 and 11.3), as the host it
        names, as a former host or as a removed one; gives whether it did."""
        state, lines = value["group_state"], value["lines"]
        if not self.full_group_state_holds(value, self.group):
            self.tell("owner_message_refused", type="FullGroupState")
            return False
        if self.group_state is not None and order_of(state) <= order_of(self.group_state):
            self.tell("owner_message_passed_over", type="FullGroupState")
            return False
        own_index = next((index for index, line in enumerate(lines) if line["member_key"] == self.public_key), None)
        own_line = None if own_index is None else self.proven_among(lines, own_index)
        host_line = self.proven_among(lines, state["host"])
        epoch_before = self.epoch_of_state()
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
        if self.send_host_lines:
            self.send_host_lines_of_a_new_state(epoch_before, new_host=former is None)
        self.send_to_pipes()
        return True

    def send_host_lines_of_a_new_state(self, epoch_before: int, *, new_host: bool) -> None:
        """The HostLines that go out with a group state the group owner gave this host: as a new host one
        to every device it names, otherwise those it owes since an announcement (Section 7.4)."""
        if new_host:
            named = [self.wire.key_reference(line["member_key"]) for line in self.host.lines] if self.host else []
            for device in named:
                if device != self.reference and not self.keeps_from(device):
                    self.send_host_line(device, b"", epoch_before)
            return
        for peer in list(self.peers.values()):
            if peer.host_line_owed_from is not None and not self.keeps_from(peer.device):
                self.send_owed_host_line(peer, peer.host_line_owed_from)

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
        self.host.host_number = rules.FIRST_HOST_NUMBER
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
            "group": group_of(self.group_state),
            "group_state_number": self.group_state["group_state_number"],
            "host": self.group_state["host"],
            "host_number": self.host.host_number,
            "suspended": EMPTY_LINE_SET,
            "revoked": EMPTY_LINE_SET,
            "host_signature": b"",
        }
        value = merge(value, self.with_line_sets(changes))
        data = self.wire.signed("GroupStateCertificate", value, self.private_key, value["group"])
        # Not read back: a test may ask for a certificate that breaks a rule.
        return value | {"host_signature": data[len(data) - self.wire.signature_length("GroupStateCertificate") :]}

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
        if self.epoch_of_state() < pipe.group["epoch"]:
            # No owner key update leads from there to the group state it holds (Section 9.11).
            self.tell("state_request_of_a_later_epoch", device=pipe.peer.device)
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

    def take_device_code(self, code: bytes) -> None:
        """Holds a bootstrapping code that a new device issued, which names that device and no Group
        (Section 8.1)."""
        _, value = self.wire.read_any(code)
        number = self.wire.ref(CODE_NUMBER, value["code_secret"])
        self.issued[number] = IssuedCode(value["code_secret"], number, value["header"]["kind"])

    def take_new_device_announcement(self, data: bytes, value: dict[str, Any], from_address: bytes) -> None:
        issued = self.issued.get(value["code_number"])
        if issued is None or self.session is None or self.group is None:
            return
        binder = self.wire.binder(issued.secret, value["device_key"], value["session_key"], value["boot_count"])
        if binder != value["binder"]:
            self.tell("binder_refused")
            return
        # A code that the new device issued names no Group, so its signature covers none (Section 8.2).
        signed_group = self.group if issued.kind == IssuedCode.kind else {}
        if not self.wire.verifies(
            "NewDeviceAnnouncement", data, value["device_key"], signed_group, code_kind=issued.kind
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

    # What the group owner does on the host (format.md, Sections 11.3 to 11.5).

    def take_from_owner(self, messages: list[bytes], group_copy: bytes | None = None) -> None:
        """Takes the full group states and owner key updates that the group owner approved for this
        device, in order. A device of the attacker makes no group copy before it takes them. One that
        becomes the host keeps the owner key updates of the `group_copy` it gets (Section 11.6)."""
        opened_in, taken_state = self.group, False
        if group_copy is not None:
            self.keep_updates_of(group_copy)
        for message in messages:
            type_name, value = self.wire.read_any(message)
            if type_name == "OwnerKeyUpdate":
                self.take_owner_key_update(value)
            elif type_name == "FullGroupState":
                taken_state = self.take_full_group_state(value) or taken_state
            else:
                raise ValueError(f"the group owner approves no {type_name}")
        self.show_new_state(opened_in, taken_state=taken_state)

    def keep_updates_of(self, group_copy: bytes) -> None:
        """Keeps the owner key updates of `group_copy` that lead to the Group it holds, if they are more than
        its own: it may have come to the group later than the host that made the copy."""
        copied = self.wire.read("GroupCopy", group_copy)["owner_key_updates"]
        leading = [update for update in copied if update["group"]["epoch"] < self.epoch]
        if len(leading) > len(self.owner_key_updates):
            self.owner_key_updates = leading

    def show_new_state(self, before: dict[str, Any] | None, *, taken_state: bool) -> None:
        """In another epoch than that of `before` it begins a session; in the same one it announces
        its session again with its line of the group state it took (Sections 7.1 and 7.5)."""
        if self.group != before:
            self.start_session()
        elif taken_state:
            self.announce_again()

    def take_admission_requests(self) -> list[dict[str, Any]]:
        """What it kept of each new device, which it then keeps no more."""
        kept, self.admission_requests = self.admission_requests, []
        return kept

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
            line_state = (value["group_state_epoch"], value["group_state_number"])
            self.take_announcement(value["announcement"], value["line"], from_address, line_state)
        elif type_name == "HostLine":
            self.take_host_line(value)
        elif type_name == "AnnouncementWithState":
            self.take_announcement_with_state(value, from_address)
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
        pipe = None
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
        if pipe is not None and not (changes or signed_changes or fresh_session_key):
            # The other side may have answered an earlier announcement of this session already.
            self.complete(pipe)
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
        held_number: int,
        *,
        absent: bytes | None = None,
        own_line_of: bytes | None = None,
    ) -> bytes:
        """Seals to `device`, which holds the group state `held_number`, a group state update packet with
        `changes`, whose group state certificate has `certificate_changes` and is signed with its device
        key. With `absent`, no own line and the proof that the key reference `absent` is absent in its
        place; with `own_line_of`, the line and the name of that device, with a right proof, in place
        of the receiver's."""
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
        return self.update_as_host_of(self.hosted[number], device, number)

    def update_of(self, full_group_state: bytes, device: bytes, held_number: int, updates: list[bytes]) -> bytes:
        """Seals to `device`, which holds the group state `held_number`, the group state update packet of
        any full group state, as if it hosted that one, under a group state certificate it issues for it, with
        the owner key updates `updates` in place of its own if there are any."""
        full = self.wire.read("FullGroupState", full_group_state)
        links = [self.wire.read("OwnerKeyUpdate", update) for update in updates]
        hosted = HostState(full, full["lines"], host_number=rules.FIRST_HOST_NUMBER)
        return self.update_as_host_of(hosted, device, held_number, links)

    def update_as_host_of(
        self, hosted: HostState, device: bytes, held_number: int, links: list[dict[str, Any]] | None = None
    ) -> bytes:
        """Seals to `device` the group state update packet it would send were `hosted` what it hosts, with the
        owner key updates `links` if there are any; it issues a group state certificate if `hosted` has none."""
        current, current_state = self.host, self.group_state
        self.host, self.group_state = hosted, hosted.full["group_state"]
        try:
            hosted.certificate = hosted.certificate or self.make_certificate({})
            value = self.group_state_update_value(device, held_number)
        finally:
            self.host, self.group_state = current, current_state
        if links:
            value["owner_key_updates"] = links
        return self.seal_content(self.pipe_with(device), self.wire.write("GroupStateUpdatePacketContent", value))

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

    def announcement_with_state(self) -> bytes:
        """The AnnouncementWithState this device answers a KeyNotInGroup with that names it and its session:
        the group state it holds, its line in it and its session announcement (Section 7.6)."""
        message = {
            "header": {},
            "group_state": self.group_state,
            "line": self.own_line,
            "announcement": self.session_announcement(),
        }
        return self.wire.write("AnnouncementWithState", message)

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

    def host_line_of(self, full_group_state: bytes, device: bytes, updates: list[bytes]) -> bytes:
        """The HostLine for `device` of any full group state (Section 7.4), whoever is its host, with the
        owner key updates `updates` and the line of the device, or the proof that its key is absent: anyone
        who holds the lines can make it, since only the group owner signs in it."""
        value = self.wire.read("FullGroupState", full_group_state)
        state, lines = value["group_state"], value["lines"]
        keys = [self.wire.key_reference(line["member_key"]) for line in lines]
        message = {
            "header": {},
            "owner_key_updates": [self.wire.read("OwnerKeyUpdate", update) for update in updates],
            "group_state": state,
            "host_line": self.proven_among(lines, state["host"]),
            "own_line": [self.proven_among(lines, keys.index(device))] if device in keys else [],
            "own_absence": NO_NEIGHBORS if device in keys else self.absence_among(sorted(keys), device),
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
        return signature_of(self.wire.suite.device_signature, self.private_key, content)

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
                self.send_names(pipe)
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
                "line": self.own_line,
            }
        if type_name == "DisplayNamePacketContent" and self.own_name is not None:
            return self.display_name_value(SENDER, self.own_name)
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
