# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the captured device of tools/cpb_device against itself and the trees against RFC 9162: the
group owner of tools/cpb_device/owner.py, a host and a group member of the captured device go through
the life of a group, from the first group state to a pipe between the two, and every message they
exchange is read again by the reader of tools/cpb_format.

    python3 -m unittest test_cpb_device      (from tools/)
"""

from __future__ import annotations

import collections
import hashlib
import itertools
import json
import unittest
from io import StringIO
from typing import TYPE_CHECKING, Any
from unittest import mock

from cpb_crypto.signatures import EcdsaP256
from cpb_device import group_copy, tree
from cpb_device.device import (
    CLEAR,
    ENDED,
    FLIP,
    HEADER_OPEN,
    ONE_SIGNED,
    OTHER_GROUP,
    SAME_SESSION_KEY,
    SECOND_ANNOUNCEMENT,
    SECOND_SIGNER,
    SENDER_ONLY,
    SIGNED_BY_SENDER,
    TAG_CHANGED,
    TAG_ONLY_KEYS,
    TWO_BOOT_COUNTS,
    Device,
    merge,
)
from cpb_device.owner import (
    CONFIRMING_KEY,
    CURRENT_KEY,
    FIRST_GROUP_STATE,
    FRESH_KEY,
    NAMED_KEY,
    PREVIOUS_KEY,
    Owner,
)
from cpb_device.server import Server, from_changes, serve, to_changes, to_json
from cpb_device.short_code import SPAKE2PLUS_OF_SUITE, new_salt
from cpb_device.wire import CODE_NUMBER, RECOVERY_KEY, Wire
from cpb_format import rules
from cpb_format.codec import (
    BYTE_ORDER,
    HEADER_LENGTH,
    HEADER_PREFIX_LENGTH,
    KIND_OFFSET,
    LENGTH_FIELD_WIDTH,
    MINOR_VERSION,
)
from cpb_format.errors import FormatError
from cpb_format.schema import number_of_the_format
from make_crypto_vectors import high_s

if TYPE_CHECKING:
    from collections.abc import Callable

SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
HOST_ADDRESS = b"host"
MEMBER_ADDRESS = b"member"
ANYONE_ADDRESS = b"anyone"
FIRST_STATE = 1
NEXT_STATE_STEP = 2
TWO_EPOCHS = 2
MOST_DELIVERIES = 200
LARGEST_TREE_TRIED = 11
# Changes every bit of the first byte of a key reference: a key the group does not hold.
FIRST_BYTE_FLIP = 0xFF
CIPHER_SUITE_LENGTH = 2
CODE_SECRET_LENGTH = 32
# The cipher suite whose groups go through the steps between group states, and the names of its members.
STATE_SUITE = 0x0001
FIRST_NAME = b"first"
SECOND_NAME = b"second"
THIRD_NAME = b"third"
# The suites with a short bootstrapping code, and a valid code of eight and of eleven digits.
SESPAKE_SUITE = 0x0005
SHORT_CODE_SUITES = (*SPAKE2PLUS_OF_SUITE, SESPAKE_SUITE)
SHORT_CODES = (b"20202021", b"20202021202")
LATER_MINOR = MINOR_VERSION + 1
# The most bytes that a later minor version adds to one message (Section 3.3).
LATER_TAIL = b"\x5a" * number_of_the_format("max_tail_length")
# The messages inside a full group state, by structure, and the fields that hold them (Section 6.4).
STATE_PARTS = {"GroupState": "group_state", "DisplayNames": "display_names"}


def with_length_and_minor(whole: bytes, message: bytes, added: int, minor_version: int) -> bytes:
    """`whole` with the header of the message in it changed: its length by `added`, and its minor version."""
    start = whole.index(message)
    header = whole[start : start + HEADER_LENGTH]
    length = int.from_bytes(header[HEADER_PREFIX_LENGTH:], BYTE_ORDER) + added
    changed = bytes([header[0], minor_version, header[KIND_OFFSET]]) + length.to_bytes(LENGTH_FIELD_WIDTH, BYTE_ORDER)
    return whole[:start] + changed + whole[start + HEADER_LENGTH :]


def length_of(message: bytes) -> int:
    """The length of the message at the start of `message`, with its header."""
    return HEADER_LENGTH + int.from_bytes(message[HEADER_PREFIX_LENGTH:HEADER_LENGTH], BYTE_ORDER)


class Network:
    """Delivers what the devices send, as the simulator would: to the device of a key reference, to
    the address of a reply, or to every device."""

    def __init__(self, devices: dict[bytes, Device]) -> None:
        self.devices = devices
        self.sent: list[tuple[bytes, bytes]] = []
        # What each device was given, in order; the addresses whose messages wait, with what waits, and
        # those of devices that are gone.
        self.given: list[tuple[bytes, bytes, bytes]] = []
        self.waiting: dict[bytes, list[tuple[bytes, bytes]]] = {}
        self.gone: set[bytes] = set()
        # Whether a message of one address to another is held back, and those held.
        self.holds: Callable[[bytes, bytes, bytes], bool] = lambda _sender, _recipient, _data: False
        self.held: list[tuple[bytes, bytes, bytes]] = []

    def release(self, address: bytes) -> None:
        """Delivers what waited for the device at `address`, and whatever follows from it."""
        for sender, data in self.waiting.pop(address):
            self.give(sender, address, data)
        self.run()

    def give(self, sender: bytes, recipient: bytes, data: bytes) -> None:
        if self.holds(sender, recipient, data):
            self.held.append((sender, recipient, data))
        elif recipient in self.waiting:
            self.waiting[recipient].append((sender, data))
        elif recipient not in self.gone and sender not in self.gone:
            self.given.append((sender, recipient, data))
            self.devices[recipient].receive(sender, data)

    def recipients(self, sender: bytes, destination: dict[str, Any]) -> list[bytes]:
        if destination["kind"] == "all":
            return [address for address in self.devices if address != sender]
        if destination["kind"] == "reply":
            return [destination["address"]]
        return [address for address, device in self.devices.items() if device.reference == destination["key_reference"]]

    def run(self) -> None:
        for _ in range(MOST_DELIVERIES):
            pending = [(address, device.take_outputs()) for address, device in self.devices.items()]
            if not any(outputs for _, outputs in pending):
                return
            for sender, outputs in pending:
                for destination, data in outputs:
                    self.sent.append((sender, data))
                    for recipient in self.recipients(sender, destination):
                        if recipient in self.devices:
                            self.give(sender, recipient, data)
        raise AssertionError("the exchange does not end")


def kinds(device: Device) -> list[str]:
    return [event["event"] for event in device.events]


class TreeTest(unittest.TestCase):
    def test_every_inclusion_proof_leads_to_the_root(self) -> None:
        digest = lambda data: hashlib.sha256(data).digest()  # noqa: E731
        for size in range(1, LARGEST_TREE_TRIED + 1):
            leaves = [bytes([index]) for index in range(size)]
            root = tree.root(digest, leaves)
            for index in range(size):
                path = tree.inclusion_path(digest, leaves, index)
                self.assertEqual(tree.root_from_path(digest, leaves[index], index, size, path), root)
                self.assertNotEqual(tree.root_from_path(digest, b"other", index, size, path), root)

    def test_absence_is_shown_by_the_neighbors(self) -> None:
        keys = [b"\x02", b"\x04", b"\x06"]
        self.assertEqual(tree.absence_neighbors(keys, b"\x01"), [0])
        self.assertEqual(tree.absence_neighbors(keys, b"\x05"), [1, 2])
        self.assertEqual(tree.absence_neighbors(keys, b"\x07"), [2])
        self.assertIsNone(tree.absence_neighbors(keys, b"\x04"))


class GroupLifeTest(unittest.TestCase):
    def test_a_member_joins_and_holds_a_pipe_with_the_host(self) -> None:
        for suite in SUITES:
            with self.subTest(suite=suite):
                self.life_of_a_group(suite)

    def test_devices_of_a_later_minor_version_are_read(self) -> None:
        """Every message that the devices and the owner write has the tail, each message inside it too, and
        the signatures cover it (Section 3.3); a device that writes no tail reads them."""
        with mock.patch.object(Wire, "tail", LATER_TAIL):
            _, host, member, _ = self.joined_group(STATE_SUITE)
            announcement = member.session_announcement()
        group_state = member.group_state or {}
        self.assertEqual(group_state["header"]["minor_version"], LATER_MINOR)
        self.assertEqual([group_state["tail"], group_state["owner_key_confirmation"]["tail"]], [LATER_TAIL, LATER_TAIL])
        reader = Device(STATE_SUITE, b"reader", b"reader")
        read = reader.wire.read("SessionAnnouncement", announcement)
        self.assertEqual((read["device"], "tail" in read), (member.reference, False))
        group = host.require_group()
        self.assertTrue(reader.wire.verifies("SessionAnnouncement", announcement, member.public_key, group))

    def joined_group(self, suite: int) -> tuple[Owner, Device, Device, Network]:
        """A host and a group member that joined it with a code the host issued."""
        owner = Owner(suite)
        host = Device(suite, b"host", b"host")
        member = Device(suite, b"member", b"member")
        network = Network({HOST_ADDRESS: host, MEMBER_ADDRESS: member})
        host.bind_group(owner.group)
        host.start_session()
        network.run()
        first = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host")])
        host.take_from_owner([first])
        self.assertTrue(host.is_host)
        self.assertIn("certificate_issued", kinds(host))
        network.run()

        member.accept_code(host.issue_code(), b"member")
        network.run()
        self.assertIn("bootstrapped", kinds(member))
        self.assertIn("admission_request_held", kinds(host))
        self.assertTrue(member.pipes[(host.reference, "pair")].ready)

        requests = host.take_admission_requests()
        self.assertEqual([request["new_device_key"] for request in requests], [member.public_key])
        self.assertEqual(host.admission_requests, [])
        second = owner.full_group_state(
            FIRST_STATE + NEXT_STATE_STEP, [(host.public_key, b"host"), (member.public_key, b"member")]
        )
        host.take_from_owner([second])
        network.run()
        self.assertIsNotNone(member.own_line)
        self.assertTrue(member.certificate_in_session)
        self.assertEqual(member.pipes[(host.reference, "pair")].line_packets_sent[member.state_order], 1)
        self.assertEqual(host.new_devices, {})

        return owner, host, member, network

    def short_code_group(self, suite: int, digits: bytes) -> tuple[Device, Device, Network]:
        """The host of a group, given `digits` as a short code, and a new device beside it."""
        owner = Owner(suite)
        host, device = Device(suite, b"host", b"host"), Device(suite, b"device", b"device")
        network = Network({HOST_ADDRESS: host, MEMBER_ADDRESS: device})
        host.bind_group(owner.group)
        host.start_session()
        network.run()
        first = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host")])
        host.take_from_owner([first])
        network.run()
        host.enter_short_code(digits)
        return host, device, network

    def test_a_host_takes_the_code_of_a_new_device(self) -> None:
        """A device that announces itself with a code of its own bootstraps with the host that was given the
        code, and with none that was not (Sections 8.1 to 8.4)."""
        for is_given in (True, False):
            host, device, network = self.short_code_group(STATE_SUITE, b"")
            code = device.wire.write(
                "BootstrappingCodeFromDevice",
                {"header": {}, "code_secret": bytes(range(CODE_SECRET_LENGTH)), "new_device": device.reference},
            )
            if is_given:
                host.take_device_code(code)
            device.accept_code(code, b"device")
            network.run()
            self.assertEqual("bootstrapped" in kinds(device), is_given)
            self.assertEqual("admission_request_held" in kinds(host), is_given)

    def test_a_silent_side_of_a_bootstrapping_announces_no_session(self) -> None:
        """The host and the new device exchange addressed session announcements once the bootstrapping is over
        (Section 9.9); one whose answers are turned off sends none, so that they hold no pipe."""
        for silent in (None, HOST_ADDRESS, MEMBER_ADDRESS):
            with self.subTest(silent=silent):
                host, device, network = self.short_code_group(STATE_SUITE, b"")
                if silent is not None:
                    network.devices[silent].answer_announcements = False
                device.accept_code(host.issue_code(), b"device")
                network.run()
                self.assertIn("bootstrapped", kinds(device))
                self.assertIn("admission_request_held", kinds(host))
                announced = {
                    sender
                    for sender, data in network.sent
                    if host.wire.read_any(data)[0] == "AddressedSessionAnnouncement"
                }
                self.assertNotIn(silent, announced)
                self.assertEqual(device.pipes[(host.reference, "pair")].ready, silent is None)
                self.assertTrue(device.announcement(host.reference, {}))

    def test_a_bootstrap_packet_with_later_tails_is_taken(self) -> None:
        """A group state, its owner key confirmation or both with the tail of a later minor version: each is
        signed over its tail, and a new device reads the same fields as without it (Section 3.3)."""
        in_one_alone = ((STATE_SUITE, b"t", b""), (STATE_SUITE, b"", b"t"))
        for suite, tail, inner_tail in (*in_one_alone, *((suite, b"tail", b"t") for suite in SUITES)):
            with self.subTest(suite=suite, tail=tail, inner_tail=inner_tail):
                owner = Owner(suite)
                host, device = Device(suite, b"host", b"host"), Device(suite, b"device", b"device")
                network = Network({HOST_ADDRESS: host, MEMBER_ADDRESS: device})
                host.bind_group(owner.group)
                host.start_session()
                host.take_from_owner([owner.full_group_state(FIRST_STATE, [(host.public_key, b"host")])])
                network.run()
                host.send_bootstrap = False
                device.accept_code(host.issue_code(), b"device")
                network.run()
                self.assertNotIn("bootstrapped", kinds(device))
                honest = host.bootstrap_packet()
                content = owner.content_with_tails(honest, host.group_state, tail, inner_tail)
                self.assertEqual(len(content), len(honest) + len(tail) + len(inner_tail))
                read = device.wire.read("BootstrapPacketContent", content)["group_state"]
                confirmation = read["owner_key_confirmation"]
                minor_versions = [each["header"]["minor_version"] for each in (read, confirmation)]
                later = [MINOR_VERSION + bool(each) for each in (tail, inner_tail)]
                self.assertEqual(minor_versions, later)
                state = content[1 : 1 + length_of(content[1:])]
                inner = state[HEADER_LENGTH : HEADER_LENGTH + length_of(state[HEADER_LENGTH:])]
                for type_name, message, key in (
                    ("GroupState", state, confirmation["owner_key"]),
                    ("OwnerKeyConfirmation", inner, owner.confirming_public),
                ):
                    self.assertTrue(device.wire.verifies(type_name, message, key, owner.group, by_owner=True))
                host.send_content(device.reference, "BootstrapPacketContent", {}, "bootstrapping", raw=content)
                network.run()
                self.assertIn("bootstrapped", kinds(device))

    def test_a_short_code_bootstraps_in_each_suite_that_has_one(self) -> None:
        for suite in SHORT_CODE_SUITES:
            with self.subTest(suite=suite):
                digits = SHORT_CODES[suite == SESPAKE_SUITE]
                host, device, network = self.short_code_group(suite, digits)
                device.announce_short_code(digits, b"device")
                network.run()
                self.assertIn("bootstrapped", kinds(device))
                (kept,) = host.admission_requests
                self.assertEqual(kept["new_device_key"], device.public_key)
                self.assertEqual(kept["code_number"], host.wire.ref(CODE_NUMBER, device.short_code_salt))
                self.assertTrue(device.pipes[host.reference, "pair"].ready)

    def test_a_device_announces_a_short_code_with_the_salt_of_another(self) -> None:
        """A device that repeats the salt another announced has the same code number, and its exchange with
        the host ends as with a salt of its own."""
        digits = SHORT_CODES[False]
        host, device, network = self.short_code_group(STATE_SUITE, digits)
        salt = new_salt(device.wire, device.random)[::-1]
        device.announce_short_code(digits, b"device", salt)
        network.run()
        self.assertIn("bootstrapped", kinds(device))
        (kept,) = host.admission_requests
        self.assertEqual(kept["code_number"], host.wire.ref(CODE_NUMBER, salt))

    def test_a_short_code_exchange_needs_the_digits_and_the_shared_key(self) -> None:
        """Other digits fail a confirmation, and a packet of the exchange under keys without K_shared
        is not opened: a core that leaves K_shared out of its keys bootstraps with no such device."""
        for suite in (STATE_SUITE, SESPAKE_SUITE):
            with self.subTest(suite=suite):
                digits = SHORT_CODES[suite == SESPAKE_SUITE]
                host, device, network = self.short_code_group(suite, digits[::-1])
                device.announce_short_code(digits, b"device")
                network.run()
                self.assertIn("confirmation_refused", kinds(host) + kinds(device))
                self.assertNotIn("bootstrapped", kinds(device))
                host.enter_short_code(digits)
                host.send_bootstrap = False
                device.announce_short_code(digits, b"device")
                network.run()
                bootstrap = "BootstrapPacketContent"
                host.send_content(device.reference, bootstrap, {}, "short_code", variant=TAG_ONLY_KEYS)
                network.run()
                self.assertIn("packet_not_opened", kinds(device))
                self.assertNotIn("bootstrapped", kinds(device))
                host.send_content(device.reference, bootstrap, {}, "short_code")
                network.run()
                self.assertIn("bootstrapped", kinds(device))

    def test_the_owner_signs_a_group_state_for_another_group(self) -> None:
        """The signature the key store makes for another Group verifies for that Group, in the
        signature content alone or in the group state too, and never for the state as it is."""
        owner, host, *_ = self.joined_group(SUITES[0])
        state, other = host.group_state, {**host.group, "epoch": host.group["epoch"] + 1}
        for in_context_alone, named in ((True, state), (False, owner.of_group(state, other))):
            signature = owner.signature_of_state(state, {"epoch": other["epoch"]}, in_context_alone=in_context_alone)
            for value, group, verifies in ((named, other, True), (state, host.group, False)):
                data = owner.wire.write("GroupState", {**value, "owner_signature": signature})
                key = owner.public_key
                self.assertEqual(owner.wire.verifies("GroupState", data, key, group, by_owner=True), verifies)

    def life_of_a_group(self, suite: int) -> None:
        _, host, member, network = self.joined_group(suite)

        member.start_session()
        network.run()
        self.assertTrue(host.pipes[(member.reference, "pair")].ready)
        self.assertTrue(member.certificate_in_session)
        signed = host.session_announcement()
        member.receive(HOST_ADDRESS, signed[:-1] + bytes([signed[-1] ^ 1]))
        self.assertIn("announcement_signature_refused", kinds(member))
        member.send_content(host.reference, "StateRequestPacketContent", {})
        network.run()
        self.assertIn("group_state_taken", kinds(member))
        self.assertIn("state_request_taken", kinds(host))
        honest_line = member.line_packet_to(host.reference)
        changed_line = member.line_packet_to(host.reference, change_proof=True)
        lent_line = member.line_packet_to(host.reference, host)
        line_packets = (honest_line, changed_line, lent_line)
        self.assertEqual(len(set(line_packets)), len(line_packets))
        with self.assertRaises(ValueError):
            member.line_packet_to(host.reference, Device(suite, b"stranger", b"stranger"))
        unrevoked = host.make_certificate({})["revoked"]
        revoked = host.certify_with({"revoked": {"devices": [member.reference]}})["revoked"]
        self.assertNotEqual(revoked, unrevoked)
        with self.assertRaises(ValueError):
            host.certify_with({"revoked": {"devices": [host.reference[::-1]]}})
        for sender, data in network.sent:
            with self.subTest(sender=sender, kind=data[2]):
                member.wire.read_any(data)

    def test_messages_no_honest_device_sends_are_written(self) -> None:
        for suite in SUITES:
            with self.subTest(suite=suite):
                self.messages_no_honest_device_sends(suite)

    def messages_no_honest_device_sends(self, suite: int) -> None:
        owner, host, member, network = self.joined_group(suite)
        member.start_session()
        network.run()
        held = member.group_state["group_state_number"]
        honest_update = host.update_to(member.reference, {}, {}, held)
        member_line = host.index_of(member.reference)
        changed_updates = [
            ({}, {"suspended": {"lines": [member_line]}}),
            ({}, {"suspended": {"list": [LARGEST_TREE_TRIED], "runs": [], "bitmap": b""}}),
            ({"own_line": []}, {}),
            ({"group_name": {"salt": FLIP}}, {}),
            ({"own_line": [{"name": {"salt": FLIP}}]}, {}),
        ]
        for changes, certificate_changes in changed_updates:
            changed = host.update_to(member.reference, changes, certificate_changes, held)
            self.assertNotEqual(changed, honest_update)
        self.assertTrue(host.certificate_to(member.reference, {"host_number": FIRST_STATE}, {"host_signature": FLIP}))
        host_line = host.index_of(host.reference)
        self.assertTrue(host.certificate_to(member.reference, {"revoked": {"lines": [host_line]}}))
        self.assertTrue(member.send_content(host.reference, "SetupPacketContent", {}, ENDED))
        for variant in (CLEAR, TAG_CHANGED, SENDER_ONLY, OTHER_GROUP, HEADER_OPEN):
            with self.subTest(variant=variant):
                packet = member.send_content(host.reference, "SetupPacketContent", {}, variant=variant)
                host.receive(MEMBER_ADDRESS, packet)
                self.assertEqual(kinds(host)[-1], "packet_not_opened")
        clear = member.send_content(host.reference, "UpdateUnavailablePacketContent", {}, variant=CLEAR)
        tag_length = member.wire.suite.aead.tag_length
        content = member.wire.write("UpdateUnavailablePacketContent", {"packet_kind": "update_unavailable"})
        self.assertEqual(clear[-tag_length - len(content) : -tag_length], content)
        pipe = member.pipe_with(host.reference)
        self.assertEqual(member.wire.packet_pointer(clear), pipe.send.pointer)
        self.assertEqual(member.wire.packet_sequence_number(clear), pipe.send.next_sequence_number - 1)
        changed_tag = member.send_content(host.reference, "UpdateUnavailablePacketContent", {}, variant=TAG_CHANGED)
        self.assertIsNone(member.wire.open(pipe.send.key, pipe.send.iv, changed_tag))
        self.assertEqual(member.wire.open(pipe.send.key, pipe.send.iv, merge(changed_tag, FLIP)), content)
        passed_on = member.send_content(host.reference, "GroupStateUpdatePacketContent", {}, lender=host)
        host_content = host.group_state_update(host.reference, held)
        self.assertEqual(member.wire.open(pipe.send.key, pipe.send.iv, passed_on), host_content)
        resigned = host.send_content(member.reference, "CertificatePacketContent", {}, variant=SIGNED_BY_SENDER)
        self.assertTrue(resigned)
        for changes in ({"host_line": {"proof": {"line_index": 1}}}, {"host_line": {"proof": {"path": [FLIP]}}}):
            changed = member.wire.read("HostLine", host.host_line_message(member.reference, changes))
            self.assertNotEqual(changed["host_line"], host.proven_line(host.group_state["host"]))
        notice = host.key_not_in_group(member.session_announcement())
        named = host.wire.read("KeyNotInGroup", notice)
        self.assertEqual((named["device"], named["session"]), (member.reference, member.require_session().reference))
        honest_bootstrap = host.bootstrap_packet()
        for changes in (
            {"group_state": {"owner_signature": FLIP}},
            {"host_line_proof": {"line_index": 1}},
            {"host_line": {"member_key": FLIP}},
        ):
            self.assertNotEqual(host.bootstrap_packet(changes), honest_bootstrap)

        third = owner.full_group_state(
            held + NEXT_STATE_STEP,
            [(host.public_key, b"host"), (member.public_key, b"member")],
            full_changes={"display_names": {"group_name": {"salt": FLIP}}},
        )
        read = member.wire.read("FullGroupState", third)
        self.assertNotEqual(read["display_names"]["group_name"]["salt"], host.group_name["salt"])
        both = [(host.public_key, b"host"), (member.public_key, b"member")]
        honest = owner.full_group_state(held + NEXT_STATE_STEP, both)
        host.take_from_owner([honest])
        network.run()
        self.assertEqual(member.group_state["group_state_number"], held + NEXT_STATE_STEP)
        self.assertTrue(host.earlier_update_to(member.reference, held))
        self.check_test_commands(owner, host, member, honest)

    def check_test_commands(self, owner: Owner, host: Device, member: Device, full_group_state: bytes) -> None:
        """The commands that make messages for one check each give what they mean to: a HostLine
        with another key's absence in place of the receiver's line, the name hashes a full group state
        signs, a device message changed and signed again, a code shared with another device."""
        outsider = bytes((member.reference[0] ^ FIRST_BYTE_FLIP,)) + member.reference[1:]
        absent = member.wire.read("HostLine", host.host_line_message(member.reference, {}, outsider))
        self.assertEqual(absent["own_line"], [])
        self.assertTrue(absent["own_absence"]["neighbors"])
        carried = member.wire.read("HostLine", host.host_line_message(member.reference, {}, carry_updates=True))
        self.assertEqual(carried["owner_key_updates"], [])
        full = member.wire.read("FullGroupState", full_group_state)
        names = full["display_names"]
        hashes = Server.name_hashes(
            member, {"group_name": to_json(names["group_name"]), "member_names": to_json(names["member_names"])}
        )
        self.assertEqual(hashes["group_name_hash"], full["group_state"]["group_name_hash"])
        self.assertEqual(hashes["member_name_hashes"], [line["display_name_hash"] for line in full["lines"]])
        announcement = host.session_announcement()
        raised = host.wire.read("SessionAnnouncement", announcement)["boot_count"] + NEXT_STATE_STEP
        request = {"bytes": announcement.hex(), "changes": {"boot_count": raised}, "group": to_json(owner.group)}
        resigned = bytes.fromhex(Server.resign(host, request)["bytes"])
        self.assertTrue(host.wire.verifies("SessionAnnouncement", resigned, host.public_key, owner.group))
        self.assertEqual(host.wire.read("SessionAnnouncement", resigned)["boot_count"], raised)
        server = Server()
        server.devices = {"host": host, "member": member}
        server.answer({"command": "share_issued", "device": "member", "from": "host"})
        self.assertEqual(member.issued, host.issued)

    def test_the_server_answers_line_by_line(self) -> None:
        requests = [
            {"command": "new", "device": "a", "suite": 1, "seed": b"a".hex(), "name": b"a".hex()},
            {"command": "state", "device": "a"},
            {"command": "nothing", "device": "a"},
        ]
        sink = StringIO()
        serve(StringIO("".join(json.dumps(request) + "\n" for request in requests)), sink)
        answers = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual([answer["ok"] for answer in answers], [True, True, False])
        self.assertEqual(answers[1]["result"]["boot_count"], 0)

    def test_the_server_names_the_check_a_message_fails_in_the_reading(self) -> None:
        reader = Device(STATE_SUITE, b"reader", b"reader")
        server = Server()
        server.devices = {"reader": reader}

        def check(message: bytes) -> str | None:
            request = {"command": "reading_check", "device": "reader", "bytes": message.hex()}
            return server.answer(request)["result"]["check"]

        fields = {"code_secret": bytes(CODE_SECRET_LENGTH), "new_device": reader.reference}
        code = reader.wire.write("BootstrappingCodeFromDevice", fields)
        body = code[HEADER_LENGTH:] + b"\x00"
        with_a_tail = code[:HEADER_PREFIX_LENGTH] + len(body).to_bytes(LENGTH_FIELD_WIDTH, BYTE_ORDER) + body
        of_a_later_minor = with_a_tail[:1] + bytes([LATER_MINOR]) + with_a_tail[KIND_OFFSET:]
        self.assertIsNone(check(code))
        self.assertIsNone(check(of_a_later_minor))
        self.assertEqual(check(with_a_tail), rules.CHECK_MALFORMED)
        self.assertEqual(check(code + b"\x00"), rules.CHECK_LENGTH)
        self.assertEqual(check(bytes([FIRST_BYTE_FLIP]) + code[1:]), rules.CHECK_MAJOR_VERSION)


class OwnerKeyMessagesTest(unittest.TestCase):
    """Each owner key update and group closure the key store makes fails exactly the check of
    Sections 6.5 and 6.6 the test means it to fail, and the honest one passes every check."""

    def test_each_owner_key_update_fails_one_check(self) -> None:
        owner = Owner(1)
        cases = (
            ({"signed_changes": {"owner_signature": FLIP}}, "signature"),
            ({"signed_changes": {"recovery_key_hash": FLIP}}, "signature"),
            ({"changes": {"group": {"epoch": 1}}}, "group"),
            ({"revealed": CURRENT_KEY}, "hash"),
            ({"revealed": FRESH_KEY}, "hash"),
        )
        for arguments, failing in cases:
            checks = link_checks(owner.wire, owner.group, owner.key_update(**arguments))
            self.assertEqual([name for name, passed in checks.items() if not passed], [failing], arguments)
        before = owner.group
        honest = owner.key_update(advance=True)
        self.assertTrue(all(link_checks(owner.wire, before, honest).values()))
        self.assertEqual(owner.group["epoch"], 1)
        later = owner.key_update(advance=True)
        self.assertFalse(link_checks(owner.wire, before, later)["group"])
        self.assertTrue(all(link_checks(owner.wire, owner.previous[0], later).values()))

    def test_updates_of_another_suite_differ_only_in_the_suite(self) -> None:
        """An update of a group of another cipher suite is right in that suite; one that reveals a
        recovery key named for another suite has the hash its Group names and, where the lengths of
        the owner keys are equal, a signature that verifies: only the suite tells it from an honest one."""
        for suite, other, equal_lengths in ((1, 6, True), (2, 5, False), (3, 4, True)):
            foreign = Owner(suite).key_update(foreign_suite=other)
            in_that_suite = Wire(other)
            value = in_that_suite.read("OwnerKeyUpdate", foreign)
            revealed = value["confirming_key"]["public_key"]
            self.assertTrue(in_that_suite.verifies("OwnerKeyUpdate", foreign, revealed, value["group"], by_owner=True))
            owner = Owner(suite)
            owner.key_update(advance=True, next_suite=other)
            data = owner.key_update()
            with self.assertRaises(FormatError):
                owner.wire.read("OwnerKeyUpdate", data)
            if not equal_lengths:
                continue
            named = other.to_bytes(CIPHER_SUITE_LENGTH, "big") + owner.recovery_public
            self.assertIn(named, data)
            self.assertEqual(owner.wire.ref(RECOVERY_KEY, named), owner.group["recovery_key_hash"])
            verified = owner.wire.verifies("OwnerKeyUpdate", data, owner.recovery_public, owner.group, by_owner=True)
            self.assertTrue(verified)

    def test_each_group_closure_fails_one_check(self) -> None:
        owner = Owner(1)
        owner.key_update(advance=True)
        cases = (
            ({"signed_changes": {"owner_signature": FLIP}}, "signature"),
            ({"of_previous_epoch": True}, "signature"),
            ({"closing": CURRENT_KEY}, "hash"),
            ({"closing": FRESH_KEY}, "hash"),
        )
        for arguments, failing in cases:
            checks = closure_checks(owner.wire, owner.group, owner.closure(**arguments))
            self.assertEqual([name for name, passed in checks.items() if not passed], [failing], arguments)
        self.assertTrue(all(closure_checks(owner.wire, owner.group, owner.closure()).values()))

    def test_each_recovery_key_proof_fails_one_check(self) -> None:
        """Section 6.9: the hash the Group names, and the signature with the key the group owner holds."""
        owner = Owner(1)
        cases = (
            ({"signed_changes": {"owner_signature": FLIP}}, "signature"),
            ({"signed_changes": {"group": {"epoch": 1}}}, "signature"),
            ({"signing": CURRENT_KEY}, "signature"),
            ({"signing": FRESH_KEY}, "signature"),
            ({"changes": {"group": {"recovery_key_hash": FLIP}}}, "hash"),
        )
        for arguments, failing in cases:
            checks = proof_checks(owner.wire, owner.recovery_public, owner.recovery_key_proof(**arguments))
            self.assertEqual([name for name, passed in checks.items() if not passed], [failing], arguments)
        self.assertTrue(all(proof_checks(owner.wire, owner.recovery_public, owner.recovery_key_proof()).values()))

    def test_a_core_and_the_key_store_make_the_same_group(self) -> None:
        """An update with a key the group owner made before names that key, and the key store that follows
        a core's update with the same key holds the same Group as the one that made the update."""
        owner, follower = Owner(1), Owner(1)
        self.assertEqual(owner.group, follower.group)
        after = owner.new_key()
        self.assertEqual(follower.new_key(), after)
        update = owner.key_update(advance=True, after=after)
        follower.follow_update(after)
        self.assertEqual(owner.recovery_public, after)
        self.assertEqual((follower.group, follower.recovery_public), (owner.group, after))
        self.assertTrue(all(link_checks(owner.wire, owner.previous[0], update).values()))
        self.assertEqual(follower.previous, owner.previous)
        self.assertTrue(all(closure_checks(owner.wire, owner.group, follower.closure()).values()))

    def test_the_next_group_state_changes_what_the_group_owner_changed(self) -> None:
        """The next group state keeps the lines, names and permissions of the one held but for the
        changes; it stands under the next number, and under the first one in a new epoch (Section 6.1)."""
        owner = Owner(1)
        names = (b"host", FIRST_NAME, SECOND_NAME, THIRD_NAME)
        keys = [Device(1, name, name).public_key for name in names]
        host, first, second, third = (owner.wire.key_reference(key) for key in keys)
        held = owner.wire.read(
            "FullGroupState", owner.full_group_state(FIRST_STATE, list(zip(keys[:-1], names[:-1], strict=True)))
        )
        changes = {
            "removed": [first],
            "added": [{"key": keys[-1], "name": THIRD_NAME}],
            "link_all": True,
            "permissions": [{"sender": second, "receiver": third, "allowed": False}],
            "group_name": b"another name",
            "session_lifetime": FIRST_STATE,
        }
        full = self.next_full(owner, held, changes)
        state = full["group_state"]
        self.assertEqual(state["group_state_number"], FIRST_STATE + 1)
        self.assertEqual(state["max_session_lifetime"], FIRST_STATE)
        self.assertEqual(full["display_names"]["group_name"]["name"], b"another name")
        self.assertEqual([line["member_key"] for line in full["lines"]], [keys[0], keys[2], keys[3]])
        permitted = [rules.line_set_members(line["permissions"]) for line in full["lines"]]
        self.assertEqual([sorted(lines) for lines in permitted], [[], [0], [0, 1]])
        owner.key_update(advance=True)
        moved = self.next_full(owner, held, {"host": first, "removed": [host]})
        self.assertEqual(moved["group_state"]["group_state_number"], FIRST_GROUP_STATE)
        self.assertEqual(moved["group_state"]["owner_key_confirmation"]["group"], owner.group)
        self.assertEqual(moved["lines"][moved["group_state"]["host"]]["member_key"], keys[1])
        self.assertEqual(rules.line_set_members(moved["lines"][0]["permissions"]), [])

    def test_a_group_state_keeps_the_application_data_hash(self) -> None:
        """The first group state has Nh zero bytes, the next one the hash the group owner gives, and the
        one after it, also of the next epoch, the hash of the one before (Sections 6.1 and 11.3)."""
        for suite in SUITES:
            with self.subTest(suite=suite):
                owner = Owner(suite)
                members = [(Device(suite, FIRST_NAME, FIRST_NAME).public_key, FIRST_NAME)]
                first = owner.wire.read("FullGroupState", owner.full_group_state(FIRST_STATE, members))
                none = first["group_state"]["application_data_hash"]
                self.assertEqual(none, bytes(len(first["group_state"]["root"])))
                given = bytes([FIRST_BYTE_FLIP]) * len(none)
                changed = self.next_full(owner, first, {"application_data_hash": given})
                self.assertEqual(changed["group_state"]["application_data_hash"], given)
                kept = self.next_full(owner, changed, {})
                self.assertEqual(kept["group_state"]["application_data_hash"], given)
                owner.key_update(advance=True)
                moved = self.next_full(owner, kept, {"group_name": SECOND_NAME})
                self.assertEqual(moved["group_state"]["application_data_hash"], given)
                removed = self.next_full(owner, moved, {"application_data_hash": none})
                self.assertEqual(removed["group_state"]["application_data_hash"], none)

    @staticmethod
    def next_full(owner: Owner, held: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
        return owner.wire.read("FullGroupState", owner.next_group_state(held, changes))

    def test_a_group_copy_holds_what_it_is_given(self) -> None:
        """The proof of a group copy is of the Group its last update reaches (Section 11.5), unless a
        test gives another one or changes the copy."""
        owner = Owner(1)
        earlier_proof = owner.recovery_key_proof()
        full = owner.full_group_state(FIRST_STATE, [(Device(1, b"host", b"host").public_key, b"host")])
        update = owner.key_update(advance=True)
        value = owner.wire.read("GroupCopy", owner.group_copy(full, [update]))
        self.assertEqual(value["owner_key_updates"], [owner.wire.read("OwnerKeyUpdate", update)])
        self.assertEqual(value["full_group_state"], owner.wire.read("FullGroupState", full))
        self.assertEqual(value["recovery_key_proof"]["group"], owner.group)
        for arguments in ({"proof": earlier_proof}, {"changes": {"recovery_key_proof": {"owner_signature": FLIP}}}):
            changed = owner.wire.read("GroupCopy", owner.group_copy(full, [update], **arguments))
            differing = [name for name in value if value[name] != changed[name]]
            self.assertEqual(differing, ["recovery_key_proof"], arguments)
        host = (Device(1, b"host", b"host").public_key, b"host")
        two_lines_of_one_key = owner.full_group_state(FIRST_STATE, [host, host])
        self.assertIn(two_lines_of_one_key, owner.group_copy(two_lines_of_one_key, []))


class GroupCopyTest(unittest.TestCase):
    """The checks of a group copy in the order of Section 11.5: right copies pass them on a device of
    the group and on a new one, and each wrong one fails the check it is made to fail."""

    def setUp(self) -> None:
        self.group = JoinedGroup((FIRST_NAME,))
        self.owner = self.group.owner
        (self.member,) = self.group.members
        self.new_device = Device(STATE_SUITE, b"new", b"new")

    def state(self) -> bytes:
        return self.owner.full_group_state(self.group.number + NEXT_STATE_STEP, self.group.lines(self.group.devices))

    def failed(self, device: Device, copied: bytes, key: bytes | None = None) -> str | None:
        """The check `copied` fails on `device` with `key`, or with the recovery key of the owner."""
        return group_copy.failed_check(device, copied, key or self.owner.owner_key(NAMED_KEY))

    def test_a_right_copy_passes_every_check(self) -> None:
        for before, after in ((0, 0), (TWO_EPOCHS, 0), (0, 1), (1, 1)):
            with self.subTest(updates_before=before, updates_after=after):
                self.setUp()
                updates = [self.owner.key_update(advance=True) for _ in range(before)]
                state = self.state()
                updates += [self.owner.key_update(advance=True) for _ in range(after)]
                copied = self.owner.group_copy(state, updates)
                for device in (self.member, self.new_device):
                    self.assertIsNone(self.failed(device, copied))
                self.assertEqual(self.member.epoch, 0)

    def test_a_new_host_keeps_the_owner_key_updates_of_the_copy(self) -> None:
        """It may have come to the group after some of them, and a member left in an earlier epoch needs them."""
        updates = [self.owner.key_update(advance=True) for _ in range(TWO_EPOCHS)]
        state = self.state()
        copied = self.owner.group_copy(state, updates)
        self.member.take_from_owner(updates, copied)
        epochs = [update["group"]["epoch"] for update in self.member.owner_key_updates]
        self.assertEqual(epochs, list(range(TWO_EPOCHS)))
        late = Device(STATE_SUITE, b"late", b"late")
        late.bootstrap_into(self.member.group)
        late.take_from_owner([], copied)
        self.assertEqual(late.owner_key_updates, self.member.owner_key_updates)

    def test_a_device_forgets_the_updates_of_a_group_it_left(self) -> None:
        earlier = self.member.group
        self.member.take_from_owner([self.owner.key_update(advance=True)])
        self.member.bootstrap_into(self.member.group)
        self.assertEqual(len(self.member.owner_key_updates), 1)
        self.member.bootstrap_into(earlier)
        self.assertEqual(self.member.owner_key_updates, [])

    def test_a_wrong_copy_fails_the_check_of_what_is_wrong(self) -> None:
        state, earlier_proof = self.state(), self.owner.recovery_key_proof()
        first, second = (self.owner.key_update(advance=True) for _ in range(TWO_EPOCHS))
        broken_state = {"full_group_state": {"group_state": {"owner_signature": FLIP}}}
        other_name = {"full_group_state": {"display_names": {"group_name": {"salt": FLIP}}}}
        for expected, copied in (
            (group_copy.OWNER_KEY_UPDATES, self.owner.group_copy(state, [second])),
            (group_copy.OWNER_KEY_UPDATES, self.owner.group_copy(self.state(), [first])),
            (group_copy.OWNER_KEY_UPDATES, self.owner.group_copy(state, [second, first])),
            (group_copy.FULL_GROUP_STATE, self.owner.group_copy(state, [first, second], changes=broken_state)),
            (group_copy.FULL_GROUP_STATE, self.owner.group_copy(state, [first, second], changes=other_name)),
            (group_copy.RECOVERY_KEY_PROOF, self.owner.group_copy(state, [first, second], proof=earlier_proof)),
            (group_copy.RECOVERY_KEY_PROOF, self.owner.group_copy(state, [first])),
        ):
            for device in (self.member, self.new_device):
                self.assertEqual(self.failed(device, copied), expected)
        right = self.owner.group_copy(state, [first, second])
        self.assertIsNone(self.failed(self.member, right))
        self.assertEqual(self.failed(self.member, right, self.owner.new_key()), group_copy.RECOVERY_KEY_PROOF)

    def test_a_copy_of_a_reused_recovery_key_fails(self) -> None:
        """The update that reveals a key and names it again reaches such a Group (Section 6.5); a copy that
        ends at it, one with a group state of it and one of a group in it are right in every other thing."""
        state = self.state()
        update = self.owner.key_update(after=self.owner.owner_key(NAMED_KEY), advance=True)
        of_the_group = self.owner.full_group_state(FIRST_STATE, self.group.lines(self.group.devices))
        self.assertTrue(group_copy.reuses_its_confirming_key(self.new_device, self.owner.group))
        for copied in (
            self.owner.group_copy(state, [update]),
            self.owner.group_copy(of_the_group, [update]),
            self.owner.group_copy(of_the_group, []),
        ):
            for device in (self.member, self.new_device):
                self.assertEqual(self.failed(device, copied), group_copy.REUSED_RECOVERY_KEY)

    def test_a_copy_that_cannot_be_read_is_malformed(self) -> None:
        copied = self.owner.group_copy(self.state(), [])
        for changed in (b"", copied[:-1], copied + b"\x00"):
            self.assertEqual(self.failed(self.new_device, changed), group_copy.MALFORMED)
            self.assertIsNone(group_copy.lines_named(self.new_device, changed))
        self.assertEqual(group_copy.lines_named(self.new_device, copied), len(self.group.devices))

    def test_a_later_tail_inside_a_copy_is_found(self) -> None:
        state = self.state()
        updates = [self.owner.key_update(advance=True) for _ in range(TWO_EPOCHS)]
        proof = self.owner.recovery_key_proof()
        copied = self.owner.group_copy(state, updates, proof=proof)
        full = self.owner.wire.read("FullGroupState", state)
        group_state, names = (self.owner.wire.write(kind, full[field]) for kind, field in STATE_PARTS.items())
        followed = (updates[0], state, group_state)
        last = (updates[1], names, proof)

        def holds(changed: bytes) -> bool:
            return group_copy.holds_a_later_tail(self.new_device, changed)

        self.assertFalse(holds(copied))
        for message in followed:
            self.assertTrue(holds(with_length_and_minor(copied, message, 1, LATER_MINOR)))
        for message in (*followed, *last):
            self.assertFalse(holds(with_length_and_minor(copied, message, 1, MINOR_VERSION)))
            self.assertFalse(holds(with_length_and_minor(copied, message, 0, LATER_MINOR)))
            self.assertFalse(holds(with_length_and_minor(copied, message, len(copied), LATER_MINOR)))
        # Each of these ends the list, the message or the copy that holds it.
        for message in last:
            self.assertFalse(holds(with_length_and_minor(copied, message, 1, LATER_MINOR)))
        tail = b"\x00"
        longer = with_length_and_minor(copied, proof, len(tail), LATER_MINOR) + tail
        self.assertTrue(holds(longer))
        whole = with_length_and_minor(longer, longer, len(tail), MINOR_VERSION)
        self.assertTrue(holds(whole))
        self.assertEqual(group_copy.lines_named(self.new_device, whole), len(self.group.devices))
        # The tail of the copy itself is no message inside it.
        own_tail = with_length_and_minor(copied, copied, len(tail), LATER_MINOR) + tail
        self.assertFalse(holds(own_tail))
        self.assertIsNone(self.failed(self.new_device, own_tail))

    def test_a_copy_of_another_group_fails_on_a_group_member_alone(self) -> None:
        other = Owner(STATE_SUITE, b"another owner")
        state = other.full_group_state(FIRST_STATE, [(self.group.host.public_key, b"host")])
        copied, key = other.group_copy(state, []), other.owner_key(NAMED_KEY)
        self.assertEqual(self.failed(self.member, copied, key), group_copy.GROUP_OF_THE_DEVICE)
        self.assertIsNone(self.failed(self.new_device, copied, key))

    def test_a_later_state_without_its_line_fails_on_a_removed_device(self) -> None:
        number = self.group.number + NEXT_STATE_STEP
        without = self.group.lines([self.group.host])
        copied = self.owner.group_copy(self.owner.full_group_state(number, without), [])
        self.assertEqual(self.failed(self.member, copied), group_copy.LINE_OF_THE_DEVICE)
        self.assertIsNone(self.failed(self.new_device, copied))


class EvidenceTest(unittest.TestCase):
    """Copied key evidence the captured device makes about itself passes every check of Section 7.3,
    and each variant fails exactly the check it means to fail."""

    def test_each_evidence_variant_fails_one_check(self) -> None:
        group = Owner(1).group
        device, other = Device(1, b"copied", b"copied"), Device(1, b"other", b"other")
        for each in (device, other):
            each.bind_group(group)
            each.start_session()
        self.assertTrue(all(evidence_checks(device.wire, device.evidence()).values()))
        cases = (
            (ONE_SIGNED, "signatures"),
            (TWO_BOOT_COUNTS, "boot_counts"),
            (SAME_SESSION_KEY, "session_keys"),
            (SECOND_SIGNER, "signatures"),
        )
        for variant, failing in cases:
            checks = evidence_checks(device.wire, device.evidence(variant, other.private_key))
            self.assertEqual([name for name, passed in checks.items() if not passed], [failing], variant)
        first = device.announcement(None, {})
        device.start_session()
        real = device.evidence_of(device.public_key, [first, device.announcement(None, {})])
        checks = evidence_checks(device.wire, real)
        self.assertEqual([name for name, passed in checks.items() if not passed], ["boot_counts"])


class JoinedGroup:
    """A host and group members of the captured device that have joined it and hold pipes with one
    another, with the group owner that signs their group states."""

    def __init__(self, names: tuple[bytes, ...]) -> None:
        self.owner = Owner(STATE_SUITE)
        self.host = Device(STATE_SUITE, HOST_ADDRESS, HOST_ADDRESS)
        self.members = [Device(STATE_SUITE, name, name) for name in names]
        self.devices = [self.host, *self.members]
        self.network = Network({device.name: device for device in self.devices})
        self.number = FIRST_STATE
        self.host.bind_group(self.owner.group)
        self.host.start_session()
        self.give_state(self.host, self.owner.full_group_state(self.number, self.lines([self.host])))
        for member in self.members:
            member.accept_code(self.host.issue_code(), member.name)
            self.network.run()
        self.next_state()
        for member in self.members:
            member.start_session()
            self.network.run()

    @staticmethod
    def lines(devices: list[Device]) -> list[tuple[bytes, bytes]]:
        return [(device.public_key, device.name) for device in devices]

    def answers_of(self, sender_name: bytes, recipient_name: bytes) -> Callable[[bytes, bytes, bytes], bool]:
        """Tells the addressed session announcements of one device to another from everything else."""
        wire = self.owner.wire

        def is_answer(sender: bytes, recipient: bytes, data: bytes) -> bool:
            if (sender, recipient) != (sender_name, recipient_name):
                return False
            type_name = wire.read_any(data)[0]
            if type_name == "AnnouncementWithLine":
                type_name = wire.read_any(self.announced(data))[0]
            return type_name == "AddressedSessionAnnouncement"

        return is_answer

    def give_state(self, host: Device, *messages: bytes) -> None:
        """Gives `host` what the group owner approved, and lets the devices finish."""
        host.take_from_owner(list(messages))
        self.network.run()

    def next_state(self, named: list[Device] | None = None, host: Device | None = None) -> bytes:
        """The next full group state, which names `named`, or every device, and gives it to `host`."""
        devices, chosen = named or self.devices, host or self.host
        self.number += NEXT_STATE_STEP
        state = self.owner.full_group_state(self.number, self.lines(devices), host=devices.index(chosen))
        self.give_state(chosen, state)
        return state

    def marked(self) -> int:
        """Forgets the steps so far; gives how many messages were given so far."""
        for device in self.devices:
            device.take_events()
        return len(self.network.given)

    def messages(self, since: int, sender: Device, recipient: Device, type_name: str) -> list[bytes]:
        """The messages of `type_name` that `sender` had delivered to `recipient` since `since`."""
        return [
            data
            for source, target, data in self.network.given[since:]
            if (source, target) == (sender.name, recipient.name) and self.owner.wire.read_any(data)[0] == type_name
        ]

    def announced(self, message: bytes) -> bytes:
        return self.owner.wire.read("AnnouncementWithLine", message)["announcement"]

    def announced_with_line(self, since: int, sender: Device, recipient: Device) -> list[bytes]:
        """The session announcements, addressed to no session, that `sender` sent with its line."""
        announcements = [
            self.announced(message) for message in self.messages(since, sender, recipient, "AnnouncementWithLine")
        ]
        return [data for data in announcements if self.owner.wire.read_any(data)[0] == "SessionAnnouncement"]


class AnswerSentAgainTest(unittest.TestCase):
    """Two group members between whom the answer of the first to the session of the second comes while they
    hold different group states of one epoch (format.md, Section 7.2)."""

    def setUp(self) -> None:
        self.group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        self.network = self.group.network
        self.first, self.second = self.group.members
        self.network.holds = self.group.answers_of(FIRST_NAME, SECOND_NAME)
        # The second hears the session of the first from its announcement to all devices.
        for device in (self.second, self.first):
            self.network.held.clear()
            device.start_session()
            self.network.run()
        (self.answer,) = self.taken_from_the_held()
        self.assertTrue(self.pipe_of(self.first, self.second).ready)
        self.assertFalse(self.pipe_of(self.second, self.first).ready)

    def taken_from_the_held(self) -> list[bytes]:
        held, self.network.held = self.network.held, []
        return [data for _, _, data in held]

    def give_the_second(self, *answers: bytes) -> list[str]:
        """Gives the second these answers of the first, and tells what it reports."""
        self.second.take_events()
        for answer in answers:
            self.second.receive(FIRST_NAME, answer)
        return kinds(self.second)

    @staticmethod
    def pipe_of(device: Device, other: Device) -> Any:
        return device.pipes[(other.reference, "pair")]

    def check_the_same_answer(self, answers: list[bytes]) -> None:
        """Each is the first answer, byte for byte, beside the line of the group state the first holds."""
        for answer in answers:
            message = self.group.owner.wire.read("AnnouncementWithLine", answer)
            self.assertEqual(message["announcement"], self.group.announced(self.answer))
            state = (message["group_state_epoch"], message["group_state_number"])
            self.assertEqual(state, self.first.state_order)

    def check_keys_on_both_sides(self) -> None:
        self.network.holds = lambda _sender, _recipient, _data: False
        self.network.run()
        for sender, receiver in ((self.first, self.second), (self.second, self.first)):
            self.assertTrue(self.pipe_of(sender, receiver).ready)
            receiver.receive(sender.name, sender.send_content(receiver.reference, "SetupPacketContent", {}))
            self.assertEqual(kinds(receiver)[-1], "content")

    def test_a_device_answers_again_once_it_takes_the_group_state(self) -> None:
        self.network.waiting[FIRST_NAME] = []
        self.group.next_state()
        self.assertIn("announcement_of_another_state", self.give_the_second(self.answer))
        self.assertFalse(self.pipe_of(self.second, self.first).ready)
        self.assertEqual(self.taken_from_the_held(), [])
        self.network.release(FIRST_NAME)
        again = self.taken_from_the_held()
        self.assertEqual(len(again), 1)
        self.check_the_same_answer(again)
        self.assertIn("pipe_ready", self.give_the_second(*again))
        self.assertNotIn("pipe_ready", self.give_the_second(*again))
        self.check_keys_on_both_sides()

    def test_a_device_answers_again_a_session_announced_again(self) -> None:
        self.network.waiting[SECOND_NAME] = []
        self.group.next_state()
        early = self.taken_from_the_held()
        self.assertEqual(len(early), 1)
        self.assertIn("announcement_of_another_state", self.give_the_second(*early))
        self.network.release(SECOND_NAME)
        self.assertIn("announcement_of_another_state", self.give_the_second(self.answer))
        again = self.taken_from_the_held()
        self.assertEqual(again, early)
        self.check_the_same_answer(again)
        # The same announcement brings the answer each time it comes, an answer never.
        session = self.second.with_line(self.second.session_announcement())
        answer = self.second.with_line(self.pipe_of(self.second, self.first).sent_announcement)
        for message, brought in ((session, again), (answer, []), (session, again)):
            self.first.receive(SECOND_NAME, message)
            self.network.run()
            self.assertEqual(self.taken_from_the_held(), brought)
        self.assertIn("pipe_ready", self.give_the_second(*again))
        self.check_keys_on_both_sides()
        self.network.holds = self.group.answers_of(FIRST_NAME, SECOND_NAME)
        self.first.receive(SECOND_NAME, session)
        self.network.run()
        self.assertEqual(self.taken_from_the_held(), [])

    def test_an_early_announcement_uses_up_no_answer(self) -> None:
        """Anyone shows the first the session of the second beside its line in a group state that the second
        does not hold yet: the answer to it is lost, that to the announcement of the second itself is not."""
        self.network.waiting[SECOND_NAME] = []
        self.group.next_state()
        self.taken_from_the_held()
        epoch, number = self.first.state_order
        early = self.group.owner.wire.write(
            "AnnouncementWithLine",
            {
                "header": {},
                "group_state_epoch": epoch,
                "group_state_number": number,
                "line": self.second.own_line,
                "announcement": self.second.session_announcement(),
            },
        )
        self.first.receive(HOST_ADDRESS, early)
        self.network.run()
        (answer,) = self.taken_from_the_held()
        self.assertIn("announcement_of_another_state", self.give_the_second(answer))
        self.network.release(SECOND_NAME)
        (again,) = self.taken_from_the_held()
        self.check_the_same_answer([again])
        self.assertIn("pipe_ready", self.give_the_second(again))
        self.check_keys_on_both_sides()

    def test_a_device_keeps_no_answer_of_an_open_pipe(self) -> None:
        self.give_the_second(self.answer)
        self.check_keys_on_both_sides()
        self.network.holds = self.group.answers_of(FIRST_NAME, SECOND_NAME)
        self.group.next_state()
        self.assertEqual(self.taken_from_the_held(), [])


class HostsAnswerSentAgainTest(unittest.TestCase):
    """The answer of a host to the session of a group member, when the group owner moves the host while the two do
    not hear all of each other (format.md, Sections 7.2, 7.4 and 11.6)."""

    def setUp(self) -> None:
        self.group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        self.network = self.group.network
        self.host = self.group.host
        self.member, self.new_host = self.group.members
        self.network.waiting[FIRST_NAME] = []

    def taken_from_the_waiting(self) -> list[tuple[bytes, bytes]]:
        waiting, self.network.waiting[FIRST_NAME] = self.network.waiting[FIRST_NAME], []
        return waiting

    def give_the_member(self, sender: Device, data: bytes) -> list[str]:
        """Gives the member one message, and the others what follows from it."""
        self.member.take_events()
        self.member.receive(sender.name, data)
        self.network.run()
        return kinds(self.member)

    def answers_of(self, sender: Device) -> list[bytes]:
        """The answers of `sender` that waited for the member; all else that waited is lost."""
        is_answer = self.group.answers_of(sender.name, FIRST_NAME)
        return [data for name, data in self.taken_from_the_waiting() if is_answer(name, FIRST_NAME, data)]

    def check_keys_on_both_sides(self, other: Device) -> None:
        for sender, receiver in ((self.member, other), (other, self.member)):
            receiver.receive(sender.name, sender.send_content(receiver.reference, "SetupPacketContent", {}))
            self.assertEqual(kinds(receiver)[-1], "content")

    def test_a_new_host_answers_again_beside_an_earlier_line(self) -> None:
        """The member learns of the new host from a HostLine in a group state that this host has left: it discarded
        the answer it could not check, and gets it again for the line in that earlier group state."""
        self.group.next_state(host=self.new_host)
        read = self.group.owner.wire.read_any
        (host_line,) = [data for _, data in self.taken_from_the_waiting() if read(data)[0] == "HostLine"]
        self.group.next_state(host=self.new_host)
        self.taken_from_the_waiting()
        self.member.start_session()
        self.network.run()
        (answer,) = self.answers_of(self.new_host)
        self.assertNotIn("pipe_ready", self.give_the_member(self.new_host, answer))
        self.taken_from_the_waiting()
        self.give_the_member(self.new_host, host_line)
        self.assertLess(self.member.state_order, self.new_host.state_order)
        self.assertEqual(self.answers_of(self.new_host), [answer])
        self.assertIn("pipe_ready", self.give_the_member(self.new_host, answer))
        self.network.release(FIRST_NAME)
        self.assertEqual(self.member.state_order, self.new_host.state_order)
        self.check_keys_on_both_sides(self.new_host)

    def test_a_former_host_answers_again_with_its_line(self) -> None:
        """The answer the host kept goes out again when it goes on as a group member, beside its line."""
        self.member.start_session()
        self.network.run()
        (answer,) = self.answers_of(self.host)
        number, place = self.group.number + NEXT_STATE_STEP, self.group.devices.index(self.new_host)
        full = self.group.owner.full_group_state(number, self.group.lines(self.group.devices), host=place)
        self.group.give_state(self.host, full)
        (again,) = self.answers_of(self.host)
        message = self.group.owner.wire.read("AnnouncementWithLine", again)
        self.assertEqual(message["announcement"], answer)
        self.assertEqual((message["group_state_epoch"], message["group_state_number"]), self.host.state_order)
        self.give_the_member(self.host, self.member.host_line_of(full, self.member.reference, []))
        self.assertEqual(self.member.state_order, self.host.state_order)
        self.assertIn("pipe_ready", self.give_the_member(self.host, again))
        self.network.release(FIRST_NAME)
        self.check_keys_on_both_sides(self.host)


class PermissionGivenBackTest(unittest.TestCase):
    """Two group members whose pipe a group state ends by their permissions, before the next links them again
    in the same epoch (format.md, Section 7.1)."""

    def begin(self) -> None:
        self.group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        self.members = self.group.members
        for sender, receiver in (self.members, reversed(self.members)):
            receiver.receive(sender.name, sender.send_content(receiver.reference, "SetupPacketContent", {}))

    def take(self, *, linked: bool, late: bytes | None) -> None:
        """Both take the next group state, the device `late` after the other."""
        group, names = self.group, [device.name for device in self.group.devices]
        apart = None if linked else (names.index(FIRST_NAME), names.index(SECOND_NAME))
        if late is not None:
            group.network.waiting[late] = []
        group.number += NEXT_STATE_STEP
        state = group.owner.full_group_state(group.number, group.lines(group.devices), unlinked=apart)
        group.give_state(group.host, state)
        if late is not None:
            group.network.release(late)

    def boot_counts(self) -> list[int]:
        return [device.boot_count for device in self.group.devices]

    def check_keys_on_both_sides(self) -> None:
        for sender, receiver in (self.members, reversed(self.members)):
            receiver.receive(sender.name, sender.send_content(receiver.reference, "SetupPacketContent", {}))
            self.assertEqual(kinds(receiver)[-1], "content")

    def test_a_device_whose_pipe_ended_begins_a_session(self) -> None:
        orders = (None, FIRST_NAME, SECOND_NAME)
        for late_apart, late_again in itertools.product(orders, orders):
            with self.subTest(apart=late_apart, again=late_again):
                self.begin()
                before = self.boot_counts()
                self.take(linked=False, late=late_apart)
                self.assertEqual(self.boot_counts(), before)
                ended = [device.lost_a_permission for device in self.group.devices]
                self.assertEqual(ended, [False, *(device.name != late_apart for device in self.members)])
                self.take(linked=True, late=late_again)
                self.assertEqual(
                    [after - count for after, count in zip(self.boot_counts(), before, strict=True)], ended
                )
                self.check_keys_on_both_sides()
                again = self.boot_counts()
                self.take(linked=True, late=None)
                self.assertEqual(self.boot_counts(), again)
                self.check_keys_on_both_sides()

    def test_a_pipe_that_ended_before_it_had_keys_counts_too(self) -> None:
        """One of the two begins a session, and the answers of the second are lost. A device that made an answer
        begins a new session, whether or not it had the keys; one that made none does not."""
        for beginner, begun in ((0, [False, True]), (1, [True, True])):
            for late_again in (FIRST_NAME, SECOND_NAME):
                with self.subTest(beginner=beginner, again=late_again):
                    self.begin()
                    network = self.group.network
                    network.holds = self.group.answers_of(SECOND_NAME, FIRST_NAME)
                    self.members[beginner].start_session()
                    network.run()
                    self.assertTrue(network.held)
                    network.holds = lambda _sender, _recipient, _data: False
                    _, *before = self.boot_counts()
                    self.take(linked=False, late=None)
                    self.take(linked=True, late=late_again)
                    _, *after = self.boot_counts()
                    self.assertEqual([count != earlier for count, earlier in zip(after, before, strict=True)], begun)
                    self.check_keys_on_both_sides()


class UpdatePacketTest(unittest.TestCase):
    def test_an_update_packet_carries_the_updates_it_is_given(self) -> None:
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        update = group.owner.key_update(advance=True)
        state = group.owner.full_group_state(FIRST_STATE, group.lines(group.devices))
        for updates, epoch in (([], 0), ([update], 1)):
            packet = group.host.update_of(state, member.reference, group.number, updates)
            member.receive(group.host.name, packet)
            self.assertEqual(member.state_order[0], epoch)


class DisplayNameTest(unittest.TestCase):
    """How the captured devices give each other display names (format.md, Sections 6.3 and 9.15)."""

    @staticmethod
    def names(device: Device, event: str = "display_name_taken") -> list[str]:
        """Whose names came to `device`, in order, by what became of them."""
        return [told["named_party"] for told in device.events if told["event"] == event]

    def test_the_host_names_the_group_and_the_member_after_a_certificate(self) -> None:
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        group.marked()
        group.host.certify_with({})
        group.network.run()
        self.assertEqual(self.names(member), ["group", "receiver"])
        self.assertEqual(member.own_name["name"], FIRST_NAME)
        group.host.send_display_names = False
        group.marked()
        group.host.certify_with({})
        group.network.run()
        self.assertEqual(self.names(member), [])

    def test_a_name_that_came_late_goes_to_whom_the_line_went(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        first, second = group.members
        name, first.own_name = first.own_name, None
        group.marked()
        first.start_session()
        second.start_session()
        group.host.send_display_names = False
        group.network.run()
        self.assertEqual(second.peers[first.reference].line_of_state, second.state_order)
        self.assertEqual(self.names(second), [])
        for _ in range(2):
            first.receive(group.host.name, group.host.display_name_to(first.reference, "receiver", {}))
            group.network.run()
        self.assertEqual(first.own_name, name)
        self.assertEqual(self.names(second), ["sender"])

    def test_a_name_that_is_not_the_one_in_the_line_is_refused(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        first, second = group.members
        group.marked()
        second.receive(first.name, first.display_name_to(second.reference, "sender", {"name": {"name": HOST_ADDRESS}}))
        second.receive(first.name, first.display_name_to(second.reference, "sender", {"named_party": "group"}))
        self.assertEqual(self.names(second, "display_name_refused"), ["sender", "group"])
        later = first.group_state["group_state_number"] + NEXT_STATE_STEP
        second.receive(first.name, first.display_name_to(second.reference, "sender", {"group_state_number": later}))
        self.assertEqual(kinds(second).count("display_name_of_another_state"), 1)
        second.peers[first.reference].line_of_state = None
        second.receive(first.name, first.display_name_to(second.reference, "sender", {}))
        self.assertEqual(self.names(second, "display_name_refused"), ["sender", "group", "sender"])
        self.assertEqual(self.names(second), [])

    def test_a_group_state_from_a_host_line_is_used_without_names(self) -> None:
        """The member asks once, for the certificate, whether names come or not (Section 9.11)."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        group.network.gone.add(FIRST_NAME)
        group.next_state()
        group.network.gone.remove(FIRST_NAME)
        group.host.send_display_names = False
        group.marked()
        member.start_session()
        group.network.run()
        self.assertEqual(member.state_order, group.host.state_order)
        self.assertTrue(member.certificate_in_session)
        self.assertFalse(member.asks_after_host_line)


class NewGroupStateTest(unittest.TestCase):
    """How the captured devices go from one group state to the next (format.md, Sections 7.4, 7.5, 9.7,
    9.11 and 9.13)."""

    def holds_line(self, holder: Device, other: Device) -> bool:
        return holder.peers[other.reference].line_of_state == holder.state_order

    def test_members_learn_lines_whoever_takes_the_state_first(self) -> None:
        for later in (FIRST_NAME, SECOND_NAME, None):
            with self.subTest(later=later):
                group = JoinedGroup((FIRST_NAME, SECOND_NAME))
                first, second = group.members
                announced = {device.name: device.session_announcement() for device in group.members}
                mark = group.marked()
                if later is not None:
                    group.network.waiting[later] = []
                group.next_state()
                if later is not None:
                    group.network.release(later)
                for sender, receiver in ((first, second), (second, first)):
                    again = group.messages(mark, sender, receiver, "AnnouncementWithLine")
                    self.assertEqual([group.announced(message) for message in again], [announced[sender.name]])
                    self.assertTrue(self.holds_line(sender, receiver))
                    pipe = sender.pipes[(receiver.reference, "pair")]
                    self.assertIn(pipe.line_packets_sent[sender.state_order], (1, NEXT_STATE_STEP))
                    self.assertEqual(kinds(sender).count("session_announced_again"), 1)

    def test_a_session_is_announced_again_with_the_same_bytes(self) -> None:
        """Where a signature over the same bytes differs each time, the announcement is kept, not
        signed again (Section 7.5)."""
        sign = EcdsaP256.sign
        made: collections.Counter[bytes] = collections.Counter()

        def sign_differently(scheme: EcdsaP256, private_key: bytes, message: bytes) -> bytes:
            signature = sign(scheme, private_key, message)
            made[message] += 1
            return high_s(signature) if made[message] > 1 else signature

        with mock.patch.object(EcdsaP256, "sign", sign_differently):
            group = JoinedGroup((FIRST_NAME, SECOND_NAME))
            first, second = group.members
            announced = group.announced_with_line(0, first, second)[-1]
            mark = group.marked()
            group.next_state()
        self.assertEqual(group.announced_with_line(mark, first, second), [announced])

    def test_a_new_device_shows_its_first_line_to_the_members(self) -> None:
        """A new device announced its session to the host alone: with the first group state that names
        it, it announces the same session once to every device, and its pipes with the group members
        open in that session, also when it takes the group state last."""
        for late in (False, True):
            with self.subTest(late=late):
                group = JoinedGroup((FIRST_NAME,))
                (member,) = group.members
                new_device = Device(STATE_SUITE, THIRD_NAME, THIRD_NAME)
                group.network.devices[THIRD_NAME] = new_device
                new_device.accept_code(group.host.issue_code(), THIRD_NAME)
                group.network.run()
                group.devices.append(new_device)
                announced, sessions = new_device.session_announcement(), new_device.boot_count
                mark = group.marked()
                if late:
                    group.network.waiting[THIRD_NAME] = []
                group.next_state()
                if late:
                    group.network.release(THIRD_NAME)
                self.assertEqual(group.announced_with_line(mark, new_device, member), [announced])
                self.assertEqual(new_device.boot_count, sessions)
                self.check_open_both_ways(new_device, member)

    def check_open_both_ways(self, one: Device, other: Device) -> None:
        """Each holds the line of the other in its group state, and opens a packet from it."""
        for sender, receiver in ((one, other), (other, one)):
            self.assertTrue(self.holds_line(sender, receiver))
            receiver.receive(sender.name, sender.send_content(receiver.reference, "SetupPacketContent", {}))
            self.assertEqual(kinds(receiver)[-1], "content")

    def test_a_former_host_shows_its_line_to_the_members(self) -> None:
        """The host announced its session without a line: named as a group member, it announces the
        same session once with its line; the new host, which the group members know from its
        HostLine, does not. The former host takes the group state from the new host or, before it,
        whole from the group owner."""
        for told_by_the_owner in (False, True):
            with self.subTest(told_by_the_owner=told_by_the_owner):
                group = JoinedGroup((FIRST_NAME, SECOND_NAME))
                former, (member, new_host) = group.host, group.members
                announced = former.session_announcement()
                mark = group.marked()
                if told_by_the_owner:
                    number, host = group.number + NEXT_STATE_STEP, group.devices.index(new_host)
                    group.give_state(
                        former, group.owner.full_group_state(number, group.lines(group.devices), host=host)
                    )
                group.next_state(host=new_host)
                self.assertEqual(group.announced_with_line(mark, former, member), [announced])
                self.assertEqual(group.announced_with_line(mark, new_host, member), [])
                self.check_open_both_ways(former, member)

    def test_an_owner_key_the_group_did_not_promise_is_refused(self) -> None:
        """An owner key update that reveals another key than `recovery_key_hash` names, right in
        every other way: neither the host nor a group member moves with it (Section 6.5)."""
        group = JoinedGroup((FIRST_NAME,))
        host, (member,) = group.host, group.members
        update = group.owner.key_update(revealed=FRESH_KEY)
        failed = [name for name, passed in link_checks(host.wire, group.owner.group, update).items() if not passed]
        self.assertEqual(failed, ["hash"])
        group.give_state(host, update)
        self.assertEqual(host.epoch, 0)
        self.assertIn("owner_message_refused", kinds(host))
        self.assertIsNone(member.group_reached([member.wire.read("OwnerKeyUpdate", update)]))

    def test_a_group_state_nothing_confirmed_is_refused(self) -> None:
        """A member that moved by the update alone takes the first group state of the epoch only under an owner
        key that the confirming key of its Group confirmed, and signed with that key (Section 6.10)."""
        group = self.moved_by_the_update_alone()
        (member,) = group.members
        other_epoch, epoch = {"group": {"epoch": 0}}, {"group": {"epoch": member.epoch}}
        broken = {"confirming_signature": FLIP}
        for confirmation in (
            *({"signing": key} for key in (NAMED_KEY, CURRENT_KEY, PREVIOUS_KEY, FRESH_KEY)),
            {"signing": PREVIOUS_KEY, "confirmed": PREVIOUS_KEY},
            {"changes": other_epoch},
            {"changes": other_epoch, "signed_changes": epoch},
            {"signed_changes": broken},
        ):
            self.check_brings(group, FIRST_GROUP_STATE, {"confirmation": confirmation}, taken=False)
        for signing in (NAMED_KEY, CONFIRMING_KEY, PREVIOUS_KEY, FRESH_KEY):
            self.check_brings(group, FIRST_GROUP_STATE, {"signing": signing}, taken=False)
        self.check_brings(group, FIRST_GROUP_STATE, {}, taken=True)

    def test_a_second_owner_key_of_an_epoch_is_refused(self) -> None:
        """The first group state a member takes in an epoch fixes the owner key of it, also one that a thief of
        the confirming key confirmed (Section 6.1); the group copy is not compared with it (Section 11.5)."""
        second = {"confirmation": {"confirmed": FRESH_KEY}}
        group = self.moved_by_the_update_alone()
        (member,) = group.members
        self.check_brings(group, FIRST_GROUP_STATE, second, taken=True)
        later = FIRST_GROUP_STATE + NEXT_STATE_STEP
        self.check_brings(group, later, {}, taken=False)
        full = group.owner.full_group_state(later, group.lines(group.devices), **second)
        copied = group.owner.group_copy(full, [])
        self.assertIsNone(group_copy.failed_check(member, copied, group.owner.owner_key(NAMED_KEY)))
        absent = group.owner.full_group_state(later, group.lines([group.host]))
        member.receive(b"anyone", member.host_line_of(absent, member.reference, []))
        self.assertIsNotNone(member.own_line)

    def test_a_host_seals_the_update_of_any_group_state(self) -> None:
        group = JoinedGroup((FIRST_NAME,))
        host, (member,) = group.host, group.members
        held, later = group.number, group.number + NEXT_STATE_STEP
        lines = group.lines(group.devices)
        for named, told in ((FRESH_KEY, "group_state_update_refused"), (CURRENT_KEY, "group_state_taken")):
            full = group.owner.full_group_state(later, lines, confirmation={"confirmed": named})
            member.take_events()
            member.receive(HOST_ADDRESS, host.update_of(full, member.reference, held, []))
            self.assertIn(told, kinds(member))
        self.assertEqual((member.state_order, host.state_order), ((0, later), (0, held)))

    def test_an_update_packet_with_later_tails_is_signed_over_them(self) -> None:
        """As a bootstrap packet with them (Section 3.3): the group state in it reads with the same fields as
        without the tails, and the owner signature covers them."""
        for tail, inner_tail in ((b"tail", b""), (b"", b"tail"), (b"tail", b"t")):
            with self.subTest(tail=tail, inner_tail=inner_tail):
                group = JoinedGroup((FIRST_NAME,))
                host, (member,), owner = group.host, group.members, group.owner
                honest = host.group_state_update(member.reference, group.number)
                content = owner.content_with_tails(honest, host.group_state, tail, inner_tail)
                self.assertEqual(len(content), len(honest) + len(tail) + len(inner_tail))
                read = member.wire.read("GroupStateUpdatePacketContent", content)["group_state"]
                self.assertEqual(read["root"], host.group_state["root"])
                state = content[honest.index(member.wire.write("GroupState", host.group_state)) :]
                state = state[: length_of(state)]
                key = read["owner_key_confirmation"]["owner_key"]
                self.assertTrue(member.wire.verifies("GroupState", state, key, owner.group, by_owner=True))

    def moved_by_the_update_alone(self) -> JoinedGroup:
        """A host and one member in an epoch of which neither holds a group state."""
        group = JoinedGroup((FIRST_NAME,))
        update = group.owner.key_update(advance=True)
        for device in group.devices:
            device.pass_epoch(update)
        group.network.run()
        return group

    def check_brings(self, group: JoinedGroup, number: int, made_with: dict[str, Any], *, taken: bool) -> None:
        """The member of `group` is given the HostLine of the group state `number` made with `made_with`."""
        (member,) = group.members
        full = group.owner.full_group_state(number, group.lines(group.devices), **made_with)
        before = member.state_order
        member.receive(b"anyone", member.host_line_of(full, member.reference, []))
        self.assertEqual(member.state_order, (member.epoch, number) if taken else before, made_with)

    def test_a_removed_member_gets_nothing_sealed(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME, THIRD_NAME))
        first, second, removed = group.members
        mark = group.marked()
        group.next_state([group.host, first, second])
        for sender in (group.host, first, second):
            self.assertEqual(group.messages(mark, sender, removed, rules.PACKET_TYPE), [])
        self.assertTrue(self.holds_line(first, second))
        self.assertTrue(self.holds_line(second, first))

    def group_with_a_removed_member(self) -> tuple[JoinedGroup, Device, Device]:
        """A group whose first member missed the group state that removes it, and what it needs to be told."""
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        removed, member = group.members
        group.host.answer_unknown_keys = True
        group.network.gone.add(removed.name)
        group.next_state([group.host, member])
        return group, group.host, removed

    def answers(self, host: Device, message: bytes) -> list[tuple[str, dict[str, Any]]]:
        """What `host` sends back to the address `message` came from."""
        host.take_outputs()
        host.receive(ANYONE_ADDRESS, message)
        return [
            host.wire.read_any(data)
            for destination, data in host.take_outputs()
            if destination == {"kind": "reply", "address": ANYONE_ADDRESS}
        ]

    def check_told_once(self, host: Device, removed: Device) -> bytes:
        """The host answers the session of `removed` once in each step; gives its HostLine."""
        announcement = removed.with_line(removed.session_announcement())
        ((type_name, notice),) = self.answers(host, announcement)
        self.assertEqual(type_name, "KeyNotInGroup")
        session = removed.require_session().reference
        self.assertEqual((notice["device"], notice["session"]), (removed.reference, session))
        self.assertEqual(self.answers(host, announcement), [])
        shown = removed.announcement_with_state()
        ((type_name, shows_absence),) = self.answers(host, shown)
        self.assertEqual((type_name, shows_absence["own_line"]), ("HostLine", []))
        self.assertEqual(self.answers(host, shown), [])
        return host.wire.write("HostLine", shows_absence)

    def test_the_host_answers_each_session_of_a_removed_member_once(self) -> None:
        _, host, removed = self.group_with_a_removed_member()
        former = removed.with_line(removed.session_announcement())
        self.check_told_once(host, removed)
        removed.start_session()
        host_line = self.check_told_once(host, removed)
        self.assertEqual(self.answers(host, former), [])
        # In a session of its own that is new, the host answers the same session of the device once more.
        host.start_session()
        self.check_told_once(host, removed)
        removed.receive(ANYONE_ADDRESS, host_line)
        self.assertEqual(removed.state_order, host.state_order)
        self.assertIsNone(removed.own_line)

    def test_the_two_steps_of_a_removal_notice_are_counted_apart(self) -> None:
        _, host, removed = self.group_with_a_removed_member()
        ((type_name, _),) = self.answers(host, removed.announcement_with_state())
        self.assertEqual(type_name, "HostLine")
        ((type_name, _),) = self.answers(host, removed.session_announcement())
        self.assertEqual(type_name, "KeyNotInGroup")

    def test_the_host_counts_a_session_for_the_key_that_announces_it(self) -> None:
        """A KeyNotInGroup answers an announcement nothing checked: one that names another key with the same
        session is of another device, and one of a device the group state names gets none."""
        group, host, removed = self.group_with_a_removed_member()
        announcement = removed.session_announcement()
        self.assertEqual(len(self.answers(host, announcement)), 1)
        value = host.wire.read("SessionAnnouncement", announcement)
        other = host.wire.write("SessionAnnouncement", merge(value, {"device": FLIP}))
        self.assertEqual(len(self.answers(host, other)), 1)
        self.assertEqual(self.answers(host, other), [])
        _, member = group.members
        self.assertEqual(self.answers(host, member.session_announcement()), [])

    def test_the_host_shows_no_removal_for_what_fails_a_check(self) -> None:
        _, host, removed = self.group_with_a_removed_member()
        shown = host.wire.read("AnnouncementWithState", removed.announcement_with_state())
        for changes in (
            {"group_state": {"owner_signature": FLIP}},
            {"line": {"proof": {"path": [FLIP] * len(shown["line"]["proof"]["path"])}}},
            {"announcement": FLIP},
        ):
            with self.subTest(changes=changes):
                changed = host.wire.write("AnnouncementWithState", merge(shown, changes))
                self.assertEqual(self.answers(host, changed), [])
        self.assertEqual(len(self.answers(host, removed.announcement_with_state())), 1)

    def test_a_new_host_brings_the_members_to_its_group_state(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        member, new_host = group.members
        group.network.gone.add(HOST_ADDRESS)
        mark = group.marked()
        group.next_state(host=new_host)
        self.assertEqual(len(group.messages(mark, new_host, member, "HostLine")), 1)
        self.check_member_of(member, new_host)

    def check_member_of(self, member: Device, host: Device) -> None:
        """`member` holds the group state of `host`, its names and its certificate."""
        self.assertEqual(member.state_order, host.state_order)
        self.assertTrue(member.certificate_in_session)
        self.assertEqual(member.certificate["host_number"], host.host.host_number)
        self.assertEqual(member.own_name["name"], member.name)
        self.assertIsNotNone(member.host_pipe())

    def test_a_member_that_missed_it_is_brought_by_its_next_session(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        member, new_host = group.members
        group.network.gone.update((HOST_ADDRESS, FIRST_NAME))
        group.next_state(host=new_host)
        group.network.gone.remove(FIRST_NAME)
        mark = group.marked()
        member.start_session()
        group.network.run()
        self.assertEqual(len(group.messages(mark, new_host, member, "HostLine")), 1)
        addressed = group.messages(mark, new_host, member, "AddressedSessionAnnouncement")
        self.assertEqual(addressed, [addressed[0]] * NEXT_STATE_STEP)
        self.check_member_of(member, new_host)
        # A device whose key the host revokes gets no HostLine.
        group.network.gone.add(FIRST_NAME)
        group.next_state(host=new_host)
        new_host.certify_with({"revoked": {"devices": [member.reference]}})
        group.network.gone.remove(FIRST_NAME)
        mark = group.marked()
        member.start_session()
        group.network.run()
        self.assertEqual(group.messages(mark, new_host, member, "HostLine"), [])

    def test_owner_key_updates_bring_host_and_members_to_the_next_epoch(self) -> None:
        for change_host in (False, True):
            with self.subTest(change_host=change_host):
                group = JoinedGroup((FIRST_NAME, SECOND_NAME))
                member, other = group.members
                host = other if change_host else group.host
                before = group.owner.group
                update = group.owner.key_update(advance=True)
                devices = group.devices
                state = group.owner.full_group_state(
                    group.number + NEXT_STATE_STEP, group.lines(devices), host=devices.index(host)
                )
                after, group.owner.group = group.owner.group, before
                sessions = host.boot_count
                mark = group.marked()
                group.give_state(host, update, state)
                group.owner.group = after
                self.assertEqual((host.epoch, host.boot_count), (1, sessions + 1))
                # A new host brings the members at once, the same host with their next announcement.
                self.assertEqual(member.epoch, 1 if change_host else 0)
                member.start_session()
                group.network.run()
                brought = group.messages(mark, host, member, "HostLine")
                self.assertEqual(len(brought), 1)
                carried = member.wire.read("HostLine", brought[0])["owner_key_updates"]
                self.assertEqual([link["group"] for link in carried], [before])
                self.check_member_of(member, host)

    def test_a_host_and_a_member_hold_a_pipe_after_the_update_alone(self) -> None:
        """Both take the owner key update on its own: they begin sessions in the next epoch, hold a
        pipe there, and the host still hosts the group state of the epoch they left."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        held = member.state_order
        update = group.owner.key_update(advance=True)
        for device in (group.host, member):
            device.pass_epoch(update)
        group.network.run()
        self.assertEqual([device.epoch for device in (group.host, member)], [1, 1])
        for device, peer in ((group.host, member), (member, group.host)):
            pipe = device.pipe_with(peer.reference)
            self.assertEqual(pipe.group["epoch"], 1)
        self.assertEqual((member.state_order, group.host.state_order), (held, held))
        sessions = group.host.boot_count
        group.host.pass_epoch(update)
        self.assertEqual((group.host.epoch, group.host.boot_count), (1, sessions))

    def test_a_pipe_of_a_later_epoch_carries_nothing_of_a_group_state(self) -> None:
        """Every device took the owner key update on its own and holds the group state of the epoch
        before: under the keys of the new epoch a line packet is of another group state, whatever its
        number, and the host leaves a state request unanswered (Sections 9.5, 9.11 and 9.13)."""
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        host, (receiver, sender) = group.host, group.members
        update = group.owner.key_update(advance=True)
        group.marked()
        for device in group.devices:
            device.pass_epoch(update)
        group.network.run()
        self.assertNotIn("line_packet_of_another_state", kinds(receiver))
        sender.line_packet_to(receiver.reference)
        sender.send_content(host.reference, "StateRequestPacketContent", {})
        group.network.run()
        self.assertIn("line_packet_of_another_state", kinds(receiver))
        self.assertIn("state_request_of_a_later_epoch", kinds(host))
        self.assertNotIn("group_state_update_came", kinds(sender))

    def test_the_host_gives_back_the_number_of_a_state_request(self) -> None:
        """The host does not compare the number a group member names with its own (Section 9.11)."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        for number in (group.number, group.number + NEXT_STATE_STEP):
            member.send_content(group.host.reference, "StateRequestPacketContent", {"group_state_number": number})
            group.network.run()
            named = [event["names_number"] for event in member.events if event["event"] == "group_state_update_came"]
            self.assertEqual(named[-1:], [number])

    def behind_in_the_epoch_of_the_host(self, *, host_state_missed: bool) -> tuple[JoinedGroup, Device, Device]:
        """A host and a group member that both took an owner key update on its own; with
        `host_state_missed` the member missed a group state of the epoch before it."""
        group = JoinedGroup((FIRST_NAME,))
        host, (member,) = group.host, group.members
        group.network.gone.add(FIRST_NAME)
        if host_state_missed:
            group.next_state()
        update = group.owner.key_update(advance=True)
        for device in (host, member):
            device.pass_epoch(update)
        group.network.run()
        return group, host, member

    def test_an_equal_number_of_an_earlier_epoch_is_an_earlier_state(self) -> None:
        """The host holds a group state of its epoch; a group member of the same epoch announces its line
        in a group state of the epoch before, under the same number. The host brings it with a HostLine
        (Section 7.4)."""
        group, host, member = self.behind_in_the_epoch_of_the_host(host_state_missed=False)
        group.give_state(host, group.owner.full_group_state(group.number, group.lines(group.devices)))
        group.network.gone.remove(FIRST_NAME)
        self.assertEqual((host.state_order, member.state_order), ((1, group.number), (0, group.number)))
        self.assertEqual((host.epoch, member.epoch), (1, 1))
        mark = group.marked()
        member.start_session()
        group.network.run()
        self.assertEqual(len(group.messages(mark, host, member, "HostLine")), 1)
        self.check_member_of(member, host)

    def test_a_named_device_without_a_line_is_shown_the_host(self) -> None:
        """A device that the host bootstrapped announces itself without a line. The host sends it no
        HostLine while no group state names it; once one does whose update packet was lost, the
        HostLine brings it (Sections 7.4 and 9.9)."""
        group = JoinedGroup((FIRST_NAME,))
        host, new = group.host, Device(STATE_SUITE, SECOND_NAME, SECOND_NAME)
        group.devices.append(new)
        group.network.devices[new.name] = new
        new.bind_group(group.owner.group)
        new.accept_code(host.issue_code(), new.name)
        group.network.run()
        for is_named in (False, True):
            if is_named:
                group.network.gone.add(new.name)
                group.next_state()
                group.network.gone.remove(new.name)
            mark = group.marked()
            new.start_session()
            group.network.run()
            self.assertEqual(len(group.messages(mark, host, new, "HostLine")), int(is_named))
            self.assertEqual(new.own_line is not None, is_named)
        self.check_member_of(new, host)

    def test_a_host_line_waits_for_a_group_state_the_member_can_check(self) -> None:
        """The host holds a group state of the epoch before that of the member's announcement: it owes the
        HostLine until the group owner gives it one of that epoch (Section 7.4)."""
        group, host, member = self.behind_in_the_epoch_of_the_host(host_state_missed=True)
        host.send_certificates = False
        group.network.gone.remove(FIRST_NAME)
        self.assertLess(member.state_order, host.state_order)
        mark = group.marked()
        member.start_session()
        group.network.run()
        self.assertEqual(group.messages(mark, host, member, "HostLine"), [])
        group.give_state(host, group.owner.full_group_state(FIRST_GROUP_STATE, group.lines(group.devices)))
        self.assertEqual(len(group.messages(mark, host, member, "HostLine")), 1)
        self.assertEqual(member.state_order, (1, FIRST_GROUP_STATE))

    def test_a_member_takes_the_line_of_its_own_group_state_alone(self) -> None:
        """Under one number, the line of a group state of an earlier epoch is passed over, and that of a
        later epoch is answered with a state request to the host (Section 7.5)."""
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        receiver, sender = group.members
        epoch, number = receiver.state_order
        for step, asks in ((-1, 0), (1, 1)):
            receiver.take_events()
            mark = group.marked()
            self.assertTrue(receiver.passes_over_line_of((epoch + step, number), sender.reference))
            self.assertEqual(kinds(receiver)[:1], ["announcement_of_another_state"])
            group.network.run()
            self.assertEqual(len(group.messages(mark, receiver, group.host, rules.PACKET_TYPE)), asks)
        self.assertFalse(receiver.passes_over_line_of((epoch, number), sender.reference))

    def test_a_host_line_carries_the_updates_a_test_gives(self) -> None:
        """A HostLine made with the owner key update to the epoch of its group state brings the group
        member there; without it the member stays (Section 7.4)."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        update = group.owner.key_update(advance=True)
        state = group.owner.full_group_state(FIRST_GROUP_STATE, group.lines(group.devices))
        for updates, reached in (([], 0), ([update], 1)):
            member.receive(b"anyone", group.host.host_line_of(state, member.reference, updates))
            self.assertEqual(member.epoch, reached)
        self.assertEqual(member.state_order, (1, FIRST_GROUP_STATE))

    def test_a_removed_member_bootstraps_again_with_its_key(self) -> None:
        """A host that a test drives admits a device with a key the group state named before, which an
        honest device does not ask for (Section 7.6)."""
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        removed, member = group.members
        group.next_state([group.host, member])
        self.assertIsNone(group.host.line_of(removed.reference))
        group.host.take_admission_requests()
        removed.accept_code(group.host.issue_code(), removed.name)
        group.network.run()
        (request,) = group.host.take_admission_requests()
        self.assertEqual(request["new_device_key"], removed.public_key)
        group.next_state()
        self.assertEqual(removed.state_order, group.host.state_order)

    def test_a_host_line_of_any_group_state_names_whom_a_test_wants(self) -> None:
        """A HostLine made from a full group state that the host has not taken names the host itself
        as the receiver; the one for the group member brings that member to the group state."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        group.number += NEXT_STATE_STEP
        state = group.owner.full_group_state(group.number, group.lines(group.devices))
        value = member.wire.read("HostLine", member.host_line_of(state, group.host.reference, []))
        self.assertEqual(value["own_line"][0], value["host_line"])
        self.assertEqual(value["own_line"][0]["line"]["member_key"], group.host.public_key)
        copied = {"copy": group.owner.group_copy(state, []).hex()}
        self.assertEqual(Server.full_group_state_in(member, copied), state)
        member.receive(b"anyone", group.host.host_line_of(state, member.reference, []))
        self.assertEqual(member.state_order, (0, group.number))
        self.assertLess(group.host.state_order, member.state_order)

    def test_a_member_two_epochs_behind_is_shown_what_a_test_changes(self) -> None:
        """A member that missed two owner key updates holds a pipe with the host in its own epoch; the
        update packet and the HostLine a test asks for carry both links, and each change is in the
        one place it names. The honest ones bring the member two epochs forward."""
        for by_packet in (False, True):
            group = JoinedGroup((FIRST_NAME,))
            host, (member,) = group.host, group.members
            host.send_updates = host.send_host_lines = False
            group.network.gone.add(FIRST_NAME)
            for _ in range(TWO_EPOCHS):
                before = group.owner.group
                update = group.owner.key_update(advance=True)
                group.number += NEXT_STATE_STEP
                state = group.owner.full_group_state(group.number, group.lines(group.devices))
                after, group.owner.group = group.owner.group, before
                group.give_state(host, update, state)
                group.owner.group = after
            group.network.gone.remove(FIRST_NAME)
            member.start_session()
            group.network.run()
            self.assertEqual((host.epoch, member.epoch), (TWO_EPOCHS, 0))
            pipe = host.pipes[(member.reference, "pair")]
            self.assertTrue(pipe.ready)
            self.assertEqual(pipe.group["epoch"], 0)
            links = host.group_state_update_value(member.reference, 0)["owner_key_updates"]
            self.assertEqual(len(links), TWO_EPOCHS)
            outsider = bytes((member.reference[0] ^ FIRST_BYTE_FLIP,)) + member.reference[1:]
            wire, (_, held) = member.wire, member.state_order
            told = "host_line_refused"
            for changes in (
                {"owner_key_updates": [{}, {"owner_signature": FLIP}]},
                {"group_state": {"owner_signature": FLIP}},
                {"host_line": {"proof": {"path": [FLIP]}}},
                {"own_line": [{"proof": {"path": [FLIP]}}]},
            ):
                member.take_events()
                member.receive(HOST_ADDRESS, host.host_line_message(member.reference, changes, carry_updates=True))
                self.assertEqual((kinds(member), member.epoch), ([told], 0))
            lent = host.host_line_message(member.reference, {}, carry_updates=True, own_line_of=host.reference)
            self.assertEqual(wire.read("HostLine", lent)["own_line"][0]["line"]["member_key"], host.public_key)
            member.take_events()
            member.receive(HOST_ADDRESS, lent)
            self.assertEqual((kinds(member), member.epoch), ([told], 0))
            proven = from_changes(to_changes(host.proven_line(host.line_held_by(member.reference))))
            self.assertEqual(proven["line"]["member_key"], member.public_key)
            lent = host.host_line_message(member.reference, {"host_line": proven}, carry_updates=True)
            self.assertRaises(FormatError, wire.read, "HostLine", lent)
            self.assertTrue(host.update_to(member.reference, {}, {}, held, absent=outsider))
            self.assertTrue(host.update_to(member.reference, {}, {}, held, own_line_of=host.reference))
            honest = host.host_line_message(member.reference, {}, carry_updates=True)
            member.receive(HOST_ADDRESS, host.update_to(member.reference, {}, {}, held) if by_packet else honest)
            self.assertEqual(member.epoch, TWO_EPOCHS)

    def test_a_pipe_made_again_takes_a_new_encapsulation(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        first, second = group.members
        names = [device.name for device in group.devices]
        apart = (names.index(FIRST_NAME), names.index(SECOND_NAME))
        used = self.encapsulations(group, first, second)
        self.assertTrue(used)
        for unlinked in (apart, None):
            group.number += NEXT_STATE_STEP
            mark = len(group.network.given)
            state = group.owner.full_group_state(group.number, group.lines(group.devices), unlinked=unlinked)
            group.give_state(group.host, state)
            self.assertEqual((second.reference, "pair") in first.pipes, unlinked is None)
        again = self.encapsulations(group, first, second, mark)
        self.assertTrue(again)
        self.assertFalse(used & again)

    def test_the_host_seals_evidence_about_another_member(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        copied, receiver = group.members
        packet = group.host.evidence_packet_to(receiver.reference, copied.evidence())
        receiver.take_events()
        receiver.receive(HOST_ADDRESS, packet)
        self.assertEqual(
            [event["type"] for event in receiver.take_events() if "type" in event], ["EvidencePacketContent"]
        )

    def test_a_first_host_is_named_as_a_member_of_another(self) -> None:
        """A device bound to a Group as its first host takes the first group state from the HostLine
        of the device that group state names as host."""
        owner = Owner(STATE_SUITE, b"owner")
        host, first = Device(STATE_SUITE, b"host", HOST_ADDRESS), Device(STATE_SUITE, b"first", FIRST_NAME)
        for device in (host, first):
            device.bind_group(owner.group)
            device.start_session()
        state = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host"), (first.public_key, b"first")])
        host.take_from_owner([state])
        self.assertTrue(host.is_host)
        line = host.host_line_message(first.reference, {}, carry_updates=True)
        value = host.wire.read("HostLine", line)
        self.assertEqual(value["owner_key_updates"], [])
        self.assertEqual(value["own_line"][0]["line"]["member_key"], first.public_key)

    def encapsulations(self, group: JoinedGroup, sender: Device, recipient: Device, since: int = 0) -> set[bytes]:
        announced = [
            group.announced(message) for message in group.messages(since, sender, recipient, "AnnouncementWithLine")
        ]
        read = [sender.wire.read_any(message) for message in announced]
        return {value["encapsulation"] for type_name, value in read if type_name == "AddressedSessionAnnouncement"}

    def test_the_host_answers_no_state_request_when_a_test_says_so(self) -> None:
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        group.host.send_updates = False
        group.next_state()
        self.assertIn("state_request_taken", kinds(group.host))
        self.assertLess(member.state_order, group.host.state_order)
        group.host.send_updates = True
        member.send_content(group.host.reference, "StateRequestPacketContent", {})
        group.network.run()
        self.check_member_of(member, group.host)

    def test_the_host_takes_only_what_the_group_owner_signed(self) -> None:
        group = JoinedGroup((FIRST_NAME,))
        host, owner = group.host, group.owner
        lines, number = group.lines(group.devices), group.number + NEXT_STATE_STEP
        held = host.state_order
        names = {"group_name": {"salt": FLIP}}
        first_line = [{"display_name_hash": FLIP}, {}]
        changed = (
            {"full_changes": {"group_state": {"owner_signature": FLIP}}},
            {"full_changes": {"group_state": {"application_data_hash": FLIP}}},
            {"full_changes": {"display_names": names}},
            {"full_changes": {"lines": first_line}},
            {"state_changes": {"root": FLIP}},
            {"state_changes": {"key_root": FLIP}},
        )
        for changes in changed:
            with self.subTest(changes=changes):
                group.give_state(host, owner.full_group_state(number, lines, **changes))
                self.assertEqual(host.state_order, held)
                self.assertIn("owner_message_refused", kinds(host))
        given = {"application_data_hash": bytes([FIRST_BYTE_FLIP]) * len(host.group_state["application_data_hash"])}
        group.give_state(host, owner.full_group_state(number, lines, state_changes=given))
        self.assertGreater(host.state_order, held)
        for device in group.devices:
            self.assertEqual(Server.state(device, {})["application_data_hash"], given["application_data_hash"].hex())

    def test_a_second_addressed_announcement_gives_other_keys(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        sender, receiver = group.members
        sender.announcement(receiver.reference, {})
        for variant, step in ((SECOND_ANNOUNCEMENT, "packet_not_opened"), ("", "content")):
            packet = sender.send_content(receiver.reference, "SetupPacketContent", {}, variant=variant)
            receiver.receive(sender.name, packet)
            self.assertEqual(kinds(receiver)[-1], step)

    def test_an_announcement_completes_a_pipe_the_other_side_answered(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        sender, receiver = group.members
        sender.answer_announcements = False
        sender.start_session()
        group.network.run()
        with self.assertRaises(ValueError):
            sender.pipe_with(receiver.reference)
        receiver.receive(sender.name, sender.announcement(receiver.reference, {}))
        group.network.run()
        packet = sender.send_content(receiver.reference, "SetupPacketContent", {})
        receiver.receive(sender.name, packet)
        self.assertEqual(kinds(receiver)[-1], "content")


def evidence_checks(wire: Wire, data: bytes) -> dict[str, bool]:
    """The checks of Section 7.3 on copied key evidence."""
    value = wire.read("CopiedKeyEvidence", data)
    key = value["device_key"]
    pairs = [(item["group"], item["announcement"]) for item in (value["first"], value["second"])]
    announced = [wire.read("SessionAnnouncement", announcement) for _, announcement in pairs]
    return {
        "devices": all(item["device"] == wire.key_reference(key) for item in announced),
        "epochs": all(item["epoch"] == group["epoch"] for item, (group, _) in zip(announced, pairs, strict=True)),
        "boot_counts": announced[0]["boot_count"] == announced[1]["boot_count"],
        "session_keys": announced[0]["session_key"] != announced[1]["session_key"],
        "signatures": all(
            wire.verifies("SessionAnnouncement", announcement, key, group) for group, announcement in pairs
        ),
    }


def proof_checks(wire: Wire, recovery_key: bytes, data: bytes) -> dict[str, bool]:
    """The checks of Section 6.9 on a recovery key proof, with the key the application gives."""
    value = wire.read("RecoveryKeyProof", data)
    named = wire.write("RecoveryKey", {"cipher_suite": wire.suite_number, "public_key": recovery_key})
    return {
        "hash": wire.ref(RECOVERY_KEY, named) == value["group"]["recovery_key_hash"],
        "signature": wire.verifies("RecoveryKeyProof", data, recovery_key, value["group"], by_owner=True),
    }


def link_checks(wire: Wire, group: dict[str, Any], data: bytes) -> dict[str, bool]:
    """The checks of Section 6.5 on an owner key update for a device that holds `group`."""
    value = wire.read("OwnerKeyUpdate", data)
    return key_checks(wire, group, data, "OwnerKeyUpdate", value, value["confirming_key"])


def closure_checks(wire: Wire, group: dict[str, Any], data: bytes) -> dict[str, bool]:
    """The checks of Section 6.6 on a group closure for a device that holds `group`."""
    value = wire.read("GroupClosure", data)
    return key_checks(wire, group, data, "GroupClosure", value, value["closing_key"])


def key_checks(
    wire: Wire, group: dict[str, Any], data: bytes, type_name: str, value: dict[str, Any], key: dict[str, Any]
) -> dict[str, bool]:
    own_key = {"cipher_suite": wire.suite_number, "public_key": key["public_key"]}
    suite = wire.read("RecoveryKey", wire.write("RecoveryKey", own_key))["cipher_suite"]
    named = wire.ref(RECOVERY_KEY, wire.write("RecoveryKey", key))
    return {
        "group": value["group"] == group,
        "suite": value["cipher_suite"] == suite and key["cipher_suite"] == suite,
        "hash": named == group["recovery_key_hash"],
        "signature": wire.verifies(type_name, data, key["public_key"], value["group"], by_owner=True),
    }


if __name__ == "__main__":
    unittest.main()
