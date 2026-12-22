# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the captured device of tools/cpb_device against itself and the trees against RFC 9162: the
group owner's tool of tools/cpb_device/owner.py, a host and a group member of the captured device go through
the life of a group, from the first group state to a pipe between the two, and every message they
exchange is read again by the reader of tools/cpb_format.

    python3 -m unittest test_cpb_device      (from tools/)
"""

from __future__ import annotations

import collections
import copy
import hashlib
import json
import unittest
from io import StringIO
from typing import Any
from unittest import mock

from cpb_crypto.signatures import EcdsaP256
from cpb_device import tree
from cpb_device.device import (
    ADMISSION_UNSIGNED,
    ALL_DEVICES,
    CLEAR,
    ENDED,
    FLIP,
    HEADER_OPEN,
    ONE_SIGNED,
    OTHER_GROUP,
    RESPONSE_NOT_EXPORTED,
    RESPONSE_OTHER_REQUEST,
    RESPONSE_TAIL,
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
    reply_to,
    split_messages,
)
from cpb_device.owner import CURRENT_KEY, FRESH_KEY, Owner
from cpb_device.server import Server, serve, to_json
from cpb_device.short_code import SPAKE2PLUS_OF_SUITE
from cpb_device.wire import CODE_NUMBER, NEXT_OWNER_KEY, Wire
from cpb_format import rules
from cpb_format.errors import FormatError
from make_crypto_vectors import high_s

SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
OWNER_ADDRESS = b"owner"
HOST_ADDRESS = b"host"
MEMBER_ADDRESS = b"member"
FIRST_STATE = 1
NEXT_STATE_STEP = 2
TWO_EPOCHS = 2
MOST_DELIVERIES = 200
LARGEST_TREE_TRIED = 11
# Changes every bit of the first byte of a key reference: a key the group does not hold.
FIRST_BYTE_FLIP = 0xFF
SHA256_LENGTH = 32
CIPHER_SUITE_LENGTH = 2
# The cipher suite whose groups go through the steps between group states, and the names of its members.
STATE_SUITE = 0x0001
FIRST_NAME = b"first"
SECOND_NAME = b"second"
THIRD_NAME = b"third"
# The suites with a short bootstrapping code, and a valid code of eight and of eleven digits.
SESPAKE_SUITE = 0x0005
SHORT_CODE_SUITES = (*SPAKE2PLUS_OF_SUITE, SESPAKE_SUITE)
SHORT_CODES = (b"20202021", b"20202021202")


class Network:
    """Delivers what the devices send, as the simulator would: to the device of a key reference, to
    the address of a reply, or to every device."""

    def __init__(self, devices: dict[bytes, Device]) -> None:
        self.devices = devices
        self.to_owner: list[bytes] = []
        self.sent: list[tuple[bytes, bytes]] = []
        # What each device was given, in order; the addresses whose messages wait, with what waits, and
        # those of devices that are gone.
        self.given: list[tuple[bytes, bytes, bytes]] = []
        self.waiting: dict[bytes, list[tuple[bytes, bytes]]] = {}
        self.gone: set[bytes] = set()

    def release(self, address: bytes) -> None:
        """Delivers what waited for the device at `address`, and whatever follows from it."""
        for sender, data in self.waiting.pop(address):
            self.give(sender, address, data)
        self.run()

    def give(self, sender: bytes, recipient: bytes, data: bytes) -> None:
        if recipient in self.waiting:
            self.waiting[recipient].append((sender, data))
        elif recipient not in self.gone and sender not in self.gone:
            self.given.append((sender, recipient, data))
            self.devices[recipient].receive(sender, data)

    def recipients(self, sender: bytes, destination: dict[str, Any]) -> list[bytes]:
        if destination["kind"] == "all":
            return [address for address in self.devices if address != sender] + [OWNER_ADDRESS]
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
                        if recipient == OWNER_ADDRESS:
                            self.to_owner.append(data)
                        elif recipient in self.devices:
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

    def check_request_variants(self, owner: Owner, host: Device, announcement: bytes) -> None:
        """Each variant of a request or a response fails where it means to, and leaves the host's
        admission requests in place."""
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], to_another_key=True))
        self.assertEqual(host.take_outputs(), [])
        self.assertIn("owner_request_not_opened", kinds(host))
        for variant in (RESPONSE_NOT_EXPORTED, RESPONSE_OTHER_REQUEST):
            host.response_variant = variant
            host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], authorized=True))
            with self.assertRaises(ValueError):
                owner.admission_requests(host.take_outputs()[-1][1])
        host.response_variant = ADMISSION_UNSIGNED
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], authorized=True))
        unsigned = owner.admission_requests(host.take_outputs()[-1][1])
        self.assertEqual(len(unsigned), 1)
        written = owner.wire.write("AdmissionRequest", unsigned[0])
        self.assertFalse(owner.wire.verifies("AdmissionRequest", written, host.public_key, owner.group))
        host.response_variant = RESPONSE_TAIL
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], authorized=True))
        with self.assertRaises(FormatError):
            owner.admission_requests(host.take_outputs()[-1][1])
        host.response_variant = ""
        host.message_changes = {"AdmissionRequest": {"changes": {"host": FLIP}}}
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], authorized=True))
        (for_another,) = owner.admission_requests(host.take_outputs()[-1][1])
        self.assertNotEqual(for_another["host"], host.reference)
        written = owner.wire.write("AdmissionRequest", for_another)
        self.assertTrue(owner.wire.verifies("AdmissionRequest", written, host.public_key, owner.group))
        host.message_changes = {}
        for changes in ({"recipient": FLIP}, {"recipient_session": FLIP}, {"request_ref": FLIP}):
            request = owner.request(announcement, host.public_key, [], authorized=True, authorization_fields=changes)
            host.receive(OWNER_ADDRESS, request)
            self.assertEqual(host.take_events()[-2]["event"], "owner_message_refused")
            self.assertEqual(owner.admission_requests(host.take_outputs()[-1][1]), [])

    def joined_group(self, suite: int) -> tuple[Owner, Device, Device, Network, bytes]:
        """A host and a group member that joined it with a code the host issued, and the host's
        session announcement that owner requests answer."""
        owner = Owner(suite)
        host = Device(suite, b"host", b"host")
        member = Device(suite, b"member", b"member")
        network = Network({HOST_ADDRESS: host, MEMBER_ADDRESS: member})
        host.bind_group(owner.group)
        host.start_session()
        network.run()
        announcement = network.to_owner.pop()
        first = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host")])
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [first]))
        self.assertTrue(host.is_host)
        self.assertIn("certificate_issued", kinds(host))
        network.run()
        network.to_owner.clear()

        member.accept_code(host.issue_code(), b"member")
        network.run()
        self.assertIn("bootstrapped", kinds(member))
        self.assertIn("admission_request_held", kinds(host))
        self.assertTrue(member.pipes[(host.reference, "pair")].ready)

        self.check_request_variants(owner, host, announcement)
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [], authorized=True))
        response = host.take_outputs()[-1][1]
        requests = owner.admission_requests(response)
        self.assertEqual([request["new_device_key"] for request in requests], [member.public_key])
        second = owner.full_group_state(
            FIRST_STATE + NEXT_STATE_STEP, [(host.public_key, b"host"), (member.public_key, b"member")]
        )
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [second]))
        network.run()
        self.assertIsNotNone(member.own_line)
        self.assertTrue(member.certificate_in_session)

        return owner, host, member, network, announcement

    def test_admission_requests_carry_the_group_of_their_owner_request(self) -> None:
        """A new device that bootstraps before an owner key update and is given to the tool with the
        request that carries the update is in the Group of that request; one given after it, in the
        Group of the next epoch (Section 11.4)."""
        owner, host, _, network, announcement = self.joined_group(SUITES[0])
        for name in (b"first", b"second"):
            device = Device(SUITES[0], name, name)
            network.devices[name] = device
            device.accept_code(host.issue_code(), name)
            network.run()
        before = copy.deepcopy(owner)
        update = owner.key_update(advance=True)
        first, second = host.admission_requests
        host.admission_requests = [first]
        with_the_update = owner.request(
            announcement, host.public_key, [update], authorized=True, in_previous_epoch=True
        )
        host.receive(OWNER_ADDRESS, with_the_update)
        response = next(data for destination, data in host.outputs if destination == reply_to(OWNER_ADDRESS))
        self.assertEqual(copy.deepcopy(owner).admission_epochs(response), [before.group["epoch"]])
        self.assertEqual([request["group"] for request in owner.admission_requests(response)], [before.group])
        network.to_owner.clear()
        network.run()
        host.admission_requests = [second]
        host.receive(OWNER_ADDRESS, owner.request(network.to_owner[-1], host.public_key, [], authorized=True))
        response = host.take_outputs()[-1][1]
        self.assertEqual(copy.deepcopy(owner).admission_epochs(response), [owner.group["epoch"]])
        (request,) = owner.admission_requests(response)
        self.assertEqual(request["group"], owner.group)
        written = owner.wire.write("AdmissionRequest", request)
        self.assertTrue(owner.wire.verifies("AdmissionRequest", written, host.public_key, owner.group))

    def short_code_group(self, suite: int, digits: bytes) -> tuple[Device, Device, Network]:
        """The host of a group, given `digits` as a short code, and a new device beside it."""
        owner = Owner(suite)
        host, device = Device(suite, b"host", b"host"), Device(suite, b"device", b"device")
        network = Network({HOST_ADDRESS: host, MEMBER_ADDRESS: device})
        host.bind_group(owner.group)
        host.start_session()
        network.run()
        first = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host")])
        host.receive(OWNER_ADDRESS, owner.request(network.to_owner.pop(), host.public_key, [first]))
        network.run()
        host.enter_short_code(digits)
        return host, device, network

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
        for in_context_alone, named in ((True, state), (False, {**state, "group": other})):
            signature = owner.signature_of_state(state, {"epoch": other["epoch"]}, in_context_alone=in_context_alone)
            for value, group, verifies in ((named, other, True), (state, host.group, False)):
                data = owner.wire.write("GroupState", {**value, "owner_signature": signature})
                key = owner.public_key
                self.assertEqual(owner.wire.verifies("GroupState", data, key, group, by_owner=True), verifies)

    def life_of_a_group(self, suite: int) -> None:
        _, host, member, network, _ = self.joined_group(suite)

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
        owner, host, member, network, announcement = self.joined_group(suite)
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
        self.assertIn("FullGroupState", [type_name for type_name, _ in host.owner_messages])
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
        for messages, authorizations in (([announcement], 0), ([], NEXT_STATE_STEP)):
            self.assertTrue(owner.request(announcement, host.public_key, messages, authorizations=authorizations))
        both = [(host.public_key, b"host"), (member.public_key, b"member")]
        honest = owner.full_group_state(held + NEXT_STATE_STEP, both)
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [honest]))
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

    def test_messages_of_a_request_are_split_by_their_headers(self) -> None:
        wire = Wire(0x0001)
        code = wire.write(
            "BootstrappingCode",
            {
                "header": {},
                "code_secret": bytes(SHA256_LENGTH),
                "cipher_suite": 1,
                "group": Owner(1).group,
                "host": bytes(SHA256_LENGTH),
            },
        )
        self.assertEqual(split_messages(code + code), [code, code])
        self.assertEqual(ALL_DEVICES["kind"], "all")
        self.assertEqual(len(wire.ref(CODE_NUMBER, b"")), wire.lengths["Nh"])


class OwnerKeyMessagesTest(unittest.TestCase):
    """Each owner key update and group closure the key store makes fails exactly the check of
    Sections 6.5 and 6.6 the test means it to fail, and the honest one passes every check."""

    def test_each_owner_key_update_fails_one_check(self) -> None:
        owner = Owner(1)
        cases = (
            ({"signed_changes": {"owner_signature": FLIP}}, "signature"),
            ({"signed_changes": {"next_owner_key_hash": FLIP}}, "signature"),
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
        next owner key named for another suite has the hash its Group names and, where the lengths of
        the owner keys are equal, a signature that verifies: only the suite tells it from an honest one."""
        for suite, other, equal_lengths in ((1, 6, True), (2, 5, False), (3, 4, True)):
            foreign = Owner(suite).key_update(foreign_suite=other)
            in_that_suite = Wire(other)
            value = in_that_suite.read("OwnerKeyUpdate", foreign)
            revealed = value["new_owner_key"]["owner_key"]
            self.assertTrue(in_that_suite.verifies("OwnerKeyUpdate", foreign, revealed, value["group"], by_owner=True))
            owner = Owner(suite)
            owner.key_update(advance=True, next_suite=other)
            data = owner.key_update()
            with self.assertRaises(FormatError):
                owner.wire.read("OwnerKeyUpdate", data)
            if not equal_lengths:
                continue
            named = other.to_bytes(CIPHER_SUITE_LENGTH, "big") + owner.next_key
            self.assertIn(named, data)
            self.assertEqual(owner.wire.ref(NEXT_OWNER_KEY, named), owner.group["next_owner_key_hash"])
            self.assertTrue(owner.wire.verifies("OwnerKeyUpdate", data, owner.next_key, owner.group, by_owner=True))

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
    another, with the group owner's tool that writes their group states."""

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

    def give_state(self, host: Device, *messages: bytes) -> None:
        """Gives `host` an owner request with `messages`, and lets the devices finish."""
        request = self.owner.request(host.session_announcement(), host.public_key, list(messages))
        host.receive(OWNER_ADDRESS, request)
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
        from the tool."""
        for told_by_the_tool in (False, True):
            with self.subTest(told_by_the_tool=told_by_the_tool):
                group = JoinedGroup((FIRST_NAME, SECOND_NAME))
                former, (member, new_host) = group.host, group.members
                announced = former.session_announcement()
                mark = group.marked()
                if told_by_the_tool:
                    number, host = group.number + NEXT_STATE_STEP, group.devices.index(new_host)
                    group.give_state(
                        former, group.owner.full_group_state(number, group.lines(group.devices), host=host)
                    )
                group.next_state(host=new_host)
                self.assertEqual(group.announced_with_line(mark, former, member), [announced])
                self.assertEqual(group.announced_with_line(mark, new_host, member), [])
                self.check_open_both_ways(former, member)

    def test_an_owner_key_the_group_did_not_promise_is_refused(self) -> None:
        """An owner key update that reveals another key than `next_owner_key_hash` names, right in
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

    def test_a_removed_member_gets_nothing_sealed(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME, THIRD_NAME))
        first, second, removed = group.members
        mark = group.marked()
        group.next_state([group.host, first, second])
        for sender in (group.host, first, second):
            self.assertEqual(group.messages(mark, sender, removed, rules.PACKET_TYPE), [])
        self.assertTrue(self.holds_line(first, second))
        self.assertTrue(self.holds_line(second, first))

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
                group.give_state(host, update, state)
                group.owner.group = after
                self.assertEqual((host.epoch, host.boot_count), (1, sessions + 1))
                mark = group.marked()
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

    def test_a_host_line_of_any_group_state_names_whom_a_test_wants(self) -> None:
        """A HostLine made from a full group state that the host has not taken names the host itself
        as the receiver; the one for the group member brings that member to the group state."""
        group = JoinedGroup((FIRST_NAME,))
        (member,) = group.members
        group.number += NEXT_STATE_STEP
        state = group.owner.full_group_state(group.number, group.lines(group.devices))
        value = member.wire.read("HostLine", member.host_line_of(state, group.host.reference))
        self.assertEqual(value["own_line"][0], value["host_line"])
        self.assertEqual(value["own_line"][0]["line"]["member_key"], group.host.public_key)
        member.receive(b"anyone", group.host.host_line_of(state, member.reference))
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
            wire = member.wire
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
            self.assertTrue(host.update_to(member.reference, {}, {}, absent=outsider))
            self.assertTrue(host.update_to(member.reference, {}, {}, own_line_of=host.reference))
            honest = host.host_line_message(member.reference, {}, carry_updates=True)
            member.receive(HOST_ADDRESS, host.update_to(member.reference, {}, {}) if by_packet else honest)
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
        announcement = host.take_outputs()[0][1]
        state = owner.full_group_state(FIRST_STATE, [(host.public_key, b"host"), (first.public_key, b"first")])
        host.receive(OWNER_ADDRESS, owner.request(announcement, host.public_key, [state]))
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
        for changes in ({"request_ref": FLIP}, {"recipient_session": FLIP}, {"owner_signature": FLIP}, {}):
            with self.subTest(changes=changes):
                group.marked()
                announcement = host.session_announcement()
                request = owner.request(
                    announcement, host.public_key, [], authorized=True, authorization_changes=changes
                )
                host.receive(OWNER_ADDRESS, request)
                self.assertEqual("owner_message_refused" in kinds(host), bool(changes))
                self.assertIn("host_response_sent", kinds(host))
        group.give_state(host, owner.full_group_state(number, lines))
        self.assertGreater(host.state_order, held)

    def test_a_second_addressed_announcement_gives_other_keys(self) -> None:
        group = JoinedGroup((FIRST_NAME, SECOND_NAME))
        sender, receiver = group.members
        sender.announcement(receiver.reference, {})
        for variant, step in ((SECOND_ANNOUNCEMENT, "packet_not_opened"), ("", "content")):
            packet = sender.send_content(receiver.reference, "SetupPacketContent", {}, variant=variant)
            receiver.receive(sender.name, packet)
            self.assertEqual(kinds(receiver)[-1], step)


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


def link_checks(wire: Wire, group: dict[str, Any], data: bytes) -> dict[str, bool]:
    """The checks of Section 6.5 on an owner key update for a device that holds `group`."""
    value = wire.read("OwnerKeyUpdate", data)
    return key_checks(wire, group, data, "OwnerKeyUpdate", value, value["new_owner_key"])


def closure_checks(wire: Wire, group: dict[str, Any], data: bytes) -> dict[str, bool]:
    """The checks of Section 6.6 on a group closure for a device that holds `group`."""
    value = wire.read("GroupClosure", data)
    return key_checks(wire, group, data, "GroupClosure", value, value["closing_key"])


def key_checks(
    wire: Wire, group: dict[str, Any], data: bytes, type_name: str, value: dict[str, Any], key: dict[str, Any]
) -> dict[str, bool]:
    own_key = {"cipher_suite": wire.suite_number, "owner_key": key["owner_key"]}
    suite = wire.read("NextOwnerKey", wire.write("NextOwnerKey", own_key))["cipher_suite"]
    named = wire.ref(NEXT_OWNER_KEY, wire.write("NextOwnerKey", key))
    return {
        "group": value["group"] == group,
        "suite": value["cipher_suite"] == suite and key["cipher_suite"] == suite,
        "hash": named == group["next_owner_key_hash"],
        "signature": wire.verifies(type_name, data, key["owner_key"], value["group"], by_owner=True),
    }


if __name__ == "__main__":
    unittest.main()
