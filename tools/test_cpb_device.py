# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the captured device of tools/cpb_device against itself and the trees against RFC 9162: the
group owner's tool of tools/cpb_device/owner.py, a host and a group member of the captured device go through
the life of a group, from the first group state to a pipe between the two, and every message they
exchange is read again by the reader of tools/cpb_format.

    python3 -m unittest test_cpb_device      (from tools/)
"""

from __future__ import annotations

import hashlib
import json
import unittest
from io import StringIO
from typing import Any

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
    SAME_SESSION_KEY,
    SECOND_SIGNER,
    SENDER_ONLY,
    SIGNED_BY_SENDER,
    TWO_BOOT_COUNTS,
    Device,
    split_messages,
)
from cpb_device.owner import CURRENT_KEY, FRESH_KEY, Owner
from cpb_device.server import Server, serve, to_json
from cpb_device.wire import CODE_NUMBER, NEXT_OWNER_KEY, Wire
from cpb_format.errors import FormatError

SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
OWNER_ADDRESS = b"owner"
HOST_ADDRESS = b"host"
MEMBER_ADDRESS = b"member"
FIRST_STATE = 1
NEXT_STATE_STEP = 2
MOST_DELIVERIES = 200
LARGEST_TREE_TRIED = 11
# Changes every bit of the first byte of a key reference: a key the group does not hold.
FIRST_BYTE_FLIP = 0xFF
SHA256_LENGTH = 32


class Network:
    """Delivers what the devices send, as the simulator would: to the device of a key reference, to
    the address of a reply, or to every device."""

    def __init__(self, devices: dict[bytes, Device]) -> None:
        self.devices = devices
        self.to_owner: list[bytes] = []
        self.sent: list[tuple[bytes, bytes]] = []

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
                            self.devices[recipient].receive(sender, data)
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
        host.response_variant = ""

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
        for variant in (SENDER_ONLY, OTHER_GROUP, HEADER_OPEN):
            with self.subTest(variant=variant):
                packet = member.send_content(host.reference, "SetupPacketContent", {}, variant=variant)
                host.receive(MEMBER_ADDRESS, packet)
                self.assertEqual(kinds(host)[-1], "packet_not_opened")
        clear = member.send_content(host.reference, "UpdateUnavailablePacketContent", {}, variant=CLEAR)
        self.assertEqual(member.wire.read_packet_content(clear)[0], "UpdateUnavailablePacketContent")
        resigned = host.send_content(member.reference, "CertificatePacketContent", {}, variant=SIGNED_BY_SENDER)
        self.assertTrue(resigned)
        self.assertIn("FullGroupState", [type_name for type_name, _ in host.owner_messages])
        for changes in ({"host_line": {"proof": {"line_index": 1}}}, {"host_line": {"proof": {"path": [FLIP]}}}):
            changed = member.wire.read("HostLine", host.host_line_message(member.reference, changes))
            self.assertNotEqual(changed["host_line"], host.proven_line(host.group_state["host"]))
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
        other_suite = {"cipher_suite": 6}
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
        with self.assertRaises(FormatError):
            owner.wire.read("OwnerKeyUpdate", owner.key_update(changes=other_suite))
        before = owner.group
        honest = owner.key_update(advance=True)
        self.assertTrue(all(link_checks(owner.wire, before, honest).values()))
        self.assertEqual(owner.group["epoch"], 1)
        later = owner.key_update(advance=True)
        self.assertFalse(link_checks(owner.wire, before, later)["group"])
        self.assertTrue(all(link_checks(owner.wire, owner.previous[0], later).values()))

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
