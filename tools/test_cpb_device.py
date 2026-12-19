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
    ALL_DEVICES,
    CLEAR,
    ENDED,
    FLIP,
    HEADER_OPEN,
    OTHER_GROUP,
    SENDER_ONLY,
    SIGNED_BY_SENDER,
    Device,
    split_messages,
)
from cpb_device.owner import Owner
from cpb_device.server import serve
from cpb_device.wire import CODE_NUMBER, Wire

SUITES = (0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006)
OWNER_ADDRESS = b"owner"
HOST_ADDRESS = b"host"
MEMBER_ADDRESS = b"member"
FIRST_STATE = 1
NEXT_STATE_STEP = 2
MOST_DELIVERIES = 200
LARGEST_TREE_TRIED = 11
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
        member.send_content(host.reference, "StateRequestPacketContent", {})
        network.run()
        self.assertIn("group_state_taken", kinds(member))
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


if __name__ == "__main__":
    unittest.main()
