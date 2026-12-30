# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The captured devices of one test run behind a line protocol: one JSON request a line on the
standard input, one JSON answer a line on the standard output.

A request names its `command` and the `device` it is for (`new` makes a device, `new_owner` a
group owner of tools/cpb_device/owner.py whose Group devices can bind); an answer holds `ok`, the `result` of
the command, the messages the device sends (`outputs`, each with its `destination` and `bytes`)
and the steps it took (`events`). Bytes travel as hexadecimal strings; inside the `changes` of a
command, a value that is bytes is written {"hex": "..."}.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any, TextIO

from cpb_format.errors import FormatError

from cpb_device import group_copy, invalid
from cpb_device.device import PAIR, Device, HostState, merge
from cpb_device.owner import NAMED_KEY, Owner
from cpb_device.wire import DISPLAY_NAME, GROUP_NAME, RECOVERY_KEY, Wire

HEX_FIELD = "hex"
# The commands of a group owner, by the name the test gives it.
OWNER_COMMANDS = frozenset(
    (
        "owner_full_group_state",
        "owner_key_update",
        "owner_closure",
        "owner_recovery_key_proof",
        "owner_group_copy",
    )
)
# What a test may set on a device with the command "set".
SETTABLE = frozenset(
    (
        "boot_count",
        "answer_everyone",
        "answer_announcements",
        "answer_unknown_keys",
        "send_certificates",
        "send_display_names",
        "send_host_lines",
        "send_updates",
        "send_bootstrap",
        "send_bootstrap_ack",
        "message_changes",
    )
)


def to_json(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {name: to_json(item) for name, item in value.items()}
    if isinstance(value, list | tuple):
        return [to_json(item) for item in value]
    return value


def to_changes(value: Any) -> Any:
    """A value as `from_changes` reads it: a test puts it whole into another message."""
    if isinstance(value, bytes):
        return {HEX_FIELD: value.hex()}
    if isinstance(value, dict):
        return {name: to_changes(item) for name, item in value.items()}
    if isinstance(value, list | tuple):
        return [to_changes(item) for item in value]
    return value


def from_changes(value: Any) -> Any:
    """Changes as the test writes them: {"hex": "..."} is bytes."""
    if isinstance(value, dict):
        if set(value) == {HEX_FIELD}:
            return bytes.fromhex(value[HEX_FIELD])
        return {name: from_changes(item) for name, item in value.items()}
    if isinstance(value, list):
        return [from_changes(item) for item in value]
    return value


def raw(request: dict[str, Any], name: str) -> bytes:
    return bytes.fromhex(request[name])


def group_in(request: dict[str, Any]) -> dict[str, Any]:
    """The Group the request names, as `to_json` wrote it."""
    group = request["group"]
    return {name: bytes.fromhex(value) if isinstance(value, str) else value for name, value in group.items()}


def optional_raw(request: dict[str, Any], name: str) -> bytes | None:
    return raw(request, name) if name in request else None


class Server:
    """The devices of the run, by the names the test gives them."""

    def __init__(self) -> None:
        self.devices: dict[str, Device] = {}
        self.owners: dict[str, Owner] = {}
        self.commands: dict[str, Callable[[Device, dict[str, Any]], Any]] = {
            "set_address": self.set_address,
            "bind_group": self.bind_group,
            "start_session": lambda device, _request: device.start_session(),
            "accept_code": lambda device, request: device.accept_code(
                raw(request, "code"), raw(request, "proposed_name")
            ),
            "announce_short_code": lambda device, request: device.announce_short_code(
                raw(request, "digits"), raw(request, "proposed_name"), optional_raw(request, "pbkdf_salt")
            ),
            "enter_short_code": lambda device, request: device.enter_short_code(raw(request, "digits")),
            "take_device_code": lambda device, request: device.take_device_code(raw(request, "code")),
            "issue_code": lambda device, _request: {"code": device.issue_code().hex()},
            "evidence_of": lambda device, request: {
                "bytes": device.evidence_of(
                    raw(request, "device_key"), [bytes.fromhex(message) for message in request["messages"]]
                ).hex()
            },
            "evidence": lambda device, request: {
                "bytes": device.evidence(
                    request.get("variant", ""),
                    self.devices[request["signer"]].private_key if "signer" in request else None,
                ).hex()
            },
            "receive": lambda device, request: device.receive(raw(request, "from_address"), raw(request, "bytes")),
            "send_content": self.send_content,
            "answer_everyone": self.answer_everyone,
            "state": self.state,
            "set": self.set_value,
            "sign": lambda device, request: {"signature": device.sign(raw(request, "content")).hex()},
            "certificate_to": lambda device, request: {
                "packet": device.certificate_to(
                    raw(request, "peer"),
                    from_changes(request.get("changes", {})),
                    from_changes(request.get("signed_changes", {})),
                ).hex()
            },
            "line_packet_to": lambda device, request: {
                "packet": device.line_packet_to(
                    raw(request, "peer"),
                    self.devices[request["lender"]] if "lender" in request else None,
                    change_proof=bool(request.get("change_proof", False)),
                ).hex()
            },
            "display_name_to": lambda device, request: {
                "packet": device.display_name_to(
                    raw(request, "peer"), request["named_party"], from_changes(request.get("changes", {}))
                ).hex()
            },
            "update_to": lambda device, request: {
                "packet": device.update_to(
                    raw(request, "peer"),
                    from_changes(request.get("changes", {})),
                    from_changes(request.get("certificate_changes", {})),
                    request["held_number"],
                    absent=optional_raw(request, "absent"),
                    own_line_of=optional_raw(request, "own_line_of"),
                ).hex()
            },
            "evidence_packet_to": lambda device, request: {
                "packet": device.evidence_packet_to(raw(request, "peer"), raw(request, "evidence")).hex()
            },
            "earlier_update_to": lambda device, request: {
                "packet": device.earlier_update_to(raw(request, "peer"), request["number"]).hex()
            },
            "update_of": lambda device, request: {
                "packet": device.update_of(
                    self.full_group_state_in(device, request),
                    raw(request, "peer"),
                    request["held_number"],
                    [bytes.fromhex(update) for update in request.get("updates", [])],
                ).hex()
            },
            "host_line": lambda device, request: {
                "bytes": device.host_line_message(
                    raw(request, "peer"),
                    from_changes(request.get("changes", {})),
                    optional_raw(request, "absent"),
                    carry_updates=bool(request.get("carry_updates", False)),
                    own_line_of=optional_raw(request, "own_line_of"),
                ).hex()
            },
            "host_line_of": lambda device, request: {
                "bytes": device.host_line_of(
                    self.full_group_state_in(device, request),
                    raw(request, "peer"),
                    [bytes.fromhex(update) for update in request.get("updates", [])],
                ).hex()
            },
            "proven_line": lambda device, request: to_changes(
                device.proven_line(device.line_held_by(raw(request, "peer")))
            ),
            "pass_epoch": lambda device, request: device.pass_epoch(raw(request, "update")),
            "announcement": lambda device, request: {
                "bytes": device.announcement(
                    raw(request, "peer") if "peer" in request else None,
                    from_changes(request.get("changes", {})),
                    from_changes(request.get("signed_changes", {})),
                    fresh_session_key=request.get("fresh_session_key", False),
                ).hex()
            },
            "key_not_in_group": lambda device, request: {
                "bytes": device.key_not_in_group(raw(request, "announcement")).hex()
            },
            "announcement_with_state": lambda device, _request: {"bytes": device.announcement_with_state().hex()},
            "rejected_session_key": self.rejected_session_key,
            "rejected_encapsulation": self.rejected_encapsulation,
            "read": lambda device, request: self.read(device, raw(request, "bytes")),
            "reading_check": lambda device, request: {"check": self.reading_check(device, raw(request, "bytes"))},
            "take_from_owner": lambda device, request: device.take_from_owner(
                [bytes.fromhex(message) for message in request["messages"]], optional_raw(request, "copy")
            ),
            "group_copy_check": lambda device, request: {
                "failed": group_copy.failed_check(device, raw(request, "bytes"), raw(request, "recovery_key")),
                "lines": group_copy.lines_named(device, raw(request, "bytes")),
                "holds_a_later_tail": group_copy.holds_a_later_tail(device, raw(request, "bytes")),
            },
            "take_admission_requests": lambda device, _request: {
                "requests": [
                    dict(request, device=device.wire.key_reference(request["new_device_key"]))
                    for request in device.take_admission_requests()
                ]
            },
            "owner_messages": lambda device, _request: {
                "messages": [{"type": type_name, "value": to_json(value)} for type_name, value in device.owner_messages]
            },
            "certify": lambda device, request: to_json(device.certify_with(from_changes(request.get("changes", {})))),
            "hosted": self.hosted,
            "name_hashes": self.name_hashes,
            "share_issued": lambda device, request: device.issued.update(self.devices[request["from"]].issued),
            "resign": self.resign,
        }

    def answer(self, request: dict[str, Any]) -> dict[str, Any]:
        command = request.get("command")
        if command == "new":
            device = Device(request["suite"], raw(request, "seed"), raw(request, "name"))
            self.devices[request["device"]] = device
            return {"ok": True, "result": {"key": device.public_key.hex(), "reference": device.reference.hex()}}
        if command == "write_tails":
            Wire.tail = raw(request, "tail")
            return {"ok": True, "result": {}}
        if command == "new_owner":
            owner = Owner(request["suite"], raw(request, "seed"), request.get("epoch", 0))
            self.owners[request["device"]] = owner
            return {"ok": True, "result": self.keys_of(owner)}
        if command == "owner_group":
            return {"ok": True, "result": self.keys_of(self.owners[request["device"]])}
        if command == "owner_follow_update":
            self.owners[request["device"]].follow_update(raw(request, "recovery_key"))
            return {"ok": True, "result": {}}
        if command == "owner_next_group_state":
            owner = self.owners[request["device"]]
            held = self.held_state(owner, request)
            state = owner.next_group_state(
                held, from_changes(request["changes"]), from_changes(request.get("confirmation", {}))
            )
            number = owner.wire.read("FullGroupState", state)["group_state"]["group_state_number"]
            return {"ok": True, "result": {"bytes": state.hex(), "number": number}}
        if command == "group_of_keys":
            wire = Wire(request["suite"])
            recovery = {"cipher_suite": wire.suite_number, "public_key": raw(request, "recovery_key")}
            group = {
                "confirming_key": raw(request, "confirming_key"),
                "epoch": request["epoch"],
                "recovery_key_hash": wire.ref(RECOVERY_KEY, wire.write("RecoveryKey", recovery)),
            }
            return {"ok": True, "result": {"group": to_json(group)}}
        if command == "new_recovery_key":
            return {"ok": True, "result": {"key": self.owners[request["device"]].new_key().hex()}}
        if command == "owner_signature_of_state":
            signature = self.owners[request["device"]].signature_of_state(
                self.devices[request["holder"]].group_state,
                from_changes(request["group"]),
                in_context_alone=request["in_context_alone"],
            )
            return {"ok": True, "result": {"bytes": signature.hex()}}
        if command in {"owner_bootstrap_with_tails", "owner_update_with_tails"}:
            holder = self.devices[request["holder"]]
            if command == "owner_bootstrap_with_tails":
                honest = holder.bootstrap_packet()
            else:
                honest = holder.group_state_update(raw(request, "peer"), request["held_number"])
            content = self.owners[request["device"]].content_with_tails(
                honest, holder.group_state, raw(request, "tail"), raw(request, "inner_tail")
            )
            return {"ok": True, "result": {"bytes": content.hex()}}
        if command in OWNER_COMMANDS:
            owner = self.owners[request["device"]]
            return {"ok": True, "result": {"bytes": self.owner_command(owner, command, request).hex()}}
        if command == "sign_with":
            signature = self.sign_with(raw(request, "public_key"), raw(request, "content"))
            if signature is None:
                return {"ok": False, "error": "no device or owner holds that key"}
            return {"ok": True, "result": {"signature": signature.hex()}}
        device = self.devices.get(request.get("device", ""))
        handler = self.commands.get(command or "")
        if device is None or handler is None:
            return {"ok": False, "error": f"no device {request.get('device')!r} or no command {command!r}"}
        result = handler(device, request)
        outputs, events = device.take_outputs(), device.take_events()
        return {
            "ok": True,
            "result": to_json(result) if result is not None else {},
            "outputs": [{"destination": to_json(destination), "bytes": data.hex()} for destination, data in outputs],
            "events": to_json(events),
        }

    @staticmethod
    def keys_of(owner: Owner) -> dict[str, Any]:
        """The Group of the group owner, the recovery key it names and the owner key of its epoch."""
        return {
            "group": to_json(owner.group),
            "recovery_key": owner.recovery_public.hex(),
            "owner_key": owner.public_key.hex(),
        }

    def held_state(self, owner: Owner, request: dict[str, Any]) -> dict[str, Any]:
        """The full group state a draft begins from: that of the group copy `copy`, or the one the
        captured host `holder` hosts."""
        if "copy" in request:
            return owner.wire.read("GroupCopy", raw(request, "copy"))["full_group_state"]
        return self.hosted_by(self.devices[request["holder"]]).full

    @staticmethod
    def full_group_state_in(device: Device, request: dict[str, Any]) -> bytes:
        """The full group state a request names: `full_group_state`, or that of the group copy `copy`."""
        if "copy" in request:
            return device.wire.write(
                "FullGroupState", device.wire.read("GroupCopy", raw(request, "copy"))["full_group_state"]
            )
        return raw(request, "full_group_state")

    @staticmethod
    def hosted_by(device: Device) -> HostState:
        if device.host is None:
            raise ValueError("the device hosts no group state")
        return device.host

    def hosted(self, device: Device, _request: dict[str, Any]) -> dict[str, Any]:
        """What the host puts into a group copy: its full group state and its owner key updates."""
        return {
            "full_group_state": device.wire.write("FullGroupState", self.hosted_by(device).full).hex(),
            "updates": [device.wire.write("OwnerKeyUpdate", update).hex() for update in device.owner_key_updates],
        }

    @staticmethod
    def set_address(device: Device, request: dict[str, Any]) -> None:
        device.address = raw(request, "address")

    @staticmethod
    def bind_group(device: Device, request: dict[str, Any]) -> None:
        device.bind_group(group_in(request))

    @staticmethod
    def owner_command(owner: Owner, command: str, request: dict[str, Any]) -> bytes:
        if command == "owner_full_group_state":
            members = [(bytes.fromhex(member["key"]), bytes.fromhex(member["name"])) for member in request["members"]]
            return owner.full_group_state(
                request["number"],
                members,
                state_changes=from_changes(request.get("state_changes", {})),
                full_changes=from_changes(request.get("full_changes", {})),
                confirmation=from_changes(request.get("confirmation", {})),
                signing=request.get("signing"),
            )
        if command == "owner_key_update":
            return owner.key_update(
                revealed=request.get("revealed", NAMED_KEY),
                changes=from_changes(request.get("changes", {})),
                signed_changes=from_changes(request.get("signed_changes", {})),
                advance=request.get("advance", False),
                next_suite=request.get("next_suite"),
                foreign_suite=request.get("foreign_suite"),
                context=from_changes(request.get("context", {})),
                after=optional_raw(request, "after"),
            )
        if command == "owner_closure":
            return owner.closure(
                closing=request.get("closing", NAMED_KEY),
                changes=from_changes(request.get("changes", {})),
                signed_changes=from_changes(request.get("signed_changes", {})),
                of_previous_epoch=request.get("of_previous_epoch", False),
            )
        if command == "owner_recovery_key_proof":
            return owner.recovery_key_proof(
                signing=request.get("signing", NAMED_KEY),
                changes=from_changes(request.get("changes", {})),
                signed_changes=from_changes(request.get("signed_changes", {})),
            )
        return owner.group_copy(
            raw(request, "full_group_state"),
            [bytes.fromhex(update) for update in request.get("updates", [])],
            proof=optional_raw(request, "proof"),
            changes=from_changes(request.get("changes", {})),
        )

    def sign_with(self, public_key: bytes, content: bytes) -> bytes | None:
        """A signature over `content` by whichever device or owner holds the key of `public_key`."""
        for device in self.devices.values():
            if device.public_key == public_key:
                return device.sign(content)
        for owner in self.owners.values():
            signature = owner.sign(public_key, content)
            if signature is not None:
                return signature
        return None

    @staticmethod
    def rejected_session_key(device: Device, _request: dict[str, Any]) -> dict[str, Any]:
        """A session public key on which `Encap` of the suite fails, made from its own."""
        kem = device.wire.suite.kem
        key = invalid.rejected_public_key(kem, device.require_session().public_key, bytes(kem.randomness_length))
        return {"key": key.hex()}

    @staticmethod
    def rejected_encapsulation(device: Device, _request: dict[str, Any]) -> dict[str, Any]:
        """An encapsulation on which `Decap` of the suite fails, or null where it fails on none."""
        kem = device.wire.suite.kem
        _, encapsulation = device.encapsulate(device.require_session().public_key)
        rejected = invalid.rejected_encapsulation(kem, encapsulation)
        return {"encapsulation": None if rejected is None else rejected.hex()}

    @staticmethod
    def set_value(device: Device, request: dict[str, Any]) -> None:
        name = request["name"]
        if name not in SETTABLE:
            raise ValueError(f"{name!r} cannot be set")
        setattr(device, name, request["value"])

    @staticmethod
    def read(device: Device, data: bytes) -> dict[str, Any]:
        """A message as the second reader of the format reads it: its type and its fields."""
        type_name, value = device.wire.read_any(data)
        return {"type": type_name, "value": to_json(value)}

    @staticmethod
    def reading_check(device: Device, data: bytes) -> str | None:
        """The check a message fails as the second reader of the format reads it, whatever the state of its
        receiver (Section 3.5); None for one that reads without an error."""
        try:
            device.wire.read_any(data)
        except FormatError as error:
            return error.check
        return None

    @staticmethod
    def resign(device: Device, request: dict[str, Any]) -> dict[str, Any]:
        """The message `bytes` with `changes` laid over it, signed again with the device key over the
        SignatureContent of `group` (Section 3.4): a message whose fields differ from what was sent
        and whose signature verifies."""
        type_name, value = device.wire.read_any(raw(request, "bytes"))
        changed = merge(value, from_changes(request.get("changes", {})))
        return {"bytes": device.wire.signed(type_name, changed, device.private_key, group_in(request)).hex()}

    @staticmethod
    def name_hashes(device: Device, request: dict[str, Any]) -> dict[str, Any]:
        """The group name hash of `group_name` and the display name hash of each of `member_names`,
        salted names as the second reader reads them, each over its own salted name with its own
        label (format 6.1, 6.2)."""

        def hash_of(label: bytes, salted: dict[str, str]) -> bytes:
            value = {"salt": bytes.fromhex(salted["salt"]), "name": bytes.fromhex(salted["name"])}
            return device.wire.ref(label, device.wire.write("SaltedName", value))

        return {
            "group_name_hash": hash_of(GROUP_NAME, request["group_name"]),
            "member_name_hashes": [hash_of(DISPLAY_NAME, salted) for salted in request["member_names"]],
        }

    @staticmethod
    def answer_everyone(device: Device, request: dict[str, Any]) -> None:
        device.answer_everyone = bool(request.get("value", True))

    def send_content(self, device: Device, request: dict[str, Any]) -> dict[str, Any]:
        packet = device.send_content(
            raw(request, "peer"),
            request.get("type", ""),
            from_changes(request.get("changes", {})),
            request.get("exchange", PAIR),
            request.get("sequence_number"),
            optional_raw(request, "raw"),
            sample=bool(request.get("sample", False)),
            variant=request.get("variant", ""),
            lender=self.devices[request["lender"]] if "lender" in request else None,
        )
        return {"packet": packet.hex()}

    @staticmethod
    def state(device: Device, _request: dict[str, Any]) -> dict[str, Any]:
        pipes = [
            {"device": key[0].hex(), "exchange": key[1], "ready": pipe.ready} for key, pipe in device.pipes.items()
        ]
        return {
            "boot_count": device.boot_count,
            "epoch": device.epoch,
            "group_state_number": device.group_state["group_state_number"] if device.group_state else None,
            "application_data_hash": device.group_state["application_data_hash"].hex() if device.group_state else None,
            "host": device.is_host,
            "named": device.own_line is not None,
            "certificate": device.certificate_in_session,
            "pipes": pipes,
            "admission_requests": len(device.admission_requests),
        }


def serve(source: TextIO, sink: TextIO) -> None:
    server = Server()
    for line in source:
        if not line.strip():
            continue
        try:
            answer = server.answer(json.loads(line))
        except Exception as error:
            answer = {"ok": False, "error": f"{type(error).__name__}: {error}"}
        sink.write(json.dumps(answer) + "\n")
        sink.flush()


if __name__ == "__main__":
    serve(sys.stdin, sys.stdout)
