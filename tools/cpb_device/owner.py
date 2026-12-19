# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""A group owner's tool as far as the captured devices and their tests need one: the Group, full
group states, owner requests and the admission requests of a host response (format.md, Sections
6.1 to 6.5, 11.3 and 11.4). It is not the tool under test; it stands in for one where a test runs
captured devices without a core."""

from __future__ import annotations

from typing import Any

from cpb_format import rules

from cpb_device import tree
from cpb_device.device import merge
from cpb_device.wire import (
    DISPLAY_NAME,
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

SESSION_LIFETIME = 3600


class Owner:
    """The group owner's tool, as far as the test needs it: the Group, full group states and owner
    requests (format.md, Sections 6.1 to 6.5 and 11.3)."""

    def __init__(self, suite_number: int, seed: bytes = b"owner") -> None:
        self.wire = Wire(suite_number)
        self.random = RandomSource(seed)
        # Every owner key it made, private by public: a tool that holds its owner keys outside the
        # library (api.md 5.4) asks it for each signature.
        self.private_keys: dict[bytes, bytes] = {}
        self.public_key = self.new_key()
        self.private_key = self.private_keys[self.public_key]
        self.next_key = self.new_key()
        next_owner = self.wire.write("NextOwnerKey", {"cipher_suite": suite_number, "owner_key": self.next_key})
        self.group = {
            "owner_key": self.public_key,
            "epoch": 0,
            "next_owner_key_hash": self.wire.ref(NEXT_OWNER_KEY, next_owner),
        }
        self.requests: dict[bytes, Any] = {}

    def new_key(self) -> bytes:
        """A new owner key pair; gives its public key."""
        scheme = self.wire.suite.owner_signature
        private_key, public_key = scheme.key_pair(self.random.take("owner key", scheme.seed_length))
        self.private_keys[public_key] = private_key
        return public_key

    def sign(self, public_key: bytes, content: bytes) -> bytes | None:
        """A signature over `content` with the owner key of `public_key`, if it made that key."""
        private_key = self.private_keys.get(public_key)
        if private_key is None:
            return None
        return self.wire.suite.owner_signature.sign(private_key, content)

    def salted(self, name: bytes) -> dict[str, Any]:
        return {"salt": self.random.take("salt", self.wire.schema.numbers["Nsalt"]), "name": name}

    def full_group_state(
        self,
        number: int,
        members: list[tuple[bytes, bytes]],
        *,
        state_changes: dict[str, Any] | None = None,
        full_changes: dict[str, Any] | None = None,
    ) -> bytes:
        """The first key is the host's; every other line may send to every line but its own."""
        names = [self.salted(name) for _, name in members]
        lines = []
        for index, (key, _) in enumerate(members):
            others = [other for other in range(len(members)) if other != index]
            permissions = rules.line_set_of(others if index else [], len(members))
            lines.append(
                {
                    "member_key": key,
                    "permissions": permissions,
                    "display_name_hash": self.wire.ref(DISPLAY_NAME, self.wire.write("SaltedName", names[index])),
                }
            )
        group_name = self.salted(b"group")
        encoded = [self.wire.write("GroupStateLine", line) for line in lines]
        keys = sorted(self.wire.key_reference(key) for key, _ in members)
        state = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "group_state_number": number,
            "host": 0,
            "max_session_lifetime": SESSION_LIFETIME,
            "group_name_hash": self.wire.ref(GROUP_NAME, self.wire.write("SaltedName", group_name)),
            "line_count": len(lines),
            "root": tree.root(self.wire.digest, encoded),
            "key_root": tree.root(self.wire.digest, keys),
            "owner_signature": b"",
        }
        state = merge(state, state_changes or {})
        signed = self.wire.signed("GroupState", state, self.private_key, self.group, by_owner=True)
        full = {
            "header": {},
            "group_state": self.wire.read("GroupState", signed),
            "lines": lines,
            "display_names": {"header": {}, "group_name": group_name, "member_names": names},
        }
        return self.wire.write("FullGroupState", merge(full, full_changes or {}))

    def request(
        self,
        announcement: bytes,
        host_key: bytes,
        messages: list[bytes],
        *,
        authorized: bool = False,
        authorizations: int = 0,
    ) -> bytes:
        """An owner request to the session of `announcement` with `messages` and, after them, as many
        authorizations as asked (one if `authorized`) (Section 11.3)."""
        value = self.wire.read("SessionAnnouncement", announcement)
        if not self.wire.verifies("SessionAnnouncement", announcement, host_key, self.group):
            raise ValueError("the session announcement is not signed by the host")
        info = self.wire.write(
            "OwnerRequestInfo",
            {
                "label": OWNER_REQUEST_LABEL,
                "cipher_suite": self.wire.suite_number,
                "group": self.group,
                "recipient": value["device"],
                "recipient_session": self.wire.session_reference(value["session_key"]),
            },
        )
        randomness = self.random.take("hpke", self.wire.suite.kem.randomness_length)
        enc, sender = self.wire.suite.hpke.setup_base_sender(value["session_key"], info, randomness)
        for _ in range(max(authorizations, int(authorized))):
            authorization = {
                "header": {},
                "recipient": value["device"],
                "recipient_session": self.wire.session_reference(value["session_key"]),
                "request_ref": self.wire.ref(REQUEST_REFERENCE, enc),
                "owner_signature": b"",
            }
            messages = [
                *messages,
                self.wire.signed(
                    "OwnerRequestAuthorization", authorization, self.private_key, self.group, by_owner=True
                ),
            ]
        content = self.wire.write("OwnerRequestContent", {"messages": b"".join(messages)})
        placeholder = bytes(len(content) + self.wire.lengths["Nt"])
        unsealed = self.wire.write(
            "OwnerRequest",
            {
                "header": {},
                "recipient": value["device"],
                "recipient_session": self.wire.session_reference(value["session_key"]),
                "enc": enc,
                "ciphertext": placeholder,
            },
        )
        aad = unsealed[: len(unsealed) - len(placeholder)]
        self.requests[self.wire.ref(REQUEST_REFERENCE, enc)] = (enc, sender)
        return aad + sender.seal(aad, content)

    def admission_requests(self, response: bytes) -> list[dict[str, Any]]:
        value = self.wire.read("HostResponse", response)
        enc, sender = self.requests.pop(value["request_ref"])
        lengths = self.wire.lengths
        secret = sender.export(HOST_RESPONSE_LABEL, lengths["Nr"])
        prk = self.wire.suite.hkdf_extract(enc + value["response_nonce"], secret)
        key = self.wire.suite.expand_with_label(prk, RESPONSE_KEY, b"", lengths["Nk"])
        nonce = self.wire.suite.expand_with_label(prk, RESPONSE_NONCE, b"", lengths["Nn"])
        aad = response[: len(response) - len(value["ciphertext"])]
        content = self.wire.suite.aead.open(key, nonce, aad, value["ciphertext"])
        if content is None:
            raise ValueError("the host response does not open")
        return self.wire.read("HostResponseContent", content)["admission_requests"]
