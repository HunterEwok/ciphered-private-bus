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

# Which owner key an owner key update reveals or a group closure names (Sections 6.5 and 6.6): the
# next owner key the Group names by its hash, the owner key of the Group itself, or a new key the
# Group does not name.
NEXT_KEY = "next"
CURRENT_KEY = "current"
FRESH_KEY = "fresh"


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
        # The cipher suite its next owner key names (Section 6.5): the one of the group, unless an
        # update was made to name another.
        self.next_suite = suite_number
        self.requests: dict[bytes, Any] = {}
        # The Group of the epoch before the current one, and its next owner key, once an update moved it.
        self.previous: tuple[dict[str, Any], bytes] | None = None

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

    def owner_key(self, which: str) -> bytes:
        """The public owner key that `which` names: NEXT_KEY, CURRENT_KEY or FRESH_KEY."""
        if which == CURRENT_KEY:
            return self.public_key
        if which == FRESH_KEY:
            return self.new_key()
        return self.next_key

    def next_owner_key(self, owner_key: bytes, suite_number: int | None = None) -> dict[str, Any]:
        return {"cipher_suite": suite_number or self.wire.suite_number, "owner_key": owner_key}

    def key_named_for(self, suite_number: int) -> bytes:
        """A new owner key that can stand in a NextOwnerKey of `suite_number`, whose suite sets the
        length of the key: a key of the group where the lengths are equal, a key of that suite
        otherwise."""
        key = self.new_key()
        other = Owner(suite_number, b"key of another suite")
        return key if len(key) == len(other.public_key) else other.public_key

    def resigned(self, type_name: str, data: bytes, signed_changes: dict[str, Any] | None) -> bytes:
        """`data` with `signed_changes` made after its signature."""
        if not signed_changes:
            return data
        return self.wire.write(type_name, merge(self.wire.read(type_name, data), signed_changes))

    def key_update(
        self,
        *,
        revealed: str = NEXT_KEY,
        changes: dict[str, Any] | None = None,
        signed_changes: dict[str, Any] | None = None,
        advance: bool = False,
        next_suite: int | None = None,
        foreign_suite: int | None = None,
        context: dict[str, Any] | None = None,
    ) -> bytes:
        """An owner key update of the Group it holds (Section 6.5) that reveals the key `revealed`
        names, signed with that key over the Group the update names, with `changes` made before the
        signature and `signed_changes` after it. With `advance` the store then holds the Group of the
        next epoch, as a device that takes the update does. With `next_suite` the hash of the key after
        the revealed one covers that cipher suite in place of the suite of the group, so the next
        update reveals a NextOwnerKey of that suite. With `foreign_suite` it is the update of a group
        of that cipher suite in the same epoch, right in every field. With `context` the update names
        its Group and the signature covers that Group with `context` merged into it (Section 3.4)."""
        if foreign_suite is not None:
            foreign = Owner(foreign_suite, b"group of another suite")
            foreign.group["epoch"] = self.group["epoch"]
            return foreign.key_update()
        new_owner_key = self.owner_key(revealed)
        suite_after = next_suite or self.wire.suite_number
        after = self.new_key() if next_suite is None else self.key_named_for(next_suite)
        next_after = self.wire.write("NextOwnerKey", self.next_owner_key(after, suite_after))
        update = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "new_owner_key": self.next_owner_key(new_owner_key, self.next_suite if revealed == NEXT_KEY else None),
            "next_owner_key_hash": self.wire.ref(NEXT_OWNER_KEY, next_after),
            "owner_signature": b"",
        }
        update = merge(update, changes or {})
        # A key of another cipher suite signs nothing in this one: its owner key stands in for it.
        private_key = self.private_keys.get(new_owner_key, self.private_key)
        signed = self.wire.signed(
            "OwnerKeyUpdate", update, private_key, merge(update["group"], context or {}), by_owner=True
        )
        if advance:
            self.previous = (self.group, self.next_key)
            self.group = {
                "owner_key": new_owner_key,
                "epoch": self.group["epoch"] + 1,
                "next_owner_key_hash": update["next_owner_key_hash"],
            }
            self.public_key, self.private_key, self.next_key = new_owner_key, private_key, after
            self.next_suite = suite_after
        return self.resigned("OwnerKeyUpdate", signed, signed_changes)

    def closure(
        self,
        *,
        closing: str = NEXT_KEY,
        changes: dict[str, Any] | None = None,
        signed_changes: dict[str, Any] | None = None,
        of_previous_epoch: bool = False,
    ) -> bytes:
        """The group closure of the Group it holds (Section 6.6), naming and signed with the key
        `closing` names, with `changes` made before the signature and `signed_changes` after it.
        With `of_previous_epoch` it is the closure approved in advance for the epoch before, whose
        Group and closing key are then replaced by the current ones."""
        group, closing_key = self.group, self.owner_key(closing)
        if of_previous_epoch and self.previous is not None:
            group, closing_key = self.previous
        value = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": group,
            "closing_key": self.next_owner_key(closing_key),
            "owner_signature": b"",
        }
        value = merge(value, changes or {})
        signed = self.wire.signed("GroupClosure", value, self.private_keys[closing_key], value["group"], by_owner=True)
        if of_previous_epoch:
            current = {"group": self.group, "closing_key": self.next_owner_key(self.next_key)}
            signed = self.resigned("GroupClosure", signed, current)
        return self.resigned("GroupClosure", signed, signed_changes)

    def salted(self, name: bytes) -> dict[str, Any]:
        return {"salt": self.random.take("salt", self.wire.schema.numbers["Nsalt"]), "name": name}

    def full_group_state(
        self,
        number: int,
        members: list[tuple[bytes, bytes]],
        *,
        host: int = 0,
        unlinked: tuple[int, int] | None = None,
        state_changes: dict[str, Any] | None = None,
        full_changes: dict[str, Any] | None = None,
    ) -> bytes:
        """The line `host` is the host's; every other line may send to every line but its own, except
        that neither of the two lines `unlinked` may send to the other."""
        names = [self.salted(name) for _, name in members]
        lines = []
        for index, (key, _) in enumerate(members):
            apart = unlinked if unlinked is not None and index in unlinked else (index,)
            others = [other for other in range(len(members)) if other not in apart]
            permissions = rules.line_set_of([] if index == host else others, len(members))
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
            "host": host,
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

    def signature_of_state(
        self, state: dict[str, Any], group_changes: dict[str, Any], *, in_context_alone: bool
    ) -> bytes:
        """The signature the group owner would make over the GroupState `state` were its Group another
        one, with `group_changes`: over that Group in the signature content (Section 3.4), and unless
        `in_context_alone` over the state that names it too."""
        group = merge(state["group"], group_changes)
        named = state if in_context_alone else {**state, "group": group}
        signed = self.wire.signed("GroupState", named, self.private_key, group, by_owner=True)
        return self.wire.read("GroupState", signed)["owner_signature"]

    def request(
        self,
        announcement: bytes,
        host_key: bytes,
        messages: list[bytes],
        *,
        authorized: bool = False,
        authorizations: int = 0,
        authorization_fields: dict[str, Any] | None = None,
        authorization_changes: dict[str, Any] | None = None,
        to_another_key: bool = False,
        in_previous_epoch: bool = False,
        content: bytes | None = None,
    ) -> bytes:
        """An owner request to the session of `announcement` with `messages` and, after them, as many
        authorizations as asked (one if `authorized`) (Section 11.3), each with
        `authorization_fields` made before its signature and `authorization_changes` after it. With
        `to_another_key` it is sealed to a new key pair of its own, so the secret it encapsulates is
        not one the session can take. With `in_previous_epoch` the request and its authorizations are
        of the Group before the last update that moved the store, as a request that carries that update
        is. With `content`, those bytes are sealed as the OwnerRequestContent in place of the
        messages."""
        group = self.previous[0] if in_previous_epoch and self.previous is not None else self.group
        value = self.wire.read("SessionAnnouncement", announcement)
        if not self.wire.verifies("SessionAnnouncement", announcement, host_key, group):
            raise ValueError("the session announcement is not signed by the host")
        info = self.wire.write(
            "OwnerRequestInfo",
            {
                "label": OWNER_REQUEST_LABEL,
                "cipher_suite": self.wire.suite_number,
                "group": group,
                "recipient": value["device"],
                "recipient_session": self.wire.session_reference(value["session_key"]),
            },
        )
        randomness = self.random.take("hpke", self.wire.suite.kem.randomness_length)
        recipient_key = value["session_key"]
        if to_another_key:
            kem = self.wire.suite.kem
            recipient_key = kem.key_pair(self.random.take("another key pair", kem.seed_length))[1]
        enc, sender = self.wire.suite.hpke.setup_base_sender(recipient_key, info, randomness)
        for _ in range(max(authorizations, int(authorized))):
            authorization = {
                "header": {},
                "recipient": value["device"],
                "recipient_session": self.wire.session_reference(value["session_key"]),
                "request_ref": self.wire.ref(REQUEST_REFERENCE, enc),
                "owner_signature": b"",
            }
            authorization = merge(authorization, authorization_fields or {})
            private_key = self.private_keys[group["owner_key"]] if in_previous_epoch else self.private_key
            signed = self.wire.signed("OwnerRequestAuthorization", authorization, private_key, group, by_owner=True)
            if authorization_changes:
                written = merge(self.wire.read("OwnerRequestAuthorization", signed), authorization_changes)
                signed = self.wire.write("OwnerRequestAuthorization", written)
            messages = [*messages, signed]
        if content is None:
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

    def admission_epochs(self, response: bytes) -> list[int]:
        """The epoch of the Group of each admission request in the response to one of its requests: the
        Group it holds, or the one before (Section 11.4)."""
        groups = [self.group] if self.previous is None else [self.group, self.previous[0]]
        epochs = []
        for request in self.admission_requests(response):
            if request["group"] not in groups:
                raise ValueError("an admission request names a Group the store never held")
            epochs.append(request["group"]["epoch"])
        return epochs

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
