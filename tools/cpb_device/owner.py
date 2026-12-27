# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The group owner as far as the tests need one: the owner key of each epoch and the recovery keys, which
the group owner holds outside the core, and what they sign, the Group, owner key confirmations, full
group states, owner key updates, group closures, recovery key proofs and group copies (format.md,
Sections 6.1 to 6.6, 6.9, 6.10 and 11.5). It writes them from the
format alone, for the captured devices and for a core that a test gives what no honest host makes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cpb_crypto.signatures import key_pair_of, signature_of
from cpb_format import rules
from cpb_format.codec import (
    BYTE_ORDER,
    HEADER_LENGTH,
    KIND_OFFSET,
    LENGTH_FIELD_WIDTH,
    MINOR_VERSION,
)

from cpb_device import tree
from cpb_device.device import group_of, merge
from cpb_device.wire import (
    DISPLAY_NAME,
    GROUP_NAME,
    RECOVERY_KEY,
    RandomSource,
    Wire,
)

SESSION_LIFETIME = 3600
# The number of the first group state of each epoch (Section 2.4, first_group_state_number).
FIRST_GROUP_STATE = 1

# Which key of the group owner a message reveals, names or is signed with (Sections 6.5, 6.6, 6.9 and
# 6.10): the recovery key the Group names by its hash, the confirming key in the Group, the owner key of
# the epoch, the owner key of the epoch before, or a new key the group owner has named nowhere.
NAMED_KEY = "recovery"
CONFIRMING_KEY = "confirming"
CURRENT_KEY = "current"
PREVIOUS_KEY = "previous"
FRESH_KEY = "fresh"
# The field of a group copy that holds the group state (Section 11.5).
FULL_GROUP_STATE_FIELD = "full_group_state"


@dataclass
class DraftLine:
    """A line of a draft: the device, its display name with its salt, and the lines it may send to."""

    key: bytes
    name: dict[str, Any]
    permitted: set[int] = field(default_factory=set)


@dataclass
class Draft:
    """A group state the group owner has not approved yet (Section 11.3)."""

    group_name: dict[str, Any]
    session_lifetime: int
    application_data_hash: bytes
    host: int = 0
    lines: list[DraftLine] = field(default_factory=list)

    @classmethod
    def of(cls, full: dict[str, Any]) -> Draft:
        """A draft as it begins: the full group state `full`."""
        state, names = full["group_state"], full["display_names"]
        lines = [
            DraftLine(line["member_key"], name, set(rules.line_set_members(line["permissions"])))
            for line, name in zip(full["lines"], names["member_names"], strict=True)
        ]
        return cls(
            names["group_name"],
            state["max_session_lifetime"],
            state["application_data_hash"],
            state["host"],
            lines,
        )

    def keep(self, kept: list[int]) -> None:
        """Leaves the lines `kept` alone; the numbers of the lines in the permissions follow. Without the
        line of the host the first line is the host's until another is named."""
        place = {index: position for position, index in enumerate(kept)}
        self.lines = [self.lines[index] for index in kept]
        for line in self.lines:
            line.permitted = {place[index] for index in line.permitted if index in place}
        self.host = place.get(self.host, 0)

    def link_all(self) -> None:
        """Every line but the host's may send to every other line."""
        for index, line in enumerate(self.lines):
            line.permitted = set() if index == self.host else set(range(len(self.lines))) - {index}


class Owner:
    """The group owner, as far as a test needs one. `public_key` is the owner key of the epoch it is in,
    which signs its group states; `confirming_public` is the confirming key of the Group, which confirms
    that owner key once; `recovery_public` is the recovery key the Group names by its hash. The first
    Group it holds is of `epoch`: whoever learns of a group later never sees the epochs before."""

    def __init__(self, suite_number: int, seed: bytes = b"owner", epoch: int = 0) -> None:
        self.wire = Wire(suite_number)
        self.random = RandomSource(seed)
        # Every key it made, private by public: a core asks it for each signature of the group owner
        # (api.md 5.4).
        self.private_keys: dict[bytes, bytes] = {}
        self.confirming_public = self.new_key()
        self.confirming_private = self.private_keys[self.confirming_public]
        self.recovery_public = self.new_key()
        recovery = self.wire.write("RecoveryKey", {"cipher_suite": suite_number, "public_key": self.recovery_public})
        self.group = {
            "confirming_key": self.confirming_public,
            "epoch": epoch,
            "recovery_key_hash": self.wire.ref(RECOVERY_KEY, recovery),
        }
        # The cipher suite its recovery key names (Section 6.5): the one of the group, unless an
        # update was made to name another.
        self.next_suite = suite_number
        # The Group of the epoch before the current one, and its recovery key, once an update moved it.
        self.previous: tuple[dict[str, Any], bytes] | None = None
        # The owner keys of the epoch it is in and of the epoch before, none before the first.
        self.public_key = b""
        self.previous_public = b""
        self.begin_epoch()

    def begin_epoch(self) -> None:
        """Makes the owner key of the epoch of its Group and confirms it (Sections 6.5 and 6.10)."""
        self.previous_public = self.public_key
        self.public_key = self.new_key()
        self.private_key = self.private_keys[self.public_key]
        self.confirmation = self.owner_key_confirmation()

    def new_key(self) -> bytes:
        """A new key pair of the owner signature algorithm; gives its public key."""
        scheme = self.wire.suite.owner_signature
        private_key, public_key = key_pair_of(scheme, self.random.take("owner key", scheme.seed_length))
        self.private_keys[public_key] = private_key
        return public_key

    def sign(self, public_key: bytes, content: bytes) -> bytes | None:
        """A signature over `content` with the key of `public_key`, if it made that key."""
        private_key = self.private_keys.get(public_key)
        if private_key is None:
            return None
        return signature_of(self.wire.suite.owner_signature, private_key, content)

    def owner_key(self, which: str) -> bytes:
        """The public key that `which` names: NAMED_KEY, CONFIRMING_KEY, CURRENT_KEY, PREVIOUS_KEY or
        FRESH_KEY."""
        if which == FRESH_KEY:
            return self.new_key()
        named = {
            NAMED_KEY: self.recovery_public,
            CONFIRMING_KEY: self.confirming_public,
            CURRENT_KEY: self.public_key,
            PREVIOUS_KEY: self.previous_public,
        }
        return named[which]

    def recovery_key(self, public_key: bytes, suite_number: int | None = None) -> dict[str, Any]:
        return {"cipher_suite": suite_number or self.wire.suite_number, "public_key": public_key}

    def owner_key_confirmation(
        self,
        *,
        signing: str = CONFIRMING_KEY,
        confirmed: str = CURRENT_KEY,
        group: dict[str, Any] | None = None,
        changes: dict[str, Any] | None = None,
        signed_changes: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """The owner key confirmation of the Group it holds, or of `group` (Section 6.10), for the owner key
        `confirmed` names, signed with the key `signing` names, with `changes` made before the signature and
        `signed_changes` after it."""
        value = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": group or self.group,
            "owner_key": self.owner_key(confirmed),
            "confirming_signature": b"",
        }
        value = merge(value, changes or {})
        # A confirming key of another cipher suite signs nothing in this one: `key_update` keeps the key
        # that stands in for it.
        private_key = (
            self.confirming_private if signing == CONFIRMING_KEY else self.private_keys[self.owner_key(signing)]
        )
        signed = self.wire.signed("OwnerKeyConfirmation", value, private_key, value["group"], by_owner=True)
        return self.wire.read("OwnerKeyConfirmation", self.resigned("OwnerKeyConfirmation", signed, signed_changes))

    def key_named_for(self, suite_number: int) -> bytes:
        """A new key that can stand in a RecoveryKey of `suite_number`, whose suite sets the
        length of the key: a key of the group where the lengths are equal, a key of that suite
        otherwise."""
        key = self.new_key()
        other = Owner(suite_number, b"key of another suite")
        return key if len(key) == len(other.recovery_public) else other.recovery_public

    def resigned(self, type_name: str, data: bytes, signed_changes: dict[str, Any] | None) -> bytes:
        """`data` with `signed_changes` made after its signature."""
        if not signed_changes:
            return data
        return self.wire.write(type_name, merge(self.wire.read(type_name, data), signed_changes))

    def key_update(
        self,
        *,
        revealed: str = NAMED_KEY,
        changes: dict[str, Any] | None = None,
        signed_changes: dict[str, Any] | None = None,
        advance: bool = False,
        next_suite: int | None = None,
        foreign_suite: int | None = None,
        context: dict[str, Any] | None = None,
        after: bytes | None = None,
    ) -> bytes:
        """An owner key update of the Group it holds (Section 6.5) that reveals the key `revealed`
        names, signed with that key over the Group the update names, with `changes` made before the
        signature and `signed_changes` after it. With `advance` it then holds the Group of the
        next epoch, as a device that takes the update does. With `next_suite` the hash of the key after
        the revealed one covers that cipher suite in place of the suite of the group, so the next
        update reveals a RecoveryKey of that suite. With `foreign_suite` it is the update of a group
        of that cipher suite in the same epoch, right in every field. With `context` the update names
        its Group and the signature covers that Group with `context` merged into it (Section 3.4).
        With `after` that key, one it made, is the recovery key after the revealed one, so that a core
        can make the same update (Section 11.6)."""
        if foreign_suite is not None:
            foreign = Owner(foreign_suite, b"group of another suite")
            foreign.group["epoch"] = self.group["epoch"]
            return foreign.key_update()
        confirming_key = self.owner_key(revealed)
        suite_after = next_suite or self.wire.suite_number
        if after is None:
            after = self.new_key() if next_suite is None else self.key_named_for(next_suite)
        next_after = self.wire.write("RecoveryKey", self.recovery_key(after, suite_after))
        update = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "confirming_key": self.recovery_key(confirming_key, self.next_suite if revealed == NAMED_KEY else None),
            "recovery_key_hash": self.wire.ref(RECOVERY_KEY, next_after),
            "owner_signature": b"",
        }
        update = merge(update, changes or {})
        # A key of another cipher suite signs nothing in this one: its owner key stands in for it.
        private_key = self.private_keys.get(confirming_key, self.private_key)
        signed = self.wire.signed(
            "OwnerKeyUpdate", update, private_key, merge(update["group"], context or {}), by_owner=True
        )
        if advance:
            self.previous = (self.group, self.recovery_public)
            self.group = {
                "confirming_key": confirming_key,
                "epoch": self.group["epoch"] + 1,
                "recovery_key_hash": update["recovery_key_hash"],
            }
            self.confirming_public, self.confirming_private = confirming_key, private_key
            self.recovery_public, self.next_suite = after, suite_after
            self.begin_epoch()
        return self.resigned("OwnerKeyUpdate", signed, signed_changes)

    def follow_update(self, after: bytes) -> None:
        """Holds the Group a core made with an owner key update of its own (Section 11.4) that named
        `after` as the recovery key after the revealed one."""
        self.previous = (self.group, self.recovery_public)
        recovery = self.wire.write("RecoveryKey", self.recovery_key(after))
        self.group = {
            "confirming_key": self.recovery_public,
            "epoch": self.group["epoch"] + 1,
            "recovery_key_hash": self.wire.ref(RECOVERY_KEY, recovery),
        }
        self.confirming_public = self.recovery_public
        self.confirming_private = self.private_keys[self.confirming_public]
        self.recovery_public, self.next_suite = after, self.wire.suite_number
        self.begin_epoch()

    def closure(
        self,
        *,
        closing: str = NAMED_KEY,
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
            "closing_key": self.recovery_key(closing_key),
            "owner_signature": b"",
        }
        value = merge(value, changes or {})
        signed = self.wire.signed("GroupClosure", value, self.private_keys[closing_key], value["group"], by_owner=True)
        if of_previous_epoch:
            current = {"group": self.group, "closing_key": self.recovery_key(self.recovery_public)}
            signed = self.resigned("GroupClosure", signed, current)
        return self.resigned("GroupClosure", signed, signed_changes)

    def salted(self, name: bytes) -> dict[str, Any]:
        return {"salt": self.random.take("salt", self.wire.schema.numbers["Nsalt"]), "name": name}

    def no_application_data(self) -> bytes:
        """The application data hash of a group state without data of the applications: Nh zero bytes
        (Section 6.1)."""
        return bytes(self.wire.schema.suites[self.wire.suite_number]["Nh"])

    def full_group_state(
        self,
        number: int,
        members: list[tuple[bytes, bytes]],
        *,
        host: int = 0,
        unlinked: tuple[int, int] | None = None,
        state_changes: dict[str, Any] | None = None,
        full_changes: dict[str, Any] | None = None,
        confirmation: dict[str, Any] | None = None,
        signing: str | None = None,
    ) -> bytes:
        """The line `host` is the host's; every other line may send to every line but its own, except
        that neither of the two lines `unlinked` may send to the other. It names no application data."""
        draft = Draft(self.salted(b"group"), SESSION_LIFETIME, self.no_application_data(), host=host)
        for index, (key, name) in enumerate(members):
            apart = unlinked if unlinked is not None and index in unlinked else (index,)
            others = {other for other in range(len(members)) if other not in apart}
            draft.lines.append(DraftLine(key, self.salted(name), set() if index == host else others))
        return self.approved(
            number,
            draft,
            state_changes=state_changes,
            full_changes=full_changes,
            confirmation=confirmation,
            signing=signing,
        )

    def next_group_state(
        self, held: dict[str, Any], changes: dict[str, Any], confirmation: dict[str, Any] | None = None
    ) -> bytes:
        """The full group state the group owner approves after `held` (Section 11.3), in the Group it holds
        itself: `held` without the devices of `removed`, with those of `added`, and with the group name,
        the session lifetime, the application data hash and the host that `changes` name. With
        `link_all` every line but the host's may send to every other; then each of `permissions` changes
        whether `sender` may send to `receiver`. Devices are named by key reference; one of `added` has
        a `key` and a `name`. The first group state of an epoch has the number 1 (Section 6.1). `confirmation` is
        as in `approved`."""
        draft = Draft.of(held)
        removed = set(changes.get("removed", []))
        references = [self.wire.key_reference(line.key) for line in draft.lines]
        draft.keep([index for index, reference in enumerate(references) if reference not in removed])
        draft.lines += [DraftLine(added["key"], self.salted(added["name"])) for added in changes.get("added", [])]
        index_of = {self.wire.key_reference(line.key): index for index, line in enumerate(draft.lines)}
        draft.host = index_of[changes["host"]] if "host" in changes else draft.host
        if changes.get("link_all", False):
            draft.link_all()
        for permission in changes.get("permissions", []):
            sender, receiver = draft.lines[index_of[permission["sender"]]], index_of[permission["receiver"]]
            sender.permitted = sender.permitted - {receiver} | ({receiver} if permission["allowed"] else set())
        draft.lines[draft.host].permitted = set()
        if "group_name" in changes:
            draft.group_name = self.salted(changes["group_name"])
        draft.session_lifetime = changes.get("session_lifetime", draft.session_lifetime)
        draft.application_data_hash = changes.get("application_data_hash", draft.application_data_hash)
        same_epoch = group_of(held["group_state"])["epoch"] == self.group["epoch"]
        number = held["group_state"]["group_state_number"] + 1 if same_epoch else FIRST_GROUP_STATE
        return self.approved(number, draft, confirmation=confirmation)

    def approved(
        self,
        number: int,
        draft: Draft,
        *,
        state_changes: dict[str, Any] | None = None,
        full_changes: dict[str, Any] | None = None,
        confirmation: dict[str, Any] | None = None,
        signing: str | None = None,
    ) -> bytes:
        """The full group state of `draft` with the number `number`, signed by the group owner. With
        `confirmation`, the arguments of `owner_key_confirmation`, it carries another owner key confirmation
        than the one of the epoch and is signed with the owner key that one names, unless `signing` names
        another key."""
        confirming = self.owner_key_confirmation(**confirmation) if confirmation else self.confirmation
        names = [line.name for line in draft.lines]
        lines = [
            {
                "member_key": line.key,
                "permissions": rules.line_set_of(sorted(line.permitted), len(draft.lines)),
                "display_name_hash": self.wire.ref(DISPLAY_NAME, self.wire.write("SaltedName", line.name)),
            }
            for line in draft.lines
        ]
        group_name = draft.group_name
        encoded = [self.wire.write("GroupStateLine", line) for line in lines]
        keys = sorted(self.wire.key_reference(line.key) for line in draft.lines)
        state = {
            "header": {},
            "owner_key_confirmation": confirming,
            "group_state_number": number,
            "host": draft.host,
            "max_session_lifetime": draft.session_lifetime,
            "group_name_hash": self.wire.ref(GROUP_NAME, self.wire.write("SaltedName", group_name)),
            "application_data_hash": draft.application_data_hash,
            "line_count": len(lines),
            "root": tree.root(self.wire.digest, encoded),
            "key_root": tree.root(self.wire.digest, keys),
            "owner_signature": b"",
        }
        state = merge(state, state_changes or {})
        signing_public = self.owner_key(signing) if signing else confirming["owner_key"]
        private_key = self.private_keys.get(signing_public, self.private_key)
        signed = self.wire.signed("GroupState", state, private_key, self.group, by_owner=True)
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
        `in_context_alone` over the state whose owner key confirmation is of that Group too."""
        group = merge(group_of(state), group_changes)
        named = state if in_context_alone else self.of_group(state, group)
        signed = self.wire.signed("GroupState", named, self.private_key, group, by_owner=True)
        return self.wire.read("GroupState", signed)["owner_signature"]

    def signed_with_tail(
        self, type_name: str, message: bytes, public_key: bytes, group: dict[str, Any], tail: bytes
    ) -> bytes:
        """`message` with `tail` before its signature, as the next minor version may add it (Section 3.3), signed
        again over all of it with the key of `public_key`; without a tail it stays in this minor version."""
        after_header = self.wire.to_be_signed(type_name, message)[HEADER_LENGTH:] + tail
        length = len(after_header) + self.wire.signature_length(type_name)
        minor_version = MINOR_VERSION + 1 if tail else MINOR_VERSION
        header = bytes([message[0], minor_version, message[KIND_OFFSET]]) + length.to_bytes(
            LENGTH_FIELD_WIDTH, BYTE_ORDER
        )
        unsigned = header + after_header
        whole = unsigned + bytes(self.wire.signature_length(type_name))
        signature = self.sign(public_key, self.wire.signature_content(type_name, whole, group))
        if signature is None:
            raise ValueError("the group owner did not make that key")
        return unsigned + signature

    def content_with_tails(self, content: bytes, state: dict[str, Any], tail: bytes, inner_tail: bytes) -> bytes:
        """The packet content `content` with the GroupState `state` in it made by a later minor version: with
        `tail`, and with `inner_tail` in its owner key confirmation (Sections 3.3, 6.1 and 6.10)."""
        group, confirmation = group_of(state), state["owner_key_confirmation"]
        written = self.wire.write("GroupState", state)
        inner = self.wire.write("OwnerKeyConfirmation", confirmation)
        later_inner = self.signed_with_tail("OwnerKeyConfirmation", inner, group["confirming_key"], group, inner_tail)
        longer = written.replace(inner, later_inner, 1)
        return content.replace(
            written, self.signed_with_tail("GroupState", longer, confirmation["owner_key"], group, tail), 1
        )

    def of_group(self, state: dict[str, Any], group: dict[str, Any]) -> dict[str, Any]:
        """The GroupState `state` with the confirmation of the same owner key for the Group `group`."""
        return {**state, "owner_key_confirmation": self.owner_key_confirmation(group=group)}

    def recovery_key_proof(
        self,
        *,
        signing: str = NAMED_KEY,
        changes: dict[str, Any] | None = None,
        signed_changes: dict[str, Any] | None = None,
    ) -> bytes:
        """The recovery key proof of the Group it holds (Section 6.9), signed with the key `signing`
        names, with `changes` made before the signature and `signed_changes` after it."""
        value = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "group": self.group,
            "owner_signature": b"",
        }
        value = merge(value, changes or {})
        private_key = self.private_keys[self.owner_key(signing)]
        signed = self.wire.signed("RecoveryKeyProof", value, private_key, value["group"], by_owner=True)
        return self.resigned("RecoveryKeyProof", signed, signed_changes)

    def group_copy(
        self,
        full_group_state: bytes,
        updates: list[bytes],
        *,
        proof: bytes | None = None,
        changes: dict[str, Any] | None = None,
    ) -> bytes:
        """The group copy of `full_group_state` with `updates` (Section 11.5) and `proof`, or the proof
        of the Group it holds, with `changes` made to the whole, which has no signature of its own. A
        full group state without changes goes in as it is, also one that breaks a rule."""
        changes = changes or {}
        kept_whole = FULL_GROUP_STATE_FIELD not in changes
        copied = {
            "header": {},
            "cipher_suite": self.wire.suite_number,
            "owner_key_updates": [self.wire.read("OwnerKeyUpdate", update) for update in updates],
            FULL_GROUP_STATE_FIELD: full_group_state
            if kept_whole
            else self.wire.read("FullGroupState", full_group_state),
            "recovery_key_proof": self.wire.read("RecoveryKeyProof", proof or self.recovery_key_proof()),
        }
        return self.wire.write("GroupCopy", merge(copied, changes))
