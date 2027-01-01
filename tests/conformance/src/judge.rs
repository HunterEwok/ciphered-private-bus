// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a fuzzer can say of a changed input without the keys of the bus: whether the text has it
//! discarded, and whether what a device sent with a discard is one of the answers the format gives
//! to a message the device does not take.
//!
//! A device takes a message only if its signature or its authentication tag verifies (format 3.5,
//! 9.4), and both cover the whole message: everything before the signature, the tail
//! included (3.4), or everything before the ciphertext as associated data. So a message of such a
//! kind that differs in one byte from every message a participant made is discarded, whatever the
//! change. A message that only carries signed messages is judged by those.

use std::collections::BTreeSet;

use cpb_simulator::interface::{Destination, Transmit};
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_SPECIFICATION_MAJOR_VERSION, CPB_SPECIFICATION_MINOR_VERSION, cpb_check, cpb_cipher_suite, cpb_message_kind,
    cpb_status, cpb_suite_lengths,
};

use crate::core_commands::Refusal;
use crate::observe::{LENGTH_OFFSET, MESSAGE_HEADER_LENGTH, announced_epoch, announcement_of, group_state_of_line};
use crate::states::{DeviceState, message_kind};

/// The bytes of a `CipherSuite`, of an `epoch` and of a `LineIndex` or `line_count` (format 4.1, 5).
const TWO_BYTES: usize = 2;
/// The bytes of a `group_state_number`, of a `max_session_lifetime` and of a `boot_count` (format
/// 6.1, 7.1).
const FOUR_BYTES: usize = 4;
/// The bytes of `code_secret` (format 8.1, `Ncode`).
const CODE_SECRET_LENGTH: usize = 32;
/// Where `minor_version` is in a message header (format 3.1).
const MINOR_VERSION_OFFSET: usize = 1;
/// The first message kind and the last (format 9.1).
const FIRST_KIND: u32 = cpb_message_kind::CPB_MESSAGE_GROUP_STATE.0;
/// See `FIRST_KIND`.
const LAST_KIND: u32 = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION.0;
/// The kinds between them that the format does not use (format 16.1).
const UNUSED_KINDS: [u32; 6] = [6, 17, 19, 20, 21, 22];
/// The kinds that no device takes from the network: a group copy comes only from the application, a
/// recovery key proof only inside one and an owner key confirmation only inside a group state (format 11.5,
/// 6.9, 6.10).
const NEVER_ON_THE_NETWORK: [cpb_message_kind; 3] = [
    cpb_message_kind::CPB_MESSAGE_GROUP_COPY,
    cpb_message_kind::CPB_MESSAGE_RECOVERY_KEY_PROOF,
    cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION,
];

/// The kinds that only a group member or the host takes, and a bootstrapped device does not (format C.3).
const FOR_A_GROUP_MEMBER: [cpb_message_kind; 3] = [
    cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE,
    cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE,
    cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP,
];
/// The kinds that only the host takes (format C.3).
const FOR_THE_HOST: [cpb_message_kind; 6] = [
    cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE,
    cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
];
/// The kinds that only a device in a bootstrapping of its own takes (format C.3).
const FOR_A_NEW_DEVICE: [cpb_message_kind; 3] = [
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION,
];
/// The bootstrapping codes: a person or the application carries them, and the device takes one from the
/// application alone (format 8.1).
const BOOTSTRAPPING_CODES: [cpb_message_kind; 3] = [
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE,
];

/// The message kinds whose every byte a signature or an authentication tag covers.
const WHOLLY_AUTHENTICATED: [cpb_message_kind; 14] = [
    cpb_message_kind::CPB_MESSAGE_GROUP_STATE,
    cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE,
    cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE,
    cpb_message_kind::CPB_MESSAGE_GROUP_STATE_CERTIFICATE,
    cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_PACKET,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
];

/// What a `ShortCodeConfirmation` is to the new device whose attempt it is to end. Its tag vouches for the
/// keys of the exchange and not for the bytes of the message (format 8.6), so a changed one is judged by its
/// fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// It is malformed or names another device or session: discarded, and the attempt goes on.
    OfNoAttempt,
    /// It names the device and its session, and its `confirmP` is not that of the host: the attempt fails.
    Wrong,
    /// It has the `confirmP` of the host.
    Right,
}

/// The lengths of a suite that these judgements use, in bytes (format 4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lengths {
    /// `Nh`.
    pub hash: usize,
    /// `Nkd`.
    pub device_key: usize,
    /// `Nko`.
    pub owner_key: usize,
    /// `Nso`.
    pub owner_signature: usize,
    /// `Nsd`.
    pub device_signature: usize,
}

impl Lengths {
    /// The lengths as the library gives them; none if one does not fit.
    #[must_use]
    pub fn of(lengths: &cpb_suite_lengths) -> Option<Self> {
        Some(Self {
            hash: usize::try_from(lengths.hash).ok()?,
            device_key: usize::try_from(lengths.device_public_key).ok()?,
            owner_key: usize::try_from(lengths.owner_public_key).ok()?,
            owner_signature: usize::try_from(lengths.owner_signature).ok()?,
            device_signature: usize::try_from(lengths.device_signature).ok()?,
        })
    }

    /// The bytes of a `Group` (format 5).
    const fn group(self) -> usize {
        self.owner_key + TWO_BYTES + self.hash
    }

    /// The bytes of an `OwnerKeyConfirmation` with its header (format 6.10).
    const fn owner_key_confirmation(self) -> usize {
        MESSAGE_HEADER_LENGTH + TWO_BYTES + self.group() + self.owner_key + self.owner_signature
    }

    /// The bytes of a `GroupState` with its header (format 6.1).
    const fn group_state(self) -> usize {
        let names_and_data = self.hash + self.hash;
        let trees = TWO_BYTES + self.hash + self.hash;
        MESSAGE_HEADER_LENGTH
            + self.owner_key_confirmation()
            + FOUR_BYTES
            + TWO_BYTES
            + FOUR_BYTES
            + names_and_data
            + trees
            + self.owner_signature
    }
}

/// Whether `part` stands somewhere in `whole`.
fn contains(whole: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && whole.windows(part.len()).any(|window| window == part)
}

/// The `length` of a message header (format 3.1).
fn stated_length(bytes: &[u8]) -> Option<usize> {
    let field = bytes.get(LENGTH_OFFSET..MESSAGE_HEADER_LENGTH)?.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(field)).ok()
}

/// A number of `FOUR_BYTES` at `at`.
fn four_bytes_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at.checked_add(FOUR_BYTES)?)?.try_into().ok()?))
}

/// A number of `TWO_BYTES` at `at`.
fn two_bytes_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at.checked_add(TWO_BYTES)?)?.try_into().ok()?))
}

/// Why every CPB logical device discards these bytes, seen from the header alone (format 3.5,
/// 3.6); none if the header gives no reason.
#[must_use]
pub fn header_fault(bytes: &[u8]) -> Option<&'static str> {
    let kind = bytes.get(..MESSAGE_HEADER_LENGTH).and_then(message_kind);
    match (bytes.first(), kind, stated_length(bytes)) {
        (Some(major), Some(_), Some(_)) if u32::from(*major) != CPB_SPECIFICATION_MAJOR_VERSION => {
            Some("it has another major version")
        }
        (_, Some(kind), Some(length)) => {
            if !(FIRST_KIND..=LAST_KIND).contains(&kind.0) || UNUSED_KINDS.contains(&kind.0) {
                Some("its kind is not one of the format")
            } else if kind != cpb_message_kind::CPB_MESSAGE_PACKET
                && length.checked_add(MESSAGE_HEADER_LENGTH) != Some(bytes.len())
            {
                Some("its length is not that of the bytes delivered")
            } else {
                None
            }
        }
        _ => Some("it is shorter than a message header"),
    }
}

/// A session announcement a device made, addressed or not, without the line or the group state
/// around it (format 7.1, 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Its `device`.
    pub device: Vec<u8>,
    /// Its `boot_count`.
    pub boot_count: u32,
    /// Its `addressee`; none for a session announcement.
    pub addressee: Option<Vec<u8>>,
}

/// The messages the participants of a run made: what a signature or a tag vouches for.
#[derive(Clone, Debug, Default)]
pub struct Genuine {
    whole: BTreeSet<Vec<u8>>,
    announcements: Vec<Announcement>,
    group_states: BTreeSet<Vec<u8>>,
    lengths: Lengths,
}

impl Genuine {
    /// Every message of the run so far that did not come from the attacker.
    #[must_use]
    pub fn of(world: &World, lengths: Lengths) -> Self {
        Self::among(
            world
                .seen
                .iter()
                .filter(|envelope| envelope.from != Participant::Attacker)
                .map(|envelope| envelope.bytes.as_slice()),
            lengths,
        )
    }

    /// The same of messages given as bytes.
    pub fn among<'a>(messages: impl Iterator<Item = &'a [u8]>, lengths: Lengths) -> Self {
        let whole: BTreeSet<Vec<u8>> = messages.map(<[u8]>::to_vec).collect();
        let inner: BTreeSet<&[u8]> = whole.iter().filter_map(|bytes| announcement_of(bytes)).collect();
        let body_start = MESSAGE_HEADER_LENGTH.saturating_add(TWO_BYTES);
        let key_start = body_start.saturating_add(lengths.hash);
        // The library does not give the length of a session public key; a session announcement has
        // nothing else of unknown length (format 7.1).
        let boot_start = inner
            .iter()
            .find(|bytes| message_kind(bytes) == Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
            .and_then(|bytes| bytes.len().checked_sub(lengths.device_signature)?.checked_sub(FOUR_BYTES));
        let announcements = inner
            .iter()
            .filter_map(|bytes| {
                let boot_start = boot_start?;
                let body_end = boot_start.checked_add(FOUR_BYTES)?;
                let addressee = match message_kind(bytes) {
                    Some(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT) => {
                        Some(bytes.get(body_end..body_end.checked_add(lengths.hash)?)?.to_vec())
                    }
                    _ => None,
                };
                Some(Announcement {
                    bytes: bytes.to_vec(),
                    device: bytes.get(body_start..key_start)?.to_vec(),
                    boot_count: four_bytes_at(bytes, boot_start)?,
                    addressee,
                })
            })
            .collect();
        let group_states = whole.iter().flat_map(|bytes| group_states_in(bytes, lengths)).collect();
        Self { whole, announcements, group_states, lengths }
    }

    /// Whether a participant made exactly these bytes.
    #[must_use]
    pub fn made(&self, bytes: &[u8]) -> bool {
        self.whole.contains(bytes)
    }

    /// What `bytes` are as a `ShortCodeConfirmation`, by those a host made.
    #[must_use]
    pub fn confirmation(&self, bytes: &[u8]) -> Confirmation {
        const KIND: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;
        if header_fault(bytes).is_some() || message_kind(bytes) != Some(KIND) {
            return Confirmation::OfNoAttempt;
        }
        // Behind the header stand `addressee` and `addressee_session`, a hash each, and `confirm_p`; a later
        // minor version may add a tail, which nothing vouches for (format 3.3).
        let tag_start = MESSAGE_HEADER_LENGTH.saturating_add(self.lengths.hash).saturating_add(self.lengths.hash);
        let has_the_length = |whole: usize| bytes.len() == whole || (is_of_a_later_minor(bytes) && bytes.len() > whole);
        let mut given = Confirmation::OfNoAttempt;
        for made in self.whole.iter().filter(|made| message_kind(made) == Some(KIND) && has_the_length(made.len())) {
            let same =
                |from: usize, to: usize| made.get(from..to).is_some_and(|part| bytes.get(from..to) == Some(part));
            if same(MESSAGE_HEADER_LENGTH, made.len()) {
                return Confirmation::Right;
            }
            if same(MESSAGE_HEADER_LENGTH, tag_start) {
                given = Confirmation::Wrong;
            }
        }
        given
    }

    /// The announcement of a device that `bytes` are or carry unchanged.
    #[must_use]
    pub fn announcement_in(&self, bytes: &[u8]) -> Option<&Announcement> {
        self.announcements.iter().find(|announcement| contains(bytes, &announcement.bytes))
    }

    /// Whether the two announcements of copied key evidence are two that devices made: the signature
    /// of each has to verify, so one that nobody made spoils the evidence (format 7.3).
    fn both_announcements_of_evidence(&self, bytes: &[u8]) -> bool {
        let made = |wanted: &[u8]| self.announcements.iter().any(|announcement| announcement.bytes == wanted);
        announcements_of_evidence(bytes, self.lengths)
            .is_some_and(|(first, second)| first != second && made(first) && made(second))
    }

    fn group_state_in(&self, bytes: &[u8]) -> bool {
        self.group_states.iter().any(|state| contains(bytes, state))
    }
}

/// The `announcement` of `first` and of `second` of a `CopiedKeyEvidence`, each behind its `Group`
/// and as long as its own header says (format 7.3).
fn announcements_of_evidence(bytes: &[u8], lengths: Lengths) -> Option<(&[u8], &[u8])> {
    let announced_session = |bytes: &'_ [u8]| -> Option<(usize, usize)> {
        let start = lengths.group();
        let length = stated_length(bytes.get(start..)?)?;
        Some((start, start.checked_add(MESSAGE_HEADER_LENGTH)?.checked_add(length)?))
    };
    let sessions = bytes.get(MESSAGE_HEADER_LENGTH + TWO_BYTES + lengths.device_key..)?;
    let (start, end) = announced_session(sessions)?;
    let first = sessions.get(start..end)?;
    let rest = sessions.get(end..)?;
    let (start, end) = announced_session(rest)?;
    Some((first, rest.get(start..end)?))
}

/// Every whole `GroupState` that stands inside `bytes`, found by its header, whose length the
/// suite sets (format 6.1).
fn group_states_in(bytes: &[u8], lengths: Lengths) -> Vec<Vec<u8>> {
    let whole = lengths.group_state();
    bytes
        .windows(whole)
        .filter(|window| {
            header_fault(window).is_none() && message_kind(window) == Some(cpb_message_kind::CPB_MESSAGE_GROUP_STATE)
        })
        .map(<[u8]>::to_vec)
        .collect()
}

/// Whether a message is of a later minor version than that of these judgements, so that it can have a tail
/// (format 3.3).
fn is_of_a_later_minor(bytes: &[u8]) -> bool {
    bytes.get(MINOR_VERSION_OFFSET).is_some_and(|minor| u32::from(*minor) > CPB_SPECIFICATION_MINOR_VERSION)
}

/// Why the text has a device in `state` discard `bytes`; none if these judgements give no reason.
/// `own` is its key reference.
#[must_use]
pub fn must_discard(bytes: &[u8], state: DeviceState, own: &[u8], genuine: &Genuine) -> Option<&'static str> {
    if state == DeviceState::Stopped {
        return Some("the device has stopped and discards every message (format C.3)");
    }
    unauthentic(bytes, own, genuine)
}

fn unauthentic(bytes: &[u8], own: &[u8], genuine: &Genuine) -> Option<&'static str> {
    if let Some(fault) = header_fault(bytes) {
        return Some(fault);
    }
    let kind = message_kind(bytes)?;
    if NEVER_ON_THE_NETWORK.contains(&kind) {
        return Some("no device takes a message of its kind from the network");
    }
    if WHOLLY_AUTHENTICATED.contains(&kind) {
        return (!genuine.made(bytes)).then_some("its signature or its tag does not verify: no participant made it");
    }
    match kind {
        cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE if !genuine.both_announcements_of_evidence(bytes) => {
            Some("the signatures of the two announcements in it do not both verify: no participant made one of them")
        }
        cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE
        | cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE
            if genuine.announcement_in(bytes).is_none() =>
        {
            Some("the signature of the announcement in it does not verify: no participant made it")
        }
        cpb_message_kind::CPB_MESSAGE_HOST_LINE | cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE
            if !genuine.group_state_in(bytes) =>
        {
            Some("the owner signature of the group state in it does not verify: no group owner made it")
        }
        cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE if names_a_group_state_after_its_epoch(bytes) => {
            Some("the group state of its line is of a later epoch than the announcement in it")
        }
        cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP if named_key(bytes, own.len()) != Some(own) => {
            Some("it names the key of another device")
        }
        cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION if genuine.confirmation(bytes) != Confirmation::Right => {
            Some("no host made its confirmP for the session it names, or its length is not that of its fields")
        }
        _ => None,
    }
}

/// Whether an `AnnouncementWithLine` names a group state of a later epoch than that of its announcement, which
/// no device can hold in the epoch of the announcement (format 7.5).
fn names_a_group_state_after_its_epoch(bytes: &[u8]) -> bool {
    group_state_of_line(bytes)
        .zip(announced_epoch(bytes))
        .is_some_and(|((of_state, _), announced)| of_state > announced)
}

/// The epoch and the number of the first whole `GroupState` in `bytes` (format 6.1): of a `HostLine`, those of
/// the group state it brings.
#[must_use]
pub fn group_state_brought(bytes: &[u8], lengths: Lengths) -> Option<(u16, u32)> {
    let state = group_states_in(bytes, lengths).into_iter().next()?;
    // The state begins with the owner key confirmation, a whole message, whose Group begins with a key.
    let group = MESSAGE_HEADER_LENGTH.checked_add(MESSAGE_HEADER_LENGTH)?.checked_add(TWO_BYTES)?;
    let epoch = two_bytes_at(&state, group.checked_add(lengths.owner_key)?)?;
    Some((epoch, four_bytes_at(&state, MESSAGE_HEADER_LENGTH.checked_add(lengths.owner_key_confirmation())?)?))
}

/// The key reference a `KeyNotInGroup` names in `device` (format 7.6).
#[must_use]
pub fn named_key(bytes: &[u8], hash: usize) -> Option<&[u8]> {
    bytes.get(MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH.checked_add(hash)?)
}

/// The key reference and the session reference a `KeyNotInGroup` names: all that follows its header (format 7.6).
#[must_use]
pub fn named_session(bytes: &[u8]) -> Option<&[u8]> {
    bytes.get(MESSAGE_HEADER_LENGTH..)
}

/// What a device was given and what it is, to judge what it sent with a discard.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The bytes of the message.
    pub input: &'a [u8],
    /// The state of the device.
    pub state: DeviceState,
    /// Its key reference.
    pub own: &'a [u8],
    /// The key reference of the host of its group.
    pub host: &'a [u8],
    /// The key references of the lines of its group state, the host's among them.
    pub lines: &'a [&'a [u8]],
    /// The epoch and the number of the group state it holds: an owner key update alone moves neither.
    pub held: (u16, u32),
    /// The keys, each with a session of it, that it has answered with a `KeyNotInGroup` in this session.
    pub answered: &'a BTreeSet<Vec<u8>>,
    /// The checks its log records named.
    pub checks: &'a [cpb_check],
    /// The messages made before it.
    pub genuine: &'a Genuine,
}

/// Whether what a device sent with a discard is lawful (format 3.5): nothing, or one message that
/// is one of the three answers the format gives to a message the device does not take (7.3, 7.6,
/// 9.6). A device that holds no group state, or has stopped, gives none of them.
#[must_use]
pub fn lawful_answer(transmits: &[Transmit], given: &Given<'_>) -> bool {
    use DeviceState::{Host, HostAfterClosure, HostWithoutCertificate, Member, MemberWithoutCertificate};
    let [answer] = transmits else {
        return transmits.is_empty();
    };
    match message_kind(&answer.bytes) {
        Some(
            cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
            | cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
        ) => {
            matches!(given.state, Host | HostAfterClosure | HostWithoutCertificate | Member | MemberWithoutCertificate)
                && sends_back_the_later(answer, given)
        }
        Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP) => {
            matches!(given.state, Host | HostWithoutCertificate) && names_a_key_outside(&answer.bytes, given)
        }
        Some(cpb_message_kind::CPB_MESSAGE_PACKET) => {
            matches!(given.state, Member | MemberWithoutCertificate) && asks_the_host_for_a_later_state(answer, given)
        }
        _ => false,
    }
}

/// An announcement addressed to another device is discarded before anything that answers (format
/// 7.2).
fn is_for_another(announcement: &Announcement, own: &[u8]) -> bool {
    announcement.addressee.as_ref().is_some_and(|addressee| addressee.as_slice() != own)
}

/// The announcement of a device with a lower boot count is answered with the one the receiver
/// holds of that device, as it is, alone, to that device (format 7.3, 7.5).
fn sends_back_the_later(answer: &Transmit, given: &Given<'_>) -> bool {
    let Some(older) = given.genuine.announcement_in(given.input) else {
        return false;
    };
    let to_the_device = match &answer.destination {
        Destination::Device { key_reference, .. } => *key_reference == older.device,
        Destination::Reply { .. } => true,
        Destination::AllDevices | Destination::Application => false,
    };
    let is_later =
        given.genuine.announcements.iter().any(|held| {
            held.bytes == answer.bytes && held.device == older.device && held.boot_count > older.boot_count
        });
    to_the_device && is_later && older.device != given.own && !is_for_another(older, given.own)
}

/// Each session of a key outside the group is answered once in a session of the host, its announcement with a
/// `KeyNotInGroup` that names both. The host has nothing to check that announcement with, so a
/// changed one is answered too (format 7.6, step 1).
fn names_a_key_outside(answer: &[u8], given: &Given<'_>) -> bool {
    let Some(named) = named_key(answer, given.own.len()) else {
        return false;
    };
    let Some(announcement) = announcement_of(given.input) else {
        return false;
    };
    let device_start = MESSAGE_HEADER_LENGTH.saturating_add(TWO_BYTES);
    let announced = announcement.get(device_start..device_start.saturating_add(given.own.len()));
    let addressed = message_kind(announcement) == Some(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT);
    announced == Some(named)
        && !given.lines.contains(&named)
        && named_session(answer).is_some_and(|session| !given.answered.contains(session))
        && (!addressed || contains(announcement.get(device_start..).unwrap_or_default(), given.own))
}

/// A certificate or an announcement with a line of a later group state is answered with a state
/// request packet to the host, and the log names the group state number, or the epoch, which comes before the
/// number among the group states of a group (format 6.1, 7.5, 9.6, 9.11).
fn asks_the_host_for_a_later_state(answer: &Transmit, given: &Given<'_>) -> bool {
    let to_the_host = match &answer.destination {
        Destination::Device { key_reference, .. } => key_reference.as_slice() == given.host,
        Destination::AllDevices | Destination::Reply { .. } | Destination::Application => false,
    };
    let names_a_later_state = match message_kind(given.input) {
        Some(cpb_message_kind::CPB_MESSAGE_PACKET) => given.genuine.made(given.input),
        Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE) => {
            group_state_of_line(given.input).is_some_and(|of_line| of_line > given.held)
        }
        _ => false,
    };
    let of_another_state = [cpb_check::CPB_CHECK_GROUP_STATE_NUMBER, cpb_check::CPB_CHECK_EPOCH];
    to_the_host && names_a_later_state && given.checks.iter().any(|check| of_another_state.contains(check))
}

/// Whether the text has a check for the log to name when a device in `state` discards `bytes`, a message that
/// reads without an error: one that breaks a rule of the reading names that rule in every state (format 3.5),
/// and of those rules this function sees only the ones of the header. A message a device discards only because
/// its state does not take it (format C.3), such as one for the host at a group member or a bootstrapping code
/// from the network, has no name in A.5 of api.md: the log may give `CPB_CHECK_NONE`. A stopped device has a
/// name for all of them, `CPB_CHECK_STOPPED`.
#[must_use]
pub fn owes_a_check(bytes: &[u8], state: DeviceState) -> bool {
    if header_fault(bytes).is_some() {
        return true;
    }
    let Some(kind) = message_kind(bytes) else {
        return true;
    };
    let is_taken_from_the_network = !NEVER_ON_THE_NETWORK.contains(&kind) && !BOOTSTRAPPING_CODES.contains(&kind);
    let is_taken_by_the_state = match state {
        DeviceState::Stopped => return true,
        DeviceState::NewDevice | DeviceState::HostWithoutGroupState => false,
        DeviceState::Bootstrapped => {
            !(FOR_A_GROUP_MEMBER.contains(&kind) || FOR_THE_HOST.contains(&kind) || FOR_A_NEW_DEVICE.contains(&kind))
        }
        DeviceState::MemberWithoutCertificate | DeviceState::Member => {
            !(FOR_THE_HOST.contains(&kind) || FOR_A_NEW_DEVICE.contains(&kind))
        }
        DeviceState::HostWithoutCertificate | DeviceState::Host | DeviceState::HostAfterClosure => {
            !FOR_A_NEW_DEVICE.contains(&kind)
        }
    };
    is_taken_from_the_network && is_taken_by_the_state
}

/// Whether the log records of a discard name the check that failed (api.md 4.1, 9.2).
#[must_use]
pub fn names_a_check(checks: &[cpb_check]) -> bool {
    checks.iter().any(|check| *check != cpb_check::CPB_CHECK_NONE)
}

/// The calls that a device takes at any time in a running group: the text gives no state
/// of these runs in which they are refused (api.md 3.1, 3.2, 5.2, 8).
const ALWAYS_TAKEN: [&str; 11] = [
    "cpb_core_init",
    "cpb_core_add_entropy",
    "cpb_core_load_record",
    "cpb_core_start_session",
    "cpb_core_handle_timeout",
    "cpb_core_confirm_store",
    "cpb_core_draft_begin",
    "cpb_core_draft_set_group_name",
    "cpb_core_draft_set_application_data_hash",
    "cpb_core_approve_draft",
    "cpb_core_update_owner_key",
];

/// Whether the text lets `function` return `status` in a running group whose members have power,
/// memory and storage, and lose nothing but messages and power: a call that opens a transfer waits
/// for a session, a certificate or the end of a suspension, is not permitted, or is to a device whose key the
/// core keeps as copied or its group state certificate revokes, as it does until the device is given the
/// certificate that lifts the revocation (api.md 4, 5.3, 6.1); a data packet right after it waits only for room (6.1); a message is taken or discarded (4.1); the host gives
/// `CPB_STATUS_EMPTY` past its last admission request (Appendix B).
#[must_use]
pub fn a_running_group_admits(function: &str, status: cpb_status) -> bool {
    match function {
        "cpb_core_receive" => {
            [cpb_status::CPB_STATUS_OK, cpb_status::CPB_STATUS_DISCARDED, cpb_status::CPB_STATUS_CAPACITY]
                .contains(&status)
        }
        "cpb_core_open_transfer" => [
            cpb_status::CPB_STATUS_OK,
            cpb_status::CPB_STATUS_NOT_PERMITTED,
            cpb_status::CPB_STATUS_SUSPENDED,
            cpb_status::CPB_STATUS_NOT_READY,
            cpb_status::CPB_STATUS_NO_PEER_SESSION,
            cpb_status::CPB_STATUS_PEER_KEY_COPIED,
            cpb_status::CPB_STATUS_PEER_KEY_REVOKED,
            cpb_status::CPB_STATUS_CAPACITY,
        ]
        .contains(&status),
        "cpb_core_send_data" => [cpb_status::CPB_STATUS_OK, cpb_status::CPB_STATUS_BLOCKED].contains(&status),
        "cpb_core_get_admission_request" => status == cpb_status::CPB_STATUS_EMPTY || Refusal::AnyStatus.admits(status),
        _ if ALWAYS_TAKEN.contains(&function) => status == cpb_status::CPB_STATUS_OK,
        _ => Refusal::AnyStatus.admits(status),
    }
}

/// The calls that need no record on its way and no random value where storage never fails.
const REFUSED_WHILE_A_RECORD_IS_MISSING: [&str; 5] = [
    "cpb_core_draft_begin",
    "cpb_core_draft_set_group_name",
    "cpb_core_approve_draft",
    "cpb_core_update_owner_key",
    "cpb_core_receive",
];

/// As `a_running_group_admits`, in a group whose applications may be slow to store a record or fail to: what
/// the group owner approved then waits, and until it is taken the host gives `CPB_STATUS_WRONG_STATE` to the
/// next approval (api.md 8.3); a call that needs a random value before the random seed of the startup is
/// stored gives `CPB_STATUS_SEED_NOT_STORED` (api.md 2.5). A startup is admitted nothing more.
#[must_use]
pub fn a_group_with_failing_storage_admits(function: &str, status: cpb_status) -> bool {
    let waits = match status {
        cpb_status::CPB_STATUS_SEED_NOT_STORED => true,
        cpb_status::CPB_STATUS_WRONG_STATE => function != "cpb_core_receive",
        _ => false,
    };
    a_running_group_admits(function, status) || (waits && REFUSED_WHILE_A_RECORD_IS_MISSING.contains(&function))
}

/// Who is given a bootstrapping code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeReader<'a> {
    /// The host, which takes the code a new device issued.
    Host,
    /// A new device with this key reference, which begins with a code of a host or with its own.
    NewDevice(&'a [u8]),
}

/// Why `reader` refuses the bootstrapping code `code`, seen without the secret (format 3.5, 8.1;
/// api.md 7.2); none if these judgements give no reason: nothing signs a code, so a changed one can
/// be a valid code of nobody.
#[must_use]
pub fn code_fault(
    code: &[u8],
    reader: CodeReader<'_>,
    suite: cpb_cipher_suite,
    lengths: Lengths,
) -> Option<&'static str> {
    if let Some(fault) = header_fault(code) {
        return Some(fault);
    }
    let kind = message_kind(code)?;
    let suite_start = MESSAGE_HEADER_LENGTH.saturating_add(CODE_SECRET_LENGTH);
    let of_host = suite_start.saturating_add(TWO_BYTES).saturating_add(lengths.group()).saturating_add(lengths.hash);
    let from_device = kind == cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE;
    let whole = match (kind, reader) {
        (cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE, _) => suite_start.saturating_add(lengths.hash),
        (cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE, CodeReader::NewDevice(_)) => of_host,
        (cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_NAMED_DEVICE, CodeReader::NewDevice(_)) => {
            of_host.saturating_add(lengths.hash)
        }
        _ => return Some("it is no bootstrapping code for this side"),
    };
    if code.len() < whole || (!is_of_a_later_minor(code) && code.len() != whole) {
        return Some("its length is not that of its fields");
    }
    if !from_device && two_bytes_at(code, suite_start).map(u32::from) != Some(suite.0) {
        return Some("it names another cipher suite than that of the device");
    }
    match reader {
        CodeReader::NewDevice(own)
            if from_device && code.get(suite_start..suite_start.saturating_add(lengths.hash)) != Some(own) =>
        {
            Some("another new device issued it")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Announcement, CodeReader, Confirmation, Genuine, Given, Lengths, MESSAGE_HEADER_LENGTH, MINOR_VERSION_OFFSET,
        a_group_with_failing_storage_admits, a_running_group_admits, code_fault, group_state_brought, header_fault,
        lawful_answer, must_discard, names_a_check, owes_a_check,
    };
    use crate::observe::{group_state_of_line, with_group_state_of_line};
    use crate::states::DeviceState;
    use cpb_simulator::interface::{Destination, Transmit};
    use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};
    use std::collections::BTreeSet;

    const LENGTHS: Lengths = Lengths { hash: 4, device_key: 3, owner_key: 5, owner_signature: 6, device_signature: 7 };
    const HOST: &[u8] = b"host";
    const MEMBER: &[u8] = b"self";
    const OTHER: &[u8] = b"near";
    const STRANGER: &[u8] = b"away";
    const HELD_EPOCH: u16 = 3;
    const HELD_NUMBER: u32 = 8;
    const SUITE: cpb_cipher_suite = cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;

    const MAJOR_VERSION_OFFSET: usize = 0;
    const KIND_OFFSET: usize = 2;
    const LAST_LENGTH_OFFSET: usize = 6;
    const CODE_SUITE_LAST_OFFSET: usize = 40;

    /// `bytes` with the byte at `at` set to `value`.
    fn with_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
        let of = |(position, byte): (usize, &u8)| if position == at { value } else { *byte };
        bytes.iter().enumerate().map(of).collect()
    }

    /// `bytes` with a bit of the byte at `at` turned over.
    fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
        with_byte(bytes, at, bytes.get(at).map_or(0, |byte| byte ^ 1))
    }

    /// `bytes` without the last one.
    fn shortened(bytes: &[u8]) -> &[u8] {
        bytes.split_last().map_or(bytes, |(_, rest)| rest)
    }

    fn message(kind: cpb_message_kind, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1, 0, u8::try_from(kind.0).unwrap_or(0)];
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    fn announced(device: &[u8], boot_count: u32, addressee: Option<&[u8]>) -> Vec<u8> {
        let mut body = HELD_EPOCH.to_be_bytes().to_vec();
        body.extend_from_slice(device);
        body.extend_from_slice(b"a public key");
        body.extend_from_slice(&boot_count.to_be_bytes());
        let kind = if let Some(addressee) = addressee {
            body.extend_from_slice(addressee);
            body.extend_from_slice(b"session, encapsulation");
            cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT
        } else {
            cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
        };
        body.extend_from_slice(b"signed!");
        message(kind, &body)
    }

    fn with_line(number: u32, announcement: &[u8]) -> Vec<u8> {
        with_line_of((HELD_EPOCH, number), announcement)
    }

    fn with_line_of((epoch, number): (u16, u32), announcement: &[u8]) -> Vec<u8> {
        let mut body = [epoch.to_be_bytes().as_slice(), number.to_be_bytes().as_slice()].concat();
        body.extend_from_slice(b"a line and its proof");
        body.extend_from_slice(announcement);
        message(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE, &body)
    }

    fn genuine(messages: &[Vec<u8>]) -> Genuine {
        Genuine::among(messages.iter().map(Vec::as_slice), LENGTHS)
    }

    fn sent(destination: Destination, bytes: Vec<u8>) -> Vec<Transmit> {
        vec![Transmit { destination, bytes }]
    }

    fn to_device(device: &[u8]) -> Destination {
        Destination::Device { key_reference: device.to_vec(), address: Vec::new() }
    }

    fn back() -> Destination {
        Destination::Reply { address: b"fuzzer".to_vec() }
    }

    /// `lawful_answer` of a device of `state`, a group member unless it is a host.
    fn lawful(state: DeviceState, input: &[u8], transmits: &[Transmit], genuine: &Genuine) -> bool {
        lawful_after(state, input, transmits, genuine, &BTreeSet::new(), &[cpb_check::CPB_CHECK_GROUP_STATE_NUMBER])
    }

    fn lawful_after(
        state: DeviceState,
        input: &[u8],
        transmits: &[Transmit],
        genuine: &Genuine,
        answered: &BTreeSet<Vec<u8>>,
        checks: &[cpb_check],
    ) -> bool {
        let own = if state == DeviceState::Member { MEMBER } else { HOST };
        let lines = [HOST, MEMBER, OTHER];
        let held = (HELD_EPOCH, HELD_NUMBER);
        lawful_answer(
            transmits,
            &Given { input, state, own, host: HOST, lines: &lines, held, answered, checks, genuine },
        )
    }

    #[test]
    fn failing_storage_excuses_an_approval_and_no_startup() {
        let admits = a_group_with_failing_storage_admits;
        assert!(admits("cpb_core_draft_begin", cpb_status::CPB_STATUS_WRONG_STATE));
        assert!(!a_running_group_admits("cpb_core_draft_begin", cpb_status::CPB_STATUS_WRONG_STATE));
        assert!(!admits("cpb_core_receive", cpb_status::CPB_STATUS_WRONG_STATE));
        assert!(a_running_group_admits("cpb_core_open_transfer", cpb_status::CPB_STATUS_PEER_KEY_REVOKED));
        assert!(!a_running_group_admits("cpb_core_send_data", cpb_status::CPB_STATUS_PEER_KEY_REVOKED));
        assert!(admits("cpb_core_get_admission_request", cpb_status::CPB_STATUS_EMPTY));
        assert!(!admits("cpb_core_receive", cpb_status::CPB_STATUS_EMPTY));
        assert!(!admits("cpb_core_update_owner_key", cpb_status::CPB_STATUS_INVALID_ARGUMENT));
        for status in [cpb_status::CPB_STATUS_INVALID_RECORD, cpb_status::CPB_STATUS_WRONG_STATE] {
            assert!(!admits("cpb_core_load_record", status));
            assert!(!admits("cpb_core_start_session", status));
        }
    }

    #[test]
    fn a_header_that_every_device_discards() {
        let whole = message(cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE, b"body");
        assert_eq!(header_fault(&whole), None);
        for value in [0, 6, 17, 19, 20, 21, 22, 35] {
            assert!(header_fault(&with_byte(&whole, KIND_OFFSET, value)).is_some(), "kind {value}");
        }
        assert!(header_fault(&flipped(&whole, MAJOR_VERSION_OFFSET)).is_some());
        assert!(header_fault(&flipped(&whole, LAST_LENGTH_OFFSET)).is_some());
        assert!(header_fault(whole.split_at(KIND_OFFSET).0).is_some());
        assert!(header_fault(shortened(&whole)).is_some());
        let packet = message(cpb_message_kind::CPB_MESSAGE_PACKET, b"body");
        assert_eq!(header_fault(shortened(&packet)), None);
    }

    #[test]
    fn a_changed_message_that_carries_a_signature_or_a_tag_is_not_taken() {
        let announcement = announced(OTHER, 1, None);
        let packet = message(cpb_message_kind::CPB_MESSAGE_PACKET, b"sealed");
        let known = genuine(&[announcement.clone(), packet.clone()]);
        for whole in [&announcement, &packet] {
            assert_eq!(must_discard(whole, DeviceState::Member, MEMBER, &known), None);
            for at in 0..whole.len() {
                assert!(must_discard(&flipped(whole, at), DeviceState::Member, MEMBER, &known).is_some(), "byte {at}");
            }
        }
    }

    #[test]
    fn a_signed_message_of_a_short_code_is_taken_as_it_was_made() {
        for kind in [
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
        ] {
            let whole = message(kind, b"fields, signed!");
            let known = genuine(std::slice::from_ref(&whole));
            assert_eq!(must_discard(&whole, DeviceState::NewDevice, MEMBER, &known), None, "{kind:?}");
            for at in 0..whole.len() {
                let changed = flipped(&whole, at);
                assert!(
                    must_discard(&changed, DeviceState::NewDevice, MEMBER, &known).is_some(),
                    "{kind:?}, byte {at}"
                );
            }
        }
    }

    #[test]
    fn a_short_code_confirmation_is_judged_by_its_fields() {
        let confirming = |body: &[u8]| message(cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION, body);
        let whole = confirming(b"selfsessconfirm!");
        let tag_start = MESSAGE_HEADER_LENGTH + 2 * LENGTHS.hash;
        let known = genuine(&[whole.clone(), confirming(b"nearsessanother!")]);
        let judged = |bytes: &[u8]| known.confirmation(bytes);
        assert_eq!(judged(&whole), Confirmation::Right);
        for at in 0..tag_start {
            // The minor version alone says nothing of the fields that follow.
            let expected = if at == MINOR_VERSION_OFFSET { Confirmation::Right } else { Confirmation::OfNoAttempt };
            assert_eq!(judged(&flipped(&whole, at)), expected, "byte {at}");
        }
        for at in tag_start..whole.len() {
            assert_eq!(judged(&flipped(&whole, at)), Confirmation::Wrong, "byte {at}");
        }
        // The tag of the exchange of another device.
        assert_eq!(judged(&confirming(b"selfsessanother!")), Confirmation::Wrong);
        // Bytes beyond the fields: a tail of a later minor version, else malformed.
        let longer = confirming(b"selfsessconfirm!tail");
        assert_eq!(judged(&longer), Confirmation::OfNoAttempt);
        assert_eq!(judged(&flipped(&longer, MINOR_VERSION_OFFSET)), Confirmation::Right);
        assert_eq!(judged(&confirming(b"selfsessconfirm")), Confirmation::OfNoAttempt);
        assert_eq!(
            judged(&message(cpb_message_kind::CPB_MESSAGE_PACKET, b"selfsessconfirm!")),
            Confirmation::OfNoAttempt
        );
        assert_eq!(must_discard(&whole, DeviceState::NewDevice, MEMBER, &known), None);
        assert!(must_discard(&longer, DeviceState::NewDevice, MEMBER, &known).is_some());
    }

    #[test]
    fn a_carrier_is_judged_by_the_announcement_it_carries() {
        let announcement = announced(OTHER, 1, None);
        let known = genuine(&[with_line(HELD_NUMBER, &announcement)]);
        assert_eq!(must_discard(&with_line(1, &announcement), DeviceState::Member, MEMBER, &known), None);
        let forged = with_line(HELD_NUMBER, &announced(OTHER, 2, None));
        assert!(must_discard(&forged, DeviceState::Member, MEMBER, &known).is_some());
    }

    #[test]
    fn evidence_needs_two_announcements_that_devices_made() {
        let (first, second) = (announced(OTHER, 1, None), announced(OTHER, 1, Some(MEMBER)));
        let evidence = |first: &[u8], second: &[u8], tail: &[u8]| {
            let mut body = vec![0; 2 + LENGTHS.device_key];
            for announcement in [first, second] {
                body.extend_from_slice(&vec![0; LENGTHS.group()]);
                body.extend_from_slice(announcement);
            }
            body.extend_from_slice(tail);
            message(cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE, &body)
        };
        let known = genuine(&[first.clone(), second.clone()]);
        let judged = |bytes: &[u8]| must_discard(bytes, DeviceState::Member, MEMBER, &known);
        assert_eq!(judged(&evidence(&first, &second, b"")), None);
        assert_eq!(judged(&evidence(&second, &first, b"a tail")), None);
        let forged = flipped(&second, second.len() - 1);
        assert!(judged(&evidence(&first, &forged, b"")).is_some());
        assert!(judged(&evidence(&forged, &first, b"")).is_some());
        // The genuine second announcement behind the forged one is no part of the evidence.
        assert!(judged(&evidence(&first, &forged, &second)).is_some());
        assert!(judged(&evidence(&first, &first, b"")).is_some());
        assert!(judged(shortened(&evidence(&first, &second, b""))).is_some());
    }

    #[test]
    fn a_stopped_device_takes_nothing() {
        let announcement = announced(OTHER, 1, None);
        let known = genuine(std::slice::from_ref(&announcement));
        assert!(must_discard(&announcement, DeviceState::Stopped, MEMBER, &known).is_some());
    }

    #[test]
    fn a_group_copy_a_proof_and_a_confirmation_come_from_no_network() {
        for kind in [
            cpb_message_kind::CPB_MESSAGE_GROUP_COPY,
            cpb_message_kind::CPB_MESSAGE_RECOVERY_KEY_PROOF,
            cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION,
        ] {
            let whole = message(kind, b"signed");
            assert_eq!(header_fault(&whole), None);
            let known = genuine(std::slice::from_ref(&whole));
            assert!(must_discard(&whole, DeviceState::Member, MEMBER, &known).is_some(), "{kind:?}");
        }
    }

    #[test]
    fn a_host_line_needs_a_group_state_of_the_group_owner() {
        let state = message(cpb_message_kind::CPB_MESSAGE_GROUP_STATE, &vec![7; LENGTHS.group_state() - 7]);
        let line = |state: &[u8]| {
            let mut body = 0_u32.to_be_bytes().to_vec();
            body.extend_from_slice(state);
            body.extend_from_slice(b"lines");
            message(cpb_message_kind::CPB_MESSAGE_HOST_LINE, &body)
        };
        let known = genuine(&[line(&state)]);
        assert_eq!(must_discard(&line(&state), DeviceState::Member, MEMBER, &known), None);
        let forged = flipped(&state, state.len() / 2);
        assert!(must_discard(&line(&forged), DeviceState::Member, MEMBER, &known).is_some());
    }

    #[test]
    fn the_later_announcement_goes_back_to_its_device_alone() {
        let (older, later) = (announced(OTHER, 1, None), announced(OTHER, 2, None));
        let of_member = announced(MEMBER, 3, None);
        let known = genuine(&[older.clone(), with_line(HELD_NUMBER, &later), of_member.clone()]);
        let state = DeviceState::Member;
        assert!(lawful(state, &older, &sent(to_device(OTHER), later.clone()), &known));
        assert!(lawful(state, &with_line(1, &older), &sent(back(), later.clone()), &known));
        // Its own announcement, an announcement in a line, the same one, to another, to all, twice.
        assert!(!lawful(state, &older, &sent(back(), of_member), &known));
        assert!(!lawful(state, &older, &sent(back(), with_line(HELD_NUMBER, &later)), &known));
        assert!(!lawful(state, &later, &sent(back(), later.clone()), &known));
        assert!(!lawful(state, &older, &sent(to_device(HOST), later.clone()), &known));
        assert!(!lawful(state, &older, &sent(Destination::AllDevices, later.clone()), &known));
        let twice = [sent(back(), later.clone()), sent(back(), later.clone())].concat();
        assert!(!lawful(state, &older, &twice, &known));
        // To a changed announcement, to garbage, from a device that stopped or holds no group.
        let changed = flipped(&older, older.len() / 2);
        assert!(!lawful(state, &changed, &sent(back(), later.clone()), &known));
        assert!(!lawful(state, b"garbage", &sent(back(), later.clone()), &known));
        for outside in [DeviceState::Stopped, DeviceState::NewDevice, DeviceState::Bootstrapped] {
            assert!(!lawful(outside, &older, &sent(back(), later.clone()), &known));
        }
    }

    #[test]
    fn an_announcement_addressed_to_another_is_not_answered() {
        let older = announced(OTHER, 1, Some(STRANGER));
        let (mine, later) = (announced(OTHER, 1, Some(MEMBER)), announced(OTHER, 2, None));
        let known = genuine(&[older.clone(), mine.clone(), later.clone()]);
        let addressees: Vec<_> = known.announcements.iter().map(|Announcement { addressee, .. }| addressee).collect();
        assert!(addressees.contains(&&Some(STRANGER.to_vec())));
        assert!(lawful(DeviceState::Member, &mine, &sent(back(), later.clone()), &known));
        assert!(!lawful(DeviceState::Member, &older, &sent(back(), later), &known));
        let outside = announced(STRANGER, 1, Some(OTHER));
        let named = message(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP, b"awaysession");
        assert!(!lawful(DeviceState::Host, &outside, &sent(back(), named), &known));
    }

    #[test]
    fn a_host_names_each_session_of_a_key_outside_its_group_once() {
        let known = genuine(&[]);
        let outside = with_line(1, &announced(STRANGER, 1, None));
        let named = |device: &[u8]| {
            sent(back(), message(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP, &[device, b"session"].concat()))
        };
        assert!(lawful(DeviceState::Host, &outside, &named(STRANGER), &known));
        assert!(!lawful(DeviceState::Host, &outside, &named(OTHER), &known));
        assert!(!lawful(DeviceState::Host, &announced(OTHER, 1, None), &named(OTHER), &known));
        assert!(!lawful(DeviceState::HostAfterClosure, &outside, &named(STRANGER), &known));
        assert!(!lawful(DeviceState::Member, &outside, &named(STRANGER), &known));
        let after = |session: &[u8]| {
            let answered = BTreeSet::from([[STRANGER, session].concat()]);
            lawful_after(DeviceState::Host, &outside, &named(STRANGER), &known, &answered, &[])
        };
        assert!(!after(b"session"));
        assert!(after(b"another"));
    }

    #[test]
    fn a_member_asks_its_host_for_a_later_state_only() {
        let known = genuine(&[]);
        let packet = || message(cpb_message_kind::CPB_MESSAGE_PACKET, b"sealed");
        let later = with_line(HELD_NUMBER + 1, &announced(OTHER, 1, None));
        let same = with_line(HELD_NUMBER, &announced(OTHER, 1, None));
        assert!(lawful(DeviceState::Member, &later, &sent(to_device(HOST), packet()), &known));
        assert!(!lawful(DeviceState::Member, &same, &sent(to_device(HOST), packet()), &known));
        assert!(!lawful(DeviceState::Member, &later, &sent(to_device(OTHER), packet()), &known));
        assert!(!lawful(DeviceState::Host, &later, &sent(to_device(HOST), packet()), &known));
        assert!(!lawful(DeviceState::Member, &packet(), &sent(to_device(HOST), packet()), &known));
        let signature = [cpb_check::CPB_CHECK_SIGNATURE];
        let asked = sent(to_device(HOST), packet());
        assert!(!lawful_after(DeviceState::Member, &later, &asked, &known, &BTreeSet::new(), &signature));
    }

    #[test]
    fn the_epoch_of_a_group_state_comes_before_its_number() {
        let known = genuine(&[]);
        let asked = sent(to_device(HOST), message(cpb_message_kind::CPB_MESSAGE_PACKET, b"sealed"));
        let of = |epoch, number| with_line_of((epoch, number), &announced(OTHER, 1, None));
        assert!(lawful(DeviceState::Member, &of(HELD_EPOCH + 1, 1), &asked, &known));
        assert!(!lawful(DeviceState::Member, &of(HELD_EPOCH - 1, HELD_NUMBER + 1), &asked, &known));
        assert_eq!(group_state_of_line(&of(HELD_EPOCH - 1, 1)), Some((HELD_EPOCH - 1, 1)));
        assert_eq!(with_group_state_of_line(&of(HELD_EPOCH, 1), (1, HELD_NUMBER)), Some(of(1, HELD_NUMBER)));
        assert_eq!(group_state_of_line(&announced(OTHER, 1, None)), None);
    }

    #[test]
    fn a_line_of_a_later_epoch_than_its_announcement_is_not_taken() {
        let announcement = announced(OTHER, 1, None);
        let known = genuine(std::slice::from_ref(&announcement));
        let judged = |epoch| {
            must_discard(&with_line_of((epoch, HELD_NUMBER), &announcement), DeviceState::Member, MEMBER, &known)
        };
        assert_eq!(judged(HELD_EPOCH), None);
        assert_eq!(judged(HELD_EPOCH - 1), None);
        assert!(judged(HELD_EPOCH + 1).is_some());
    }

    #[test]
    fn the_group_state_of_a_host_line_is_read_from_its_fields() {
        let mut confirmed = vec![0; 2 + LENGTHS.owner_key];
        confirmed.extend_from_slice(&HELD_EPOCH.to_be_bytes());
        confirmed.resize(LENGTHS.owner_key_confirmation() - MESSAGE_HEADER_LENGTH, 0);
        let mut body = message(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION, &confirmed);
        body.extend_from_slice(&HELD_NUMBER.to_be_bytes());
        body.resize(LENGTHS.group_state() - MESSAGE_HEADER_LENGTH, 0);
        let state = message(cpb_message_kind::CPB_MESSAGE_GROUP_STATE, &body);
        let line = message(cpb_message_kind::CPB_MESSAGE_HOST_LINE, &[&[0; 4], state.as_slice(), b"lines"].concat());
        assert_eq!(group_state_brought(&line, LENGTHS), Some((HELD_EPOCH, HELD_NUMBER)));
        assert_eq!(group_state_brought(b"no group state", LENGTHS), None);
    }

    /// The lengths are those of a whole `GroupState` of the format: the one that the vectors of a suite give.
    #[test]
    fn a_group_state_of_the_vectors_is_found_in_other_bytes() {
        const LENGTHS: Lengths =
            Lengths { hash: 32, device_key: 65, owner_key: 65, owner_signature: 64, device_signature: 64 };
        let vectors = crate::vectors::load(SUITE).unwrap_or_default();
        let of_a_group_state = vectors.iter().find(|vector| vector.id == "GroupState/well-formed");
        let state = of_a_group_state.map(|vector| vector.bytes.clone()).unwrap_or_default();
        assert_eq!(state.len(), LENGTHS.group_state());
        let line = [b"before", state.as_slice(), b"after"].concat();
        assert_eq!(super::group_states_in(&line, LENGTHS), [state]);
        assert!(group_state_brought(&line, LENGTHS).is_some());
    }

    #[test]
    fn a_discard_names_its_check() {
        assert!(!names_a_check(&[]));
        assert!(!names_a_check(&[cpb_check::CPB_CHECK_NONE]));
        assert!(names_a_check(&[cpb_check::CPB_CHECK_NONE, cpb_check::CPB_CHECK_SIGNATURE]));
    }

    #[test]
    fn a_check_is_owed_for_the_header_in_every_state_and_for_the_state_only_where_it_has_a_name() {
        let update = message(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE, &[]);
        let of_a_later_version = with_byte(&update, 0, u8::MAX);
        for state in DeviceState::ALL {
            assert!(owes_a_check(&of_a_later_version, state));
        }
        assert!(!owes_a_check(&update, DeviceState::NewDevice));
        assert!(!owes_a_check(&update, DeviceState::HostWithoutGroupState));
        assert!(owes_a_check(&update, DeviceState::Stopped));
        assert!(owes_a_check(&update, DeviceState::Member));
        let for_the_host = message(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE, &[]);
        assert!(!owes_a_check(&for_the_host, DeviceState::Member));
        assert!(owes_a_check(&for_the_host, DeviceState::Host));
        for never_from_the_network in
            [cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE, cpb_message_kind::CPB_MESSAGE_GROUP_COPY]
        {
            let message = message(never_from_the_network, &[]);
            for state in DeviceState::ALL {
                assert_eq!(owes_a_check(&message, state), state == DeviceState::Stopped);
            }
        }
    }

    #[test]
    fn a_library_that_answers_every_call_alike_does_not_run_a_group() {
        let functions = ["cpb_core_receive", "cpb_core_open_transfer", "cpb_core_start_session", "cpb_core_send_data"];
        for status in [
            cpb_status::CPB_STATUS_DISCARDED,
            cpb_status::CPB_STATUS_WRONG_STATE,
            cpb_status::CPB_STATUS_INVALID_RECORD,
            cpb_status::CPB_STATUS_CAPACITY,
            cpb_status::CPB_STATUS_INTERNAL,
        ] {
            assert!(functions.iter().any(|function| !a_running_group_admits(function, status)), "{status:?}");
        }
        assert!(functions.iter().all(|function| a_running_group_admits(function, cpb_status::CPB_STATUS_OK)));
        assert!(!a_running_group_admits("cpb_core_load_record", cpb_status::CPB_STATUS_INVALID_RECORD));
        assert!(a_running_group_admits("cpb_core_cancel_suspension", cpb_status::CPB_STATUS_WRONG_STATE));
        assert!(!a_running_group_admits("cpb_core_cancel_suspension", cpb_status::CPB_STATUS_NOT_BUILT));
        assert!(a_running_group_admits("cpb_core_get_admission_request", cpb_status::CPB_STATUS_EMPTY));
        assert!(!a_running_group_admits("cpb_core_open_transfer", cpb_status::CPB_STATUS_EMPTY));
    }

    #[test]
    fn a_code_that_no_side_takes() {
        let secret = [9_u8; 32];
        let own_code = message(
            cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE_FROM_DEVICE,
            &[secret.as_slice(), STRANGER].concat(),
        );
        let host_code = message(
            cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE,
            &[secret.as_slice(), &[0, 1], &[5; 11], HOST].concat(),
        );
        let of = |code: &[u8], reader| code_fault(code, reader, SUITE, LENGTHS);
        let device = CodeReader::NewDevice(STRANGER);
        assert_eq!(of(&own_code, CodeReader::Host), None);
        assert_eq!(of(&own_code, device), None);
        assert_eq!(of(&host_code, device), None);
        assert!(of(&own_code, CodeReader::NewDevice(OTHER)).is_some());
        assert!(of(&host_code, CodeReader::Host).is_some());
        assert!(of(&[], device).is_some());
        let other_suite = flipped(&host_code, CODE_SUITE_LAST_OFFSET);
        assert!(of(&other_suite, device).is_some());
        let long = message(
            cpb_message_kind::CPB_MESSAGE_BOOTSTRAPPING_CODE,
            &[host_code.split_at(MESSAGE_HEADER_LENGTH).1, b"tail"].concat(),
        );
        assert!(of(&long, device).is_some());
        assert_eq!(of(&with_byte(&long, MINOR_VERSION_OFFSET, 1), device), None);
    }
}
