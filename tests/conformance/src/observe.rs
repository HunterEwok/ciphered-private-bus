// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a test reads of a run at the interface: the cipher suites the library supports, the
//! messages, records and events of a device, and the time.

use std::cell::Cell;

use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::storage::{Operation, Pending};
use cpb_simulator::{AdmissionRequest, Device, Envelope, Participant, World};
use cpb_sys::{
    CPB_MILLISECONDS_PER_SECOND, cpb_cipher_suite, cpb_code_close_reason, cpb_event_kind, cpb_message_kind,
    cpb_record_kind,
};

use crate::group::{Member, SETTLE_STEPS, state_of};
use crate::states::message_kind;
use crate::{Claim, Failure, SUITES, Strength, supports};

/// The record of the last group state certificate a host issued.
pub const CERTIFICATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE;

/// The environment variable that names the one cipher suite the tests of every suite go through, as `0x0002`:
/// `tools/run_tests.py` gives such a test a process for each suite, so that the suites of a long test run side by
/// side.
pub const ONLY_SUITE_VARIABLE: &str = "CPB_CONFORMANCE_ONLY_SUITE";

/// The cipher suites the library supports, as `cpb_get_suite_lengths` says; only the one that
/// `CPB_CONFORMANCE_ONLY_SUITE` names, if it is set, and none if the library does not support that one.
#[must_use]
pub fn supported_suites() -> Vec<cpb_cipher_suite> {
    let only = std::env::var(ONLY_SUITE_VARIABLE).ok().filter(|name| !name.is_empty());
    let is_asked = |suite: cpb_cipher_suite| only.as_ref().is_none_or(|name| *name == suite_name(suite));
    SUITES.iter().copied().filter(|suite| supports(*suite).0 && is_asked(*suite)).collect()
}

/// The number of a cipher suite as the format writes it, such as `0x0002` (format 4.1).
#[must_use]
pub fn suite_name(suite: cpb_cipher_suite) -> String {
    format!("0x{:04X}", suite.0)
}

/// Fails when the library supports no cipher suite, so that a test that checked nothing does not
/// pass.
///
/// # Errors
///
/// `suites` is empty.
pub fn require_suites(test: &str, suites: &[cpb_cipher_suite]) -> Result<(), Failure> {
    if suites.is_empty() {
        return Err(Failure::from(format!(
            "{test}: the library supports no cipher suite, so nothing was checked (format 4.11)"
        )));
    }
    Ok(())
}

/// The claim of a check of a sentence the text states.
#[must_use]
pub const fn required<'a>(
    test: &'a str,
    requirements: &'a [&'a str],
    section: &'a str,
    expected: &'a str,
) -> Claim<'a> {
    Claim { test, requirements, section, expected, strength: Strength::Required }
}

/// A time of the format in seconds, as a time of the interface in milliseconds.
#[must_use]
pub fn milliseconds(seconds: u32) -> u64 {
    u64::from(seconds) * u64::from(CPB_MILLISECONDS_PER_SECOND)
}

/// The kinds of the messages a device sent since `mark`, in order, one for each message sent.
#[must_use]
pub fn sent_kinds(world: &World, device: usize, mark: usize) -> Vec<cpb_message_kind> {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .map(|envelope| message_kind(&envelope.bytes).unwrap_or(TOO_SHORT_FOR_A_KIND))
        .collect()
}

/// The kind `sent_kinds` gives a message shorter than the header byte that holds its kind: no
/// message kind of one byte has this value, so the message still counts as sent.
pub const TOO_SHORT_FOR_A_KIND: cpb_message_kind = cpb_message_kind(u32::MAX);

/// Takes every message in flight; gives `to` those that `from` sent, in order; gives back what
/// `from` sent.
///
/// # Errors
///
/// A device does not exist or broke a rule of the interface.
pub fn relay(world: &mut World, from: usize, to: usize) -> Result<Vec<Envelope>, Failure> {
    let mut relayed = Vec::new();
    for envelope in world.take_in_flight() {
        if envelope.from == Participant::Device(from) {
            let _ = world.inject(Participant::Device(to), &envelope.from_address, envelope.bytes.clone())?;
            relayed.push(envelope);
        }
    }
    Ok(relayed)
}

/// The first message of `kind` among `envelopes`.
#[must_use]
pub fn first_of_kind(envelopes: Vec<Envelope>, kind: cpb_message_kind) -> Option<Envelope> {
    envelopes.into_iter().find(|envelope| message_kind(&envelope.bytes) == Some(kind))
}

/// Whether a device holds a record of `kind`.
#[must_use]
pub fn holds_record(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world.devices.get(device).is_some_and(|holder| holder.store.records().any(|(name, _)| name.kind == kind.0))
}

/// The devices the events of `kind` a device reported since `mark` name, and the flag each gives:
/// whether that device is suspended, or its key revoked.
#[must_use]
pub fn devices_named(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> Vec<(Vec<u8>, bool)> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == kind)
        .filter_map(|event| match &event.detail {
            EventDetail::Device { device, suspended, .. } => Some((device.clone(), *suspended)),
            _ => None,
        })
        .collect()
}

/// Whether `given` says of `device` what its bootstrapping with `proposed_name` showed: its key and
/// key reference, that name, and the code number its new device announcement carries (format 8.2,
/// 8.5).
///
/// # Errors
///
/// The device does not exist or has no power.
pub fn is_of_the_bootstrapping(
    world: &mut World,
    given: &AdmissionRequest,
    device: usize,
    proposed_name: &[u8],
) -> Result<bool, Failure> {
    let announced = sent_by_device(world, device, cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT);
    let number = given.code_number.as_slice();
    let used = !number.is_empty()
        && announced.iter().any(|envelope| envelope.bytes.windows(number.len()).any(|bytes| bytes == number));
    Ok(used
        && given.proposed_display_name == proposed_name
        && given.device_key == world.device_key(device)?
        && given.device == world.key_reference_of(device)?)
}

/// Whether a device asked to write a record of `kind` that is not confirmed yet.
#[must_use]
pub fn asks_to_store(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world
        .devices
        .get(device)
        .is_some_and(|holder| holder.store.pending().iter().any(|pending| names_kind(pending, kind)))
}

/// Whether a store request names a record of this kind.
#[must_use]
pub fn names_kind(pending: &Pending, kind: cpb_record_kind) -> bool {
    pending.name.kind == kind.0
}

/// The group states a device accepted since `mark`: number and display name of the group.
#[must_use]
pub fn group_states_taken(world: &World, device: usize, mark: usize) -> Vec<(u32, Vec<u8>)> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::GroupState { group_state_number, group_display_name, .. } => {
                Some((*group_state_number, group_display_name.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The application data hash each event of `kind` told that `device` reported since `mark`, for
/// `CPB_EVENT_GROUP_STATE_ACCEPTED` and `CPB_EVENT_EPOCH_CHANGED` (api.md 8.3).
#[must_use]
pub fn application_data_hashes_told(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> Vec<Vec<u8>> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == kind)
        .filter_map(|event| match &event.detail {
            EventDetail::GroupState { application_data_hash, .. } => Some(application_data_hash.clone()),
            _ => None,
        })
        .collect()
}

/// The bytes of the record of `kind` that `device` asks to write and that is not answered yet.
#[must_use]
pub fn asked_to_write(world: &World, device: usize, kind: cpb_record_kind) -> Option<Vec<u8>> {
    let pending = world.devices.get(device)?.store.pending();
    pending.iter().filter(|pending| names_kind(pending, kind)).find_map(|pending| match &pending.operation {
        Operation::Write(record) => Some(record.bytes.clone()),
        Operation::Delete => None,
    })
}

/// As `confirm_all_but`, for the group state certificate of the host.
///
/// # Errors
///
/// As `confirm_all_but`.
pub fn confirm_all_but_the_certificate(world: &mut World, host: usize) -> Result<bool, Failure> {
    confirm_all_but(world, host, CERTIFICATE)
}

/// Answers every write the participants ask for but those of `kind` of the device `keeper`, and
/// delivers the messages, until nothing else is left; gives whether the device asked to write one.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn confirm_all_but(world: &mut World, keeper: usize, kind: cpb_record_kind) -> Result<bool, Failure> {
    confirm_all_that(world, |device, pending| device != keeper || !names_kind(pending, kind))?;
    Ok(asks_to_store(world, keeper, kind))
}

/// Confirms the writes that `answered` chooses by the device and the write, those that follow from them
/// too, and delivers the messages, until none of either is left.
fn confirm_all_that(world: &mut World, answered: impl Fn(usize, &Pending) -> bool) -> Result<(), Failure> {
    for _ in 0..SETTLE_STEPS {
        let others = world
            .devices
            .iter()
            .enumerate()
            .any(|(device, holder)| holder.store.pending().iter().any(|pending| answered(device, pending)));
        if !others && world.network.is_empty() {
            break;
        }
        for device in 0..world.devices.len() {
            world.answer_picked_stores(device, |pending| answered(device, pending))?;
        }
        if world.run_messages(SETTLE_STEPS)? == SETTLE_STEPS {
            break;
        }
    }
    let in_flight = world.network.len();
    if in_flight == 0 {
        return Ok(());
    }
    Err(Failure::from(format!("{in_flight} messages still in flight after {SETTLE_STEPS} deliveries (api.md 3.2)")))
}

/// Confirms the first `count` writes `device` asks for while every write is held, one at a time, and every
/// write of the other participants, of which one may follow from another, as the group copy of a host
/// follows from the change approved on it (api.md 8.3); gives whether another of `device` is left
/// unconfirmed.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn confirm_first(world: &mut World, device: usize, count: usize) -> Result<bool, Failure> {
    for confirmed in 0..=count {
        let _ = world.run_messages(SETTLE_STEPS)?;
        confirm_all_that(world, |other, _| other != device)?;
        let oldest =
            world.devices.get(device).and_then(|holder| holder.store.pending().first().map(|pending| pending.store_id));
        let Some(oldest) = oldest else { return Ok(false) };
        if confirmed < count {
            world.answer_picked_stores(device, |pending| pending.store_id == oldest)?;
        }
    }
    Ok(true)
}

/// Confirms the writes that wait on every device but `device`, whose power failed, so that the others go on
/// as `World::store_policy` says from now on.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn confirm_the_others(world: &mut World, device: usize) -> Result<(), Failure> {
    for other in (0..world.devices.len()).filter(|other| *other != device) {
        if world.devices.get(other).is_some_and(Device::is_powered) {
            world.answer_held_stores(other)?;
        }
    }
    Ok(())
}

/// Why each bootstrapping code of `host` closed that closed since `mark`, in the order it reported them.
#[must_use]
pub fn code_close_reasons(world: &World, host: usize, mark: usize) -> Vec<cpb_code_close_reason> {
    world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { close_reason, .. } => Some(cpb_code_close_reason(*close_reason)),
            _ => None,
        })
        .collect()
}

/// Whether a device reported an event of `kind` since `mark`.
#[must_use]
pub fn reported_kind(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| event.kind == kind)
}

/// Moves the world on until the time passes `seconds` from now or nothing is left to do.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn run_for(world: &mut World, seconds: u32) -> Result<(), Failure> {
    let until = world.now.saturating_add(milliseconds(seconds));
    for _ in 0..SETTLE_STEPS {
        if world.now >= until || !world.step()? {
            break;
        }
    }
    Ok(())
}

/// Moves the world one step at a time until `device` begins a new session; gives the mark of the
/// step in which it did, or none if it did not within the steps of a run.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn step_until_new_session(world: &mut World, device: usize) -> Result<Option<usize>, Failure> {
    let first = state_of(world, device)?.boot_count;
    for _ in 0..SETTLE_STEPS {
        let mark = world.mark();
        if !world.step()? {
            return Ok(None);
        }
        if state_of(world, device)?.boot_count != first {
            return Ok(Some(mark));
        }
    }
    Ok(None)
}

/// The messages of `kind` that `device` sent in the whole run, oldest first.
#[must_use]
pub fn sent_by_device(world: &World, device: usize, kind: cpb_message_kind) -> Vec<Envelope> {
    crate::states::seen_of_kind(world, kind)
        .into_iter()
        .filter(|envelope| envelope.from == Participant::Device(device))
        .collect()
}

/// The messages of `kind` that `sender` addressed to the device with the key reference `reference` since
/// `mark`.
#[must_use]
pub fn sent_to(world: &World, sender: usize, mark: usize, kind: cpb_message_kind, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(Participant::Device(sender), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(kind))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
        })
        .cloned()
        .collect()
}

/// The most rounds of delivery `deliver_holding` makes before it gives up.
const HOLDING_ROUNDS: usize = 64;

/// Delivers every message in flight, and what follows, to its recipients, except the messages for
/// which `is_held` is true, which it takes out of the network and gives back in the order they were
/// sent. Time does not move.
///
/// # Errors
///
/// A participant broke a rule of the interface, or the exchange did not end.
pub fn deliver_holding(world: &mut World, is_held: impl Fn(&Envelope) -> bool) -> Result<Vec<Envelope>, Failure> {
    let mut kept = Vec::new();
    for _ in 0..HOLDING_ROUNDS {
        let flight = world.take_in_flight();
        if flight.is_empty() {
            return Ok(kept);
        }
        for envelope in flight {
            if is_held(&envelope) {
                kept.push(envelope);
                continue;
            }
            let recipients: Vec<Participant> = world
                .recipients(&envelope)
                .into_iter()
                .filter(|recipient| !world.isolated.contains(recipient))
                .collect();
            for recipient in recipients {
                let _ = world.deliver_to(&envelope, recipient)?;
            }
        }
    }
    Err(Failure::from("the exchange did not end while messages were held"))
}

/// Delivers what is in flight and what follows until the host has answered a state request of `member`:
/// gives the group state update packet of that answer, which is not delivered, nor is any later packet
/// or any `HostLine` for the member, also one before the request. The kind of a packet is sealed: the state
/// request is the one packet of its length, and the update the longest packet of the answer (format 9.7, 9.11).
///
/// # Errors
///
/// As `deliver_holding`, or the host answered no state request of the member.
pub fn held_group_state_update(world: &mut World, host: usize, member: &Member) -> Result<Envelope, Failure> {
    held_answer(world, host, member, EarlierHostLines::Held)
}

/// As `held_group_state_update`, but a `HostLine` that comes before the state request reaches the member, which
/// then holds the group state without its names: the display name packets of the host for it are taken out of the
/// network too, and lost.
///
/// # Errors
///
/// As `held_group_state_update`.
pub fn held_names(world: &mut World, host: usize, member: &Member) -> Result<Envelope, Failure> {
    held_answer(world, host, member, EarlierHostLines::Delivered)
}

/// What becomes of a `HostLine` that comes before the state request of its receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EarlierHostLines {
    /// It reaches the group member.
    Delivered,
    /// It is held.
    Held,
}

fn held_answer(
    world: &mut World,
    host: usize,
    member: &Member,
    earlier: EarlierHostLines,
) -> Result<Envelope, Failure> {
    let (host, asking) = (Participant::Device(host), Participant::Device(member.device));
    let is_requested = Cell::new(false);
    let held = deliver_holding(world, |envelope| {
        let kind = message_kind(&envelope.bytes);
        let is_packet = kind == Some(cpb_message_kind::CPB_MESSAGE_PACKET);
        if envelope.from == asking && is_packet && envelope.bytes.len() == STATE_REQUEST_LENGTH {
            is_requested.set(true);
        }
        let is_to_the_member = matches!(&envelope.destination, Destination::Device { key_reference, .. }
            if *key_reference == member.reference);
        let is_host_line = kind == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE);
        let is_held_now = is_requested.get()
            || match earlier {
                EarlierHostLines::Held => is_host_line,
                EarlierHostLines::Delivered => World::is_as_long_as_a_name(envelope),
            };
        envelope.from == host && is_to_the_member && (is_host_line || is_packet) && is_held_now
    })?;
    held.into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
        .max_by_key(|envelope| envelope.bytes.len())
        .ok_or_else(|| Failure::from("the host answered no state request of the group member with a packet"))
}

/// The length of a state request packet (format 9.11).
pub const STATE_REQUEST_LENGTH: usize = 40;

/// The lengths of a cipher suite, as `cpb_get_suite_lengths` gives them; none where the library
/// does not support it.
#[must_use]
pub fn suite_lengths(suite: cpb_cipher_suite) -> Option<cpb_sys::cpb_suite_lengths> {
    let mut lengths = cpb_sys::cpb_suite_lengths {
        struct_size: u32::try_from(size_of::<cpb_sys::cpb_suite_lengths>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    // SAFETY: the structure is valid for writing during the call; the function keeps nothing.
    let status = unsafe { cpb_sys::cpb_get_suite_lengths(suite, &raw mut lengths) };
    (status == cpb_sys::cpb_status::CPB_STATUS_OK).then_some(lengths)
}

/// A cipher suite the library supports whose owner keys, owner signatures and hashes are as long as those
/// of `suite`, if there is one.
#[must_use]
pub fn suite_of_equal_lengths(suite: cpb_cipher_suite) -> Option<cpb_cipher_suite> {
    let lengths_of =
        |suite| suite_lengths(suite).map(|lengths| (lengths.owner_public_key, lengths.owner_signature, lengths.hash));
    let own = lengths_of(suite)?;
    SUITES.into_iter().find(|other| *other != suite && lengths_of(*other) == Some(own))
}

/// The bytes of a message header (format 3.1).
pub const MESSAGE_HEADER_LENGTH: usize = 7;
/// Where `length` is in a message header.
pub const LENGTH_OFFSET: usize = 3;
/// The bytes of `epoch` in a session announcement (format 7.1).
const EPOCH_LENGTH: usize = 2;
/// The bytes of `group_state_number` in an `AnnouncementWithLine` (format 7.5).
const GROUP_STATE_NUMBER_LENGTH: usize = 4;
/// The bytes of `boot_count` in a session announcement.
const BOOT_COUNT_LENGTH: usize = 4;

/// A session announced on the wire (format 7.1), as the bytes of the message read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncedSession {
    /// The key reference of the device that announces it.
    pub device: Vec<u8>,
    /// The session public key.
    pub session_key: Vec<u8>,
    /// The boot count it was signed with.
    pub boot_count: u32,
}

/// The kinds of the two session announcements (format 7.1, 7.2).
const ANNOUNCEMENT_KINDS: [cpb_message_kind; 2] =
    [cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT];

/// The kinds of the messages that end with an announcement (format 7.5, 7.6).
const ANNOUNCEMENT_CARRIERS: [cpb_message_kind; 2] =
    [cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE, cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE];

/// The announcement inside `bytes`, addressed or not: the message itself, or the one an announcement
/// with line or with state ends with (format 7.5, 7.6); none for other messages.
#[must_use]
pub fn announcement_of(bytes: &[u8]) -> Option<&[u8]> {
    announcement_of_kinds(bytes, &ANNOUNCEMENT_KINDS)
}

/// As `announcement_of`, for an announcement of one of `kinds`.
fn announcement_of_kinds<'a>(bytes: &'a [u8], kinds: &[cpb_message_kind]) -> Option<&'a [u8]> {
    let is_wanted = |message: &[u8]| message_kind(message).is_some_and(|kind| kinds.contains(&kind));
    if is_wanted(bytes) {
        return Some(bytes);
    }
    if !message_kind(bytes).is_some_and(|kind| ANNOUNCEMENT_CARRIERS.contains(&kind)) {
        return None;
    }
    (MESSAGE_HEADER_LENGTH..bytes.len()).find_map(|start| {
        let inner = bytes.get(start..)?;
        let length = u32::from_be_bytes(inner.get(LENGTH_OFFSET..MESSAGE_HEADER_LENGTH)?.try_into().ok()?);
        let whole = usize::try_from(length).ok()?.checked_add(MESSAGE_HEADER_LENGTH)?;
        (is_wanted(inner) && whole == inner.len()).then_some(inner)
    })
}

/// The kind of the announcement inside `bytes`, if it is one of the device `reference`: a device also sends back
/// the announcements of others (format 7.1, 7.2, 7.3).
#[must_use]
pub fn own_announcement(bytes: &[u8], reference: &[u8]) -> Option<cpb_message_kind> {
    let announcement = announcement_of(bytes)?;
    let device = announcement.get(MESSAGE_HEADER_LENGTH.checked_add(EPOCH_LENGTH)?..)?;
    device.starts_with(reference).then(|| message_kind(announcement)).flatten()
}

/// Bytes that begin as an announcement of `kind` by the device `reference`, for the unit tests.
#[cfg(test)]
pub(crate) fn announcement_like(kind: cpb_message_kind, reference: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, u8::try_from(kind.0).unwrap_or_default()];
    bytes.resize(MESSAGE_HEADER_LENGTH + EPOCH_LENGTH, 0);
    bytes.extend_from_slice(reference);
    bytes
}

/// The session announcement inside `bytes`: the message itself, or the one an announcement with
/// line ends with (format 7.5); none for other messages.
#[must_use]
pub fn session_announcement(bytes: &[u8]) -> Option<&[u8]> {
    announcement_of_kinds(bytes, &[cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT])
}

/// Every announcement of its latest session that device `holder` may hold of device `sender`: its
/// session announcement and its addressed ones to `holder`, each as it is without the line around it
/// (format 7.1, 7.2, 7.5). Both kinds begin with the same epoch, device, session public key and
/// boot count, which tell one session from another.
#[must_use]
pub fn held_announcements(
    world: &mut World,
    sender: usize,
    holder: usize,
    lengths: &cpb_sys::cpb_suite_lengths,
) -> Vec<Vec<u8>> {
    let sent: Vec<Envelope> =
        world.seen.iter().filter(|envelope| envelope.from == Participant::Device(sender)).cloned().collect();
    let Some(session) = sent.iter().rev().find_map(|envelope| {
        let announcement = session_announcement(&envelope.bytes)?;
        let signature = usize::try_from(lengths.device_signature).ok()?;
        announcement.get(MESSAGE_HEADER_LENGTH..announcement.len().checked_sub(signature)?).map(<[u8]>::to_vec)
    }) else {
        return Vec::new();
    };
    let mut held = Vec::new();
    for envelope in sent {
        let Some(announcement) = announcement_of(&envelope.bytes) else { continue };
        let of_session = announcement.get(MESSAGE_HEADER_LENGTH..).is_some_and(|body| body.starts_with(&session));
        if of_session && world.recipients(&envelope).contains(&Participant::Device(holder)) {
            held.push(announcement.to_vec());
        }
    }
    held
}

/// The epoch of the announcement in `bytes`, addressed or not, alone or inside a message that ends with one
/// (format 7.1, 7.2); none for other messages.
#[must_use]
pub fn announced_epoch(bytes: &[u8]) -> Option<u16> {
    let epoch = announcement_of(bytes)?.get(MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH.checked_add(EPOCH_LENGTH)?)?;
    Some(u16::from_be_bytes(epoch.try_into().ok()?))
}

/// Where the epoch and the number of the group state of the line stand in an `AnnouncementWithLine`: right
/// after its header, the epoch first (format 7.5).
const GROUP_STATE_OF_LINE: std::ops::Range<usize> =
    MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH + EPOCH_LENGTH + GROUP_STATE_NUMBER_LENGTH;

/// The epoch and the number of the group state of the line in an `AnnouncementWithLine` (format 7.5); none
/// for other messages.
#[must_use]
pub fn group_state_of_line(bytes: &[u8]) -> Option<(u16, u32)> {
    if message_kind(bytes) != Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE) {
        return None;
    }
    let (epoch, number) = bytes.get(GROUP_STATE_OF_LINE)?.split_at(EPOCH_LENGTH);
    Some((u16::from_be_bytes(epoch.try_into().ok()?), u32::from_be_bytes(number.try_into().ok()?)))
}

/// An `AnnouncementWithLine` that names the group state of `epoch` and `number` for its line, and is `bytes`
/// otherwise: no signature covers the two fields (format 7.5). None for other messages.
#[must_use]
pub fn with_group_state_of_line(bytes: &[u8], (epoch, number): (u16, u32)) -> Option<Vec<u8>> {
    group_state_of_line(bytes)?;
    let mut changed = bytes.to_vec();
    let order = [epoch.to_be_bytes().as_slice(), number.to_be_bytes().as_slice()].concat();
    changed.get_mut(GROUP_STATE_OF_LINE)?.copy_from_slice(&order);
    Some(changed)
}

/// The epoch of the group state `device` accepted last, which an owner key update alone does not move (format
/// 6.5, api.md A.2); none if it accepted none.
#[must_use]
pub fn epoch_of_group_state(world: &World, device: usize) -> Option<u16> {
    world.events_since(Participant::Device(device), 0).iter().rev().find_map(|event| match &event.detail {
        EventDetail::GroupState { epoch, .. } if event.kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
            Some(*epoch)
        }
        _ => None,
    })
}

/// The session a message announces, alone or with a line around it, read with the lengths of its
/// suite; none for other messages.
#[must_use]
pub fn announced_session(bytes: &[u8], lengths: &cpb_sys::cpb_suite_lengths) -> Option<AnnouncedSession> {
    let announcement = session_announcement(bytes)?;
    let hash = usize::try_from(lengths.hash).ok()?;
    let signature = usize::try_from(lengths.device_signature).ok()?;
    let device_start = MESSAGE_HEADER_LENGTH.checked_add(EPOCH_LENGTH)?;
    let key_start = device_start.checked_add(hash)?;
    let boot_end = announcement.len().checked_sub(signature)?;
    let boot_start = boot_end.checked_sub(BOOT_COUNT_LENGTH)?;
    Some(AnnouncedSession {
        device: announcement.get(device_start..key_start)?.to_vec(),
        session_key: announcement.get(key_start..boot_start)?.to_vec(),
        boot_count: u32::from_be_bytes(announcement.get(boot_start..boot_end)?.try_into().ok()?),
    })
}

/// The session that an announcement of either kind names, alone or inside a message that ends with one (format
/// 7.1, 7.2, 7.5, 7.6): both kinds begin with the same fields. The interface does not give the length of a
/// session public key: it is that of `announced_session` in any session announcement of the suite. None for
/// other messages.
#[must_use]
pub fn session_named(
    bytes: &[u8],
    lengths: &cpb_sys::cpb_suite_lengths,
    session_key_length: usize,
) -> Option<AnnouncedSession> {
    let announcement = announcement_of(bytes)?;
    let device_start = MESSAGE_HEADER_LENGTH.checked_add(EPOCH_LENGTH)?;
    let key_start = device_start.checked_add(usize::try_from(lengths.hash).ok()?)?;
    let boot_start = key_start.checked_add(session_key_length)?;
    let boot_end = boot_start.checked_add(BOOT_COUNT_LENGTH)?;
    Some(AnnouncedSession {
        device: announcement.get(device_start..key_start)?.to_vec(),
        session_key: announcement.get(key_start..boot_start)?.to_vec(),
        boot_count: u32::from_be_bytes(announcement.get(boot_start..boot_end)?.try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use cpb_sys::{cpb_message_kind, cpb_suite_lengths};

    use super::{MESSAGE_HEADER_LENGTH, session_named};

    /// Both kinds of announcement begin with the epoch, the device, the session public key and the boot count,
    /// whatever follows (format 7.1, 7.2).
    #[test]
    fn the_session_of_either_announcement_is_read() {
        const BODY: &[u8] = b"\0\0device" /* epoch, key reference */;
        const KEY: &[u8] = b"public";
        const BOOT_COUNT: u32 = 7;
        let lengths = cpb_suite_lengths { hash: 6, device_signature: 2, ..cpb_suite_lengths::default() };
        for (kind, rest) in [
            (cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, &b"si"[..]),
            (cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT, &b"addressee, encapsulation, si"[..]),
        ] {
            let body = [BODY, KEY, &BOOT_COUNT.to_be_bytes(), rest].concat();
            let length = u32::try_from(body.len()).unwrap_or_default().to_be_bytes();
            let kind = kind.0.to_le_bytes();
            let bytes = [&[0, 0][..], kind.get(..1).unwrap_or_default(), &length, &body].concat();
            assert_eq!(bytes.len(), MESSAGE_HEADER_LENGTH + body.len());
            let session = session_named(&bytes, &lengths, KEY.len());
            let read = session.map(|session| (session.device, session.session_key, session.boot_count));
            assert_eq!(read, Some((b"device".to_vec(), KEY.to_vec(), BOOT_COUNT)));
        }
    }
}
