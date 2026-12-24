// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of a repeated announcement share: a host has answered the announcement with which a new device
//! begins bootstrapping, a `NewDeviceAnnouncement` (format 8.2) or a `ShortCodeAnnouncement` (8.6), and is given
//! it again, as it was made or with one bit changed. The format does not say which of the checks that fail a
//! device looks at first, so the results only show which one the host named.

use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

use crate::group::{event_kinds, settle_network};
use crate::observe::{MESSAGE_HEADER_LENGTH, reported_kind, sent_kinds, suite_lengths};
use crate::states::{message_kind, snapshot};
use crate::{Claim, Failure, record};

/// The bytes of a `uint32` in a message.
pub const FOUR_BYTES: usize = 4;
/// Where `minor_version` is in a message header (format 3.1).
const MINOR_VERSION_OFFSET: usize = 1;
/// An address from which no message came before.
const UNKNOWN_ADDRESS: &[u8] = b"address of nobody";

/// A place of a message a test changes: its name, and the byte.
pub type Place = (&'static str, usize);

/// A new device and the host that has answered its announcement.
#[derive(Clone, Copy, Debug)]
pub struct Pair {
    /// The host.
    pub host: usize,
    /// The new device.
    pub device: usize,
}

/// The places of an announcement of `whole` bytes that a test changes, one byte each: `minor_version`,
/// `device_key`, `session_key`, the fields `behind` it, given with their lengths, and three places of
/// `device_signature`, which covers all the others (format 3.4, 8.2, 8.6). None if the message is too short.
#[must_use]
pub fn changed_places(suite: cpb_cipher_suite, whole: usize, behind: &[Place]) -> Option<Vec<Place>> {
    let lengths = suite_lengths(suite)?;
    let signature_length = usize::try_from(lengths.device_signature).ok()?;
    let key_end = MESSAGE_HEADER_LENGTH.checked_add(usize::try_from(lengths.device_public_key).ok()?)?;
    let signature = whole.checked_sub(signature_length)?;
    let mut places = vec![
        ("minor_version", MINOR_VERSION_OFFSET),
        ("the first byte of device_signature", signature),
        ("a byte in the middle of device_signature", signature.checked_add(signature_length / 2)?),
        ("the last byte of device_signature", whole.checked_sub(1)?),
        ("device_key", key_end.checked_sub(1)?),
    ];
    let mut end = signature;
    for (name, length) in behind.iter().rev() {
        places.push((*name, end.checked_sub(1)?));
        end = end.checked_sub(*length)?;
    }
    // What is left behind the device key is `session_key`, whose length the library does not give.
    places.push(("session_key", end.checked_sub(1).filter(|last| *last >= key_end)?));
    Some(places)
}

/// Gives the host `announcement` with one bit changed at each of `places`, from the address of the new device and
/// from one the host has not heard, and records for each whether the host discarded it: `CPB_STATUS_DISCARDED`,
/// no message, no write, no event and the same state snapshot. Gives what it did instead where it did not; `run`
/// names the run in the results.
///
/// # Errors
///
/// The device has no power, or a place lies outside the message.
pub fn discards_changed_repeats(
    world: &mut World,
    claim: Claim<'_>,
    run: &str,
    host: usize,
    announcement: &Envelope,
    places: &[Place],
) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    for (field, place) in places {
        for (address, origin) in
            [(announcement.from_address.as_slice(), "its own address"), (UNKNOWN_ADDRESS, "an unknown address")]
        {
            let mut changed = announcement.bytes.clone();
            *changed.get_mut(*place).ok_or("the announcement is shorter than its fields")? ^= 1;
            let (holds, reaction) = reaction_to(world, host, address, &changed)?;
            let observed = format!("{run}: {field} changed, from {origin}: {reaction}");
            if record(world, claim, &observed, holds)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    Ok(failed)
}

/// Whether the host discarded `bytes` and changed nothing, and what it did.
fn reaction_to(world: &mut World, host: usize, address: &[u8], bytes: &[u8]) -> Result<(bool, String), Failure> {
    let before = snapshot(world, host)?;
    let delivery = world.inject_quietly(host, address, bytes)?;
    let broken = world.observe().err();
    let _ = world.take_in_flight();
    let (_, error) = world.devices.get_mut(host).ok_or("no such device")?.last_error()?;
    let named = error.map(|error| (error.status, error.check));
    let sent: Vec<_> = delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
    let is_unchanged = !delivery.changed && snapshot(world, host)? == before;
    let status = delivery.call.status;
    let holds = status == cpb_status::CPB_STATUS_DISCARDED && sent.is_empty() && is_unchanged && broken.is_none();
    let rule = broken.map(|rule| format!("; {rule}")).unwrap_or_default();
    Ok((
        holds,
        format!(
            "{status:?}, cpb_core_last_error {named:?}, the host sent {sent:?}, no write, no event and the same \
             state snapshot: {is_unchanged}{rule}"
        ),
    ))
}

/// The answer of the host to `announcement` was lost: gives it the same announcement again, byte for byte, and
/// records whether it answers with one message of the kind of `lost`, with which the exchange ends with the new
/// device bootstrapped. Whether the second answer is the first one again the format does not say; the result only
/// shows it. Gives what happened instead, if anything did.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn answers_an_exact_repeat(
    world: &mut World,
    claim: Claim<'_>,
    run: &str,
    pair: Pair,
    announcement: Envelope,
    lost: &Envelope,
) -> Result<Option<String>, Failure> {
    let before = snapshot(world, pair.host)?;
    let mark = world.mark();
    let call = world.inject(Participant::Device(pair.host), &announcement.from_address, announcement.bytes)?;
    let sent: Vec<Option<cpb_message_kind>> = sent_kinds(world, pair.host, mark).into_iter().map(Some).collect();
    let is_the_same = world.network.in_flight().any(|envelope| envelope.bytes == lost.bytes);
    let is_unchanged = snapshot(world, pair.host)? == before;
    settle_network(world, claim.test)?;
    let is_bootstrapped = reported_kind(world, pair.device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let observed = format!(
        "{run}: {:?}, the host sent {sent:?}; the second answer is the first byte for byte: {is_the_same}; the same \
         state snapshot: {is_unchanged}; the new device is bootstrapped: {is_bootstrapped}",
        call.status
    );
    let holds = call.status == cpb_status::CPB_STATUS_OK && sent == [message_kind(&lost.bytes)] && is_bootstrapped;
    Ok((record(world, claim, &observed, holds)? == Outcome::Failed).then_some(observed))
}

/// Gives the host the message it `awaited` while it was given others, and records whether the exchange ends with
/// the new device bootstrapped. Gives what the new device reported since `mark` instead, if not.
///
/// # Errors
///
/// A participant broke a rule of the interface.
pub fn ends_bootstrapped(
    world: &mut World,
    claim: Claim<'_>,
    run: &str,
    pair: Pair,
    awaited: Envelope,
) -> Result<Option<String>, Failure> {
    let mark = world.mark();
    let _ = world.inject(Participant::Device(pair.host), &awaited.from_address, awaited.bytes)?;
    settle_network(world, claim.test)?;
    let is_bootstrapped = reported_kind(world, pair.device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let observed = format!("{run}: the new device: {}", event_kinds(world, Participant::Device(pair.device), mark));
    Ok((record(world, claim, &observed, is_bootstrapped)? == Outcome::Failed).then_some(observed))
}
