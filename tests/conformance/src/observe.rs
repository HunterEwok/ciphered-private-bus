// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a test reads of a run at the interface: the cipher suites the library supports, the
//! messages, records and events of a device, and the time.

use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MILLISECONDS_PER_SECOND, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind};

use crate::group::{SETTLE_STEPS, state_of};
use crate::states::message_kind;
use crate::{Claim, Failure, SUITES, Strength, supports};

/// The cipher suites the library supports, as `cpb_get_suite_lengths` says.
#[must_use]
pub fn supported_suites() -> Vec<cpb_cipher_suite> {
    SUITES.iter().copied().filter(|suite| supports(*suite).0).collect()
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

/// Whether a device holds a record of `kind`.
#[must_use]
pub fn holds_record(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world.devices.get(device).is_some_and(|holder| holder.store.records().any(|(name, _)| name.kind == kind.0))
}

/// Whether a device asked to write a record of `kind` that is not confirmed yet.
#[must_use]
pub fn asks_to_store(world: &World, device: usize, kind: cpb_record_kind) -> bool {
    world
        .devices
        .get(device)
        .is_some_and(|holder| holder.store.pending().iter().any(|pending| pending.name.kind == kind.0))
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
