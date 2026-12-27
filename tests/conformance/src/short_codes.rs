// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of the short bootstrapping code share (format 8.6): attempts that fail on a changed
//! confirmation, and the two records a new device keeps of its code.

use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::Operation;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind};

use crate::Failure;
use crate::catalog::SHORT_CODE_WINDOW_SECONDS;
use crate::core_commands::PROPOSED_NAME;
use crate::group::{CODE_VALID_SECONDS, step_ok};
use crate::observe::{first_of_kind, holds_record, names_kind, relay};

const HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;
const CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;

/// The records of a short code: what the device checks digits against, and its count of failed attempts.
pub const SHORT_CODE_RECORDS: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION, cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES];

/// The suite whose short code exchange is SESPAKE, with a device confirmation (format 8.6).
pub const SESPAKE_SUITE: cpb_cipher_suite = cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM;

/// Which of the records of a short code a device holds.
#[must_use]
pub fn short_code_records(world: &World, device: usize) -> Vec<cpb_record_kind> {
    SHORT_CODE_RECORDS.into_iter().filter(|kind| holds_record(world, device, *kind)).collect()
}

/// Which of the records of a short code a device asks to delete in a request not yet confirmed.
#[must_use]
pub fn deletions_asked(world: &World, device: usize) -> Vec<cpb_record_kind> {
    let Some(holder) = world.devices.get(device) else { return Vec::new() };
    let asks_for = |kind: &cpb_record_kind| {
        holder
            .store
            .pending()
            .iter()
            .any(|pending| names_kind(pending, *kind) && pending.operation == Operation::Delete)
    };
    SHORT_CODE_RECORDS.into_iter().filter(asks_for).collect()
}

/// A copy of `envelope` whose last byte has one bit changed: the last field of a
/// `ShortCodeConfirmation` is `confirm_p`, of a `ShortCodeDeviceConfirmation` its signature.
#[must_use]
pub fn with_last_bit_changed(mut envelope: Envelope) -> Envelope {
    if let Some(last) = envelope.bytes.last_mut() {
        *last ^= 1;
    }
    envelope
}

/// Opens a window on `device`, whose code a person types anew on `host`, and lets `attempts` attempts
/// fail on a changed `confirmP`; gives the host's answer, which begins one attempt more when the
/// device is given it again.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn failed_attempts_in_a_window(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    digits: &str,
    attempts: u32,
) -> Result<Envelope, Failure> {
    let (call, typed) = world.enter_short_code(host, CODE_VALID_SECONDS, digits)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let _ = relay(world, device, host)?;
    let answer = first_of_kind(relay(world, host, device)?, HOST_ANNOUNCEMENT)
        .ok_or("the host did not answer the device's ShortCodeAnnouncement")?;
    let _ = relay(world, device, host)?;
    let forged = first_of_kind(world.take_in_flight(), CONFIRMATION)
        .map(with_last_bit_changed)
        .ok_or("the host sent no ShortCodeConfirmation")?;
    let participant = Participant::Device(device);
    for attempt in 1..=attempts {
        if attempt > 1 {
            let _ = world.inject(participant, &answer.from_address, answer.bytes.clone())?;
            let _ = world.take_in_flight();
        }
        let _ = world.inject(participant, &forged.from_address, forged.bytes.clone())?;
        let _ = world.take_in_flight();
    }
    let call = world.revoke_bootstrapping_code(host, typed.code_id)?;
    step_ok(world, test, "api.md 7.2", call)?;
    Ok(answer)
}

/// The counts of failed attempts of a new device, all and in a row, and why its window closed.
pub type ShortCodeCounts = (u32, u32, u32);

/// What the events of `kind` a new device reported since `mark` say of its short code.
#[must_use]
pub fn short_code_events(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> Vec<ShortCodeCounts> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == kind)
        .filter_map(|event| match &event.detail {
            EventDetail::ShortCode { failures, failures_in_a_row, close_reason } => {
                Some((*failures, *failures_in_a_row, *close_reason))
            }
            _ => None,
        })
        .collect()
}
