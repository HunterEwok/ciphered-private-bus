// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A write or a deletion that failed comes again (api.md 5.2): what the text has the core ask for again when the
//! time is told, and whether it did.

use std::collections::BTreeSet;

use cpb_simulator::{Participant, World};
use cpb_sys::cpb_record_kind;

use crate::Failure;

/// A request for a record that a device made: the device, the kind of the record and whether it is a deletion.
pub type Request = (usize, u32, bool);

/// The requests of the devices since `mark`, each once.
#[must_use]
pub fn requests_since(world: &World, mark: usize) -> BTreeSet<Request> {
    let of = |device| {
        let asked = world.stores_asked_since(Participant::Device(device), mark);
        asked.into_iter().map(move |(name, is_write)| (device, name.kind, !is_write))
    };
    (0..world.devices.len()).flat_map(of).collect()
}

/// Whether the text has a request that failed come again when the time is told. It names three that do not: the write
/// of the boot count and the random seed, which a session waits for (api.md 5.2); that of the counts of failed attempts
/// with a short code, without which no attempt begins, so that the counts stored before stay right (api.md 5.2, 7.3);
/// and that of the key reference of a device whose copied key evidence came from the host, of which the device then
/// keeps nothing (api.md A.3): a device with evidence of its own is one of those that asked to write it in `requests`.
#[must_use]
pub fn has_to_come_again((device, kind, is_deletion): Request, requests: &BTreeSet<Request>) -> bool {
    let kind = cpb_record_kind(kind);
    if kind == cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE && !is_deletion {
        return requests.contains(&(device, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE.0, false));
    }
    let is_of_an_attempt = kind == cpb_record_kind::CPB_RECORD_SHORT_CODE_FAILURES && !is_deletion;
    kind != cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED && !is_of_an_attempt
}

/// Whether the device that lost the request met by the planned fault asked for it again, at the latest when it is
/// told the time now, and what was seen. `None` if the fault met no request.
///
/// # Errors
///
/// The device has no power, or broke a rule of the interface.
pub fn came_again(world: &mut World) -> Result<Option<(String, bool)>, Failure> {
    let Some(met) = world.met_fault else { return Ok(None) };
    let is_asked = |world: &World, mark| {
        let asked = world.stores_asked_since(Participant::Device(met.device), mark);
        asked.contains(&(met.name, !met.is_deletion))
    };
    let before = is_asked(world, world.met_fault_at);
    let mark = world.mark();
    let told = if before { None } else { Some(world.tell_time(met.device, world.now)?.status) };
    let after = is_asked(world, mark);
    let observed = format!(
        "device {}, {} of {:?} (index {}) failed; asked again before the time was told: {before}; \
         cpb_core_handle_timeout {told:?}, asked again after it: {after}",
        met.device,
        if met.is_deletion { "the deletion" } else { "the write" },
        cpb_record_kind(met.name.kind),
        met.name.index
    );
    Ok(Some((observed, before || after)))
}
