// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A write or a deletion that failed comes again (api.md 5.2): what the text has the core ask for again when the
//! time is told, whether it did, and whether the device needs the record no more.

use std::collections::BTreeSet;

use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_status};

use crate::Failure;
use crate::judge::{Lengths, group_state_brought};
use crate::observe::suite_lengths;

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

/// What became of a request that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Again {
    /// Whether it came again, at the latest when the time was told.
    pub came: bool,
    /// Whether the device was no more where it was when the request failed (`has_moved_on`).
    pub is_overtaken: bool,
    /// What was seen, for a result line.
    pub observed: String,
}

/// Whether `device` has since `mark` stopped, or gone to a later group state or epoch: a request that failed before
/// does not come again then (api.md 5.2). An event alone does not say so, since that of the group state whose record
/// failed comes later too: the core has also asked since `mark` for the record that a later one begins with.
#[must_use]
pub fn has_moved_on(world: &World, device: usize, mark: usize) -> bool {
    let of_a_group_state = [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE];
    let (mut asks_for_a_group_state, mut asks_for_a_group) = (false, false);
    let since = world.history.get(mark..).unwrap_or_default();
    since.iter().filter(|entry| entry.participant == Participant::Device(device)).any(|entry| match &entry.happening {
        Happening::StoreAsked { name, record: Some(_), .. } => {
            let kind = cpb_record_kind(name.kind);
            asks_for_a_group_state |= of_a_group_state.contains(&kind);
            asks_for_a_group |= kind == cpb_record_kind::CPB_RECORD_GROUP;
            false
        }
        Happening::Event(event) => match event.kind {
            cpb_event_kind::CPB_EVENT_STOPPED => true,
            cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => asks_for_a_group_state,
            cpb_event_kind::CPB_EVENT_EPOCH_CHANGED => asks_for_a_group,
            _ => false,
        },
        _ => false,
    })
}

/// Whether everything `device` took since `mark` is from before its removal, whose record failed there: its group states
/// are none later than the one of the `HostLine` that it was given last before `mark`. Such a group state does not
/// overtake the removal. None if the removal came otherwise.
fn is_behind_its_removal(world: &World, device: usize, mark: usize) -> Option<bool> {
    let of_the_device = |entry: &&Entry| entry.participant == Participant::Device(device);
    let before = world.history.get(..mark).unwrap_or_default();
    let given = before.iter().rev().filter(of_the_device).find_map(|entry| match entry.happening {
        Happening::Delivered { id, .. } => Some(id),
        _ => None,
    })?;
    let host_line = world.seen.iter().find(|envelope| envelope.id == given)?;
    let suite = world.devices.get(device)?.config.cipher_suites.first().copied()?;
    let removing = group_state_brought(&host_line.bytes, Lengths::of(&suite_lengths(suite)?)?)?;
    let since = world.history.get(mark..).unwrap_or_default();
    Some(since.iter().filter(of_the_device).all(|entry| match &entry.happening {
        Happening::Event(Event { kind, detail, .. }) => match (*kind, detail) {
            (
                cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
                EventDetail::GroupState { epoch, group_state_number, .. },
            ) => (*epoch, *group_state_number) < removing,
            (cpb_event_kind::CPB_EVENT_STOPPED | cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, _) => false,
            _ => true,
        },
        _ => true,
    }))
}

/// Whether the device that lost the request met by the planned fault asked for it again, at the latest when it is
/// told the time now, and what was seen. `None` if the fault met no request.
///
/// # Errors
///
/// The device has no power, or broke a rule of the interface.
pub fn came_again(world: &mut World) -> Result<Option<Again>, Failure> {
    let Some(met) = world.met_fault else { return Ok(None) };
    let is_asked = |world: &World, mark| {
        let asked = world.stores_asked_since(Participant::Device(met.device), mark);
        asked.contains(&(met.name, !met.is_deletion))
    };
    let before = is_asked(world, world.met_fault_at);
    let mark = world.mark();
    let told = if before { None } else { Some(world.tell_time(met.device, world.now)?.status) };
    let after = is_asked(world, mark);
    let is_of_the_removal = met.name.kind == cpb_record_kind::CPB_RECORD_REMOVED.0;
    let is_from_before =
        is_of_the_removal && is_behind_its_removal(world, met.device, world.met_fault_at).unwrap_or(false);
    let is_overtaken = told == Some(cpb_status::CPB_STATUS_STOPPED)
        || (!is_from_before && has_moved_on(world, met.device, world.met_fault_at));
    let observed = format!(
        "device {}, {} of {:?} (index {}) failed; asked again before the time was told: {before}; \
         cpb_core_handle_timeout {told:?}, asked again after it: {after}; \
         later changes or a stop between: {is_overtaken}",
        met.device,
        if met.is_deletion { "the deletion" } else { "the write" },
        cpb_record_kind(met.name.kind),
        met.name.index
    );
    Ok(Some(Again { came: before || after, is_overtaken, observed }))
}

#[cfg(test)]
mod tests {
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, RecordMark};

    use super::{Happening, Participant, World, cpb_event_kind, cpb_record_kind, has_moved_on};

    const DEVICE: usize = 0;

    fn asks_for(kind: cpb_record_kind) -> Happening {
        let name = RecordName { kind: kind.0, index: 0 };
        Happening::StoreAsked { store_id: 0, name, record: Some(RecordMark { length: 0, hash: 0 }) }
    }

    const fn reports(kind: cpb_event_kind) -> Happening {
        Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None })
    }

    /// The event of the change whose record failed overtakes nothing: only a later change does, or a stop.
    #[test]
    fn a_device_has_moved_on_after_a_later_change_or_a_stop() {
        let accepted = || reports(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let changed = || reports(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
        let group_state = || asks_for(cpb_record_kind::CPB_RECORD_GROUP_STATE);
        let group = || asks_for(cpb_record_kind::CPB_RECORD_GROUP);
        for (happenings, has_moved) in [
            (vec![accepted()], false),
            (vec![changed()], false),
            (vec![group_state()], false),
            (vec![group(), accepted()], false),
            (vec![group_state(), accepted()], true),
            (vec![group(), changed()], true),
            (vec![reports(cpb_event_kind::CPB_EVENT_STOPPED)], true),
            (vec![reports(cpb_event_kind::CPB_EVENT_READY)], false),
        ] {
            let mut world = World::new(0);
            let participant = Participant::Device(DEVICE);
            world.history = happenings.into_iter().map(|happening| Entry { time: 0, participant, happening }).collect();
            assert_eq!(has_moved_on(&world, DEVICE, 0), has_moved, "{:?}", world.history);
            assert!(!has_moved_on(&world, DEVICE, world.history.len()));
        }
    }
}
