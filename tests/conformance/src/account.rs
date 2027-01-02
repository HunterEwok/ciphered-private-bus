// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The account of a run in words of the interface: what every device was asked, sent, took, reported,
//! logged and asked to store, what became of each store request, and the records each startup began with, in
//! order, and what it holds at the end. A fuzzer adds it to the finding of a schedule that is
//! played again, so that the finding can be read without the library at hand.
//!
//! What a device gives between two answers of its application is told by kind: first the store requests, then
//! the messages, the events and the log records. An answer to a store request is told after all of them.

use std::fmt::Write as _;

use cpb_simulator::interface::{Destination, EventDetail, LogRecord};
use cpb_simulator::storage::{AfterPowerLoss, RecordName};
use cpb_simulator::world::{Entry, Happening, RecordMark};
use cpb_simulator::{Participant, World};
use cpb_sys::cpb_record_kind;

use crate::Failure;
use crate::group::state_of;
use crate::states::message_kind;

/// A device of the group: its position in the world and its key reference.
pub type NamedDevice = (usize, Vec<u8>);

/// The run so far, one line for each thing that happened and a line for each of `steps`, a place in the
/// history and the name of the step that begins there; then the state of each of `devices`.
/// A device that has no power or gives no state is named as such.
pub fn account(world: &mut World, devices: &[NamedDevice], steps: &[(usize, String)]) -> String {
    let mut text = String::new();
    let mut names = steps.iter().peekable();
    for (place, entry) in world.history.iter().enumerate() {
        while let Some((_, name)) = names.next_if(|(mark, _)| *mark <= place) {
            let _ = writeln!(text, "== {name}");
        }
        if let Some(line) = line_of(world, devices, entry) {
            let _ = writeln!(text, "{}: {line}", name_of(entry.participant));
        }
    }
    for (device, _) in devices {
        let held = holdings(world, devices, *device).unwrap_or_else(|failure| format!("no state: {failure:?}"));
        let _ = writeln!(text, "at the end device {device} holds: {held}");
    }
    text
}

/// A participant by its position in the world.
fn name_of(participant: Participant) -> String {
    match participant {
        Participant::Device(position) => format!("device {position}"),
        other => format!("{other:?}"),
    }
}

/// The device of a key reference by its position in the world.
fn name_of_key(devices: &[NamedDevice], key_reference: &[u8]) -> String {
    devices
        .iter()
        .find(|(_, reference)| reference == key_reference)
        .map_or_else(|| "another device".to_owned(), |(position, _)| format!("device {position}"))
}

/// What one entry of the history says; none for a signature, which every approval brings.
fn line_of(world: &World, devices: &[NamedDevice], entry: &Entry) -> Option<String> {
    match &entry.happening {
        Happening::Call(call) => Some(format!("{} returns {:?}", call.function, call.status)),
        Happening::Event(event) => Some(format!("reports {:?}{}", event.kind, detail_of(devices, &event.detail))),
        Happening::Log(logged) => Some(log_line(devices, logged)),
        Happening::Sent { id, .. } => Some(format!("sends message {id}{}", message_of(world, devices, *id))),
        Happening::Delivered { id, call } => Some(format!("is given message {id}: {:?}", call.status)),
        Happening::Dropped { id } => Some(format!("drops message {id}")),
        Happening::Repeated { id, copied } => Some(format!("repeats message {copied} as message {id}")),
        Happening::PowerLost => Some("loses its power".to_owned()),
        Happening::StoreAsked { store_id, name, record: Some(mark) } => {
            Some(format!("store request {store_id}: write {}", record_line(*name, mark)))
        }
        Happening::StoreAsked { store_id, name, record: None } => {
            Some(format!("store request {store_id}: delete {}", name_of_record(*name)))
        }
        Happening::StoreWaits { store_id } => Some(format!("store request {store_id} waits")),
        Happening::AnswersStores { requests } if *requests > 1 => {
            Some(format!("its application answers {requests} store requests before it takes an event"))
        }
        Happening::CarriedOutYetFailed { store_id } => {
            Some(format!("store request {store_id} is carried out, and reported as failed"))
        }
        Happening::Stored { store_id, written: true } => Some(format!("store request {store_id} is carried out")),
        Happening::Stored { store_id, written: false } => Some(format!("store request {store_id} fails")),
        Happening::StoreAfterPowerLoss { store_id, left } => Some(match left {
            AfterPowerLoss::New => format!("store request {store_id} was carried out before the power failed"),
            AfterPowerLoss::Old => format!("store request {store_id} is lost with the power"),
        }),
        Happening::RecordsHeld(records) => {
            let lines: Vec<String> = records.iter().map(|(name, mark)| record_line(*name, mark)).collect();
            Some(format!("starts with {} records: {}", lines.len(), lines.join("; ")))
        }
        _ => None,
    }
}

/// A record by its kind and index.
fn name_of_record(name: RecordName) -> String {
    format!("{:?} index {}", cpb_record_kind(name.kind), name.index)
}

/// A record by its name, its length and a hash of its bytes.
fn record_line(name: RecordName, mark: &RecordMark) -> String {
    format!("{}, {} bytes, hash {:016x}", name_of_record(name), mark.length, mark.hash)
}

/// The kind of a message put in flight and where its sender wanted it to go.
fn message_of(world: &World, devices: &[NamedDevice], id: u64) -> String {
    let Some(envelope) = world.seen.iter().find(|envelope| envelope.id == id) else {
        return String::new();
    };
    let to = match &envelope.destination {
        Destination::AllDevices => "all devices".to_owned(),
        Destination::Device { key_reference, .. } => name_of_key(devices, key_reference),
        Destination::Reply { .. } => "the sender of the message it answers".to_owned(),
        Destination::Application => "the application".to_owned(),
    };
    message_kind(&envelope.bytes).map_or_else(String::new, |kind| format!(", {kind:?}, to {to}"))
}

/// What the detail of an event adds about epochs, group states and devices.
fn detail_of(devices: &[NamedDevice], detail: &EventDetail) -> String {
    match detail {
        EventDetail::GroupState { epoch, group_state_number, role, .. } => {
            format!(", epoch {epoch}, group state {group_state_number}, role {role}")
        }
        EventDetail::Device { device, suspended, .. } => {
            format!(", {}, suspended {suspended}", name_of_key(devices, device))
        }
        _ => String::new(),
    }
}

/// A log record without the place in the source of the library, which is no part of what a test reads.
fn log_line(devices: &[NamedDevice], logged: &LogRecord) -> String {
    let about = if logged.device.is_empty() { String::new() } else { name_of_key(devices, &logged.device) };
    format!(
        "logs {:?}, {:?}, section {}, {:?}, {:?}, {about}",
        logged.status, logged.check, logged.section, logged.message_kind, logged.packet_kind
    )
}

/// What a device holds of the group and the devices whose sessions it holds.
fn holdings(world: &mut World, devices: &[NamedDevice], device: usize) -> Result<String, Failure> {
    let state = state_of(world, device)?;
    let mut text = format!(
        "{:?}, epoch {}, group state {}, host number {}, boot count {}, ready {}, suspended {}, waits for owner key \
         updates {}",
        state.role,
        state.epoch,
        state.group_state_number,
        state.host_number,
        state.boot_count,
        state.ready,
        state.suspended,
        state.waits_for_owner_key_updates
    );
    for position in 0..state.peer_count {
        let (_, peer) = world.devices.get_mut(device).ok_or("no such device")?.peer(position)?;
        let length = usize::from(peer.device.length).min(peer.device.bytes.len());
        let name = name_of_key(devices, peer.device.bytes.get(..length).unwrap_or_default());
        let _ = write!(text, "; the session of {name}, boot count {}, host {}", peer.boot_count, peer.is_host);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use cpb_simulator::storage::{AfterPowerLoss, RecordName};
    use cpb_simulator::world::{Entry, Happening, RecordMark};
    use cpb_simulator::{Participant, World};
    use cpb_sys::cpb_record_kind;

    use super::account;

    const SEED: u64 = 1;
    const WRITTEN: u32 = 1;
    const FAILED: u32 = 2;
    const LOST: u32 = 3;
    const LENGTH: usize = 40;
    const HASH: u64 = 0xAB;
    const INDEX: u32 = 2;

    /// The account names each request of the storage, what became of it, and the records of each startup.
    #[test]
    fn an_account_tells_what_became_of_each_store_request() {
        let mut world = World::new(SEED);
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_STATE.0, index: INDEX };
        let mark = RecordMark { length: LENGTH, hash: HASH };
        let happenings = [
            Happening::StoreAsked { store_id: WRITTEN, name, record: Some(mark) },
            Happening::Stored { store_id: WRITTEN, written: true },
            Happening::StoreAsked { store_id: FAILED, name, record: None },
            Happening::Stored { store_id: FAILED, written: false },
            Happening::StoreAsked { store_id: LOST, name, record: None },
            Happening::StoreWaits { store_id: LOST },
            Happening::PowerLost,
            Happening::StoreAfterPowerLoss { store_id: LOST, left: AfterPowerLoss::Old },
            Happening::RecordsHeld(vec![(name, mark)]),
        ];
        let entries =
            happenings.into_iter().map(|happening| Entry { time: 0, participant: Participant::Device(0), happening });
        world.history.extend(entries);
        let told = account(&mut world, &[], &[(0, "step 0".to_owned())]);
        let expected = [
            "== step 0",
            "device 0: store request 1: write CPB_RECORD_GROUP_STATE index 2, 40 bytes, hash 00000000000000ab",
            "device 0: store request 1 is carried out",
            "device 0: store request 2: delete CPB_RECORD_GROUP_STATE index 2",
            "device 0: store request 2 fails",
            "device 0: store request 3: delete CPB_RECORD_GROUP_STATE index 2",
            "device 0: store request 3 waits",
            "device 0: loses its power",
            "device 0: store request 3 is lost with the power",
            "device 0: starts with 1 records: CPB_RECORD_GROUP_STATE index 2, 40 bytes, hash 00000000000000ab",
        ];
        assert_eq!(told.lines().collect::<Vec<_>>(), expected);
    }
}
