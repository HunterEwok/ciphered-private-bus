// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A session that a core cannot begin yet: the record of a new session needs a place in the table of
//! `max_queued_outputs` places, and `cpb_core_start_session` returns `CPB_STATUS_CAPACITY` while the application
//! has answered too few of the store requests, or has taken too few of the events, that hold them (api.md 5.2, 10).
//! So does `cpb_core_handle_timeout` when it tells the core that the session lifetime has ended (api.md 4.2). The
//! refusal changes nothing, and once the application has answered the same call begins the session.

use cpb_simulator::device::Call;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_core_state, cpb_status};

const BEGIN_A_SESSION: [&str; 2] = ["cpb_core_start_session", "cpb_core_handle_timeout"];

/// Whether `call` refused a session for want of room.
#[must_use]
pub fn is_refused_session(call: &Call) -> bool {
    BEGIN_A_SESSION.contains(&call.function) && call.status == cpb_status::CPB_STATUS_CAPACITY
}

/// Whether the core at `device`, which refused a session at `place` of the history, had no place left: it had asked to
/// store as many records as it has places, none of them answered, or its application takes as many events from it
/// next. Events that a loss of power took with it tell nothing.
#[must_use]
pub fn had_no_place_left(world: &World, place: usize, device: usize) -> bool {
    let Some(holder) = world.devices.get(device) else { return false };
    let mut places = holder.config.limits.max_queued_outputs;
    let is_of_the_device = |entry: &&Entry| entry.participant == Participant::Device(device);
    let before = world.history.get(..place).unwrap_or_default();
    let mut waiting: usize = 0;
    for entry in before.iter().filter(is_of_the_device) {
        waiting = match &entry.happening {
            Happening::StoreAsked { .. } => waiting.saturating_add(1),
            Happening::Stored { .. } => waiting.saturating_sub(1),
            Happening::PowerLost => 0,
            Happening::Places(begun_with) => {
                places = *begun_with;
                0
            }
            _ => waiting,
        };
    }
    let places = usize::try_from(places).unwrap_or(usize::MAX);
    let mut events: usize = 0;
    for entry in world.history.get(place.saturating_add(1)..).unwrap_or_default().iter().filter(is_of_the_device) {
        match &entry.happening {
            Happening::Event(_) => events = events.saturating_add(1),
            Happening::PowerLost if events == 0 => return true,
            Happening::Call(_) | Happening::Delivered { .. } | Happening::PowerLost if events > 0 => break,
            _ => {}
        }
    }
    waiting >= places || events >= places
}

/// What a refused session leaves as it was.
#[must_use]
pub fn session_shown(state: &cpb_core_state) -> String {
    format!(
        "role {:?}, epoch {}, group state {}, boot count {}, ready {}, suspended {}, sessions {}",
        state.role,
        state.epoch,
        state.group_state_number,
        state.boot_count,
        state.ready,
        state.suspended,
        state.peer_count
    )
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::{Call, DeviceConfig};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening, RecordMark};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_record_kind, cpb_status};

    use super::{BEGIN_A_SESSION, had_no_place_left, is_refused_session};
    use crate::life_cycle_suite;

    #[test]
    fn a_session_is_refused_for_want_of_room_only_while_every_place_is_taken() {
        const SEED: u64 = 1;
        const MARK: RecordMark = RecordMark { length: 1, hash: 1 };
        const PLACES: u32 = 3;
        for function in BEGIN_A_SESSION {
            let refusal = Call { function, status: cpb_status::CPB_STATUS_CAPACITY };
            assert!(is_refused_session(&refusal));
            assert!(!is_refused_session(&Call { status: cpb_status::CPB_STATUS_OK, ..refusal }));
        }
        for (asked, answered, has_no_place) in [(PLACES, 0, true), (PLACES, 1, false), (PLACES - 1, 0, false)] {
            let mut world = World::new(SEED);
            let mut config = DeviceConfig::new(life_cycle_suite());
            // It had fewer places than it has now.
            config.limits.max_queued_outputs = PLACES + 1;
            let device = world.add_device("device", config);
            let mut note = |happening| {
                world.history.push(Entry { time: 0, participant: Participant::Device(device), happening });
            };
            note(Happening::Places(PLACES));
            for store_id in 0..asked {
                let name = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_STATE.0, index: store_id };
                note(Happening::StoreAsked { store_id, name, record: Some(MARK) });
            }
            for store_id in 0..answered {
                note(Happening::Stored { store_id, written: true });
            }
            let place = world.mark();
            assert_eq!(had_no_place_left(&world, place, device), has_no_place, "{asked} asked, {answered} answered");
        }
    }
}
