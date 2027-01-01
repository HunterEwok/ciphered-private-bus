// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A session that a core cannot begin yet: the record of a new session needs a place in the table of
//! `max_queued_outputs` places, and `cpb_core_start_session` returns `CPB_STATUS_CAPACITY` while the application
//! has answered too few of the store requests, or has taken too few of the events, that hold them (api.md 5.2, 10).
//! The refusal changes nothing, and once the application has answered the same call begins the session. No other call
//! is refused so: `cpb_core_handle_timeout` ends a session at its time, and the next one begins when there is a place
//! (api.md 4.2, `crate::without_room`).

use cpb_simulator::device::Call;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_core_state, cpb_status};

const BEGINS_A_SESSION: &str = "cpb_core_start_session";

/// Whether `call` refused a session for want of room.
#[must_use]
pub fn is_refused_session(call: &Call) -> bool {
    call.function == BEGINS_A_SESSION && call.status == cpb_status::CPB_STATUS_CAPACITY
}

/// The call with which the application answers a store request.
const CONFIRM_STORE: &str = "cpb_core_confirm_store";

/// A store request that the application has not answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiting {
    store_id: u32,
    name: RecordName,
    /// Whether the core took an input after it that may have queued the record once more.
    may_be_queued_again: bool,
}

/// The requests of a core for records that wait, and how many places it has for them.
#[derive(Clone, Debug)]
struct Table {
    waiting: Vec<Waiting>,
    places: u32,
}

impl Table {
    fn note(&mut self, happening: &Happening) {
        match happening {
            Happening::StoreAsked { store_id, name, .. } => {
                self.waiting.push(Waiting { store_id: *store_id, name: *name, may_be_queued_again: false });
            }
            Happening::Stored { store_id, .. } => self.waiting.retain(|waiting| waiting.store_id != *store_id),
            Happening::PowerLost => self.waiting.clear(),
            Happening::Places(begun_with) => {
                self.places = *begun_with;
                self.waiting.clear();
            }
            Happening::Call(call) | Happening::Delivered { call, .. }
                if call.is_ok() && call.function != CONFIRM_STORE =>
            {
                for waiting in &mut self.waiting {
                    waiting.may_be_queued_again = true;
                }
            }
            _ => {}
        }
    }
}

/// Whether the record of `waiting` was queued once more while that request waited: the core gives out no second request
/// for one record before the first is answered, and then it does so without another input (api.md 5.2). `later` is what
/// happened to the device since. A loss of power before the answer leaves it open.
fn is_queued_again<'a>(waiting: &Waiting, later: impl Iterator<Item = &'a Happening>) -> bool {
    let mut is_answered = false;
    for happening in later {
        match happening {
            Happening::PowerLost => return !is_answered,
            Happening::Stored { store_id, .. } if *store_id == waiting.store_id => is_answered = true,
            Happening::StoreAsked { name, .. } if is_answered && *name == waiting.name => return true,
            Happening::Call(call) if is_answered && call.function != CONFIRM_STORE => return false,
            Happening::Delivered { .. } if is_answered => return false,
            _ => {}
        }
    }
    false
}

/// Whether the core at `device`, which refused a session at `place` of the history, had no place left: as many records
/// wait to be stored as it has places, those that it has asked for and those that it holds back until the request
/// before for the same record is answered, or its application takes as many events from it next. Events that a loss of
/// power took with it tell nothing.
#[must_use]
pub fn had_no_place_left(world: &World, place: usize, device: usize) -> bool {
    let Some(holder) = world.devices.get(device) else { return false };
    let of_the_device = |entry: &'_ &Entry| entry.participant == Participant::Device(device);
    let (before, after) = world.history.split_at(place.min(world.history.len()));
    let mut table = Table { waiting: Vec::new(), places: holder.config.limits.max_queued_outputs };
    for entry in before.iter().filter(of_the_device) {
        table.note(&entry.happening);
    }
    let later = || after.iter().skip(1).filter(of_the_device).map(|entry| &entry.happening);
    let held_back =
        table.waiting.iter().filter(|waiting| waiting.may_be_queued_again && is_queued_again(waiting, later()));
    let taken = table.waiting.len().saturating_add(held_back.count());
    let places = usize::try_from(table.places).unwrap_or(usize::MAX);
    let mut events: usize = 0;
    for happening in later() {
        match happening {
            Happening::Event(_) => events = events.saturating_add(1),
            Happening::PowerLost if events == 0 => return true,
            Happening::Call(_) | Happening::Delivered { .. } | Happening::PowerLost if events > 0 => break,
            _ => {}
        }
    }
    taken >= places || events >= places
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

    use super::{BEGINS_A_SESSION, CONFIRM_STORE, had_no_place_left, is_refused_session};
    use crate::life_cycle_suite;

    const TELL_TIME: &str = "cpb_core_handle_timeout";

    #[test]
    fn a_session_is_refused_for_want_of_room_only_while_every_place_is_taken() {
        const SEED: u64 = 1;
        const MARK: RecordMark = RecordMark { length: 1, hash: 1 };
        const PLACES: u32 = 3;
        let refusal = Call { function: BEGINS_A_SESSION, status: cpb_status::CPB_STATUS_CAPACITY };
        assert!(is_refused_session(&refusal));
        assert!(!is_refused_session(&Call { status: cpb_status::CPB_STATUS_OK, ..refusal }));
        assert!(!is_refused_session(&Call { function: TELL_TIME, ..refusal }));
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
    /// Two records wait on a core with three places, and a session that the core took meanwhile queued the first of them
    /// once more: that request comes out when the one before is answered, and then the refusal was right.
    #[test]
    fn a_record_held_back_behind_a_request_of_its_name_takes_a_place() {
        const SEED: u64 = 1;
        const MARK: RecordMark = RecordMark { length: 1, hash: 1 };
        const PLACES: u32 = 3;
        const FIRST: u32 = 1;
        const SECOND: u32 = 2;
        const AGAIN: u32 = 3;
        let of = |kind: cpb_record_kind| RecordName { kind: kind.0, index: 0 };
        let seed = of(cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED);
        let asked = |store_id, name| Happening::StoreAsked { store_id, name, record: Some(MARK) };
        let call = |function, status| Happening::Call(Call { function, status });
        let taken = || call(BEGINS_A_SESSION, cpb_status::CPB_STATUS_OK);
        let answered =
            || [Happening::Stored { store_id: FIRST, written: true }, call(CONFIRM_STORE, cpb_status::CPB_STATUS_OK)];
        let is_right = |input: Option<Happening>, later: Vec<Happening>| {
            let mut world = World::new(SEED);
            let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
            let note = |happening| Entry { time: 0, participant: Participant::Device(device), happening };
            let waiting =
                [Happening::Places(PLACES), asked(FIRST, seed), asked(SECOND, of(cpb_record_kind::CPB_RECORD_GROUP))];
            world.history.extend(waiting.into_iter().chain(input).map(note));
            let place = world.mark();
            world.history.extend([call(TELL_TIME, cpb_status::CPB_STATUS_CAPACITY)].into_iter().chain(later).map(note));
            had_no_place_left(&world, place, device)
        };
        let comes_out = || answered().into_iter().chain([asked(AGAIN, seed)]).collect::<Vec<_>>();
        assert!(is_right(Some(taken()), comes_out()));
        assert!(!is_right(None, comes_out()), "nothing queued it");
        assert!(!is_right(Some(taken()), answered().into()), "it never came out");
        let after_another = answered().into_iter().chain([taken(), asked(AGAIN, seed)]).collect();
        assert!(!is_right(Some(taken()), after_another), "a later session queued it");
    }
}
