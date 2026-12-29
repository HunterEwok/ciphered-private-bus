// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changes that follow one another in a life while the application of one device is slow, or its storage fails: the
//! network loses nothing, and once the application has caught up every device that was where the host was is there
//! again without a new session, since the host tells a session of each change once (format 6.7, 9.6, 9.7; api.md 5.2).

use std::collections::BTreeSet;

use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::world::{Happening, RecordFault, StoreFault};
use cpb_simulator::{Choices, Participant, World};
use cpb_sys::{cpb_core_state, cpb_event_kind, cpb_record_kind, cpb_role};

use super::applications::{late_answers, takes_all_at_once};
use super::store_faults::Due;
use super::{Life, lives, one_of};
use crate::Failure;
use crate::group::{Member, settle_network, state_of, step};
use crate::schedules::suspend_or_cancel;

/// The situation with which this story comes to its last step.
pub(super) const FOLLOWED: &str = "story changes in a row followed without a new session";
/// Changes after the first one, at most.
const MOST_FURTHER_CHANGES: u64 = 3;
/// The records by which a device takes a change, one of whose writes can fail.
const RECORDS_OF_A_CHANGE: [cpb_record_kind; 3] = [
    cpb_record_kind::CPB_RECORD_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER,
];

/// What keeps a device from taking the changes at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hindrance {
    /// Its application answers no store request.
    AnswersLate,
    /// Its application takes no event.
    LeavesEvents,
    /// Its application does neither.
    DoesNeither,
    /// One write of a record of a change fails.
    WriteFails,
}

impl Hindrance {
    const ALL: [Self; 4] = [Self::AnswersLate, Self::LeavesEvents, Self::DoesNeither, Self::WriteFails];
}

/// Where a device stands in its group: the epoch, the group state and the certificate it holds in it.
const fn stand(state: &cpb_core_state) -> (u16, u32, u32) {
    (state.epoch, state.group_state_number, state.host_number)
}

/// The events that tell the application the display names of a group state, or that the core lacks them.
const OF_NAMES: [cpb_event_kind; 2] =
    [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES];

/// What the history of a device says of the display names of its group state.
#[derive(Debug, Default)]
struct Names {
    /// The application was last told of the group state without them.
    are_lacking: bool,
    /// The writes of a group state asked for and not answered.
    asked: BTreeSet<u32>,
    /// A group state was stored since the application was last told of one.
    is_stored_untold: bool,
    /// The power was lost since the application was last told.
    is_power_lost: bool,
}

impl Names {
    fn read(&mut self, happening: &Happening) {
        match happening {
            Happening::Event(event) if OF_NAMES.contains(&event.kind) => {
                if let EventDetail::GroupState { group_display_name, .. } = &event.detail {
                    let are_lacking = group_display_name.is_empty();
                    *self = Self { are_lacking, asked: std::mem::take(&mut self.asked), ..Self::default() };
                }
            }
            Happening::StoreAsked { store_id, name, record: Some(_) }
                if name.kind == cpb_record_kind::CPB_RECORD_GROUP_STATE.0 =>
            {
                self.asked.insert(*store_id);
            }
            Happening::Stored { store_id, written } if self.asked.remove(store_id) => self.is_stored_untold |= written,
            Happening::PowerLost => self.is_power_lost = true,
            Happening::StoreAfterPowerLoss { store_id, left } if self.asked.remove(store_id) => {
                self.is_stored_untold |= *left == AfterPowerLoss::New;
            }
            _ => {}
        }
    }

    /// Whether the application lacks the names, which the host then gives. A core that lost its power after it stored a
    /// group state, and before its application was told, tells nothing of what it holds in its records.
    const fn are_owed(&self) -> bool {
        self.are_lacking && !(self.is_stored_untold && self.is_power_lost)
    }
}

/// Whether the application of `device` was last told of its group state without the display names, which its host then
/// gives it (format 9.11; api.md A.2).
fn lacks_names(world: &World, device: usize) -> bool {
    let mut names = Names::default();
    for entry in world.history.iter().filter(|entry| entry.participant == Participant::Device(device)) {
        names.read(&entry.happening);
    }
    names.are_owed()
}

impl Life {
    /// The core host orders changes in a row while a device cannot take them at once, over a network that loses
    /// nothing; then every device that was with the host is with it again.
    pub(super) fn changes_in_a_row(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        if self.group.captured_host.is_some() {
            return Ok(());
        }
        let faults = std::mem::take(&mut world.faults);
        let outcome = self.follow_changes(world, test, random);
        world.faults = faults;
        outcome
    }

    fn follow_changes(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        self.rest(world)?;
        let host = self.group.host.device;
        if !lives(world, host) || self.cut_off == Some(Participant::Device(host)) {
            return Ok(());
        }
        // Packets that were lost before the changes can have left a member without the keys of its host.
        for member in self.honest_members(world) {
            if self.cut_off != Some(Participant::Device(member.device)) {
                self.new_session_of(world, test, random, member.device)?;
                self.rest(world)?;
            }
        }
        let before = state_of(world, host)?;
        let followers = self.those_with_the_host(world, test, &before)?;
        let Some(follower) = one_of(random, &followers) else { return Ok(()) };
        let Some(hindrance) = one_of(random, &Hindrance::ALL) else { return Ok(()) };
        let hindered = if random.chance(1, 3) { host } else { follower.device };
        let further = random.below(MOST_FURTHER_CHANGES).saturating_add(1);
        // A later change would hide that the write of an earlier one failed and was not asked for again.
        let first_hindered = random.below(further.saturating_add(1));
        for change in 0..=further {
            if change == first_hindered {
                self.hinder(world, random, hindered, hindrance)?;
            }
            // The group owner does the next thing on a host that has stored everything.
            if hindered != host && change == 0 && random.chance(1, 2) {
                self.next_group_state(world, test, random)?;
            } else if let Some(member) = one_of(random, &self.members()) {
                suspend_or_cancel(world, random, host, member.reference())?;
            }
            if random.chance(1, 2) {
                self.rest(world)?;
            }
            if random.chance(1, 3) {
                late_answers(world, random)?;
            }
        }
        self.catch_up_in_the_session(world, test)?;
        self.meet(FOLLOWED);
        let after = state_of(world, host)?;
        if (after.boot_count, after.role) != (before.boot_count, cpb_role::CPB_ROLE_HOST) {
            return Ok(());
        }
        for member in &followers {
            let state = state_of(world, member.device)?;
            is_with_the_host(world, test, (member, &state), (host, &after), (hindered, hindrance))?;
        }
        Ok(())
    }

    /// The honest group members that nothing cuts off and that hold what the host holds. Each has just begun a session
    /// with the host over a network that loses nothing, so its application was told the display names (format 9.11).
    fn those_with_the_host(
        &self,
        world: &mut World,
        test: &str,
        host: &cpb_core_state,
    ) -> Result<Vec<Member>, Failure> {
        let mut followers = Vec::new();
        for member in self.honest_members(world) {
            let is_cut_off = self.cut_off == Some(Participant::Device(member.device));
            let state = state_of(world, member.device)?;
            if is_cut_off || stand(&state) != stand(host) {
                continue;
            }
            step(
                world,
                test,
                "format 9.11; api.md A.2",
                "a group member that began a session with its host over a network that loses nothing has told its \
                 application the display names of the group state it holds",
                &format!("device {}: {:?}, ready {}", member.device, stand(&state), state.ready),
                !lacks_names(world, member.device),
            )?;
            followers.push(member);
        }
        Ok(followers)
    }

    fn hinder(
        &mut self,
        world: &mut World,
        random: &mut dyn Choices,
        device: usize,
        hindrance: Hindrance,
    ) -> Result<(), Failure> {
        self.had_a_slow_application = true;
        if [Hindrance::AnswersLate, Hindrance::DoesNeither].contains(&hindrance) {
            world.stores_held.push(device);
        }
        if [Hindrance::LeavesEvents, Hindrance::DoesNeither].contains(&hindrance) {
            world.devices.get_mut(device).ok_or("no such device")?.leaves_events = true;
        }
        if hindrance == Hindrance::WriteFails {
            let kind = one_of(random, &RECORDS_OF_A_CHANGE).ok_or("no record")?;
            let (devices, fault) = (std::iter::once(device).collect(), StoreFault::Fails);
            self.storage.plan(Due::OfARecord(RecordFault { devices, kind, is_deletion: false, fault }));
            self.storage.set_out(world);
        }
        Ok(())
    }

    /// Every application carries out what waits and is told the time, at which a core asks again for what failed.
    fn catch_up_in_the_session(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        self.storage.take_back(world);
        for device in 0..world.devices.len() {
            if lives(world, device) {
                takes_all_at_once(world, device);
                world.answer_held_stores(device)?;
                world.tell_time(device, world.now)?;
            }
        }
        self.cut(world);
        settle_network(world, test)
    }
}

/// Whether a device that was with the host before the changes is with it after them.
fn is_with_the_host(
    world: &World,
    test: &str,
    (member, state): (&Member, &cpb_core_state),
    (host, of_the_host): (usize, &cpb_core_state),
    (hindered, hindrance): (usize, Hindrance),
) -> Result<(), Failure> {
    if state.role != cpb_role::CPB_ROLE_MEMBER {
        return Ok(());
    }
    step(
        world,
        test,
        "format 6.7, 9.6, 9.7, 9.11; api.md 5.2, A.2",
        "over a network that loses nothing a group member that held the group state and the certificate of its host \
         holds the last ones after changes in a row, whatever the applications did late and whatever write failed \
         once, without a new session, and its application was told the display names of the group state",
        &format!(
            "device {} (host: device {host}; {hindrance:?} of device {hindered}): epoch, group state and host \
             number {:?}, ready {}, without names {}; the host holds {:?}",
            member.device,
            stand(state),
            state.ready,
            lacks_names(world, member.device),
            stand(of_the_host)
        ),
        stand(state) == stand(of_the_host) && state.ready && !lacks_names(world, member.device),
    )
}

#[cfg(test)]
mod tests {
    use cpb_simulator::interface::Event;
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::RecordMark;

    use super::{AfterPowerLoss, EventDetail, Happening, Names, OF_NAMES, cpb_record_kind, cpb_role};

    const STORE: u32 = 1;

    fn told(group_display_name: &[u8]) -> Happening {
        let detail = EventDetail::GroupState {
            epoch: 0,
            group_state_number: 1,
            role: cpb_role::CPB_ROLE_MEMBER.0,
            own_display_name: Vec::new(),
            group_display_name: group_display_name.to_vec(),
            application_data_hash: Vec::new(),
        };
        Happening::Event(Event { kind: OF_NAMES[0], state_version: 0, detail })
    }

    fn asked() -> Happening {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_STATE.0, index: 0 };
        Happening::StoreAsked { store_id: STORE, name, record: Some(RecordMark { length: 0, hash: 0 }) }
    }

    /// Only a group state stored and not told before a loss of power leaves the names to the records.
    #[test]
    fn names_are_owed_unless_a_loss_of_power_came_between_their_record_and_their_event() {
        let answered = |written| Happening::Stored { store_id: STORE, written };
        let left = |left| Happening::StoreAfterPowerLoss { store_id: STORE, left };
        for (happenings, are_owed) in [
            (vec![told(b"")], true),
            (vec![told(b""), told(b"name")], false),
            (vec![told(b"name"), told(b"")], true),
            (vec![told(b""), asked(), answered(true)], true),
            (vec![told(b""), asked(), answered(true), Happening::PowerLost], false),
            (vec![told(b""), asked(), answered(false), Happening::PowerLost], true),
            (vec![told(b""), asked(), Happening::PowerLost, left(AfterPowerLoss::New)], false),
            (vec![told(b""), asked(), Happening::PowerLost, left(AfterPowerLoss::Old)], true),
            (vec![told(b""), asked(), answered(true), Happening::PowerLost, told(b"")], true),
        ] {
            let mut names = Names::default();
            for happening in &happenings {
                names.read(happening);
            }
            assert_eq!(names.are_owed(), are_owed, "{happenings:?}");
        }
    }
}
