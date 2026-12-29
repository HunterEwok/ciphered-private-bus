// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The end of a session lifetime at a time at which the core has no place for the record of the next session
//! (`crate::without_room`), as a move of a life.

use cpb_simulator::{Choices, World};

use super::{Life, NAMES, lives, one_of};
use crate::Failure;
use crate::group::step;
use crate::manage::Change;
use crate::waiting::FEWEST_QUEUED_OUTPUTS;
use crate::without_room::{EndedSession, deadline_of, has_no_place_left, start_with_places};

/// The last step of the story, as `Life::met` counts it.
pub(super) const ENDED_WITHOUT_ROOM: &str = "session lifetimes that ended without room for the next session";

impl Life {
    /// The application of a group member whose core has few places answers no store request while the member takes a
    /// group state, and its session lifetime ends. Then the application answers and tells the time, and the member
    /// is in its next session. Its core has as many places as before from then on.
    pub(super) fn session_end_without_room(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        self.reach_all(world);
        let Some(member) = one_of(random, &self.honest_members(world)) else { return Ok(()) };
        let device = member.device;
        let places_before = start_with_places(world, device, FEWEST_QUEUED_OUTPUTS)?;
        self.pass_time(world, random)?;
        world.stores_held.push(device);
        let name = one_of(random, &NAMES).unwrap_or_default();
        self.approve(world, test, &[Change::GroupName(name)])?;
        self.pass_time(world, random)?;
        let is_without_room = lives(world, device) && has_no_place_left(world, device);
        let ended = if is_without_room { EndedSession::at_the_deadline(world, device)? } else { None };
        if let Some(ended) = ended.as_ref().filter(|_| lives(world, device)) {
            let (observed, held) = ended.goes_on(world)?;
            step(
                world,
                test,
                "api.md 4.2, 5.2, 10",
                "a group member whose session lifetime ends while its core has no place for the record of the next \
                 session returns CPB_STATUS_CAPACITY and stays in the session, with the same deadline",
                &observed,
                held,
            )?;
        }
        if ended.is_some() && random.chance(1, 2) {
            self.deliver_some(world, random)?;
        }
        world.stores_held.retain(|held| *held != device);
        world.answer_held_stores(device)?;
        if let Some(ended) = ended.filter(|_| lives(world, device)) {
            self.meet(ENDED_WITHOUT_ROOM);
            if !ended.has_a_next_one(world)? {
                let time = deadline_of(world, device).map_or(world.now, |deadline| deadline.max(world.now));
                world.tell_time(device, time)?;
            }
            let has_a_session = ended.has_a_next_one(world)? && deadline_of(world, device).is_some();
            let has_stopped = !lives(world, device);
            let observed = ended.told(world)?;
            step(
                world,
                test,
                "format 7.1, C.3; api.md 4.2, 5.2",
                "a group member whose session lifetime ended while its core had no place for the record of the next \
                 session is in that session, with its deadline, once its application has answered every store request \
                 and told the time",
                &observed,
                has_a_session || has_stopped,
            )?;
        }
        start_with_places(world, device, places_before)?;
        Ok(())
    }
}
