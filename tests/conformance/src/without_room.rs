// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member whose session lifetime ends while its core has no place left for the record of the next session:
//! the application has answered none of the store requests that hold the places of `max_queued_outputs` (api.md 5.2,
//! 10). The core begins the next session itself (format 7.1), at the latest when it is told the time after the
//! application has answered; no application begins one for it with `cpb_core_start_session`. Until then
//! `cpb_core_handle_timeout` returns `CPB_STATUS_CAPACITY`, and the session goes on with the deadline it had
//! (api.md 4.2).

use cpb_simulator::{Call, Participant, Start, World};
use cpb_sys::cpb_event_kind;

use crate::Failure;
use crate::group::{reported, state_of};
use crate::refused_session::{is_refused_session, session_shown};

/// The deadline that the core at `device` gave last (api.md 4.2, `cpb_core_poll_deadline`).
#[must_use]
pub fn deadline_of(world: &World, device: usize) -> Option<u64> {
    world.deadlines.get(device).copied().flatten()
}

/// Starts `device` again with a core that has `places` places for its outputs; gives how many it had.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface.
pub fn start_with_places(world: &mut World, device: usize, places: u32) -> Result<u32, Failure> {
    world.lose_power(device)?;
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let before = std::mem::replace(&mut holder.config.limits.max_queued_outputs, places);
    world.start_device(device, Start::default())?;
    Ok(before)
}

/// Whether every place of the core at `device` holds a record that its application has not answered yet.
#[must_use]
pub fn has_no_place_left(world: &World, device: usize) -> bool {
    world.devices.get(device).is_some_and(|holder| {
        let places = usize::try_from(holder.config.limits.max_queued_outputs).unwrap_or(usize::MAX);
        holder.store.pending().len() >= places
    })
}

/// A session whose lifetime ended without a place for the record of the next one.
#[derive(Clone, Debug)]
pub struct EndedSession {
    device: usize,
    boot_count: u32,
    mark: usize,
    /// The session and its deadline before the core was told the time.
    before: (String, u64),
    /// What the core returned when it was told the time.
    call: Call,
}

impl EndedSession {
    /// Tells `device` the time at which its session lifetime ends; none if it gives no deadline.
    ///
    /// # Errors
    ///
    /// The device broke a rule of the interface.
    pub fn at_the_deadline(world: &mut World, device: usize) -> Result<Option<Self>, Failure> {
        let Some(deadline) = deadline_of(world, device) else { return Ok(None) };
        let (state, mark) = (state_of(world, device)?, world.mark());
        let time = world.now.max(deadline);
        let call = world.tell_time(device, time)?;
        let before = (session_shown(&state), deadline);
        Ok(Some(Self { device, boot_count: state.boot_count, mark, before, call }))
    }

    /// Whether the core refused to begin the next session, and goes on in this one with the deadline it had; and what
    /// was seen.
    ///
    /// # Errors
    ///
    /// The device gives no state.
    pub fn goes_on(&self, world: &mut World) -> Result<(String, bool), Failure> {
        let (shown, deadline) = (session_shown(&state_of(world, self.device)?), deadline_of(world, self.device));
        let held = is_refused_session(&self.call) && (&shown, deadline) == (&self.before.0, Some(self.before.1));
        let observed = format!("{:?}; {:?}, then {shown}, deadline {deadline:?}", self.call.status, self.before);
        Ok((observed, held))
    }

    /// Whether the device has begun a session since.
    ///
    /// # Errors
    ///
    /// The device gives no state.
    pub fn has_a_next_one(&self, world: &mut World) -> Result<bool, Failure> {
        let boot_count = state_of(world, self.device)?.boot_count;
        let participant = Participant::Device(self.device);
        Ok(boot_count > self.boot_count
            && reported(world, participant, self.mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED))
    }

    /// What was seen of the device, for a result line.
    ///
    /// # Errors
    ///
    /// The device gives no state.
    pub fn told(&self, world: &mut World) -> Result<String, Failure> {
        let state = state_of(world, self.device)?;
        let begun = self.has_a_next_one(world)?;
        let deadline = deadline_of(world, self.device);
        let calls = world.calls_since(Participant::Device(self.device), self.mark);
        Ok(format!(
            "boot count {} then {}, a session began {begun}, ready {}, deadline {deadline:?}; calls {calls:?}",
            self.boot_count, state.boot_count, state.ready
        ))
    }
}
