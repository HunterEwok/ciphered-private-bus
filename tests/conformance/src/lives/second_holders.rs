// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new device whose key is held outside the library, and whose key somebody else holds too, as a move of a life. The
//! device was bootstrapped and has announced its session to the host alone, in its bootstrapping messages. The other
//! holder of the key announces a session under the same boot count (format 7.3; goals, goal 8; api.md 5.4).

use cpb_simulator::{Choices, Participant, World};
use cpb_sys::{cpb_event_kind, cpb_role, cpb_status, cpb_stop_reason};

use super::{Life, MOST_ADDED, step};
use crate::Failure;
use crate::announcements::announced_by_a_second_holder;
use crate::captured::device_with_held_key;
use crate::group::{Member, state_of, step_ok};

/// The last step of the story, as `Life::met` counts it.
pub(super) const HEARD_BY_A_NEW_DEVICE: &str = "copies heard by a bootstrapped device that announced no session to all";

impl Life {
    /// A device with a key outside the library is bootstrapped by the core host; then it is given an announcement
    /// under its own key with the boot count of its session and another session public key. It stops. The group owner
    /// admits no device with that key.
    pub(super) fn second_holder_of_a_new_key(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        let Some(captured) = self.captured.clone().filter(|_| self.group.captured_host.is_none()) else {
            return Ok(());
        };
        if self.added >= MOST_ADDED {
            return Ok(());
        }
        let name = format!("later member {}", self.added.saturating_add(1));
        let Some(code) = self.code_of_the_host(world, test, name.as_bytes())? else { return Ok(()) };
        self.added = self.added.saturating_add(1);
        let (device, holder) = device_with_held_key(world, test, &captured, &name, self.group.suite)?;
        let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
        self.arriving.push(Member { device, key, reference: reference.clone(), line: 0, name: name.clone().into() });
        let participant = Participant::Device(device);
        let mark = world.mark();
        let call = world.start_bootstrapping(device, &code, name.as_bytes())?;
        step_ok(world, test, "api.md 7.2, format 8.2", call)?;
        self.pass_time(world, random)?;
        let is_bootstrapped = world
            .events_since(participant, mark)
            .iter()
            .any(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        if !is_bootstrapped || state_of(world, device)?.role != cpb_role::CPB_ROLE_NEW_DEVICE {
            return Ok(());
        }
        let announcement = announced_by_a_second_holder(world, &captured, (&self.group, device), &holder)?;
        world.observe()?;
        let given = world.inject(participant, &holder.address, announcement)?.status;
        self.meet(HEARD_BY_A_NEW_DEVICE);
        self.copied_before_admitted.insert(reference);
        let state = state_of(world, device)?;
        step(
            world,
            test,
            "format 7.3; goals, goal 8; api.md 5.4",
            "a bootstrapped device that is given an announcement under its own key with the boot count of its session and \
             another session public key announces its own session and stops with CPB_STOP_OWN_KEY_COPIED",
            &format!("{given:?}: role {:?}, stop reason {:?}", state.role, state.stop_reason),
            given == cpb_status::CPB_STATUS_OK
                && state.role == cpb_role::CPB_ROLE_STOPPED
                && state.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED,
        )
    }
}
