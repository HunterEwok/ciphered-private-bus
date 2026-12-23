// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member that waits for owner key updates (format 9.8): the host told it with an update
//! unavailable packet that it no longer keeps those the group member needs.
//!
//! The group member cannot tell whether that is so, and the packet changes nothing else: it keeps
//! all it holds and goes on, and takes the missing owner key updates from anyone. It reports the
//! packet once, and in the session in which it took one it sends the host no state request packet.
//! That it waits is kept in memory alone, until it moves to a later epoch or takes a later group
//! state.

use super::Core;
use super::events::Event;
use super::failure::here;
use super::log::KeyReference;
use super::names::Rule;
use super::receive::{Discard, Refusal};

/// The section of the update unavailable packet.
const SECTION_UNAVAILABLE: &core::ffi::CStr = c"format 9.8";
/// The section of the events and their table.
const SECTION_EVENTS: &core::ffi::CStr = c"api 5.3";

/// Whether the core waits for owner key updates that the host no longer keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum MissingUpdates {
    /// It waits for none.
    #[default]
    None,
    /// It waits, and the host told it so in its current session.
    ToldInSession,
    /// It waits, and the host told it so in an earlier session.
    ToldBefore,
}

impl MissingUpdates {
    /// Whether the core waits.
    pub(super) const fn waits(self) -> bool {
        matches!(self, Self::ToldInSession | Self::ToldBefore)
    }

    /// Whether the core sends the host no state request packet in its current session.
    pub(super) const fn withholds_state_request(self) -> bool {
        matches!(self, Self::ToldInSession)
    }

    /// What stands once a new session of the core has begun.
    pub(super) const fn in_new_session(self) -> Self {
        match self {
            Self::None => Self::None,
            Self::ToldInSession | Self::ToldBefore => Self::ToldBefore,
        }
    }
}

impl Core<'_> {
    /// Takes the update unavailable packet of the host `device` (format 9.8): the core reports it,
    /// unless it waits already.
    pub(super) fn take_update_unavailable(&mut self, device: KeyReference) -> Result<(), Refusal> {
        if !self.missing_updates.waits() {
            if !self.events.has_room(self.event_table) {
                return Err(Discard::new(Rule::Capacity, SECTION_EVENTS, here!()).of(device).into());
            }
            self.report(Event::UpdateUnavailable)?;
        }
        self.missing_updates = MissingUpdates::ToldInSession;
        self.step(SECTION_UNAVAILABLE, here!());
        Ok(())
    }
}
