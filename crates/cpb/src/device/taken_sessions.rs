// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The boot counts of the sessions a device took in its own session (format 7.5).
//!
//! The session that the core holds of another device goes with its pipe once no permission links the
//! two. An announcement of an earlier session of that device, recorded before, would then check
//! again when a later group state links them. So the core remembers in volatile memory, for each
//! device key whose session announcement it took in its own session, the highest boot count taken,
//! and discards an announcement with a lower one, also when the group state no longer names that key.
//! What is remembered goes only when the own session ends. The boot counts of the messages of a
//! bootstrapping (format 8) are neither remembered nor compared with one remembered.
//!
//! The table has two entries for each device whose session a core can hold. No entry is given up for
//! another: when one more is needed and none is free, the device begins a new session, in which
//! nothing is remembered yet.

use super::Core;
use super::log::KeyReference;
use crate::codec::Number;

/// Entries for each device whose session a core can hold: one while its session is held, and as many
/// again for devices whose sessions are held no longer.
pub(super) const DEVICES_PER_PEER: usize = 2;

/// One entry of the table: a device key and the highest boot count taken of it, or nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TakenSessionSlot {
    /// The key reference; none in a free entry.
    pub(super) device: KeyReference,
    pub(super) boot_count: Option<Number>,
}

impl Core<'_> {
    /// Whether an announcement of `device` with `boot_count` is of a session before one the core took
    /// in its own session.
    pub(super) fn is_before_session_taken(&self, device: KeyReference, boot_count: Number) -> bool {
        self.taken_sessions.iter().any(|slot| slot.device == device && slot.boot_count > Some(boot_count))
    }

    /// Remembers that the core takes an announcement of `device` with `boot_count`; `false` if the table
    /// holds nothing of that device and has no free entry.
    #[must_use]
    pub(super) fn remember_taken(&mut self, device: KeyReference, boot_count: Number) -> bool {
        let known = self.taken_sessions.iter().position(|slot| slot.device == device);
        let place = known.or_else(|| self.taken_sessions.iter().position(|slot| slot.device == KeyReference::NONE));
        let Some(slot) = place.and_then(|place| self.taken_sessions.get_mut(place)) else { return false };
        *slot = TakenSessionSlot { device, boot_count: slot.boot_count.max(Some(boot_count)) };
        true
    }

    /// Forgets every boot count, when the own session ends.
    pub(super) fn forget_taken_sessions(&mut self) {
        self.taken_sessions.fill(TakenSessionSlot::default());
    }
}
