// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Events for the application (`api.md` 5.3 and Appendix A.2), in the order they happen. Each
//! event carries the `state_version` of the state snapshot after it.

use super::names::StopReason;

/// `CPB_EVENT_SESSION_STARTED`, the value of `cpb_event_kind` of [`Event::SessionStarted`].
pub const EVENT_KIND_SESSION_STARTED: u32 = 0;
/// `CPB_EVENT_STOPPED`, the value of `cpb_event_kind` of [`Event::Stopped`].
pub const EVENT_KIND_STOPPED: u32 = 11;

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `CPB_EVENT_SESSION_STARTED`: a new session began and was announced (format 7.1).
    SessionStarted,
    /// `CPB_EVENT_STOPPED`: the core takes no step in its group from now on (`api.md` 3.3).
    Stopped {
        /// Why.
        reason: StopReason,
    },
}

impl Event {
    /// Its value of `cpb_event_kind`.
    #[must_use]
    pub const fn kind(self) -> u32 {
        match self {
            Self::SessionStarted => EVENT_KIND_SESSION_STARTED,
            Self::Stopped { .. } => EVENT_KIND_STOPPED,
        }
    }
}

/// One entry of the table of events: an event and the `state_version` after it, or nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventSlot {
    entry: Option<(Event, u64)>,
}

/// The queue of events over its table, the oldest first.
#[derive(Debug, Default)]
pub struct EventQueue {
    first: usize,
    length: usize,
}

impl EventQueue {
    /// Whether the table has room for one more event.
    #[must_use]
    pub const fn has_room(&self, table: &[EventSlot]) -> bool {
        self.length < table.len()
    }

    /// Queues `event` with `state_version`; `false` if the table is full.
    pub fn push(&mut self, table: &mut [EventSlot], event: Event, state_version: u64) -> bool {
        if !self.has_room(table) {
            return false;
        }
        let slot = self.first.checked_add(self.length).and_then(|end| end.checked_rem(table.len()));
        let Some(entry) = slot.and_then(|slot| table.get_mut(slot)) else {
            return false;
        };
        entry.entry = Some((event, state_version));
        self.length = self.length.saturating_add(1);
        true
    }

    /// The oldest event and its `state_version`.
    pub fn pop(&mut self, table: &mut [EventSlot]) -> Option<(Event, u64)> {
        if self.length == 0 {
            return None;
        }
        let taken = table.get_mut(self.first)?.entry.take();
        self.first = self.first.checked_add(1).and_then(|next| next.checked_rem(table.len())).unwrap_or(0);
        self.length = self.length.saturating_sub(1);
        taken
    }

    /// The events waiting.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length
    }

    /// Whether no event waits.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}
