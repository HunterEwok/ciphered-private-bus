// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! No device is told ready before its session (api.md 3.1, 5.2, A.2): once the core has asked to write the record of
//! the boot count for the next session, it reports `CPB_EVENT_READY` no earlier than `CPB_EVENT_SESSION_STARTED` of
//! that session, and so not at all while the record waits or when its write failed.
//!
//! An application can be slow: an event that it takes now may be older than that request. So only a session that
//! begins when the application had taken every event is judged, and none that it finds asked for after it has answered
//! several store requests in a row: the first can have made the device ready, and a later one brought about the session.

use std::collections::BTreeMap;

use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind};

use crate::owed::Finding;

/// What the application of a device has been told since its core began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Told {
    /// Every event so far.
    All,
    /// Every event, before it answered several store requests in a row.
    AllBeforeAnswers,
    /// The next session was asked for after every event, and its start is not told.
    NoSession,
    /// Events may wait in the core.
    #[default]
    Unknown,
}

/// The oracle's memory of the sessions of every device.
#[derive(Clone, Debug, Default)]
pub struct ReadyTold {
    devices: BTreeMap<usize, Told>,
    first: Option<Finding>,
}

impl ReadyTold {
    /// Looks at the `entries` of a step of `world`.
    pub fn sees_from(&mut self, world: &World, entries: &[Entry]) {
        for (device, _) in world.devices.iter().enumerate().filter(|(_, holder)| holder.leaves_events) {
            self.leaves_events(device);
        }
        self.sees(entries);
    }

    /// Looks at the `entries` of a step.
    fn sees(&mut self, entries: &[Entry]) {
        for entry in entries {
            let Participant::Device(position) = entry.participant else { continue };
            let told = self.devices.entry(position).or_default();
            match &entry.happening {
                // A core that begins has no event yet.
                Happening::Places(_) => *told = Told::All,
                Happening::PowerLost => *told = Told::Unknown,
                // What came of the answers before these is taken.
                Happening::AnswersStores { requests } if matches!(told, Told::All | Told::AllBeforeAnswers) => {
                    *told = if *requests > 1 { Told::AllBeforeAnswers } else { Told::All };
                }
                Happening::StoreAsked { name, .. }
                    if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 && *told == Told::All =>
                {
                    *told = Told::NoSession;
                }
                Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                    *told = Told::Unknown;
                }
                Happening::Event(event)
                    if event.kind == cpb_event_kind::CPB_EVENT_READY && *told == Told::NoSession =>
                {
                    self.first.get_or_insert_with(|| Finding {
                        section: "api.md 3.1, 5.2, A.2",
                        expected: "a device that begins a session reports CPB_EVENT_READY after \
                                   CPB_EVENT_SESSION_STARTED of it, not while the record of its boot count is not \
                                   written",
                        observed: format!("device {position}: CPB_EVENT_READY before CPB_EVENT_SESSION_STARTED"),
                    });
                }
                Happening::StoreAsked { name, .. }
                    if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0
                        && *told == Told::AllBeforeAnswers =>
                {
                    *told = Told::Unknown;
                }
                // A call can make an event that waits while a record is asked for.
                Happening::Delivered { .. } if matches!(told, Told::All | Told::AllBeforeAnswers) => {
                    *told = Told::Unknown;
                }
                _ => {}
            }
        }
    }

    /// The application of a device has taken every event.
    pub fn rests(&mut self, device: usize) {
        let told = self.devices.entry(device).or_default();
        if matches!(told, Told::Unknown | Told::AllBeforeAnswers) {
            *told = Told::All;
        }
    }

    /// The application of a device leaves its events in the core: one that any call makes may wait there.
    fn leaves_events(&mut self, device: usize) {
        let told = self.devices.entry(device).or_default();
        if matches!(told, Told::All | Told::AllBeforeAnswers) {
            *told = Told::Unknown;
        }
    }

    /// Forgets a device whose core is gone.
    pub fn forgets(&mut self, device: usize) {
        self.devices.remove(&device);
    }

    /// What a device first did otherwise than the text says, once.
    pub fn finding(&mut self) -> Option<Finding> {
        self.first.take()
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::Participant;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening};
    use cpb_sys::{cpb_event_kind, cpb_record_kind};

    use super::ReadyTold;

    const DEVICE: usize = 0;
    const PLACES: u32 = 8;
    const STORE_ID: u32 = 1;

    fn entry(happening: Happening) -> Entry {
        Entry { time: 0, participant: Participant::Device(DEVICE), happening }
    }

    fn event(kind: cpb_event_kind) -> Entry {
        entry(Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }))
    }

    fn asks_for_a_session() -> Entry {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
        entry(Happening::StoreAsked { store_id: STORE_ID, name, record: None })
    }

    /// Whether the oracle finds nothing wrong in the entries of a core that began.
    fn is_right(entries: &[Entry]) -> bool {
        let mut told = ReadyTold::default();
        told.sees(&[entry(Happening::Places(PLACES))]);
        told.sees(entries);
        told.finding().is_none()
    }

    #[test]
    fn a_device_is_ready_after_its_session_started() {
        let (started, ready) = (cpb_event_kind::CPB_EVENT_SESSION_STARTED, cpb_event_kind::CPB_EVENT_READY);
        assert!(is_right(&[asks_for_a_session(), event(started), event(ready)]), "the session, then ready");
        assert!(!is_right(&[asks_for_a_session(), event(ready), event(started)]), "ready before the session");
        assert!(!is_right(&[asks_for_a_session(), event(ready)]), "ready without a session");
        assert!(
            !is_right(&[asks_for_a_session(), asks_for_a_session(), event(ready)]),
            "ready when the first write failed"
        );
    }

    #[test]
    fn an_event_that_an_earlier_answer_brought_about_is_not_judged() {
        let (started, ready) = (cpb_event_kind::CPB_EVENT_SESSION_STARTED, cpb_event_kind::CPB_EVENT_READY);
        let answers = |requests| entry(Happening::AnswersStores { requests });
        assert!(
            is_right(&[answers(2), asks_for_a_session(), event(ready), event(started)]),
            "the first answer can have made the device ready, and the second brought about the session"
        );
        assert!(!is_right(&[answers(1), asks_for_a_session(), event(ready)]), "one answer alone");
        assert!(
            !is_right(&[answers(2), answers(1), asks_for_a_session(), event(ready)]),
            "every event was taken before the last answer"
        );
    }

    #[test]
    fn an_event_that_waited_in_the_core_is_not_judged() {
        let (started, ready) = (cpb_event_kind::CPB_EVENT_SESSION_STARTED, cpb_event_kind::CPB_EVENT_READY);
        let mut told = ReadyTold::default();
        told.sees(&[entry(Happening::Places(PLACES)), asks_for_a_session(), event(started)]);
        told.sees(&[asks_for_a_session(), event(ready)]);
        assert!(told.finding().is_none(), "the event may be older than the request");
        told.sees(&[event(started)]);
        told.rests(DEVICE);
        told.sees(&[asks_for_a_session(), event(ready)]);
        assert!(told.finding().is_some(), "every event was taken before the request");
        told.sees(&[event(started)]);
        told.rests(DEVICE);
        told.leaves_events(DEVICE);
        told.sees(&[asks_for_a_session(), event(ready)]);
        assert!(told.finding().is_none(), "the application had left its events before the request");
    }
}
