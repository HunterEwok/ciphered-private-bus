// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host tells its application after every start which admission requests it holds (api.md 7.2, 8.3; format 8.5): once
//! the host has begun a session and its application has taken every event, `CPB_EVENT_ADMISSION_REQUEST_HELD` has
//! named each request that it shows.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Device, Participant};
use cpb_sys::cpb_event_kind;

use crate::owed::Finding;

/// What one device did since it started last.
#[derive(Clone, Debug, Default)]
struct Started {
    has_begun: bool,
    told: BTreeSet<Vec<u8>>,
    is_judged: bool,
}

/// The oracle's memory of the requests that each device reported.
#[derive(Clone, Debug, Default)]
pub struct RequestsTold {
    devices: BTreeMap<usize, Started>,
}

impl RequestsTold {
    /// Looks at the `entries` of a step.
    pub fn sees(&mut self, entries: &[Entry]) {
        for entry in entries {
            let Participant::Device(device) = entry.participant else { continue };
            let started = self.devices.entry(device).or_default();
            match &entry.happening {
                Happening::PowerLost => *started = Started::default(),
                Happening::Event(event) => match (event.kind, &event.detail) {
                    (cpb_event_kind::CPB_EVENT_SESSION_STARTED, _) => started.has_begun = true,
                    (
                        cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD,
                        EventDetail::Bootstrapping { code_number, .. },
                    ) => {
                        started.told.insert(code_number.clone());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    /// Forgets a device whose core was erased.
    pub fn forgets(&mut self, device: usize) {
        self.devices.remove(&device);
    }

    /// The host at `position`, whose application has answered all it asked and taken every event, once after each
    /// start: what it holds and has not told.
    pub fn shows(&mut self, position: usize, host: &mut Device) -> Option<Finding> {
        let started = self.devices.get_mut(&position).filter(|started| started.has_begun && !started.is_judged)?;
        started.is_judged = true;
        let held = host.admission_numbers();
        let untold = held.iter().filter(|number| !started.told.contains(*number)).count();
        (untold > 0).then(|| Finding {
            section: "api.md 7.2, 8.3; format 8.5",
            expected: "after every start a host reports CPB_EVENT_ADMISSION_REQUEST_HELD of each admission request \
                       that it holds",
            observed: format!("device {position}: {} requests held, {untold} of them not reported", held.len()),
        })
    }
}
