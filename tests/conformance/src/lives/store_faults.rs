// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The store requests that go wrong in a life: a step plans a fault, and it meets a request of a later step. A fault
//! waits for steps in which the life relies on no outcome of a call (`Move::storage`); one that meets no request
//! goes on waiting, until another takes its place.

use std::fmt;

use cpb_simulator::World;
use cpb_simulator::world::{MetFault, PlannedFault, RecordFault, StoreFault};

use crate::tally::FaultFate;

/// The store request that is to go wrong.
#[derive(Clone, Debug)]
pub enum Due {
    /// The one of a number among the requests of the steps that bear a fault.
    Numbered(PlannedFault),
    /// The next one for a record.
    OfARecord(RecordFault),
}

/// A store fault that a step planned, and what became of it.
#[derive(Clone, Copy, Debug)]
pub struct GivenFault {
    /// The number of the step.
    pub step: usize,
    /// What was to go wrong.
    pub fault: StoreFault,
    /// The number of the kind of record it is for; none for one of any.
    pub kind: Option<u32>,
    /// What became of it.
    pub fate: FaultFate,
    /// The request that it met.
    pub met: Option<MetFault>,
}

impl fmt::Display for GivenFault {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fate = match self.fate {
            FaultFate::Waits => "met no store request",
            FaultFate::Met => "met a store request",
            FaultFate::Replaced => "was replaced by that of a later step before it met a store request",
        };
        write!(text, "the fault {} of step {} {fate}", self.fault, self.step)
    }
}

/// The store faults of a life.
#[derive(Clone, Debug, Default)]
pub struct StoreFaults {
    /// The number of the step under way.
    pub step: usize,
    due: Option<Due>,
    /// Whether the requests of the step under way can meet it.
    is_out: bool,
    given: Vec<GivenFault>,
}

impl StoreFaults {
    /// Every fault that a step planned, in order.
    #[must_use]
    pub fn given(&self) -> &[GivenFault] {
        &self.given
    }

    /// Whether a store request of the life went wrong.
    #[must_use]
    pub fn has_met_one(&self) -> bool {
        self.given.iter().any(|given| given.fate == FaultFate::Met)
    }

    /// From now on `due` is the fault that is to come.
    pub fn plan(&mut self, due: Due) {
        self.settle_the_last(FaultFate::Replaced, None);
        let (fault, kind) = match &due {
            Due::Numbered(planned) => (planned.fault, None),
            Due::OfARecord(planned) => (planned.fault, Some(planned.kind.0)),
        };
        self.given.push(GivenFault { step: self.step, fault, kind, fate: FaultFate::Waits, met: None });
        self.due = Some(due);
    }

    /// The store requests of the step that begins meet the fault that is due.
    pub fn set_out(&mut self, world: &mut World) {
        self.is_out = self.due.is_some();
        // The one that this one replaced may be out.
        (world.planned_fault, world.planned_record_fault) = (None, None);
        match self.due.clone() {
            Some(Due::Numbered(planned)) => world.planned_fault = Some(planned),
            Some(Due::OfARecord(planned)) => world.planned_record_fault = Some(planned),
            None => {}
        }
    }

    /// Whether a fault waits for a request.
    #[must_use]
    pub const fn is_one_due(&self) -> bool {
        self.due.is_some()
    }

    /// Ends a step: a fault that could meet its requests and met none waits for the next one.
    pub fn take_back(&mut self, world: &mut World) {
        if !std::mem::take(&mut self.is_out) {
            return;
        }
        if let Some(planned) = world.planned_fault.take() {
            let request = planned.request.saturating_sub(world.stores_answered);
            self.due = Some(Due::Numbered(PlannedFault { request, ..planned }));
        } else if let Some(planned) = world.planned_record_fault.take() {
            self.due = Some(Due::OfARecord(planned));
        } else {
            self.due = None;
            self.settle_the_last(FaultFate::Met, world.met_fault);
        }
    }

    fn settle_the_last(&mut self, fate: FaultFate, met: Option<MetFault>) {
        if let Some(given) = self.given.last_mut().filter(|given| given.fate == FaultFate::Waits) {
            given.fate = fate;
            given.met = met;
        }
    }
}
