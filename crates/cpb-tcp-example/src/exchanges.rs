// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The exchanges that wait for a response. The application protocols set no time and repeat
//! nothing by themselves; this is what the program decides about both.

use core::time::Duration;

use cpb::device::log::KeyReference;
use cpb_application_protocols::{ExchangeId, Refusal, TransferName, Unknown};

use crate::device::Device;
use crate::failure::Failure;

/// The wait for a response before a request is repeated the first time; each time doubles it, since
/// a network that loses messages may be congested.
const FIRST_WAIT: Duration = Duration::from_secs(2);
/// How often a request is tried in all before the program stops waiting.
const MOST_TRIES: u32 = 5;

/// What was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Question {
    Echo,
    Description,
    Note,
    /// Whether a text arrived: its transfer, and the text itself to name it in the answer.
    Receipt {
        transfer: TransferName,
        text: String,
    },
}

/// One exchange that waits.
#[derive(Clone, Debug)]
pub(crate) struct Waiting {
    pub(crate) exchange: ExchangeId,
    pub(crate) device: KeyReference,
    pub(crate) question: Question,
    /// When it was asked first, in the time of the logical device.
    pub(crate) asked: u64,
    /// The wait that runs now, in milliseconds.
    wait: u64,
    /// When it ends, in the time of the logical device.
    until: u64,
    tries: u32,
}

/// An exchange that the program waits for no longer.
#[derive(Debug)]
pub(crate) struct GivenUp {
    pub(crate) waiting: Waiting,
    /// What is known of it.
    pub(crate) unknown: Unknown,
    /// Why it could not be repeated, if that is what ended it.
    pub(crate) refusal: Option<Refusal>,
}

/// What repeats the requests: the application protocols of the device.
pub(crate) trait Requester {
    /// Sends one more copy of the request of `exchange`.
    fn repeat_request(&mut self, now: u64, exchange: ExchangeId) -> Result<(), Refusal>;
    /// Waits for `exchange` no longer.
    fn stop_waiting(&mut self, now: u64, exchange: ExchangeId) -> Result<Unknown, Refusal>;
}

impl Requester for Device {
    fn repeat_request(&mut self, now: u64, exchange: ExchangeId) -> Result<(), Refusal> {
        self.protocols.repeat_request(&mut self.core, now, exchange).map(|_| ())
    }

    fn stop_waiting(&mut self, now: u64, exchange: ExchangeId) -> Result<Unknown, Refusal> {
        self.protocols.stop_waiting(&mut self.core, now, exchange)
    }
}

/// Every exchange that waits.
#[derive(Debug, Default)]
pub(crate) struct Exchanges {
    waiting: Vec<Waiting>,
}

fn first_wait() -> u64 {
    u64::try_from(FIRST_WAIT.as_millis()).unwrap_or(u64::MAX)
}

impl Exchanges {
    /// Waits for the response of `exchange`, begun at `now`.
    pub(crate) fn add(&mut self, now: u64, exchange: ExchangeId, device: KeyReference, question: Question) {
        let wait = first_wait();
        let until = now.saturating_add(wait);
        self.waiting.push(Waiting { exchange, device, question, asked: now, wait, until, tries: 1 });
    }

    /// The exchange has its outcome.
    pub(crate) fn take(&mut self, exchange: ExchangeId) -> Option<Waiting> {
        let place = self.waiting.iter().position(|waiting| waiting.exchange == exchange)?;
        Some(self.waiting.remove(place))
    }

    /// When the next wait ends.
    pub(crate) fn deadline(&self) -> Option<u64> {
        self.waiting.iter().map(|waiting| waiting.until).min()
    }

    /// Repeats every request whose wait has ended. Gives those that were repeated often enough.
    pub(crate) fn repeat(&mut self, now: u64, requester: &mut impl Requester) -> Result<Vec<GivenUp>, Failure> {
        let mut given_up = Vec::new();
        for mut waiting in core::mem::take(&mut self.waiting) {
            if waiting.until > now {
                self.waiting.push(waiting);
                continue;
            }
            let refusal = if waiting.tries >= MOST_TRIES {
                None
            } else {
                match requester.repeat_request(now, waiting.exchange) {
                    Err(refusal) if !refusal.may_pass() => Some(refusal),
                    // A try that the device could not make now counts too: the wait has an end.
                    _ => {
                        waiting.tries = waiting.tries.saturating_add(1);
                        waiting.wait = waiting.wait.saturating_mul(2);
                        waiting.until = now.saturating_add(waiting.wait);
                        self.waiting.push(waiting);
                        continue;
                    }
                }
            };
            match requester.stop_waiting(now, waiting.exchange) {
                Ok(unknown) => given_up.push(GivenUp { waiting, unknown, refusal }),
                // Its outcome is there and comes with the next events.
                Err(Refusal::AlreadyDecided) => self.waiting.push(waiting),
                Err(refusal) => return Err(Failure::refused(refusal)),
            }
        }
        Ok(given_up)
    }
}

#[cfg(test)]
#[path = "unit_exchanges.rs"]
mod unit_exchanges;
