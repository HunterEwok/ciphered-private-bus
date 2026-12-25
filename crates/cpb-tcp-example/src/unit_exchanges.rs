// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use cpb::status::Status;

use super::*;

/// The application protocols of a test, which answer every call in the same way.
struct Scripted {
    repeated: Result<(), Refusal>,
    stopped: Result<Unknown, Refusal>,
    copies: u32,
}

impl Requester for Scripted {
    fn repeat_request(&mut self, _now: u64, _exchange: ExchangeId) -> Result<(), Refusal> {
        self.copies = self.copies.saturating_add(1);
        self.repeated
    }

    fn stop_waiting(&mut self, _now: u64, _exchange: ExchangeId) -> Result<Unknown, Refusal> {
        self.stopped
    }
}

const UNKNOWN: Unknown = Unknown { copies: 5, cause: None };
const EXCHANGE: ExchangeId = ExchangeId { boot_count: 1, exchange_number: 1 };
/// When the request of a test is sent first.
const ASKED: u64 = 1000;

fn scripted(repeated: Result<(), Refusal>) -> Scripted {
    Scripted { repeated, stopped: Ok(UNKNOWN), copies: 0 }
}

fn waiting() -> Exchanges {
    let mut exchanges = Exchanges::default();
    exchanges.add(ASKED, EXCHANGE, KeyReference::NONE, Question::Echo);
    exchanges
}

/// Lets every wait end until nothing waits. Gives when each ended, and what was given up last.
fn run(exchanges: &mut Exchanges, requester: &mut Scripted) -> (Vec<u64>, Vec<GivenUp>) {
    let mut ends = Vec::new();
    let mut given_up = Vec::new();
    while let Some(deadline) = exchanges.deadline() {
        assert!(exchanges.repeat(deadline.saturating_sub(1), requester).unwrap().is_empty());
        given_up = exchanges.repeat(deadline, requester).unwrap();
        ends.push(deadline);
    }
    (ends, given_up)
}

#[test]
fn a_request_is_repeated_with_doubled_waits_and_then_given_up() {
    let mut requester = scripted(Ok(()));
    let (ends, given_up) = run(&mut waiting(), &mut requester);
    let seconds: Vec<_> = ends.iter().map(|end| (end - ASKED) / 1000).collect();
    assert_eq!(seconds, [2, 6, 14, 30, 62]);
    assert_eq!(requester.copies, MOST_TRIES - 1);
    let [GivenUp { waiting, unknown, refusal: None }] = given_up.as_slice() else { panic!("{given_up:?}") };
    assert_eq!((waiting.asked, *unknown), (ASKED, UNKNOWN));
}

#[test]
fn a_refusal_that_may_pass_counts_as_a_try() {
    let mut requester = scripted(Err(Refusal::NoPeerSession));
    let (ends, given_up) = run(&mut waiting(), &mut requester);
    assert_eq!(ends.len(), usize::try_from(MOST_TRIES).unwrap());
    assert!(given_up[0].refusal.is_none());
}

#[test]
fn a_refusal_that_lasts_ends_the_exchange_at_once() {
    let mut requester = scripted(Err(Refusal::NotPermitted));
    let (ends, given_up) = run(&mut waiting(), &mut requester);
    assert_eq!(ends.len(), 1);
    assert_eq!(given_up[0].refusal, Some(Refusal::NotPermitted));
}

#[test]
fn an_exchange_whose_outcome_came_meanwhile_stays_until_it_is_taken() {
    let mut exchanges = waiting();
    let mut requester = Scripted { stopped: Err(Refusal::AlreadyDecided), ..scripted(Err(Refusal::NotPermitted)) };
    assert!(exchanges.repeat(u64::MAX, &mut requester).unwrap().is_empty());
    assert_eq!(exchanges.take(EXCHANGE).unwrap().question, Question::Echo);
    assert!(exchanges.take(EXCHANGE).is_none());
    assert_eq!(exchanges.deadline(), None);
}

#[test]
fn an_exchange_that_cannot_be_ended_is_an_error() {
    let refusal = Refusal::LogicalDevice(Status::WrongState);
    let mut requester = Scripted { stopped: Err(refusal), ..scripted(Err(refusal)) };
    assert!(waiting().repeat(u64::MAX, &mut requester).is_err());
}
