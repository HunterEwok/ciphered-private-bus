// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Behavior under failures (application-protocols.md Appendix B): every row of the table, in both modes,
//! between two devices with the library.

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_protocols_status, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{ExchangeId, MAX_PAYLOAD_LENGTH, code};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Detail, Ended, IDEMPOTENT, ProtocolsEvent};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, answer_to, ended_with, lamp_body, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, Stand};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::manage::Change;
use cpb_simulator::Participant;

/// The seed of every run in this file.
const SEED: u64 = 0x4641_494C;
/// Both modes of a request, as the first byte of its body.
const MODES: [u8; 2] = [IDEMPOTENT, AT_MOST_ONCE];
/// The codes with which a request of the mode at most once that may have been executed is refused.
const NOT_AGAIN: [u16; 2] = [code::RESPONSE_NOT_KEPT, code::OUTCOME_UNKNOWN];

type Outcome = cpb_exchange_outcome;
type Status = cpb_protocols_status;

const RESPONSE: Outcome = Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE;

/// The words for a mode in a result line.
const fn called(mode: u8) -> &'static str {
    if mode == AT_MOST_ONCE { "at most once" } else { "idempotent" }
}

/// A body that takes two data packets.
fn long_body(mode: u8) -> Vec<u8> {
    lamp_body(mode, &[7; MAX_PAYLOAD_LENGTH])
}

/// The asker sends another copy, and the application of the answerer executes what it is given: how often,
/// and the outcome the asker has then, if any.
fn asks_again(stand: &mut Stand, exchange: ExchangeId) -> Result<(usize, Option<Ended>), Failure> {
    stand.sends_again(exchange)?;
    stand.settle()?;
    let executed = stand.serve(ANSWERER)?.len();
    Ok((executed, stand.outcome(ASKER, exchange)?))
}

/// Checks that an exchange ended with the response to a request executed `expected` times.
fn is_answered(
    stand: &Stand,
    rows: &[&str],
    what: &str,
    (executed, ended): (usize, Option<&Ended>),
    expected: usize,
) -> Result<(), Failure> {
    stand.check(
        rows,
        "B",
        &format!("{what}: executed {expected} times, with the response as the outcome"),
        &format!("executed {executed} times, {}", told_outcome(ended)),
        executed == expected && ended_with(ended, RESPONSE),
    )
}

/// Checks what another copy of a request that was executed brings: in the mode at most once no execution, and
/// the response or an error of `codes`; otherwise another execution and the response.
fn is_answered_again(
    stand: &Stand,
    row: &str,
    (mode, codes): (u8, &[u16]),
    (executed, ended): (usize, Option<&Ended>),
) -> Result<(), Failure> {
    if mode == IDEMPOTENT {
        return is_answered(stand, &[row], "another copy is answered again", (executed, ended), 1);
    }
    let known = ended.is_none_or(|ended| {
        ended.outcome == RESPONSE
            || (ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && codes.contains(&ended.error_code))
    });
    stand.check(
        &[row, "S-008"],
        "B",
        &format!("another copy is not executed, and brings the response or one of the errors {codes:?}"),
        &format!("executed {executed} times, {}", told_outcome(ended)),
        executed == 0 && known,
    )
}

/// Checks that the asker has no outcome yet.
fn is_open(stand: &Stand, row: &str, exchange: ExchangeId) -> Result<(), Failure> {
    let ended = stand.outcome(ASKER, exchange)?;
    stand.check(&[row], "B", "the exchange has no outcome yet", &told_outcome(ended.as_ref()), ended.is_none())
}

/// The asker sends a request that is executed, and the response is lost.
fn response_lost(stand: &mut Stand, row: &str, mode: u8) -> Result<ExchangeId, Failure> {
    let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
    stand.settle()?;
    let requests = stand.requests(ANSWERER)?;
    stand.check(&[row], "3.6", "the request is executed", &format!("{requests:?}"), requests.len() == 1)?;
    for request in &requests {
        stand.answer(ANSWERER, request)?;
    }
    stand.take_from(ANSWERER)?;
    stand.settle()?;
    is_open(stand, row, exchange)?;
    Ok(exchange)
}

/// The request or part of it is lost: another copy is executed, once.
///
/// Requirement: L-029
/// Requirement: P-005
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_lost_request_is_sent_again() -> Result<(), Failure> {
    let test = test_name!("a_lost_request_is_sent_again");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let whole = stand.sends_lamp(1, &long_body(mode))?;
        let packets = stand.take_from(ASKER)?.len();
        for lost in 0..=packets {
            let exchange = if lost == 0 { whole } else { stand.sends_lamp(1, &long_body(mode))? };
            let mut arriving = stand.take_from(ASKER)?;
            if lost > 0 {
                arriving.remove(lost - 1);
            }
            stand.deliver_in_order(ANSWERER, &arriving)?;
            stand.settle()?;
            let early = stand.requests(ANSWERER)?.len();
            stand.check(
                &["L-029"],
                "B",
                &format!("without packet {lost} of the transfer nothing is executed ({})", called(mode)),
                &format!("executed {early} times"),
                early == 0,
            )?;
            is_open(&stand, "L-029", exchange)?;
            let (executed, ended) = asks_again(&mut stand, exchange)?;
            is_answered(&stand, &["L-029"], "another copy", (executed, ended.as_ref()), 1)?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// The response is lost: another copy is answered again, or brings the response that is kept or
/// `response_not_kept`.
///
/// Requirement: L-030
/// Requirement: S-008
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_lost_response_is_asked_for_again() -> Result<(), Failure> {
    let test = test_name!("a_lost_response_is_asked_for_again");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let exchange = response_lost(&mut stand, "L-030", mode)?;
        let (executed, ended) = asks_again(&mut stand, exchange)?;
        is_answered_again(&stand, "L-030", (mode, &[code::RESPONSE_NOT_KEPT]), (executed, ended.as_ref()))?;
        stand.check_recommended(
            &["L-030"],
            "3.6, B",
            "the response of the last request is kept",
            &told_outcome(ended.as_ref()),
            ended_with(ended.as_ref(), RESPONSE),
        )?;
        stand.finish()?;
    }
    Ok(())
}

/// The network delivers every packet twice: one execution, one outcome.
///
/// Requirement: L-031
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn packets_that_come_twice_have_no_effect() -> Result<(), Failure> {
    let test = test_name!("packets_that_come_twice_have_no_effect");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let exchange = stand.sends_lamp(1, &long_body(mode))?;
        let asked = stand.take_from(ASKER)?;
        for envelope in &asked {
            stand.deliver_in_order(ANSWERER, &[envelope.clone(), envelope.clone()])?;
        }
        stand.deliver_in_order(ANSWERER, &asked)?;
        let requests = stand.requests(ANSWERER)?;
        for request in &requests {
            stand.answer(ANSWERER, request)?;
        }
        let answered = stand.take_from(ANSWERER)?;
        stand.deliver_in_order(ASKER, &answered)?;
        stand.deliver_in_order(ASKER, &answered)?;
        stand.deliver_in_order(ANSWERER, &asked)?;
        stand.settle()?;
        let again = stand.requests(ANSWERER)?.len();
        let ends: Vec<ProtocolsEvent> = stand.events(ASKER)?;
        stand.check(
            &["L-031"],
            "B",
            &format!("one execution and one outcome of a request ({})", called(mode)),
            &format!("executed {} times, then {again}; {ends:?}", requests.len()),
            requests.len() == 1 && again == 0 && matches!(ends.as_slice(), [end] if end.exchange == exchange),
        )?;
        stand.finish()?;
    }
    Ok(())
}

/// Two copies of a request arrive: a request of the mode at most once is executed once, and the requester has
/// one outcome in either mode.
///
/// Requirement: L-032
/// Requirement: S-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn two_copies_have_one_outcome() -> Result<(), Failure> {
    let test = test_name!("two_copies_have_one_outcome");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
        let first = stand.take_from(ASKER)?;
        stand.sends_again(exchange)?;
        let second = stand.take_from(ASKER)?;
        stand.deliver_in_order(ANSWERER, &first)?;
        stand.deliver_in_order(ANSWERER, &second)?;
        let requests = stand.requests(ANSWERER)?;
        for request in &requests {
            stand.answer(ANSWERER, request)?;
        }
        stand.settle()?;
        let ends = stand.events(ASKER)?;
        let allowed = if mode == AT_MOST_ONCE { 1..=1 } else { 1..=2 };
        stand.check(
            &["L-032", "S-012"],
            "B",
            &format!("two copies ({}): executed {allowed:?} times, with one outcome", called(mode)),
            &format!("executed {} times, {ends:?}", requests.len()),
            allowed.contains(&requests.len()) && matches!(ends.as_slice(), [end] if end.exchange == exchange),
        )?;
        stand.finish()?;
    }
    Ok(())
}

/// A data packet that arrives before the setup packet is lost; in any order after it the message is whole.
///
/// Requirement: L-033
/// Requirement: L-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn packets_in_another_order_are_put_together() -> Result<(), Failure> {
    let test = test_name!("packets_in_another_order_are_put_together");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let exchange = stand.sends_lamp(1, &long_body(mode))?;
        let mut setup = stand.take_from(ASKER)?;
        let mut data = setup.split_off(1);
        data.reverse();
        stand.deliver_in_order(ANSWERER, &setup)?;
        stand.deliver_in_order(ANSWERER, &data)?;
        let executed = stand.serve(ANSWERER)?.len();
        let ended = stand.outcome(ASKER, exchange)?;
        is_answered(&stand, &["L-034"], "with its data packets reversed", (executed, ended.as_ref()), 1)?;

        let exchange = stand.sends_lamp(1, &long_body(mode))?;
        let mut arriving = stand.take_from(ASKER)?;
        arriving.rotate_left(1);
        stand.deliver_in_order(ANSWERER, &arriving)?;
        stand.settle()?;
        let early = stand.requests(ANSWERER)?.len();
        stand.check(
            &["L-033"],
            "B",
            "data packets before the setup packet are lost",
            &format!("executed {early} times"),
            early == 0,
        )?;
        is_open(&stand, "L-033", exchange)?;
        let (executed, ended) = asks_again(&mut stand, exchange)?;
        is_answered(&stand, &["L-033"], "another copy", (executed, ended.as_ref()), 1)?;
        stand.finish()?;
    }
    Ok(())
}

/// Requests arrive in another order than they were sent: an idempotent one is answered; one of the mode at
/// most once is executed or refused with `outcome_unknown`, never both.
///
/// Requirement: L-035
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn requests_in_another_order_are_answered_or_refused() -> Result<(), Failure> {
    let test = test_name!("requests_in_another_order_are_answered_or_refused");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let mut sent = Vec::new();
        for _ in 0..3 {
            let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
            sent.push((exchange, stand.take_from(ASKER)?));
        }
        let latest = sent.last().map(|(exchange, _)| *exchange);
        for (exchange, packets) in sent.iter().rev() {
            stand.deliver_in_order(ANSWERER, packets)?;
            let mut executed = stand.serve(ANSWERER)?.len();
            let mut ended = stand.outcome(ASKER, *exchange)?;
            if ended.is_none() {
                // The core may have forgotten every transfer up to a later one, so that this copy was lost.
                let (more, end) = asks_again(&mut stand, *exchange)?;
                executed = executed.saturating_add(more);
                ended = end;
            }
            let answered = executed == 1 && ended_with(ended.as_ref(), RESPONSE);
            let refused = executed == 0
                && ended.as_ref().is_none_or(|ended| {
                    ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR && ended.error_code == code::OUTCOME_UNKNOWN
                });
            stand.check(
                &["L-035"],
                "B",
                &format!("a request that arrives after later ones ({}) is executed or refused", called(mode)),
                &format!(
                    "{exchange}, the latest {latest:?}: executed {executed} times, {}",
                    told_outcome(ended.as_ref())
                ),
                answered || (refused && mode == AT_MOST_ONCE && Some(*exchange) != latest),
            )?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// The requester restarts: it discards the response of its earlier exchange, and goes on only with a request
/// it has stored.
///
/// Requirement: L-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_restarted_requester_has_forgotten_its_exchanges() -> Result<(), Failure> {
    let test = test_name!("a_restarted_requester_has_forgotten_its_exchanges");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
        stand.settle()?;
        let (_, stored) = stand.request_message(ASKER, exchange)?;
        stand.restart(ASKER)?;
        let first = stand.serve(ANSWERER)?.len();
        let events = stand.events(ASKER)?;
        let (status, _) = stand.repeat(ASKER, exchange)?;
        stand.check(
            &["L-036"],
            "B",
            "the exchange is forgotten and a response to it is discarded",
            &format!("{events:?}; cpb_protocols_repeat_request returned {status:?}"),
            events.is_empty() && status == Status::CPB_PROTOCOLS_STATUS_NOT_HELD,
        )?;
        let (status, resumed) = stand.resume(ASKER, ANSWERER, LAMP, &stored)?;
        stand.sent("cpb_protocols_resume_request", status)?;
        stand.settle()?;
        let more = stand.serve(ANSWERER)?.len();
        let ended = stand.outcome(ASKER, resumed)?;
        stand.check(
            &["L-036"],
            "B",
            "the stored request goes on with the same identifier",
            &format!("{exchange}, then {resumed}; executed {first} times"),
            resumed == exchange && first == 1,
        )?;
        is_answered_again(&stand, "L-036", (mode, &NOT_AGAIN), (more, ended.as_ref()))?;
        stand.finish()?;
    }
    Ok(())
}

/// The responder restarts: an idempotent request is asked again, one of the mode at most once is not executed
/// again, and the receipt of a transfer is unknown.
///
/// Requirement: L-037
/// Requirement: L-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_restarted_responder_knows_nothing_of_before() -> Result<(), Failure> {
    let test = test_name!("a_restarted_responder_knows_nothing_of_before");
    for mode in MODES {
        let mut stand = Stand::both(test, SEED)?;
        let (status, transfer) = stand.open_transfer(ASKER, ANSWERER, 1, FILES)?;
        stand.sent("cpb_protocols_open_transfer", status)?;
        stand.plain_packet((ASKER, ANSWERER), transfer.transfer_number, 1, true, b"file")?;
        let exchange = response_lost(&mut stand, "L-037", mode)?;
        stand.restart(ANSWERER)?;
        let (executed, ended) = asks_again(&mut stand, exchange)?;
        is_answered_again(&stand, "L-037", (mode, &[code::OUTCOME_UNKNOWN]), (executed, ended.as_ref()))?;
        let (status, question) = stand.ask_receipt(ASKER, ANSWERER, transfer)?;
        stand.sent("cpb_protocols_request_receipt", status)?;
        stand.settle()?;
        let ended = stand.outcome(ASKER, question)?;
        stand.check(
            &["L-037", "L-028"],
            "B, 6.1",
            "the receipt of a transfer of the earlier session is unknown",
            &told_outcome(ended.as_ref()),
            ended.is_some_and(|ended| ended.receipt == cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_UNKNOWN),
        )?;
        stand.finish()?;
    }
    Ok(())
}

/// How a session or the group state changes under an exchange, with the row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NewTime {
    GroupState,
    RequesterSession,
    ResponderSession,
}

/// A new group state or session comes.
fn time_passes(stand: &mut Stand, change: NewTime) -> Result<(), Failure> {
    match change {
        NewTime::GroupState => stand.next_group_state(&[Change::GroupName(b"another name")]),
        NewTime::RequesterSession => stand.new_session(ASKER),
        NewTime::ResponderSession => stand.new_session(ANSWERER),
    }
}

/// The group state changes, or one side begins a new session: an unfinished request is sent again, and an
/// executed one keeps its record.
///
/// Requirement: L-038
/// Requirement: L-039
/// Requirement: L-040
/// Requirement: S-005
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_exchange_goes_on_after_a_change() -> Result<(), Failure> {
    let test = test_name!("an_exchange_goes_on_after_a_change");
    let changes =
        [(NewTime::GroupState, "L-038"), (NewTime::RequesterSession, "L-039"), (NewTime::ResponderSession, "L-040")];
    for mode in MODES {
        for (change, row) in changes {
            let mut stand = Stand::both(test, SEED)?;
            let unfinished = stand.sends_lamp(1, &long_body(mode))?;
            let mut arriving = stand.take_from(ASKER)?;
            arriving.pop();
            stand.deliver_in_order(ANSWERER, &arriving)?;
            time_passes(&mut stand, change)?;
            let (executed, ended) = asks_again(&mut stand, unfinished)?;
            if change == NewTime::ResponderSession && mode == AT_MOST_ONCE {
                // The copy carries the boot count of the earlier session, so line 6 refuses it.
                is_answered_again(&stand, row, (mode, &[code::OUTCOME_UNKNOWN]), (executed, ended.as_ref()))?;
            } else {
                let what = format!("after {change:?} a request that was not whole ({})", called(mode));
                is_answered(&stand, &[row, "S-005"], &what, (executed, ended.as_ref()), 1)?;
            }

            let answered = response_lost(&mut stand, row, mode)?;
            time_passes(&mut stand, change)?;
            let (executed, ended) = asks_again(&mut stand, answered)?;
            let codes: &[u16] =
                if change == NewTime::ResponderSession { &NOT_AGAIN } else { &[code::RESPONSE_NOT_KEPT] };
            is_answered_again(&stand, row, (mode, codes), (executed, ended.as_ref()))?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// Only one direction is permitted: no exchange, and a notification arrives.
///
/// Requirement: L-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn one_direction_carries_only_notifications() -> Result<(), Failure> {
    let test = test_name!("one_direction_carries_only_notifications");
    let mut stand = Stand::both(test, SEED)?;
    stand.permit(ANSWERER, ASKER, false)?;
    for mode in MODES {
        let body = lamp_body(mode, b"on");
        let (forth, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &body)?;
        let (back, _) = stand.request(ANSWERER, ASKER, LAMP, 1, &body)?;
        stand.check(
            &["L-041", "P-009"],
            "B, 3.5",
            &format!("no exchange in either direction ({})", called(mode)),
            &format!("{forth:?}, {back:?}"),
            forth == Status::CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED
                && back == Status::CPB_PROTOCOLS_STATUS_NOT_PERMITTED,
        )?;
    }
    let (status, _) = stand.notify(ASKER, ANSWERER, LAMP, b"news")?;
    stand.sent("cpb_protocols_send_notification", status)?;
    stand.settle()?;
    let events = stand.events(ANSWERER)?;
    stand.check(
        &["L-041"],
        "B",
        "a notification arrives in the direction that is permitted",
        &format!("{events:?}"),
        matches!(events.as_slice(), [event] if matches!(&event.detail, Detail::Notification { body } if body == b"news")),
    )?;
    stand.finish()
}

/// A permission is withdrawn during the exchange, or one device is suspended: no response comes, and the
/// application ends the exchange as unknown.
///
/// Requirement: L-042
/// Requirement: L-043
/// Requirement: L-004
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn an_exchange_that_cannot_be_answered_is_unknown() -> Result<(), Failure> {
    let test = test_name!("an_exchange_that_cannot_be_answered_is_unknown");
    for mode in MODES {
        for (row, suspends) in [("L-042", false), ("L-043", true)] {
            let mut stand = Stand::both(test, SEED)?;
            let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
            stand.settle()?;
            if suspends {
                stand.suspend(ANSWERER, true)?;
            } else {
                stand.permit(ANSWERER, ASKER, false)?;
            }
            for event in stand.requests(ANSWERER)? {
                if let Detail::Request { request, body, .. } = &event.detail {
                    stand.respond(ANSWERER, *request, &answer_to(body))?;
                }
            }
            stand.settle()?;
            is_open(&stand, row, exchange)?;
            let (status, copies, cause) = stand.stop_waiting(ASKER, exchange)?;
            stand.check(
                &[row, "L-004"],
                "B, 3.5",
                &format!("the outcome is unknown after one copy ({})", called(mode)),
                &format!("{status:?}, {copies} copies, {cause:?}"),
                status == Status::CPB_PROTOCOLS_STATUS_OK && copies == 1,
            )?;
            stand.finish()?;
        }
    }
    Ok(())
}

/// One of the two devices is suspended: it can neither ask nor answer, until the suspension ends.
///
/// Requirement: L-043
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_suspended_device_neither_asks_nor_answers() -> Result<(), Failure> {
    let test = test_name!("a_suspended_device_neither_asks_nor_answers");
    let cases =
        [(ASKER, Status::CPB_PROTOCOLS_STATUS_SUSPENDED), (ANSWERER, Status::CPB_PROTOCOLS_STATUS_PEER_SUSPENDED)];
    for (suspended, expected) in cases {
        let mut stand = Stand::both(test, SEED)?;
        stand.suspend(suspended, true)?;
        for mode in MODES {
            let (status, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(mode, b"on"))?;
            stand.check(
                &["L-043", "P-009"],
                "B, 3.5",
                &format!("with member {suspended} suspended a request ({}) is refused: {expected:?}", called(mode)),
                &format!("{status:?}"),
                status == expected,
            )?;
        }
        stand.suspend(suspended, false)?;
        for mode in MODES {
            let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
            stand.settle()?;
            let executed = stand.serve(ANSWERER)?.len();
            let ended = stand.outcome(ASKER, exchange)?;
            is_answered(&stand, &["L-043"], "after the suspension", (executed, ended.as_ref()), 1)?;
        }
        stand.finish()?;
    }
    Ok(())
}

/// A device begins a new session and has no group state certificate in it yet, while itself or the other device was
/// suspended before, or neither: it asks nothing, and the reason it gives is one that holds. A suspension of an earlier
/// session is no reason once the certificate of the present one has come without it.
///
/// Requirement: L-043
/// Requirement: P-009
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_without_the_certificate_of_its_session_does_not_ask() -> Result<(), Failure> {
    let test = test_name!("a_device_without_the_certificate_of_its_session_does_not_ask");
    let not_ready = Status::CPB_PROTOCOLS_STATUS_NOT_READY;
    let cases = [
        (None, vec![not_ready]),
        (Some(ASKER), vec![not_ready, Status::CPB_PROTOCOLS_STATUS_SUSPENDED]),
        (Some(ANSWERER), vec![not_ready, Status::CPB_PROTOCOLS_STATUS_PEER_SUSPENDED]),
    ];
    for (suspended, reasons) in cases {
        let mut stand = Stand::both(test, SEED)?;
        if let Some(party) = suspended {
            stand.suspend(party, true)?;
        }
        let host = Participant::Device(stand.group.host.device);
        stand.world.isolated.push(host);
        stand.new_session(ASKER)?;
        let asker = Participant::Device(stand.position(ASKER)?);
        for mode in MODES {
            let mark = stand.world.mark();
            let (status, _) = stand.request(ASKER, ANSWERER, LAMP, 1, &lamp_body(mode, b"on"))?;
            let sent = stand.world.sent_since(asker, mark).len();
            stand.check(
                &["L-043", "P-009"],
                "B, 3.5",
                &format!(
                    "the host does not answer the new session of the asker, and before it suspended {suspended:?}: a \
                     request ({}) is not sent, for one of {reasons:?}",
                    called(mode)
                ),
                &format!("{status:?}, {sent} messages sent"),
                reasons.contains(&status) && sent == 0,
            )?;
        }
        if let Some(party) = suspended {
            stand.suspend(party, false)?;
        }
        stand.world.isolated.clear();
        stand.new_session(ASKER)?;
        for mode in MODES {
            let exchange = stand.sends_lamp(1, &lamp_body(mode, b"on"))?;
            stand.settle()?;
            let executed = stand.serve(ANSWERER)?.len();
            let ended = stand.outcome(ASKER, exchange)?;
            is_answered(&stand, &["L-043"], "with the certificate of the session", (executed, ended.as_ref()), 1)?;
        }
        stand.finish()?;
    }
    Ok(())
}
