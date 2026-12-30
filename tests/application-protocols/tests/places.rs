// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the library holds while messages and transfers go on: messages longer than the packet numbers that the core
//! remembers, responses that wait for the core, and transfers that the application does not want
//! (application-protocols.md 3.2, 3.6, 3.7, 6.1, 7.3).

use cpb_application_protocols_sys::{cpb_protocols_status, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{MAX_PAYLOAD_LENGTH, Message, Request, TransferName, code, packets};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Definition, Detail, Setup};
use cpb_application_protocols_tests::scenes::{
    ANSWERER, ASKER, MODES, answer_to, lamp_body, silent_or, told, told_outcome,
};
use cpb_application_protocols_tests::stand::{FILES, LAMP, LONGEST_RESPONSE, OK, Stand, everything, lamp};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_simulator::{Envelope, Participant};
use cpb_sys::cpb_event_kind;

/// The seed of every run in this file.
const SEED: u64 = 0x504C_4143_4553;
/// The packet numbers of a transfer that the core of the answerer remembers.
const WINDOW: u32 = 4;
/// The data packets of a request that is longer than that.
const LONG_REQUEST: u32 = WINDOW + 2;
/// The bytes of a body that take as many data packets: the header is in the first, the last is not full.
const LONG_BODY: usize = 5 * MAX_PAYLOAD_LENGTH;
/// Requests cut short, more than the messages that the library puts together at once.
const CUT_SHORT: u32 = 10;
/// The transfers that the core of the answerer holds in the test of transfers that are not wanted.
const FEW_TRANSFERS: u32 = 3;
/// The transfers that the core of the asker holds there: it ends none of them.
const MANY_TRANSFERS: u32 = 32;
/// The data packets that the core of the answerer holds in the test of responses that wait.
const FEW_QUEUED: u32 = 2;
/// The responses that the library holds there.
const FEW_RESPONSES: u32 = 2;

/// A device whose core remembers `WINDOW` packet numbers of a transfer, and which takes longer requests.
fn with_a_narrow_window() -> Setup {
    let mut setup = everything();
    setup.receive_window = WINDOW;
    setup.limits.longest_message_taken = LONG_REQUEST;
    for definition in &mut setup.definitions {
        if definition.number == LAMP {
            *definition = Definition { longest_request: LONG_REQUEST, ..lamp() };
        }
    }
    setup
}

/// The packets of a request of `LONG_REQUEST` data packets, not delivered: the setup packet, then the data packets.
fn long_request(stand: &mut Stand, mode: u8, number: u32) -> Result<(Request, Vec<Envelope>), Failure> {
    let rest: Vec<u8> = (0..=u8::MAX).cycle().take(LONG_BODY).collect();
    let request = stand.lamp_request(mode, number, &rest)?;
    let sent = send_request(stand, &request)?;
    Ok((request, sent))
}

/// Another transfer with the bytes of a request, not delivered.
fn send_request(stand: &mut Stand, request: &Request) -> Result<Vec<Envelope>, Failure> {
    let bytes = Message::Request(request.clone()).write();
    let payloads = packets(&bytes);
    let transfer = stand.plain_open(ASKER, ANSWERER, LAMP, LONG_REQUEST)?;
    let mut sent = stand.take_from(ASKER)?;
    for (number, payload) in (1..).zip(&payloads) {
        stand.plain_packet((ASKER, ANSWERER), transfer, number, number == LONG_REQUEST, payload)?;
        sent.extend(stand.take_from(ASKER)?);
    }
    let expected = usize::try_from(LONG_REQUEST).ok().and_then(|data| data.checked_add(1));
    if Some(sent.len()) != expected {
        return Err(Failure::from(format!("a request of {LONG_REQUEST} data packets took {} packets", sent.len())));
    }
    Ok(sent)
}

/// The packets of `sent` at `places`; the setup packet is at 0, and data packet n at n.
fn at_places(sent: &[Envelope], places: &[usize]) -> Result<Vec<Envelope>, Failure> {
    places.iter().map(|place| sent.get(*place).cloned().ok_or_else(|| Failure::from("no such packet"))).collect()
}

/// The bodies of the requests that the answerer was given, which it then answers.
fn bodies_served(stand: &mut Stand) -> Result<Vec<Vec<u8>>, Failure> {
    let given = stand.serve(ANSWERER)?;
    Ok(given
        .into_iter()
        .filter_map(|event| if let Detail::Request { body, .. } = event.detail { Some(body) } else { None })
        .collect())
}

/// A request longer than the packet numbers that the core remembers is given once and whole, though packets come again
/// and the first one comes last of those that still can.
///
/// Requirement: L-031
/// Requirement: L-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_longer_than_the_window_is_put_together() -> Result<(), Failure> {
    /// Each packet comes again while its number is remembered, and packet 1 after the others of the first window.
    const ORDER: [usize; 16] = [0, 2, 2, 3, 2, 4, 3, 1, 1, 4, 5, 2, 5, 6, 6, 3];
    let test = test_name!("a_request_longer_than_the_window_is_put_together");
    let mut stand = Stand::plain_asker(test, SEED, with_a_narrow_window())?;
    for (number, mode) in (1..).zip(MODES) {
        let (request, sent) = long_request(&mut stand, mode, number)?;
        stand.deliver_in_order(ANSWERER, &at_places(&sent, &ORDER)?)?;
        stand.settle()?;
        let bodies = bodies_served(&mut stand)?;
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &["L-031", "L-034"],
            "3.2, B",
            &format!(
                "a request of {LONG_REQUEST} data packets reaches a core that remembers {WINDOW} packet numbers in the \
                 order {ORDER:?}: it is given once, with its body, and answered"
            ),
            &format!("bodies of {:?} bytes, {}", bodies.iter().map(Vec::len).collect::<Vec<_>>(), told(&answers)),
            bodies.as_slice() == [request.body.clone()]
                && answers == [Message::response(request.exchange, &answer_to(&request.body))],
        )?;
    }
    stand.finish()
}

/// A request whose first packet comes only when the core remembers its number no more is not executed, however often
/// that happens; another copy is.
///
/// Requirement: L-029
/// Requirement: P-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_request_with_a_packet_beyond_the_window_is_not_executed() -> Result<(), Failure> {
    /// The fifth data packet moves the window past the first one.
    const ORDER: [usize; 7] = [0, 2, 3, 4, 5, 1, 6];
    let test = test_name!("a_request_with_a_packet_beyond_the_window_is_not_executed");
    let mut stand = Stand::plain_asker(test, SEED, with_a_narrow_window())?;
    let mut last = None;
    for number in 1..=CUT_SHORT {
        let (request, sent) = long_request(&mut stand, AT_MOST_ONCE, number)?;
        stand.deliver_in_order(ANSWERER, &at_places(&sent, &ORDER)?)?;
        stand.settle()?;
        let executed = bodies_served(&mut stand)?.len();
        let answers = stand.plain_messages(ASKER)?;
        stand.check(
            &["L-029"],
            "3.2, B",
            &format!("request {number} came in the order {ORDER:?}, its first packet too late: it is not executed"),
            &format!("executed {executed} times, {}", told(&answers)),
            executed == 0 && answers.is_empty(),
        )?;
        last = Some(request);
    }
    let request = last.ok_or("no request was sent")?;
    let sent = send_request(&mut stand, &request)?;
    stand.deliver_in_order(ANSWERER, &sent)?;
    stand.settle()?;
    let bodies = bodies_served(&mut stand)?;
    let answers = stand.plain_messages(ASKER)?;
    stand.check(
        &["L-029", "P-047"],
        "3.2, 7.3, B",
        "another copy of the last request, which comes whole, is executed: those cut short hold no place",
        &format!("executed {} times, {}", bodies.len(), told(&answers)),
        bodies.as_slice() == [request.body.clone()] && answers.len() == 1,
    )?;
    stand.finish()
}

/// The application of the answerer goes on with what waits each time its core has given everything to send.
fn advance_until_sent(stand: &mut Stand) -> Result<Vec<cpb_protocols_status>, Failure> {
    let packets = FEW_RESPONSES.saturating_mul(LONGEST_RESPONSE.saturating_add(1));
    let mut statuses = Vec::new();
    for _ in 0..packets {
        stand.settle()?;
        statuses.push(stand.advance(ANSWERER)?);
    }
    stand.settle()?;
    Ok(statuses)
}

/// Whether the application of the answerer leaves the packets that its core has to send where they are.
fn leaves_transmits(stand: &mut Stand, is_left: bool) -> Result<(), Failure> {
    let position = stand.position(ANSWERER)?;
    stand.world.devices.get_mut(position).ok_or("no such device")?.leaves_transmits = is_left;
    Ok(())
}

/// The response of the tests to a request, which takes `LONGEST_RESPONSE` data packets.
fn long_response(body: &[u8]) -> Vec<u8> {
    const LENGTH: usize = 3 * MAX_PAYLOAD_LENGTH;
    body.iter().copied().cycle().take(LENGTH).collect()
}

/// The core gives what it holds and the library the rest of the responses to `requests`, which wait: each arrives once
/// and whole. Nothing else comes but an error that the library is busy.
fn responses_arrive(stand: &mut Stand, requests: &[Request], meanwhile: &str) -> Result<(), Failure> {
    let given = stand.requests(ANSWERER)?.len();
    leaves_transmits(stand, false)?;
    let statuses = advance_until_sent(stand)?;
    stand.check(
        &[],
        "3.6",
        "cpb_protocols_advance goes on with what waits for the core",
        &format!("{statuses:?}"),
        statuses.iter().all(|status| *status == OK),
    )?;
    let answers = stand.plain_messages(ASKER)?;
    let responses: Vec<Message> =
        requests.iter().map(|request| Message::response(request.exchange, &long_response(&request.body))).collect();
    let others: Vec<Message> = answers.iter().filter(|answer| !responses.contains(answer)).cloned().collect();
    let each_once = responses.iter().all(|response| answers.iter().filter(|answer| *answer == response).count() == 1);
    stand.check(
        &["L-008", "L-012"],
        "3.6, 3.7",
        &format!(
            "{FEW_RESPONSES} responses wait for a core that holds {FEW_QUEUED} data packets, and the library has as many \
             places; {meanwhile}: each response arrives once and whole, and nothing is executed meanwhile"
        ),
        &format!("given {given} requests, {}", told(&answers)),
        given == 0 && each_once && silent_or(&others, &[code::BUSY]),
    )
}

/// Responses that wait for room in the core keep their places until they are sent whole, the first time and when a copy
/// asks for them again: a request that comes meanwhile does not take one, and a copy brings nothing more.
///
/// Requirement: L-008
/// Requirement: L-012
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_response_that_waits_for_the_core_is_sent_whole() -> Result<(), Failure> {
    let test = test_name!("a_response_that_waits_for_the_core_is_sent_whole");
    let mut setup = everything();
    setup.max_queued_packets = FEW_QUEUED;
    setup.limits.max_outgoing_messages = FEW_RESPONSES;
    for mode in MODES {
        let mut stand = Stand::plain_asker(test, SEED, setup.clone())?;
        let mut requests = Vec::new();
        for number in 1..=FEW_RESPONSES.saturating_add(2) {
            let body = lamp_body(mode, &number.to_be_bytes());
            requests.push(stand.plain_request(ASKER, ANSWERER, number, LONGEST_RESPONSE, &body)?);
        }
        let later = requests.split_off(usize::try_from(FEW_RESPONSES).unwrap_or(usize::MAX));
        let [late, latest] = later.as_slice() else { return Err(Failure::from("not two later requests")) };
        for request in &requests {
            stand.asks(LAMP, request)?;
        }
        let given = stand.requests(ANSWERER)?;
        leaves_transmits(&mut stand, true)?;
        for event in &given {
            let Detail::Request { request, body, .. } = &event.detail else { continue };
            let (status, taken) = stand.respond(ANSWERER, *request, &long_response(body))?;
            stand.check(
                &[],
                "3.6",
                "a long response is taken",
                &format!("{status:?}, {taken}"),
                status == OK && taken,
            )?;
        }
        stand.plain_message(ASKER, ANSWERER, LAMP, &Message::Request(late.clone()))?;
        responses_arrive(&mut stand, &requests, "another request comes")?;
        if mode != AT_MOST_ONCE {
            stand.finish()?;
            continue;
        }
        leaves_transmits(&mut stand, true)?;
        for request in requests.iter().chain([latest]).chain(&requests) {
            stand.plain_message(ASKER, ANSWERER, LAMP, &Message::Request(request.clone()))?;
        }
        responses_arrive(&mut stand, &requests, "copies asked for them, then another request and more copies come")?;
        stand.finish()?;
    }
    Ok(())
}

/// The receipt of a file that the answerer reads itself.
fn receipt_of(stand: &mut Stand, name: TransferName) -> Result<(Option<cpb_transfer_receipt>, String), Failure> {
    let (status, exchange) = stand.ask_receipt(ASKER, ANSWERER, name)?;
    stand.sent("cpb_protocols_request_receipt", status)?;
    stand.settle()?;
    let ended = stand.outcome(ASKER, exchange)?;
    Ok((ended.as_ref().map(|ended| ended.receipt), told_outcome(ended.as_ref())))
}

/// How many data packets of a file the core of the answerer accepts when the asker sends packet `number`.
fn accepted(stand: &mut Stand, name: TransferName, number: u32) -> Result<usize, Failure> {
    let mark = stand.world.mark();
    stand.plain_packet((ASKER, ANSWERER), name.transfer_number, number, false, b"part")?;
    stand.settle()?;
    let receiver = Participant::Device(stand.position(ANSWERER)?);
    let kind = cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED;
    Ok(stand.world.events_since(receiver, mark).iter().filter(|event| event.kind == kind).count())
}

/// Transfers that the application does not want, given up in every order: those it still wants go on until they are
/// given up too, whichever came first, and then every place of the core is free.
///
/// Requirement: L-028
/// Requirement: P-047
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn transfers_are_given_up_in_any_order() -> Result<(), Failure> {
    const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let test = test_name!("transfers_are_given_up_in_any_order");
    let (mut asker, mut answerer) = (everything(), everything());
    asker.max_open_transfers = MANY_TRANSFERS;
    // One place more than the files: a question about a file needs it.
    answerer.max_open_transfers = FEW_TRANSFERS.saturating_add(2);
    let mut stand = Stand::new(test, SEED, vec![Some(asker), Some(answerer)])?;
    for order in ORDERS {
        let mut files = Vec::new();
        for _ in 0..FEW_TRANSFERS {
            let (status, name) = stand.open_transfer(ASKER, ANSWERER, LONGEST_RESPONSE, FILES)?;
            stand.sent("cpb_protocols_open_transfer", status)?;
            files.push(name);
        }
        let mut packet = 1;
        for file in &files {
            let taken = accepted(&mut stand, *file, packet)?;
            stand.check(
                &["P-047"],
                "7.3",
                &format!("before giving up in the order {order:?}, a place is free for every file"),
                &format!("{file:?}: {taken} packets accepted"),
                taken == 1,
            )?;
        }
        let mut given_up = Vec::new();
        for index in order {
            let file = *files.get(index).ok_or("no such file")?;
            let status = stand.discard_transfer(ANSWERER, ASKER, file.transfer_number)?;
            stand.settle()?;
            stand.check(
                &[],
                "6.1",
                "a transfer that the application does not want is given up",
                &format!("{status:?}"),
                status == OK,
            )?;
            given_up.push(index);
            packet += 1;
            for (index, file) in files.iter().enumerate() {
                let is_given_up = given_up.contains(&index);
                let (receipt, told) = receipt_of(&mut stand, *file)?;
                let expected = if is_given_up {
                    cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_UNKNOWN
                } else {
                    cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_INCOMPLETE
                };
                let taken = if is_given_up { None } else { Some(accepted(&mut stand, *file, packet)?) };
                stand.check(
                    &["L-028", "P-047"],
                    "6.1, 7.3",
                    &format!(
                        "of files given up in the order {order:?}, after {given_up:?}, the receipt of file {index} is \
                         {expected:?}, and one still wanted goes on"
                    ),
                    &format!("{told}, packets accepted {taken:?}"),
                    receipt == Some(expected) && taken.is_none_or(|taken| taken == 1),
                )?;
            }
        }
    }
    stand.finish()
}
