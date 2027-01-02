// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The scenes most tests share: a device of another maker that asks the library, or that the library
//! asks, and two devices of the library that ask each other.

use std::fmt::Write as _;

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_protocols_status};
use cpb_conformance::Failure;
use cpb_conformance::fuzz::mutate;
use cpb_simulator::{Envelope, Random};

use crate::messages::{EXCHANGE_HEADER_LENGTH, ExchangeId, MAX_PAYLOAD_LENGTH, Message, Request, hex, packets};
use crate::protocols::{AT_MOST_ONCE, Detail, Ended, IDEMPOTENT, ProtocolsEvent, Setup};
use crate::stand::{LAMP, OK, Stand, everything};

/// The member that asks.
pub const ASKER: usize = 0;
/// The member that answers.
pub const ANSWERER: usize = 1;
/// A third member.
pub const THIRD: usize = 2;
/// The statuses of a message between two devices of which neither may send to the other. The core can then
/// hold no session of the receiver, and does not tell it from a device whose session has not come yet
/// (`CPB_STATUS_NO_PEER_SESSION`).
pub const NO_DIRECTION_PERMITTED: [cpb_protocols_status; 2] = [
    cpb_protocols_status::CPB_PROTOCOLS_STATUS_NOT_PERMITTED,
    cpb_protocols_status::CPB_PROTOCOLS_STATUS_NO_PEER_SESSION,
];
/// The two modes, as the first byte of a request of the test protocol names them.
pub const MODES: [u8; 2] = [IDEMPOTENT, AT_MOST_ONCE];

/// The name of a test of the calling file, as `tests/application-protocols.toml` writes it.
#[macro_export]
macro_rules! test_name {
    ($function:literal) => {
        concat!("tests/", file!(), "::", $function)
    };
}

/// The body of a request of the test protocol in `mode`.
#[must_use]
pub fn lamp_body(mode: u8, rest: &[u8]) -> Vec<u8> {
    [&[mode], rest].concat()
}

/// The body with which the application of the tests answers a request: its bytes from the last to the
/// first, as many as fit in one data packet.
#[must_use]
pub fn answer_to(body: &[u8]) -> Vec<u8> {
    body.iter().rev().take(MAX_PAYLOAD_LENGTH.saturating_sub(EXCHANGE_HEADER_LENGTH)).copied().collect()
}

/// Messages for a result line.
#[must_use]
pub fn told(messages: &[Message]) -> String {
    if messages.is_empty() {
        return "nothing".to_owned();
    }
    messages.iter().fold(String::new(), |mut text, message| {
        let _ = match message {
            Message::Request(request) => write!(text, "request {} {}; ", request.exchange, hex(&request.body)),
            Message::Response { exchange, body } => write!(text, "response {exchange} {}; ", hex(body)),
            Message::Error { exchange, code, diagnostic } => {
                write!(text, "error {exchange} {code:#06x} {:?}; ", String::from_utf8_lossy(diagnostic))
            }
            Message::Notification { exchange, body } => write!(text, "notification {exchange} {}; ", hex(body)),
        };
        text
    })
}

/// An outcome for a result line.
#[must_use]
pub fn told_outcome(ended: Option<&Ended>) -> String {
    ended.map_or_else(|| "no outcome".to_owned(), |ended| format!("{ended:?}"))
}

/// Whether the exchange ended with `outcome`.
#[must_use]
pub fn ended_with(ended: Option<&Ended>, outcome: cpb_exchange_outcome) -> bool {
    ended.is_some_and(|ended| ended.outcome == outcome)
}

impl Stand {
    /// A member of another maker that asks and a member that answers with the library.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn plain_asker(test: &str, seed: u64, setup: Setup) -> Result<Self, Failure> {
        Self::new(test, seed, vec![None, Some(setup)])
    }

    /// A member that asks with the library and a member of another maker that answers.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn plain_answerer(test: &str, seed: u64, setup: Setup) -> Result<Self, Failure> {
        Self::new(test, seed, vec![Some(setup), None])
    }

    /// Two members with the library that take part in everything.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn both(test: &str, seed: u64) -> Result<Self, Failure> {
        Self::new(test, seed, vec![Some(everything()), Some(everything())])
    }

    /// Brings a member to the session with `boot_count`.
    ///
    /// # Errors
    ///
    /// It is in a later one, or a step did not give what the texts say.
    pub fn reach_boot_count(&mut self, party: usize, boot_count: u32) -> Result<(), Failure> {
        while self.state(party)?.boot_count < boot_count {
            self.new_session(party)?;
        }
        let reached = self.state(party)?.boot_count;
        self.check(
            &[],
            "A",
            "the device is in the session of the examples",
            &reached.to_string(),
            reached == boot_count,
        )
    }

    /// The asker of another maker sends a request; gives the messages it takes until the network is quiet.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn asks(&mut self, protocol: u16, request: &Request) -> Result<Vec<Message>, Failure> {
        self.plain_message(ASKER, ANSWERER, protocol, &Message::Request(request.clone()))?;
        self.plain_messages(ASKER)
    }

    /// A request of the test protocol from the asker of another maker.
    ///
    /// # Errors
    ///
    /// A core has no power.
    pub fn lamp_request(&mut self, mode: u8, exchange_number: u32, rest: &[u8]) -> Result<Request, Failure> {
        self.plain_request(ASKER, ANSWERER, exchange_number, 1, &lamp_body(mode, rest))
    }

    /// The application of a member answers every request it was given with `answer_to`; gives the requests.
    ///
    /// # Errors
    ///
    /// The library did not take an answer.
    pub fn serve(&mut self, party: usize) -> Result<Vec<ProtocolsEvent>, Failure> {
        let requests = self.requests(party)?;
        for event in &requests {
            self.answer(party, event)?;
        }
        self.settle()?;
        Ok(requests)
    }

    /// The application of a member answers one request with `answer_to`; the response stays in flight.
    ///
    /// # Errors
    ///
    /// The library did not take the answer.
    pub fn answer(&mut self, party: usize, event: &ProtocolsEvent) -> Result<(), Failure> {
        let Detail::Request { request, body, .. } = &event.detail else {
            return Err(Failure::from("only a request is answered"));
        };
        let (status, taken) = self.respond(party, *request, &answer_to(body))?;
        self.check(
            &[],
            "3.6",
            "a request the application executes is answered with a response that fits",
            &format!("{status:?}, taken: {taken}"),
            status == OK && taken,
        )
    }

    /// The asker of another maker sends a request, the application executes it if it is given it, and the asker
    /// takes the answers: how often it was executed, and the answers.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn asks_and_is_served(&mut self, protocol: u16, request: &Request) -> Result<(usize, Vec<Message>), Failure> {
        let mut answers = self.asks(protocol, request)?;
        let executed = self.serve(ANSWERER)?.len();
        answers.extend(self.plain_messages(ASKER)?);
        Ok((executed, answers))
    }

    /// The asker sends a request of the test protocol with the library, which has to take it; the packets stay
    /// in flight.
    ///
    /// # Errors
    ///
    /// The library did not take the request.
    pub fn sends_lamp(&mut self, max_response_length: u32, body: &[u8]) -> Result<ExchangeId, Failure> {
        let (status, exchange) = self.request(ASKER, ANSWERER, LAMP, max_response_length, body)?;
        self.sent("cpb_protocols_send_request", status)?;
        Ok(exchange)
    }

    /// Checks that a call that sends was taken: everything Section 3.5 asks for holds.
    ///
    /// # Errors
    ///
    /// The library refused.
    pub fn sent(&self, function: &str, status: cpb_protocols_status) -> Result<(), Failure> {
        self.check(
            &[],
            "3.5",
            &format!("{function} sends the message: transfers are permitted and no device is suspended"),
            &format!("{status:?}"),
            status == OK,
        )
    }

    /// The asker repeats a request with the library, which has to take it; the packets stay in flight.
    ///
    /// # Errors
    ///
    /// The library refused.
    pub fn sends_again(&mut self, exchange: ExchangeId) -> Result<u32, Failure> {
        let (status, copies) = self.repeat(ASKER, exchange)?;
        self.sent("cpb_protocols_repeat_request", status)?;
        Ok(copies)
    }

    /// The answerer of another maker sends an answer, in as many data packets as it needs.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn answers_plainly(&mut self, protocol: u16, message: &Message) -> Result<(), Failure> {
        self.plain_message(ANSWERER, ASKER, protocol, message).map(|_| ())
    }

    /// The asker with the library asks one of another maker, who answers with `message` of the exchange:
    /// the outcome.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn is_answered_with(
        &mut self,
        max_response_length: u32,
        answer: impl FnOnce(ExchangeId) -> Message,
    ) -> Result<Option<Ended>, Failure> {
        let exchange = self.sends_lamp(max_response_length, &lamp_body(IDEMPOTENT, b"ask"))?;
        self.settle()?;
        self.plain_messages(ANSWERER)?;
        self.answers_plainly(LAMP, &answer(exchange))?;
        self.outcome(ASKER, exchange)
    }

    /// Everything a member has in flight, as the packets of its transfers: the setup packet of each first.
    ///
    /// # Errors
    ///
    /// The network did not hold as many packets as the message has.
    pub fn packets_of(&mut self, party: usize, message: &[u8]) -> Result<Vec<Envelope>, Failure> {
        let taken = self.take_from(party)?;
        let expected = packets(message).len().saturating_add(1);
        self.check(
            &["P-003"],
            "3.2",
            "a message takes a setup packet and as many data packets as it fills",
            &format!("{} packets for a message of {} bytes", taken.len(), message.len()),
            taken.len() == expected,
        )?;
        Ok(taken)
    }
}

/// The code of an error, where the one answer is an error.
#[must_use]
pub fn code_of(answers: &[Message]) -> Option<u16> {
    match answers {
        [Message::Error { code, .. }] => Some(*code),
        _ => None,
    }
}

/// Whether the answers to a copy that must not be executed are among those Section 3.6 allows: none,
/// since a responder may discard any request, or an error with one of `codes`.
#[must_use]
pub fn silent_or(answers: &[Message], codes: &[u16]) -> bool {
    answers.is_empty() || code_of(answers).is_some_and(|code| codes.contains(&code))
}

/// One of `items` for a fuzzer.
#[must_use]
pub fn one_of<'a, Item>(random: &mut Random, items: &'a [Item]) -> Option<&'a Item> {
    let position = random.below(u64::try_from(items.len()).unwrap_or(1));
    items.get(usize::try_from(position).unwrap_or_default())
}

/// A changed copy of one of `seeds` for a fuzzer, short enough for one data packet.
#[must_use]
pub fn changed(random: &mut Random, seeds: &[Vec<u8>]) -> Vec<u8> {
    let seed = one_of(random, seeds).cloned().unwrap_or_default();
    let mut bytes = if random.chance(1, 8) { seed } else { mutate(random, &seed, seeds).0 };
    bytes.truncate(MAX_PAYLOAD_LENGTH);
    bytes
}
