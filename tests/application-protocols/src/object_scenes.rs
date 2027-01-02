// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The scenes the tests of docs/spec/object-transfer.md share: the objects that an application holds and
//! gives, and a reading of one of them from a device with the library or of another maker.

use cpb_application_protocols_sys::{
    cpb_application_data_state, cpb_object_offer_answer, cpb_object_operation, cpb_object_reading_step_kind,
    cpb_request_mode,
};
use cpb_conformance::Failure;
use cpb_conformance::manage::Change;

use crate::messages::{ExchangeId, Message};
use crate::object_calls::{ObjectRequest, Reading, Step, object_hash};
use crate::objects::{ApplicationData, Asked, OBJECT_NOT_AVAILABLE, OBJECT_TRANSFER, SALT_LENGTH, ending, range_body};
use crate::protocols::{Detail, ObjectSetup, ProtocolsEvent, Setup};
use crate::scenes::{ANSWERER, ASKER};
use crate::stand::{LONGEST_RESPONSE, OK, Stand, everything};

/// What came of a range.
pub type StepKind = cpb_object_reading_step_kind;
/// The names of two applications, in the order of application data.
pub const LAMP_APPLICATION: &str = "com.example.lamp";
/// The second of them.
pub const CHAT_APPLICATION: &str = "org.example.chat";

/// A device that takes part in everything and in Object Transfer.
#[must_use]
pub fn with_objects() -> Setup {
    Setup { objects: Some(ObjectSetup { answers: true, longest_response: LONGEST_RESPONSE }), ..everything() }
}

/// A content of `length` bytes in which a part taken from another place differs.
#[must_use]
pub fn content_of(length: usize) -> Vec<u8> {
    /// A step and a shift with which no packet has the bytes of another.
    const STEP: usize = 31;
    const SHIFT: u32 = 8;
    (0..length).map(|place| place.wrapping_mul(STEP).wrapping_add(place >> SHIFT).to_le_bytes()[0]).collect()
}

/// A salt that differs for each number.
#[must_use]
pub fn salt_of(number: usize) -> Vec<u8> {
    let first = number.wrapping_add(1);
    (first..first.saturating_add(SALT_LENGTH)).map(|value| value.to_le_bytes()[0]).collect()
}

/// An object that an application holds.
#[derive(Clone, Debug)]
pub struct Held {
    /// Its object hash.
    pub object: Vec<u8>,
    /// What the application has under this hash.
    pub content: Vec<u8>,
    /// Whether it gives the object to other devices.
    pub given: bool,
}

/// The objects of one application.
#[derive(Clone, Debug, Default)]
pub struct Shelf(pub Vec<Held>);

impl Shelf {
    /// A shelf that holds these contents and gives each.
    ///
    /// # Errors
    ///
    /// The library did not compute a hash.
    pub fn of(contents: &[&[u8]]) -> Result<Self, Failure> {
        let held = contents
            .iter()
            .map(|content| Ok(Held { object: object_hash(content)?, content: content.to_vec(), given: true }));
        held.collect::<Result<Vec<_>, Failure>>().map(Self)
    }

    /// The content under this hash, if the application gives it.
    #[must_use]
    pub fn given(&self, object: &[u8]) -> Option<&[u8]> {
        self.0.iter().find(|held| held.given && held.object == object).map(|held| held.content.as_slice())
    }
}

/// The fields of a request that its operation names, and zero in the others, as the header says.
fn only_its_fields(request: &ObjectRequest) -> bool {
    type Operation = cpb_object_operation;
    let of_an_offer = request.object_length == 0 && request.name.is_empty() && request.media_type.is_empty();
    let of_a_read = request.offset == 0 && request.longest_data == 0;
    match request.operation {
        Operation::CPB_OBJECT_OPERATION_OFFER => of_a_read && request.result.0 == 0,
        Operation::CPB_OBJECT_OPERATION_READ => of_an_offer && request.result.0 == 0 && request.longest_data > 0,
        Operation::CPB_OBJECT_OPERATION_RESULT => of_an_offer && of_a_read && request.result.0 != 0,
        _ => false,
    }
}

/// Whether the library says of a request what the second reader reads in its body, a result that nobody assigned as
/// abandoned (object-transfer.md 3.3).
#[must_use]
pub fn says_what_is_asked(given: &ObjectRequest, asked: &Asked) -> bool {
    type Operation = cpb_object_operation;
    match asked {
        Asked::Offer { object, object_length, name, media_type } => {
            given.operation == Operation::CPB_OBJECT_OPERATION_OFFER
                && (&given.object, given.object_length) == (object, *object_length)
                && (&given.name, &given.media_type) == (name, media_type)
        }
        Asked::Read { object, offset, length } => {
            given.operation == Operation::CPB_OBJECT_OPERATION_READ
                && (&given.object, given.offset) == (object, *offset)
                && u32::try_from(given.longest_data).is_ok_and(|longest| longest <= *length)
        }
        Asked::Ended { object, result } => {
            let assigned = (ending::STORED..=ending::ABANDONED).contains(result);
            given.operation == Operation::CPB_OBJECT_OPERATION_RESULT
                && &given.object == object
                && given.result.0 == u32::from(if assigned { *result } else { ending::ABANDONED })
        }
    }
}

impl Stand {
    /// The name of a request of Object Transfer that a member was given, and what it asks.
    ///
    /// # Errors
    ///
    /// The event is no such request, or the library does not say what it asks.
    pub fn asked_object(&self, party: usize, event: &ProtocolsEvent) -> Result<(u64, ObjectRequest), Failure> {
        let Detail::Request { request, mode, .. } = &event.detail else {
            return Err(Failure::from("only a request asks for an object"));
        };
        let (status, asked) = self.object_request(party, *request)?;
        self.check_object(
            &[],
            "1.3, 3",
            "a request of Object Transfer is idempotent, and the library says what it asks",
            &format!("{status:?}, {mode:?}, protocol {:#06x}: {asked:?}", event.protocol),
            status == OK
                && event.protocol == OBJECT_TRANSFER
                && *mode == cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT
                && only_its_fields(&asked),
        )?;
        Ok((*request, asked))
    }

    /// The application of a member answers every request of Object Transfer it was given: an offer with
    /// `noted`, a read from `objects`, and takes each result. Gives the requests; the network settles.
    ///
    /// # Errors
    ///
    /// The library did not take an answer.
    pub fn serve_objects(&mut self, party: usize, objects: &Shelf) -> Result<Vec<ObjectRequest>, Failure> {
        let mut served = Vec::new();
        for event in self.requests(party)? {
            let (request, asked) = self.asked_object(party, &event)?;
            let status = match asked.operation {
                cpb_object_operation::CPB_OBJECT_OPERATION_OFFER => {
                    self.answer_offer(party, request, cpb_object_offer_answer::CPB_OBJECT_OFFER_NOTED)?
                }
                cpb_object_operation::CPB_OBJECT_OPERATION_READ => match objects.given(&asked.object) {
                    Some(content) => self.gives_range(party, request, &asked, content)?,
                    None => self.refuse(party, &event, OBJECT_NOT_AVAILABLE, Some("not on the shelf"))?,
                },
                _ => self.take_result(party, request)?.0,
            };
            self.check_object(&[], "3, 4", "the library takes the answer", &format!("{status:?}"), status == OK)?;
            served.push(asked);
        }
        self.settle()?;
        Ok(served)
    }

    /// Answers a read with everything that `content` has from its offset on.
    fn gives_range(
        &mut self,
        party: usize,
        request: u64,
        asked: &ObjectRequest,
        content: &[u8],
    ) -> Result<cpb_application_protocols_sys::cpb_protocols_status, Failure> {
        let offset = usize::try_from(asked.offset).unwrap_or(usize::MAX);
        let data = content.get(offset..).unwrap_or_default();
        let length = u64::try_from(content.len()).unwrap_or(u64::MAX);
        let (status, sent, taken) = self.send_range(party, request, length, data)?;
        let in_the_object = offset <= content.len();
        self.check_object(
            &[],
            "3.2, 4",
            "as many bytes are sent as there are and as the response carries, and an offset above the length is told",
            &format!("{status:?}, {sent} bytes, taken: {taken}"),
            taken == in_the_object && sent == if in_the_object { data.len().min(asked.longest_data) } else { 0 },
        )?;
        Ok(status)
    }

    /// The step that the outcome of `exchange` brings to a reading; none without an outcome.
    ///
    /// # Errors
    ///
    /// The library did not take the event.
    pub fn step_of(
        &mut self,
        party: usize,
        reading: &mut Reading,
        exchange: ExchangeId,
    ) -> Result<Option<Step>, Failure> {
        let ended = self.events(party)?.into_iter().find(|event| {
            event.protocol == OBJECT_TRANSFER && event.exchange == exchange && matches!(event.detail, Detail::Ended(_))
        });
        let Some(event) = ended else { return Ok(None) };
        let (status, step) = reading.take(&event)?;
        self.check_object(&[], "5", "a reading takes an outcome", &format!("{status:?}"), status == OK)?;
        Ok(Some(step))
    }

    /// Asks for the next range, which the library has to take.
    ///
    /// # Errors
    ///
    /// It refused.
    pub fn asks_range(
        &mut self,
        places: (usize, usize),
        reading: &mut Reading,
        length: u32,
    ) -> Result<ExchangeId, Failure> {
        let (status, exchange) = self.ask_range(places, reading, length)?;
        self.sent("cpb_object_reading_ask", status)?;
        Ok(exchange)
    }

    /// The asker with the library asks the answerer of another maker for a range, who answers with what
    /// `answer` makes of the request: the step.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn is_given_range(
        &mut self,
        reading: &mut Reading,
        length: u32,
        answer: impl FnOnce(ExchangeId, &Asked) -> Message,
    ) -> Result<Option<Step>, Failure> {
        let exchange = self.asks_range((ASKER, ANSWERER), reading, length)?;
        self.settle()?;
        let asked = self.one_object_request(ANSWERER)?;
        self.answers_plainly(OBJECT_TRANSFER, &answer(exchange, &asked))?;
        self.step_of(ASKER, reading, exchange)
    }

    /// The one request of Object Transfer that a device of another maker took.
    ///
    /// # Errors
    ///
    /// It took another message, or none.
    pub fn one_object_request(&mut self, party: usize) -> Result<Asked, Failure> {
        let taken = self.plain_messages(party)?;
        let [Message::Request(request)] = taken.as_slice() else {
            return Err(Failure::from(format!("one request expected, not {}", crate::scenes::told(&taken))));
        };
        let asked = Asked::read(&request.body, crate::object_calls::hash_length()?);
        asked.map_err(|code| Failure::from(format!("a request of the library gets the error {code:#06x}")))
    }

    /// A member with the library reads on from another one, whose application gives what is on `objects`, until
    /// the reading ends: every step.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn reads_to_the_end(
        &mut self,
        places: (usize, usize),
        reading: &mut Reading,
        length: u32,
        objects: &Shelf,
    ) -> Result<Vec<Step>, Failure> {
        let mut steps = Vec::new();
        loop {
            let exchange = self.asks_range(places, reading, length)?;
            self.settle()?;
            self.serve_objects(places.1, objects)?;
            let step = self.step_of(places.0, reading, exchange)?.ok_or("a read without an outcome")?;
            let goes_on = step.kind == StepKind::CPB_OBJECT_READING_PART;
            steps.push(step);
            if !goes_on {
                return Ok(steps);
            }
        }
    }

    /// The group owner approves the hash of `data`, or Nh zero bytes without data: the hash.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn approve_application_data(&mut self, data: Option<&[u8]>) -> Result<Vec<u8>, Failure> {
        let hash = match data {
            Some(data) => object_hash(data)?,
            None => vec![0; crate::object_calls::hash_length()?],
        };
        self.next_group_state(&[Change::ApplicationDataHash(&hash)])?;
        Ok(hash)
    }

    /// Checks the state of the application data of a member that holds `held`: the data it then gives.
    ///
    /// # Errors
    ///
    /// The state is another.
    pub fn application_data_is(
        &mut self,
        party: usize,
        held: Option<&[u8]>,
        rows: &[&str],
        expected: cpb_application_data_state,
    ) -> Result<Option<ApplicationData>, Failure> {
        let (state, data) = self.application_data_state(party, held)?;
        self.check_object(rows, "6.4", &format!("{expected:?}"), &format!("{state:?}"), state == expected)?;
        Ok(data)
    }
}

/// The response to a read by which a source of another maker gives `content` honestly: as many bytes as were
/// asked for and there are.
#[must_use]
pub fn honest_range(exchange: ExchangeId, asked: &Asked, content: &[u8]) -> Message {
    let Asked::Read { offset, length, .. } = asked else {
        return Message::error(exchange, crate::messages::code::NOT_SUPPORTED);
    };
    let start = usize::try_from(*offset).unwrap_or(usize::MAX);
    let data = content.get(start..).unwrap_or_default();
    let data = data.get(..usize::try_from(*length).unwrap_or(usize::MAX)).unwrap_or(data);
    Message::response(exchange, &range_body(u64::try_from(content.len()).unwrap_or(u64::MAX), data))
}

/// The bytes of the steps one after another.
#[must_use]
pub fn put_together(steps: &[Step]) -> Vec<u8> {
    steps.iter().flat_map(|step| step.data.iter().copied()).collect()
}

/// Whether the steps are further bytes one after another from `offset` on, and the last of them has the whole.
#[must_use]
pub fn ends_whole(steps: &[Step], offset: u64) -> bool {
    let Some((last, parts)) = steps.split_last() else { return false };
    let mut next = offset;
    last.kind == StepKind::CPB_OBJECT_READING_WHOLE
        && parts.iter().all(|step| step.kind == StepKind::CPB_OBJECT_READING_PART && !step.data.is_empty())
        && steps.iter().all(|step| {
            let follows = step.offset == next;
            next = next.saturating_add(u64::try_from(step.data.len()).unwrap_or(u64::MAX));
            follows
        })
}

/// Steps for a result line, without their bytes.
#[must_use]
pub fn told_steps(steps: &[Step]) -> String {
    let told = steps.iter().map(|step| {
        let Step { kind, offset, data, object_length, error_code } = step;
        format!("{kind:?} at {offset}, {} bytes, length {object_length}, code {error_code:#06x}", data.len())
    });
    told.collect::<Vec<_>>().join("; ")
}
