// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The recipient of an object (`object-transfer.md` 5): reads it from its beginning, range by range, and
//! checks its length and its hash.

use cpb::device::log::KeyReference;

use crate::ApplicationProtocols;
use crate::application_data::MAX_APPLICATION_DATA_LENGTH;
use crate::event::Outcome;
use crate::logical_device::LogicalDevice;
use crate::message::{ErrorCode, ExchangeId};
use crate::object_hash::{ObjectHash, ObjectHasher};
use crate::object_transfer::ReadResponse;
use crate::refusal::Refusal;

/// The range that was asked for last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenRange {
    exchange: ExchangeId,
    length: u32,
}

/// What came of a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the bytes of a range are lost if nothing stores them"]
pub enum ReadingStep<'a> {
    /// The exchange is not that of the range asked for last, and nothing changed.
    OfAnotherExchange,
    /// Further bytes of the content, for the application to store. They are not the object yet: until
    /// [`Self::Whole`] nobody has checked them, and the application uses them for nothing else. It asks for
    /// the next range once they are stored.
    Part {
        /// Where they begin.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
    },
    /// The last bytes; the length and the hash of the whole are right. With these bytes stored, the
    /// application has the object.
    Whole {
        /// Where they begin.
        offset: u64,
        /// The bytes; empty if all had come before.
        data: &'a [u8],
    },
    /// The content is not the object: two lengths of it differ, or its hash is another. The application
    /// discards all it has stored of it. The reading has ended and does not begin again by itself: the
    /// application decides whether to begin another one, and with which source.
    Mismatch,
    /// The object is longer than the greatest length this device takes. The reading has ended.
    TooLong {
        /// Its length, as the source states it, or the number of stored bytes that were given while the length
        /// is not known.
        object_length: u64,
    },
    /// The source answered with an error. The application can ask again, after a longer time each time
    /// for [`ErrorCode::BUSY`], or ask another source.
    Refused(ErrorCode),
    /// The answer does not follow the specification. The application can ask again.
    NotUnderstood,
}

/// One object that this device reads, in order and one range at a time. It keeps no content, only the
/// state of the hash, so its size does not depend on the object.
///
/// It sets no time and repeats nothing: the application asks for each range with [`Self::ask`],
/// passes the outcome of the exchange to [`Self::take`], and repeats the request or stops waiting as for
/// any exchange. A new session or group state ends neither the object nor this value: the application asks
/// again, in the same way or another source.
#[derive(Clone, Debug)]
pub struct ObjectReading {
    object: ObjectHash,
    greatest_length: u64,
    /// The length that the offer or a response stated.
    object_length: Option<u64>,
    /// Bytes taken, all from the beginning on.
    offset: u64,
    hasher: ObjectHasher,
    open: Option<OpenRange>,
    ended: bool,
    /// A length above the greatest is a mismatch (`object-transfer.md` 6.3).
    is_application_data: bool,
}

impl ObjectReading {
    /// Begins to read `object`, of which this device takes at most `greatest_length` bytes.
    /// `object_length` is the length from the offer, or the one kept before a restart; without one the first
    /// response states it. The application reserves memory for the object only once the length is known.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`] for an object longer than `greatest_length`;
    /// [`Refusal::InvalidArgument`] for an object hash that is not one of the cipher suite of the group;
    /// [`Refusal::NotReady`] without a group; [`Refusal::SuiteNotBuilt`].
    pub fn new<D: LogicalDevice>(
        device: &D,
        object: ObjectHash,
        greatest_length: u64,
        object_length: Option<u64>,
    ) -> Result<Self, Refusal> {
        let suite = device.group().cipher_suite.ok_or(Refusal::NotReady)?;
        if object.as_bytes().len() != suite.lengths().hash {
            return Err(Refusal::InvalidArgument);
        }
        if object_length.is_some_and(|length| length > greatest_length) {
            return Err(Refusal::TooLong);
        }
        Ok(Self {
            object,
            greatest_length,
            object_length,
            offset: 0,
            hasher: ObjectHasher::new(suite)?,
            open: None,
            ended: false,
            is_application_data: false,
        })
    }

    /// Begins to read the application data of the group state that the device holds
    /// (`object-transfer.md` 6.3); `None` if there are none. The application asks the host first, and after
    /// a mismatch another group member than the one whose data it was.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn of_application_data<D: LogicalDevice>(device: &D) -> Result<Option<Self>, Refusal> {
        let object = device.group().application_data_hash;
        if object.as_bytes().is_empty() {
            return Err(Refusal::NotReady);
        }
        if object.is_zero() {
            return Ok(None);
        }
        let mut reading = Self::new(device, object, MAX_APPLICATION_DATA_LENGTH, None)?;
        reading.is_application_data = true;
        Ok(Some(reading))
    }

    /// The object hash.
    #[must_use]
    pub const fn object(&self) -> &ObjectHash {
        &self.object
    }

    /// The length of the object, once it is known.
    #[must_use]
    pub const fn object_length(&self) -> Option<u64> {
        self.object_length
    }

    /// How many bytes have arrived, which the application can show to a person.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// The range of this exchange is the one that was asked for last and has no outcome yet.
    #[must_use]
    pub fn waits_for(&self, exchange: ExchangeId) -> bool {
        self.open.is_some_and(|open| open.exchange == exchange)
    }

    /// Takes the next bytes that the application stored before a restart, in order. With the last of them
    /// the whole is checked. More bytes than the length of the object are a [`ReadingStep::Mismatch`]; more than
    /// the greatest length, while the length is not known, are [`ReadingStep::TooLong`].
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadyDecided`] for a reading that has ended.
    pub fn take_stored<'a>(&mut self, data: &'a [u8]) -> Result<ReadingStep<'a>, Refusal> {
        if self.ended {
            return Err(Refusal::AlreadyDecided);
        }
        self.open = None;
        Ok(self.take_bytes(data))
    }

    /// Asks `source` for the next range, of `length` bytes or the rest of the object. The bytes of a
    /// range that fills its data packets are [`crate::object_range_length`]. It takes the place of a range
    /// asked for before, whose answer is then ignored.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadyDecided`] for a reading that has ended; [`Refusal::InvalidArgument`] for a length
    /// of 0, or of more data packets than the definition of the protocol says; why it was not sent.
    pub fn ask<D: LogicalDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        source: &KeyReference,
        length: u32,
    ) -> Result<ExchangeId, Refusal> {
        if self.ended {
            return Err(Refusal::AlreadyDecided);
        }
        let exchange = protocols.send_object_read(device, now, source, self.object, self.offset, length)?;
        self.open = Some(OpenRange { exchange, length });
        Ok(exchange)
    }

    /// Takes the outcome of an exchange from [`crate::ProtocolEvent::ExchangeEnded`].
    pub fn take<'a>(&mut self, exchange: ExchangeId, outcome: &Outcome<'a>) -> ReadingStep<'a> {
        let Some(open) = self.open.take_if(|open| open.exchange == exchange) else {
            return ReadingStep::OfAnotherExchange;
        };
        let body = match *outcome {
            Outcome::Response(body) => body,
            Outcome::Error { code, .. } => return ReadingStep::Refused(code),
            _ => return ReadingStep::NotUnderstood,
        };
        let Some(ReadResponse { object_length, data }) = ReadResponse::read(body, self.offset, open.length) else {
            return ReadingStep::NotUnderstood;
        };
        if self.object_length.is_some_and(|known| known != object_length) {
            self.ended = true;
            return ReadingStep::Mismatch;
        }
        if object_length > self.greatest_length {
            self.ended = true;
            return self.longer_than_taken(object_length);
        }
        self.object_length = Some(object_length);
        self.take_bytes(data)
    }

    /// The step for an object that is longer than the greatest length. Application data are never longer, so
    /// these are others.
    const fn longer_than_taken(&self, object_length: u64) -> ReadingStep<'static> {
        if self.is_application_data { ReadingStep::Mismatch } else { ReadingStep::TooLong { object_length } }
    }

    /// Takes the bytes at the offset, and checks the whole if they are the last.
    fn take_bytes<'a>(&mut self, data: &'a [u8]) -> ReadingStep<'a> {
        let offset = self.offset;
        let end = u64::try_from(data.len()).ok().and_then(|length| offset.checked_add(length));
        let Some(end) = end.filter(|end| *end <= self.object_length.unwrap_or(self.greatest_length)) else {
            self.ended = true;
            return if self.object_length.is_some() {
                ReadingStep::Mismatch
            } else {
                self.longer_than_taken(end.unwrap_or(u64::MAX))
            };
        };
        self.hasher.update(data);
        self.offset = end;
        if self.object_length != Some(end) {
            return ReadingStep::Part { offset, data };
        }
        self.ended = true;
        if self.hasher.finish() == self.object { ReadingStep::Whole { offset, data } } else { ReadingStep::Mismatch }
    }
}
