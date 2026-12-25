// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Lists (format 2.2, item 3): a length in bytes, then that many bytes of elements.

use core::marker::PhantomData;

use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
use super::numbers::{ONE_BYTE_LIST_CEILING, TWO_BYTE_LIST_CEILING};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Counter, CountingSink, Sink, put_u8, put_u16, put_u32};

/// The width of the length of a list, just wide enough for its ceiling (format 2.2, item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LengthWidth {
    /// `<..2^8-1>`: one byte.
    One,
    /// `<..2^16-1>`: two bytes.
    Two,
    /// `<..2^32-1>`: four bytes.
    Four,
}

impl LengthWidth {
    /// Reads the length of a list.
    pub(crate) fn read(self, reader: &mut Reader<'_>, place: Place) -> Result<usize, DecodeError> {
        let length = match self {
            Self::One => u32::from(reader.u8(place)?),
            Self::Two => u32::from(reader.u16(place)?),
            Self::Four => reader.u32(place)?,
        };
        usize::try_from(length).map_err(|_| DecodeError::malformed(place))
    }

    /// Writes the length of a list; a length above the ceiling has no encoding.
    pub(crate) fn write<S: Sink + ?Sized>(self, sink: &mut S, length: usize, place: Place) -> Result<(), EncodeError> {
        let too_long = EncodeError::new(EncodeProblem::TooLong, place);
        match self {
            Self::One if length <= ONE_BYTE_LIST_CEILING => {
                put_u8(sink, u8::try_from(length).map_err(|_| too_long)?, place)
            }
            Self::Two if length <= TWO_BYTE_LIST_CEILING => {
                put_u16(sink, u16::try_from(length).map_err(|_| too_long)?, place)
            }
            Self::Four => {
                let length = u32::try_from(length).map_err(|_| too_long)?;
                put_u32(sink, length, place)
            }
            Self::One | Self::Two => Err(too_long),
        }
    }
}

/// Reads a list of bytes (`opaque name<floor..ceiling>`) with at most `max_length` bytes.
pub(crate) fn read_opaque_list<'a>(
    reader: &mut Reader<'a>,
    width: LengthWidth,
    min_length: usize,
    max_length: usize,
    place: Place,
) -> Result<&'a [u8], DecodeError> {
    let length = width.read(reader, place)?;
    if length < min_length || length > max_length {
        return Err(DecodeError::malformed(place));
    }
    reader.bytes(length, place)
}

/// Writes a list of bytes, refusing one outside its floor and maximum.
pub(crate) fn write_opaque_list<S: Sink + ?Sized>(
    sink: &mut S,
    bytes: &[u8],
    width: LengthWidth,
    min_length: usize,
    max_length: usize,
    place: Place,
) -> Result<(), EncodeError> {
    if bytes.len() < min_length || bytes.len() > max_length {
        return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, place));
    }
    width.write(sink, bytes.len(), place)?;
    sink.put(bytes, place)
}

/// A value that stands as an element of a list or a field of a structure.
pub(crate) trait Element<'a>: Sized {
    /// Reads one value of the cipher suite `suite`.
    ///
    /// # Errors
    ///
    /// The value breaks a rule of the message format.
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError>;

    /// Writes the value in its one encoding.
    ///
    /// # Errors
    ///
    /// The value has no encoding, or the sink is full.
    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError>;
}

/// A list of elements, read and checked whole, whose elements are read again on demand. Every
/// element was read once when the list was read, so each later read gives the same value.
#[derive(Debug)]
pub(crate) struct List<'a, T> {
    bytes: &'a [u8],
    count: usize,
    suite: CipherSuite,
    element: PhantomData<T>,
}

impl<T> Clone for List<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for List<'_, T> {}

impl<T> PartialEq for List<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.suite == other.suite
    }
}

impl<T> Eq for List<'_, T> {}

impl<'a, T: Element<'a>> List<'a, T> {
    /// Reads a list with a length of `width` and at most `max_elements` elements.
    pub(crate) fn read(
        reader: &mut Reader<'a>,
        suite: CipherSuite,
        width: LengthWidth,
        max_elements: usize,
        place: Place,
    ) -> Result<Self, DecodeError> {
        let length = width.read(reader, place)?;
        let bytes = reader.bytes(length, place)?;
        Self::from_encoded(bytes, suite, max_elements, place)
    }

    /// Takes the encoded elements of a list, without its length, and checks that they are whole
    /// elements, at most `max_elements` of them.
    ///
    /// # Errors
    ///
    /// An element breaks a rule, the bytes end inside an element, or there are too many.
    pub(crate) fn from_encoded(
        bytes: &'a [u8],
        suite: CipherSuite,
        max_elements: usize,
        place: Place,
    ) -> Result<Self, DecodeError> {
        let mut elements = Reader::new(bytes);
        let mut count: usize = 0;
        while !elements.is_empty() {
            let before = elements.remaining();
            T::read(&mut elements, suite)?;
            // An element that reads no byte would be read again forever.
            if elements.remaining() >= before {
                return Err(DecodeError::malformed(place));
            }
            count = count.checked_add(1).ok_or(DecodeError::malformed(place))?;
            if count > max_elements {
                return Err(DecodeError::malformed(place));
            }
        }
        Ok(Self { bytes, count, suite, element: PhantomData })
    }

    /// A list without elements.
    #[must_use]
    pub(crate) const fn empty(suite: CipherSuite) -> Self {
        Self { bytes: &[], count: 0, suite, element: PhantomData }
    }

    /// The number of elements.
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.count
    }

    /// Whether the list has no element.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The encoded elements, without the length.
    #[must_use]
    pub(crate) const fn encoded(&self) -> &'a [u8] {
        self.bytes
    }

    /// The elements, in order.
    #[must_use]
    pub(crate) const fn iter(&self) -> ListIter<'a, T> {
        ListIter { reader: Reader::new(self.bytes), suite: self.suite, element: PhantomData }
    }

    /// Writes the list with its length; a list of more than `max_elements` elements has no
    /// encoding in its field.
    ///
    /// The elements were read in the suite of the list; written into a value of another `suite`
    /// they would be read in that suite, so the list has no encoding there.
    pub(crate) fn write<S: Sink + ?Sized>(
        &self,
        sink: &mut S,
        suite: CipherSuite,
        width: LengthWidth,
        max_elements: usize,
        place: Place,
    ) -> Result<(), EncodeError> {
        if self.count > max_elements || self.suite != suite {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, place));
        }
        width.write(sink, self.bytes.len(), place)?;
        sink.put(self.bytes, place)
    }
}

/// Writes a list from its elements, with its length (format 2.2, item 3).
///
/// # Errors
///
/// There are more than `max_elements`, an element has no encoding, or the sink is full.
pub(crate) fn write_elements<'a, T: Element<'a>, S: Sink + ?Sized>(
    sink: &mut S,
    suite: CipherSuite,
    elements: &[T],
    width: LengthWidth,
    max_elements: usize,
    place: Place,
) -> Result<(), EncodeError> {
    if elements.len() > max_elements {
        return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, place));
    }
    let mut counter = Counter::new();
    for element in elements {
        element.write(suite, &mut counter)?;
    }
    width.write(sink, counter.total(), place)?;
    let mut forward = CountingSink::new(sink);
    for element in elements {
        element.write(suite, &mut forward)?;
    }
    // An element that writes another number of bytes the second time would leave a length that
    // does not match the list.
    if forward.total() == counter.total() { Ok(()) } else { Err(EncodeError::new(EncodeProblem::FieldLength, place)) }
}

impl<'a, T: Element<'a>> IntoIterator for &List<'a, T> {
    type Item = Result<T, DecodeError>;
    type IntoIter = ListIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The elements of a [`List`], each read on demand.
#[derive(Debug)]
pub(crate) struct ListIter<'a, T> {
    reader: Reader<'a>,
    suite: CipherSuite,
    element: PhantomData<T>,
}

impl<'a, T: Element<'a>> ListIter<'a, T> {
    /// The next element beside its encoding, for an element that is a message of its own.
    pub(crate) fn next_with_encoding(&mut self) -> Option<Result<(T, &'a [u8]), DecodeError>> {
        let rest = self.reader.peek_rest();
        let item = self.next()?;
        let length = rest.len().saturating_sub(self.reader.remaining());
        Some(item.map(|element| (element, rest.get(..length).unwrap_or(rest))))
    }
}

impl<'a, T: Element<'a>> Iterator for ListIter<'a, T> {
    type Item = Result<T, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.reader.is_empty() {
            return None;
        }
        let item = T::read(&mut self.reader, self.suite);
        if item.is_err() {
            // A list is checked whole when it is read, so this does not happen; if it did, the
            // iteration would end after reporting the error once.
            self.reader = Reader::new(&[]);
        }
        Some(item)
    }
}
