// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A writer and a reader of the bodies of docs/spec/object-transfer.md and of application data, written
//! from its text. An object hash is a name of as many bytes as the hash of the cipher suite has.

use crate::messages::{MAX_PAYLOAD_LENGTH, Reader, code, short_string};

/// Object Transfer (object-transfer.md 1.3).
pub const OBJECT_TRANSFER: u16 = 0x0004;
/// Bytes of the response to a read before its data (object-transfer.md 2.2).
pub const READ_RESPONSE_HEADER_LENGTH: usize = 17;
/// The longest application data (object-transfer.md 2.2).
pub const MAX_APPLICATION_DATA_LENGTH: usize = 65_569;
/// Bytes of the salt of application data (format 2.4).
pub const SALT_LENGTH: usize = 32;
/// Bytes of the length of the entries of application data (object-transfer.md 6.1).
pub const LIST_LENGTH_SIZE: usize = 2;
/// Bytes of an entry of application data beside its name and its value (object-transfer.md 7.2).
pub const ENTRY_OVERHEAD: usize = 3;
/// The longest name and the longest media type of an offer (object-transfer.md 7.1).
pub const MAX_TEXT_LENGTH: usize = 255;

/// The operations (object-transfer.md 10.1).
pub mod operation {
    /// A source offers an object.
    pub const OFFER: u8 = 0x01;
    /// A recipient asks for a range.
    pub const READ: u8 = 0x02;
    /// A recipient says how a transfer ended.
    pub const RESULT: u8 = 0x03;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x04, 0xFF];
}

/// The answers to an offer (object-transfer.md 10.2).
pub mod answer {
    /// The recipient has taken note of the offer.
    pub const NOTED: u8 = 0x01;
    /// The recipient holds the object.
    pub const STORED_ALREADY: u8 = 0x02;
    /// The recipient does not take the object.
    pub const DECLINED: u8 = 0x03;
    /// The object is longer than the recipient takes.
    pub const TOO_LONG: u8 = 0x04;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x05, 0xFF];
}

/// How a transfer ended (object-transfer.md 10.3).
pub mod ending {
    /// The object is checked and stored.
    pub const STORED: u8 = 0x01;
    /// The content has another hash or length.
    pub const MISMATCH: u8 = 0x02;
    /// The recipient will not take the object.
    pub const ABANDONED: u8 = 0x03;
    /// The values that nobody assigned: the reserved one, the first after those assigned, and the last.
    pub const NOT_ASSIGNED: [u8; 3] = [0x00, 0x04, 0xFF];
}

/// The source does not hold the object or does not give it (object-transfer.md 10.4).
pub const OBJECT_NOT_AVAILABLE: u16 = 0x8001;
/// The offset is above the length of the object (object-transfer.md 10.4).
pub const RANGE_NOT_SATISFIABLE: u16 = 0x8002;

/// The body of a request (object-transfer.md 3.1 to 3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// A source offers an object.
    Offer {
        /// The object hash.
        object: Vec<u8>,
        /// Its length.
        object_length: u64,
        /// A name for people.
        name: Vec<u8>,
        /// Its type.
        media_type: Vec<u8>,
    },
    /// A recipient asks for a range.
    Read {
        /// The object hash.
        object: Vec<u8>,
        /// The first byte asked for.
        offset: u64,
        /// The bytes asked for.
        length: u32,
    },
    /// A recipient says how a transfer ended.
    Ended {
        /// The object hash.
        object: Vec<u8>,
        /// One of the values of `ending`, or one that nobody assigned.
        result: u8,
    },
}

impl Asked {
    /// A request for a range.
    #[must_use]
    pub fn read_of(object: &[u8], offset: u64, length: u32) -> Self {
        Self::Read { object: object.to_vec(), offset, length }
    }

    /// Its bytes.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        match self {
            Self::Offer { object, object_length, name, media_type } => {
                let texts = [short_string(name), short_string(media_type)].concat();
                [&[operation::OFFER], object.as_slice(), &object_length.to_be_bytes(), &texts].concat()
            }
            Self::Read { object, offset, length } => {
                [&[operation::READ], object.as_slice(), &offset.to_be_bytes(), &length.to_be_bytes()].concat()
            }
            Self::Ended { object, result } => [&[operation::RESULT], object.as_slice(), &[*result]].concat(),
        }
    }

    /// Reads the fields the document defines, for an object hash of `hash_length` bytes; the bytes after
    /// them are skipped (Section 3).
    ///
    /// # Errors
    ///
    /// The code of the error with which a responder answers such a body.
    pub fn read(body: &[u8], hash_length: usize) -> Result<Self, u16> {
        let mut reader = Reader::new(body);
        let operation = reader.number_u8().map_err(|_| code::MALFORMED_REQUEST)?;
        let fields = match operation {
            operation::OFFER => Self::offer_fields(&mut reader, hash_length),
            operation::READ => Self::read_fields(&mut reader, hash_length),
            operation::RESULT => Self::result_fields(&mut reader, hash_length),
            _ => return Err(code::NOT_SUPPORTED),
        };
        fields.map_err(|_| code::MALFORMED_REQUEST)
    }

    fn offer_fields(reader: &mut Reader<'_>, hash_length: usize) -> Result<Self, String> {
        let (object, object_length) = (reader.take(hash_length)?.to_vec(), reader.number_u64()?);
        let (name, media_type) = (reader.short_string()?, reader.short_string()?);
        if std::str::from_utf8(&name).is_err() || !media_type.is_ascii() {
            return Err("a name that is not UTF-8 or a type that is not ASCII".to_owned());
        }
        Ok(Self::Offer { object, object_length, name, media_type })
    }

    fn read_fields(reader: &mut Reader<'_>, hash_length: usize) -> Result<Self, String> {
        let object = reader.take(hash_length)?.to_vec();
        let (offset, length) = (reader.number_u64()?, reader.number_u32()?);
        if length == 0 {
            return Err("a range of no bytes".to_owned());
        }
        Ok(Self::Read { object, offset, length })
    }

    fn result_fields(reader: &mut Reader<'_>, hash_length: usize) -> Result<Self, String> {
        Ok(Self::Ended { object: reader.take(hash_length)?.to_vec(), result: reader.number_u8()? })
    }
}

/// The body of the response to a read (object-transfer.md 3.2).
#[must_use]
pub fn range_body(object_length: u64, data: &[u8]) -> Vec<u8> {
    [&object_length.to_be_bytes(), data].concat()
}

/// The length of the object and the data in the response to a read.
///
/// # Errors
///
/// The body is shorter than the length of the object.
pub fn read_range_body(body: &[u8]) -> Result<(u64, Vec<u8>), String> {
    let mut reader = Reader::new(body);
    Ok((reader.number_u64()?, reader.rest()))
}

/// Whether the data of a response fit the range asked for (object-transfer.md 3.2): no more than asked for,
/// none beyond the end of the object, and at least one byte where the object has some.
#[must_use]
pub fn fits_the_range(offset: u64, length: u32, object_length: u64, data_length: usize) -> bool {
    let Ok(data_length) = u64::try_from(data_length) else { return false };
    let left = object_length.checked_sub(offset);
    left.is_some_and(|left| data_length <= left && data_length <= u64::from(length) && (left == 0 || data_length > 0))
}

/// The most bytes of a range that `data_packets` data packets carry (object-transfer.md 5.1).
#[must_use]
pub const fn range_of_packets(data_packets: usize) -> usize {
    data_packets.saturating_mul(MAX_PAYLOAD_LENGTH).saturating_sub(READ_RESPONSE_HEADER_LENGTH)
}

/// The data packets that carry a range of `length` bytes (object-transfer.md 5.1).
#[must_use]
pub fn packets_of_range(length: u32) -> u32 {
    let bytes = u64::from(length).saturating_add(u64::try_from(READ_RESPONSE_HEADER_LENGTH).unwrap_or(u64::MAX));
    let packets = bytes.div_ceil(u64::try_from(MAX_PAYLOAD_LENGTH).unwrap_or(u64::MAX));
    u32::try_from(packets).unwrap_or(u32::MAX)
}

/// An entry of application data: its name and its value (object-transfer.md 6.1).
pub type DataEntry = (Vec<u8>, Vec<u8>);

/// Application data (object-transfer.md 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationData {
    /// The salt.
    pub salt: Vec<u8>,
    /// The entries, in the order of the bytes.
    pub entries: Vec<DataEntry>,
}

/// The bytes of a list with its length in two bytes; a longer one is cut to what the length can say.
fn long_string(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    let mut written = length.to_be_bytes().to_vec();
    written.extend(bytes.iter().take(usize::from(length)));
    written
}

impl ApplicationData {
    /// Application data of these entries.
    #[must_use]
    pub fn new(salt: &[u8], entries: &[(&str, &[u8])]) -> Self {
        let entries = entries.iter().map(|(name, value)| (name.as_bytes().to_vec(), value.to_vec()));
        Self { salt: salt.to_vec(), entries: entries.collect() }
    }

    /// Its bytes.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let entries = self.entries.iter().flat_map(|(name, value)| [short_string(name), long_string(value)]);
        [self.salt.clone(), long_string(&entries.collect::<Vec<_>>().concat())].concat()
    }

    /// Reads application data.
    ///
    /// # Errors
    ///
    /// They are malformed: cut short, with bytes after the entries, or with names that do not increase
    /// (Section 6.1).
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes);
        let salt = reader.take(SALT_LENGTH)?.to_vec();
        let length = usize::from(reader.number_u16()?);
        let mut list = Reader::new(reader.take(length)?);
        if !reader.is_empty() {
            return Err("bytes after the entries".to_owned());
        }
        let mut entries: Vec<DataEntry> = Vec::new();
        while !list.is_empty() {
            let name = list.short_string()?;
            let value_length = usize::from(list.number_u16()?);
            let value = list.take(value_length)?.to_vec();
            if name.is_empty() || !name.iter().all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(byte)) {
                return Err("an entry without a name of letters, digits, hyphens and periods".to_owned());
            }
            if entries.last().is_some_and(|(last, _)| *last >= name) {
                return Err("names that do not increase".to_owned());
            }
            entries.push((name, value));
        }
        Ok(Self { salt, entries })
    }
}
