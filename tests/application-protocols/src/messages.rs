// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A writer and a reader of the messages of docs/spec/application-protocols.md, written from its
//! text: with them a device without the library under test sends any message, and every message the
//! library sends is read a second time.

use std::fmt;

/// Bytes of the kind and the exchange identifier (application-protocols.md 2.2).
pub const EXCHANGE_HEADER_LENGTH: usize = 9;
/// Bytes of a request before its body (application-protocols.md 2.2).
pub const REQUEST_HEADER_LENGTH: usize = 17;
/// The longest diagnostic of an error (application-protocols.md 2.2).
pub const MAX_DIAGNOSTIC_LENGTH: usize = 255;
/// The longest payload of a data packet (format 2.4).
pub const MAX_PAYLOAD_LENGTH: usize = 1024;
/// The longest data of an echo (application-protocols.md 2.2).
pub const MAX_ECHO_DATA_LENGTH: usize = MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH;

/// The longest text of a description (application-protocols.md 2.2).
pub const MAX_DESCRIPTION_TEXT_LENGTH: usize = 128;
/// The appearance of a device that does not state its kind (application-protocols.md 2.2).
pub const APPEARANCE_NOT_STATED: u16 = 0;
/// The longest name of an operating system in a description (application-protocols.md 2.2).
pub const MAX_OS_NAME_LENGTH: usize = 32;
/// The longest version of an operating system in a description (application-protocols.md 2.2).
pub const MAX_OS_VERSION_LENGTH: usize = 32;
/// The most numbers a request for a description names (application-protocols.md 2.2).
pub const MAX_ASKED_PROTOCOLS: usize = 127;
/// Bytes of a `TransferName` (application-protocols.md 6.1).
pub const TRANSFER_NAME_LENGTH: usize = 12;
/// The first application protocol number for private use (format 16.4).
pub const PRIVATE_USE_FIRST: u16 = 0xF000;

/// Echo (application-protocols.md 4).
pub const ECHO: u16 = 0x0001;
/// Device Description (application-protocols.md 5).
pub const DEVICE_DESCRIPTION: u16 = 0x0002;
/// Transfer Receipt (application-protocols.md 6).
pub const TRANSFER_RECEIPT: u16 = 0x0003;

/// The kinds of messages (application-protocols.md 10.1).
pub mod kind {
    /// A request.
    pub const REQUEST: u8 = 0x01;
    /// A response.
    pub const RESPONSE: u8 = 0x02;
    /// An error.
    pub const ERROR: u8 = 0x03;
    /// A notification.
    pub const NOTIFICATION: u8 = 0x04;
}

/// The codes of errors (application-protocols.md 10.2).
pub mod code {
    /// The message or its body does not follow the specification.
    pub const MALFORMED_REQUEST: u16 = 0x0001;
    /// The responder does not implement this request.
    pub const NOT_SUPPORTED: u16 = 0x0002;
    /// The responder does not allow this request.
    pub const NOT_ALLOWED: u16 = 0x0003;
    /// The request is longer than the responder takes.
    pub const REQUEST_TOO_LONG: u16 = 0x0004;
    /// The responder has no room.
    pub const BUSY: u16 = 0x0005;
    /// The response does not fit.
    pub const RESPONSE_TOO_LONG: u16 = 0x0006;
    /// The responder could not finish.
    pub const EXECUTION_FAILED: u16 = 0x0007;
    /// The response is no longer kept.
    pub const RESPONSE_NOT_KEPT: u16 = 0x0008;
    /// The responder does not know whether it executed the request.
    pub const OUTCOME_UNKNOWN: u16 = 0x0009;
    /// The first of the codes that only a new version of the form assigns.
    pub const FIRST_UNASSIGNED: u16 = 0x000A;
    /// The last of them.
    pub const LAST_UNASSIGNED: u16 = 0x7FFF;
    /// The first code a protocol assigns itself.
    pub const PROTOCOL_SPECIFIC_FIRST: u16 = 0x8000;
}

/// The identifier of an exchange or of a notification (application-protocols.md 3.1), compared as
/// a pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExchangeId {
    /// The boot count of the device that made it.
    pub boot_count: u32,
    /// Its number in that session.
    pub exchange_number: u32,
}

impl ExchangeId {
    /// The identifier of these two fields.
    #[must_use]
    pub const fn new(boot_count: u32, exchange_number: u32) -> Self {
        Self { boot_count, exchange_number }
    }

    /// Its bytes.
    #[must_use]
    pub fn write(self) -> Vec<u8> {
        [self.boot_count.to_be_bytes(), self.exchange_number.to_be_bytes()].concat()
    }

    /// Reads one.
    ///
    /// # Errors
    ///
    /// Fewer bytes than it has are left.
    pub fn read(reader: &mut Reader<'_>) -> Result<Self, String> {
        Ok(Self::new(reader.number_u32()?, reader.number_u32()?))
    }
}

impl fmt::Display for ExchangeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "({}, {})", self.boot_count, self.exchange_number)
    }
}

/// A request (application-protocols.md 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Its exchange.
    pub exchange: ExchangeId,
    /// The boot count of the responder at the first copy.
    pub responder_boot_count: u32,
    /// The most data packets of the response.
    pub max_response_length: u32,
    /// The body.
    pub body: Vec<u8>,
}

/// A message (application-protocols.md 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A request.
    Request(Request),
    /// A response.
    Response {
        /// The exchange of the request.
        exchange: ExchangeId,
        /// The body.
        body: Vec<u8>,
    },
    /// An error.
    Error {
        /// The exchange of the request.
        exchange: ExchangeId,
        /// The code.
        code: u16,
        /// The text for a log.
        diagnostic: Vec<u8>,
    },
    /// A notification.
    Notification {
        /// The identifier its sender chose.
        exchange: ExchangeId,
        /// The body.
        body: Vec<u8>,
    },
}

/// The fixed start of a message: the kind and the exchange.
fn header(kind: u8, exchange: ExchangeId) -> Vec<u8> {
    let mut bytes = vec![kind];
    bytes.extend(exchange.boot_count.to_be_bytes());
    bytes.extend(exchange.exchange_number.to_be_bytes());
    bytes
}

impl Message {
    /// A response without data beside its body.
    #[must_use]
    pub fn response(exchange: ExchangeId, body: &[u8]) -> Self {
        Self::Response { exchange, body: body.to_vec() }
    }

    /// An error without a diagnostic.
    #[must_use]
    pub const fn error(exchange: ExchangeId, code: u16) -> Self {
        Self::Error { exchange, code, diagnostic: Vec::new() }
    }

    /// The exchange or notification of the message.
    #[must_use]
    pub const fn exchange(&self) -> ExchangeId {
        match self {
            Self::Request(request) => request.exchange,
            Self::Response { exchange, .. } | Self::Error { exchange, .. } | Self::Notification { exchange, .. } => {
                *exchange
            }
        }
    }

    /// Its bytes.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        match self {
            Self::Request(request) => {
                let mut bytes = header(kind::REQUEST, request.exchange);
                bytes.extend(request.responder_boot_count.to_be_bytes());
                bytes.extend(request.max_response_length.to_be_bytes());
                bytes.extend(&request.body);
                bytes
            }
            Self::Response { exchange, body } => [header(kind::RESPONSE, *exchange), body.clone()].concat(),
            Self::Error { exchange, code, diagnostic } => {
                [header(kind::ERROR, *exchange), code.to_be_bytes().to_vec(), diagnostic.clone()].concat()
            }
            Self::Notification { exchange, body } => [header(kind::NOTIFICATION, *exchange), body.clone()].concat(),
        }
    }

    /// Reads a whole message.
    ///
    /// # Errors
    ///
    /// What the message breaks.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes);
        let kind = reader.number_u8()?;
        let exchange = ExchangeId { boot_count: reader.number_u32()?, exchange_number: reader.number_u32()? };
        match kind {
            kind::REQUEST => {
                let responder_boot_count = reader.number_u32()?;
                let max_response_length = reader.number_u32()?;
                if max_response_length == 0 {
                    return Err("a request with max_response_length 0".to_owned());
                }
                let body = reader.rest();
                Ok(Self::Request(Request { exchange, responder_boot_count, max_response_length, body }))
            }
            kind::RESPONSE => Ok(Self::Response { exchange, body: reader.rest() }),
            kind::ERROR => Ok(Self::Error { exchange, code: reader.number_u16()?, diagnostic: reader.rest() }),
            kind::NOTIFICATION => Ok(Self::Notification { exchange, body: reader.rest() }),
            other => Err(format!("a message of the kind {other:#04x}, which is not assigned")),
        }
    }
}

/// Reads fields in network byte order, each only after its length was compared with the bytes left.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the start of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Whether every byte was read.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The next `length` bytes.
    ///
    /// # Errors
    ///
    /// Fewer are left.
    pub fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let (taken, left) = self
            .bytes
            .split_at_checked(length)
            .ok_or_else(|| format!("{length} bytes stated and {} left", self.bytes.len()))?;
        self.bytes = left;
        Ok(taken)
    }

    /// The bytes not read yet.
    #[must_use]
    pub fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes).to_vec()
    }

    fn array<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], String> {
        self.take(LENGTH)?.try_into().map_err(|_| "a field of another length".to_owned())
    }

    /// A field of one byte.
    ///
    /// # Errors
    ///
    /// No byte is left.
    pub fn number_u8(&mut self) -> Result<u8, String> {
        self.array().map(u8::from_be_bytes)
    }

    /// A field of two bytes.
    ///
    /// # Errors
    ///
    /// Fewer are left.
    pub fn number_u16(&mut self) -> Result<u16, String> {
        self.array().map(u16::from_be_bytes)
    }

    /// A field of four bytes.
    ///
    /// # Errors
    ///
    /// Fewer are left.
    pub fn number_u32(&mut self) -> Result<u32, String> {
        self.array().map(u32::from_be_bytes)
    }

    /// A field of eight bytes.
    ///
    /// # Errors
    ///
    /// Fewer are left.
    pub fn number_u64(&mut self) -> Result<u64, String> {
        self.array().map(u64::from_be_bytes)
    }

    /// A byte string with a length of one byte.
    ///
    /// # Errors
    ///
    /// Its length goes beyond the bytes left.
    pub fn short_string(&mut self) -> Result<Vec<u8>, String> {
        let length = usize::from(self.number_u8()?);
        self.take(length).map(<[u8]>::to_vec)
    }
}

/// `text` with its length in one byte; a longer one is cut to what the length can say.
#[must_use]
pub fn short_string(text: &[u8]) -> Vec<u8> {
    let length = u8::try_from(text.len()).unwrap_or(u8::MAX);
    let mut bytes = vec![length];
    bytes.extend(text.iter().take(usize::from(length)));
    bytes
}

/// An entry of a description (application-protocols.md 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The application protocol number.
    pub number: u16,
    /// The most data packets of one transfer, or 0 where the device does not state it.
    pub max_transfer_length: u32,
    /// The name of a private protocol.
    pub private_name: Vec<u8>,
}

impl Entry {
    /// The entry of these fields.
    #[must_use]
    pub fn new(number: u16, max_transfer_length: u32, private_name: &str) -> Self {
        Self { number, max_transfer_length, private_name: private_name.as_bytes().to_vec() }
    }
}

/// A description of a device (application-protocols.md 5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    /// The manufacturer.
    pub manufacturer: Vec<u8>,
    /// The model.
    pub model: Vec<u8>,
    /// The software version.
    pub software_version: Vec<u8>,
    /// The protocols, in the order of the message.
    pub entries: Vec<Entry>,
    /// The kind of device, a value of the registry Appearance Values, or 0 where the device does not state it.
    pub appearance: u16,
    /// The name of the operating system.
    pub os_name: Vec<u8>,
    /// The version of the operating system.
    pub os_version: Vec<u8>,
}

impl Description {
    /// Its bytes; the length of the list is cut to what its field can say.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut entries = Vec::new();
        for entry in &self.entries {
            entries.extend(entry.number.to_be_bytes());
            entries.extend(entry.max_transfer_length.to_be_bytes());
            entries.extend(short_string(&entry.private_name));
        }
        let length = u16::try_from(entries.len()).unwrap_or(u16::MAX);
        let texts = [&self.manufacturer, &self.model, &self.software_version].map(|text| short_string(text)).concat();
        let system = [short_string(&self.os_name), short_string(&self.os_version)].concat();
        [texts, length.to_be_bytes().to_vec(), entries, self.appearance.to_be_bytes().to_vec(), system].concat()
    }

    /// What the description breaks of Section 5.1, if anything.
    fn broken_rule(&self) -> Option<String> {
        for (text, longest) in [
            (&self.manufacturer, MAX_DESCRIPTION_TEXT_LENGTH),
            (&self.model, MAX_DESCRIPTION_TEXT_LENGTH),
            (&self.software_version, MAX_DESCRIPTION_TEXT_LENGTH),
            (&self.os_version, MAX_OS_VERSION_LENGTH),
        ] {
            if text.len() > longest || std::str::from_utf8(text).is_err() {
                return Some(format!("a text of {} bytes, too long or not UTF-8", text.len()));
            }
        }
        let of_a_system = |byte: &u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-');
        if self.os_name.len() > MAX_OS_NAME_LENGTH || !self.os_name.iter().all(of_a_system) {
            return Some(format!("the name {} of an operating system breaks its rule", hex(&self.os_name)));
        }
        let numbers: Vec<u16> = self.entries.iter().map(|entry| entry.number).collect();
        if !numbers.is_sorted_by(|one, next| one < next) {
            return Some(format!("the numbers {numbers:?} do not increase"));
        }
        let named = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.');
        self.entries
            .iter()
            .find(|entry| {
                (entry.number >= PRIVATE_USE_FIRST) == entry.private_name.is_empty()
                    || !entry.private_name.iter().all(named)
            })
            .map(|entry| format!("the private name of the protocol {:#06x} breaks its rule", entry.number))
    }

    /// Reads the fields the document defines; the bytes after them are skipped (Section 2.3).
    ///
    /// # Errors
    ///
    /// A length goes beyond the bytes left, or the description breaks its rules (Section 5.1).
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes);
        let (manufacturer, model) = (reader.short_string()?, reader.short_string()?);
        let software_version = reader.short_string()?;
        let length = usize::from(reader.number_u16()?);
        let mut list = Reader::new(reader.take(length)?);
        let mut entries = Vec::new();
        while !list.is_empty() {
            let (number, max_transfer_length) = (list.number_u16()?, list.number_u32()?);
            entries.push(Entry { number, max_transfer_length, private_name: list.short_string()? });
        }
        let appearance = reader.number_u16()?;
        let (os_name, os_version) = (reader.short_string()?, reader.short_string()?);
        let description = Self { manufacturer, model, software_version, entries, appearance, os_name, os_version };
        description.broken_rule().map_or(Ok(description), Err)
    }
}

/// The body of a request for a description that asks about `asked`.
#[must_use]
pub fn description_request(asked: &[u16]) -> Vec<u8> {
    short_string(&asked.iter().flat_map(|number| number.to_be_bytes()).collect::<Vec<u8>>())
}

/// A transfer as both its sides name it (application-protocols.md 6.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferName {
    /// The boot count of the sender.
    pub boot_count: u32,
    /// The number of the group state.
    pub group_state_number: u32,
    /// The transfer number.
    pub transfer_number: u32,
}

impl TransferName {
    /// The body of a request for a receipt.
    #[must_use]
    pub fn write(self) -> Vec<u8> {
        [self.boot_count, self.group_state_number, self.transfer_number].map(u32::to_be_bytes).concat()
    }
}

/// The payloads of the data packets of a message: each full but the last (application-protocols.md
/// 3.2); a message without bytes has one empty packet.
#[must_use]
pub fn packets(message: &[u8]) -> Vec<Vec<u8>> {
    if message.is_empty() {
        return vec![Vec::new()];
    }
    message.chunks(MAX_PAYLOAD_LENGTH).map(<[u8]>::to_vec).collect()
}

/// The number of data packets a message of `length` bytes takes.
#[must_use]
pub fn packet_count(length: usize) -> u32 {
    u32::try_from(length.div_ceil(MAX_PAYLOAD_LENGTH).max(1)).unwrap_or(u32::MAX)
}

/// Bytes as the examples of the document write them: hexadecimal digits, with spaces between fields.
///
/// # Errors
///
/// The text holds something else.
pub fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    const BASE: u32 = 16;
    let digits: Option<Vec<u8>> = text
        .chars()
        .filter(|character| !character.is_whitespace())
        .map(|digit| digit.to_digit(BASE).and_then(|value| u8::try_from(value).ok()))
        .collect();
    let digits = digits.ok_or_else(|| format!("not hexadecimal: {text}"))?;
    let pairs = digits.chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(format!("an odd number of digits: {text}"));
    }
    Ok(pairs.map(|pair| pair.iter().fold(0, |byte, digit| (byte << 4) | digit)).collect())
}

/// Bytes in hexadecimal digits, cut after the first ones of a long message.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const SHOWN: usize = 64;
    let shown: Vec<String> = bytes.iter().take(SHOWN).map(|byte| format!("{byte:02x}")).collect();
    let more = if bytes.len() > SHOWN { format!("... ({} bytes)", bytes.len()) } else { String::new() };
    format!("{}{more}", shown.concat())
}

#[cfg(test)]
mod tests {
    use super::{Description, Entry, ExchangeId, Message, Request, description_request, from_hex, packets};

    /// The examples of application-protocols.md A.1, A.2 and A.4.
    #[test]
    fn the_writer_and_the_reader_agree_with_the_examples() {
        let id = |number| ExchangeId::new(7, number);
        let request = |number, body| {
            Message::Request(Request { exchange: id(number), responder_boot_count: 3, max_response_length: 1, body })
        };
        let description = Description {
            manufacturer: b"Example".to_vec(),
            model: b"Lamp 2".to_vec(),
            software_version: Vec::new(),
            entries: vec![Entry::new(1, 1, ""), Entry::new(2, 1, ""), Entry::new(0xf001, 4, "com.example.lamp")],
            appearance: 0x0585,
            os_name: b"linux".to_vec(),
            os_version: b"6.12".to_vec(),
        };
        let examples = [
            ("01 00000007 0000002a 00000003 00000001 cafe", request(42, vec![0xca, 0xfe])),
            ("02 00000007 0000002a cafe", Message::response(id(42), &[0xca, 0xfe])),
            ("01 00000007 0000002c 00000003 00000001 00", request(44, description_request(&[]))),
            (
                "02 00000007 0000002c 07 4578616d706c65 06 4c616d702032 00 0025 0001 00000001 00 0002 00000001 00 \
                 f001 00000004 10 636f6d2e6578616d706c652e6c616d70 0585 05 6c696e7578 04 362e3132",
                Message::response(id(44), &description.write()),
            ),
            ("03 00000007 0000002e 0005", Message::error(id(46), 5)),
        ];
        for (text, message) in examples {
            let bytes = from_hex(text).unwrap_or_default();
            assert_eq!(message.write(), bytes);
            assert_eq!(Message::read(&bytes), Ok(message));
        }
    }

    #[test]
    fn a_message_fills_every_packet_but_the_last() {
        let lengths = |length: usize| packets(&vec![0; length]).iter().map(Vec::len).collect::<Vec<_>>();
        assert_eq!(lengths(0), [0]);
        assert_eq!(lengths(1024), [1024]);
        assert_eq!(lengths(1025), [1024, 1]);
    }
}
