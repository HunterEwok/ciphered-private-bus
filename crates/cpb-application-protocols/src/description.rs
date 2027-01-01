// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Device Description (`application-protocols.md` 5): what a device says of itself and which
//! application protocols it takes from the device that asks.

use core::num::NonZeroU16;

use cpb::device::log::KeyReference;

use crate::limits::{Exception, slot_range};
use crate::log::LogCause;
use crate::logical_device::LogicalDevice;
use crate::message::{EXCHANGE_HEADER_LENGTH, ErrorCode, ExchangeId, MessageHeader, Reader, Writer, packets_of};
use crate::protocols::{PRIVATE_USE_FIRST, ProtocolDefinition, has_name_characters};
use crate::receiving::Next;
use crate::refusal::Refusal;
use crate::transfers::IncomingTransfer;
use crate::{ApplicationProtocols, DEVICE_DESCRIPTION};

/// `max_description_text_length`: the longest text of a description, in bytes.
pub const MAX_DESCRIPTION_TEXT_LENGTH: usize = 128;
/// `max_os_name_length`: the longest name of an operating system, in bytes.
pub const MAX_OS_NAME_LENGTH: usize = 32;
/// `max_os_version_length`: the longest version of an operating system, in bytes.
pub const MAX_OS_VERSION_LENGTH: usize = 32;
/// `max_asked_protocols`: the most application protocol numbers a request asks about.
pub const MAX_ASKED_PROTOCOLS: usize = 127;
/// `appearance_not_stated`.
const APPEARANCE_NOT_STATED: u16 = 0;
/// `transfer_length_not_stated`.
const TRANSFER_LENGTH_NOT_STATED: u32 = 0;
/// Bytes of an application protocol number.
const NUMBER_LENGTH: usize = size_of::<u16>();
/// Bytes before a text or a list of numbers, which state its length.
const SHORT_LENGTH: usize = size_of::<u8>();
/// Bytes before the list of entries, which state its length.
const LIST_LENGTH: usize = size_of::<u16>();
/// Bytes of the kind of device.
const APPEARANCE_LENGTH: usize = size_of::<u16>();
/// Bytes of the longest request body.
const LONGEST_REQUEST_BODY: usize = SHORT_LENGTH + MAX_ASKED_PROTOCOLS * NUMBER_LENGTH;
/// Bytes of an entry without its name.
const ENTRY_LENGTH_WITHOUT_NAME: usize = NUMBER_LENGTH + size_of::<u32>() + SHORT_LENGTH;
/// Bytes of a message with a description without its texts and entries.
const LENGTH_WITHOUT_CONTENTS: usize =
    EXCHANGE_HEADER_LENGTH + 3 * SHORT_LENGTH + LIST_LENGTH + APPEARANCE_LENGTH + 2 * SHORT_LENGTH;

/// What a device says of itself to people. Each text may be empty: the device then does not state it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescriptionTexts<'a> {
    /// The manufacturer.
    pub manufacturer: &'a str,
    /// The model.
    pub model: &'a str,
    /// The software version.
    pub software_version: &'a str,
}

impl<'a> DescriptionTexts<'a> {
    fn texts(&self) -> [&'a str; 3] {
        [self.manufacturer, self.model, self.software_version]
    }

    fn are_valid(&self) -> bool {
        self.texts().iter().all(|text| text.len() <= MAX_DESCRIPTION_TEXT_LENGTH)
    }
}

/// What kind of device it is and which operating system it runs. Each may be left out: the device then
/// does not state it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceKind<'a> {
    /// The kind of device, for people: a value of the registry Appearance Values of Bluetooth, such as
    /// 0x0083 for a laptop. Its ten high bits are a category and its six low bits a subcategory. Another
    /// device may state a value that this one does not know.
    pub appearance: Option<NonZeroU16>,
    /// The name of the operating system without its version, as `ID` in the file os-release: lowercase
    /// ASCII letters, digits, periods, underscores and hyphens.
    pub os_name: &'a str,
    /// The version of the operating system, for people.
    pub os_version: &'a str,
}

impl<'a> DeviceKind<'a> {
    fn read(reader: &mut Reader<'a>) -> Option<Self> {
        let kind = Self {
            appearance: NonZeroU16::new(reader.u16()?),
            os_name: read_text(reader)?,
            os_version: read_text(reader)?,
        };
        (kind.fits() && kind.has_os_name_characters()).then_some(kind)
    }

    fn write(&self, writer: &mut Writer<'_>) -> Option<()> {
        writer.u16(self.appearance.map_or(APPEARANCE_NOT_STATED, NonZeroU16::get))?;
        write_text(writer, self.os_name)?;
        write_text(writer, self.os_version)
    }

    const fn fits(&self) -> bool {
        self.os_name.len() <= MAX_OS_NAME_LENGTH && self.os_version.len() <= MAX_OS_VERSION_LENGTH
    }

    fn has_os_name_characters(&self) -> bool {
        self.os_name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
    }
}

/// One application protocol that a device takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolEntry<'a> {
    /// Its application protocol number.
    pub number: u16,
    /// The most data packets the device takes in one transfer of it; `None` if it does not state it.
    pub max_transfer_length: Option<u32>,
    /// The name of a protocol for private use, empty for any other.
    pub private_name: &'a str,
}

/// The description of another device, checked. It is what that device says of itself: an
/// application that shows it to a person says so, and grants nothing on the strength of it
/// (`application-protocols.md` 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceDescription<'a> {
    /// The texts for people.
    pub texts: DescriptionTexts<'a>,
    /// The kind of device and its operating system.
    pub kind: DeviceKind<'a>,
    /// The bytes of the entries.
    entries: &'a [u8],
}

impl<'a> DeviceDescription<'a> {
    /// Reads the body of a response or a notification; `None` if it is malformed.
    pub(crate) fn read(body: &'a [u8]) -> Option<Self> {
        let mut reader = Reader::new(body);
        let texts = DescriptionTexts {
            manufacturer: read_text(&mut reader)?,
            model: read_text(&mut reader)?,
            software_version: read_text(&mut reader)?,
        };
        let length = usize::from(reader.u16()?);
        let entries = reader.bytes(length)?;
        if !texts.are_valid() {
            return None;
        }
        let mut rest = Reader::new(entries);
        let mut last = None;
        while !rest.rest().is_empty() {
            let entry = read_entry(&mut rest)?;
            if last.is_some_and(|last| last >= entry.number) {
                return None;
            }
            last = Some(entry.number);
        }
        let kind = DeviceKind::read(&mut reader)?;
        Some(Self { texts, kind, entries })
    }

    /// The protocols the device takes from this one, in increasing order of number. If the request
    /// named protocols, one that is not here is one the device does not take.
    #[must_use]
    pub const fn protocols(&self) -> ProtocolEntries<'a> {
        ProtocolEntries::new(self.entries)
    }

    /// The entry of protocol `number`.
    #[must_use]
    pub fn protocol(&self, number: u16) -> Option<ProtocolEntry<'a>> {
        self.protocols().find(|entry| entry.number == number)
    }
}

/// The entries of a [`DeviceDescription`], one after another.
#[derive(Clone, Debug)]
pub struct ProtocolEntries<'a> {
    rest: &'a [u8],
}

impl<'a> ProtocolEntries<'a> {
    /// The entries in `bytes`, which [`Self::as_bytes`] gave; the first malformed one ends them.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The bytes of the entries not read yet, in the form of the message (`application-protocols.md`
    /// 5.1).
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.rest
    }
}

impl<'a> Iterator for ProtocolEntries<'a> {
    type Item = ProtocolEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut reader = Reader::new(self.rest);
        let entry = read_entry(&mut reader);
        self.rest = if entry.is_some() { reader.rest() } else { &[] };
        entry
    }
}

/// Reads text after its length of one byte.
fn read_text<'a>(reader: &mut Reader<'a>) -> Option<&'a str> {
    let length = usize::from(reader.u8()?);
    core::str::from_utf8(reader.bytes(length)?).ok()
}

/// Reads one entry; `None` if it is malformed. A protocol for private use has a name, and no other has
/// one (`application-protocols.md` 5.1).
fn read_entry<'a>(reader: &mut Reader<'a>) -> Option<ProtocolEntry<'a>> {
    let number = reader.u16()?;
    let length = reader.u32()?;
    let private_name = read_text(reader)?;
    let name_is_valid =
        private_name.is_empty() == (number < PRIVATE_USE_FIRST) && has_name_characters(private_name.as_bytes());
    name_is_valid.then_some(ProtocolEntry {
        number,
        max_transfer_length: (length != TRANSFER_LENGTH_NOT_STATED).then_some(length),
        private_name,
    })
}

/// Writes text after its length of one byte.
fn write_text(writer: &mut Writer<'_>, text: &str) -> Option<()> {
    writer.u8(u8::try_from(text.len()).ok()?)?;
    writer.bytes(text.as_bytes())
}

/// The numbers a request body asks about; `None` if it is malformed.
#[derive(Clone, Copy, Debug)]
struct Asked<'a> {
    numbers: &'a [u8],
}

impl<'a> Asked<'a> {
    const ALL: Self = Self { numbers: &[] };

    fn read(body: &'a [u8]) -> Option<Self> {
        let mut reader = Reader::new(body);
        let length = usize::from(reader.u8()?);
        let numbers = reader.bytes(length)?;
        numbers.as_chunks::<NUMBER_LENGTH>().1.is_empty().then_some(Self { numbers })
    }

    /// An empty list asks about every protocol.
    fn has(&self, number: u16) -> bool {
        self.numbers.is_empty() || self.numbers.as_chunks().0.contains(&number.to_be_bytes())
    }
}

/// What the description of this device is made from.
struct OwnDescription<'t> {
    texts: DescriptionTexts<'t>,
    kind: DeviceKind<'t>,
    protocols: &'t [Option<ProtocolDefinition<'t>>],
    exceptions: &'t [Option<Exception>],
}

impl OwnDescription<'_> {
    /// The protocols among those `asked` about that this device takes from `reader`.
    fn protocols(&self, reader: &KeyReference, asked: Asked<'_>) -> impl Iterator<Item = &ProtocolDefinition<'_>> {
        self.protocols.iter().flatten().filter(move |protocol| {
            let exception = Exception { device: *reader, protocol: protocol.number };
            protocol.longest_taken() > 0 && asked.has(protocol.number) && !self.exceptions.contains(&Some(exception))
        })
    }

    /// Bytes of the entries for `reader`.
    fn entries_length(&self, reader: &KeyReference, asked: Asked<'_>) -> usize {
        self.protocols(reader, asked).fold(0, |length, protocol| {
            length.saturating_add(ENTRY_LENGTH_WITHOUT_NAME).saturating_add(protocol.private_name.len())
        })
    }

    /// Bytes of the whole message; `None` if the list of entries is longer than the message can state.
    fn length(&self, reader: &KeyReference, asked: Asked<'_>) -> Option<usize> {
        let texts = self.texts.texts().into_iter().chain([self.kind.os_name, self.kind.os_version]);
        let texts = texts.fold(0_usize, |length, text| length.saturating_add(text.len()));
        let entries = usize::from(u16::try_from(self.entries_length(reader, asked)).ok()?);
        LENGTH_WITHOUT_CONTENTS.checked_add(texts)?.checked_add(entries)
    }

    /// Writes the message; gives its length, or `None` if it does not fit.
    fn write(
        &self,
        buffer: &mut [u8],
        header: MessageHeader,
        reader: &KeyReference,
        asked: Asked<'_>,
    ) -> Option<usize> {
        let mut writer = Writer::new(buffer);
        header.write(&mut writer)?;
        for text in self.texts.texts() {
            write_text(&mut writer, text)?;
        }
        writer.u16(u16::try_from(self.entries_length(reader, asked)).ok()?)?;
        let mut last = None;
        // The definitions lie in the order they were made in, the entries in that of their numbers.
        while let Some(protocol) = self
            .protocols(reader, asked)
            .filter(|protocol| last.is_none_or(|last| protocol.number > last))
            .min_by_key(|protocol| protocol.number)
        {
            last = Some(protocol.number);
            writer.u16(protocol.number)?;
            writer.u32(protocol.longest_taken())?;
            write_text(&mut writer, protocol.private_name)?;
        }
        self.kind.write(&mut writer)?;
        Some(writer.written())
    }
}

impl<'m> ApplicationProtocols<'m> {
    /// Sets the texts of the description of this device. They are empty at first.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`] if one is longer than [`MAX_DESCRIPTION_TEXT_LENGTH`] bytes.
    pub fn set_description_texts(&mut self, texts: DescriptionTexts<'m>) -> Result<(), Refusal> {
        if !texts.are_valid() {
            return Err(Refusal::TooLong);
        }
        self.texts = texts;
        Ok(())
    }

    /// Sets the kind of this device and its operating system in its description. At first the device
    /// states neither.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooLong`] if a text is longer than [`MAX_OS_NAME_LENGTH`] or [`MAX_OS_VERSION_LENGTH`]
    /// bytes; [`Refusal::InvalidArgument`] if the name of the operating system has a character that it
    /// cannot have.
    pub fn set_device_kind(&mut self, kind: DeviceKind<'m>) -> Result<(), Refusal> {
        if !kind.fits() {
            return Err(Refusal::TooLong);
        }
        if !kind.has_os_name_characters() {
            return Err(Refusal::InvalidArgument);
        }
        self.kind = kind;
        Ok(())
    }

    /// Asks `responder` for its description and for the protocols among `asked` that it takes from
    /// this device, at most [`MAX_ASKED_PROTOCOLS`]; an empty list asks about every protocol. The
    /// exchange ends with [`crate::Outcome::Description`].
    ///
    /// A description with one protocol always fits in one data packet. After the error
    /// `response_too_long` the application asks about fewer protocols. A description becomes out of
    /// date: an application asks again when the other device begins a new session.
    ///
    /// # Errors
    ///
    /// Why it was not sent.
    pub fn request_description<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        responder: &KeyReference,
        max_response_length: u32,
        asked: &[u16],
    ) -> Result<ExchangeId, Refusal> {
        let mut body = [0; LONGEST_REQUEST_BODY];
        let mut writer = Writer::new(&mut body);
        let length = asked.len().checked_mul(NUMBER_LENGTH).and_then(|length| u8::try_from(length).ok());
        let written = length.and_then(|length| {
            writer.u8(length)?;
            asked.iter().try_for_each(|number| writer.u16(*number))?;
            Some(writer.written())
        });
        let body = written.and_then(|length| body.get(..length)).ok_or(Refusal::TooLong)?;
        self.begin_exchange(device, now, responder, DEVICE_DESCRIPTION, max_response_length, body)
    }

    /// Sends the description of this device, with every protocol it takes from `receiver`, as a
    /// notification: to a device that may not send to this one, or when the protocols have changed.
    ///
    /// # Errors
    ///
    /// Why it was not sent; [`Refusal::TooLong`] if [`crate::Limits::longest_message_sent`] has no
    /// room for it, or if its entries take more than 65,535 bytes.
    pub fn send_description<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        receiver: &KeyReference,
    ) -> Result<ExchangeId, Refusal> {
        let length = self.own_description().length(receiver, Asked::ALL).ok_or(Refusal::TooLong)?;
        self.begin_notification(device, now, receiver, DEVICE_DESCRIPTION, length, |protocols, slot, exchange| {
            protocols.write_description(slot, MessageHeader::notification(exchange), receiver, Asked::ALL)
        })
    }

    const fn own_description(&self) -> OwnDescription<'_> {
        OwnDescription {
            texts: self.texts,
            kind: self.kind,
            protocols: self.tables.protocols,
            exceptions: self.tables.exceptions,
        }
    }

    /// Writes the description of this device into the outgoing message `slot`.
    fn write_description(
        &mut self,
        slot: usize,
        header: MessageHeader,
        reader: &KeyReference,
        asked: Asked<'_>,
    ) -> Option<usize> {
        let place = self.tables.outgoing_messages.get_mut(slot_range(slot, self.lengths.outgoing)?)?;
        let own = OwnDescription {
            texts: self.texts,
            kind: self.kind,
            protocols: self.tables.protocols,
            exceptions: self.tables.exceptions,
        };
        own.write(place, header, reader, asked)
    }

    /// Answers a request for the description of this device.
    pub(crate) fn answer_description<D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        transfer: &IncomingTransfer,
        exchange: ExchangeId,
        max_response_length: u32,
        body: &[u8],
    ) -> Next {
        let refused = match Asked::read(body) {
            None => (ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody),
            Some(asked) => match self.own_description().length(&transfer.sender, asked) {
                Some(length) if packets_of(length) > max_response_length => {
                    (ErrorCode::RESPONSE_TOO_LONG, LogCause::ResponseTooLong)
                }
                Some(length) if length <= self.lengths.outgoing => {
                    let Some(slot) = self.answer(device, now, transfer, exchange, |_| Some(length)) else {
                        return Next::Discard;
                    };
                    let header = MessageHeader::response(exchange);
                    let written = self.write_description(slot, header, &transfer.sender, asked);
                    // Its length was found to fit. Bytes that it did not write are not sent in any case.
                    self.set_outgoing_length(slot, written.unwrap_or(0));
                    return Next::Done;
                }
                // The memory given for messages, or the list of the message itself, is too small for what
                // this device has to say.
                _ => (ErrorCode::EXECUTION_FAILED, LogCause::DescriptionTooLong),
            },
        };
        self.refuse_with(device, now, transfer, exchange, refused.0, refused.1);
        Next::Discard
    }
}
