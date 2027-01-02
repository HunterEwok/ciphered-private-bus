// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Application data (`object-transfer.md` 6): the list with an entry for each application, whose hash
//! the group owner approves with the group state.

use crate::ApplicationProtocols;
use crate::log::{LogCause, LogRecord};
use crate::logical_device::LogicalDevice;
use crate::message::{Reader, Writer};
use crate::object_hash::ObjectHasher;
use crate::object_transfer::OBJECT_TRANSFER;
use crate::protocols::{MAX_PRIVATE_NAME_LENGTH, has_name_characters, is_name_of_own_protocol};
use crate::refusal::Refusal;
use cpb::device::log::KeyReference;

/// `Nsalt`: bytes of the salt.
pub const APPLICATION_DATA_SALT_LENGTH: usize = 32;
/// The longest name of an entry, in bytes.
pub const MAX_ENTRY_NAME_LENGTH: usize = MAX_PRIVATE_NAME_LENGTH;
/// Bytes of `ApplicationData` before its entries: the salt and the length of the entries.
const ENTRIES_OFFSET: usize = APPLICATION_DATA_SALT_LENGTH + size_of::<u16>();
/// `max_application_data_length`: the longest `ApplicationData`, in bytes.
pub const MAX_APPLICATION_DATA_LENGTH: u64 = 65_569;
/// The longest list of entries, in bytes: the width of its length.
const MAX_ENTRIES_LENGTH: usize = 65_535;
const _: () = assert!(ENTRIES_OFFSET + MAX_ENTRIES_LENGTH == 65_569, "the salt and the longest list of entries");

/// The entry of one application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationDataEntry<'a> {
    /// The name of the application, such as `com.example.lamp`.
    pub name: &'a str,
    /// What the application defines.
    pub value: &'a [u8],
}

impl<'a> ApplicationDataEntry<'a> {
    /// Reads the next entry; `None` if it is cut or its name is not one.
    fn read(reader: &mut Reader<'a>) -> Option<Self> {
        let name_length = usize::from(reader.u8()?);
        let name = reader.bytes(name_length)?;
        let value_length = usize::from(reader.u16()?);
        let value = reader.bytes(value_length)?;
        let is_name = !name.is_empty() && has_name_characters(name);
        is_name.then_some(Self { name: core::str::from_utf8(name).ok()?, value })
    }
}

/// `ApplicationData` whose form is checked. It says nothing of whether the group owner approved them:
/// only [`ApplicationDataState::Received`] holds those of the present group state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationData<'a> {
    salt: &'a [u8; APPLICATION_DATA_SALT_LENGTH],
    entries: &'a [u8],
}

impl<'a> ApplicationData<'a> {
    /// Data with no entry, from which [`change_application_data`] makes the first ones of a group.
    pub const EMPTY: Self = Self { salt: &[0; APPLICATION_DATA_SALT_LENGTH], entries: &[] };

    /// Reads the bytes of `ApplicationData`; `None` if they are malformed: cut, with bytes behind the entries,
    /// with entries that are not in strictly increasing order of their names, or with a name that has another
    /// byte than ASCII letters, digits, hyphens and periods. Whether a name begins with a reversed domain name is
    /// not checked here: [`ApplicationDataWriter::entry`] refuses one that does not.
    #[must_use]
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let salt = reader.bytes(APPLICATION_DATA_SALT_LENGTH)?.try_into().ok()?;
        let length = usize::from(reader.u16()?);
        let entries = reader.bytes(length)?;
        if !reader.rest().is_empty() {
            return None;
        }
        let mut reader = Reader::new(entries);
        let mut last = "";
        while !reader.rest().is_empty() {
            let entry = ApplicationDataEntry::read(&mut reader)?;
            if entry.name <= last {
                return None;
            }
            last = entry.name;
        }
        Some(Self { salt, entries })
    }

    /// The salt.
    #[must_use]
    pub const fn salt(&self) -> &'a [u8; APPLICATION_DATA_SALT_LENGTH] {
        self.salt
    }

    /// The entries in the order of their names.
    #[must_use]
    pub const fn entries(&self) -> ApplicationDataEntries<'a> {
        ApplicationDataEntries::new(self.entries)
    }

    /// The value of the entry with `name`; `None` if there is none, and the group owner has then
    /// approved nothing for this application.
    #[must_use]
    pub fn value_of(&self, name: &str) -> Option<&'a [u8]> {
        self.entries().named(name).map(|entry| entry.value)
    }
}

/// The entries of [`ApplicationData`], one after another.
#[derive(Clone, Debug)]
pub struct ApplicationDataEntries<'a> {
    reader: Reader<'a>,
}

impl<'a> ApplicationDataEntries<'a> {
    /// The entries that [`Self::as_bytes`] gave.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { reader: Reader::new(bytes) }
    }

    /// The bytes of the entries that are left.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.reader.clone().rest()
    }

    /// The entry with `name` among those that are left.
    #[must_use]
    pub fn named(mut self, name: &str) -> Option<ApplicationDataEntry<'a>> {
        self.find(|entry| entry.name == name)
    }
}

impl<'a> Iterator for ApplicationDataEntries<'a> {
    type Item = ApplicationDataEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        ApplicationDataEntry::read(&mut self.reader)
    }
}

/// Writes `ApplicationData` entry by entry. [`change_application_data`] changes one entry of those a
/// group has.
///
/// The application of the host has the data in nonvolatile memory before the group owner approves the
/// group state with their hash, and keeps them beside the group copy (`object-transfer.md` 6.2).
#[derive(Debug)]
pub struct ApplicationDataWriter<'b> {
    buffer: &'b mut [u8],
    written: usize,
    /// Where the name written last lies.
    last_name: core::ops::Range<usize>,
}

impl<'b> ApplicationDataWriter<'b> {
    /// Begins with `salt`, random bytes that nobody can predict.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for zeros, which are no random bytes; [`Refusal::TooLong`] if `buffer`
    /// has no room for the salt.
    pub fn new(buffer: &'b mut [u8], salt: &[u8; APPLICATION_DATA_SALT_LENGTH]) -> Result<Self, Refusal> {
        if *salt == [0; APPLICATION_DATA_SALT_LENGTH] {
            return Err(Refusal::InvalidArgument);
        }
        buffer
            .get_mut(..ENTRIES_OFFSET)
            .and_then(|start| start.get_mut(..APPLICATION_DATA_SALT_LENGTH))
            .ok_or(Refusal::TooLong)?
            .copy_from_slice(salt);
        Ok(Self { buffer, written: ENTRIES_OFFSET, last_name: 0..0 })
    }

    /// Writes the entry of `name`, which comes after every name written before, compared byte for byte.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for a name that is not in this order, or is none of an application: one
    /// begins with a reversed domain name and has letters, digits, hyphens and periods, at most
    /// [`MAX_ENTRY_NAME_LENGTH`]; [`Refusal::TooLong`] for an entry that does not fit in the buffer or
    /// in `ApplicationData`. Nothing is then written.
    pub fn entry(&mut self, name: &str, value: &[u8]) -> Result<(), Refusal> {
        let last = self.buffer.get(self.last_name.clone()).unwrap_or(&[]);
        if !is_name_of_own_protocol(name) || name.as_bytes() <= last {
            return Err(Refusal::InvalidArgument);
        }
        self.copy_entry(&ApplicationDataEntry { name, value }).ok_or(Refusal::TooLong)
    }

    /// Writes an entry whose name is in order.
    fn copy_entry(&mut self, entry: &ApplicationDataEntry<'_>) -> Option<()> {
        let end = self.buffer.len().min(ENTRIES_OFFSET.saturating_add(MAX_ENTRIES_LENGTH));
        let mut writer = Writer::new(self.buffer.get_mut(self.written..end)?);
        writer.u8(u8::try_from(entry.name.len()).ok()?)?;
        let name = self.written.saturating_add(writer.written());
        writer.bytes(entry.name.as_bytes())?;
        writer.u16(u16::try_from(entry.value.len()).ok()?)?;
        writer.bytes(entry.value)?;
        self.written = self.written.saturating_add(writer.written());
        self.last_name = name..name.saturating_add(entry.name.len());
        Some(())
    }

    /// Ends the data and gives their length. Their hash, which the group owner approves, is that of
    /// [`ObjectHasher`] over these bytes.
    #[must_use]
    pub fn finish(self) -> usize {
        let length = u16::try_from(self.written.saturating_sub(ENTRIES_OFFSET)).unwrap_or(u16::MAX);
        if let Some(place) = self.buffer.get_mut(APPLICATION_DATA_SALT_LENGTH..ENTRIES_OFFSET) {
            place.copy_from_slice(&length.to_be_bytes());
        }
        self.written
    }
}

/// Writes `earlier` into `buffer` with another entry of `name`: a new value, or none to take the entry
/// away. Every other entry stays as it is, and `salt` takes the place of the earlier one. Gives the
/// length, or `None` if nothing changes: the application then leaves the application data hash as it
/// is, and no device reads the data again.
///
/// # Errors
///
/// [`Refusal::InvalidArgument`] for the salt of `earlier`, since each change has a new one, for a salt of
/// zeros, or for a name that is none of an application ([`ApplicationDataWriter::entry`]);
/// [`Refusal::TooLong`] for data that do not fit.
pub fn change_application_data(
    earlier: &ApplicationData<'_>,
    name: &str,
    value: Option<&[u8]>,
    salt: &[u8; APPLICATION_DATA_SALT_LENGTH],
    buffer: &mut [u8],
) -> Result<Option<usize>, Refusal> {
    if !is_name_of_own_protocol(name) {
        return Err(Refusal::InvalidArgument);
    }
    if earlier.value_of(name) == value {
        return Ok(None);
    }
    if salt == earlier.salt {
        return Err(Refusal::InvalidArgument);
    }
    let changed = value.map(|value| ApplicationDataEntry { name, value });
    let before = earlier.entries().filter(|entry| entry.name < name);
    let after = earlier.entries().filter(|entry| entry.name > name);
    let mut writer = ApplicationDataWriter::new(buffer, salt)?;
    for entry in before.chain(changed).chain(after) {
        writer.copy_entry(&entry).ok_or(Refusal::TooLong)?;
    }
    Ok(Some(writer.finish()))
}

/// What a device has of the application data of its group state (`object-transfer.md` 6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationDataState<'a> {
    /// The group has none.
    NoData,
    /// The device does not hold the data of this group state; [`crate::ObjectReading::of_application_data`]
    /// reads them. Data of an earlier group state are not those of this one: the group owner may have
    /// withdrawn what they allowed.
    NotReceived,
    /// The device holds them.
    Received(ApplicationData<'a>),
    /// The device holds them, and they are malformed: they were made so on the host, and no other group
    /// member has better ones.
    Malformed,
}

impl ApplicationProtocols<'_> {
    /// Compares `held`, the application data that the application has stored, with the application data
    /// hash of the group state that the device holds now. After every new group state the application asks
    /// again.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotReady`] without a group state; [`Refusal::SuiteNotBuilt`].
    pub fn application_data_state<'a, D: LogicalDevice>(
        &mut self,
        device: &D,
        now: u64,
        held: Option<&'a [u8]>,
    ) -> Result<ApplicationDataState<'a>, Refusal> {
        let group = device.group();
        let approved = group.application_data_hash;
        let suite = group.cipher_suite.filter(|_| !approved.as_bytes().is_empty()).ok_or(Refusal::NotReady)?;
        if approved.is_zero() {
            return Ok(ApplicationDataState::NoData);
        }
        let mut hasher = ObjectHasher::new(suite)?;
        let Some(held) = held else { return Ok(ApplicationDataState::NotReceived) };
        hasher.update(held);
        if hasher.finish() != approved {
            return Ok(ApplicationDataState::NotReceived);
        }
        if let Some(data) = ApplicationData::read(held) {
            return Ok(ApplicationDataState::Received(data));
        }
        self.log_message(LogRecord {
            cause: LogCause::MalformedApplicationData,
            device: KeyReference::NONE,
            protocol: OBJECT_TRANSFER,
            exchange: None,
            code: None,
            status: None,
            time: now,
            dropped_before: 0,
        });
        Ok(ApplicationDataState::Malformed)
    }
}
