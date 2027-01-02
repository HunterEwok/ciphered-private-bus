// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host keeps of a group member in nonvolatile memory for Membership Request: who brought a new
//! device that waits for the decision of the group owner, and who is leaving the group
//! (`membership-request.md` 4.3, 5.2).

use cpb::device::log::{KeyReference, MAX_HASH_LENGTH};

use crate::message::{ExchangeId, Reader, Writer};

/// The version of the record, its first byte.
const RECORD_VERSION: u8 = 1;
/// The device is leaving the group.
const FLAG_LEAVING: u8 = 0x01;
/// The host suspends it because of that.
const FLAG_SUSPENDED_FOR_LEAVING: u8 = 0x02;
/// There is a code in the record.
const FLAG_CODE: u8 = 0x04;
/// The device obtained the code from the host; otherwise it conveyed it.
const FLAG_CODE_OBTAINED: u8 = 0x08;
/// Every flag that this version knows.
const KNOWN_FLAGS: u8 = FLAG_LEAVING | FLAG_SUSPENDED_FOR_LEAVING | FLAG_CODE | FLAG_CODE_OBTAINED;
/// Bytes of a key reference or a code number behind its length.
const MAX_REFERENCE_LENGTH: usize = size_of::<u8>() + MAX_HASH_LENGTH;

/// The longest record of one group member, in bytes ([`crate::MembershipHost::poll_record`]).
pub const MAX_MEMBERSHIP_RECORD_LENGTH: usize = 2 * size_of::<u8>() + 2 * size_of::<u32>() + 2 * MAX_REFERENCE_LENGTH;

/// How a group member came to a bootstrapping code that led to a new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeMeans {
    /// It conveyed the code of the new device to the host.
    Conveyed,
    /// It obtained the code from the host.
    Obtained,
}

/// A code whose origin the host has to know after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordedCode {
    pub(crate) exchange: ExchangeId,
    pub(crate) means: CodeMeans,
    pub(crate) number: KeyReference,
    /// The new device, once it is known.
    pub(crate) new_device: Option<KeyReference>,
}

/// The record of one group member.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MembershipRecord {
    pub(crate) leaving: bool,
    pub(crate) suspended_for_leaving: bool,
    pub(crate) code: Option<RecordedCode>,
}

impl MembershipRecord {
    /// Writes the record and gives its length; 0 if there is nothing to keep.
    pub(crate) fn write(&self, place: &mut [u8; MAX_MEMBERSHIP_RECORD_LENGTH]) -> usize {
        if *self == Self::default() { 0 } else { self.write_fields(&mut Writer::new(place)).unwrap_or(0) }
    }

    fn write_fields(&self, writer: &mut Writer<'_>) -> Option<usize> {
        let flag = |set: bool, flag: u8| if set { flag } else { 0 };
        let obtained = self.code.is_some_and(|code| code.means == CodeMeans::Obtained);
        writer.u8(RECORD_VERSION)?;
        writer.u8(flag(self.leaving, FLAG_LEAVING)
            | flag(self.suspended_for_leaving, FLAG_SUSPENDED_FOR_LEAVING)
            | flag(self.code.is_some(), FLAG_CODE)
            | flag(obtained, FLAG_CODE_OBTAINED))?;
        if let Some(code) = &self.code {
            writer.u32(code.exchange.boot_count)?;
            writer.u32(code.exchange.exchange_number)?;
            for reference in [code.number, code.new_device.unwrap_or(KeyReference::NONE)] {
                writer.u8(reference.length())?;
                writer.bytes(reference.as_bytes())?;
            }
        }
        Some(writer.written())
    }

    /// Reads a record; `None` for bytes that are none.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let (version, flags) = (reader.u8()?, reader.u8()?);
        if version != RECORD_VERSION || flags & !KNOWN_FLAGS != 0 {
            return None;
        }
        let has = |flag: u8| flags & flag != 0;
        let code = if has(FLAG_CODE) {
            let exchange = reader.exchange()?;
            let mut reference = || {
                let length = usize::from(reader.u8()?);
                KeyReference::new(reader.bytes(length)?)
            };
            let (number, new_device) = (reference()?, reference()?);
            let means = if has(FLAG_CODE_OBTAINED) { CodeMeans::Obtained } else { CodeMeans::Conveyed };
            let new_device = (new_device != KeyReference::NONE).then_some(new_device);
            Some(RecordedCode { exchange, means, number, new_device })
        } else {
            None
        };
        reader.rest().is_empty().then_some(Self {
            leaving: has(FLAG_LEAVING),
            suspended_for_leaving: has(FLAG_SUSPENDED_FOR_LEAVING),
            code,
        })
    }
}
