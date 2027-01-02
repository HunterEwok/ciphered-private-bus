// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The note that the host of Membership Request keeps with a bootstrapping code in the logical device: who
//! brought the code, how, and in which exchange (`membership-request.md` 4.3). The logical device writes it in
//! one record with the new device that comes with the code, so no loss of power parts the two.

use cpb::device::bootstrap_codes::MAX_CODE_NOTE_LENGTH;
use cpb::device::log::{KeyReference, MAX_HASH_LENGTH};

use crate::membership_request::MEMBERSHIP_REQUEST;
use crate::message::{ExchangeId, Reader, Writer};

/// The version of the note, behind the number of the protocol, by which the note differs from those that an
/// application keeps with codes of its own.
const NOTE_VERSION: u8 = 1;
/// The group member conveyed the code.
const MEANS_CONVEYED: u8 = 1;
/// The group member obtained the code.
const MEANS_OBTAINED: u8 = 2;

/// The longest note: the number of the protocol, the version, the means, the exchange, and the key reference
/// behind its length.
const LONGEST_NOTE: usize =
    size_of::<u16>() + 2 * size_of::<u8>() + 2 * size_of::<u32>() + size_of::<u8>() + MAX_HASH_LENGTH;
const _: () = assert!(LONGEST_NOTE <= MAX_CODE_NOTE_LENGTH);

/// How a group member came to a bootstrapping code that led to a new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeMeans {
    /// It conveyed the code of the new device to the host.
    Conveyed,
    /// It obtained the code from the host.
    Obtained,
}

/// Who brought the code of a new device (`membership-request.md` 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeOrigin {
    /// The group member.
    pub member: KeyReference,
    /// Whether it conveyed the code to the host or obtained it there.
    pub means: CodeMeans,
}

/// The note that [`crate::MembershipHost`] keeps with each code that a group member brings. The logical device
/// gives it back with the new device that came with the code, also after a restart
/// ([`cpb::device::requests::AdmissionRequest::code_note`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeNote {
    /// Who brought the code, which the application shows with the new device.
    pub origin: CodeOrigin,
    /// The exchange in which it did, by which that group member asks what has become of the code.
    pub exchange: ExchangeId,
}

impl CodeNote {
    /// Reads the note of an admission request.
    ///
    /// `None` for an empty note and for one that a [`crate::MembershipHost`] of this version did not write: no
    /// group member is known to have brought the code. The application then says that it does not know how the
    /// code came to the host, unless it knows that from a note of its own (`membership-request.md` 4.3).
    #[must_use]
    pub fn read(note: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(note);
        if reader.u16()? != MEMBERSHIP_REQUEST || reader.u8()? != NOTE_VERSION {
            return None;
        }
        let means = match reader.u8()? {
            MEANS_CONVEYED => CodeMeans::Conveyed,
            MEANS_OBTAINED => CodeMeans::Obtained,
            _ => return None,
        };
        let exchange = reader.exchange()?;
        let length = usize::from(reader.u8()?);
        let member = KeyReference::new(reader.bytes(length)?).filter(|member| *member != KeyReference::NONE)?;
        reader.rest().is_empty().then_some(Self { origin: CodeOrigin { member, means }, exchange })
    }

    /// Writes the note into `place` and gives its bytes; `None` never, as the place has room for the longest one.
    pub(crate) fn write<'p>(&self, place: &'p mut [u8; MAX_CODE_NOTE_LENGTH]) -> Option<&'p [u8]> {
        let mut writer = Writer::new(place);
        writer.u16(MEMBERSHIP_REQUEST)?;
        writer.u8(NOTE_VERSION)?;
        writer.u8(match self.origin.means {
            CodeMeans::Conveyed => MEANS_CONVEYED,
            CodeMeans::Obtained => MEANS_OBTAINED,
        })?;
        writer.u32(self.exchange.boot_count)?;
        writer.u32(self.exchange.exchange_number)?;
        writer.u8(self.origin.member.length())?;
        writer.bytes(self.origin.member.as_bytes())?;
        let written = writer.written();
        place.get(..written)
    }
}
