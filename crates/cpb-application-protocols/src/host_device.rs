// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host of Membership Request needs of its CPB logical device, and [`Core`] as one.

use cpb::device::Core;
use cpb::device::log::KeyReference;
use cpb::device::names::{GroupStateSource, Rule};

use cpb::status::Status;

use crate::logical_device::LogicalDevice;
use crate::membership_note::CodeNote;

/// Why a logical device did not open a bootstrapping code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeNotOpened {
    /// The code is open already, or the device that came with it waits for the decision of the group owner.
    OpenAlready,
    /// It holds as many codes as it can.
    NoRoom,
    /// The bytes are no such code.
    Malformed,
    /// The cipher suite of the group has no such codes.
    NotInSuite,
    /// Another reason.
    Other(Status),
}

impl CodeNotOpened {
    /// The status of the logical device that means the same.
    #[must_use]
    pub const fn status(self) -> Status {
        match self {
            Self::OpenAlready | Self::Malformed => Status::InvalidArgument,
            Self::NoRoom => Status::Capacity,
            Self::NotInSuite => Status::NotInSuite,
            Self::Other(status) => status,
        }
    }

    /// Reads the refusal of the core: `rule` is the one in its log record of the last error
    /// ([`Core::last_error`]). A code that is open already breaks no rule, and one whose device waits for
    /// the decision has been used once; the bytes of a code break one of the others.
    #[must_use]
    pub fn of_core(status: Status, rule: Rule) -> Self {
        match (status, rule) {
            (Status::InvalidArgument, Rule::None | Rule::Once) => Self::OpenAlready,
            (Status::InvalidArgument, _) => Self::Malformed,
            (Status::Capacity, _) => Self::NoRoom,
            (Status::NotInSuite, _) => Self::NotInSuite,
            (status, _) => Self::Other(status),
        }
    }
}

/// A new device that waits for the decision of the group owner (format 8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitingDevice {
    /// The new device.
    pub device: KeyReference,
    /// What [`CodeNote::read`] reads from the note that was kept with its bootstrapping code.
    pub note: Option<CodeNote>,
}

/// The CPB logical device of a host as [`crate::MembershipHost`] uses it (`api.md` 7). [`Core`] is one; a
/// program that reaches the core another way, or a test, brings its own.
pub trait HostDevice: LogicalDevice {
    /// Issues a bootstrapping code that names no new device, open for `valid_seconds`, into `out`, which has
    /// room for it; its length and its number on this host.
    ///
    /// # Errors
    ///
    /// Why it did not.
    fn issue_code(&mut self, now: u64, valid_seconds: u32, out: &mut [u8]) -> Result<(usize, u32), CodeNotOpened>;

    /// Opens the code of a new device; its number on this host.
    ///
    /// # Errors
    ///
    /// Why it did not.
    fn accept_code(&mut self, now: u64, valid_seconds: u32, code: &[u8]) -> Result<u32, CodeNotOpened>;

    /// Opens the short code of a new device; its number on this host.
    ///
    /// # Errors
    ///
    /// Why it did not.
    fn enter_short_code(&mut self, now: u64, valid_seconds: u32, digits: &[u8]) -> Result<u32, CodeNotOpened>;

    /// Keeps `note` with an open code: [`Self::waiting_device`] gives it back with the new device that comes with
    /// the code, also after a restart. It is written in one record with that device (`cpb_core_set_code_note`).
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn set_code_note(&mut self, code_id: u32, note: &[u8]) -> Result<(), Status>;

    /// Closes an open code.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn revoke_code(&mut self, now: u64, code_id: u32) -> Result<(), Status>;

    /// The new device at `position`, from 0, among those that wait for the decision of the group owner;
    /// `None` past the last.
    ///
    /// # Errors
    ///
    /// The status of the logical device while it cannot tell.
    fn waiting_device(&self, position: u32) -> Result<Option<WaitingDevice>, Status>;

    /// The most new devices that can wait (`max_admission_requests`).
    fn max_waiting_devices(&self) -> u32;

    /// The group member at `position`, from 0, in the group state it hosts; `None` past the last.
    ///
    /// # Errors
    ///
    /// The status of the logical device while it cannot tell.
    fn group_member(&self, position: u16) -> Result<Option<KeyReference>, Status>;

    /// Suspends a group member.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn suspend_member(&mut self, now: u64, member: &KeyReference) -> Result<(), Status>;

    /// Lifts the suspension of a group member.
    ///
    /// # Errors
    ///
    /// The status of the logical device.
    fn cancel_suspension(&mut self, now: u64, member: &KeyReference) -> Result<(), Status>;
}

/// Why the last call of `core` opened no code.
fn not_opened(core: &Core<'_>, status: Status) -> CodeNotOpened {
    CodeNotOpened::of_core(status, core.last_error().map_or(Rule::None, |record| record.rule))
}

/// What is at a position, or nothing past the last.
fn at_position<T>(found: Result<T, Status>) -> Result<Option<T>, Status> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(Status::Empty) => Ok(None),
        Err(status) => Err(status),
    }
}

impl HostDevice for Core<'_> {
    fn issue_code(&mut self, now: u64, valid_seconds: u32, out: &mut [u8]) -> Result<(usize, u32), CodeNotOpened> {
        self.issue_bootstrapping_code(now, valid_seconds, None, out).map_err(|status| not_opened(self, status))
    }

    fn accept_code(&mut self, now: u64, valid_seconds: u32, code: &[u8]) -> Result<u32, CodeNotOpened> {
        self.accept_bootstrapping_code(now, valid_seconds, code).map_err(|status| not_opened(self, status))
    }

    fn enter_short_code(&mut self, now: u64, valid_seconds: u32, digits: &[u8]) -> Result<u32, CodeNotOpened> {
        Core::enter_short_code(self, now, valid_seconds, digits).map_err(|status| not_opened(self, status))
    }

    fn set_code_note(&mut self, code_id: u32, note: &[u8]) -> Result<(), Status> {
        Core::set_code_note(self, code_id, note)
    }

    fn revoke_code(&mut self, now: u64, code_id: u32) -> Result<(), Status> {
        self.revoke_bootstrapping_code(now, code_id)
    }

    fn waiting_device(&self, position: u32) -> Result<Option<WaitingDevice>, Status> {
        let request = at_position(self.admission_request(position))?;
        Ok(request.map(|request| WaitingDevice { device: request.device, note: CodeNote::read(request.code_note) }))
    }

    fn max_waiting_devices(&self) -> u32 {
        self.config().limits().max_admission_requests
    }

    fn group_member(&self, position: u16) -> Result<Option<KeyReference>, Status> {
        let line = at_position(self.whole_group_state_line(GroupStateSource::Hosted, position))?;
        Ok(line.map(|line| line.device))
    }

    fn suspend_member(&mut self, now: u64, member: &KeyReference) -> Result<(), Status> {
        Core::suspend_member(self, now, member.as_bytes())
    }

    fn cancel_suspension(&mut self, now: u64, member: &KeyReference) -> Result<(), Status> {
        Core::cancel_suspension(self, now, member.as_bytes())
    }
}
