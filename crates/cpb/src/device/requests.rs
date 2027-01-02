// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The admission requests as the group owner sees them on the host (format 8.5, `api.md` 8.3): each
//! one is a new device that the host has bootstrapped, which waits until the group owner adds it to
//! a draft or refuses it.

use super::Core;
use super::approved::ApprovedChange;
use super::failure::{Failure, here};
use super::log::KeyReference;
use super::manage::{Manager, Step, Subject};
use crate::codec::label;
use crate::status::Status;

/// The section of the admission requests.
const SECTION_REQUESTS: &core::ffi::CStr = c"format 8.5";

/// One admission request, `cpb_admission_request`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionRequest<'a> {
    /// The key reference of the new device.
    pub device: KeyReference,
    /// Its public key.
    pub device_key: &'a [u8],
    /// The name it proposed; it decides nothing.
    pub proposed_display_name: &'a [u8],
    /// The code number of its bootstrapping code, which names the request.
    pub code_number: &'a [u8],
    /// The note the application kept with that code (`cpb_core_set_code_note`); empty if it kept none.
    pub code_note: &'a [u8],
}

impl Core<'_> {
    /// The admission request at `position` in the order of bootstrapping, from 0: one whose record is
    /// written (`cpb_core_get_admission_request`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_EMPTY` past the last request; `CPB_STATUS_NOT_HOST` on a device that does not host the
    /// group; `CPB_STATUS_WRONG_STATE` after the group closure; `CPB_STATUS_STOPPED` once stopped.
    pub fn admission_request(&self, position: u32) -> Result<AdmissionRequest<'_>, Status> {
        self.check_admitting().map_err(|failure| failure.status)?;
        let slot = self.request_at(position).ok_or(Status::Empty)?;
        self.request_state(slot).ok_or(Status::Internal)
    }

    /// The admission request made with the bootstrapping code of `code_number`, whose device a draft
    /// adds (format 11.3).
    pub(super) fn admission_request_of(&self, code_number: &[u8]) -> Option<AdmissionRequest<'_>> {
        self.request_state(self.request_by_number(code_number)?)
    }

    /// Refuses a new device: takes its line out of the draft, if the draft adds it, deletes the admission
    /// request with `code_number` and forgets the session of the device
    /// (`cpb_core_drop_admission_request`).
    ///
    /// # Errors
    ///
    /// As [`Self::admission_request`]; `CPB_STATUS_INVALID_ARGUMENT` for a code number of no request the
    /// core holds; `CPB_STATUS_WRONG_STATE` for a device that a group state approved and not yet taken adds.
    pub fn drop_admission_request(&mut self, code_number: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.check_admitting().and_then(|()| {
                let unknown = || Failure::new(Status::InvalidArgument, SECTION_REQUESTS, here!());
                let slot = core.request_by_number(code_number).ok_or_else(unknown)?;
                let device = core.request_state(slot).map(|request| request.device).ok_or_else(unknown)?;
                if core.approval_adds(&device)? {
                    return Err(Failure::new(Status::WrongState, SECTION_REQUESTS, here!()));
                }
                core.remove_refused_device(&device)?;
                core.delete_request(slot, true);
                core.step(SECTION_REQUESTS, here!());
                Ok(())
            });
            core.finish_management(result)
        })
    }

    /// Whether a group state that is being approved, or was approved and is not taken yet, has a line of the
    /// new device `device`.
    fn approval_adds(&self, device: &KeyReference) -> Result<bool, Failure> {
        let Some(change) = self.management.change.filter(|change| change.subject == Subject::GroupState) else {
            return Ok(false);
        };
        if change.step == Step::Salting {
            return self.draft_adds(device);
        }
        let ApprovedChange::GroupState { full, .. } = self.approved_change()? else { return Ok(false) };
        for line in &full.lines {
            let line = line.map_err(|_| Failure::new(Status::Internal, SECTION_REQUESTS, here!()))?;
            if self.reference(label::KEY_REFERENCE, line.member_key)? == *device {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether this device is one whose group owner decides on new devices: the host, or a device that
    /// is to become it and has no session.
    fn check_admitting(&self) -> Result<(), Failure> {
        match self.manager_now(SECTION_REQUESTS)? {
            Manager::Host { .. } | Manager::WithoutState { .. } => Ok(()),
            Manager::MemberWithCopy { .. } => Err(Failure::new(Status::NotHost, SECTION_REQUESTS, here!())),
        }
    }
}
