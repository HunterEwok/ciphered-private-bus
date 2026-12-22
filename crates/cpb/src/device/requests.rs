// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The admission requests as the group owner sees them on the host (format 8.5, `api.md` 8.3): each
//! one is a new device that the host has bootstrapped, which waits until the group owner adds it to
//! a draft or refuses it.

use super::Core;
use super::failure::{Failure, here};
use super::log::KeyReference;
use super::manage::Manager;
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
}

impl Core<'_> {
    /// The admission request at `position` in the order of bootstrapping
    /// (`cpb_core_get_admission_request`). This core bootstraps no device, so it holds none.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_EMPTY` past the last request; `CPB_STATUS_NOT_HOST` on a device that does not host the
    /// group; `CPB_STATUS_GROUP_CLOSED` after the group closure; `CPB_STATUS_STOPPED` once stopped.
    pub fn admission_request(&self, _position: u32) -> Result<AdmissionRequest<'_>, Status> {
        self.check_admitting().map_err(|failure| failure.status)?;
        Err(Status::Empty)
    }

    /// Refuses a new device: deletes the admission request with `code_number`
    /// (`cpb_core_drop_admission_request`).
    ///
    /// # Errors
    ///
    /// As [`Self::admission_request`]; `CPB_STATUS_INVALID_ARGUMENT` for a code number of no request the
    /// core holds.
    pub fn drop_admission_request(&mut self, _code_number: &[u8]) -> Result<(), Status> {
        let unknown = Failure::new(Status::InvalidArgument, SECTION_REQUESTS, here!());
        let result = self.check_admitting().and(Err(unknown));
        self.finish(result)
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
