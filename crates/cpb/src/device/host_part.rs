// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The host part of a build (`api.md` 2.7): the functions of a device that hosts a group, with which
//! the group owner manages it.
//!
//! Everything the core holds only on such a device holds a [`HostPart`] too, whose value a build
//! without the feature `host` cannot make. So the compiler knows that such a build never has any of it,
//! and leaves out the code that handles it. No other file of the core reads the feature.
//! The unit tests of the core have the part always: in most of them one core is the host of the others. The
//! core without it is run by the tests of the C interface.

use super::failure::Failure;
use crate::status::Status;

/// The section of the parts a build may leave out.
const SECTION_BUILDS: &core::ffi::CStr = c"api 2.7";

/// What a build with the host part makes a [`HostPart`] of.
#[cfg(any(test, feature = "host"))]
type Witness = ();

/// What a build without the host part would make a [`HostPart`] of: it has no value.
#[cfg(not(any(test, feature = "host")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Witness {}

/// That this build has the host part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostPart(Witness);

impl HostPart {
    /// The host part of this build, if it has one.
    #[cfg(any(test, feature = "host"))]
    pub(crate) const OF_THIS_BUILD: Option<Self> = Some(Self(()));

    /// The host part of this build, if it has one.
    #[cfg(not(any(test, feature = "host")))]
    pub(crate) const OF_THIS_BUILD: Option<Self> = None;

    /// The host part of this build, for what only a host does at `location`.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_NOT_BUILT` in a build without it.
    pub(super) fn required(location: &'static core::ffi::CStr) -> Result<Self, Failure> {
        Self::OF_THIS_BUILD.ok_or_else(|| Failure::new(Status::NotBuilt, SECTION_BUILDS, location))
    }
}
