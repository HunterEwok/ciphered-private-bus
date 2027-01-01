// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a call of the core that fails says about its cause (`api.md` 9.2): the status, the rule of
//! the specification and the section that states it, the code underneath, and the place in the
//! source of the library. A failure holds no key, no payload and no display name.

use core::ffi::CStr;

use super::names::Rule;
use crate::status::Status;

/// The place in the source of the library that makes it, as static text that ends in a NUL
/// (`api.md` 9.2, `source_location`): the name of the file and the line, never personal data. The
/// folders of the file are left out: no two files that name a place have the same name, and the path
/// a compiler gives begins with the folders of the machine that builds a packaged crate.
macro_rules! here {
    () => {
        const {
            const PLACE: &[u8] =
                $crate::device::failure::without_folders(concat!(file!(), ":", line!(), "\0").as_bytes());
            const TEXT: [u8; PLACE.len()] = $crate::device::failure::copy_of(PLACE);
            match ::core::ffi::CStr::from_bytes_with_nul(&TEXT) {
                Ok(text) => text,
                Err(_) => c"",
            }
        }
    };
}
pub(crate) use here;

/// The bytes of `place`, a path and what follows it, after the last separator of folders, of either
/// kind: the name of the file and what follows it.
#[must_use]
pub const fn without_folders(place: &[u8]) -> &[u8] {
    let mut folders = place;
    while let Some((last, before)) = folders.split_last() {
        if matches!(*last, b'/' | b'\\') {
            break;
        }
        folders = before;
    }
    match place.split_at_checked(folders.len()) {
        Some((_, name)) => name,
        None => place,
    }
}

/// The first `LENGTH` bytes of `bytes`, and zeros after them if they are fewer: a text of its own,
/// so that a program holds it and not the longer text it is taken from.
#[must_use]
pub const fn copy_of<const LENGTH: usize>(bytes: &[u8]) -> [u8; LENGTH] {
    let mut copy = [0; LENGTH];
    let mut places: &mut [u8] = &mut copy;
    let mut rest = bytes;
    while let (Some((place, later)), Some((byte, after))) = (places.split_first_mut(), rest.split_first()) {
        *place = *byte;
        places = later;
        rest = after;
    }
    copy
}

/// `api.md` 2.2: the memory of an object.
pub(crate) const SECTION_MEMORY: &CStr = c"api 2.2";
/// `api.md` 2.3: structure sizes.
pub const SECTION_STRUCTURE_SIZES: &CStr = c"api 2.3";
/// `api.md` A.4: the status of an argument out of its range or a pointer that must not be NULL.
pub const SECTION_ARGUMENTS: &CStr = c"api A.4";
/// `api.md` 2.5: randomness.
pub(crate) const SECTION_RANDOMNESS: &CStr = c"api 2.5";
/// `api.md` 2.6: bytes given and lent in parts.
pub(crate) const SECTION_PARTS: &CStr = c"api 2.6";
/// `api.md` 3.1: the start of a core.
pub const SECTION_START: &CStr = c"api 3.1";
/// `api.md` 3.4: the end of a core.
pub(crate) const SECTION_END: &CStr = c"api 3.4";
/// `api.md` 4.2: time.
pub(crate) const SECTION_TIME: &CStr = c"api 4.2";
/// `api.md` 5.1: messages to send.
pub(crate) const SECTION_TRANSMIT: &CStr = c"api 5.1";
/// `api.md` 5.4: signature requests.
pub(crate) const SECTION_SIGNATURES: &CStr = c"api 5.4";
/// Format 7.1: the session announcement and the session.
pub(crate) const SECTION_SESSION: &CStr = c"format 7.1";
/// `api.md` 5.2: records and their confirmation.
pub(crate) const SECTION_RECORDS: &CStr = c"api 5.2";
/// `api.md` 9.3: debug and release.
pub(crate) const SECTION_DIAGNOSTICS: &CStr = c"api 9.3";
/// `api.md` 10: the limits of an object.
pub(crate) const SECTION_LIMITS: &CStr = c"api 10";
/// Format 4.11: the cipher suites a device supports.
pub const SECTION_SUITES: &CStr = c"format 4.11";
/// Format 13.2: numbers that do not wrap.
pub(crate) const SECTION_NUMBERS: &CStr = c"format 13.2";
/// `api.md` 7.4: the removal of a device from the group.
pub(crate) const SECTION_REMOVAL: &CStr = c"api 7.4";

/// Why a call of the core did not do what it was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The status the call returns.
    pub status: Status,
    /// The rule of the specification involved, [`Rule::None`] where the status says it all.
    pub rule: Rule,
    /// The document and section of the rule.
    pub section: &'static CStr,
    /// The place in the source of the library that found it.
    pub source_location: &'static CStr,
    /// The code of the failure underneath, such as the code the application gave to
    /// `confirm_store`; 0 if none.
    pub underlying_code: i32,
}

impl Failure {
    /// A failure with `status`, stated by `section`, found at `source_location`.
    #[must_use]
    pub const fn new(status: Status, section: &'static CStr, source_location: &'static CStr) -> Self {
        Self { status, rule: Rule::None, section, source_location, underlying_code: 0 }
    }

    /// The same failure, naming `rule`.
    #[must_use]
    pub const fn with_rule(self, rule: Rule) -> Self {
        Self { rule, ..self }
    }

    /// The same failure, with the code of the failure underneath.
    #[must_use]
    pub const fn with_underlying_code(self, underlying_code: i32) -> Self {
        Self { underlying_code, ..self }
    }
}
