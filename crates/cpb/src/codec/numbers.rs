// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The named numbers of the message format (format 2.4) and the version the core speaks
//! (format 1, 3.2).

use core::fmt;
use core::num::NonZeroU32;

/// A number that is counted from 1: that of a group state, a host number, a boot count, that of a transfer
/// or of a data packet (format 2.4). 0 is none of them: where there may be no number yet, an `Option` says so.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Number(NonZeroU32);

impl Number {
    /// The first number, 1.
    pub const FIRST: Self = Self(NonZeroU32::MIN);
    /// The last number, 2^32 - 1.
    pub const LAST: Self = Self(NonZeroU32::MAX);

    /// The number `value`; `None` for 0.
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        match NonZeroU32::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The number as the messages and the interface write it.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// The number after this one; `None` after [`Self::LAST`].
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// 0 is refused.
impl TryFrom<u32> for Number {
    type Error = NotANumber;

    fn try_from(value: u32) -> Result<Self, NotANumber> {
        Self::new(value).ok_or(NotANumber)
    }
}

/// 0 was given for a [`Number`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotANumber;

impl fmt::Debug for Number {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The place of a line in a group state, counted from 0 (format 2.4, 5). [`u16::MAX`] is none: a group state
/// has at most `max_members` lines.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct LineIndex(u16);

impl LineIndex {
    /// `last_line_index`: the largest line index (format 2.4).
    pub const LAST: Self = Self(MAX_MEMBERS - 1);

    /// The line index `value`; `None` for one no group state has.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value > Self::LAST.0 { None } else { Some(Self(value)) }
    }

    /// The first line of a group state, which every group state has (format 6.1).
    pub const FIRST: Self = Self(0);

    /// The line at `position`, counted from 0.
    pub(crate) fn at(position: usize) -> Option<Self> {
        u16::try_from(position).ok().and_then(Self::new)
    }

    /// The line after this one.
    pub(crate) const fn next(self) -> Option<Self> {
        Self::new(self.0.saturating_add(1))
    }

    /// The lines of a group state of `line_count` lines, in order.
    pub(crate) fn all_of(line_count: u16) -> impl Iterator<Item = Self> {
        (0..line_count).map(Self)
    }

    /// Whether a group state of `line_count` lines has it.
    pub(crate) const fn is_below(self, line_count: u16) -> bool {
        self.0 < line_count
    }

    /// The line index as the messages and the interface write it.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl From<LineIndex> for u16 {
    fn from(index: LineIndex) -> Self {
        index.0
    }
}

impl From<LineIndex> for usize {
    fn from(index: LineIndex) -> Self {
        Self::from(index.0)
    }
}

impl From<LineIndex> for u64 {
    fn from(index: LineIndex) -> Self {
        Self::from(index.0)
    }
}

impl fmt::Debug for LineIndex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
impl Number {
    /// The number `value`, which a test knows to be one.
    pub(crate) const fn of(value: u32) -> Self {
        match Self::new(value) {
            Some(number) => number,
            None => panic!("0 is no number"),
        }
    }

    /// The number `more` after this one.
    pub(crate) const fn plus(self, more: u32) -> Self {
        Self(self.0.saturating_add(more))
    }

    /// The number `fewer` before this one, which a test knows to be one.
    pub(crate) const fn minus(self, fewer: u32) -> Self {
        Self::of(self.0.get().saturating_sub(fewer))
    }

    /// The numbers from this one to `last`.
    pub(crate) fn up_to(self, last: Self) -> impl Iterator<Item = Self> {
        (self.get()..=last.get()).map(Self::of)
    }
}

#[cfg(test)]
impl LineIndex {
    /// The line index `value`, which a test knows to be one.
    pub(crate) const fn of(value: u16) -> Self {
        match Self::new(value) {
            Some(index) => index,
            None => panic!("no group state has the line"),
        }
    }

    /// The line indexes `values`, which a test knows to be such.
    pub(crate) fn each_of(values: &[u16]) -> Vec<Self> {
        values.iter().copied().map(Self::of).collect()
    }
}

/// The major specification version on the wire (format 1, A.7).
pub const OWN_MAJOR_VERSION: u8 = 1;
/// The minor specification version on the wire (format 1, A.7).
pub const OWN_MINOR_VERSION: u8 = 0;

/// `Nsalt`: length in bytes of the salt of a display name (format 2.4).
pub(crate) const SALT_LENGTH: usize = 32;
/// `Ncode`: length in bytes of the secret of a bootstrapping code (format 2.4).
pub(crate) const CODE_SECRET_LENGTH: usize = 32;
/// `Nkp`: length in bytes of a key pointer (format 2.4).
pub(crate) const KEY_POINTER_LENGTH: usize = 8;
/// `max_members`: the most lines of a group state (format 2.4).
pub(crate) const MAX_MEMBERS: u16 = 65_535;

/// `max_tail_length`: the most bytes that later minor versions add to one message; each message inside
/// another one has a tail of its own (format 3.3).
pub(crate) const MAX_TAIL_LENGTH: usize = 256;
/// The epoch a new group is created with (format 11.2).
pub(crate) const FIRST_EPOCH: u16 = 0;
/// `max_epoch`: the greatest epoch number (format 2.4).
pub(crate) const MAX_EPOCH: u16 = 65_535;
/// `min_session_lifetime`: the smallest `max_session_lifetime`, in seconds (format 2.4).
pub(crate) const MIN_SESSION_LIFETIME: u32 = 1;
/// `first_group_state_number`: the group state number of the first group state of each epoch
/// (format 2.4).
pub(crate) const FIRST_GROUP_STATE_NUMBER: Number = Number::FIRST;
/// `first_host_number`: the host number of the first group state certificate of a group state (format 2.4).
pub(crate) const FIRST_HOST_NUMBER: Number = Number::FIRST;
/// `first_boot_count`: the boot count of the first session of a device (format 2.4).
pub(crate) const FIRST_BOOT_COUNT: Number = Number::FIRST;
/// `closure_state_number`: the group state number of a group closure (format 2.4).
pub(crate) const CLOSURE_STATE_NUMBER: u32 = u32::MAX;

/// Whether `number` is one a group state has: from `first_group_state_number`, below
/// `closure_state_number` (format 6.1, 13.1).
pub(crate) const fn is_group_state_number(number: Number) -> bool {
    number.get() < CLOSURE_STATE_NUMBER
}

/// `max_line_list_entries`: the most line indexes in the `list` form of a line set (format 2.4).
pub(crate) const MAX_LINE_LIST_ENTRIES: usize = 4096;
/// `max_line_runs`: the most runs in the `runs` form of a line set (format 2.4).
pub(crate) const MAX_LINE_RUNS: usize = 2047;
/// `max_path_hashes`: the most hashes in the path of an inclusion proof (format 2.4).
pub(crate) const MAX_PATH_HASHES: usize = 16;
/// `max_display_name_length`: the longest display name, in bytes (format 2.4).
pub const MAX_DISPLAY_NAME_LENGTH: usize = 255;
/// `max_payload_length`: the longest payload of a data packet, in bytes (format 2.4).
pub const MAX_PAYLOAD_LENGTH: usize = 1024;
/// `min_pbkdf_iterations`: the fewest PBKDF2 iterations for a short bootstrapping code (format 2.4).
pub const MIN_PBKDF_ITERATIONS: u32 = 1000;
/// `max_pbkdf_iterations`: the most PBKDF2 iterations for a short bootstrapping code (format 2.4).
pub const MAX_PBKDF_ITERATIONS: u32 = 100_000;
/// The iteration count of F in SESPAKE, which suite 0x0005 uses (format 8.6, 13.1).
pub(crate) const SESPAKE_PBKDF_ITERATIONS: u32 = 2000;
/// `max_short_code_failures` (format 2.4).
pub(crate) const MAX_SHORT_CODE_FAILURES: u32 = 20;
/// `max_short_code_failures_in_a_row` (format 2.4).
pub(crate) const MAX_SHORT_CODE_FAILURES_IN_A_ROW: u32 = 5;
/// `max_short_code_window`, in seconds (format 2.4).
pub(crate) const MAX_SHORT_CODE_WINDOW_SECONDS: u32 = 900;

/// The most elements of a list whose maximum is one per group member: the lines of a full
/// group state, the names of `DisplayNames` (format 13.1).
pub(crate) const MAX_MEMBER_LIST_ELEMENTS: usize = 65_535;
/// The most owner key updates in a list: one per epoch (format 13.1).
pub(crate) const MAX_OWNER_KEY_UPDATE_ELEMENTS: usize = 65_535;
/// The most entries of `own_line` of a `HostLine` and of a group state update packet (format 13.1).
pub(crate) const MAX_OWN_LINE_ELEMENTS: usize = 1;
/// The most neighbors of a proof of absence (format 6.8, 13.1).
pub(crate) const MAX_ABSENCE_NEIGHBORS: usize = 2;
/// The smallest display name, in bytes (format 5: `DisplayName<1..max_display_name_length>`).
pub(crate) const MIN_DISPLAY_NAME_LENGTH: usize = 1;
/// The smallest label of the derived inputs, in bytes (format 10.1: `label<1..2^8-1>`).
pub(crate) const MIN_LABEL_LENGTH: usize = 1;
/// The smallest transfer number (format 9.5).
pub(crate) const MIN_TRANSFER_NUMBER: Number = Number::FIRST;
/// The smallest packet number of a data packet (format 9.5).
pub const MIN_PACKET_NUMBER: Number = Number::FIRST;
/// The smallest `max_transfer_length` (format 9.5).
pub(crate) const MIN_TRANSFER_LENGTH: u32 = 1;
/// `end_of_transfer` of a data packet that is not the last (format 9.5).
pub(crate) const NOT_END_OF_TRANSFER: u8 = 0;
/// `end_of_transfer` of the last data packet of a transfer (format 9.5).
pub(crate) const END_OF_TRANSFER: u8 = 1;
/// The fewest bytes of the plaintext of a packet (format 9.1).
#[cfg(test)]
pub(crate) const MIN_PACKET_PLAINTEXT_LENGTH: usize = 1;
/// The reserved cipher suite at the start of the content a new device announcement and a short
/// code announcement sign (format 3.4, 8.2).
pub(crate) const NO_SUITE: u16 = 0x0000;

/// The largest value a list length of one byte holds: `2^8-1` (format 2.2).
pub(crate) const ONE_BYTE_LIST_CEILING: usize = 0xFF;
/// The largest value a list length of two bytes holds: `2^16-1` (format 2.2).
pub(crate) const TWO_BYTE_LIST_CEILING: usize = 0xFFFF;
