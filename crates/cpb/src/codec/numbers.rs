// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The named numbers of the message format (format 2.4) and the version the core speaks
//! (format 1, 3.2).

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
pub(crate) const FIRST_GROUP_STATE_NUMBER: u32 = 1;
/// `closure_state_number`: the group state number of a group closure (format 2.4).
pub(crate) const CLOSURE_STATE_NUMBER: u32 = u32::MAX;

/// Whether `number` is one a group state has: from `first_group_state_number`, below
/// `closure_state_number` (format 6.1, 13.1).
pub(crate) const fn is_group_state_number(number: u32) -> bool {
    number >= FIRST_GROUP_STATE_NUMBER && number < CLOSURE_STATE_NUMBER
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
pub(crate) const MIN_TRANSFER_NUMBER: u32 = 1;
/// The smallest packet number of a data packet (format 9.5).
pub const MIN_PACKET_NUMBER: u32 = 1;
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
