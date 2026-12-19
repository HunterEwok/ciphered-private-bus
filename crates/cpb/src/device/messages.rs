// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The lengths of the messages the core makes and takes whole, from which the areas that hold
//! them are sized (format 7, 9, 13.4; `api.md` 2.2). A message the core takes is held whole up to
//! the largest of its kind in this minor version and [`TAIL_ALLOWANCE`] more (format 3.3).

use crate::codec::{CipherSuite, MAX_PAYLOAD_LENGTH, MESSAGE_HEADER_LENGTH, PACKET_HEADER_LENGTH};

use super::group::{LONGEST_SALTED_NAME, TAIL_ALLOWANCE, group_length, longest_line, longest_line_set, longest_proof};

/// Bytes of an epoch, a line index or a `CipherSuite` (format 4.1, 5).
const TWO_BYTES: usize = 2;
/// Bytes of a boot count, a group state number, a transfer number or a host number.
const FOUR_BYTES: usize = 4;
/// Bytes of the kind at the start of the content of a packet (format 9.4).
const PACKET_KIND_LENGTH: usize = 1;
/// Bytes of the fixed fields of a data packet after its kind: the group state number, the
/// transfer number, the packet number and `end_of_transfer` (format 9.5).
const DATA_FIELDS: usize = FOUR_BYTES + FOUR_BYTES + FOUR_BYTES + 1;

/// Bytes of a `SessionAnnouncement` of `suite` (format 7.1, 13.4).
#[must_use]
pub fn session_announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [TWO_BYTES, lengths.hash, lengths.session_key, FOUR_BYTES, lengths.device_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of an `AddressedSessionAnnouncement` of `suite` (format 7.2, 13.4).
#[must_use]
pub fn addressed_announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [
        TWO_BYTES,
        lengths.hash,
        lengths.session_key,
        FOUR_BYTES,
        lengths.hash,
        lengths.hash,
        lengths.encapsulation,
        lengths.device_signature,
    ]
    .into_iter()
    .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `AnnouncementWithLine` of `suite`: an addressed session announcement with
/// the longest line and proof (format 7.5, 13.4).
#[must_use]
pub fn longest_announcement_with_line(suite: CipherSuite) -> usize {
    [FOUR_BYTES, longest_line(suite), longest_proof(suite), addressed_announcement_length(suite)]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `GroupStateCertificate` of `suite`: two of the longest line sets (format
/// 6.7, 13.4).
#[must_use]
pub fn longest_certificate(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [
        TWO_BYTES,
        group_length(suite),
        FOUR_BYTES,
        TWO_BYTES,
        FOUR_BYTES,
        longest_line_set(),
        longest_line_set(),
        lengths.device_signature,
    ]
    .into_iter()
    .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of a packet whose content is `content` bytes (format 9.1): the header, the content and
/// the tag.
#[must_use]
pub fn packet_length(suite: CipherSuite, content: usize) -> usize {
    PACKET_HEADER_LENGTH.saturating_add(content).saturating_add(suite.lengths().aead_tag)
}

/// Bytes of the longest line packet of `suite` (format 9.13).
#[must_use]
pub fn longest_line_packet(suite: CipherSuite) -> usize {
    let content = [PACKET_KIND_LENGTH, FOUR_BYTES, longest_line(suite), longest_proof(suite), LONGEST_SALTED_NAME]
        .into_iter()
        .fold(0, usize::saturating_add);
    packet_length(suite, content)
}

/// Bytes of the longest data packet of `suite` (format 9.5).
#[must_use]
pub fn longest_data_packet(suite: CipherSuite) -> usize {
    packet_length(suite, PACKET_KIND_LENGTH.saturating_add(DATA_FIELDS).saturating_add(MAX_PAYLOAD_LENGTH))
}

/// Bytes of the longest certificate packet of `suite` (format 9.6).
#[must_use]
pub fn longest_certificate_packet(suite: CipherSuite) -> usize {
    packet_length(suite, PACKET_KIND_LENGTH.saturating_add(longest_certificate(suite)))
}

/// Bytes of the longest message the core makes with `suite`.
#[must_use]
pub fn longest_message_sent(suite: CipherSuite) -> usize {
    [longest_announcement_with_line(suite), longest_line_packet(suite), longest_data_packet(suite)]
        .into_iter()
        .max()
        .unwrap_or(0)
}

/// Bytes of the longest message the core takes whole with `suite`, its tail included.
#[must_use]
pub fn longest_message_taken(suite: CipherSuite) -> usize {
    [
        longest_announcement_with_line(suite),
        longest_line_packet(suite),
        longest_data_packet(suite),
        longest_certificate_packet(suite),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
    .saturating_add(TAIL_ALLOWANCE)
}

#[cfg(test)]
mod tests;
