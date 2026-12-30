// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The lengths of the messages the core makes and takes whole, from which the areas that hold
//! them are sized (format 7, 9, 13.4; `api.md` 2.2). A message the core takes is held whole up to
//! the largest of its kind in this minor version with the longest tail of it and of each message inside
//! (format 3.3). A message made here has no tail of its own, but it passes on group states and
//! announcements as they came, with theirs.

use crate::codec::{CipherSuite, MAX_PAYLOAD_LENGTH, MESSAGE_HEADER_LENGTH, PACKET_HEADER_LENGTH};

use super::bootstrap_exchange::{
    device_answer_length, host_answer_length, longest_bootstrap_ack, longest_bootstrap_packet,
    longest_bootstrapping_message, new_device_announcement_length,
};
use super::group::{
    GROUP_STATE_TAILS, LONGEST_SALTED_NAME, OWN_TAIL, group_length, group_state_length, longest_line, longest_line_set,
    longest_proof, with_tails,
};
use super::short_code_exchange;

/// Bytes of an epoch, a line index or a `CipherSuite` (format 4.1, 5).
const TWO_BYTES: usize = 2;
/// Bytes of a boot count, a group state number, a transfer number or a host number.
const FOUR_BYTES: usize = 4;
/// Bytes of the kind at the start of the content of a packet (format 9.4).
const PACKET_KIND_LENGTH: usize = 1;
/// Bytes of `named_party` of a display name packet (format 9.15).
const NAMED_PARTY_LENGTH: usize = 1;
/// Bytes of the fixed fields of a data packet after its kind: the group state number, the
/// transfer number, the packet number and `end_of_transfer` (format 9.5).
const DATA_FIELDS: usize = FOUR_BYTES + FOUR_BYTES + FOUR_BYTES + 1;
/// The most neighbors of a proof of absence (format 6.8).
const ABSENCE_NEIGHBORS: usize = 2;
/// The tails of the two announcements in a `CopiedKeyEvidence` (format 7.3).
pub(super) const ANNOUNCED_TAILS: usize = OWN_TAIL + OWN_TAIL;

/// Bytes of a `SessionAnnouncement` of `suite` (format 7.1, 13.4).
#[must_use]
pub(crate) fn session_announcement_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [TWO_BYTES, lengths.hash, lengths.session_key, FOUR_BYTES, lengths.device_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of an `AddressedSessionAnnouncement` of `suite` (format 7.2, 13.4).
#[must_use]
pub(crate) fn addressed_announcement_length(suite: CipherSuite) -> usize {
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
pub(crate) fn longest_announcement_with_line(suite: CipherSuite) -> usize {
    [TWO_BYTES, FOUR_BYTES, longest_line(suite), longest_proof(suite), addressed_announcement_length(suite)]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `AnnouncementWithState` of `suite`: the longest group state of this minor
/// version, the longest line and proof and a session announcement (format 7.6, 13.4).
#[must_use]
pub(crate) fn longest_announcement_with_state(suite: CipherSuite) -> usize {
    [group_state_length(suite), longest_line(suite), longest_proof(suite), session_announcement_length(suite)]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of a `CopiedKeyEvidence` of `suite` whose two announcements are both addressed or both
/// not (format 7.3, 13.4): its shortest and its longest.
#[must_use]
pub(crate) fn copied_key_evidence_length(suite: CipherSuite, addressed: bool) -> usize {
    let announcement =
        if addressed { addressed_announcement_length(suite) } else { session_announcement_length(suite) };
    let announced = group_length(suite).saturating_add(announcement);
    [TWO_BYTES, suite.lengths().device_key, announced, announced]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `CopiedKeyEvidence` of `suite` (format 7.3, 13.4).
#[must_use]
pub(crate) fn longest_copied_key_evidence(suite: CipherSuite) -> usize {
    copied_key_evidence_length(suite, true)
}

/// Bytes of the longest `GroupStateCertificate` of `suite`: two of the longest line sets (format
/// 6.7, 13.4).
#[must_use]
pub(crate) fn longest_certificate(suite: CipherSuite) -> usize {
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
pub(crate) fn packet_length(suite: CipherSuite, content: usize) -> usize {
    PACKET_HEADER_LENGTH.saturating_add(content).saturating_add(suite.lengths().aead_tag)
}

/// Bytes of the longest line packet of `suite` (format 9.13).
#[must_use]
pub(crate) fn longest_line_packet(suite: CipherSuite) -> usize {
    let content = [PACKET_KIND_LENGTH, FOUR_BYTES, longest_line(suite), longest_proof(suite)]
        .into_iter()
        .fold(0, usize::saturating_add);
    packet_length(suite, content)
}

/// Bytes of the longest display name packet of `suite` (format 9.15).
#[must_use]
pub(crate) fn longest_display_name_packet(suite: CipherSuite) -> usize {
    let content = [PACKET_KIND_LENGTH, FOUR_BYTES, NAMED_PARTY_LENGTH, LONGEST_SALTED_NAME]
        .into_iter()
        .fold(0, usize::saturating_add);
    packet_length(suite, content)
}

/// Bytes of the longest data packet of `suite` (format 9.5).
#[must_use]
pub(crate) fn longest_data_packet(suite: CipherSuite) -> usize {
    packet_length(suite, PACKET_KIND_LENGTH.saturating_add(DATA_FIELDS).saturating_add(MAX_PAYLOAD_LENGTH))
}

/// Bytes of the longest certificate packet of `suite` (format 9.6).
#[must_use]
pub(crate) fn longest_certificate_packet(suite: CipherSuite) -> usize {
    packet_length(suite, PACKET_KIND_LENGTH.saturating_add(longest_certificate(suite)))
}

/// Bytes of the longest evidence packet of `suite` (format 9.14).
#[must_use]
pub(crate) fn longest_evidence_packet(suite: CipherSuite) -> usize {
    packet_length(suite, PACKET_KIND_LENGTH.saturating_add(longest_copied_key_evidence(suite)))
}

/// Bytes of the own line of the receiver and of the proof of absence beside it, at their longest:
/// a `NamedLine` with an empty proof of absence, or no line with a proof of two neighbors (format
/// 6.8, 7.4, 9.7). `named` says whether the line carries its display name.
fn longest_own_line_or_absence(suite: CipherSuite, named: bool) -> usize {
    let lengths = suite.lengths();
    let name = if named { LONGEST_SALTED_NAME } else { 0 };
    let line = [TWO_BYTES, longest_line(suite), longest_proof(suite), name, TWO_BYTES]
        .into_iter()
        .fold(0, usize::saturating_add);
    let neighbor = lengths.hash.saturating_add(longest_proof(suite));
    let absence = TWO_BYTES.saturating_add(TWO_BYTES).saturating_add(neighbor.saturating_mul(ABSENCE_NEIGHBORS));
    line.max(absence)
}

/// Bytes of the longest group state update packet of `suite` that this version of the library
/// makes and takes: one within one epoch, with no owner key update (format 9.7, 13.4).
#[must_use]
pub(crate) fn longest_update_packet(suite: CipherSuite) -> usize {
    let content = [
        PACKET_KIND_LENGTH,
        FOUR_BYTES,
        FOUR_BYTES,
        group_state_length(suite),
        LONGEST_SALTED_NAME,
        longest_line(suite),
        longest_proof(suite),
        longest_own_line_or_absence(suite, true),
        longest_certificate(suite),
    ]
    .into_iter()
    .fold(0, usize::saturating_add);
    packet_length(suite, content)
}

/// Bytes of the longest `HostLine` of `suite` that this version of the library makes and takes:
/// one within one epoch, with no owner key update (format 7.4, 13.4).
#[must_use]
pub(crate) fn longest_host_line(suite: CipherSuite) -> usize {
    [
        FOUR_BYTES,
        group_state_length(suite),
        longest_line(suite),
        longest_proof(suite),
        longest_own_line_or_absence(suite, false),
    ]
    .into_iter()
    .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest message the core makes with `suite`, the tails of what it passes on included.
#[must_use]
pub(crate) fn longest_message_sent(suite: CipherSuite) -> usize {
    [
        longest_announcement_with_line(suite),
        with_tails(longest_announcement_with_state(suite), GROUP_STATE_TAILS),
        with_tails(longest_copied_key_evidence(suite), ANNOUNCED_TAILS),
        with_tails(longest_evidence_packet(suite), ANNOUNCED_TAILS),
        longest_line_packet(suite),
        longest_display_name_packet(suite),
        longest_data_packet(suite),
        new_device_announcement_length(suite),
        device_answer_length(suite),
        short_code_exchange::announcement_length(suite),
        short_code_exchange::device_message_length(suite),
        longest_bootstrap_ack(suite),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
}

/// Bytes of the longest message the host makes with `suite` beyond those of any device: the
/// certificate packet, the group state update packet, the `HostLine` and the messages of bootstrapping;
/// none for a device that hosts no member. The tails of the group state it passes on are included.
#[must_use]
pub(crate) fn longest_host_message_sent(suite: CipherSuite, hosted_members: u16) -> usize {
    if hosted_members == 0 {
        return 0;
    }
    [
        longest_certificate_packet(suite),
        with_tails(longest_update_packet(suite), GROUP_STATE_TAILS),
        with_tails(longest_host_line(suite), GROUP_STATE_TAILS),
        host_answer_length(suite),
        short_code_exchange::host_announcement_length(suite),
        short_code_exchange::confirmation_length(suite),
        with_tails(longest_bootstrap_packet(suite), GROUP_STATE_TAILS),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
}

/// Bytes of the longest message the core takes whole with `suite`, every tail of it included; a packet has
/// none of its own.
#[must_use]
pub(crate) fn longest_message_taken(suite: CipherSuite) -> usize {
    [
        // Its own tail and that of the announcement.
        with_tails(longest_announcement_with_line(suite), OWN_TAIL + OWN_TAIL),
        with_tails(longest_announcement_with_state(suite), OWN_TAIL + GROUP_STATE_TAILS + OWN_TAIL),
        with_tails(longest_copied_key_evidence(suite), OWN_TAIL + ANNOUNCED_TAILS),
        with_tails(longest_evidence_packet(suite), OWN_TAIL + ANNOUNCED_TAILS),
        longest_line_packet(suite),
        longest_display_name_packet(suite),
        longest_data_packet(suite),
        // The tail of the certificate.
        with_tails(longest_certificate_packet(suite), OWN_TAIL),
        with_tails(longest_update_packet(suite), GROUP_STATE_TAILS + OWN_TAIL),
        with_tails(longest_host_line(suite), OWN_TAIL + GROUP_STATE_TAILS),
        with_tails(longest_bootstrapping_message(suite), OWN_TAIL),
        with_tails(longest_bootstrap_packet(suite), GROUP_STATE_TAILS),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
}

#[cfg(test)]
mod tests;
