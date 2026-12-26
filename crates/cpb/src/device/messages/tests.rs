// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `messages`.

use super::*;
use crate::codec::REGISTERED_SUITES;

/// `SessionAnnouncement` in each registered suite (format 13.4).
const SESSION_ANNOUNCEMENT_SIZES: [usize; 6] = [174, 3681, 4570, 6256, 173, 174];
/// `AddressedSessionAnnouncement` in each registered suite (format 13.4).
const ADDRESSED_SIZES: [usize; 6] = [303, 4865, 5754, 7920, 301, 303];
/// `AnnouncementWithLine` with a `SessionAnnouncement`, without permissions and path hashes
/// (format 13.4).
const WITH_LINE_BASE: [usize; 6] = [294, 5048, 6577, 8919, 292, 294];
/// `AnnouncementWithState` with a `SessionAnnouncement`, without permissions and path hashes
/// (format 13.4).
const WITH_STATE_BASE: [usize; 6] = [736, 37_776, 21_199, 23_621, 988, 736];
/// `CopiedKeyEvidence` in each registered suite, shortest and longest (format 13.4).
const EVIDENCE_SIZES: [(usize, usize); 6] =
    [(620, 878), (8847, 11_215), (16_353, 18_721), (20_397, 23_725), (743, 999), (620, 878)];
/// `GroupStateCertificate` with empty sets (format 13.4).
const CERTIFICATE_SIZES: [usize; 6] = [194, 2533, 5966, 7300, 257, 194];
/// Bytes of an empty line set: its three lengths.
const EMPTY_LINE_SET: usize = 6;
/// The largest data packet in every suite (format 9.5).
const LONGEST_DATA_PACKET: usize = 1073;

#[test]
fn the_lengths_are_those_of_13_4() {
    for (position, suite) in REGISTERED_SUITES.into_iter().enumerate() {
        assert_eq!(session_announcement_length(suite), SESSION_ANNOUNCEMENT_SIZES[position]);
        assert_eq!(addressed_announcement_length(suite), ADDRESSED_SIZES[position]);
        // The longest adds, to the base with a session announcement, the longest line set and
        // path in place of empty ones and the addressed announcement in place of the other.
        let extra_set = longest_line_set().checked_sub(EMPTY_LINE_SET).unwrap();
        let extra_path = longest_proof(suite).checked_sub(FOUR_BYTES).unwrap();
        let extra_announcement =
            addressed_announcement_length(suite).checked_sub(session_announcement_length(suite)).unwrap();
        let base = WITH_LINE_BASE[position];
        assert_eq!(
            longest_announcement_with_line(suite),
            base.checked_add(extra_set)
                .unwrap()
                .checked_add(extra_path)
                .unwrap()
                .checked_add(extra_announcement)
                .unwrap()
        );
        assert_eq!(
            longest_announcement_with_state(suite),
            WITH_STATE_BASE[position].checked_add(extra_set).unwrap().checked_add(extra_path).unwrap()
        );
        assert_eq!(
            (copied_key_evidence_length(suite, false), longest_copied_key_evidence(suite)),
            EVIDENCE_SIZES[position]
        );
        let extra_sets = extra_set.checked_mul(2).unwrap();
        assert_eq!(longest_certificate(suite), CERTIFICATE_SIZES[position].checked_add(extra_sets).unwrap());
        assert_eq!(longest_data_packet(suite), LONGEST_DATA_PACKET);
    }
}
