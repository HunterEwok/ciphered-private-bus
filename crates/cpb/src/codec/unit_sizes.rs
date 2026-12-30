// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The sizes of format 13.4 in every suite, and every message read back from its bytes.

use serde_json::Value;

use super::unit_samples::{Samples, VecSink, list_of, size};
use super::*;

/// One size per suite, in the order of [`REGISTERED_SUITES`]; `None` where the suite has no such
/// message (format 13.4, "none").
type PerSuite = [Option<usize>; SUITE_COUNT];

/// The number of registered suites.
const SUITE_COUNT: usize = REGISTERED_SUITES.len();
/// The largest number of owner key updates and of hashes of an inclusion path measured: enough to
/// see that each adds its own size and nothing else.
const TRIED_UPDATES: usize = 2;
const TRIED_PATH_HASHES: usize = 2;
/// Inclusion paths in a `HostLine`: of the host's line and the receiver's line, or of the host's
/// line and the two neighbors of the receiver's missing line.
const PATHS_WITH_THE_RECEIVERS_LINE: usize = 2;
const PATHS_WITH_TWO_NEIGHBORS: usize = 3;

/// The same size in every suite where the suite has the message.
fn all(sizes: [usize; SUITE_COUNT]) -> PerSuite {
    sizes.map(Some)
}

/// The size of the sample packet whose content `is_kind` picks.
fn sample_packet(s: Samples, is_kind: fn(&PacketContent<'static>) -> bool) -> usize {
    let content = s.packet_contents().into_iter().find(is_kind).unwrap();
    s.packet_size(&content)
}

fn check(name: &str, expected: PerSuite, measure: impl Fn(Samples) -> Option<usize>) {
    for (suite, expected) in REGISTERED_SUITES.into_iter().zip(expected) {
        let measured = measure(Samples::new(suite));
        assert_eq!(measured, expected, "{name} in suite {:#06x}", suite.value());
    }
}

#[test]
fn group_state_messages_have_the_sizes_of_13_4() {
    check("GroupState", all([448, 32_734, 14_628, 14_708, 702, 448]), |s| Some(size(s.suite, &s.group_state(1))));
    check("OwnerKeyConfirmation", all([237, 16_363, 9854, 9870, 427, 237]), |s| {
        Some(size(s.suite, &s.owner_key_confirmation()))
    });
    check("OwnerKeyUpdate", all([271, 16_397, 9888, 9920, 461, 271]), |s| Some(size(s.suite, &s.owner_key_update())));
    check("GroupClosure", all([239, 16_365, 9856, 9872, 429, 239]), |s| Some(size(s.suite, &s.group_closure())));
    check("GroupStateCertificate with empty sets", all([194, 2533, 5966, 7300, 257, 194]), |s| {
        Some(size(s.suite, &s.certificate()))
    });
    check("GroupStateLine", all([103, 1350, 1990, 2646, 102, 103]), |s| Some(size(s.suite, &s.line())));
    for hashes in 0..=MAX_PATH_HASHES {
        check("InclusionProof", all([4, 4, 4, 4, 4, 4]), |s| {
            Some(size(s.suite, &s.proof(LineIndex::FIRST, hashes)) - s.lengths.hash * hashes)
        });
    }
}

#[test]
fn session_messages_have_the_sizes_of_13_4() {
    check("SessionAnnouncement", all([174, 3681, 4570, 6256, 173, 174]), |s| {
        Some(size(s.suite, &s.session_announcement()))
    });
    check("AddressedSessionAnnouncement", all([303, 4865, 5754, 7920, 301, 303]), |s| {
        Some(size(s.suite, &s.addressed_announcement()))
    });
    check("CopiedKeyEvidence, least", all([620, 8847, 16_353, 20_397, 743, 620]), |s| {
        Some(size(s.suite, &s.evidence(false)))
    });
    check("CopiedKeyEvidence, most", all([878, 11_215, 18_721, 23_725, 999, 878]), |s| {
        Some(size(s.suite, &s.evidence(true)))
    });
    check("KeyNotInGroup", all([71, 71, 71, 103, 71, 71]), |s| Some(size(s.suite, &s.key_not_in_group())));
    for hashes in 0..=TRIED_PATH_HASHES {
        check("AnnouncementWithLine", all([294, 5048, 6577, 8919, 292, 294]), |s| {
            Some(size(s.suite, &s.announcement_with_line(hashes)) - s.lengths.hash * hashes)
        });
        check("AnnouncementWithState", all([736, 37_776, 21_199, 23_621, 988, 736]), |s| {
            Some(size(s.suite, &s.announcement_with_state(hashes)) - s.lengths.hash * hashes)
        });
    }
    let per_update = all([271, 16_397, 9888, 9920, 461, 271]);
    for updates in 0..=TRIED_UPDATES {
        for hashes in 0..=TRIED_PATH_HASHES {
            check("HostLine with the receiver's line", all([677, 35_457, 18_631, 20_023, 929, 677]), |s| {
                let measured = size(s.suite, &s.host_line(updates, hashes, true));
                let update = s.owner_key_update();
                Some(
                    measured
                        - updates * size(s.suite, &update)
                        - PATHS_WITH_THE_RECEIVERS_LINE * s.lengths.hash * hashes,
                )
            });
            check("HostLine with two neighbors", all([642, 34_175, 16_709, 17_477, 895, 642]), |s| {
                let measured = size(s.suite, &s.host_line(updates, hashes, false));
                Some(
                    measured
                        - updates * size(s.suite, &s.owner_key_update())
                        - PATHS_WITH_TWO_NEIGHBORS * s.lengths.hash * hashes,
                )
            });
        }
    }
    check("OwnerKeyUpdate in a HostLine", per_update, |s| Some(size(s.suite, &s.owner_key_update())));
}

#[test]
fn bootstrapping_messages_have_the_sizes_of_13_4() {
    check("BootstrappingCode", all([172, 155, 2699, 2731, 235, 172]), |s| Some(size(s.suite, &s.bootstrapping_code())));
    check("BootstrappingCodeNamedDevice", all([204, 187, 2731, 2779, 267, 204]), |s| {
        Some(size(s.suite, &s.bootstrapping_code_named_device()))
    });
    check("BootstrappingCodeFromDevice", all([71, 71, 71, 87, 71, 71]), |s| {
        Some(size(s.suite, &s.bootstrapping_code_from_device()))
    });
    check("NewDeviceAnnouncement", all([269, 5023, 6552, 8894, 267, 269]), |s| {
        Some(size(s.suite, &s.new_device_announcement()))
    });
    check("BootstrapHostAnnouncement", all([467, 6259, 10_332, 13_154, 527, 467]), |s| {
        Some(size(s.suite, &s.bootstrap_host_announcement()))
    });
    check("BootstrapDeviceAnnouncement", all([333, 4895, 5784, 7966, 331, 333]), |s| {
        Some(size(s.suite, &s.bootstrap_device_announcement()))
    });
}

/// Writes a short code message, or `None` where the suite has none: writing is then refused.
fn short_code_size<'a, T: Element<'a>>(suite: CipherSuite, message: &T) -> Option<usize> {
    let mut counter = Counter::new();
    message.write(suite, &mut counter).ok().map(|()| counter.total())
}

#[test]
fn short_code_messages_have_the_sizes_of_13_4() {
    check("ShortCodeAnnouncement", [Some(241), Some(4995), Some(6524), Some(8834), Some(223), None], |s| {
        short_code_size(s.suite, &s.short_code_announcement())
    });
    check("ShortCodeHostAnnouncement", [Some(500), Some(6292), Some(10_365), Some(13_203), Some(559), None], |s| {
        short_code_size(s.suite, &s.short_code_host_announcement())
    });
    check("ShortCodeDeviceAnnouncement", [Some(398), Some(4960), Some(5849), Some(8079), Some(363), None], |s| {
        short_code_size(s.suite, &s.short_code_device_announcement())
    });
    check("ShortCodeConfirmation", [Some(103), Some(103), Some(103), Some(167), Some(103), None], |s| {
        short_code_size(s.suite, &s.short_code_confirmation())
    });
    check("ShortCodeDeviceConfirmation", [None, None, None, None, Some(167), None], |s| {
        short_code_size(s.suite, &s.short_code_device_confirmation())
    });
}

#[test]
fn the_group_copy_and_its_proof_have_the_sizes_of_13_4() {
    check("RecoveryKeyProof", all([172, 16_315, 7262, 7278, 299, 172]), |s| {
        Some(size(s.suite, &s.recovery_key_proof()))
    });
    for updates in 0..=TRIED_UPDATES {
        check("GroupCopy", all([185, 16_328, 7275, 7291, 312, 185]), |s| {
            let measured = size(s.suite, &s.group_copy(updates));
            Some(measured - updates * size(s.suite, &s.owner_key_update()) - size(s.suite, &s.full_group_state()))
        });
    }
}

#[test]
fn packets_have_the_sizes_of_13_4() {
    let same = |size| all([size; SUITE_COUNT]);
    check("Setup packet", same(50), |s| Some(sample_packet(s, |content| matches!(content, PacketContent::Setup(_)))));
    check("Data packet of the largest payload", same(1073), |s| {
        Some(sample_packet(s, |content| matches!(content, PacketContent::Data(_))))
    });
    check("Update unavailable packet", same(36), |s| {
        Some(sample_packet(s, |content| matches!(content, PacketContent::UpdateUnavailable(_))))
    });
    check("State request packet", same(40), |s| {
        Some(sample_packet(s, |content| matches!(content, PacketContent::StateRequest(_))))
    });
    for hashes in 0..=TRIED_PATH_HASHES {
        check("Line packet", all([147, 1394, 2034, 2690, 146, 147]), |s| {
            let content = PacketContent::Line(LinePacketContent {
                group_state_number: Number::FIRST,
                line: s.named_line(hashes, 1).line,
            });
            Some(s.packet_size(&content) - s.lengths.hash * hashes)
        });
    }
    for name_length in [1, MAX_DISPLAY_NAME_LENGTH] {
        check("Display name packet", same(74), |s| {
            Some(s.packet_size(&Samples::display_name(name_length)) - name_length)
        });
    }
    check("Evidence packet, least", all([656, 8883, 16_389, 20_433, 779, 656]), |s| {
        Some(s.packet_size(&PacketContent::Evidence(EvidencePacketContent { evidence: s.evidence(false) })))
    });
    check("Evidence packet, most", all([914, 11_251, 18_757, 23_761, 1035, 914]), |s| {
        Some(s.packet_size(&PacketContent::Evidence(EvidencePacketContent { evidence: s.evidence(true) })))
    });
}

/// The sizes of every type, which the format gives beside its text (format 13.4).
const SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/format-schema.json");

/// The size `bound` ("min" or "max") that the format gives the type `name` in each suite.
fn size_in_the_format(name: &str, bound: &str) -> PerSuite {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    let is_named = |described: &&Value| described["name"] == name;
    let sizes = &schema["types"].as_array().unwrap().iter().find(is_named).unwrap()["size"];
    REGISTERED_SUITES.map(|suite| {
        let size = &sizes[format!("{:#06x}", suite.value())][bound];
        Some(usize::try_from(size.as_u64().unwrap()).unwrap())
    })
}

/// The size of `content` alone, without the header and the tag of its packet.
fn content_size(s: Samples, content: &PacketContent<'_>) -> usize {
    let around = PACKET_HEADER_LENGTH.checked_add(s.lengths.aead_tag).unwrap();
    s.packet_size(content).checked_sub(around).unwrap()
}

#[test]
fn names_and_the_full_group_state_have_the_sizes_of_the_format() {
    let name = |s: Samples, length| size(s.suite, &Samples::salted_name(length));
    for length in [1, MAX_DISPLAY_NAME_LENGTH] {
        // The least size has a group name of one byte and no member name.
        check("DisplayNames", size_in_the_format("DisplayNames", "min"), |s| {
            Some(size(s.suite, &s.display_names(length)) - name(s, length) - (length - 1))
        });
    }
    // The least size has no line.
    check("FullGroupState", size_in_the_format("FullGroupState", "min"), |s| {
        Some(size(s.suite, &s.full_group_state()) - size(s.suite, &s.line()) - name(s, 1))
    });
}

#[test]
fn the_contents_of_packets_of_the_host_have_the_sizes_of_the_format() {
    check("CertificatePacketContent", size_in_the_format("CertificatePacketContent", "min"), |s| {
        let certificate = CertificatePacketContent { group_state_certificate: s.certificate() };
        Some(content_size(s, &PacketContent::Certificate(certificate)))
    });
    for updates in 0..=TRIED_UPDATES {
        check("GroupStateUpdatePacketContent", size_in_the_format("GroupStateUpdatePacketContent", "min"), |s| {
            let list = (0..updates).map(|_| s.owner_key_update()).collect::<Vec<_>>();
            let update = GroupStateUpdatePacketContent {
                owner_key_updates: list_of(s.suite, &list, MAX_OWNER_KEY_UPDATE_ELEMENTS),
                ..s.group_state_update()
            };
            // The least size has neither an owner key update nor the line of the receiver.
            let own_line = size(s.suite, &s.receivers_line());
            let more = updates * size(s.suite, &s.owner_key_update()) + own_line;
            Some(content_size(s, &PacketContent::GroupStateUpdate(update)) - more)
        });
    }
    for hashes in 0..=TRIED_PATH_HASHES {
        check("BootstrapPacketContent", size_in_the_format("BootstrapPacketContent", "min"), |s| {
            let bootstrap = BootstrapPacketContent {
                group_state: s.group_state(1),
                host_line: s.line(),
                host_line_proof: s.proof(LineIndex::FIRST, hashes),
            };
            Some(content_size(s, &PacketContent::Bootstrap(bootstrap)) - s.lengths.hash * hashes)
        });
    }
    for (bound, length) in [("min", 1), ("max", MAX_DISPLAY_NAME_LENGTH)] {
        check("BootstrapAckPacketContent", size_in_the_format("BootstrapAckPacketContent", bound), |s| {
            let proposed_display_name = DisplayName(Samples::bytes(length));
            Some(content_size(s, &PacketContent::BootstrapAck(BootstrapAckPacketContent { proposed_display_name })))
        });
    }
}

#[test]
fn every_message_reads_back_to_itself_and_its_bytes() {
    for suite in REGISTERED_SUITES {
        for message in Samples::new(suite).messages() {
            let mut sink = VecSink::default();
            message.encode(suite, &mut sink).unwrap();
            let bytes = sink.0;
            let read = AnyMessage::decode(&bytes, suite).unwrap();
            assert_eq!(read, message, "suite {:#06x}", suite.value());
            let mut again = VecSink::default();
            read.encode(suite, &mut again).unwrap();
            assert_eq!(again.0, bytes);
        }
    }
}

#[test]
fn every_packet_content_reads_back_to_itself_and_its_bytes() {
    for suite in REGISTERED_SUITES {
        for content in Samples::new(suite).packet_contents() {
            let mut sink = VecSink::default();
            content.encode(suite, &mut sink).unwrap();
            let read = PacketContent::decode(&sink.0, suite).unwrap();
            assert_eq!(read, content, "suite {:#06x}", suite.value());
            let mut again = VecSink::default();
            read.encode(suite, &mut again).unwrap();
            assert_eq!(again.0, sink.0);
        }
    }
}

/// What the test below does to one byte: every bit of it flipped.
const FLIPPED: u8 = 0xFF;

/// Reads every cut of `bytes` and every copy with one byte changed, with `read`, which says whether
/// the bytes read; none may panic. A cut of a message never reads; a packet content may end in
/// bytes of its own length, as a data packet's payload does. Beside the proofs of `mod proofs`,
/// which try every input of a few bytes, this reaches every field of every sample.
fn read_every_cut_and_change(bytes: &[u8], cut_reads: bool, read: impl Fn(&[u8]) -> bool) {
    for at in 0..bytes.len() {
        let read_cut = read(&bytes[..at]);
        assert!(cut_reads || !read_cut, "a cut at {at} of {} bytes reads", bytes.len());
        let mut changed = bytes.to_vec();
        changed[at] ^= FLIPPED;
        let _ = read(&changed);
    }
}

#[test]
fn every_cut_and_every_changed_byte_of_a_sample_reads_without_panic() {
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        for message in samples.messages() {
            let mut sink = VecSink::default();
            message.encode(suite, &mut sink).unwrap();
            read_every_cut_and_change(&sink.0, false, |bytes| AnyMessage::decode(bytes, suite).is_ok());
        }
        for content in samples.packet_contents() {
            let mut sink = VecSink::default();
            content.encode(suite, &mut sink).unwrap();
            read_every_cut_and_change(&sink.0, true, |bytes| PacketContent::decode(bytes, suite).is_ok());
        }
    }
}
