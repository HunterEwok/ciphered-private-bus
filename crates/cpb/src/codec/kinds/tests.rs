// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `kinds`.

use super::*;

#[test]
fn reserved_values_are_unknown() {
    for reserved in [0x00, 0x06, 0x11, 0x13, 0x14, 0x15, 0x16, 0x22, 0xFF] {
        assert_eq!(MessageKind::from_value(reserved), None);
    }
    assert_eq!(PacketKind::from_value(0x00), None);
    assert_eq!(PacketKind::from_value(0x0B), None);
    assert_eq!(Exchange::from_value(0x00), None);
    assert_eq!(Exchange::from_value(0x04), None);
}

/// Format 13.1: 27 message kinds and 10 packet kinds are used.
#[test]
fn counts_of_kinds() {
    const MESSAGE_KINDS_USED: usize = 27;
    const PACKET_KINDS_USED: usize = 10;
    assert_eq!(MessageKind::ALL.len(), MESSAGE_KINDS_USED);
    assert_eq!(PacketKind::ALL.len(), PACKET_KINDS_USED);
    for kind in MessageKind::ALL {
        assert_eq!(MessageKind::from_value(kind.value()), Some(*kind));
    }
    for kind in PacketKind::ALL {
        assert_eq!(PacketKind::from_value(kind.value()), Some(*kind));
    }
}
