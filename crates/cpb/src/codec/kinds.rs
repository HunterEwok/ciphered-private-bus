// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Message kinds, packet kinds and key exchanges (format 3.1, 9.4, 10.2; A.1, A.2, A.6).

macro_rules! wire_enum {
    (
        $(#[$doc:meta])*
        $name:ident : $repr:ty {
            $( $(#[$vdoc:meta])* $variant:ident = $value:literal ),+ $(,)?
        }
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vdoc])* $variant ),+
        }

        impl $name {
            /// Every value, in order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The value on the wire.
            #[must_use]
            pub const fn value(self) -> $repr {
                match self {
                    $(Self::$variant => $value),+
                }
            }

            /// The kind of a value on the wire, or `None` for a reserved or unassigned value.
            #[must_use]
            pub const fn from_value(value: $repr) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

wire_enum! {
    /// `MessageKind` (format 3.1, A.1). The values 0x00, 0x06 and 0x15 are reserved.
    MessageKind: u8 {
        /// `group_state` (format 6.1).
        GroupState = 0x01,
        /// `full_group_state` (format 6.4).
        FullGroupState = 0x02,
        /// `display_names` (format 6.3).
        DisplayNames = 0x03,
        /// `group_closure` (format 6.6).
        GroupClosure = 0x04,
        /// `owner_key_update` (format 6.5).
        OwnerKeyUpdate = 0x05,
        /// `group_state_certificate` (format 6.7).
        GroupStateCertificate = 0x07,
        /// `session_announcement` (format 7.1).
        SessionAnnouncement = 0x08,
        /// `addressed_session_announcement` (format 7.2).
        AddressedSessionAnnouncement = 0x09,
        /// `copied_key_evidence` (format 7.3).
        CopiedKeyEvidence = 0x0A,
        /// `bootstrapping_code` (format 8.1).
        BootstrappingCode = 0x0B,
        /// `bootstrapping_code_named_device` (format 8.1).
        BootstrappingCodeNamedDevice = 0x0C,
        /// `bootstrapping_code_from_device` (format 8.1).
        BootstrappingCodeFromDevice = 0x0D,
        /// `new_device_announcement` (format 8.2).
        NewDeviceAnnouncement = 0x0E,
        /// `bootstrap_host_announcement` (format 8.3).
        BootstrapHostAnnouncement = 0x0F,
        /// `bootstrap_device_announcement` (format 8.4).
        BootstrapDeviceAnnouncement = 0x10,
        /// `admission_request` (format 8.5).
        AdmissionRequest = 0x11,
        /// `packet` (format 9.1).
        Packet = 0x12,
        /// `owner_request` (format 11.3).
        OwnerRequest = 0x13,
        /// `host_response` (format 11.4).
        HostResponse = 0x14,
        /// `owner_request_authorization` (format 11.3).
        OwnerRequestAuthorization = 0x16,
        /// `host_line` (format 7.4).
        HostLine = 0x17,
        /// `announcement_with_line` (format 7.5).
        AnnouncementWithLine = 0x18,
        /// `short_code_announcement` (format 8.6).
        ShortCodeAnnouncement = 0x19,
        /// `short_code_host_announcement` (format 8.6).
        ShortCodeHostAnnouncement = 0x1A,
        /// `short_code_device_announcement` (format 8.6).
        ShortCodeDeviceAnnouncement = 0x1B,
        /// `short_code_confirmation` (format 8.6).
        ShortCodeConfirmation = 0x1C,
        /// `key_not_in_group` (format 7.6).
        KeyNotInGroup = 0x1D,
        /// `announcement_with_state` (format 7.6).
        AnnouncementWithState = 0x1E,
        /// `short_code_device_confirmation` (format 8.6).
        ShortCodeDeviceConfirmation = 0x1F,
    }
}

wire_enum! {
    /// `PacketKind` (format 9.4, A.2). The value 0 is reserved.
    PacketKind: u8 {
        /// `setup` (format 9.5).
        Setup = 0x01,
        /// `data` (format 9.5).
        Data = 0x02,
        /// `certificate` (format 9.6).
        Certificate = 0x03,
        /// `group_state_update` (format 9.7).
        GroupStateUpdate = 0x04,
        /// `bootstrap` (format 9.9).
        Bootstrap = 0x05,
        /// `bootstrap_ack` (format 9.9).
        BootstrapAck = 0x06,
        /// `update_unavailable` (format 9.8).
        UpdateUnavailable = 0x07,
        /// `state_request` (format 9.11).
        StateRequest = 0x08,
        /// `line` (format 9.13).
        Line = 0x09,
        /// `evidence` (format 9.14).
        Evidence = 0x0A,
    }
}

wire_enum! {
    /// `Exchange`: the exchange whose keys a `KeyContext` derives (format 10.2, A.6).
    Exchange: u8 {
        /// `pair`: two sessions of the group.
        Pair = 1,
        /// `bootstrapping`: a bootstrapping code.
        Bootstrapping = 2,
        /// `short_code`: a short bootstrapping code.
        ShortCode = 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_values_are_unknown() {
        for reserved in [0x00, 0x06, 0x15, 0x20, 0xFF] {
            assert_eq!(MessageKind::from_value(reserved), None);
        }
        assert_eq!(PacketKind::from_value(0x00), None);
        assert_eq!(PacketKind::from_value(0x0B), None);
        assert_eq!(Exchange::from_value(0x00), None);
        assert_eq!(Exchange::from_value(0x04), None);
    }

    /// Format 13.1: 29 message kinds and 10 packet kinds are used.
    #[test]
    fn counts_of_kinds() {
        const MESSAGE_KINDS_USED: usize = 29;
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
}
