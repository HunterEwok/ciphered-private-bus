// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Message kinds, packet kinds and key exchanges (format 3.1, 9.4, 10.2; A.1, A.2, A.6).

macro_rules! wire_enum {
    (
        $(#[$doc:meta])*
        $visibility:vis $name:ident : $repr:ty {
            $( $(#[$vdoc:meta])* $variant:ident = $value:literal ),+ $(,)?
        }
        $(all $(#[$all:meta])+)?
        $(read $(#[$read:meta])+)?
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        $visibility enum $name {
            $( $(#[$vdoc])* $variant ),+
        }

        impl $name {
            /// Every value, in order.
            $($(#[$all])+)?
            $visibility const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The value on the wire.
            #[must_use]
            $visibility const fn value(self) -> $repr {
                match self {
                    $(Self::$variant => $value),+
                }
            }

            /// The kind of a value on the wire, or `None` for a reserved or unassigned value.
            #[must_use]
            $($(#[$read])+)?
            $visibility const fn from_value(value: $repr) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

wire_enum! {
    /// `MessageKind` (format 3.1, A.1). The values 0x00, 0x06, 0x11 and 0x13 to 0x16
    /// are reserved.
    #[non_exhaustive]
    pub MessageKind: u8 {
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
        /// `packet` (format 9.1).
        Packet = 0x12,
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
        /// `group_copy` (format 11.5).
        GroupCopy = 0x20,
        /// `recovery_key_proof` (format 6.9).
        RecoveryKeyProof = 0x21,
        /// `owner_key_confirmation` (format 6.10).
        OwnerKeyConfirmation = 0x22,
    }
}

wire_enum! {
    /// `PacketKind` (format 9.4, A.2). The value 0 is reserved.
    pub(crate) PacketKind: u8 {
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
        /// `display_name` (format 9.15).
        DisplayName = 0x0B,
    }
    // The library never goes through the kinds.
    all #[cfg(test)]
}

wire_enum! {
    /// `NamedParty`: whose name a display name packet carries (format 9.15).
    pub(crate) NamedParty: u8 {
        /// `sender`.
        Sender = 1,
        /// `receiver`.
        Receiver = 2,
        /// `group`.
        Group = 3,
    }
    // The library never goes through the parties.
    all #[cfg(test)]
}

wire_enum! {
    /// `Exchange`: the exchange whose keys a `KeyContext` derives (format 10.2, A.6).
    pub(crate) Exchange: u8 {
        /// `pair`: two sessions of the group.
        Pair = 1,
        /// `bootstrapping`: a bootstrapping code.
        Bootstrapping = 2,
        /// `short_code`: a short bootstrapping code.
        ShortCode = 3,
    }
    // The library only writes an exchange.
    all #[cfg(test)]
    read #[cfg(test)]
}

#[cfg(test)]
mod tests;
