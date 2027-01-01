// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The enumerations of the header that the core gives or takes, with their values and names
//! (`include/cpb.h`; `api.md` Appendix A). A value that names none of them is refused where it is
//! taken.

/// What the core is in its group (`cpb_role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// No group yet.
    Outside,
    /// The device on which the group owner creates the group, or that is to become the host with a group copy, before
    /// the first group state it hosts: it holds no session and takes nothing from the network (format 11.2, 11.6).
    HostWithoutGroupState,
    /// Bootstrapped: knows the group, but no group state names it yet (goal 2).
    NewDevice,
    /// A group member.
    Member,
    /// The host of the group: the group owner approved on it the group state it holds. An owner key update that was
    /// not made on it, or a `HostLine` whose group state names another host, ends the role at once
    /// (`CPB_EVENT_HOST_LOST`).
    Host,
    /// The host that took the group closure: it only brings group members that fell behind to the epoch of the group
    /// closure (goal 10, format 6.6).
    HostAfterClosure,
    /// Takes no further step in this group (goals 8 and 10).
    Stopped,
}

impl Role {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 7] = [
        Self::Outside,
        Self::HostWithoutGroupState,
        Self::NewDevice,
        Self::Member,
        Self::Host,
        Self::HostAfterClosure,
        Self::Stopped,
    ];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Outside => 0,
            Self::HostWithoutGroupState => 6,
            Self::NewDevice => 1,
            Self::Member => 2,
            Self::Host => 3,
            Self::HostAfterClosure => 5,
            Self::Stopped => 4,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Outside => "CPB_ROLE_OUTSIDE",
            Self::HostWithoutGroupState => "CPB_ROLE_HOST_WITHOUT_GROUP_STATE",
            Self::NewDevice => "CPB_ROLE_NEW_DEVICE",
            Self::Member => "CPB_ROLE_MEMBER",
            Self::Host => "CPB_ROLE_HOST",
            Self::HostAfterClosure => "CPB_ROLE_HOST_AFTER_CLOSURE",
            Self::Stopped => "CPB_ROLE_STOPPED",
        }
    }
}

/// Why a core stopped (`cpb_stop_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopReason {
    /// Not stopped.
    None,
    /// The core holds evidence that its own device key is copied (goal 8).
    OwnKeyCopied,
    /// The core took the group closure as a group member or as a device that has been bootstrapped (goal 10). The
    /// host does not stop: it reports `CPB_EVENT_GROUP_CLOSED` (format 6.6).
    GroupClosed,
    /// A later group state the group owner approved does not name the device's key, with the proof that the key is
    /// absent: in a `HostLine` (format 7.4, 7.6) or in a group state update packet (format 9.7). It returns to the
    /// group only by bootstrapping with a new device key (goal 2).
    Removed,
    /// The boot count reached its largest value and the last session ended (format 13.2).
    BootCountExhausted,
}

impl StopReason {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 5] =
        [Self::None, Self::OwnKeyCopied, Self::GroupClosed, Self::Removed, Self::BootCountExhausted];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::None => 0,
            Self::OwnKeyCopied => 1,
            Self::GroupClosed => 3,
            Self::Removed => 5,
            Self::BootCountExhausted => 4,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "CPB_STOP_NONE",
            Self::OwnKeyCopied => "CPB_STOP_OWN_KEY_COPIED",
            Self::GroupClosed => "CPB_STOP_GROUP_CLOSED",
            Self::Removed => "CPB_STOP_REMOVED",
            Self::BootCountExhausted => "CPB_STOP_BOOT_COUNT_EXHAUSTED",
        }
    }
}

/// Where a private key is (`cpb_key_location`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLocation {
    /// The core holds the private key and signs itself; the key is a secret record.
    InLibrary,
    /// A key store of the platform holds the key (secure element, TPM, security key); the library asks the
    /// application for each signature with a signature request and never sees the private key.
    External,
}

impl KeyLocation {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 2] = [Self::InLibrary, Self::External];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::InLibrary => 0,
            Self::External => 1,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InLibrary => "CPB_KEY_IN_LIBRARY",
            Self::External => "CPB_KEY_EXTERNAL",
        }
    }
}

/// Which group state the core reads for the application (`cpb_group_state_source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupStateSource {
    /// The group state that the host holds.
    Hosted,
    /// The group state of the group copy that the device took to become the host, until it is the host. Its
    /// epoch may be earlier than the latest one of the copy.
    Copy,
    /// The draft, until the group owner has approved it.
    Draft,
}

impl GroupStateSource {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 3] = [Self::Hosted, Self::Copy, Self::Draft];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Hosted => 1,
            Self::Copy => 2,
            Self::Draft => 3,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hosted => "CPB_GROUP_STATE_SOURCE_HOSTED",
            Self::Copy => "CPB_GROUP_STATE_SOURCE_COPY",
            Self::Draft => "CPB_GROUP_STATE_SOURCE_DRAFT",
        }
    }
}

/// How much of the cause an error description shows (`cpb_diagnostics_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticsMode {
    /// Debug in a debug build of the library, release in a release build. The default.
    FollowBuild,
    /// A description holds a short polite message; the cause is in the log record only.
    Release,
    /// A description holds the message and under it the cause: status, check, section of the specification and
    /// underlying code.
    Debug,
}

impl DiagnosticsMode {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 3] = [Self::FollowBuild, Self::Release, Self::Debug];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::FollowBuild => 0,
            Self::Release => 1,
            Self::Debug => 2,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FollowBuild => "CPB_DIAGNOSTICS_FOLLOW_BUILD",
            Self::Release => "CPB_DIAGNOSTICS_RELEASE",
            Self::Debug => "CPB_DIAGNOSTICS_DEBUG",
        }
    }
}

/// The weight of a log record (`cpb_log_level`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    /// A call failed or the core stopped in its group.
    Error,
    /// The core dropped something it held, for example a key after too many failed packets (format 9.10).
    Warning,
    /// The core discarded a message (format 3.5). Expected on a network the attacker controls.
    Notice,
    /// A step of the core, for tracing. Queued only in debug mode.
    Debug,
}

impl LogLevel {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 4] = [Self::Error, Self::Warning, Self::Notice, Self::Debug];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Notice => 2,
            Self::Debug => 3,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Error => "CPB_LOG_ERROR",
            Self::Warning => "CPB_LOG_WARNING",
            Self::Notice => "CPB_LOG_NOTICE",
            Self::Debug => "CPB_LOG_DEBUG",
        }
    }
}

/// The rule of the specification a log record names, its check (`cpb_check`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rule {
    /// No rule of the specification; see the status.
    None,
    /// The major version differs from the core's own (format 3.2, 3.6).
    MajorVersion,
    /// A message kind or packet kind the core does not know (format 3.5).
    UnknownKind,
    /// A cipher suite the core does not implement or the group does not use (format 3.5, 4.1).
    CipherSuite,
    /// The length field disagrees with the bytes delivered (format 3.5, 12).
    Length,
    /// A malformed list, a value outside its field, or bytes beyond the last field (format 2.2, 3.3, 3.5).
    Malformed,
    /// A signature does not verify (format 3.4).
    Signature,
    /// Decap rejected an encapsulation (format 4.9).
    Decapsulation,
    /// No key of the core opens the packet (format 9.3).
    PacketKey,
    /// The packet kind does not belong to the exchange or direction of its key (format 9.4).
    PacketKindForKey,
    /// A key reached Nfail and was dropped (format 9.10).
    FailedAuthenticationLimit,
    /// An addressed message names another session or device (format 7.2, 8.3).
    Addressee,
    /// The group state gives the sender no permission (goal 7).
    Permission,
    /// The sender is suspended (goal 9).
    Suspension,
    /// No group state certificate yet in this session, and the sender is not the host (goal 9).
    CertificateFirst,
    /// The packet is for another session of the receiver, or from a session of the sender older than the one held
    /// (goal 7).
    Session,
    /// The packet was made under another group state, or a group state or group state certificate is older than the
    /// one held (goals 2, 9; format 6.7).
    GroupStateNumber,
    /// A group state differs from one accepted under the same number (goal 2).
    ConflictingGroupState,
    /// A message of another epoch than the one the core can take (goal 10, format 6.5).
    Epoch,
    /// A transfer or packet number at or below a threshold of the receiver (goal 4).
    Threshold,
    /// A packet beyond the transfer length or the receiver's limit (goal 4).
    TransferLength,
    /// A packet taken before (goal 7, format 9.12).
    Once,
    /// The device holds evidence or a reference that the sender's key is copied (goal 8).
    CopiedKey,
    /// The core holds the group closure: a group member takes nothing further, and the host takes no group state,
    /// `HostLine` or packet (goal 10, format 6.6).
    GroupClosed,
    /// The core takes no step in its group (goals 2, 8 and 10; format 6.6, 7.3, 7.6).
    Stopped,
    /// A line does not lead to the signed root (format 6.2).
    InclusionProof,
    /// A message about a device whose line the core does not hold (format 7.1, 7.3).
    LineNotHeld,
    /// A wrong binder, an unknown or closed bootstrapping code, or a key the code does not name (format 8.2, 8.3).
    BootstrappingCode,
    /// A message that only the host of the group state may make came from another device (format 9.6, 9.8).
    Host,
    /// The group state certificate the core holds revokes the sender's key (goal 8, format 6.7).
    KeyRevoked,
    /// A key confirmation of a short bootstrapping code did not verify, or its window is closed (format 8.6).
    ShortCode,
    /// A proof of absence in a `HostLine` or a group state update packet does not verify (format 6.8, 7.4, 9.7).
    AbsenceProof,
    /// The recovery key that an owner key update or a group closure reveals, or that the application gives, does
    /// not have the recovery key hash of the Group (format 6.5, 6.6, 6.9, 11.1).
    RecoveryKey,
    /// A group state names another host than the group state of the same epoch that the device holds (format 6.1,
    /// 7.4, 9.7).
    OtherHostInEpoch,
    /// The owner key of a group state, or the one that the application gives with an approval, is not the
    /// owner key that the device holds for the epoch; or, in the first approval of an epoch, it is a key that
    /// the group owner already uses for something else (format 6.1, 7.4, 9.7, 11.3).
    OwnerKey,
    /// A table of the core is full (outside the bus: goals, Outside the Bus). For a session announcement: no
    /// room for the session or the boot count of one more device, after which the core may begin a new session
    /// (format 7.5).
    Capacity,
}

impl Rule {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 36] = [
        Self::None,
        Self::MajorVersion,
        Self::UnknownKind,
        Self::CipherSuite,
        Self::Length,
        Self::Malformed,
        Self::Signature,
        Self::Decapsulation,
        Self::PacketKey,
        Self::PacketKindForKey,
        Self::FailedAuthenticationLimit,
        Self::Addressee,
        Self::Permission,
        Self::Suspension,
        Self::CertificateFirst,
        Self::Session,
        Self::GroupStateNumber,
        Self::ConflictingGroupState,
        Self::Epoch,
        Self::Threshold,
        Self::TransferLength,
        Self::Once,
        Self::CopiedKey,
        Self::GroupClosed,
        Self::Stopped,
        Self::InclusionProof,
        Self::LineNotHeld,
        Self::BootstrappingCode,
        Self::Host,
        Self::KeyRevoked,
        Self::ShortCode,
        Self::AbsenceProof,
        Self::RecoveryKey,
        Self::OtherHostInEpoch,
        Self::OwnerKey,
        Self::Capacity,
    ];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::None => 0,
            Self::MajorVersion => 1,
            Self::UnknownKind => 2,
            Self::CipherSuite => 3,
            Self::Length => 4,
            Self::Malformed => 5,
            Self::Signature => 6,
            Self::Decapsulation => 7,
            Self::PacketKey => 8,
            Self::PacketKindForKey => 9,
            Self::FailedAuthenticationLimit => 10,
            Self::Addressee => 11,
            Self::Permission => 12,
            Self::Suspension => 13,
            Self::CertificateFirst => 14,
            Self::Session => 15,
            Self::GroupStateNumber => 16,
            Self::ConflictingGroupState => 17,
            Self::Epoch => 18,
            Self::Threshold => 19,
            Self::TransferLength => 20,
            Self::Once => 21,
            Self::CopiedKey => 22,
            Self::GroupClosed => 23,
            Self::Stopped => 24,
            Self::InclusionProof => 25,
            Self::LineNotHeld => 26,
            Self::BootstrappingCode => 27,
            Self::Host => 28,
            Self::KeyRevoked => 31,
            Self::ShortCode => 32,
            Self::AbsenceProof => 33,
            Self::RecoveryKey => 34,
            Self::OtherHostInEpoch => 35,
            Self::OwnerKey => 36,
            Self::Capacity => 30,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "CPB_CHECK_NONE",
            Self::MajorVersion => "CPB_CHECK_MAJOR_VERSION",
            Self::UnknownKind => "CPB_CHECK_UNKNOWN_KIND",
            Self::CipherSuite => "CPB_CHECK_CIPHER_SUITE",
            Self::Length => "CPB_CHECK_LENGTH",
            Self::Malformed => "CPB_CHECK_MALFORMED",
            Self::Signature => "CPB_CHECK_SIGNATURE",
            Self::Decapsulation => "CPB_CHECK_DECAPSULATION",
            Self::PacketKey => "CPB_CHECK_PACKET_KEY",
            Self::PacketKindForKey => "CPB_CHECK_PACKET_KIND_FOR_KEY",
            Self::FailedAuthenticationLimit => "CPB_CHECK_FAILED_AUTHENTICATION_LIMIT",
            Self::Addressee => "CPB_CHECK_ADDRESSEE",
            Self::Permission => "CPB_CHECK_PERMISSION",
            Self::Suspension => "CPB_CHECK_SUSPENSION",
            Self::CertificateFirst => "CPB_CHECK_CERTIFICATE_FIRST",
            Self::Session => "CPB_CHECK_SESSION",
            Self::GroupStateNumber => "CPB_CHECK_GROUP_STATE_NUMBER",
            Self::ConflictingGroupState => "CPB_CHECK_CONFLICTING_GROUP_STATE",
            Self::Epoch => "CPB_CHECK_EPOCH",
            Self::Threshold => "CPB_CHECK_THRESHOLD",
            Self::TransferLength => "CPB_CHECK_TRANSFER_LENGTH",
            Self::Once => "CPB_CHECK_ONCE",
            Self::CopiedKey => "CPB_CHECK_COPIED_KEY",
            Self::GroupClosed => "CPB_CHECK_GROUP_CLOSED",
            Self::Stopped => "CPB_CHECK_STOPPED",
            Self::InclusionProof => "CPB_CHECK_INCLUSION_PROOF",
            Self::LineNotHeld => "CPB_CHECK_LINE_NOT_HELD",
            Self::BootstrappingCode => "CPB_CHECK_BOOTSTRAPPING_CODE",
            Self::Host => "CPB_CHECK_HOST",
            Self::KeyRevoked => "CPB_CHECK_KEY_REVOKED",
            Self::ShortCode => "CPB_CHECK_SHORT_CODE",
            Self::AbsenceProof => "CPB_CHECK_ABSENCE_PROOF",
            Self::RecoveryKey => "CPB_CHECK_RECOVERY_KEY",
            Self::OtherHostInEpoch => "CPB_CHECK_OTHER_HOST_IN_EPOCH",
            Self::OwnerKey => "CPB_CHECK_OWNER_KEY",
            Self::Capacity => "CPB_CHECK_CAPACITY",
        }
    }
}

/// What the application does with a record (`cpb_store_operation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOperation {
    /// Write the bytes, replacing the record of the same kind and index.
    Write,
    /// Delete the record of that kind and index.
    Delete,
}

impl StoreOperation {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 2] = [Self::Write, Self::Delete];

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Write => 0,
            Self::Delete => 1,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Write => "CPB_STORE_WRITE",
            Self::Delete => "CPB_STORE_DELETE",
        }
    }
}

/// What a record is (`cpb_record_kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordKind {
    /// The private and public key of the device (assumption 3).
    DeviceKey,
    /// The boot count and the random seed, the state of the generator from which each startup seeds its own
    /// (assumptions 4, 5 and 10, format 7.3 and 15). Secret. Written with the next boot count before the session is
    /// announced, and with the same boot count when the core needs a random value earlier in a startup.
    BootCountAndSeed,
    /// The cipher suite and the Group (owner key and epoch) the device holds (format 13.3).
    Group,
    /// The signed group state last accepted (assumptions 5 and 6).
    GroupState,
    /// The device's own line of that group state, with its display name and salt.
    OwnLine,
    /// The line of the host of that group state.
    HostLine,
    /// The host number and the hash of the last group state certificate accepted (assumption 5, format 6.7).
    CertificateNumber,
    /// The number of the group state the device was shown in bootstrapping (goal 2).
    ShownGroupState,
    /// Copied key evidence about one device, held until it is passed to the host; the host keeps it while the device
    /// is in the group (goal 8). The index is the slot.
    CopiedKeyEvidence,
    /// The key reference of a device whose key is copied, kept after the evidence is passed to the host (goal 8). The
    /// index is the slot.
    CopiedKeyReference,
    /// That the group owner removed the device (assumption 5: that it has stopped; format 7.4, 9.7).
    Removed,
    /// New device: the registration of its short bootstrapping code, the salt and iterations and w0 and L, or `Q_PW`
    /// with SESPAKE; not the code (format 8.6).
    ShortCodeRegistration,
    /// New device: its counts of failed attempts with the short bootstrapping code, written before each attempt
    /// (format 8.6).
    ShortCodeFailures,
    /// The group closure the device took. A group member has stopped; the host brings group members that fell behind
    /// to its epoch and gives it to them (assumption 5, goal 10, format 6.6).
    GroupClosure,
    /// Host: the full group state it hosts. On a device that took a group copy, the one of the copy, from which it
    /// begins its draft; it does not make the device the host (format 6.4, 11.5).
    FullGroupState,
    /// Host: the last group state certificate it issued, with its suspensions and key revocations, written before it
    /// is sent (assumption 5).
    GroupStateCertificate,
    /// Host, and a device that took a group copy: one owner key update it keeps, made on it or taken in a group copy;
    /// the index is the epoch it leaves (format 13.3).
    OwnerKeyUpdate,
    /// Host: the epoch of the oldest owner key update it keeps (assumption 5, format 13.3).
    OldestKeptEpoch,
    /// Host: the Group of an epoch in which it is or has been the host; the index is the epoch (format 13.3). The
    /// core is the host after a restart only with this record of the epoch it is in: a device that stops being the
    /// host deletes these records, and a group copy writes none.
    HostedGroup,
    /// Host: an admission request it holds until the group owner decides on it; the index is the slot (format 8.5).
    AdmissionRequest,
    /// Host, and a device that took a group copy: the recovery key proof of the Group it holds, which it puts into
    /// each group copy (format 6.9, 11.5).
    RecoveryKeyProof,
    /// Host, and a device that took a group copy: what the group owner approved and the device has not yet taken, a
    /// group state with its number, or an owner key update with its recovery key proof. Written before the group
    /// copy (format 11.3, 11.4).
    ApprovedChange,
    /// Host, and a device that took a group copy: the group copy with the last approved group state or owner key
    /// update, which the application saves outside this device (format 11.5). It holds every display name and no
    /// private key. `cpb_core_take_group_copy` takes it on the device that is to become the host;
    /// `cpb_core_load_record` refuses it with `CPB_STATUS_INVALID_ARGUMENT`.
    GroupCopy,
}

impl RecordKind {
    /// Every value, in the order of the header.
    pub const ALL: [Self; 23] = [
        Self::DeviceKey,
        Self::BootCountAndSeed,
        Self::Group,
        Self::GroupState,
        Self::OwnLine,
        Self::HostLine,
        Self::CertificateNumber,
        Self::ShownGroupState,
        Self::CopiedKeyEvidence,
        Self::CopiedKeyReference,
        Self::Removed,
        Self::ShortCodeRegistration,
        Self::ShortCodeFailures,
        Self::GroupClosure,
        Self::FullGroupState,
        Self::GroupStateCertificate,
        Self::OwnerKeyUpdate,
        Self::OldestKeptEpoch,
        Self::HostedGroup,
        Self::AdmissionRequest,
        Self::RecoveryKeyProof,
        Self::ApprovedChange,
        Self::GroupCopy,
    ];

    /// Whether only a device that hosts a group, or is to host it, keeps the record: a build without the
    /// host part takes none of them (`api.md` 2.7, Appendix A.3).
    #[must_use]
    pub const fn is_kept_by_host(self) -> bool {
        matches!(
            self,
            Self::FullGroupState
                | Self::GroupStateCertificate
                | Self::OwnerKeyUpdate
                | Self::OldestKeptEpoch
                | Self::HostedGroup
                | Self::AdmissionRequest
                | Self::RecoveryKeyProof
                | Self::ApprovedChange
        )
    }

    /// The value of the enumeration in the header.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::DeviceKey => 1,
            Self::BootCountAndSeed => 2,
            Self::Group => 3,
            Self::GroupState => 4,
            Self::OwnLine => 5,
            Self::HostLine => 6,
            Self::CertificateNumber => 7,
            Self::ShownGroupState => 8,
            Self::CopiedKeyEvidence => 9,
            Self::CopiedKeyReference => 10,
            Self::Removed => 26,
            Self::ShortCodeRegistration => 27,
            Self::ShortCodeFailures => 28,
            Self::GroupClosure => 12,
            Self::FullGroupState => 13,
            Self::GroupStateCertificate => 15,
            Self::OwnerKeyUpdate => 16,
            Self::OldestKeptEpoch => 17,
            Self::HostedGroup => 18,
            Self::AdmissionRequest => 19,
            Self::RecoveryKeyProof => 31,
            Self::ApprovedChange => 32,
            Self::GroupCopy => 33,
        }
    }

    /// The value of the header this names, if any.
    #[must_use]
    pub fn from_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|item| item.value() == value)
    }

    /// The name in the header.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeviceKey => "CPB_RECORD_DEVICE_KEY",
            Self::BootCountAndSeed => "CPB_RECORD_BOOT_COUNT_AND_SEED",
            Self::Group => "CPB_RECORD_GROUP",
            Self::GroupState => "CPB_RECORD_GROUP_STATE",
            Self::OwnLine => "CPB_RECORD_OWN_LINE",
            Self::HostLine => "CPB_RECORD_HOST_LINE",
            Self::CertificateNumber => "CPB_RECORD_CERTIFICATE_NUMBER",
            Self::ShownGroupState => "CPB_RECORD_SHOWN_GROUP_STATE",
            Self::CopiedKeyEvidence => "CPB_RECORD_COPIED_KEY_EVIDENCE",
            Self::CopiedKeyReference => "CPB_RECORD_COPIED_KEY_REFERENCE",
            Self::Removed => "CPB_RECORD_REMOVED",
            Self::ShortCodeRegistration => "CPB_RECORD_SHORT_CODE_REGISTRATION",
            Self::ShortCodeFailures => "CPB_RECORD_SHORT_CODE_FAILURES",
            Self::GroupClosure => "CPB_RECORD_GROUP_CLOSURE",
            Self::FullGroupState => "CPB_RECORD_FULL_GROUP_STATE",
            Self::GroupStateCertificate => "CPB_RECORD_GROUP_STATE_CERTIFICATE",
            Self::OwnerKeyUpdate => "CPB_RECORD_OWNER_KEY_UPDATE",
            Self::OldestKeptEpoch => "CPB_RECORD_OLDEST_KEPT_EPOCH",
            Self::HostedGroup => "CPB_RECORD_HOSTED_GROUP",
            Self::AdmissionRequest => "CPB_RECORD_ADMISSION_REQUEST",
            Self::RecoveryKeyProof => "CPB_RECORD_RECOVERY_KEY_PROOF",
            Self::ApprovedChange => "CPB_RECORD_APPROVED_CHANGE",
            Self::GroupCopy => "CPB_RECORD_GROUP_COPY",
        }
    }
}
