// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Sample values of every message for the unit tests: each field has the length its suite sets
//! and the smallest content the format allows, so that the encoded sizes are those of format 13.4.

use super::*;

/// Bytes of the filler that every field is cut from; longer than the longest field of any suite.
const FILLER_LENGTH: usize = 1 << 16;
/// The byte of the filler: not zero, so that a salt of suite 0x0005 is allowed (format 8.6).
const FILLER_BYTE: u8 = 0x5A;
/// The bytes of the key of a receiver other than the host, whose key is of filler bytes.
const RECEIVER_KEY_BYTE: u8 = 0xA5;
/// Bytes of the length in front of a list with a four-byte length (format 2.2).
pub(super) const FOUR_BYTE_LENGTH: usize = 4;
/// `line_count` of a group whose lines are the two neighbors of a missing line.
const TWO_NEIGHBOR_LINES: u16 = 2;
/// `line_count` of a group of the host and one receiver.
const HOST_AND_RECEIVER_LINES: u16 = 2;
/// Owner key updates and hashes of an inclusion path in the samples of every kind: any number
/// above one serves.
const SOME_UPDATES: usize = 2;
const SOME_PATH_HASHES: usize = 2;
const MORE_PATH_HASHES: usize = 3;
static FILLER: [u8; FILLER_LENGTH] = [FILLER_BYTE; FILLER_LENGTH];

/// A sink that keeps what is written.
#[derive(Default)]
pub(super) struct VecSink(pub(super) Vec<u8>);

impl Sink for VecSink {
    fn put(&mut self, bytes: &[u8], _place: Place) -> Result<(), EncodeError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// `a + b`, stopping the test on overflow.
pub(super) fn add(a: usize, b: usize) -> usize {
    a.checked_add(b).unwrap()
}

/// `a * b`, stopping the test on overflow.
pub(super) fn mul(a: usize, b: usize) -> usize {
    a.checked_mul(b).unwrap()
}

/// The bytes of a value written alone.
pub(super) fn encode<'a, T: Element<'a>>(suite: CipherSuite, value: &T) -> Vec<u8> {
    let mut sink = VecSink::default();
    value.write(suite, &mut sink).unwrap();
    sink.0
}

/// The number of bytes a value takes.
pub(super) fn size<'a, T: Element<'a>>(suite: CipherSuite, value: &T) -> usize {
    let mut counter = Counter::new();
    value.write(suite, &mut counter).unwrap();
    counter.total()
}

/// Bytes kept for the rest of the test run, so that values may borrow them.
pub(super) fn keep(bytes: Vec<u8>) -> &'static [u8] {
    bytes.leak()
}

/// A list of the given elements, as a field holds it.
pub(super) fn list_of<T: Element<'static>>(
    suite: CipherSuite,
    elements: &[T],
    max_elements: usize,
) -> List<'static, T> {
    let mut sink = VecSink::default();
    write_elements(&mut sink, suite, elements, LengthWidth::Four, max_elements, Place::new("test", "list", "2.2"))
        .unwrap();
    // `write_elements` puts the length first; the list keeps only the elements.
    let bytes = keep(sink.0.split_off(FOUR_BYTE_LENGTH));
    List::from_encoded(bytes, suite, max_elements, Place::new("test", "list", "2.2")).unwrap()
}

/// Sample values of one suite.
#[derive(Clone, Copy)]
pub(super) struct Samples {
    pub(super) suite: CipherSuite,
    pub(super) lengths: &'static SuiteLengths,
}

impl Samples {
    pub(super) fn new(suite: CipherSuite) -> Self {
        Self { suite, lengths: suite.lengths() }
    }

    /// `length` bytes of filler.
    pub(super) fn bytes(length: usize) -> &'static [u8] {
        &FILLER[..length]
    }

    pub(super) fn hash(self) -> &'static [u8] {
        Self::bytes(self.lengths.hash)
    }

    pub(super) fn group(self) -> Group<'static> {
        Group { confirming_key: Self::bytes(self.lengths.owner_key), epoch: 0, recovery_key_hash: self.hash() }
    }

    pub(super) fn recovery_key(self) -> RecoveryKey<'static> {
        RecoveryKey { cipher_suite: self.suite, public_key: Self::bytes(self.lengths.owner_key) }
    }

    pub(super) fn owner_key_confirmation(self) -> OwnerKeyConfirmation<'static> {
        OwnerKeyConfirmation {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            owner_key: Self::bytes(self.lengths.owner_key),
            tail: &[],
            confirming_signature: Self::bytes(self.lengths.owner_signature),
        }
    }

    pub(super) fn group_state(self, line_count: u16) -> GroupState<'static> {
        GroupState {
            minor_version: OWN_MINOR_VERSION,
            owner_key_confirmation: self.owner_key_confirmation(),
            group_state_number: Number::FIRST,
            host: LineIndex::FIRST,
            max_session_lifetime: MIN_SESSION_LIFETIME,
            group_name_hash: self.hash(),
            application_data_hash: self.hash(),
            line_count,
            root: self.hash(),
            key_root: self.hash(),
            tail: &[],
            owner_signature: Self::bytes(self.lengths.owner_signature),
        }
    }

    pub(super) fn line(self) -> GroupStateLine<'static> {
        GroupStateLine {
            member_key: Self::bytes(self.lengths.device_key),
            permissions: LineSet::EMPTY,
            display_name_hash: self.hash(),
        }
    }

    pub(super) fn proof(self, line_index: LineIndex, path_hashes: usize) -> InclusionProof<'static> {
        InclusionProof { line_index, path: Self::bytes(mul(self.lengths.hash, path_hashes)) }
    }

    pub(super) fn proven_line(self, path_hashes: usize) -> ProvenLine<'static> {
        ProvenLine { line: self.line(), proof: self.proof(LineIndex::FIRST, path_hashes) }
    }

    pub(super) fn salted_name(name_length: usize) -> SaltedName<'static> {
        SaltedName { salt: Self::bytes(SALT_LENGTH), name: DisplayName(Self::bytes(name_length)) }
    }

    pub(super) fn named_line(self, path_hashes: usize, name_length: usize) -> NamedLine<'static> {
        NamedLine { line: self.proven_line(path_hashes), name: Self::salted_name(name_length) }
    }

    /// The line of a receiver other than the host: line 1, with a key of its own.
    pub(super) fn receivers_line(self) -> NamedLine<'static> {
        let mut line = self.named_line(0, 1);
        line.line.proof = self.proof(LineIndex::of(1), 0);
        line.line.line.member_key = keep(vec![RECEIVER_KEY_BYTE; self.lengths.device_key]);
        line
    }

    pub(super) fn no_absence(self) -> KeyAbsenceProof<'static> {
        KeyAbsenceProof { neighbors: List::empty(self.suite) }
    }

    pub(super) fn two_neighbors(self, path_hashes: usize) -> KeyAbsenceProof<'static> {
        let first = ProvenKey { key: self.hash(), proof: self.proof(LineIndex::FIRST, path_hashes) };
        let second = ProvenKey { key: self.hash(), proof: self.proof(LineIndex::of(1), path_hashes) };
        KeyAbsenceProof { neighbors: list_of(self.suite, &[first, second], MAX_ABSENCE_NEIGHBORS) }
    }

    pub(super) fn owner_key_update(self) -> OwnerKeyUpdate<'static> {
        OwnerKeyUpdate {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            confirming_key: self.recovery_key(),
            recovery_key_hash: self.hash(),
            tail: &[],
            owner_signature: Self::bytes(self.lengths.owner_signature),
        }
    }

    pub(super) fn group_closure(self) -> GroupClosure<'static> {
        GroupClosure {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            closing_key: self.recovery_key(),
            tail: &[],
            owner_signature: Self::bytes(self.lengths.owner_signature),
        }
    }

    pub(super) fn certificate(self) -> GroupStateCertificate<'static> {
        GroupStateCertificate {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            group_state_number: Number::FIRST,
            host: LineIndex::FIRST,
            host_number: Number::FIRST,
            suspended: LineSet::EMPTY,
            revoked: LineSet::EMPTY,
            tail: &[],
            host_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn display_names(self, name_length: usize) -> DisplayNames<'static> {
        let names = [Self::salted_name(name_length)];
        DisplayNames {
            minor_version: OWN_MINOR_VERSION,
            group_name: Self::salted_name(name_length),
            member_names: list_of(self.suite, &names, MAX_MEMBER_LIST_ELEMENTS),
            tail: &[],
        }
    }

    pub(super) fn full_group_state(self) -> FullGroupState<'static> {
        FullGroupState {
            minor_version: OWN_MINOR_VERSION,
            group_state: self.group_state(1),
            lines: list_of(self.suite, &[self.line()], MAX_MEMBER_LIST_ELEMENTS),
            display_names: self.display_names(1),
            tail: &[],
        }
    }

    pub(super) fn session_announcement(self) -> SessionAnnouncement<'static> {
        SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: 0,
            device: self.hash(),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn addressed_announcement(self) -> AddressedSessionAnnouncement<'static> {
        AddressedSessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: 0,
            device: self.hash(),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            addressee: self.hash(),
            addressee_session: self.hash(),
            encapsulation: Self::bytes(self.lengths.encapsulation),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn evidence(self, addressed: bool) -> CopiedKeyEvidence<'static> {
        let announcement = if addressed {
            Announcement::Addressed(self.addressed_announcement())
        } else {
            Announcement::Session(self.session_announcement())
        };
        let session = AnnouncedSession { group: self.group(), announcement };
        CopiedKeyEvidence {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            device_key: Self::bytes(self.lengths.device_key),
            first: session,
            second: session,
            tail: &[],
        }
    }

    pub(super) fn host_line(self, updates: usize, path_hashes: usize, own_line: bool) -> HostLine<'static> {
        let update_list: Vec<OwnerKeyUpdate<'static>> = (0..updates).map(|_| self.owner_key_update()).collect();
        let (own, absence, line_count) = if own_line {
            (list_of(self.suite, &[self.proven_line(path_hashes)], MAX_OWN_LINE_ELEMENTS), self.no_absence(), 1)
        } else {
            (List::empty(self.suite), self.two_neighbors(path_hashes), TWO_NEIGHBOR_LINES)
        };
        HostLine {
            minor_version: OWN_MINOR_VERSION,
            owner_key_updates: list_of(self.suite, &update_list, MAX_OWNER_KEY_UPDATE_ELEMENTS),
            group_state: self.group_state(line_count),
            host_line: self.proven_line(path_hashes),
            own_line: own,
            own_absence: absence,
            tail: &[],
        }
    }

    pub(super) fn announcement_with_line(self, path_hashes: usize) -> AnnouncementWithLine<'static> {
        AnnouncementWithLine {
            minor_version: OWN_MINOR_VERSION,
            group_state_epoch: 0,
            group_state_number: Number::FIRST,
            line: self.proven_line(path_hashes),
            announcement: Announcement::Session(self.session_announcement()),
            tail: &[],
        }
    }

    pub(super) fn key_not_in_group(self) -> KeyNotInGroup<'static> {
        KeyNotInGroup { minor_version: OWN_MINOR_VERSION, device: self.hash(), session: self.hash(), tail: &[] }
    }

    pub(super) fn announcement_with_state(self, path_hashes: usize) -> AnnouncementWithState<'static> {
        AnnouncementWithState {
            minor_version: OWN_MINOR_VERSION,
            group_state: self.group_state(1),
            line: self.proven_line(path_hashes),
            announcement: self.session_announcement(),
            tail: &[],
        }
    }

    pub(super) fn bootstrapping_code(self) -> BootstrappingCode<'static> {
        BootstrappingCode {
            minor_version: OWN_MINOR_VERSION,
            code_secret: Self::bytes(CODE_SECRET_LENGTH),
            cipher_suite: self.suite,
            group: self.group(),
            host: self.hash(),
            tail: &[],
        }
    }

    pub(super) fn bootstrapping_code_named_device(self) -> BootstrappingCodeNamedDevice<'static> {
        BootstrappingCodeNamedDevice {
            minor_version: OWN_MINOR_VERSION,
            code_secret: Self::bytes(CODE_SECRET_LENGTH),
            cipher_suite: self.suite,
            group: self.group(),
            host: self.hash(),
            new_device: self.hash(),
            tail: &[],
        }
    }

    pub(super) fn bootstrapping_code_from_device(self) -> BootstrappingCodeFromDevice<'static> {
        BootstrappingCodeFromDevice {
            minor_version: OWN_MINOR_VERSION,
            code_secret: Self::bytes(CODE_SECRET_LENGTH),
            new_device: self.hash(),
            tail: &[],
        }
    }

    pub(super) fn new_device_announcement(self) -> NewDeviceAnnouncement<'static> {
        NewDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device_key: Self::bytes(self.lengths.device_key),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            code_number: self.hash(),
            binder: self.hash(),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn bootstrap_host_announcement(self) -> BootstrapHostAnnouncement<'static> {
        BootstrapHostAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            device_key: Self::bytes(self.lengths.device_key),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            code_number: self.hash(),
            addressee: self.hash(),
            addressee_session: self.hash(),
            encapsulation: Self::bytes(self.lengths.encapsulation),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn bootstrap_device_announcement(self) -> BootstrapDeviceAnnouncement<'static> {
        BootstrapDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device: self.hash(),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            code_number: self.hash(),
            addressee: self.hash(),
            addressee_session: self.hash(),
            encapsulation: Self::bytes(self.lengths.encapsulation),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    /// The iteration count a short code announcement of this suite takes (format 8.6).
    pub(super) fn pbkdf_iterations(self) -> u32 {
        if self.suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 {
            SESPAKE_PBKDF_ITERATIONS
        } else {
            MIN_PBKDF_ITERATIONS
        }
    }

    pub(super) fn short_code_announcement(self) -> ShortCodeAnnouncement<'static> {
        ShortCodeAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device_key: Self::bytes(self.lengths.device_key),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            pbkdf_salt: Self::bytes(self.lengths.short_code_salt.unwrap_or(0)),
            pbkdf_iterations: self.pbkdf_iterations(),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn short_code_host_announcement(self) -> ShortCodeHostAnnouncement<'static> {
        ShortCodeHostAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            device_key: Self::bytes(self.lengths.device_key),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            addressee: self.hash(),
            addressee_session: self.hash(),
            encapsulation: Self::bytes(self.lengths.encapsulation),
            share_p: Self::bytes(self.lengths.short_code_element.unwrap_or(0)),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn short_code_device_announcement(self) -> ShortCodeDeviceAnnouncement<'static> {
        ShortCodeDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device: self.hash(),
            session_key: Self::bytes(self.lengths.session_key),
            boot_count: Number::FIRST,
            addressee: self.hash(),
            addressee_session: self.hash(),
            encapsulation: Self::bytes(self.lengths.encapsulation),
            share_v: Self::bytes(self.lengths.short_code_element.unwrap_or(0)),
            confirm_v: Self::bytes(self.lengths.short_code_device_announcement_confirmation.unwrap_or(0)),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn short_code_confirmation(self) -> ShortCodeConfirmation<'static> {
        ShortCodeConfirmation {
            minor_version: OWN_MINOR_VERSION,
            addressee: self.hash(),
            addressee_session: self.hash(),
            confirm_p: Self::bytes(self.lengths.short_code_host_confirmation.unwrap_or(0)),
            tail: &[],
        }
    }

    pub(super) fn short_code_device_confirmation(self) -> ShortCodeDeviceConfirmation<'static> {
        ShortCodeDeviceConfirmation {
            minor_version: OWN_MINOR_VERSION,
            addressee: self.hash(),
            addressee_session: self.hash(),
            confirm_b: Self::bytes(self.lengths.short_code_device_confirmation.unwrap_or(0)),
            tail: &[],
            device_signature: Self::bytes(self.lengths.device_signature),
        }
    }

    pub(super) fn recovery_key_proof(self) -> RecoveryKeyProof<'static> {
        RecoveryKeyProof {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            group: self.group(),
            tail: &[],
            owner_signature: Self::bytes(self.lengths.owner_signature),
        }
    }

    pub(super) fn group_copy(self, updates: usize) -> GroupCopy<'static> {
        GroupCopy {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: self.suite,
            owner_key_updates: list_of(
                self.suite,
                &vec![self.owner_key_update(); updates],
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
            ),
            full_group_state: self.full_group_state(),
            recovery_key_proof: self.recovery_key_proof(),
            tail: &[],
        }
    }

    /// The size of a whole packet that seals `content`: header, plaintext and tag (format 9.1).
    pub(super) fn packet_size(self, content: &PacketContent<'_>) -> usize {
        let mut counter = Counter::new();
        content.encode(self.suite, &mut counter).unwrap();
        add(add(PACKET_HEADER_LENGTH, counter.total()), self.lengths.aead_tag)
    }

    pub(super) fn group_state_update(self) -> GroupStateUpdatePacketContent<'static> {
        GroupStateUpdatePacketContent {
            group_state_number: Number::FIRST,
            owner_key_updates: List::empty(self.suite),
            group_state: self.group_state(HOST_AND_RECEIVER_LINES),
            group_name: Self::salted_name(1),
            host_line: self.proven_line(0),
            own_line: list_of(self.suite, &[self.receivers_line()], MAX_OWN_LINE_ELEMENTS),
            own_absence: self.no_absence(),
            group_state_certificate: self.certificate(),
        }
    }

    /// One sample of every kind of packet content.
    pub(super) fn packet_contents(self) -> Vec<PacketContent<'static>> {
        vec![
            PacketContent::Setup(SetupPacketContent {
                group_state_number: Number::FIRST,
                transfer_number: MIN_TRANSFER_NUMBER,
                max_transfer_length: MIN_TRANSFER_LENGTH,
                application_protocol: 0,
            }),
            PacketContent::Data(DataPacketContent {
                group_state_number: Number::FIRST,
                transfer_number: MIN_TRANSFER_NUMBER,
                packet_number: MIN_PACKET_NUMBER,
                end_of_transfer: true,
                payload: Self::bytes(MAX_PAYLOAD_LENGTH),
            }),
            PacketContent::Certificate(CertificatePacketContent { group_state_certificate: self.certificate() }),
            PacketContent::GroupStateUpdate(self.group_state_update()),
            PacketContent::Bootstrap(BootstrapPacketContent {
                group_state: self.group_state(1),
                host_line: self.line(),
                host_line_proof: self.proof(LineIndex::FIRST, 0),
            }),
            PacketContent::BootstrapAck(BootstrapAckPacketContent {
                proposed_display_name: DisplayName(Self::bytes(MAX_DISPLAY_NAME_LENGTH)),
            }),
            PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent),
            PacketContent::StateRequest(StateRequestPacketContent { group_state_number: Number::FIRST }),
            PacketContent::Line(LinePacketContent {
                group_state_number: Number::FIRST,
                line: self.named_line(0, 1).line,
            }),
            PacketContent::Evidence(EvidencePacketContent { evidence: self.evidence(true) }),
            Self::display_name(MAX_DISPLAY_NAME_LENGTH),
        ]
    }

    /// A display name packet with a name of `length` bytes.
    pub(super) fn display_name(length: usize) -> PacketContent<'static> {
        PacketContent::DisplayName(DisplayNamePacketContent {
            group_state_number: Number::FIRST,
            named_party: NamedParty::Receiver,
            name: Self::salted_name(length),
        })
    }

    /// One sample of every message this suite has.
    pub(super) fn messages(self) -> Vec<AnyMessage<'static>> {
        let mut messages = vec![
            AnyMessage::GroupState(self.group_state(1)),
            AnyMessage::FullGroupState(self.full_group_state()),
            AnyMessage::DisplayNames(self.display_names(MAX_DISPLAY_NAME_LENGTH)),
            AnyMessage::GroupClosure(self.group_closure()),
            AnyMessage::OwnerKeyUpdate(self.owner_key_update()),
            AnyMessage::GroupStateCertificate(self.certificate()),
            AnyMessage::SessionAnnouncement(self.session_announcement()),
            AnyMessage::AddressedSessionAnnouncement(self.addressed_announcement()),
            AnyMessage::CopiedKeyEvidence(self.evidence(false)),
            AnyMessage::BootstrappingCode(self.bootstrapping_code()),
            AnyMessage::BootstrappingCodeNamedDevice(self.bootstrapping_code_named_device()),
            AnyMessage::BootstrappingCodeFromDevice(self.bootstrapping_code_from_device()),
            AnyMessage::NewDeviceAnnouncement(self.new_device_announcement()),
            AnyMessage::BootstrapHostAnnouncement(self.bootstrap_host_announcement()),
            AnyMessage::BootstrapDeviceAnnouncement(self.bootstrap_device_announcement()),
            AnyMessage::Packet(Packet {
                header: PacketHeader {
                    minor_version: OWN_MINOR_VERSION,
                    key_pointer: [1; KEY_POINTER_LENGTH],
                    sequence_number: u64::MAX,
                },
                sealed: Self::bytes(add(self.lengths.aead_tag, MIN_PACKET_PLAINTEXT_LENGTH)),
            }),
            AnyMessage::HostLine(self.host_line(SOME_UPDATES, MORE_PATH_HASHES, true)),
            AnyMessage::HostLine(self.host_line(0, 1, false)),
            AnyMessage::AnnouncementWithLine(self.announcement_with_line(SOME_PATH_HASHES)),
            AnyMessage::GroupCopy(self.group_copy(0)),
            AnyMessage::GroupCopy(self.group_copy(SOME_UPDATES)),
            AnyMessage::RecoveryKeyProof(self.recovery_key_proof()),
            AnyMessage::KeyNotInGroup(self.key_not_in_group()),
            AnyMessage::AnnouncementWithState(self.announcement_with_state(SOME_PATH_HASHES)),
        ];
        if self.lengths.short_code_element.is_some() {
            messages.extend([
                AnyMessage::ShortCodeAnnouncement(self.short_code_announcement()),
                AnyMessage::ShortCodeHostAnnouncement(self.short_code_host_announcement()),
                AnyMessage::ShortCodeDeviceAnnouncement(self.short_code_device_announcement()),
                AnyMessage::ShortCodeConfirmation(self.short_code_confirmation()),
            ]);
        }
        if self.lengths.short_code_device_confirmation.is_some() {
            messages.push(AnyMessage::ShortCodeDeviceConfirmation(self.short_code_device_confirmation()));
        }
        messages
    }
}

/// `message` in a later minor version and with `tail`; `None` for a packet, which has no tail.
pub(crate) fn with_tail<'a>(message: &AnyMessage<'a>, tail: &'a [u8]) -> Option<AnyMessage<'a>> {
    macro_rules! with_tail {
        ($($kind:ident),* $(,)?) => {
            match *message {
                AnyMessage::Packet(_) => None,
                $(AnyMessage::$kind(fields) => {
                    Some(AnyMessage::$kind($kind { minor_version: OWN_MINOR_VERSION + 1, tail, ..fields }))
                })*
            }
        };
    }
    with_tail!(
        GroupState,
        FullGroupState,
        DisplayNames,
        GroupClosure,
        OwnerKeyUpdate,
        GroupStateCertificate,
        SessionAnnouncement,
        AddressedSessionAnnouncement,
        CopiedKeyEvidence,
        BootstrappingCode,
        BootstrappingCodeNamedDevice,
        BootstrappingCodeFromDevice,
        NewDeviceAnnouncement,
        BootstrapHostAnnouncement,
        BootstrapDeviceAnnouncement,
        HostLine,
        AnnouncementWithLine,
        ShortCodeAnnouncement,
        ShortCodeHostAnnouncement,
        ShortCodeDeviceAnnouncement,
        ShortCodeConfirmation,
        KeyNotInGroup,
        AnnouncementWithState,
        ShortCodeDeviceConfirmation,
        GroupCopy,
        RecoveryKeyProof,
        OwnerKeyConfirmation,
    )
}
