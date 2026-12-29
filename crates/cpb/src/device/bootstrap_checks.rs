// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks of the messages of bootstrapping and the keys of its exchange (format 8.2 to 8.4, 9.9,
//! 10.2 and 10.3), each over values at hand: which code, which session and which exchange they belong
//! to is decided by the caller.
//!
//! The checks of a message are made in the order the format gives them, and the first that fails
//! names the rule. A signature is checked last, except in the bootstrap packet, whose group state
//! is signed: there it comes before what the group state says is used.

use super::bootstrap_codes::{CodeNames, ReadCode, code_number};
use super::epoch::names_its_confirming_key;
use super::failure::{Failure, here};
use super::group::proven_line_leads_to_root;
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::Rule;
use crate::codec::{
    BinderInput, BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, BootstrapPacketContent, CipherSuite,
    EncodeError, Exchange, Group, KeyContext, MessageKind, NewDeviceAnnouncement, NewDeviceContentNamed,
    NewDeviceContentUnnamed, Number, ProvenLine, RefHashInput, RefHashValue, Sink, label, split_signature,
};
use crate::crypto::schedule::{PacketKeyInput, PacketKeys, ScheduleError, binder, ref_hash};
use crate::crypto::{Signer, SuiteCrypto, equal_in_constant_time};
use crate::signed::{verify_group_state, verify_signed};
use crate::status::Status;

/// The section of the packets of bootstrapping.
const SECTION_PACKETS: &core::ffi::CStr = c"format 9.9";
/// The section of the bootstrapping messages.
const SECTION_MESSAGES: &core::ffi::CStr = c"format 8";

/// Bytes of the fixed start of `NewDeviceContentNamed`: `no_suite`, `code_kind`, `cipher_suite`.
const NAMED_START: usize = 5;
/// Bytes of the fixed start of `NewDeviceContentUnnamed`: `no_suite`, `code_kind`.
const UNNAMED_START: usize = 3;

/// Why a message of bootstrapping is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// It breaks this rule, and is discarded.
    Rule(Rule),
    /// The provider fails, a defect.
    Failed(Failure),
}

impl From<Rule> for Refused {
    fn from(rule: Rule) -> Self {
        Self::Rule(rule)
    }
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

/// A failure of the provider or of a length the caller checked.
const fn internal(source_location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_MESSAGES, source_location)
}

/// Requires `holds`, or names `rule`.
const fn require(holds: bool, rule: Rule) -> Result<(), Refused> {
    if holds { Ok(()) } else { Err(Refused::Rule(rule)) }
}

/// The key reference of the device key `device_key` (format 10.4).
///
/// # Errors
///
/// The provider fails, a defect.
pub(crate) fn key_reference(crypto: &dyn SuiteCrypto, device_key: &[u8]) -> Result<KeyReference, Failure> {
    let mut hash = [0; MAX_HASH_LENGTH];
    let reference = hash.get_mut(..crypto.suite().lengths().hash).ok_or_else(|| internal(here!()))?;
    let input = RefHashInput { label: label::KEY_REFERENCE, value: RefHashValue::Bytes(device_key) };
    ref_hash(crypto, &input, reference).map_err(|_| internal(here!()))?;
    KeyReference::new(reference).ok_or_else(|| internal(here!()))
}

/// Writes what a new device signs (format 8.2): what the code names of the group, then
/// `to_be_signed`, the bytes of its announcement up to the signature.
///
/// # Errors
///
/// A field of the Group has the wrong length for `suite`, or the sink is full.
pub(crate) fn write_new_device_content(
    suite: CipherSuite,
    names: &CodeNames<'_>,
    to_be_signed: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
    sink: &mut dyn Sink,
) -> Result<(), EncodeError> {
    let code_kind = names.form().message_kind();
    match *names {
        CodeNames::ByHost { group, .. } => {
            NewDeviceContentNamed { code_kind, cipher_suite: suite, group }.write(sink)?;
        }
        CodeNames::ByDevice { .. } => NewDeviceContentUnnamed { code_kind }.write(sink)?,
    }
    to_be_signed(sink)
}

/// The start of what a new device signs with a code of `kind` that names no group, as
/// `NewDeviceContentUnnamed` is encoded (format 8.2).
pub(super) const fn unnamed_content_start(kind: MessageKind) -> [u8; UNNAMED_START] {
    let [first, second] = crate::codec::NO_SUITE.to_be_bytes();
    [first, second, kind.value()]
}

/// Whether `signature` of a new device with `device_key` verifies over what it signs (format 8.2).
fn new_device_signature_verifies(
    crypto: &dyn SuiteCrypto,
    names: &CodeNames<'_>,
    device_key: &[u8],
    to_be_signed: &[u8],
    signature: &[u8],
) -> bool {
    // The start of the content without the owner key, which is too long to copy.
    let mut start = [0; NAMED_START];
    let [no_suite_first, no_suite_second, kind, suite_first, suite_second] = &mut start;
    [*no_suite_first, *no_suite_second] = crate::codec::NO_SUITE.to_be_bytes();
    *kind = names.form().message_kind().value();
    [*suite_first, *suite_second] = crypto.suite().value().to_be_bytes();
    let verified = match *names {
        CodeNames::ByHost { group, .. } => {
            let epoch = group.epoch.to_be_bytes();
            let content = [&start[..], group.confirming_key, &epoch, group.recovery_key_hash, to_be_signed];
            crypto.verify(Signer::Device, device_key, &content, signature)
        }
        CodeNames::ByDevice { .. } => {
            let start = unnamed_content_start(names.form().message_kind());
            crypto.verify(Signer::Device, device_key, &[&start[..], to_be_signed], signature)
        }
    };
    verified.is_ok()
}

/// Checks a new device announcement against the open code `code` at the host (format 8.2): its code
/// number, its binder, then the key the code names. Gives the key reference of the new device. Its
/// signature, the costliest check, comes last, after what only the host knows
/// ([`check_new_device_signature`]).
///
/// # Errors
///
/// `CPB_CHECK_BOOTSTRAPPING_CODE` for another code number, a wrong binder or a key the code does not
/// name.
pub(crate) fn check_new_device(
    crypto: &dyn SuiteCrypto,
    code: &ReadCode<'_>,
    announcement: &NewDeviceAnnouncement<'_>,
) -> Result<KeyReference, Refused> {
    let number = code_number(crypto, code.secret).map_err(|_| internal(here!()))?;
    require(announcement.code_number == number.as_bytes(), Rule::BootstrappingCode)?;
    let input = BinderInput {
        device_key: announcement.device_key,
        session_key: announcement.session_key,
        boot_count: announcement.boot_count,
    };
    let mut expected = [0; MAX_HASH_LENGTH];
    let expected = expected.get_mut(..crypto.suite().lengths().hash).ok_or_else(|| internal(here!()))?;
    binder(crypto, code.secret, &input, expected).map_err(|_| internal(here!()))?;
    require(equal_in_constant_time(expected, announcement.binder), Rule::BootstrappingCode)?;
    let device = key_reference(crypto, announcement.device_key)?;
    let named = code.names.new_device().is_none_or(|named| named == device.as_bytes());
    require(named, Rule::BootstrappingCode)?;
    Ok(device)
}

/// Checks the signature of the new device announcement `announcement`, whose whole message is
/// `message`, over what the code names of the group (format 8.2).
///
/// # Errors
///
/// `CPB_CHECK_SIGNATURE` for a signature that does not verify.
pub(crate) fn check_new_device_signature(
    crypto: &dyn SuiteCrypto,
    names: &CodeNames<'_>,
    announcement: &NewDeviceAnnouncement<'_>,
    message: &[u8],
) -> Result<(), Refused> {
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().device_signature).map_err(|_| Rule::Malformed)?;
    let verified = new_device_signature_verifies(crypto, names, announcement.device_key, to_be_signed, signature);
    require(verified, Rule::Signature)
}

/// One side of a bootstrapping exchange as its messages name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExchangeSide<'a> {
    /// The key reference, Nh bytes.
    pub(crate) device: &'a [u8],
    /// The session reference, Nh bytes.
    pub(crate) session: &'a [u8],
    /// The boot count.
    pub(crate) boot_count: Number,
}

/// Checks the bootstrap host announcement, whose whole message is `message`, at the new device `own`
/// that began with `code` (format 8.3): its code number, its addressee and that session; for a code
/// issued by the host, the host, and the cipher suite and the Group of the code; for one of the new device,
/// that the Group does not name its own confirming key as its recovery key; then its signature.
/// Gives the key reference of the host.
///
/// The message was read in the suite of the device's own key, which is that of the code.
///
/// # Errors
///
/// `CPB_CHECK_BOOTSTRAPPING_CODE`, `CPB_CHECK_ADDRESSEE`, `CPB_CHECK_CIPHER_SUITE`,
/// `CPB_CHECK_RECOVERY_KEY` or `CPB_CHECK_SIGNATURE`.
pub(crate) fn check_host_answer(
    crypto: &dyn SuiteCrypto,
    code: &ReadCode<'_>,
    own: &ExchangeSide<'_>,
    announcement: &BootstrapHostAnnouncement<'_>,
    message: &[u8],
) -> Result<KeyReference, Refused> {
    let number = code_number(crypto, code.secret).map_err(|_| internal(here!()))?;
    require(announcement.code_number == number.as_bytes(), Rule::BootstrappingCode)?;
    let addressed = announcement.addressee == own.device && announcement.addressee_session == own.session;
    require(addressed, Rule::Addressee)?;
    let host = key_reference(crypto, announcement.device_key)?;
    require(announcement.cipher_suite == crypto.suite(), Rule::CipherSuite)?;
    match code.names {
        // The Group of the code was checked when bootstrapping began with it.
        CodeNames::ByHost { group, host: named, .. } => {
            require(named == host.as_bytes() && announcement.group == group, Rule::BootstrappingCode)?;
        }
        CodeNames::ByDevice { .. } => {
            require(!names_its_confirming_key(crypto, &announcement.group)?, Rule::RecoveryKey)?;
        }
    }
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().device_signature).map_err(|_| Rule::Malformed)?;
    let key = announcement.device_key;
    let verified = verify_signed(crypto, Signer::Device, key, &announcement.group, to_be_signed, signature);
    require(verified.is_ok(), Rule::Signature)?;
    Ok(host)
}

/// The new device announcement a host answered, as the answer to it must repeat it (format 8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnsweredDevice<'a> {
    /// The code number, Nh bytes.
    pub(crate) code_number: &'a [u8],
    /// The key reference of the new device, Nh bytes.
    pub(crate) device: &'a [u8],
    /// Its public key.
    pub(crate) device_key: &'a [u8],
    /// Its session public key.
    pub(crate) session_key: &'a [u8],
    /// Its boot count.
    pub(crate) boot_count: Number,
}

/// Checks the bootstrap device announcement, whose whole message is `message`, at the host `own`
/// that answered `answered` over `group` (format 8.4): its code number; the device, its session public
/// key and its boot count; its addressee and that session; then its signature over the Group of the
/// bootstrap host announcement.
///
/// # Errors
///
/// `CPB_CHECK_BOOTSTRAPPING_CODE`, `CPB_CHECK_SESSION`, `CPB_CHECK_ADDRESSEE` or
/// `CPB_CHECK_SIGNATURE`.
pub(crate) fn check_device_answer(
    crypto: &dyn SuiteCrypto,
    group: &Group<'_>,
    answered: &AnsweredDevice<'_>,
    own: &ExchangeSide<'_>,
    announcement: &BootstrapDeviceAnnouncement<'_>,
    message: &[u8],
) -> Result<(), Refused> {
    let of_code = announcement.code_number == answered.code_number && announcement.device == answered.device;
    require(of_code, Rule::BootstrappingCode)?;
    let same_session =
        announcement.session_key == answered.session_key && announcement.boot_count == answered.boot_count;
    require(same_session, Rule::Session)?;
    let addressed = announcement.addressee == own.device && announcement.addressee_session == own.session;
    require(addressed, Rule::Addressee)?;
    let (to_be_signed, signature) =
        split_signature(message, crypto.suite().lengths().device_signature).map_err(|_| Rule::Malformed)?;
    let verified = verify_signed(crypto, Signer::Device, answered.device_key, group, to_be_signed, signature);
    require(verified.is_ok(), Rule::Signature)
}

/// What a new device checks a bootstrap packet against: the bootstrap host announcement it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnsweringHost<'a> {
    /// The Group of the announcement.
    pub(crate) group: Group<'a>,
    /// The public key of the host.
    pub(crate) device_key: &'a [u8],
}

/// Checks the content of a bootstrap packet, whose `GroupState` is `state_message` as it came
/// (format 9.9): the owner signature of the group state over the Group of the bootstrap host
/// announcement, the index of the host's line, the key in it, and its proof.
///
/// # Errors
///
/// `CPB_CHECK_EPOCH` for a group state of another Group, `CPB_CHECK_SIGNATURE`, `CPB_CHECK_HOST` for a
/// line at another index or of another key, `CPB_CHECK_INCLUSION_PROOF`.
pub(crate) fn check_bootstrap_packet(
    crypto: &dyn SuiteCrypto,
    host: &AnsweringHost<'_>,
    content: &BootstrapPacketContent<'_>,
    state_message: &[u8],
) -> Result<(), Refused> {
    let state = &content.group_state;
    require(state.group() == host.group, Rule::Epoch)?;
    require(verify_group_state(crypto, state, state_message).is_ok(), Rule::Signature)?;
    require(content.host_line_proof.line_index == state.host, Rule::Host)?;
    require(content.host_line.member_key == host.device_key, Rule::Host)?;
    let line = ProvenLine { line: content.host_line, proof: content.host_line_proof };
    let leads = proven_line_leads_to_root(crypto, &line, state)
        .map_err(|_| Failure::new(Status::Internal, SECTION_PACKETS, here!()))?;
    require(leads, Rule::InclusionProof)
}

/// What one side adds to the keys of a bootstrapping exchange (format 10.2). It borrows a secret: its
/// `Debug` does not show it.
#[derive(Clone, Copy)]
pub(crate) struct KeyShare<'a> {
    /// The side.
    pub(crate) side: ExchangeSide<'a>,
    /// The reference of the encapsulation it made, Nh bytes.
    pub(crate) encapsulation: &'a [u8],
    /// The secret it encapsulated, Nss bytes.
    pub(crate) secret: &'a [u8],
}

impl core::fmt::Debug for KeyShare<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("KeyShare")
            .field("side", &self.side)
            .field("encapsulation", &self.encapsulation)
            .finish_non_exhaustive()
    }
}

/// The keys of the direction from `sender` to `receiver` of a bootstrapping exchange over `group`
/// of the kind `exchange`, with `third_secret`: the code secret, or the shared key of a short code (format
/// 10.2).
///
/// # Errors
///
/// A length is not that of the suite, a defect.
pub(crate) fn exchange_keys(
    crypto: &dyn SuiteCrypto,
    exchange: Exchange,
    group: Group<'_>,
    third_secret: &[u8],
    sender: &KeyShare<'_>,
    receiver: &KeyShare<'_>,
) -> Result<PacketKeys, ScheduleError> {
    let context = KeyContext {
        exchange,
        cipher_suite: crypto.suite(),
        group,
        sender: sender.side.device,
        sender_session: sender.side.session,
        sender_boot_count: sender.side.boot_count,
        sender_encapsulation: sender.encapsulation,
        receiver: receiver.side.device,
        receiver_session: receiver.side.session,
        receiver_boot_count: receiver.side.boot_count,
        receiver_encapsulation: receiver.encapsulation,
    };
    let input = PacketKeyInput {
        secret_of_sender: sender.secret,
        secret_of_receiver: receiver.secret,
        third_secret: Some(third_secret),
        context,
    };
    PacketKeys::derive(crypto, &input)
}
