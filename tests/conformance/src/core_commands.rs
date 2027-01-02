// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the core that format Appendix C.3 names as inputs, each with arguments that
//! are valid apart from the state of the device, and the check that a device refused a command
//! and changed nothing (format C.3, "refuses it"; api.md 4).

use cpb_simulator::device::Call;
use cpb_simulator::interface::LogRecord;
use cpb_simulator::{Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_status};

use crate::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use crate::group::{CODE_VALID_SECONDS, event_kinds, hosted_group, new_device, step_ok};
use crate::manage::{GROUP_COPY_PART, last_group_copy, owner_key, recovery_keys};
use crate::states::{Subject, snapshot};
use crate::{Claim, Failure, record};

/// The session lifetime a command sets, in seconds: below any maximum of a group state.
pub const SHORTER_SESSION_LIFETIME_SECONDS: u32 = 120;
/// The application protocol of the transfers a command opens or limits.
pub const COMMAND_PROTOCOL: u16 = 11;
/// The length a command declares for a transfer, in data packets.
pub const COMMAND_TRANSFER_LENGTH: u32 = 2;
/// The limit of data packets a command sets for one application protocol.
pub const COMMAND_RECEIVE_LIMIT: u32 = 4;
/// The transfer number a command names where the device opened none.
pub const UNOPENED_TRANSFER_NUMBER: u32 = 1;
/// The number of the first data packet of a transfer: the setup packet is packet 0 (format 9.5).
pub const FIRST_DATA_PACKET_NUMBER: u32 = 1;
/// The identifier of a bootstrapping code or a signature request that no core gave: identifiers a
/// core gives in one run count up from its first, so a run of these tests never comes to it.
pub const IDENTIFIER_NOT_GIVEN: u32 = u32::MAX;
/// The bytes a command gives as the signature for a request the core never made.
pub const SIGNATURE_NOT_ASKED_FOR: &[u8] = b"signature nobody asked for";
/// The note a command gives for a bootstrapping code.
pub const COMMAND_NOTE: &[u8] = b"who brought the code";
/// The threshold a command raises a sender's transfer numbers or a transfer's packet numbers to.
pub const COMMAND_THRESHOLD: u32 = 1;
/// The payload of a data packet a command sends.
pub const COMMAND_PAYLOAD: &[u8] = b"command";
/// The line a command lets send: that of the first group member after the host.
pub const COMMAND_SENDER_LINE: u16 = 1;
/// The line a command lets it send to: the host's.
pub const COMMAND_RECEIVER_LINE: u16 = 0;
/// The number of lines a command lets it send to.
const ONE_LINE: u16 = 1;
/// The bytes of a code number no bootstrapping code has: a code number is a hash of a random secret.
const CODE_NUMBER_NOT_USED: u8 = 0;
/// The byte of the application data hash a command sets: any value is one.
const COMMAND_HASH_BYTE: u8 = 0xA5;
/// The display name a new device proposes in a command.
pub const PROPOSED_NAME: &[u8] = b"proposed";
/// The digits of a short bootstrapping code nobody issued: every digit but the last, and the last.
/// The code lies in the range of every suite and is none of the ones left out as easy to guess, all
/// digits equal or in order (format 8.6), so a refusal of it speaks of the state of the device.
const SHORT_CODE_DIGIT: char = '1';
/// See `SHORT_CODE_DIGIT`.
const SHORT_CODE_LAST_DIGIT: char = '2';

/// A short bootstrapping code of `digits` digits that is valid and that nobody issued.
#[must_use]
pub fn short_code_of(digits: usize) -> String {
    std::iter::repeat_n(SHORT_CODE_DIGIT, digits.saturating_sub(1)).chain([SHORT_CODE_LAST_DIGIT]).collect()
}

/// A command of the core: those that format C.3 names as inputs, in the order of its row for a
/// stopped device, and then those of `BESIDE_THE_TABLE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// `cpb_core_create_group`.
    CreateGroup,
    /// `cpb_core_take_group_copy`.
    TakeGroupCopy,
    /// `cpb_core_draft_begin`.
    DraftBegin,
    /// `cpb_core_draft_add_member`.
    DraftAddMember,
    /// `cpb_core_draft_remove_member`.
    DraftRemoveMember,
    /// `cpb_core_draft_set_permissions`.
    DraftSetPermissions,
    /// `cpb_core_draft_set_session_lifetime`.
    DraftSetSessionLifetime,
    /// `cpb_core_draft_set_group_name`.
    DraftSetGroupName,
    /// `cpb_core_draft_set_application_data_hash`.
    DraftSetApplicationDataHash,
    /// `cpb_core_approve_draft`.
    ApproveDraft,
    /// `cpb_core_drop_admission_request`.
    DropAdmissionRequest,
    /// `cpb_core_update_owner_key`.
    UpdateOwnerKey,
    /// `cpb_core_sign_group_closure`.
    SignGroupClosure,
    /// `cpb_core_start_session`.
    StartSession,
    /// `cpb_core_set_session_lifetime`.
    SetSessionLifetime,
    /// `cpb_core_open_transfer`.
    OpenTransfer,
    /// `cpb_core_send_data`.
    SendData,
    /// `cpb_core_cancel_transfer`.
    CancelTransfer,
    /// `cpb_core_set_receive_limit`.
    SetReceiveLimit,
    /// `cpb_core_forget_transfers`.
    ForgetTransfers,
    /// `cpb_core_forget_packets`.
    ForgetPackets,
    /// `cpb_core_suspend_member`.
    SuspendMember,
    /// `cpb_core_cancel_suspension`.
    CancelSuspension,
    /// `cpb_core_certify_group_state`.
    CertifyGroupState,
    /// `cpb_core_issue_bootstrapping_code`.
    IssueBootstrappingCode,
    /// `cpb_core_accept_bootstrapping_code`.
    AcceptBootstrappingCode,
    /// `cpb_core_revoke_bootstrapping_code`.
    RevokeBootstrappingCode,
    /// `cpb_core_enter_short_code`.
    EnterShortCode,
    /// `cpb_core_issue_device_bootstrapping_code`.
    IssueDeviceBootstrappingCode,
    /// `cpb_core_start_bootstrapping`.
    StartBootstrapping,
    /// `cpb_core_issue_short_code`.
    IssueShortCode,
    /// `cpb_core_open_short_code_window`.
    OpenShortCodeWindow,
    /// `cpb_core_close_short_code_window`.
    CloseShortCodeWindow,
    /// `cpb_core_generate_device_key`.
    GenerateDeviceKey,
    /// `cpb_core_set_external_device_key`.
    SetExternalDeviceKey,
    /// `cpb_core_set_code_note`.
    SetCodeNote,
    /// `cpb_core_supply_signature`.
    SupplySignature,
    /// `cpb_core_cancel_signature_request`.
    CancelSignatureRequest,
}

impl Command {
    /// Every command that is an input of C.3, in the order of its row for a stopped device.
    pub const ALL: [Self; 33] = [
        Self::CreateGroup,
        Self::TakeGroupCopy,
        Self::DraftBegin,
        Self::DraftAddMember,
        Self::DraftRemoveMember,
        Self::DraftSetPermissions,
        Self::DraftSetSessionLifetime,
        Self::DraftSetGroupName,
        Self::DraftSetApplicationDataHash,
        Self::ApproveDraft,
        Self::DropAdmissionRequest,
        Self::UpdateOwnerKey,
        Self::SignGroupClosure,
        Self::StartSession,
        Self::SetSessionLifetime,
        Self::OpenTransfer,
        Self::SendData,
        Self::CancelTransfer,
        Self::SetReceiveLimit,
        Self::ForgetTransfers,
        Self::ForgetPackets,
        Self::SuspendMember,
        Self::CancelSuspension,
        Self::CertifyGroupState,
        Self::IssueBootstrappingCode,
        Self::AcceptBootstrappingCode,
        Self::RevokeBootstrappingCode,
        Self::EnterShortCode,
        Self::IssueDeviceBootstrappingCode,
        Self::StartBootstrapping,
        Self::IssueShortCode,
        Self::OpenShortCodeWindow,
        Self::CloseShortCodeWindow,
    ];

    /// The commands of the header that a state of the device may refuse and that no row of C.3
    /// names as an input.
    pub const BESIDE_THE_TABLE: [Self; 5] = [
        Self::GenerateDeviceKey,
        Self::SetExternalDeviceKey,
        Self::SetCodeNote,
        Self::SupplySignature,
        Self::CancelSignatureRequest,
    ];

    /// The function of `include/cpb.h`.
    #[must_use]
    pub const fn function(self) -> &'static str {
        match self {
            Self::CreateGroup => "cpb_core_create_group",
            Self::TakeGroupCopy => "cpb_core_take_group_copy",
            Self::DraftBegin => "cpb_core_draft_begin",
            Self::DraftAddMember => "cpb_core_draft_add_member",
            Self::DraftRemoveMember => "cpb_core_draft_remove_member",
            Self::DraftSetPermissions => "cpb_core_draft_set_permissions",
            Self::DraftSetSessionLifetime => "cpb_core_draft_set_session_lifetime",
            Self::DraftSetGroupName => "cpb_core_draft_set_group_name",
            Self::DraftSetApplicationDataHash => "cpb_core_draft_set_application_data_hash",
            Self::ApproveDraft => "cpb_core_approve_draft",
            Self::DropAdmissionRequest => "cpb_core_drop_admission_request",
            Self::UpdateOwnerKey => "cpb_core_update_owner_key",
            Self::SignGroupClosure => "cpb_core_sign_group_closure",
            Self::StartSession => "cpb_core_start_session",
            Self::SetSessionLifetime => "cpb_core_set_session_lifetime",
            Self::OpenTransfer => "cpb_core_open_transfer",
            Self::SendData => "cpb_core_send_data",
            Self::SetReceiveLimit => "cpb_core_set_receive_limit",
            Self::ForgetTransfers => "cpb_core_forget_transfers",
            Self::ForgetPackets => "cpb_core_forget_packets",
            Self::SuspendMember => "cpb_core_suspend_member",
            Self::CancelSuspension => "cpb_core_cancel_suspension",
            Self::CertifyGroupState => "cpb_core_certify_group_state",
            Self::IssueBootstrappingCode => "cpb_core_issue_bootstrapping_code",
            Self::AcceptBootstrappingCode => "cpb_core_accept_bootstrapping_code",
            Self::EnterShortCode => "cpb_core_enter_short_code",
            Self::IssueDeviceBootstrappingCode => "cpb_core_issue_device_bootstrapping_code",
            Self::StartBootstrapping => "cpb_core_start_bootstrapping",
            Self::IssueShortCode => "cpb_core_issue_short_code",
            Self::OpenShortCodeWindow => "cpb_core_open_short_code_window",
            Self::CancelTransfer => "cpb_core_cancel_transfer",
            Self::RevokeBootstrappingCode => "cpb_core_revoke_bootstrapping_code",
            Self::CloseShortCodeWindow => "cpb_core_close_short_code_window",
            Self::GenerateDeviceKey => "cpb_core_generate_device_key",
            Self::SetExternalDeviceKey => "cpb_core_set_external_device_key",
            Self::SetCodeNote => "cpb_core_set_code_note",
            Self::SupplySignature => "cpb_core_supply_signature",
            Self::CancelSignatureRequest => "cpb_core_cancel_signature_request",
        }
    }

    /// Whether the command is about the short bootstrapping code, which a suite may lack
    /// (format 4.2, 8.6).
    #[must_use]
    pub const fn needs_short_code(self) -> bool {
        matches!(
            self,
            Self::EnterShortCode | Self::IssueShortCode | Self::OpenShortCodeWindow | Self::CloseShortCodeWindow
        )
    }
}

/// Arguments for every command, valid apart from the state of the device: keys of the group owner and a group
/// copy of the subject's group, a peer, codes made by a donor group, and digits of the suite's length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arguments {
    /// The public recovery key of the epoch the subject's group is in, which `cpb_core_create_group`
    /// is given as the confirming key.
    pub recovery_key: Vec<u8>,
    /// A public recovery key after it.
    pub new_recovery_key: Vec<u8>,
    /// The public owner key of that epoch.
    pub owner_key: Vec<u8>,
    /// The last group copy of the subject's group, or the donor's while its host gave none.
    pub group_copy: Vec<u8>,
    /// The key reference of another device: a group member other than the host for a group
    /// member, the first group member for the host, and the donor's host for the others.
    pub peer: Vec<u8>,
    /// A bootstrapping code the donor's host issued.
    pub host_code: Vec<u8>,
    /// A bootstrapping code the donor's new device issued.
    pub device_code: Vec<u8>,
    /// Digits of a short code of the suite, empty in a suite without one.
    pub digits: String,
    /// The cipher suite of the subject's group.
    pub suite: cpb_cipher_suite,
    /// The public device key of the donor's host, valid in that suite.
    pub device_key: Vec<u8>,
}

impl Arguments {
    /// The arguments of a command that names no device and carries no key, code or copy.
    #[must_use]
    pub const fn of_no_device(suite: cpb_cipher_suite) -> Self {
        Self {
            recovery_key: Vec::new(),
            new_recovery_key: Vec::new(),
            owner_key: Vec::new(),
            group_copy: Vec::new(),
            peer: Vec::new(),
            host_code: Vec::new(),
            device_code: Vec::new(),
            digits: String::new(),
            suite,
            device_key: Vec::new(),
        }
    }
}

/// What a donor group gives: valid codes from devices the subject never meets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Donor {
    /// The key reference of its host.
    pub host_reference: Vec<u8>,
    /// A bootstrapping code its host issued.
    pub host_code: Vec<u8>,
    /// A bootstrapping code its new device issued.
    pub device_code: Vec<u8>,
    /// The public device key of its host.
    pub device_key: Vec<u8>,
    /// The group copy the application of its host saved.
    pub group_copy: Vec<u8>,
}

/// Makes a hosted group and a new device of `suite` whose codes the subject of a test is given,
/// and cuts them off from the network, so that what the subject does never reaches them.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn donor(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Donor, Failure> {
    let group = hosted_group(world, test, suite)?;
    let (issued, host_code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
    let device = new_device(world, test, "donor device", suite)?;
    let (issued, device_code) = world.issue_device_bootstrapping_code(device)?;
    step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
    world.isolated.extend([
        Participant::Owner(group.owner),
        Participant::Device(group.host.device),
        Participant::Device(device),
    ]);
    let device_key = world.device_key(group.host.device)?;
    let group_copy = last_group_copy(world, &group)?;
    Ok(Donor { host_reference: group.host.reference, host_code: host_code.code, device_code, device_key, group_copy })
}

/// The arguments of the commands for `subject`, with codes from `donor`.
///
/// # Errors
///
/// The owner keys of the group cannot be made.
pub fn arguments(world: &mut World, subject: &Subject, donor: &Donor) -> Result<Arguments, Failure> {
    let group = &subject.group;
    let (recovery_key, new_recovery_key) = recovery_keys(world, group)?;
    let owner_key = owner_key(world, group)?;
    let group_copy = last_group_copy(world, group).unwrap_or_else(|_| donor.group_copy.clone());
    let peer = if subject.device == group.host.device {
        group.members.first().map_or_else(|| donor.host_reference.clone(), |member| member.reference.clone())
    } else if group.members.iter().any(|member| member.device == subject.device) {
        group
            .members
            .iter()
            .find(|member| member.device != subject.device)
            .map_or_else(|| group.host.reference.clone(), |member| member.reference.clone())
    } else {
        donor.host_reference.clone()
    };
    let digits_count = usize::try_from(short_code_digits(group.suite)).unwrap_or(0);
    Ok(Arguments {
        recovery_key,
        new_recovery_key,
        owner_key,
        group_copy,
        peer,
        host_code: donor.host_code.clone(),
        device_code: donor.device_code.clone(),
        digits: short_code_of(digits_count),
        suite: group.suite,
        device_key: donor.device_key.clone(),
    })
}

/// Calls `command` on the core of `device` with `arguments`, and gives the call.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface.
pub fn invoke(world: &mut World, device: usize, command: Command, arguments: &Arguments) -> Result<Call, Failure> {
    let peer = arguments.peer.as_slice();
    let call = match command {
        Command::CreateGroup => {
            world.create_group(device, arguments.suite, &arguments.recovery_key, &arguments.new_recovery_key)?
        }
        Command::TakeGroupCopy => {
            world.take_group_copy(device, &arguments.group_copy, GROUP_COPY_PART, &arguments.recovery_key)?
        }
        Command::DraftBegin => world.draft_begin(device)?,
        Command::DraftAddMember => world.draft_add_member(device, None, PROPOSED_NAME)?.0,
        Command::DraftRemoveMember => world.draft_remove_member(device, peer)?,
        Command::DraftSetPermissions => {
            world.draft_set_permissions(device, COMMAND_SENDER_LINE, COMMAND_RECEIVER_LINE, ONE_LINE, true)?
        }
        Command::DraftSetSessionLifetime => {
            world.draft_set_session_lifetime(device, SHORTER_SESSION_LIFETIME_SECONDS)?
        }
        Command::DraftSetGroupName => world.draft_set_group_name(device, PROPOSED_NAME)?,
        Command::DraftSetApplicationDataHash => {
            // An application data hash and a key reference are both Nh bytes.
            world.draft_set_application_data_hash(device, &vec![COMMAND_HASH_BYTE; peer.len()])?
        }
        Command::ApproveDraft => world.approve_draft(device, &arguments.owner_key)?,
        Command::DropAdmissionRequest => {
            // A code number and a key reference are both Nh bytes.
            world.drop_admission_request(device, &vec![CODE_NUMBER_NOT_USED; peer.len()])?
        }
        Command::UpdateOwnerKey => {
            world.update_owner_key(device, &arguments.recovery_key, &arguments.new_recovery_key)?
        }
        Command::SignGroupClosure => world.sign_group_closure(device, &arguments.recovery_key)?,
        Command::StartSession => world.start_session(device)?,
        Command::SetSessionLifetime => world.set_session_lifetime(device, SHORTER_SESSION_LIFETIME_SECONDS)?,
        Command::OpenTransfer => world.open_transfer(device, peer, COMMAND_TRANSFER_LENGTH, COMMAND_PROTOCOL)?.0,
        Command::SendData => {
            world.send_data(device, peer, UNOPENED_TRANSFER_NUMBER, FIRST_DATA_PACKET_NUMBER, false, COMMAND_PAYLOAD)?
        }
        Command::SetReceiveLimit => world.set_receive_limit(device, COMMAND_PROTOCOL, COMMAND_RECEIVE_LIMIT)?,
        Command::ForgetTransfers => world.forget_transfers(device, peer, COMMAND_THRESHOLD)?,
        Command::ForgetPackets => world.forget_packets(device, peer, UNOPENED_TRANSFER_NUMBER, COMMAND_THRESHOLD)?,
        Command::SuspendMember => world.suspend_member(device, peer)?,
        Command::CancelSuspension => world.cancel_suspension(device, peer)?,
        Command::CertifyGroupState => world.certify_group_state(device)?,
        Command::IssueBootstrappingCode => world.issue_bootstrapping_code(device, CODE_VALID_SECONDS, None)?.0,
        Command::AcceptBootstrappingCode => {
            world.accept_bootstrapping_code(device, CODE_VALID_SECONDS, &arguments.device_code)?.0
        }
        Command::EnterShortCode => world.enter_short_code(device, CODE_VALID_SECONDS, &arguments.digits)?.0,
        Command::IssueDeviceBootstrappingCode => world.issue_device_bootstrapping_code(device)?.0,
        Command::StartBootstrapping => world.start_bootstrapping(device, &arguments.host_code, PROPOSED_NAME)?,
        Command::IssueShortCode => world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?.0,
        Command::OpenShortCodeWindow => {
            world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?
        }
        Command::CancelTransfer => world.cancel_transfer(device, peer, UNOPENED_TRANSFER_NUMBER)?,
        Command::RevokeBootstrappingCode => world.revoke_bootstrapping_code(device, IDENTIFIER_NOT_GIVEN)?,
        Command::CloseShortCodeWindow => world.close_short_code_window(device)?,
        Command::GenerateDeviceKey => world.make_device_key(device, arguments.suite)?,
        Command::SetExternalDeviceKey => {
            world.set_external_device_key(device, arguments.suite, &arguments.device_key)?
        }
        Command::SetCodeNote => world.set_code_note(device, IDENTIFIER_NOT_GIVEN, COMMAND_NOTE)?,
        Command::SupplySignature => {
            let signature = SIGNATURE_NOT_ASKED_FOR;
            world.core_command(device, command.function(), |core| {
                // SAFETY: the core is live; the signature is valid for the call.
                unsafe {
                    cpb_sys::cpb_core_supply_signature(core, IDENTIFIER_NOT_GIVEN, signature.as_ptr(), signature.len())
                }
            })?
        }
        Command::CancelSignatureRequest => world.core_command(device, command.function(), |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_cancel_signature_request(core, IDENTIFIER_NOT_GIVEN) }
        })?,
    };
    Ok(call)
}

/// The statuses that are no answer to a command (api.md 2.7, A.4): two speak of a poll function and
/// of a message, one of a defect of the library, and one of a build without the function, which the
/// builds these tests run on have.
const NO_ANSWER_TO_A_COMMAND: [cpb_status; 4] = [
    cpb_status::CPB_STATUS_EMPTY,
    cpb_status::CPB_STATUS_DISCARDED,
    cpb_status::CPB_STATUS_INTERNAL,
    cpb_status::CPB_STATUS_NOT_BUILT,
];

/// The status a refusal must give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The text names this status.
    Status(cpb_status),
    /// The text leaves it open which of these fits.
    OneOf(&'static [cpb_status]),
    /// The text says the device refuses and names no status: any that refuses a command.
    AnyRefusal,
    /// The text says the command changes nothing and names no status: `CPB_STATUS_OK` or any that
    /// refuses a command.
    AnyStatus,
}

impl Refusal {
    /// Whether `status` fits.
    #[must_use]
    pub fn admits(self, status: cpb_status) -> bool {
        match self {
            Self::Status(named) => status == named,
            Self::OneOf(named) => named.contains(&status),
            Self::AnyRefusal => status != cpb_status::CPB_STATUS_OK && Self::AnyStatus.admits(status),
            Self::AnyStatus => !NO_ANSWER_TO_A_COMMAND.contains(&status),
        }
    }

    /// The status the text expects, in words.
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Self::Status(named) => format!("{named:?}"),
            Self::OneOf(named) => format!("one of {named:?}"),
            Self::AnyRefusal => {
                format!("a status that refuses a command: not CPB_STATUS_OK and none of {NO_ANSWER_TO_A_COMMAND:?}")
            }
            Self::AnyStatus => format!("a status of a command: none of {NO_ANSWER_TO_A_COMMAND:?}"),
        }
    }
}

/// Whether a call that returned `status` left the trace of a failed call: a log record of that
/// status among `logged`, which `cpb_core_last_error` gives too; and a call that did not fail none,
/// with the last error as it was `before` (api.md 9.2).
#[must_use]
pub fn is_traced(
    status: cpb_status,
    logged: &[cpb_status],
    before: Option<&LogRecord>,
    after: Option<&LogRecord>,
) -> bool {
    if status == cpb_status::CPB_STATUS_OK {
        return before == after;
    }
    logged.contains(&status) && after.is_some_and(|record| record.status == status)
}

/// Calls `command` on `device` and records whether it was refused as `refusal` says and changed
/// nothing: the device sends nothing, reports no event, asks for no signature and to write nothing,
/// and its snapshot, the devices whose sessions it holds, its records and its deadline stay as they
/// were; and whether the refusal is in its log and is its last error. Gives whether that held.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn refuses(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    command: Command,
    arguments: &Arguments,
    refusal: Refusal,
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let error_before = last_error(world, device)?;
    let deadline_before = world.deadlines.get(device).copied().flatten();
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = invoke(world, device, command, arguments)?;
    let after = snapshot(world, device)?;
    let error_after = last_error(world, device)?;
    let deadline = world.deadlines.get(device).copied().flatten();
    let logged: Vec<cpb_status> = world.logs_since(participant, mark).iter().map(|log| log.status).collect();
    let traced = is_traced(call.status, &logged, error_before.as_ref(), error_after.as_ref());
    let signatures = world.signature_requests_since(participant, mark).len();
    let sent = world.sent_since(participant, mark).len();
    let events = event_kinds(world, participant, mark);
    let quiet =
        sent == 0 && signatures == 0 && deadline == deadline_before && world.events_since(participant, mark).is_empty();
    let held = refusal.admits(call.status) && quiet && traced && before == after;
    let observed = format!(
        "{} returned {:?}; logged {logged:?}, last error {:?}; sent {sent}; signature requests {signatures}; \
         events: {events}; deadline {deadline_before:?} then {deadline:?}; snapshot, sessions held and records \
         unchanged: {}",
        call.function,
        call.status,
        error_after.map(|record| record.status),
        before == after
    );
    record(world, claim, &observed, held)?;
    Ok(held)
}

/// The record of the last call that failed on a device (`cpb_core_last_error`).
fn last_error(world: &mut World, device: usize) -> Result<Option<LogRecord>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    Ok(holder.last_error()?.1)
}

#[cfg(test)]
mod tests {
    use super::{Refusal, is_traced};
    use cpb_sys::cpb_status;

    #[test]
    fn a_defect_and_the_answers_of_other_functions_refuse_no_command() {
        for status in [
            cpb_status::CPB_STATUS_EMPTY,
            cpb_status::CPB_STATUS_DISCARDED,
            cpb_status::CPB_STATUS_INTERNAL,
            cpb_status::CPB_STATUS_NOT_BUILT,
        ] {
            assert!(!Refusal::AnyRefusal.admits(status), "{status:?}");
            assert!(!Refusal::AnyStatus.admits(status), "{status:?}");
        }
        assert!(Refusal::AnyRefusal.admits(cpb_status::CPB_STATUS_WRONG_STATE));
        assert!(!Refusal::AnyRefusal.admits(cpb_status::CPB_STATUS_OK));
        assert!(Refusal::AnyStatus.admits(cpb_status::CPB_STATUS_OK));
    }

    #[test]
    fn a_refusal_without_its_log_record_or_last_error_is_seen() {
        let refused = cpb_status::CPB_STATUS_WRONG_STATE;
        assert!(!is_traced(refused, &[], None, None));
        assert!(!is_traced(refused, &[refused], None, None));
        assert!(is_traced(cpb_status::CPB_STATUS_OK, &[], None, None));
    }
}
