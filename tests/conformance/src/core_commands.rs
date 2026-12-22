// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the core that format Appendix C.3 names as inputs, each with arguments that
//! are valid apart from the state of the device, and the check that a device refused a command
//! and changed nothing (format C.3, "refuses it"; api.md 4).

use cpb_simulator::device::Call;
use cpb_simulator::interface::LogRecord;
use cpb_simulator::{GroupBinding, Participant, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_status};

use crate::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use crate::group::{CODE_VALID_SECONDS, event_kinds, hosted_group, new_device, step_ok};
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
/// The threshold a command raises a sender's transfer numbers or a transfer's packet numbers to.
pub const COMMAND_THRESHOLD: u32 = 1;
/// The payload of a data packet a command sends.
pub const COMMAND_PAYLOAD: &[u8] = b"command";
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

/// A command of the core: those that format C.3 names as inputs, in the order of row T-091, and then
/// those of `BESIDE_THE_TABLE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// `cpb_core_bind_group`.
    BindGroup,
    /// `cpb_core_start_session`.
    StartSession,
    /// `cpb_core_set_session_lifetime`.
    SetSessionLifetime,
    /// `cpb_core_open_transfer`.
    OpenTransfer,
    /// `cpb_core_send_data`.
    SendData,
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
    /// `cpb_core_cancel_transfer`.
    CancelTransfer,
    /// `cpb_core_revoke_bootstrapping_code`.
    RevokeBootstrappingCode,
    /// `cpb_core_close_short_code_window`.
    CloseShortCodeWindow,
    /// `cpb_core_generate_device_key`.
    GenerateDeviceKey,
    /// `cpb_core_set_external_device_key`.
    SetExternalDeviceKey,
    /// `cpb_core_supply_signature`.
    SupplySignature,
    /// `cpb_core_cancel_signature_request`.
    CancelSignatureRequest,
}

impl Command {
    /// Every command that is an input of C.3, in the order of row T-091.
    pub const ALL: [Self; 18] = [
        Self::BindGroup,
        Self::StartSession,
        Self::SetSessionLifetime,
        Self::OpenTransfer,
        Self::SendData,
        Self::SetReceiveLimit,
        Self::ForgetTransfers,
        Self::ForgetPackets,
        Self::SuspendMember,
        Self::CancelSuspension,
        Self::CertifyGroupState,
        Self::IssueBootstrappingCode,
        Self::AcceptBootstrappingCode,
        Self::EnterShortCode,
        Self::IssueDeviceBootstrappingCode,
        Self::StartBootstrapping,
        Self::IssueShortCode,
        Self::OpenShortCodeWindow,
    ];

    /// The commands of the header that a state of the device may refuse and that no row of C.3
    /// names as an input.
    pub const BESIDE_THE_TABLE: [Self; 7] = [
        Self::CancelTransfer,
        Self::RevokeBootstrappingCode,
        Self::CloseShortCodeWindow,
        Self::GenerateDeviceKey,
        Self::SetExternalDeviceKey,
        Self::SupplySignature,
        Self::CancelSignatureRequest,
    ];

    /// The function of `include/cpb.h`.
    #[must_use]
    pub const fn function(self) -> &'static str {
        match self {
            Self::BindGroup => "cpb_core_bind_group",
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

/// Arguments for every command, valid apart from the state of the device: a binding of the
/// subject's group, a peer, codes made by a donor group, and digits of the suite's length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arguments {
    /// The binding the subject's tool gives (`cpb_tool_get_group`).
    pub binding: GroupBinding,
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
        Participant::Tool(group.tool),
        Participant::Device(group.host.device),
        Participant::Device(device),
    ]);
    let device_key = world.device_key(group.host.device)?;
    Ok(Donor { host_reference: group.host.reference, host_code: host_code.code, device_code, device_key })
}

/// The arguments of the commands for `subject`, with codes from `donor`.
///
/// # Errors
///
/// The tool gives no binding.
pub fn arguments(world: &mut World, subject: &Subject, donor: &Donor) -> Result<Arguments, Failure> {
    let binding = world.group_of_tool(subject.group.tool)?;
    let group = &subject.group;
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
        binding,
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
        Command::BindGroup => world.bind_group(device, &arguments.binding)?,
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

/// The statuses that are no answer to a command (api.md 2.7, A.5): two speak of a poll function and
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
            Self::AnyRefusal => status != cpb_status::CPB_STATUS_OK && Self::AnyStatus.admits(status),
            Self::AnyStatus => !NO_ANSWER_TO_A_COMMAND.contains(&status),
        }
    }

    /// The status the text expects, in words.
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Self::Status(named) => format!("{named:?}"),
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
