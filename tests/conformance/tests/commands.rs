// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a command of the core: a device in each state of
//! C.1 is given each command, and does what the row names: refuses it and changes nothing, or
//! takes it with what follows at the interface.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_digits};
use cpb_conformance::core_commands::{
    Arguments, COMMAND_PROTOCOL, Command, PROPOSED_NAME, Refusal, SHORTER_SESSION_LIFETIME_SECONDS, arguments, donor,
    invoke, refuses,
};
use cpb_conformance::group::Member as GroupMember;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, SETTLE_STEPS, admit_held_devices, approve_first_state, begin_member_sessions,
    bootstrap_with_host_code, created_group, event_kinds, group_with_members, hosted_group, new_device,
    next_group_state, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{
    CERTIFICATE, deliver_holding, holds_record, require_suites, required, sent_kinds, supported_suites,
};
use cpb_conformance::states::{DeviceState, expect_state, message_kind, reach};
use cpb_conformance::{Failure, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MILLISECONDS_PER_SECOND, CPB_MIN_ENTROPY_LENGTH, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite,
    cpb_diagnostics_mode, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_signing_key, cpb_status,
};

use DeviceState::{
    Bootstrapped, Host, HostAfterClosure, HostWithoutCertificate, HostWithoutGroupState, Member,
    MemberWithoutCertificate, NewDevice, Stopped,
};

/// The seed of every run in this file.
const SEED: u64 = 0x434F_4D4D_414E_4453;
/// The application protocol of the transfers that the receiver limits.
const LIMITED_PROTOCOL: u16 = COMMAND_PROTOCOL;
/// The application protocol of the transfers that the receiver does not limit.
const UNLIMITED_PROTOCOL: u16 = 12;
/// The limit of data packets the receiver sets for `LIMITED_PROTOCOL` in the test of limits.
const ONE_PACKET: u32 = 1;
/// The length of a transfer of the tests of limits and thresholds, in data packets.
const THREE_PACKETS: u32 = 3;
/// The payload of a data packet of these tests.
const PAYLOAD: &[u8] = b"payload";
/// The number of the first data packet of a transfer (format 9.5).
const FIRST_PACKET: u32 = 1;

/// Every state but Stopped: the states in which a device takes a command at all.
const LIVE_STATES: [DeviceState; 8] = [
    NewDevice,
    HostWithoutGroupState,
    Bootstrapped,
    MemberWithoutCertificate,
    Member,
    HostWithoutCertificate,
    Host,
    HostAfterClosure,
];

/// The packets of `transfer_number` a device reported accepted since `mark`, by packet number.
fn accepted_packets(world: &World, device: usize, mark: usize, transfer_number: u32) -> Vec<u64> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED)
        .filter_map(|event| match &event.detail {
            EventDetail::Transfer { transfer_number: number, numbers, .. } if *number == transfer_number => {
                numbers.first().copied()
            }
            _ => None,
        })
        .collect()
}

/// Whether a device reported the transfer `transfer_number` opened since `mark`.
fn opened(world: &World, device: usize, mark: usize, transfer_number: u32) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
            && matches!(&event.detail, EventDetail::Transfer { transfer_number: number, .. } if *number == transfer_number)
    })
}

/// Why a device that no group state names yet sends no transfer (format C.3).
const NO_STATE_PERMITS_A_TRANSFER: &str = "it holds no group state that permits a transfer";
/// The refusals for the state of the device itself, which come before those for the receiver and for the
/// transfer (api.md 4.3): its group state does not permit the command, or it holds no certificate of one yet.
const FOR_THE_STATE_OF_A_BOOTSTRAPPED_DEVICE: [cpb_status; 2] =
    [cpb_status::CPB_STATUS_NOT_PERMITTED, cpb_status::CPB_STATUS_NOT_READY];
/// Those of a device without any group state, whose state the command may also not fit at all.
const FOR_THE_STATE_OF_THE_DEVICE: [cpb_status; 3] =
    [cpb_status::CPB_STATUS_NOT_PERMITTED, cpb_status::CPB_STATUS_NOT_READY, cpb_status::CPB_STATUS_WRONG_STATE];

/// What a state refuses of a command, by the row of C.3 that says so: the row, the status the text
/// names, and the reason the row gives. None where the row takes the command.
fn refusal_of(state: DeviceState, command: Command) -> Option<(&'static str, Refusal, &'static str)> {
    use Command::{
        AcceptBootstrappingCode, ApproveDraft, CancelSuspension, CancelTransfer, CertifyGroupState,
        CloseShortCodeWindow, CreateGroup, DraftAddMember, DraftBegin, DraftRemoveMember, DraftSetApplicationDataHash,
        DraftSetGroupName, DraftSetPermissions, DraftSetSessionLifetime, DropAdmissionRequest, EnterShortCode,
        ForgetPackets, ForgetTransfers, IssueBootstrappingCode, IssueDeviceBootstrappingCode, IssueShortCode,
        OpenShortCodeWindow, OpenTransfer, RevokeBootstrappingCode, SendData, SignGroupClosure, StartBootstrapping,
        StartSession, SuspendMember, TakeGroupCopy, UpdateOwnerKey,
    };
    if state == Stopped {
        // api.md 3.3: once stopped, every command gives CPB_STATUS_STOPPED.
        return Some((
            "T-091",
            Refusal::Status(cpb_status::CPB_STATUS_STOPPED),
            "it takes no further step of the bus in that group",
        ));
    }
    match command {
        CreateGroup if state != NewDevice => Some((
            "T-136",
            Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE),
            "only a new device, which holds no group, creates one",
        )),
        TakeGroupCopy if matches!(state, HostWithoutGroupState | HostWithoutCertificate | Host | HostAfterClosure) => {
            Some((
                "T-121",
                Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE),
                "it already continues a group or is the host, or its group is closed",
            ))
        }
        DraftBegin
        | DraftAddMember
        | DraftRemoveMember
        | DraftSetPermissions
        | DraftSetSessionLifetime
        | DraftSetGroupName
        | DraftSetApplicationDataHash
        | ApproveDraft
        | DropAdmissionRequest
        | UpdateOwnerKey
        | SignGroupClosure => owner_only(state, command),
        StartSession if state == HostWithoutGroupState => Some((
            "T-137",
            Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE),
            "it begins its first session when it takes a group state as its host",
        )),
        OpenTransfer | SendData => match state {
            NewDevice | HostWithoutGroupState => {
                Some(("T-098", Refusal::OneOf(&FOR_THE_STATE_OF_THE_DEVICE), NO_STATE_PERMITS_A_TRANSFER))
            }
            Bootstrapped => {
                Some(("T-098", Refusal::OneOf(&FOR_THE_STATE_OF_A_BOOTSTRAPPED_DEVICE), NO_STATE_PERMITS_A_TRANSFER))
            }
            // api.md 7.1: a function that would send a transfer returns CPB_STATUS_GROUP_CLOSED.
            HostAfterClosure => Some((
                "T-098",
                Refusal::Status(cpb_status::CPB_STATUS_GROUP_CLOSED),
                "the host after the group closure sends no transfer",
            )),
            // api.md 4: before the group state certificate of the session, CPB_STATUS_NOT_READY.
            MemberWithoutCertificate => Some((
                "T-099",
                if command == OpenTransfer {
                    Refusal::Status(cpb_status::CPB_STATUS_NOT_READY)
                } else {
                    Refusal::AnyRefusal
                },
                "before it holds a group state certificate it sends a packet only to the host",
            )),
            HostWithoutCertificate => Some((
                "T-138",
                if command == OpenTransfer {
                    Refusal::Status(cpb_status::CPB_STATUS_NOT_READY)
                } else {
                    Refusal::AnyRefusal
                },
                "it opens no transfer until it has stored the first group state certificate of its group state",
            )),
            _ => None,
        },
        CancelTransfer => cancel_refusal(state),
        ForgetTransfers | ForgetPackets => match state {
            NewDevice | HostWithoutGroupState | Bootstrapped | HostAfterClosure => {
                Some(("T-103", Refusal::AnyStatus, "it takes no transfer, so nothing changes"))
            }
            _ => None,
        },
        SuspendMember | CancelSuspension | CertifyGroupState => host_only(
            "T-107",
            state,
            "only the host certifies a group state, and the host after the group closure certifies none",
        ),
        IssueBootstrappingCode
        | AcceptBootstrappingCode
        | RevokeBootstrappingCode
        | EnterShortCode
        | IssueDeviceBootstrappingCode
        | StartBootstrapping
        | IssueShortCode
        | OpenShortCodeWindow
        | CloseShortCodeWindow => code_refusal(state, command),
        _ => None,
    }
}

/// The refusal of a command about a bootstrapping code or a short code, or its window.
fn code_refusal(state: DeviceState, command: Command) -> Option<(&'static str, Refusal, &'static str)> {
    use Command::{
        AcceptBootstrappingCode, CloseShortCodeWindow, EnterShortCode, IssueBootstrappingCode,
        IssueDeviceBootstrappingCode, IssueShortCode, OpenShortCodeWindow, RevokeBootstrappingCode, StartBootstrapping,
    };
    match command {
        RevokeBootstrappingCode if matches!(state, HostWithoutCertificate | Host) => Some((
            "T-142",
            Refusal::Status(cpb_status::CPB_STATUS_INVALID_ARGUMENT),
            "the host holds no open code of that number",
        )),
        IssueBootstrappingCode | AcceptBootstrappingCode | RevokeBootstrappingCode | EnterShortCode => host_only(
            "T-109",
            state,
            "only the host bootstraps a device, and the host after the group closure bootstraps none",
        ),
        CloseShortCodeWindow if state == NewDevice => {
            Some(("T-143", Refusal::Status(cpb_status::CPB_STATUS_SHORT_CODE_WINDOW_CLOSED), "it has no open window"))
        }
        IssueDeviceBootstrappingCode
        | StartBootstrapping
        | IssueShortCode
        | OpenShortCodeWindow
        | CloseShortCodeWindow
            if state != NewDevice =>
        {
            Some(("T-114", Refusal::AnyRefusal, "only a new device is bootstrapped"))
        }
        _ => None,
    }
}

/// The refusal of `cpb_core_cancel_transfer` for a transfer the device does not hold: a device that may have
/// opened transfers names `CPB_STATUS_UNKNOWN_TRANSFER` once it holds its group state certificate.
fn cancel_refusal(state: DeviceState) -> Option<(&'static str, Refusal, &'static str)> {
    match state {
        NewDevice | HostWithoutGroupState | Bootstrapped | HostAfterClosure => {
            Some(("T-140", Refusal::AnyRefusal, "it has opened no transfer"))
        }
        MemberWithoutCertificate | HostWithoutCertificate => {
            Some(("T-141", Refusal::AnyRefusal, "it holds no such transfer"))
        }
        Member | Host => {
            Some(("T-141", Refusal::Status(cpb_status::CPB_STATUS_UNKNOWN_TRANSFER), "it holds no such transfer"))
        }
        Stopped => None,
    }
}

/// The refusal of a command by which the group owner manages the group (api.md 8): a device that is
/// not the host gives `CPB_STATUS_NOT_HOST`, the host after the group closure and a host without the
/// draft or the group state the command needs `CPB_STATUS_WRONG_STATE`.
fn owner_only(state: DeviceState, command: Command) -> Option<(&'static str, Refusal, &'static str)> {
    let not_host = Refusal::Status(cpb_status::CPB_STATUS_NOT_HOST);
    let wrong_state = Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE);
    match (state, command) {
        (NewDevice, _) => Some(("T-120", not_host, "it holds no group")),
        (Bootstrapped | MemberWithoutCertificate | Member, Command::UpdateOwnerKey) => {
            Some(("T-132", not_host, "it took no group copy"))
        }
        (Bootstrapped | MemberWithoutCertificate | Member, Command::SignGroupClosure) => {
            Some(("T-133", not_host, "it took no group copy"))
        }
        (Bootstrapped | MemberWithoutCertificate | Member, _) => {
            Some(("T-134", not_host, "the group owner approves a group state only on the host"))
        }
        (HostAfterClosure, _) => Some(("T-135", wrong_state, "the group is closed")),
        (HostWithoutGroupState, Command::DropAdmissionRequest) => {
            Some(("T-131", Refusal::AnyRefusal, "it holds no admission request"))
        }
        (HostWithoutGroupState, Command::UpdateOwnerKey) => {
            Some(("T-127", wrong_state, "it has no full group state to put into a group copy"))
        }
        (HostWithoutGroupState, Command::ApproveDraft) => {
            Some(("T-125", wrong_state, "it has no draft with a line of it"))
        }
        (HostWithoutCertificate | Host, Command::ApproveDraft) => {
            Some(("T-126", wrong_state, "it has no draft with a line of it"))
        }
        _ => None,
    }
}

/// The refusal of a host command by a device that is not the host: `CPB_STATUS_NOT_HOST` from a
/// device whose group state names another host, `CPB_STATUS_GROUP_CLOSED` from the host after the
/// group closure (api.md 7.1), and some refusal from a device that holds no group state.
fn host_only(
    row: &'static str,
    state: DeviceState,
    reason: &'static str,
) -> Option<(&'static str, Refusal, &'static str)> {
    match state {
        NewDevice | HostWithoutGroupState => Some((row, Refusal::AnyRefusal, reason)),
        Bootstrapped | MemberWithoutCertificate | Member => {
            Some((row, Refusal::Status(cpb_status::CPB_STATUS_NOT_HOST), reason))
        }
        HostAfterClosure => Some((row, Refusal::Status(cpb_status::CPB_STATUS_GROUP_CLOSED), reason)),
        _ => None,
    }
}

fn refusals_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let codes = donor(&mut world, test, suite)?;
    let subject = reach(&mut world, test, state, suite)?;
    let given: Arguments = arguments(&mut world, &subject, &codes)?;
    let short_code = short_code_digits(suite) > 0;
    for command in Command::ALL.iter().copied().filter(|command| short_code || !command.needs_short_code()) {
        let Some((row, refusal, reason)) = refusal_of(state, command) else {
            continue;
        };
        let expected = format!(
            "in the state {} {} is refused ({reason}): {}, nothing sent, stored or reported",
            state.name(),
            command.function(),
            refusal.describe()
        );
        let claim = required(test, std::slice::from_ref(&row), "format C.3; api.md 3.3, 4, 7.1, 8", &expected);
        if !refuses(&mut world, claim, subject.device, command, &given, refusal)? {
            failed.push(format!("{row} {} {}: not refused as the text says", state.name(), command.function()));
        }
    }
    Ok(())
}

/// Every command of C.3 that a state refuses, in every state that refuses it, for every cipher
/// suite the library supports.
///
/// Requirement: T-091
/// Requirement: T-098
/// Requirement: T-099
/// Requirement: T-103
/// Requirement: T-107
/// Requirement: T-109
/// Requirement: T-114
/// Requirement: T-120
/// Requirement: T-121
/// Requirement: T-125
/// Requirement: T-126
/// Requirement: T-127
/// Requirement: T-131
/// Requirement: T-132
/// Requirement: T-133
/// Requirement: T-134
/// Requirement: T-135
/// Requirement: T-136
/// Requirement: T-137
/// Requirement: T-138
/// Requirement: T-140
/// Requirement: T-141
/// Requirement: T-142
/// Requirement: T-143
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_refuse_commands_their_state_does_not_take() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::devices_refuse_commands_their_state_does_not_take";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in DeviceState::ALL {
            refusals_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a device refuses of a command that no row of C.3 names, by the text of the header: the
/// status the text names, and the reason. None where the text leaves the answer open.
fn refusal_beside_the_table(state: DeviceState, command: Command) -> Option<(Refusal, &'static str)> {
    match command {
        Command::SetCodeNote => match state {
            Stopped => Some((Refusal::Status(cpb_status::CPB_STATUS_STOPPED), "it is stopped")),
            HostWithoutCertificate | Host => Some((
                Refusal::Status(cpb_status::CPB_STATUS_INVALID_ARGUMENT),
                "the host holds no open code of that number",
            )),
            _ => {
                let refused = host_only("", state, "only the host keeps notes with bootstrapping codes");
                refused.map(|(_, refusal, reason)| (refusal, reason))
            }
        },
        Command::GenerateDeviceKey | Command::SetExternalDeviceKey => {
            Some((Refusal::AnyRefusal, "the device has a device key, which stays for its life"))
        }
        Command::SupplySignature | Command::CancelSignatureRequest => {
            Some((Refusal::AnyRefusal, "the core asked for no such signature"))
        }
        _ => None,
    }
}

/// A bootstrapped device, which no group state names yet, is asked for a transfer to its host, whose session it
/// holds from the bootstrapping exchange, and to a device it holds no session of. The refusal is the same: it is for
/// the state of the device itself and comes before `CPB_STATUS_NO_PEER_SESSION` (api.md 4.3).
///
/// Requirement: T-098
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_opens_no_transfer_to_any_receiver() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::a_bootstrapped_device_opens_no_transfer_to_any_receiver";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let codes = donor(&mut world, TEST, suite)?;
        let subject = reach(&mut world, TEST, Bootstrapped, suite)?;
        let mut given = arguments(&mut world, &subject, &codes)?;
        let unknown = std::mem::take(&mut given.peer);
        for (receiver, reference) in
            [("its host", subject.group.host.reference.clone()), ("a device whose session it does not hold", unknown)]
        {
            given.peer = reference;
            let refusal = Refusal::OneOf(&FOR_THE_STATE_OF_A_BOOTSTRAPPED_DEVICE);
            let expected = format!(
                "a bootstrapped device refuses to open a transfer to {receiver} for its own state: {}, nothing sent, \
                 stored or reported",
                refusal.describe()
            );
            let claim = required(TEST, &["T-098"], "format C.3; api.md 4.3", &expected);
            if !refuses(&mut world, claim, subject.device, Command::OpenTransfer, &given, refusal)? {
                failed.push(format!("{suite:?}: a transfer to {receiver} not refused as the text says"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The commands that no row of C.3 names change nothing in any state where what they are about is
/// not there: a signature never asked for, a device key where the device has one, a code that is not open.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn commands_about_what_is_not_there_change_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::commands_about_what_is_not_there_change_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in DeviceState::ALL {
            let mut world = World::new(SEED);
            let codes = donor(&mut world, TEST, suite)?;
            let subject = reach(&mut world, TEST, state, suite)?;
            let given = arguments(&mut world, &subject, &codes)?;
            for command in Command::BESIDE_THE_TABLE {
                let Some((refusal, reason)) = refusal_beside_the_table(state, command) else {
                    continue;
                };
                let expected = format!(
                    "in the state {} {} changes nothing ({reason}): {}, nothing sent, stored or reported",
                    state.name(),
                    command.function(),
                    refusal.describe()
                );
                let claim = required(TEST, &[], "api.md 3.3, 4.3, A.1, A.4", &expected);
                if !refuses(&mut world, claim, subject.device, command, &given, refusal)? {
                    failed.push(format!("{} {}: not refused as the text says", state.name(), command.function()));
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// In every state but Stopped a device takes random bytes and a diagnostics mode, which the
/// application may give at any time (api.md 2.5, A.1): both return `CPB_STATUS_OK`, and the device
/// sends and reports nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn random_bytes_and_a_diagnostics_mode_are_taken_at_any_time() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::random_bytes_and_a_diagnostics_mode_are_taken_at_any_time";
    let mut failed = Vec::new();
    for state in LIVE_STATES {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, state, life_cycle_suite())?;
        let device = subject.device;
        let bytes = world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
        let mark = world.mark();
        let entropy = world.core_command(device, "cpb_core_add_entropy", |core| {
            // SAFETY: the core is live; the bytes are valid for the call.
            unsafe { cpb_sys::cpb_core_add_entropy(core, bytes.as_ptr(), bytes.len()) }
        })?;
        let mode = world.core_command(device, "cpb_core_set_diagnostics_mode", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_set_diagnostics_mode(core, cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE) }
        })?;
        let sent = sent_kinds(&world, device, mark);
        let events = event_kinds(&world, Participant::Device(device), mark);
        let quiet = sent.is_empty() && world.events_since(Participant::Device(device), mark).is_empty();
        let expected = format!(
            "in the state {} cpb_core_add_entropy and cpb_core_set_diagnostics_mode return CPB_STATUS_OK, and the \
             device sends and reports nothing",
            state.name()
        );
        let observed = format!("{:?}, {:?}; sent {sent:?}; events: {events}", entropy.status, mode.status);
        let held = entropy.is_ok() && mode.is_ok() && quiet;
        record(&world, required(TEST, &[], "api.md 2.5, 9.3, A.1", &expected), &observed, held)?;
        if !held {
            failed.push(format!("{}: {observed}", state.name()));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device creates a group: it asks for one signature, of the recovery key, keeps the Group and
/// the recovery key proof as records, sends nothing and becomes a host without a group state; with
/// the first group state the group owner then approves on it, it is the host.
///
/// Requirement: T-118
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_creates_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::new_device_creates_a_group";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        // The device is the first of the world, so the marks count from its creation on.
        let mark = world.mark();
        let group = created_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        let recovery_key = world.confirming_key(group.owner, 1)?;
        let asked = world.keys_asked_to_sign_since(participant, mark);
        let asked_once = asked == [(cpb_signing_key::CPB_SIGNING_KEY_RECOVERY, recovery_key.as_slice())];
        let sent = sent_kinds(&world, host, mark);
        let kept = [cpb_record_kind::CPB_RECORD_GROUP, cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF]
            .map(|kind| holds_record(&world, host, kind));
        check(
            &world,
            required(
                TEST,
                &["T-118"],
                "format C.3, 6.9, 11.2; api.md 8.2",
                "cpb_core_create_group on a new device asks for one signature, of the recovery key; the device keeps \
                 CPB_RECORD_GROUP and CPB_RECORD_RECOVERY_KEY_PROOF and sends nothing",
            ),
            &format!(
                "signature requests {}, one of the recovery key: {asked_once}; records kept: {kept:?}; sent {sent:?}",
                asked.len()
            ),
            asked_once && kept.into_iter().all(|kept| kept) && sent.is_empty(),
        )?;
        approve_first_state(&mut world, TEST, &group)?;
    }
    Ok(())
}

/// The message kinds a new session is announced with in a state (format C.3, 7.5): none for a new
/// device outside bootstrapping, an `AnnouncementWithLine` for a group member, and a
/// `SessionAnnouncement` alone for the host and a device no group state names.
fn announcement_of(state: DeviceState) -> (&'static str, Option<cpb_message_kind>) {
    match state {
        NewDevice => ("T-094", None),
        MemberWithoutCertificate | Member => ("T-096", Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)),
        _ => ("T-095", Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT)),
    }
}

/// In every state but Stopped and Host without a group state, `cpb_core_start_session` raises the boot count by one and announces
/// the new session as the state says; a group member then holds no group state certificate in it.
///
/// Requirement: T-094
/// Requirement: T-095
/// Requirement: T-096
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_is_announced_as_the_state_says() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::a_new_session_is_announced_as_the_state_says";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        // A host without a group state refuses it (row T-137 above).
        for state in LIVE_STATES.into_iter().filter(|state| *state != HostWithoutGroupState) {
            let mut world = World::new(SEED);
            let subject = reach(&mut world, TEST, state, suite)?;
            let device = subject.device;
            let before = state_of(&mut world, device)?;
            let mark = world.mark();
            let call = world.start_session(device)?;
            let after = state_of(&mut world, device)?;
            let sent = sent_kinds(&world, device, mark);
            let (row, announcement) = announcement_of(state);
            let announced = match announcement {
                None => sent.is_empty(),
                Some(kind) => {
                    let other = if kind == cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT {
                        cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE
                    } else {
                        cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
                    };
                    sent.contains(&kind) && !sent.contains(&other)
                }
            };
            let raised = after.boot_count == before.boot_count.saturating_add(1);
            let role_kept = after.role == before.role;
            let ready_as_said = row != "T-096" || !after.ready;
            let expected = format!(
                "in the state {} cpb_core_start_session returns CPB_STATUS_OK, raises the boot count by one, keeps \
                 the role and announces the session {}{}",
                state.name(),
                announcement.map_or_else(|| "with nothing".to_owned(), |kind| format!("with {kind:?} alone")),
                if row == "T-096" {
                    "; the group member then holds no group state certificate (ready false)"
                } else {
                    ""
                }
            );
            let observed = format!(
                "{:?}; boot count {} then {}; role {:?} then {:?}; ready {}; sent {sent:?}",
                call.status, before.boot_count, after.boot_count, before.role, after.role, after.ready
            );
            let held = call.is_ok() && raised && role_kept && announced && ready_as_said;
            let outcome =
                record(&world, required(TEST, &[row], "format C.3, 7.1, 7.5; api.md 3.1", &expected), &observed, held)?;
            if !held {
                failed.push(format!("{row} {}: {observed} ({outcome:?})", state.name()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether a state holds a session that the session lifetime bounds (format C.3, rows of
/// `session_lifetime_end`).
const fn session_is_bounded(state: DeviceState) -> bool {
    !matches!(state, NewDevice | HostWithoutGroupState | Stopped)
}

/// Moves the world on until `device` begins a new session or the time passes `latest`; gives
/// whether it did by then.
fn new_session_by(world: &mut World, device: usize, latest: u64) -> Result<bool, Failure> {
    let first = state_of(world, device)?.boot_count;
    for _ in 0..SETTLE_STEPS {
        if !world.step()? || world.now > latest {
            break;
        }
        if state_of(world, device)?.boot_count != first {
            return Ok(world.now <= latest);
        }
    }
    Ok(false)
}

/// In every state but Stopped the application may shorten the session lifetime and set its own
/// limit of data packets for an application protocol: both return `CPB_STATUS_OK` and send
/// nothing, and a device whose session the lifetime bounds begins a new session no later than the
/// shorter lifetime.
///
/// Requirement: T-097
/// Requirement: T-102
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn every_state_takes_the_limits_of_the_application() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::every_state_takes_the_limits_of_the_application";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in LIVE_STATES {
            let mut world = World::new(SEED);
            let subject = reach(&mut world, TEST, state, suite)?;
            let device = subject.device;
            for (row, command) in [("T-097", Command::SetSessionLifetime), ("T-102", Command::SetReceiveLimit)] {
                let mark = world.mark();
                let given = Arguments::of_no_device(suite);
                let call = invoke(&mut world, device, command, &given)?;
                let sent = sent_kinds(&world, device, mark);
                let events = event_kinds(&world, Participant::Device(device), mark);
                let held =
                    call.is_ok() && sent.is_empty() && world.events_since(Participant::Device(device), mark).is_empty();
                let expected = format!(
                    "in the state {} {} returns CPB_STATUS_OK and sends and reports nothing",
                    state.name(),
                    command.function()
                );
                let observed = format!("{:?}; sent {sent:?}; events: {events}", call.status);
                record(&world, required(TEST, &[row], "format C.3, 7.1, 9.5; api.md 6", &expected), &observed, held)?;
                if !held {
                    failed.push(format!("{row} {}: {observed}", state.name()));
                }
            }
            if session_is_bounded(state) {
                let lifetime = u64::from(SHORTER_SESSION_LIFETIME_SECONDS) * u64::from(CPB_MILLISECONDS_PER_SECOND);
                let latest = world.now.saturating_add(lifetime);
                let ended = new_session_by(&mut world, device, latest)?;
                let expected = format!(
                    "in the state {} the device ends its session and begins a new one no later than {} seconds \
                     after cpb_core_set_session_lifetime shortened the lifetime to that",
                    state.name(),
                    SHORTER_SESSION_LIFETIME_SECONDS
                );
                let observed = format!("new session by then: {ended}; time now {} ms", world.now);
                record(&world, required(TEST, &["T-097"], "format C.3, 7.1; api.md 4.3", &expected), &observed, ended)?;
                if !ended {
                    failed.push(format!("T-097 {}: {observed}", state.name()));
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A receiver's own limit holds back data packets above it; a raised threshold of packet numbers
/// holds back the packets at or below it; a raised threshold of transfer numbers drops a transfer
/// and holds back its packets, while a later transfer is taken. A group member without a group
/// state certificate still sends a transfer to the host.
///
/// Requirement: T-099
/// Requirement: T-102
/// Requirement: T-104
/// Requirement: T-105
/// Requirement: R-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn receivers_hold_back_packets_beyond_their_limits_and_thresholds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/commands.rs::receivers_hold_back_packets_beyond_their_limits_and_thresholds";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(sender), Some(receiver)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };

        // The receiver's own limit (format 9.5): one packet of LIMITED_PROTOCOL.
        receive_limit_holds_back_packets(&mut world, TEST, &sender, &receiver)?;

        // A threshold of packet numbers (format 9.5): after packet 1, forget up to 2.
        packet_threshold_holds_back_packets(&mut world, TEST, &sender, &receiver)?;

        // A threshold of transfer numbers (format 9.5): the open transfer is dropped, a later one taken.
        transfer_threshold_drops_a_transfer(&mut world, TEST, &sender, &receiver)?;

        // A group member without a group state certificate sends a transfer to the host (format 9.5).
        member_without_certificate_sends_to_host(&mut world, TEST, &sender, &group.host)?;
    }
    Ok(())
}

/// The host suspends a group member, lifts the suspension and certifies its group state again, each
/// under the next host number: the group member reports the change and cannot open a transfer while
/// suspended. The host suspends only other group members. A host that has not stored its first group
/// state certificate yet takes the same commands and sends nothing of them before that write.
///
/// Requirement: T-106
/// Requirement: F-026
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_suspends_and_certifies() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::host_suspends_and_certifies";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(member), Some(other)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        host_suspends_and_lifts(&mut world, TEST, &group, &member, &other)?;

        host_certifies_and_spares_itself(&mut world, TEST, &group)?;

        host_without_certificate_certifies(TEST, suite)?;
    }
    Ok(())
}

/// A new device issues its own bootstrapping code, starts bootstrapping, makes a short code and
/// opens its window; the host issues, accepts and is typed codes; each code then bootstraps the
/// device it is for. Without a registration the window is refused.
///
/// Requirement: T-108
/// Requirement: T-110
/// Requirement: T-111
/// Requirement: T-112
/// Requirement: T-113
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_take_the_codes_of_bootstrapping() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::devices_take_the_codes_of_bootstrapping";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, Host, suite)?;
        let host = subject.device;
        host_code_bootstraps(&mut world, TEST, suite, host)?;

        device_code_bootstraps(&mut world, TEST, suite, host)?;

        let digits_count = short_code_digits(suite);
        if digits_count == 0 {
            continue;
        }

        window_needs_a_registration(&mut world, TEST, suite)?;

        short_code_bootstraps(&mut world, TEST, suite, host, digits_count)?;
    }
    Ok(())
}

/// A host without a group state certificate keeps the codes it issues, accepts and is typed, as the
/// host does, sending nothing; each code then bootstraps a new device (format C.3, B.2 `bootstrap`):
/// the code it issues is not empty and a new device bootstraps with it, a new device's own code it
/// accepted bootstraps that device, and so does a short code typed on it.
///
/// Requirement: T-108
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_without_certificate_takes_codes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/commands.rs::host_without_certificate_takes_codes";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, HostWithoutCertificate, suite)?;
        let host = subject.device;
        let short_code = short_code_digits(suite) > 0;
        for command in [Command::IssueBootstrappingCode, Command::AcceptBootstrappingCode, Command::EnterShortCode]
            .into_iter()
            .filter(|command| short_code || !command.needs_short_code())
        {
            let device = new_device(&mut world, TEST, &format!("new device for {}", command.function()), suite)?;
            let mark = world.mark();
            let (call, code, start_with) = match command {
                Command::IssueBootstrappingCode => {
                    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
                    (call, issued.code.clone(), Some(issued.code))
                }
                Command::AcceptBootstrappingCode => {
                    let (issued, own_code) = world.issue_device_bootstrapping_code(device)?;
                    step_ok(&world, TEST, "api.md 7.2, format 8.1", issued)?;
                    let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &own_code)?;
                    (call, own_code.clone(), Some(own_code))
                }
                _ => {
                    let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
                    step_ok(&world, TEST, "api.md 7.3, format 8.6", issued)?;
                    let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
                    (call, digits.into_bytes(), None)
                }
            };
            let sent = sent_kinds(&world, host, mark);
            let started = match &start_with {
                Some(code) => world.start_bootstrapping(device, code, PROPOSED_NAME)?,
                None => world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?,
            };
            settle_network(&mut world, TEST)?;
            let bootstrapped =
                reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
            let held = call.is_ok() && sent.is_empty() && !code.is_empty() && started.is_ok() && bootstrapped;
            let expected = format!(
                "a host without a group state certificate takes {}: CPB_STATUS_OK, nothing sent, a code that is not \
                 empty, and a new device bootstraps with that code: CPB_EVENT_BOOTSTRAPPED",
                command.function()
            );
            let observed = format!(
                "{:?}; sent {sent:?}; code of {} bytes; the new device began with {:?}; its events: {}",
                call.status,
                code.len(),
                started.status,
                event_kinds(&world, Participant::Device(device), mark)
            );
            record(
                &world,
                required(TEST, &["T-108"], "format C.3, B.2, 8.1, 8.6; api.md 7.2, 7.3", &expected),
                &observed,
                held,
            )?;
            if !held {
                failed.push(format!("T-108 {}: {observed}", command.function()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The receiver's own limit holds back data packets above it (format 9.5).
fn receive_limit_holds_back_packets(
    world: &mut World,
    test: &str,
    sender: &GroupMember,
    receiver: &GroupMember,
) -> Result<(), Failure> {
    let call = world.set_receive_limit(receiver.device, LIMITED_PROTOCOL, ONE_PACKET)?;
    step_ok(world, test, "api.md 6", call)?;
    let mark = world.mark();
    let (call, limited) = world.open_transfer(sender.device, &receiver.reference, THREE_PACKETS, LIMITED_PROTOCOL)?;
    step_ok(world, test, "api.md 6", call)?;
    for packet in 1..=THREE_PACKETS {
        let call =
            world.send_data(sender.device, &receiver.reference, limited, packet, packet == THREE_PACKETS, PAYLOAD)?;
        step_ok(world, test, "api.md 6", call)?;
    }
    settle_network(world, test)?;
    let accepted = accepted_packets(world, receiver.device, mark, limited);
    check(
        world,
        required(
            test,
            &["T-102"],
            "format C.3, 9.5",
            "with its own limit of one packet for the protocol, the receiver takes the setup packet and data \
             packet 1 and accepts no data packet above it",
        ),
        &format!("opened: {}; accepted packets {accepted:?}", opened(world, receiver.device, mark, limited)),
        opened(world, receiver.device, mark, limited) && accepted == [1],
    )?;
    Ok(())
}

/// A raised threshold of packet numbers holds back the packets at or below it (format 9.5).
fn packet_threshold_holds_back_packets(
    world: &mut World,
    test: &str,
    sender: &GroupMember,
    receiver: &GroupMember,
) -> Result<(), Failure> {
    let mark = world.mark();
    let (call, forgotten) =
        world.open_transfer(sender.device, &receiver.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    step_ok(world, test, "api.md 6", call)?;
    let call = world.send_data(sender.device, &receiver.reference, forgotten, 1, false, PAYLOAD)?;
    step_ok(world, test, "api.md 6", call)?;
    settle_network(world, test)?;
    let threshold = 2;
    let call = world.forget_packets(receiver.device, &sender.reference, forgotten, threshold)?;
    let forget_status = call.status;
    for packet in 2..=THREE_PACKETS {
        let call =
            world.send_data(sender.device, &receiver.reference, forgotten, packet, packet == THREE_PACKETS, PAYLOAD)?;
        step_ok(world, test, "api.md 6", call)?;
    }
    settle_network(world, test)?;
    let accepted = accepted_packets(world, receiver.device, mark, forgotten);
    check(
        world,
        required(
            test,
            &["T-105"],
            "format C.3, 9.5; api.md 6",
            "cpb_core_forget_packets returns CPB_STATUS_OK; with the threshold raised to 2 after packet 1, the \
             receiver accepts packets 1 and 3 and not packet 2",
        ),
        &format!("{forget_status:?}; accepted packets {accepted:?}"),
        forget_status == cpb_status::CPB_STATUS_OK && accepted == [1, u64::from(THREE_PACKETS)],
    )?;
    Ok(())
}

/// A raised threshold of transfer numbers drops a transfer, and a later one is taken (format 9.5).
fn transfer_threshold_drops_a_transfer(
    world: &mut World,
    test: &str,
    sender: &GroupMember,
    receiver: &GroupMember,
) -> Result<(), Failure> {
    let mark = world.mark();
    let (call, dropped) = world.open_transfer(sender.device, &receiver.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    step_ok(world, test, "api.md 6", call)?;
    settle_network(world, test)?;
    let call = world.forget_transfers(receiver.device, &sender.reference, dropped)?;
    let forget_status = call.status;
    let call = world.send_data(sender.device, &receiver.reference, dropped, 1, false, PAYLOAD)?;
    step_ok(world, test, "api.md 6", call)?;
    let (call, later) = world.open_transfer(sender.device, &receiver.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    step_ok(world, test, "api.md 6", call)?;
    settle_network(world, test)?;
    let held_back = accepted_packets(world, receiver.device, mark, dropped).is_empty();
    check(
        world,
        required(
            test,
            &["T-104", "R-047"],
            "format C.3, 9.5; api.md 6",
            "cpb_core_forget_transfers returns CPB_STATUS_OK; the receiver accepts no packet of the transfer at \
             the threshold and takes the setup packet of a later transfer",
        ),
        &format!(
            "{forget_status:?}; packet of the dropped transfer held back: {held_back}; later transfer opened: {}",
            opened(world, receiver.device, mark, later)
        ),
        forget_status == cpb_status::CPB_STATUS_OK && held_back && opened(world, receiver.device, mark, later),
    )?;
    Ok(())
}

/// A group member without a group state certificate in its session opens a transfer to the host
/// and sends its data packets, which the host accepts (goal 9; format 9.5, C.3).
fn member_without_certificate_sends_to_host(
    world: &mut World,
    test: &str,
    sender: &GroupMember,
    host: &GroupMember,
) -> Result<(), Failure> {
    let call = world.start_session(sender.device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    // The pipe with the host stands once both sent addressed session announcements (format 7.2,
    // 10.2); the host's certificate packet, the first it seals in the pipe, is held.
    let from_host = Participant::Device(host.device);
    let held = deliver_holding(world, |envelope| {
        envelope.from == from_host && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
    })?;
    step(
        world,
        test,
        "format 7.2, 9.6, 10.2",
        "once the group member that began a session and the host have exchanged addressed session announcements, the \
         host sends its certificate packet to the member",
        &format!("{} packets of the host held", held.len()),
        !held.is_empty(),
    )?;
    let ready = state_of(world, sender.device)?.ready;
    let mark = world.mark();
    let (call, to_host) = world.open_transfer(sender.device, &host.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    let open_status = call.status;
    let mut data_statuses = Vec::new();
    for packet in FIRST_PACKET..=THREE_PACKETS {
        let call =
            world.send_data(sender.device, &host.reference, to_host, packet, packet == THREE_PACKETS, PAYLOAD)?;
        data_statuses.push(call.status);
    }
    let ready_while_sending = state_of(world, sender.device)?.ready;
    settle_network(world, test)?;
    let mut accepted = accepted_packets(world, host.device, mark, to_host);
    accepted.sort_unstable();
    let every_packet: Vec<u64> = (FIRST_PACKET..=THREE_PACKETS).map(u64::from).collect();
    check(
        world,
        required(
            test,
            &["T-099"],
            "goal 9; format C.3, 9.5",
            "a group member that began a session and holds no group state certificate in it yet opens a transfer \
             to the host and sends its data packets: CPB_STATUS_OK for each call, and the host reports \
             CPB_EVENT_TRANSFER_OPENED and accepts every data packet",
        ),
        &format!(
            "ready before the calls: {ready}, after them: {ready_while_sending}; open {open_status:?}; data \
             {data_statuses:?}; host reported it opened: {}; host accepted packets {accepted:?}",
            opened(world, host.device, mark, to_host)
        ),
        !ready
            && !ready_while_sending
            && open_status == cpb_status::CPB_STATUS_OK
            && data_statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
            && opened(world, host.device, mark, to_host)
            && accepted == every_packet,
    )?;
    Ok(())
}

/// The host suspends a group member and lifts the suspension, each under the next host number.
fn host_suspends_and_lifts(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &GroupMember,
    other: &GroupMember,
) -> Result<(), Failure> {
    let host = group.host.device;
    let member_participant = Participant::Device(member.device);
    let (opened, earlier_transfer) =
        world.open_transfer(member.device, &other.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    step_ok(world, test, "api.md 6.1", opened)?;
    settle_network(world, test)?;
    let before = state_of(world, host)?.host_number;
    let mark = world.mark();
    let call = world.suspend_member(host, &member.reference)?;
    let status = call.status;
    let sent = sent_kinds(world, host, mark);
    settle_network(world, test)?;
    let after = state_of(world, host)?.host_number;
    let changed = reported(world, member_participant, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED);
    let (call, _) = world.open_transfer(member.device, &other.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    let suspended_status = call.status;
    check(
        world,
        required(
            test,
            &["T-106"],
            "format C.3, 6.7, 9.6; api.md 4, 7.1",
            "cpb_core_suspend_member returns CPB_STATUS_OK, the host sends certificate packets under the next \
             host number, the group member reports CPB_EVENT_SUSPENSION_CHANGED and its cpb_core_open_transfer \
             returns CPB_STATUS_SUSPENDED",
        ),
        &format!(
            "{status:?}; host number {before} then {after}; sent {sent:?}; member: {}; open_transfer \
             {suspended_status:?}",
            event_kinds(world, member_participant, mark)
        ),
        status == cpb_status::CPB_STATUS_OK
            && after == before.saturating_add(1)
            && sent.contains(&cpb_message_kind::CPB_MESSAGE_PACKET)
            && changed
            && suspended_status == cpb_status::CPB_STATUS_SUSPENDED,
    )?;
    suspended_member_only_stops_sending(world, test, member, other, earlier_transfer)?;

    let before = after;
    let mark = world.mark();
    let call = world.cancel_suspension(host, &member.reference)?;
    let status = call.status;
    settle_network(world, test)?;
    let after = state_of(world, host)?.host_number;
    let changed = reported(world, member_participant, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED);
    let (call, _) = world.open_transfer(member.device, &other.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    let lifted_status = call.status;
    check(
        world,
        required(
            test,
            &["T-106"],
            "format C.3, 6.7, 9.6; api.md 7.1",
            "cpb_core_cancel_suspension returns CPB_STATUS_OK under the next host number, the group member \
             reports CPB_EVENT_SUSPENSION_CHANGED and opens a transfer again",
        ),
        &format!(
            "{status:?}; host number {before} then {after}; member: {}; open_transfer {lifted_status:?}",
            event_kinds(world, member_participant, mark)
        ),
        status == cpb_status::CPB_STATUS_OK
            && after == before.saturating_add(1)
            && changed
            && lifted_status == cpb_status::CPB_STATUS_OK,
    )?;
    Ok(())
}

/// A suspension stops only what the group member sends: a data packet of a transfer it opened
/// before the suspension gives `CPB_STATUS_SUSPENDED`, and it takes the transfer another group
/// member opens to it as usual (goal 9; format 6.7, 9.5).
fn suspended_member_only_stops_sending(
    world: &mut World,
    test: &str,
    member: &GroupMember,
    other: &GroupMember,
    earlier_transfer: u32,
) -> Result<(), Failure> {
    let sent = world.send_data(member.device, &other.reference, earlier_transfer, FIRST_PACKET, false, PAYLOAD)?;
    let mark = world.mark();
    let (opened, _) = world.open_transfer(other.device, &member.reference, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
    settle_network(world, test)?;
    let member_participant = Participant::Device(member.device);
    let taken = reported(world, member_participant, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
    check(
        world,
        required(
            test,
            &[],
            "goal 9; format 6.7, 9.5; api.md 6.1",
            "the suspended group member's cpb_core_send_data in a transfer it opened before the suspension \
             returns CPB_STATUS_SUSPENDED; a transfer another group member opens to it returns CPB_STATUS_OK \
             and the suspended group member reports CPB_EVENT_TRANSFER_OPENED",
        ),
        &format!(
            "send_data {:?}; the other's open_transfer {:?}; suspended member: {}",
            sent.status,
            opened.status,
            event_kinds(world, member_participant, mark)
        ),
        sent.status == cpb_status::CPB_STATUS_SUSPENDED && opened.is_ok() && taken,
    )
}

/// The host certifies its group state again under the next host number, and suspends only others.
fn host_certifies_and_spares_itself(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    let before = state_of(world, host)?.host_number;
    let mark = world.mark();
    let call = world.certify_group_state(host)?;
    let status = call.status;
    let sent = sent_kinds(world, host, mark);
    settle_network(world, test)?;
    let after = state_of(world, host)?.host_number;
    check(
        world,
        required(
            test,
            &["T-106"],
            "format C.3, 6.7, 9.6; api.md 7.1",
            "cpb_core_certify_group_state returns CPB_STATUS_OK, issues a group state certificate under the next \
             host number and sends it in certificate packets",
        ),
        &format!("{status:?}; host number {before} then {after}; sent {sent:?}"),
        status == cpb_status::CPB_STATUS_OK
            && after == before.saturating_add(1)
            && sent.contains(&cpb_message_kind::CPB_MESSAGE_PACKET),
    )?;

    let mark = world.mark();
    let call = world.suspend_member(host, &group.host.reference)?;
    let status = call.status;
    let after_self = state_of(world, host)?.host_number;
    check(
        world,
        required(
            test,
            &["T-106"],
            "format C.3, 6.7",
            "the host suspends only other group members: cpb_core_suspend_member on its own key is refused and \
             issues no certificate",
        ),
        &format!("{status:?}; host number {after} then {after_self}; sent {:?}", sent_kinds(world, host, mark)),
        Refusal::AnyRefusal.admits(status) && after_self == after && sent_kinds(world, host, mark).is_empty(),
    )?;
    Ok(())
}

/// A host whose write of the first group state certificate is not confirmed yet takes each command that
/// issues a group state certificate: it sends no packet before the write is confirmed, and is then the
/// host, ready, and sends its certificate packets (format 6.7, C.3; api.md 5.2, 7.1).
fn host_without_certificate_certifies(test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let codes = donor(&mut world, test, suite)?;
    let subject = reach(&mut world, test, HostWithoutCertificate, suite)?;
    let given = arguments(&mut world, &subject, &codes)?;
    let device = subject.device;
    let member = subject.group.members.first().ok_or("the group has no member")?.device;
    for (command, suspends) in
        [(Command::CertifyGroupState, false), (Command::SuspendMember, true), (Command::CancelSuspension, false)]
    {
        if world.left_unconfirmed.is_empty() {
            world.left_unconfirmed.push((device, CERTIFICATE));
            next_group_state(&mut world, test, &subject.group)?;
            expect_state(&mut world, test, device, HostWithoutCertificate)?;
        }
        let function = command.function();
        let mark = world.mark();
        let call = invoke(&mut world, device, command, &given)?;
        settle_network(&mut world, test)?;
        let early = sent_kinds(&world, device, mark).contains(&cpb_message_kind::CPB_MESSAGE_PACKET);
        world.left_unconfirmed.clear();
        world.answer_held_stores(device)?;
        settle_network(&mut world, test)?;
        let host = state_of(&mut world, device)?;
        let suspended = state_of(&mut world, member)?.suspended;
        let sent = sent_kinds(&world, device, mark);
        check(
            &world,
            required(
                test,
                &["T-106"],
                "format 6.7, C.3; api.md 5.2, 7.1",
                &format!(
                    "a host that has not stored the first group state certificate takes {function}: CPB_STATUS_OK, no \
                     packet before the write is confirmed; then it is the host, ready, sends certificate packets, and \
                     the group member named is suspended: {suspends}"
                ),
            ),
            &format!(
                "{:?}; packet before the write: {early}; role {:?}, ready {}; sent {sent:?}; member suspended: \
                 {suspended}",
                call.status, host.role, host.ready
            ),
            call.is_ok()
                && !early
                && host.role == cpb_role::CPB_ROLE_HOST
                && host.ready
                && sent.contains(&cpb_message_kind::CPB_MESSAGE_PACKET)
                && suspended == suspends,
        )?;
    }
    Ok(())
}

/// A code the host issues bootstraps a new device that starts with it (format 8.1, 8.2).
fn host_code_bootstraps(world: &mut World, test: &str, suite: cpb_cipher_suite, host: usize) -> Result<(), Failure> {
    // A code the host issues (format 8.1) bootstraps a new device that starts with it (8.2).
    let mark = world.mark();
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    check(
        world,
        required(
            test,
            &["T-108"],
            "format C.3, 8.1; api.md 7.2",
            "the host issues a bootstrapping code: CPB_STATUS_OK, a code, nothing sent",
        ),
        &format!("{:?}; code of {} bytes; sent {:?}", call.status, issued.code.len(), sent_kinds(world, host, mark)),
        call.is_ok() && !issued.code.is_empty() && sent_kinds(world, host, mark).is_empty(),
    )?;
    let device = new_device(world, test, "device with a host code", suite)?;
    let mark = world.mark();
    let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
    let sent = sent_kinds(world, device, mark);
    check(
        world,
        required(
            test,
            &["T-111"],
            "format C.3, 8.2; api.md 7.2",
            "cpb_core_start_bootstrapping returns CPB_STATUS_OK and the new device sends a NewDeviceAnnouncement",
        ),
        &format!("{:?}; sent {sent:?}", call.status),
        call.is_ok() && sent.contains(&cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT),
    )?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 8.3, 8.4; api.md A.2",
        "the device bootstraps with the code: it reports CPB_EVENT_BOOTSTRAPPED",
        &event_kinds(world, Participant::Device(device), mark),
        reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
    )?;
    Ok(())
}

/// A code the new device issues, which the host accepts, bootstraps it (format 8.1).
fn device_code_bootstraps(world: &mut World, test: &str, suite: cpb_cipher_suite, host: usize) -> Result<(), Failure> {
    let host_participant = Participant::Device(host);
    // A code the new device issues (format 8.1), which the host accepts.
    let device = new_device(world, test, "device with its own code", suite)?;
    let mark = world.mark();
    let (call, own_code) = world.issue_device_bootstrapping_code(device)?;
    check(
        world,
        required(
            test,
            &["T-110"],
            "format C.3, 8.1; api.md 7.2",
            "a new device makes a bootstrapping code that names it: CPB_STATUS_OK, a code, nothing sent",
        ),
        &format!("{:?}; code of {} bytes; sent {:?}", call.status, own_code.len(), sent_kinds(world, device, mark)),
        call.is_ok() && !own_code.is_empty() && sent_kinds(world, device, mark).is_empty(),
    )?;
    let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &own_code)?;
    check(
        world,
        required(
            test,
            &["T-108"],
            "format C.3, 8.1; api.md 7.2",
            "the host accepts the code of a new device: CPB_STATUS_OK, nothing sent",
        ),
        &format!("{:?}; sent {:?}", call.status, sent_kinds(world, host, mark)),
        call.is_ok() && sent_kinds(world, host, mark).is_empty(),
    )?;
    let call = world.start_bootstrapping(device, &own_code, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    settle_network(world, test)?;
    check(
        world,
        required(
            test,
            &["T-108", "T-110"],
            "format C.3, 8.1 to 8.4",
            "the device bootstraps with its own code, which the host accepted: it reports CPB_EVENT_BOOTSTRAPPED \
             and the host CPB_EVENT_ADMISSION_REQUEST_HELD",
        ),
        &format!(
            "device: {}; host: {}",
            event_kinds(world, Participant::Device(device), mark),
            event_kinds(world, host_participant, mark)
        ),
        reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED)
            && reported(world, host_participant, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD),
    )?;
    Ok(())
}

/// Without the registration of a short code a new device refuses to open the window (format 8.6).
fn window_needs_a_registration(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
    // Without a registration the window is refused (format 8.6).
    let device = new_device(world, test, "device without a short code", suite)?;
    let given = Arguments::of_no_device(suite);
    let claim = required(
        test,
        &["T-113"],
        "format C.3, 8.6; api.md 7.3",
        "a new device without the registration of a short code refuses cpb_core_open_short_code_window and \
         changes nothing",
    );
    if !refuses(world, claim, device, Command::OpenShortCodeWindow, &given, Refusal::AnyRefusal)? {
        return Err(Failure::from(format!("{test}: T-113 the window opened without a registration")));
    }
    Ok(())
}

/// A short code made on the new device and typed on the host bootstraps it (format 8.6).
fn short_code_bootstraps(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    host: usize,
    digits_count: u32,
) -> Result<(), Failure> {
    // A short code (format 8.6): made on the device, typed on the host, then the window.
    let device = new_device(world, test, "device with a short code", suite)?;
    let mark = world.mark();
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    let length = u32::try_from(digits.chars().count()).unwrap_or(u32::MAX);
    let registered = holds_record(world, device, cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION);
    check(
        world,
        required(
            test,
            &["T-112"],
            "format C.3, 8.6; api.md 7.3",
            "cpb_core_issue_short_code returns CPB_STATUS_OK and digits of the suite's length, keeps \
             CPB_RECORD_SHORT_CODE_REGISTRATION and sends nothing",
        ),
        &format!(
            "{:?}; {length} digits of {digits_count}; registration kept: {registered}; sent {:?}",
            call.status,
            sent_kinds(world, device, mark)
        ),
        call.is_ok() && length == digits_count && registered && sent_kinds(world, device, mark).is_empty(),
    )?;
    let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
    check(
        world,
        required(
            test,
            &["T-108"],
            "format C.3, 8.6; api.md 7.3",
            "the host takes the digits a person typed: CPB_STATUS_OK, nothing sent",
        ),
        &format!("{:?}; sent {:?}", call.status, sent_kinds(world, host, mark)),
        call.is_ok() && sent_kinds(world, host, mark).is_empty(),
    )?;
    let mark = world.mark();
    let call = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    let sent = sent_kinds(world, device, mark);
    check(
        world,
        required(
            test,
            &["T-113"],
            "format C.3, 8.6; api.md 7.3",
            "with a registration the new device opens the window: CPB_STATUS_OK, and it sends a \
             ShortCodeAnnouncement",
        ),
        &format!("{:?}; sent {sent:?}", call.status),
        call.is_ok() && sent.contains(&cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT),
    )?;
    settle_network(world, test)?;
    check(
        world,
        required(
            test,
            &["T-108", "T-112", "T-113"],
            "format C.3, 8.6",
            "the device bootstraps with the short code the host was typed: it reports CPB_EVENT_BOOTSTRAPPED",
        ),
        &event_kinds(world, Participant::Device(device), mark),
        reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
    )?;
    Ok(())
}

/// Raises both thresholds of `device` for the transfers of `sender` as far as they go.
fn raises_every_threshold(world: &mut World, device: usize, sender: &[u8]) -> Result<Vec<cpb_status>, Failure> {
    let forgotten = world.forget_transfers(device, sender, u32::MAX)?;
    let mut statuses = vec![forgotten.status];
    for transfer in 1..=THREE_PACKETS {
        statuses.push(world.forget_packets(device, sender, transfer, u32::MAX)?.status);
    }
    Ok(statuses)
}

/// A new device, a bootstrapped device and a host without a group state take no transfer, so a threshold
/// raised on them changes nothing (format C.3): once the device is a group member, or the host, it takes the
/// first transfer of the sender the threshold named, with every data packet.
///
/// Requirement: T-103
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_threshold_raised_before_any_transfer_can_come_holds_none_back() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/commands.rs::a_threshold_raised_before_any_transfer_can_come_holds_none_back";
    const NAME: &str = "new device";
    let mut failed = Vec::new();
    for state in [NewDevice, HostWithoutGroupState, Bootstrapped] {
        let mut world = World::new(SEED);
        let suite = life_cycle_suite();
        let is_host = state == HostWithoutGroupState;
        let mut group =
            if is_host { created_group(&mut world, TEST, suite)? } else { hosted_group(&mut world, TEST, suite)? };
        let device = new_device(&mut world, TEST, NAME, suite)?;
        let (host, of_the_host) = (group.host.device, group.host.reference.clone());
        let of_the_device = world.key_reference_of(device)?;
        let (receiver, sender) = if is_host { (host, device) } else { (device, host) };
        let (of_the_receiver, of_the_sender) =
            if is_host { (of_the_host, of_the_device) } else { (of_the_device, of_the_host) };
        let mut raised = Vec::new();
        if state != Bootstrapped {
            raised = raises_every_threshold(&mut world, receiver, &of_the_sender)?;
        }
        if is_host {
            approve_first_state(&mut world, TEST, &group)?;
        }
        bootstrap_with_host_code(&mut world, TEST, &group, device, NAME.as_bytes())?;
        if state == Bootstrapped {
            raised = raises_every_threshold(&mut world, receiver, &of_the_sender)?;
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        let mark = world.mark();
        let (call, transfer) = world.open_transfer(sender, &of_the_receiver, THREE_PACKETS, UNLIMITED_PROTOCOL)?;
        step_ok(&world, TEST, "api.md 6", call)?;
        for packet in FIRST_PACKET..=THREE_PACKETS {
            let is_last = packet == THREE_PACKETS;
            let call = world.send_data(sender, &of_the_receiver, transfer, packet, is_last, PAYLOAD)?;
            step_ok(&world, TEST, "api.md 6", call)?;
        }
        settle_network(&mut world, TEST)?;
        let mut accepted = accepted_packets(&world, receiver, mark, transfer);
        accepted.sort_unstable();
        let is_opened = opened(&world, receiver, mark, transfer);
        let claim = required(
            TEST,
            &["T-103"],
            "format C.3, 6.6, 9.5; api.md 6",
            "cpb_core_forget_transfers and cpb_core_forget_packets change nothing on a device whose state takes no \
             transfer: once it is a group member or the host, it takes the first transfer of the device they named, \
             with every data packet",
        );
        let observed = format!(
            "{}: the thresholds raised with {raised:?}; then transfer {transfer} opened: {is_opened}, data packets \
             accepted {accepted:?}",
            state.name()
        );
        let held = is_opened && accepted.iter().copied().eq((FIRST_PACKET..=THREE_PACKETS).map(u64::from));
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
