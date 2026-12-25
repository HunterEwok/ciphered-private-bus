// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes closed before their time (api.md 7.2, 7.3, A.1, A.2): the host revokes a
//! code it issued and reports which code closed and why, and the code then bootstraps no device; an owner
//! key update that the host takes closes the codes it issued, and only those (format 8.1, C.3); a new
//! device closes the window of its short code, or the window ends at its time, and the device reports why,
//! its counts of failed attempts as they were.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, restart, short_code_suites, skip_without_short_code, update_owner_key,
};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, epochs_changed_to, hosted_group, hosted_group_with, new_device, next_group_state,
    reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{next_owner_keys, update_owner_key_in_flight};
use cpb_conformance::observe::{asks_to_store, first_of_kind, names_kind, relay, required, run_for};
use cpb_conformance::runs::run_suite;
use cpb_conformance::states::{DeviceState, discard_claim, discards_naming_one_of, message_kind, reach};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::owner::OwnerAnswer;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_code_close_reason, cpb_event_kind, cpb_message_kind,
    cpb_record_kind, cpb_role, cpb_short_code_close_reason, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x434c_4f53_4543_4f44;
/// The failed attempts of a short code no one has tried.
const NO_ATTEMPTS: u32 = 0;
/// The bit flipped in the last byte of a `ShortCodeConfirmation`, part of `confirm_p`.
const CONFIRMATION_BIT: u8 = 1;
/// How many times the length of a window is watched for its end.
const WATCHED_LENGTHS: u32 = 2;
/// The open codes that the hosts of these tests have room for, at the most.
const MOST_CODES: u32 = 40;
/// The outputs a host with little room holds between two polls: fewer than its open codes.
const FEW_OUTPUTS: u32 = 32;
/// The owner key updates made one after the other on a host full of codes.
const OWNER_KEY_UPDATES: u32 = 2;
/// The display name the new device proposes when it opens its window.
const PROPOSED_NAME: &[u8] = b"new device";

/// The codes that `host` reported closed since `mark`, in the order it reported them: the number it gave
/// each, and why it closed.
fn closed_codes(world: &World, host: usize, mark: usize) -> Vec<(u32, u32)> {
    world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { code_id, close_reason, .. } => Some((*code_id, *close_reason)),
            _ => None,
        })
        .collect()
}

/// The host revokes a bootstrapping code it issued: `cpb_core_revoke_bootstrapping_code` returns
/// `CPB_STATUS_OK` and the host reports `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` once, naming the code
/// by the number it gave it and `CPB_CODE_REVOKED`. The code has closed, so to revoke it again returns
/// `CPB_STATUS_INVALID_ARGUMENT` and reports nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_revokes_a_code_and_says_which_and_why() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::the_host_revokes_a_code_and_says_which_and_why";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let (issued, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(&world, TEST, "api.md 7.2", issued)?;
    let mark = world.mark();
    let revoked = world.revoke_bootstrapping_code(host, code.code_id)?;
    let again = world.revoke_bootstrapping_code(host, code.code_id)?.status;
    let closed = closed_codes(&world, host, mark);
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 7.2, A.1, A.2",
            "cpb_core_revoke_bootstrapping_code returns CPB_STATUS_OK and the host reports \
             CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED once, with the code_id it gave the code and CPB_CODE_REVOKED; to \
             revoke the closed code again returns CPB_STATUS_INVALID_ARGUMENT and reports nothing",
        ),
        &format!(
            "code_id {}; revoke {:?}, again {again:?}; closed (code_id, reason) {closed:?}",
            code.code_id, revoked.status
        ),
        revoked.is_ok()
            && again == cpb_status::CPB_STATUS_INVALID_ARGUMENT
            && closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_REVOKED.0)],
    )
}

/// The most messages delivered one by one before the new device sends its bootstrap device
/// announcement: its new device announcement and the host's answer, with room to spare.
const STEPS_TO_THE_DEVICE_ANNOUNCEMENT: usize = 8;

/// How a bootstrapping with a code stands when the host closes the code, or could.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeStands {
    /// No new device has used the code yet.
    BeforeUse,
    /// The host answered the new device announcement and waits for the bootstrap device
    /// announcement, which the network holds.
    MidBootstrapping,
}

/// Where a code the host holds open comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeSource {
    /// The host issued it (`cpb_core_issue_bootstrapping_code`).
    Host,
    /// The host issued it for one new device, which it names (`cpb_core_issue_bootstrapping_code`).
    HostForOneDevice,
    /// The new device issued it and the host took it (`cpb_core_accept_bootstrapping_code`).
    NewDevice,
    /// A short code of the new device that a person typed on the host (`cpb_core_enter_short_code`).
    Typed,
}

impl CodeSource {
    /// Whether the host issued the code, which then names the Group of one epoch (format 8.1).
    const fn is_the_host(self) -> bool {
        matches!(self, Self::Host | Self::HostForOneDevice)
    }
}

/// A code the host holds open: its number there, and the code the new device begins with, none for
/// a short code, whose registration the new device holds.
struct OpenCode {
    code_id: u32,
    code: Option<Vec<u8>>,
}

impl OpenCode {
    /// Opens a code of `source` on `host` for `device`.
    fn of(world: &mut World, test: &str, source: CodeSource, host: usize, device: usize) -> Result<Self, Failure> {
        let (call, issued, code) = match source {
            CodeSource::Host | CodeSource::HostForOneDevice => {
                let named = world.key_reference_of(device)?;
                let named = (source == CodeSource::HostForOneDevice).then_some(named.as_slice());
                let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, named)?;
                let code = issued.code.clone();
                (call, issued, Some(code))
            }
            CodeSource::NewDevice => {
                let (call, own_code) = world.issue_device_bootstrapping_code(device)?;
                step_ok(world, test, "api.md 7.2", call)?;
                let (call, issued) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &own_code)?;
                (call, issued, Some(own_code))
            }
            CodeSource::Typed => {
                let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
                step_ok(world, test, "api.md 7.3", call)?;
                let (call, issued) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
                (call, issued, None)
            }
        };
        step_ok(world, test, "api.md 7.2, 7.3", call)?;
        Ok(Self { code_id: issued.code_id, code })
    }

    /// `device` begins bootstrapping with the code.
    fn begin(&self, world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
        let call = match &self.code {
            Some(code) => world.start_bootstrapping(device, code, PROPOSED_NAME)?,
            None => world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?,
        };
        step_ok(world, test, "api.md 7.2, 7.3", call)
    }

    /// The message of the new device that the host waits for once it has answered the first one
    /// (format 8.4, 8.6).
    const fn awaited(&self) -> cpb_message_kind {
        match self.code {
            Some(_) => cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            None => cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
        }
    }
}

/// The host revokes a code, one it issued, one a new device issued or a short code typed on it,
/// before any new device uses it, or while a bootstrapping begun with it waits for the next message of
/// the new device: the code bootstraps no device. The host reports no
/// admission request held, closes the code once with `CPB_CODE_REVOKED` and not as used, and
/// gives the application no admission request; the new device does not report
/// `CPB_EVENT_BOOTSTRAPPED` in either case (api.md 7.2: a bootstrapping begun with a revoked code and not yet ended
/// ends as failed).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_revoked_code_bootstraps_no_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::a_revoked_code_bootstraps_no_device";
    let mut failed = Vec::new();
    for ((suite, source), when) in code_sources(TEST)?
        .into_iter()
        .flat_map(|case| [CodeStands::BeforeUse, CodeStands::MidBootstrapping].map(|when| (case, when)))
    {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, "new device", group.suite)?;
        let code = OpenCode::of(&mut world, TEST, source, host, device)?;
        let mark = world.mark();
        let revoked = match when {
            CodeStands::BeforeUse => {
                let revoked = world.revoke_bootstrapping_code(host, code.code_id)?;
                code.begin(&mut world, TEST, device)?;
                revoked
            }
            CodeStands::MidBootstrapping => {
                code.begin(&mut world, TEST, device)?;
                let held = hold_the_device_announcement(&mut world, TEST, code.awaited())?;
                let revoked = world.revoke_bootstrapping_code(host, code.code_id)?;
                for envelope in held {
                    world.inject(Participant::Device(host), &envelope.from_address, envelope.bytes)?;
                }
                revoked
            }
        };
        settle_network(&mut world, TEST)?;
        let given = world.admission_requests(host)?.1.len();
        let closed = closed_codes(&world, host, mark);
        let held_request =
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
        let bootstrapped = reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let held = revoked.is_ok()
            && closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_REVOKED.0)]
            && !held_request
            && given == 0
            && !bootstrapped;
        let observed = format!(
            "code of {source:?}, revoked {when:?}: revoke {:?}; closed (code_id, reason) {closed:?} for code_id {}; admission request \
             held {held_request}; admission requests given to the application {given}; the new device reported \
             CPB_EVENT_BOOTSTRAPPED {bootstrapped}",
            revoked.status, code.code_id
        );
        record(
            &world,
            required(
                TEST,
                &[],
                "api.md 7.2, A.1, A.2; format 8.1",
                "a code the host revoked bootstraps no device: the host closes it once with CPB_CODE_REVOKED, holds \
                 no admission request and gives the application none, and the new device does not \
                 report CPB_EVENT_BOOTSTRAPPED, whether it begins after the revocation or was under way",
            ),
            &observed,
            held,
        )?;
        if !held {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A code of each source, with a cipher suite that has it.
fn code_sources(test: &str) -> Result<Vec<(cpb_cipher_suite, CodeSource)>, Failure> {
    let suite = run_suite(test)?;
    let mut sources =
        [CodeSource::Host, CodeSource::HostForOneDevice, CodeSource::NewDevice].map(|source| (suite, source)).to_vec();
    sources.extend(short_code_suites().first().map(|suite| (*suite, CodeSource::Typed)));
    Ok(sources)
}

/// What came of a bootstrapping with a code: whether the new device was bootstrapped, how many admission
/// requests the host gives the application, and how many codes the host has reported closed.
fn outcome_of(world: &mut World, mark: usize, host: usize, device: usize) -> Result<(bool, usize, usize), Failure> {
    let bootstrapped = reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let requests = world.admission_requests(host)?.1.len();
    let events = world.events_since(Participant::Device(host), mark);
    let closed =
        events.iter().filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED).count();
    Ok((bootstrapped, requests, closed))
}

/// The host starts again while it holds a code open, one it issued, one a new device issued or a short
/// code typed on it: it holds codes in volatile memory only, so the code is closed, without an event, and a
/// new device that begins with it is not bootstrapped (format 8.1, 8.6; api.md 7.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_restart_of_the_host_closes_its_codes_without_an_event() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_closing.rs::a_restart_of_the_host_closes_its_codes_without_an_event";
    let mut failed = Vec::new();
    for (suite, source) in code_sources(TEST)? {
        let mut world = World::new(SEED);
        let host = hosted_group(&mut world, TEST, suite)?.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let code = OpenCode::of(&mut world, TEST, source, host, device)?;
        let mark = world.mark();
        restart(&mut world, TEST, host)?;
        code.begin(&mut world, TEST, device)?;
        settle_network(&mut world, TEST)?;
        let (bootstrapped, requests, closed) = outcome_of(&mut world, mark, host, device)?;
        let expected = "after a restart the host holds no open code: it reports no \
                        CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED for the one it held, holds no admission request of a new \
                        device that begins with it, and that device is not bootstrapped";
        let claim = required(TEST, &[], "format 8.1, 8.6; api.md 7.2", expected);
        let observed = format!(
            "code of {source:?}: bootstrapped {bootstrapped}, admission requests {requests}, codes closed {closed}"
        );
        let held = !bootstrapped && requests == 0 && closed == 0;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner updates the owner key on the host while it holds a code open that no new device has used
/// yet, or with which a bootstrapping is under way, and approves the first group state of the new epoch. A
/// code the host issued names the Group of the epoch before: the host closes it once, with
/// `CPB_CODE_OWNER_KEY_UPDATED`, no new device is bootstrapped with it, neither the one under way nor one
/// that begins again, and the host has no such code to revoke. A code a new device issued and a short code
/// typed on the host name no Group: they stay open and bootstrap their device into the new epoch (format
/// 8.1, 9.9).
///
/// Requirement: T-128
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_owner_key_update_closes_a_code_the_host_issued_and_no_other() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_closing.rs::an_owner_key_update_closes_a_code_the_host_issued_and_no_other";
    let mut failed = Vec::new();
    for ((suite, source), stands) in code_sources(TEST)?
        .into_iter()
        .flat_map(|case| [CodeStands::BeforeUse, CodeStands::MidBootstrapping].map(|stands| (case, stands)))
    {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let code = OpenCode::of(&mut world, TEST, source, host, device)?;
        let mut held_back = Vec::new();
        if stands == CodeStands::MidBootstrapping {
            code.begin(&mut world, TEST, device)?;
            held_back = hold_the_device_announcement(&mut world, TEST, code.awaited())?;
        }
        let mark = world.mark();
        update_owner_key(&mut world, TEST, &group)?;
        let closed = closed_codes(&world, host, mark);
        let (expected, held) = if source.is_the_host() {
            (
                "a host that takes an owner key update made on it closes the open code that it issued: \
                 CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED once, with its code_id and CPB_CODE_OWNER_KEY_UPDATED",
                closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_OWNER_KEY_UPDATED.0)],
            )
        } else {
            (
                "a host that takes an owner key update made on it leaves a code of a new device and a short code \
                 open: no CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED",
                closed.is_empty(),
            )
        };
        let observed =
            format!("code of {source:?}, {stands:?}: closed (code_id, reason) {closed:?} for code_id {}", code.code_id);
        let claim = required(TEST, &["T-128"], "format 8.1, C.3; api.md 7.2, A.2", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
        next_group_state(&mut world, TEST, &group)?;
        for envelope in held_back {
            world.inject(Participant::Device(host), &envelope.from_address, envelope.bytes)?;
        }
        settle_network(&mut world, TEST)?;
        let used = if source.is_the_host() {
            serves_no_more(&mut world, TEST, (host, device), &code)?
        } else if source == CodeSource::Typed && stands == CodeStands::MidBootstrapping {
            // The window of the device is open already, and when the device tries again is its own choice.
            is_open_to_revoke(&mut world, TEST, host, &code)?
        } else {
            serves_in_the_new_epoch(&mut world, TEST, (host, device), &code)?
        };
        if let Err(observed) = used {
            failed.push(format!("code of {source:?}, {stands:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// `device` begins with a code that the host closed at an owner key update: it is not bootstrapped, the host
/// holds no admission request, reports nothing of the code again and has none to revoke. Gives what was
/// observed if it was otherwise.
fn serves_no_more(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    code: &OpenCode,
) -> Result<Result<(), String>, Failure> {
    let mark = world.mark();
    code.begin(world, test, device)?;
    settle_network(world, test)?;
    let role = state_of(world, device)?.role;
    let requests = world.admission_requests(host)?.1.len();
    let revoked = world.revoke_bootstrapping_code(host, code.code_id)?.status;
    let closed = closed_codes(world, host, mark);
    let expected = "after an owner key update no new device is bootstrapped with a code the host issued before it, \
                    not even one that had begun: it stays outside the group, and the host holds no admission \
                    request; the code is closed, so cpb_core_revoke_bootstrapping_code returns \
                    CPB_STATUS_INVALID_ARGUMENT for it, and no second CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED names it";
    let observed = format!(
        "role of the new device {role:?}, admission requests {requests}, revoked then {revoked:?}, closed again \
         {closed:?}"
    );
    let held = role == cpb_role::CPB_ROLE_OUTSIDE
        && requests == 0
        && revoked == cpb_status::CPB_STATUS_INVALID_ARGUMENT
        && closed.is_empty();
    let claim = required(test, &["T-128"], "format 8.1, 9.9; api.md 7.2", expected);
    Ok(if record(world, claim, &observed, held)? == Outcome::Failed { Err(observed) } else { Ok(()) })
}

/// `device` begins with a code that stayed open at an owner key update, and is bootstrapped with it into the
/// epoch of the host. Gives what was observed if it was not.
fn serves_in_the_new_epoch(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    code: &OpenCode,
) -> Result<Result<(), String>, Failure> {
    let mark = world.mark();
    code.begin(world, test, device)?;
    settle_network(world, test)?;
    let bootstrapped = reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let requests = world.admission_requests(host)?.1.len();
    let closed = closed_codes(world, host, mark);
    let epochs = (state_of(world, device)?.epoch, state_of(world, host)?.epoch);
    let expected = "a code a new device issued and a short code serve in any epoch: after an owner key update such a \
                    code bootstraps its device into the epoch of the host, which holds the admission request and \
                    closes the code with CPB_CODE_USED";
    let observed = format!(
        "bootstrapped {bootstrapped}, admission requests {requests}, closed (code_id, reason) {closed:?} for code_id \
         {}, epochs of the new device and the host {epochs:?}",
        code.code_id
    );
    let held = bootstrapped
        && requests == 1
        && epochs.0 == epochs.1
        && closed == [(code.code_id, cpb_code_close_reason::CPB_CODE_USED.0)];
    let claim = required(test, &[], "format 8.1, 9.9; api.md 7.2", expected);
    Ok(if record(world, claim, &observed, held)? == Outcome::Failed { Err(observed) } else { Ok(()) })
}

/// The host holds the code open: it can revoke it. Gives what was observed if it cannot.
fn is_open_to_revoke(
    world: &mut World,
    test: &str,
    host: usize,
    code: &OpenCode,
) -> Result<Result<(), String>, Failure> {
    let revoked = world.revoke_bootstrapping_code(host, code.code_id)?.status;
    let expected = "a short code with which a bootstrapping was under way when the owner key was updated is still \
                    open: cpb_core_revoke_bootstrapping_code returns CPB_STATUS_OK for it";
    let observed = format!("revoked then {revoked:?}");
    let claim = required(test, &[], "format 8.1, 9.9; api.md 7.2", expected);
    let held = revoked == cpb_status::CPB_STATUS_OK;
    Ok(if record(world, claim, &observed, held)? == Outcome::Failed { Err(observed) } else { Ok(()) })
}

/// Issues codes on `host` until it has no place for another; gives their numbers.
fn fill_with_issued_codes(world: &mut World, test: &str, host: usize) -> Result<Vec<u32>, Failure> {
    let mut issued = Vec::new();
    for _ in 0..=MOST_CODES {
        let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        if call.status == cpb_status::CPB_STATUS_CAPACITY {
            return Ok(issued);
        }
        step_ok(world, test, "api.md 7.2", call)?;
        issued.push(code.code_id);
    }
    Err(Failure::from(format!("the host opened more than {MOST_CODES} codes")))
}

/// The numbers of the codes in `closed`, in ascending order, if each closed with
/// `CPB_CODE_OWNER_KEY_UPDATED`; none if one closed for another reason.
fn closed_by_the_update(closed: &[(u32, u32)]) -> Option<Vec<u32>> {
    let updated = cpb_code_close_reason::CPB_CODE_OWNER_KEY_UPDATED.0;
    let mut numbers: Vec<u32> =
        closed.iter().map(|(code_id, reason)| (*reason == updated).then_some(*code_id)).collect::<Option<_>>()?;
    numbers.sort_unstable();
    Some(numbers)
}

/// A host, with a group state certificate or without one, has as many codes open as it has room for: codes
/// it issued beside one of a new device and a short code. The group owner updates the owner key on it twice.
/// Until the group copy with the update is saved, the host closes no code and has no place for another. Once
/// it is saved, the host closes each code it issued, once, with `CPB_CODE_OWNER_KEY_UPDATED`, and has
/// their places, and only theirs, for new codes (format 8.1, 11.4, C.3).
///
/// Requirement: T-128
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_owner_key_update_frees_the_places_of_the_codes_it_closes() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_closing.rs::an_owner_key_update_frees_the_places_of_the_codes_it_closes";
    const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
    const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
    let short_code_suite = short_code_suites().first().copied();
    let suite = short_code_suite.map_or_else(|| run_suite(TEST), Ok)?;
    let mut failed = Vec::new();
    for state in [DeviceState::Host, DeviceState::HostWithoutCertificate] {
        let mut world = World::new(SEED);
        let group = reach(&mut world, TEST, state, suite)?.group;
        let host = group.host.device;
        let with_a_code = new_device(&mut world, TEST, "device with a code", suite)?;
        let _ = OpenCode::of(&mut world, TEST, CodeSource::NewDevice, host, with_a_code)?;
        if short_code_suite.is_some() {
            let with_a_short_code = new_device(&mut world, TEST, "device with a short code", suite)?;
            let _ = OpenCode::of(&mut world, TEST, CodeSource::Typed, host, with_a_short_code)?;
        }
        let mut issued = fill_with_issued_codes(&mut world, TEST, host)?;
        for update in 1..=OWNER_KEY_UPDATES {
            let mark = world.mark();
            world.store_policy.hold = true;
            update_owner_key_in_flight(&mut world, TEST, &group)?;
            world.answer_picked_stores(host, |pending| names_kind(pending, APPROVED_CHANGE))?;
            let asked = asks_to_store(&world, host, GROUP_COPY);
            let closed_before = closed_codes(&world, host, mark);
            let one_more = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?.0.status;
            world.store_policy.hold = false;
            world.answer_picked_stores(host, |pending| names_kind(pending, GROUP_COPY))?;
            settle_network(&mut world, TEST)?;
            let closed = closed_codes(&world, host, mark);
            let opened = fill_with_issued_codes(&mut world, TEST, host)?;
            let observed = format!(
                "{}, update {update}: codes issued {issued:?}; asks to store the group copy {asked}, closed before it \
                 is saved {closed_before:?}, one more code then {one_more:?}; closed (code_id, reason) {closed:?}; \
                 codes opened after it {opened:?}",
                state.name()
            );
            issued.sort_unstable();
            let held = asked
                && closed_before.is_empty()
                && one_more == cpb_status::CPB_STATUS_CAPACITY
                && !issued.is_empty()
                && closed_by_the_update(&closed).as_ref() == Some(&issued)
                && opened.len() == issued.len();
            let expected = "until the group copy with the owner key update is saved the host closes no code and has \
                            room for none; then it reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with \
                            CPB_CODE_OWNER_KEY_UPDATED once for each code it issued and for no other, and opens as \
                            many new codes as it closed";
            let claim = required(TEST, &["T-128"], "format 8.1, 11.4, C.3; api.md 7.2, A.4", expected);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
            issued = opened;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host has more codes open than its queue of outputs has room for events. The group owner updates the
/// owner key on it: the application, which polls the host as it goes on, is told of each code it closes,
/// once, and of the new epoch (format C.3; api.md A.2).
///
/// Requirement: T-128
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_reports_every_code_an_owner_key_update_closes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::a_host_reports_every_code_an_owner_key_update_closes";
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(TEST)?);
    config.limits.max_queued_outputs = FEW_OUTPUTS;
    config.limits.max_bootstrapping_codes = MOST_CODES;
    let group = hosted_group_with(&mut world, TEST, config)?;
    let host = group.host.device;
    let mut issued = fill_with_issued_codes(&mut world, TEST, host)?;
    issued.sort_unstable();
    let mark = world.mark();
    update_owner_key(&mut world, TEST, &group)?;
    let closed = closed_codes(&world, host, mark);
    let epochs = epochs_changed_to(&world, Participant::Device(host), mark);
    let epoch = state_of(&mut world, host)?.epoch;
    let expected = format!(
        "a host with {MOST_CODES} codes of its own open and room for {FEW_OUTPUTS} outputs reports, as the application \
         polls it, CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_OWNER_KEY_UPDATED once for each of them, and \
         CPB_EVENT_EPOCH_CHANGED once"
    );
    check(
        &world,
        required(TEST, &["T-128"], "format 8.1, C.3; api.md 7.2, 10, A.2", &expected),
        &format!("codes issued {issued:?}; closed (code_id, reason) {closed:?}; epochs {epochs:?}, now {epoch}"),
        !issued.is_empty() && closed_by_the_update(&closed).as_ref() == Some(&issued) && epochs == [epoch],
    )
}

/// The group owner begins an owner key update on a host that holds a code open and does not sign it: the
/// application cancels the signature of the update, or that of the next owner key proof. The host takes
/// nothing, so it closes no code, and the code, whatever its source, still bootstraps a new device into
/// the epoch of the host (format 8.1, 11.1).
///
/// Requirement: F-041
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_cancelled_owner_key_update_closes_no_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::a_cancelled_owner_key_update_closes_no_code";
    /// What the group owner is asked to sign for an owner key update (format 11.4).
    const SIGNED: [cpb_message_kind; 2] =
        [cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE, cpb_message_kind::CPB_MESSAGE_NEXT_OWNER_KEY_PROOF];
    let mut failed = Vec::new();
    for ((suite, source), unsigned) in
        code_sources(TEST)?.into_iter().flat_map(|case| SIGNED.map(|unsigned| (case, unsigned)))
    {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let code = OpenCode::of(&mut world, TEST, source, host, device)?;
        let epoch = state_of(&mut world, host)?.epoch;
        let mark = world.mark();
        cancel_an_owner_key_update(&mut world, TEST, &group, unsigned)?;
        settle_network(&mut world, TEST)?;
        let closed = closed_codes(&world, host, mark);
        let epoch_after = state_of(&mut world, host)?.epoch;
        let begun = world.mark();
        code.begin(&mut world, TEST, device)?;
        settle_network(&mut world, TEST)?;
        let (bootstrapped, requests, _) = outcome_of(&mut world, begun, host, device)?;
        let used = closed_codes(&world, host, begun);
        let observed = format!(
            "code of {source:?}, signature of {unsigned:?} cancelled: epoch {epoch} then {epoch_after}, codes closed \
             {closed:?}; then bootstrapped {bootstrapped}, admission requests {requests}, closed (code_id, reason) \
             {used:?} for code_id {}",
            code.code_id
        );
        let held = epoch_after == epoch
            && closed.is_empty()
            && bootstrapped
            && requests == 1
            && used == [(code.code_id, cpb_code_close_reason::CPB_CODE_USED.0)];
        let expected = "an owner key update whose signature is cancelled closes no code: the host stays in its epoch \
                        and reports no CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED; the code then bootstraps a new device, and \
                        closes with CPB_CODE_USED";
        let claim = required(TEST, &["F-041"], "format 8.1, 11.1, 11.4; api.md 7.2, 8.1", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner begins an owner key update on the host of `group`, signs what comes before the message
/// of the kind `unsigned`, and cancels the signature of that one.
///
/// # Errors
///
/// The host did not ask for that signature, or the call was refused.
fn cancel_an_owner_key_update(
    world: &mut World,
    test: &str,
    group: &Group,
    unsigned: cpb_message_kind,
) -> Result<(), Failure> {
    let host = group.host.device;
    let (next, after_next) = next_owner_keys(world, group)?;
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Hold;
    let call = world.update_owner_key(host, &next, &after_next)?;
    step_ok(world, test, "api.md 8.4, format 11.4", call)?;
    while !world.held_signatures.is_empty() {
        let (asker, request) = world.held_signatures.remove(0);
        if request.message_kind == unsigned {
            world.cancel_signature(asker, request.request_id)?;
            // What the update asked for beside it is not to be signed any more.
            world.held_signatures.clear();
            return Ok(());
        }
        world.sign_held(asker, &request)?;
    }
    Err(Failure::from(format!("{test}: the host asked for no signature of {unsigned:?}")))
}

/// Delivers messages one by one until the new device sends its message of `kind`, and takes the
/// messages then in flight off the network, undelivered.
///
/// # Errors
///
/// The new device sent no message of `kind`.
fn hold_the_device_announcement(
    world: &mut World,
    test: &str,
    kind: cpb_message_kind,
) -> Result<Vec<Envelope>, Failure> {
    let sent = |world: &World| world.network.in_flight().any(|envelope| message_kind(&envelope.bytes) == Some(kind));
    for _ in 0..STEPS_TO_THE_DEVICE_ANNOUNCEMENT {
        if sent(world) {
            break;
        }
        world.step()?;
    }
    let held = sent(world);
    step(
        world,
        test,
        "format 8.2, 8.3, 8.4, 8.6",
        &format!("the new device answers the first message of the host with {kind:?}"),
        &format!("{kind:?} in flight {held}"),
        held,
    )?;
    Ok(world.take_in_flight())
}

/// The counts of failed attempts of a new device, all and in a row, and why its window closed.
type ShortCodeCounts = (u32, u32, u32);

/// What the events of `kind` a new device reported since `mark` say of its short code.
fn short_code_events(world: &World, device: usize, mark: usize, kind: cpb_event_kind) -> Vec<ShortCodeCounts> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter(|event| event.kind == kind)
        .filter_map(|event| match &event.detail {
            EventDetail::ShortCode { failures, failures_in_a_row, close_reason } => {
                Some((*failures, *failures_in_a_row, *close_reason))
            }
            _ => None,
        })
        .collect()
}

/// How the window of a short code stands when it closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedWhen {
    /// The host has answered the device, which has not taken the answer: no attempt was made.
    Untried,
    /// One attempt failed on the changed confirmation of the host.
    AttemptFailed,
    /// The device took the host's answer and waits for its confirmation, which the network holds.
    UnderWay,
    /// The confirmations agreed; the bootstrap packet, with which the attempt would succeed, is lost.
    Confirmed,
}

impl ClosedWhen {
    const ALL: [Self; 4] = [Self::Untried, Self::AttemptFailed, Self::UnderWay, Self::Confirmed];
}

/// The bootstrap packet with which the host ends an exchange whose confirmation the new device took:
/// taken out of the network, undelivered. In suite 0x0005 the host sends it after the confirmation of the
/// device.
fn lost_bootstrap_packet(
    world: &mut World,
    host: usize,
    device: usize,
    confirmation: Envelope,
    beside: Vec<Envelope>,
) -> Result<Envelope, Failure> {
    let _ = world.inject(Participant::Device(device), &confirmation.from_address, confirmation.bytes)?;
    let _ = relay(world, device, host)?;
    let sent = beside.into_iter().chain(world.take_in_flight()).collect();
    first_of_kind(sent, cpb_message_kind::CPB_MESSAGE_PACKET)
        .ok_or_else(|| Failure::from("the host sent no bootstrap packet"))
}

/// What closes the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedBy {
    /// `cpb_core_close_short_code_window`.
    Call,
    /// The end of its time.
    Time,
}

/// A new device closes the window of its short code: `cpb_core_close_short_code_window` returns
/// `CPB_STATUS_OK` and the device reports `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` once with
/// `CPB_SHORT_CODE_CLOSED_EARLY` and its counts of failed attempts as they were: none, or those of
/// the attempt that failed; an attempt in progress ends as failed, with
/// `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` before the event of the window, also when the device took the right
/// confirmation, which lowered its counts again, and the bootstrap packet did not come. The window is closed: given the host's answer, or the right
/// confirmation or the bootstrap packet of the attempt that was in progress, the device discards it (api.md
/// 7.3, A.1).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_closes_its_short_code_window_early() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_closing.rs::a_new_device_closes_its_short_code_window_early";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        for when in ClosedWhen::ALL {
            failed.extend(window_closed(TEST, suite, when, ClosedBy::Call)?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The window of a short code ends at its time as at an early closing, with `CPB_SHORT_CODE_TIME_PASSED`: an
/// attempt in progress ends as failed, with `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` before
/// `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`, and the device takes no later message of it (format 8.6, api.md 7.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_end_of_a_short_code_window_ends_the_attempt_in_progress() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_closing.rs::the_end_of_a_short_code_window_ends_the_attempt_in_progress";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        for when in ClosedWhen::ALL {
            failed.extend(window_closed(TEST, suite, when, ClosedBy::Time)?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One window of a new device, closed as `by` says; what was observed when it did not hold.
fn window_closed(
    test: &str,
    suite: cpb_cipher_suite,
    when: ClosedWhen,
    by: ClosedBy,
) -> Result<Option<String>, Failure> {
    const WINDOW_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED;
    const ATTEMPT_FAILED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED;
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, suite)?;
    let host = group.host.device;
    let device = new_device(&mut world, test, "new device", suite)?;
    let participant = Participant::Device(device);
    let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(&world, test, "api.md 7.3", issued)?;
    let (entered, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
    step_ok(&world, test, "api.md 7.3", entered)?;
    let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    step_ok(&world, test, "api.md 7.3", opened)?;
    let begun = world.mark();
    let _ = relay(&mut world, device, host)?;
    let answer = first_of_kind(world.take_in_flight(), cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT)
        .ok_or("the host did not answer the device's ShortCodeAnnouncement")?;
    let mut late = answer.clone();
    if when != ClosedWhen::Untried {
        let _ = world.inject(participant, &answer.from_address, answer.bytes)?;
        let _ = relay(&mut world, device, host)?;
        let sent = world.take_in_flight();
        let confirmation = first_of_kind(sent.clone(), cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION)
            .ok_or("the host sent no ShortCodeConfirmation")?;
        if when == ClosedWhen::UnderWay {
            late = confirmation;
        } else if when == ClosedWhen::Confirmed {
            late = lost_bootstrap_packet(&mut world, host, device, confirmation, sent)?;
        } else {
            let mut forged = confirmation.bytes;
            if let Some(last) = forged.last_mut() {
                *last ^= CONFIRMATION_BIT;
            }
            let _ = world.inject(participant, &confirmation.from_address, forged)?;
        }
    }
    let failed_before = short_code_events(&world, device, begun, ATTEMPT_FAILED);
    let mark = world.mark();
    let (is_ended, reason) = match by {
        ClosedBy::Call => {
            let status = world.close_short_code_window(device)?.status;
            (status == cpb_status::CPB_STATUS_OK, cpb_short_code_close_reason::CPB_SHORT_CODE_CLOSED_EARLY)
        }
        ClosedBy::Time => {
            // Out of reach of the host, the device begins no other attempt in the rest of its window.
            world.isolated.push(Participant::Device(host));
            run_for(&mut world, SHORT_CODE_WINDOW_SECONDS.saturating_mul(WATCHED_LENGTHS))?;
            (true, cpb_short_code_close_reason::CPB_SHORT_CODE_TIME_PASSED)
        }
    };
    let closed = short_code_events(&world, device, mark, WINDOW_CLOSED);
    let order: Vec<cpb_event_kind> = world
        .events_since(participant, begun)
        .iter()
        .map(|event| event.kind)
        .filter(|kind| [ATTEMPT_FAILED, WINDOW_CLOSED].contains(kind))
        .collect();
    let failed_all = short_code_events(&world, device, begun, ATTEMPT_FAILED);
    let expected_attempts = usize::from(when != ClosedWhen::Untried);
    let failed_before_closing = usize::from(when == ClosedWhen::AttemptFailed);
    // A device that has taken the right confirmation has lowered its counts again.
    let counted = usize::from([ClosedWhen::AttemptFailed, ClosedWhen::UnderWay].contains(&when));
    let (failures, in_a_row) =
        failed_all.last().map_or((NO_ATTEMPTS, NO_ATTEMPTS), |(failures, in_a_row, _)| (*failures, *in_a_row));
    let claim = required(
        test,
        &[],
        "format 8.6; api.md 7.3, A.1, A.2",
        "a window closed by cpb_core_close_short_code_window, which returns CPB_STATUS_OK, or by the end of its time \
         gives CPB_EVENT_SHORT_CODE_WINDOW_CLOSED once with CPB_SHORT_CODE_CLOSED_EARLY or \
         CPB_SHORT_CODE_TIME_PASSED and the counts of failed attempts as they stand: none before any attempt; after \
         one failed attempt those of its CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED, one failure; an attempt in progress \
         ends as failed, with that event before the one of the window, and one failure, or none if the device had \
         taken the right confirmation and only the bootstrap packet did not come",
    );
    let held = is_ended
        && order.last() == Some(&WINDOW_CLOSED)
        && failed_before.len() == failed_before_closing
        && failed_all.len() == expected_attempts
        && usize::try_from(failures).ok() == Some(counted)
        && closed == [(failures, in_a_row, reason.0)];
    let observed = format!(
        "{suite:?}, closed {when:?} by {by:?}: ended {is_ended}; closed (failures, in a row, reason) {closed:?}; \
         attempts failed before it {failed_before:?}, with it {failed_all:?}; events in order {order:?}"
    );
    record(&world, claim, &observed, held)?;
    let _ = world.take_in_flight();
    let claim = discard_claim(
        test,
        &[],
        "api.md 7.3, A.5; format 8.6",
        "after the window has closed the device takes no attempt and ends none: it discards the host's answer, \
         and the right confirmation or the bootstrap packet of the attempt that was in progress; its log names \
         CPB_CHECK_SHORT_CODE, or CPB_CHECK_PACKET_KEY for the packet",
    );
    let allowed = [cpb_check::CPB_CHECK_SHORT_CODE, cpb_check::CPB_CHECK_PACKET_KEY];
    let allowed = if when == ClosedWhen::Confirmed { allowed.as_slice() } else { allowed.get(..1).unwrap_or_default() };
    let shut = discards_naming_one_of(&mut world, claim, device, &late.from_address, late.bytes, allowed)?;
    Ok((!(held && shut)).then(|| format!("{observed}; a late message of the host discarded {shut}")))
}
