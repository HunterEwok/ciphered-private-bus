// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose outcome is to discard the input: a device in each state
//! of C.1 is given messages of the kinds its rows name, made by a group of the same cipher suite
//! in a catalog run (`cpb_conformance::catalog`), and must return `CPB_STATUS_DISCARDED`, send,
//! store and report nothing, and keep its snapshot and records as they were (format 3.5, api.md
//! 4.1).
//!
//! A device that the catalog's group may reach is the catalog's own device, cut off from the
//! network during the run, so that the messages it is given are of its own group. The host after the
//! group closure is the host of the catalog's group, which the run closes at its end. The other
//! hosts, whom the catalog needs, are given the messages of another group of the same suite; a
//! `KeyNotInGroup` that names their own key and session is made for them by a captured device.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, bytes_of, supported_suites};
use cpb_conformance::catalog::{Catalog, run_catalog};
use cpb_conformance::group::{group_with_members, hosted_group};
use cpb_conformance::json;
use cpb_conformance::observe::announcement_of;
use cpb_conformance::states::{
    DeviceState, discard_claim, discards, discards_naming_one_of, expect_state, message_kind, reach,
};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0044_4953_4341_5244;
/// The most messages of one kind a device is given for one row.
const SAMPLES_PER_KIND: usize = 4;
/// The test, as the results file names it.
const TEST: &str = "tests/conformance/tests/discards.rs::devices_discard_what_their_state_does_not_take";

use DeviceState::{
    Bootstrapped, Host, HostAfterClosure, HostWithoutCertificate, HostWithoutGroupState, Member,
    MemberWithoutCertificate, NewDevice, Stopped,
};

/// One row of C.3 that discards: its identifier, its states, the message kinds it names, and its
/// reason as C.3 gives it.
struct Row {
    id: &'static str,
    states: &'static [DeviceState],
    kinds: &'static [cpb_message_kind],
    reason: &'static str,
}

const GROUP_CLOSURE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE;
const OWNER_KEY_UPDATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE;
const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const COPIED_KEY_EVIDENCE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const KEY_NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
const ANNOUNCEMENT_WITH_STATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE;
const NEW_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT;
const BOOTSTRAP_HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT;
const BOOTSTRAP_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT;
const SHORT_CODE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT;
const SHORT_CODE_HOST_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT;
const SHORT_CODE_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT;
const SHORT_CODE_CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION;
const SHORT_CODE_DEVICE_CONFIRMATION: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;

/// The messages only the host takes, which C.3 lists for each device that is not the host.
const FOR_THE_HOST: &[cpb_message_kind] = &[
    ANNOUNCEMENT_WITH_STATE,
    NEW_DEVICE_ANNOUNCEMENT,
    BOOTSTRAP_DEVICE_ANNOUNCEMENT,
    SHORT_CODE_ANNOUNCEMENT,
    SHORT_CODE_DEVICE_ANNOUNCEMENT,
    SHORT_CODE_DEVICE_CONFIRMATION,
];

const ROWS: &[Row] = &[
    Row {
        id: "T-001",
        states: &[NewDevice],
        kinds: &[
            GROUP_CLOSURE,
            OWNER_KEY_UPDATE,
            SESSION_ANNOUNCEMENT,
            ADDRESSED_ANNOUNCEMENT,
            ANNOUNCEMENT_WITH_LINE,
            HOST_LINE,
            KEY_NOT_IN_GROUP,
        ],
        reason: "it holds no Group to check it against and no group state",
    },
    Row {
        id: "T-006",
        states: &[HostAfterClosure],
        kinds: &[
            GROUP_CLOSURE,
            OWNER_KEY_UPDATE,
            HOST_LINE,
            KEY_NOT_IN_GROUP,
            ANNOUNCEMENT_WITH_STATE,
            NEW_DEVICE_ANNOUNCEMENT,
            BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_ANNOUNCEMENT,
            SHORT_CODE_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_DEVICE_CONFIRMATION,
        ],
        reason: "it only brings group members that fell behind, and takes no group state, HostLine or packet",
    },
    Row {
        id: "T-139",
        states: &[HostAfterClosure],
        kinds: &[COPIED_KEY_EVIDENCE],
        reason: "after the group closure the host takes only evidence about its own key",
    },
    Row {
        id: "T-007",
        states: &[Stopped],
        kinds: &[
            GROUP_CLOSURE,
            OWNER_KEY_UPDATE,
            SESSION_ANNOUNCEMENT,
            ADDRESSED_ANNOUNCEMENT,
            COPIED_KEY_EVIDENCE,
            HOST_LINE,
            ANNOUNCEMENT_WITH_LINE,
            KEY_NOT_IN_GROUP,
            ANNOUNCEMENT_WITH_STATE,
            NEW_DEVICE_ANNOUNCEMENT,
            BOOTSTRAP_HOST_ANNOUNCEMENT,
            BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_ANNOUNCEMENT,
            SHORT_CODE_HOST_ANNOUNCEMENT,
            SHORT_CODE_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_CONFIRMATION,
            SHORT_CODE_DEVICE_CONFIRMATION,
        ],
        reason: "it takes no further step of the bus in that group",
    },
    Row {
        id: "T-015",
        states: &[Bootstrapped],
        kinds: &[ANNOUNCEMENT_WITH_LINE],
        reason: "the group state it holds names no line of its own, so no permission links it with the sender",
    },
    Row {
        id: "T-021",
        states: &[Bootstrapped],
        kinds: &[COPIED_KEY_EVIDENCE],
        reason: "only a group member and the host take copied key evidence",
    },
    Row {
        id: "T-028",
        states: &[Bootstrapped],
        kinds: &[KEY_NOT_IN_GROUP],
        reason: "a new device that no group state it held has named discards a KeyNotInGroup",
    },
    Row {
        id: "T-032",
        states: &[NewDevice, Bootstrapped, MemberWithoutCertificate, Member],
        kinds: FOR_THE_HOST,
        reason: "only the host takes it",
    },
    Row {
        id: "T-039",
        states: &[NewDevice],
        kinds: &[COPIED_KEY_EVIDENCE],
        reason: "only a group member and the host take copied key evidence",
    },
    Row {
        id: "T-041",
        states: &[Bootstrapped, MemberWithoutCertificate, Member, HostWithoutCertificate, Host, HostAfterClosure],
        kinds: &[BOOTSTRAP_HOST_ANNOUNCEMENT, SHORT_CODE_HOST_ANNOUNCEMENT, SHORT_CODE_CONFIRMATION],
        reason: "it holds no bootstrapping of its own as a new device in which to take it",
    },
    Row {
        id: "T-050",
        states: &[NewDevice],
        kinds: &[PACKET],
        reason: "it holds no key of a pipe under which a packet opens",
    },
    Row { id: "T-072", states: &[HostAfterClosure], kinds: &[PACKET], reason: "it takes no packet" },
    Row {
        id: "T-073",
        states: &[Stopped],
        kinds: &[PACKET],
        reason: "it takes no further step of the bus in that group",
    },
    Row {
        id: "T-115",
        states: &[HostWithoutGroupState],
        kinds: &[
            GROUP_CLOSURE,
            OWNER_KEY_UPDATE,
            SESSION_ANNOUNCEMENT,
            ADDRESSED_ANNOUNCEMENT,
            COPIED_KEY_EVIDENCE,
            HOST_LINE,
            ANNOUNCEMENT_WITH_LINE,
            KEY_NOT_IN_GROUP,
            ANNOUNCEMENT_WITH_STATE,
            NEW_DEVICE_ANNOUNCEMENT,
            BOOTSTRAP_HOST_ANNOUNCEMENT,
            BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_ANNOUNCEMENT,
            SHORT_CODE_HOST_ANNOUNCEMENT,
            SHORT_CODE_DEVICE_ANNOUNCEMENT,
            SHORT_CODE_CONFIRMATION,
            SHORT_CODE_DEVICE_CONFIRMATION,
            PACKET,
        ],
        reason: "it holds no session and takes nothing from the network before the group state it is to host",
    },
];

/// Whether a cipher suite makes messages of a kind: the short code exists only where the suite
/// has one, and its device confirmation only with SESPAKE (format 8.6).
fn suite_makes(suite: cpb_cipher_suite, kind: cpb_message_kind) -> bool {
    let short_code = cpb_conformance::catalog::short_code_digits(suite) > 0;
    match kind {
        SHORT_CODE_ANNOUNCEMENT
        | SHORT_CODE_HOST_ANNOUNCEMENT
        | SHORT_CODE_DEVICE_ANNOUNCEMENT
        | SHORT_CODE_CONFIRMATION => short_code,
        SHORT_CODE_DEVICE_CONFIRMATION => {
            short_code && suite == cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM
        }
        _ => true,
    }
}

/// A device in `state` and the messages it is given, of its own group where a run of the catalog can
/// make them: not for the hosts, whom the catalog needs, nor for a host without a group
/// state. The run ends with the group closure, so its host then is a host after it.
fn subject_and_catalog(
    world: &mut World,
    suite: cpb_cipher_suite,
    state: DeviceState,
) -> Result<(usize, Catalog), Failure> {
    if state == HostAfterClosure {
        let mut group = hosted_group(world, TEST, suite)?;
        let catalog = run_catalog(world, TEST, &mut group, &[])?;
        expect_state(world, TEST, group.host.device, state)?;
        return Ok((group.host.device, catalog));
    }
    let mut subject = reach(world, TEST, state, suite)?;
    let catalog = if matches!(state, HostWithoutGroupState | HostWithoutCertificate | Host) {
        let mut other = group_with_members(world, TEST, suite, 0)?;
        run_catalog(world, TEST, &mut other, &[subject.device])?
    } else {
        run_catalog(world, TEST, &mut subject.group, &[subject.device])?
    };
    Ok((subject.device, catalog))
}

/// What the log names for a message of `kind` in a row whose reason is the state of the device alone:
/// the state is checked before the signature and the keys. A packet may also find no key, since the
/// device has erased those of its pipes. Empty for the rows with another reason.
fn checks_of_the_state(row: &Row, kind: cpb_message_kind) -> Vec<cpb_check> {
    let of_the_state = match row.id {
        "T-006" | "T-072" | "T-139" => cpb_check::CPB_CHECK_GROUP_CLOSED,
        "T-007" | "T-073" => cpb_check::CPB_CHECK_STOPPED,
        _ => return Vec::new(),
    };
    if kind == PACKET { vec![of_the_state, cpb_check::CPB_CHECK_PACKET_KEY] } else { vec![of_the_state] }
}

fn run_state(suite: cpb_cipher_suite, state: DeviceState, failed: &mut Vec<String>) -> Result<(), Failure> {
    let rows: Vec<&Row> = ROWS.iter().filter(|row| row.states.contains(&state)).collect();
    if rows.is_empty() {
        return Ok(());
    }
    let mut world = World::new(SEED);
    let (device, catalog) = subject_and_catalog(&mut world, suite, state)?;
    for row in rows {
        for kind in row.kinds.iter().copied().filter(|kind| suite_makes(suite, *kind)) {
            let samples = catalog.of_kind(kind);
            let checks = checks_of_the_state(row, kind);
            let names = if checks.is_empty() { String::new() } else { format!(", the log names one of {checks:?}") };
            let expected = format!(
                "in the state {} a device discards {:?} ({}): CPB_STATUS_DISCARDED{names}, nothing sent, stored or \
                 reported",
                state.name(),
                kind,
                row.reason
            );
            if samples.is_empty() {
                let claim = Claim {
                    test: TEST,
                    requirements: &[row.id],
                    section: "format C.3",
                    expected: &expected,
                    strength: Strength::Required,
                };
                let observed = format!("the catalog run of suite {suite:?} made no message of kind {kind:?}");
                record(&world, claim, &observed, false)?;
                failed.push(format!("{} {}: {observed}", row.id, state.name()));
                continue;
            }
            let step = samples.len().div_ceil(SAMPLES_PER_KIND).max(1);
            for envelope in samples.iter().step_by(step).take(SAMPLES_PER_KIND) {
                let claim =
                    discard_claim(TEST, std::slice::from_ref(&row.id), "format C.3, 3.5; api.md 4.1", &expected);
                let (from, bytes) = (&envelope.from_address, envelope.bytes.clone());
                if !discards_naming_one_of(&mut world, claim, device, from, bytes, &checks)? {
                    failed.push(format!("{} {} {kind:?}: not discarded, or something changed", row.id, state.name()));
                }
            }
        }
    }
    Ok(())
}

/// Every discarding row of C.3, in every state it names, for every cipher suite the library
/// supports.
/// Requirement: R-041
/// Requirement: T-001
/// Requirement: T-006
/// Requirement: T-007
/// Requirement: T-015
/// Requirement: T-021
/// Requirement: T-028
/// Requirement: T-032
/// Requirement: T-039
/// Requirement: T-041
/// Requirement: T-050
/// Requirement: T-072
/// Requirement: T-073
/// Requirement: T-115
/// Requirement: T-139
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_discard_what_their_state_does_not_take() -> Result<(), Failure> {
    let mut failed = Vec::new();
    let mut supported = 0usize;
    for suite in cpb_conformance::observe::supported_suites() {
        supported = supported.saturating_add(1);
        for state in DeviceState::ALL {
            run_state(suite, state, &mut failed)?;
        }
    }
    if supported == 0 {
        failed.push("the library supports no cipher suite, so no device was given anything (format 4.11)".to_owned());
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The address a `KeyNotInGroup` comes from: it has no signature, so anyone may deliver it.
const ANYONE_ADDRESS: &[u8] = b"anyone";

/// A `KeyNotInGroup` that names the key and the current session of `device`, as the host that does not
/// know it would make it for the last announcement the device sent (format 7.6).
fn key_not_in_group_about(
    world: &mut World,
    captured: &Captured,
    device: usize,
    suite: cpb_cipher_suite,
) -> Result<Vec<u8>, Failure> {
    let announcement = world
        .seen
        .iter()
        .rev()
        .filter(|envelope| envelope.from == Participant::Device(device))
        .find_map(|envelope| announcement_of(&envelope.bytes))
        .ok_or("the device announced no session")?
        .to_vec();
    let maker = captured.add(world, "anyone", suite)?;
    let made = captured.command(world, &maker, "key_not_in_group", [("announcement", json::hex(&announcement))])?;
    Ok(bytes_of(&made, "bytes")?)
}

/// A `KeyNotInGroup` that names the very key and session of the device it is given to: a new device
/// that no group state has named and a host after the group closure discard it (a host without a group
/// state announces no session that one could name). A group member and the host, with a group state
/// certificate or without one, answer whoever sent it, with one `AnnouncementWithState` and no second
/// one in the same session: the host of their group state may no longer be the host (format 7.6, C.3).
/// Requirement: T-006
/// Requirement: T-028
/// Requirement: T-030
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_key_not_in_group_about_the_device_is_answered_once_to_its_sender() -> Result<(), Failure> {
    const OWN_NOTICE_TEST: &str =
        "tests/conformance/tests/discards.rs::a_key_not_in_group_about_the_device_is_answered_once_to_its_sender";
    let mut failed = Vec::new();
    for suite in supported_suites(OWN_NOTICE_TEST, &mut failed) {
        for (state, requirement) in [(Bootstrapped, "T-028"), (HostAfterClosure, "T-006")] {
            let (mut world, device, notice) = about_itself(OWN_NOTICE_TEST, state, suite)?;
            let expected = format!(
                "in the state {} a device discards a KeyNotInGroup that names its own key and current session: \
                 CPB_STATUS_DISCARDED, nothing sent, stored or reported",
                state.name()
            );
            let requirements = [requirement];
            let claim = discard_claim(OWN_NOTICE_TEST, &requirements, "format 7.6, C.3", &expected);
            if !discards(&mut world, claim, device, ANYONE_ADDRESS, notice)? {
                failed.push(format!("{suite:?}: {} took a KeyNotInGroup about itself", state.name()));
            }
        }
        for state in [MemberWithoutCertificate, Member, HostWithoutCertificate, Host] {
            let (mut world, device, notice) = about_itself(OWN_NOTICE_TEST, state, suite)?;
            let first = answers_to(&mut world, device, notice.clone())?;
            let second = answers_to(&mut world, device, notice)?;
            let expected = format!(
                "in the state {} a device given a KeyNotInGroup that names its own key and current session answers \
                 the device that sent it (CPB_DESTINATION_REPLY) with one AnnouncementWithState, and a second one in \
                 the same session with nothing",
                state.name()
            );
            let claim = Claim {
                test: OWN_NOTICE_TEST,
                requirements: &["T-030"],
                section: "format 7.6, C.3; api.md 7.4",
                expected: &expected,
                strength: Strength::Required,
            };
            let observed = format!("answers to the first {first:?}, to the second {second:?}");
            let held = first == [(Some(ANNOUNCEMENT_WITH_STATE), true)] && second.is_empty();
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {}: {observed}", state.name()));
            }
        }
    }
    fail_if_any(OWN_NOTICE_TEST, SEED, &failed)
}

/// A device in `state` and a `KeyNotInGroup` that names its key and its current session.
fn about_itself(test: &str, state: DeviceState, suite: cpb_cipher_suite) -> Result<(World, usize, Vec<u8>), Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let device = reach(&mut world, test, state, suite)?.device;
    let notice = key_not_in_group_about(&mut world, &captured, device, suite)?;
    Ok((world, device, notice))
}

/// The kinds of the messages `device` sends when anyone gives it `notice`, each with whether it goes
/// back to whoever sent the notice.
fn answers_to(
    world: &mut World,
    device: usize,
    notice: Vec<u8>,
) -> Result<Vec<(Option<cpb_message_kind>, bool)>, Failure> {
    let participant = Participant::Device(device);
    let mark = world.mark();
    world.inject(participant, ANYONE_ADDRESS, notice)?;
    let answer = |envelope: &Envelope| {
        let is_reply = matches!(&envelope.destination, Destination::Reply { .. });
        (message_kind(&envelope.bytes), is_reply)
    };
    Ok(world.sent_since(participant, mark).into_iter().map(answer).collect())
}
