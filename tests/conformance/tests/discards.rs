// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose outcome is to discard the input: a device in each state
//! of C.1 is given messages of the kinds its rows name, made by a group of the same cipher suite
//! in a catalog run (`cpb_conformance::catalog`), and must return `CPB_STATUS_DISCARDED`, send,
//! store and report nothing, and keep its snapshot and records as they were (format 3.5, api.md
//! 4.1).
//!
//! A device that the catalog's group may reach is the catalog's own device, cut off from the
//! network during the run, so that the messages it is given are of its own group. The hosts, whom
//! the catalog needs, are given the messages of another group of the same suite.
//!
//! Requirement: T-001
//! Requirement: T-006
//! Requirement: T-007
//! Requirement: T-015
//! Requirement: T-021
//! Requirement: T-028
//! Requirement: T-029
//! Requirement: T-031
//! Requirement: T-032
//! Requirement: T-039
//! Requirement: T-041
//! Requirement: T-044
//! Requirement: T-050
//! Requirement: T-052
//! Requirement: T-072
//! Requirement: T-073

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{Catalog, run_catalog};
use cpb_conformance::group::group_with_members;
use cpb_conformance::states::{DeviceState, discard_claim, discards, reach};
use cpb_conformance::{Claim, Failure, SUITES, Strength, fail_if_any, record, supports};
use cpb_simulator::World;
use cpb_sys::{cpb_cipher_suite, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x0044_4953_4341_5244;
/// The most messages of one kind a device is given for one row.
const SAMPLES_PER_KIND: usize = 4;
/// The test, as the results file names it.
const TEST: &str = "tests/conformance/tests/discards.rs::devices_discard_what_their_state_does_not_take";

use DeviceState::{
    Bootstrapped, FirstHostWithoutGroupState, Host, HostAfterClosure, HostWithoutCertificate, Member,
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
const OWNER_REQUEST: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_REQUEST;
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
            COPIED_KEY_EVIDENCE,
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
            OWNER_REQUEST,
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
        states: &[FirstHostWithoutGroupState, Bootstrapped],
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
        id: "T-029",
        states: &[FirstHostWithoutGroupState],
        kinds: &[KEY_NOT_IN_GROUP, ANNOUNCEMENT_WITH_LINE],
        reason: "it holds no group state to show or to check a line against",
    },
    Row {
        id: "T-031",
        states: &[HostWithoutCertificate, Host],
        kinds: &[KEY_NOT_IN_GROUP],
        reason: "the host of the group state it holds would answer itself",
    },
    Row {
        id: "T-032",
        states: &[NewDevice, FirstHostWithoutGroupState, Bootstrapped, MemberWithoutCertificate, Member],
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
        states: &[
            FirstHostWithoutGroupState,
            Bootstrapped,
            MemberWithoutCertificate,
            Member,
            HostWithoutCertificate,
            Host,
            HostAfterClosure,
        ],
        kinds: &[BOOTSTRAP_HOST_ANNOUNCEMENT, SHORT_CODE_HOST_ANNOUNCEMENT, SHORT_CODE_CONFIRMATION],
        reason: "it holds no bootstrapping of its own as a new device in which to take it",
    },
    Row {
        id: "T-044",
        states: &[NewDevice],
        kinds: &[OWNER_REQUEST],
        reason: "it holds no session to which a request is sealed, so it fails to open",
    },
    Row {
        id: "T-050",
        states: &[NewDevice],
        kinds: &[PACKET],
        reason: "it holds no key of a pipe under which a packet opens",
    },
    Row {
        id: "T-052",
        states: &[FirstHostWithoutGroupState],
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

/// Whether the catalog for a device in `state` runs in its own group: not for the hosts, whom the
/// catalog needs, nor for a first host, whose group has no group state yet.
fn catalog_in_own_group(state: DeviceState) -> bool {
    !matches!(state, FirstHostWithoutGroupState | HostWithoutCertificate | Host | HostAfterClosure)
}

fn run_state(suite: cpb_cipher_suite, state: DeviceState, failed: &mut Vec<String>) -> Result<(), Failure> {
    let rows: Vec<&Row> = ROWS.iter().filter(|row| row.states.contains(&state)).collect();
    if rows.is_empty() {
        return Ok(());
    }
    let mut world = World::new(SEED);
    let mut subject = reach(&mut world, TEST, state, suite)?;
    let catalog: Catalog = if catalog_in_own_group(state) {
        run_catalog(&mut world, TEST, &mut subject.group, &[subject.device])?
    } else {
        let mut other = group_with_members(&mut world, TEST, suite, 0)?;
        run_catalog(&mut world, TEST, &mut other, &[subject.device])?
    };
    for row in rows {
        for kind in row.kinds.iter().copied().filter(|kind| suite_makes(suite, *kind)) {
            let samples = catalog.of_kind(kind);
            let expected = format!(
                "in the state {} a device discards {:?} ({}): CPB_STATUS_DISCARDED, nothing sent, stored or reported",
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
                if !discards(&mut world, claim, subject.device, &envelope.from_address, envelope.bytes.clone())? {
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
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_discard_what_their_state_does_not_take() -> Result<(), Failure> {
    let mut failed = Vec::new();
    let mut supported = 0usize;
    for suite in SUITES.iter().copied().filter(|suite| supports(*suite).0) {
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
