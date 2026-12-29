// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What ends an attempt with a short bootstrapping code, a window or the code itself: failed attempts and
//! their limits, the time, a restart, a record that could not be written, and what the application begins
//! instead (format 8.6; `api.md` 7.3; C.3, `startup`, `short_code_window_end`).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_exchange::OWN_EXCHANGE;
use super::names::{RecordKind, Role, Rule};
use super::short_code_device::WindowCloseReason;
use super::short_code_records::{ShortCodeFailures, counts_in_a_row, decode_short_code_failures};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::{SESSION_LOAD_PART, START};
use super::unit_short_code_support::*;
use super::unit_support::{Memory, entropy, load_at};
use crate::codec::{
    CipherSuite, MAX_SHORT_CODE_FAILURES, MAX_SHORT_CODE_FAILURES_IN_A_ROW, MIN_PBKDF_ITERATIONS, MessageKind,
};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// Windows whose attempts, five in each, spend a code of SESPAKE.
const WINDOWS_OF_A_CODE: u32 = MAX_SHORT_CODE_FAILURES / MAX_SHORT_CODE_FAILURES_IN_A_ROW;
/// A byte of the entropy of a device after a restart.
const RESTART_ENTROPY_BYTE: u8 = 0x6D;

/// The end of a window of the tests, in milliseconds.
fn window_end() -> u64 {
    seconds_after_start(WINDOW_SECONDS)
}

/// The counts on `disk`.
pub(super) fn counts_on(disk: &mut Disk) -> ShortCodeFailures {
    decode_short_code_failures(disk.bytes_mut(RecordKind::ShortCodeFailures)).unwrap()
}

/// The new device of `before` after a restart in `memory`, given back the records of `disk`.
fn restarted<'m>(disk: &Disk, memory: &'m mut Memory, before: &Node<'_>) -> Node<'m> {
    let mut core = memory.core(bootstrap_config());
    for (kind, index, bytes) in &disk.records {
        load_at(&mut core, *kind, *index, bytes, SESSION_LOAD_PART).unwrap();
    }
    core.add_entropy(&entropy(RESTART_ENTROPY_BYTE)).unwrap();
    Node { core, public: before.public.clone(), address: before.address, events: Vec::new(), payloads: Vec::new() }
}

/// Stores every record of the device and of its short code from the start: those of `node` were not kept.
pub(super) fn disk_of(node: &mut Node<'_>) -> Disk {
    use super::store::StoreContent;
    let mut disk = Disk::default();
    node.core.queue_record(StoreContent::DeviceKey).unwrap();
    store_to(node, &mut disk);
    disk
}

/// Fails an attempt of the pair at the new device: the confirmation of the host comes with another tag.
pub(super) fn fail_at_the_device(nodes: &mut [Node<'_>], disk: &mut Disk, now: u64) {
    let host_announcement = until_at(nodes, disk, MessageKind::ShortCodeHostAnnouncement, now);
    assert_eq!(pass_at(nodes, &host_announcement, now), Ok(()));
    let answer = next_message(nodes, disk);
    assert_eq!(pass_at(nodes, &answer, now), Ok(()));
    let confirmation = messages_now(nodes, disk).remove(0);
    assert_eq!(kind_of(&confirmation.bytes), MessageKind::ShortCodeConfirmation);
    assert_eq!(pass_at(nodes, &changed_at_end(&confirmation), now), Err(Rule::ShortCode));
}

/// As [`until`], at `now`.
fn until_at(nodes: &mut [Node<'_>], disk: &mut Disk, kind: MessageKind, now: u64) -> super::unit_pipes_support::Passed {
    let announcement = next_message(nodes, disk);
    assert_eq!(pass_at(nodes, &announcement, now), Ok(()));
    let answer = next_message(nodes, disk);
    assert_eq!(kind_of(&answer.bytes), kind);
    answer
}

/// Every exchange of the host ends, as after a new session of it.
pub(super) fn end_exchanges(node: &mut Node<'_>) {
    for slot in node.core.exchange_slots() {
        node.core.end_exchange(slot);
    }
}

#[test]
fn a_window_closes_after_the_limits_of_failed_attempts() {
    for suite in short_code_suites() {
        let limit = if counts_in_a_row(suite) { MAX_SHORT_CODE_FAILURES_IN_A_ROW } else { MAX_SHORT_CODE_FAILURES };
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let mut now = START;
        for failures in 1..=limit {
            fail_at_the_device(&mut nodes, &mut disk, now);
            store_to(&mut nodes[NEW], &mut disk);
            assert_eq!(counts_on(&mut disk), all_in_a_row(suite, failures));
            let reason =
                if counts_in_a_row(suite) { WindowCloseReason::FailuresInARow } else { WindowCloseReason::Spent };
            let mut expected = vec![(all_in_a_row(suite, failures), None)];
            if failures == limit {
                expected.push((all_in_a_row(suite, failures), Some(reason)));
            }
            assert_eq!(short_code_events(&mut nodes[NEW]), expected);
            // It announces itself again after the first interval, in the same window.
            assert!(messages_now(&mut nodes, &mut disk).is_empty());
            end_exchanges(&mut nodes[HOST]);
            now += super::bootstrap_device::FIRST_REPEAT_INTERVAL;
            wait_until(&mut nodes, now);
        }
        assert!(messages_now(&mut nodes, &mut disk).is_empty());
        assert_eq!(nodes[NEW].core.poll_deadline(), Ok(None));
        // A person opens a new window with the same code, which goes on from the counts the format keeps.
        open_window(&mut nodes[NEW]);
        let kept = if counts_in_a_row(suite) { limit } else { 0 };
        assert_eq!(nodes[NEW].core.short_code.failures, ShortCodeFailures { failures: kept, in_a_row: 0 });
    }
}

#[test]
fn a_code_of_sespake_is_spent_after_all_its_failed_attempts() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new_of(suite, &mut memories);
    let mut disk = disk_of(&mut nodes[NEW]);
    let digits = issue_short(&mut nodes[NEW], &mut disk);
    let wrong = other_code(&digits);
    let mut now = START;
    for window in 1..=WINDOWS_OF_A_CODE {
        let code_id = nodes[HOST].core.enter_short_code(now, TYPED_SECONDS, &wrong).unwrap();
        nodes[NEW].core.open_short_code_window(now, WINDOW_SECONDS, PROPOSED_NAME).unwrap();
        for in_a_row in 1..=MAX_SHORT_CODE_FAILURES_IN_A_ROW {
            let host_announcement = until_at(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement, now);
            assert_eq!(pass_at(&mut nodes, &host_announcement, now), Ok(()));
            let answer = next_message(&mut nodes, &mut disk);
            assert_eq!(pass_at(&mut nodes, &answer, now), Ok(()));
            let confirmation = next_message(&mut nodes, &mut disk);
            assert_eq!(pass_at(&mut nodes, &confirmation, now), Err(Rule::ShortCode));
            let failures = (window - 1) * MAX_SHORT_CODE_FAILURES_IN_A_ROW + in_a_row;
            let counts = ShortCodeFailures { failures, in_a_row };
            let mut expected = vec![(counts, None)];
            if in_a_row == MAX_SHORT_CODE_FAILURES_IN_A_ROW {
                let spent = window == WINDOWS_OF_A_CODE;
                let reason = if spent { WindowCloseReason::Spent } else { WindowCloseReason::FailuresInARow };
                expected.push((counts, Some(reason)));
            }
            assert_eq!(short_code_events(&mut nodes[NEW]), expected);
            now += super::bootstrap_device::FIRST_REPEAT_INTERVAL;
            wait_until(&mut nodes, now);
        }
        // The host counted the same attempts: the code closes with the next answer of the device.
        assert_eq!(closed_codes(&mut nodes[HOST]), []);
        nodes[HOST].core.revoke_bootstrapping_code(now, code_id).unwrap();
        assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::Revoked)]);
    }
    let opened = nodes[NEW].core.open_short_code_window(now, WINDOW_SECONDS, PROPOSED_NAME);
    assert_eq!(opened, Err(Status::ShortCodeWindowClosed));
    // The code stays spent after a restart; a new one has its own counts.
    store_to(&mut nodes[NEW], &mut disk);
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut again = restarted(&disk, &mut memory, &nodes[NEW]);
    start_on(&mut again, &mut disk).unwrap();
    let opened = again.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
    assert_eq!(opened, Err(Status::ShortCodeWindowClosed));
    issue_short(&mut again, &mut disk);
    assert_eq!(counts_on(&mut disk), ShortCodeFailures::default());
    open_window(&mut again);
}

#[test]
fn the_host_closes_a_code_after_its_failed_checks() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        let code_id = type_code(&mut nodes[HOST], &other_code(&digits));
        // The host raises its counts of SESPAKE before the check, so that it counts what stays unfinished.
        let limit = if counts_in_a_row(suite) { MAX_SHORT_CODE_FAILURES_IN_A_ROW } else { MAX_SHORT_CODE_FAILURES };
        for failures in 1..=limit {
            assert_eq!(closed_codes(&mut nodes[HOST]), []);
            open_window(&mut nodes[NEW]);
            nodes[NEW].event_kinds();
            let answer = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
            let taken = pass(&mut nodes, &answer);
            assert_eq!(taken, if counts_in_a_row(suite) { Ok(()) } else { Err(Rule::ShortCode) }, "{failures}");
            // The tag of the host shows the new device that the code is wrong: it is not needed here.
            collect(&mut nodes);
        }
        if counts_in_a_row(suite) {
            // The last attempt did not end yet: the code takes no other.
            assert_eq!(closed_codes(&mut nodes[HOST]), []);
            open_window(&mut nodes[NEW]);
            nodes[NEW].event_kinds();
            let answer = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
            assert_eq!(closed_codes(&mut nodes[HOST]), []);
            assert_eq!(pass(&mut nodes, &answer), Err(Rule::BootstrappingCode));
            // It sends no tag that the device could test another guess with.
            assert!(collect(&mut nodes).is_empty());
        }
        assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::FailedChecks)]);
        // A person may type the code again.
        type_code(&mut nodes[HOST], &digits);
    }
}

#[test]
fn a_wrong_confirmation_of_the_device_is_counted_at_the_host() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk, _, code_id) = typed_pair(suite, &mut memories);
    for failures in 1..=MAX_SHORT_CODE_FAILURES_IN_A_ROW {
        assert_eq!(closed_codes(&mut nodes[HOST]), [], "{failures}");
        nodes[NEW].event_kinds();
        let confirmation = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
        // A signature that fails is a failed check of the tag (format 8.6).
        assert_eq!(pass(&mut nodes, &changed_at_end(&confirmation)), Err(Rule::Signature));
        assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
        assert_eq!(pass(&mut nodes, &confirmation), Err(Rule::BootstrappingCode));
        open_window(&mut nodes[NEW]);
    }
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::FailedChecks)]);
}

#[test]
fn a_success_lowers_the_counts_of_the_host() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
    let first = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
    assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 1)]);
    assert_eq!(pass(&mut nodes, &changed_at_end(&first)), Err(Rule::Signature));
    assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 1)]);
    open_window(&mut nodes[NEW]);
    let second = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
    assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 2)]);
    assert_eq!(pass(&mut nodes, &second), Ok(()));
    assert_eq!(counts_of(&nodes[HOST]), [ShortCodeFailures { failures: 1, in_a_row: 0 }]);
}

/// The messages of an attempt that a new device waits for, or that it sent.
const STEPS: [MessageKind; 4] = [
    MessageKind::ShortCodeAnnouncement,
    MessageKind::ShortCodeHostAnnouncement,
    MessageKind::ShortCodeDeviceAnnouncement,
    MessageKind::ShortCodeConfirmation,
];

/// Passes the messages of an attempt until the one of `kind`, which is not delivered, and those beside it.
fn stop_at(
    suite: CipherSuite,
    memories: &mut [Memory],
    kind: MessageKind,
) -> (Vec<Node<'_>>, Disk, Vec<super::unit_pipes_support::Passed>) {
    let (mut nodes, _) = host_and_new_of(suite, memories);
    let mut disk = disk_of(&mut nodes[NEW]);
    let digits = issue_short(&mut nodes[NEW], &mut disk);
    type_code(&mut nodes[HOST], &digits);
    open_window(&mut nodes[NEW]);
    for _ in STEPS {
        let messages = messages_now(&mut nodes, &mut disk);
        if kinds_of(&messages)[0] == kind {
            return (nodes, disk, messages);
        }
        assert_eq!(pass(&mut nodes, &messages[0]), Ok(()));
    }
    panic!("no message {kind:?}");
}

/// The rule by which a new device discards a message of `kind` of an attempt whose window is closed.
fn rule_without_window(kind: MessageKind) -> Rule {
    if kind == MessageKind::Packet { Rule::PacketKey } else { Rule::ShortCode }
}

#[test]
fn a_window_closes_at_its_end_with_the_attempt_in_it() {
    for suite in short_code_suites() {
        for kind in STEPS {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk, waiting) = stop_at(suite, &mut memories, kind);
            assert!(nodes[HOST].core.poll_deadline().unwrap().is_some());
            wait_until(&mut nodes, window_end() - 1);
            assert_eq!(short_code_events(&mut nodes[NEW]), []);
            let deadline = nodes[NEW].core.poll_deadline().unwrap();
            assert!(deadline.is_some_and(|deadline| deadline <= window_end()), "{deadline:?}");
            wait_until(&mut nodes, window_end());
            let counted = matches!(kind, MessageKind::ShortCodeDeviceAnnouncement | MessageKind::ShortCodeConfirmation);
            let counts = all_in_a_row(suite, u32::from(counted));
            // The attempt in progress failed first.
            let failed = counted.then_some((counts, None));
            let closed = (counts, Some(WindowCloseReason::TimePassed));
            assert_eq!(short_code_events(&mut nodes[NEW]), failed.into_iter().chain([closed]).collect::<Vec<_>>());
            assert_eq!(nodes[NEW].core.poll_deadline(), Ok(None));
            // No further message of the attempt is taken, the bootstrap packet included.
            for message in waiting.iter().filter(|message| message.from == HOST) {
                let rule = rule_without_window(kind_of(&message.bytes));
                assert_eq!(pass_at(&mut nodes, message, window_end()), Err(rule));
            }
            assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
            store_to(&mut nodes[NEW], &mut disk);
            assert_eq!(counts_on(&mut disk), counts);
            // The end is reported once.
            wait_until(&mut nodes, window_end() + 1);
            assert_eq!(short_code_events(&mut nodes[NEW]), []);
        }
    }
}

#[test]
fn an_attempt_in_progress_fails_before_a_window_that_closes_early() {
    let closes: [&dyn Fn(&mut Node<'_>); 3] = [
        &|new| new.core.close_short_code_window(START).unwrap(),
        &|new| new.core.start_session(START).unwrap(),
        &|new| {
            issue_short(new, &mut Disk::default());
        },
    ];
    for suite in short_code_suites() {
        for close in closes {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk, waiting) = stop_at(suite, &mut memories, MessageKind::ShortCodeConfirmation);
            store_to(&mut nodes[NEW], &mut disk);
            assert_eq!(short_code_events(&mut nodes[NEW]), []);
            close(&mut nodes[NEW]);
            let reasons = [None, Some(WindowCloseReason::ClosedEarly)];
            assert_eq!(short_code_events(&mut nodes[NEW]), reasons.map(|reason| (all_in_a_row(suite, 1), reason)));
            for message in waiting.iter().filter(|message| message.from == HOST) {
                assert_eq!(pass(&mut nodes, message), Err(rule_without_window(kind_of(&message.bytes))));
            }
        }
    }
}

/// Passes the messages of an attempt until the device took the tag of the host, whose bootstrap packet does
/// not come.
fn verify_at_the_device(nodes: &mut [Node<'_>], disk: &mut Disk) {
    let confirmation = loop {
        let mut messages = messages_now(nodes, disk);
        let first = messages.remove(0);
        if kind_of(&first.bytes) == MessageKind::ShortCodeConfirmation {
            break first;
        }
        assert_eq!(pass(nodes, &first), Ok(()));
    };
    assert_eq!(pass(nodes, &confirmation), Ok(()));
}

#[test]
fn an_attempt_whose_bootstrap_packet_does_not_come_fails_with_its_window() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        verify_at_the_device(&mut nodes, &mut disk);
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        wait_until(&mut nodes, window_end());
        // The tag verified, which lowered the counts again.
        let reasons = [None, Some(WindowCloseReason::TimePassed)];
        assert_eq!(short_code_events(&mut nodes[NEW]), reasons.map(|reason| (ShortCodeFailures::default(), reason)));
    }
}

#[test]
fn counts_that_cannot_be_written_after_the_tag_of_the_host_verified_end_no_attempt() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        verify_at_the_device(&mut nodes, &mut disk);
        assert_ne!(store_failing(&mut nodes[NEW], &mut disk, RecordKind::ShortCodeFailures), 0);
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_some());
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        // Nonvolatile memory holds the attempt as a failed one until the record is asked for again.
        assert_eq!(counts_on(&mut disk), all_in_a_row(suite, 1));
        nodes[NEW].core.handle_timeout(START).unwrap();
        assert_eq!(store_to(&mut nodes[NEW], &mut disk), [RecordKind::ShortCodeFailures]);
        assert_eq!(counts_on(&mut disk), all_in_a_row(suite, 0));
        assert_eq!(nodes[NEW].core.short_code.failures, counts_on(&mut disk));
    }
}

#[test]
fn a_window_whose_time_has_passed_when_another_opens_did_not_close_early() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, _, _) = typed_pair(suite, &mut memories);
        nodes[NEW].core.open_short_code_window(window_end(), WINDOW_SECONDS, PROPOSED_NAME).unwrap();
        let closed = (ShortCodeFailures::default(), Some(WindowCloseReason::TimePassed));
        assert_eq!(short_code_events(&mut nodes[NEW]), [closed]);
    }
}

#[test]
fn a_message_that_comes_at_the_end_of_the_window_is_discarded() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, waiting) = stop_at(suite, &mut memories, MessageKind::ShortCodeConfirmation);
        assert_eq!(pass_at(&mut nodes, &waiting[0], window_end()), Err(Rule::ShortCode));
        let counts = all_in_a_row(suite, 1);
        let reasons = [None, Some(WindowCloseReason::TimePassed)];
        assert_eq!(short_code_events(&mut nodes[NEW]), reasons.map(|reason| (counts, reason)));
    }
}

#[test]
fn a_restart_of_the_new_device_closes_the_window_and_keeps_the_attempt_counted() {
    for suite in short_code_suites() {
        for kind in STEPS {
            let mut memory = Memory::new(&bootstrap_config(), 0);
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, disk, waiting) = stop_at(suite, &mut memories, kind);
            let again = restarted(&disk, &mut memory, &nodes[NEW]);
            nodes[NEW] = again;
            for message in waiting.iter().filter(|message| message.from == HOST) {
                // A core that began no session yet reads no message.
                let length = u64::try_from(message.bytes.len()).unwrap();
                let address = nodes[HOST].address;
                let taken = nodes[NEW].core.receive(START, &address, length, 0, &message.bytes);
                assert_eq!(taken, Err(Status::WrongState));
            }
            nodes[NEW].core.start_session(START).unwrap();
            let counted = matches!(kind, MessageKind::ShortCodeDeviceAnnouncement | MessageKind::ShortCodeConfirmation);
            let failures = u32::from(counted);
            assert_eq!(nodes[NEW].core.short_code.failures, all_in_a_row(suite, failures));
            assert_eq!(nodes[NEW].core.close_short_code_window(START), Err(Status::ShortCodeWindowClosed));
            // A new window with the same code bootstraps it.
            open_window(&mut nodes[NEW]);
            let (_, discarded) = settle_all(&mut nodes);
            assert_eq!(discarded, []);
            assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
        }
    }
}

#[test]
fn a_device_that_forgot_its_bootstrapping_begins_anew_at_a_host_without_its_acknowledgement() {
    for suite in short_code_suites() {
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, mut messages) = stop_at(suite, &mut memories, MessageKind::ShortCodeAnnouncement);
        while kinds_of(&messages).last() != Some(&MessageKind::Packet) {
            assert!(!messages.is_empty(), "no bootstrap packet comes");
            assert!(messages.iter().all(|message| pass(&mut nodes, message) == Ok(())));
            messages = messages_now(&mut nodes, &mut disk);
        }
        let before = disk.clone();
        assert!(messages.iter().all(|message| pass(&mut nodes, message) == Ok(())));
        // The acknowledgement is lost, and the session announcement of the device comes.
        let messages = messages_now(&mut nodes, &mut disk);
        assert_eq!(kinds_of(&messages), [MessageKind::Packet, MessageKind::AddressedSessionAnnouncement]);
        assert_eq!(pass(&mut nodes, &messages[1]), Ok(()));
        let device = nodes[NEW].device();
        assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_some());
        // Its storage lost what it wrote last, too.
        let again = restarted(&before, &mut memory, &nodes[NEW]);
        nodes[NEW] = again;
        start_on(&mut nodes[NEW], &mut disk).unwrap();
        open_window(&mut nodes[NEW]);
        let announcement = next_message(&mut nodes, &mut disk);
        assert_eq!(pass(&mut nodes, &announcement), Ok(()));
        // The session it had is over, and the host holds no peer that nobody asked to admit.
        assert_eq!(nodes[HOST].core.peer_slot(device.as_bytes()), None);
        let (_, discarded) = settle_all(&mut nodes);
        assert_eq!(discarded, []);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
        assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, device);
    }
}

#[test]
fn a_new_session_of_the_host_ends_the_attempt_and_keeps_the_code() {
    for suite in short_code_suites() {
        for kind in [MessageKind::ShortCodeHostAnnouncement, MessageKind::ShortCodeDeviceAnnouncement] {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk, waiting) = stop_at(suite, &mut memories, kind);
            nodes[HOST].core.start_session(START).unwrap();
            store_to(&mut nodes[HOST], &mut Disk::default());
            if kind == MessageKind::ShortCodeDeviceAnnouncement {
                assert_eq!(pass(&mut nodes, &waiting[0]), Err(Rule::BootstrappingCode));
            }
            collect(&mut nodes);
            open_window(&mut nodes[NEW]);
            store_to(&mut nodes[NEW], &mut disk);
            settle_all(&mut nodes);
            assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "{kind:?}");
        }
    }
}

#[test]
fn an_attempt_whose_count_is_not_written_ends_before_anything_is_sent() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let host_announcement = until(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement);
        assert_eq!(pass(&mut nodes, &host_announcement), Ok(()));
        assert_eq!(store_failing(&mut nodes[NEW], &mut disk, RecordKind::ShortCodeFailures), 1);
        assert!(collect(&mut nodes).is_empty());
        // Nonvolatile memory holds the counts before the attempt, and so does the device from then on.
        assert_eq!(short_code_events(&mut nodes[NEW]), [(all_in_a_row(suite, 0), None)]);
        assert_eq!(nodes[NEW].core.short_code.failures, counts_on(&mut disk));
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        // It announces itself again, and the next attempt, which is counted in nonvolatile memory, succeeds.
        let next = START + super::bootstrap_device::FIRST_REPEAT_INTERVAL;
        wait_until(&mut nodes, next);
        settle_all(&mut nodes);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    }
}

#[test]
fn what_the_application_begins_instead_closes_the_window_early() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, code_id) = typed_pair(suite, &mut memories);
        nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
        let early = [(ShortCodeFailures::default(), Some(WindowCloseReason::ClosedEarly))];
        assert_eq!(nodes[NEW].core.close_short_code_window(START), Ok(()));
        assert_eq!(short_code_events(&mut nodes[NEW]), early);
        assert!(nodes[NEW].core.session.is_none() && nodes[NEW].core.bootstrapping.is_none());
        assert!(messages_now(&mut nodes, &mut disk).is_empty());
        assert_eq!(nodes[NEW].core.close_short_code_window(START), Err(Status::ShortCodeWindowClosed));
        assert_eq!(short_code_events(&mut nodes[NEW]), []);

        store_to(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        store_to(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        assert_eq!(short_code_events(&mut nodes[NEW]), early);
        store_to(&mut nodes[NEW], &mut disk);
        nodes[NEW].core.start_session(START).unwrap();
        assert_eq!(short_code_events(&mut nodes[NEW]), early);

        store_to(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        let (code, _) = issue(&mut nodes[HOST], None);
        store_to(&mut nodes[NEW], &mut disk);
        start(&mut nodes[NEW], &code);
        assert_eq!(short_code_events(&mut nodes[NEW]), early);

        store_to(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        issue_short(&mut nodes[NEW], &mut disk);
        assert_eq!(short_code_events(&mut nodes[NEW]), early);
        assert!(nodes[NEW].core.session.is_none());
    }
}

#[test]
fn a_registration_that_is_not_written_opens_no_window() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let open = |node: &mut Node<'_>| node.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
        assert_eq!(open(&mut nodes[NEW]), Err(Status::ShortCodeWindowClosed));
        let mut digits = [0; crate::device::short_code_records::MAX_SHORT_CODE_DIGITS];
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        assert_eq!(open(&mut nodes[NEW]), Err(Status::WrongState));
        assert_eq!(store_failing(&mut nodes[NEW], &mut disk, RecordKind::ShortCodeRegistration), 1);
        assert!(disk.records.is_empty());
        // The code is shown already: its registration stays, and is asked for again as time passes.
        assert_eq!(open(&mut nodes[NEW]), Err(Status::WrongState));
        nodes[NEW].core.handle_timeout(START).unwrap();
        let kinds = store_to(&mut nodes[NEW], &mut disk);
        assert_eq!(kinds, [RecordKind::ShortCodeRegistration, RecordKind::ShortCodeFailures]);
        assert_eq!(open(&mut nodes[NEW]), Ok(()));

        store_to(&mut nodes[NEW], &mut disk);
        // The confirmation of a registration that another took the place of says nothing of that one.
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        let first = record_of(&mut nodes[NEW], RecordKind::ShortCodeRegistration);
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        nodes[NEW].core.confirm_store(first.store_id, Status::Ok.value(), 0).unwrap();
        assert_eq!(open(&mut nodes[NEW]), Err(Status::WrongState));
        let kinds = store_to(&mut nodes[NEW], &mut disk);
        assert_eq!(kinds, [RecordKind::ShortCodeRegistration, RecordKind::ShortCodeFailures]);
        assert_ne!(*disk.bytes_mut(RecordKind::ShortCodeRegistration), first.bytes);
        assert_eq!(open(&mut nodes[NEW]), Ok(()));
    }
}

#[test]
fn a_window_stays_open_while_the_group_shown_cannot_be_written() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let packet = loop {
            let messages = messages_now(&mut nodes, &mut disk);
            let last = messages.len() - 1;
            for message in &messages[..last] {
                assert_eq!(pass(&mut nodes, message), Ok(()));
            }
            if kind_of(&messages[last].bytes) == MessageKind::Packet {
                break messages[last].clone();
            }
            assert_eq!(pass(&mut nodes, &messages[last]), Ok(()));
        };
        store_to(&mut nodes[NEW], &mut disk);
        assert_eq!(pass(&mut nodes, &packet), Ok(()));
        // The bootstrapping succeeded with the packet: no window is open.
        assert_eq!(nodes[NEW].core.close_short_code_window(START), Err(Status::ShortCodeWindowClosed));
        wait_until(&mut nodes, window_end());
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        // What it shows cannot be written: the window closes, since its time passed.
        assert_eq!(store_failing(&mut nodes[NEW], &mut disk, RecordKind::ShownGroupState), 1);
        wait_until(&mut nodes, window_end() + 1);
        let reasons = [None, Some(WindowCloseReason::TimePassed)];
        assert_eq!(short_code_events(&mut nodes[NEW]), reasons.map(|reason| (ShortCodeFailures::default(), reason)));
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
    }
}
