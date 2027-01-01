// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! When the records of a short bootstrapping code go from nonvolatile memory: once the device is
//! bootstrapped with whichever code, and once a code of SESPAKE is spent (format 8.6; C.3, `bootstrap`,
//! `startup`, `short_code_window_end`).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::names::{RecordKind, Role, StoreOperation};
use super::short_code_device::WindowCloseReason;
use super::short_code_records::{MAX_SHORT_CODE_DIGITS, ShortCodeFailures};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::START;
use super::unit_short_code_ends::{counts_on, disk_of, end_exchanges, fail_at_the_device};
use super::unit_short_code_support::*;
use super::unit_support::{Memory, Polled, poll_record};
use crate::codec::{CipherSuite, MAX_SHORT_CODE_FAILURES, MIN_PBKDF_ITERATIONS};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The two records of a short code, in the order in which they are deleted.
const CODE_RECORDS: [RecordKind; 2] = [RecordKind::ShortCodeRegistration, RecordKind::ShortCodeFailures];
/// The counts of a spent code whose last attempt was the first one of a window.
const SPENT: ShortCodeFailures = ShortCodeFailures { failures: MAX_SHORT_CODE_FAILURES, in_a_row: 1 };
/// More rounds of messages than any test needs.
const MOST_ROUNDS: usize = 64;

/// Whether `polled` asks for the deletion of a record of a short code.
fn deletes_code_record(polled: &Polled) -> bool {
    polled.operation == StoreOperation::Delete && CODE_RECORDS.contains(&polled.kind)
}

/// Which of the records of a short code are on `disk`.
fn code_records_on(disk: &Disk) -> Vec<RecordKind> {
    CODE_RECORDS.into_iter().filter(|kind| disk.holds(*kind)).collect()
}

/// Whether the memory of the registration is zero in `node`, which holds none.
fn holds_no_registration(node: &Node<'_>) -> bool {
    node.core.areas.own_short_code.iter().all(|byte| *byte == 0)
}

/// Confirms every record of `node`, on `disk`, but its deletions of the records of a short code: those with
/// `status`; the kinds of these.
fn store_with_deletions(node: &mut Node<'_>, disk: &mut Disk, status: Status) -> Vec<RecordKind> {
    let mut deleted = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        let of_code = deletes_code_record(&polled);
        let confirmed = if of_code { status } else { Status::Ok };
        node.core.confirm_store(polled.store_id, confirmed.value(), 0).unwrap();
        if of_code {
            deleted.push(polled.kind);
        }
        if confirmed == Status::Ok {
            disk.apply(polled);
        }
    }
    deleted
}

/// A host and a new device that holds the records of a short code, and has begun to be bootstrapped with it
/// or with a code of the host; the disk of the new device.
fn begun(suite: CipherSuite, memories: &mut [Memory], by_short_code: bool) -> (Vec<Node<'_>>, Disk) {
    let (mut nodes, _) = host_and_new_of(suite, memories);
    let mut disk = disk_of(&mut nodes[NEW]);
    let digits = issue_short(&mut nodes[NEW], &mut disk);
    assert_eq!(code_records_on(&disk), CODE_RECORDS);
    if by_short_code {
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
    } else {
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
    }
    (nodes, disk)
}

/// Passes the messages of a pair and writes the records of the new device until its next one, not confirmed
/// yet, is a deletion of a record of a short code: that one.
fn until_deletion(nodes: &mut [Node<'_>], disk: &mut Disk) -> Polled {
    for _ in 0..MOST_ROUNDS {
        store_to(&mut nodes[HOST], &mut Disk::default());
        while let Some(polled) = poll_record(&mut nodes[NEW].core) {
            if deletes_code_record(&polled) {
                return polled;
            }
            nodes[NEW].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(polled);
        }
        let messages = collect(nodes);
        deliver_all(nodes, &messages);
    }
    panic!("no record of the short code is deleted");
}

#[test]
fn a_device_bootstrapped_by_any_code_deletes_the_records_of_its_short_code() {
    for suite in short_code_suites() {
        for by_short_code in [true, false] {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk) = begun(suite, &mut memories, by_short_code);
            let first = until_deletion(&mut nodes, &mut disk);
            // What makes it bootstrapped is written before, and nothing of the registration is in memory.
            assert_eq!(first.kind, RecordKind::ShortCodeRegistration);
            assert!(disk.holds(RecordKind::ShownGroupState) && nodes[NEW].core.is_bootstrapped());
            assert!(holds_no_registration(&nodes[NEW]));
            assert_eq!(code_records_on(&disk), CODE_RECORDS);
            nodes[NEW].core.confirm_store(first.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(first);
            assert_eq!(store_to(&mut nodes[NEW], &mut disk), [RecordKind::ShortCodeFailures]);
            assert_eq!(code_records_on(&disk), []);
            settle_all(&mut nodes);
            assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
            // They are deleted once: neither a new session nor a start asks again.
            nodes[NEW].core.start_session(START).unwrap();
            assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
            let mut memory = Memory::new(&bootstrap_config(), 0);
            let mut again = disk.restart(&mut memory, &nodes[NEW]);
            again.core.start_session(START).unwrap();
            assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
        }
    }
}

#[test]
fn records_of_a_short_code_left_by_a_loss_of_power_or_a_failed_deletion_go_after_the_next_start() {
    for suite in short_code_suites() {
        for by_short_code in [true, false] {
            for fails in [true, false] {
                let mut memories = memories(&bootstrap_config(), PAIR);
                let (mut nodes, mut disk) = begun(suite, &mut memories, by_short_code);
                let first = until_deletion(&mut nodes, &mut disk);
                if fails {
                    // The device is bootstrapped all the same, and asks again as time passes.
                    nodes[NEW].core.confirm_store(first.store_id, Status::StorageFailed.value(), 0).unwrap();
                    let failed = store_with_deletions(&mut nodes[NEW], &mut disk, Status::StorageFailed);
                    assert_eq!(failed, [RecordKind::ShortCodeFailures]);
                    assert!(nodes[NEW].core.is_bootstrapped() && holds_no_registration(&nodes[NEW]));
                    nodes[NEW].core.handle_timeout(START).unwrap();
                    let failed = store_with_deletions(&mut nodes[NEW], &mut disk, Status::StorageFailed);
                    assert_eq!(failed, CODE_RECORDS);
                }
                assert_eq!(code_records_on(&disk), CODE_RECORDS);
                let mut memory = Memory::new(&bootstrap_config(), 0);
                let mut again = disk.restart(&mut memory, &nodes[NEW]);
                again.core.start_session(START).unwrap();
                assert!(again.core.is_bootstrapped());
                // It uses neither of them.
                let opened = again.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
                assert_eq!(opened, Err(Status::WrongState));
                assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), CODE_RECORDS);
                assert!(holds_no_registration(&again));
                assert_eq!(code_records_on(&disk), []);
            }
        }
    }
}

/// A pair with SESPAKE whose new device is one failed attempt away from spending its code, with a window open;
/// the disk of the new device.
fn nearly_spent(suite: CipherSuite, memories: &mut [Memory]) -> (Vec<Node<'_>>, Disk) {
    let (mut nodes, disk) = begun(suite, memories, true);
    nodes[NEW].core.short_code.failures = ShortCodeFailures { failures: MAX_SHORT_CODE_FAILURES - 1, in_a_row: 0 };
    (nodes, disk)
}

#[test]
fn a_spent_code_of_sespake_leaves_its_counts_and_no_registration() {
    let Some(suite) = sespake() else { return };
    for deleted in [true, false] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
        fail_at_the_device(&mut nodes, &mut disk, START);
        // The count that spends the code is written before the attempt; the registration goes after it failed.
        assert_eq!(counts_on(&mut disk), SPENT);
        assert_eq!(code_records_on(&disk), CODE_RECORDS);
        let spent = [(SPENT, None), (SPENT, Some(WindowCloseReason::Spent))];
        assert_eq!(short_code_events(&mut nodes[NEW]), spent);
        let status = if deleted { Status::Ok } else { Status::StorageFailed };
        let asked = store_with_deletions(&mut nodes[NEW], &mut disk, status);
        assert_eq!(asked, [RecordKind::ShortCodeRegistration]);
        assert!(holds_no_registration(&nodes[NEW]));
        assert_eq!(disk.holds(RecordKind::ShortCodeRegistration), !deleted);
        let open = |node: &mut Node<'_>| node.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
        assert_eq!(open(&mut nodes[NEW]), Err(Status::ShortCodeWindowClosed));

        // After a start it asks for the deletion again, if it is owed, and the code stays spent.
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut again = disk.restart(&mut memory, &nodes[NEW]);
        again.core.start_session(START).unwrap();
        assert_eq!(open(&mut again), Err(Status::ShortCodeWindowClosed));
        let owed: &[RecordKind] = if deleted { &[] } else { &[RecordKind::ShortCodeRegistration] };
        assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), owed);
        assert!(holds_no_registration(&again));
        assert_eq!(code_records_on(&disk), [RecordKind::ShortCodeFailures]);
        assert_eq!(counts_on(&mut disk), SPENT);

        // A new code has its own counts, and its registration stays.
        issue_short(&mut again, &mut disk);
        assert_eq!(counts_on(&mut disk), ShortCodeFailures::default());
        assert_eq!(open(&mut again), Ok(()));
        assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
        assert_eq!(code_records_on(&disk), CODE_RECORDS);
    }
}

/// Begins an attempt of a pair whose window is open: the record of the counts of the new device with the
/// attempt, not confirmed.
fn count_of_an_attempt(nodes: &mut [Node<'_>], disk: &mut Disk) -> Polled {
    let host_announcement = until(nodes, disk, crate::codec::MessageKind::ShortCodeHostAnnouncement);
    assert_eq!(pass(nodes, &host_announcement), Ok(()));
    record_of(&mut nodes[NEW], RecordKind::ShortCodeFailures)
}

#[test]
fn a_code_of_sespake_is_not_spent_by_an_attempt_whose_count_is_not_written() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
    let before = nodes[NEW].core.short_code.failures;
    let counted = count_of_an_attempt(&mut nodes, &mut disk);
    assert_eq!(super::short_code_records::decode_short_code_failures(&counted.bytes), Ok(SPENT));
    nodes[NEW].core.confirm_store(counted.store_id, Status::StorageFailed.value(), 0).unwrap();
    // The count that would spend the code is not in nonvolatile memory: the code is not reported as spent,
    // its window stays open and its registration stays.
    assert_eq!(short_code_events(&mut nodes[NEW]), [(before, None)]);
    assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
    assert!(!holds_no_registration(&nodes[NEW]));
    assert_eq!(nodes[NEW].core.close_short_code_window(START), Ok(()));
    assert_eq!(short_code_events(&mut nodes[NEW]), [(before, Some(WindowCloseReason::ClosedEarly))]);
    open_window(&mut nodes[NEW]);
}

#[test]
fn a_code_issued_while_the_registration_of_a_spent_one_is_deleted_stays() {
    let Some(suite) = sespake() else { return };
    for (deleted, waits) in [(true, true), (false, true), (true, false)] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
        fail_at_the_device(&mut nodes, &mut disk, START);
        short_code_events(&mut nodes[NEW]);
        // The deletion is asked for, or only owed, when the application issues the next code.
        let deletion = waits.then(|| record_of(&mut nodes[NEW], RecordKind::ShortCodeRegistration));
        let mut digits = [0; MAX_SHORT_CODE_DIGITS];
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        if let Some(deletion) = deletion {
            assert_eq!(deletion.operation, StoreOperation::Delete);
            let status = if deleted { Status::Ok } else { Status::StorageFailed };
            nodes[NEW].core.confirm_store(deletion.store_id, status.value(), 0).unwrap();
            if deleted {
                disk.apply(deletion);
            }
        }
        store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok);
        if !deleted {
            // The new registration waits until that of the spent code, whose counts still stand, is deleted.
            assert_eq!(counts_on(&mut disk), SPENT);
            nodes[NEW].core.handle_timeout(START).unwrap();
            store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok);
        }
        assert_eq!(code_records_on(&disk), CODE_RECORDS);
        assert_eq!(counts_on(&mut disk), ShortCodeFailures::default());
        open_window(&mut nodes[NEW]);
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut again = disk.restart(&mut memory, &nodes[NEW]);
        start_on(&mut again, &mut disk).unwrap();
        open_window(&mut again);
        assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
    }
}

#[test]
fn a_code_issued_after_a_record_of_the_code_before_failed_asks_for_it_again() {
    let Some(suite) = sespake() else { return };
    // The deletion of the registration fails, or one of the records after it, which only a new code asks for.
    for written in 0..RECORDS_OF_NEXT_CODE {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
        fail_at_the_device(&mut nodes, &mut disk, START);
        short_code_events(&mut nodes[NEW]);
        let mut digits = [0; MAX_SHORT_CODE_DIGITS];
        for _ in 0..written {
            if disk.holds(RecordKind::ShortCodeRegistration) {
                store_one(&mut nodes[NEW], &mut disk);
                nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
            } else {
                store_one(&mut nodes[NEW], &mut disk);
            }
        }
        let refused = poll_record(&mut nodes[NEW].core).unwrap();
        nodes[NEW].core.confirm_store(refused.store_id, Status::StorageFailed.value(), 0).unwrap();
        assert!(poll_record(&mut nodes[NEW].core).is_none(), "nothing goes on before it is written");
        // No time passes for the core before the person sees the next code and opens its window.
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok);
        assert_eq!(code_records_on(&disk), CODE_RECORDS);
        assert_eq!(counts_on(&mut disk), ShortCodeFailures::default());
        open_window(&mut nodes[NEW]);
    }
}

/// Writes the next record of `node` to `disk`.
fn store_one(node: &mut Node<'_>, disk: &mut Disk) {
    let polled = poll_record(&mut node.core).unwrap();
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    disk.apply(polled);
}

/// How a test treats the records of a device that issues a code after a spent one.
#[derive(Clone, Copy, Debug)]
enum Storing {
    /// The power is lost after as many of them.
    PowerLostAfter(usize),
    /// Each is refused as often before it is written.
    EachRefused(usize),
}

/// The records that take the place of those of a spent code: the deletion of its registration, its counts set
/// back, the new registration, and the counts of the new code.
const RECORDS_OF_NEXT_CODE: usize = 4;

#[test]
fn the_counts_of_a_spent_code_never_stand_beside_the_registration_of_the_next_one() {
    let Some(suite) = sespake() else { return };
    let losses = (0..RECORDS_OF_NEXT_CODE).map(Storing::PowerLostAfter);
    for storing in losses.chain([Storing::EachRefused(1), Storing::EachRefused(2)]) {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
        fail_at_the_device(&mut nodes, &mut disk, START);
        short_code_events(&mut nodes[NEW]);
        let spent = disk.bytes_mut(RecordKind::ShortCodeRegistration).clone();
        let mut digits = [0; MAX_SHORT_CODE_DIGITS];
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        let mut stored = 0_usize;
        while let Some(mut polled) = poll_record(&mut nodes[NEW].core) {
            if matches!(storing, Storing::PowerLostAfter(records) if records == stored) {
                break;
            }
            if let Storing::EachRefused(times) = storing {
                for _ in 0..times {
                    nodes[NEW].core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
                    assert!(poll_record(&mut nodes[NEW].core).is_none(), "nothing goes on before it is written");
                    nodes[NEW].core.handle_timeout(START).unwrap();
                    let again = poll_record(&mut nodes[NEW].core).unwrap();
                    assert_eq!(
                        (again.kind, again.operation, &again.bytes),
                        (polled.kind, polled.operation, &polled.bytes)
                    );
                    polled = again;
                }
            }
            nodes[NEW].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(polled);
            stored = stored.checked_add(1).unwrap();
            // Whichever code nonvolatile memory holds, it has the counts of that one.
            if disk.holds(RecordKind::ShortCodeRegistration) {
                let is_spent = *disk.bytes_mut(RecordKind::ShortCodeRegistration) == spent;
                assert_eq!(counts_on(&mut disk) == SPENT, is_spent, "{storing:?} {stored}");
            }
        }
        if matches!(storing, Storing::EachRefused(_)) {
            assert_eq!(stored, RECORDS_OF_NEXT_CODE);
            open_window(&mut nodes[NEW]);
            continue;
        }
        let registered = disk.holds(RecordKind::ShortCodeRegistration)
            && *disk.bytes_mut(RecordKind::ShortCodeRegistration) != spent;
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut again = disk.restart(&mut memory, &nodes[NEW]);
        start_on(&mut again, &mut disk).unwrap();
        if !registered {
            let opened = again.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
            assert_eq!(opened, Err(Status::ShortCodeWindowClosed), "{storing:?}");
            issue_short(&mut again, &mut disk);
        }
        open_window(&mut again);
        assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
        assert_eq!(counts_on(&mut disk), ShortCodeFailures::default(), "{storing:?}");
    }
}

#[test]
fn an_attempt_with_a_new_code_goes_back_to_no_counts_of_the_code_before() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
        fail_at_the_device(&mut nodes, &mut disk, START);
        end_exchanges(&mut nodes[HOST]);
        short_code_events(&mut nodes[NEW]);
        store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok);
        let mut digits = vec![0; suite.lengths().short_code_digits.unwrap()];
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        // The window opens while the counts that follow the registration are being written.
        let mut registered = false;
        let counts = loop {
            let polled = poll_record(&mut nodes[NEW].core).unwrap();
            if registered {
                break polled;
            }
            registered = polled.kind == RecordKind::ShortCodeRegistration;
            nodes[NEW].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            disk.apply(polled);
        };
        assert_eq!(counts.kind, RecordKind::ShortCodeFailures);
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let host_announcement = until(&mut nodes, &mut disk, crate::codec::MessageKind::ShortCodeHostAnnouncement);
        assert_eq!(pass(&mut nodes, &host_announcement), Ok(()));
        nodes[NEW].core.confirm_store(counts.store_id, Status::StorageFailed.value(), 0).unwrap();
        let attempt = record_of(&mut nodes[NEW], RecordKind::ShortCodeFailures);
        nodes[NEW].core.confirm_store(attempt.store_id, Status::StorageFailed.value(), 0).unwrap();
        assert_eq!(short_code_events(&mut nodes[NEW]), [(ShortCodeFailures::default(), None)]);
        assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
        assert!(disk.holds(RecordKind::ShortCodeRegistration));
    }
}

#[test]
fn a_power_loss_in_the_attempt_that_spends_a_code_leaves_it_spent() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
    let waiting = until(&mut nodes, &mut disk, crate::codec::MessageKind::ShortCodeDeviceAnnouncement);
    // The attempt in progress is counted and may succeed: the registration stays as long as it does.
    assert_eq!(counts_on(&mut disk), SPENT);
    assert_eq!(code_records_on(&disk), CODE_RECORDS);
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut again = disk.restart(&mut memory, &nodes[NEW]);
    again.core.start_session(START).unwrap();
    let opened = again.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME);
    assert_eq!(opened, Err(Status::ShortCodeWindowClosed));
    let deleted = store_with_deletions(&mut again, &mut disk, Status::Ok);
    assert_eq!(deleted, [RecordKind::ShortCodeRegistration]);
    // Without the loss of power the attempt goes on and bootstraps the device.
    assert_eq!(pass(&mut nodes, &waiting), Ok(()));
    settle_all(&mut nodes);
    assert!(nodes[NEW].core.is_bootstrapped());
}

#[test]
fn a_record_of_a_short_code_that_is_there_though_reported_failed_is_deleted_with_the_others() {
    for suite in short_code_suites() {
        for failing in CODE_RECORDS {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, _) = host_and_new_of(suite, &mut memories);
            let mut disk = disk_of(&mut nodes[NEW]);
            let mut digits = [0; MAX_SHORT_CODE_DIGITS];
            nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
            // The application reports each write of the record as failed, and has it all the same.
            let mut store = |node: &mut Node<'_>| {
                while let Some(polled) = poll_record(&mut node.core) {
                    let fails = polled.kind == failing && polled.operation == StoreOperation::Write;
                    let status = if fails { Status::StorageFailed } else { Status::Ok };
                    node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
                    disk.apply(polled);
                }
            };
            store(&mut nodes[NEW]);
            let (code, _) = issue(&mut nodes[HOST], None);
            start(&mut nodes[NEW], &code);
            for _ in 0..MOST_ROUNDS {
                store_to(&mut nodes[HOST], &mut Disk::default());
                store(&mut nodes[NEW]);
                let messages = collect(&mut nodes);
                deliver_all(&mut nodes, &messages);
            }
            assert!(nodes[NEW].core.is_bootstrapped());
            assert_eq!(code_records_on(&disk), [], "{failing:?}");
        }
    }
}

#[test]
fn a_window_closed_with_a_code_that_is_not_spent_leaves_its_records() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk) = begun(suite, &mut memories, true);
        fail_at_the_device(&mut nodes, &mut disk, START);
        end_exchanges(&mut nodes[HOST]);
        nodes[NEW].core.close_short_code_window(START).unwrap();
        assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
        short_code_events(&mut nodes[NEW]);
        open_window(&mut nodes[NEW]);
        wait_until(&mut nodes[NEW..], seconds_after_start(WINDOW_SECONDS));
        assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
        assert_eq!(code_records_on(&disk), CODE_RECORDS);
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut again = disk.restart(&mut memory, &nodes[NEW]);
        start_on(&mut again, &mut disk).unwrap();
        open_window(&mut again);
        assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
    }
}

#[test]
fn as_many_failed_attempts_as_may_be_spend_no_code_of_spake2() {
    let Some(suite) = short_code_suites().into_iter().find(|suite| Some(*suite) != sespake()) else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk) = nearly_spent(suite, &mut memories);
    fail_at_the_device(&mut nodes, &mut disk, START);
    let counts = all_in_a_row(suite, MAX_SHORT_CODE_FAILURES);
    let closed = [(counts, None), (counts, Some(WindowCloseReason::Spent))];
    assert_eq!(short_code_events(&mut nodes[NEW]), closed);
    assert_eq!(store_with_deletions(&mut nodes[NEW], &mut disk, Status::Ok), []);
    assert_eq!(code_records_on(&disk), CODE_RECORDS);
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut again = disk.restart(&mut memory, &nodes[NEW]);
    start_on(&mut again, &mut disk).unwrap();
    // A person opens a new window with the same code.
    open_window(&mut again);
    assert_eq!(store_with_deletions(&mut again, &mut disk, Status::Ok), []);
    open_window(&mut nodes[NEW]);
}
