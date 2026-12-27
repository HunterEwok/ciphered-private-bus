// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a core holds of a short bootstrapping code, and until when: the end of a window, a device that is
//! bootstrapped, a full table, and the wipe (format 8.6; `api.md` 7.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::Core;
use super::bootstrap_exchange::OWN_EXCHANGE;
use super::names::{RecordKind, Rule};
use super::short_code_device::WindowCloseReason;
use super::short_code_exchange::SecretValue;
use super::short_code_records::{ShortCodeFailures, counts_in_a_row};
use super::store::{StoreContent, StoreQueue};
use super::unit_bootstrap_support::*;
use super::unit_group_support::Bytes;
use super::unit_pipes_support::{Node, device_core_of, fill_events, memories};
use super::unit_session_support::START;
use super::unit_short_code_support::*;
use super::unit_support::{Memory, Polled, built_suites, entropy, load, poll_record, store_next};
use crate::codec::{AnyMessage, CipherSuite, MIN_PBKDF_ITERATIONS, MessageKind, ShortCodeContext};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// A byte that repeated is no key of the suites whose keys are checked.
const NO_KEY_BYTE: u8 = 0xFF;

#[test]
fn a_window_whose_time_has_passed_is_not_closed_by_the_application() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, _, _) = typed_pair(suite, &mut memories);
        let end = seconds_after_start(WINDOW_SECONDS);
        assert_eq!(nodes[NEW].core.close_short_code_window(end), Err(Status::ShortCodeWindowClosed));
        let closed = (all_in_a_row(suite, 0), Some(WindowCloseReason::TimePassed));
        assert_eq!(short_code_events(&mut nodes[NEW]), [closed]);
    }
}

#[test]
fn a_device_bootstrapped_by_another_code_forgets_its_short_code_and_reports_no_window() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        issue_short(&mut nodes[NEW], &mut Disk::default());
        assert!(nodes[NEW].core.areas.own_short_code.iter().any(|byte| *byte != 0));
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        settle_all(&mut nodes);
        assert!(nodes[NEW].core.is_bootstrapped());
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        assert!(nodes[NEW].core.areas.own_short_code.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn a_short_code_is_issued_only_with_a_place_for_its_record() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let digits = issue_short(&mut nodes[NEW], &mut Disk::default());
        let new = &mut nodes[NEW].core;
        let before = new.areas.own_short_code.to_vec();
        while StoreQueue::has_room(new.store_table, 1) {
            new.queue_record(StoreContent::DeviceKey).unwrap();
        }
        let mut out = vec![0; digits.len()];
        assert_eq!(new.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out), Err(Status::Capacity));
        assert!(out.iter().all(|byte| *byte == 0));
        assert_eq!(new.areas.own_short_code.to_vec(), before, "the code before stands");
    }
}

#[test]
fn a_record_of_a_short_code_is_not_lent_before_the_one_before_it_is_confirmed() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let new = &mut nodes[NEW];
        issue_short(new, &mut Disk::default());
        let mut digits = [0; super::short_code_records::MAX_SHORT_CODE_DIGITS];
        let mut issue = |new: &mut Node<'_>| new.core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        let confirm = |new: &mut Node<'_>, record: &Polled| {
            new.core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
        };

        // The registration of a second code waits for the confirmation of the first: written in the other
        // order, the two would leave in nonvolatile memory a code the device no longer takes.
        issue(new);
        let first = record_of(new, RecordKind::ShortCodeRegistration);
        issue(new);
        assert!(poll_record(&mut new.core).is_none(), "the first registration is not confirmed");
        confirm(new, &first);
        let second = record_of(new, RecordKind::ShortCodeRegistration);
        assert_ne!(first.bytes, second.bytes);
        confirm(new, &second);

        // And so do the counts of the next code, which a confirmed registration sets back.
        let counts = record_of(new, RecordKind::ShortCodeFailures);
        issue(new);
        let third = record_of(new, RecordKind::ShortCodeRegistration);
        confirm(new, &third);
        assert!(poll_record(&mut new.core).is_none(), "the first counts are not confirmed");
        confirm(new, &counts);
        let next_counts = record_of(new, RecordKind::ShortCodeFailures);
        confirm(new, &next_counts);
        assert!(poll_record(&mut new.core).is_none());
    }
}

#[test]
fn a_host_that_signs_a_session_key_that_is_none_is_not_answered() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let good = until(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement);
        // Some mechanisms take every session public key of the right length.
        let (crypto, lengths) = (suite_crypto(suite).unwrap(), suite.lengths());
        let no_key = vec![NO_KEY_BYTE; lengths.session_key];
        let randomness = vec![0; crypto.private_lengths().kem_encapsulation_randomness];
        let (mut shared, mut made) = (vec![0; lengths.shared_secret], vec![0; lengths.encapsulation]);
        if crypto.kem_encap(&no_key, &randomness, &mut shared, &mut made).is_ok() {
            continue;
        }
        let session_key: FieldOf = |message| match message {
            AnyMessage::ShortCodeHostAnnouncement(read) => read.session_key,
            _ => panic!(),
        };
        let other = with_field(suite, &good, session_key, |bytes| bytes.fill(NO_KEY_BYTE));
        let other = signed_again(&nodes[HOST], suite, Some(&group), &other);
        assert_eq!(pass(&mut nodes, &other), Err(Rule::Malformed));
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        assert!(nodes[NEW].core.group_records.next_group.is_none());
        assert!(nodes[NEW].core.areas.next_group.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn a_device_made_with_the_registration_of_a_printed_code_makes_its_key_and_opens_a_window() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        issue_short(&mut nodes[NEW], &mut disk);
        let registration = disk.bytes_mut(RecordKind::ShortCodeRegistration).clone();

        // The maker gives the device that record and no device key: it is a new device, which takes the
        // record as it makes its key, and none comes after that.
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut core = memory.core(bootstrap_config());
        let number = u32::from(suite.value());
        let give =
            |core: &mut Core<'_>| load(core, RecordKind::ShortCodeRegistration, &registration, registration.len());
        give(&mut core).unwrap();
        core.add_entropy(&entropy(NO_KEY_BYTE)).unwrap();
        assert_eq!(core.generate_device_key(number), Err(Status::SeedNotStored));
        assert_eq!(give(&mut core), Err(Status::WrongState));
        store_next(&mut core);
        core.generate_device_key(number).unwrap();
        store_next(&mut core);
        core.start_session(START).unwrap();
        store_next(&mut core);
        assert_eq!(core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Ok(()));
    }
}

#[test]
fn a_wiped_core_holds_nothing_of_a_short_code() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
        for node in &mut nodes {
            let core = &mut node.core;
            assert!(core.exchange_slots().any(|slot| core.exchange(slot).is_some()));
            core.wipe().unwrap();
            assert!(core.areas.own_short_code.iter().all(|byte| *byte == 0));
            assert!(core.exchange_slots().all(|slot| core.exchange(slot).is_none()));
            assert_eq!(core.short_code_length(), None);
        }
    }
}

#[test]
fn a_window_waits_until_the_end_of_the_one_before_is_reported() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        issue_short(&mut nodes[NEW], &mut Disk::default());
        open_window(&mut nodes[NEW]);
        store_all(&mut nodes[NEW]);
        let new = &mut nodes[NEW].core;
        fill_events(new);
        new.close_short_code_window(START).unwrap();
        assert_eq!(new.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Err(Status::Capacity));
        let closed = (ShortCodeFailures::default(), Some(WindowCloseReason::ClosedEarly));
        assert_eq!(short_code_events(&mut nodes[NEW]), [closed]);
        store_all(&mut nodes[NEW]);
        open_window(&mut nodes[NEW]);
    }
}

#[test]
fn a_window_is_not_opened_over_one_whose_end_has_no_room_to_be_reported() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        issue_short(&mut nodes[NEW], &mut Disk::default());
        open_window(&mut nodes[NEW]);
        store_all(&mut nodes[NEW]);
        let new = &mut nodes[NEW].core;
        fill_events(new);
        // The new window would close the open one, and its own end would take the place of that report.
        assert_eq!(new.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Err(Status::Capacity));
        assert_eq!(new.close_short_code_window(START), Ok(()), "the window stays open");
        let closed = (ShortCodeFailures::default(), Some(WindowCloseReason::ClosedEarly));
        assert_eq!(short_code_events(&mut nodes[NEW]), [closed]);

        // With room for the report, a window opens over the open one, and both ends are reported.
        store_all(&mut nodes[NEW]);
        open_window(&mut nodes[NEW]);
        store_all(&mut nodes[NEW]);
        open_window(&mut nodes[NEW]);
        assert_eq!(nodes[NEW].core.close_short_code_window(START), Ok(()));
        assert_eq!(short_code_events(&mut nodes[NEW]), [closed, closed]);
    }
}

#[test]
fn a_device_tells_the_number_of_digits_of_its_short_codes() {
    let digits = built_suites().into_iter().map(|suite| {
        let mut memories = memories(&bootstrap_config(), 1);
        let nodes = [device_core_of(suite, &mut memories[0], bootstrap_config(), 0)];
        assert_eq!(nodes[0].core.short_code_length(), suite.lengths().short_code_digits, "{suite:?}");
        nodes[0].core.short_code_length()
    });
    assert!(digits.collect::<Vec<_>>().iter().any(Option::is_some));
    let mut memory = Memory::new(&bootstrap_config(), 0);
    assert_eq!(memory.core(bootstrap_config()).short_code_length(), None, "without a device key");
}

#[test]
fn a_reason_for_the_end_of_a_window_has_the_value_of_its_place_in_the_header() {
    for (place, reason) in WindowCloseReason::ALL.into_iter().enumerate() {
        assert_eq!(usize::try_from(reason.value()), Ok(place), "{reason:?}");
    }
}

#[test]
fn a_secret_of_an_exchange_is_erased_and_not_shown() {
    let mut secret = SecretValue::<SECRET_LENGTH>::new();
    secret.of_length(SECRET_LENGTH).unwrap().fill(NO_KEY_BYTE);
    assert_eq!(secret.as_bytes(), [NO_KEY_BYTE; SECRET_LENGTH]);
    assert_eq!(format!("{secret:?}"), "SecretValue");
    secret.erase();
    assert!(secret.as_bytes().is_empty());
    assert_eq!(secret.of_length(SECRET_LENGTH).unwrap(), [0; SECRET_LENGTH]);
}

/// The length of a secret of the tests.
const SECRET_LENGTH: usize = 4;

#[test]
fn failed_attempts_in_a_row_are_counted_with_sespake_alone() {
    for suite in built_suites() {
        assert_eq!(counts_in_a_row(suite), suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256, "{suite:?}");
    }
}

#[test]
fn the_context_of_a_short_code_names_the_suite_and_the_group_of_the_host() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        let mut expected = Bytes::default();
        ShortCodeContext { cipher_suite: suite, group: group.group() }.write(&mut expected).unwrap();
        let host = &mut nodes[HOST].core;
        let length = host.write_short_code_context().unwrap();
        assert_eq!(host.areas.signature_content[..length], expected.0);
    }
}
