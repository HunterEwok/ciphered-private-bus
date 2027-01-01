// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the functions of a short bootstrapping code refuse, and which of its messages either side discards
//! (format 8.6; `api.md` 7.3; C.3, rows `short_code_*`).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_exchange::OWN_EXCHANGE;
use super::copied::REFERENCE_FORM;
use super::names::{LogLevel, RecordKind, Role, Rule};
use super::short_code_records::{MAX_SHORT_CODE_DIGITS, ShortCodeFailures, counts_in_a_row};
use super::unit_bootstrap_support::*;
use super::unit_group_support::TestGroup;
use super::unit_pipes_support::{Node, Passed, collect, memories};
use super::unit_session_support::{SESSION_LOAD_PART, START, join_as_host};
use super::unit_short_code_support::*;
use super::unit_support::{Memory, Rounds, built_suites, load_at};
use crate::codec::{
    AnyMessage, CipherSuite, MAX_DISPLAY_NAME_LENGTH, MAX_PBKDF_ITERATIONS, MAX_SHORT_CODE_WINDOW_SECONDS,
    MIN_PBKDF_ITERATIONS, MessageKind,
};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// Codes of 8 and of 11 digits that no device may have (format 8.6), and one of each length that it may.
const FORBIDDEN_CODES: [&[u8]; 8] = [
    b"00000000",
    b"99999999",
    b"12345678",
    b"87654321",
    b"00000000000",
    b"99999999999",
    b"12345678901",
    b"10987654321",
];
/// Digits of codes that are allowed: a suite takes as many as it needs.
const ALLOWED_DIGITS: [&[u8; MAX_SHORT_CODE_DIGITS]; 3] = [b"40718293650", b"51829304761", b"62930415872"];
/// How a test changes a field, and the check that finds it.
type Change = (FieldOf, fn(&mut [u8]), Rule);
/// The position of the first copied key.
const FIRST_COPIED: u32 = 0;

/// The end of the time of a code typed in the tests, in milliseconds.
fn typed_end() -> u64 {
    seconds_after_start(TYPED_SECONDS)
}

fn digit_count(suite: CipherSuite) -> usize {
    suite.lengths().short_code_digits.unwrap()
}

#[test]
fn a_host_takes_only_digits_that_are_a_code_of_the_suite() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let count = digit_count(suite);
        let codes = ALLOWED_DIGITS.map(|digits| &digits[..count]);
        let mut no_digit = codes[0].to_vec();
        no_digit[0] = b' ';
        let longer = [codes[0], b"1"].concat();
        let mut refused = vec![&[][..], &codes[0][1..], &longer, &no_digit];
        refused.extend(FORBIDDEN_CODES.iter().filter(|code| code.len() == count));
        let host = &mut nodes[HOST].core;
        for typed in refused {
            assert_eq!(host.enter_short_code(START, TYPED_SECONDS, typed), Err(Status::InvalidArgument), "{typed:?}");
            assert_eq!(host.last_error().unwrap().rule, Rule::ShortCode);
        }
        assert_eq!(host.enter_short_code(START, 0, codes[0]), Err(Status::InvalidArgument));

        let first = host.enter_short_code(START, TYPED_SECONDS, codes[0]).unwrap();
        assert_eq!(host.enter_short_code(START, TYPED_SECONDS, codes[0]), Err(Status::InvalidArgument), "open");
        let second = host.enter_short_code(START, TYPED_SECONDS, codes[1]).unwrap();
        assert_ne!(first, second);
        assert_eq!(host.enter_short_code(START, TYPED_SECONDS, codes[2]), Err(Status::Capacity));
        host.revoke_bootstrapping_code(START, first).unwrap();
        assert_eq!(closed_codes(&mut nodes[HOST]), [(first, CodeCloseReason::Revoked)]);
        let third = type_code(&mut nodes[HOST], codes[2]);
        // The time of the others passes; their places are free at once, before the application is told of it.
        let host = &mut nodes[HOST].core;
        assert_eq!(host.enter_short_code(typed_end() - 1, TYPED_SECONDS, codes[1]), Err(Status::InvalidArgument));
        host.enter_short_code(typed_end(), TYPED_SECONDS, codes[1]).unwrap();
        host.enter_short_code(typed_end(), TYPED_SECONDS, codes[2]).unwrap();
        let passed = [(second, CodeCloseReason::TimePassed), (third, CodeCloseReason::TimePassed)];
        let mut closed = closed_codes(&mut nodes[HOST]);
        closed.sort_by_key(|(code_id, _)| *code_id);
        assert_eq!(closed, passed);
    }
}

#[test]
fn only_the_side_of_a_function_of_the_short_code_calls_it() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, digits, _) = typed_pair(suite, &mut memories);
        let mut out = [0; MAX_SHORT_CODE_DIGITS];
        let host = &mut nodes[HOST].core;
        assert_eq!(host.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out), Err(Status::WrongState));
        assert_eq!(host.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Err(Status::WrongState));
        assert_eq!(host.close_short_code_window(START), Err(Status::ShortCodeWindowClosed));
        assert_eq!(out, [0; MAX_SHORT_CODE_DIGITS]);
        let new = &mut nodes[NEW].core;
        assert_eq!(new.enter_short_code(START, TYPED_SECONDS, &digits), Err(Status::NotHost));
        let mut rounds = Rounds::default();
        while nodes[NEW].core.state().role != Role::NewDevice {
            rounds.begin();
            for message in messages_now(&mut nodes, &mut disk) {
                assert_eq!(pass(&mut nodes, &message), Ok(()));
            }
            store_to(&mut nodes[NEW], &mut disk);
        }
        let new = &mut nodes[NEW].core;
        assert_eq!(new.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out), Err(Status::WrongState));
        assert_eq!(new.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Err(Status::WrongState));
        assert_eq!(new.enter_short_code(START, TYPED_SECONDS, &digits), Err(Status::NotHost));
    }
}

#[test]
fn a_suite_without_short_codes_has_none_of_their_functions() {
    let without = built_suites().into_iter().filter(|suite| suite.lengths().short_code_digits.is_none());
    for suite in without {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let host = &mut nodes[HOST].core;
        let typed = &ALLOWED_DIGITS[0][..];
        assert_eq!(host.enter_short_code(START, TYPED_SECONDS, typed), Err(Status::NotInSuite));
        let new = &mut nodes[NEW].core;
        let mut out = [0; MAX_SHORT_CODE_DIGITS];
        assert_eq!(new.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out), Err(Status::NotInSuite));
        assert_eq!(new.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME), Err(Status::NotInSuite));
        assert_eq!(new.close_short_code_window(START), Err(Status::NotInSuite));
    }
}

#[test]
fn a_short_code_is_issued_with_iterations_of_the_suite_into_room_for_its_digits() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let count = digit_count(suite);
        let mut out = [0; MAX_SHORT_CODE_DIGITS + 1];
        let new = &mut nodes[NEW].core;
        let short = &mut out[..count - 1];
        assert_eq!(new.issue_short_code(MIN_PBKDF_ITERATIONS, short), Err(Status::BufferTooSmall));
        // SESPAKE fixes the number itself, and takes no other from the application.
        let refused = if counts_in_a_row(suite) { Ok(count) } else { Err(Status::InvalidArgument) };
        for iterations in [0, MIN_PBKDF_ITERATIONS - 1, MAX_PBKDF_ITERATIONS + 1] {
            assert_eq!(new.issue_short_code(iterations, &mut out), refused, "{iterations}");
        }
        assert_eq!(out[..count].iter().any(|digit| *digit != 0), counts_in_a_row(suite));
        assert_eq!(new.issue_short_code(MIN_PBKDF_ITERATIONS, &mut out), Ok(count));
        assert!(out[..count].iter().all(u8::is_ascii_digit));
        assert!(out[count..].iter().all(|byte| *byte == 0));
        // One registration is written, that of the last code.
        let mut disk = Disk::default();
        assert_eq!(
            store_to(&mut nodes[NEW], &mut disk),
            [RecordKind::ShortCodeRegistration, RecordKind::ShortCodeFailures]
        );
    }
}

#[test]
fn a_window_opens_for_a_time_and_a_name_within_the_limits() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        issue_short(&mut nodes[NEW], &mut Disk::default());
        let longest = vec![b'n'; MAX_DISPLAY_NAME_LENGTH];
        let too_long = [&longest[..], b"n"].concat();
        let new = &mut nodes[NEW].core;
        let refused = [
            (0, PROPOSED_NAME),
            (MAX_SHORT_CODE_WINDOW_SECONDS + 1, PROPOSED_NAME),
            (MAX_SHORT_CODE_WINDOW_SECONDS, &[]),
            (MAX_SHORT_CODE_WINDOW_SECONDS, &too_long),
        ];
        for (seconds, name) in refused {
            assert_eq!(new.open_short_code_window(START, seconds, name), Err(Status::InvalidArgument), "{seconds}");
            assert!(new.session.is_none(), "no session began");
        }
        new.open_short_code_window(START, MAX_SHORT_CODE_WINDOW_SECONDS, &longest).unwrap();
        assert!(new.session.is_some());
    }
}

/// Gives each of `changed` to the other side, which discards it with the check beside it and goes on.
fn assert_discards(nodes: &mut [Node<'_>], disk: &mut Disk, changed: &[(Passed, Rule)]) {
    let failures = |nodes: &[Node<'_>]| (counts_of(&nodes[HOST]), nodes[NEW].core.short_code.failures);
    let before = failures(nodes);
    for (position, (message, rule)) in changed.iter().enumerate() {
        assert_eq!(pass(nodes, message), Err(*rule), "{position}");
        assert_eq!(failures(nodes), before, "{position}");
        assert!(messages_now(nodes, disk).is_empty(), "{position}");
    }
}

#[test]
fn a_host_discards_an_announcement_whose_values_or_signature_are_not_right() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let good = next_message(&mut nodes, &mut disk);
        let salt: FieldOf = |message| match message {
            AnyMessage::ShortCodeAnnouncement(read) => read.pbkdf_salt,
            _ => panic!(),
        };
        let mut changed = vec![
            (changed_at_end(&good), Rule::Signature),
            (with_field(suite, &good, salt, change_last), Rule::Signature),
        ];
        // The iterations are the four bytes after the salt: neither is counted before PBKDF2 begins.
        let AnyMessage::ShortCodeAnnouncement(read) = AnyMessage::decode(&good.bytes, suite).unwrap() else { panic!() };
        let start = read.pbkdf_salt.as_ptr().addr() - good.bytes.as_ptr().addr() + read.pbkdf_salt.len();
        for iterations in [0, MIN_PBKDF_ITERATIONS - 1, MAX_PBKDF_ITERATIONS + 1] {
            let mut other = good.clone();
            other.bytes[start..start + size_of::<u32>()].copy_from_slice(&iterations.to_be_bytes());
            changed.push((signed_again(&nodes[NEW], suite, None, &other), Rule::Malformed));
        }
        if counts_in_a_row(suite) {
            let mut other = good.clone();
            other.bytes[start..start + size_of::<u32>()].copy_from_slice(&MIN_PBKDF_ITERATIONS.to_be_bytes());
            changed.push((signed_again(&nodes[NEW], suite, None, &other), Rule::Malformed));
            let zero = with_field(suite, &good, salt, |bytes| bytes.fill(0));
            changed.push((signed_again(&nodes[NEW], suite, None, &zero), Rule::Malformed));
        }
        assert_discards(&mut nodes, &mut disk, &changed);
        assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
        let other_signature = signed_again(&nodes[NEW], suite, None, &good);
        assert_eq!(pass(&mut nodes, &other_signature), Ok(()));
        // Once answered, the same bytes alone are answered again, whether another signature verifies or not.
        assert!(!messages_now(&mut nodes, &mut disk).is_empty());
        assert_ne!(good.bytes, other_signature.bytes);
        assert_discards(&mut nodes, &mut disk, &[(good, Rule::Once)]);
        assert_eq!(pass(&mut nodes, &other_signature), Ok(()));
        assert!(!messages_now(&mut nodes, &mut disk).is_empty());
    }
}

#[test]
fn a_new_device_discards_an_answer_whose_group_names_its_own_confirming_key_as_its_recovery_key() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        put_in_place(&mut nodes[HOST].core, &group.naming_confirming_key());
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let answer = until(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement);
        assert_discards(&mut nodes, &mut disk, &[(answer, Rule::RecoveryKey)]);
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
    }
}

#[test]
fn a_new_device_discards_an_answer_for_another_device_or_with_another_signature() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let good = until(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement);
        let fields: [FieldOf; 2] = [
            |message| match message {
                AnyMessage::ShortCodeHostAnnouncement(read) => read.addressee,
                _ => panic!(),
            },
            |message| match message {
                AnyMessage::ShortCodeHostAnnouncement(read) => read.addressee_session,
                _ => panic!(),
            },
        ];
        let mut changed = vec![(changed_at_end(&good), Rule::Signature)];
        for field in fields {
            let other = with_field(suite, &good, field, change_last);
            changed.push((signed_again(&nodes[HOST], suite, Some(&group), &other), Rule::Addressee));
        }
        assert_discards(&mut nodes, &mut disk, &changed);
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        let encapsulation: FieldOf = |message| match message {
            AnyMessage::ShortCodeHostAnnouncement(read) => read.encapsulation,
            _ => panic!(),
        };
        if refuses_encapsulations(&nodes[NEW], suite) {
            let other = with_field(suite, &good, encapsulation, no_point);
            let other = signed_again(&nodes[HOST], suite, Some(&group), &other);
            assert_discards(&mut nodes, &mut disk, &[(other, Rule::Decapsulation)]);
        }
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        assert!(nodes[NEW].core.group_records.next_group.is_none());

        // The confirmation of a host the device did not answer is for no exchange.
        assert_eq!(pass(&mut nodes, &good), Ok(()));
        assert_eq!(pass(&mut nodes, &good), Err(Rule::Once));
        let answer = next_message(&mut nodes, &mut disk);
        assert_eq!(pass(&mut nodes, &answer), Ok(()));
        let confirmation = messages_now(&mut nodes, &mut disk).remove(0);
        nodes[NEW].core.close_short_code_window(START).unwrap();
        assert_eq!(pass(&mut nodes, &confirmation), Err(Rule::ShortCode));
    }
}

#[test]
fn a_host_discards_an_answer_that_is_not_for_its_exchange() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        let code_id = type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let good = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
        let fields: [Change; 5] = [
            (
                |message| match message {
                    AnyMessage::ShortCodeDeviceAnnouncement(read) => read.device,
                    _ => panic!(),
                },
                change_last,
                Rule::BootstrappingCode,
            ),
            (
                |message| match message {
                    AnyMessage::ShortCodeDeviceAnnouncement(read) => read.session_key,
                    _ => panic!(),
                },
                change_last,
                Rule::Session,
            ),
            (
                |message| match message {
                    AnyMessage::ShortCodeDeviceAnnouncement(read) => read.addressee,
                    _ => panic!(),
                },
                change_last,
                Rule::Addressee,
            ),
            (
                |message| match message {
                    AnyMessage::ShortCodeDeviceAnnouncement(read) => read.addressee_session,
                    _ => panic!(),
                },
                change_last,
                Rule::Addressee,
            ),
            (
                |message| match message {
                    AnyMessage::ShortCodeDeviceAnnouncement(read) => read.encapsulation,
                    _ => panic!(),
                },
                no_point,
                Rule::Decapsulation,
            ),
        ];
        let mut changed = vec![(changed_at_end(&good), Rule::Signature)];
        let refuses = refuses_encapsulations(&nodes[HOST], suite);
        for (field, change, rule) in fields.into_iter().filter(|(_, _, rule)| refuses || *rule != Rule::Decapsulation) {
            let other = with_field(suite, &good, field, change);
            changed.push((signed_again(&nodes[NEW], suite, Some(&group), &other), rule));
        }
        assert_discards(&mut nodes, &mut disk, &changed);
        // The exchange goes on as if nothing of these had come.
        assert_eq!(pass(&mut nodes, &good), Ok(()));
        nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
        assert_eq!(pass(&mut nodes, &good), Err(Rule::BootstrappingCode));
        assert!(collect(&mut nodes).is_empty());
    }
}

#[test]
fn a_share_that_is_no_point_or_a_wrong_tag_is_a_failed_attempt() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);

        // At the new device it is counted before the share is used, and nothing is sent.
        let good = until(&mut nodes, &mut disk, MessageKind::ShortCodeHostAnnouncement);
        let share_p: FieldOf = |message| match message {
            AnyMessage::ShortCodeHostAnnouncement(read) => read.share_p,
            _ => panic!(),
        };
        let other = signed_again(&nodes[HOST], suite, Some(&group), &with_field(suite, &good, share_p, no_point));
        assert_eq!(pass(&mut nodes, &other), Ok(()));
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
        assert!(messages_now(&mut nodes, &mut disk).is_empty());
        assert_eq!(short_code_events(&mut nodes[NEW]), [(all_in_a_row(suite, 1), None)]);
        let mut logged = Vec::new();
        while let Some(record) = nodes[NEW].core.poll_log().unwrap() {
            if record.level == LogLevel::Warning {
                logged.push((record.rule, record.device));
            }
        }
        assert_eq!(logged, [(Rule::ShortCode, nodes[HOST].device())]);
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());

        // At the host.
        assert_eq!(pass(&mut nodes, &good), Ok(()));
        let good = next_message(&mut nodes, &mut disk);
        let share_v: FieldOf = |message| match message {
            AnyMessage::ShortCodeDeviceAnnouncement(read) => read.share_v,
            _ => panic!(),
        };
        let other = signed_again(&nodes[NEW], suite, Some(&group), &with_field(suite, &good, share_v, no_point));
        assert_eq!(counts_of(&nodes[HOST]), [ShortCodeFailures::default()]);
        assert_eq!(pass(&mut nodes, &other), Err(Rule::ShortCode));
        assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 1)]);
        assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
        assert_eq!(pass(&mut nodes, &good), Err(Rule::BootstrappingCode));

        // The tag of the new device, in the message the exchange has it in.
        open_window(&mut nodes[NEW]);
        let kind = if counts_in_a_row(suite) {
            MessageKind::ShortCodeDeviceConfirmation
        } else {
            MessageKind::ShortCodeDeviceAnnouncement
        };
        let good = until(&mut nodes, &mut disk, kind);
        let tag: FieldOf = |message| match message {
            AnyMessage::ShortCodeDeviceAnnouncement(read) => read.confirm_v,
            AnyMessage::ShortCodeDeviceConfirmation(read) => read.confirm_b,
            _ => panic!(),
        };
        let other = signed_again(&nodes[NEW], suite, Some(&group), &with_field(suite, &good, tag, change_last));
        assert_eq!(pass(&mut nodes, &other), Err(Rule::ShortCode));
        assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 2)]);
        assert_eq!(pass(&mut nodes, &good), Err(Rule::BootstrappingCode));
        assert!(!disk.holds(RecordKind::Group));
    }
}

#[test]
fn a_confirmation_for_another_device_or_session_is_no_failed_attempt() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let answer = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
        assert_eq!(pass(&mut nodes, &answer), Ok(()));
        let good = messages_now(&mut nodes, &mut disk).remove(0);
        let fields: [FieldOf; 2] = [
            |message| match message {
                AnyMessage::ShortCodeConfirmation(read) => read.addressee,
                _ => panic!(),
            },
            |message| match message {
                AnyMessage::ShortCodeConfirmation(read) => read.addressee_session,
                _ => panic!(),
            },
        ];
        let changed = fields.map(|field| (with_field(suite, &good, field, change_last), Rule::Addressee));
        assert_discards(&mut nodes, &mut disk, &changed);
        assert_eq!(pass(&mut nodes, &good), Ok(()));
        assert_eq!(pass(&mut nodes, &good), Err(Rule::Once));
        assert_eq!(short_code_events(&mut nodes[NEW]), []);
    }
}

#[test]
fn a_confirmation_of_the_new_device_is_for_the_exchange_it_names() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, group) = host_and_new_of(suite, &mut memories);
    let mut disk = Disk::default();
    let digits = issue_short(&mut nodes[NEW], &mut disk);
    type_code(&mut nodes[HOST], &digits);
    open_window(&mut nodes[NEW]);
    let good = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
    let fields: [FieldOf; 2] = [
        |message| match message {
            AnyMessage::ShortCodeDeviceConfirmation(read) => read.addressee,
            _ => panic!(),
        },
        |message| match message {
            AnyMessage::ShortCodeDeviceConfirmation(read) => read.addressee_session,
            _ => panic!(),
        },
    ];
    let changed = fields.map(|field| {
        let other = with_field(suite, &good, field, change_last);
        (signed_again(&nodes[NEW], suite, Some(&group), &other), Rule::Addressee)
    });
    assert_discards(&mut nodes, &mut disk, &changed);
    assert_eq!(pass(&mut nodes, &good), Ok(()));
    // It verified once: the same one again, or one that fails, changes nothing.
    assert_eq!(kinds_of(&messages_now(&mut nodes, &mut disk)), [MessageKind::Packet]);
    assert_eq!(counts_of(&nodes[HOST]), [ShortCodeFailures::default()]);
    assert!(pass(&mut nodes, &changed_at_end(&good)).is_err());
    assert_eq!(counts_of(&nodes[HOST]), [ShortCodeFailures::default()]);
    assert!(nodes[HOST].core.exchange_slots().any(|slot| nodes[HOST].core.exchange(slot).is_some()));
}

#[test]
fn a_confirmation_of_a_device_whose_key_was_copied_meanwhile_is_discarded() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
    let confirmation = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
    // The same host with the key of the device kept as copied.
    let mut other = Memory::new(&bootstrap_config(), 0);
    let mut with_copied = super::unit_pipes_support::device_core_of(suite, &mut other, bootstrap_config(), HOST);
    let record = copied_reference(suite, &nodes[NEW]);
    let kind = RecordKind::CopiedKeyReference;
    load_at(&mut with_copied.core, kind, FIRST_COPIED, &record, SESSION_LOAD_PART).unwrap();
    nodes[HOST].core.copied_table.copy_from_slice(with_copied.core.copied_table);
    assert_eq!(pass(&mut nodes, &confirmation), Err(Rule::CopiedKey));
    assert!(messages_now(&mut nodes, &mut disk).is_empty());
}

#[test]
fn a_host_answers_no_announcement_it_has_no_code_or_no_room_for() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        let announcement = next_message(&mut nodes, &mut disk);
        assert_eq!(pass(&mut nodes, &announcement), Err(Rule::BootstrappingCode));
        // A code of another form is none for it.
        issue_code(&mut nodes[HOST]);
        assert_eq!(pass(&mut nodes, &announcement), Err(Rule::BootstrappingCode));
        let code_id = type_code(&mut nodes[HOST], &digits);
        let state_epoch = nodes[HOST].core.group.unwrap().state_epoch;
        nodes[HOST].core.group.as_mut().unwrap().state_epoch = state_epoch.wrapping_sub(1);
        assert_eq!(pass(&mut nodes, &announcement), Err(Rule::Epoch));
        nodes[HOST].core.group.as_mut().unwrap().state_epoch = state_epoch;
        assert_eq!(pass_at(&mut nodes, &announcement, typed_end()), Err(Rule::BootstrappingCode));
        assert!(closed_codes(&mut nodes[HOST]).contains(&(code_id, CodeCloseReason::TimePassed)));
    }
}

#[test]
fn a_host_that_holds_as_many_admission_requests_as_it_can_answers_no_short_code() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        open_window(&mut nodes[NEW]);
        let announcement = next_message(&mut nodes, &mut disk);
        // Another core takes the requests from its records.
        let mut other = Memory::new(&bootstrap_config(), 0);
        let mut full = super::unit_pipes_support::device_core_of(suite, &mut other, bootstrap_config(), HOST).core;
        for index in 0..TEST_REQUESTS {
            let record = request_record(suite, usize::try_from(index).unwrap());
            load_at(&mut full, RecordKind::AdmissionRequest, index, &record, SESSION_LOAD_PART).unwrap();
        }
        let host = &mut nodes[HOST].core;
        host.request_table.swap_with_slice(full.request_table);
        assert_eq!(pass(&mut nodes, &announcement), Err(Rule::Capacity), "{suite:?}");
        nodes[HOST].core.request_table.swap_with_slice(full.request_table);
        assert_eq!(pass(&mut nodes, &announcement), Ok(()), "{suite:?}");
    }
}

/// `CPB_RECORD_COPIED_KEY_REFERENCE` of the key of `node`.
fn copied_reference(suite: CipherSuite, node: &Node<'_>) -> Vec<u8> {
    let kind = u16::try_from(RecordKind::CopiedKeyReference.value()).unwrap();
    let device = node.device();
    [&kind.to_be_bytes()[..], &REFERENCE_FORM.to_be_bytes(), &suite.value().to_be_bytes(), device.as_bytes()].concat()
}

/// Issues a long code on `node`, which stays open beside the short ones.
fn issue_code(node: &mut Node<'_>) {
    let length = node.core.issued_code_length(false).unwrap();
    node.core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut vec![0; length]).unwrap();
}

#[test]
fn a_copied_key_or_one_of_the_group_is_not_answered() {
    for suite in short_code_suites() {
        for copied in [true, false] {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let mut nodes: Vec<Node<'_>> = memories
                .iter_mut()
                .enumerate()
                .map(|(position, memory)| {
                    super::unit_pipes_support::device_core_of(suite, memory, bootstrap_config(), position)
                })
                .collect();
            let mut members = vec![nodes[HOST].public.clone()];
            if copied {
                let record = copied_reference(suite, &nodes[NEW]);
                let host = &mut nodes[HOST].core;
                load_at(host, RecordKind::CopiedKeyReference, FIRST_COPIED, &record, SESSION_LOAD_PART).unwrap();
            } else {
                members.push(nodes[NEW].public.clone());
            }
            join_as_host(&mut nodes[HOST].core, &TestGroup::new(suite, &members, HOST_LINE));
            settle_all(&mut nodes);
            let mut disk = Disk::default();
            let digits = issue_short(&mut nodes[NEW], &mut disk);
            type_code(&mut nodes[HOST], &digits);
            open_window(&mut nodes[NEW]);
            let announcement = next_message(&mut nodes, &mut disk);
            let expected = if copied { Rule::CopiedKey } else { Rule::BootstrappingCode };
            assert_eq!(pass(&mut nodes, &announcement), Err(expected));
            assert!(messages_now(&mut nodes, &mut disk).is_empty());
        }
    }
}
