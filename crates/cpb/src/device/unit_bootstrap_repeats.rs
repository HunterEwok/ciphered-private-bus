// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping over a transport that loses messages: what a new device sends again and when (RFC 9147,
//! Section 5.8.2), and what the host does with it.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_checks::unnamed_content_start;
use super::bootstrap_codes::CodeForm;
use super::bootstrap_device::{FIRST_REPEAT_INTERVAL, LONGEST_REPEAT_INTERVAL};
use super::events::Event;
use super::names::{RecordKind, Role, Rule, StoreOperation};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, Passed, collect, memories};
use super::unit_session_support::START;
use super::unit_support::poll_record;
use crate::codec::{MessageKind, REGISTERED_SUITES};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The first slot of the table of exchanges.
const FIRST_EXCHANGE: usize = 0;
/// A host and one new device.
const PAIR: usize = 2;
/// How much longer each interval is than the one before.
const REPEAT_FACTOR: u64 = 2;
/// How often the time to send a message again comes before the application takes it, in the tests of a message
/// that waits to be sent again.
const TIMES_WAITED: [u32; 2] = [1, 2];
/// Messages sent again in the test of the intervals: the last ones at the longest interval.
const REPEATS: usize = 9;

#[test]
fn the_new_device_announces_itself_again_at_longer_and_longer_intervals() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let first = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let (mut now, mut interval) = (START, FIRST_REPEAT_INTERVAL);
    nodes[NEW].take_events();
    for _ in 0..REPEATS {
        let at = nodes[NEW].core.poll_deadline().unwrap().unwrap();
        assert_eq!(at, now + interval);
        nodes[NEW].core.handle_timeout(at - 1).unwrap();
        assert!(sent(&mut nodes).is_empty(), "not before its time");
        assert_eq!(nodes[NEW].core.poll_deadline().unwrap(), Some(at));
        let again = repeated(&mut nodes);
        assert_eq!(again.iter().map(|message| &message.bytes).collect::<Vec<_>>(), [&first.bytes]);
        (now, interval) = (at, (interval * REPEAT_FACTOR).min(LONGEST_REPEAT_INTERVAL));
    }
    assert_eq!(interval, LONGEST_REPEAT_INTERVAL);
    assert_eq!(settle_all_after(&mut nodes, &[first]), []);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

/// Delivers `messages` and settles; the checks of the messages discarded.
fn settle_all_after(nodes: &mut [Node<'_>], messages: &[Passed]) -> Vec<(usize, Rule)> {
    let mut discarded = deliver_all(nodes, messages);
    discarded.extend(settle_all(nodes).1);
    discarded
}

#[test]
fn a_lost_message_of_the_exchange_is_made_up_for() {
    let lost = [
        (NEW, MessageKind::NewDeviceAnnouncement),
        (HOST, MessageKind::BootstrapHostAnnouncement),
        (NEW, MessageKind::BootstrapDeviceAnnouncement),
        (HOST, MessageKind::Packet),
        (NEW, MessageKind::Packet),
    ];
    for (from, kind) in lost {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new(&mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let (_, beside) = round_with(&mut nodes, from, kind);
        assert_eq!(deliver_all(&mut nodes, &beside), []);
        assert!(nodes[HOST].core.admission_request(0).is_err());
        let again = repeated(&mut nodes);
        assert!(!again.is_empty(), "{kind:?}");
        settle_all_after(&mut nodes, &again);
        assert!(nodes[HOST].core.admission_request(0).is_ok(), "{from} {kind:?}");
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
        for (node, other) in [(HOST, NEW), (NEW, HOST)] {
            let other = nodes[other].device();
            let slot = nodes[node].core.peer_slot(other.as_bytes());
            let keys = slot.and_then(|slot| nodes[node].core.peer_table[slot].peer.as_ref()?.pipe.keys.as_ref());
            assert!(keys.is_some(), "node {node} has no pipe after the loss of {from} {kind:?}");
        }
        // Nothing is left to send again.
        assert!(nodes[NEW].core.exchange(0).is_none());
        assert_eq!(nodes[NEW].core.own_repeat_time(), None);
    }
}

#[test]
fn a_host_answers_the_announcement_again_only_with_the_signature_it_checked() {
    for suite in REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()) {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let code = issue_own(&mut nodes[NEW]);
        nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &code).unwrap();
        start(&mut nodes[NEW], &code);
        let first = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
        // The same announcement with another signature of the same device, which verifies as well.
        let mut second = first.bytes.clone();
        let end = second.len() - suite.lengths().device_signature;
        let (to_be_signed, signature) = second.split_at_mut(end);
        let content = [&unnamed_content_start(CodeForm::ByDevice.message_kind())[..], to_be_signed].concat();
        let private_length = suite_crypto(suite).unwrap().private_lengths().signature(Signer::Device).private_key;
        sign_in(suite, &nodes[NEW].core.areas.device_private[..private_length], &content, signature);
        assert_ne!(first.bytes, second);

        for (answered, other) in [(&first.bytes, &second), (&second, &first.bytes)] {
            nodes[HOST].core.end_exchange(FIRST_EXCHANGE);
            assert_eq!(deliver(&mut nodes, HOST, NEW, answered), Ok(()));
            let answer = message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement);
            assert_eq!(deliver(&mut nodes, HOST, NEW, other), Err(Rule::Once));
            assert!(sent(&mut nodes).is_empty(), "{suite:?}");
            assert_eq!(deliver(&mut nodes, HOST, NEW, answered), Ok(()));
            assert_eq!(sent(&mut nodes).iter().map(|again| &again.bytes).collect::<Vec<_>>(), [&answer.bytes]);
        }
    }
}

#[test]
fn a_new_session_of_the_new_device_replaces_the_one_answered() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let first = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let answer = {
        assert_eq!(deliver(&mut nodes, HOST, NEW, &first.bytes), Ok(()));
        message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement)
    };
    start(&mut nodes[NEW], &code);
    let second = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    // The answer to the session before is not for this one.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &answer.bytes), Err(Rule::Addressee));
    assert_eq!(deliver(&mut nodes, HOST, NEW, &second.bytes), Ok(()));
    assert_eq!(deliver(&mut nodes, HOST, NEW, &first.bytes), Err(Rule::Session));
    assert_eq!(settle_all(&mut nodes).1, []);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

#[test]
fn a_new_device_is_not_bootstrapped_before_its_records_are_written() {
    let kinds = [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group];
    for failed in kinds {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new(&mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
        while let Some(polled) = poll_record(&mut nodes[NEW].core) {
            let fails = polled.kind == failed && polled.operation == StoreOperation::Write;
            let status = if fails { Status::StorageFailed } else { Status::Ok };
            nodes[NEW].core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        }
        assert!(collect(&mut nodes).is_empty(), "no acknowledgement without the records: {failed:?}");
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
        nodes[NEW].take_events();
        assert!(!nodes[NEW].events.iter().any(|event| matches!(event, Event::Bootstrapped { .. })));
        // It asks for its records again as time passes, and acknowledges once they are written.
        let acknowledged = repeated(&mut nodes);
        assert_eq!(acknowledged.first().map(|sent| kind_of(&sent.bytes)), Some(MessageKind::Packet));
        assert_eq!(settle_all_after(&mut nodes, &acknowledged), []);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "{failed:?}");
        assert!(nodes[HOST].core.admission_request(0).is_ok());
    }
}

#[test]
fn a_request_that_could_not_be_written_is_asked_for_as_time_passes_or_the_acknowledgement_comes_again() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    let packet = repeated(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &packet), [(HOST, Rule::Once)]);
    let packet = sent(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &packet), []);
    let acknowledgement = sent(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &acknowledgement), []);
    for _ in [Status::StorageFailed; 2] {
        let now = nodes[HOST].core.time;
        nodes[HOST].core.handle_timeout(now).unwrap();
        let polled = poll_record(&mut nodes[HOST].core).unwrap();
        assert_eq!(polled.kind, RecordKind::AdmissionRequest);
        nodes[HOST].core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
        assert!(poll_record(&mut nodes[HOST].core).is_none());
    }
    nodes[HOST].event_kinds();
    assert!(sent(&mut nodes[..=HOST]).is_empty());
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    let again = repeated(&mut nodes);
    assert_eq!(settle_all_after(&mut nodes, &again), [(HOST, Rule::Once)]);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
    assert!(nodes[HOST].events.iter().any(|event| matches!(event, Event::AdmissionRequestHeld { .. })));
}

/// Passes the messages of a bootstrapping that is begun until the one of `kind` from the host waits, brings
/// the time to send its last message again to the new device `times` times, without its messages being taken,
/// and only then gives it that of the host; the kinds of what the new device sends after that.
fn sent_after_the_answer_of_the_host(nodes: &mut [Node<'_>], kind: MessageKind, times: u32) -> Vec<MessageKind> {
    let answer = message_of_bootstrapping(nodes, HOST, kind);
    let mut now = START;
    for _ in 0..times {
        now = now.saturating_add(LONGEST_REPEAT_INTERVAL);
        nodes[NEW].core.handle_timeout(now).unwrap();
    }
    assert_eq!(deliver(nodes, NEW, HOST, &answer.bytes), Ok(()));
    let messages = sent(nodes);
    assert!(messages.iter().all(|message| message.from == NEW));
    assert_eq!(settle_all_after(nodes, &messages), []);
    messages.iter().map(|message| kind_of(&message.bytes)).collect()
}

#[test]
fn a_message_that_waits_to_be_sent_again_is_not_sent_once_the_host_has_answered_it() {
    let answers = [
        (MessageKind::BootstrapHostAnnouncement, &[MessageKind::BootstrapDeviceAnnouncement][..]),
        (MessageKind::Packet, &[MessageKind::Packet, MessageKind::AddressedSessionAnnouncement]),
    ];
    for (answer, next) in answers {
        for times in TIMES_WAITED {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, _) = host_and_new(&mut memories);
            let (code, _) = issue(&mut nodes[HOST], None);
            start(&mut nodes[NEW], &code);
            let sent = sent_after_the_answer_of_the_host(&mut nodes, answer, times);
            assert_eq!(sent, next, "{answer:?} after {times}");
            assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
            assert!(nodes[HOST].core.admission_request(0).is_ok(), "{answer:?} after {times}");
        }
    }
}
