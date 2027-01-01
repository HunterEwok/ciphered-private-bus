// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the order in which an application polls the core (`api.md` 3.2): each queue until it is
//! empty and then the deadline. One such round after an input gives everything the input brought, or ends
//! with a deadline that has come.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::{EVENT_KIND_COPIED_KEY_EVIDENCE, EVENT_KIND_READY};
use super::names::{RecordKind, Role};
use super::unit_copied::{
    FIRST_LINE, copied_config, copied_host_config, evidence_of, revoked_in, second_session, settled_group,
    settled_hosted_group, with_line_of,
};
use super::unit_manage_support::{OwnerKeys, draft_first, managing_config, new_device};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, Sent, poll_message};
use super::unit_support::*;
use crate::codec::{LineIndex, SessionAnnouncement};
use crate::status::Status;

/// The most rounds one after another that a deadline that has come asks for after one input.
const MOST_ROUNDS_AT_ONCE: usize = 4;

/// What the core asks its application to sign.
struct Request {
    id: u32,
    public_key: Vec<u8>,
    content: Vec<u8>,
}

/// What an application polled.
#[derive(Default)]
struct Given {
    records: Vec<Polled>,
    messages: Vec<Sent>,
    events: Vec<u32>,
    requests: Vec<Request>,
}

impl Given {
    fn is_empty(&self) -> bool {
        self.records.is_empty() && self.messages.is_empty() && self.events.is_empty() && self.requests.is_empty()
    }

    fn add(&mut self, later: Self) {
        self.records.extend(later.records);
        self.messages.extend(later.messages);
        self.events.extend(later.events);
        self.requests.extend(later.requests);
    }

    fn kinds_of_records(&self) -> Vec<RecordKind> {
        self.records.iter().map(|record| record.kind).collect()
    }
}

/// Polls each queue of `core` once until it is empty, in the order of `api.md` 3.2, and then the deadline.
fn one_round(core: &mut Core<'_>) -> (Given, Option<u64>) {
    let records = core::iter::from_fn(|| poll_record(core)).collect();
    let messages = core::iter::from_fn(|| poll_message(core)).collect();
    let events = core::iter::from_fn(|| in_a_row(core.poll_event().unwrap())).map(|(event, _)| event.kind()).collect();
    let requests = core::iter::from_fn(|| {
        in_a_row(core.poll_signature_request().unwrap()).map(|request| Request {
            id: request.request_id,
            public_key: request.public_key.to_vec(),
            content: request.signed_content.to_vec(),
        })
    })
    .collect();
    while in_a_row(core.poll_log().unwrap()).is_some() {}
    let deadline = core.poll_deadline().unwrap();
    assert_eq!(core.poll_deadline().unwrap(), deadline, "asked again without a call between");
    (Given { records, messages, events, requests }, deadline)
}

/// Polls `core` after an input as an application does: one round, and another after each deadline that has
/// come. Checks that the input left the core no step to take, and that nothing is left to give at the end.
fn polled(core: &mut Core<'_>) -> Given {
    let count = core.progress.count;
    core.advance_and_log();
    assert_eq!(core.progress.count, count, "the input left the core a step to take");
    let (mut given, mut deadline) = one_round(core);
    for _ in 0..MOST_ROUNDS_AT_ONCE {
        if deadline.is_none_or(|deadline| deadline > core.time) {
            let (left, after) = one_round(core);
            let left_kinds = (left.kinds_of_records(), left.messages.len(), &left.events, left.requests.len());
            assert!(left.is_empty(), "left without a deadline: {left_kinds:?}");
            assert_eq!(after, deadline);
            return given;
        }
        core.handle_timeout(core.time).unwrap();
        let (next, after) = one_round(core);
        given.add(next);
        deadline = after;
    }
    panic!("the deadline has come again and again, with nothing to give");
}

/// Polls `core` and answers what it asks for, each answer an input of its own, until it asks for nothing more.
fn lives_on(core: &mut Core<'_>, keys: &OwnerKeys) -> Given {
    let mut all = Given::default();
    let mut given = polled(core);
    while !given.records.is_empty() || !given.requests.is_empty() {
        let mut answered = Given::default();
        for record in &given.records {
            core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
            answered.add(polled(core));
        }
        for request in &given.requests {
            core.supply_signature(request.id, &keys.sign(&request.public_key, &request.content)).unwrap();
            answered.add(polled(core));
        }
        all.add(given);
        given = answered;
    }
    all.add(given);
    all
}

#[test]
fn a_round_after_evidence_of_a_copied_key_gives_the_certificate_of_the_host_and_the_references() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    nodes.iter_mut().for_each(Node::take_events);
    give_to(&mut nodes, HOST, FIRST, &later).unwrap();
    let of_host = lives_on(&mut nodes[HOST].core, &keys);
    assert!(of_host.events.contains(&EVENT_KIND_COPIED_KEY_EVIDENCE));
    let certificate = of_host.records.iter().find(|record| record.kind == RecordKind::GroupStateCertificate).unwrap();
    assert_eq!(revoked_in(&certificate.bytes), [FIRST_LINE]);
    // The other member takes the certificate and the evidence from the host.
    let mut of_member = Given::default();
    for message in &of_host.messages {
        give_to(&mut nodes, SECOND, HOST, &message.bytes).unwrap();
        of_member.add(lives_on(&mut nodes[SECOND].core, &keys));
    }
    assert!(of_member.events.contains(&EVENT_KIND_COPIED_KEY_EVIDENCE));
    assert!(of_member.kinds_of_records().contains(&RecordKind::CopiedKeyReference));
}

#[test]
fn a_round_after_announcements_gives_the_evidence_and_the_reference_of_a_copied_key() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    nodes.iter_mut().for_each(Node::take_events);
    give_to(&mut nodes, FIRST, SECOND, &later).unwrap();
    let given = lives_on(&mut nodes[FIRST].core, &keys);
    assert!(given.events.contains(&EVENT_KIND_COPIED_KEY_EVIDENCE));
    let of_copied_key = [RecordKind::CopiedKeyEvidence, RecordKind::CopiedKeyReference];
    assert!(of_copied_key.iter().all(|kind| given.kinds_of_records().contains(kind)), "{:?}", given.kinds_of_records());

    // A device started again with the evidence passes it at the next announcement of the host.
    let evidence = given.records.iter().find(|record| record.kind == RecordKind::CopiedKeyEvidence).unwrap();
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let mut restarted = device_core(&mut memory, copied_config(), FIRST);
    for (kind, bytes) in group.member_records(LineIndex::at(FIRST).unwrap()) {
        load(&mut restarted.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load(&mut restarted.core, evidence.kind, &evidence.bytes, SESSION_LOAD_PART).unwrap();
    restarted.core.start_session(START).unwrap();
    let started = lives_on(&mut restarted.core, &keys);
    assert!(!started.kinds_of_records().contains(&RecordKind::CopiedKeyReference));
    let announcement = from_node(&first_round, HOST);
    give(&mut restarted.core, &nodes[HOST].address, &announcement).unwrap();
    let given = lives_on(&mut restarted.core, &keys);
    assert!(given.kinds_of_records().contains(&RecordKind::CopiedKeyReference), "{:?}", given.kinds_of_records());
    assert!(!given.messages.is_empty(), "the evidence goes to the host");
}

#[test]
fn a_round_after_an_announcement_of_its_own_key_gives_the_evidence() {
    let keys = OwnerKeys::new();
    // The session of the raised boot count is announced, or ends before.
    for ends_before in [false, true] {
        let mut memories = memories(&copied_config(), DEVICES);
        let (mut nodes, group, first_round) = settled_group(&mut memories);
        let own = from_node(&first_round, SECOND);
        let higher = session_in(&own).boot_count.plus(1);
        let copy =
            signed_again(&nodes[SECOND], &group, &SessionAnnouncement { boot_count: higher, ..session_in(&own) });
        nodes.iter_mut().for_each(Node::take_events);
        give_to(&mut nodes, SECOND, FIRST, &with_line_of(&own, &copy)).unwrap();
        let core = &mut nodes[SECOND].core;
        if ends_before {
            core.start_session(START).unwrap();
        }
        let given = lives_on(core, &keys);
        let kinds = given.kinds_of_records();
        assert!(kinds.contains(&RecordKind::CopiedKeyEvidence), "{ends_before}: {kinds:?}");
        assert_eq!(core.state().role, Role::Stopped);
    }
}

#[test]
fn a_round_after_each_call_that_creates_a_group_gives_its_records() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
    let (mut node, _) = new_device(&mut memory, config, HOST);
    let core = &mut node.core;
    let suite = u32::from(first_suite().value());
    core.create_group(suite, keys.public(0), keys.public(1)).unwrap();
    let mut given = lives_on(core, &keys);
    draft_first(core);
    given.add(lives_on(core, &keys));
    core.approve_draft(START, &keys.owner_of(core)).unwrap();
    given.add(lives_on(core, &keys));
    let kinds = given.kinds_of_records();
    for kind in [RecordKind::HostedGroup, RecordKind::GroupStateCertificate] {
        assert!(kinds.contains(&kind), "{kind:?}: {kinds:?}");
    }
    assert!(given.events.contains(&EVENT_KIND_READY));
}

#[test]
fn a_deadline_that_has_come_names_what_waited_for_room_in_the_table_of_events() {
    let keys = OwnerKeys::new();
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    give_to(&mut nodes, HOST, SECOND, &evidence).unwrap();
    let core = &mut nodes[HOST].core;
    // The application writes its records and is late with the events.
    fill_events(core);
    while let Some(record) = poll_record(core) {
        core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
    }
    let (given, deadline) = one_round(core);
    assert!(given.records.is_empty() && given.events.contains(&EVENT_KIND_COPIED_KEY_EVIDENCE));
    assert_eq!(deadline, Some(core.time), "the room the events left let the core go on");
    core.handle_timeout(core.time).unwrap();
    let given = lives_on(core, &keys);
    assert!(given.kinds_of_records().contains(&RecordKind::GroupStateCertificate));
}
