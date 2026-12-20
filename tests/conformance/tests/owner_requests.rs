// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is an `OwnerRequest` (format 11.3, 11.4): a group
//! member named as host by an alternate group state that the group owner releases takes it and
//! becomes the host; a bootstrapped device named so answers with an empty list and takes nothing; a
//! request sealed to a session that has ended fails to open and is discarded, and the tool seals it
//! again to the new session; the host after the group closure answers and takes no group state.
//!
//! Requirement: F-032

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, begin_member_sessions, bootstrap_with_host_code, event_kinds, group_with_members, hosted_group,
    new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{holds_record, reported_kind, require_suites, required, sent_kinds, supported_suites};
use cpb_conformance::states::{discard_claim, discards, message_kind};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::Destination;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_cipher_suite, cpb_core_state, cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_tool_event_kind,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4F57_4E45_5252_4551;

const OWNER_REQUEST: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_REQUEST;
const HOST_RESPONSE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE;

/// The `max_hosted_members` of a device named as host, when the application does not know it
/// (`cpb_tool_draft_set_host`).
const HOST_MEMORY_UNKNOWN: u32 = 0;

/// The display name a bootstrapped device proposes.
const BOOTSTRAPPED_NAME: &[u8] = b"bootstrapped device";

/// Whether the tool reported an event of `kind` since `mark`.
fn tool_reported(world: &World, group: &Group, mark: usize, kind: cpb_tool_event_kind) -> bool {
    world.tool_events_since(Participant::Tool(group.tool), mark).iter().any(|event| event.kind == kind.0)
}

/// How many admission requests the tool was given since `mark`.
fn admission_requests_given(world: &World, group: &Group, mark: usize) -> usize {
    world
        .tool_events_since(Participant::Tool(group.tool), mark)
        .iter()
        .filter(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_ADMISSION_REQUEST.0)
        .count()
}

/// The owner requests the tool sent since `mark` to the device with `reference`.
fn owner_requests_to(world: &World, group: &Group, mark: usize, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(Participant::Tool(group.tool), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(OWNER_REQUEST))
        .filter(|envelope| {
            matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference)
        })
        .cloned()
        .collect()
}

/// The tool approves, and keeps, an alternate group state that names the device of `line` as host
/// (api.md 8, format 6.1).
fn approve_alternate_naming(world: &mut World, test: &str, group: &Group, line: u16) -> Result<(), Failure> {
    let mark = world.mark();
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_ALTERNATE)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_host(group.tool, line, HOST_MEMORY_UNKNOWN)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "api.md 8, format 6.1",
        "the tool approves the alternate group state and keeps it: CPB_TOOL_EVENT_GROUP_STATE_APPROVED",
        &format!("tool events since the draft: {}", world.tool_events_since(Participant::Tool(group.tool), mark).len()),
        tool_reported(world, group, mark, cpb_tool_event_kind::CPB_TOOL_EVENT_GROUP_STATE_APPROVED),
    )
}

/// The tool releases the alternate group state it keeps (api.md 8); the network settles.
fn release_alternate(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let call = world.release_alternate_group_state(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)
}

/// A group of a host and two group members in their sessions; the host is lost: nothing reaches it
/// any more. With `certified` false the first group member begins a new session that no host
/// certifies.
fn group_with_lost_host(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    certified: bool,
) -> Result<(Group, Member), Failure> {
    let group = group_with_members(world, test, suite, 2)?;
    begin_member_sessions(world, test, &group)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    world.isolated.push(Participant::Device(group.host.device));
    if !certified {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1, 4.3", call)?;
        settle_network(world, test)?;
        let state = state_of(world, member.device)?;
        step(
            world,
            test,
            "format C.1, 6.7",
            "a group member whose new session no host certifies holds no group state certificate in it",
            &format!("role {:?}, ready {}", state.role, state.ready),
            state.role == cpb_role::CPB_ROLE_MEMBER && !state.ready,
        )?;
    }
    Ok((group, member))
}

fn describe(state: &cpb_core_state) -> String {
    format!(
        "role {:?}, group state number {}, epoch {}, ready {}",
        state.role, state.group_state_number, state.epoch, state.ready
    )
}

/// The host is lost and the group owner releases the alternate group state that names a group
/// member as host: the group member, with or without a group state certificate in its session,
/// opens the request, takes the group state, issues the first group state certificate of it at once
/// and becomes the host, and answers with one `HostResponse`.
///
/// Requirement: T-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_alternate_group_state_makes_its_member_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_requests.rs::an_alternate_group_state_makes_its_member_the_host";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for certified in [false, true] {
            let mut world = World::new(SEED);
            let (group, member) = group_with_lost_host(&mut world, TEST, suite, certified)?;
            approve_alternate_naming(&mut world, TEST, &group, member.line)?;
            let before = state_of(&mut world, member.device)?;
            let mark = world.mark();
            release_alternate(&mut world, TEST, &group)?;
            member_became_host(&mut world, TEST, &group, &member, &before, mark)?;
        }
    }
    Ok(())
}

fn member_became_host(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    before: &cpb_core_state,
    mark: usize,
) -> Result<(), Failure> {
    let after = state_of(world, member.device)?;
    let accepted = reported_kind(world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    let next_number = before.group_state_number.checked_add(1);
    check(
        world,
        required(
            test,
            &["T-047"],
            "format C.3, 6.1, 6.7, 11",
            "a group member given the released alternate group state that names it as host takes it \
             (CPB_EVENT_GROUP_STATE_ACCEPTED, the number next above the group state it held), issues the first \
             group state certificate of it at once and is the host: role CPB_ROLE_HOST, ready",
        ),
        &format!(
            "before: {}; after: {}; events: {}",
            describe(before),
            describe(&after),
            event_kinds(world, Participant::Device(member.device), mark)
        ),
        accepted
            && after.role == cpb_role::CPB_ROLE_HOST
            && after.ready
            && Some(after.group_state_number) == next_number,
    )?;
    let sent = sent_kinds(world, member.device, mark);
    let answered = tool_reported(world, group, mark, cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED);
    check(
        world,
        required(
            test,
            &["T-047"],
            "format C.3, 11.3, 11.4",
            "the group member answers the request it opened with one HostResponse, which the tool takes: \
             CPB_TOOL_EVENT_REQUEST_ANSWERED",
        ),
        &format!("sent {sent:?}; tool answered: {answered}"),
        sent.iter().filter(|kind| **kind == HOST_RESPONSE).count() == 1 && answered,
    )
}

/// The group owner releases the alternate group state while the device it names as host is out of
/// reach, and the device then starts again: the request sealed to its earlier session fails to open
/// and is discarded, unanswered; the tool seals the request again to the device's new session, and
/// the device becomes the host.
///
/// Requirement: T-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_request_sealed_to_an_ended_session_is_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_requests.rs::a_request_sealed_to_an_ended_session_is_discarded";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let (group, member) = group_with_lost_host(&mut world, TEST, suite, true)?;
        approve_alternate_naming(&mut world, TEST, &group, member.line)?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        let mark = world.mark();
        release_alternate(&mut world, TEST, &group)?;
        let request = owner_requests_to(&world, &group, mark, &member.reference)
            .pop()
            .ok_or("the tool sealed no request to the device the alternate group state names")?;
        world.isolated.retain(|isolated| *isolated != participant);
        world.lose_power(member.device)?;
        let call = world.start_device(member.device, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let held = world.take_in_flight();
        let claim = discard_claim(
            TEST,
            &["T-047"],
            "format C.3, 11.1, 11.4",
            "a group member without a group state certificate discards, unanswered, an owner request sealed to the \
             session it ended at its restart: it fails to open",
        );
        if !discards(&mut world, claim, member.device, &request.from_address, request.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-047 the device took a request sealed to its ended session")));
        }
        let before = state_of(&mut world, member.device)?;
        let mark = world.mark();
        for envelope in held {
            let _ = world.inject(Participant::Tool(group.tool), &envelope.from_address, envelope.bytes)?;
        }
        settle_network(&mut world, TEST)?;
        member_became_host(&mut world, TEST, &group, &member, &before, mark)?;
    }
    Ok(())
}

/// The host is out of reach while the group owner releases an alternate group state that names a
/// group member as host, once in the same epoch and once after an owner key update the host missed.
/// Given the request the tool sent it, the former host takes each owner key update from its own
/// epoch on and the later group state, stops being the host at once (`CPB_EVENT_HOST_LOST`) and goes
/// on as a group member of that group state, which names it.
///
/// Requirement: R-064
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_former_host_takes_the_group_state_that_names_another_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_requests.rs::the_former_host_takes_the_group_state_that_names_another_host";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for missed_update in [false, true] {
            let mut world = World::new(SEED);
            let (group, member) = group_with_lost_host(&mut world, TEST, suite, true)?;
            let host = group.host.clone();
            let before = state_of(&mut world, host.device)?;
            if missed_update {
                update_owner_key(&mut world, TEST, &group)?;
            }
            approve_alternate_naming(&mut world, TEST, &group, member.line)?;
            let mark = world.mark();
            release_alternate(&mut world, TEST, &group)?;
            let new_host = state_of(&mut world, member.device)?;
            let requests = owner_requests_to(&world, &group, mark, &host.reference);
            world.isolated.retain(|isolated| *isolated != Participant::Device(host.device));
            let mark = world.mark();
            for request in &requests {
                let _ = world.inject(Participant::Device(host.device), &request.from_address, request.bytes.clone())?;
            }
            settle_network(&mut world, TEST)?;
            former_host_follows(&mut world, TEST, &host, &before, &new_host, missed_update, mark)?;
        }
    }
    Ok(())
}

fn former_host_follows(
    world: &mut World,
    test: &str,
    host: &Member,
    before: &cpb_core_state,
    new_host: &cpb_core_state,
    missed_update: bool,
    mark: usize,
) -> Result<(), Failure> {
    let after = state_of(world, host.device)?;
    let lost = reported_kind(world, host.device, mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
    let epoch_changed = reported_kind(world, host.device, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
    let expected_epoch = if missed_update { before.epoch.checked_add(1) } else { Some(before.epoch) };
    check(
        world,
        required(
            test,
            &["R-064"],
            "format 11, 6.5",
            "the former host takes the owner key updates from its own epoch on (CPB_EVENT_EPOCH_CHANGED when there \
             is one) and the later group state that names another host: CPB_EVENT_HOST_LOST, role CPB_ROLE_MEMBER, \
             the group state number and epoch of the new host",
        ),
        &format!(
            "before: {}; after: {}; new host: {}; events: {}",
            describe(before),
            describe(&after),
            describe(new_host),
            event_kinds(world, Participant::Device(host.device), mark)
        ),
        lost && epoch_changed == missed_update
            && after.role == cpb_role::CPB_ROLE_MEMBER
            && after.group_state_number == new_host.group_state_number
            && Some(after.epoch) == expected_epoch
            && after.epoch == new_host.epoch,
    )
}

/// The group owner adds a bootstrapped device in an alternate group state that names it as host and
/// releases it: the device, which is not the host, answers the request with an empty list and takes
/// no group state from it.
///
/// Requirement: T-046
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_answers_with_an_empty_list() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_requests.rs::a_bootstrapped_device_answers_with_an_empty_list";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, BOOTSTRAPPED_NAME)?;
        let mark = world.mark();
        let call = world.request_admission_requests(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
        settle_network(&mut world, TEST)?;
        let (key, name) = world
            .tool_events_since(Participant::Tool(group.tool), mark)
            .iter()
            .find(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_ADMISSION_REQUEST.0)
            .map(|event| (event.admission_device_key.clone(), event.admission_display_name.clone()))
            .ok_or("the host gave the tool no admission request")?;
        world.isolated.push(Participant::Device(group.host.device));
        let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_ALTERNATE)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let (call, line) = world.draft_add_member(group.tool, &key, &name)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.draft_set_host(group.tool, line, HOST_MEMORY_UNKNOWN)?;
        step_ok(&world, TEST, "api.md 8", call)?;
        let call = world.approve_draft(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.1", call)?;
        settle_network(&mut world, TEST)?;
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let before = state_of(&mut world, device)?;
        let mark = world.mark();
        release_alternate(&mut world, TEST, &group)?;
        bootstrapped_answered_empty(&mut world, TEST, &group, device, &before, mark)?;
    }
    Ok(())
}

fn bootstrapped_answered_empty(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
    before: &cpb_core_state,
    mark: usize,
) -> Result<(), Failure> {
    let after = state_of(world, device)?;
    let sent = sent_kinds(world, device, mark);
    let accepted = reported_kind(world, device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    let answered = tool_reported(world, group, mark, cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED);
    let given = admission_requests_given(world, group, mark);
    check(
        world,
        required(
            test,
            &["T-046"],
            "format C.3, 11.3, 11.4",
            "a bootstrapped device answers an owner request it opens with one HostResponse with an empty list, \
             since it is not the host (the tool takes it with cpb_tool_receive and reports \
             CPB_TOOL_EVENT_REQUEST_ANSWERED and no admission request), \
             takes no group state from it and stays bootstrapped",
        ),
        &format!(
            "before: {}; after: {}; sent {sent:?}; events: {}; tool answered: {answered}, admission requests given: \
             {given}",
            describe(before),
            describe(&after),
            event_kinds(world, Participant::Device(device), mark)
        ),
        sent.iter().filter(|kind| **kind == HOST_RESPONSE).count() == 1
            && answered
            && given == 0
            && !accepted
            && after.role == before.role
            && after.group_state_number == before.group_state_number,
    )
}

/// The host after the group closure answers the tool's request for admission requests with those
/// it holds and takes no group state; a request sealed to the session it ended at the closure fails
/// to open and is discarded.
///
/// Requirement: T-049
/// Requirement: R-066
/// Requirement: R-067
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_after_the_closure_answers_and_takes_no_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_requests.rs::host_after_the_closure_answers_and_takes_no_group_state";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "bootstrapped device", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, BOOTSTRAPPED_NAME)?;
        let host = group.host.device;
        world.isolated.push(Participant::Device(host));
        let mark = world.mark();
        let call = world.request_admission_requests(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 11.3", call)?;
        settle_network(&mut world, TEST)?;
        let earlier = owner_requests_to(&world, &group, mark, &group.host.reference)
            .pop()
            .ok_or("the tool sealed no request to the host")?;
        world.isolated.retain(|isolated| *isolated != Participant::Device(host));
        let call = world.close_group(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        let closed = state_of(&mut world, host)?;
        step(
            &world,
            TEST,
            "format C.3, 6.6",
            "the host takes the group closure: role CPB_ROLE_HOST_AFTER_CLOSURE",
            &describe(&closed),
            closed.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE,
        )?;
        let claim = discard_claim(
            TEST,
            &["T-049"],
            "format C.3, 6.6, 11.1, 11.4",
            "the host after the group closure discards, unanswered, an owner request sealed to the session it ended \
             when it took the closure: it fails to open",
        );
        if !discards(&mut world, claim, host, &earlier.from_address, earlier.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-049 the host took a request sealed to its ended session")));
        }
        let call = world.start_session(host)?;
        step_ok(&world, TEST, "api.md 3.1, format C.3", call)?;
        settle_network(&mut world, TEST)?;
        closed_host_answers(&mut world, TEST, &group, &closed)?;
    }
    Ok(())
}

fn closed_host_answers(world: &mut World, test: &str, group: &Group, closed: &cpb_core_state) -> Result<(), Failure> {
    let host = group.host.device;
    let holds = holds_record(world, host, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
    let mark = world.mark();
    let call = world.request_admission_requests(group.tool)?;
    step_ok(world, test, "api.md 8, format 11.3", call)?;
    settle_network(world, test)?;
    let after = state_of(world, host)?;
    let sent = sent_kinds(world, host, mark);
    let answered = tool_reported(world, group, mark, cpb_tool_event_kind::CPB_TOOL_EVENT_REQUEST_ANSWERED);
    let given = admission_requests_given(world, group, mark);
    check(
        world,
        required(
            test,
            &["T-049"],
            "format C.3, 6.6, 11.3, 11.4",
            "the host after the group closure answers a request with an owner request authorization with one \
             HostResponse that holds the admission requests it keeps (CPB_TOOL_EVENT_ADMISSION_REQUEST for each, \
             CPB_TOOL_EVENT_REQUEST_ANSWERED), and takes no group state: its role, group state number and epoch stay",
        ),
        &format!(
            "admission request kept: {holds}; before: {}; after: {}; sent {sent:?}; tool answered: {answered}, \
             admission requests given: {given}",
            describe(closed),
            describe(&after)
        ),
        sent.iter().filter(|kind| **kind == HOST_RESPONSE).count() == 1
            && answered
            && (given > 0) == holds
            && after.role == closed.role
            && after.group_state_number == closed.group_state_number
            && after.epoch == closed.epoch,
    )
}
