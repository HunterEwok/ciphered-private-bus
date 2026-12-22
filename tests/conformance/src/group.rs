// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group in the simulator, built only through the commands of `include/cpb.h`: the group owner's
//! tool, the host, group members and new devices, and the way to bring a device into each state of
//! format Appendix C.1. Every step checks what the text says the step gives; a step that fails ends
//! the test with a result line that names the step.

use cpb_simulator::device::Call;
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{DeviceConfig, GroupBinding, IssuedCode, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_core_state, cpb_draft_kind, cpb_event_kind, cpb_role, cpb_tool_event_kind};

use crate::oracle::ensure_oracle;
use crate::{Claim, Failure, Strength, check};

/// The most deliveries a step of the setup waits for before it calls the network quiet.
pub const SETTLE_STEPS: usize = 10_000;
/// How long a bootstrapping code of the setup stays open, in seconds.
pub const CODE_VALID_SECONDS: u32 = 600;
/// The greatest session lifetime of the first group state, in seconds: above every lifetime a test
/// sets a device to and every time a test lets pass within one session.
pub const GROUP_SESSION_LIFETIME_SECONDS: u32 = 86_400;
/// The greatest session lifetime of the next group state `next_group_state` makes, in seconds.
pub const NEXT_SESSION_LIFETIME_SECONDS: u32 = 1800;
/// The display name the tool gives the host.
pub const HOST_NAME: &[u8] = b"host";
/// The display name of the group.
pub const GROUP_NAME: &[u8] = b"group";

/// A device that a group state names, with what the tool needs of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its position in the world.
    pub device: usize,
    /// Its public device key.
    pub key: Vec<u8>,
    /// Its key reference.
    pub reference: Vec<u8>,
    /// Its line in the group state.
    pub line: u16,
    /// Its display name.
    pub name: Vec<u8>,
}

/// A group: its tool, its cipher suite, its host and the group members the tool added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The cipher suite.
    pub suite: cpb_cipher_suite,
    /// The position of the tool.
    pub tool: usize,
    /// The host, the first line of the group.
    pub host: Member,
    /// The other group members, in the order the tool added them.
    pub members: Vec<Member>,
    /// The group members that are captured devices (`crate::captured`), each with its position
    /// among the captured devices of the world.
    pub captured: Vec<Member>,
    /// Whether the host is a captured device; then `host.device` is its position among them.
    pub captured_host: bool,
}

impl Group {
    /// The lines of every group member other than the host, captured or not.
    #[must_use]
    pub fn member_lines(&self) -> Vec<u16> {
        self.members.iter().chain(&self.captured).map(|member| member.line).collect()
    }
}

/// Fails the test unless the library did what the text says a step of the setup gives.
///
/// # Errors
///
/// The step did not give what the text says.
pub fn step(
    world: &World,
    test: &str,
    section: &str,
    expected: &str,
    observed: &str,
    held: bool,
) -> Result<(), Failure> {
    let claim = Claim { test, requirements: &[], section, expected, strength: Strength::Required };
    check(world, claim, observed, held)
}

/// Fails the test unless a call returned `CPB_STATUS_OK`.
///
/// # Errors
///
/// The call returned another status.
pub fn step_ok(world: &World, test: &str, section: &str, call: Call) -> Result<(), Failure> {
    let expected = format!("{} returns CPB_STATUS_OK", call.function);
    step(world, test, section, &expected, &format!("{} returned {:?}", call.function, call.status), call.is_ok())
}

/// The state snapshot of a device.
///
/// # Errors
///
/// The device has no power or `cpb_core_get_state` failed.
pub fn state_of(world: &mut World, device: usize) -> Result<cpb_core_state, Failure> {
    Ok(world.devices.get_mut(device).ok_or("no such device")?.state()?)
}

/// Whether a participant reported an event of `kind` since `mark`.
#[must_use]
pub fn reported(world: &World, participant: Participant, mark: usize, kind: cpb_event_kind) -> bool {
    world.events_since(participant, mark).iter().any(|event| event.kind == kind)
}

/// The epochs that the `CPB_EVENT_EPOCH_CHANGED` events a participant reported since `mark` name,
/// in the order it reported them; an event without the group state member gives none.
#[must_use]
pub fn epochs_changed_to(world: &World, participant: Participant, mark: usize) -> Vec<u16> {
    world
        .events_since(participant, mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_EPOCH_CHANGED)
        .filter_map(|event| match event.detail {
            EventDetail::GroupState { epoch, .. } => Some(epoch),
            _ => None,
        })
        .collect()
}

/// The kinds of the events a participant reported since `mark`, for a result line.
#[must_use]
pub fn event_kinds(world: &World, participant: Participant, mark: usize) -> String {
    let kinds: Vec<String> =
        world.events_since(participant, mark).iter().map(|event| format!("{:?}", event.kind)).collect();
    if kinds.is_empty() { "no event".to_owned() } else { kinds.join(", ") }
}

/// Adds a device and starts it as api.md 3.1 says, with a device key made in the library and a
/// first session: a new device (format C.1).
///
/// # Errors
///
/// A step of the start did not return `CPB_STATUS_OK`.
pub fn new_device(world: &mut World, test: &str, name: &str, suite: cpb_cipher_suite) -> Result<usize, Failure> {
    new_device_with(world, test, name, DeviceConfig::new(suite))
}

/// As `new_device`, with a core made with `config`; the key is of its first cipher suite.
///
/// # Errors
///
/// A step of the start did not return `CPB_STATUS_OK`.
pub fn new_device_with(world: &mut World, test: &str, name: &str, config: DeviceConfig) -> Result<usize, Failure> {
    ensure_oracle(world, test);
    let suite = config.cipher_suites.first().copied();
    let device = world.add_device(name, config);
    let started = world.start_device(device, Start { generate_key: suite, ..Start::default() })?;
    step_ok(world, test, "api.md 3.1", started)?;
    Ok(device)
}

/// Delivers what is in flight until the network is quiet, without moving the time.
///
/// # Errors
///
/// A participant broke a rule of the interface, or the network never went quiet.
pub fn settle_network(world: &mut World, test: &str) -> Result<(), Failure> {
    world.run_messages(SETTLE_STEPS)?;
    let quiet = world.network.is_empty();
    step(
        world,
        test,
        "api.md 3.2",
        "the exchange ends: after the messages in flight are delivered, nothing more is sent",
        &format!("{} messages still in flight after {SETTLE_STEPS} deliveries", world.network.len()),
        quiet,
    )
}

/// Gives the draft of a new group what the tool has no default for (api.md 8): the name of the group
/// and the greatest session lifetime.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn set_first_draft(world: &mut World, test: &str, tool: usize) -> Result<(), Failure> {
    let call = world.draft_set_group_name(tool, GROUP_NAME)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_session_lifetime(tool, GROUP_SESSION_LIFETIME_SECONDS)?;
    step_ok(world, test, "api.md 8", call)
}

/// The first host up to the full group state: the tool exists and has created the group, the
/// device took the cipher suite and the Group with `cpb_core_bind_group` and announced a session;
/// the tool's owner request is in flight, not delivered. The host is then a first host without a
/// group state (format C.1, Section 11.1).
///
/// # Errors
///
/// A step did not give what the text says.
pub fn bound_first_host(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Group, Failure> {
    bound_first_host_with(world, test, DeviceConfig::new(suite))
}

/// As `bound_first_host`, with a host made with `config`, whose first cipher suite is the group's.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn bound_first_host_with(world: &mut World, test: &str, config: DeviceConfig) -> Result<Group, Failure> {
    ensure_oracle(world, test);
    let suite = *config.cipher_suites.first().ok_or("the host supports no cipher suite")?;
    let tool = world.add_tool("tool", suite);
    let call = world.start_tool(tool)?;
    step_ok(world, test, "api.md 8", call)?;
    let host = new_device_with(world, test, "host", config)?;
    let key = world.device_key(host)?;
    let reference = world.key_reference_of(host)?;
    let call = world.create_group(tool, &key, HOST_NAME)?;
    step_ok(world, test, "api.md 8, format 11.1", call)?;
    set_first_draft(world, test, tool)?;
    let call = world.approve_draft(tool)?;
    step_ok(world, test, "api.md 8", call)?;
    let binding: GroupBinding = world.group_of_tool(tool)?;
    let call = world.bind_group(host, &binding)?;
    step_ok(world, test, "api.md 8, format 11.1", call)?;
    let call = world.start_session(host)?;
    step_ok(world, test, "api.md 3.1, format 11.1", call)?;
    let host = Member { device: host, key, reference, line: 0, name: HOST_NAME.to_vec() };
    Ok(Group { suite, tool, host, members: Vec::new(), captured: Vec::new(), captured_host: false })
}

/// A group whose host holds the first group state and its first group state certificate: the
/// host (format C.1, Sections 6.7 and 11.1).
///
/// # Errors
///
/// A step did not give what the text says.
pub fn hosted_group(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Group, Failure> {
    hosted_group_with(world, test, DeviceConfig::new(suite))
}

/// As `hosted_group`, with a host made with `config`.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn hosted_group_with(world: &mut World, test: &str, config: DeviceConfig) -> Result<Group, Failure> {
    let group = bound_first_host_with(world, test, config)?;
    settle_network(world, test)?;
    let state = state_of(world, group.host.device)?;
    step(
        world,
        test,
        "format 6.7, 11.1; api.md 7.1",
        "the first host takes the full group state the tool seals to its session and issues the first group state \
         certificate at once: its role is CPB_ROLE_HOST and it is ready",
        &format!("role {:?}, ready {}", state.role, state.ready),
        state.role == cpb_role::CPB_ROLE_HOST && state.ready,
    )?;
    Ok(group)
}

/// Bootstraps a new device with a code the host issues (format 8.1 to 8.4, 9.9): afterwards the
/// device is bootstrapped and the host holds its admission request (format C.1).
///
/// # Errors
///
/// A step did not give what the text says.
pub fn bootstrap_with_host_code(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
    proposed_name: &[u8],
) -> Result<IssuedCode, Failure> {
    let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
    let mark = world.mark();
    let call = world.start_bootstrapping(device, &code.code, proposed_name)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    settle_network(world, test)?;
    let device_participant = Participant::Device(device);
    let host_participant = Participant::Device(group.host.device);
    let bootstrapped = reported(world, device_participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    let held = reported(world, host_participant, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
    let observed = format!(
        "new device: {}; host: {}",
        event_kinds(world, device_participant, mark),
        event_kinds(world, host_participant, mark)
    );
    step(
        world,
        test,
        "api.md 7.2, format 8.3, 8.4, 9.9",
        "the new device reports CPB_EVENT_BOOTSTRAPPED and the host CPB_EVENT_ADMISSION_REQUEST_HELD",
        &observed,
        bootstrapped && held,
    )?;
    Ok(code)
}

/// The tool asks the host for its admission requests and adds each device it gets as a group
/// member, with permission for every line to send to every line, and approves the group state.
/// Gives the members it added, in the order of the admission requests.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn admit_held_devices(world: &mut World, test: &str, group: &mut Group) -> Result<Vec<Member>, Failure> {
    let mark = world.mark();
    let added = approve_held_devices(world, test, group)?;
    for member in &added {
        let participant = Participant::Device(member.device);
        let accepted = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let ready = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_READY);
        let observed = event_kinds(world, participant, mark);
        step(
            world,
            test,
            "format 9.7, 6.7; api.md A.2",
            "the bootstrapped device takes the group state update packet that names it: it reports \
             CPB_EVENT_GROUP_STATE_ACCEPTED and, with the group state certificate in it, CPB_EVENT_READY",
            &observed,
            accepted && ready,
        )?;
    }
    Ok(added)
}

/// As `admit_held_devices`, without checking what the devices do with the group state: the tool
/// approves it and the network settles.
///
/// # Errors
///
/// A step of the tool did not give what the text says.
pub fn approve_held_devices(world: &mut World, test: &str, group: &mut Group) -> Result<Vec<Member>, Failure> {
    let added = approve_held_devices_in_flight(world, test, group)?;
    settle_network(world, test)?;
    Ok(added)
}

/// As `approve_held_devices`, with what the tool sends for the approved group state still in flight.
///
/// # Errors
///
/// A step of the tool did not give what the text says.
pub fn approve_held_devices_in_flight(
    world: &mut World,
    test: &str,
    group: &mut Group,
) -> Result<Vec<Member>, Failure> {
    let tool = Participant::Tool(group.tool);
    let mark = world.mark();
    let call = world.request_admission_requests(group.tool)?;
    step_ok(world, test, "api.md 8, format 11.3", call)?;
    settle_network(world, test)?;
    let requests: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = world
        .tool_events_since(tool, mark)
        .iter()
        .filter(|event| event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_ADMISSION_REQUEST.0)
        .map(|event| {
            (event.admission_device.clone(), event.admission_device_key.clone(), event.admission_display_name.clone())
        })
        .collect();
    step(
        world,
        test,
        "api.md 8, format 8.5, 11.4",
        "the host answers with the admission requests it holds: the tool reports CPB_TOOL_EVENT_ADMISSION_REQUEST",
        &format!("{} admission requests", requests.len()),
        !requests.is_empty(),
    )?;
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let (found, host_line) = world.draft_find_member(group.tool, &group.host.reference)?;
    step_ok(world, test, "api.md 8", found)?;
    group.host.line = host_line;
    let mut added = Vec::new();
    for (reference, key, name) in requests {
        let (call, line) = world.draft_add_member(group.tool, &key, &name)?;
        step_ok(world, test, "api.md 8", call)?;
        let device = (0..world.devices.len())
            .find(|position| world.key_reference_of(*position).is_ok_and(|own| own == reference));
        if let Some(device) = device {
            added.push(Member { device, key, reference, line, name });
            continue;
        }
        let captured = world
            .captured
            .iter()
            .position(|slot| slot.key_reference == reference)
            .ok_or("an admission request names a device that is not in the world")?;
        group.captured.push(Member { device: captured, key, reference, line, name });
    }
    group.members.extend(added.iter().cloned());
    let member_lines = group.member_lines();
    let lines = u16::try_from(member_lines.len().saturating_add(1)).map_err(|_| "too many members")?;
    // Each group member may send to every other line; the host's line has no permissions and no
    // line holds its own index (format 6.2).
    for sender in member_lines {
        let after_sender = sender.saturating_add(1);
        for (first, count) in [(0, sender), (after_sender, lines.saturating_sub(after_sender))] {
            if count > 0 {
                let call = world.draft_set_permissions(group.tool, sender, first, count, true)?;
                step_ok(world, test, "api.md 8", call)?;
            }
        }
    }
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    Ok(added)
}

/// The tool approves the next group state of `group`, with another session lifetime; the messages
/// stay in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn next_group_state_in_flight(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_session_lifetime(group.tool, NEXT_SESSION_LIFETIME_SECONDS)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)
}

/// As `next_group_state_in_flight`, and the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn next_group_state(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    next_group_state_in_flight(world, test, group)?;
    settle_network(world, test)
}

/// A group with its host and `count` group members, each bootstrapped with a code the host issued
/// and admitted by the tool, all ready.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn group_with_members(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    count: usize,
) -> Result<Group, Failure> {
    let mut group = hosted_group(world, test, suite)?;
    for number in 1..=count {
        let name = format!("member {number}");
        let device = new_device(world, test, &name, suite)?;
        bootstrap_with_host_code(world, test, &group, device, name.as_bytes())?;
    }
    if count > 0 {
        admit_held_devices(world, test, &mut group)?;
    }
    Ok(group)
}

/// Each group member begins a new session (api.md 3.1, format 7.1), so that it announces itself
/// with its line to the devices a permission links it with and holds their sessions in turn
/// (format 7.2, 7.5); afterwards every group member is ready again.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn begin_member_sessions(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let mark = world.mark();
    for member in &group.members {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1, 4.3", call)?;
        settle_network(world, test)?;
    }
    for member in &group.members {
        let participant = Participant::Device(member.device);
        let observed = event_kinds(world, participant, mark);
        let started = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        let ready = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_READY);
        step(
            world,
            test,
            "format 7.1, 9.6; api.md A.2",
            "a group member that begins a session reports CPB_EVENT_SESSION_STARTED and, once the host's \
             certificate packet comes, CPB_EVENT_READY",
            &observed,
            started && ready,
        )?;
    }
    Ok(())
}
