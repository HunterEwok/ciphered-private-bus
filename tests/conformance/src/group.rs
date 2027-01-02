// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group in the simulator, built only through the commands of `include/cpb.h`: the host, on which the
//! group owner manages the group (api.md 8), group members and new devices, and the way to bring a device into each state of
//! format Appendix C.1. Every step checks what the text says the step gives; a step that fails ends
//! the test with a result line that names the step.

use std::collections::BTreeSet;

use cpb_simulator::device::Call;
use cpb_simulator::interface::EventDetail;
use cpb_simulator::{AdmissionRequest, DeviceConfig, IssuedCode, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_core_state, cpb_event_kind, cpb_role};

use crate::captured::CapturedDevice;
use crate::manage::{self, Change, KeyStore};
use crate::oracle::ensure_oracle;
use crate::reached::Role;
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
/// The display name the group owner gives the host.
pub const HOST_NAME: &[u8] = b"host";
/// The display name of the group.
pub const GROUP_NAME: &[u8] = b"group";

/// A device that a group state names, with what the tests need of it.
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

/// A group: its owner, its cipher suite, its host and the group members the group owner added.
#[derive(Clone, Debug)]
pub struct Group {
    /// The cipher suite.
    pub suite: cpb_cipher_suite,
    /// The position of the group owner in the world.
    pub owner: usize,
    /// The key store that holds the owner keys, if the captured devices' process holds them; the
    /// group owner of the world then holds none.
    pub store: Option<KeyStore>,
    /// The host.
    pub host: Member,
    /// The other group members, in the order the group owner added them.
    pub members: Vec<Member>,
    /// The group members that are captured devices (`crate::captured`), each with its position
    /// among the captured devices of the world.
    pub captured: Vec<Member>,
    /// The host, if it is a captured device; then `host.device` is its position among them.
    pub captured_host: Option<CapturedDevice>,
}

impl Group {
    /// The lines of every group member other than the host, captured or not.
    #[must_use]
    pub fn member_lines(&self) -> Vec<u16> {
        self.members.iter().chain(&self.captured).map(|member| member.line).collect()
    }

    /// What a core device is in the group as the group owner knows it; none for a device that is not in it.
    #[must_use]
    pub fn role_of(&self, device: usize) -> Option<Role> {
        if self.captured_host.is_none() && self.host.device == device {
            return Some(Role::Host);
        }
        self.members.iter().any(|member| member.device == device).then_some(Role::Member)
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

/// `device`, whose key the group state of the host does not name, begins a session. The host answers each session of
/// such a key once in each of its own sessions (format 7.6), so a device that lost the answer learns of its removal
/// in its next session.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn tell_of_the_removal_again(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let call = world.start_session(device)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    settle_network(world, test)
}

/// The state snapshot of a device.
///
/// # Errors
///
/// The device has no power or `cpb_core_get_state` failed.
pub fn state_of(world: &mut World, device: usize) -> Result<cpb_core_state, Failure> {
    Ok(world.devices.get_mut(device).ok_or("no such device")?.state()?)
}

/// The application data hash of the group state a device holds, as its snapshot shows it; empty while it
/// holds none (api.md 5.3).
#[must_use]
pub fn application_data_hash_of(state: &cpb_core_state) -> Vec<u8> {
    let hash = &state.application_data_hash;
    hash.bytes.iter().copied().take(usize::from(hash.length)).collect()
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
    epochs_told(world, participant, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED)
}

/// The epoch of each group state a participant reported as accepted since `mark`, in order.
#[must_use]
pub fn epochs_accepted(world: &World, participant: Participant, mark: usize) -> Vec<u16> {
    epochs_told(world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
}

/// The epochs that the events of `kind` a participant reported since `mark` tell, in order.
fn epochs_told(world: &World, participant: Participant, mark: usize, kind: cpb_event_kind) -> Vec<u16> {
    world
        .events_since(participant, mark)
        .iter()
        .filter(|event| event.kind == kind)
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

/// A host without a group state (format C.1, Section 11.2): a new device on which the group owner
/// created the group; it holds no session and sent nothing.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn created_group(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Group, Failure> {
    created_group_with(world, test, DeviceConfig::new(suite))
}

/// As `created_group`, with a host made with `config`, whose first cipher suite is the group's.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn created_group_with(world: &mut World, test: &str, config: DeviceConfig) -> Result<Group, Failure> {
    let suite = *config.cipher_suites.first().ok_or("the host supports no cipher suite")?;
    let owner = world.add_owner("group owner", suite);
    let keys = (world.confirming_key(owner, 0)?, world.confirming_key(owner, 1)?);
    created_group_of(world, test, config, (owner, None), keys)
}

/// As `created_group_with`, with a group owner of the world, or with the key store that holds its
/// keys, and the public confirming key of epoch 0 and recovery key.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn created_group_of(
    world: &mut World,
    test: &str,
    config: DeviceConfig,
    (owner, store): (usize, Option<KeyStore>),
    (confirming_key, recovery_key): (Vec<u8>, Vec<u8>),
) -> Result<Group, Failure> {
    let suite = *config.cipher_suites.first().ok_or("the host supports no cipher suite")?;
    let host = new_device_with(world, test, "host", config)?;
    let key = world.device_key(host)?;
    let reference = world.key_reference_of(host)?;
    let call = world.create_group(host, suite, &confirming_key, &recovery_key)?;
    step_ok(world, test, "api.md 8.2, format 11.2", call)?;
    settle_network(world, test)?;
    let role = state_of(world, host)?.role;
    step(
        world,
        test,
        "api.md 8.2, format 11.2, C.1",
        "once the recovery key proof is signed and the records are confirmed, the device that created the group \
         is a host without a group state",
        &format!("role {role:?}"),
        role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE,
    )?;
    let host = Member { device: host, key, reference, line: 0, name: HOST_NAME.to_vec() };
    Ok(Group { suite, owner, store, host, members: Vec::new(), captured: Vec::new(), captured_host: None })
}

/// Fills the empty draft of a group just created as api.md 8.2 says: the device itself, the greatest session lifetime and the display name of the group.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn draft_first_state(world: &mut World, test: &str, host: usize) -> Result<(), Failure> {
    let call = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.2", call)?;
    let (added, _) = world.draft_add_member(host, None, HOST_NAME)?;
    step_ok(world, test, "api.md 8.2", added)?;
    let call = world.draft_set_session_lifetime(host, GROUP_SESSION_LIFETIME_SECONDS)?;
    step_ok(world, test, "api.md 8.2", call)?;
    let call = world.draft_set_group_name(host, GROUP_NAME)?;
    step_ok(world, test, "api.md 8.2", call)
}

/// The group owner approves the first group state of a group just created (format 11.2, 11.3), which
/// names the device alone: it is then the host.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn approve_first_state(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    draft_first_state(world, test, host)?;
    let call = manage::approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)?;
    settle_network(world, test)?;
    let state = state_of(world, host)?;
    step(
        world,
        test,
        "format 6.7, 11.2, 11.3; api.md 7.1",
        "the device takes the first group state the group owner approved, which names it as host, and issues the \
         first group state certificate at once: its role is CPB_ROLE_HOST and it is ready",
        &format!("role {:?}, ready {}", state.role, state.ready),
        state.role == cpb_role::CPB_ROLE_HOST && state.ready,
    )
}

/// A group whose host holds the first group state and its first group state certificate: the
/// host (format C.1, Sections 6.7 and 11.2).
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
    let group = created_group_with(world, test, config)?;
    approve_first_state(world, test, &group)?;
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

/// The group owner reads the admission requests on the host and adds each device as a group member
/// with the display name it proposed, with permission for every line to send to every line, and approves the group state.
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

/// As `admit_held_devices`, without checking what the devices do with the group state: the group
/// owner approves it and the network settles.
///
/// # Errors
///
/// A step on the host did not give what the text says.
pub fn approve_held_devices(world: &mut World, test: &str, group: &mut Group) -> Result<Vec<Member>, Failure> {
    let added = approve_held_devices_in_flight(world, test, group)?;
    settle_network(world, test)?;
    Ok(added)
}

/// As `approve_held_devices`, with what the host sends of the approved group state still in flight.
///
/// # Errors
///
/// A step on the host did not give what the text says.
pub fn approve_held_devices_in_flight(
    world: &mut World,
    test: &str,
    group: &mut Group,
) -> Result<Vec<Member>, Failure> {
    let requests = held_admission_requests(world, group)?;
    step(
        world,
        test,
        "api.md 8.3, format 8.5",
        "the host gives the admission requests it holds, in the order of bootstrapping",
        &format!("{} admission requests", requests.len()),
        !requests.is_empty(),
    )?;
    let requests = one_for_each_device(requests);
    if group.captured_host.is_some() {
        let lines: Vec<_> = requests
            .iter()
            .map(|request| (request.device_key.clone(), request.proposed_display_name.clone()))
            .collect();
        manage::approve_on_captured_host(world, group, manage::admission_changes(&lines))?;
        let first = group.members.len().saturating_add(group.captured.len()).saturating_add(1);
        let added = (first..).zip(&requests).map(|(line, request)| (line, request.clone()));
        return add_admitted(world, group, added.collect());
    }
    let host = group.host.device;
    let call = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.3", call)?;
    let (found, host_line) = world.draft_find_member(host, &group.host.reference)?;
    step_ok(world, test, "api.md 8.3", found)?;
    group.host.line = host_line;
    let mut lines = Vec::new();
    for request in requests {
        let (call, line) = world.draft_add_member(host, Some(&request.code_number), &request.proposed_display_name)?;
        step_ok(world, test, "api.md 8.3", call)?;
        lines.push((usize::from(line), request));
    }
    let added = add_admitted(world, group, lines)?;
    let member_lines = group.member_lines();
    let lines = u16::try_from(member_lines.len().saturating_add(1)).map_err(|_| "too many members")?;
    // Each group member may send to every other line; the host's line has no permissions and no
    // line holds its own index (format 6.2).
    for sender in member_lines {
        let after_sender = sender.saturating_add(1);
        for (first, count) in [(0, sender), (after_sender, lines.saturating_sub(after_sender))] {
            if count > 0 {
                let call = world.draft_set_permissions(host, sender, first, count, true)?;
                step_ok(world, test, "api.md 8.3", call)?;
            }
        }
    }
    let call = manage::approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)?;
    Ok(added)
}

/// The admission requests the host of `group` holds; a captured host keeps none of them afterwards.
///
/// # Errors
///
/// The host has no power, or the process of the captured devices failed.
pub fn held_admission_requests(world: &mut World, group: &Group) -> Result<Vec<AdmissionRequest>, Failure> {
    match (&group.captured_host, &group.store) {
        (Some(host), Some(store)) => store.captured.take_admission_requests(world, host),
        _ => Ok(world.admission_requests(group.host.device)?.1),
    }
}

/// Each of `requests`, which a core host gave, has the note kept with its code: in the runs that call this the name that
/// the new device proposed.
///
/// # Errors
///
/// A request has another note.
pub fn has_the_notes(world: &World, test: &str, requests: &[AdmissionRequest]) -> Result<(), Failure> {
    let other = requests.iter().find(|request| request.code_note != request.proposed_display_name);
    step(
        world,
        test,
        "api.md 7.2",
        "cpb_core_get_admission_request gives the note the application kept with the code of the request, also after a \
         restart",
        &format!("another note: {other:?}"),
        other.is_none(),
    )
}

/// Of `requests`, the first one of each device key. A host can hold two of one device: it came with two codes, or a
/// captured host took its bootstrap acknowledgement twice. The group owner admits a key once: no two lines of a
/// group state have the same `member_key` (format 6.2).
#[must_use]
pub fn one_for_each_device(requests: Vec<AdmissionRequest>) -> Vec<AdmissionRequest> {
    let mut keys = BTreeSet::new();
    requests.into_iter().filter(|request| keys.insert(request.device_key.clone())).collect()
}

/// Puts the devices of `requests`, each with its line, among the group members of `group`; gives
/// those with a core.
pub(crate) fn add_admitted(
    world: &mut World,
    group: &mut Group,
    requests: Vec<(usize, AdmissionRequest)>,
) -> Result<Vec<Member>, Failure> {
    let mut added = Vec::new();
    for (line, request) in requests {
        let line = u16::try_from(line).map_err(|_| "a line index beyond its field")?;
        let (key, name) = (request.device_key, request.proposed_display_name);
        let device = (0..world.devices.len()).find(|position| world.device_key(*position).is_ok_and(|own| own == key));
        if let Some(device) = device {
            let reference = world.key_reference_of(device)?;
            added.push(Member { device, key, reference, line, name });
            continue;
        }
        let device = world
            .captured
            .iter()
            .position(|slot| slot.key_reference == request.device)
            .ok_or("an admission request names a device that is not in the world")?;
        group.captured.push(Member { device, key, reference: request.device, line, name });
    }
    group.members.extend(added.iter().cloned());
    Ok(added)
}

/// The group owner approves the next group state of `group`, with another session lifetime; the
/// messages stay in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn next_group_state_in_flight(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    manage::approve_in_flight(world, test, group, &[Change::SessionLifetime(NEXT_SESSION_LIFETIME_SECONDS)])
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
/// and admitted by the group owner, all ready.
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

#[cfg(test)]
mod tests {
    use cpb_simulator::AdmissionRequest;

    use super::one_for_each_device;

    fn request(device_key: &[u8], code_number: &[u8]) -> AdmissionRequest {
        AdmissionRequest {
            device: device_key.to_vec(),
            device_key: device_key.to_vec(),
            proposed_display_name: code_number.to_vec(),
            code_number: code_number.to_vec(),
            code_note: Vec::new(),
        }
    }

    #[test]
    fn a_device_is_admitted_by_its_first_request_alone() {
        let first = request(b"one device", b"first code");
        let other = request(b"another device", b"second code");
        let later = request(b"one device", b"third code");
        let held = vec![first.clone(), first.clone(), other.clone(), later];
        assert_eq!(one_for_each_device(held), [first, other]);
    }
}
