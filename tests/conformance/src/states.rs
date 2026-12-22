// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The device states of format Appendix C.1, each reached through the interface, and the check
//! that a device discarded an input and changed nothing (format 3.5, api.md 4.1).

use std::collections::BTreeMap;

use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_status, cpb_stop_reason,
};

use crate::catalog::remove_member_and_tell_it;
use crate::group::{
    Group, approve_held_devices, bootstrap_with_host_code, bound_first_host, event_kinds, group_with_members,
    hosted_group, hosted_group_with, new_device, reported, settle_network, state_of, step, step_ok,
};
use crate::observe::{confirm_all_but, holds_record, sent_kinds};
use crate::{Claim, Failure, Strength, record};

/// A host limit that no group of these tests fits in: the host is named for more group members
/// than its limits hold (api.md 7.1).
pub const TOO_FEW_HOSTED_MEMBERS: u32 = 1;
/// How many group members a host with too few places is given.
pub const MEMBERS_BEYOND_LIMIT: usize = 2;

/// A state of format Appendix C.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceState {
    /// Outside any group.
    NewDevice,
    /// Given the cipher suite and the Group, without the first group state.
    FirstHostWithoutGroupState,
    /// Took a bootstrap packet; no group state names it yet.
    Bootstrapped,
    /// A group member in a session in which it holds no group state certificate yet.
    MemberWithoutCertificate,
    /// A group member that holds a group state certificate of its group state.
    Member,
    /// The host of a group state it could not certify.
    HostWithoutCertificate,
    /// The host.
    Host,
    /// The host that took the group closure.
    HostAfterClosure,
    /// Takes no further step.
    Stopped,
}

impl DeviceState {
    /// Every state, in the order of C.1.
    pub const ALL: [Self; 9] = [
        Self::NewDevice,
        Self::FirstHostWithoutGroupState,
        Self::Bootstrapped,
        Self::MemberWithoutCertificate,
        Self::Member,
        Self::HostWithoutCertificate,
        Self::Host,
        Self::HostAfterClosure,
        Self::Stopped,
    ];

    /// The name C.1 gives the state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NewDevice => "New device",
            Self::FirstHostWithoutGroupState => "First host without a group state",
            Self::Bootstrapped => "Bootstrapped",
            Self::MemberWithoutCertificate => "Group member without a group state certificate",
            Self::Member => "Group member",
            Self::HostWithoutCertificate => "Host without a group state certificate",
            Self::Host => "Host",
            Self::HostAfterClosure => "Host after the group closure",
            Self::Stopped => "Stopped",
        }
    }
}

/// A device brought into a state, in a group whose tool and host the test can use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// The group around it.
    pub group: Group,
    /// The device in the state.
    pub device: usize,
    /// The state.
    pub state: DeviceState,
    /// The messages in flight when the device reached the state, held back undelivered.
    pub held: Vec<Envelope>,
}

/// Brings a device into `state` (format C.1, "Enters it by"), in a group of `suite`.
///
/// - New device: a started device outside the hosted group.
/// - First host without a group state: the bound first host; the tool's owner request is held.
/// - Bootstrapped: a device bootstrapped with a code of the host and not admitted.
/// - Group member without a group state certificate: a ready group member that began a new
///   session; its announcement and all that follows are held.
/// - Group member: a ready group member of a group with two.
/// - Host without a group state certificate: a host whose limits hold fewer group members than
///   the group state the tool approves names (api.md 7.1).
/// - Host: the host of a group with two group members.
/// - Host after the group closure: that host, after the tool closed the group.
/// - Stopped: a group member that the tool removed, after the host's group state update packet
///   that shows it absent (api.md 7.4).
///
/// # Errors
///
/// A step did not give what the text says.
pub fn reach(world: &mut World, test: &str, state: DeviceState, suite: cpb_cipher_suite) -> Result<Subject, Failure> {
    let subject = match state {
        DeviceState::NewDevice => {
            let group = hosted_group(world, test, suite)?;
            let device = new_device(world, test, "new device", suite)?;
            settle_network(world, test)?;
            Subject { group, device, state, held: Vec::new() }
        }
        DeviceState::FirstHostWithoutGroupState => {
            let group = bound_first_host(world, test, suite)?;
            let held = world.take_in_flight();
            let device = group.host.device;
            Subject { group, device, state, held }
        }
        DeviceState::Bootstrapped => {
            let group = hosted_group(world, test, suite)?;
            let device = new_device(world, test, "bootstrapped device", suite)?;
            bootstrap_with_host_code(world, test, &group, device, b"bootstrapped device")?;
            Subject { group, device, state, held: Vec::new() }
        }
        DeviceState::MemberWithoutCertificate => {
            let group = group_with_members(world, test, suite, 2)?;
            let device = group.members.first().ok_or("the group has no member")?.device;
            let call = world.start_session(device)?;
            step_ok(world, test, "api.md 3.1, 4.3", call)?;
            let held = world.take_in_flight();
            Subject { group, device, state, held }
        }
        DeviceState::Member => {
            let group = group_with_members(world, test, suite, 2)?;
            let device = group.members.first().ok_or("the group has no member")?.device;
            Subject { group, device, state, held: Vec::new() }
        }
        DeviceState::HostWithoutCertificate => host_without_certificate(world, test, suite)?,
        DeviceState::Host => {
            let group = group_with_members(world, test, suite, 2)?;
            let device = group.host.device;
            Subject { group, device, state, held: Vec::new() }
        }
        DeviceState::HostAfterClosure => {
            let group = group_with_members(world, test, suite, 2)?;
            let call = world.close_group(group.tool)?;
            step_ok(world, test, "api.md 8, format 6.6", call)?;
            settle_network(world, test)?;
            let device = group.host.device;
            Subject { group, device, state, held: Vec::new() }
        }
        DeviceState::Stopped => {
            let mut group = group_with_members(world, test, suite, 2)?;
            let member = group.members.first().cloned().ok_or("the group has no member")?;
            remove_member_and_tell_it(world, test, &mut group, &member)?;
            Subject { group, device: member.device, state, held: Vec::new() }
        }
    };
    expect_state(world, test, subject.device, subject.state)?;
    Ok(subject)
}

fn host_without_certificate(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Subject, Failure> {
    let mut config = DeviceConfig::new(suite);
    config.limits.max_hosted_members = TOO_FEW_HOSTED_MEMBERS;
    let mut group = hosted_group_with(world, test, config)?;
    for number in 1..=MEMBERS_BEYOND_LIMIT {
        let name = format!("member {number}");
        let device = new_device(world, test, &name, suite)?;
        bootstrap_with_host_code(world, test, &group, device, name.as_bytes())?;
    }
    let mark = world.mark();
    approve_held_devices(world, test, &mut group)?;
    let host = Participant::Device(group.host.device);
    step(
        world,
        test,
        "api.md 7.1, A.2",
        "a host whose limits cannot hold the group it is named to host reports CPB_EVENT_HOST_NEEDS_MEMORY",
        &event_kinds(world, host, mark),
        reported(world, host, mark, cpb_event_kind::CPB_EVENT_HOST_NEEDS_MEMORY),
    )?;
    let device = group.host.device;
    Ok(Subject { group, device, state: DeviceState::HostWithoutCertificate, held: Vec::new() })
}

/// The roles of the state snapshot that each state shows (api.md 5.3, `cpb_role`).
fn expected_role(state: DeviceState) -> (cpb_role, Option<bool>) {
    use cpb_role;
    match state {
        DeviceState::NewDevice => (cpb_role::CPB_ROLE_OUTSIDE, None),
        // The header's words for NEW_DEVICE, "knows the group, but no group state names it yet",
        // hold for a first host that bound the Group and holds no group state; OUTSIDE is "no group
        // yet".
        DeviceState::FirstHostWithoutGroupState | DeviceState::Bootstrapped => (cpb_role::CPB_ROLE_NEW_DEVICE, None),
        DeviceState::MemberWithoutCertificate => (cpb_role::CPB_ROLE_MEMBER, Some(false)),
        DeviceState::Member => (cpb_role::CPB_ROLE_MEMBER, Some(true)),
        DeviceState::HostWithoutCertificate => (cpb_role::CPB_ROLE_HOST, Some(false)),
        DeviceState::Host => (cpb_role::CPB_ROLE_HOST, Some(true)),
        DeviceState::HostAfterClosure => (cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE, None),
        // A stopped device of any former role is not ready (and not suspended, which the
        // simulator holds of every snapshot).
        DeviceState::Stopped => (cpb_role::CPB_ROLE_STOPPED, Some(false)),
    }
}

/// Checks that `device` shows itself in `expected_state`: its role and whether it is ready.
///
/// # Errors
///
/// It shows another state, or has no power.
pub fn expect_state(world: &mut World, test: &str, device: usize, expected_state: DeviceState) -> Result<(), Failure> {
    let state = state_of(world, device)?;
    let (role, ready) = expected_role(expected_state);
    let expected = match ready {
        Some(ready) => format!("a device in the state {} shows {role:?} and ready {ready}", expected_state.name()),
        None => format!("a device in the state {} shows {role:?}", expected_state.name()),
    };
    let held = state.role == role && ready.is_none_or(|ready| state.ready == ready);
    let observed = format!("role {:?}, ready {}", state.role, state.ready);
    step(world, test, "api.md 5.3, format C.1", &expected, &observed, held)
}

/// A device that took a message since `mark` stops for `reason`: it shows the role and the reason,
/// reports `CPB_EVENT_STOPPED` once with that reason, keeps the record of `kept` and sends nothing.
/// After a power loss and a start it is still stopped for it and sends nothing (format 9.8, api.md
/// 3.2).
///
/// # Errors
///
/// It did not, or has no power.
pub fn stops_for_good(
    world: &mut World,
    test: &str,
    device: usize,
    mark: usize,
    reason: cpb_stop_reason,
    kept: cpb_record_kind,
) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    let state = state_of(world, device)?;
    let reasons = stop_reasons(world, device, mark);
    let holds = holds_record(world, device, kept);
    let sent = world.sent_since(participant, mark).len();
    step(
        world,
        test,
        "format 9.8, C.1; api.md 5.3, A.2",
        &format!(
            "the device stops: role CPB_ROLE_STOPPED with {reason:?}, one CPB_EVENT_STOPPED with that reason, the \
             record {kept:?}, no message sent"
        ),
        &format!(
            "role {:?}, stop reason {:?}; reasons of the events {reasons:?}; record held {holds}; {sent} messages",
            state.role, state.stop_reason
        ),
        state.role == cpb_role::CPB_ROLE_STOPPED
            && state.stop_reason == reason
            && reasons == [reason.0]
            && holds
            && sent == 0,
    )?;
    stays_stopped(world, test, device, reason)
}

/// With every write held: a device that took a message since `mark` asks to write the record of
/// `kind` and, until that write is confirmed, whatever else is, reports no event of `acting` and sends
/// no message `depends` says would hang on it (api.md 5.2). The writes left stay unconfirmed.
///
/// # Errors
///
/// It did not, or a participant broke a rule of the interface.
pub fn waits_for_the_write(
    world: &mut World,
    test: &str,
    (device, mark): (usize, usize),
    (kind, acting): (cpb_record_kind, cpb_event_kind),
    depends: impl Fn(cpb_message_kind) -> bool,
) -> Result<(), Failure> {
    let asked = confirm_all_but(world, device, kind)?;
    let participant = Participant::Device(device);
    let sent: Vec<cpb_message_kind> =
        sent_kinds(world, device, mark).into_iter().filter(|kind| depends(*kind)).collect();
    step(
        world,
        test,
        "api.md 5.2",
        &format!(
            "the device asks to write {kind:?} and until the application confirms that write reports no {acting:?} \
             and sends nothing that depends on the record"
        ),
        &format!(
            "asked: {asked}; events: {}; sent of what depends on it: {sent:?}",
            event_kinds(world, participant, mark)
        ),
        asked && !reported(world, participant, mark, acting) && sent.is_empty(),
    )
}

/// The reasons of the `CPB_EVENT_STOPPED` a device reported since `mark`, in order.
#[must_use]
pub fn stop_reasons(world: &World, device: usize, mark: usize) -> Vec<u32> {
    world
        .events_since(Participant::Device(device), mark)
        .iter()
        .filter_map(|event| match event.detail {
            EventDetail::Stopped { reason } => Some(reason),
            _ => None,
        })
        .collect()
}

/// A stopped device, after a power loss and a start, is still stopped for `reason` and sends
/// nothing.
///
/// # Errors
///
/// It did not, or has no power.
pub fn stays_stopped(world: &mut World, test: &str, device: usize, reason: cpb_stop_reason) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    world.lose_power(device)?;
    let mark = world.mark();
    let call = world.start_device(device, Start::default())?;
    settle_network(world, test)?;
    let state = state_of(world, device)?;
    let sent = world.sent_since(participant, mark).len();
    step(
        world,
        test,
        "format 9.8, C.1; api.md 3.1",
        &format!("after a restart the device is still stopped with {reason:?} and sends nothing"),
        &format!(
            "start {:?}; role {:?}, stop reason {:?}; {sent} messages",
            call.status, state.role, state.stop_reason
        ),
        state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == reason && sent == 0,
    )
}

/// What a device shows of another whose session it holds (api.md 5.3, `cpb_peer_state`), without the
/// time of its last message, its addresses and its display name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerView {
    /// The status of `cpb_core_get_peer`.
    pub status: cpb_status,
    /// Its key reference.
    pub device: Vec<u8>,
    /// Whether it is the host, whether the device may send to it and receive from it, and whether it
    /// is suspended, its key revoked and its key kept as copied.
    pub marks: [bool; 6],
    /// The boot count of its session.
    pub boot_count: u32,
}

/// The devices whose sessions a device holds, in the order it gives them.
fn peers_of(world: &mut World, device: usize, count: u32) -> Result<Vec<PeerView>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let mut peers = Vec::new();
    for position in 0..count {
        let (call, peer) = holder.peer(position)?;
        peers.push(PeerView {
            status: call.status,
            device: peer.device.bytes.iter().copied().take(usize::from(peer.device.length)).collect(),
            marks: [
                peer.is_host,
                peer.may_send_to,
                peer.may_receive_from,
                peer.suspended,
                peer.key_revoked,
                peer.key_copied,
            ],
            boot_count: peer.boot_count,
        });
    }
    Ok(peers)
}

/// What a device shows of itself: its snapshot, the devices whose sessions it holds, and its
/// records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The state snapshot, without the time of the last message from each device.
    pub state: (cpb_role, cpb_stop_reason, u16, u32, u32, u32, bool, bool, u64, u32),
    /// The devices whose sessions it holds.
    pub peers: Vec<PeerView>,
    /// The records the device holds.
    pub records: BTreeMap<RecordName, Record>,
    /// The writes it asked for so far.
    pub writes: u64,
}

/// The snapshot of a device now.
///
/// # Errors
///
/// The device has no power or `cpb_core_get_state` failed.
pub fn snapshot(world: &mut World, device: usize) -> Result<Snapshot, Failure> {
    let state: cpb_core_state = state_of(world, device)?;
    let peers = peers_of(world, device, state.peer_count)?;
    let holder = world.devices.get(device).ok_or("no such device")?;
    Ok(Snapshot {
        state: (
            state.role,
            state.stop_reason,
            state.epoch,
            state.group_state_number,
            state.host_number,
            state.boot_count,
            state.ready,
            state.suspended,
            state.state_version,
            state.peer_count,
        ),
        peers,
        records: holder.store.records().map(|(name, record)| (*name, record.clone())).collect(),
        writes: holder.store.writes(),
    })
}

/// Gives a device `bytes` from `from_address` and records whether it discarded them and changed
/// nothing: `cpb_core_receive` returns `CPB_STATUS_DISCARDED`, the device queues a log record, sends
/// nothing, asks for no signature, reports no event, asks to write nothing, and its snapshot and
/// records stay as they were (format 3.5, api.md 4.1). Gives whether that held, for a test that checks many inputs and fails once.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn discards(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    from_address: &[u8],
    bytes: Vec<u8>,
) -> Result<bool, Failure> {
    discards_naming_one_of(world, claim, device, from_address, bytes, &[])
}

/// As `discards`, and the device's log names `check` among the checks the message failed (api.md
/// A.6).
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn discards_naming(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    from_address: &[u8],
    bytes: Vec<u8>,
    check: cpb_check,
) -> Result<bool, Failure> {
    discards_naming_one_of(world, claim, device, from_address, bytes, &[check])
}

/// As `discards_naming`, for a message that breaks several rules at once, where the text does not say
/// which the device finds first: its log names one of `checks`, which may be empty for any.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn discards_naming_one_of(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    from_address: &[u8],
    bytes: Vec<u8>,
    allowed: &[cpb_check],
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = world.inject(participant, from_address, bytes)?;
    let after = snapshot(world, device)?;
    let sent = world.sent_since(participant, mark).len();
    let events = event_kinds(world, participant, mark);
    let signatures = world.signature_requests_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
    // Every discarded message queues a log record (api.md 4.1), also where the text gives no check.
    let named = !checks.is_empty() && (allowed.is_empty() || allowed.iter().any(|check| checks.contains(check)));
    let quiet = sent == 0 && signatures == 0 && world.events_since(participant, mark).is_empty();
    let held = call.status == cpb_status::CPB_STATUS_DISCARDED && quiet && before == after && named;
    let observed = format!(
        "{} returned {:?}; checks {checks:?}; sent {sent}; signature requests {signatures}; events: {events}; \
         snapshot and records unchanged: {}",
        call.function,
        call.status,
        before == after
    );
    record(world, claim, &observed, held)?;
    Ok(held)
}

/// As `discards`, for a message the text says the device takes nothing from without naming it a
/// discard: whatever status `cpb_core_receive` returns, the device sends nothing, asks for no
/// signature, reports no event,
/// asks to write nothing, and its snapshot and records stay as they were.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn takes_nothing(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    from_address: &[u8],
    bytes: Vec<u8>,
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = world.inject(participant, from_address, bytes)?;
    let after = snapshot(world, device)?;
    let sent = world.sent_since(participant, mark).len();
    let events = event_kinds(world, participant, mark);
    let signatures = world.signature_requests_since(participant, mark).len();
    let held = sent == 0 && signatures == 0 && world.events_since(participant, mark).is_empty() && before == after;
    let observed = format!(
        "{} returned {:?}; sent {sent}; signature requests {signatures}; events: {events}; snapshot and records \
         unchanged: {}",
        call.function,
        call.status,
        before == after
    );
    record(world, claim, &observed, held)?;
    Ok(held)
}

/// Gives a device an announcement of a session before the one it holds, and records whether it sends back
/// the announcement it holds and does nothing else: one message, alone and byte for byte one of
/// `held`, of whatever kind; no signature request, no event, no write, and its snapshot and records
/// stay as they were (format 7.3, 7.5).
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn sends_back(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    from_address: &[u8],
    older: Vec<u8>,
    held: &[Vec<u8>],
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    world.inject(participant, from_address, older)?;
    let after = snapshot(world, device)?;
    let sent: Vec<Vec<u8>> =
        world.sent_since(participant, mark).iter().map(|envelope| envelope.bytes.clone()).collect();
    let kinds: Vec<_> = sent.iter().map(|bytes| message_kind(bytes)).collect();
    let returned = matches!(sent.as_slice(), [only] if held.contains(only));
    let signatures = world.signature_requests_since(participant, mark).len();
    let quiet = signatures == 0 && world.events_since(participant, mark).is_empty() && before == after;
    let observed = format!(
        "sent {kinds:?}, one of the {} announcements it may hold alone: {returned}; signature requests {signatures}; \
         events: {}; snapshot and records unchanged: {}",
        held.len(),
        event_kinds(world, participant, mark),
        before == after
    );
    record(world, claim, &observed, returned && quiet)?;
    Ok(returned && quiet)
}

/// Gives a host an owner request it opens but takes nothing from (format 11.4 and the row
/// "Host" of C.3): `cpb_core_receive` does not return `CPB_STATUS_DISCARDED`, since the host answers
/// (format 3.5), nor an error; it sends exactly one message, a `HostResponse`, reports no event,
/// asks for no signature, and its snapshot and records stay as they were. Records whether that held;
/// gives the response when it did.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn answers_and_takes_nothing(
    world: &mut World,
    claim: Claim<'_>,
    host: usize,
    from_address: &[u8],
    request: Vec<u8>,
) -> Result<Option<Vec<u8>>, Failure> {
    let before = snapshot(world, host)?;
    let mark = world.mark();
    let participant = Participant::Device(host);
    let call = world.inject(participant, from_address, request)?;
    let after = snapshot(world, host)?;
    let sent: Vec<Vec<u8>> =
        world.sent_since(participant, mark).iter().map(|envelope| envelope.bytes.clone()).collect();
    let kinds: Vec<Option<cpb_message_kind>> = sent.iter().map(|bytes| message_kind(bytes)).collect();
    let signatures = world.signature_requests_since(participant, mark).len();
    let (epoch_before, number_before) = (before.state.2, before.state.3);
    let (epoch_after, number_after) = (after.state.2, after.state.3);
    let held = call.is_ok()
        && kinds == [Some(cpb_message_kind::CPB_MESSAGE_HOST_RESPONSE)]
        && signatures == 0
        && world.events_since(participant, mark).is_empty()
        && before == after;
    let observed = format!(
        "{} returned {:?}; sent {kinds:?}; signature requests {signatures}; events: {}; epoch {epoch_before} then {epoch_after}, group state \
         {number_before} then {number_after}; snapshot and records unchanged: {}",
        call.function,
        call.status,
        event_kinds(world, participant, mark),
        before == after
    );
    record(world, claim, &observed, held)?;
    Ok(sent.into_iter().next().filter(|_| held))
}

/// The claim of one `discards` check, for a row of C.3 or a sentence of the format.
#[must_use]
pub fn discard_claim<'a>(test: &'a str, requirements: &'a [&'a str], section: &'a str, expected: &'a str) -> Claim<'a> {
    Claim { test, requirements, section, expected, strength: Strength::Required }
}

/// The kind of a bus message from its header: the third byte (format 3.6, 9.1).
#[must_use]
pub fn message_kind(bytes: &[u8]) -> Option<cpb_message_kind> {
    bytes.get(2).map(|kind| cpb_message_kind(u32::from(*kind)))
}

/// Every message the world saw of `kind`, oldest first.
#[must_use]
pub fn seen_of_kind(world: &World, kind: cpb_message_kind) -> Vec<Envelope> {
    world.seen.iter().filter(|envelope| message_kind(&envelope.bytes) == Some(kind)).cloned().collect()
}
