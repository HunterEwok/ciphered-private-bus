// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The device states of format Appendix C.1, each reached through the interface, and the check
//! that a device discarded an input and changed nothing (format 3.5, api.md 4.1).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use cpb_simulator::interface::{Destination, Event, EventDetail};
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_status, cpb_stop_reason,
};

use crate::catalog::remove_member_and_tell_it;
use crate::group::{
    Group, application_data_hash_of, bootstrap_with_host_code, created_group, event_kinds, group_with_members,
    hosted_group, new_device, next_group_state, reported, settle_network, state_of, step, step_ok,
};
use crate::manage::{GROUP_COPY_PART, close_group, recovery_keys};
use crate::observe::{CERTIFICATE, asks_to_store, confirm_all_but, holds_record};
use crate::{Claim, Failure, Strength, record};

/// A host limit that no group of these tests fits in: the host is named for more group members
/// than its limits hold (api.md 7.1).
pub const TOO_FEW_HOSTED_MEMBERS: u32 = 1;
/// A state of format Appendix C.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceState {
    /// Outside any group.
    NewDevice,
    /// The group owner created the group on it, or is to make it the host with a group copy, and no group state it
    /// approved has been taken yet.
    HostWithoutGroupState,
    /// Took a bootstrap packet; no group state names it yet.
    Bootstrapped,
    /// A group member in a session in which it holds no group state certificate yet.
    MemberWithoutCertificate,
    /// A group member that holds a group state certificate of its group state.
    Member,
    /// The host that took a group state and has not stored the first group state certificate of it.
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
        Self::HostWithoutGroupState,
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
            Self::HostWithoutGroupState => "Host without a group state",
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

/// A device brought into a state, in a group whose owner and host the test can use.
#[derive(Clone, Debug)]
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
/// - Host without a group state: a device on which the group owner has created the group.
/// - Bootstrapped: a device bootstrapped with a code of the host and not admitted.
/// - Group member without a group state certificate: a ready group member that began a new
///   session; its announcement and all that follows are held.
/// - Group member: a ready group member of a group with two.
/// - Host without a group state certificate: the host of a group with two group members that took the
///   next group state and whose write of the first group state certificate of it stays unconfirmed
///   (`World::left_unconfirmed`).
/// - Host: the host of a group with two group members.
/// - Host after the group closure: that host, after the group owner closed the group.
/// - Stopped: a group member that the group owner removed, after the host's group state update packet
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
        DeviceState::HostWithoutGroupState => {
            let group = created_group(world, test, suite)?;
            let device = group.host.device;
            Subject { group, device, state, held: Vec::new() }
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
            close_group(world, test, &group)?;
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
    let group = group_with_members(world, test, suite, 2)?;
    let device = group.host.device;
    world.left_unconfirmed.push((device, CERTIFICATE));
    next_group_state(world, test, &group)?;
    step(
        world,
        test,
        "format 6.7, 11.3; api.md 5.2",
        "a host that takes the group state the group owner approved on it asks to write the first group state \
         certificate of it",
        &format!("asked to write {CERTIFICATE:?}: {}", asks_to_store(world, device, CERTIFICATE)),
        asks_to_store(world, device, CERTIFICATE),
    )?;
    Ok(Subject { group, device, state: DeviceState::HostWithoutCertificate, held: Vec::new() })
}

/// The roles of the state snapshot that each state shows (api.md 5.3, `cpb_role`).
fn expected_role(state: DeviceState) -> (cpb_role, Option<bool>) {
    use cpb_role;
    match state {
        DeviceState::NewDevice => (cpb_role::CPB_ROLE_OUTSIDE, None),
        DeviceState::HostWithoutGroupState => (cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE, Some(false)),
        DeviceState::Bootstrapped => (cpb_role::CPB_ROLE_NEW_DEVICE, None),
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
/// After a power loss and a start it is still stopped for it and sends nothing (format 7.3, api.md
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
        "format 7.3, C.1; api.md 5.3, A.2",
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
    depends: impl Fn(&Envelope) -> bool,
) -> Result<(), Failure> {
    let asked = confirm_all_but(world, device, kind)?;
    let participant = Participant::Device(device);
    let sent: Vec<_> = world
        .sent_since(participant, mark)
        .into_iter()
        .filter(|sent| depends(sent))
        .map(|sent| message_kind(&sent.bytes))
        .collect();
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
        "format 7.3, C.1; api.md 3.1",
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
    /// The application data hash of the group state it holds.
    pub application_data_hash: Vec<u8>,
    /// Whether it waits for owner key updates its host no longer keeps (format 9.8).
    pub waits_for_owner_key_updates: bool,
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
        application_data_hash: application_data_hash_of(&state),
        waits_for_owner_key_updates: state.waits_for_owner_key_updates,
        peers,
        records: holder.store.records().map(|(name, record)| (*name, record.clone())).collect(),
        writes: holder.store.writes(),
    })
}

/// A group member that showed `before` took an update unavailable packet of its host after `mark`: it
/// waits for the missing owner key updates and nothing else it shows changed, it wrote and sent
/// nothing, and it reported the wait once if it did not wait already (`first`), else nothing (format
/// 9.8, api.md 3.3).
///
/// # Errors
///
/// It did not, or has no power.
pub fn only_waits_for_owner_key_updates(
    world: &mut World,
    test: &str,
    (device, mark): (usize, usize),
    before: &Snapshot,
    first: bool,
) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    let after = snapshot(world, device)?;
    let state = state_of(world, device)?;
    let mut waiting = before.clone();
    waiting.waits_for_owner_key_updates = true;
    waiting.state.8 = after.state.8;
    let kinds: Vec<cpb_event_kind> = world.events_since(participant, mark).iter().map(|event| event.kind).collect();
    let reported: &[cpb_event_kind] = if first { &[cpb_event_kind::CPB_EVENT_UPDATE_UNAVAILABLE] } else { &[] };
    let sent = world.sent_since(participant, mark).len();
    step(
        world,
        test,
        "format 9.8, C.3; api.md 3.3",
        &format!(
            "a group member that takes an update unavailable packet of its host waits for the missing owner key \
             updates (waits_for_owner_key_updates) and goes on with what it holds: the same role, epoch, group state, \
             certificate, session and peers, no write, no message, events {reported:?}"
        ),
        &format!(
            "waits {}; role {:?}, stop reason {:?}, epoch {}, group state {}, ready {}; all else as before {}; {sent} \
             messages; events {kinds:?}",
            state.waits_for_owner_key_updates,
            state.role,
            state.stop_reason,
            state.epoch,
            state.group_state_number,
            state.ready,
            after == waiting
        ),
        after == waiting && kinds == reported && sent == 0,
    )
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
/// A.5).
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
    Ok(discards_and_answers(world, claim, device, (from_address, bytes), allowed, None)?.is_none())
}

/// As `discards_naming`; gives what the device did instead, for a test that says so where it fails.
///
/// # Errors
///
/// As `discards_naming`.
pub fn done_in_place_of_a_discard(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    message: (&[u8], Vec<u8>),
    check: cpb_check,
) -> Result<Option<String>, Failure> {
    discards_and_answers(world, claim, device, message, &[check], None)
}

/// The packet a device sends again when it is given again a message of a bootstrapping exchange it has
/// already taken: the one that follows that message, whose loss may be why it was given again.
#[derive(Clone, Debug)]
pub struct PacketAgain<'a> {
    /// The key reference of the device it goes to.
    pub to: &'a [u8],
    /// How many such packets the device may send.
    pub count: RangeInclusive<usize>,
}

impl PacketAgain<'_> {
    /// Whether `sent` is a packet to that device, by its key reference or as a reply to `from_address`.
    fn is(&self, sent: &Envelope, from_address: &[u8]) -> bool {
        let to_it = match &sent.destination {
            Destination::Device { key_reference, .. } => key_reference == self.to,
            Destination::Reply { address } => address == from_address,
            Destination::AllDevices | Destination::Application => false,
        };
        to_it && message_kind(&sent.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
    }
}

/// As `discards_naming_one_of`, for a message of a bootstrapping exchange the device has already taken: it
/// takes nothing from it, and sends nothing but the packet `again` tells of (format C.3, 9.9).
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn discards_and_sends_again(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    message: (&[u8], Vec<u8>),
    allowed: &[cpb_check],
    again: &PacketAgain<'_>,
) -> Result<bool, Failure> {
    Ok(discards_and_answers(world, claim, device, message, allowed, Some(again))?.is_none())
}

/// The kind of a message a device sent and the kind of its destination, for a result line.
fn kind_and_destination(sent: &Envelope) -> String {
    let destination = match &sent.destination {
        Destination::Device { .. } => "one device",
        Destination::Reply { .. } => "the address it answers",
        Destination::AllDevices => "all devices",
        Destination::Application => "the application",
    };
    format!("{:?} to {destination}", message_kind(&sent.bytes))
}

/// Gives the device the bytes of `message` from its address and records whether it discarded them, changed
/// nothing and sent nothing but the packet `again` tells of. Gives what was observed if not so.
fn discards_and_answers(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    message: (&[u8], Vec<u8>),
    allowed: &[cpb_check],
    again: Option<&PacketAgain<'_>>,
) -> Result<Option<String>, Failure> {
    let (from_address, bytes) = message;
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = world.inject(participant, from_address, bytes)?;
    let after = snapshot(world, device)?;
    let answers = world.sent_since(participant, mark);
    let sent = answers.len();
    let named_messages: Vec<String> = answers.iter().map(|answer| kind_and_destination(answer)).collect();
    let sent_as_told = again.map_or(sent == 0, |packet| {
        packet.count.contains(&sent) && answers.iter().all(|answer| packet.is(answer, from_address))
    });
    let events = event_kinds(world, participant, mark);
    let signatures = world.signature_requests_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
    // Every discarded message queues a log record (api.md 4.1), also where the text gives no check.
    let named = !checks.is_empty() && (allowed.is_empty() || allowed.iter().any(|check| checks.contains(check)));
    let quiet = sent_as_told && signatures == 0 && world.events_since(participant, mark).is_empty();
    let held = call.status == cpb_status::CPB_STATUS_DISCARDED && quiet && before == after && named;
    let observed = format!(
        "{} returned {:?}; checks {checks:?}; sent {sent} {named_messages:?}; signature requests {signatures}; \
         events: {events}; {}",
        call.function,
        call.status,
        changes_between(&before, &after)
    );
    let unnamed = !allowed.iter().any(|check| claim.expected.contains(check.name().unwrap_or_default()));
    let expected = if allowed.is_empty() || !unnamed {
        claim.expected.to_owned()
    } else {
        let listed: Vec<&str> = allowed.iter().filter_map(|check| check.name()).collect();
        format!("{}; the log names {}", claim.expected, listed.join(" or "))
    };
    record(world, Claim { expected: &expected, ..claim }, &observed, held)?;
    Ok((!held).then_some(observed))
}

/// What differs between two snapshots of a device, for a result line: a record by its name alone.
fn changes_between(before: &Snapshot, after: &Snapshot) -> String {
    if before == after {
        return "snapshot and records unchanged".to_owned();
    }
    let mut parts = Vec::new();
    if before.state != after.state {
        parts.push(format!("state {:?} then {:?}", before.state, after.state));
    }
    if before.peers != after.peers {
        parts.push(format!("sessions held {:?} then {:?}", before.peers, after.peers));
    }
    let names: BTreeSet<&RecordName> = before.records.keys().chain(after.records.keys()).collect();
    let written: Vec<_> =
        names.into_iter().filter(|name| before.records.get(*name) != after.records.get(*name)).collect();
    parts.push(format!("records changed {written:?}, writes asked for {} then {}", before.writes, after.writes));
    format!("snapshot or records changed: {}", parts.join("; "))
}

/// A message with another group state than the one the device holds, under the epoch and number of that one and
/// right in its signatures.
#[derive(Clone, Debug)]
pub struct ConflictingState<'a> {
    /// The transport address it comes from.
    pub from_address: &'a [u8],
    /// The message.
    pub bytes: Vec<u8>,
    /// Whether the device has not reported a conflict with the group state it holds since it was started.
    pub is_first: bool,
    /// The display names of the device and of the group in the group state it holds, if it has learned them.
    pub names: Option<(&'a [u8], &'a [u8])>,
}

/// Gives a device a message with another group state under the number it holds, and records whether it kept what it
/// held and told its application of it: `cpb_core_receive` returns `CPB_STATUS_DISCARDED`, the log names
/// `CPB_CHECK_CONFLICTING_GROUP_STATE`, and for the first of them the device reports
/// `CPB_EVENT_CONFLICTING_GROUP_STATE` with the group state it holds, and nothing else; it sends nothing, asks for
/// no signature and no write, and its snapshot stays as it was but for the version (format 7.4, 9.7; api.md 5.3).
/// Gives what was observed if not so.
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn reports_conflicting_group_state(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    message: ConflictingState<'_>,
) -> Result<Option<String>, Failure> {
    let held = state_of(world, device)?;
    let mut unchanged = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = world.inject(participant, message.from_address, message.bytes)?;
    let after = snapshot(world, device)?;
    unchanged.state.8 = unchanged.state.8.saturating_add(u64::from(message.is_first));
    let sent = world.sent_since(participant, mark).len();
    let signatures = world.signature_requests_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
    let events = world.events_since(participant, mark);
    let told = match events.as_slice() {
        [] => !message.is_first,
        [event] => message.is_first && describes(event, &held, message.names),
        _ => false,
    };
    let is_held = call.status == cpb_status::CPB_STATUS_DISCARDED
        && checks.contains(&cpb_check::CPB_CHECK_CONFLICTING_GROUP_STATE)
        && told
        && sent == 0
        && signatures == 0
        && after == unchanged;
    let observed = format!(
        "{} returned {:?}; checks {checks:?}; sent {sent}; signature requests {signatures}; events {events:?}, beside \
         group state {} of epoch {} as {:?}; snapshot and records unchanged but for the version: {}",
        call.function,
        call.status,
        held.group_state_number,
        held.epoch,
        held.role,
        after == unchanged
    );
    record(world, claim, &observed, is_held)?;
    Ok((!is_held).then_some(observed))
}

/// Whether `event` is a `CPB_EVENT_CONFLICTING_GROUP_STATE` that describes the group state of the snapshot `held`,
/// with the display names `names` of the device and of the group where they are given (api.md A.2).
fn describes(event: &Event, held: &cpb_core_state, names: Option<(&[u8], &[u8])>) -> bool {
    let EventDetail::GroupState {
        epoch,
        group_state_number,
        role,
        own_display_name,
        group_display_name,
        application_data_hash,
    } = &event.detail
    else {
        return false;
    };
    event.kind == cpb_event_kind::CPB_EVENT_CONFLICTING_GROUP_STATE
        && (*epoch, *group_state_number, *role) == (held.epoch, held.group_state_number, held.role.0)
        && *application_data_hash == application_data_hash_of(held)
        && names.is_none_or(|(own, group)| own_display_name == own && group_display_name == group)
}

/// A group copy with the public recovery key the application gives with it (api.md 8.5).
#[derive(Clone, Debug)]
pub struct GivenCopy {
    /// The copy.
    pub bytes: Vec<u8>,
    /// The key.
    pub recovery_key: Vec<u8>,
}

/// Gives the device a group copy with the public recovery key of the group owner, in parts, and records
/// whether it discarded the copy and changed nothing: `cpb_core_take_group_copy` returns
/// `CPB_STATUS_DISCARDED` for the last part, the device queues a log record that names one of `allowed`,
/// which may be empty for any, and does nothing else (format 11.5; api.md 8.5).
///
/// # Errors
///
/// The device does not exist or broke a rule of the interface, or the result line cannot be written.
pub fn discards_group_copy(
    world: &mut World,
    claim: Claim<'_>,
    group: &Group,
    device: usize,
    copy: &[u8],
    allowed: &[cpb_check],
) -> Result<bool, Failure> {
    let (recovery_key, _) = recovery_keys(world, group)?;
    let given = GivenCopy { bytes: copy.to_vec(), recovery_key };
    refuses_group_copy(world, claim, device, &given, allowed)
}

/// As `discards_group_copy`, with the public recovery key of `given`.
///
/// # Errors
///
/// As `discards_group_copy`.
pub fn refuses_group_copy(
    world: &mut World,
    claim: Claim<'_>,
    device: usize,
    given: &GivenCopy,
    allowed: &[cpb_check],
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let participant = Participant::Device(device);
    let call = world.take_group_copy(device, &given.bytes, GROUP_COPY_PART, &given.recovery_key)?;
    let after = snapshot(world, device)?;
    let sent = world.sent_since(participant, mark).len();
    let events = event_kinds(world, participant, mark);
    let signatures = world.signature_requests_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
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
