// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group in which other devices and the group owner write as a later minor version (format 3.3): every message
//! from them, and every message inside it, has `max_tail_length` bytes that a core does not know. The messages are
//! as long as the limits of the cores let them be: the group is full, the display names are the longest, the line
//! sets are written in their longest form, and a group member missed as many owner key updates as a host keeps
//! beside its own. The cores take each of them, as they do without tails.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, bytes_of, captured_host_group, join, owner_held_group_with_a_member, start_and_pair,
    steps_since, supported_suites, took_step,
};
use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, remove_member, short_code_digits, short_code_suites};
use cpb_conformance::core_commands::short_code_of;
use cpb_conformance::format_numbers::MAX_TAIL_LENGTH;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, begin_member_sessions, event_kinds, held_admission_requests, new_device_with,
    next_group_state, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{
    Change, FormerHost, admission_changes, approve, approve_on_captured_host, close_group, move_host,
    update_owner_key_in_flight,
};
use cpb_conformance::observe::{reported_kind, required, sent_kinds};
use cpb_conformance::short_codes::SESPAKE_SUITE;
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, check, fail_if_any};
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status,
    cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4C41_5445_5254;
/// The tails of the runs: none, which shows that the scene itself is right, and the longest.
const TAIL_LENGTHS: [usize; 2] = [0, MAX_TAIL_LENGTH];
/// The lines of the full group: as many as a core can host.
const LINES: usize = 64;
/// The owner key updates a core can keep, one of them its own as a new host (format 13.3).
const KEPT_UPDATES: u32 = 8;
/// The longest display name (format 2.4).
const LONGEST_NAME: [u8; 255] = [b'n'; 255];
/// The names of the captured group members.
const CAPTURED_MEMBER: &str = "captured member";
const REMOVED_MEMBER: &str = "removed member";
/// Where the minor version is in a message header (format 3.6).
const MINOR_VERSION_OFFSET: usize = 1;
/// The step of a line set whose shortest form is a bitmap: every second line.
const EVERY_SECOND: usize = 2;
/// The checks a message fails that a device cannot read or has no room for (api.md A.5).
const UNREAD: [cpb_check; 3] =
    [cpb_check::CPB_CHECK_MALFORMED, cpb_check::CPB_CHECK_LENGTH, cpb_check::CPB_CHECK_CAPACITY];

/// Who made the bootstrapping code of a new device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeOf {
    /// The host.
    Host,
    /// The new device.
    Device,
    /// The new device, for a person who types it on the host (format 8.6).
    Person,
}

/// A core whose limits the group of this file reaches.
fn filled_config(suite: cpb_cipher_suite) -> Result<DeviceConfig, Failure> {
    let mut config = DeviceConfig::new(suite);
    config.limits.max_hosted_members = u32::try_from(LINES).map_err(|_| "more lines than a limit can say")?;
    config.limits.kept_owner_key_updates = KEPT_UPDATES;
    Ok(config)
}

/// The run of one scene in each cipher suite, without tails and with the longest; gives what failed.
fn play(
    suites: Vec<cpb_cipher_suite>,
    scene: impl Fn(&mut World, &Captured, cpb_cipher_suite, usize) -> Result<(), Failure>,
) -> Vec<String> {
    let mut failed = Vec::new();
    for (suite, tail) in suites.into_iter().flat_map(|suite| TAIL_LENGTHS.map(|tail| (suite, tail))) {
        let mut world = World::new(SEED);
        let result = Captured::attach_a_later_minor_version(&mut world, tail)
            .and_then(|captured| scene(&mut world, &captured, suite, tail));
        if let Err(failure) = result {
            failed.push(format!("{suite:?}, tails of {tail} bytes: {failure:?}"));
        }
    }
    failed
}

/// The core `device` took a message of each of `kinds` from a captured device or the group owner, each of a later
/// minor version where the run has tails, and discarded none as one that it cannot read or has no room for.
fn took_each(world: &World, test: &str, device: usize, kinds: &[cpb_message_kind], tail: usize) -> Result<(), Failure> {
    let participant = Participant::Device(device);
    let is_later = |bytes: &[u8]| bytes.get(MINOR_VERSION_OFFSET).is_some_and(|minor| (*minor > 0) == (tail > 0));
    let taken: Vec<cpb_message_kind> = world
        .deliveries_since(participant, 0)
        .into_iter()
        .filter(|(envelope, call)| {
            !matches!(envelope.from, Participant::Device(_))
                && is_later(&envelope.bytes)
                && call.status == cpb_status::CPB_STATUS_OK
        })
        .filter_map(|(envelope, _)| message_kind(&envelope.bytes))
        .collect();
    let missing: Vec<_> = kinds.iter().filter(|kind| !taken.contains(kind)).collect();
    let unread: Vec<String> = world
        .logs_since(participant, 0)
        .iter()
        .filter(|log| UNREAD.contains(&log.check))
        .map(|log| {
            format!("{:?} at {}, message {:?}, packet {:?}", log.check, log.section, log.message_kind, log.packet_kind)
        })
        .collect();
    check(
        world,
        required(
            test,
            &[],
            "format 3.3; api.md 4.1",
            "a device takes every message of a later minor version, whose tail and the tails of the messages inside it \
             are of max_tail_length bytes: CPB_STATUS_OK, no log record with CPB_CHECK_MALFORMED, CPB_CHECK_LENGTH or \
             CPB_CHECK_CAPACITY",
        ),
        &format!("tails of {tail} bytes; kinds not taken: {missing:?}; not read: {unread:?}"),
        missing.is_empty() && unread.is_empty(),
    )
}

/// The sets of a certificate of the full group: every second line but those of the devices of the test is
/// suspended, and each line between them is revoked.
fn longest_line_sets() -> Value {
    /// The first line that no device of the test has: after the host and the group members.
    const FIRST_INVENTED_LINE: usize = 5;
    let set = |first: usize| {
        let lines = (first..LINES).step_by(EVERY_SECOND);
        let lines = lines.map(|line| Value::Number(i128::try_from(line).unwrap_or_default())).collect();
        json::object([("lines", Value::Array(lines))])
    };
    json::object([("suspended", set(FIRST_INVENTED_LINE)), ("revoked", set(FIRST_INVENTED_LINE.saturating_add(1)))])
}

/// The new core device `device` bootstraps with the captured host and proposes `name`.
fn bootstrap(
    world: &mut World,
    test: &str,
    captured: &Captured,
    (host, code): (&CapturedDevice, CodeOf),
    (device, name): (usize, &[u8]),
) -> Result<(), Failure> {
    let mark = world.mark();
    let call = match code {
        CodeOf::Host => {
            let issued = captured.command(world, host, "issue_code", [])?;
            world.start_bootstrapping(device, &bytes_of(&issued, "code")?, name)?
        }
        CodeOf::Device => {
            let (issued, code) = world.issue_device_bootstrapping_code(device)?;
            step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
            captured.command(world, host, "take_device_code", [("code", json::hex(&code))])?;
            world.start_bootstrapping(device, &code, name)?
        }
        CodeOf::Person => {
            let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
            step_ok(world, test, "api.md 7.3, format 8.6", issued)?;
            captured.command(world, host, "enter_short_code", [("digits", json::hex(digits.as_bytes()))])?;
            world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, name)?
        }
    };
    step_ok(world, test, "api.md 7.2, 7.3, format 8.2, 8.6", call)?;
    settle_network(world, test)?;
    is_bootstrapped(world, test, device, mark)
}

fn is_bootstrapped(world: &World, test: &str, device: usize, mark: usize) -> Result<(), Failure> {
    let bootstrapped = reported_kind(world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
    step(
        world,
        test,
        "format 3.3, 8.2, 8.6, 9.9",
        "a new device bootstraps with a host of a later minor version: CPB_EVENT_BOOTSTRAPPED",
        &event_kinds(world, Participant::Device(device), mark),
        bootstrapped,
    )
}

fn is_the_host(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let role = state_of(world, device)?.role;
    step(
        world,
        test,
        "format 3.3, 11.5, 11.6; api.md 8.5",
        "a device takes a group copy of a later minor version and becomes the host of the full group",
        &format!("role {role:?}"),
        role == cpb_role::CPB_ROLE_HOST,
    )
}

/// The core `device` is a ready group member in the epoch and the group state of the captured host.
fn follows_the_host(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
) -> Result<(), Failure> {
    let hosted = captured.command(world, host, "state", [])?;
    let number = |name| hosted.get(name).and_then(Value::as_number);
    let state = state_of(world, device)?;
    let held = (Some(i128::from(state.epoch)), Some(i128::from(state.group_state_number)));
    step(
        world,
        test,
        "format 3.3, 7.4, 9.7",
        "a group member takes the owner key updates, the group state and the group state certificate of a host of a \
         later minor version, and is ready",
        &format!(
            "group member: epoch and group state {held:?}, ready {}; host: {:?}",
            state.ready,
            (number("epoch"), number("group_state_number"))
        ),
        state.ready && held == (number("epoch"), number("group_state_number")),
    )
}

/// The device key and the display name of a group member.
type KeyAndName = (Vec<u8>, Vec<u8>);

/// The keys and the longest display names of `count` group members that no core is.
fn other_members(
    world: &mut World,
    captured: &Captured,
    suite: cpb_cipher_suite,
    count: usize,
) -> Result<Vec<KeyAndName>, Failure> {
    (0..count)
        .map(|number| {
            let other = captured.add_detached(world, &format!("other member {number}"), suite)?;
            Ok((other.key, LONGEST_NAME.to_vec()))
        })
        .collect()
}

/// The full group of a captured host with two core group members, all with the longest display names, which the
/// group owner gives them.
fn full_group(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, CapturedDevice), Failure> {
    let (mut group, host) = captured_host_group(world, test, captured, suite)?;
    for name in ["first member", "second member"] {
        let device = new_device_with(world, test, name, filled_config(suite)?)?;
        bootstrap(world, test, captured, (&host, CodeOf::Host), (device, name.as_bytes()))?;
        let member = Member {
            device,
            key: world.device_key(device)?,
            reference: world.key_reference_of(device)?,
            line: u16::try_from(group.members.len().saturating_add(1)).map_err(|_| "a line beyond its field")?,
            name: LONGEST_NAME.to_vec(),
        };
        group.members.push(member);
    }
    let mut lines: Vec<_> = group.members.iter().map(|member| (member.key.clone(), member.name.clone())).collect();
    lines.extend(other_members(world, captured, suite, LINES.saturating_sub(lines.len()).saturating_sub(1))?);
    let _ = held_admission_requests(world, &group)?;
    approve_on_captured_host(world, &group, admission_changes(&lines))?;
    settle_network(world, test)?;
    approve(world, test, &group, &[Change::GroupName(&LONGEST_NAME)])?;
    begin_member_sessions(world, test, &group)?;
    Ok((group, host))
}

/// The host and the group owner write as a later minor version. Two new devices bootstrap with the host and take the
/// group state of the full group, its display names and certificates with the longest line sets. One of them takes each owner key update as it comes; the other is out
/// of reach meanwhile and takes them in one `HostLine`. It then takes the group copy and becomes the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn group_members_take_every_message_of_a_later_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/later_minor_versions.rs::group_members_take_every_message_of_a_later_host";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    failed.extend(play(suites, |world, captured, suite, tail| {
        let (mut group, host) = full_group(world, TEST, captured, suite)?;
        let [first, second] = group.members.as_slice() else {
            return Err(Failure::from("the group has not two core members"));
        };
        let (first, second) = (first.clone(), second.clone());
        captured.command(world, &host, "certify", [("changes", longest_line_sets())])?;
        settle_network(world, TEST)?;
        for member in [&first, &second] {
            follows_the_host(world, TEST, captured, &host, member.device)?;
        }
        let away = Participant::Device(first.device);
        world.isolated.push(away);
        for _ in 1..KEPT_UPDATES {
            update_owner_key_in_flight(world, TEST, &group)?;
            let update = captured.updates_kept_by(world, &host)?.pop().ok_or("the host keeps no owner key update")?;
            world.send_from_owner(group.owner, update)?;
            settle_network(world, TEST)?;
        }
        next_group_state(world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != away);
        for member in [&first, &second] {
            let call = world.start_session(member.device)?;
            step_ok(world, TEST, "api.md 3.1", call)?;
            settle_network(world, TEST)?;
        }
        for member in [&first, &second] {
            follows_the_host(world, TEST, captured, &host, member.device)?;
        }
        took_each(world, TEST, first.device, &[cpb_message_kind::CPB_MESSAGE_HOST_LINE], tail)?;
        took_each(world, TEST, second.device, &[cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE], tail)?;
        move_host(world, TEST, &mut group, &first, FormerHost::Removed)?;
        is_the_host(world, TEST, first.device)?;
        took_each(world, TEST, first.device, &[], tail)
    }));
    fail_if_any(TEST, SEED, &failed)
}

/// A host of a later minor version bootstraps new devices with a code of its own, with one that the device made and
/// with a short code; each device proposes the longest display name.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_devices_take_every_message_of_a_later_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/later_minor_versions.rs::new_devices_take_every_message_of_a_later_host";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    for code in [CodeOf::Host, CodeOf::Device, CodeOf::Person] {
        let has_the_code = |suite: &cpb_cipher_suite| code != CodeOf::Person || short_code_suites().contains(suite);
        let suites = suites.iter().copied().filter(has_the_code).collect();
        failed.extend(play(suites, |world, captured, suite, tail| {
            let (_, host) = captured_host_group(world, TEST, captured, suite)?;
            let device = new_device_with(world, TEST, "new device", filled_config(suite)?)?;
            bootstrap(world, TEST, captured, (&host, code), (device, &LONGEST_NAME))?;
            let kinds: &[cpb_message_kind] = match code {
                CodeOf::Host | CodeOf::Device => &[cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT],
                CodeOf::Person => &[
                    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
                    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION,
                ],
            };
            took_each(world, TEST, device, kinds, tail)
        }));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host of a later minor version shows a removed group member that its key is not in the group; the group owner of
/// a later minor version closes the group: each group member stops for its reason.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn group_members_leave_by_the_messages_of_a_later_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/later_minor_versions.rs::group_members_leave_by_the_messages_of_a_later_host";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    failed.extend(play(suites, |world, captured, suite, tail| {
        let (mut group, host) = full_group(world, TEST, captured, suite)?;
        captured.set(world, &host, "answer_unknown_keys", Value::Bool(true))?;
        let removed = group.members.first().cloned().ok_or("the group has no member")?;
        let away = Participant::Device(removed.device);
        world.isolated.push(away);
        remove_member(world, TEST, &mut group, &removed)?;
        world.isolated.retain(|isolated| *isolated != away);
        let call = world.start_session(removed.device)?;
        step_ok(world, TEST, "api.md 3.1", call)?;
        settle_network(world, TEST)?;
        stopped_for(world, TEST, removed.device, cpb_stop_reason::CPB_STOP_REMOVED)?;
        let kinds = [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP, cpb_message_kind::CPB_MESSAGE_HOST_LINE];
        took_each(world, TEST, removed.device, &kinds, tail)?;
        let left = group.members.first().cloned().ok_or("the group has no member left")?;
        close_group(world, TEST, &group)?;
        stopped_for(world, TEST, left.device, cpb_stop_reason::CPB_STOP_GROUP_CLOSED)?;
        took_each(world, TEST, left.device, &[cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE], tail)
    }));
    fail_if_any(TEST, SEED, &failed)
}

fn stopped_for(world: &mut World, test: &str, device: usize, reason: cpb_stop_reason) -> Result<(), Failure> {
    let state = state_of(world, device)?;
    step(
        world,
        test,
        "format 3.3, 6.6, 7.6; api.md 3.3",
        "a group member takes from a later minor version what ends its membership, and stops",
        &format!("role {:?}, stop reason {:?}", state.role, state.stop_reason),
        state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == reason,
    )
}

/// Group members of a later minor version bootstrap with a core host, with its code and with a short code, and hold
/// sessions with it and with a core group member. One is removed out of reach and shows the host the group state it
/// holds; one gives evidence that its key is copied.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_every_message_of_later_group_members() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/later_minor_versions.rs::a_host_takes_every_message_of_later_group_members";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    failed.extend(play(suites, |world, captured, suite, tail| {
        let (mut group, _, member) = owner_held_group_with_a_member(world, TEST, captured, suite)?;
        let host = group.host.clone();
        let sender = join(world, TEST, captured, &mut group, CAPTURED_MEMBER)?;
        begin_member_sessions(world, TEST, &group)?;
        for receiver in [&host, &member] {
            start_and_pair(world, TEST, captured, &sender, &receiver.reference)?;
        }
        let mut kinds = vec![
            cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE,
        ];
        if short_code_suites().contains(&suite) {
            let device = captured.add(world, "device with a short code", suite)?;
            bootstrap_captured_with_short_code(world, TEST, captured, host.device, (&device, suite))?;
            kinds.extend([
                cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
                cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
            ]);
        }
        if suite == SESPAKE_SUITE {
            kinds.push(cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION);
        }
        let removed = join(world, TEST, captured, &mut group, REMOVED_MEMBER)?;
        shows_its_group_state(world, TEST, captured, &mut group, &removed)?;
        let evidence = bytes_of(&captured.command(world, &sender, "evidence", [])?, "bytes")?;
        let mark = world.mark();
        world.inject(Participant::Device(host.device), &sender.address, evidence)?;
        settle_network(world, TEST)?;
        step(
            world,
            TEST,
            "format 3.3, 7.3; api.md A.2",
            "the host takes the evidence of a copied key from a later minor version: CPB_EVENT_COPIED_KEY_EVIDENCE",
            &event_kinds(world, Participant::Device(host.device), mark),
            reported_kind(world, host.device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE),
        )?;
        kinds.extend([
            cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE,
            cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE,
        ]);
        took_each(world, TEST, host.device, &kinds, tail)
    }));
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner removes the captured group member `removed` while it is out of reach; it begins a session and
/// shows the host the group state it holds, and the host answers with a `HostLine` (format 7.6).
fn shows_its_group_state(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &mut Group,
    removed: &CapturedDevice,
) -> Result<(), Failure> {
    let host = group.host.device;
    let named = group.captured.iter().find(|member| member.reference == removed.reference).cloned();
    let away = Participant::Captured(removed.position);
    world.isolated.push(away);
    remove_member(world, test, group, &named.ok_or("the group does not name the device")?)?;
    captured.command(world, removed, "start_session", [])?;
    settle_network(world, test)?;
    let shown = captured.command(world, removed, "announcement_with_state", [])?;
    let mark = world.mark();
    world.inject(Participant::Device(host), &removed.address, bytes_of(&shown, "bytes")?)?;
    world.isolated.retain(|isolated| *isolated != away);
    let sent = sent_kinds(world, host, mark);
    step(
        world,
        test,
        "format 3.3, 7.6",
        "the host answers the AnnouncementWithState of a later minor version with a HostLine",
        &format!("sent {sent:?}"),
        sent.contains(&cpb_message_kind::CPB_MESSAGE_HOST_LINE),
    )?;
    settle_network(world, test)
}

/// The captured device `device` bootstraps with the short code that a person typed on the core at `host`.
fn bootstrap_captured_with_short_code(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: usize,
    (device, suite): (&CapturedDevice, cpb_cipher_suite),
) -> Result<(), Failure> {
    let digits = short_code_of(usize::try_from(short_code_digits(suite)).map_err(|_| "digits beyond a size")?);
    let (call, _) = world.enter_short_code(host, CODE_VALID_SECONDS, &digits)?;
    step_ok(world, test, "api.md 7.3, format 8.6", call)?;
    let mark = world.mark();
    let fields = [("digits", json::hex(digits.as_bytes())), ("proposed_name", json::hex(&LONGEST_NAME))];
    captured.command(world, device, "announce_short_code", fields)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 3.3, 8.6, 9.9",
        "a new device of a later minor version bootstraps with its short code",
        &steps_since(world, device, mark),
        took_step(world, device, mark, "bootstrapped"),
    )
}

/// A new device takes the group copy of a later minor version, of a group that the new device fills, with as many
/// owner key updates as leave room for its own, and becomes the host (format 11.5, 11.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_takes_the_group_copy_of_a_later_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/later_minor_versions.rs::a_new_host_takes_the_group_copy_of_a_later_host";
    /// The lines of the former host and of the new one.
    const HOSTS: usize = 2;
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    failed.extend(play(suites, |world, captured, suite, tail| {
        let (mut group, _) = captured_host_group(world, TEST, captured, suite)?;
        let others = other_members(world, captured, suite, LINES.saturating_sub(HOSTS))?;
        approve_on_captured_host(world, &group, admission_changes(&others))?;
        approve(world, TEST, &group, &[Change::GroupName(&LONGEST_NAME)])?;
        for _ in 1..KEPT_UPDATES {
            update_owner_key_in_flight(world, TEST, &group)?;
        }
        next_group_state(world, TEST, &group)?;
        let device = new_device_with(world, TEST, "new host", filled_config(suite)?)?;
        let new_host = Member {
            device,
            key: world.device_key(device)?,
            reference: world.key_reference_of(device)?,
            line: 0,
            name: LONGEST_NAME.to_vec(),
        };
        move_host(world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        is_the_host(world, TEST, device)?;
        took_each(world, TEST, device, &[], tail)
    }));
    fail_if_any(TEST, SEED, &failed)
}
