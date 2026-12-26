// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application data hash of a group state (format 5, 6.1, 11.3, 11.5; api.md 5.3, 8.3): the group
//! owner gives it in a draft, every device that holds the group state shows it and tells it in its
//! events, a draft and a group copy carry it on, a restart keeps it, and the owner signature covers it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, CapturedDevice, bytes_change, bytes_of, captured_host_with_members};
use cpb_conformance::catalog::{remove_member, restart, update_owner_key};
use cpb_conformance::group::{
    Group, HOST_NAME, Member, admit_held_devices, application_data_hash_of, approve_first_state,
    bootstrap_with_host_code, created_group, draft_first_state, group_with_members, hosted_group, new_device,
    next_group_state, settle_network, state_of, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{Change, FormerHost, approve, approve_draft, last_group_copy, move_host};
use cpb_conformance::observe::{
    application_data_hashes_told, deliver_holding, require_suites, required, sent_kinds, suite_lengths,
    supported_suites,
};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{discard_claim, discards_group_copy, discards_naming, message_kind, snapshot};
use cpb_conformance::{Claim, Failure, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MAX_HASH_LENGTH, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4150_5044_4154_4131;
/// The byte that fills the hash the group owner gives first: a value found nowhere else in a message
/// by chance in the length of a hash.
const FIRST_BYTE: u8 = 0xA5;
/// The byte that fills another hash.
const SECOND_BYTE: u8 = 0x5C;
/// The greatest value of every byte.
const HIGHEST_BYTE: u8 = 0xFF;
/// The byte of a hash that stands for no application data.
const NO_DATA_BYTE: u8 = 0;
/// The bit a test changes in one byte of a hash.
const CHANGED_BIT: u8 = 1;
const ONE_MEMBER: usize = 1;
/// The group members of a group that loses one.
const TWO_MEMBERS: usize = 2;
/// The display name of a device that is not in the group yet.
const NEW_NAME: &[u8] = b"new device";

const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
const EPOCH_CHANGED: cpb_event_kind = cpb_event_kind::CPB_EVENT_EPOCH_CHANGED;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const ANNOUNCEMENT_WITH_STATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const SIGNATURE: cpb_check = cpb_check::CPB_CHECK_SIGNATURE;
const TEXT: &str = "format 6.1, 11.3; api.md 5.3, 8.3";

/// What the group owner does in a draft, the hash it gives there if it gives one, and the hash of the
/// group state the draft becomes.
type DraftStep<'a> = (&'a str, Option<&'a [u8]>, &'a [u8]);

/// A hash of the length of `suite` whose every byte is `filler`.
fn hash_of(suite: cpb_cipher_suite, filler: u8) -> Result<Vec<u8>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
    Ok(vec![filler; usize::try_from(lengths.hash).map_err(|error| error.to_string())?])
}

/// The hash the device shows in its snapshot.
fn shown_by(world: &mut World, device: usize) -> Result<Vec<u8>, Failure> {
    Ok(application_data_hash_of(&state_of(world, device)?))
}

/// Records whether the host and every group member of `group` shows `hash`, and, where `told` names an
/// event and the mark it is looked for from, told it with that event last; gives what was seen where one
/// did not.
fn all_hold(
    world: &mut World,
    claim: Claim<'_>,
    group: &Group,
    hash: &[u8],
    told: Option<(cpb_event_kind, usize)>,
) -> Result<Option<String>, Failure> {
    let mut held = true;
    let mut seen = Vec::new();
    for member in [&group.host].into_iter().chain(&group.members) {
        let shown = shown_by(world, member.device)?;
        held &= shown == hash;
        let mut line = format!("{} shows {shown:02x?}", String::from_utf8_lossy(&member.name));
        if let Some((kind, mark)) = told {
            let last = application_data_hashes_told(world, member.device, mark, kind).pop();
            held &= last.as_deref() == Some(hash);
            line = format!("{line}, told {last:02x?}");
        }
        seen.push(line);
    }
    let observed = format!("{:?}, wanted {hash:02x?}: {}", group.suite, seen.join("; "));
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// The bytes of `message` with one bit changed in the first or the last byte of the one application data
/// hash `hash` in it, which stands in a group state.
fn with_changed_hash(message: &[u8], hash: &[u8], last: bool) -> Result<Vec<u8>, Failure> {
    let start = message.windows(hash.len()).position(|bytes| bytes == hash);
    let start = start.ok_or("the message carries no application data hash of the group state")?;
    let offset = if last { hash.len().saturating_sub(1) } else { 0 };
    let mut changed = message.to_vec();
    *changed.get_mut(start.saturating_add(offset)).ok_or("a hash past the end of its message")? ^= CHANGED_BIT;
    Ok(changed)
}

/// The first draft of a group begins with Nh zero bytes, which every later group state keeps until the
/// group owner gives another hash; that one stays in turn, through a change of something else too, until
/// the next, also Nh zero bytes again. A device without a group state shows none. The host and a group
/// member tell each with `CPB_EVENT_GROUP_STATE_ACCEPTED` and show it.
///
/// Requirement: T-124
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_draft_keeps_the_application_data_hash_until_it_is_changed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/application_data.rs::a_draft_keeps_the_application_data_hash_until_it_is_changed";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = created_group(&mut world, TEST, suite)?;
        let expected = "a host without a group state shows an application data hash of length 0";
        let claim = required(TEST, &[], "api.md 5.3", expected);
        failed.extend(all_hold(&mut world, claim, &group, &[], None)?);
        let none = hash_of(suite, NO_DATA_BYTE)?;
        let mark = world.mark();
        approve_first_state(&mut world, TEST, &group)?;
        let expected = "the first group state, in whose draft the group owner set no application data hash, has Nh \
                        zero bytes: the host shows them and tells them with CPB_EVENT_GROUP_STATE_ACCEPTED";
        let claim = required(TEST, &[], TEXT, expected);
        failed.extend(all_hold(&mut world, claim, &group, &none, Some((ACCEPTED, mark)))?);
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, NEW_NAME)?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        let (first, highest) = (hash_of(suite, FIRST_BYTE)?, hash_of(suite, HIGHEST_BYTE)?);
        let steps: [DraftStep<'_>; 6] = [
            ("sets nothing", None, &none),
            ("sets a hash", Some(&first), &first),
            ("changes only the session lifetime", None, &first),
            ("sets Nh bytes 0xFF", Some(&highest), &highest),
            ("sets Nh zero bytes", Some(&none), &none),
            ("changes only the session lifetime", None, &none),
        ];
        for (what, given, hash) in steps {
            let mark = world.mark();
            match given {
                Some(given) => approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(given)])?,
                None => next_group_state(&mut world, TEST, &group)?,
            }
            let expected = format!(
                "the group owner {what} in the draft: the host and the group member hold the group state with the hash \
                 set last, show it and tell it with CPB_EVENT_GROUP_STATE_ACCEPTED"
            );
            let claim = required(TEST, &["T-124"], TEXT, &expected);
            failed.extend(all_hold(&mut world, claim, &group, hash, Some((ACCEPTED, mark)))?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner gives the application data hash in the first draft of a group, and the first group
/// state has it; a new device that is bootstrapped, admitted and restarted shows it.
///
/// Requirement: T-123
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_group_state_has_the_hash_its_draft_was_given() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/application_data.rs::the_first_group_state_has_the_hash_its_draft_was_given";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = created_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let hash = hash_of(suite, FIRST_BYTE)?;
        draft_first_state(&mut world, TEST, host)?;
        let call = world.draft_set_application_data_hash(host, &hash)?;
        step_ok(&world, TEST, "api.md 8.2", call)?;
        let mark = world.mark();
        let call = approve_draft(&mut world, &group, host)?;
        step_ok(&world, TEST, "api.md 8.3", call)?;
        settle_network(&mut world, TEST)?;
        let expected = "the first group state has the application data hash the group owner set in its draft: the host \
                        shows it and tells it with CPB_EVENT_GROUP_STATE_ACCEPTED";
        let claim = required(TEST, &["T-123"], "format 11.2, 11.3; api.md 5.3, 8.2", expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((ACCEPTED, mark)))?);
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, NEW_NAME)?;
        let mark = world.mark();
        admit_held_devices(&mut world, TEST, &mut group)?;
        let expected = "a device admitted to the group shows and tells the application data hash of the group state \
                        that names it, which its draft kept from the one before";
        let claim = required(TEST, &[], "format 9.7, 11.3; api.md 5.3", expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((ACCEPTED, mark)))?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// `cpb_core_draft_set_application_data_hash` takes only a hash as long as those of the cipher suite of
/// the group: any other length gives `CPB_STATUS_INVALID_ARGUMENT`, changes nothing the host shows or
/// keeps, and leaves the draft the hash it had. Without a draft it answers as
/// `cpb_core_draft_set_group_name` does.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_hash_of_another_length_is_refused() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/application_data.rs::a_hash_of_another_length_is_refused";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let hash = hash_of(suite, FIRST_BYTE)?;
        approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&hash)])?;
        let name = world.draft_set_group_name(host, HOST_NAME)?.status;
        let alike = world.draft_set_application_data_hash(host, &hash)?.status;
        let expected = "without a draft cpb_core_draft_set_application_data_hash returns the status of \
                        cpb_core_draft_set_group_name, which is not CPB_STATUS_OK";
        let observed = format!("{suite:?}: {alike:?}, and the group name {name:?}");
        let claim = required(TEST, &[], "api.md 8.3, A.1", expected);
        if record(&world, claim, &observed, alike == name && alike != cpb_status::CPB_STATUS_OK)? == Outcome::Failed {
            failed.push(observed);
        }
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let ceiling = usize::try_from(CPB_MAX_HASH_LENGTH).map_err(|error| error.to_string())?;
        let lengths = [0, 1, hash.len().saturating_sub(1), hash.len().saturating_add(1), ceiling, ceiling + 1];
        for length in lengths.into_iter().filter(|length| *length != hash.len()) {
            let before = snapshot(&mut world, host)?;
            let status = world.draft_set_application_data_hash(host, &vec![SECOND_BYTE; length])?.status;
            let same = snapshot(&mut world, host)? == before;
            let expected = "cpb_core_draft_set_application_data_hash returns CPB_STATUS_INVALID_ARGUMENT for a hash of \
                            another length than Nh of the cipher suite of the group and changes nothing";
            let observed = format!("{suite:?}: {length} bytes: {status:?}, unchanged {same}");
            let claim = required(TEST, &[], "api.md 8.3, A.1", expected);
            let refused = status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && same;
            if record(&world, claim, &observed, refused)? == Outcome::Failed {
                failed.push(observed);
            }
        }
        let mark = world.mark();
        let call = approve_draft(&mut world, &group, host)?;
        step_ok(&world, TEST, "api.md 8.3", call)?;
        settle_network(&mut world, TEST)?;
        let expected = "a draft that was given only hashes of a wrong length keeps the one it began with: the next group \
                        state has it";
        let claim = required(TEST, &[], TEXT, expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((ACCEPTED, mark)))?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The application data hash outlasts a restart of the host and of a group member, in the epoch of its
/// group state and after an owner key update, which leaves the group state as it is and tells its hash with
/// `CPB_EVENT_EPOCH_CHANGED`; the first draft of the new epoch begins with it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_hash_outlasts_a_restart_and_an_owner_key_update() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/application_data.rs::the_hash_outlasts_a_restart_and_an_owner_key_update";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        let hash = hash_of(suite, FIRST_BYTE)?;
        approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&hash)])?;
        failed.extend(restarts_with(&mut world, TEST, &group, &hash)?);
        let mark = world.mark();
        update_owner_key(&mut world, TEST, &group)?;
        let expected = "an owner key update leaves the group state each device holds: it shows the application data hash \
                        of that group state and tells it with CPB_EVENT_EPOCH_CHANGED";
        let claim = required(TEST, &[], "format 6.5; api.md 5.3, 8.3", expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((EPOCH_CHANGED, mark)))?);
        failed.extend(restarts_with(&mut world, TEST, &group, &hash)?);
        let mark = world.mark();
        next_group_state(&mut world, TEST, &group)?;
        let expected = "the first group state of the new epoch, in whose draft no hash was set, has the application data \
                        hash of the last one of the epoch before";
        let claim = required(TEST, &[], TEXT, expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((ACCEPTED, mark)))?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Restarts each device of `group` cut off from the others, so that nobody can tell it the group state
/// again; gives what was seen where one does not show `hash` after it.
fn restarts_with(world: &mut World, test: &str, group: &Group, hash: &[u8]) -> Result<Option<String>, Failure> {
    let devices: Vec<usize> = [&group.host].into_iter().chain(&group.members).map(|member| member.device).collect();
    world.isolated.extend(devices.iter().map(|device| Participant::Device(*device)));
    for device in devices {
        restart(world, test, device)?;
    }
    let expected = "a device started again from its records, which hears nobody, shows the application data hash of the \
                    group state it holds";
    let seen = all_hold(world, required(test, &[], "format C.1; api.md 5.3", expected), group, hash, None)?;
    world.isolated.clear();
    for member in &group.members {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1", call)?;
        settle_network(world, test)?;
    }
    Ok(seen)
}

/// While the group copy of an approved group state waits to be saved, the host and the group member hold
/// the group state before it, with its hash; a host whose power fails then still holds it, and takes the
/// approved one with the hash its draft was given once the copy is saved.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_approved_hash_outlasts_a_loss_of_power() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/application_data.rs::an_approved_hash_outlasts_a_loss_of_power";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
    let host = group.host.device;
    let (first, second) = (hash_of(suite, FIRST_BYTE)?, hash_of(suite, SECOND_BYTE)?);
    approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&first)])?;
    world.left_unconfirmed.push((host, GROUP_COPY));
    approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&second)])?;
    let mut failed = Vec::new();
    for when in ["", ", also after a restart"] {
        let expected = format!(
            "while the group copy of an approved group state is not saved, every device shows the hash of the group \
             state before it{when}"
        );
        let claim = required(TEST, &[], "format 11.3; api.md 5.3, 8.3", &expected);
        failed.extend(all_hold(&mut world, claim, &group, &first, None)?);
        if when.is_empty() {
            restart(&mut world, TEST, host)?;
        }
    }
    world.left_unconfirmed.clear();
    let mark = world.mark();
    world.answer_held_stores(host)?;
    settle_network(&mut world, TEST)?;
    let expected = "once the group copy is saved the host takes the approved group state with the hash its draft was \
                    given, and the group member after it";
    let claim = required(TEST, &[], "format 11.3; api.md 5.3, 8.3", expected);
    failed.extend(all_hold(&mut world, claim, &group, &second, Some((ACCEPTED, mark)))?);
    fail_if_any(TEST, SEED, &failed)
}

/// The group copy carries the application data hash in its group state: a new device and a group member
/// that become the host begin their first draft with it. A copy whose hash was changed breaks the owner
/// signature, and neither takes it.
///
/// Requirement: R-079
/// Requirement: T-123
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_goes_on_with_the_hash_of_the_group_copy() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/application_data.rs::a_new_host_goes_on_with_the_hash_of_the_group_copy";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, is_member) in suites.into_iter().flat_map(|suite| [(suite, false), (suite, true)]) {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        let hash = hash_of(suite, FIRST_BYTE)?;
        approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&hash)])?;
        let new_host = if is_member { member_at(&group, 0)? } else { unnamed_device(&mut world, TEST, suite)? };
        let copy = last_group_copy(&world, &group)?;
        for last in [false, true] {
            let changed = with_changed_hash(&copy, &hash, last)?;
            let expected = "a device takes no group copy in whose group state a bit of the application data hash was \
                            changed: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SIGNATURE, nothing sent, stored or \
                            reported";
            let claim = discard_claim(TEST, &["R-079"], "format 6.1, 11.5", expected);
            if !discards_group_copy(&mut world, claim, &group, new_host.device, &changed, &[SIGNATURE])? {
                failed.push(format!(
                    "R-079 {suite:?}: a copy with a changed hash was not discarded, group member {is_member}, last \
                     byte {last}"
                ));
            }
        }
        let mark = world.mark();
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        let role = state_of(&mut world, new_host.device)?.role;
        let expected = "a device that became the host with a group copy, and set no hash in its draft, approves a group \
                        state with the application data hash of the copy; every device takes it";
        let claim = required(TEST, &["T-123"], "format 11.3, 11.5, 11.6; api.md 8.5", expected);
        failed.extend(all_hold(&mut world, claim, &group, &hash, Some((ACCEPTED, mark)))?);
        check(
            &world,
            required(TEST, &[], "format 11.6", "the device that took the group copy is the host"),
            &format!("role {role:?}"),
            role == cpb_role::CPB_ROLE_HOST,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device of `suite` as a line of a group state is to name it.
fn unnamed_device(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Member, Failure> {
    let device = new_device(world, test, "new host", suite)?;
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok(Member { device, key, reference, line: 0, name: NEW_NAME.to_vec() })
}

/// The `HostLine` and the group state update packet that the captured host `host` makes for the group
/// member with the key reference `reference`, which holds the group state `held`, each with `changes`
/// made to its group state after the owner signature.
fn carriers(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    (reference, held): (&[u8], u32),
    changes: &Value,
) -> Result<[(&'static str, Vec<u8>); 2], Failure> {
    let peer = || ("peer", json::hex(reference));
    let (line, _) = captured.quietly(world, host, "host_line", [peer(), ("changes", changes.clone())])?;
    let number = ("held_number", Value::Number(i128::from(held)));
    let (packet, _) = captured.quietly(world, host, "update_to", [peer(), number, ("changes", changes.clone())])?;
    Ok([("a HostLine", bytes_of(&line, "bytes")?), ("a group state update packet", bytes_of(&packet, "packet")?)])
}

/// The owner signature covers the application data hash: a group member discards a `HostLine` and a group
/// state update packet of a later group state in which one bit of the hash differs from what the group owner
/// signed. The bus takes any value of the hash that is signed, in either message, and shows and tells it,
/// also after a `HostLine`, which carries no display names.
///
/// Requirement: R-026
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_any_signed_hash_and_no_changed_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/application_data.rs::a_member_takes_any_signed_hash_and_no_changed_one";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = member_at(&group, 0)?;
        for switch in ["send_updates", "send_host_lines", "send_certificates"] {
            captured.set(&mut world, &host, switch, Value::Bool(false))?;
        }
        for filler in [FIRST_BYTE, HIGHEST_BYTE, NO_DATA_BYTE, SECOND_BYTE] {
            let hash = hash_of(suite, filler)?;
            // Both messages carry the group state approved here; the member takes one of them.
            for taken in [0, 1] {
                approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&hash)])?;
                let to = (member.reference.as_slice(), state_of(&mut world, member.device)?.group_state_number);
                for last in [false, true] {
                    let changed = json::object([(
                        "group_state",
                        json::object([(
                            "application_data_hash",
                            bytes_change(&with_changed_hash(&hash, &hash, last)?),
                        )]),
                    )]);
                    for (carrier, message) in carriers(&mut world, &captured, &host, to, &changed)? {
                        let expected = format!(
                            "a group member discards {carrier} of its host with a later group state in which a bit of the \
                             application data hash differs from what the group owner signed: CPB_STATUS_DISCARDED, the \
                             log names CPB_CHECK_SIGNATURE, nothing sent, stored or reported"
                        );
                        let claim = discard_claim(TEST, &["R-026", "R-054"], "format 6.1, 7.4, 9.7", &expected);
                        if !discards_naming(&mut world, claim, member.device, &host.address, message, SIGNATURE)? {
                            failed.push(format!("{suite:?}: {carrier} with a changed hash was not discarded"));
                        }
                    }
                }
                let honest = carriers(&mut world, &captured, &host, to, &json::object([]))?;
                let (carrier, message) = honest.into_iter().nth(taken).ok_or("no such message")?;
                let mark = world.mark();
                world.inject(Participant::Device(member.device), &host.address, message)?;
                let told = application_data_hashes_told(&world, member.device, mark, ACCEPTED);
                let shown = shown_by(&mut world, member.device)?;
                let expected = format!(
                    "a group member takes {carrier} of a later group state whatever application data hash the group owner \
                     signed: it tells that hash with one CPB_EVENT_GROUP_STATE_ACCEPTED and shows it"
                );
                let observed = format!("{suite:?}, {carrier}, {hash:02x?}: told {told:02x?}, shown {shown:02x?}");
                let claim = required(TEST, &[], "format 5, 6.1; api.md 5.3, 8.3", &expected);
                if record(&world, claim, &observed, told == [hash.clone()] && shown == hash)? == Outcome::Failed {
                    failed.push(observed);
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A removed group member shows the host the group state it holds in an `AnnouncementWithState`: the host
/// discards the message with a bit of the application data hash changed and answers the right one after it
/// with a `HostLine`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_discards_a_shown_group_state_with_a_changed_hash() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/application_data.rs::a_host_discards_a_shown_group_state_with_a_changed_hash";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let hash = hash_of(suite, FIRST_BYTE)?;
        approve(&mut world, TEST, &group, &[Change::ApplicationDataHash(&hash)])?;
        let (host, removed) = (group.host.device, member_at(&group, 0)?);
        world.isolated.push(Participant::Device(removed.device));
        remove_member(&mut world, TEST, &mut group, &removed)?;
        world.isolated.clear();
        let call = world.start_session(removed.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let is_held =
            |envelope: &cpb_simulator::Envelope| message_kind(&envelope.bytes) == Some(ANNOUNCEMENT_WITH_STATE);
        let shown = deliver_holding(&mut world, is_held)?.pop();
        let shown = shown.ok_or("the removed member sent no AnnouncementWithState")?;
        for last in [false, true] {
            let changed = with_changed_hash(&shown.bytes, &hash, last)?;
            let expected = "the host discards an AnnouncementWithState in whose group state a bit of the application \
                            data hash was changed: CPB_STATUS_DISCARDED, the log names CPB_CHECK_SIGNATURE, nothing \
                            sent, stored or reported";
            let claim = discard_claim(TEST, &[], "format 6.1, 7.6", expected);
            if !discards_naming(&mut world, claim, host, &shown.from_address, changed, SIGNATURE)? {
                failed.push(format!("{suite:?}: a shown group state with a changed hash was not discarded"));
            }
        }
        let mark = world.mark();
        let _ = world.inject(Participant::Device(host), &shown.from_address, shown.bytes.clone())?;
        let sent = sent_kinds(&world, host, mark);
        let expected = "the host then takes the AnnouncementWithState as the removed member sent it and answers it with \
                        one HostLine";
        let observed = format!("{suite:?}: sent {sent:?}");
        if record(&world, required(TEST, &[], "format 7.6", expected), &observed, sent == [HOST_LINE])?
            == Outcome::Failed
        {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
