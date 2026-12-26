// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The draft of a group state and the admission requests it takes devices from (format 8.5, 11.3;
//! api.md 8.3): a request stays until the group owner refuses the device or the host takes a group
//! state that names it; a draft keeps the line of the host, has no more lines than the core can
//! host, and is only in the memory of the core; a host starts also with the record of a request whose
//! deletion failed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::fmt::Write as _;

use cpb_conformance::catalog::restart;
use cpb_conformance::core_commands::{Arguments, Command, Refusal, refuses};
use cpb_conformance::group::{
    GROUP_NAME, GROUP_SESSION_LIFETIME_SECONDS, Group, HOST_NAME, NEXT_SESSION_LIFETIME_SECONDS,
    bootstrap_with_host_code, created_group, group_with_members, hosted_group, hosted_group_with, new_device,
    next_group_state, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::approve_draft;
use cpb_conformance::observe::{CERTIFICATE, group_states_taken, names_kind, required};
use cpb_conformance::states::{Snapshot, snapshot};
use cpb_conformance::{Failure, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::Call;
use cpb_simulator::interface::SignatureRequest;
use cpb_simulator::owner::OwnerAnswer;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::RecordOrder;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x0044_5241_4654_5331;
/// The display names of two new devices.
const NAMES: [&[u8]; 2] = [b"first new device", b"second new device"];
/// A display name of the group that a draft gives it and that no approval takes.
const DROPPED_GROUP_NAME: &[u8] = b"name of a dropped draft";
/// The lines of a group with its host and one group member.
const TWO_LINES: u32 = 2;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const INVALID_ARGUMENT: cpb_status = cpb_status::CPB_STATUS_INVALID_ARGUMENT;

/// Bootstraps the two new devices of `NAMES`; gives their code numbers, in that order.
fn two_requests(world: &mut World, test: &str, group: &Group) -> Result<[Vec<u8>; 2], Failure> {
    for name in NAMES {
        let device = new_device(world, test, "new device", group.suite)?;
        bootstrap_with_host_code(world, test, group, device, name)?;
    }
    let (_, requests) = world.admission_requests(group.host.device)?;
    let number_of = |name: &[u8]| {
        requests.iter().find(|request| request.proposed_display_name == name).map(|request| request.code_number.clone())
    };
    let [first, second] = NAMES.map(number_of);
    Ok([first.ok_or("no request of the first new device")?, second.ok_or("no request of the second new device")?])
}

/// The display names of the admission requests the host gives, in order.
fn names_held(world: &mut World, host: usize) -> Result<Vec<Vec<u8>>, Failure> {
    let (_, requests) = world.admission_requests(host)?;
    Ok(requests.into_iter().map(|request| request.proposed_display_name).collect())
}

/// How many records of an admission request a device holds.
fn request_records(world: &World, device: usize) -> usize {
    let kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST.0;
    world.devices.get(device).map_or(0, |holder| holder.store.records().filter(|(name, _)| name.kind == kind).count())
}

/// Whether a refused call changed nothing the device shows and asks to write nothing.
fn unchanged(world: &mut World, device: usize, before: &Snapshot) -> Result<bool, Failure> {
    let writes_asked = world.devices.get(device).is_some_and(|holder| !holder.store.pending().is_empty());
    Ok(!writes_asked && snapshot(world, device)? == *before)
}

/// The group owner refuses a new device on the host, ready or without a group state certificate:
/// `cpb_core_drop_admission_request` deletes its admission request and the record of it, and leaves the
/// other. The code number is then unknown to the core: it is refused with
/// `CPB_STATUS_INVALID_ARGUMENT`, and no draft takes the device. Admission requests outlast a restart,
/// and a refused one does not come back.
///
/// Requirement: T-130
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_drops_the_admission_request_of_a_refused_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/drafts.rs::the_host_drops_the_admission_request_of_a_refused_device";
    let mut failed = Vec::new();
    for ready in [true, false] {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let host = group.host.device;
        let [refused, _] = two_requests(&mut world, TEST, &group)?;
        restart(&mut world, TEST, host)?;
        if !ready {
            world.left_unconfirmed.push((host, CERTIFICATE));
            next_group_state(&mut world, TEST, &group)?;
        }
        let as_said = state_of(&mut world, host)?.ready == ready;
        let held = names_held(&mut world, host)?;
        let records = request_records(&world, host);
        let dropped = world.drop_admission_request(host, &refused)?.status;
        let left = names_held(&mut world, host)?;
        let records_left = request_records(&world, host);
        let again = world.drop_admission_request(host, &refused)?.status;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let added = world.draft_add_member(host, Some(&refused), NAMES[0])?.0.status;
        world.left_unconfirmed.clear();
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        restart(&mut world, TEST, host)?;
        let after_restart = names_held(&mut world, host)?;
        let observed = format!(
            "ready {ready} (reached {as_said}): held after a restart {}, {records} records; \
             cpb_core_drop_admission_request {dropped:?}, left {}, {records_left} records; again {again:?}; \
             cpb_core_draft_add_member with its code number {added:?}; after another restart {}",
            held.len(),
            left.len(),
            after_restart.len()
        );
        let both = held == NAMES && records == NAMES.len();
        let only_second = [NAMES[1]];
        let one_left = left == only_second && records_left == only_second.len() && after_restart == only_second;
        let answers = dropped == cpb_status::CPB_STATUS_OK && again == INVALID_ARGUMENT && added == INVALID_ARGUMENT;
        let expected = "after a restart the host gives both admission requests; cpb_core_drop_admission_request \
                        returns CPB_STATUS_OK and deletes the one with that code number and its \
                        CPB_RECORD_ADMISSION_REQUEST, not the other; the same call again and \
                        cpb_core_draft_add_member with that code number return CPB_STATUS_INVALID_ARGUMENT; the \
                        request does not come back at a restart";
        let claim = required(TEST, &["T-130"], "format C.3, 8.5; api.md 8.3, A.1", expected);
        if record(&world, claim, &observed, as_said && both && one_left && answers)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The place of a new device in `NAMES`.
type Place = usize;

/// The line index of each of `devices` in the open draft of the host; none for a device without a line in it.
fn lines_in_the_draft(world: &mut World, host: usize, devices: &[Vec<u8>]) -> Result<Vec<Option<u16>>, Failure> {
    let mut lines = Vec::new();
    for device in devices {
        let (found, line) = world.draft_find_member(host, device)?;
        lines.push(found.is_ok().then_some(line));
    }
    Ok(lines)
}

/// The group owner refuses a new device that has a line in the open draft: `cpb_core_drop_admission_request`
/// takes that line out of the draft too, and the lines after it move up; it leaves alone a draft that has none
/// for the device. The group state then approved names the devices left and not the refused one, which stays a
/// bootstrapped device.
///
/// Requirement: T-130
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refused_device_loses_its_line_in_the_draft() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/drafts.rs::a_refused_device_loses_its_line_in_the_draft";
    const REFUSED: Place = 0;
    const OTHER: Place = 1;
    /// The line of the first device added to a draft with the host and one group member.
    const FIRST_NEW_LINE: u16 = 2;
    let mut failed = Vec::new();
    let drafts: [(&str, &[Place]); 3] = [
        ("the refused device alone", &[REFUSED]),
        ("the refused device and another after it", &[REFUSED, OTHER]),
        ("another device alone", &[OTHER]),
    ];
    for (added, places) in drafts {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), 1)?;
        let host = group.host.device;
        let member = group.members.first().ok_or("the group has no member")?.reference.clone();
        let numbers = two_requests(&mut world, TEST, &group)?;
        let (_, requests) = world.admission_requests(host)?;
        let device_of = |place: Place| {
            let wanted = NAMES.get(place)?;
            requests
                .iter()
                .find(|request| request.proposed_display_name == *wanted)
                .map(|request| request.device.clone())
        };
        let refused = device_of(REFUSED).ok_or("no request of the refused device")?;
        let other = device_of(OTHER).ok_or("no request of the other device")?;
        let devices = [group.host.reference.clone(), member, refused, other];
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        for place in places {
            let (number, name) =
                (numbers.get(*place).ok_or("no such request")?, NAMES.get(*place).ok_or("no such name")?);
            let (call, _) = world.draft_add_member(host, Some(number), name)?;
            step_ok(&world, TEST, "api.md 8.3", call)?;
        }
        let number = numbers.get(REFUSED).ok_or("no request of the refused device")?;
        let dropped = world.drop_admission_request(host, number)?.status;
        let in_draft = lines_in_the_draft(&mut world, host, &devices)?;
        let approved = approve_draft(&mut world, &group, host)?.status;
        settle_network(&mut world, TEST)?;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let in_state = lines_in_the_draft(&mut world, host, &devices)?;
        let names_other = places.contains(&OTHER);
        // A device added to the next draft stands after the last line, so its line is their number.
        let count = if names_other {
            None
        } else {
            let (call, line) = world.draft_add_member(host, numbers.get(OTHER).map(Vec::as_slice), NAMES[OTHER])?;
            step_ok(&world, TEST, "api.md 8.3", call)?;
            Some(line)
        };
        let mut roles = Vec::new();
        for reference in devices.iter().skip(usize::from(FIRST_NEW_LINE)) {
            let position = device_with(&mut world, reference)?;
            roles.push(state_of(&mut world, position)?.role);
        }
        let expected_lines = [Some(0), Some(1), None, names_other.then_some(FIRST_NEW_LINE)];
        let other_role = if names_other { cpb_role::CPB_ROLE_MEMBER } else { cpb_role::CPB_ROLE_NEW_DEVICE };
        let held = [dropped, approved] == [cpb_status::CPB_STATUS_OK; 2]
            && in_draft == expected_lines
            && in_state == expected_lines
            && count.is_none_or(|line| line == FIRST_NEW_LINE)
            && roles == [cpb_role::CPB_ROLE_NEW_DEVICE, other_role];
        let observed = format!(
            "{added} added: cpb_core_drop_admission_request {dropped:?}; lines of host, group member, refused and other \
             device {in_draft:?}; approved {approved:?}; lines of the group state {in_state:?}, the next device added \
             to it is line {count:?}; roles of the refused and the other device {roles:?}"
        );
        let expected = "cpb_core_drop_admission_request of a device returns CPB_STATUS_OK and takes its line out of the \
                        open draft, if it has one: cpb_core_draft_find_member gives it none and the others the lines \
                        without it; the group state approved from the draft has the same lines, and the refused device \
                        stays a bootstrapped device";
        let claim = required(TEST, &["T-130"], "format 8.5, 11.3, C.3; api.md 8.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What an approved group state that the host has not taken yet waits for (api.md 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitsFor {
    /// The signature of the group owner, who gives it later.
    Signature,
    /// The signature of the group owner, who never gives it.
    CancelledSignature,
    /// The confirmation of the approved change.
    ApprovedChange,
    /// The confirmation of the group copy.
    GroupCopy,
}

/// Approves the draft of the host, brings the group state to where it `waits`, and gives the request for the
/// signature of the group owner, if it is not answered yet.
fn approved_and_waiting(
    world: &mut World,
    test: &str,
    group: &Group,
    waits: WaitsFor,
) -> Result<Option<SignatureRequest>, Failure> {
    let host = group.host.device;
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Hold;
    let approved = approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3", approved)?;
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Sign;
    let (asker, request) = world.held_signatures.pop().ok_or("the host asked for no signature")?;
    if [WaitsFor::Signature, WaitsFor::CancelledSignature].contains(&waits) {
        return Ok(Some(request));
    }
    world.store_policy.hold = true;
    world.sign_held(asker, &request)?;
    if waits == WaitsFor::GroupCopy {
        world.answer_picked_stores(host, |pending| names_kind(pending, APPROVED_CHANGE))?;
    }
    Ok(None)
}

/// The names of the writes the host waits for.
fn writes_asked(world: &World, host: usize) -> Vec<RecordName> {
    let pending = world.devices.get(host).map(|holder| holder.store.pending()).unwrap_or_default();
    pending.iter().map(|pending| pending.name).collect()
}

/// The group owner refuses a new device that an approved group state names which the host has not taken yet:
/// `cpb_core_drop_admission_request` returns `CPB_STATUS_WRONG_STATE` and changes nothing. Once the group state
/// is signed and stored, the device is a group member; if the group owner does not sign it, the device can be
/// refused, and the group state approved next does not name it.
///
/// Requirement: T-130
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_of_an_approved_group_state_is_not_refused() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/drafts.rs::a_device_of_an_approved_group_state_is_not_refused";
    let mut failed = Vec::new();
    for waits in [WaitsFor::Signature, WaitsFor::CancelledSignature, WaitsFor::ApprovedChange, WaitsFor::GroupCopy] {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let host = group.host.device;
        let [refused, _] = two_requests(&mut world, TEST, &group)?;
        let device = device_named(&mut world, host, NAMES[0])?;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let (added, _) = world.draft_add_member(host, Some(&refused), NAMES[0])?;
        step_ok(&world, TEST, "api.md 8.3", added)?;
        let request = approved_and_waiting(&mut world, TEST, &group, waits)?;

        let before = (snapshot(&mut world, host)?, names_held(&mut world, host)?, writes_asked(&world, host));
        let status = world.drop_admission_request(host, &refused)?.status;
        let after = (snapshot(&mut world, host)?, names_held(&mut world, host)?, writes_asked(&world, host));
        let same = before == after;

        let mut again = None;
        if let Some(request) = request {
            if waits == WaitsFor::CancelledSignature {
                world.cancel_signature(Participant::Device(host), request.request_id)?;
                let dropped = world.drop_admission_request(host, &refused)?.status;
                again = Some([dropped, approve_draft(&mut world, &group, host)?.status]);
            } else {
                world.sign_held(Participant::Device(host), &request)?;
            }
        }
        world.store_policy.hold = false;
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        let role = state_of(&mut world, device)?.role;
        let left = names_held(&mut world, host)?;
        let (comes, calls) = if waits == WaitsFor::CancelledSignature {
            (cpb_role::CPB_ROLE_NEW_DEVICE, Some([cpb_status::CPB_STATUS_OK; 2]))
        } else {
            (cpb_role::CPB_ROLE_MEMBER, None)
        };
        let held = status == cpb_status::CPB_STATUS_WRONG_STATE
            && same
            && again == calls
            && role == comes
            && left == [NAMES[1]];
        let observed = format!(
            "waits for {waits:?}: cpb_core_drop_admission_request {status:?}, all as before {same}; after a cancelled \
             signature, refused again and the draft approved {again:?}; then the role of the device is {role:?} and \
             the host holds {} admission requests",
            left.len()
        );
        let expected = "cpb_core_drop_admission_request of a device that an approved group state names returns \
                        CPB_STATUS_WRONG_STATE until the host takes that group state, and changes nothing; signed and \
                        stored, the group state makes the device a group member; with its signature cancelled, the \
                        device is refused with CPB_STATUS_OK and the group state approved next does not name it";
        let claim = required(TEST, &["T-130"], "format 8.5, 11.3, C.3; api.md 8.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The position of the new device that proposed `name` to the host.
fn device_named(world: &mut World, host: usize, name: &[u8]) -> Result<usize, Failure> {
    let (_, requests) = world.admission_requests(host)?;
    let request = requests.iter().find(|request| request.proposed_display_name == name);
    let reference = request.map(|request| request.device.clone()).ok_or("no request of the device")?;
    device_with(world, &reference)
}

/// The position of the device with the key reference `reference`.
fn device_with(world: &mut World, reference: &[u8]) -> Result<usize, Failure> {
    for position in 0..world.devices.len() {
        if world.key_reference_of(position)? == reference {
            return Ok(position);
        }
    }
    Err(Failure::from("no device of the world has this key reference"))
}

/// The host keeps the admission request of a device in a draft until it takes the group state that
/// names the device: also while that group state is approved and its group copy not yet saved. Then it
/// deletes that request, and keeps the one of the device the group state does not name (format 8.5,
/// 11.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_admission_request_stays_until_a_group_state_names_the_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/drafts.rs::an_admission_request_stays_until_a_group_state_names_the_device";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
    let host = group.host.device;
    let [admitted, _] = two_requests(&mut world, TEST, &group)?;
    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    let (added, _) = world.draft_add_member(host, Some(&admitted), NAMES[0])?;
    step_ok(&world, TEST, "api.md 8.3", added)?;
    let mut held = vec![names_held(&mut world, host)?];
    world.store_policy.hold = true;
    let approved = approve_draft(&mut world, &group, host)?;
    step_ok(&world, TEST, "api.md 8.3", approved)?;
    held.push(names_held(&mut world, host)?);
    world.answer_picked_stores(host, |pending| names_kind(pending, APPROVED_CHANGE))?;
    held.push(names_held(&mut world, host)?);
    let records = request_records(&world, host);
    world.store_policy.hold = false;
    world.answer_held_stores(host)?;
    settle_network(&mut world, TEST)?;
    let left = names_held(&mut world, host)?;
    let records_left = request_records(&world, host);
    let kept = held.iter().all(|names| names == &NAMES) && records == NAMES.len();
    let claim = required(
        TEST,
        &[],
        "format 8.5, 11.3; api.md 8.3",
        "the host gives both admission requests while one of the devices is in the draft, while the group state that \
         names it is being stored and while its group copy is being saved; once the copy is confirmed only the \
         request of the other device is left, and one CPB_RECORD_ADMISSION_REQUEST",
    );
    let counts: Vec<usize> = held.iter().map(Vec::len).collect();
    let observed = format!(
        "requests given before the copy was saved {counts:?}, {records} records; after it {}, {records_left} records",
        left.len()
    );
    check(&world, claim, &observed, kept && left == [NAMES[1]] && records_left == left.len())
}

/// How the group owner decides on an admission request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    /// The group owner approves a group state that names the device.
    Admitted,
    /// The group owner refuses the device.
    Refused,
}

/// The display names of the new devices of one run, in the order in which they are bootstrapped.
#[derive(Clone, Copy, Debug)]
struct Arrivals {
    /// The device whose request ends and whose record stays, since its deletion fails.
    decided: &'static [u8],
    /// A device that waits beside it, if there is one.
    beside: Option<&'static [u8]>,
    /// A device that comes after the decision and before the restart.
    later: &'static [u8],
    /// A device that comes after the restart.
    last: &'static [u8],
}

impl Arrivals {
    const ALONE: Self = Self { decided: NAMES[0], beside: None, later: b"later new device", last: b"last new device" };
    const WITH_ANOTHER: Self = Self { beside: Some(NAMES[1]), ..Self::ALONE };

    /// Those that wait for the group owner after the restart, in order.
    fn waiting(self) -> Vec<Vec<u8>> {
        self.beside.into_iter().chain([self.later]).map(<[u8]>::to_vec).collect()
    }
}

/// A new device that proposes `name` is bootstrapped on the host.
fn arrives(world: &mut World, test: &str, group: &Group, name: &[u8]) -> Result<(), Failure> {
    let device = new_device(world, test, "new device", group.suite)?;
    bootstrap_with_host_code(world, test, group, device, name)?;
    Ok(())
}

/// The code number of the admission request of the device that proposed `name`, if the host gives one.
fn number_of(world: &mut World, host: usize, name: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
    let (_, requests) = world.admission_requests(host)?;
    let request = requests.into_iter().find(|request| request.proposed_display_name == name);
    Ok(request.map(|request| request.code_number))
}

/// The group owner decides on the request of the device that proposed `name`, and the host asks to delete its
/// record, which fails: the host no longer gives the request, and the record stays.
fn decides_and_the_record_stays(
    world: &mut World,
    test: &str,
    group: &Group,
    (decision, name): (Decision, &[u8]),
) -> Result<(), Failure> {
    let host = group.host.device;
    let number = number_of(world, host, name)?.ok_or("no request of the device")?;
    let records = request_records(world, host);
    world.kept_at_deletion.push((host, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST));
    match decision {
        Decision::Admitted => {
            let begun = world.draft_begin(host)?;
            step_ok(world, test, "api.md 8.3", begun)?;
            let (added, _) = world.draft_add_member(host, Some(&number), name)?;
            step_ok(world, test, "api.md 8.3", added)?;
            let approved = approve_draft(world, group, host)?;
            step_ok(world, test, "api.md 8.3", approved)?;
        }
        Decision::Refused => {
            let dropped = world.drop_admission_request(host, &number)?;
            step_ok(world, test, "api.md 8.3", dropped)?;
        }
    }
    settle_network(world, test)?;
    let failed = world.kept_deletions;
    let is_given = number_of(world, host, name)?.is_some();
    let records_left = request_records(world, host);
    step(
        world,
        test,
        "format 8.5, 11.3; api.md 5.2, 8.3",
        "a host whose group owner has decided on a new device no longer gives its admission request and asks to delete \
         the record; the application answers CPB_STATUS_STORAGE_FAILED and keeps the record",
        &format!(
            "{decision:?}: request given {is_given}; deletions failed {failed}; records {records}, then {records_left}"
        ),
        !is_given && failed > 0 && records_left == records,
    )
}

/// The power of the host fails and it starts again, given its records in `order`; gives the call that failed or
/// the last one, and what the host then shows as the names of its admission requests.
fn starts_with_its_records(
    world: &mut World,
    test: &str,
    host: usize,
    order: RecordOrder,
) -> Result<(Call, Vec<Vec<u8>>), Failure> {
    world.lose_power(host)?;
    let call = world.start_device(host, Start { record_order: order, ..Start::default() })?;
    if !call.is_ok() {
        return Ok((call, Vec::new()));
    }
    settle_network(world, test)?;
    Ok((call, names_held(world, host)?))
}

/// The host after a startup: the names of the admission requests it gives, and whether they are those of `names`
/// in the order of bootstrapping, each with its record and no record beside them.
fn holds_only(world: &World, host: usize, given: &[Vec<u8>], names: &[Vec<u8>]) -> (String, bool) {
    let records = request_records(world, host);
    let shown: Vec<_> = given.iter().map(|name| String::from_utf8_lossy(name)).collect();
    (format!("requests given {shown:?}, records of requests {records}"), given == names && records == names.len())
}

/// One run of `a_host_starts_with_the_record_of_a_request_whose_deletion_failed`; gives what was observed if it
/// did not hold.
fn starts_after_a_failed_deletion(
    test: &str,
    decision: Decision,
    arrivals: Arrivals,
    order: RecordOrder,
) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, life_cycle_suite())?;
    let host = group.host.device;
    for name in [Some(arrivals.decided), arrivals.beside].into_iter().flatten() {
        arrives(&mut world, test, &group, name)?;
    }
    decides_and_the_record_stays(&mut world, test, &group, (decision, arrivals.decided))?;
    arrives(&mut world, test, &group, arrivals.later)?;
    let records = request_records(&world, host);

    world.kept_at_deletion.clear();
    let (call, given) = starts_with_its_records(&mut world, test, host, order)?;
    let mut waiting = arrivals.waiting();
    let mut observed = format!(
        "{decision:?}, another request beside it {}, records {order:?}: {records} records of requests given back, {} \
         returned {:?}",
        arrivals.beside.is_some(),
        call.function,
        call.status
    );
    let mut held = call.is_ok();
    if call.is_ok() {
        // A refusal is kept nowhere, so the request of a refused device is back with its record.
        let mut expected = waiting.clone();
        if decision == Decision::Refused {
            expected.insert(0, arrivals.decided.to_vec());
        }
        let (shown, is_right) = holds_only(&world, host, &given, &expected);
        let state = state_of(&mut world, host)?;
        held &= is_right && state.role == cpb_role::CPB_ROLE_HOST && state.ready;
        let _ = write!(observed, "; role {:?}, ready {}, {shown}", state.role, state.ready);

        let number = number_of(&mut world, host, arrivals.decided)?;
        if let (Decision::Refused, Some(number)) = (decision, number) {
            let dropped = world.drop_admission_request(host, &number)?;
            settle_network(&mut world, test)?;
            let given = names_held(&mut world, host)?;
            let (shown, is_right) = holds_only(&world, host, &given, &waiting);
            held &= dropped.is_ok() && is_right;
            let _ = write!(observed, "; refused again {:?}, {shown}", dropped.status);
        }

        arrives(&mut world, test, &group, arrivals.last)?;
        waiting.push(arrivals.last.to_vec());
        let (again, given) = starts_with_its_records(&mut world, test, host, order)?;
        let (shown, is_right) = holds_only(&world, host, &given, &waiting);
        held &= again.is_ok() && is_right;
        let _ = write!(
            observed,
            "; with one more device and another restart {} returned {:?}, {shown}",
            again.function, again.status
        );
    }
    let expected = "a host starts from the records it holds, the one of a decided admission request whose deletion \
                    failed among them: every call of the startup returns CPB_STATUS_OK, it is the host, ready, and \
                    gives the requests that wait for the group owner in the order of bootstrapping. It gives none of a \
                    device that its group state names, and its record is deleted after this startup; the request of a \
                    refused device is among them again, and refusing it once more deletes it with its record. After \
                    one more device and another restart it gives only those that still wait";
    let claim = required(test, &[], "api.md 3.1, 5.2, 8.3; format 8.5, 11.3, C.3", expected);
    Ok((record(&world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// The group owner admits or refuses a new device, and the deletion of the record of its admission request
/// fails, so that the record stays. Another new device is bootstrapped, and the host restarts: it starts from
/// all of its records, in whatever order the application gives them back, and holds the requests that wait for
/// the group owner. The device it admitted is a group member and has no request (format 8.5), and its record is
/// deleted after the startup. The request of the device it refused is held again, since the core continues from
/// whatever record it is given (api.md 5.2), until the group owner refuses the device once more.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_starts_with_the_record_of_a_request_whose_deletion_failed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/drafts.rs::a_host_starts_with_the_record_of_a_request_whose_deletion_failed";
    let mut failed = Vec::new();
    for decision in [Decision::Admitted, Decision::Refused] {
        for arrivals in [Arrivals::ALONE, Arrivals::WITH_ANOTHER] {
            for order in [RecordOrder::FromTheSeed, RecordOrder::Reversed] {
                failed.extend(starts_after_a_failed_deletion(TEST, decision, arrivals, order)?);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A draft has no more lines than the core can host, that of the host included, and the host's own line
/// stays in it: with room for two lines, `cpb_core_draft_add_member` gives `CPB_STATUS_CAPACITY` for the
/// third and `cpb_core_draft_remove_member` of the host `CPB_STATUS_INVALID_ARGUMENT`. A device added
/// stands after the last line, and the lines after a removed one move up.
///
/// Requirement: T-124
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_draft_keeps_the_line_of_the_host_and_the_limit_of_the_core() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/drafts.rs::a_draft_keeps_the_line_of_the_host_and_the_limit_of_the_core";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(suite);
    config.limits.max_hosted_members = TWO_LINES;
    let group = hosted_group_with(&mut world, TEST, config)?;
    let host = group.host.device;
    let [first, second] = two_requests(&mut world, TEST, &group)?;
    let (_, requests) = world.admission_requests(host)?;
    let first_device = requests.first().map(|request| request.device.clone()).ok_or("no admission request")?;
    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    let (added, line) = world.draft_add_member(host, Some(&first), NAMES[0])?;
    let (beyond, _) = world.draft_add_member(host, Some(&second), NAMES[1])?;
    let own = world.draft_remove_member(host, &group.host.reference)?;
    let removed = world.draft_remove_member(host, &first_device)?;
    let (instead, line_instead) = world.draft_add_member(host, Some(&second), NAMES[1])?;
    let (_, host_line) = world.draft_find_member(host, &group.host.reference)?;
    let statuses = [added, beyond, own, removed, instead].map(|call| call.status);
    let lines = [host_line, line, line_instead];
    let claim = required(
        TEST,
        &["T-124"],
        "format 11.3; api.md 8.3, A.1",
        "on a core with max_hosted_members of 2, in a draft with the line of the host: a new device is added as line \
         1; cpb_core_draft_add_member of another returns CPB_STATUS_CAPACITY; cpb_core_draft_remove_member of the \
         host itself returns CPB_STATUS_INVALID_ARGUMENT; the new device is removed, the other added as line 1; the \
         host has line 0",
    );
    let expected = [
        cpb_status::CPB_STATUS_OK,
        cpb_status::CPB_STATUS_CAPACITY,
        INVALID_ARGUMENT,
        cpb_status::CPB_STATUS_OK,
        cpb_status::CPB_STATUS_OK,
    ];
    check(&world, claim, &format!("{statuses:?}; lines {lines:?}"), statuses == expected && lines == [0, 1, 1])
}

/// A call that puts one part into a draft.
type DraftCall<'a> = &'a dyn Fn(&mut World) -> Result<Call, String>;

/// The first draft of a group just created is empty, and `cpb_core_approve_draft` takes it only with
/// the line of the device itself, a session lifetime and the display name of the group: without any one
/// of them it gives `CPB_STATUS_WRONG_STATE` and changes nothing; with all of them it is approved.
///
/// Requirement: T-125
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_draft_needs_the_device_a_lifetime_and_a_name() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/drafts.rs::the_first_draft_needs_the_device_a_lifetime_and_a_name";
    let mut world = World::new(SEED);
    let group = created_group(&mut world, TEST, life_cycle_suite())?;
    let host = group.host.device;
    let own_line = |world: &mut World| world.draft_add_member(host, None, HOST_NAME).map(|(call, _)| call);
    let lifetime = |world: &mut World| world.draft_set_session_lifetime(host, GROUP_SESSION_LIFETIME_SECONDS);
    let name = |world: &mut World| world.draft_set_group_name(host, GROUP_NAME);
    let parts: [(&str, DraftCall<'_>); 3] =
        [("its own line", &own_line), ("a session lifetime", &lifetime), ("a group name", &name)];
    let given = Arguments::of_no_device(group.suite);
    let mut failed = Vec::new();
    for (missing, _) in parts {
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.2", begun)?;
        for (_, set) in parts.iter().filter(|(part, _)| *part != missing) {
            let call = set(&mut world)?;
            step_ok(&world, TEST, "api.md 8.2", call)?;
        }
        let expected = format!(
            "cpb_core_approve_draft of the first draft without {missing} returns CPB_STATUS_WRONG_STATE and changes \
             nothing"
        );
        let claim = required(TEST, &["T-125"], "format 11.2; api.md 8.2, A.1", &expected);
        let refusal = Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE);
        if !refuses(&mut world, claim, host, Command::ApproveDraft, &given, refusal)? {
            failed.push(format!("{expected}: it did not"));
        }
    }
    // The last draft lacks only the group name, and stays as it is.
    let call = name(&mut world)?;
    step_ok(&world, TEST, "api.md 8.2", call)?;
    let approved = approve_draft(&mut world, &group, host)?;
    let role = state_of(&mut world, host)?.role;
    let observed = format!("with the missing part {:?}, role {role:?}", approved.status);
    let expected = "a draft refused for want of the group name stays: given it, it is approved, and the device takes \
                    the group state as its host";
    let claim = required(TEST, &["T-125"], "format 11.2, 11.3; api.md 8.2, 8.3", expected);
    if record(&world, claim, &observed, approved.is_ok() && role == cpb_role::CPB_ROLE_HOST)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A draft is only in the memory of the core: a restart loses it, and beginning a draft drops the one
/// before. A group state approved afterwards has nothing of the lost one (api.md 8.3, A.1).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_restart_or_a_new_draft_drops_the_draft() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/drafts.rs::a_restart_or_a_new_draft_drops_the_draft";
    let mut failed = Vec::new();
    for by_restart in [true, false] {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, life_cycle_suite())?;
        let host = group.host.device;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let changed = world.draft_set_group_name(host, DROPPED_GROUP_NAME)?;
        step_ok(&world, TEST, "api.md 8.3", changed)?;
        let mut gone = true;
        if by_restart {
            restart(&mut world, TEST, host)?;
            let before = snapshot(&mut world, host)?;
            gone = approve_draft(&mut world, &group, host)?.status == cpb_status::CPB_STATUS_WRONG_STATE
                && unchanged(&mut world, host, &before)?;
        }
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let changed = world.draft_set_session_lifetime(host, NEXT_SESSION_LIFETIME_SECONDS)?;
        step_ok(&world, TEST, "api.md 8.3", changed)?;
        let mark = world.mark();
        let approved = approve_draft(&mut world, &group, host)?;
        settle_network(&mut world, TEST)?;
        let taken = group_states_taken(&world, host, mark);
        let names: Vec<_> = taken.iter().map(|(_, name)| String::from_utf8_lossy(name).into_owned()).collect();
        let observed = format!(
            "dropped by a restart {by_restart}: no draft to approve {gone}; the draft begun after it {:?}; group names \
             taken {names:?}",
            approved.status
        );
        let expected = "after a restart cpb_core_approve_draft returns CPB_STATUS_WRONG_STATE for want of a draft; a \
                        draft begun after a restart, or after another draft, is that of the group state the host \
                        holds: approved, it leaves the group its display name";
        let one = matches!(taken.as_slice(), [(_, name)] if name == GROUP_NAME);
        let claim = required(TEST, &[], "api.md 8.3, A.1", expected);
        if record(&world, claim, &observed, gone && approved.is_ok() && one)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
