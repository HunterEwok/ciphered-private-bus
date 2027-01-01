// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device shows of a group state it holds with all its lines (api.md 8.3, 8.5; format 6.1, 6.4):
//! the host the one it hosts, a device that took a group copy the one of the copy until it is the host,
//! and either the draft until the group owner approves it. Reading changes nothing, and a device that does
//! not hold the group state asked for says so.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{remove_member, restart, update_owner_key};
use cpb_conformance::group::{
    GROUP_NAME, GROUP_SESSION_LIFETIME_SECONDS, Group, HOST_NAME, Member, application_data_hash_of,
    bootstrap_with_host_code, created_group, group_with_members, held_admission_requests, new_device, settle_network,
    state_of, step, step_ok,
};
use cpb_conformance::manage::{
    Change, FormerHost, approve, approve_draft, approve_on_new_host, close_group, give_group_copy, last_group_copy,
    update_owner_key_on,
};
use cpb_conformance::observe::{asks_to_store, names_kind, require_suites, required, suite_lengths, supported_suites};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{DeviceState, Subject, expect_state, reach, snapshot};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::commands::{ShownGroupState, ShownLine};
use cpb_simulator::interface::SignatureRequest;
use cpb_simulator::owner::OwnerAnswer;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_core_state, cpb_group_state_source, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5348_4f57_4c49_4e45;
/// The display name of a device the group did not name before.
const NEW_NAME: &[u8] = b"new device";
/// The display name the group owner gives the group later.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// The byte an application data hash of these tests is filled with.
const HASH_BYTE: u8 = 0x5a;
/// The byte that fills the application data hash of a group state without such data (format 5).
const NO_DATA_BYTE: u8 = 0;
/// The group state number of a draft, which has none yet.
const NUMBER_OF_A_DRAFT: u32 = 0;
/// The maximum session lifetime that a draft shows until the application sets one.
const NO_LIFETIME_YET: u32 = 0;
/// The group members of the group whose group states are shown.
const MEMBERS: usize = 2;

const HOSTED: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED;
const COPY: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_COPY;
const DRAFT: cpb_group_state_source = cpb_group_state_source::CPB_GROUP_STATE_SOURCE_DRAFT;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;

/// The signatures an approval asks for one after another: in the first of an epoch those of the owner key
/// confirmation and of the group state, later that of the group state (api.md 8.3).
const SIGNATURES_OF_THE_FIRST_APPROVAL: usize = 2;
const SIGNATURES_OF_A_LATER_APPROVAL: usize = 1;

/// The states in which a device takes a group copy (format C.3).
const TAKERS: [DeviceState; 4] =
    [DeviceState::NewDevice, DeviceState::Bootstrapped, DeviceState::MemberWithoutCertificate, DeviceState::Member];

/// How many owner key updates the group owner made before the group state of a group copy, and how many
/// after it.
const UPDATES_AROUND_THE_GROUP_STATE: [(usize, usize); 4] = [(0, 0), (0, 1), (0, 2), (1, 1)];

/// A group state as the interface shows it.
#[derive(Clone, Debug)]
struct Shown {
    /// What is said of the whole.
    whole: ShownGroupState,
    /// Its lines, in the order of their indexes.
    lines: Vec<ShownLine>,
}

impl Shown {
    /// The group state that `state` names, with a line for each device of `group`, whose display name is
    /// `group_name`.
    fn of_group(group: &Group, state: &cpb_core_state, group_name: &[u8]) -> Result<Self, Failure> {
        let mut named: Vec<(u16, ShownLine)> =
            group.members.iter().map(|member| (member.line, line_of(member, false))).collect();
        named.push((group.host.line, line_of(&group.host, true)));
        named.sort_by_key(|(line, _)| *line);
        let lines: Vec<ShownLine> = named.into_iter().map(|(_, line)| line).collect();
        let whole = ShownGroupState {
            epoch: state.epoch,
            number: state.group_state_number,
            application_data_hash: application_data_hash_of(state),
            group_name: group_name.to_vec(),
            line_count: count_of(&lines)?,
            max_session_lifetime: GROUP_SESSION_LIFETIME_SECONDS,
        };
        Ok(Self { whole, lines })
    }

    /// The draft that begins as this group state on the device `host`, whose core is in `epoch`.
    fn as_draft_on(&self, host: &[u8], epoch: u16) -> Self {
        let mut draft = self.clone();
        draft.whole.epoch = epoch;
        draft.whole.number = NUMBER_OF_A_DRAFT;
        for line in &mut draft.lines {
            line.is_host = line.device == host;
        }
        draft
    }

    /// Puts `line` where the core said it added it.
    fn add(&mut self, index: u16, line: ShownLine) -> Result<(), Failure> {
        let index = usize::from(index);
        if index > self.lines.len() {
            return Err(Failure::from("the core added a line after a line index that has none"));
        }
        self.lines.insert(index, line);
        self.whole.line_count = count_of(&self.lines)?;
        Ok(())
    }

    /// Leaves `device` out: the lines after it move up by one.
    fn remove(&mut self, device: &[u8]) -> Result<(), Failure> {
        self.lines.retain(|line| line.device != device);
        self.whole.line_count = count_of(&self.lines)?;
        Ok(())
    }
}

/// The number of `lines`, as the interface gives it.
fn count_of(lines: &[ShownLine]) -> Result<u16, Failure> {
    u16::try_from(lines.len()).map_err(|_| Failure::from("more lines than a group state has"))
}

/// The line of `member`.
fn line_of(member: &Member, is_host: bool) -> ShownLine {
    ShownLine { device: member.reference.clone(), display_name: member.name.clone(), is_host }
}

/// An application data hash of `suite` filled with `filler`.
fn hash_of(suite: cpb_cipher_suite, filler: u8) -> Result<Vec<u8>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
    Ok(vec![filler; usize::try_from(lengths.hash).map_err(|error| error.to_string())?])
}

/// `device` shows `shown` as the group state `source` names, with every line, and reading changes nothing.
/// `place` says where in the run it is.
fn shows(
    world: &mut World,
    test: &str,
    (device, source): (usize, cpb_group_state_source),
    shown: &Shown,
    place: &str,
) -> Result<Option<String>, Failure> {
    let participant = Participant::Device(device);
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let (call, whole) = world.shown_group_state(device, source)?;
    let (past_the_last, lines) = world.shown_lines(device, source)?;
    let (at_the_largest, _) = world.shown_line(device, source, u16::MAX)?;
    let quiet = world.sent_since(participant, mark).is_empty() && world.events_since(participant, mark).is_empty();
    let unchanged = snapshot(world, device)? == before && quiet;
    let expected = "cpb_core_get_group_state gives the epoch, the number, the application data hash, the display name \
                    and the number of lines of the group state, and cpb_core_get_group_state_line by line index the \
                    key reference and the display name of each device and which one is the host; past the last line \
                    it returns CPB_STATUS_EMPTY; neither changes the state snapshot or its state_version, asks for a \
                    write, reports or sends anything";
    let as_they_stand = lines == shown.lines;
    let observed = format!(
        "{place}, {source:?}: {:?}, {whole:?} for {:?}; {} lines for {}, as they stand in the group state \
         {as_they_stand}, hosts among them {}; past the last {:?}, at the largest line index {:?}; nothing changed \
         {unchanged}",
        call.status,
        shown.whole,
        lines.len(),
        shown.lines.len(),
        lines.iter().filter(|line| line.is_host).count(),
        past_the_last.status,
        at_the_largest.status
    );
    let empty = [past_the_last, at_the_largest].iter().all(|call| call.status == cpb_status::CPB_STATUS_EMPTY);
    let held = call.is_ok() && whole.as_ref() == Some(&shown.whole) && as_they_stand && empty && unchanged;
    let claim = required(test, &[], "api.md 8.3, 8.5, A.1, A.3; format 6.1, 6.4", expected);
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// `device` holds no group state of any of `sources` and says so; one that has stopped says that it has.
fn shows_none_of(
    world: &mut World,
    test: &str,
    device: usize,
    sources: &[cpb_group_state_source],
    place: &str,
) -> Result<Option<String>, Failure> {
    /// The first line index.
    const FIRST_LINE: u16 = 0;
    let has_stopped = state_of(world, device)?.role == cpb_role::CPB_ROLE_STOPPED;
    let refusal = if has_stopped { cpb_status::CPB_STATUS_STOPPED } else { cpb_status::CPB_STATUS_WRONG_STATE };
    let before = snapshot(world, device)?;
    let mut statuses = Vec::new();
    for source in sources {
        statuses.push(world.shown_group_state(device, *source)?.0.status);
        statuses.push(world.shown_line(device, *source, FIRST_LINE)?.0.status);
    }
    let unchanged = snapshot(world, device)? == before;
    let expected = "a core that does not hold the group state asked for returns CPB_STATUS_WRONG_STATE from \
                    cpb_core_get_group_state and cpb_core_get_group_state_line, a core that has stopped \
                    CPB_STATUS_STOPPED, and changes nothing";
    let observed = format!("{place}, {sources:?}: {statuses:?}; nothing changed {unchanged}");
    let held = unchanged && statuses.iter().all(|status| *status == refusal);
    let claim = required(test, &[], "api.md 3.3, 8.3, A.1, A.3; format 6.4", expected);
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// The host shows the group state it hosts with the line of every group member, one of them its own as that of
/// the host: after the admission of the group members, after a change of the display name and the application
/// data hash, after the removal of a group member, after a restart, and, with the epoch it was approved in,
/// after an owner key update until the group owner approves the next one. It shows neither a draft nor a copy.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_shows_the_group_state_it_hosts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::a_host_shows_the_group_state_it_hosts";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let host = group.host.device;
        let state = state_of(&mut world, host)?;
        let shown = Shown::of_group(&group, &state, GROUP_NAME)?;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "group members admitted")?);

        let hash = hash_of(suite, HASH_BYTE)?;
        let changes = [Change::GroupName(NEW_GROUP_NAME), Change::ApplicationDataHash(&hash)];
        approve(&mut world, TEST, &group, &changes)?;
        let state = state_of(&mut world, host)?;
        let mut shown = Shown::of_group(&group, &state, NEW_GROUP_NAME)?;
        shown.whole.application_data_hash.clone_from(&hash);
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "name and hash changed")?);

        let removed = member_at(&group, 0)?;
        remove_member(&mut world, TEST, &mut group, &removed)?;
        let state = state_of(&mut world, host)?;
        let shown = Shown::of_group(&group, &state, NEW_GROUP_NAME)?;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "a group member removed")?);
        restart(&mut world, TEST, host)?;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "after a restart")?);

        update_owner_key(&mut world, TEST, &group)?;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "after an owner key update")?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[COPY, DRAFT], "the host")?);
        approve(&mut world, TEST, &group, &[])?;
        let state = state_of(&mut world, host)?;
        let shown = Shown::of_group(&group, &state, NEW_GROUP_NAME)?;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, "in the next epoch")?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that took a group copy, the copy, and the group state of it.
struct CopyTaken {
    /// The device and the group around it.
    subject: Subject,
    /// The group state in the copy.
    shown: Shown,
    /// Where the run is, for a result line.
    place: String,
}

/// A device in `state` misses `before` owner key updates, a group state and `after` more updates, then takes
/// the group copy the host gave last.
fn takes_a_copy(
    world: &mut World,
    test: &str,
    state: DeviceState,
    (before, after): (usize, usize),
) -> Result<CopyTaken, Failure> {
    let subject = reach(world, test, state, life_cycle_suite())?;
    let (group, device) = (&subject.group, subject.device);
    world.isolated.push(Participant::Device(device));
    for _ in 0..before {
        update_owner_key(world, test, group)?;
    }
    approve(world, test, group, &[Change::GroupName(NEW_GROUP_NAME)])?;
    let hosted = state_of(world, group.host.device)?;
    let shown = Shown::of_group(group, &hosted, NEW_GROUP_NAME)?;
    for _ in 0..after {
        update_owner_key(world, test, group)?;
    }
    let place = format!("{}, {before} owner key updates before the group state and {after} after it", state.name());
    let nothing_yet = shows_none_of(world, test, device, &[HOSTED, COPY, DRAFT], &place)?;
    if let Some(observed) = nothing_yet {
        return Err(Failure::from(observed.as_str()));
    }
    let copy = last_group_copy(world, group)?;
    give_group_copy(world, test, group, device, &copy)?;
    let (latest, holds) = (state_of(world, group.host.device)?.epoch, state_of(world, device)?.epoch);
    step(
        world,
        test,
        "format 11.5; api.md A.3",
        "a device that takes a group copy is in the latest epoch of it",
        &format!("{place}: latest epoch {latest}, the device is in {holds}"),
        latest == holds,
    )?;
    Ok(CopyTaken { subject, shown, place })
}

/// The device of `taken` as a line of a group state names it, and whether the group state of the copy does.
fn as_member(world: &mut World, taken: &CopyTaken) -> Result<(Member, bool), Failure> {
    let device = taken.subject.device;
    if let Some(member) = taken.subject.group.members.iter().find(|member| member.device == device) {
        return Ok((member.clone(), true));
    }
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok((Member { device, key, reference, line: 0, name: NEW_NAME.to_vec() }, false))
}

/// A device that took a group copy, in each state that takes one, shows the group state of the copy with all
/// its lines before anything is signed on it: with the epoch of that group state, which is earlier than that of
/// the device when owner key updates follow it in the copy; also after a restart, after the owner key is
/// updated on it, and beside the draft it makes of it, whose host is the device itself. Once it is the host it
/// shows that group state no more, and the one it hosts.
///
/// Requirement: T-119
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_shows_the_group_state_of_its_copy_until_it_is_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::a_device_shows_the_group_state_of_its_copy_until_it_is_the_host";
    let mut failed = Vec::new();
    let cases = TAKERS.into_iter().flat_map(|state| UPDATES_AROUND_THE_GROUP_STATE.map(|updates| (state, updates)));
    for (state, updates) in cases {
        let mut world = World::new(SEED);
        let mut taken = takes_a_copy(&mut world, TEST, state, updates)?;
        let device = taken.subject.device;
        let of_the_copy = (device, COPY);
        failed.extend(shows(&mut world, TEST, of_the_copy, &taken.shown, &taken.place)?);
        failed.extend(shows_none_of(&mut world, TEST, device, &[HOSTED, DRAFT], &taken.place)?);
        restart(&mut world, TEST, device)?;
        failed.extend(shows(&mut world, TEST, of_the_copy, &taken.shown, &format!("{}, restarted", taken.place))?);

        update_owner_key_on(&mut world, TEST, &taken.subject.group, device)?;
        settle_network(&mut world, TEST)?;
        let updated = format!("{}, owner key updated on it", taken.place);
        failed.extend(shows(&mut world, TEST, of_the_copy, &taken.shown, &updated)?);
        failed.extend(shows_none_of(&mut world, TEST, device, &[HOSTED, DRAFT], &updated)?);

        let (new_host, is_named) = as_member(&mut world, &taken)?;
        let epoch = state_of(&mut world, device)?.epoch;
        let begun = world.draft_begin(device)?;
        step_ok(&world, TEST, "api.md 8.5", begun)?;
        let mut draft = taken.shown.as_draft_on(&new_host.reference, epoch);
        failed.extend(shows(&mut world, TEST, (device, DRAFT), &draft, &updated)?);
        if !is_named {
            let (added, line) = world.draft_add_member(device, None, NEW_NAME)?;
            step_ok(&world, TEST, "api.md 8.5", added)?;
            draft.add(line, line_of(&new_host, true))?;
            failed.extend(shows(&mut world, TEST, (device, DRAFT), &draft, &updated)?);
        }
        failed.extend(shows(&mut world, TEST, of_the_copy, &taken.shown, &updated)?);

        world.isolated.clear();
        approve_on_new_host(&mut world, TEST, &mut taken.subject.group, &new_host, FormerHost::Stays)?;
        settle_network(&mut world, TEST)?;
        let hosted = state_of(&mut world, device)?;
        let shown = Shown::of_group(&taken.subject.group, &hosted, NEW_GROUP_NAME)?;
        let host = format!("{}, now the host", taken.place);
        failed.extend(shows(&mut world, TEST, (device, HOSTED), &shown, &host)?);
        failed.extend(shows_none_of(&mut world, TEST, device, &[COPY, DRAFT], &host)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The draft of the first group state is shown empty, then with what the group owner gives it: the device
/// itself, the maximum session lifetime, the display name and the application data hash. It has number 0, the epoch
/// of the core and, until the application sets them, no maximum session lifetime and a hash of zero bytes. Approved, it is the group state the host shows, and no draft is
/// left.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_draft_is_shown_as_it_is_filled() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::the_first_draft_is_shown_as_it_is_filled";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = created_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        failed.extend(shows_none_of(&mut world, TEST, host, &[HOSTED, COPY, DRAFT], "group created")?);

        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.2", begun)?;
        let empty = ShownGroupState {
            epoch: state_of(&mut world, host)?.epoch,
            number: NUMBER_OF_A_DRAFT,
            application_data_hash: hash_of(suite, NO_DATA_BYTE)?,
            group_name: Vec::new(),
            line_count: 0,
            max_session_lifetime: NO_LIFETIME_YET,
        };
        let mut draft = Shown { whole: empty, lines: Vec::new() };
        failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "empty")?);

        let (added, line) = world.draft_add_member(host, None, HOST_NAME)?;
        step_ok(&world, TEST, "api.md 8.2", added)?;
        draft.add(line, line_of(&group.host, true))?;
        failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "with the device itself")?);

        let hash = hash_of(suite, HASH_BYTE)?;
        let given = [
            world.draft_set_session_lifetime(host, GROUP_SESSION_LIFETIME_SECONDS)?,
            world.draft_set_group_name(host, GROUP_NAME)?,
            world.draft_set_application_data_hash(host, &hash)?,
        ];
        for call in given {
            step_ok(&world, TEST, "api.md 8.2", call)?;
        }
        draft.whole.max_session_lifetime = GROUP_SESSION_LIFETIME_SECONDS;
        draft.whole.group_name = GROUP_NAME.to_vec();
        draft.whole.application_data_hash = hash;
        failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "with a name and a hash")?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[HOSTED, COPY], "before the approval")?);

        let approved = approve_draft(&mut world, &group, host)?;
        step_ok(&world, TEST, "api.md 8.3", approved)?;
        settle_network(&mut world, TEST)?;
        draft.whole.number = state_of(&mut world, host)?.group_state_number;
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &draft, "approved")?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[COPY, DRAFT], "approved")?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The draft of a next group state begins with the lines of the one the host holds and is shown with each change:
/// a new device in the line the core gave it, a removed one gone and the lines after it moved up. The group state
/// the host holds is shown beside it as it was. A restart loses the draft; after an owner key update the draft
/// is one of the new epoch.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_draft_is_shown_with_the_lines_added_and_removed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/shown_group_states.rs::a_draft_is_shown_with_the_lines_added_and_removed";
    let suite = life_cycle_suite();
    let mut failed = Vec::new();
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
    let host = group.host.device;
    let device = new_device(&mut world, TEST, "new device", suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, NEW_NAME)?;
    let request = held_admission_requests(&mut world, &group)?.into_iter().next().ok_or("no admission request")?;
    let state = state_of(&mut world, host)?;
    let hosted = Shown::of_group(&group, &state, GROUP_NAME)?;

    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    let mut draft = hosted.as_draft_on(&group.host.reference, state.epoch);
    failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "begun")?);

    let (added, line) = world.draft_add_member(host, Some(&request.code_number), NEW_NAME)?;
    step_ok(&world, TEST, "api.md 8.3", added)?;
    let reference = world.key_reference_of(device)?;
    draft.add(line, ShownLine { device: reference, display_name: NEW_NAME.to_vec(), is_host: false })?;
    failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "a device added")?);

    let removed = member_at(&group, 0)?;
    let call = world.draft_remove_member(host, &removed.reference)?;
    step_ok(&world, TEST, "api.md 8.3", call)?;
    draft.remove(&removed.reference)?;
    failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "a device removed")?);
    failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, "beside the draft")?);

    let approved = approve_draft(&mut world, &group, host)?;
    step_ok(&world, TEST, "api.md 8.3", approved)?;
    settle_network(&mut world, TEST)?;
    let mut hosted = draft;
    hosted.whole.number = state_of(&mut world, host)?.group_state_number;
    failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, "the draft approved")?);
    failed.extend(shows_none_of(&mut world, TEST, host, &[DRAFT], "the draft approved")?);

    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    restart(&mut world, TEST, host)?;
    failed.extend(shows_none_of(&mut world, TEST, host, &[DRAFT], "a restart after the draft was begun")?);

    update_owner_key(&mut world, TEST, &group)?;
    let begun = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", begun)?;
    let epoch = state_of(&mut world, host)?.epoch;
    let draft = hosted.as_draft_on(&group.host.reference, epoch);
    failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, "begun after an owner key update")?);
    failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, "beside that draft")?);
    fail_if_any(TEST, SEED, &failed)
}

/// A device shows no group state that it does not hold with all its lines: outside a group, on a device that
/// created the group, bootstrapped or a group member without a group copy, none; stopped, it gives
/// `CPB_STATUS_STOPPED` as to every command; on a host no copy
/// and no draft it did not begin. A group member that drops its copy, since the group moved to another epoch by
/// an owner key update made on the host, shows it no more.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_shows_no_group_state_it_does_not_hold() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::a_device_shows_no_group_state_it_does_not_hold";
    let mut failed = Vec::new();
    for state in DeviceState::ALL {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, state, life_cycle_suite())?;
        let hosts =
            matches!(state, DeviceState::HostWithoutCertificate | DeviceState::Host | DeviceState::HostAfterClosure);
        let sources: &[cpb_group_state_source] = if hosts { &[COPY, DRAFT] } else { &[HOSTED, COPY, DRAFT] };
        failed.extend(shows_none_of(&mut world, TEST, subject.device, sources, state.name())?);
    }
    for state in [DeviceState::Bootstrapped, DeviceState::Member] {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, state, life_cycle_suite())?;
        let copy = last_group_copy(&world, &subject.group)?;
        give_group_copy(&mut world, TEST, &subject.group, subject.device, &copy)?;
        update_owner_key(&mut world, TEST, &subject.group)?;
        let place = format!("{}, its copy dropped", state.name());
        failed.extend(shows_none_of(&mut world, TEST, subject.device, &[HOSTED, COPY, DRAFT], &place)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host that took the group closure still holds the group state it hosted and shows it with all its lines,
/// also after a restart, and with the epoch that group state is of when an owner key update came between it and
/// the closure. It shows neither a copy nor a draft.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_shows_its_group_state_after_the_group_closure() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/shown_group_states.rs::a_host_shows_its_group_state_after_the_group_closure";
    let mut failed = Vec::new();
    for is_updated in [false, true] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
        let host = group.host.device;
        let state = state_of(&mut world, host)?;
        let shown = Shown::of_group(&group, &state, GROUP_NAME)?;
        if is_updated {
            update_owner_key(&mut world, TEST, &group)?;
        }
        close_group(&mut world, TEST, &group)?;
        expect_state(&mut world, TEST, host, DeviceState::HostAfterClosure)?;
        let place = format!("the group closed, an owner key update before it {is_updated}");
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, &place)?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[COPY, DRAFT], &place)?);
        restart(&mut world, TEST, host)?;
        let place = format!("{place}, after a restart");
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &shown, &place)?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[COPY, DRAFT], &place)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Approves the draft of the host of `group` and gives the first `given` signatures it asks for. Gives the
/// request for the next one, which the group owner does not answer.
fn approved_up_to_a_signature(
    world: &mut World,
    test: &str,
    group: &Group,
    given: usize,
) -> Result<SignatureRequest, Failure> {
    let host = group.host.device;
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Hold;
    let approved = approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3", approved)?;
    for _ in 0..given {
        let (asker, request) = world.held_signatures.pop().ok_or("the host asked for no signature")?;
        world.sign_held(asker, &request)?;
    }
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Sign;
    let (_, request) = world.held_signatures.pop().ok_or("the host asked for no further signature")?;
    Ok(request)
}

/// The host holds the approved group state and waits for the write of `kind`.
fn waits_for_the_write(world: &World, test: &str, host: usize, kind: cpb_record_kind) -> Result<(), Failure> {
    let asks = asks_to_store(world, host, kind);
    step(
        world,
        test,
        "api.md 8.3; format 11.3",
        "an approval asks to store the approved change once it is signed, and the group copy once that is confirmed",
        &format!("asks to write {kind:?}: {asks}"),
        asks,
    )
}

/// From `cpb_core_approve_draft` until the host takes the approved group state no draft is open, and the host
/// shows the group state it held before: while it waits for each signature, for the write of the approved change
/// and for that of the group copy. A signature request cancelled undoes the approval, and the draft is shown as it
/// was. Taken, the approved group state is the one the host shows. So it is in the first approval of an epoch,
/// which asks for the owner key confirmation too, and in a later one.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_draft_is_shown_while_its_approval_goes_on() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::no_draft_is_shown_while_its_approval_goes_on";
    let mut failed = Vec::new();
    for signatures in [SIGNATURES_OF_A_LATER_APPROVAL, SIGNATURES_OF_THE_FIRST_APPROVAL] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
        let host = group.host.device;
        let state = state_of(&mut world, host)?;
        let hosted = Shown::of_group(&group, &state, GROUP_NAME)?;
        if signatures == SIGNATURES_OF_THE_FIRST_APPROVAL {
            update_owner_key(&mut world, TEST, &group)?;
        }
        let epoch = state_of(&mut world, host)?.epoch;
        let begun = world.draft_begin(host)?;
        step_ok(&world, TEST, "api.md 8.3", begun)?;
        let named = world.draft_set_group_name(host, NEW_GROUP_NAME)?;
        step_ok(&world, TEST, "api.md 8.3", named)?;
        let mut draft = hosted.as_draft_on(&group.host.reference, epoch);
        draft.whole.group_name = NEW_GROUP_NAME.to_vec();

        for given in 0..signatures {
            let request = approved_up_to_a_signature(&mut world, TEST, &group, given)?;
            let place = format!("{given} of {signatures} signatures given");
            failed.extend(shows_none_of(&mut world, TEST, host, &[DRAFT, COPY], &place)?);
            failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, &place)?);
            world.cancel_signature(Participant::Device(host), request.request_id)?;
            let place = format!("{place}, the next one cancelled");
            failed.extend(shows(&mut world, TEST, (host, DRAFT), &draft, &place)?);
            failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, &place)?);
        }

        let last = approved_up_to_a_signature(&mut world, TEST, &group, signatures.saturating_sub(1))?;
        world.store_policy.hold = true;
        world.sign_held(Participant::Device(host), &last)?;
        for kind in [APPROVED_CHANGE, GROUP_COPY] {
            waits_for_the_write(&world, TEST, host, kind)?;
            let place = format!("{signatures} signatures given, waits for the write of {kind:?}");
            failed.extend(shows_none_of(&mut world, TEST, host, &[DRAFT, COPY], &place)?);
            failed.extend(shows(&mut world, TEST, (host, HOSTED), &hosted, &place)?);
            if kind == APPROVED_CHANGE {
                world.answer_picked_stores(host, |pending| names_kind(pending, APPROVED_CHANGE))?;
            }
        }
        world.store_policy.hold = false;
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        draft.whole.number = state_of(&mut world, host)?.group_state_number;
        let place = format!("{signatures} signatures given, the group state taken");
        failed.extend(shows(&mut world, TEST, (host, HOSTED), &draft, &place)?);
        failed.extend(shows_none_of(&mut world, TEST, host, &[DRAFT, COPY], &place)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The power of `device` fails, and it starts again and shows `shown` as the group state `source` names once it
/// took the group from its records: with `cpb_core_start_session`, before which it shows none, or, on a host
/// without a group state, which starts no session, with `cpb_core_handle_timeout`. What such a host shows
/// before that call the text leaves open.
fn shows_after_a_start(
    world: &mut World,
    test: &str,
    (device, source): (usize, cpb_group_state_source),
    shown: &Shown,
    place: &str,
) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let without_session = state_of(world, device)?.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE;
    world.lose_power(device)?;
    let loaded = world.prepare_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", loaded)?;
    let taken = if without_session {
        world.tell_time(device, world.now)?
    } else {
        let place = format!("{place}, its records loaded and no session started");
        failed.extend(shows_none_of(world, test, device, &[HOSTED, COPY, DRAFT], &place)?);
        world.start_session(device)?
    };
    step_ok(world, test, "api.md 3.1, 5.3, 8.3", taken)?;
    settle_network(world, test)?;
    let place = format!("{place}, started again, with a session {}", !without_session);
    failed.extend(shows(world, test, (device, source), shown, &place)?);
    Ok(failed)
}

/// After a start a device shows no group state until it has taken the group from its records, then the one it
/// held before: a host, also after the group closure, the one it hosts, and a bootstrapped device or a group
/// member that took a group copy the one of the copy, each with its first `cpb_core_start_session`; a new
/// device that took a group copy, which starts no session, with the next `cpb_core_handle_timeout`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_shows_its_group_state_once_it_took_the_group_from_its_records() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/shown_group_states.rs::a_device_shows_its_group_state_once_it_took_the_group_from_its_records";
    /// No owner key update around the group state of the copy.
    const NO_UPDATES: (usize, usize) = (0, 0);
    let mut failed = Vec::new();
    for is_closed in [false, true] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
        let host = group.host.device;
        let state = state_of(&mut world, host)?;
        let shown = Shown::of_group(&group, &state, GROUP_NAME)?;
        if is_closed {
            close_group(&mut world, TEST, &group)?;
        }
        let place = format!("the host, the group closed {is_closed}");
        failed.extend(shows_after_a_start(&mut world, TEST, (host, HOSTED), &shown, &place)?);
    }
    for state in TAKERS {
        let mut world = World::new(SEED);
        let taken = takes_a_copy(&mut world, TEST, state, NO_UPDATES)?;
        let of_the_copy = (taken.subject.device, COPY);
        failed.extend(shows_after_a_start(&mut world, TEST, of_the_copy, &taken.shown, &taken.place)?);
    }
    fail_if_any(TEST, SEED, &failed)
}
