// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Changes of a group that follow one another while a device has not stored the ones before (format 6.5, 6.7, 7.3,
//! 7.4, 9.7, 11.3, 11.4; `api.md` 5.2, 8.3, 8.4): the group owner approves group states and updates the owner key,
//! the host suspends a group member, and copied key evidence comes to a group member or to the host. The records of
//! one device, a group member or the host, wait behind any number of the messages that follow, or fail and are asked
//! for again once the time is told; the network loses nothing and the other devices go on.
//!
//! Whatever the order, the group comes to the same end as without a delay: every device holds the last group state
//! and one group state certificate of it with the marks due; the application of the device was told of that group
//! state last, and of none twice; the devices have the keys of their pipes; each holds the records of its state;
//! and all this is so again after the device starts from its records. A device that has no room for a message, or
//! still records an earlier change, may discard it (`CPB_CHECK_CAPACITY`): the group then comes to that end once its
//! devices begin new sessions. Copied key evidence is sent once and is not lost that way.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::at_rest::check_records;
use cpb_conformance::catalog::restart;
use cpb_conformance::full_load::check_common_keys;
use cpb_conformance::group::{Member, settle_network, state_of, step_ok};
use cpb_conformance::kept_group::KeptGroup;
use cpb_conformance::manage::{approve_draft, owner_moved, recovery_keys};
use cpb_conformance::observe::{group_states_taken, required};
use cpb_conformance::waiting::{Application, Bounds, Marks, Way, Ways, come_to_rest, interleave_in_group};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Event;
use cpb_simulator::{Call, Participant, World};
use cpb_sys::{CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4348_414E_4745_535F;
/// A test stops after this many ways that did not end as they should.
const MOST_FINDINGS: usize = 5;
/// The group names of the group states approved in a run, one after another.
const GROUP_NAMES: [&[u8]; 2] = [b"after the first change", b"after the second change"];

/// What a change may be refused with while the records of the one before it wait: the application gives it again.
const WHILE_ANOTHER_CHANGE_WAITS: [cpb_status; 3] =
    [cpb_status::CPB_STATUS_WRONG_STATE, cpb_status::CPB_STATUS_CAPACITY, cpb_status::CPB_STATUS_DISCARDED];

/// The application takes every output after each step, and the core has the default room for them.
const TAKES_ALL: Application = Application { holds_few: false, leaves_events: false };
/// The core holds the fewest outputs, and the application leaves the events until all is at rest.
const HOLDS_FEW_AND_LEAVES_EVENTS: Application = Application { holds_few: true, leaves_events: true };

/// The ways of every sequence: with no failure, and with one.
const BOUNDS: [Bounds; 2] = [Bounds { failures: 0, turns: 2 }, Bounds { failures: 1, turns: 0 }];
/// The same with fewer turns, for an application that is slow in other ways too.
const FEWER_BOUNDS: [Bounds; 2] = [Bounds { failures: 0, turns: 1 }, Bounds { failures: 1, turns: 0 }];

/// What changes in the group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// The group owner approves the next group state, with another group name.
    GroupState,
    /// The group owner updates the owner key on the host.
    OwnerKey,
    /// The host suspends the first group member.
    SuspendFirst,
    /// The host suspends the second group member.
    SuspendSecond,
    /// Copied key evidence about the third group member comes to the host.
    EvidenceToHost,
    /// The same evidence comes to the first group member, which passes it on to the host.
    EvidenceToFirst,
}

const SEQUENCES: [&[Change]; 12] = [
    &[Change::GroupState, Change::GroupState],
    &[Change::GroupState, Change::SuspendSecond],
    &[Change::SuspendFirst, Change::GroupState],
    &[Change::OwnerKey, Change::GroupState],
    &[Change::GroupState, Change::OwnerKey, Change::GroupState],
    &[Change::OwnerKey, Change::OwnerKey, Change::GroupState],
    &[Change::EvidenceToHost, Change::GroupState],
    &[Change::GroupState, Change::EvidenceToHost],
    &[Change::EvidenceToFirst, Change::GroupState],
    &[Change::GroupState, Change::EvidenceToFirst],
    &[Change::EvidenceToFirst, Change::SuspendSecond],
    &[Change::EvidenceToFirst, Change::OwnerKey, Change::GroupState],
];

/// Whose records wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slow {
    FirstMember,
    Host,
}

/// What the group comes to.
#[derive(Clone, Debug)]
struct Due {
    epoch: u16,
    number: u32,
    /// The group name of the last group state, if one was approved in the run.
    name: Option<&'static [u8]>,
    marks: Marks,
}

/// The group from whose records every way begins, and the device whose records wait.
struct Changing {
    kept: KeptGroup,
    slow: Slow,
}

/// The name of the group state approved as the change number `place` of `changes`.
fn name_of(changes: &[Change], place: usize) -> &'static [u8] {
    let before = changes.iter().take(place).filter(|change| **change == Change::GroupState).count();
    GROUP_NAMES.get(before).copied().unwrap_or_default()
}

/// Whether a device discarded something since `mark` because it had no room or still recorded an earlier change.
fn had_no_room(world: &World, device: usize, mark: usize) -> bool {
    let logs = world.logs_since(Participant::Device(device), mark);
    logs.iter().any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY)
}

impl Changing {
    fn new(test: &str, slow: Slow) -> Result<Self, Failure> {
        Ok(Self { kept: KeptGroup::new(test, SEED)?, slow })
    }

    const fn slow(&self) -> &Member {
        match self.slow {
            Slow::FirstMember => &self.kept.first,
            Slow::Host => &self.kept.group.host,
        }
    }

    /// The devices that go on in the group: all but the one whose key is copied.
    const fn devices(&self) -> [(&'static str, &Member); 3] {
        [("host", &self.kept.group.host), ("first", &self.kept.first), ("second", &self.kept.second)]
    }

    /// The change number `place` of `changes` begins; gives the last call it took, or the first that was refused.
    fn give(&self, world: &mut World, changes: &[Change], place: usize) -> Result<Call, Failure> {
        let host = self.kept.group.host.device;
        let evidence = |world: &mut World, device: usize| {
            let evidence = &self.kept.evidence;
            world.inject(Participant::Device(device), &evidence.from_address, evidence.bytes.clone())
        };
        Ok(match changes.get(place).ok_or("no such change")? {
            Change::GroupState => {
                let begun = world.draft_begin(host)?;
                if !begun.is_ok() {
                    return Ok(begun);
                }
                let named = world.draft_set_group_name(host, name_of(changes, place))?;
                if !named.is_ok() {
                    return Ok(named);
                }
                approve_draft(world, &self.kept.group, host)?
            }
            Change::OwnerKey => {
                let (next, after) = recovery_keys(world, &self.kept.group)?;
                let call = world.update_owner_key(host, &next, &after)?;
                if call.is_ok() {
                    owner_moved(world, &self.kept.group, &after)?;
                }
                call
            }
            Change::SuspendFirst => world.suspend_member(host, &self.kept.first.reference)?,
            Change::SuspendSecond => world.suspend_member(host, &self.kept.second.reference)?,
            Change::EvidenceToHost => evidence(world, host)?,
            Change::EvidenceToFirst => evidence(world, self.kept.first.device)?,
        })
    }

    /// What `changes` bring a group to that was in `epoch` with the group state `number`.
    fn due(&self, changes: &[Change], (epoch, number): (u16, u32)) -> Due {
        let mut due = Due { epoch, number, name: None, marks: Marks::default() };
        let mut has_a_group_state = true;
        for (place, change) in changes.iter().enumerate() {
            match change {
                Change::GroupState => {
                    due.number =
                        if has_a_group_state { due.number.saturating_add(1) } else { CPB_FIRST_GROUP_STATE_NUMBER };
                    has_a_group_state = true;
                    due.name = Some(name_of(changes, place));
                    // The first group state certificate of a group state suspends nobody (format 6.7).
                    due.marks.suspended.clear();
                }
                Change::OwnerKey => {
                    due.epoch = due.epoch.saturating_add(1);
                    has_a_group_state = false;
                }
                Change::SuspendFirst => {
                    due.marks.suspended.insert(self.kept.first.reference.clone());
                }
                Change::SuspendSecond => {
                    due.marks.suspended.insert(self.kept.second.reference.clone());
                }
                Change::EvidenceToHost | Change::EvidenceToFirst => {
                    due.marks.revoked.insert(self.kept.copied.reference.clone());
                }
            }
        }
        due
    }

    /// Runs the devices from their records and makes `changes`, as `ways` says; gives the world, what did not hold,
    /// and whether the devices had to begin new sessions.
    fn go(
        &self,
        test: &str,
        changes: &[Change],
        (application, bounds): (Application, Bounds),
        ways: &mut Ways,
        way: &mut Way,
    ) -> Result<(World, Vec<String>, bool), Failure> {
        let slow = self.slow().device;
        let mut world = self.kept.begun_again(test, SEED, (slow, application))?;
        let before = state_of(&mut world, self.kept.group.host.device)?;
        let due = self.due(changes, (before.epoch, before.group_state_number));
        let mark = world.mark();
        interleave_in_group(&mut world, ways, (slow, application), (changes.len(), bounds), way, |world, place| {
            self.give(world, changes, place)
        })?;
        come_to_rest(&mut world, test, slow)?;
        let is_renewed = had_no_room(&world, slow, mark);
        if is_renewed {
            for (_, member) in self.devices() {
                let call = world.start_session(member.device)?;
                step_ok(&world, test, "api.md 3.1, 4.3", call)?;
                settle_network(&mut world, test)?;
            }
        }
        let is_for_now = |status: &cpb_status| WHILE_ANOTHER_CHANGE_WAITS.contains(status);
        let mut failed: Vec<String> = way
            .refused
            .iter()
            .filter(|(_, status)| !is_for_now(status))
            .map(|(place, status)| format!("change {} gave {status:?}", place.saturating_add(1)))
            .collect();
        failed.extend(self.wrong_events(&world, mark, (changes, &due), is_renewed));
        failed.extend(self.wrong_ends(&mut world, test, &due, "at rest")?);
        restart(&mut world, test, slow)?;
        failed.extend(self.wrong_ends(&mut world, test, &due, "after a restart of the device")?);
        if !failed.is_empty() {
            failed.insert(
                0,
                format!(
                    "due is epoch {}, group state {}, {}",
                    due.epoch,
                    due.number,
                    due.marks.told(&self.kept.names())
                ),
            );
        }
        Ok((world, failed, is_renewed))
    }

    /// What of `due` the devices do not show, or do not do.
    fn wrong_ends(&self, world: &mut World, test: &str, due: &Due, when: &str) -> Result<Vec<String>, Failure> {
        let mut failed = Vec::new();
        for (name, member) in self.devices() {
            let state = state_of(world, member.device)?;
            if (state.epoch, state.group_state_number, state.ready) != (due.epoch, due.number, true) {
                failed.push(format!(
                    "{when}, the {name} is in epoch {} with group state {}, ready {}",
                    state.epoch, state.group_state_number, state.ready
                ));
            }
        }
        failed.extend(self.kept.wrong_marks(world, &due.marks)?.iter().map(|wrong| format!("{when}, {wrong}")));
        if failed.is_empty() {
            for outcome in [check_common_keys(world, test), check_records(world, test, when)] {
                failed.extend(outcome.err().map(|failure| format!("{when}, {failure:?}")));
            }
        }
        Ok(failed)
    }

    /// What the events since `mark` told the application of the slow device otherwise than `due`; `is_renewed` says
    /// that it began a new session at the end.
    fn wrong_events(
        &self,
        world: &World,
        mark: usize,
        (changes, due): (&[Change], &Due),
        is_renewed: bool,
    ) -> Vec<String> {
        const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
        let device = self.slow().device;
        let taken: Vec<Vec<u8>> = group_states_taken(world, device, mark).into_iter().map(|(_, name)| name).collect();
        let events = world.events_since(Participant::Device(device), mark);
        let count = |kind: cpb_event_kind| events.iter().filter(|event| event.kind == kind).count();
        let mut failed = Vec::new();
        let distinct: BTreeSet<&Vec<u8>> = taken.iter().collect();
        if distinct.len() != taken.len() || taken.last().map(Vec::as_slice) != due.name {
            let names: Vec<String> = taken.iter().map(|name| String::from_utf8_lossy(name).into_owned()).collect();
            failed.push(format!("CPB_EVENT_GROUP_STATE_ACCEPTED told the group states {names:?}"));
        }
        let updates = changes.iter().filter(|change| **change == Change::OwnerKey).count();
        let epochs = count(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
        if epochs > updates || (self.slow == Slow::Host && epochs != updates) {
            failed.push(format!("CPB_EVENT_EPOCH_CHANGED {epochs} times for {updates} owner key updates"));
        }
        let evidence = count(cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
        let is_taken_there = match self.slow {
            Slow::Host => !due.marks.revoked.is_empty(),
            Slow::FirstMember => changes.contains(&Change::EvidenceToFirst),
        };
        if evidence > due.marks.revoked.len() || (is_taken_there && evidence == 0) {
            failed.push(format!("CPB_EVENT_COPIED_KEY_EVIDENCE {evidence} times"));
        }
        // A later group state ends every suspension, which only its own event says (api.md A.2).
        let last = events.iter().rposition(|event| event.kind == ACCEPTED).map_or(0, |place| place.saturating_add(1));
        let suspensions: Vec<&Event> = events
            .iter()
            .skip(last)
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED)
            .copied()
            .collect();
        let told = Marks::default().after(suspensions).map(|marks| marks.suspended);
        if !is_renewed && told.as_ref() != Ok(&due.marks.suspended) {
            failed.push(match told {
                Ok(suspended) => format!("the events told that {} devices are suspended", suspended.len()),
                Err(error) => error,
            });
        }
        failed
    }
}

/// The device `slow` goes every way through every sequence within `bounds`; gives what did not hold.
fn group_goes_every_way(
    test: &str,
    slow: Slow,
    application: Application,
    all_bounds: [Bounds; 2],
) -> Result<Vec<String>, Failure> {
    let changing = Changing::new(test, slow)?;
    let mut failed = Vec::new();
    for (changes, bounds) in SEQUENCES.iter().flat_map(|changes| all_bounds.map(|bounds| (*changes, bounds))) {
        let mut ways = Ways::default();
        let mut renewed = 0_usize;
        loop {
            let mut way = Way::default();
            let found = changing.go(test, changes, (application, bounds), &mut ways, &mut way);
            let wrong = match &found {
                Ok((_, wrong, is_renewed)) => {
                    renewed = renewed.saturating_add(usize::from(*is_renewed));
                    wrong.clone()
                }
                Err(failure) => vec![format!("{failure:?}")],
            };
            if !wrong.is_empty() {
                let finding = format!("{changes:?}: {}; then {}", way.told, wrong.join("; "));
                let world = found.as_ref().map_or(&changing.kept.world, |(world, ..)| world);
                record(world, claim(test), &finding, false)?;
                failed.push(finding);
                if failed.len() >= MOST_FINDINGS {
                    return Ok(failed);
                }
            }
            if !ways.go_on()? {
                break;
            }
        }
        if failed.is_empty() {
            let observed = format!("{changes:?}, {bounds:?}: {} ways, new sessions after {renewed}", ways.gone());
            record(&changing.kept.world, claim(test), &observed, true)?;
        }
    }
    Ok(failed)
}

const fn claim(test: &str) -> cpb_conformance::Claim<'_> {
    required(
        test,
        &[],
        "format 6.5, 6.7, 7.3, 7.4, 9.6, 9.7, 11.3, 11.4; api.md 5.2, 8.3, 8.4, A.2",
        "a group changes several times while the records of one device wait or fail; once every record is written, \
         and, if the device discarded a message with CPB_CHECK_CAPACITY, once the devices began new sessions, every \
         device holds the last group state and one group state certificate of it with the marks due, the events told \
         the device each group state it took once and the last one last, the devices take the transfers of each \
         other, each holds the records of its state, and the same holds after the device starts again",
    )
}

/// A group member stores its records late or fails to while the group changes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_slow_member_comes_to_the_last_state_of_the_group() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_changes_in_a_row.rs::a_slow_member_comes_to_the_last_state_of_the_group";
    fail_if_any(TEST, SEED, &group_goes_every_way(TEST, Slow::FirstMember, TAKES_ALL, BOUNDS)?)
}

/// The same with the fewest outputs a core can hold, and an application that takes no event until all is at rest.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_slow_member_with_few_outputs_comes_to_the_last_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_changes_in_a_row.rs::a_slow_member_with_few_outputs_comes_to_the_last_state";
    let found = group_goes_every_way(TEST, Slow::FirstMember, HOLDS_FEW_AND_LEAVES_EVENTS, FEWER_BOUNDS)?;
    fail_if_any(TEST, SEED, &found)
}

/// A host stores its records late or fails to while the group changes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_slow_host_brings_its_group_to_the_last_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_changes_in_a_row.rs::a_slow_host_brings_its_group_to_the_last_state";
    fail_if_any(TEST, SEED, &group_goes_every_way(TEST, Slow::Host, TAKES_ALL, BOUNDS)?)
}

/// The same with the fewest outputs a core can hold, and an application that takes no event until all is at rest.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_slow_host_with_few_outputs_brings_its_group_there() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_changes_in_a_row.rs::a_slow_host_with_few_outputs_brings_its_group_there";
    let found = group_goes_every_way(TEST, Slow::Host, HOLDS_FEW_AND_LEAVES_EVENTS, FEWER_BOUNDS)?;
    fail_if_any(TEST, SEED, &found)
}
