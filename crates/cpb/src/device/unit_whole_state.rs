// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the reading of a group state with all its lines (`api.md` 8.3, 8.5; format 6.1 to 6.4): what
//! the host shows of the group state it holds, a device of the group copy it took, and both of a draft, and
//! which device holds none of them.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::names::{GroupStateSource, Role, StopReason};
use super::unit_group_support::{
    FIRST_DATA_HASH_BYTE, GROUP_NAME, TEST_EPOCH, TEST_SESSION_LIFETIME, TestGroup, test_data_hash,
};
use super::unit_manage_support::*;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_state::{EARLIER, LATER, anyone};
use super::unit_support::*;
use super::unit_take_copy::{copy_of, give_copy};
use super::whole_state::{PermissionRun, run_of};
use crate::codec::{LineIndex, Number, label};
use crate::status::Status;

/// The first byte of an application data hash that the group owner gives in place of the one before.
const NEW_FIRST_BYTE: u8 = 0x30;
/// The first epoch of a group.
const FIRST_EPOCH: u16 = 0;
/// The number of the first group state of a group.
const FIRST_NUMBER: Number = Number::FIRST;
/// The number of the second group state of an epoch.
const SECOND_NUMBER: Number = Number::of(2);
/// The epoch after the first.
const SECOND_EPOCH: u16 = 1;
/// A line index that no group state of these tests has.
const NO_SUCH_LINE: u16 = u16::MAX;
/// The line that a new host adds for itself to the draft of a group of [`DEVICES`] devices.
const NEW_HOST_LINE: usize = DEVICES;

/// One line as a core shows it: the key reference of the device, its display name, and whether it is the host.
type ShownLine = (Vec<u8>, Vec<u8>, bool);

/// A group state as a core shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shown {
    epoch: u16,
    number: Option<Number>,
    data_hash: Vec<u8>,
    group_name: Vec<u8>,
    lifetime: Option<u32>,
    lines: Vec<ShownLine>,
}

/// What `core` shows of the group state `source` names, with every line; past the last it shows none.
fn shown(core: &Core<'_>, source: GroupStateSource) -> Result<Shown, Status> {
    let state = core.whole_group_state(source)?;
    let line = |index| core.whole_group_state_line(source, index);
    let lines = (0..state.line_count).map(|index| {
        let line = line(index).unwrap();
        (line.device.as_bytes().to_vec(), line.display_name.to_vec(), line.is_host)
    });
    let lines = lines.collect();
    for index in [state.line_count, NO_SUCH_LINE] {
        assert_eq!(line(index).map(|_| ()), Err(Status::Empty));
    }
    Ok(Shown {
        epoch: state.epoch,
        number: state.group_state_number,
        data_hash: state.application_data_hash.as_bytes().to_vec(),
        group_name: state.group_name.to_vec(),
        lifetime: state.max_session_lifetime,
        lines,
    })
}

/// Asserts that `core` holds no group state that `source` names: neither function shows anything of it.
fn assert_holds_none(core: &Core<'_>, source: GroupStateSource) {
    assert_eq!(core.whole_group_state(source).map(|_| ()), Err(Status::WrongState), "{source:?}");
    for index in [0, NO_SUCH_LINE] {
        assert_eq!(core.whole_group_state_line(source, index).map(|_| ()), Err(Status::WrongState), "{source:?}");
        assert_eq!(core.permission_run(source, index, 0), Err(Status::WrongState), "{source:?}");
    }
}

/// The key reference of the device key `key`.
fn device_of(key: &[u8]) -> Vec<u8> {
    reference(label::KEY_REFERENCE, key).as_bytes().to_vec()
}

/// The lines of `group` as a core shows them, with the host at `host`.
fn lines_of(group: &TestGroup, host: Option<usize>) -> Vec<ShownLine> {
    let lines = group.lines.iter().enumerate();
    lines.map(|(index, line)| (device_of(&line.member_key), line.name.clone(), host == Some(index))).collect()
}

/// The application data hash of the groups of these tests.
fn first_hash() -> Vec<u8> {
    test_data_hash(first_suite(), FIRST_DATA_HASH_BYTE)
}

/// Another one.
fn new_hash() -> Vec<u8> {
    test_data_hash(first_suite(), NEW_FIRST_BYTE)
}

/// The group state of `group` as the devices of these tests begin with it.
fn begun_with(group: &TestGroup) -> Shown {
    Shown {
        epoch: TEST_EPOCH,
        number: Some(EARLIER),
        data_hash: first_hash(),
        group_name: GROUP_NAME.to_vec(),
        lifetime: Some(TEST_SESSION_LIFETIME),
        lines: lines_of(group, Some(HOST)),
    }
}

#[test]
fn the_host_shows_the_group_state_it_holds_and_a_group_member_shows_none() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (nodes, storages, group) = started_devices(&mut memories, config);
    let host = &nodes[HOST].core;
    let before = host.state();
    assert_eq!(shown(host, GroupStateSource::Hosted), Ok(begun_with(&group)));
    assert_eq!(host.state(), before, "reading changes nothing");
    // It took no copy, and nobody began a draft on it.
    assert_holds_none(host, GroupStateSource::Copy);
    assert_holds_none(host, GroupStateSource::Draft);
    // A group member holds its own line and that of the host, no more.
    for member in [FIRST, SECOND] {
        assert_eq!(nodes[member].core.state().role, Role::Member);
        for source in GroupStateSource::ALL {
            assert_holds_none(&nodes[member].core, source);
        }
    }
    // A host that is given its records shows them once it has taken them, with its first session.
    let mut again = Memory::new(&config, 0);
    let mut core = again.core(config);
    storages[HOST].load_into(&mut core);
    for source in GroupStateSource::ALL {
        assert_holds_none(&core, source);
    }
    core.start_session(START).unwrap();
    assert_eq!(shown(&core, GroupStateSource::Hosted), Ok(begun_with(&group)));
    // A device outside any group holds nothing.
    let mut outside = Memory::new(&config, 0);
    let (new, _) = new_device(&mut outside, config, DEVICES);
    for source in GroupStateSource::ALL {
        assert_holds_none(&new.core, source);
    }
}

#[test]
fn the_first_draft_of_a_group_shows_what_the_group_owner_gave_it() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    assert_holds_none(&node.core, GroupStateSource::Draft);
    node.core.draft_begin().unwrap();
    let no_data = vec![0; first_suite().lengths().hash];
    let empty = Shown {
        epoch: FIRST_EPOCH,
        number: None,
        data_hash: no_data,
        group_name: Vec::new(),
        lifetime: None,
        lines: Vec::new(),
    };
    assert_eq!(shown(&node.core, GroupStateSource::Draft), Ok(empty.clone()));
    draft_first(&mut node.core);
    node.core.draft_set_application_data_hash(&new_hash()).unwrap();
    let own = (device_of(&node.public), OWN_NAME.to_vec(), true);
    let drafted = Shown {
        data_hash: new_hash(),
        group_name: NEW_GROUP_NAME.to_vec(),
        lifetime: Some(NEW_LIFETIME),
        lines: vec![own],
        ..empty
    };
    assert_eq!(shown(&node.core, GroupStateSource::Draft), Ok(drafted.clone()));
    assert_holds_none(&node.core, GroupStateSource::Hosted);
    assert_holds_none(&node.core, GroupStateSource::Copy);
    // Once the group owner approves it, it is a draft no more; the device hosts it when its records are written.
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    for source in GroupStateSource::ALL {
        assert_holds_none(&node.core, source);
    }
    keys.answer(&mut node.core);
    storage.store_all(&mut node);
    assert_holds_none(&node.core, GroupStateSource::Draft);
    assert_eq!(shown(&node.core, GroupStateSource::Hosted), Ok(Shown { number: Some(FIRST_NUMBER), ..drafted }));
}

#[test]
fn a_draft_of_the_host_shows_its_changes_and_leaves_the_group_state_it_holds() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let hosted = begun_with(&group);
    let host = &mut nodes[HOST];
    host.core.draft_begin().unwrap();
    // It begins with the lines, the name and the application data hash of the group state.
    let drafted = Shown { number: None, ..hosted.clone() };
    assert_eq!(shown(&host.core, GroupStateSource::Draft), Ok(drafted.clone()));
    host.core.draft_remove_member(&device_of(&group.lines[FIRST].member_key)).unwrap();
    host.core.draft_set_group_name(NEW_GROUP_NAME).unwrap();
    host.core.draft_set_application_data_hash(&new_hash()).unwrap();
    host.core.draft_set_session_lifetime(NEW_LIFETIME).unwrap();
    // The lines after the one removed move up, the host among them.
    let mut lines = drafted.lines;
    lines.remove(FIRST);
    let (group_name, lifetime) = (NEW_GROUP_NAME.to_vec(), Some(NEW_LIFETIME));
    let changed = Shown { data_hash: new_hash(), group_name, lifetime, lines, ..drafted };
    assert_eq!(shown(&host.core, GroupStateSource::Draft), Ok(changed.clone()));
    assert_eq!(shown(&host.core, GroupStateSource::Hosted), Ok(hosted));
    assert_holds_none(&host.core, GroupStateSource::Copy);
    approve_drafted(host, &mut storages[HOST], &keys);
    assert_holds_none(&host.core, GroupStateSource::Draft);
    assert_eq!(shown(&host.core, GroupStateSource::Hosted), Ok(Shown { number: Some(LATER), ..changed }));
}

#[test]
fn the_host_shows_the_group_state_it_holds_until_it_has_taken_another() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    approve_drafted(&mut node, &mut storage, &keys);
    let first = shown(&node.core, GroupStateSource::Hosted).unwrap();
    assert_eq!((first.epoch, first.number), (FIRST_EPOCH, Some(FIRST_NUMBER)));
    // From the approval of a draft until the approved group state is taken there is no draft, and the host
    // shows the group state it holds: while the group owner signs, and while the records are written.
    node.core.draft_begin().unwrap();
    node.core.draft_set_application_data_hash(&new_hash()).unwrap();
    node.core.approve_draft(START, &keys.owner_of(&node.core)).unwrap();
    assert_holds_none(&node.core, GroupStateSource::Draft);
    assert_eq!(shown(&node.core, GroupStateSource::Hosted), Ok(first.clone()));
    keys.answer(&mut node.core);
    assert_holds_none(&node.core, GroupStateSource::Draft);
    assert_eq!(shown(&node.core, GroupStateSource::Hosted), Ok(first.clone()));
    storage.store_all(&mut node);
    let second = Shown { number: Some(SECOND_NUMBER), data_hash: new_hash(), ..first };
    assert_eq!(shown(&node.core, GroupStateSource::Hosted), Ok(second.clone()));
    // After an owner key update the host holds that group state until the next approval: it is shown with
    // its own epoch, while the device is in the next one, which a draft shows.
    update(&mut node, &keys, 0);
    storage.store_all(&mut node);
    assert_eq!(node.core.state().epoch, SECOND_EPOCH);
    assert_eq!(shown(&node.core, GroupStateSource::Hosted), Ok(second.clone()));
    node.core.draft_begin().unwrap();
    assert_eq!(shown(&node.core, GroupStateSource::Draft), Ok(Shown { epoch: SECOND_EPOCH, number: None, ..second }));
    approve_drafted(&mut node, &mut storage, &keys);
    assert_eq!(shown(&node.core, GroupStateSource::Hosted).unwrap().epoch, SECOND_EPOCH);
}

#[test]
fn a_host_that_took_the_group_closure_shows_the_group_state_it_holds() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    storages[HOST].store_all(host);
    assert_eq!(host.core.state().role, Role::HostAfterClosure);
    assert_eq!(shown(&host.core, GroupStateSource::Hosted), Ok(begun_with(&group)));
    assert_holds_none(&host.core, GroupStateSource::Copy);
    assert_holds_none(&host.core, GroupStateSource::Draft);
}

#[test]
fn a_stopped_core_shows_no_group_state() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _, _) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST].core;
    host.draft_begin().unwrap();
    host.stop(StopReason::OwnKeyCopied).unwrap();
    for source in GroupStateSource::ALL {
        assert_eq!(host.whole_group_state(source).map(|_| ()), Err(Status::Stopped), "{source:?}");
        assert_eq!(host.whole_group_state_line(source, 0).map(|_| ()), Err(Status::Stopped), "{source:?}");
        assert_eq!(host.permission_run(source, 0, 0), Err(Status::Stopped), "{source:?}");
    }
}

#[test]
fn a_device_shows_the_group_state_of_the_copy_it_took_until_it_is_the_host() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    approve_state(&mut nodes[HOST], &mut storages[HOST], &keys);
    let copy = copy_of(&storages[HOST]);
    let copied = Shown { number: Some(LATER), ..begun_with(&group) };
    // A group member with the copy holds its group state beside its own line.
    let member = &mut nodes[FIRST];
    give_copy(&mut member.core, &copy, keys.next(0), copy.len()).unwrap();
    storages[FIRST].store_all(member);
    assert_eq!(member.core.state().role, Role::Member);
    assert_eq!(shown(&member.core, GroupStateSource::Copy), Ok(copied.clone()));
    assert_holds_none(&member.core, GroupStateSource::Hosted);
    assert_holds_none(&member.core, GroupStateSource::Draft);
    // So does a new device, also after the owner key update, in the epoch of which it holds no group state.
    let (mut new, mut storage) = new_device(&mut memory, config, DEVICES);
    assert_holds_none(&new.core, GroupStateSource::Copy);
    give_copy(&mut new.core, &copy, keys.next(0), copy.len()).unwrap();
    storage.store_all(&mut new);
    assert_eq!(shown(&new.core, GroupStateSource::Copy), Ok(copied.clone()));
    update(&mut new, &keys, 0);
    storage.store_all(&mut new);
    let next_epoch = TEST_EPOCH.checked_add(1).unwrap();
    assert_eq!((new.core.state().role, new.core.state().epoch), (Role::HostWithoutGroupState, next_epoch));
    assert_eq!(shown(&new.core, GroupStateSource::Copy), Ok(copied.clone()));
    assert_holds_none(&new.core, GroupStateSource::Hosted);
    // Started again, it begins no session: it has taken its records once it is told the time.
    let mut again = Memory::new(&config, 0);
    let restarted = storage.start(&mut again, config);
    assert_eq!(restarted.core.state().role, Role::HostWithoutGroupState);
    assert_eq!(shown(&restarted.core, GroupStateSource::Copy), Ok(copied.clone()));
    assert_holds_none(&restarted.core, GroupStateSource::Hosted);
    assert_holds_none(&restarted.core, GroupStateSource::Draft);
    // Its draft begins with the lines of the copy, none of which is its own, in the epoch it holds.
    new.core.draft_begin().unwrap();
    let begun = Shown { epoch: next_epoch, number: None, lines: lines_of(&group, None), ..copied.clone() };
    assert_eq!(shown(&new.core, GroupStateSource::Draft), Ok(begun.clone()));
    assert_eq!(new.core.draft_add_member(None, OWN_NAME), Ok(LineIndex::at(NEW_HOST_LINE).unwrap()));
    let mut lines = begun.lines.clone();
    lines.push((device_of(&new.public), OWN_NAME.to_vec(), true));
    let drafted = Shown { lines, ..begun };
    assert_eq!(shown(&new.core, GroupStateSource::Draft), Ok(drafted.clone()));
    assert_eq!(shown(&new.core, GroupStateSource::Copy), Ok(copied));
    // Once it is the host, it holds the group state it hosts and no copy apart from it.
    approve_drafted(&mut new, &mut storage, &keys);
    assert_eq!(new.core.state().role, Role::Host);
    let number = new.core.state().group_state_number;
    assert_eq!(shown(&new.core, GroupStateSource::Hosted), Ok(Shown { number, ..drafted }));
    assert_holds_none(&new.core, GroupStateSource::Copy);
    assert_holds_none(&new.core, GroupStateSource::Draft);
}

/// The lines that each line of the group state `source` names may send to, as `core` shows it run by run; the
/// line of a sender itself is left out.
fn permissions_shown(core: &Core<'_>, source: GroupStateSource) -> Vec<Vec<usize>> {
    let line_count = core.whole_group_state(source).unwrap().line_count;
    for lines in [[line_count, 0], [0, line_count], [NO_SUCH_LINE, 0], [0, NO_SUCH_LINE]] {
        let [sender, receiver] = lines;
        assert_eq!(core.permission_run(source, sender, receiver), Err(Status::Empty));
    }
    let of_sender = |sender| {
        let (mut receivers, mut first) = (Vec::new(), 0);
        while first < line_count {
            let run = core.permission_run(source, sender, first).unwrap();
            let end = first.checked_add(run.receiver_count).unwrap();
            receivers.extend((first..end).filter(|line| run.allowed && *line != sender).map(usize::from));
            assert!(end > first && end <= line_count);
            first = end;
        }
        receivers
    };
    (0..line_count).map(of_sender).collect()
}

/// The permissions of `group`, in the same form.
fn permissions_of(group: &TestGroup) -> Vec<Vec<usize>> {
    let of_line = |permissions: &[LineIndex]| permissions.iter().map(|line| usize::from(*line)).collect();
    group.lines.iter().map(|line| of_line(&line.permissions)).collect()
}

/// More lines than there are ways in which runs of a small group meet.
const MOST_LINES: u16 = 5;

#[test]
fn a_run_ends_where_the_answer_changes_and_passes_over_the_line_of_the_sender() {
    for line_count in 1..=MOST_LINES {
        for set in every_part_of(line_count.into()) {
            for (sender, first) in (0..line_count).flat_map(|sender| (0..line_count).map(move |first| (sender, first)))
            {
                let allowed = |line: u16| set[usize::from(line)] && line != sender;
                let receivers = (0..line_count).filter(|line| allowed(*line)).filter_map(LineIndex::new);
                let [from, to] = [sender, first].map(|line| LineIndex::new(line).unwrap());
                let run = run_of(receivers, from, to, line_count);
                let end = first.checked_add(run.receiver_count).unwrap();
                let case = format!("{set:?} from {sender}, first {first}: {run:?}");
                assert!(end > first && end <= line_count, "{case}");
                let same = |line: u16| line == sender || allowed(line) == run.allowed;
                assert!((first..end).all(same), "{case}");
                assert!(end == line_count || !same(end), "{case}");
                // The line of the sender alone is no permission.
                assert!(run.allowed == (first..end).any(allowed), "{case}");
            }
        }
    }
}

#[test]
fn the_host_shows_the_permissions_of_its_group_state_and_of_its_draft() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = started_devices(&mut memories, config);
    let host = &mut nodes[HOST];
    let hosted = permissions_of(&group);
    assert!(hosted[HOST].is_empty() && !hosted[FIRST].is_empty());
    assert_eq!(permissions_shown(&host.core, GroupStateSource::Hosted), hosted);
    host.core.draft_begin().unwrap();
    assert_eq!(permissions_shown(&host.core, GroupStateSource::Draft), hosted);
    // One is taken away. What is set for the host is not signed: it needs no permission.
    let [host_line, first, second] = [HOST, FIRST, SECOND].map(|line| u16::try_from(line).unwrap());
    host.core.draft_set_permissions(first, second, 1, false).unwrap();
    host.core.draft_set_permissions(host_line, first, 1, true).unwrap();
    let mut drafted = hosted.clone();
    drafted[FIRST].retain(|line| *line != SECOND);
    assert_ne!(drafted, hosted);
    assert_eq!(permissions_shown(&host.core, GroupStateSource::Draft), drafted);
    let to_second = host.core.permission_run(GroupStateSource::Draft, first, second).unwrap();
    assert!(!to_second.allowed);
    assert_eq!(permissions_shown(&host.core, GroupStateSource::Hosted), hosted);
    approve_drafted(host, &mut storages[HOST], &keys);
    assert_eq!(permissions_shown(&host.core, GroupStateSource::Hosted), drafted);
    // A device that takes the group copy shows the same.
    let copy = copy_of(&storages[HOST]);
    let member = &mut nodes[FIRST];
    give_copy(&mut member.core, &copy, keys.next(0), copy.len()).unwrap();
    storages[FIRST].store_all(member);
    assert_eq!(permissions_shown(&member.core, GroupStateSource::Copy), drafted);
}

#[test]
fn the_only_line_of_a_group_may_send_to_no_other() {
    let keys = OwnerKeys::new();
    let config = managing_config();
    let mut memory = Memory::new(&config, 0);
    let (mut node, mut storage) = new_device(&mut memory, config, 0);
    create(&mut node, &keys);
    storage.store_all(&mut node);
    draft_first(&mut node.core);
    let alone = PermissionRun { allowed: false, receiver_count: 1 };
    assert_eq!(node.core.permission_run(GroupStateSource::Draft, 0, 0), Ok(alone));
}
