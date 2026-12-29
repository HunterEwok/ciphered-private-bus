// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A record of a group change waits or is not written, the device goes on, and its power fails after any of the
//! requests it makes then (api.md 5.2): whatever its records hold by that time, the next start takes them. A former
//! host and a host whose epoch another host began too are group members afterwards, and the group works; a former host
//! that the group owner removed stops.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::found::without_history;
use cpb_conformance::group::{Member, group_with_members, settle_network, state_of, step_ok};
use cpb_conformance::manage::{
    FormerHost, last_group_copy, move_host_with_copy, recovery_keys, update_owner_key_in_flight,
};
use cpb_conformance::observe::required;
use cpb_conformance::runs::member_at;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Operation, Pending};
use cpb_simulator::{Call, Participant, Start, World};
use cpb_sys::{cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x4348_414e_4745_5300;
/// The group members beside the host.
const MEMBERS: usize = 2;
/// More messages than a change of the group brings.
const SETTLE_STEPS: usize = 10_000;
/// More requests than a change of the group or a start brings.
const MOST_REQUESTS: usize = 32;

/// How the application answers a request that goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    /// It is not carried out before the power fails, though those after it are.
    Waits,
    /// It is confirmed with `CPB_STATUS_STORAGE_FAILED`.
    Fails,
}

const WRONG: [Wrong; 2] = [Wrong::Waits, Wrong::Fails];

/// Whether a request writes a record or deletes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    ToWrite,
    ToDelete,
}

/// A request that goes wrong each time the device makes it, until its power fails.
type Trouble = (Asks, cpb_record_kind, Wrong);

/// A device whose requests the application answers one after another.
struct Holder {
    device: usize,
    troubles: Vec<Trouble>,
    /// Those of them that the device made.
    met: Vec<Trouble>,
    /// The requests that wait.
    waiting: BTreeSet<u32>,
}

impl Holder {
    fn new(world: &mut World, device: usize) -> Self {
        world.stores_held.push(device);
        Self { device, troubles: Vec::new(), met: Vec::new(), waiting: BTreeSet::new() }
    }

    /// The oldest request that does not wait, nor one for the same record before it.
    fn oldest(&self, world: &World) -> Option<Pending> {
        let pending = world.devices.get(self.device)?.store.pending();
        let waits = |name| pending.iter().any(|other| self.waiting.contains(&other.store_id) && other.name == name);
        pending.iter().find(|request| !waits(request.name)).cloned()
    }

    /// Answers the oldest request; whether there was one.
    fn answer(&mut self, world: &mut World) -> Result<bool, Failure> {
        let _ = world.run_messages(SETTLE_STEPS)?;
        let Some(oldest) = self.oldest(world) else { return Ok(false) };
        let asks = if matches!(oldest.operation, Operation::Delete) { Asks::ToDelete } else { Asks::ToWrite };
        let is_it = |trouble: &&Trouble| trouble.0 == asks && trouble.1.0 == oldest.name.kind;
        let trouble = self.troubles.iter().find(is_it).copied();
        self.met.extend(trouble);
        if let Some((_, _, Wrong::Waits)) = trouble {
            self.waiting.insert(oldest.store_id);
            return Ok(true);
        }
        if let Some((_, kind, _)) = trouble {
            let failing = if asks == Asks::ToWrite { &mut world.fails_at_write } else { &mut world.kept_at_deletion };
            failing.push((self.device, kind));
        }
        world.answer_picked_stores(self.device, |request| request.store_id == oldest.store_id)?;
        world.fails_at_write.clear();
        world.kept_at_deletion.clear();
        Ok(true)
    }

    /// Answers requests until each of `troubles` came; whether it did.
    fn answer_until(&mut self, world: &mut World, troubles: &[Trouble]) -> Result<bool, Failure> {
        self.troubles.extend_from_slice(troubles);
        while !troubles.iter().all(|trouble| self.met.contains(trouble)) {
            if !self.answer(world)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Answers requests until each of `troubles` came, and then all others.
    fn meet(&mut self, world: &mut World, troubles: &[Trouble]) -> Result<(), Failure> {
        if !self.answer_until(world, troubles)? {
            return Err(Failure::from(format!("device {} met {:?} of {troubles:?}", self.device, self.met)));
        }
        while self.answer(world)? {}
        Ok(())
    }

    /// Answers `count` requests more; whether there were so many.
    fn answer_more(&mut self, world: &mut World, count: usize) -> Result<bool, Failure> {
        for _ in 0..count {
            if !self.answer(world)? {
                return Ok(false);
            }
        }
        let _ = world.run_messages(SETTLE_STEPS)?;
        Ok(true)
    }

    /// The power fails and comes back: each request that is not confirmed is lost, or carried out as `left` says. The
    /// role that the snapshot shows before the session, by which the application starts one or none (api.md 3.1),
    /// and the last call of the start.
    fn starts_again(&mut self, world: &mut World, left: AfterPowerLoss) -> Result<(cpb_role, Call), Failure> {
        self.waiting.clear();
        self.troubles.clear();
        world.lose_power_choosing(self.device, |_| left)?;
        let call = world.prepare_device(self.device, Start::default())?;
        let role = state_of(world, self.device)?.role;
        if !call.is_ok() {
            return Ok((role, call));
        }
        let call = if role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
            world.tell_time(self.device, world.now)?
        } else {
            world.start_session(self.device)?
        };
        Ok((role, call))
    }

    /// From here on the application answers every request at once.
    fn answers_all(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        world.stores_held.clear();
        world.answer_held_stores(self.device)?;
        self.waiting.clear();
        settle_network(world, test)
    }
}

/// When the power fails.
#[derive(Clone, Copy, Debug)]
struct Cuts {
    /// How many requests are confirmed between the last that goes wrong and the first loss of power.
    before: usize,
    /// How many are confirmed between that start and a second loss of power, if there is one.
    after: Option<usize>,
    /// What is left of the requests that are not confirmed at the first.
    left: AfterPowerLoss,
}

/// Plays `play` with every `Cuts`: a loss of power after each request that follows, and if `again` says so, after each
/// request of the start after it too. `play` gives nothing where the device made fewer requests, and `judge` gets
/// what was observed in the others.
fn with_every_cut(
    again: bool,
    mut play: impl FnMut(Cuts) -> Result<Played, Failure>,
    mut judge: impl FnMut(&World, &str, bool) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let most_again = if again { MOST_REQUESTS } else { 0 };
    for left in [AfterPowerLoss::Old, AfterPowerLoss::New] {
        for before in 0..MOST_REQUESTS {
            let mut had_so_many = false;
            for after in std::iter::once(None).chain((0..most_again).map(Some)) {
                let cuts = Cuts { before, after, left };
                let Some((world, observed, held)) = play(cuts)? else { break };
                had_so_many = true;
                judge(&world, &format!("{cuts:?}: {observed}"), held)?;
            }
            if !had_so_many {
                break;
            }
        }
    }
    Ok(())
}

/// The power fails as `cuts` says, and the application then answers every request; the roles shown and the statuses
/// of the starts, or `None` if there were fewer requests.
fn cut(world: &mut World, test: &str, holder: &mut Holder, cuts: Cuts) -> Result<Option<Starts>, Failure> {
    if !holder.answer_more(world, cuts.before)? {
        return Ok(None);
    }
    let mut starts = Vec::new();
    let (role, call) = holder.starts_again(world, cuts.left)?;
    starts.push((role, call.status));
    if let Some(after) = cuts.after {
        if !holder.answer_more(world, after)? {
            return Ok(None);
        }
        let (role, call) = holder.starts_again(world, AfterPowerLoss::Old)?;
        starts.push((role, call.status));
    }
    holder.answers_all(world, test)?;
    Ok(Some(starts))
}

/// A former host of a group, and what became of the group while it was out of reach.
struct Moved {
    former: Holder,
    new_host: Member,
}

/// What the group owner did on the former host before another device became the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    Nothing,
    /// An owner key update, and no group state after it: the other device begins one more epoch.
    AnUpdate,
    /// The owner key update that the group owner then makes on the other device too: both are in that epoch.
    TheSameUpdate,
}

/// A group whose host was out of reach while another device became the host in the next epoch, and is in reach again.
/// Of what the group owner did on it `before`, each of `troubles` goes wrong.
fn after_a_new_host(
    world: &mut World,
    test: &str,
    former: FormerHost,
    (before, troubles): (Before, &[Trouble]),
) -> Result<Moved, Failure> {
    let mut group = group_with_members(world, test, life_cycle_suite(), MEMBERS)?;
    let (device, new_host) = (group.host.device, member_at(&group, 0)?);
    let mut holder = Holder::new(world, device);
    let mut copy = last_group_copy(world, &group)?;
    match before {
        Before::Nothing => {}
        Before::AnUpdate => {
            update_owner_key_in_flight(world, test, &group)?;
            holder.meet(world, troubles)?;
            copy = last_group_copy(world, &group)?;
        }
        Before::TheSameUpdate => {
            // Nobody hears of the update that this host takes.
            world.isolated = (0..world.devices.len()).map(Participant::Device).collect();
            let (next, after) = recovery_keys(world, &group)?;
            let call = world.update_owner_key(device, &next, &after)?;
            step_ok(world, test, "api.md 8.4", call)?;
            holder.meet(world, troubles)?;
        }
    }
    world.isolated = vec![Participant::Device(device)];
    move_host_with_copy(world, test, &mut group, &new_host, former, &copy)?;
    let _ = world.run_messages(SETTLE_STEPS)?;
    world.isolated.clear();
    let _ = world.start_session(device)?;
    Ok(Moved { former: holder, new_host })
}

/// The roles shown before the sessions and the statuses of the starts.
type Starts = Vec<(cpb_role, cpb_status)>;

/// A run, what was observed in it and whether that is right; nothing where the device made fewer requests.
type Played = Option<(World, String, bool)>;

/// Whether the former host is a ready member of the group of the new host after the starts it `came` to.
fn ends_as_a_member(
    mut world: World,
    Moved { former, new_host }: &Moved,
    came: Result<Option<Starts>, Failure>,
) -> Result<Played, Failure> {
    let starts = match came {
        Ok(Some(starts)) => starts,
        Ok(None) => {
            world.leave_out_the_ending();
            return Ok(None);
        }
        // A rule of the interface or a property of the bus broke on the way.
        Err(failure) => return Ok(Some((world, without_history(&failure), false))),
    };
    let (seen, host) = (state_of(&mut world, former.device)?, state_of(&mut world, new_host.device)?);
    let held = starts.iter().all(|(_, status)| *status == cpb_status::CPB_STATUS_OK)
        && seen.role == cpb_role::CPB_ROLE_MEMBER
        && seen.ready
        && (seen.epoch, seen.group_state_number) == (host.epoch, host.group_state_number);
    let observed = format!(
        "the starts {starts:?}; role {:?}, ready {}, epoch {}, group state {} (new host: epoch {}, group state {})",
        seen.role, seen.ready, seen.epoch, seen.group_state_number, host.epoch, host.group_state_number
    );
    Ok(Some((world, observed, held)))
}

/// A host on which the owner key was just updated could not delete the record of that change, and takes the group
/// state of the next epoch, which names another host: the write of its Group goes wrong too, or the deletion of the
/// recovery key proof as well. The power fails after each request that it makes from then on, and again after each
/// request of the start that follows: every start takes the records, and the device is a member of the group of the
/// new host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_former_host_is_a_member_after_any_loss_of_power() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records_of_a_group_change.rs::a_former_host_is_a_member_after_any_loss_of_power";
    let expected = "a host that takes a group state of a later epoch with another host, while records of the change \
                    before and of this one are not written or deleted, starts each time with CPB_STATUS_OK once its \
                    power failed, and is a ready group member in the group state of the new host";
    let mut failed = Vec::new();
    for change in WRONG {
        for group in WRONG {
            for is_the_proof_left in [false, true] {
                let before = [(Asks::ToDelete, cpb_record_kind::CPB_RECORD_APPROVED_CHANGE, change)];
                let proof = [(Asks::ToDelete, cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF, Wrong::Fails)];
                let next = [(Asks::ToWrite, cpb_record_kind::CPB_RECORD_GROUP, group)];
                let proof = if is_the_proof_left { proof.as_slice() } else { &[] };
                let again = !is_the_proof_left && [change, group] == [Wrong::Fails; 2];
                let play = |cuts: Cuts| {
                    let mut world = World::new(SEED);
                    let begun = (Before::AnUpdate, before.as_slice());
                    let mut moved = after_a_new_host(&mut world, TEST, FormerHost::Stays, begun)?;
                    moved.former.troubles.extend_from_slice(proof);
                    if !moved.former.answer_until(&mut world, &next)? {
                        return Err(Failure::from(format!("the former host met {:?} of {next:?}", moved.former.met)));
                    }
                    let came = cut(&mut world, TEST, &mut moved.former, cuts);
                    ends_as_a_member(world, &moved, came)
                };
                with_every_cut(again, play, |world, observed, held| {
                    let observed = format!("{before:?}, then {next:?} and {proof:?}, {observed}");
                    let claim = required(TEST, &[], "api.md 3.1, 5.2; format 11.4, 11.6, C.3", expected);
                    if record(world, claim, &observed, held)? == Outcome::Failed {
                        failed.push(observed);
                    }
                    Ok(())
                })?;
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner updates the owner key on a host out of reach, and makes the same update on another device, which
/// becomes the host: the first one, which has begun the epoch and could not write the Group that it hosts in it, takes
/// the group state of the other from its `HostLine`, and one of the records of that group state is not written either.
/// The power fails after each request that it makes from then on, and again after each request of the start that
/// follows: every start takes the records, and the device is a member of the group of the new host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_of_an_epoch_begun_twice_is_a_member_after_any_loss_of_power() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records_of_a_group_change.rs::\
                        a_host_of_an_epoch_begun_twice_is_a_member_after_any_loss_of_power";
    const OF_THE_GROUP_STATE: [cpb_record_kind; 3] = [
        cpb_record_kind::CPB_RECORD_OWN_LINE,
        cpb_record_kind::CPB_RECORD_HOST_LINE,
        cpb_record_kind::CPB_RECORD_GROUP_STATE,
    ];
    let expected = "a host that has begun an epoch without writing CPB_RECORD_HOSTED_GROUP, and that takes the group \
                    state of another host in that epoch without writing one record of it, starts each time with \
                    CPB_STATUS_OK once its power failed, and is a ready group member in the group state of that host";
    let mut failed = Vec::new();
    for hosted in WRONG {
        for (kind, wrong) in OF_THE_GROUP_STATE.into_iter().flat_map(|kind| WRONG.map(|wrong| (kind, wrong))) {
            let before = [(Asks::ToWrite, cpb_record_kind::CPB_RECORD_HOSTED_GROUP, hosted)];
            let next = [(Asks::ToWrite, kind, wrong)];
            let play = |cuts: Cuts| {
                let mut world = World::new(SEED);
                let begun = (Before::TheSameUpdate, before.as_slice());
                let mut moved = after_a_new_host(&mut world, TEST, FormerHost::Stays, begun)?;
                if !moved.former.answer_until(&mut world, &next)? {
                    return Err(Failure::from(format!("the former host met {:?} of {next:?}", moved.former.met)));
                }
                let came = cut(&mut world, TEST, &mut moved.former, cuts);
                ends_as_a_member(world, &moved, came)
            };
            with_every_cut([hosted, wrong] == [Wrong::Fails; 2], play, |world, observed, held| {
                let observed = format!("{before:?}, then {next:?}, {observed}");
                let claim = required(TEST, &[], "api.md 3.1, 5.2; format 11.4, 11.6, C.3", expected);
                if record(world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
                Ok(())
            })?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A former host that the group state of the new host does not name deletes the records of a host; one of these
/// deletions waits or fails, and the power fails after each request it makes from then on. Before its session the
/// snapshot shows it as a device outside a group, not as a host without a group state, whose application would start
/// no session (api.md 3.1, 5.3): it stops as removed and keeps no record of a host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_former_host_stops_after_any_loss_of_power() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/records_of_a_group_change.rs::a_removed_former_host_stops_after_any_loss_of_power";
    let expected = "a former host that the group owner removed, and that could not delete a record of a host before its \
                    power failed, is started again: the snapshot before its session is that of a device outside a \
                    group, and it stops with CPB_STOP_REMOVED, without a record of a host";
    let mut failed = Vec::new();
    for wrong in WRONG {
        for kind in DELETED_BY_A_FORMER_HOST {
            let play = |cuts: Cuts| {
                let mut world = World::new(SEED);
                let begun = (Before::Nothing, [].as_slice());
                let Moved { mut former, .. } = after_a_new_host(&mut world, TEST, FormerHost::Removed, begun)?;
                if !former.answer_until(&mut world, &[(Asks::ToDelete, kind, wrong)])? {
                    return Err(Failure::from(format!("the former host never asked to delete {kind:?}")));
                }
                let Some(starts) = cut(&mut world, TEST, &mut former, cuts)? else {
                    world.leave_out_the_ending();
                    return Ok(None);
                };
                let seen = state_of(&mut world, former.device)?;
                let store = &world.devices.get(former.device).ok_or("no such device")?.store;
                let kept: Vec<_> = store.names().into_iter().filter(|name| is_of_a_host(name.kind)).collect();
                let held = starts.iter().all(|(shown, _)| *shown == cpb_role::CPB_ROLE_OUTSIDE)
                    && seen.role == cpb_role::CPB_ROLE_STOPPED
                    && seen.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
                    && kept.is_empty();
                let observed = format!(
                    "the starts {starts:?}; role {:?}, stop reason {:?}, records of a host {kept:?}",
                    seen.role, seen.stop_reason
                );
                Ok(Some((world, observed, held)))
            };
            with_every_cut(true, play, |world, observed, held| {
                let observed = format!("the deletion of {kind:?} {wrong:?}, {observed}");
                let claim = required(TEST, &[], "api.md 3.1, 5.2, 5.3, 7.4; format 11.6, C.3", expected);
                if record(world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
                Ok(())
            })?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Those of `RECORDS_OF_A_HOST` that the host of a group in its first epoch holds.
const DELETED_BY_A_FORMER_HOST: [cpb_record_kind; 4] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
];

/// The records that a device keeps as host (api.md 5.2).
const RECORDS_OF_A_HOST: [cpb_record_kind; 7] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
];

fn is_of_a_host(kind: u32) -> bool {
    RECORDS_OF_A_HOST.iter().any(|of_a_host| of_a_host.0 == kind)
}
