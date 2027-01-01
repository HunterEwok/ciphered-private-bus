// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The display names that come in packets of their own (format 9.15) go into the records of a group member, after its
//! group state did (format C.3). Each store request that they bring goes wrong in every way in a run of its own: it
//! fails, or the power is lost before it, after it, or before it while the others are carried out (api.md 5.2); where
//! the names come one by one, that is also between the records of the two. Whatever is left, the member starts, holds
//! the group state it held, gets the names with the next certificate of its host and tells them once in each start.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    GROUP_NAME, Group, Member, approve_held_devices, begin_member_sessions, bootstrap_with_host_code,
    group_with_members, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{deliver_holding, held_names, required};
use cpb_conformance::runs::transfer_goes_through;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::{Happening, PlannedFault, StoreFault};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::cpb_event_kind;

/// The seed of every run in this file.
const SEED: u64 = 0x4E41_4D45_5245_434F;
/// The display name of the member.
const MEMBER_NAME: &[u8] = b"named after its group state";
/// The group members beside the host before that member comes.
const OTHER_MEMBERS: usize = 1;
/// The display name packets that the host sends after a certificate packet: of the group and of the receiver.
const NAMES_OF_THE_HOST: usize = 2;

/// How the two display name packets of the host reach the member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coming {
    /// The application answers what the first brings before the second comes.
    OneByOne,
    /// The same, the later one first.
    LaterFirst,
    /// Both come before the application answers a store request.
    Together,
}

/// A member that has its group state from a `HostLine`, and a certificate, and none of its display names.
struct Nameless {
    world: World,
    group: Group,
    member: Member,
    /// The two display name packets of the host, which have not reached it.
    names: Vec<Envelope>,
    /// The number of its group state.
    number: u32,
}

impl Nameless {
    fn new(test: &str) -> Result<Self, Failure> {
        let suite = life_cycle_suite();
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, test, suite, OTHER_MEMBERS)?;
        begin_member_sessions(&mut world, test, &group)?;
        let device = new_device(&mut world, test, "member", suite)?;
        bootstrap_with_host_code(&mut world, test, &group, device, MEMBER_NAME)?;
        let participant = Participant::Device(device);
        world.isolated.push(participant);
        let admitted = approve_held_devices(&mut world, test, &mut group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let member = admitted.first().cloned().ok_or("the group owner added no device")?;
        let call = world.start_session(device)?;
        step_ok(&world, test, "api.md 3.1, 4.3", call)?;
        let _lost = held_names(&mut world, group.host.device, &member)?;
        let call = world.certify_group_state(group.host.device)?;
        step_ok(&world, test, "api.md 7.1, format 6.7", call)?;
        let host = Participant::Device(group.host.device);
        let names = deliver_holding(&mut world, |envelope| {
            envelope.from == host
                && World::is_as_long_as_a_name(envelope)
                && matches!(&envelope.destination, Destination::Device { key_reference, .. }
                    if *key_reference == member.reference)
        })?;
        let state = state_of(&mut world, device)?;
        step(
            &world,
            test,
            "format 7.4, 9.6, 9.15",
            "a group member that has its group state from a HostLine is ready with a certificate packet of its host, which \
             two display name packets follow",
            &format!("ready {}, display name packets {}", state.ready, names.len()),
            state.ready && names.len() == NAMES_OF_THE_HOST,
        )?;
        Ok(Self { world, group, member, names, number: state.group_state_number })
    }

    /// The names reach the member as `coming` says; gives how many store requests it made of them, and which of them
    /// it made at once: the number of the first and how many they were.
    fn gets_its_names(&mut self, coming: Coming) -> Result<(u64, Vec<(u64, usize)>), Failure> {
        let device = self.member.device;
        let mut names = std::mem::take(&mut self.names);
        if coming == Coming::LaterFirst {
            names.reverse();
        }
        self.world.store_policy.hold = coming == Coming::Together;
        for name in &names {
            // After a power loss it comes under a key that the member holds no more.
            let _ = self.world.deliver_to(name, Participant::Device(device))?;
        }
        self.world.store_policy.hold = false;
        self.world.answer_held_stores(device)?;
        Ok((self.world.stores_answered, self.world.asked_at_once.clone()))
    }

    /// Where in the history the last power loss of the member since `mark` is, if it lost its power.
    fn last_power_loss(&self, mark: usize) -> Option<usize> {
        let device = Participant::Device(self.member.device);
        let is_one = |(_, entry): &(usize, &cpb_simulator::world::Entry)| {
            entry.participant == device && matches!(entry.happening, Happening::PowerLost)
        };
        self.world.history.iter().enumerate().skip(mark).filter(is_one).map(|(at, _)| at).next_back()
    }

    /// The names that the member told between two places of the history: its own, that of the group, and the number
    /// of the group state they are of.
    fn told(&self, from: usize, to: usize) -> Vec<(Vec<u8>, Vec<u8>, u32)> {
        let device = Participant::Device(self.member.device);
        let entries = self.world.history.iter().take(to).skip(from).filter(|entry| entry.participant == device);
        entries
            .filter_map(|entry| match &entry.happening {
                Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES => {
                    match &event.detail {
                        EventDetail::GroupState {
                            own_display_name, group_display_name, group_state_number, ..
                        } => Some((own_display_name.clone(), group_display_name.clone(), *group_state_number)),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect()
    }

    /// The names it has to tell, once in each start.
    fn due(&self) -> Vec<(Vec<u8>, Vec<u8>, u32)> {
        vec![(MEMBER_NAME.to_vec(), GROUP_NAME.to_vec(), self.number)]
    }

    /// The member starts again and hears of nobody: it tells the names from its records.
    fn starts_alone(&mut self, test: &str) -> Result<usize, Failure> {
        let device = self.member.device;
        let others = [self.group.host.device].into_iter().chain(self.group.members.iter().map(|other| other.device));
        let others: Vec<Participant> = others.filter(|other| *other != device).map(Participant::Device).collect();
        self.world.lose_power(device)?;
        self.world.isolated.extend(others);
        let mark = self.world.mark();
        let call = self.world.start_device(device, Start::default())?;
        step_ok(&self.world, test, "api.md 3.1", call)?;
        settle_network(&mut self.world, test)?;
        Ok(mark)
    }
}

/// What one run gave.
struct Played {
    /// What is wrong with it.
    wrong: Option<String>,
    /// How many store requests the names brought.
    requests: u64,
    /// The number of the first of those made at once, and how many they were.
    at_once: Vec<(u64, usize)>,
}

/// Plays one run, with a fault or none.
fn play(test: &str, coming: Coming, planned: Option<PlannedFault>) -> Result<Played, Failure> {
    let mut run = Nameless::new(test)?;
    let device = run.member.device;
    let mark = run.world.mark();
    run.world.stores_answered = 0;
    run.world.asked_at_once.clear();
    run.world.planned_fault = planned;
    let (requests, at_once) = run.gets_its_names(coming)?;
    let met = run.world.met_fault;
    let number_after = state_of(&mut run.world, device)?.group_state_number;
    settle_network(&mut run.world, test)?;
    // The application says that it can write again (api.md 5.2).
    let now = run.world.now;
    let call = run.world.tell_time(device, now)?;
    step_ok(&run.world, test, "api.md 4.2, 5.2", call)?;
    settle_network(&mut run.world, test)?;
    let end = run.world.mark();
    let power_loss = run.last_power_loss(mark);
    let before = power_loss.map(|at| run.told(mark, at));
    let since = run.told(power_loss.unwrap_or(mark), end);
    let state = state_of(&mut run.world, device)?;
    let (host, member) = (run.group.host.clone(), run.member.clone());
    for (sender, receiver) in [(&host, &member), (&member, &host)] {
        transfer_goes_through(&mut run.world, test, "format 9.5, 9.15", sender, receiver)?;
    }
    let alone = run.starts_alone(test)?;
    let from_the_records = run.told(alone, run.world.mark());
    let due = run.due();
    let claim = required(
        test,
        &["T-145"],
        "api.md 5.2, A.2; format 9.15, C.3",
        "a group member that fails to store a display name, or loses its power before, after or between the records of \
         its names, starts, holds the group state it held, gets the names with the next certificate of its host, tells \
         them by one CPB_EVENT_GROUP_DISPLAY_NAMES in each start and holds them in its records",
    );
    let held = met.is_some() == planned.is_some()
        && number_after == run.number
        && state.group_state_number == run.number
        && state.ready
        && before.as_ref().is_none_or(|told| told.is_empty() || *told == due)
        && since == due
        && from_the_records == due;
    let observed = format!(
        "names {coming:?}, {planned:?}: met {met:?}; group state {} before, {number_after} after, then {}, ready {}; \
         names told before the power loss {:?}, since {}, from the records of the next start {}",
        run.number,
        state.group_state_number,
        state.ready,
        before.as_ref().map(Vec::len),
        since.len(),
        from_the_records.len(),
    );
    let outcome = record(&run.world, claim, &observed, held)?;
    Ok(Played { wrong: (outcome == Outcome::Failed).then_some(observed), requests, at_once })
}

/// The names of a group member come after its group state, one by one in either order or both at once, and each store
/// request that they bring goes wrong in every way: the member starts, keeps its group state, gets the names with the
/// next certificate and tells them once in each start.
///
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_survive_each_fault_of_their_records() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/display_name_records.rs::names_survive_each_fault_of_their_records";
    let mut failed = Vec::new();
    for coming in [Coming::OneByOne, Coming::LaterFirst, Coming::Together] {
        let Played { wrong, requests, at_once } = play(TEST, coming, None)?;
        failed.extend(wrong);
        // Names that come together may be stored together.
        let fewest = if coming == Coming::Together { 1 } else { NAMES_OF_THE_HOST };
        if requests < u64::try_from(fewest).unwrap_or(u64::MAX) {
            failed.push(format!("names {coming:?}: store requests {requests}, of {fewest} at least"));
        }
        let of_one = (0..requests).flat_map(|request| StoreFault::EACH_REQUEST.map(|fault| (request, fault)));
        let of_several = at_once
            .into_iter()
            .flat_map(|(first, count)| StoreFault::choices_among(count).into_iter().map(move |fault| (first, fault)));
        for (request, fault) in of_one.chain(of_several) {
            failed.extend(play(TEST, coming, Some(PlannedFault { request, fault }))?.wrong);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
