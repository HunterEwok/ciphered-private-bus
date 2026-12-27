// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the group owner signs on the host (format 11.1, api.md 5.4, 8.1): the device verifies each
//! signature before it stores or sends anything made with it, a cancelled request undoes the call
//! that made it, and the device takes a public recovery key only if its Group names that key.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::core_commands::{Arguments, Command, Refusal, refuses};
use cpb_conformance::group::{created_group, draft_first_state, event_kinds, hosted_group, new_device, step_ok};
use cpb_conformance::observe::{
    group_states_taken, holds_record, reported_kind, require_suites, required, supported_suites,
};
use cpb_conformance::states::snapshot;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::device::Call;
use cpb_simulator::interface::SignatureRequest;
use cpb_simulator::owner::{OwnerAnswer, OwnerKeyPair};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4f57_4e45_5253_4947;
/// The display name the group owner gives the group in the draft it approves.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// More signatures than any call of the group owner needs.
const MOST_SIGNATURES: usize = 4;
/// The epochs whose keys the tests use: that of the group, the next, and the one after it.
const EPOCH: u16 = 0;
const NEXT_EPOCH: u16 = 1;
const EPOCH_AFTER_NEXT: u16 = 2;

/// A thing the group owner signs on a device (the table of format 11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signed {
    /// The recovery key proof of a group being created.
    ProofOfCreation,
    /// The confirmation of the owner key, which the first approval of an epoch makes.
    Confirmation,
    /// The first group state of a group.
    FirstGroupState,
    /// A later group state.
    NextGroupState,
    /// The owner key update.
    OwnerKeyUpdate,
    /// The recovery key proof of the epoch the update begins.
    ProofOfUpdate,
    /// The group closure.
    GroupClosure,
}

impl Signed {
    const ALL: [Self; 7] = [
        Self::ProofOfCreation,
        Self::Confirmation,
        Self::FirstGroupState,
        Self::NextGroupState,
        Self::OwnerKeyUpdate,
        Self::ProofOfUpdate,
        Self::GroupClosure,
    ];

    /// The message its signature is for.
    const fn message(self) -> cpb_message_kind {
        match self {
            Self::ProofOfCreation | Self::ProofOfUpdate => cpb_message_kind::CPB_MESSAGE_RECOVERY_KEY_PROOF,
            Self::Confirmation => cpb_message_kind::CPB_MESSAGE_OWNER_KEY_CONFIRMATION,
            Self::FirstGroupState | Self::NextGroupState => cpb_message_kind::CPB_MESSAGE_GROUP_STATE,
            Self::OwnerKeyUpdate => cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE,
            Self::GroupClosure => cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE,
        }
    }
}

/// A device on which the group owner is about to sign, and the group owner, who holds every
/// signature request until the test answers it.
struct Scene {
    world: World,
    device: usize,
    owner: usize,
    suite: cpb_cipher_suite,
}

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite, signed: Signed) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let (device, owner) = match signed {
            Signed::ProofOfCreation => {
                let device = new_device(&mut world, test, "host", suite)?;
                (device, world.add_owner("group owner", suite))
            }
            Signed::Confirmation | Signed::FirstGroupState => {
                let group = created_group(&mut world, test, suite)?;
                draft_first_state(&mut world, test, group.host.device)?;
                (group.host.device, group.owner)
            }
            _ => {
                let group = hosted_group(&mut world, test, suite)?;
                (group.host.device, group.owner)
            }
        };
        if signed == Signed::NextGroupState {
            let call = world.draft_begin(device)?;
            step_ok(&world, test, "api.md 8.3", call)?;
            let call = world.draft_set_group_name(device, NEW_GROUP_NAME)?;
            step_ok(&world, test, "api.md 8.3", call)?;
        }
        world.owners.get_mut(owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Hold;
        Ok(Self { world, device, owner, suite })
    }

    /// The call with which the group owner begins what it signs.
    fn call(&mut self, signed: Signed) -> Result<Call, Failure> {
        let Self { world, device, owner, suite } = self;
        let next = world.confirming_key(*owner, NEXT_EPOCH)?;
        Ok(match signed {
            Signed::ProofOfCreation => {
                let confirming_key = world.confirming_key(*owner, EPOCH)?;
                world.create_group(*device, *suite, &confirming_key, &next)?
            }
            Signed::Confirmation | Signed::FirstGroupState | Signed::NextGroupState => {
                let owner_key = world.owner_key(*owner, EPOCH)?;
                world.approve_draft(*device, &owner_key)?
            }
            Signed::OwnerKeyUpdate | Signed::ProofOfUpdate => {
                let after_next = world.confirming_key(*owner, EPOCH_AFTER_NEXT)?;
                world.update_owner_key(*device, &next, &after_next)?
            }
            Signed::GroupClosure => world.sign_group_closure(*device, &next)?,
        })
    }

    /// The request to sign `signed` that the device made; signs what else it asks for first.
    fn request_for(&mut self, signed: Signed) -> Result<SignatureRequest, Failure> {
        for _ in 0..MOST_SIGNATURES {
            let held = &self.world.held_signatures;
            if let Some((_, request)) = held.iter().find(|(_, request)| request.message_kind == signed.message()) {
                return Ok(request.clone());
            }
            if !self.sign_one()? {
                break;
            }
        }
        Err(Failure::from(format!("{signed:?}: the device asked for no signature of {:?}", signed.message())))
    }

    /// Signs the oldest request held, as its key does; false if none is held.
    fn sign_one(&mut self) -> Result<bool, Failure> {
        if self.world.held_signatures.is_empty() {
            return Ok(false);
        }
        let (asker, request) = self.world.held_signatures.remove(0);
        self.world.sign_held(asker, &request)?;
        Ok(true)
    }

    /// Signs every request held and every one that follows.
    fn sign_all(&mut self) -> Result<(), Failure> {
        for _ in 0..MOST_SIGNATURES {
            if !self.sign_one()? {
                break;
            }
        }
        Ok(())
    }

    /// Whether what the group owner signed came about since `mark`: the device keeps the group it
    /// created, takes the group state or the owner key update, or gives the group closure to the
    /// application, which was given `given` messages before.
    fn came_about(&self, signed: Signed, mark: usize, given: usize) -> bool {
        let reported = |kind| reported_kind(&self.world, self.device, mark, kind);
        match signed {
            Signed::ProofOfCreation => {
                holds_record(&self.world, self.device, cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF)
            }
            Signed::Confirmation | Signed::FirstGroupState => reported(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED),
            Signed::NextGroupState => {
                group_states_taken(&self.world, self.device, mark).iter().any(|(_, name)| name == NEW_GROUP_NAME)
            }
            Signed::OwnerKeyUpdate | Signed::ProofOfUpdate => reported(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED),
            Signed::GroupClosure => self.world.given_to_application.len() > given,
        }
    }

    /// The writes the device asks for and the messages, events and signature requests it gave since
    /// `mark`, in words; empty if there are none.
    fn activity(&self, mark: usize) -> String {
        let participant = Participant::Device(self.device);
        let writes = self.world.devices.get(self.device).map_or(0, |holder| holder.store.pending().len());
        let sent = self.world.sent_since(participant, mark).len();
        let asked = self.world.signature_requests_since(participant, mark).len();
        let quiet = self.world.events_since(participant, mark).is_empty();
        if quiet && [writes, sent, asked] == [0; 3] {
            return String::new();
        }
        let events = event_kinds(&self.world, participant, mark);
        format!("{writes} writes, {sent} messages, {asked} signature requests, {events}")
    }

    /// The status of the last call of `function` on the device since `mark`, and whether the log has
    /// a record of `status` since then.
    fn answer(&self, mark: usize, function: &str, status: cpb_status) -> (Option<cpb_status>, bool) {
        let participant = Participant::Device(self.device);
        let calls = self.world.calls_since(participant, mark);
        let answer = calls.iter().rev().find(|call| call.function == function).map(|call| call.status);
        (answer, self.world.logs_since(participant, mark).iter().any(|log| log.status == status))
    }
}

/// Signatures that do not verify for `request`: that of its key with the last bit changed, that of
/// its key over other content, and that of another owner key over the content.
fn wrong_signatures(scene: &mut Scene, request: &SignatureRequest) -> Result<Vec<(&'static str, Vec<u8>)>, Failure> {
    const LAST_BIT: u8 = 1;
    let random = scene.world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
    let suite = request.cipher_suite;
    let pair = scene.world.owners.get(scene.owner).and_then(|owner| owner.key_for(request)).cloned();
    let pair = pair.ok_or("the group owner holds no key the request names")?;
    let mut changed = pair.sign(suite, &random, &request.signed_content)?;
    *changed.last_mut().ok_or("an empty signature")? ^= LAST_BIT;
    let mut other_content = request.signed_content.clone();
    *other_content.last_mut().ok_or("no content to sign")? ^= LAST_BIT;
    let of_other_content = pair.sign(suite, &random, &other_content)?;
    let (_, stranger) = OwnerKeyPair::try_make(suite, &random)?;
    let of_another_key =
        stranger.ok_or("the library makes no owner key pair")?.sign(suite, &random, &request.signed_content)?;
    Ok(vec![
        ("its last bit changed", changed),
        ("made over other content", of_other_content),
        ("made with another owner key", of_another_key),
    ])
}

/// An owner signature that does not verify changes nothing, for each thing the group owner signs:
/// `cpb_core_supply_signature` returns `CPB_STATUS_INVALID_ARGUMENT`, the device stores, sends and
/// reports nothing, and the request stays open: with the right signature what was signed comes about.
///
/// Requirement: F-041
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_wrong_owner_signature_changes_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_signatures.rs::a_wrong_owner_signature_changes_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, signed) in suites.into_iter().flat_map(|suite| Signed::ALL.map(|signed| (suite, signed))) {
        let mut scene = Scene::new(TEST, suite, signed)?;
        let began = scene.world.mark();
        let given = scene.world.given_to_application.len();
        let call = scene.call(signed)?;
        step_ok(&scene.world, TEST, "api.md 8", call)?;
        let request = scene.request_for(signed)?;
        let participant = Participant::Device(scene.device);
        for (name, signature) in wrong_signatures(&mut scene, &request)? {
            let before = snapshot(&mut scene.world, scene.device)?;
            let mark = scene.world.mark();
            scene.world.supply_signature(participant, request.request_id, &signature)?;
            let invalid = cpb_status::CPB_STATUS_INVALID_ARGUMENT;
            let (answer, logged) = scene.answer(mark, "cpb_core_supply_signature", invalid);
            let activity = scene.activity(mark);
            let same = snapshot(&mut scene.world, scene.device)? == before;
            let expected = "cpb_core_supply_signature returns CPB_STATUS_INVALID_ARGUMENT for an owner signature that \
                            does not verify and logs it; the device stores, sends and reports nothing, and its state \
                            and records stay as they were";
            let observed = format!(
                "{suite:?}, {signed:?}, a signature {name}: {answer:?}, logged {logged}; [{activity}]; unchanged {same}"
            );
            let held = answer == Some(invalid) && logged && activity.is_empty() && same;
            let claim = required(TEST, &["F-041"], "format 11.1; api.md 5.4", expected);
            if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
        scene.sign_all()?;
        let done = scene.came_about(signed, began, given);
        let observed = format!("{suite:?}, {signed:?}: with the right signature it came about: {done}");
        let expected = "after a signature that does not verify the request stays open: the device takes the right one, \
                        and what the group owner signed comes about";
        let claim = required(TEST, &["F-041"], "format 11.1; api.md 5.4", expected);
        if record(&scene.world, claim, &observed, done)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// An owner signature that the group owner does not give undoes the call that asked for it, for each
/// thing the group owner signs: `cpb_core_cancel_signature_request` returns `CPB_STATUS_OK`, the core
/// logs `CPB_STATUS_SIGNATURE_CANCELLED`, and the device is as before the call; the same call made
/// again, of a draft without any change made again, comes about.
///
/// Requirement: F-041
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_cancelled_owner_signature_undoes_the_call() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_signatures.rs::a_cancelled_owner_signature_undoes_the_call";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, signed) in suites.into_iter().flat_map(|suite| Signed::ALL.map(|signed| (suite, signed))) {
        let mut scene = Scene::new(TEST, suite, signed)?;
        let given = scene.world.given_to_application.len();
        let before = snapshot(&mut scene.world, scene.device)?;
        let first = scene.call(signed)?;
        step_ok(&scene.world, TEST, "api.md 8", first)?;
        let request = scene.request_for(signed)?;
        let mark = scene.world.mark();
        scene.world.cancel_signature(Participant::Device(scene.device), request.request_id)?;
        let cancelled = cpb_status::CPB_STATUS_SIGNATURE_CANCELLED;
        let (answer, logged) = scene.answer(mark, "cpb_core_cancel_signature_request", cancelled);
        let activity = scene.activity(mark);
        let same = snapshot(&mut scene.world, scene.device)? == before;
        // What the first call asked for is not to be signed any more.
        scene.world.held_signatures.clear();
        let mark = scene.world.mark();
        let second = scene.call(signed)?;
        scene.sign_all()?;
        let done = scene.came_about(signed, mark, given);
        let expected = "cpb_core_cancel_signature_request returns CPB_STATUS_OK and the core logs \
                        CPB_STATUS_SIGNATURE_CANCELLED; the device stores, sends and reports nothing, and its state \
                        and records are those before the call; the same call made again returns CPB_STATUS_OK and, once \
                        signed, comes about";
        let observed = format!(
            "{suite:?}, {signed:?}: call {:?}; cancel {answer:?}, logged {logged}; [{activity}]; as before the call \
             {same}; call again {:?}, came about {done}",
            first.status, second.status
        );
        let undone = answer == Some(cpb_status::CPB_STATUS_OK) && logged && activity.is_empty() && same;
        let held = first.is_ok() && undone && second.is_ok() && done;
        let claim = required(TEST, &["F-041"], "format 11.1; api.md 5.4, 8.1", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The host takes a public recovery key only if it is the one its Group names by its hash: given the
/// confirming key of the epoch, its owner key or the confirming key of a later epoch in its place, `cpb_core_update_owner_key` and
/// `cpb_core_sign_group_closure` return `CPB_STATUS_INVALID_ARGUMENT`, the log names
/// `CPB_CHECK_RECOVERY_KEY`, and the device asks for no signature and changes nothing.
///
/// Requirement: R-073
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn another_recovery_key_than_the_group_names_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_signatures.rs::another_recovery_key_than_the_group_names_is_refused";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut scene = Scene::new(TEST, suite, Signed::GroupClosure)?;
        let others = [
            ("the confirming key of the epoch", scene.world.confirming_key(scene.owner, EPOCH)?),
            ("the owner key of the epoch", scene.world.owner_key(scene.owner, EPOCH)?),
            (
                "the confirming key of the epoch after the next",
                scene.world.confirming_key(scene.owner, EPOCH_AFTER_NEXT)?,
            ),
        ];
        for (command, (what, key)) in [Command::UpdateOwnerKey, Command::SignGroupClosure]
            .into_iter()
            .flat_map(|command| others.iter().map(move |other| (command, other)))
        {
            let given = Arguments {
                recovery_key: key.clone(),
                new_recovery_key: scene.world.confirming_key(scene.owner, EPOCH_AFTER_NEXT)?,
                ..Arguments::of_no_device(suite)
            };
            let expected = format!(
                "{} with {what} as the recovery key of epoch {EPOCH} returns \
                 CPB_STATUS_INVALID_ARGUMENT, asks for no signature and changes nothing; the log names \
                 CPB_CHECK_RECOVERY_KEY",
                command.function()
            );
            let claim = required(TEST, &["R-073"], "format 11.1; api.md 8.1, 8.4", &expected);
            let refusal = Refusal::Status(cpb_status::CPB_STATUS_INVALID_ARGUMENT);
            let mark = scene.world.mark();
            let refused = refuses(&mut scene.world, claim, scene.device, command, &given, refusal)?;
            let logs = scene.world.logs_since(Participant::Device(scene.device), mark);
            let checks: Vec<cpb_check> = logs.iter().map(|log| log.check).collect();
            let named = checks.contains(&cpb_check::CPB_CHECK_RECOVERY_KEY);
            let observed = format!("{suite:?}, {}, {what}: checks {checks:?}", command.function());
            record(&scene.world, claim, &observed, named)?;
            if !refused || !named {
                failed.push(format!("{observed}; refused as the text says: {refused}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The recovery key of an epoch is another key than its confirming key: `cpb_core_create_group` with the
/// confirming key of the first epoch as its recovery key, and `cpb_core_update_owner_key` with the key the update
/// reveals as the new recovery key, return `CPB_STATUS_INVALID_ARGUMENT`; the log names `CPB_CHECK_RECOVERY_KEY`,
/// and the device asks for no signature and changes nothing. With another key the same call then comes about.
///
/// Requirement: F-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_recovery_key_that_is_the_confirming_key_is_refused() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_signatures.rs::a_recovery_key_that_is_the_confirming_key_is_refused";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    let calls = [
        (Command::CreateGroup, Signed::ProofOfCreation, EPOCH, "the confirming key of the first epoch"),
        (Command::UpdateOwnerKey, Signed::OwnerKeyUpdate, NEXT_EPOCH, "the key the update reveals"),
    ];
    for (suite, (command, signed, epoch, what)) in
        suites.into_iter().flat_map(|suite| calls.map(move |call| (suite, call)))
    {
        let mut scene = Scene::new(TEST, suite, signed)?;
        let key = scene.world.confirming_key(scene.owner, epoch)?;
        let given = Arguments { recovery_key: key.clone(), new_recovery_key: key, ..Arguments::of_no_device(suite) };
        let expected = format!(
            "{} with {what} as the recovery key after it returns CPB_STATUS_INVALID_ARGUMENT, asks for no signature \
             and changes nothing; the log names CPB_CHECK_RECOVERY_KEY",
            command.function()
        );
        let claim = required(TEST, &["F-047"], "format 6.5, 11.2, 11.4; api.md 8.2, 8.4", &expected);
        let refusal = Refusal::Status(cpb_status::CPB_STATUS_INVALID_ARGUMENT);
        let mark = scene.world.mark();
        let refused = refuses(&mut scene.world, claim, scene.device, command, &given, refusal)?;
        let logs = scene.world.logs_since(Participant::Device(scene.device), mark);
        let checks: Vec<cpb_check> = logs.iter().map(|log| log.check).collect();
        let named = checks.contains(&cpb_check::CPB_CHECK_RECOVERY_KEY);
        let observed = format!("{suite:?}, {}, {what}: checks {checks:?}", command.function());
        record(&scene.world, claim, &observed, named)?;
        if !refused || !named {
            failed.push(format!("{observed}; refused as the text says: {refused}"));
        }

        let mark = scene.world.mark();
        let call = scene.call(signed)?;
        scene.sign_all()?;
        let done = call.is_ok() && scene.came_about(signed, mark, 0);
        let observed = format!("{suite:?}, {} with another key: {:?}, came about {done}", call.function, call.status);
        let expected = "the same call with another recovery key returns CPB_STATUS_OK, and what the group owner signed \
                        comes about";
        let claim = required(TEST, &["F-047"], "format 11.2, 11.4; api.md 8.2, 8.4", expected);
        if record(&scene.world, claim, &observed, done)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
