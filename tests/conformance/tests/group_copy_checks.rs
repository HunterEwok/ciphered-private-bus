// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks a device makes of a group copy before it takes anything of it, and their order (format
//! 11.5): copies made with the owner keys of the group, each wrong in one thing, then two wrong things
//! of which the device names the first. The copies that a host makes pass the same checks of another
//! reader of the format.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, CapturedDevice, OwnerKeys, flip, owner_held_group, supported_suites};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, group_with_members, hosted_group, new_device,
    new_device_with, settle_network, state_of, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{
    Change, FormerHost, GROUP_COPY_PART, approve, approve_on_new_host, give_group_copy, last_group_copy, recovery_keys,
    saved_group_copy, update_owner_key_on,
};
use cpb_conformance::observe::{LENGTH_OFFSET, MESSAGE_HEADER_LENGTH, required, suite_lengths};
use cpb_conformance::states::{GivenCopy, TOO_FEW_HOSTED_MEMBERS, discard_claim, refuses_group_copy, snapshot};
use cpb_conformance::{Failure, SUITES, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::DeviceConfig;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_cipher_suite, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x434f_5059_4348_4b53;
/// The group members beside the host.
const MEMBERS: usize = 1;
/// The display name of the group in the group state approved after a copy was saved.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// The epoch of the Group in a copy without owner key updates, the first, and another one a proof may name.
const EPOCH_OF_THE_COPY: i128 = 0;
const ANOTHER_EPOCH: i128 = 1;

/// How many bytes past the end of the copy the length of its last message runs: one, and more than a group
/// copy of these tests has.
const LENGTHS_BEYOND_THE_COPY: [u32; 2] = [1, 0x0100_0000];

const CIPHER_SUITE: &[cpb_check] = &[cpb_check::CPB_CHECK_CIPHER_SUITE];
const SIGNATURE: &[cpb_check] = &[cpb_check::CPB_CHECK_SIGNATURE];
const RECOVERY_KEY: &[cpb_check] = &[cpb_check::CPB_CHECK_RECOVERY_KEY];
/// The text names no check: the log names any.
const ANY: &[cpb_check] = &[];

/// Which devices a copy is wrong for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WrongFor {
    /// Every device that takes a copy.
    Every,
    /// Only a device that holds a Group.
    Member,
}

/// A group copy a device does not take.
struct WrongCopy {
    what: &'static str,
    requirements: &'static [&'static str],
    wrong_for: WrongFor,
    given: GivenCopy,
    checks: &'static [cpb_check],
}

/// Whoever makes group copies with the owner keys of a group.
struct Maker<'a> {
    captured: &'a Captured,
    owner: OwnerKeys,
}

/// The change that breaks the owner signature of the group state of a group copy.
fn state_signature_broken() -> (&'static str, Value) {
    ("full_group_state", json::object([("group_state", json::object([("owner_signature", flip())]))]))
}

/// The change that breaks the signature of the recovery key proof of a group copy.
fn proof_signature_broken() -> (&'static str, Value) {
    ("recovery_key_proof", json::object([("owner_signature", flip())]))
}

/// The change that breaks the signature of the first of `links` owner key updates of a group copy.
fn first_link_signature_broken(links: usize) -> (&'static str, Value) {
    let changes = (0..links)
        .map(|link| if link == 0 { json::object([("owner_signature", flip())]) } else { json::object([]) })
        .collect();
    ("owner_key_updates", Value::Array(changes))
}

impl Maker<'_> {
    /// The group copy of `full` with the owner key updates `links`, and `changes` made to it after every
    /// signature; the proof is `proof`, or that of the Group the group owner is in, whose public recovery
    /// key goes with it.
    fn copy(
        &self,
        full: &[u8],
        links: &[&[u8]],
        proof: Option<&[u8]>,
        changes: Vec<(&'static str, Value)>,
    ) -> Result<GivenCopy, Failure> {
        let mut fields = vec![
            ("full_group_state", json::hex(full)),
            ("updates", Value::Array(links.iter().map(|link| json::hex(link)).collect())),
            ("changes", json::object(changes)),
        ];
        fields.extend(proof.map(|proof| ("proof", json::hex(proof))));
        let bytes = self.captured.owner_message(&self.owner, "owner_group_copy", fields)?;
        Ok(GivenCopy { bytes, recovery_key: self.captured.recovery_key(&self.owner)? })
    }

    fn state(&self, world: &mut World, lines: &[&Member], number: u32) -> Result<Vec<u8>, Failure> {
        self.captured.full_group_state(world, &self.owner, lines, number)
    }

    /// The owner key update that moves the group owner to the next epoch.
    fn update(&self, revealed: &str) -> Result<Vec<u8>, Failure> {
        let fields = [("advance", Value::Bool(true)), ("revealed", Value::Text(revealed.to_owned()))];
        self.captured.owner_message(&self.owner, "owner_key_update", fields)
    }

    fn proof(&self, fields: Vec<(&'static str, Value)>) -> Result<Vec<u8>, Failure> {
        self.captured.owner_message(&self.owner, "owner_recovery_key_proof", fields)
    }
}

/// The key `Owner.owner_key` of `tools/cpb_device/owner.py` gives under a name: the recovery key of the
/// Group, the confirming key of the Group itself, the owner key of its epoch, and a key the Group does not
/// name.
const RECOVERY: &str = "recovery";
const CONFIRMING: &str = "confirming";
const CURRENT: &str = "current";
const FRESH: &str = "fresh";

/// The lines a group copy is made of.
struct Lines<'a> {
    host: &'a Member,
    member: &'a Member,
    /// A device that is not in the group.
    other: &'a Member,
    /// A number later than that of the group state the member holds.
    later: u32,
}

/// Group copies of a group in one epoch: right ones, without an owner key update and with one, and those
/// a device takes nothing of.
struct Copies {
    right: GivenCopy,
    right_with_a_link: GivenCopy,
    wrong: Vec<WrongCopy>,
}

fn wrong(
    what: &'static str,
    requirements: &'static [&'static str],
    given: GivenCopy,
    checks: &'static [cpb_check],
) -> WrongCopy {
    WrongCopy { what, requirements, wrong_for: WrongFor::Every, given, checks }
}

/// A cipher suite the library supports whose owner keys, owner signatures and hashes are as long as those
/// of `suite`, if there is one.
fn suite_of_equal_lengths(suite: cpb_cipher_suite) -> Option<cpb_cipher_suite> {
    let lengths_of =
        |suite| suite_lengths(suite).map(|lengths| (lengths.owner_public_key, lengths.owner_signature, lengths.hash));
    let own = lengths_of(suite)?;
    SUITES.into_iter().find(|other| *other != suite && lengths_of(*other) == Some(own))
}

/// The group copy `copy`, which ends with a proof of `proof_length` bytes, with `beyond` added to the length in
/// the header of that proof and nothing else changed (format 3.5).
fn with_a_longer_proof(copy: &[u8], proof_length: usize, beyond: u32) -> Result<Vec<u8>, Failure> {
    let mut changed = copy.to_vec();
    let start = copy.len().checked_sub(proof_length).ok_or("the copy is shorter than its proof")?;
    let field = changed.get_mut(start..).and_then(|proof| proof.get_mut(LENGTH_OFFSET..MESSAGE_HEADER_LENGTH));
    let field = field.ok_or("the proof has no message header")?;
    let length = u32::from_be_bytes((&*field).try_into().map_err(|_| "a length of another width")?);
    let stated = length.checked_add(beyond).ok_or("the length is at its maximum")?;
    field.copy_from_slice(&stated.to_be_bytes());
    Ok(changed)
}

/// The copies that are wrong without an owner key update, for a group of `suite`.
fn without_links(
    world: &mut World,
    maker: &Maker<'_>,
    lines: &Lines<'_>,
    suite: cpb_cipher_suite,
) -> Result<(GivenCopy, Vec<WrongCopy>), Failure> {
    let full = maker.state(world, &[lines.host, lines.member], lines.later)?;
    let right = maker.copy(&full, &[], None, Vec::new())?;
    let mut copies = Vec::new();
    let given = maker.copy(&full, &[], None, vec![state_signature_broken()])?;
    copies.push(wrong("a group state whose owner signature is broken", &["R-079"], given, SIGNATURE));
    let changes =
        json::object([("lines", Value::Array(vec![json::object([("display_name_hash", flip())]), json::object([])]))]);
    let given = maker.copy(&full, &[], None, vec![("full_group_state", changes)])?;
    copies.push(wrong("a line the group state does not cover", &["R-079"], given, ANY));
    let given = maker.copy(&full, &[], None, vec![proof_signature_broken()])?;
    copies.push(wrong("a proof whose signature is broken", &["R-070", "R-080"], given, SIGNATURE));
    for (key, what) in [
        (CURRENT, "a proof signed with the owner key of the epoch"),
        (CONFIRMING, "a proof signed with the confirming key of the epoch"),
    ] {
        let proof = maker.proof(vec![("signing", Value::Text(key.to_owned()))])?;
        let given = maker.copy(&full, &[], Some(&proof), Vec::new())?;
        copies.push(wrong(what, &["R-070", "R-080"], given, SIGNATURE));
    }
    // The recovery key signs both: a proof of a Group of another epoch, and that proof with the Group of the
    // copy put into it afterwards.
    let of_epoch = |epoch| json::object([("group", json::object([("epoch", Value::Number(epoch))]))]);
    let proof = maker.proof(vec![("changes", of_epoch(ANOTHER_EPOCH))])?;
    let given = maker.copy(&full, &[], Some(&proof), Vec::new())?;
    copies.push(wrong("a proof of another Group", &["R-070", "R-080"], given, ANY));
    let fields = vec![("changes", of_epoch(ANOTHER_EPOCH)), ("signed_changes", of_epoch(EPOCH_OF_THE_COPY))];
    let proof = maker.proof(fields)?;
    let given = maker.copy(&full, &[], Some(&proof), Vec::new())?;
    copies.push(wrong("a proof signed for another Group", &["R-070", "R-080"], given, SIGNATURE));
    // In a suite whose lengths differ the proof would not be whole, so another check would refuse it.
    if let Some(other) = suite_of_equal_lengths(suite) {
        let named = json::object([("cipher_suite", Value::Number(i128::from(other.0)))]);
        let proof = maker.proof(vec![("changes", named)])?;
        let given = maker.copy(&full, &[], Some(&proof), Vec::new())?;
        copies.push(wrong("a proof that names another cipher suite", &["R-070", "R-080"], given, ANY));
    }
    let proof = maker.proof(Vec::new())?;
    for beyond in LENGTHS_BEYOND_THE_COPY {
        let given = GivenCopy { bytes: with_a_longer_proof(&right.bytes, proof.len(), beyond)?, ..right.clone() };
        copies.push(wrong("a proof whose length runs past the end of the copy", &["R-005"], given, ANY));
    }
    let given = GivenCopy { recovery_key: maker.captured.new_recovery_key(&maker.owner)?, ..right.clone() };
    let another_key = given.recovery_key.clone();
    copies.push(wrong("another public recovery key given with it", &["R-070", "R-080"], given, RECOVERY_KEY));
    let given = maker.copy(&full, &[], None, vec![state_signature_broken()])?;
    let given = GivenCopy { recovery_key: another_key.clone(), ..given };
    let first = "a broken group state, before another public recovery key given with it";
    copies.push(wrong(first, &["R-076"], given, SIGNATURE));
    let without_the_member = maker.state(world, &[lines.host, lines.other], lines.later)?;
    let given = maker.copy(&without_the_member, &[], None, Vec::new())?;
    let of_a_member = |copy| WrongCopy { wrong_for: WrongFor::Member, ..copy };
    let removed = "a later group state without a line of the device";
    copies.push(of_a_member(wrong(removed, &["R-082", "R-083"], given, ANY)));
    let given = maker.copy(&without_the_member, &[], None, vec![proof_signature_broken()])?;
    let first = "a broken proof, before a group state without a line of the device";
    copies.push(of_a_member(wrong(first, &["R-076"], given, SIGNATURE)));
    let given = maker.copy(&without_the_member, &[], None, Vec::new())?;
    let given = GivenCopy { recovery_key: another_key, ..given };
    let first = "another public recovery key given with it, before a group state without a line of the device";
    copies.push(of_a_member(wrong(first, &["R-076"], given, RECOVERY_KEY)));
    Ok((right, copies))
}

/// The copies that are wrong with owner key updates. The group owner ends in an epoch the group does
/// not reach.
fn with_links(world: &mut World, maker: &Maker<'_>, lines: &Lines<'_>) -> Result<(GivenCopy, Vec<WrongCopy>), Failure> {
    let full = maker.state(world, &[lines.host, lines.member], lines.later)?;
    let proof_before = maker.proof(Vec::new())?;
    let key_before = maker.captured.recovery_key(&maker.owner)?;
    let first = maker.update(RECOVERY)?;
    let right = maker.copy(&full, &[&first], None, Vec::new())?;
    let mut copies = Vec::new();
    let given = maker.copy(&full, &[&first], None, vec![first_link_signature_broken(1)])?;
    copies.push(wrong("an owner key update whose signature is broken", &["R-078"], given, SIGNATURE));
    let given = maker.copy(&full, &[&first], Some(&proof_before), Vec::new())?;
    let given = GivenCopy { recovery_key: key_before, ..given };
    copies.push(wrong("the proof of the Group before its latest", &["R-080"], given, ANY));

    let second = maker.update(RECOVERY)?;
    let given = maker.copy(&full, &[&second], None, Vec::new())?;
    copies.push(wrong("owner key updates that begin after the Group of its group state", &["R-078"], given, ANY));
    let third = maker.update(RECOVERY)?;
    let given = maker.copy(&full, &[&first, &third], None, Vec::new())?;
    copies.push(wrong("owner key updates with one missing between them", &["R-078"], given, ANY));

    let last = maker.state(world, &[lines.host, lines.member], CPB_FIRST_GROUP_STATE_NUMBER)?;
    let given = maker.copy(&last, &[&first, &second], None, Vec::new())?;
    copies.push(wrong("owner key updates that end before the Group of its group state", &["R-078"], given, ANY));
    let chain: [&[u8]; 3] = [&first, &second, &third];
    let broken = first_link_signature_broken(chain.len());
    let given = maker.copy(&last, &chain, None, vec![broken])?;
    let what = "an owner key update before its group state whose signature is broken";
    copies.push(wrong(what, &["R-078"], given, SIGNATURE));

    // An update that reveals a key the Group does not name: right in every other thing, so it stands last.
    let fresh = maker.update(FRESH)?;
    let given = maker.copy(&last, &[&fresh], None, Vec::new())?;
    copies.push(wrong("an owner key update that reveals another key", &["R-078"], given, RECOVERY_KEY));
    let given = maker.copy(&last, &[&fresh], None, vec![state_signature_broken()])?;
    let what = "an owner key update that reveals another key, before a broken group state";
    copies.push(wrong(what, &["R-076"], given, RECOVERY_KEY));
    let given = maker.copy(&last, &[&fresh], None, vec![proof_signature_broken()])?;
    let what = "an owner key update that reveals another key, before a broken proof";
    copies.push(wrong(what, &["R-076"], given, RECOVERY_KEY));
    Ok((right, copies))
}

/// The group copy of another group of `suite`, right in itself but for `changes`.
fn of_another_group(
    world: &mut World,
    captured: &Captured,
    suite: cpb_cipher_suite,
    changes: Vec<(&'static str, Value)>,
) -> Result<GivenCopy, Failure> {
    let name = format!("device of another group {suite:?} {}", changes.len());
    let device = as_member(&captured.add_detached(world, &name, suite)?);
    let maker = Maker { captured, owner: captured.new_owner(world, &format!("owner of {name}"), suite)? };
    let full = maker.state(world, &[&device], CPB_FIRST_GROUP_STATE_NUMBER)?;
    maker.copy(&full, &[], None, changes)
}

/// A captured device as a line of a group state names it.
fn as_member(device: &CapturedDevice) -> Member {
    Member {
        device: device.position,
        key: device.key.clone(),
        reference: device.reference.clone(),
        line: 0,
        name: device.name.clone().into_bytes(),
    }
}

/// Every copy of this test, for the group of `suite` whose owner keys `owner` holds.
fn copies(
    world: &mut World,
    captured: &Captured,
    owner: &OwnerKeys,
    suite: cpb_cipher_suite,
    lines: &Lines<'_>,
) -> Result<Copies, Failure> {
    let maker = Maker { captured, owner: owner.clone() };
    let other_suite = SUITES.into_iter().find(|other| *other != suite).ok_or("there is one cipher suite alone")?;
    let (right, mut wrong_copies) = without_links(world, &maker, lines, suite)?;
    let (right_with_a_link, more) = with_links(world, &maker, lines)?;
    wrong_copies.extend(more);
    // The recovery key of the group itself goes with these copies: it has the length of the owner keys of
    // the device's own suite, so the suite of the copy is all that is wrong until the first check.
    let recovery_key = &right.recovery_key;
    let with_the_key = |given| GivenCopy { recovery_key: recovery_key.clone(), ..given };
    let given = with_the_key(of_another_group(world, captured, other_suite, Vec::new())?);
    wrong_copies.push(wrong("a group of another cipher suite", &["R-077"], given, CIPHER_SUITE));
    let given = with_the_key(of_another_group(world, captured, other_suite, vec![state_signature_broken()])?);
    let what = "a group of another cipher suite, before a broken group state";
    wrong_copies.push(wrong(what, &["R-076"], given, CIPHER_SUITE));
    let given = of_another_group(world, captured, suite, Vec::new())?;
    let another = wrong("another group", &["R-081"], given, ANY);
    wrong_copies.push(WrongCopy { wrong_for: WrongFor::Member, ..another });
    let given = of_another_group(world, captured, suite, vec![state_signature_broken()])?;
    let another = wrong("a broken group state, before another group", &["R-076"], given, SIGNATURE);
    wrong_copies.push(WrongCopy { wrong_for: WrongFor::Member, ..another });
    Ok(Copies { right, right_with_a_link, wrong: wrong_copies })
}

/// Gives `device` the right group copy with a public recovery key that has another length than the owner
/// keys of the suite: a wrong argument, not a copy that fails a check.
fn refuses_a_key_of_another_length(
    world: &mut World,
    test: &str,
    device: usize,
    copy: &[u8],
    recovery_key: &[u8],
) -> Result<bool, Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let call = world.take_group_copy(device, copy, GROUP_COPY_PART, recovery_key)?;
    let same = snapshot(world, device)? == before && world.sent_since(Participant::Device(device), mark).is_empty();
    let expected = "cpb_core_take_group_copy returns CPB_STATUS_INVALID_ARGUMENT for a public recovery key that has \
                    not the length of an owner key of the suite, and changes nothing";
    let observed = format!("{:?}, nothing changed or sent {same}", call.status);
    let held = call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && same;
    Ok(record(world, required(test, &[], "api.md 8.5, A.4", expected), &observed, held)? != Outcome::Failed)
}

/// Gives `device` every copy of `copies` that is wrong for it; notes in `failed` those it did not refuse.
fn refuses_each(
    world: &mut World,
    test: &str,
    copies: &Copies,
    (device, who): (usize, WrongFor),
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    for copy in copies.wrong.iter().filter(|copy| copy.wrong_for == WrongFor::Every || who == WrongFor::Member) {
        let holder = if who == WrongFor::Member { "a group member" } else { "a new device" };
        let expected = format!(
            "{holder} takes nothing of a group copy with {}: cpb_core_take_group_copy returns CPB_STATUS_DISCARDED, the \
             log names one of {:?} (any if none is given), nothing sent, stored or reported",
            copy.what, copy.checks
        );
        let requirements: Vec<&str> = copy.requirements.iter().copied().chain(["T-119", "T-122"]).collect();
        let claim = discard_claim(test, &requirements, "format 6.5, 6.9, 11.5, C.3; api.md 8.5", &expected);
        if !refuses_group_copy(world, claim, device, &copy.given, copy.checks)? {
            failed.push(format!("{holder}: a group copy with {} was not refused", copy.what));
        }
    }
    Ok(())
}

/// A new device and a group member take nothing of a group copy that fails one check of format 11.5, each
/// time with all else in it right, and of one that fails two they name the first. The right copies made
/// with the same keys they take: the group member keeps its role, and the new device is a host without
/// a group state.
///
/// Requirement: R-005
/// Requirement: R-070
/// Requirement: R-076
/// Requirement: R-077
/// Requirement: R-078
/// Requirement: R-079
/// Requirement: R-080
/// Requirement: R-081
/// Requirement: R-082
/// Requirement: R-083
/// Requirement: T-119
/// Requirement: T-122
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_copy_that_fails_a_check_is_not_taken() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_copy_checks.rs::a_group_copy_that_fails_a_check_is_not_taken";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        let added = admit_held_devices(&mut world, TEST, &mut group)?;
        let member = added.first().ok_or("the group has no member")?;
        let outside = new_device(&mut world, TEST, "new device", suite)?;
        settle_network(&mut world, TEST)?;
        let other = as_member(&captured.add_detached(&mut world, "device outside the group", suite)?);
        let before = state_of(&mut world, member.device)?;
        let later = before.group_state_number.saturating_add(1);
        let lines = Lines { host: &group.host, member, other: &other, later };
        let copies = copies(&mut world, &captured, &owner, suite, &lines)?;
        for who in [(member.device, WrongFor::Member), (outside, WrongFor::Every)] {
            refuses_each(&mut world, TEST, &copies, who, &mut failed)?;
            let short = copies.right.recovery_key.split_last().map(|(_, rest)| rest).unwrap_or_default();
            if !refuses_a_key_of_another_length(&mut world, TEST, who.0, &copies.right.bytes, short)? {
                failed.push(format!("{suite:?}, {:?}: a recovery key a byte too short was not refused", who.1));
            }
        }
        let mut taken = Vec::new();
        for (device, copy) in [
            (member.device, &copies.right),
            (member.device, &copies.right_with_a_link),
            (outside, &copies.right_with_a_link),
        ] {
            let call = world.take_group_copy(device, &copy.bytes, GROUP_COPY_PART, &copy.recovery_key)?;
            settle_network(&mut world, TEST)?;
            let state = state_of(&mut world, device)?;
            taken.push((call.status, state.role, state.epoch));
        }
        let ok = cpb_status::CPB_STATUS_OK;
        let epochs = (before.epoch, before.epoch.saturating_add(1));
        let wanted = [
            (ok, cpb_role::CPB_ROLE_MEMBER, epochs.0),
            (ok, cpb_role::CPB_ROLE_MEMBER, epochs.1),
            (ok, cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE, epochs.1),
        ];
        let expected = "the group member takes a right group copy after the wrong ones and keeps its role, then a later \
                        one with an owner key update, which moves it to the next epoch; the new device takes that one \
                        and is a host without a group state in that epoch";
        let observed = format!("{suite:?}: (status, role, epoch) {taken:?}");
        let claim = required(TEST, &["T-119", "T-122"], "format 11.5, C.3; api.md 8.5", expected);
        if record(&world, claim, &observed, taken == wanted)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member does not take the group copy saved before the owner key update it has followed, given
/// with the public recovery key of that time: the copy leads to no Group as late as its own. The copy
/// saved after the update it takes (format 11.5, check 5).
///
/// Requirement: R-081
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_copy_of_an_earlier_epoch_is_not_taken() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_copy_checks.rs::a_group_copy_of_an_earlier_epoch_is_not_taken";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
    let member = group.members.first().ok_or("the group has no member")?.device;
    let earlier =
        GivenCopy { bytes: last_group_copy(&world, &group)?, recovery_key: recovery_keys(&mut world, &group)?.0 };
    update_owner_key(&mut world, TEST, &group)?;
    let expected = "a group member takes nothing of a group copy whose latest Group is of an epoch before its own: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(TEST, &["R-081"], "format 11.5; api.md 8.5", expected);
    let refused = refuses_group_copy(&mut world, claim, member, &earlier, ANY)?;
    let copy = last_group_copy(&world, &group)?;
    let (next, _) = recovery_keys(&mut world, &group)?;
    let call = world.take_group_copy(member, &copy, GROUP_COPY_PART, &next)?;
    step_ok(&world, TEST, "api.md 8.5, format 11.5", call)?;
    let failed = if refused { Vec::new() } else { vec![expected.to_owned()] };
    fail_if_any(TEST, SEED, &failed)
}

/// A device whose limits hold fewer lines than the group state of the copy takes nothing of it and says
/// so with `CPB_STATUS_CAPACITY`; so do a new device and a group member. The copy saved while the group
/// had one line fits, though it has no line of the group member: it joined the group later (format 11.5,
/// check 6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_copy_beyond_the_limits_of_the_core_is_not_taken() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_copy_checks.rs::a_group_copy_beyond_the_limits_of_the_core_is_not_taken";
    let mut world = World::new(SEED);
    let suite = life_cycle_suite();
    let mut group = hosted_group(&mut world, TEST, suite)?;
    let small = || {
        let mut config = DeviceConfig::new(suite);
        config.limits.max_hosted_members = TOO_FEW_HOSTED_MEMBERS;
        config
    };
    let (recovery_key, _) = recovery_keys(&mut world, &group)?;
    let one_line = GivenCopy { bytes: last_group_copy(&world, &group)?, recovery_key: recovery_key.clone() };
    let member = new_device_with(&mut world, TEST, "member", small())?;
    bootstrap_with_host_code(&mut world, TEST, &group, member, b"member")?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    approve(&mut world, TEST, &group, &[Change::GroupName(NEW_GROUP_NAME)])?;
    let two_lines = GivenCopy { bytes: last_group_copy(&world, &group)?, recovery_key };
    let outside = new_device_with(&mut world, TEST, "new device", small())?;
    settle_network(&mut world, TEST)?;
    let mut failed = Vec::new();
    for device in [member, outside] {
        let expected = "a core with max_hosted_members of 1 gives CPB_STATUS_CAPACITY for a group copy of a group state \
                        with two lines, and changes nothing";
        let claim = required(TEST, &[], "api.md 8.5, A.3; include/cpb.h, cpb_core_take_group_copy", expected);
        let before = snapshot(&mut world, device)?;
        let mark = world.mark();
        let call = world.take_group_copy(device, &two_lines.bytes, GROUP_COPY_PART, &two_lines.recovery_key)?;
        let same =
            snapshot(&mut world, device)? == before && world.sent_since(Participant::Device(device), mark).is_empty();
        let fits = world.take_group_copy(device, &one_line.bytes, GROUP_COPY_PART, &one_line.recovery_key)?;
        let observed = format!(
            "device {device}: {:?}, nothing changed or sent {same}; the copy with one line {:?}",
            call.status, fits.status
        );
        let held = call.status == cpb_status::CPB_STATUS_CAPACITY && same && fits.is_ok();
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Reads the group copies that hosts save, each when it is saved.
struct CopyReader<'a> {
    captured: &'a Captured,
    reader: CapturedDevice,
    /// The steps after which a copy was read, and what the reader found in it.
    read: Vec<(&'static str, Found)>,
}

/// What the reader found in a group copy: the check it fails, the epoch and the number of its group state,
/// and the epoch of its latest Group.
type Found = (Option<String>, i128, i128, i128);

/// The number under `names` in a message as the reader reads it.
fn number_in(message: &Value, names: &[&str]) -> Result<i128, Failure> {
    let field = names.iter().try_fold(message, |value, name| value.get(name));
    Ok(field.and_then(Value::as_number).ok_or("a group copy without one of its fields")?)
}

impl CopyReader<'_> {
    /// Reads the copy that the application of `device` saved last, with the recovery key of `group`.
    fn read_after(
        &mut self,
        world: &mut World,
        group: &Group,
        device: usize,
        step: &'static str,
    ) -> Result<(), Failure> {
        let copy = saved_group_copy(world, device)?;
        let (next, _) = recovery_keys(world, group)?;
        let failed = self.captured.check_group_copy(world, &self.reader, (&copy, &next))?.failed;
        let value = self.captured.read(world, &self.reader, &copy)?.value;
        let found = (
            failed,
            number_in(&value, &["full_group_state", "group_state", "owner_key_confirmation", "group", "epoch"])?,
            number_in(&value, &["full_group_state", "group_state", "group_state_number"])?,
            number_in(&value, &["recovery_key_proof", "group", "epoch"])?,
        );
        self.read.push((step, found));
        Ok(())
    }
}

/// The host makes a group copy at each approval of a group state and at each owner key update, and so
/// does the device that becomes the host. Each holds the last approved group state and leads to the epoch
/// the group owner is in, and passes the checks of format 11.5 as another reader of the format makes them,
/// on a device outside the group with the public recovery key.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_group_copies_of_a_host_pass_every_check() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_copy_checks.rs::the_group_copies_of_a_host_pass_every_check";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let reader = captured.add_detached(&mut world, "reader", suite)?;
        let mut copies = CopyReader { captured: &captured, reader, read: Vec::new() };
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        copies.read_after(&mut world, &group, host, "the first group state")?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
        let added = admit_held_devices(&mut world, TEST, &mut group)?;
        let member = added.first().ok_or("the group has no member")?;
        copies.read_after(&mut world, &group, host, "a next group state")?;
        update_owner_key(&mut world, TEST, &group)?;
        copies.read_after(&mut world, &group, host, "an owner key update")?;
        approve(&mut world, TEST, &group, &[Change::GroupName(NEW_GROUP_NAME)])?;
        copies.read_after(&mut world, &group, host, "a group state of the next epoch")?;

        let copy = last_group_copy(&world, &group)?;
        give_group_copy(&mut world, TEST, &group, member.device, &copy)?;
        update_owner_key_on(&mut world, TEST, &group, member.device)?;
        copies.read_after(&mut world, &group, member.device, "an owner key update on the new host")?;
        approve_on_new_host(&mut world, TEST, &mut group, member, FormerHost::Stays)?;
        settle_network(&mut world, TEST)?;
        copies.read_after(&mut world, &group, member.device, "a group state on the new host")?;

        let first = i128::from(CPB_FIRST_GROUP_STATE_NUMBER);
        let second = first.saturating_add(1);
        // The epoch and the number of the group state, and the epoch of the latest Group (format 11.3, 11.4).
        let wanted = [(0, first, 0), (0, second, 0), (0, second, 1), (1, first, 1), (1, first, 2), (2, first, 2)];
        let held = copies.read.len() == wanted.len()
            && copies
                .read
                .iter()
                .zip(wanted)
                .all(|((_, found), (epoch, number, latest))| *found == (None, epoch, number, latest));
        let expected = "each group copy that a host makes passes the checks of format 11.5 with the public recovery \
                        key, holds the last approved group state and leads to the epoch the group owner is in";
        let observed = format!("{suite:?}: (check failed, epoch and number, latest epoch) {:?}", copies.read);
        let claim = required(TEST, &[], "format 11.3 to 11.5; api.md 8.5, A.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
