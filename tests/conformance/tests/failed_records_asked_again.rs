// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A record of a group state certificate that could not be written is asked for again (`api.md` 5.2): the
//! certificate of a host, the first of a group state, one that suspends a group member and one that revokes a key,
//! and the host number and hash of the certificate that a group member takes. The application gives the occasion
//! with `cpb_core_handle_timeout` or with `cpb_core_start_session`, and it may fail to write the record again.
//! Until the record is confirmed the certificate before it stays in force; once it is, the new one is in force at
//! every device, and after a restart too.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::at_rest::check_records;
use cpb_conformance::catalog::restart;
use cpb_conformance::full_load::check_common_keys;
use cpb_conformance::group::{created_group, draft_first_state, settle_network, state_of, step, step_ok};
use cpb_conformance::kept_group::{KeptGroup, Shown};
use cpb_conformance::manage::approve_draft;
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::waiting::{Application, Marks, come_to_rest};
use cpb_conformance::{Claim, Failure, fail_if_any, record};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_record_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x4641_494C_4544_5F52;
/// The group name of the group state approved in a run.
const NEXT_GROUP_NAME: &[u8] = b"after the change";
/// The host number of a host without a group state certificate (format 6.7).
const NO_HOST_NUMBER: u32 = 0;
/// How often the record fails to be written: once, and again at the first occasion.
const FAILURES: [usize; 2] = [1, 2];

const ISSUED_CERTIFICATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE;
const TAKEN_CERTIFICATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER;

/// The application takes every output after each step, and the core has the default room for them.
const TAKES_ALL: Application = Application { holds_few: false, leaves_events: false };

/// The call at which the core asks for the record again.
#[derive(Clone, Copy, Debug)]
enum Occasion {
    /// `cpb_core_handle_timeout`, with no time gone by.
    TimeTold,
    /// `cpb_core_start_session`.
    SessionStarted,
}

const OCCASIONS: [Occasion; 2] = [Occasion::TimeTold, Occasion::SessionStarted];

/// Whose record of the certificate fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder {
    Host,
    FirstMember,
}

/// What the certificate is issued for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    /// The group owner approved the next group state.
    GroupState,
    /// The host suspends the second group member.
    Suspension,
    /// The host was given evidence that the key of the third group member is copied.
    CopiedKey,
}

const CASES: [(Holder, Reason); 6] = [
    (Holder::Host, Reason::GroupState),
    (Holder::Host, Reason::Suspension),
    (Holder::Host, Reason::CopiedKey),
    (Holder::FirstMember, Reason::GroupState),
    (Holder::FirstMember, Reason::Suspension),
    (Holder::FirstMember, Reason::CopiedKey),
];

/// Gives the core of `device` the occasion while storage works or not; whether it asked to write the record `kind`.
fn asks_again(
    world: &mut World,
    test: &str,
    (device, kind): (usize, cpb_record_kind),
    occasion: Occasion,
) -> Result<bool, Failure> {
    let mark = world.mark();
    let call = match occasion {
        Occasion::TimeTold => world.tell_time(device, world.now)?,
        Occasion::SessionStarted => world.start_session(device)?,
    };
    let asked = world.stores_asked_since(Participant::Device(device), mark);
    step_ok(world, test, "api.md 3.1, 4.2, 5.2", call)?;
    settle_network(world, test)?;
    Ok(asked.iter().any(|(name, is_written)| *is_written && name.kind == kind.0))
}

/// Gives the core `failures` occasions, the last one with storage that works again: the write that failed before
/// them fails as often in all. Whether the core asked for the record at each.
fn fails_and_is_written(
    world: &mut World,
    test: &str,
    failing: (usize, cpb_record_kind),
    occasion: Occasion,
    failures: usize,
) -> Result<bool, Failure> {
    let mut is_asked_each_time = true;
    for failed in 1..=failures {
        if failed == failures {
            world.fails_at_write.retain(|named| *named != failing);
        }
        is_asked_each_time &= asks_again(world, test, failing, occasion)?;
    }
    come_to_rest(world, test, failing.0)?;
    Ok(is_asked_each_time)
}

/// Makes the host issue a certificate for `reason`.
fn give_reason(world: &mut World, test: &str, kept: &KeptGroup, reason: Reason) -> Result<(), Failure> {
    let host = kept.group.host.device;
    let call = match reason {
        Reason::GroupState => {
            let call = world.draft_begin(host)?;
            step_ok(world, test, "api.md 8.3", call)?;
            let call = world.draft_set_group_name(host, NEXT_GROUP_NAME)?;
            step_ok(world, test, "api.md 8.3", call)?;
            approve_draft(world, &kept.group, host)?
        }
        Reason::Suspension => world.suspend_member(host, &kept.second.reference)?,
        Reason::CopiedKey => {
            let evidence = &kept.evidence;
            world.inject(Participant::Device(host), &evidence.from_address, evidence.bytes.clone())?
        }
    };
    step_ok(world, test, "api.md 8.3, 8.4, format 7.3", call)?;
    settle_network(world, test)
}

/// The marks of the certificate issued for `reason`.
fn marks_due(kept: &KeptGroup, reason: Reason) -> Marks {
    let mut marks = Marks::default();
    match reason {
        Reason::GroupState => {}
        Reason::Suspension => {
            marks.suspended.insert(kept.second.reference.clone());
        }
        Reason::CopiedKey => {
            marks.revoked.insert(kept.copied.reference.clone());
        }
    }
    marks
}

/// What does not hold at the end, `when` it is looked at.
fn wrong_at_the_end(
    world: &mut World,
    test: &str,
    kept: &KeptGroup,
    due: &Marks,
    when: &str,
) -> Result<Vec<String>, Failure> {
    let mut failed: Vec<String> =
        kept.wrong_marks(world, due)?.iter().map(|wrong| format!("{when}, {wrong}")).collect();
    if failed.is_empty() {
        for outcome in [check_common_keys(world, test), check_records(world, test, when)] {
            failed.extend(outcome.err().map(|failure| format!("{when}, {failure:?}")));
        }
    }
    Ok(failed)
}

/// One case in the group kept; gives the world and what did not hold.
fn certificate_waits(
    test: &str,
    kept: &KeptGroup,
    (holder, reason): (Holder, Reason),
    occasion: Occasion,
    failures: usize,
) -> Result<(World, Vec<String>), Failure> {
    let (member, kind) = match holder {
        Holder::Host => (&kept.group.host, ISSUED_CERTIFICATE),
        Holder::FirstMember => (&kept.first, TAKEN_CERTIFICATE),
    };
    let device = member.device;
    let mut world = kept.begun_again(test, SEED, (device, TAKES_ALL))?;
    let before = Shown::by(&mut world, member, &[&kept.second])?;
    let mark = world.mark();
    world.fails_at_write.push((device, kind));
    give_reason(&mut world, test, kept, reason)?;
    let asked = world.stores_asked_since(Participant::Device(device), mark);
    step(
        &world,
        test,
        "format 6.7, api.md 5.2",
        "the device asks to write the record of the new certificate, which fails",
        &format!("{holder:?}, {reason:?}: {} store requests", asked.len()),
        asked.iter().any(|(name, is_written)| *is_written && name.kind == kind.0),
    )?;
    let mut failed = Vec::new();
    let names = kept.names();
    let meanwhile = Shown::by(&mut world, member, &[&kept.second])?;
    // After another group state no earlier certificate is in force.
    if reason != Reason::GroupState && meanwhile != before {
        failed.push(format!("before the record is written it shows {}", meanwhile.told(&names)));
    }
    if reason == Reason::GroupState && holder == Holder::Host && meanwhile.ready {
        failed.push("the host is ready before the first certificate of its group state is written".to_owned());
    }
    if !fails_and_is_written(&mut world, test, (device, kind), occasion, failures)? {
        failed.push("it did not ask for the record again".to_owned());
    }
    let due = marks_due(kept, reason);
    failed.extend(wrong_at_the_end(&mut world, test, kept, &due, "at rest")?);
    restart(&mut world, test, device)?;
    failed.extend(wrong_at_the_end(&mut world, test, kept, &due, "after a restart of the device")?);
    Ok((world, failed))
}

const fn claim(test: &str) -> Claim<'_> {
    required(
        test,
        &[],
        "format 6.7, 9.6; api.md 5.2, 7.1",
        "the core asks again for the record of a certificate that could not be written, at each \
         cpb_core_handle_timeout and at each cpb_core_start_session; until it is confirmed the certificate before it \
         stays in force; after that every device holds the new one with its marks, the devices take the transfers of \
         each other, and the same holds after the device starts again",
    )
}

/// The record of a certificate fails at the host that issues it or at a group member that takes it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_certificate_that_was_not_written_is_asked_for_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/failed_records_asked_again.rs::a_certificate_that_was_not_written_is_asked_for_again";
    let kept = KeptGroup::new(TEST, SEED)?;
    let mut failed = Vec::new();
    for case in CASES {
        for (occasion, failures) in OCCASIONS.iter().flat_map(|occasion| FAILURES.map(|failures| (*occasion, failures)))
        {
            let shown = format!("{case:?}, {occasion:?}, {failures} failures");
            let found = certificate_waits(TEST, &kept, case, occasion, failures);
            let (world, wrong) = match &found {
                Ok((world, wrong)) => (world, wrong.clone()),
                Err(failure) => (&kept.world, vec![format!("{failure:?}")]),
            };
            let observed = if wrong.is_empty() { shown } else { format!("{shown}: {}", wrong.join("; ")) };
            record(world, claim(TEST), &observed, wrong.is_empty())?;
            if !wrong.is_empty() {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The record of the first certificate of a new group fails: the host is not ready until it is written.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_certificate_of_a_group_is_asked_for_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/failed_records_asked_again.rs::the_first_certificate_of_a_group_is_asked_for_again";
    let suite = run_suite(TEST)?;
    let mut failed = Vec::new();
    for (occasion, failures) in OCCASIONS.iter().flat_map(|occasion| FAILURES.map(|failures| (*occasion, failures))) {
        let mut world = World::new(SEED);
        let group = created_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        draft_first_state(&mut world, TEST, host)?;
        world.fails_at_write.push((host, ISSUED_CERTIFICATE));
        let call = approve_draft(&mut world, &group, host)?;
        step_ok(&world, TEST, "api.md 8.3, format 11.3", call)?;
        settle_network(&mut world, TEST)?;
        let before = state_of(&mut world, host)?;
        let is_asked = fails_and_is_written(&mut world, TEST, (host, ISSUED_CERTIFICATE), occasion, failures)?;
        let after = state_of(&mut world, host)?;
        restart(&mut world, TEST, host)?;
        let started = state_of(&mut world, host)?;
        let observed = format!(
            "{occasion:?}, {failures} failures: before host number {}, ready {}; asked again {is_asked}; then {:?}, \
             host number {}, ready {}; after a restart ready {}",
            before.host_number, before.ready, after.role, after.host_number, after.ready, started.ready
        );
        let held = before.host_number == NO_HOST_NUMBER
            && !before.ready
            && is_asked
            && after.role == cpb_role::CPB_ROLE_HOST
            && after.host_number > NO_HOST_NUMBER
            && after.ready
            && started.ready;
        record(&world, claim(TEST), &observed, held)?;
        if !held {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
