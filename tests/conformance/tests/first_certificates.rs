// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The first group state certificate a host issues for a group state suspends nobody (format 6.7).
//! A suspension the application orders before that certificate is issued, that is signed and written
//! (api.md 5.2, 5.4), waits for the next one.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, device_with_held_key};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group, new_device,
    next_group_state_in_flight, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{
    asks_to_store, confirm_all_but_the_certificate, devices_named, names_kind, require_suites, required,
    supported_suites,
};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    cpb_cipher_suite, cpb_draft_kind, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4649_5253_5443_4552;

const CERTIFICATE_MESSAGE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_GROUP_STATE_CERTIFICATE;
const CERTIFICATE_RECORD: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE;
const SUSPENSION_CHANGED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED;

/// The `max_hosted_members` of a device named as host, when the application does not know it
/// (`cpb_tool_draft_set_host`).
const HOST_MEMORY_UNKNOWN: u32 = 0;
/// The host number of a host or group member without a group state certificate (format 6.7).
const NO_HOST_NUMBER: u32 = 0;

/// What the first group state certificate still waits for when the application gives its orders.
#[derive(Clone, Copy, Debug)]
enum Awaited {
    /// The signature, made outside the library.
    Signature,
    /// The confirmation that its record is written.
    Write,
}

/// What becomes of the first group state certificate that waits when the orders come.
#[derive(Clone, Copy, Debug)]
enum Outlook {
    /// It is signed and written.
    Issued,
    /// Its signature is cancelled, or its write fails; the next order asks for it again.
    Lost,
}

/// A host whose device key is held outside the library, and two group members.
struct Hosted {
    group: Group,
    host: Member,
    suspended: Member,
    spared: Member,
}

/// What the host and the two group members show of a group state certificate since a mark.
#[derive(Debug, PartialEq, Eq)]
struct Shown {
    /// The host number of the certificate the host holds.
    host_number: u32,
    /// Whether both group members are ready with the host's group state and its certificate.
    members_follow: bool,
    /// Whether the host marks each of the two suspended.
    marked: [bool; 2],
    /// Whether each of the two shows its own transfers suspended.
    held_back: [bool; 2],
    /// What the host and the two reported in `CPB_EVENT_SUSPENSION_CHANGED`, in that order: the
    /// device and whether it is suspended.
    reported: [Vec<(Vec<u8>, bool)>; 3],
}

impl Hosted {
    fn shown(&self, world: &mut World, mark: usize) -> Result<Shown, Failure> {
        let host = state_of(world, self.host.device)?;
        let mut members_follow = true;
        let mut marked = [false; 2];
        let mut held_back = [false; 2];
        for ((member, marked), held_back) in
            [&self.suspended, &self.spared].into_iter().zip(&mut marked).zip(&mut held_back)
        {
            let state = state_of(world, member.device)?;
            members_follow &= state.ready
                && state.role == cpb_role::CPB_ROLE_MEMBER
                && (state.epoch, state.group_state_number, state.host_number)
                    == (host.epoch, host.group_state_number, host.host_number);
            *held_back = state.suspended;
            let holder = world.devices.get_mut(self.host.device).ok_or("no host")?;
            *marked = holder.peer_named(&member.reference)?.is_some_and(|peer| peer.suspended);
        }
        let reported = [&self.host, &self.suspended, &self.spared]
            .map(|member| devices_named(world, member.device, mark, SUSPENSION_CHANGED));
        Ok(Shown { host_number: host.host_number, members_follow, marked, held_back, reported })
    }

    /// Whether the host asks for the signature of a group state certificate, or to write one.
    fn asks(&self, world: &World, awaited: Awaited) -> bool {
        let host = Participant::Device(self.host.device);
        match awaited {
            Awaited::Signature => world.held_signatures.iter().any(|(participant, _)| *participant == host),
            Awaited::Write => asks_to_store(world, self.host.device, CERTIFICATE_RECORD),
        }
    }

    /// Runs the world on until nothing is left but the certificate that waits.
    fn run_on(&self, world: &mut World, test: &str, awaited: Awaited) -> Result<(), Failure> {
        match awaited {
            Awaited::Signature => settle_network(world, test),
            Awaited::Write => confirm_all_but_the_certificate(world, self.host.device).map(|_| ()),
        }
    }

    /// Lets the certificate that waits be issued, and only that one: the next one waits again.
    fn issue_one(&self, world: &mut World, test: &str, captured: &Captured, awaited: Awaited) -> Result<(), Failure> {
        match awaited {
            Awaited::Signature => {
                captured.sign_oldest_held(world)?;
            }
            Awaited::Write => {
                world.answer_picked_stores(self.host.device, |pending| names_kind(pending, CERTIFICATE_RECORD))?;
            }
        }
        self.run_on(world, test, awaited)
    }

    /// The signature of the certificate that waits is cancelled, or its write fails.
    fn lose_one(&self, world: &mut World, test: &str, awaited: Awaited) -> Result<(), Failure> {
        match awaited {
            Awaited::Signature => {
                for (participant, request) in std::mem::take(&mut world.held_signatures) {
                    world.cancel_signature(participant, request.request_id)?;
                }
            }
            Awaited::Write => {
                world.store_policy.failure_one_in = 1;
                world.answer_picked_stores(self.host.device, |pending| names_kind(pending, CERTIFICATE_RECORD))?;
                world.store_policy.failure_one_in = 0;
            }
        }
        self.run_on(world, test, awaited)
    }
}

/// The group of this file: a device whose key is held outside the library is named as host, and
/// every group member follows it.
fn hosted_by_an_outside_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<Hosted, Failure> {
    let mut group = hosted_group(world, test, suite)?;
    let (named, _) = device_with_held_key(world, test, captured, "named host", suite)?;
    bootstrap_with_host_code(world, test, &group, named, b"named host")?;
    let mut others = Vec::new();
    for name in ["suspended member", "spared member"] {
        let device = new_device(world, test, name, suite)?;
        bootstrap_with_host_code(world, test, &group, device, name.as_bytes())?;
        others.push(device);
    }
    admit_held_devices(world, test, &mut group)?;
    begin_member_sessions(world, test, &group)?;
    let member_of = |device: Option<&usize>| {
        let found = group.members.iter().find(|member| Some(&member.device) == device);
        found.cloned().ok_or("a device was not admitted")
    };
    let host = member_of(Some(&named))?;
    let (suspended, spared) = (member_of(others.first())?, member_of(others.last())?);
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.draft_set_host(group.tool, host.line, HOST_MEMORY_UNKNOWN)?;
    step_ok(world, test, "api.md 8", call)?;
    let call = world.approve_draft(group.tool)?;
    step_ok(world, test, "api.md 8, format 6.1", call)?;
    settle_network(world, test)?;
    let hosted = Hosted { group, host, suspended, spared };
    let now = world.mark();
    let shown = hosted.shown(world, now)?;
    step(
        world,
        test,
        "format 6.7, 7.4",
        "the group members follow the device named as host",
        &format!("{shown:?}"),
        shown.members_follow && shown.host_number > NO_HOST_NUMBER,
    )?;
    Ok(hosted)
}

/// Gives the host the orders while the first certificate of a group state waits: with
/// `Outlook::Issued` to suspend both group members, to lift the suspension of one again and to
/// certify the group state; with `Outlook::Lost` to suspend the one, after which the certificate is
/// lost, and then to suspend the other. Gives the statuses.
fn order_suspensions(
    hosted: &Hosted,
    world: &mut World,
    test: &str,
    awaited: Awaited,
    outlook: Outlook,
) -> Result<Vec<cpb_status>, Failure> {
    let host = hosted.host.device;
    let mut statuses = vec![world.suspend_member(host, &hosted.spared.reference)?.status];
    match outlook {
        Outlook::Issued => {
            statuses.push(world.suspend_member(host, &hosted.suspended.reference)?.status);
            statuses.push(world.cancel_suspension(host, &hosted.spared.reference)?.status);
            statuses.push(world.certify_group_state(host)?.status);
        }
        Outlook::Lost => {
            hosted.run_on(world, test, awaited)?;
            hosted.lose_one(world, test, awaited)?;
            statuses.push(world.suspend_member(host, &hosted.suspended.reference)?.status);
        }
    }
    hosted.run_on(world, test, awaited)?;
    Ok(statuses)
}

/// One run: the host takes a next group state whose first certificate waits, takes the orders, and
/// issues the certificates one by one. Gives what did not hold.
fn first_certificate_suspends_nobody(
    world: &mut World,
    test: &str,
    captured: &Captured,
    hosted: &Hosted,
    (awaited, outlook): (Awaited, Outlook),
) -> Result<Vec<String>, Failure> {
    const SECTION: &str = "format 6.7, 9.6; api.md 5.2, 5.4, 7.1, A.2";
    let mut failed = Vec::new();
    if matches!(awaited, Awaited::Signature) {
        captured.sign_all_but(world, CERTIFICATE_MESSAGE);
    }
    next_group_state_in_flight(world, test, &hosted.group)?;
    world.store_policy.hold = matches!(awaited, Awaited::Write);
    hosted.run_on(world, test, awaited)?;
    step(
        world,
        test,
        "format 6.7; api.md 5.2, 5.4",
        "a host that takes the next group state asks for the signature of its first group state certificate and to \
         write it",
        &format!("waits for the {awaited:?}: {}", hosted.asks(world, awaited)),
        hosted.asks(world, awaited),
    )?;
    let mark = world.mark();
    let statuses = order_suspensions(hosted, world, test, awaited, outlook)?;
    let accepted = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK);
    hosted.issue_one(world, test, captured, awaited)?;
    let first = hosted.shown(world, mark)?;
    let next_waits = hosted.asks(world, awaited);
    let nobody = Shown {
        host_number: first.host_number,
        members_follow: true,
        marked: [false; 2],
        held_back: [false; 2],
        reported: [Vec::new(), Vec::new(), Vec::new()],
    };
    let claim = required(
        test,
        &[],
        SECTION,
        "suspensions ordered before the first group state certificate of a group state is signed and written return \
         CPB_STATUS_OK, and the certificate then issued is the first one, which suspends nobody: both group members \
         are ready with it, neither is marked suspended and nobody reports CPB_EVENT_SUSPENSION_CHANGED; the host \
         asks for the next certificate",
    );
    let observed = format!("{awaited:?}, {outlook:?}: {statuses:?}; {first:?}; the next one waits {next_waits}");
    let held = accepted && next_waits && first.host_number > NO_HOST_NUMBER && first == nobody;
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(format!("first certificate: {observed}"));
    }
    captured.sign_held(world)?;
    world.store_policy.hold = false;
    for device in 0..world.devices.len() {
        world.answer_held_stores(device)?;
    }
    settle_network(world, test)?;
    let next = hosted.shown(world, mark)?;
    let change = vec![(hosted.suspended.reference.clone(), true)];
    let one_suspended = Shown {
        host_number: next.host_number,
        members_follow: true,
        marked: [true, false],
        held_back: [true, false],
        reported: [change.clone(), change.clone(), change],
    };
    let claim = required(
        test,
        &[],
        SECTION,
        "the next group state certificate, under a higher host number, carries the suspension that stands: the host \
         and both group members report CPB_EVENT_SUSPENSION_CHANGED naming the one suspended, once; a suspension lifted \
         again, or ordered before a certificate whose signature was cancelled or whose write failed, has no effect",
    );
    let observed = format!("{awaited:?}, {outlook:?}: {next:?}, after host number {}", first.host_number);
    let held = next.host_number > first.host_number && next == one_suspended;
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(format!("next certificate: {observed}"));
    }
    Ok(failed)
}

/// Suspensions ordered while the first group state certificate of a group state waits for its
/// signature, or for its write, do not enter it: it suspends nobody, and the next one, under a
/// higher host number, carries them. When that first certificate is lost, since its signature is
/// cancelled or its write fails, the suspensions that waited for it are dropped, and the next order
/// begins with a first certificate that suspends nobody again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn suspensions_wait_for_the_first_certificate() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/first_certificates.rs::suspensions_wait_for_the_first_certificate";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for case in [
            (Awaited::Signature, Outlook::Issued),
            (Awaited::Write, Outlook::Issued),
            (Awaited::Signature, Outlook::Lost),
            (Awaited::Write, Outlook::Lost),
        ] {
            let mut world = World::new(SEED);
            let captured = Captured::attach(&mut world)?;
            let hosted = hosted_by_an_outside_key(&mut world, TEST, &captured, suite)?;
            let findings = first_certificate_suspends_nobody(&mut world, TEST, &captured, &hosted, case)?;
            failed.extend(findings.into_iter().map(|finding| format!("{suite:?} {finding}")));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
