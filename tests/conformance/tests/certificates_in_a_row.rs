// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Group state certificates that follow one another while the records of the earlier ones are not confirmed yet
//! (format 6.7, 9.6; `api.md` 5.2, 7.1). A group member is given two or three certificates that mark different
//! devices, in every order; the host is ordered to suspend a group member and to lift the suspension, and is given
//! copied key evidence. Between any two of these, and after the last, any number of the store requests is carried
//! out, or one or two fail and are asked for again once the time is told.
//!
//! Whatever the order, all comes to the same end: in force is the certificate with the highest host number, as a
//! whole; the application was told of every mark in force and of no other; and after a restart from the records
//! it is the same. This also holds for a core with the fewest outputs, which may discard what it has no room for
//! and takes it when it is given again, and for an application that takes no event until all is at rest.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::{BTreeMap, BTreeSet};

use cpb_conformance::captured::{Captured, CapturedDevice, bytes_of, captured_host_with_members};
use cpb_conformance::catalog::{restart, start_from_older_records};
use cpb_conformance::group::{
    Group, Member, begin_member_sessions, group_with_members, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{required, sent_by_device};
use cpb_conformance::runs::{RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite};
use cpb_conformance::waiting::{Application, Marks, Way, Ways, come_to_rest, interleave, orders};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{Call, Envelope, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4345_5254_5F52_4F57;
/// The group members of the captured host: the one that takes the certificates and the two that they mark.
const MEMBERS_OF_THE_CAPTURED_HOST: usize = 3;
/// The group members of the core host: the two that it may suspend and the one whose key is copied.
const MEMBERS_OF_THE_CORE_HOST: usize = 3;
/// The host number of the first certificate of a run, above every one the group member has taken before.
const FIRST_HOST_NUMBER: u32 = 100;
/// A test stops after this many ways that did not end as they should.
const MOST_FINDINGS: usize = 5;
/// How many store requests of a way may fail.
const TWO_FAILURES: usize = 2;
/// The same, where a way has more inputs or more records.
const ONE_FAILURE: usize = 1;
/// Two store requests may fail in a way of as many certificates.
const MOST_INPUTS_WITH_TWO_FAILURES: usize = 2;

/// The application takes every output after each input, and the core has the default room for them.
const TAKES_ALL: Application = Application { holds_few: false, leaves_events: false };
/// The application leaves the events in the core until all is at rest.
const LEAVES_EVENTS: Application = Application { holds_few: false, leaves_events: true };
/// The core holds the fewest outputs, and the application takes them after each input.
const HOLDS_FEW: Application = Application { holds_few: true, leaves_events: false };
/// The core holds the fewest outputs, and the application leaves the events until all is at rest.
const HOLDS_FEW_AND_LEAVES_EVENTS: Application = Application { holds_few: true, leaves_events: true };

/// A group member that a certificate marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    /// The one that takes the certificate.
    Itself,
    /// The first of the two others.
    First,
    /// The second of them.
    Second,
}

/// Whom a certificate suspends and whose keys it revokes.
#[derive(Clone, Copy, Debug)]
struct Marked {
    suspended: &'static [Who],
    revoked: &'static [Who],
}

const NOBODY: Marked = Marked { suspended: &[], revoked: &[] };
const FIRST_SUSPENDED: Marked = Marked { suspended: &[Who::First], revoked: &[] };
const SECOND_SUSPENDED: Marked = Marked { suspended: &[Who::Second], revoked: &[] };
const ITSELF_SUSPENDED: Marked = Marked { suspended: &[Who::Itself], revoked: &[] };
const FIRST_REVOKED: Marked = Marked { suspended: &[], revoked: &[Who::First] };
const SECOND_REVOKED: Marked = Marked { suspended: &[], revoked: &[Who::Second] };
const ITSELF_AND_FIRST_SUSPENDED: Marked = Marked { suspended: &[Who::Itself, Who::First], revoked: &[] };
const ITSELF_SUSPENDED_SECOND_REVOKED: Marked = Marked { suspended: &[Who::Itself], revoked: &[Who::Second] };
const FIRST_SUSPENDED_SECOND_REVOKED: Marked = Marked { suspended: &[Who::First], revoked: &[Who::Second] };
const SECOND_SUSPENDED_FIRST_REVOKED: Marked = Marked { suspended: &[Who::Second], revoked: &[Who::First] };

/// What a group member holds, and the certificates that follow it.
#[derive(Clone, Copy, Debug)]
struct Case {
    /// The certificate it took before in its session; none if it has just started again and holds none.
    before: Option<Marked>,
    /// The next ones, in the order of their host numbers. No one of them changes more than three marks of another,
    /// so that the core with the fewest outputs has room for its events.
    next: &'static [Marked],
}

const CASES: [Case; 8] = [
    Case { before: Some(NOBODY), next: &[FIRST_SUSPENDED, SECOND_REVOKED] },
    Case { before: Some(FIRST_SUSPENDED), next: &[NOBODY, FIRST_SUSPENDED] },
    Case { before: Some(FIRST_REVOKED), next: &[NOBODY, SECOND_SUSPENDED_FIRST_REVOKED] },
    Case { before: Some(NOBODY), next: &[ITSELF_AND_FIRST_SUSPENDED, FIRST_SUSPENDED_SECOND_REVOKED] },
    Case { before: Some(ITSELF_SUSPENDED_SECOND_REVOKED), next: &[FIRST_SUSPENDED, NOBODY] },
    Case { before: None, next: &[FIRST_SUSPENDED_SECOND_REVOKED, ITSELF_SUSPENDED] },
    Case { before: None, next: &[FIRST_REVOKED, NOBODY] },
    Case { before: Some(NOBODY), next: &[FIRST_SUSPENDED, FIRST_REVOKED, SECOND_SUSPENDED] },
];

/// A captured host and its three group members, the first of which takes the certificates.
struct Followed {
    world: World,
    captured: Captured,
    host: CapturedDevice,
    holder: Member,
    first: Member,
    second: Member,
    /// The host number of the next certificate.
    next_number: u32,
}

/// What a device shows of the group state certificate it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shown {
    /// Its host number.
    number: u32,
    ready: bool,
    /// The marks on itself and on the devices whose sessions it holds.
    marks: Marks,
    /// The devices asked about whose sessions it does not hold.
    unseen: BTreeSet<Vec<u8>>,
}

impl Shown {
    /// What `device` shows, with the marks on itself and on `others`. A key that it holds as copied counts as
    /// revoked: it deals with the device no more either way.
    fn by(world: &mut World, device: &Member, others: &[&Member]) -> Result<Self, Failure> {
        let state = state_of(world, device.device)?;
        let mut marks = Marks::default();
        let mut unseen = BTreeSet::new();
        if state.suspended {
            marks.suspended.insert(device.reference.clone());
        }
        let holder = world.devices.get_mut(device.device).ok_or("no such device")?;
        for other in others {
            let Some(peer) = holder.peer_named(&other.reference)? else {
                unseen.insert(other.reference.clone());
                continue;
            };
            if peer.suspended {
                marks.suspended.insert(other.reference.clone());
            }
            if peer.key_revoked || peer.key_copied {
                marks.revoked.insert(other.reference.clone());
            }
        }
        Ok(Self { number: state.host_number, ready: state.ready, marks, unseen })
    }

    /// Whether these are the marks `expected`, as far as the device can show them, of a certificate that makes it
    /// ready.
    fn is_of(&self, expected: &Marks) -> bool {
        self.ready && self.marks == expected.without(&self.unseen)
    }

    fn told(&self, names: &BTreeMap<Vec<u8>, &str>) -> String {
        format!("host number {}, ready {}, {}", self.number, self.ready, self.marks.told(names))
    }
}

/// What the events of `device` since `mark` made of the marks `before`, and how many of them were of `kind`.
fn told_by_events(
    world: &World,
    device: usize,
    mark: usize,
    before: &Marks,
    kind: cpb_event_kind,
) -> (Result<Marks, String>, usize) {
    let events = world.events_since(Participant::Device(device), mark);
    let of_the_kind = events.iter().filter(|event| event.kind == kind).count();
    (before.after(events), of_the_kind)
}

impl Followed {
    fn new(test: &str, application: Application) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let suite = run_suite(test)?;
        let (group, host) =
            captured_host_with_members(&mut world, test, &captured, suite, MEMBERS_OF_THE_CAPTURED_HOST)?;
        let [holder, first, second] = [0, 1, 2].map(|place| member_at(&group, place));
        let (holder, first, second) = (holder?, first?, second?);
        // From here on the group member gets only the certificates that the test gives it.
        captured.set(&mut world, &host, "send_certificates", Value::Bool(false))?;
        world.leave_out_the_ending();
        application.configure(&mut world, holder.device)?;
        restart(&mut world, test, holder.device)?;
        Ok(Self { world, captured, host, holder, first, second, next_number: FIRST_HOST_NUMBER })
    }

    fn member(&self, who: Who) -> &Member {
        match who {
            Who::Itself => &self.holder,
            Who::First => &self.first,
            Who::Second => &self.second,
        }
    }

    fn marks(&self, marked: Marked) -> Marks {
        let of = |devices: &[Who]| devices.iter().map(|who| self.member(*who).reference.clone()).collect();
        Marks { suspended: of(marked.suspended), revoked: of(marked.revoked) }
    }

    fn names(&self) -> BTreeMap<Vec<u8>, &'static str> {
        let of = |who, name| (self.member(who).reference.clone(), name);
        BTreeMap::from([of(Who::Itself, "itself"), of(Who::First, "first"), of(Who::Second, "second")])
    }

    /// The number of the next certificate.
    const fn take_number(&mut self) -> u32 {
        let number = self.next_number;
        self.next_number = number.saturating_add(1);
        number
    }

    /// The certificate packet of the host to the session of the group member.
    fn packet(&mut self, number: u32, marked: Marked) -> Result<Vec<u8>, Failure> {
        let lines = |devices: &[Who]| {
            let lines = devices.iter().map(|who| Value::Number(i128::from(self.member(*who).line))).collect();
            json::object([("lines", Value::Array(lines))])
        };
        let changes = json::object([
            ("host_number", Value::Number(i128::from(number))),
            ("suspended", lines(marked.suspended)),
            ("revoked", lines(marked.revoked)),
        ]);
        let request = [("peer", json::hex(&self.holder.reference)), ("changes", changes)];
        let (result, _) = self.captured.quietly(&mut self.world, &self.host, "certificate_to", request)?;
        Ok(bytes_of(&result, "packet")?)
    }

    /// The group member takes the next certificate, whose record is written at once.
    fn takes(&mut self, test: &str, marked: Marked) -> Result<(), Failure> {
        let number = self.take_number();
        let packet = self.packet(number, marked)?;
        let call = self.world.inject(Participant::Device(self.holder.device), &self.host.address, packet)?;
        step_ok(&self.world, test, "format 6.7, 9.6", call)?;
        settle_network(&mut self.world, test)
    }

    fn shown(&mut self) -> Result<Shown, Failure> {
        Shown::by(&mut self.world, &self.holder, &[&self.first, &self.second])
    }

    /// Brings the group member to `before`; it then holds the sessions of both others.
    fn begin(&mut self, test: &str, before: Option<Marked>) -> Result<(), Failure> {
        if let Some(marked) = before {
            // It takes the announcement of no device whose key is revoked: the sessions begin without a mark.
            self.takes(test, NOBODY)?;
            let call = self.world.start_session(self.holder.device)?;
            step_ok(&self.world, test, "api.md 3.1", call)?;
            settle_network(&mut self.world, test)?;
            self.takes(test, marked)?;
        } else {
            restart(&mut self.world, test, self.holder.device)?;
        }
        let shown = self.shown()?;
        let is_as_begun = match before {
            Some(marked) => shown.is_of(&self.marks(marked)),
            None => !shown.ready,
        };
        step(
            &self.world,
            test,
            "format 6.7, 7.5",
            "before the certificates the group member holds the sessions of the two others, and the certificate it \
             took, or none after a restart",
            &format!("{}; sessions not held {}", shown.told(&self.names()), shown.unseen.len()),
            is_as_begun && shown.unseen.is_empty(),
        )
    }

    /// The statuses with which the group member opens a transfer to each of the others, and whether each is as the
    /// marks `expected` say.
    fn transfers(&mut self, expected: &Marks) -> Result<(Vec<cpb_status>, bool), Failure> {
        let mut statuses = Vec::new();
        let mut are_as_marked = true;
        for other in [self.first.clone(), self.second.clone()] {
            let (status, transfer) = open_run_transfer(&mut self.world, &self.holder, &other, RUN_TRANSFER_LENGTH)?;
            if status == cpb_status::CPB_STATUS_OK {
                let _ = self.world.take_in_flight();
                self.world.cancel_transfer(self.holder.device, &other.reference, transfer)?;
            }
            let mut due = Vec::new();
            if expected.suspended.contains(&self.holder.reference) {
                due.push(cpb_status::CPB_STATUS_SUSPENDED);
            }
            if expected.revoked.contains(&other.reference) {
                due.push(cpb_status::CPB_STATUS_PEER_KEY_REVOKED);
            }
            are_as_marked &= if due.is_empty() { status == cpb_status::CPB_STATUS_OK } else { due.contains(&status) };
            statuses.push(status);
        }
        Ok((statuses, are_as_marked))
    }

    /// Gives the group member the certificates of `case` in `order`, as `ways` says; gives what did not hold.
    fn go(
        &mut self,
        test: &str,
        (case, order): (Case, &[usize]),
        application: Application,
        ways: &mut Ways,
        way: &mut Way,
    ) -> Result<Vec<String>, Failure> {
        self.begin(test, case.before)?;
        let mut packets = Vec::new();
        let mut last = (0, NOBODY);
        for marked in case.next {
            last = (self.take_number(), *marked);
            packets.push(self.packet(last.0, *marked)?);
        }
        let inputs: Vec<Vec<u8>> = order.iter().filter_map(|place| packets.get(*place).cloned()).collect();
        let holder = Participant::Device(self.holder.device);
        let most_failures = if order.len() > MOST_INPUTS_WITH_TWO_FAILURES { ONE_FAILURE } else { TWO_FAILURES };
        let before = case.before.map(|marked| self.marks(marked)).unwrap_or_default();
        let mark = self.world.mark();
        let address = self.host.address.clone();
        let give = |world: &mut World, place: usize| -> Result<Call, Failure> {
            let packet = inputs.get(place).cloned().ok_or("no such certificate")?;
            Ok(world.inject(holder, &address, packet)?)
        };
        let device = (self.holder.device, application);
        interleave(&mut self.world, ways, device, (inputs.len(), most_failures), way, give)?;
        come_to_rest(&mut self.world, test, self.holder.device)?;
        if application.holds_few {
            // What it had no room for changed nothing and is given again; one with a lower number stays refused.
            for (place, _) in &way.refused {
                give(&mut self.world, *place)?;
                come_to_rest(&mut self.world, test, self.holder.device)?;
            }
        }
        let expected = self.marks(last.1);
        let mut failed = self.wrong_in_the_session(mark, last.0, (&before, &expected), case.before.is_none())?;
        failed.extend(self.wrong_after_a_restart(test, last, &expected)?);
        Ok(failed)
    }

    /// What the group member does not show or did not report of the certificate `number` with the marks `expected`.
    fn wrong_in_the_session(
        &mut self,
        mark: usize,
        number: u32,
        (before, expected): (&Marks, &Marks),
        gets_ready: bool,
    ) -> Result<Vec<String>, Failure> {
        let names = self.names();
        let (told, ready) =
            told_by_events(&self.world, self.holder.device, mark, before, cpb_event_kind::CPB_EVENT_READY);
        let shown = self.shown()?;
        let (statuses, are_as_marked) = self.transfers(expected)?;
        let mut failed = Vec::new();
        if shown.number != number || !shown.is_of(expected) {
            failed.push(format!("in force {}", shown.told(&names)));
        }
        if told.as_ref() != Ok(expected) {
            failed.push(format!("the events told {}", told.map_or_else(|error| error, |marks| marks.told(&names))));
        }
        if ready != usize::from(gets_ready) {
            failed.push(format!("CPB_EVENT_READY {ready} times"));
        }
        if !are_as_marked {
            failed.push(format!("transfers to the first and the second opened with {statuses:?}"));
        }
        if failed.is_empty() {
            return Ok(failed);
        }
        failed.insert(0, format!("due is host number {number}, {}", expected.told(&names)));
        Ok(failed)
    }

    /// What does not hold after the group member started again from its records: it takes neither the certificate
    /// before the last one nor another one with the number of the last, and takes the last one itself.
    fn wrong_after_a_restart(
        &mut self,
        test: &str,
        (number, marked): (u32, Marked),
        expected: &Marks,
    ) -> Result<Vec<String>, Failure> {
        restart(&mut self.world, test, self.holder.device)?;
        let holder = Participant::Device(self.holder.device);
        let address = self.host.address.clone();
        let mut failed = Vec::new();
        let names = self.names();
        let other_marks = if expected.suspended.contains(&self.holder.reference) { NOBODY } else { ITSELF_SUSPENDED };
        for (what, refused) in [
            ("the certificate before", number.saturating_sub(1)),
            ("another certificate with the host number of the last one", number),
        ] {
            let packet = self.packet(refused, other_marks)?;
            let mark = self.world.mark();
            let status = self.world.inject(holder, &address, packet)?.status;
            let is_named = self
                .world
                .logs_since(holder, mark)
                .iter()
                .any(|log| log.check == cpb_check::CPB_CHECK_GROUP_STATE_NUMBER);
            if status != cpb_status::CPB_STATUS_DISCARDED || !is_named {
                failed.push(format!(
                    "after a restart, given {what}: {status:?}, CPB_CHECK_GROUP_STATE_NUMBER named {is_named}"
                ));
            }
        }
        let packet = self.packet(number, marked)?;
        let mark = self.world.mark();
        let status = self.world.inject(holder, &address, packet)?.status;
        settle_network(&mut self.world, test)?;
        let shown = self.shown()?;
        let (told, ready) =
            told_by_events(&self.world, self.holder.device, mark, &Marks::default(), cpb_event_kind::CPB_EVENT_READY);
        let is_told = told.as_ref().is_ok_and(|told| told.without(&shown.unseen) == expected.without(&shown.unseen));
        if status != cpb_status::CPB_STATUS_OK || shown.number != number || !shown.is_of(expected) || !is_told {
            failed.push(format!(
                "after a restart, given the last certificate, with {}: {status:?}, in force {}, the events told {}, \
                 CPB_EVENT_READY {ready} times",
                expected.told(&names),
                shown.told(&names),
                told.map_or_else(|error| error, |marks| marks.told(&names))
            ));
        }
        Ok(failed)
    }
}

/// The group member goes every way through every case; gives what did not hold.
fn member_goes_every_way(test: &str, application: Application) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let mut followed = Followed::new(test, application)?;
    let runs = CASES.iter().flat_map(|case| orders(case.next.len()).into_iter().map(move |order| (*case, order)));
    for (case, order) in runs {
        let mut ways = Ways::default();
        loop {
            let mut way = Way::default();
            let found = followed.go(test, (case, &order), application, &mut ways, &mut way);
            let wrong = found.unwrap_or_else(|failure| vec![format!("{failure:?}")]);
            if !wrong.is_empty() {
                let numbers: Vec<usize> = order.iter().map(|place| place.saturating_add(1)).collect();
                let finding =
                    format!("{case:?}, given in the order {numbers:?}: {}; then {}", way.told, wrong.join("; "));
                record(&followed.world, claim_of_a_member(test), &finding, false)?;
                failed.push(finding);
                if failed.len() >= MOST_FINDINGS {
                    return Ok(failed);
                }
                followed = Followed::new(test, application)?;
            }
            if !ways.go_on()? {
                break;
            }
        }
        if failed.is_empty() {
            let observed = format!("{case:?}, order {order:?}: {} ways", ways.gone());
            record(&followed.world, claim_of_a_member(test), &observed, true)?;
        }
    }
    Ok(failed)
}

const fn claim_of_a_member(test: &str) -> cpb_conformance::Claim<'_> {
    required(
        test,
        &["R-018"],
        "format 6.7, 9.6; api.md 5.2, 5.3, A.2",
        "a group member is given group state certificates one after another while the records of the earlier ones wait \
         or fail; once every record is written, the certificate with the highest host number is in force as a whole, \
         the events told the application every mark in force and no other, and the same certificate, and no lower one, \
         is taken after a restart",
    )
}

/// A group member is given certificates in a row, and its application takes all outputs after every input.
///
/// Requirement: R-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_ends_with_the_last_certificate_whatever_waits() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_member_ends_with_the_last_certificate_whatever_waits";
    fail_if_any(TEST, SEED, &member_goes_every_way(TEST, TAKES_ALL)?)
}

/// The same, but the application takes no event until all is at rest.
///
/// Requirement: R-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_whose_events_wait_ends_with_the_last_certificate() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_member_whose_events_wait_ends_with_the_last_certificate";
    fail_if_any(TEST, SEED, &member_goes_every_way(TEST, LEAVES_EVENTS)?)
}

/// The same with the fewest outputs a core can hold.
///
/// Requirement: R-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_with_few_outputs_ends_with_the_last_certificate() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_member_with_few_outputs_ends_with_the_last_certificate";
    fail_if_any(TEST, SEED, &member_goes_every_way(TEST, HOLDS_FEW)?)
}

/// The same with the fewest outputs, and the application takes no event until all is at rest.
///
/// Requirement: R-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_with_few_outputs_whose_events_wait_ends_with_the_last_certificate() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/certificates_in_a_row.rs::\
                        a_member_with_few_outputs_whose_events_wait_ends_with_the_last_certificate";
    fail_if_any(TEST, SEED, &member_goes_every_way(TEST, HOLDS_FEW_AND_LEAVES_EVENTS)?)
}

/// What the host is ordered or given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// To suspend one of the two group members.
    Suspend(Who),
    /// To lift its suspension.
    Release(Who),
    /// Copied key evidence about the third group member, whose key it then revokes.
    Evidence,
}

/// What the host is ordered to do one after another, how many of its store requests may fail, and whether the
/// first group member is suspended before.
#[derive(Clone, Copy, Debug)]
struct Sequence {
    suspended_before: bool,
    orders: &'static [Order],
    most_failures: usize,
}

const SEQUENCES: [Sequence; 7] = [
    Sequence {
        suspended_before: false,
        orders: &[Order::Suspend(Who::First), Order::Release(Who::First)],
        most_failures: TWO_FAILURES,
    },
    Sequence {
        suspended_before: false,
        orders: &[Order::Suspend(Who::First), Order::Suspend(Who::Second)],
        most_failures: TWO_FAILURES,
    },
    Sequence {
        suspended_before: true,
        orders: &[Order::Release(Who::First), Order::Evidence],
        most_failures: ONE_FAILURE,
    },
    Sequence {
        suspended_before: false,
        orders: &[Order::Evidence, Order::Suspend(Who::First)],
        most_failures: ONE_FAILURE,
    },
    Sequence {
        suspended_before: false,
        orders: &[Order::Suspend(Who::First), Order::Release(Who::First), Order::Evidence],
        most_failures: ONE_FAILURE,
    },
    Sequence {
        suspended_before: false,
        orders: &[Order::Suspend(Who::First), Order::Evidence, Order::Release(Who::First)],
        most_failures: ONE_FAILURE,
    },
    Sequence {
        suspended_before: true,
        orders: &[Order::Release(Who::First), Order::Suspend(Who::Second), Order::Suspend(Who::First)],
        most_failures: ONE_FAILURE,
    },
];

/// A group of core devices without power, from whose records every way begins.
struct Hosted {
    kept: World,
    group: Group,
    first: Member,
    second: Member,
    copied: Member,
    /// The evidence that the key of the third group member is copied, as another group member made it.
    evidence: Envelope,
}

/// The devices of `world` start one after another from their records.
fn start_all(world: &mut World, test: &str) -> Result<(), Failure> {
    for device in 0..world.devices.len() {
        let call = world.start_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1, 5.2", call)?;
        settle_network(world, test)?;
    }
    Ok(())
}

impl Hosted {
    fn new(test: &str) -> Result<Self, Failure> {
        let mut kept = World::new(SEED);
        let group = group_with_members(&mut kept, test, run_suite(test)?, MEMBERS_OF_THE_CORE_HOST)?;
        begin_member_sessions(&mut kept, test, &group)?;
        kept.leave_out_the_ending();
        for device in 0..kept.devices.len() {
            kept.lose_power(device)?;
        }
        let [first, second, copied] = [0, 1, 2].map(|place| member_at(&group, place));
        let (first, second, copied) = (first?, second?, copied?);
        // The evidence is made in a run of its own: no device of the others knows of it.
        let mut world = kept.begun_again(!SEED)?;
        world.leave_out_the_ending();
        start_all(&mut world, test)?;
        start_from_older_records(&mut world, test, copied.device)?;
        let evidence = sent_by_device(&world, first.device, cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE)
            .pop()
            .ok_or("the group member sent no copied key evidence")?;
        Ok(Self { kept, group, first, second, copied, evidence })
    }

    fn member(&self, who: Who) -> &Member {
        match who {
            Who::Itself => &self.group.host,
            Who::First => &self.first,
            Who::Second => &self.second,
        }
    }

    fn names(&self) -> BTreeMap<Vec<u8>, &'static str> {
        let of = |member: &Member, name| (member.reference.clone(), name);
        BTreeMap::from([of(&self.first, "first"), of(&self.second, "second"), of(&self.copied, "copied")])
    }

    /// The marks after `order`, with those before it.
    fn after(&self, mut marks: Marks, order: Order) -> Marks {
        match order {
            Order::Suspend(who) => marks.suspended.insert(self.member(who).reference.clone()),
            Order::Release(who) => marks.suspended.remove(&self.member(who).reference),
            Order::Evidence => marks.revoked.insert(self.copied.reference.clone()),
        };
        marks
    }

    fn give(&self, world: &mut World, order: Option<&Order>) -> Result<Call, Failure> {
        let host = self.group.host.device;
        Ok(match order.ok_or("no such order")? {
            Order::Suspend(who) => world.suspend_member(host, &self.member(*who).reference)?,
            Order::Release(who) => world.cancel_suspension(host, &self.member(*who).reference)?,
            Order::Evidence => {
                world.inject(Participant::Device(host), &self.evidence.from_address, self.evidence.bytes.clone())?
            }
        })
    }

    /// Runs the devices from their records and gives the host the orders of `sequence`, as `ways` says; gives the world and
    /// what did not hold.
    fn go(
        &self,
        test: &str,
        sequence: Sequence,
        application: Application,
        ways: &mut Ways,
        way: &mut Way,
    ) -> Result<(World, Vec<String>), Failure> {
        let host = self.group.host.device;
        let mut world = self.kept.begun_again(SEED)?;
        world.leave_out_the_ending();
        application.configure(&mut world, host)?;
        start_all(&mut world, test)?;
        let mut before = Marks::default();
        if sequence.suspended_before {
            let order = Order::Suspend(Who::First);
            let call = self.give(&mut world, Some(&order))?;
            step_ok(&world, test, "format 6.7; api.md 7.1", call)?;
            settle_network(&mut world, test)?;
            before = self.after(before, order);
        }
        let mark = world.mark();
        let inputs = (sequence.orders.len(), sequence.most_failures);
        interleave(&mut world, ways, (host, application), inputs, way, |world, place| {
            self.give(world, sequence.orders.get(place))
        })?;
        come_to_rest(&mut world, test, host)?;
        let mut failed = Vec::new();
        for (place, status) in way.refused.clone() {
            let had_no_room = [cpb_status::CPB_STATUS_CAPACITY, cpb_status::CPB_STATUS_DISCARDED].contains(&status);
            if !application.holds_few || !had_no_room {
                failed.push(format!("input {} gave {status:?}", place.saturating_add(1)));
            }
            let again = self.give(&mut world, sequence.orders.get(place))?;
            come_to_rest(&mut world, test, host)?;
            if again.status == cpb_status::CPB_STATUS_OK {
                way.taken.push(place);
            } else {
                failed.push(format!("input {} given again gave {:?}", place.saturating_add(1), again.status));
            }
        }
        let taken: Vec<Order> = way.taken.iter().filter_map(|place| sequence.orders.get(*place).copied()).collect();
        let shown = Shown::by(&mut world, &self.group.host, &[&self.first, &self.second])?;
        let expected = self.due(&taken, &before, way.input_after_a_failure.then_some(&shown.marks));
        failed.extend(self.wrong_in_the_session(&mut world, mark, (&before, &expected))?);
        failed.extend(self.wrong_after_restarts(&mut world, test, &expected)?);
        Ok((world, failed))
    }

    /// The marks due after the orders `taken`. A suspension, or its end, whose certificate could not be written is
    /// dropped by the next order (api.md 7.1): `shown` then says which of the marks that were ordered stand, if it
    /// names no other.
    fn due(&self, taken: &[Order], before: &Marks, shown: Option<&Marks>) -> Marks {
        let mut due = before.clone();
        let mut ordered = vec![before.clone()];
        for order in taken {
            due = self.after(due, *order);
            ordered.push(due.clone());
        }
        let Some(shown) = shown else { return due };
        let may_stand = [&self.first, &self.second].into_iter().all(|member| {
            let is_shown = shown.suspended.contains(&member.reference);
            ordered.iter().any(|marks| marks.suspended.contains(&member.reference) == is_shown)
        });
        if may_stand { Marks { suspended: shown.suspended.clone(), revoked: due.revoked } } else { due }
    }

    /// What the host and the two group members do not show or did not report of the marks `expected`.
    fn wrong_in_the_session(
        &self,
        world: &mut World,
        mark: usize,
        (before, expected): (&Marks, &Marks),
    ) -> Result<Vec<String>, Failure> {
        const EVIDENCE: cpb_event_kind = cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE;
        let names = self.names();
        let mut failed = self.wrong_marks(world, expected)?;
        for (name, member) in [("host", &self.group.host), ("first", &self.first), ("second", &self.second)] {
            let (told, evidence) = told_by_events(world, member.device, mark, before, EVIDENCE);
            // The text does not say whether the host reports the key revocation that it makes itself.
            let unsaid = if name == "host" { &expected.revoked } else { &BTreeSet::new() };
            let is_told = told.as_ref().is_ok_and(|told| told.without(unsaid) == expected.without(unsaid));
            if !is_told || evidence != expected.revoked.len() {
                failed.push(format!(
                    "the events told the {name} {}, CPB_EVENT_COPIED_KEY_EVIDENCE {evidence} times",
                    told.map_or_else(|error| error, |marks| marks.told(&names))
                ));
            }
        }
        if !failed.is_empty() {
            failed.insert(0, format!("due is {}", expected.told(&names)));
        }
        Ok(failed)
    }

    /// Who of the host and the two group members does not show the marks `expected`, all of one certificate.
    fn wrong_marks(&self, world: &mut World, expected: &Marks) -> Result<Vec<String>, Failure> {
        let names = self.names();
        let of_host = Shown::by(world, &self.group.host, &[&self.first, &self.second])?;
        let mut failed = Vec::new();
        let of_the_host = Marks { suspended: expected.suspended.clone(), revoked: BTreeSet::new() };
        if !of_host.is_of(&of_the_host) {
            failed.push(format!("the host shows {}", of_host.told(&names)));
        }
        for (member, other) in [(&self.first, &self.second), (&self.second, &self.first)] {
            let shown = Shown::by(world, member, &[other, &self.copied])?;
            if shown.number != of_host.number || !shown.is_of(expected) {
                failed.push(format!(
                    "the {} shows {}, the host number {}",
                    names.get(&member.reference).copied().unwrap_or_default(),
                    shown.told(&names),
                    of_host.number
                ));
            }
        }
        Ok(failed)
    }

    /// What does not hold after the host started again from its records, and then the two group members.
    fn wrong_after_restarts(&self, world: &mut World, test: &str, expected: &Marks) -> Result<Vec<String>, Failure> {
        restart(world, test, self.group.host.device)?;
        let mut failed: Vec<String> =
            self.wrong_marks(world, expected)?.iter().map(|wrong| format!("after its restart, {wrong}")).collect();
        for member in [&self.first, &self.second] {
            restart(world, test, member.device)?;
        }
        failed.extend(self.wrong_marks(world, expected)?.iter().map(|wrong| format!("after all restarts, {wrong}")));
        Ok(failed)
    }
}

/// The host goes every way through its orders; gives what did not hold.
fn host_goes_every_way(test: &str, application: Application) -> Result<Vec<String>, Failure> {
    let hosted = Hosted::new(test)?;
    let mut failed = Vec::new();
    for sequence in SEQUENCES {
        let mut ways = Ways::default();
        loop {
            let mut way = Way::default();
            let found = hosted.go(test, sequence, application, &mut ways, &mut way);
            let wrong = match &found {
                Ok((_, wrong)) => wrong.clone(),
                Err(failure) => vec![format!("{failure:?}")],
            };
            if !wrong.is_empty() {
                let finding = format!("{sequence:?}: {}; then {}", way.told, wrong.join("; "));
                let world = found.as_ref().map_or(&hosted.kept, |(world, _)| world);
                record(world, claim_of_a_host(test), &finding, false)?;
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
            let observed = format!("{sequence:?}: {} ways", ways.gone());
            record(&hosted.kept, claim_of_a_host(test), &observed, true)?;
        }
    }
    Ok(failed)
}

const fn claim_of_a_host(test: &str) -> cpb_conformance::Claim<'_> {
    required(
        test,
        &["T-023"],
        "format 6.7, 7.3, 9.6, 9.14; api.md 5.2, 7.1, A.2",
        "a host is ordered to suspend group members and to lift suspensions, and is given copied key evidence, while \
         the records of what came before wait or fail; once every record is written, the host and the group members \
         hold one certificate with every mark ordered and no other, each was told of every such mark once, and the \
         same holds after the host and then the group members start again; a suspension whose certificate could not be \
         written may be dropped by the next order, a key revocation may not",
    )
}

/// A host takes orders in a row, and its application takes all outputs after every one.
///
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_certifies_all_that_was_ordered_whatever_waits() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_host_certifies_all_that_was_ordered_whatever_waits";
    fail_if_any(TEST, SEED, &host_goes_every_way(TEST, TAKES_ALL)?)
}

/// The same, but the application takes no event until all is at rest.
///
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_whose_events_wait_certifies_all_that_was_ordered() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_host_whose_events_wait_certifies_all_that_was_ordered";
    fail_if_any(TEST, SEED, &host_goes_every_way(TEST, LEAVES_EVENTS)?)
}

/// The same with the fewest outputs a core can hold.
///
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_with_few_outputs_certifies_all_that_was_ordered() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_host_with_few_outputs_certifies_all_that_was_ordered";
    fail_if_any(TEST, SEED, &host_goes_every_way(TEST, HOLDS_FEW)?)
}

/// The same with the fewest outputs, and the application takes no event until all is at rest.
///
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_with_few_outputs_whose_events_wait_certifies_all() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/certificates_in_a_row.rs::a_host_with_few_outputs_whose_events_wait_certifies_all";
    fail_if_any(TEST, SEED, &host_goes_every_way(TEST, HOLDS_FEW_AND_LEAVES_EVENTS)?)
}
