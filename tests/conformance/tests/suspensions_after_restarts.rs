// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host that has suspended a group member starts again from its records and changes the suspension of another one
//! (format 6.7; api.md 5.2, 7.1). Its next group state certificate keeps what the application did not change, and
//! `CPB_EVENT_SUSPENSION_CHANGED` tells only what changed (api.md A.2).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{Member, settle_network, step, step_ok};
use cpb_conformance::kept_group::KeptGroup;
use cpb_conformance::observe::{devices_named, required};
use cpb_conformance::waiting::{Application, Marks};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::World;
use cpb_simulator::results::Outcome;
use cpb_sys::cpb_event_kind;

/// The seed of every run in this file.
const SEED: u64 = 0x5355_5350_5253_5452;

/// The application takes every output after each step, and the core has the default room for them.
const TAKES_ALL: Application = Application { holds_few: false, leaves_events: false };

/// What the host is told of the second group member after it started again; the first one stays suspended.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// To suspend it.
    Suspend,
    /// To lift its suspension, which was in the certificate before the start too.
    Lift,
}

/// Gives the host the order about `member`, and lets the group settle.
fn suspend(world: &mut World, test: &str, host: usize, member: &Member, order: Order) -> Result<(), Failure> {
    let call = match order {
        Order::Suspend => world.suspend_member(host, &member.reference)?,
        Order::Lift => world.cancel_suspension(host, &member.reference)?,
    };
    step_ok(world, test, "api.md 7.1", call)?;
    settle_network(world, test)
}

/// The host has suspended the first group member, and in one of the runs the second one too, and starts again. Then
/// it suspends the second one or lifts its suspension: the first one stays suspended at every device, and the host and
/// both group members report the change of the second one and nothing of the first.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_started_again_changes_one_suspension_alone() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/suspensions_after_restarts.rs::\
                        a_host_that_started_again_changes_one_suspension_alone";
    let kept = KeptGroup::new(TEST, SEED)?;
    let (host, first, second) = (kept.group.host.device, &kept.first, &kept.second);
    let mut failed = Vec::new();
    for order in [Order::Suspend, Order::Lift] {
        let mut world = kept.begun_again(TEST, SEED, (host, TAKES_ALL))?;
        suspend(&mut world, TEST, host, first, Order::Suspend)?;
        let mut before = Marks::default();
        before.suspended.insert(first.reference.clone());
        let mut after = before.clone();
        match order {
            Order::Suspend => {
                after.suspended.insert(second.reference.clone());
            }
            Order::Lift => {
                suspend(&mut world, TEST, host, second, Order::Suspend)?;
                before.suspended.insert(second.reference.clone());
            }
        }
        restart(&mut world, TEST, host)?;
        let wrong = kept.wrong_marks(&mut world, &before)?;
        step(
            &world,
            TEST,
            "format 6.7, api.md 5.2",
            "a host that starts again keeps the suspensions of its last certificate, and so does its group",
            &format!("{order:?}: {}", wrong.join("; ")),
            wrong.is_empty(),
        )?;
        let mark = world.mark();
        suspend(&mut world, TEST, host, second, order)?;
        let mut wrong = kept.wrong_marks(&mut world, &after)?;
        let change = [(second.reference.clone(), matches!(order, Order::Suspend))];
        for (name, device) in [("host", host), ("first member", first.device), ("second member", second.device)] {
            let reported = devices_named(&world, device, mark, cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED);
            if reported != change {
                let names = kept.names();
                let told: Vec<_> = reported.iter().map(|(device, now)| (names.get(device).copied(), *now)).collect();
                wrong.push(format!("the {name} reports the changes {told:?}"));
            }
        }
        let observed = format!("{order:?} the second after a start: {}", wrong.join("; "));
        let claim = required(
            TEST,
            &[],
            "format 6.7; api.md 5.3, 7.1, A.2",
            "a host that started again and changes the suspension of one group member issues a certificate in which the \
             suspension of the other stays, and every device reports the change of that one member once and nothing of \
             the other",
        );
        if record(&world, claim, &observed, wrong.is_empty())? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
