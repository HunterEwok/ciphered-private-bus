// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Repeats one operation between a host and a group member, or between two devices with the
//! application protocols.
//!
//! ```text
//! cpb-speed OPERATION SUITE TIMES BYTES
//! ```
//!
//! `OPERATION` is `packet`, `session`, `state` or `echo`; `SUITE` a cipher suite, such as 0x0001,
//! which `echo` does not take into account; `BYTES` the length of the data in a `packet` or an
//! `echo`. The group is made first, whatever the number of times, so the difference between a run
//! with `TIMES` and one with none is the cost of the operation alone. Every run takes its random
//! bytes from the same seed. It prints `done` once every operation has succeeded.

use std::process::ExitCode;

use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER};
use cpb_application_protocols_tests::stand::Stand;
use cpb_conformance::Failure;
use cpb_conformance::group::{begin_member_sessions, group_with_members, next_group_state, settle_network};
use cpb_conformance::observe::supported_suites;
use cpb_simulator::World;

/// The name the steps of the simulator report a failure under.
const NAME: &str = "speed";
/// Every run has the same random bytes.
const SEED: u64 = 1;
/// The group members beside the host.
const MEMBERS: usize = 1;
/// A transfer longer than any run sends.
const TRANSFER_LENGTH: u32 = 1 << 30;
/// An application protocol the core does not know.
const APPLICATION_PROTOCOL: u16 = 7;
/// What the data consists of.
const DATA_BYTE: u8 = 7;
/// The base the number of a cipher suite is written in.
const HEXADECIMAL: u32 = 16;
const USAGE: &str = "usage: cpb-speed packet|session|state|echo SUITE TIMES BYTES";

/// What a run repeats.
struct Run {
    operation: String,
    suite: u32,
    times: u32,
    data: Vec<u8>,
}

impl Run {
    fn read(mut arguments: impl Iterator<Item = String>) -> Option<Self> {
        let operation = arguments.next()?;
        let suite = u32::from_str_radix(arguments.next()?.strip_prefix("0x")?, HEXADECIMAL).ok()?;
        let times = arguments.next()?.parse().ok()?;
        let data = vec![DATA_BYTE; arguments.next()?.parse().ok()?];
        arguments.next().is_none().then_some(Self { operation, suite, times, data })
    }

    /// Makes the group of a host and one group member and repeats the operation in it.
    fn in_a_group(&self) -> Result<(), Failure> {
        let suite = supported_suites()
            .into_iter()
            .find(|suite| suite.0 == self.suite)
            .ok_or_else(|| Failure::from(format!("the library has no cipher suite {:#06x}", self.suite)))?;
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, NAME, suite, MEMBERS)?;
        match self.operation.as_str() {
            "session" => (0..self.times).try_for_each(|_| begin_member_sessions(&mut world, NAME, &group)),
            "state" => (0..self.times).try_for_each(|_| next_group_state(&mut world, NAME, &group)),
            "packet" => {
                begin_member_sessions(&mut world, NAME, &group)?;
                let sender =
                    group.members.first().ok_or_else(|| Failure::from("the group has no member".to_owned()))?;
                let receiver = &group.host.reference;
                let (opened, transfer) =
                    world.open_transfer(sender.device, receiver, TRANSFER_LENGTH, APPLICATION_PROTOCOL)?;
                if !opened.is_ok() {
                    return Err(Failure::from(format!("the transfer was not opened: {opened:?}")));
                }
                settle_network(&mut world, NAME)?;
                (1..=self.times).try_for_each(|number| {
                    let sent = world.send_data(sender.device, receiver, transfer, number, false, &self.data)?;
                    if !sent.is_ok() {
                        return Err(Failure::from(format!("packet {number} was not sent: {sent:?}")));
                    }
                    settle_network(&mut world, NAME)
                })
            }
            other => Err(Failure::from(format!("no operation {other}; {USAGE}"))),
        }
    }

    /// Lets one device ask another for its data back.
    fn echo(&self) -> Result<(), Failure> {
        let mut stand = Stand::both(NAME, SEED)?;
        stand.settle()?;
        (0..self.times).try_for_each(|_| {
            let (status, _) = stand.echo(ASKER, ANSWERER, &self.data)?;
            stand.settle()?;
            if stand.events(ASKER)?.is_empty() {
                return Err(Failure::from(format!("no answer came: {status:?}")));
            }
            Ok(())
        })
    }
}

fn main() -> ExitCode {
    let Some(run) = Run::read(std::env::args().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let ended = if run.operation == "echo" { run.echo() } else { run.in_a_group() };
    if let Err(failure) = ended {
        eprintln!("{failure:?}");
        return ExitCode::FAILURE;
    }
    println!("done");
    ExitCode::SUCCESS
}
