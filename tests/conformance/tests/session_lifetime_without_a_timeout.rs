// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application gives the core the time with every input that can depend on it (api.md 4.2), so the core may learn
//! that the lifetime of its session has ended from a message it is given or from a command, before its application
//! calls `cpb_core_handle_timeout`. No key of a session outlives it (format 7.1, 9.10): the core takes no packet and
//! sends none under the keys of the session that has ended, whichever input brings the time, and begins the next one.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{Member, group_with_members, reported, settle_network, step};
use cpb_conformance::observe::{milliseconds, required};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, send_run_packet,
};
use cpb_conformance::states::message_kind;
use cpb_conformance::without_room::deadline_of;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4645_5F45_4E44;
/// The member whose session ends, and the other end of its transfers.
const MEMBERS: usize = 2;
/// How long after the end of the session lifetime the input comes, in seconds.
const SECONDS_AFTER: [u32; 2] = [0, 3600];

/// The input that brings a time after the end of the session lifetime.
#[derive(Clone, Copy, Debug)]
enum Input {
    /// `cpb_core_receive` with the setup packet of a transfer.
    SetupPacket,
    /// `cpb_core_receive` with a data packet of an open transfer.
    DataPacket,
    /// `cpb_core_open_transfer`.
    OpenTransfer,
    /// `cpb_core_send_data` of an open transfer.
    SendData,
}

impl Input {
    const ALL: [Self; 4] = [Self::SetupPacket, Self::DataPacket, Self::OpenTransfer, Self::SendData];
}

/// A group member before the end of its session, with a transfer open each way, and a packet for it that is not
/// delivered yet.
struct Scene {
    world: World,
    member: Member,
    other: Member,
    /// The transfer that the member sends.
    outgoing: u32,
    /// The messages that bring it the packet.
    held_back: Vec<Envelope>,
}

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite, input: Input) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, test, suite, MEMBERS)?;
        let (member, other) = (member_at(&group, 0)?, member_at(&group, 1)?);
        let (opened, outgoing) = open_run_transfer(&mut world, &member, &other, RUN_TRANSFER_LENGTH)?;
        let (returned, incoming) = open_run_transfer(&mut world, &other, &member, RUN_TRANSFER_LENGTH)?;
        if matches!(input, Input::DataPacket) {
            settle_network(&mut world, test)?;
            let _ = send_run_packet(&mut world, &other, &member, incoming, FIRST_DATA_PACKET, false)?;
        }
        let held_back = world.take_in_flight();
        step(
            &world,
            test,
            "api.md 6.1",
            "two group members open a transfer to each other",
            &format!("{opened:?}, {returned:?}"),
            [opened, returned] == [cpb_status::CPB_STATUS_OK; 2],
        )?;
        Ok(Self { world, member, other, outgoing, held_back })
    }

    /// The clock passes the end of the session lifetime, and the first call that says so to the core is the input.
    fn given(&mut self, input: Input, seconds_after: u32) -> Result<(String, bool), Failure> {
        let device = self.member.device;
        let participant = Participant::Device(device);
        let deadline = deadline_of(&self.world, device).ok_or("the session has no deadline")?;
        self.world.now = self.world.now.max(deadline).saturating_add(milliseconds(seconds_after));
        let mark = self.world.mark();
        let status = match input {
            Input::SetupPacket | Input::DataPacket => {
                let mut last = cpb_status::CPB_STATUS_EMPTY;
                for envelope in &self.held_back {
                    last = self.world.deliver_to(envelope, participant)?.status;
                }
                last
            }
            Input::OpenTransfer => {
                open_run_transfer(&mut self.world, &self.member, &self.other, RUN_TRANSFER_LENGTH)?.0
            }
            Input::SendData => {
                send_run_packet(&mut self.world, &self.member, &self.other, self.outgoing, FIRST_DATA_PACKET, false)?
            }
        };
        let taken = [cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED]
            .into_iter()
            .filter(|kind| reported(&self.world, participant, mark, *kind))
            .count();
        let is_packet =
            |envelope: &&&Envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET);
        let sent = self.world.sent_since(participant, mark).iter().filter(is_packet).count();
        self.world.tell_time(device, self.world.now)?;
        let begins = reported(&self.world, participant, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        let observed = format!(
            "{input:?}, {seconds_after} s after the end: {status:?}; packets taken {taken}, packets sent {sent}, the \
             next session began {begins}"
        );
        Ok((observed, status != cpb_status::CPB_STATUS_OK && taken == 0 && sent == 0 && begins))
    }
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_input_after_the_end_of_a_session_uses_its_keys() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/session_lifetime_without_a_timeout.rs::\
                        no_input_after_the_end_of_a_session_uses_its_keys";
    let suite = run_suite(TEST)?;
    let claim = required(
        TEST,
        &[],
        "api.md 4.2, 6.1, 6.2; format 7.1",
        "a group member is given a packet, or is told to open a transfer or to send data, at a time after the end of \
         its session lifetime and before cpb_core_handle_timeout: it takes and sends no packet of that session, does \
         not return CPB_STATUS_OK, and begins the next session",
    );
    let mut failed = Vec::new();
    for (input, seconds_after) in Input::ALL.into_iter().flat_map(|input| SECONDS_AFTER.map(|after| (input, after))) {
        let mut scene = Scene::new(TEST, suite, input)?;
        let (observed, held) = scene.given(input, seconds_after)?;
        record(&scene.world, claim, &observed, held)?;
        failed.extend((!held).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
