// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Two group members of one group, each a core or one of them a captured device, for tests of what goes on between two
//! sessions whichever side a core is on.

use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind};

use crate::Failure;
use crate::captured::{Captured, CapturedDevice, Content, holds_pipe_with, join, sealed, steps_named};
use crate::group::{Group, Member, begin_member_sessions, group_with_members, settle_network, state_of, step_ok};
use crate::json::{self, Value};
use crate::observe::own_announcement;
use crate::runs::{RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL, member_at};

/// How many devices a pair has.
pub const TWO_DEVICES: usize = 2;
/// Their places.
pub const FIRST: usize = 0;
/// The other place.
pub const SECOND: usize = 1;
/// The core group members beside a captured one.
const ONE_MEMBER: usize = 1;
const CAPTURED_NAME: &str = "captured member";

/// Which of the two is a captured device, the other being a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sides {
    /// Neither.
    BothCores,
    /// The one at `FIRST`.
    FirstCaptured,
    /// The one at `SECOND`.
    SecondCaptured,
}

/// One of the two devices.
#[derive(Clone, Debug)]
pub struct Party {
    /// Its place among the participants of the world.
    pub participant: Participant,
    /// Its key reference.
    pub reference: Vec<u8>,
    /// A captured device; none for a core.
    pub captured: Option<CapturedDevice>,
}

impl Party {
    /// A group member in the core.
    #[must_use]
    pub fn core(member: &Member) -> Self {
        Self { participant: Participant::Device(member.device), reference: member.reference.clone(), captured: None }
    }

    /// A captured group member.
    #[must_use]
    pub fn captured(device: CapturedDevice) -> Self {
        Self {
            participant: Participant::Captured(device.position),
            reference: device.reference.clone(),
            captured: Some(device),
        }
    }
}

/// Whether a message goes to that device alone.
#[must_use]
pub fn is_to(envelope: &Envelope, party: &Party) -> bool {
    matches!(&envelope.destination, Destination::Device { key_reference, .. } if *key_reference == party.reference)
}

/// The addressed session announcements of its own that `sender` sent `receiver` since `mark`, alone or beside a line.
#[must_use]
pub fn answers_between(world: &World, sender: &Party, receiver: &Party, mark: usize) -> Vec<Envelope> {
    const ADDRESSED: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
    let is_wanted = |envelope: &&Envelope| {
        is_to(envelope, receiver) && own_announcement(&envelope.bytes, &sender.reference) == Some(ADDRESSED)
    };
    world.sent_since(sender.participant, mark).into_iter().filter(is_wanted).cloned().collect()
}

/// The place of the other of the two.
#[must_use]
pub const fn other_than(place: usize) -> usize {
    if place == FIRST { SECOND } else { FIRST }
}

/// The two and their group.
#[derive(Debug)]
pub struct Pair {
    /// The world they are in.
    pub world: World,
    /// Their group, whose host is a core.
    pub group: Group,
    /// The process of the captured device; none between two cores.
    pub captured: Option<Captured>,
    /// The two.
    pub parties: [Party; TWO_DEVICES],
}

impl Pair {
    /// A host and the two, each in a session of its own since all three hold the same group state.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says, or the captured device failed.
    pub fn begin(seed: u64, test: &str, suite: cpb_cipher_suite, sides: Sides) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        if sides == Sides::BothCores {
            let group = group_with_members(&mut world, test, suite, TWO_DEVICES)?;
            begin_member_sessions(&mut world, test, &group)?;
            let parties = [Party::core(&member_at(&group, FIRST)?), Party::core(&member_at(&group, SECOND)?)];
            return Ok(Self { world, group, captured: None, parties });
        }
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
        let device = Party::captured(join(&mut world, test, &captured, &mut group, CAPTURED_NAME)?);
        begin_member_sessions(&mut world, test, &group)?;
        let core = Party::core(&member_at(&group, FIRST)?);
        let parties = if sides == Sides::FirstCaptured { [device, core] } else { [core, device] };
        Ok(Self { world, group, captured: Some(captured), parties })
    }

    /// The device at `place`, `FIRST` or `SECOND`.
    ///
    /// # Errors
    ///
    /// There is none.
    pub fn party(&self, place: usize) -> Result<Party, Failure> {
        self.parties.get(place).cloned().ok_or_else(|| Failure::from("no such device in the pair"))
    }

    /// The device at `place` begins a session; what it sends is still in the network.
    ///
    /// # Errors
    ///
    /// As `group_state`.
    pub fn begin_a_session(&mut self, test: &str, place: usize) -> Result<(), Failure> {
        let party = self.party(place)?;
        match (party.participant, &self.captured, &party.captured) {
            (Participant::Device(device), ..) => {
                let call = self.world.start_session(device)?;
                step_ok(&self.world, test, "api.md 3.1, 4.3", call)
            }
            (_, Some(captured), Some(device)) => {
                captured.command(&mut self.world, device, "start_session", [])?;
                Ok(())
            }
            _ => Err(Failure::from("a device of the pair is neither a core nor a captured device")),
        }
    }

    /// The epoch and the number of the group state the device at `place` holds.
    ///
    /// # Errors
    ///
    /// A device broke a rule of the interface, or the captured devices failed.
    pub fn group_state(&mut self, place: usize) -> Result<(u16, u32), Failure> {
        let own = self.party(place)?;
        match (own.participant, &self.captured, &own.captured) {
            (Participant::Device(device), ..) => {
                let state = state_of(&mut self.world, device)?;
                Ok((state.epoch, state.group_state_number))
            }
            (_, Some(captured), Some(device)) => {
                let state = captured.command(&mut self.world, device, "state", [])?;
                let number = |name: &str| state.get(name).and_then(Value::as_number).ok_or("no group state");
                let epoch = u16::try_from(number("epoch")?).map_err(|_| "no epoch")?;
                Ok((epoch, u32::try_from(number("group_state_number")?).map_err(|_| "no group state number")?))
            }
            _ => Err(Failure::from("a device of the pair is neither a core nor a captured device")),
        }
    }

    /// Whether the other device takes the setup packet of a transfer that the one at `place` opens. A captured one gives
    /// it the number `transfer_number`.
    ///
    /// # Errors
    ///
    /// As `group_state`, or the network never went quiet.
    pub fn opens_a_transfer(&mut self, test: &str, place: usize, transfer_number: i128) -> Result<bool, Failure> {
        let (sender, receiver) = (self.party(place)?, self.party(other_than(place))?);
        let mark = self.world.mark();
        match (sender.participant, &self.captured, &sender.captured) {
            (Participant::Device(device), ..) => {
                self.world.open_transfer(device, &receiver.reference, RUN_TRANSFER_LENGTH, RUN_TRANSFER_PROTOCOL)?;
            }
            (_, Some(captured), Some(device)) => {
                if !holds_pipe_with(&mut self.world, captured, device, &receiver.reference)? {
                    return Ok(false);
                }
                let changes = json::object([("transfer_number", Value::Number(transfer_number))]);
                let content = Content::honest("SetupPacketContent", changes);
                let packet = sealed(&mut self.world, captured, device, &receiver.reference, content)?;
                let _ = self.world.inject(receiver.participant, &device.address, packet)?;
            }
            _ => return Err(Failure::from("a device of the pair is neither a core nor a captured device")),
        }
        settle_network(&mut self.world, test)?;
        if let Some(device) = &receiver.captured {
            return Ok(steps_named(&self.world, device, mark, "content").iter().any(|content| {
                content.get("device") == Some(&json::hex(&sender.reference))
                    && content.get("type").and_then(Value::as_text) == Some("SetupPacketContent")
            }));
        }
        Ok(self.world.events_since(receiver.participant, mark).iter().any(|event| {
            event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
                && matches!(&event.detail, EventDetail::Transfer { peer, .. } if *peer == sender.reference)
        }))
    }
}
