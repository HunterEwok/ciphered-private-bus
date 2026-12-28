// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The moves of several steps in a row (`Move::STORIES`): situations of the text in which a device has to
//! refuse, or to take, a message because of what came before it. Between two steps the network brings its
//! messages, with the faults of the life, and at times only some of them; so a story may go another way than its
//! name says. The oracle alone (`crate::oracle`) says what a device did wrong.

use cpb_simulator::{Choices, Envelope, Participant, World};
use cpb_sys::{cpb_message_kind, cpb_role};

use super::{Acting, Life, lives, one_of, packets_taken};
use crate::Failure;
use crate::captured::CapturedDevice;
use crate::json::Value;
use crate::manage::{self, FormerHost, move_host_to_captured_in_flight};
use crate::observe::announcement_of;
use crate::schedules::send_a_transfer;
use crate::states::message_kind;

/// One time in this many the network brings only some of its messages between two steps of a story.
const HURRIED_ONE_IN: u64 = 8;
/// The latest packets of a sender that a device is given again after a revocation: a setup packet and the data
/// packets of a transfer of `send_a_transfer`.
const PACKETS_GIVEN_AGAIN: usize = 3;

/// The last steps of the stories, as `Life::met` counts them.
pub(super) const ADDRESSED_HEARD: &str = "announcements of a copy to another device heard";
pub(super) const PLAIN_HEARD: &str = "announcements of a copy to all devices heard";
pub(super) const SAME_COUNT_HEARD: &str = "announcements of a copy heard in a session that the member began too";
pub(super) const PACKETS_AGAIN: &str = "packets given again after a revocation was taken back";
pub(super) const PASSED_ON_UNHEARD: &str =
    "group states passed on by the former host to a member that has not heard the new one";
pub(super) const OVERTOOK: &str = "transfers to the host that overtook the packets before them";

impl Life {
    /// The network brings what it holds, or at times only some of it.
    fn pass_time(&self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        if random.chance(1, HURRIED_ONE_IN) { self.deliver_some(world, random) } else { self.rest(world) }
    }

    /// A copy of a group member that is cut off begins a session, and the other devices answer it; then the
    /// attacker gives the group member an announcement of the copy: one to all devices or one the copy addressed
    /// to another device. The boot count of the copy is above that of the group member, or its own if the group
    /// member began a session too (format 7.2, 7.3).
    pub(super) fn heard_of_a_copy(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        if self.copied.is_none() {
            const IS_CUT_OFF: bool = true;
            self.copy(world, test, random, IS_CUT_OFF)?;
        }
        let Some((member, copy)) = self.copied.clone() else { return Ok(()) };
        self.pass_time(world, random)?;
        let begins_too = random.chance(1, 2) && lives(world, member.device);
        if begins_too {
            world.start_session(member.device)?;
            self.pass_time(world, random)?;
        }
        if !lives(world, member.device) {
            return Ok(());
        }
        let is_addressed = random.chance(1, 2);
        let is_wanted = |envelope: &&Envelope| {
            // Only the host takes an announcement with a group state (format 7.6).
            if message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE) {
                return false;
            }
            let kind = announcement_of(&envelope.bytes).and_then(message_kind);
            let is_of_the_copy = envelope.from == Participant::Device(copy);
            let is_to_one = kind == Some(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT);
            is_of_the_copy && kind.is_some() && is_to_one == is_addressed
        };
        let announced: Vec<Envelope> = world.seen.iter().filter(is_wanted).cloned().collect();
        let Some(given) = one_of(random, &announced) else { return Ok(()) };
        world.observe()?;
        world.inject(Participant::Device(member.device), &given.from_address, given.bytes)?;
        self.meet(if is_addressed { ADDRESSED_HEARD } else { PLAIN_HEARD });
        if begins_too {
            self.meet(SAME_COUNT_HEARD);
        }
        Ok(())
    }

    /// A captured host revokes the key of a group member whose transfer a device took, and its next certificate
    /// no longer does; the device is given the packets of that transfer again (goals, axiom 6; format 6.7, 9.5).
    pub(super) fn revocation_taken_back(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        let Some(host) = self.certifying_host(world)? else { return Ok(()) };
        let pairs = self.captured_pairs(world, |holder| *holder != host)?;
        match one_of(random, &pairs).filter(|_| random.chance(2, 3)) {
            Some((sender, receiver)) => self.captured_transfer_between(world, &sender, &receiver)?,
            None => self.transfer(world, random)?,
        }
        self.pass_time(world, random)?;
        let Some((device, packets)) = self.latest_packets_taken(world) else { return Ok(()) };
        let Some(sender) = packets.first().and_then(|packet| self.reference_of(packet.from)) else { return Ok(()) };
        self.revoked.insert(sender);
        self.certify(world)?;
        self.meet("revocations");
        self.pass_time(world, random)?;
        self.revoked.clear();
        self.certify(world)?;
        self.meet("revocations taken back");
        self.pass_time(world, random)?;
        for packet in packets {
            if lives(world, device) {
                world.observe()?;
                world.inject(Participant::Device(device), &packet.from_address, packet.bytes)?;
            }
        }
        self.meet(PACKETS_AGAIN);
        Ok(())
    }

    /// The device that took a packet of a transfer of a group member last, with the latest packets it took from
    /// that sender, the earliest first.
    fn latest_packets_taken(&self, world: &World) -> Option<(usize, Vec<Envelope>)> {
        let message = |id: u64| world.seen.iter().find(|envelope| envelope.id == id);
        let taken = packets_taken(world);
        let of_a_member =
            |(_, id): &&(usize, u64)| message(*id).is_some_and(|packet| self.reference_of(packet.from).is_some());
        let (device, last) = taken.iter().rev().find(of_a_member).copied()?;
        let sender = message(last)?.from;
        let mut packets: Vec<Envelope> = taken
            .iter()
            .rev()
            .filter(|(taker, _)| *taker == device)
            .filter_map(|(_, id)| message(*id))
            .filter(|packet| packet.from == sender)
            .take(PACKETS_GIVEN_AGAIN)
            .cloned()
            .collect();
        packets.reverse();
        Some((device, packets))
    }

    /// The key reference of a group member besides the host; none for any other participant.
    fn reference_of(&self, participant: Participant) -> Option<Vec<u8>> {
        let is_the_one = |member: &&Acting| match member {
            Acting::Core(member) => Participant::Device(member.device) == participant,
            Acting::Captured(holder) => Participant::Captured(holder.position) == participant,
        };
        self.members().iter().find(is_the_one).map(|member| member.reference().to_vec())
    }

    /// The group owner moves the host from a captured device to another, and the attacker keeps what the new host
    /// sends: the group members get the owner key update alone, keep the group state that names the former host
    /// and make a pipe with it in the new epoch. In it the former host passes on the group state and the
    /// certificate of the new host (format 9.6, 9.7, 11.6).
    pub(super) fn new_host_not_heard(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        const CERTIFICATES: &str = "send_certificates";
        let Some(former) = self.certifying_host(world)? else { return Ok(()) };
        // A captured device that missed the last epoch learns of it in its next session.
        self.reach_all(world);
        for holder in self.captured_members() {
            self.captured()?.command(world, &holder, "start_session", [])?;
        }
        self.pass_time(world, random)?;
        let Some(new_host) = one_of(random, &self.captured_in_the_epoch_of_the_owner(world)?) else {
            self.meet("stories without a second captured device in the epoch");
            return Ok(());
        };
        move_host_to_captured_in_flight(world, &mut self.group, &new_host, FormerHost::Stays)?;
        self.forget_the_certificate();
        self.cut_off_from(world, Participant::Captured(new_host.position));
        self.meet("moves from a captured host to a captured one");
        // Its own certificate is of the epoch before.
        self.captured()?.set(world, &former, CERTIFICATES, Value::Bool(false))?;
        self.cut(world);
        self.update_alone(world)?;
        self.pass_time(world, random)?;
        if self.captured_in_the_epoch_of_the_owner(world)?.contains(&former) {
            self.meet("former hosts in the epoch of a new one that was not heard");
        }
        for (_, member) in self.captured_pairs(world, |holder| *holder == former)? {
            let is_named = self.group.members.iter().any(|named| named.reference == member.reference);
            if is_named && !self.is_copied(&member) && self.lacks_the_state_of_its_epoch(world, member.device)? {
                self.pass_on_state(world, &new_host, &former, &member)?;
                self.meet(PASSED_ON_UNHEARD);
            }
        }
        self.pass_time(world, random)?;
        self.captured()?.set(world, &former, CERTIFICATES, Value::Bool(true))?;
        if random.chance(1, 2) {
            self.reach_all(world);
        }
        Ok(())
    }

    /// Whether a group member took the owner key update of the epoch of the group owner alone: it holds a group
    /// state of the epoch before and is not ready (format 6.5).
    fn lacks_the_state_of_its_epoch(&self, world: &mut World, device: usize) -> Result<bool, Failure> {
        if !lives(world, device) {
            return Ok(false);
        }
        let state = super::state_of(world, device)?;
        let is_of_the_epoch = state.epoch == manage::epoch_of_owner(world, &self.group)?;
        Ok(state.role == cpb_role::CPB_ROLE_MEMBER && is_of_the_epoch && !state.ready)
    }

    /// The captured group members in the epoch of the group owner: a device made the host is given the next owner
    /// key update alone, not those of a group copy.
    pub(super) fn captured_in_the_epoch_of_the_owner(&self, world: &mut World) -> Result<Vec<CapturedDevice>, Failure> {
        let epoch = i128::from(manage::epoch_of_owner(world, &self.group)?);
        let mut found = Vec::new();
        for holder in self.captured_members() {
            let state = self.captured()?.command(world, &holder, "state", [])?;
            if state.get("epoch").and_then(Value::as_number) == Some(epoch) {
                found.push(holder);
            }
        }
        Ok(found)
    }

    /// A group member begins a session; the packets it then sends, its line packet to the host among them, stay
    /// behind, and the packets of a transfer to the host arrive first. The host holds every line of its group
    /// state and takes them (format 7.5, 9.13, C.3).
    pub(super) fn overtaken_packets(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        if self.group.captured_host.is_some() {
            return Ok(());
        }
        self.reach_all(world);
        let Some(member) = one_of(random, &self.honest_members(world)) else { return Ok(()) };
        self.pass_time(world, random)?;
        if !lives(world, member.device) {
            return Ok(());
        }
        world.start_session(member.device)?;
        world.observe()?;
        let of_the_member = Participant::Device(member.device);
        let behind = self.rest_without(world, |envelope| {
            envelope.from == of_the_member
                && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
        })?;
        if is_a_ready_member(world, member.device)? {
            send_a_transfer(world, member.device, &self.group.host.reference.clone())?;
            world.observe()?;
            self.rest(world)?;
            if !behind.is_empty() {
                self.meet(OVERTOOK);
            }
        }
        for envelope in behind {
            for recipient in world.recipients(&envelope) {
                let is_there = match recipient {
                    Participant::Device(device) => {
                        world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered)
                    }
                    _ => true,
                };
                if is_there {
                    world.deliver_to(&envelope, recipient)?;
                    world.observe()?;
                }
            }
        }
        Ok(())
    }

    /// The network brings all it holds but the messages that `stays_behind` picks, which it gives back.
    fn rest_without(
        &self,
        world: &mut World,
        stays_behind: impl Fn(&Envelope) -> bool,
    ) -> Result<Vec<Envelope>, Failure> {
        let mut behind = Vec::new();
        for _ in 0..super::REST_STEPS {
            self.cut(world);
            let held: Vec<u64> =
                world.network.in_flight().filter(|envelope| stays_behind(envelope)).map(|held| held.id).collect();
            behind.extend(held.into_iter().filter_map(|id| world.network.take(id)));
            if world.network.is_empty() {
                return Ok(behind);
            }
            world.step()?;
        }
        Err(Failure::from("the network does not come to rest while messages stay behind"))
    }
}

/// Whether a device is a group member and ready.
fn is_a_ready_member(world: &mut World, device: usize) -> Result<bool, Failure> {
    if !lives(world, device) {
        return Ok(false);
    }
    let state = super::state_of(world, device)?;
    Ok(state.role == cpb_role::CPB_ROLE_MEMBER && state.ready)
}
