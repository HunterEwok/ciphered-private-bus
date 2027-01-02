// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The moves of several steps in a row (`Move::STORIES`): situations of the text in which a device has to
//! refuse, or to take, a message because of what came before it. Between two steps the network brings its
//! messages, with the faults of the life, and at times only some of them; so a story may go another way than its
//! name says. The oracle alone (`crate::oracle`) says what a device did wrong.

use cpb_simulator::interface::Destination;
use cpb_simulator::{Choices, Envelope, Participant, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_role};

use super::{Acting, Life, lives, one_of, packets_taken};
use crate::Failure;
use crate::announcements::alone;
use crate::captured::{CapturedDevice, bytes_of};
use crate::group::{Member, step_ok};
use crate::json::{self, Value};
use crate::manage::{self, Change, FormerHost, move_host_to_captured_in_flight};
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
pub(super) const SENT_AFTER_A_LOSS: &str = "transfers after every packet between the two devices was lost";
pub(super) const UPDATED_AFTER_A_CLOSURE: &str = "owner key updates after a group closure was begun";
pub(super) const ADMITTED_AGAIN: &str = "removed devices admitted again under the same key";
pub(super) const COPIED_BEFORE_ADMITTED: &str = "keys of removed devices copied before they were admitted again";

impl Life {
    /// The network brings what it holds, or at times only some of it.
    pub(super) fn pass_time(&self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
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
        if !random.chance(2, 3) {
            // The evidence of the copy comes to a device that waits for the records of something else.
            self.keep_a_record_waiting(world, test, random, &member)?;
        }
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
        bring(world, behind)
    }

    /// A core device begins a session, and the packets between it and another one are lost, the line packets among
    /// them. The announcements brought each the line of the other, and that is enough for the transfer that it then
    /// opens (format 7.5, 9.5, 9.13).
    pub(super) fn lost_packets(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        self.reach_all(world);
        self.pass_time(world, random)?;
        let host = self.group.captured_host.is_none().then(|| self.group.host.clone());
        let devices: Vec<Member> = self.honest_members(world).into_iter().chain(host).collect();
        let Some(sender) = one_of(random, &devices) else { return Ok(()) };
        let others: Vec<Member> = devices.into_iter().filter(|other| *other != sender).collect();
        let Some(receiver) = one_of(random, &others) else { return Ok(()) };
        if !lives(world, sender.device) || !lives(world, receiver.device) {
            return Ok(());
        }
        world.start_session(if random.chance(1, 2) { sender.device } else { receiver.device })?;
        world.observe()?;
        let is_between = |envelope: &Envelope| {
            let goes = |from: &Member, to: &Member| {
                let is_to = |reference: &Vec<u8>| *reference == to.reference;
                envelope.from == Participant::Device(from.device)
                    && matches!(&envelope.destination, Destination::Device { key_reference, .. } if is_to(key_reference))
            };
            message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
                && (goes(&sender, &receiver) || goes(&receiver, &sender))
        };
        let lost = self.rest_without(world, is_between)?;
        if lives(world, sender.device) && super::state_of(world, sender.device)?.ready {
            send_a_transfer(world, sender.device, &receiver.reference)?;
            if !lost.is_empty() {
                self.meet(SENT_AFTER_A_LOSS);
            }
            world.observe()?;
            self.pass_time(world, random)?;
        }
        Ok(())
    }

    /// The group owner begins the closure of the group on the host, and before it is signed the host takes an owner
    /// key update: one made on it, or the one with which the group owner moves the host. The closure is of the epoch
    /// left behind (format 6.6, 11.4, 11.6).
    pub(super) fn closure_left_behind(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        if self.group.captured_host.is_some() || self.captured.is_none() {
            return Ok(());
        }
        self.pass_time(world, random)?;
        let host = self.group.host.device;
        let captured = self.captured()?;
        captured.sign_all_but(world, cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE);
        let (next, _) = manage::recovery_keys(world, &self.group)?;
        let call = world.sign_group_closure(host, &next)?;
        step_ok(world, test, "api.md 8.4, format 6.6", call)?;
        if random.chance(1, 2) {
            self.pass_time(world, random)?;
        }
        let epoch = manage::epoch_of_owner(world, &self.group)?;
        if random.chance(1, 2) {
            // The host gets the update from the network.
            self.new_host(world, test, random)?;
        } else {
            manage::update_owner_key_on(world, test, &self.group, host)?;
            self.forget_the_certificate();
        }
        if manage::epoch_of_owner(world, &self.group)? != epoch {
            self.meet(UPDATED_AFTER_A_CLOSURE);
        }
        world.observe()?;
        self.pass_time(world, random)?;
        self.has_left_the_closure(world, test, host)?;
        captured.sign_for(world);
        for (participant, request) in std::mem::take(&mut world.held_signatures) {
            if participant == Participant::Device(host) && lives(world, host) {
                world.cancel_signature(participant, request.request_id)?;
            }
        }
        Ok(())
    }

    /// The device on which an owner key update was made has moved to its epoch, whatever became of the closure.
    fn has_left_the_closure(&self, world: &mut World, test: &str, host: usize) -> Result<(), Failure> {
        let is_the_host = self.group.captured_host.is_none() && self.group.host.device == host;
        if !is_the_host || !lives(world, host) || world.stores_held.contains(&host) {
            return Ok(());
        }
        let epoch = manage::epoch_of_owner(world, &self.group)?;
        let state = super::state_of(world, host)?;
        super::step(
            world,
            test,
            "format 6.5, 6.6; api.md 8.4",
            "a host that took an owner key update while a closure of the epoch before waited for its signature is in \
             the epoch of the update",
            &format!("the group owner is in epoch {epoch}; {}", super::shown(&state)),
            state.epoch == epoch,
        )
    }

    /// The group owner removes a captured group member, which may show the host the group state it holds and be
    /// answered; it bootstraps again under the same key, and the group owner admits it. What the host owed the removed
    /// device may still wait in its core (format 7.4, 7.6, 9.7).
    pub(super) fn key_admitted_again(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        self.reach_all(world);
        if self.group.captured_host.is_some() {
            return Ok(());
        }
        let is_named =
            |holder: &CapturedDevice| self.group.captured.iter().any(|one| one.reference == holder.reference);
        let is_free =
            |holder: &&CapturedDevice| !is_named(holder) && !self.copied_before_admitted.contains(&holder.reference);
        let removed: Vec<CapturedDevice> = self.holders.iter().filter(is_free).cloned().collect();
        let member = one_of(random, &self.captured_members()).filter(|_| removed.is_empty() || random.chance(1, 2));
        let (device, is_still_named) = match member {
            Some(member) => (member, true),
            None => match one_of(random, &removed) {
                Some(device) => (device, false),
                None => return Ok(()),
            },
        };
        if is_still_named {
            if random.chance(1, 2) {
                self.cut_off_from(world, Participant::Captured(device.position));
            }
            self.approve(world, test, &[Change::Remove(&device.reference)])?;
            self.group.captured.retain(|other| other.reference != device.reference);
            self.pass_time(world, random)?;
            self.reach_all(world);
        }
        let host = self.group.host.device;
        world.devices.get_mut(host).ok_or("no such device")?.leaves_transmits = random.chance(1, 2);
        self.captured()?.command(world, &device, "start_session", [])?;
        self.pass_time(world, random)?;
        let name = b"admitted again";
        let Some(code) = self.code_of_the_host(world, test, name)? else {
            world.devices.get_mut(host).ok_or("no such device")?.leaves_transmits = false;
            return world.settle(Participant::Device(host)).map_err(Into::into);
        };
        let accepted = [("code", json::hex(&code)), ("proposed_name", json::hex(name))];
        self.captured()?.command(world, &device, "accept_code", accepted)?;
        world.devices.get_mut(host).ok_or("no such device")?.leaves_transmits = false;
        world.settle(Participant::Device(host))?;
        self.pass_time(world, random)?;
        world.devices.get_mut(host).ok_or("no such device")?.leaves_transmits = random.chance(1, 2);
        self.captured()?.command(world, &device, "start_session", [])?;
        self.pass_time(world, random)?;
        if random.chance(1, 4) {
            self.announces_two_sessions(world, test, &device)?;
        }
        self.admission(world, test)?;
        world.devices.get_mut(host).ok_or("no such device")?.leaves_transmits = false;
        world.settle(Participant::Device(host))?;
        if self.group.captured.iter().any(|one| one.reference == device.reference) {
            self.meet(ADMITTED_AGAIN);
        }
        self.pass_time(world, random)
    }

    /// The host is given two announcements of a captured device under one boot count, each with a session public key of
    /// its own: copied key evidence, after which it holds no admission request with that key (format 7.3, 8.5).
    fn announces_two_sessions(
        &mut self,
        world: &mut World,
        test: &str,
        device: &CapturedDevice,
    ) -> Result<(), Failure> {
        let position = self.group.host.device;
        let host = Participant::Device(position);
        let mark = world.mark();
        for has_another_key in [false, true] {
            let captured = self.captured()?;
            let fields = [("changes", json::object([])), ("fresh_session_key", Value::Bool(has_another_key))];
            let answer = captured.command(world, device, "announcement", fields)?;
            let announcement = alone(world, &captured, device, bytes_of(&answer, "bytes")?)?;
            world.observe()?;
            world.inject(host, &device.address, announcement)?;
        }
        let mut told = world.events_since(host, mark).into_iter().map(|event| event.kind);
        if told.any(|kind| kind == cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE) {
            self.meet(COPIED_BEFORE_ADMITTED);
            self.copied_before_admitted.insert(device.reference.clone());
            let (_, requests) = world.admission_requests(position)?;
            let of_the_copy = requests.iter().filter(|request| request.device_key == device.key).count();
            super::step(
                world,
                test,
                "format 7.3, 8.5",
                "a host that reports the key of a new device as copied holds no admission request with it",
                &format!("{of_the_copy} admission requests with the key"),
                of_the_copy == 0 || world.stores_held.contains(&position),
            )?;
        }
        Ok(())
    }

    /// The network brings all it holds but the messages that `stays_behind` picks, which it gives back.
    pub(super) fn rest_without(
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

/// The network brings messages that stayed behind, each to those of its recipients that have power.
pub(super) fn bring(world: &mut World, behind: impl IntoIterator<Item = Envelope>) -> Result<(), Failure> {
    for envelope in behind {
        for recipient in world.recipients(&envelope) {
            let is_there = match recipient {
                Participant::Device(device) => world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered),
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

/// Whether a device is a group member and ready.
fn is_a_ready_member(world: &mut World, device: usize) -> Result<bool, Failure> {
    if !lives(world, device) {
        return Ok(false);
    }
    let state = super::state_of(world, device)?;
    Ok(state.role == cpb_role::CPB_ROLE_MEMBER && state.ready)
}
