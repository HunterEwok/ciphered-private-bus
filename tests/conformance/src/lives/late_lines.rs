// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A line that a device can learn from a line packet alone, as a move of a life. Two group members exchange packets, and
//! then one of them takes the next group state from a `HostLine` while the other holds the group state before. The other
//! discards the line that comes with the announcement to all, which is of a group state it does not hold yet, and
//! neither sends the other an addressed session announcement again. The line packet waits for nothing, not for the display
//! name of its sender either, which the network loses (format 7.2, 7.5, 9.13, 9.15).

use core::cell::Cell;

use cpb_simulator::interface::Destination;
use cpb_simulator::{Choices, Envelope, Participant, World};
use cpb_sys::cpb_message_kind;

use super::stories::bring;
use super::{Life, MOST_ADDED, NAMES, lives, one_of};
use crate::Failure;
use crate::full_load::check_common_keys_of;
use crate::group::{Member, state_of};
use crate::manage::Change;
use crate::observe::STATE_REQUEST_LENGTH;
use crate::states::message_kind;

/// The last step of the story, as `Life::met` counts it.
pub(super) const LEARNT_LATE: &str = "lines of devices without a display name that another one learnt after them";
/// The same for a device that holds its display name and lacks that of the group alone.
pub(super) const OF_A_MEMBER: &str =
    "lines of devices without the name of the group that another one learnt after them";

/// Whether `envelope` goes from `sender` to the device of `receiver` alone.
fn goes(envelope: &Envelope, sender: &Member, receiver: &Member) -> bool {
    envelope.from == Participant::Device(sender.device)
        && matches!(&envelope.destination, Destination::Device { key_reference, .. }
            if *key_reference == receiver.reference)
}

/// What the network loses between the host and the device that lacks its names.
struct Losses<'group> {
    host: &'group Member,
    late: &'group Member,
    /// The length of the last `HostLine`. Of the packets of the host a group state update packet alone is longer: it
    /// holds the names too.
    host_line: Cell<usize>,
}

impl Losses<'_> {
    /// Whether `envelope` brings the device its names, or asks the host for them. It is to see the messages in the order
    /// in which they were sent.
    fn take(&self, envelope: &Envelope) -> bool {
        let kind = message_kind(&envelope.bytes);
        let length = envelope.bytes.len();
        let is_a_packet = kind == Some(cpb_message_kind::CPB_MESSAGE_PACKET);
        if goes(envelope, self.host, self.late) {
            if kind == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE) {
                self.host_line.set(length);
            }
            return World::is_as_long_as_a_name(envelope) || (is_a_packet && length > self.host_line.get());
        }
        goes(envelope, self.late, self.host) && is_a_packet && length == STATE_REQUEST_LENGTH
    }
}

impl Life {
    /// A group member without a display name takes the next group state before another one does, and the two exchange
    /// transfers in the sessions they are in. The network loses nothing but the names.
    pub(super) fn line_learnt_late(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<(), Failure> {
        if self.group.captured_host.is_some() {
            return Ok(());
        }
        let faults = std::mem::take(&mut world.faults);
        self.reach_all(world);
        let outcome = self.learn_a_line_late(world, test, random);
        world.faults = faults;
        outcome
    }

    fn learn_a_line_late(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        self.rest(world)?;
        let host = self.group.host.clone();
        let is_a_member = random.chance(1, 4);
        let is_with_it = random.chance(1, 4);
        let new = if is_a_member { None } else { self.comes_without_its_names(world, test, random)? };
        let is_new = new.is_some();
        let Some(late) = new.or(one_of(random, &self.honest_members(world))) else { return Ok(()) };
        let others: Vec<Member> =
            self.honest_members(world).into_iter().filter(|other| other.device != late.device).collect();
        let Some(other) = one_of(random, &others) else { return Ok(()) };
        if !lives(world, host.device) || !state_of(world, host.device)?.ready {
            return Ok(());
        }
        let is_kept = |envelope: &Envelope| !is_with_it && goes(envelope, &host, &other);
        self.cut_off_from(world, Participant::Device(late.device));
        let name = one_of(random, &NAMES).unwrap_or_default();
        self.approve(world, test, &[Change::GroupName(name)])?;
        let mut kept = self.rest_without(world, is_kept)?;
        self.reach_all(world);
        // The two hear each other's sessions before the late one hears its host.
        self.new_session_of(world, test, random, late.device)?;
        let is_for_the_late = |envelope: &Envelope| goes(envelope, &host, &late);
        let held = self.rest_without(world, |envelope| is_kept(envelope) || is_for_the_late(envelope))?;
        let (answers, of_the_other): (Vec<Envelope>, Vec<Envelope>) = held.into_iter().partition(is_for_the_late);
        kept.extend(of_the_other);
        let losses = Losses { host: &host, late: &late, host_line: Cell::new(usize::MAX) };
        bring(world, answers.into_iter().filter(|envelope| !losses.take(envelope)))?;
        let held = self.rest_without(world, |envelope| is_kept(envelope) || losses.take(envelope))?;
        kept.extend(held.into_iter().filter(is_kept));
        // Whatever the host has for the other one arrives now, and nothing brings the late one its names.
        bring(world, kept)?;
        let _lost = self.rest_without(world, |envelope| losses.take(envelope))?;
        if check_common_keys_of(world, test, [late.device, other.device])? > 0 && !is_with_it {
            self.meet(if is_new { LEARNT_LATE } else { OF_A_MEMBER });
        }
        Ok(())
    }

    /// A new device is admitted, does not hear of it, and takes the group state that names it from a `HostLine`; its
    /// display name is lost. Gives that device; none if no further one comes or it was not admitted.
    fn comes_without_its_names(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
    ) -> Result<Option<Member>, Failure> {
        let host = self.group.host.clone();
        if self.added >= MOST_ADDED || !lives(world, host.device) {
            return Ok(None);
        }
        let before = self.arriving.len();
        self.bootstrapping(world, test, false)?;
        self.rest(world)?;
        let Some(arrived) = self.arriving.get(before).cloned() else { return Ok(None) };
        self.cut_off_from(world, Participant::Device(arrived.device));
        self.admission(world, test)?;
        self.rest(world)?;
        self.reach_all(world);
        let admitted = self.group.members.iter().find(|member| member.device == arrived.device).cloned();
        let Some(late) = admitted.filter(|late| lives(world, late.device)) else { return Ok(None) };
        self.new_session_of(world, test, random, late.device)?;
        let losses = Losses { host: &host, late: &late, host_line: Cell::new(usize::MAX) };
        let _lost = self.rest_without(world, |envelope| losses.take(envelope))?;
        Ok(Some(late))
    }
}
