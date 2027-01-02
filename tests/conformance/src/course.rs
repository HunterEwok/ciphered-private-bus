// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The acts of a group whose devices are cores, each brought to its end whatever goes wrong with one store
//! request on the way: the group owner, or the application, does again what did not come about, as the text lets
//! them, and then the group has to be where the act leads. What single calls return on the way is not judged:
//! a call may wait for a record that was not written.
//!
//! `Course` holds the group; `Course::perform` takes one act to its end.

use cpb_simulator::{AdmissionRequest, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

use crate::Failure;
use crate::builds::can_host;
use crate::group::{
    CODE_VALID_SECONDS, GROUP_SESSION_LIFETIME_SECONDS, Group, HOST_NAME, Member, group_with_members, has_the_notes,
    new_device, one_for_each_device, settle_network, state_of, step, step_ok,
};
use crate::manage::{GROUP_COPY_PART, approve_draft, last_group_copy, owner_goes_back_to, recovery_keys};
use crate::runs::{FIRST_DATA_PACKET, transfers_taken};
use crate::schedules::{epoch_of_copy, send_a_transfer};

/// How often an act is begun: once, again in new sessions of every device, and again after every device started
/// from its records.
const ATTEMPTS: usize = 3;
/// The packets of a transfer of `send_a_transfer` that carry data.
const DATA_PACKETS: usize = 2;
/// The receivers of a permission that starts at the first line.
const FIRST_LINE: u16 = 0;

/// What the group owner, the host or a device does, up to where it leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Act {
    /// The group owner creates the group on a new device and approves its first group state (format 11.2).
    Founding,
    /// A new device is bootstrapped with a code of the host, and the group owner admits it (format 8, 11.3).
    Admission,
    /// The group owner approves a group state with another name of the group (format 11.3).
    NextGroupState,
    /// The host suspends a group member (format 6.7).
    Suspension,
    /// The host suspends it no longer.
    EndOfSuspension,
    /// Every device begins a new session (format 7.1).
    NewSessions,
    /// A group member sends another device a transfer (format 9.5).
    Transfer,
    /// The group owner removes a group member, which learns of it in its next session (format 7.6).
    Removal,
    /// The group owner updates the owner key and approves the first group state of the epoch (format 11.4).
    OwnerKeyUpdate,
    /// The group owner makes a group member the host with the group copy saved last (format 11.6).
    NewHost,
    /// The group owner closes the group (format 6.6, 11.3).
    Closure,
    /// The group owner approves a group state on the host, whose application cannot save the group copy: the host
    /// does not take the group state and keeps what was approved (format 11.3; api.md 8.3).
    GroupStateNotSaved,
    /// The same with an owner key update (format 11.4).
    OwnerKeyUpdateNotSaved,
}

/// An act of a new group and the acts it went through before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scene {
    /// The acts before, each of which has to come about.
    pub before: &'static [Act],
    /// The act the scene is about.
    pub act: Act,
}

impl Scene {
    /// Those in whose act a core asks to store something: each such act in a group just made, those that leave
    /// records of an epoch or of a host behind also in a group that has some, and a new host also after the
    /// former one was lost to the group owner in the middle of an approval.
    pub const STORING: [Self; 20] = [
        Self::of(&[], Act::Founding),
        Self::of(&[], Act::Admission),
        Self::of(&[], Act::NextGroupState),
        Self::of(&[], Act::Suspension),
        Self::of(&[Act::Suspension], Act::EndOfSuspension),
        Self::of(&[], Act::NewSessions),
        Self::of(&[], Act::Removal),
        Self::of(&[], Act::OwnerKeyUpdate),
        Self::of(&[], Act::NewHost),
        Self::of(&[], Act::Closure),
        Self::of(&[Act::OwnerKeyUpdate], Act::OwnerKeyUpdate),
        Self::of(&[Act::OwnerKeyUpdate], Act::NewHost),
        Self::of(&[Act::NewHost], Act::NewHost),
        Self::of(&[Act::NewHost], Act::Admission),
        Self::of(&[Act::OwnerKeyUpdate, Act::NewHost], Act::Closure),
        Self::of(&[Act::GroupStateNotSaved], Act::NewHost),
        Self::of(&[Act::OwnerKeyUpdateNotSaved], Act::NewHost),
        Self::of(&[Act::OwnerKeyUpdate, Act::OwnerKeyUpdateNotSaved], Act::NewHost),
        Self::of(&[Act::NewHost, Act::GroupStateNotSaved], Act::NewHost),
        Self::of(&[Act::NewHost, Act::OwnerKeyUpdateNotSaved], Act::NewHost),
    ];

    /// A group just made, with a new device to admit.
    pub const A_NEW_GROUP: Self = Self::of(&[], Act::Admission);

    const fn of(before: &'static [Act], act: Act) -> Self {
        Self { before, act }
    }
}

/// The acts of the scene in order, as in `OwnerKeyUpdate+NewHost`.
impl std::fmt::Display for Scene {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for act in self.before {
            write!(formatter, "{act:?}+")?;
        }
        write!(formatter, "{:?}", self.act)
    }
}

impl Act {
    /// One cycle of the life of a group, which ends with as many group members as it began with. Devices hear of
    /// each other in new sessions, so that a transfer between two of them follows those (format 7.5).
    pub const CYCLE: [Self; 12] = [
        Self::Admission,
        Self::NewSessions,
        Self::Transfer,
        Self::NextGroupState,
        Self::Suspension,
        Self::EndOfSuspension,
        Self::OwnerKeyUpdate,
        Self::NewHost,
        Self::NewSessions,
        Self::Transfer,
        Self::Removal,
        Self::NewSessions,
    ];
}

/// Where the group stood when an act began.
#[derive(Clone, Debug, Default)]
struct Before {
    epoch: u16,
    group_state_number: u32,
    boot_counts: Vec<(usize, u32)>,
    mark: usize,
}

/// A group in its acts.
#[derive(Debug)]
pub struct Course {
    /// The group as the group owner knows it.
    pub group: Group,
    /// New devices, none of which the group state named yet, each with the name it proposes.
    newcomers: Vec<Member>,
    /// The group member that the act at hand removes, or makes the host.
    chosen: Option<Member>,
    /// The epoch of the group copy that the new host took last in the act at hand.
    copied_epoch: Option<u16>,
    /// How many group states got a name so far: no two in a row have the same.
    names: usize,
    /// How many new devices there were.
    devices_made: usize,
}

impl Course {
    /// A group of `suite` with a host and `members` group members, or for `Act::Founding` a new device on
    /// which it is to be created; it went through what was before the act of `scene` and is prepared for it.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn begin(
        world: &mut World,
        test: &str,
        suite: cpb_cipher_suite,
        members: usize,
        scene: Scene,
    ) -> Result<Self, Failure> {
        let group = if scene.act == Act::Founding {
            let owner = world.add_owner("group owner", suite);
            let device = new_device(world, test, "host", suite)?;
            let host = member_of(world, device, HOST_NAME)?;
            Group { suite, owner, store: None, host, members: Vec::new(), captured: Vec::new(), captured_host: None }
        } else {
            group_with_members(world, test, suite, members)?
        };
        let mut course =
            Self { group, newcomers: Vec::new(), chosen: None, copied_epoch: None, names: 0, devices_made: 0 };
        for act in scene.before {
            course.prepare(world, test, *act)?;
            course.perform(world, test, *act)?;
        }
        course.prepare(world, test, scene.act)?;
        Ok(course)
    }

    /// What an act needs before it begins: a new device to admit, or the group member it is about.
    ///
    /// # Errors
    ///
    /// The new device did not start.
    pub fn prepare(&mut self, world: &mut World, test: &str, act: Act) -> Result<(), Failure> {
        if act == Act::Admission && self.newcomers.is_empty() {
            self.bring_a_device(world, test)?;
        }
        self.copied_epoch = None;
        self.chosen = match act {
            Act::Removal => self.group.members.first().cloned(),
            Act::NewHost => self.group.members.iter().rev().find(|member| can_host(world, member.device)).cloned(),
            Act::Suspension | Act::EndOfSuspension => self.group.members.last().cloned(),
            _ => None,
        };
        Ok(())
    }

    /// Whether the group has what `act`, prepared with `prepare`, is about: no group member may have a build that can
    /// be a new host (api.md 2.7).
    #[must_use]
    pub fn has_what_it_takes(&self, act: Act) -> bool {
        act != Act::NewHost || self.chosen.is_some()
    }

    fn bring_a_device(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        self.devices_made = self.devices_made.saturating_add(1);
        let name = format!("newcomer {}", self.devices_made);
        // It is made before it has a part in the group: its first records wait for no order of events.
        let held = std::mem::take(&mut world.store_policy.hold);
        let made = new_device(world, test, &name, self.group.suite);
        world.store_policy.hold = held;
        let device = made?;
        let newcomer = member_of(world, device, name.as_bytes())?;
        self.newcomers.push(newcomer);
        Ok(())
    }

    /// Takes `act`, prepared with `prepare`, to its end; gives how often it was begun. An act that no fault met
    /// has to come about at once; one whose devices lost a write or their power, or were given a message before an
    /// earlier one of the same sender, after new sessions or a restart of every device.
    ///
    /// # Errors
    ///
    /// The act did not lead where the text says, or a device broke a rule of the interface.
    pub fn perform(&mut self, world: &mut World, test: &str, act: Act) -> Result<usize, Failure> {
        let mut before = self.stand(world)?;
        if matches!(act, Act::GroupStateNotSaved | Act::OwnerKeyUpdateNotSaved) {
            self.leave_unsaved(world, test, act, &before)?;
            return Ok(1);
        }
        let mut missing = None;
        let mut begun = 0;
        for attempt in 0..ATTEMPTS {
            begun = attempt.saturating_add(1);
            // A transfer has to come whole at one attempt: another session may give its number again.
            before.mark = world.mark();
            self.attempt(world, test, act, &before)?;
            settle_network(world, test)?;
            missing = self.missing(world, act, &before)?;
            let is_disturbed = world.met_fault.is_some() || world.has_lost_power() || world.has_overtaken();
            if missing.is_none() || !is_disturbed {
                break;
            }
            for (device, _) in crate::schedules::devices(&self.group) {
                if attempt == 0 {
                    world.start_session(device)?;
                } else {
                    starts_again(world, device)?;
                }
                settle_network(world, test)?;
            }
            missing = self.missing(world, act, &before)?;
            if missing.is_none() {
                break;
            }
        }
        step(
            world,
            test,
            "format 6.6, 6.7, 7.1, 7.6, 9.5, 11.2 to 11.6; api.md 5.2",
            "whatever store request failed and whenever a device lost its power, the act comes about once it is done \
             again, at the latest after every device started from the records it holds: the host and every group \
             member are where it leads",
            &format!(
                "{act:?}, begun {begun} times; the fault met: {:?}; {}",
                world.met_fault,
                missing.as_deref().unwrap_or("nothing is missing")
            ),
            missing.is_none(),
        )?;
        self.goes_on_from_the_records(world, test, act, &before)?;
        self.end(world, act)?;
        Ok(begun)
    }

    /// Begins `act`, prepared with `prepare`, once, and lets the network settle; where it led is not judged.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says, or a device broke a rule of the interface.
    pub fn begin_once(&mut self, world: &mut World, test: &str, act: Act) -> Result<(), Failure> {
        let before = self.stand(world)?;
        self.attempt(world, test, act, &before)?;
        settle_network(world, test)
    }

    /// The group owner approves a change on the host, whose application cannot save the group copy: the host stays
    /// where it is. It is not started again, after which it would go on with the change.
    fn leave_unsaved(&mut self, world: &mut World, test: &str, act: Act, before: &Before) -> Result<(), Failure> {
        let host = self.group.host.device;
        let unsaved = (host, cpb_record_kind::CPB_RECORD_GROUP_COPY);
        world.fails_at_write.push(unsaved);
        self.attempt(world, test, act, before)?;
        settle_network(world, test)?;
        world.fails_at_write.retain(|failing| *failing != unsaved);
        let state = state_of(world, host)?;
        step(
            world,
            test,
            "format 11.3, 11.4; api.md 8.3",
            "a host whose application did not save the group copy does not take what the group owner approved",
            &format!("{act:?}: epoch {}, group state {}; before: {before:?}", state.epoch, state.group_state_number),
            (state.epoch, state.group_state_number) == (before.epoch, before.group_state_number),
        )
    }

    /// A device that lost a write or a deletion and went on may hold other records than its state asks for until it
    /// starts again (api.md 5.2; format 11.6). Then every device does, and the group is still where `act` led.
    fn goes_on_from_the_records(
        &mut self,
        world: &mut World,
        test: &str,
        act: Act,
        before: &Before,
    ) -> Result<(), Failure> {
        if !world.start_again_after_failures()? {
            return Ok(());
        }
        settle_network(world, test)?;
        for (device, _) in crate::schedules::devices(&self.group) {
            starts_again(world, device)?;
            settle_network(world, test)?;
        }
        // A start whose write of the boot count failed announced no session, so that device starts once more.
        if world.start_again_after_failures()? {
            settle_network(world, test)?;
        }
        let missing = self.missing(world, act, before)?;
        step(
            world,
            test,
            "format 11.3 to 11.6; api.md 5.2",
            "a core whose store request failed goes on with what it was told, and from the records it holds after a \
             restart: the host and every group member are where the act led",
            &format!(
                "{act:?}, after every device started again; the fault met: {:?}; {}",
                world.met_fault,
                missing.as_deref().unwrap_or("nothing is missing")
            ),
            missing.is_none(),
        )
    }

    /// The group owner goes on from the epoch the host is in; a removed device has no more part in the course.
    fn end(&mut self, world: &mut World, act: Act) -> Result<(), Failure> {
        if act == Act::Admission {
            self.newcomers
                .retain(|newcomer| self.group.members.iter().all(|member| member.reference != newcomer.reference));
        }
        let epoch = state_of(world, self.group.host.device)?.epoch;
        owner_goes_back_to(world, &self.group, epoch)
    }

    fn stand(&self, world: &mut World) -> Result<Before, Failure> {
        let host = state_of(world, self.group.host.device)?;
        let mut boot_counts = Vec::new();
        for (device, _) in crate::schedules::devices(&self.group) {
            boot_counts.push((device, state_of(world, device)?.boot_count));
        }
        let (epoch, group_state_number) = (host.epoch, host.group_state_number);
        Ok(Before { epoch, group_state_number, boot_counts, mark: world.mark() })
    }

    /// Does what `act` asks for, as far as it did not come about yet.
    fn attempt(&mut self, world: &mut World, test: &str, act: Act, before: &Before) -> Result<(), Failure> {
        let host = self.group.host.device;
        match act {
            Act::Founding => self.found(world, test),
            Act::Admission => self.admit(world, test),
            Act::NextGroupState | Act::GroupStateNotSaved => self.approve(world, host, Drafted::Name),
            Act::Suspension => {
                let chosen = self.chosen()?;
                world.suspend_member(host, &chosen.reference)?;
                Ok(())
            }
            Act::EndOfSuspension => {
                let chosen = self.chosen()?;
                world.cancel_suspension(host, &chosen.reference)?;
                Ok(())
            }
            Act::NewSessions => {
                for (device, _) in crate::schedules::devices(&self.group) {
                    world.start_session(device)?;
                    settle_network(world, test)?;
                }
                Ok(())
            }
            Act::Transfer => {
                let sender = self.group.members.first().ok_or("the group has no member")?;
                let receiver = self.group.members.last().ok_or("the group has no member")?;
                Ok(send_a_transfer(world, sender.device, &receiver.reference)?)
            }
            Act::Removal => {
                let chosen = self.chosen()?;
                self.approve(world, host, Drafted::Without(&chosen.reference))?;
                settle_network(world, test)?;
                self.group.members.retain(|member| member.reference != chosen.reference);
                world.start_session(chosen.device)?;
                Ok(())
            }
            Act::OwnerKeyUpdateNotSaved => self.update_the_owner_key(world, host),
            Act::OwnerKeyUpdate => {
                if state_of(world, host)?.epoch == before.epoch {
                    self.update_the_owner_key(world, host)?;
                    settle_network(world, test)?;
                }
                if state_of(world, host)?.epoch == before.epoch {
                    return Ok(());
                }
                self.approve(world, host, Drafted::Name)
            }
            Act::NewHost => self.make_the_chosen_one_host(world, test),
            Act::Closure => {
                let epoch = state_of(world, host)?.epoch;
                owner_goes_back_to(world, &self.group, epoch)?;
                let (next, _) = recovery_keys(world, &self.group)?;
                let given_before = world.given_to_application.len();
                world.sign_group_closure(host, &next)?;
                let given: Vec<Vec<u8>> = world
                    .given_to_application
                    .iter()
                    .skip(given_before)
                    .filter(|(device, _)| *device == host)
                    .map(|(_, bytes)| bytes.clone())
                    .collect();
                for closure in given {
                    world.send_from_owner(self.group.owner, closure)?;
                }
                Ok(())
            }
        }
    }

    fn chosen(&self) -> Result<Member, Failure> {
        self.chosen.clone().ok_or_else(|| Failure::from("the act was not prepared"))
    }

    /// The group owner creates the group on the first device and approves its first group state.
    fn found(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        const FIRST_EPOCH: u16 = 0;
        const NEXT_EPOCH: u16 = 1;
        let host = self.group.host.device;
        let role = state_of(world, host)?.role;
        if role == cpb_role::CPB_ROLE_OUTSIDE {
            let confirming = world.confirming_key(self.group.owner, FIRST_EPOCH)?;
            let recovery = world.confirming_key(self.group.owner, NEXT_EPOCH)?;
            let call = world.create_group(host, self.group.suite, &confirming, &recovery)?;
            // A build without the part of the host creates no group, and there is no act to go through.
            if call.status == cpb_status::CPB_STATUS_NOT_BUILT {
                step_ok(world, test, "api.md 2.7, 8.2", call)?;
            }
        }
        if state_of(world, host)?.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
            self.approve(world, host, Drafted::First)?;
        }
        Ok(())
    }

    /// A new device begins with a code of the host, unless the host holds an admission request; the group owner
    /// admits all of those it holds.
    fn admit(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        let host = self.group.host.device;
        if world.admission_requests(host)?.1.is_empty() {
            // A device that is bootstrapped takes no other code (format C.3): the one whose admission request is
            // gone stays outside.
            let mut found = None;
            for newcomer in &self.newcomers {
                if state_of(world, newcomer.device)?.role == cpb_role::CPB_ROLE_OUTSIDE {
                    found = Some(newcomer.clone());
                }
            }
            if found.is_none() {
                self.bring_a_device(world, test)?;
                found = self.newcomers.last().cloned();
            }
            let newcomer = found.ok_or("no new device")?;
            let (issued, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            if issued.is_ok() {
                // The note of each code is the name that its new device proposes.
                let call = world.set_code_note(host, code.code_id, &newcomer.name)?;
                step_ok(world, test, "api.md 7.2", call)?;
                world.start_bootstrapping(newcomer.device, &code.code, &newcomer.name)?;
                settle_network(world, test)?;
            }
        }
        let requests = one_for_each_device(world.admission_requests(host)?.1);
        if requests.is_empty() {
            return Ok(());
        }
        has_the_notes(world, test, &requests)?;
        self.approve(world, host, Drafted::With(&requests))
    }

    /// The group owner updates the owner key on `device`, going on from the epoch that device is in.
    fn update_the_owner_key(&self, world: &mut World, device: usize) -> Result<(), Failure> {
        let epoch = state_of(world, device)?.epoch;
        owner_goes_back_to(world, &self.group, epoch)?;
        let (next, after) = recovery_keys(world, &self.group)?;
        world.update_owner_key(device, &next, &after)?;
        Ok(())
    }

    /// The group owner makes the chosen group member the host (format 11.6), from the step it had come to.
    fn make_the_chosen_one_host(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        let chosen = self.chosen()?;
        if state_of(world, chosen.device)?.role == cpb_role::CPB_ROLE_MEMBER {
            let copy = last_group_copy(world, &self.group)?;
            let epoch = epoch_of_copy(&copy, self.group.suite)
                .ok_or("the group copy is shorter than its recovery key proof")?;
            owner_goes_back_to(world, &self.group, epoch)?;
            let (next, after) = recovery_keys(world, &self.group)?;
            if world.take_group_copy(chosen.device, &copy, GROUP_COPY_PART, &next)?.is_ok() {
                self.copied_epoch = Some(epoch);
            }
            // The core takes the next command once the records of the group copy are stored.
            settle_network(world, test)?;
            world.update_owner_key(chosen.device, &next, &after)?;
            settle_network(world, test)?;
        }
        if state_of(world, chosen.device)?.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
            self.approve(world, chosen.device, Drafted::Name)?;
            settle_network(world, test)?;
        }
        let is_host = state_of(world, chosen.device)?.role == cpb_role::CPB_ROLE_HOST;
        if is_host && self.group.host.reference != chosen.reference {
            self.group.members.retain(|member| member.reference != chosen.reference);
            let former = std::mem::replace(&mut self.group.host, chosen);
            // The next act about the last or the first group member is about another device each time.
            self.group.members.push(former);
        }
        Ok(())
    }

    /// The group owner drafts and approves a group state on `device`, in which every group member may send to
    /// every other device.
    fn approve(&mut self, world: &mut World, device: usize, drafted: Drafted<'_>) -> Result<(), Failure> {
        if !world.draft_begin(device)?.is_ok() {
            return Ok(());
        }
        self.names = self.names.saturating_add(1);
        world.draft_set_group_name(device, format!("group, state {}", self.names).as_bytes())?;
        match drafted {
            Drafted::Name => {}
            Drafted::First => {
                world.draft_add_member(device, None, &self.group.host.name)?;
                world.draft_set_session_lifetime(device, GROUP_SESSION_LIFETIME_SECONDS)?;
            }
            Drafted::With(requests) => {
                for request in requests {
                    world.draft_add_member(device, Some(&request.code_number), &request.proposed_display_name)?;
                }
            }
            Drafted::Without(member) => {
                if world.draft_find_member(device, member)?.0.is_ok() {
                    world.draft_remove_member(device, member)?;
                }
            }
        }
        let mut lines = Vec::new();
        let own = world.key_reference_of(device)?;
        for member in std::iter::once(&self.group.host).chain(&self.group.members).chain(&self.newcomers) {
            let (found, line) = world.draft_find_member(device, &member.reference)?;
            if found.is_ok() {
                lines.push((line, member.reference == own));
            }
        }
        let count = u16::try_from(lines.len()).map_err(|_| "too many group members")?;
        // The line of the host has no permissions, and no line holds its own index (format 6.2).
        for (sender, _) in lines.iter().filter(|(_, is_of_the_host)| !is_of_the_host) {
            let after = sender.saturating_add(1);
            for (first, receivers) in [(FIRST_LINE, *sender), (after, count.saturating_sub(after))] {
                if receivers > 0 {
                    world.draft_set_permissions(device, *sender, first, receivers, true)?;
                }
            }
        }
        approve_draft(world, &self.group, device)?;
        Ok(())
    }

    /// What `act` has not brought about yet; none if the group is where it leads.
    fn missing(&mut self, world: &mut World, act: Act, before: &Before) -> Result<Option<String>, Failure> {
        let host = state_of(world, self.group.host.device)?;
        if act == Act::Closure {
            return self.not_closed(world);
        }
        if act == Act::Admission {
            self.take_in_the_newcomers(world)?;
        }
        let is_later = (host.epoch, host.group_state_number) > (before.epoch, before.group_state_number);
        // The update on a new host follows the latest one in the copy it took (format 11.5, 11.6). A former host that
        // could not save its own update may do so after a restart, and the next copy given then leads an epoch on.
        let last_epoch = self.copied_epoch.filter(|_| act == Act::NewHost).unwrap_or(before.epoch).max(before.epoch);
        let needed = match act {
            Act::Founding | Act::Admission | Act::NextGroupState | Act::Removal => {
                (!is_later).then_some("the host holds no later group state")
            }
            Act::OwnerKeyUpdate | Act::NewHost => {
                (host.epoch != last_epoch.saturating_add(1)).then_some("the host is not in the next epoch")
            }
            _ => None,
        };
        if let Some(needed) = needed {
            return Ok(Some(needed.to_owned()));
        }
        if act == Act::Admission && self.newcomers.iter().all(|newcomer| !self.is_a_member(newcomer)) {
            return Ok(Some("no new device is a group member".to_owned()));
        }
        if let (Act::NewHost, Some(chosen)) = (act, &self.chosen) {
            if chosen.reference != self.group.host.reference {
                return Ok(Some("the chosen group member is not the host".to_owned()));
            }
        }
        if let (Act::Removal, Some(chosen)) = (act, &self.chosen) {
            let state = state_of(world, chosen.device)?;
            if state.stop_reason != cpb_stop_reason::CPB_STOP_REMOVED {
                return Ok(Some(format!("the removed device: role {:?}, {:?}", state.role, state.stop_reason)));
            }
        }
        if act == Act::NewSessions {
            for (device, boot_count) in &before.boot_counts {
                if state_of(world, *device)?.boot_count <= *boot_count {
                    return Ok(Some(format!("device {device} began no session")));
                }
            }
        }
        if act == Act::Transfer {
            if let Some(missing) = self.not_transferred(world, before.mark) {
                return Ok(Some(missing));
            }
        }
        self.not_with_the_host(world, act)
    }

    fn is_a_member(&self, device: &Member) -> bool {
        self.group.members.iter().any(|member| member.reference == device.reference)
    }

    /// The new devices that took a group state that names them are group members.
    fn take_in_the_newcomers(&mut self, world: &mut World) -> Result<(), Failure> {
        for newcomer in self.newcomers.clone() {
            let is_new = !self.is_a_member(&newcomer);
            if is_new && state_of(world, newcomer.device)?.role == cpb_role::CPB_ROLE_MEMBER {
                self.group.members.push(newcomer);
            }
        }
        Ok(())
    }

    /// The first group member, ready and permitted, sent the last one a transfer: whether it came whole.
    fn not_transferred(&self, world: &World, mark: usize) -> Option<String> {
        let (sender, receiver) = (self.group.members.first()?, self.group.members.last()?);
        let (opened, packets) = transfers_taken(world, receiver.device, mark, &sender.reference);
        let is_whole = |transfer: &u32| {
            let taken =
                packets.iter().filter(|(number, packet)| number == transfer && *packet >= u64::from(FIRST_DATA_PACKET));
            taken.count() == DATA_PACKETS
        };
        (!opened.iter().any(is_whole)).then(|| format!("no whole transfer: opened {opened:?}, packets {packets:?}"))
    }

    /// The first group member that is not ready in the group state of the host, or is suspended other than `act`
    /// says.
    fn not_with_the_host(&self, world: &mut World, act: Act) -> Result<Option<String>, Failure> {
        let host = state_of(world, self.group.host.device)?;
        if host.role != cpb_role::CPB_ROLE_HOST {
            return Ok(Some(format!("the host has the role {:?}", host.role)));
        }
        for member in &self.group.members {
            let state = state_of(world, member.device)?;
            let is_chosen = self.chosen.as_ref().is_some_and(|chosen| chosen.reference == member.reference);
            let is_as_it_should = state.role == cpb_role::CPB_ROLE_MEMBER
                && (state.ready || state.suspended)
                && state.suspended == (act == Act::Suspension && is_chosen)
                && (state.epoch, state.group_state_number) == (host.epoch, host.group_state_number);
            if !is_as_it_should {
                return Ok(Some(format!(
                    "device {}: role {:?}, ready {}, suspended {}, epoch {} and group state {}; the host: epoch {} and \
                     group state {}",
                    member.device,
                    state.role,
                    state.ready,
                    state.suspended,
                    state.epoch,
                    state.group_state_number,
                    host.epoch,
                    host.group_state_number
                )));
            }
        }
        Ok(None)
    }

    fn not_closed(&self, world: &mut World) -> Result<Option<String>, Failure> {
        for member in &self.group.members {
            let state = state_of(world, member.device)?;
            if state.stop_reason != cpb_stop_reason::CPB_STOP_GROUP_CLOSED {
                return Ok(Some(format!("device {}: role {:?}, {:?}", member.device, state.role, state.stop_reason)));
            }
        }
        Ok(None)
    }
}

/// What a group state changes besides the name of the group.
#[derive(Clone, Copy, Debug)]
enum Drafted<'a> {
    Name,
    /// The first group state of the group: it names the host.
    First,
    With(&'a [AdmissionRequest]),
    Without(&'a [u8]),
}

fn member_of(world: &mut World, device: usize, name: &[u8]) -> Result<Member, Failure> {
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok(Member { device, key, reference, line: 0, name: name.to_vec() })
}

/// The power of `device` fails and it starts again from its records. Given them back it shows whether it is a host
/// without a group state, which begins no session (api.md 3.1): the records may say more than the core knew.
fn starts_again(world: &mut World, device: usize) -> Result<(), Failure> {
    world.lose_power(device)?;
    if !world.prepare_device(device, Start::default())?.is_ok() {
        return Ok(());
    }
    if state_of(world, device)?.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
        world.tell_time(device, world.now)?;
    } else {
        world.start_session(device)?;
    }
    Ok(())
}
