// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The random life of a group in which some devices are the attacker's (format 12): its host may be a captured
//! device, captured devices are among its group members, and the attacker owns the network. The group owner
//! adds and removes devices, moves the host and updates the owner key; a captured host revokes keys and takes
//! the revocations back; a captured former host passes on what the new one signed; the attacker gives any
//! device an earlier message again, from its first sender or to another device, brings an owner key update
//! alone, cuts a device off, and starts a second device from the copied records of a group member.
//!
//! `Life` holds the group and what became of its devices; each `Move` is one step. What the devices must not
//! do, whatever the order, the oracle checks (`crate::oracle`).

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::device::Call;
use cpb_simulator::interface::Destination;
use cpb_simulator::world::Happening;
use cpb_simulator::{AdmissionRequest, CapturedOutputs, Choices, Faults, NamePackets, Participant, Start, World};
use cpb_sys::{
    cpb_cipher_suite, cpb_core_state, cpb_event_kind, cpb_group_state_source, cpb_record_kind, cpb_role, cpb_status,
    cpb_stop_reason,
};

use crate::Failure;
use crate::account::NamedDevice;
use crate::builds::can_host;
use crate::captured::{
    Captured, CapturedDevice, Content, bytes_change, bytes_of, captured_host_with_members, holds_pipe_with, join,
    join_captured_host, owner_held_group, sealed,
};
use crate::deliveries::is_taken;
use crate::full_load::check_common_keys;
use crate::group::{
    CODE_VALID_SECONDS, Group, Member, add_admitted, admit_held_devices, bootstrap_with_host_code, group_with_members,
    has_the_notes, held_admission_requests, new_device, one_for_each_device, settle_network, state_of, step, step_ok,
};
use crate::json::{self, Value};
use crate::largest_boot_count::{kept_record_near_the_largest_boot_count, start_near_the_largest_boot_count};
use crate::manage::{
    self, Change, FormerHost, approve_in_flight, approve_on_captured_host, approve_on_new_host, close_group_in_flight,
    move_host_to_captured_in_flight, update_owner_key_in_flight, update_owner_key_on,
};
use crate::open_codes::may_have_no_place_left;
use crate::owed::{reason_of_a_stop, what_followed};
use crate::reached::Role;
use crate::refused_session::{had_no_place_left, is_refused_session, session_shown};
use crate::schedules::{begin_a_transfer, give_last_copy, pick, send_a_transfer, suspend_or_cancel};
use crate::states::message_kind;
use crate::tally::Weight;
use store_faults::StoreFaults;

mod applications;
mod changes;
mod late_lines;
mod second_holders;
mod session_ends;
mod startups;
pub mod store_faults;
mod stories;

/// Core devices besides the host at the start of a life.
pub const CORE_MEMBERS: usize = 3;
/// Captured devices besides the host at the start of a life.
pub const CAPTURED_MEMBERS: usize = 2;
/// A removal leaves at least this many core group members, so that two can exchange a transfer at the end.
const LEAST_CORE_MEMBERS: usize = 2;
/// The most devices the group owner removes in one life with a `Removal`, so that some stay.
const MOST_REMOVED: usize = 2;
/// The most devices that begin to bootstrap in one life.
const MOST_ADDED: usize = 2;
/// One delivery step gives up to this many messages.
const MOST_MESSAGES_OF_A_STEP: u64 = 6;
/// The steps in which a network that loses nothing is to come to rest.
const REST_STEPS: usize = 2000;
/// One message in this many is lost, and one delivered twice, in a life whose network does so.
pub const FAULT_ONE_IN: u64 = 20;
/// The new messages among which the attacker looks for one to give again, half of the time.
const RECENT_MESSAGES: usize = 60;
/// One in so many of the transfers that devices open at random goes on: its sender gives the first data packet alone.
const LEFT_OPEN_ONE_IN: u64 = 4;
/// The situation that one of them is.
const LEFT_OPEN: &str = "transfers left open";
/// The names the group owner gives the group in turns.
const NAMES: [&[u8]; 3] = [b"group", b"renamed group", b"group renamed again"];

/// One step of a life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Move {
    /// The network delivers, loses or repeats a few messages.
    Deliver,
    /// The network delivers all it holds.
    Rest,
    /// A core device opens a transfer to another device and sends its data packets.
    Transfer,
    /// A captured device opens a transfer to a core device and sends a data packet.
    CapturedTransfer,
    /// A device begins a new session.
    NewSession,
    /// A core device loses its power and starts again.
    PowerFailure,
    /// The time moves to the next deadline of a device.
    NextDeadline,
    /// The host suspends a group member, or no longer.
    Suspension,
    /// A captured host revokes the key of a group member, or no longer.
    Revocation,
    /// The group owner approves a group state with another name of the group.
    NextGroupState,
    /// The group owner changes whether a group member may send to another device.
    Permission,
    /// The group owner removes a group member.
    Removal,
    /// A new device begins to bootstrap with a code of the host.
    Bootstrapping,
    /// The group owner admits the devices whose admission requests the host holds.
    Admission,
    /// The group owner updates the owner key.
    OwnerKeyUpdate,
    /// The group owner makes a group member the host.
    NewHost,
    /// The attacker gives every device the owner key updates a captured host keeps, and nothing with them.
    UpdateAlone,
    /// A captured group member passes on in its own pipe the group state update packet the host would send.
    PassedOnState,
    /// The attacker gives a device an earlier message.
    Replay,
    /// The attacker cuts a device off, or no longer.
    Partition,
    /// A second device starts from a copy of the records of a group member.
    Copy,
    /// A group member that has not heard of its copy is given what the copy announced (format 7.2, 7.3).
    HeardOfACopy,
    /// A captured host revokes the key of a sender and takes that back, and the packets a device took from that
    /// sender are given to it again (format 6.7, 9.5).
    RevocationTakenBack,
    /// The host moves from a captured device to another that nobody hears yet; the former one passes on what the
    /// new one signed, in the epoch the group members reach by the owner key update alone (format 9.6, 11.6).
    NewHostNotHeard,
    /// A group member begins a session, and its transfer to the host overtakes what it sent there before
    /// (format 7.5, 9.13).
    OvertakenPackets,
    /// One of the next store requests goes wrong: it fails, or the power of the device fails with it.
    FailingRecord,
    /// The application of a core device becomes slow to answer its store requests or to take its messages or its
    /// events, or its core begins again with room for the fewest outputs; or a slow one catches up.
    SlowApplication,
    /// The application of a device answers some of the store requests that wait, the oldest first.
    LateAnswers,
    /// A device with few sessions left before the largest boot count begins to bootstrap (format 13.2).
    LastSessions,
    /// The packets between two core devices are lost since one of them began a session, and it opens a transfer to the
    /// other (format 7.5, 9.13).
    LostPackets,
    /// The group owner begins to close the group, and updates the owner key before the closure is signed
    /// (format 6.6, 11.4).
    ClosureLeftBehind,
    /// A captured group member is removed, bootstraps again under the same key and is admitted, while messages for it
    /// may wait in the host (format 7.6, 9.7).
    KeyAdmittedAgain,
    /// The host orders suspensions in a row, and the group owner approves a group state, while a device answers its
    /// store requests late, leaves its events or loses a write (format 6.7, 9.6, 9.7).
    ChangesInARow,
    /// The session lifetime of a group member ends while its core has no place for the record of the next session
    /// (format 7.1, C.3; api.md 5.2).
    SessionEndWithoutRoom,
    /// The power of a device fails, and the time is told in the middle of its next startup, before the record of the
    /// Group is given back (api.md 3.1).
    InterruptedStartup,
    /// A request for a record fails while the devices take a change of the group or a new device comes, and the time
    /// is told after it (api.md 5.2).
    FailedRequestAgain,
    /// A new device comes to the host while its random seed is not written (api.md 2.5, 5.2).
    NewDeviceWithoutASeed,
    /// A device whose display names are lost takes the next group state from a `HostLine`, and another one that takes it
    /// later learns its line from its line packet alone (format 7.5, 9.13, 9.15).
    LineLearntLate,
    /// A new device hears of a second holder of its key before it has announced its session to all (format 7.3).
    SecondHolderOfANewKey,
}

/// What a move asks of the storage of the core devices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
    /// Nothing: a store request may go wrong in it, since the life relies on no outcome of a call.
    MayFail,
    /// The host has stored everything when the move begins, so that it takes what the group owner approves.
    HostReady,
    /// Every device stores what it is asked to at once.
    Works,
}

impl Move {
    /// Those that a life takes or leaves out as a whole.
    pub const OPTIONAL: [Self; 37] = [
        Self::Transfer,
        Self::CapturedTransfer,
        Self::NewSession,
        Self::PowerFailure,
        Self::NextDeadline,
        Self::Suspension,
        Self::Revocation,
        Self::NextGroupState,
        Self::Permission,
        Self::Removal,
        Self::Bootstrapping,
        Self::Admission,
        Self::OwnerKeyUpdate,
        Self::NewHost,
        Self::UpdateAlone,
        Self::PassedOnState,
        Self::Replay,
        Self::Partition,
        Self::Copy,
        Self::HeardOfACopy,
        Self::RevocationTakenBack,
        Self::NewHostNotHeard,
        Self::OvertakenPackets,
        Self::FailingRecord,
        Self::SlowApplication,
        Self::LateAnswers,
        Self::LastSessions,
        Self::LostPackets,
        Self::ClosureLeftBehind,
        Self::KeyAdmittedAgain,
        Self::ChangesInARow,
        Self::SessionEndWithoutRoom,
        Self::InterruptedStartup,
        Self::FailedRequestAgain,
        Self::NewDeviceWithoutASeed,
        Self::LineLearntLate,
        Self::SecondHolderOfANewKey,
    ];

    /// Those of several steps in a row, which seldom come about one after another by chance: every life has at
    /// least one.
    pub const STORIES: [Self; 14] = [
        Self::HeardOfACopy,
        Self::RevocationTakenBack,
        Self::NewHostNotHeard,
        Self::OvertakenPackets,
        Self::LostPackets,
        Self::ClosureLeftBehind,
        Self::KeyAdmittedAgain,
        Self::ChangesInARow,
        Self::SessionEndWithoutRoom,
        Self::InterruptedStartup,
        Self::FailedRequestAgain,
        Self::NewDeviceWithoutASeed,
        Self::LineLearntLate,
        Self::SecondHolderOfANewKey,
    ];

    /// The situations (`Life::met`) with which a story comes to its last step; empty for a move that is none.
    #[must_use]
    pub const fn last_situations(self) -> &'static [&'static str] {
        match self {
            Self::HeardOfACopy => &[stories::ADDRESSED_HEARD, stories::PLAIN_HEARD, stories::SAME_COUNT_HEARD],
            Self::RevocationTakenBack => &[stories::PACKETS_AGAIN],
            Self::NewHostNotHeard => &[stories::PASSED_ON_UNHEARD],
            Self::OvertakenPackets => &[stories::OVERTOOK],
            Self::LostPackets => &[stories::SENT_AFTER_A_LOSS],
            Self::ClosureLeftBehind => &[stories::UPDATED_AFTER_A_CLOSURE],
            Self::KeyAdmittedAgain => &[stories::ADMITTED_AGAIN, stories::COPIED_BEFORE_ADMITTED],
            Self::ChangesInARow => &[changes::FOLLOWED],
            Self::SessionEndWithoutRoom => &[session_ends::ENDED_WITHOUT_ROOM],
            Self::InterruptedStartup => &[startups::TOLD_BETWEEN_RECORDS],
            Self::FailedRequestAgain => &[startups::CAME_AGAIN],
            Self::NewDeviceWithoutASeed => &[startups::CAME_WITHOUT_A_SEED],
            Self::LineLearntLate => &[late_lines::LEARNT_LATE],
            Self::SecondHolderOfANewKey => &[second_holders::HEARD_BY_A_NEW_DEVICE],
            _ => &[],
        }
    }

    /// What the move is to the length of a life.
    #[must_use]
    pub const fn weight(self) -> Weight {
        match self {
            Self::Deliver | Self::Rest | Self::FailingRecord | Self::LateAnswers => Weight::Delivers,
            _ => Weight::Acts,
        }
    }

    /// Whether the move needs a captured host (true) or a core one (false); none if it needs neither.
    #[must_use]
    pub fn needs_a_captured_host(self) -> Option<bool> {
        match self {
            Self::Revocation | Self::RevocationTakenBack | Self::NewHostNotHeard => Some(true),
            Self::OvertakenPackets
            | Self::ClosureLeftBehind
            | Self::KeyAdmittedAgain
            | Self::ChangesInARow
            | Self::FailedRequestAgain
            | Self::NewDeviceWithoutASeed
            | Self::LineLearntLate
            | Self::SecondHolderOfANewKey => Some(false),
            _ => None,
        }
    }

    /// What the move asks of the storage of the core devices.
    #[must_use]
    pub const fn storage(self) -> Storage {
        match self {
            Self::NextGroupState
            | Self::Permission
            | Self::Removal
            | Self::Bootstrapping
            | Self::LastSessions
            | Self::Admission
            | Self::OwnerKeyUpdate => Storage::HostReady,
            Self::NewHost
            | Self::Copy
            | Self::HeardOfACopy
            | Self::NewHostNotHeard
            | Self::OvertakenPackets
            | Self::LostPackets
            | Self::ClosureLeftBehind
            | Self::KeyAdmittedAgain
            | Self::ChangesInARow
            | Self::SessionEndWithoutRoom
            | Self::InterruptedStartup
            | Self::FailedRequestAgain
            | Self::NewDeviceWithoutASeed
            | Self::LineLearntLate
            | Self::SecondHolderOfANewKey => Storage::Works,
            _ => Storage::MayFail,
        }
    }
}

/// Which moves a life takes, `story` among them: a life with few kinds of moves goes further with each than one
/// with all.
#[must_use]
pub fn moves_of_a_life(random: &mut dyn Choices, story: Move) -> Vec<Move> {
    Move::OPTIONAL.into_iter().filter(|one| random.chance(1, 2) || *one == story).collect()
}

/// The next move: more than half deliver, and some take the `story` of the life.
pub fn next_move(random: &mut dyn Choices, moves: &[Move], story: Move) -> Move {
    /// Of `TURNS` moves, those that deliver, those after which the network is at rest and those of the story.
    const TURNS: u64 = 20;
    const DELIVERING: u64 = 10;
    const RESTING: u64 = 12;
    const TELLING: u64 = 14;
    match random.below(TURNS) {
        turn if turn < DELIVERING => Move::Deliver,
        turn if turn < RESTING => Move::Rest,
        turn if turn < TELLING => story,
        _ => moves.get(pick(random, moves.len())).copied().unwrap_or(Move::Deliver),
    }
}

/// A network that loses and repeats messages, or one of the two, or none, in any order or in that of sending; in half
/// of the lives it does more to the display name packets, for which nothing waits (format 9.15).
pub fn faults_of_a_life(random: &mut dyn Choices) -> Faults {
    let one_in = |is_faulty: bool| if is_faulty { FAULT_ONE_IN } else { 0 };
    let (loses, repeats, reorder) = (random.chance(1, 2), random.chance(1, 2), random.chance(3, 4));
    Faults {
        drop_one_in: one_in(loses),
        duplicate_one_in: one_in(repeats),
        reorder,
        names: NamePackets::chosen(random),
    }
}

/// A group in its random life.
#[derive(Clone, Debug)]
pub struct Life {
    /// The process of the captured devices; none in a group of core devices alone.
    captured: Option<Captured>,
    /// The group as the group owner knows it.
    pub group: Group,
    /// The captured devices, the host among them if it is one, also those the group owner removed.
    holders: Vec<CapturedDevice>,
    /// The core devices the group owner removed.
    removed: Vec<Member>,
    /// The group member whose records were copied, and the device that runs them.
    copied: Option<(Member, usize)>,
    /// The lines that the last certificate of a captured host names, by key reference.
    suspended: BTreeSet<Vec<u8>>,
    revoked: BTreeSet<Vec<u8>>,
    /// The removed captured devices whose key a host reported copied: the group owner admits none of them again.
    copied_before_admitted: BTreeSet<Vec<u8>>,
    /// The device cut off.
    cut_off: Option<Participant>,
    /// The core devices that began to bootstrap and that the group owner has not admitted.
    arriving: Vec<Member>,
    /// Those that began with few sessions left before the largest boot count.
    near_their_last_session: Vec<usize>,
    /// The device whose core has room for the fewest outputs: the group owner does not make it the host.
    with_few_outputs: Option<usize>,
    /// Whether an application was slow at any time.
    had_a_slow_application: bool,
    /// The store requests that go wrong.
    pub storage: StoreFaults,
    /// How many devices began to bootstrap.
    added: usize,
    /// How many devices the group owner removed with a `Removal`.
    taken_out: usize,
    /// How often each situation came about.
    met: BTreeMap<&'static str, usize>,
}

/// What the attacker or the group owner acts on: a core device or a captured one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Acting {
    Core(Member),
    Captured(CapturedDevice),
}

impl Life {
    /// A group of `suite` with a captured host or a core one, `core` core group members and `captured`
    /// captured ones, all ready.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says, or the process of the captured devices failed.
    pub fn begin(
        world: &mut World,
        test: &str,
        suite: cpb_cipher_suite,
        has_a_captured_host: bool,
        (core, with_captured): (usize, usize),
    ) -> Result<Self, Failure> {
        let captured = Captured::attach(world)?;
        let mut holders = Vec::new();
        let mut group;
        if has_a_captured_host {
            let (of_the_host, host) = captured_host_with_members(world, test, &captured, suite, core)?;
            group = of_the_host;
            for number in 1..=with_captured {
                let name = format!("captured {number}");
                holders.push(join_captured_host(world, test, &captured, &mut group, &host, &name)?);
            }
            holders.push(host);
        } else {
            (group, _) = owner_held_group(world, test, &captured, suite)?;
            for number in 1..=core {
                let name = format!("member {number}");
                let device = new_device(world, test, &name, suite)?;
                bootstrap_with_host_code(world, test, &group, device, name.as_bytes())?;
            }
            if core > 0 {
                admit_held_devices(world, test, &mut group)?;
            }
            for number in 1..=with_captured {
                holders.push(join(world, test, &captured, &mut group, &format!("captured {number}"))?);
            }
        }
        Ok(Self { holders, ..Self::of_group(Some(captured), group) })
    }

    /// A group of `suite` whose devices are all cores: a host and `members` group members, all ready.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn begin_with_cores(
        world: &mut World,
        test: &str,
        suite: cpb_cipher_suite,
        members: usize,
    ) -> Result<Self, Failure> {
        Ok(Self::of_group(None, group_with_members(world, test, suite, members)?))
    }

    fn of_group(captured: Option<Captured>, group: Group) -> Self {
        Self {
            captured,
            group,
            holders: Vec::new(),
            removed: Vec::new(),
            copied: None,
            suspended: BTreeSet::new(),
            revoked: BTreeSet::new(),
            copied_before_admitted: BTreeSet::new(),
            cut_off: None,
            arriving: Vec::new(),
            near_their_last_session: Vec::new(),
            with_few_outputs: None,
            had_a_slow_application: false,
            storage: StoreFaults::default(),
            added: 0,
            taken_out: 0,
            met: BTreeMap::new(),
        }
    }

    /// The process of the captured devices.
    fn captured(&self) -> Result<Captured, Failure> {
        self.captured.clone().ok_or_else(|| Failure::from("the group has no captured devices"))
    }

    /// How often each situation came about.
    #[must_use]
    pub fn met(&self) -> &BTreeMap<&'static str, usize> {
        &self.met
    }

    /// What a core device is in the group as the group owner knows it; none for a device it does not know of.
    #[must_use]
    pub fn role_of(&self, device: usize) -> Option<Role> {
        let is_the_device = |member: &Member| member.device == device;
        match &self.copied {
            Some((_, copy)) if *copy == device => Some(Role::Copy),
            Some((copied, _)) if is_the_device(copied) => Some(Role::CopiedMember),
            _ if self.removed.iter().any(is_the_device) => Some(Role::RemovedDevice),
            _ => self.group.role_of(device),
        }
    }

    /// Every core device with its key reference, for the account of a run.
    #[must_use]
    pub fn named_devices(&self) -> Vec<NamedDevice> {
        self.core_devices().into_iter().map(|member| (member.device, member.reference)).collect()
    }

    /// The key references that the group state names, the host's among them.
    #[must_use]
    pub fn named_keys(&self) -> BTreeSet<Vec<u8>> {
        let members = self.members().into_iter().map(|member| member.reference().to_vec());
        members.chain([self.group.host.reference.clone()]).collect()
    }

    fn meet(&mut self, situation: &'static str) {
        let times = self.met.entry(situation).or_default();
        *times = times.saturating_add(1);
    }

    /// The core devices that the group state names, the host among them, and those removed.
    fn core_devices(&self) -> Vec<Member> {
        let host = self.group.captured_host.is_none().then_some(&self.group.host);
        host.into_iter().chain(&self.group.members).chain(&self.removed).cloned().collect()
    }

    /// The core devices that run and have not stopped, whether the group owner has removed them or has not admitted
    /// them yet.
    fn living(&self, world: &mut World) -> Vec<Member> {
        let devices = self.core_devices().into_iter().chain(self.arriving.iter().cloned());
        devices.filter(|member| lives(world, member.device)).collect()
    }

    /// The core group members that no attacker holds a copy of and that have not stopped.
    fn honest_members(&self, world: &mut World) -> Vec<Member> {
        let members: Vec<Member> =
            self.group.members.iter().filter(|member| !self.is_copied(member)).cloned().collect();
        members.into_iter().filter(|member| lives(world, member.device)).collect()
    }

    fn is_copied(&self, member: &Member) -> bool {
        self.copied.as_ref().is_some_and(|(copied, _)| copied.reference == member.reference)
    }

    /// The captured devices that the group state names besides the host.
    fn captured_members(&self) -> Vec<CapturedDevice> {
        let is_member =
            |holder: &&CapturedDevice| self.group.captured.iter().any(|member| member.reference == holder.reference);
        self.holders.iter().filter(is_member).cloned().collect()
    }

    /// The captured host, once it holds a group state as host: it issued a certificate of it with it.
    fn certifying_host(&self, world: &mut World) -> Result<Option<CapturedDevice>, Failure> {
        let Some(host) = self.group.captured_host.clone() else { return Ok(None) };
        let state = self.captured()?.command(world, &host, "state", [])?;
        Ok((state.get("host") == Some(&Value::Bool(true))).then_some(host))
    }

    /// The devices the group state names besides the host.
    fn members(&self) -> Vec<Acting> {
        let core = self.group.members.iter().cloned().map(Acting::Core);
        core.chain(self.captured_members().into_iter().map(Acting::Captured)).collect()
    }

    /// Takes one step.
    ///
    /// # Errors
    ///
    /// A device broke a rule of the interface or did otherwise than the text says, or the process of the
    /// captured devices failed.
    pub fn take(&mut self, world: &mut World, test: &str, random: &mut dyn Choices, step: Move) -> Result<(), Failure> {
        if Move::STORIES.contains(&step) {
            self.meet("stories begun");
            if let Some(is_captured) = step.needs_a_captured_host() {
                self.host_of_a_kind(world, test, random, is_captured)?;
            }
        }
        self.begin_step(world, step.storage())?;
        let taken = self.act(world, test, random, step);
        self.storage.take_back(world);
        taken?;
        Ok(world.observe()?)
    }

    fn act(&mut self, world: &mut World, test: &str, random: &mut dyn Choices, step: Move) -> Result<(), Failure> {
        match step {
            Move::Deliver => self.deliver_some(world, random)?,
            Move::Rest => self.rest(world)?,
            Move::Transfer => self.transfer(world, random)?,
            Move::CapturedTransfer => self.captured_transfer(world, random)?,
            Move::NewSession => self.new_session(world, test, random)?,
            Move::PowerFailure => {
                if let Some(member) = one_of(random, &self.living(world)) {
                    self.finish_who_is_in_the_group(world)?;
                    world.lose_power(member.device)?;
                    world.start_device(member.device, Start::default())?;
                }
            }
            Move::NextDeadline => {
                world.advance_to_next_deadline()?;
            }
            Move::Suspension => self.suspension(world, random)?,
            Move::Revocation => self.revocation(world, random)?,
            Move::NextGroupState => {
                let name = one_of(random, &NAMES).unwrap_or_default();
                self.approve(world, test, &[Change::GroupName(name)])?;
            }
            Move::Permission => self.permission(world, test, random)?,
            Move::Removal => self.removal(world, test, random)?,
            Move::Bootstrapping => self.bootstrapping(world, test, false)?,
            Move::LastSessions => self.bootstrapping(world, test, true)?,
            Move::Admission => self.admission(world, test)?,
            Move::OwnerKeyUpdate => {
                update_owner_key_in_flight(world, test, &self.group)?;
                self.forget_the_certificate();
            }
            Move::NewHost => self.new_host(world, test, random)?,
            Move::UpdateAlone => self.update_alone(world)?,
            Move::PassedOnState => self.passed_on_state(world, random)?,
            Move::Replay => self.replay(world, random)?,
            Move::Partition => self.partition(world, random),
            Move::Copy => {
                let is_cut_off = random.chance(1, 2);
                self.copy(world, test, random, is_cut_off)?;
            }
            Move::HeardOfACopy => self.heard_of_a_copy(world, test, random)?,
            Move::RevocationTakenBack => self.revocation_taken_back(world, random)?,
            Move::NewHostNotHeard => self.new_host_not_heard(world, random)?,
            Move::OvertakenPackets => self.overtaken_packets(world, random)?,
            Move::FailingRecord => self.failing_record(world, test, random)?,
            Move::SlowApplication => self.slow_application(world, test, random)?,
            Move::LateAnswers => applications::late_answers(world, random)?,
            Move::LostPackets => self.lost_packets(world, random)?,
            Move::ClosureLeftBehind => self.closure_left_behind(world, test, random)?,
            Move::KeyAdmittedAgain => self.key_admitted_again(world, test, random)?,
            Move::ChangesInARow => self.changes_in_a_row(world, test, random)?,
            Move::SessionEndWithoutRoom => self.session_end_without_room(world, test, random)?,
            Move::InterruptedStartup => self.interrupted_startup(world, test, random)?,
            Move::FailedRequestAgain => self.failed_request_again(world, test, random)?,
            Move::NewDeviceWithoutASeed => self.new_device_without_a_seed(world, test)?,
            Move::LineLearntLate => self.line_learnt_late(world, test, random)?,
            Move::SecondHolderOfANewKey => self.second_holder_of_a_new_key(world, test, random)?,
        }
        Ok(())
    }

    /// Takes what the device cut off sent off the network.
    fn cut(&self, world: &mut World) {
        let Some(cut_off) = self.cut_off else { return };
        let sent: Vec<u64> =
            world.network.in_flight().filter(|message| message.from == cut_off).map(|message| message.id).collect();
        for id in sent {
            world.network.take(id);
        }
    }

    /// The network delivers a few messages, as its faults say.
    fn deliver_some(&self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        for _ in 0..=random.below(MOST_MESSAGES_OF_A_STEP) {
            self.cut(world);
            if world.network.is_empty() {
                break;
            }
            world.step()?;
        }
        Ok(())
    }

    /// The network delivers all it holds, as its faults say.
    fn rest(&self, world: &mut World) -> Result<(), Failure> {
        for _ in 0..REST_STEPS {
            self.cut(world);
            if world.network.is_empty() {
                return Ok(());
            }
            world.step()?;
        }
        Err(Failure::from(format!("the network does not come to rest in {REST_STEPS} messages")))
    }

    /// The sender is a ready device, if there is one: another is refused. Some of the transfers go on.
    fn transfer(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        // One that no group state names yet is refused every receiver.
        let is_new = !self.arriving.is_empty() && random.chance(1, 4);
        let living = if is_new { self.arriving.clone() } else { self.living(world) };
        let living: Vec<Member> = living.into_iter().filter(|member| lives(world, member.device)).collect();
        let mut shows = |member: &Member, is_so: fn(&cpb_core_state) -> bool| {
            state_of(world, member.device).is_ok_and(|state| is_so(&state))
        };
        let in_a_group: Vec<Member> = living
            .into_iter()
            .filter(|member| shows(member, |state| state.role != cpb_role::CPB_ROLE_OUTSIDE))
            .collect();
        let ready: Vec<Member> =
            in_a_group.iter().filter(|member| shows(member, |state| state.ready)).cloned().collect();
        let Some(sender) = one_of(random, if ready.is_empty() { &in_a_group } else { &ready }) else { return Ok(()) };
        let mut receivers: Vec<Vec<u8>> = self.core_devices().into_iter().map(|member| member.reference).collect();
        receivers.extend(self.holders.iter().map(|holder| holder.reference.clone()));
        receivers.retain(|reference| *reference != sender.reference);
        if let Some(receiver) = one_of(random, &receivers) {
            if !random.chance(1, LEFT_OPEN_ONE_IN) {
                send_a_transfer(world, sender.device, &receiver)?;
            } else if begin_a_transfer(world, sender.device, &receiver)? {
                self.meet(LEFT_OPEN);
            }
        }
        Ok(())
    }

    fn captured_transfer(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        let pairs = self.captured_pairs(world, |_| true)?;
        let Some((sender, receiver)) = one_of(random, &pairs) else { return Ok(()) };
        self.captured_transfer_between(world, &sender, &receiver)
    }

    /// A transfer of two data packets of which the first is sent, so that the transfer goes on.
    fn captured_transfer_between(
        &mut self,
        world: &mut World,
        sender: &CapturedDevice,
        receiver: &Member,
    ) -> Result<(), Failure> {
        const LENGTH: i128 = 2;
        const NOT_THE_LAST: i128 = 0;
        for (type_name, field, value) in [
            ("SetupPacketContent", "max_transfer_length", LENGTH),
            ("DataPacketContent", "end_of_transfer", NOT_THE_LAST),
        ] {
            let content = Content::honest(type_name, json::object([(field, Value::Number(value))]));
            let packet = sealed(world, &self.captured()?, sender, &receiver.reference, content)?;
            put_in_flight(world, sender, receiver, packet);
        }
        self.meet("transfers of a captured device");
        Ok(())
    }

    /// The captured devices for which `is_wanted` and the living core devices, two by two, that hold the keys of
    /// a pipe with each other.
    fn captured_pairs(
        &self,
        world: &mut World,
        is_wanted: impl Fn(&CapturedDevice) -> bool,
    ) -> Result<Vec<(CapturedDevice, Member)>, Failure> {
        let mut pairs = Vec::new();
        let living = self.living(world);
        for holder in self.holders.iter().filter(|holder| is_wanted(holder)) {
            for member in &living {
                if holds_pipe_with(world, &self.captured()?, holder, &member.reference)? {
                    pairs.push((holder.clone(), member.clone()));
                }
            }
        }
        Ok(pairs)
    }

    /// The application of a core host that has yet to store a group state with other group members answers what waits,
    /// as before a device may lose its power or the group owner moves the host by its last group copy: that group state
    /// would be lost, and the group owner of a life does not repeat an admission or a removal.
    fn finish_who_is_in_the_group(&self, world: &mut World) -> Result<(), Failure> {
        let host = self.group.host.device;
        let waits = world.devices.get(host).is_some_and(|holder| !holder.store.pending().is_empty());
        if waits && !self.host_names_everyone(world)? {
            world.answer_held_stores(host)?;
        }
        Ok(())
    }

    /// Whether the group state of the host names as many devices as the group owner admitted and did not remove; a
    /// captured host stores what it is given at once.
    fn host_names_everyone(&self, world: &mut World) -> Result<bool, Failure> {
        let host = self.group.host.device;
        let is_powered = world.devices.get(host).is_some_and(cpb_simulator::Device::is_powered);
        if self.group.captured_host.is_some() || !is_powered {
            return Ok(true);
        }
        let (_, held) = world.shown_group_state(host, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED)?;
        let named = self.group.members.len().saturating_add(self.group.captured.len()).saturating_add(1);
        Ok(held.is_none_or(|held| usize::from(held.line_count) == named))
    }

    fn new_session(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        let core = self.living(world).into_iter().map(Acting::Core);
        let devices: Vec<Acting> = core.chain(self.holders.iter().cloned().map(Acting::Captured)).collect();
        match one_of(random, &devices) {
            Some(Acting::Core(member)) => self.new_session_of(world, test, random, member.device)?,
            Some(Acting::Captured(holder)) => {
                self.captured()?.command(world, &holder, "start_session", [])?;
            }
            None => {}
        }
        Ok(())
    }

    /// The core at `device` begins a session. One that refuses it for want of room holds what it held, and half of
    /// the time its application answers what waits and begins the session then (`refused_session`).
    pub(super) fn new_session_of(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
        device: usize,
    ) -> Result<(), Failure> {
        const SECTION: &str = "api.md 5.2, 10";
        let before = session_shown(&state_of(world, device)?);
        let call = world.start_session(device)?;
        if !is_refused_session(&call) {
            return Ok(());
        }
        self.meet("sessions refused for want of room");
        let after = session_shown(&state_of(world, device)?);
        step(world, test, SECTION, &format!("a refused session changes nothing: {before}"), &after, before == after)?;
        if random.chance(1, 2) {
            applications::catches_up(world, device)?;
            let call = world.start_session(device)?;
            step_ok(world, test, SECTION, call)?;
        }
        Ok(())
    }

    fn suspension(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        let Some(member) = one_of(random, &self.members()) else { return Ok(()) };
        if self.group.captured_host.is_none() {
            return Ok(suspend_or_cancel(world, random, self.group.host.device, member.reference())?);
        }
        let reference = member.reference().to_vec();
        if !self.suspended.remove(&reference) {
            self.suspended.insert(reference);
        }
        self.certify(world)
    }

    /// A captured host takes the key revocations back more often than it adds one.
    fn revocation(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        if self.certifying_host(world)?.is_none() {
            return Ok(());
        }
        if !self.revoked.is_empty() && random.chance(2, 3) {
            self.revoked.clear();
            self.meet("revocations taken back");
        } else if let Some(member) = one_of(random, &self.members()) {
            self.revoked.insert(member.reference().to_vec());
            self.meet("revocations");
        }
        self.certify(world)
    }

    /// The captured host issues its next certificate with the suspensions and revocations of now.
    fn certify(&mut self, world: &mut World) -> Result<(), Failure> {
        let Some(host) = self.certifying_host(world)? else { return Ok(()) };
        let named: Vec<Vec<u8>> = self.members().iter().map(|member| member.reference().to_vec()).collect();
        let of = |lines: &BTreeSet<Vec<u8>>| {
            let devices = lines.iter().filter(|line| named.contains(*line)).map(|line| bytes_change(line)).collect();
            json::object([("devices", Value::Array(devices))])
        };
        let changes = json::object([("suspended", of(&self.suspended)), ("revoked", of(&self.revoked))]);
        self.captured()?.command(world, &host, "certify", [("changes", changes)])?;
        Ok(())
    }

    /// The first certificate of a group state of a captured host names no line.
    fn forget_the_certificate(&mut self) {
        self.suspended.clear();
        self.revoked.clear();
    }

    fn approve(&mut self, world: &mut World, test: &str, changes: &[Change<'_>]) -> Result<(), Failure> {
        approve_in_flight(world, test, &self.group, changes)?;
        self.forget_the_certificate();
        Ok(())
    }

    fn permission(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        let members = self.members();
        let (sender, receiver) = (one_of(random, &members), one_of(random, &members));
        let (Some(sender), Some(receiver)) = (sender, receiver) else { return Ok(()) };
        if sender == receiver {
            return Ok(());
        }
        let allowed = random.chance(2, 3);
        self.approve(
            world,
            test,
            &[Change::Permission { sender: sender.reference(), receiver: receiver.reference(), allowed }],
        )
    }

    fn removal(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        let Some(member) = one_of(random, &self.members()) else { return Ok(()) };
        let is_core = matches!(member, Acting::Core(_));
        let is_copy = matches!(&member, Acting::Core(member) if self.is_copied(member));
        let is_needed = is_core && !is_copy && self.honest_members(world).len() <= LEAST_CORE_MEMBERS;
        if is_needed || self.taken_out >= MOST_REMOVED {
            return Ok(());
        }
        self.taken_out = self.taken_out.saturating_add(1);
        self.approve(world, test, &[Change::Remove(member.reference())])?;
        self.group.captured.retain(|other| other.reference != member.reference());
        self.group.members.retain(|other| other.reference != member.reference());
        if let Acting::Core(member) = member {
            self.removed.push(member);
        }
        self.meet("removals");
        Ok(())
    }

    /// The core host issues a bootstrapping code for the new device that will propose `name`, and its application keeps
    /// that name as the note of the code (api.md 7.2); none if the codes of moves before took every place, for new
    /// devices that the host answered not (format 8.2).
    fn code_of_the_host(&mut self, world: &mut World, test: &str, name: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let host = self.group.host.device;
        let (call, issued) = manage::once_its_seed_is_written(world, host, |world| {
            Ok(world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?)
        })?;
        if call.status == cpb_status::CPB_STATUS_CAPACITY && may_have_no_place_left(world, host) {
            self.meet("bootstrapping codes without a place");
            return Ok(None);
        }
        step_ok(world, test, "api.md 7.2, format 8.1", call)?;
        let call = world.set_code_note(host, issued.code_id, name)?;
        step_ok(world, test, "api.md 7.2", call)?;
        Ok(Some(issued.code))
    }

    /// A new device begins with a code of the host, `with_few_sessions` before the largest boot count or not.
    fn bootstrapping(&mut self, world: &mut World, test: &str, with_few_sessions: bool) -> Result<(), Failure> {
        if self.added >= MOST_ADDED {
            return Ok(());
        }
        self.added = self.added.saturating_add(1);
        let name = format!("later member {}", self.added);
        let code = if let Some(host) = &self.group.captured_host {
            let issued = self.captured()?.command(world, host, "issue_code", [])?;
            bytes_of(&issued, "code")?
        } else {
            let Some(code) = self.code_of_the_host(world, test, name.as_bytes())? else { return Ok(()) };
            code
        };
        let device = new_device(world, test, &name, self.group.suite)?;
        if with_few_sessions {
            let record = kept_record_near_the_largest_boot_count(test, self.group.suite)?;
            start_near_the_largest_boot_count(world, test, device, record)?;
            self.near_their_last_session.push(device);
            self.meet("devices with few sessions left");
        }
        let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
        self.arriving.push(Member { device, key, reference, line: 0, name: name.clone().into_bytes() });
        let call = world.start_bootstrapping(device, &code, name.as_bytes())?;
        step_ok(world, test, "api.md 7.2, format 8.2", call)
    }

    /// Each admission request of a core host has the note kept with its code, whatever became of the host since.
    fn has_its_notes(&mut self, world: &World, test: &str, requests: &[AdmissionRequest]) -> Result<(), Failure> {
        if self.group.captured_host.is_some() || requests.is_empty() {
            return Ok(());
        }
        has_the_notes(world, test, requests)?;
        self.meet("notes that came back with an admission request");
        Ok(())
    }

    /// The group owner admits the devices whose requests the host holds, with permissions among all group
    /// members as before and between them and each new one.
    fn admission(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        let requests = held_admission_requests(world, &self.group)?;
        self.has_its_notes(world, test, &requests)?;
        let is_named = |key: &[u8]| {
            let named = self.group.members.iter().chain(&self.group.captured).chain(&self.removed);
            named.chain([&self.group.host]).any(|member| member.key == key)
        };
        let is_admitted = |request: &AdmissionRequest| {
            !is_named(&request.device_key) && !self.copied_before_admitted.contains(&request.device)
        };
        let requests: Vec<_> = one_for_each_device(requests).into_iter().filter(is_admitted).collect();
        if requests.is_empty() {
            return Ok(());
        }
        let mut lines = Vec::new();
        if self.group.captured_host.is_some() {
            let added: Vec<_> = requests
                .iter()
                .map(|request| (request.device_key.clone(), request.proposed_display_name.clone()))
                .collect();
            approve_on_captured_host(world, &self.group, manage::admission_changes(&added))?;
            // The lines a captured host gives are not kept: no test of a life reads them.
            lines.extend(requests.into_iter().map(|request| (0, request)));
        } else {
            let host = self.group.host.device;
            let call = world.draft_begin(host)?;
            step_ok(world, test, "api.md 8.3", call)?;
            let others: Vec<Vec<u8>> = self.members().iter().map(|member| member.reference().to_vec()).collect();
            for request in requests {
                let name = &request.proposed_display_name;
                let (call, line) = world.draft_add_member(host, Some(&request.code_number), name)?;
                step_ok(world, test, "api.md 8.3", call)?;
                for other in &others {
                    let (found, of_the_other) = world.draft_find_member(host, other)?;
                    step_ok(world, test, "api.md 8.3", found)?;
                    for (sender, receiver) in [(line, of_the_other), (of_the_other, line)] {
                        /// The receivers of a permission that names one device.
                        const ONE_RECEIVER: u16 = 1;
                        let call = world.draft_set_permissions(host, sender, receiver, ONE_RECEIVER, true)?;
                        step_ok(world, test, "api.md 8.3", call)?;
                    }
                }
                lines.push((usize::from(line), request));
            }
            let call = manage::approve_draft(world, &self.group, host)?;
            step_ok(world, test, "api.md 8.3, format 11.3", call)?;
        }
        let admitted = add_admitted(world, &mut self.group, lines)?;
        self.arriving.retain(|device| admitted.iter().all(|member| member.device != device.device));
        self.forget_the_certificate();
        self.meet("admissions");
        Ok(())
    }

    /// The group members that the group owner can make the host.
    fn candidates(&self, world: &mut World) -> Result<Vec<Acting>, Failure> {
        let mut candidates = Vec::new();
        for member in self.honest_members(world) {
            let is_named = state_of(world, member.device)?.role == cpb_role::CPB_ROLE_MEMBER;
            let goes_on = !self.near_their_last_session.contains(&member.device);
            let can_be_one = can_host(world, member.device) && self.with_few_outputs != Some(member.device);
            if is_named && goes_on && can_be_one {
                candidates.push(Acting::Core(member));
            }
        }
        candidates.extend(self.captured_in_the_epoch_of_the_owner(world)?.into_iter().map(Acting::Captured));
        Ok(candidates)
    }

    /// The group owner makes a captured device the host, or a core one, if the host is not of that kind; the
    /// former host stays, and everyone hears of the new one.
    fn host_of_a_kind(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
        is_captured: bool,
    ) -> Result<(), Failure> {
        if self.group.captured_host.is_some() == is_captured {
            return Ok(());
        }
        // The group owner signs no second owner key update of the epoch while a core has not finished the first.
        if let Some(device) = manage::waits_with_an_update(world, &self.group)? {
            applications::catches_up(world, device)?;
            self.meet("owner key updates finished before the next host");
        }
        self.reach_all(world);
        self.rest(world)?;
        let mut candidates = self.candidates(world)?;
        candidates.retain(|candidate| matches!(candidate, Acting::Captured(_)) == is_captured);
        if let Some(new_host) = one_of(random, &candidates) {
            self.move_host_to(world, test, &new_host, FormerHost::Stays)?;
            self.rest(world)?;
        } else {
            self.meet("stories without a host of their kind");
        }
        Ok(())
    }

    /// The group owner makes a core or a captured group member the host, and at times removes the former one or
    /// finds the new one cut off.
    fn new_host(&mut self, world: &mut World, test: &str, random: &mut dyn Choices) -> Result<(), Failure> {
        let Some(new_host) = one_of(random, &self.candidates(world)?) else { return Ok(()) };
        let is_needed = self.group.captured_host.is_none() && self.honest_members(world).len() <= LEAST_CORE_MEMBERS;
        let former = if random.chance(1, 4) && !is_needed { FormerHost::Removed } else { FormerHost::Stays };
        if self.move_host_to(world, test, &new_host, former)? && random.chance(1, 3) {
            let participant = match new_host {
                Acting::Core(member) => Participant::Device(member.device),
                Acting::Captured(holder) => Participant::Captured(holder.position),
            };
            self.cut_off_from(world, participant);
        }
        Ok(())
    }

    /// The group owner makes `new_host` the host, unless a core device refuses the last group copy, which may
    /// lag behind the group state it holds, or the copy names other devices than the group owner admitted, since the
    /// former host failed to store the last group state; whether it did.
    fn move_host_to(
        &mut self,
        world: &mut World,
        test: &str,
        new_host: &Acting,
        former: FormerHost,
    ) -> Result<bool, Failure> {
        let before = self.group.host.clone();
        let was_captured = self.group.captured_host.is_some();
        self.finish_who_is_in_the_group(world)?;
        if !self.host_names_everyone(world)? {
            self.meet("moves of the host put off: who is in the group is not stored");
            return Ok(false);
        }
        match new_host {
            Acting::Core(member) => {
                // What the group owner does next on the new host waits for the records of the step before.
                applications::is_slow_no_more(world, member.device)?;
                if !give_last_copy(world, &self.group, member.device)? {
                    return Ok(false);
                }
                update_owner_key_on(world, test, &self.group, member.device)?;
                approve_on_new_host(world, test, &mut self.group, member, former)?;
            }
            Acting::Captured(holder) => {
                move_host_to_captured_in_flight(world, &mut self.group, holder, former)?;
            }
        }
        if former == FormerHost::Removed && !was_captured {
            self.removed.push(before);
        }
        self.forget_the_certificate();
        self.meet(match (was_captured, matches!(new_host, Acting::Captured(_))) {
            (true, true) => "moves from a captured host to a captured one",
            (true, false) => "moves from a captured host to a core one",
            (false, true) => "moves from a core host to a captured one",
            (false, false) => "moves from a core host to a core one",
        });
        Ok(true)
    }

    /// The attacker gives every device but the host the owner key updates that a captured host keeps.
    fn update_alone(&mut self, world: &mut World) -> Result<(), Failure> {
        let Some(host) = self.certifying_host(world)? else { return Ok(()) };
        for update in self.captured()?.updates_kept_by(world, &host)? {
            for holder in self.holders.iter().filter(|holder| **holder != host) {
                self.captured()?.command(world, holder, "pass_epoch", [("update", json::hex(&update))])?;
            }
            for member in self.living(world) {
                world.inject(Participant::Device(member.device), &host.address, update.clone())?;
            }
        }
        self.meet("owner key updates given alone");
        Ok(())
    }

    fn passed_on_state(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        let Some(host) = self.certifying_host(world)? else { return Ok(()) };
        let named: Vec<Vec<u8>> = self.group.members.iter().map(|member| member.reference.clone()).collect();
        let mut pairs = self.captured_pairs(world, |holder| *holder != host)?;
        pairs.retain(|(_, member)| named.contains(&member.reference) && !self.is_copied(member));
        let Some((holder, member)) = one_of(random, &pairs) else { return Ok(()) };
        self.pass_on_state(world, &host, &holder, &member)
    }

    /// `holder` seals to `member` the group state update packet that `host` would send it.
    fn pass_on_state(
        &mut self,
        world: &mut World,
        host: &CapturedDevice,
        holder: &CapturedDevice,
        member: &Member,
    ) -> Result<(), Failure> {
        let held = state_of(world, member.device)?;
        let changes = json::object([
            ("group_state_number", Value::Number(i128::from(held.group_state_number))),
            ("owner_key_updates", Value::Array(Vec::new())),
        ]);
        let content = Content::honest("GroupStateUpdatePacketContent", changes).made_by(host);
        let packet = sealed(world, &self.captured()?, holder, &member.reference, content)?;
        put_in_flight(world, holder, member, packet);
        self.meet("group states of the host passed on by another device");
        Ok(())
    }

    /// The attacker gives a device an earlier message: one the device took a packet from, one of the copy of
    /// the device, or any.
    fn replay(&mut self, world: &mut World, random: &mut dyn Choices) -> Result<(), Failure> {
        let given = match random.below(3) {
            0 => one_of(random, &packets_taken(world)),
            1 => self.message_of_the_copy(world, random),
            _ => None,
        };
        let given = given.or_else(|| self.any_message(world, random));
        let Some((device, message)) = given else { return Ok(()) };
        let envelope = world.seen.iter().find(|envelope| envelope.id == message).cloned();
        let Some(envelope) = envelope.filter(|_| lives(world, device)) else { return Ok(()) };
        world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes)?;
        self.meet("messages given again");
        Ok(())
    }

    fn message_of_the_copy(&self, world: &World, random: &mut dyn Choices) -> Option<(usize, u64)> {
        let (member, copy) = self.copied.as_ref()?;
        let of_the_copy = |from: Participant| from == Participant::Device(*copy);
        let sent: Vec<u64> =
            world.seen.iter().filter(|message| of_the_copy(message.from)).map(|message| message.id).collect();
        one_of(random, &sent).map(|message| (member.device, message))
    }

    /// Any message to any living device: half of the time one of the last ones, and one of each kind as often as
    /// one of another.
    fn any_message(&self, world: &mut World, random: &mut dyn Choices) -> Option<(usize, u64)> {
        let device = one_of(random, &self.living(world))?.device;
        let from = if random.chance(1, 2) { world.seen.len().saturating_sub(RECENT_MESSAGES) } else { 0 };
        let mut of_a_kind: BTreeMap<i64, Vec<u64>> = BTreeMap::new();
        for envelope in world.seen.get(from..).unwrap_or_default() {
            let kind = message_kind(&envelope.bytes).map_or(-1, |kind| i64::from(kind.0));
            of_a_kind.entry(kind).or_default().push(envelope.id);
        }
        let kinds: Vec<Vec<u64>> = of_a_kind.into_values().collect();
        let of_the_kind = one_of(random, &kinds)?;
        Some((device, one_of(random, &of_the_kind)?))
    }

    fn partition(&mut self, world: &mut World, random: &mut dyn Choices) {
        if self.cut_off.is_some() {
            self.reach_all(world);
            return;
        }
        let core = self.living(world).into_iter().map(|member| Participant::Device(member.device));
        let captured = self.holders.iter().map(|holder| Participant::Captured(holder.position));
        let participants: Vec<Participant> = core.chain(captured).collect();
        if let Some(participant) = one_of(random, &participants) {
            self.cut_off_from(world, participant);
        }
    }

    fn cut_off_from(&mut self, world: &mut World, participant: Participant) {
        world.isolated = vec![participant];
        self.cut_off = Some(participant);
        self.meet("devices cut off");
    }

    fn reach_all(&mut self, world: &mut World) {
        world.isolated.clear();
        self.cut_off = None;
    }

    /// A second device starts from the records of a group member, which does not hear of it if `is_cut_off`.
    fn copy(
        &mut self,
        world: &mut World,
        test: &str,
        random: &mut dyn Choices,
        is_cut_off: bool,
    ) -> Result<(), Failure> {
        if self.copied.is_some() {
            return Ok(());
        }
        let arriving: Vec<Member> =
            self.arriving.iter().filter(|device| lives(world, device.device)).cloned().collect();
        let is_new = !arriving.is_empty() && random.chance(1, 3);
        let members = if is_new { arriving } else { self.honest_members(world) };
        if !is_new && members.len() <= LEAST_CORE_MEMBERS {
            return Ok(());
        }
        let Some(member) = one_of(random, &members) else { return Ok(()) };
        if !is_new && state_of(world, member.device)?.role != cpb_role::CPB_ROLE_MEMBER {
            return Ok(());
        }
        if has_no_session_after(world, member.device)? {
            return Ok(());
        }
        if is_cut_off {
            self.cut_off_from(world, Participant::Device(member.device));
        }
        let holder = world.devices.get(member.device).ok_or("no such device")?;
        let (config, records) = (holder.config.clone(), holder.store.clone());
        let copy = world.add_device("copy of a device", config);
        world.restore_records(copy, &records)?;
        let call = world.start_device(copy, Start::default())?;
        step_ok(world, test, "api.md 3.1", call)?;
        self.copied = Some((member, copy));
        self.meet("devices copied");
        Ok(())
    }

    /// The life ends in quiet: the network loses nothing and reaches everyone, storage works, no application is slow,
    /// and the copy of a device has no power.
    fn quiet(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        world.faults = Faults::default();
        self.reach_all(world);
        applications::catch_up(world)?;
        if let Some((_, copy)) = &self.copied {
            world.devices.get_mut(*copy).ok_or("no such device")?.power_off();
        }
        settle_network(world, test)
    }

    /// Every device begins a session, the host first, and hears those of the others.
    fn begin_sessions(&self, world: &mut World, test: &str) -> Result<(), Failure> {
        if let Some(host) = &self.group.captured_host {
            self.captured()?.command(world, host, "start_session", [])?;
            settle_network(world, test)?;
        }
        for holder in self.captured_members() {
            self.captured()?.command(world, &holder, "start_session", [])?;
            settle_network(world, test)?;
        }
        for member in self.living(world) {
            // Hearing the session of another device may have stopped this one.
            if lives(world, member.device) && !has_no_session_after(world, member.device)? {
                let was_removed = holds_its_removal(world, member.device);
                let call = world.start_session(member.device)?;
                if was_removed && call.status == cpb_status::CPB_STATUS_STOPPED {
                    settle_network(world, test)?;
                    has_stopped_after_a_restart(world, test, member.device)?;
                } else {
                    step_ok(world, test, "api.md 3.1, 4.3", call)?;
                    settle_network(world, test)?;
                }
            }
        }
        Ok(())
    }

    /// The group after its random life, in quiet: in the sessions it left every two devices that are to have common
    /// keys have them (`check_common_keys`). Then the group owner lets every group member send to every other,
    /// the host suspends nobody, and every device begins a session; then the core group members that were not
    /// copied are ready in the group state of the host and transfers pass among them.
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn works_again(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        const SECTION: &str = "goals 3, 9; format 7.1, 9.5, 9.6, 9.7";
        self.quiet(world, test)?;
        check_common_keys(world, test)?;
        self.begin_sessions(world, test)?;
        self.link_all(world, test)?;
        settle_network(world, test)?;
        if self.group.captured_host.is_none() {
            for member in self.members() {
                // The device need not be suspended: what the call returns then is not said (api.md 7.1).
                world.cancel_suspension(self.group.host.device, member.reference())?;
                settle_network(world, test)?;
            }
        }
        self.begin_sessions(world, test)?;
        let of_the_host = self.group_state_of_the_host(world)?;
        let mut members = self.honest_members(world);
        for member in self.group.members.iter().filter(|member| !self.is_copied(member)) {
            let state = state_of(world, member.device)?;
            if self.near_their_last_session.contains(&member.device) && state.boot_count == u32::MAX {
                members.retain(|other| other.device != member.device);
                continue;
            }
            let is_with_the_host = (state.epoch, state.group_state_number) == of_the_host;
            let is_ready = state.role == cpb_role::CPB_ROLE_MEMBER && state.ready && !state.suspended;
            step(
                world,
                test,
                SECTION,
                "after the network is whole again and every device began a session, each group member is ready and not \
                 suspended, in the epoch and the group state of the host",
                &format!(
                    "device {}: {}; epoch and group state of the host: {of_the_host:?}",
                    member.device,
                    shown(&state)
                ),
                is_ready && is_with_the_host,
            )?;
        }
        let host = self.group.captured_host.is_none().then_some(&self.group.host);
        let devices: Vec<Member> = host.into_iter().chain(&members).cloned().collect();
        for sender in &devices {
            for receiver in devices.iter().filter(|receiver| receiver.reference != sender.reference) {
                a_transfer_passes(world, test, sender, receiver)?;
            }
        }
        Ok(())
    }

    /// The epoch and the number of the group state that the host holds.
    fn group_state_of_the_host(&self, world: &mut World) -> Result<(u16, u32), Failure> {
        let Some(host) = &self.group.captured_host else {
            let state = state_of(world, self.group.host.device)?;
            return Ok((state.epoch, state.group_state_number));
        };
        let state = self.captured()?.command(world, host, "state", [])?;
        let number = |name: &str| state.get(name).and_then(Value::as_number).ok_or("the host holds no group state");
        let epoch = u16::try_from(number("epoch")?).map_err(|_| "an epoch beyond its field")?;
        let group_state = u32::try_from(number("group_state_number")?).map_err(|_| "a number beyond its field")?;
        Ok((epoch, group_state))
    }

    /// The group owner approves a group state that lets every group member send to every other device.
    fn link_all(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        if self.group.captured_host.is_some() {
            approve_on_captured_host(world, &self.group, manage::admission_changes(&[]))?;
            self.forget_the_certificate();
            return Ok(());
        }
        let members: Vec<Vec<u8>> = self.members().iter().map(|member| member.reference().to_vec()).collect();
        let host = self.group.host.reference.clone();
        let mut changes = Vec::new();
        for sender in &members {
            for receiver in members.iter().chain([&host]).filter(|receiver| *receiver != sender) {
                changes.push(Change::Permission { sender, receiver, allowed: true });
            }
        }
        self.approve(world, test, &changes)
    }

    /// The group owner closes the group after its random life, in quiet: every core device that still runs in it
    /// but the host stops with `CPB_STOP_GROUP_CLOSED` once it has begun a session (goal 10; format 6.6).
    ///
    /// # Errors
    ///
    /// A step did not give what the text says.
    pub fn closes(&mut self, world: &mut World, test: &str) -> Result<(), Failure> {
        self.quiet(world, test)?;
        check_common_keys(world, test)?;
        self.link_all(world, test)?;
        settle_network(world, test)?;
        self.begin_sessions(world, test)?;
        let living = self.living(world).into_iter();
        let members: Vec<Member> =
            living.filter(|member| state_of(world, member.device).is_ok_and(|state| state.ready)).collect();
        for (sender, receiver) in members.iter().zip(members.iter().cycle().skip(1)) {
            if sender.device != receiver.device && begin_a_transfer(world, sender.device, &receiver.reference)? {
                self.meet(LEFT_OPEN);
            }
        }
        settle_network(world, test)?;
        close_group_in_flight(world, test, &self.group)?;
        settle_network(world, test)?;
        for member in self.group.members.iter().filter(|member| !self.is_copied(member)) {
            let state = state_of(world, member.device)?;
            if self.near_their_last_session.contains(&member.device) && state.boot_count == u32::MAX {
                continue;
            }
            step(
                world,
                test,
                "goals, goal 10; format 6.6, 11.3",
                "a group member that is given the group closure of its epoch stops with CPB_STOP_GROUP_CLOSED",
                &format!("device {}: {}", member.device, shown(&state)),
                state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
            )?;
        }
        self.meet("groups closed");
        Ok(())
    }
}

impl Acting {
    fn reference(&self) -> &[u8] {
        match self {
            Self::Core(member) => &member.reference,
            Self::Captured(holder) => &holder.reference,
        }
    }
}

/// One of `things`, at random; none of none.
fn one_of<Thing: Clone>(random: &mut dyn Choices, things: &[Thing]) -> Option<Thing> {
    things.get(pick(random, things.len())).cloned()
}

/// Whether a device has power and has not stopped.
fn lives(world: &mut World, device: usize) -> bool {
    let is_powered = world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered);
    is_powered && state_of(world, device).is_ok_and(|state| state.role != cpb_role::CPB_ROLE_STOPPED)
}

/// Whether the records of a device say that the group owner removed it: it stores that before it tells its application,
/// and after a loss of power in between it has stopped before it tells (api.md 3.3).
fn holds_its_removal(world: &World, device: usize) -> bool {
    let holds = |holder: &cpb_simulator::Device| {
        holder.store.records().any(|(name, _)| name.kind == cpb_record_kind::CPB_RECORD_REMOVED.0)
    };
    world.devices.get(device).is_some_and(holds)
}

/// A removed device that returned `CPB_STATUS_STOPPED` before it told that it stopped tells it next.
fn has_stopped_after_a_restart(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let state = state_of(world, device)?;
    step(
        world,
        test,
        "api.md 3.3, 7.4",
        "a removed device that lost its power before it reported CPB_EVENT_STOPPED returns CPB_STATUS_STOPPED from \
         cpb_core_start_session, and then stops with CPB_STOP_REMOVED",
        &format!("device {device}: {}", shown(&state)),
        state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED,
    )
}

/// Whether a device is in the session under the largest boot count: it can begin no other (format 13.2).
fn has_no_session_after(world: &mut World, device: usize) -> Result<bool, Failure> {
    Ok(state_of(world, device)?.boot_count == u32::MAX)
}

/// What a device shows, for a result line.
fn shown(state: &cpb_core_state) -> String {
    format!(
        "role {:?}, stop reason {:?}, ready {}, suspended {}, epoch {}, group state {}, waits for owner key updates {}",
        state.role,
        state.stop_reason,
        state.ready,
        state.suspended,
        state.epoch,
        state.group_state_number,
        state.waits_for_owner_key_updates
    )
}

/// A captured device sends a core device a packet it sealed.
fn put_in_flight(world: &mut World, sender: &CapturedDevice, receiver: &Member, packet: Vec<u8>) {
    let destination = Destination::Device { key_reference: receiver.reference.clone(), address: Vec::new() };
    let outputs = CapturedOutputs { transmits: vec![(destination, packet)], events: Vec::new() };
    world.take_captured_outputs(sender.position, outputs);
}

/// The packets of transfers that a device took, each with the device and the number of its message.
fn packets_taken(world: &World) -> Vec<(usize, u64)> {
    let mut taken = Vec::new();
    for (place, entry) in world.history.iter().enumerate() {
        let (Participant::Device(device), Happening::Delivered { id, .. }) = (entry.participant, &entry.happening)
        else {
            continue;
        };
        let after = world.history.get(place.saturating_add(1)..).unwrap_or_default();
        if is_taken(&what_followed(after, entry.participant)) {
            taken.push((device, *id));
        }
    }
    taken
}

/// A transfer of one core device to another arrives.
///
/// # Errors
///
/// It did not, or a device broke a rule of the interface.
pub fn a_transfer_passes(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<(), Failure> {
    let mark = world.mark();
    send_a_transfer(world, sender.device, &receiver.reference)?;
    settle_network(world, test)?;
    let taker = Participant::Device(receiver.device);
    let count =
        |kind: cpb_event_kind| world.events_since(taker, mark).iter().filter(|event| event.kind == kind).count();
    let opened = count(cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
    let accepted = count(cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED);
    let calls: Vec<Call> = world.calls_since(Participant::Device(sender.device), mark).into_iter().copied().collect();
    step(
        world,
        test,
        "goals 3, 9; format 9.5",
        "in quiet a transfer from a ready device to another that the group state permits arrives whole",
        &format!(
            "from device {} to device {}: {opened} transfers opened, {accepted} data packets taken; calls of the \
             sender: {calls:?}",
            sender.device, receiver.device
        ),
        opened == 1 && accepted == DATA_PACKETS,
    )
}

/// The data packets of a transfer of `send_a_transfer`.
const DATA_PACKETS: usize = 2;

/// The calls since `mark` that returned a status the text does not give them: those that `admits` does not
/// give in a running group, except `CPB_STATUS_STOPPED` of a device that has stopped (`reason_of_a_stop`).
#[must_use]
pub fn unlawful_calls(world: &World, mark: usize, admits: impl Fn(&str, cpb_status) -> bool) -> Vec<String> {
    let mut stopped = BTreeSet::new();
    let mut found = Vec::new();
    for (place, entry) in world.history.iter().enumerate() {
        let Participant::Device(device) = entry.participant else { continue };
        let after = world.history.get(place.saturating_add(1)..).unwrap_or_default();
        if reason_of_a_stop(entry, after).is_some() {
            stopped.insert(device);
        }
        match &entry.happening {
            Happening::Call(call) | Happening::Delivered { call, .. } if place >= mark => {
                let is_of_a_stopped = stopped.contains(&device) && call.status == cpb_status::CPB_STATUS_STOPPED;
                let is_put_off = is_refused_session(call) && had_no_place_left(world, place, device);
                if !is_of_a_stopped && !is_put_off && !admits(call.function, call.status) {
                    found.push(format!("device {device}: {} returned {:?}", call.function, call.status));
                }
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_simulator::device::{Call, DeviceConfig};
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening, RecordMark};
    use cpb_simulator::{Participant, Random, World};
    use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_status, cpb_stop_reason};

    use super::{Life, Move, faults_of_a_life, next_move, unlawful_calls};
    use crate::{Failure, life_cycle_suite};

    const TEST: &str = "tests/conformance/src/lives.rs::lives_of_captured_devices_alone_go_on_and_end_in_quiet";
    /// Twice as many as there are stories: chance says which one a life has.
    const LIVES: u64 = 2 * Move::STORIES.len() as u64;
    const STEPS: usize = 150;
    const CAPTURED_ALONE: usize = 4;

    /// A former host that lost its power while it deleted its host records, after the record of its removal, gives
    /// that it stopped at its next start, deletes the rest and only then reports the stop. Without that record and
    /// that report it may not.
    #[test]
    fn a_removed_former_host_may_stop_before_it_reports_it() {
        const SEED: u64 = 1;
        const MARK: RecordMark = RecordMark { length: 1, hash: 1 };
        let removed = RecordName { kind: cpb_record_kind::CPB_RECORD_REMOVED.0, index: 0 };
        let hosted = RecordName { kind: cpb_record_kind::CPB_RECORD_HOSTED_GROUP.0, index: 1 };
        let call = |function, status| Happening::Call(Call { function, status });
        let start = || call("cpb_core_start_session", cpb_status::CPB_STATUS_STOPPED);
        let deletes = || Happening::StoreAsked { store_id: 1, name: hosted, record: None };
        let confirms = || call("cpb_core_confirm_store", cpb_status::CPB_STATUS_OK);
        let held = |names: &[RecordName]| Happening::RecordsHeld(names.iter().map(|name| (*name, MARK)).collect());
        let told = Happening::Event(Event {
            kind: cpb_event_kind::CPB_EVENT_STOPPED,
            state_version: 0,
            detail: EventDetail::Stopped { reason: cpb_stop_reason::CPB_STOP_REMOVED.0 },
        });
        let found = |happenings: Vec<Happening>| {
            let mut world = World::new(SEED);
            world.add_device("former host", DeviceConfig::new(life_cycle_suite()));
            let of_the_device = |happening| Entry { time: 0, participant: Participant::Device(0), happening };
            world.history.extend(happenings.into_iter().map(of_the_device));
            unlawful_calls(&world, 0, |_, status| status == cpb_status::CPB_STATUS_OK).len()
        };
        let both = [hosted, removed];
        assert_eq!(found(vec![held(&both), start(), deletes(), confirms(), told.clone()]), 0);
        assert_eq!(found(vec![held(&both), start(), deletes(), Happening::PowerLost]), 0);
        assert_eq!(found(vec![held(&[hosted]), start(), deletes(), confirms(), told]), 0);
        assert_eq!(found(vec![held(&[hosted]), start(), deletes(), confirms()]), 1);
    }

    /// The moves that need no core.
    #[test]
    fn lives_of_captured_devices_alone_go_on_and_end_in_quiet() -> Result<(), Failure> {
        let mut met = BTreeSet::new();
        for seed in 0..LIVES {
            let mut world = World::new(seed);
            let mut random = Random::new(seed);
            let mut life = Life::begin(&mut world, TEST, life_cycle_suite(), true, (0, CAPTURED_ALONE))?;
            world.faults = faults_of_a_life(&mut random);
            let story = super::one_of(&mut random, &Move::STORIES).ok_or("no story")?;
            for step in 0..STEPS {
                let next = next_move(&mut random, &Move::OPTIONAL, story);
                // These moves make a new core device.
                if [Move::Bootstrapping, Move::LastSessions, Move::KeyAdmittedAgain].contains(&next) {
                    continue;
                }
                life.take(&mut world, TEST, &mut random, next)
                    .map_err(|failure| format!("seed {seed}, step {step} ({next:?}): {}", failure.0))?;
            }
            if seed % 2 == 0 {
                life.works_again(&mut world, TEST)?;
            } else {
                life.closes(&mut world, TEST)?;
            }
            met.extend(life.met().keys().copied());
        }
        let expected = [
            "devices cut off",
            "former hosts in the epoch of a new one that was not heard",
            "groups closed",
            "moves from a captured host to a captured one",
            "owner key updates given alone",
            "removals",
            "revocations",
            "revocations taken back",
            "store faults planned",
            "stories begun",
            "stories without a host of their kind",
            "stories without a second captured device in the epoch",
        ];
        assert_eq!(met.into_iter().collect::<Vec<_>>(), expected);
        Ok(())
    }
}
