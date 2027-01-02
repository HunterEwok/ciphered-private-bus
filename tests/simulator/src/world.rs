// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The simulation: devices, group owners, the network, the time and the faults, all chosen from one seed
//! (api.md 11.3). A test drives it step by step or lets it run; every input and output goes into
//! the history, from which a failed run is told and repeated.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, Library, cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_role, cpb_signing_key,
    cpb_status,
};

use crate::captured::{CapturedDevices, CapturedOutputs, CapturedSlot};
use crate::device::{Call, Device, DeviceConfig, Outputs, StoreRequest};
use crate::flow::MOST_BYTES_BEFORE_QUIET;
use crate::interface::{Destination, Event, Lent, LogRecord, SignatureRequest, Violation};
use crate::network::{Envelope, Network, Participant};
use crate::owner::{GivenUpdate, GroupOwner, GroupStateOrder, OwnerAnswer, OwnerKeyPair};
use crate::random::{Choices, Random};
use crate::storage::{AfterPowerLoss, Operation, Pending, Record, RecordName};

/// Where the kind of a message stands in its bytes (format 3.1).
const KIND_OFFSET: usize = 2;
/// The part size of messages and records the simulator gives whole.
pub const WHOLE: usize = usize::MAX;
/// The position of the most recent address of a device in `cpb_core_get_peer_address`.
const MOST_RECENT_ADDRESS: u32 = 0;
/// A failed write is confirmed with this code of the platform unless a test chooses another.
pub const DEFAULT_STORAGE_FAILURE_CODE: i32 = -5;
/// The code given with a write that was made (`cpb.h`, `cpb_core_confirm_store`).
const NO_PLATFORM_CODE: i32 = 0;
/// The most store requests of a device that fail before it is quiet: a core that asks again each time at once
/// would never be.
const MOST_FAILURES_WITHOUT_QUIET: usize = 64;
/// How many senders of the last messages an exchange without end is told with.
const SENDERS_TOLD: usize = 4;
/// With this variable set to 1, a store request for a record whose earlier request is not confirmed breaks a
/// rule of the interface in every world.
pub const ONE_STORE_REQUEST_VARIABLE: &str = "CPB_CHECK_ONE_STORE_REQUEST";

/// What a device did with a message given quietly (`World::inject_quietly`).
#[derive(Clone, Debug)]
pub struct QuietDelivery {
    /// The call of `receive`.
    pub call: Call,
    /// The checks its log records named, in order.
    pub checks: Vec<cpb_sys::cpb_check>,
    /// Whether it did anything else: a message, an event, a write or a signature request.
    pub more: bool,
    /// The messages it sent, in order.
    pub transmits: Vec<crate::interface::Transmit>,
    /// Whether it reported an event, asked for a write or asked for a signature.
    pub changed: bool,
}

/// What a device shows of the key of another one (`cpb_peer_state`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyShown {
    /// The key reference of the other device.
    pub device: Vec<u8>,
    /// Whether the group state certificate in force revokes the key.
    pub revoked: bool,
    /// Whether the device holds evidence that the key is copied.
    pub copied: bool,
}

/// What happened, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Happening {
    /// A call into the library and its status.
    Call(Call),
    /// `cpb_core_handle_timeout`, called as soon as the poll functions had nothing more, since the deadline was not
    /// later than the time (api.md 3.2). What the core gave before and after it follows.
    ToldAtOnce {
        /// The call.
        call: Call,
        /// Whether the core gave more after it.
        gives_more: bool,
    },
    /// An event of a core.
    Event(Event),
    /// A log record.
    Log(LogRecord),
    /// A core in debug mode gave the log record of a step.
    Step(LogRecord),
    /// What the layer above a core did (`crate::device::Layer`), or a call into it, as it tells it.
    Layer(String),
    /// What `cpb_core_get_peer` shows of the keys of other devices at the moment a device was polled whose
    /// application leaves the events in the core.
    KeysShown(Vec<KeyShown>),
    /// A message put in flight.
    Sent {
        /// Its number.
        id: u64,
        /// Its length.
        length: usize,
    },
    /// A message given to a participant, and the status of the call.
    Delivered {
        /// Its number.
        id: u64,
        /// The status `receive` returned.
        call: Call,
    },
    /// A step a captured device took, as its driver describes it.
    CapturedEvent(String),
    /// A message dropped by the network.
    Dropped {
        /// Its number.
        id: u64,
    },
    /// A second copy of a message put in flight by the network; it is not among the messages seen.
    Repeated {
        /// The number of the copy.
        id: u64,
        /// The number of the message copied.
        copied: u64,
    },
    /// A store request the core made.
    StoreAsked {
        /// The request.
        store_id: u32,
        /// The record it names.
        name: RecordName,
        /// The record to write; none for a deletion.
        record: Option<RecordMark>,
    },
    /// A store request the application does not answer yet.
    StoreWaits {
        /// The request.
        store_id: u32,
    },
    /// The application answers store requests one after another, and takes what the core gives only after the last.
    AnswersStores {
        /// How many.
        requests: usize,
    },
    /// What became of a store request that waited when the power failed.
    StoreAfterPowerLoss {
        /// The request.
        store_id: u32,
        /// Whether it was carried out.
        left: AfterPowerLoss,
    },
    /// A store request was carried out, and the core is told that it failed.
    CarriedOutYetFailed {
        /// The request.
        store_id: u32,
    },
    /// A core began with so many places for its outputs.
    Places(u32),
    /// The records the application holds at a startup and gives back.
    RecordsHeld(Vec<(RecordName, RecordMark)>),
    /// A store request answered: written or failed.
    Stored {
        /// The request.
        store_id: u32,
        /// Whether the write succeeded.
        written: bool,
    },
    /// A signature request, which a key store answered or held.
    SignatureRequest {
        /// The request.
        request_id: u32,
        /// The message the signature is for.
        message_kind: cpb_message_kind,
        /// Which key signs.
        signing_key: cpb_signing_key,
        /// Its public key.
        public_key: Vec<u8>,
    },
    /// A message a core gave to its application and to nobody else (`CPB_DESTINATION_APPLICATION`).
    GivenToApplication {
        /// Its length.
        length: usize,
    },
    /// What a successful command of the application did to a transfer that goes out; it follows what the core gave
    /// after the command.
    OutgoingTransfer {
        /// The key reference of the receiver.
        receiver: Vec<u8>,
        /// The transfer number.
        number: u32,
        /// What the command did.
        step: TransferStep,
    },
    /// The power failed.
    PowerLost,
    /// The device was given an older copy of its records, or the records of another device: its
    /// key is in the adversary's hands from then on.
    RecordsRestored,
    /// The group owner signed a group state: a device took the owner signature it had
    /// asked for, or the test signed with a key store it holds.
    OwnerSignedGroupState {
        /// Its epoch and number.
        order: GroupStateOrder,
    },
}

/// What a command of the application does to a transfer that it sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferStep {
    /// `cpb_core_open_transfer`.
    Opened,
    /// `cpb_core_send_data` of the packet marked last.
    LastPacketSent,
    /// `cpb_core_cancel_transfer`.
    Cancelled,
}

/// One entry of the history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The time.
    pub time: u64,
    /// Who.
    pub participant: Participant,
    /// What.
    pub happening: Happening,
}

/// What tells one record from another without its bytes, of which some are secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordMark {
    /// Its length.
    pub length: usize,
    /// A hash of its bytes, the same for the same bytes.
    pub hash: u64,
}

impl RecordMark {
    fn of(record: &Record) -> Self {
        let mut hasher = DefaultHasher::new();
        record.bytes.hash(&mut hasher);
        Self { length: record.bytes.len(), hash: hasher.finish() }
    }
}

/// How the application answers store requests. Whatever it says, a request waits while an earlier one for the
/// same record does, so that an earlier write never replaces a later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorePolicy {
    /// One write in this many fails; 0 for none.
    pub failure_one_in: u64,
    /// One in this many of the requests that fail is carried out all the same: the application holds the new record,
    /// or the one to delete no more, and the core is told that the request failed (api.md 5.2); 0 for none.
    pub carried_out_one_in: u64,
    /// The code of the platform a failed write is confirmed with.
    pub underlying_code: i32,
    /// Whether requests wait for the test to answer them, so that the power can fail between a
    /// request and its confirmation.
    pub hold: bool,
    /// One request in this many waits as with `hold`, while the others are answered; 0 for none.
    pub wait_one_in: u64,
}

impl Default for StorePolicy {
    fn default() -> Self {
        Self {
            failure_one_in: 0,
            carried_out_one_in: 0,
            underlying_code: DEFAULT_STORAGE_FAILURE_CODE,
            hold: false,
            wait_one_in: 0,
        }
    }
}

/// What goes wrong with one store request, a write or a deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreFault {
    /// It fails and is confirmed with `CPB_STATUS_STORAGE_FAILED`.
    Fails,
    /// The power of the device fails before it is carried out; the device starts again from its records.
    PowerLostBefore,
    /// The power of the device fails once it is carried out and before the core learns of it; the device starts
    /// again from its records.
    PowerLostAfter,
    /// The power of the device fails once every other request that waits with it is carried out, and it is not:
    /// the application may take them in any order. The device starts again from its records.
    PowerLostBeforeItAlone,
    /// It fails, and the power of the device fails once that many of the requests it makes after it are carried
    /// out and confirmed, or once it makes none; the device starts again from its records.
    FailsAndPowerIsLost {
        /// How many requests it still makes.
        after: u64,
    },
    /// It is carried out and yet confirmed with `CPB_STATUS_STORAGE_FAILED`: the application holds the new record, or
    /// the one to delete no more.
    FailsYetIsCarriedOut,
    /// The same, and the power of the device fails as with `FailsAndPowerIsLost`.
    FailsYetIsCarriedOutAndPowerIsLost {
        /// How many requests it still makes.
        after: u64,
    },
    /// The power of the device fails once some of the requests that wait with it, and it if that is one of them,
    /// are carried out: the application may take them in any order. The device starts again from its records.
    PowerLostWith {
        /// A bit for each request that is carried out: the lowest for this one, the next for the one after it.
        carried_out: u8,
    },
}

/// One word, by which `StoreFault::named` finds it.
impl std::fmt::Display for StoreFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FailsAndPowerIsLost { after: u64::MAX } => formatter.write_str("FailsAndPowerIsLostAtRest"),
            Self::FailsAndPowerIsLost { after } => write!(formatter, "FailsAndPowerIsLostAfter{after}"),
            Self::FailsYetIsCarriedOutAndPowerIsLost { after: u64::MAX } => {
                formatter.write_str("FailsYetIsCarriedOutAndPowerIsLostAtRest")
            }
            Self::FailsYetIsCarriedOutAndPowerIsLost { after } => {
                write!(formatter, "FailsYetIsCarriedOutAndPowerIsLostAfter{after}")
            }
            Self::PowerLostWith { carried_out } => write!(formatter, "PowerLostWith{carried_out:#b}"),
            Self::Fails
            | Self::FailsYetIsCarriedOut
            | Self::PowerLostBefore
            | Self::PowerLostAfter
            | Self::PowerLostBeforeItAlone => {
                write!(formatter, "{self:?}")
            }
        }
    }
}

impl StoreFault {
    /// The way of the name that `Display` gives it, if one of those at a store request has it.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        let with_others = (0..=u8::MAX).map(|carried_out| Self::PowerLostWith { carried_out });
        Self::EACH_REQUEST
            .into_iter()
            .chain(Self::CARRIED_OUT)
            .chain(with_others)
            .find(|fault| fault.to_string() == name)
    }

    /// The ways in which any one store request goes wrong. After one that failed the device goes on with those it
    /// does not need it for, so that its power may fail when some of them are done; it asks for none before
    /// `u64::MAX` of them.
    pub const EACH_REQUEST: [Self; 8] = [
        Self::Fails,
        Self::PowerLostBefore,
        Self::PowerLostAfter,
        Self::PowerLostBeforeItAlone,
        Self::FailsAndPowerIsLost { after: 1 },
        Self::FailsAndPowerIsLost { after: u64::MAX },
        Self::FailsYetIsCarriedOutAndPowerIsLost { after: 1 },
        Self::FailsYetIsCarriedOutAndPowerIsLost { after: u64::MAX },
    ];

    /// The ways in which a request fails and is carried out all the same. Without a loss of power the core asks for
    /// it again, unless the group has changed since.
    pub const CARRIED_OUT: [Self; 3] = [
        Self::FailsYetIsCarriedOut,
        Self::FailsYetIsCarriedOutAndPowerIsLost { after: 1 },
        Self::FailsYetIsCarriedOutAndPowerIsLost { after: u64::MAX },
    ];

    /// The ways in which a request that fails is not carried out and the power takes requests that wait, and the ones
    /// in which one of the next three requests alone is carried out. A step of a written life gives the number of its
    /// place: a new one goes elsewhere.
    pub const WAYS: [Self; 9] = [
        Self::Fails,
        Self::PowerLostBefore,
        Self::PowerLostAfter,
        Self::PowerLostBeforeItAlone,
        Self::FailsAndPowerIsLost { after: 1 },
        Self::FailsAndPowerIsLost { after: u64::MAX },
        Self::PowerLostWith { carried_out: 0b10 },
        Self::PowerLostWith { carried_out: 0b100 },
        Self::PowerLostWith { carried_out: 0b1000 },
    ];

    /// The faults at the first of `waiting` requests asked for at once that, with `EACH_REQUEST` at each of
    /// them, leave every choice among them carried out: those leave the first few, and all but one.
    #[must_use]
    pub fn choices_among(waiting: usize) -> Vec<Self> {
        let waiting = u32::try_from(waiting).unwrap_or(u32::MAX).min(u8::BITS);
        let is_left_out = |carried_out: u8| {
            let are_the_first = carried_out.trailing_ones() == carried_out.count_ones();
            are_the_first || carried_out.count_ones().saturating_add(1) == waiting
        };
        (0..=u8::MAX)
            .take_while(|carried_out| u8::BITS.saturating_sub(carried_out.leading_zeros()) <= waiting)
            .filter(|carried_out| !is_left_out(*carried_out))
            .map(|carried_out| Self::PowerLostWith { carried_out })
            .collect()
    }

    /// What the power leaves of a request that waits when it fails, of the one the fault meets and of the one
    /// `after` places after it; none if the power does not fail at the request.
    fn left_by_the_power(self, after: u32) -> Option<AfterPowerLoss> {
        let is_carried_out = match self {
            Self::PowerLostBefore => false,
            Self::PowerLostAfter => after == 0,
            Self::PowerLostBeforeItAlone => after != 0,
            Self::PowerLostWith { carried_out } => carried_out.checked_shr(after).unwrap_or(0) & 1 == 1,
            Self::Fails
            | Self::FailsAndPowerIsLost { .. }
            | Self::FailsYetIsCarriedOut
            | Self::FailsYetIsCarriedOutAndPowerIsLost { .. } => return None,
        };
        Some(if is_carried_out { AfterPowerLoss::New } else { AfterPowerLoss::Old })
    }

    /// Whether the core is told that the request failed though it was carried out.
    const fn is_carried_out_all_the_same(self) -> bool {
        matches!(self, Self::FailsYetIsCarriedOut | Self::FailsYetIsCarriedOutAndPowerIsLost { .. })
    }

    /// Whether the core is told that the request failed.
    const fn is_told(self) -> bool {
        matches!(self, Self::Fails | Self::FailsAndPowerIsLost { .. }) || self.is_carried_out_all_the_same()
    }
}

/// The power of a device fails after more of its requests, because one failed before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PowerCutDue {
    device: usize,
    after: u64,
}

/// A fault of one store request of a run, and what it met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannedFault {
    /// The number of the request among all that the devices of the run make and the application answers, from 0
    /// where the count was last set (`World::stores_answered`).
    pub request: u64,
    /// What goes wrong with it.
    pub fault: StoreFault,
}

/// A fault of the next store request for a record of one kind, wherever it comes among the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFault {
    /// The devices of which one makes the request.
    pub devices: Vec<usize>,
    /// The kind of the record.
    pub kind: cpb_record_kind,
    /// Whether the request is a deletion.
    pub is_deletion: bool,
    /// What goes wrong with it.
    pub fault: StoreFault,
}

/// A store request that a planned fault met.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetFault {
    /// The device that made it.
    pub device: usize,
    /// The record it names.
    pub name: RecordName,
    /// Whether it is a deletion.
    pub is_deletion: bool,
}

/// What the network does to the messages a run delivers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// One message in this many is dropped; 0 for none.
    pub drop_one_in: u64,
    /// One message in this many is delivered twice; 0 for none.
    pub duplicate_one_in: u64,
    /// Whether messages are delivered in a random order rather than the order sent.
    pub reorder: bool,
    /// What it does to the display name packets beside that.
    pub names: NamePackets,
}

/// What the network does to the packets that bring a display name (format 9.15), on which nothing else depends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NamePackets {
    /// The same as to every message.
    #[default]
    AsOthers,
    /// It loses them all.
    Lost,
    /// It loses one in three, repeats one in three, and lets others overtake them.
    Disturbed,
}

impl NamePackets {
    /// One of the three, half of the time that of every message.
    pub fn chosen(random: &mut dyn Choices) -> Self {
        const CASES: u64 = 4;
        const LOST: u64 = 2;
        const DISTURBED: u64 = 3;
        match random.below(CASES) {
            LOST => Self::Lost,
            DISTURBED => Self::Disturbed,
            _ => Self::AsOthers,
        }
    }
}

/// One in this many display name packets is lost where they are disturbed, and one in this many repeated.
const DISTURBED_ONE_IN: u64 = 3;
/// The header of a packet and the tag of its seal (format 9.1), which are as long in every cipher suite.
const PACKET_BESIDE_ITS_CONTENT: usize = 35;
/// The content of a display name packet without the bytes of the name (format 6.3, 9.15).
const CONTENT_BESIDE_THE_NAME: usize = 39;
/// The longest display name that the tests give where they tell these packets from others: with a longer one the
/// packet may be as long as the shortest line packet.
const LONGEST_NAME_TOLD_APART: usize = 71;

/// How a signer answers a signature request of a key held outside the library (api.md 5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The signature.
    Supply(Vec<u8>),
    /// The signature will not come.
    Cancel,
    /// Not now; the request waits.
    Hold,
}

/// What settles the network in place of `World::run_messages`: a test that chooses the order of the events itself.
pub trait EventOrder: std::fmt::Debug {
    /// Lets the messages in flight and what follows them happen, without moving the time.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface, or the network never went quiet.
    fn settle(&mut self, world: &mut World) -> Result<(), String>;

    /// Whether a message reached a device before an earlier one of the same sender.
    fn has_overtaken(&self) -> bool;
}

/// The key store outside the library.
pub trait Signer: std::fmt::Debug {
    /// Answers a request of `participant`.
    fn answer(&mut self, participant: Participant, request: &SignatureRequest) -> Answer;
}

/// A signer that holds every request until the test answers it.
#[derive(Clone, Copy, Debug, Default)]
pub struct HoldingSigner;

impl Signer for HoldingSigner {
    fn answer(&mut self, _participant: Participant, _request: &SignatureRequest) -> Answer {
        Answer::Hold
    }
}

/// A message the world delivered: to whom, from which address, and who put it in flight.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Heard {
    /// Who was given it.
    pub recipient: Participant,
    /// The address it came from.
    pub address: Vec<u8>,
    /// Who put it in flight: the attacker for a message given by `inject`.
    pub origin: Participant,
}

/// How a device starts (api.md 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// Whether the platform gives random bytes, and how many.
    pub entropy: usize,
    /// For a device without records: make its device key in this suite.
    pub generate_key: Option<cpb_cipher_suite>,
    /// The part size in which records are given back.
    pub record_part: usize,
    /// The order in which records are given back.
    pub record_order: RecordOrder,
    /// Whether the application polls the core and answers what it gives after each record, as after every
    /// input (api.md 3.2), and not only once it has given back all of them.
    pub polls_between_records: bool,
    /// How many of the records, the first in that order, are given back; `World::give_back` gives the others.
    pub first_records: usize,
}

impl Default for Start {
    fn default() -> Self {
        Self {
            entropy: CPB_MIN_ENTROPY_LENGTH as usize,
            generate_key: None,
            record_part: WHOLE,
            record_order: RecordOrder::FromTheSeed,
            polls_between_records: false,
            first_records: WHOLE,
        }
    }
}

/// The order in which the application gives back the records at a startup: api.md 3.1 allows any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOrder {
    /// An order drawn from the seed of the run.
    FromTheSeed,
    /// The order of the names.
    ByName,
    /// The reverse of the order of the names.
    Reversed,
    /// The order of the names, but with the record at this place in it before all others.
    First(usize),
    /// The order of the names, but with the record at this place in it after all others.
    Last(usize),
}

/// A check run after every step of a run, with the world as it is then: what a test holds to of
/// the whole run, beside what it checks itself.
pub trait Observer: std::fmt::Debug {
    /// How many packets it held a device to take so far: a run that gave none that a device has to take shows
    /// nothing about that.
    fn packets_owed(&self) -> usize {
        0
    }

    /// How many of the other packets given to a device each condition kept from being owed, by a name of it.
    fn packets_not_owed(&self) -> BTreeMap<&'static str, usize> {
        BTreeMap::new()
    }

    /// An observer that goes on from here in another run (`World::begun_again`); none if it cannot.
    fn again(&self) -> Option<Box<dyn Observer>> {
        None
    }

    /// Looks at the world after a step; an error ends the run.
    ///
    /// # Errors
    ///
    /// What the observer holds to does not hold.
    fn after_step(&mut self, world: &mut World) -> Result<(), String>;

    /// What a run that ended well is still put to when its world is dropped, if anything; an error fails the
    /// test (`World`, `Drop`).
    fn ending(&self) -> Option<Ending> {
        None
    }
}

/// The last checks of a run, with its observer in place.
pub type Ending = Box<dyn FnOnce(&mut World) -> Result<(), String>>;

/// A setup packet or a data packet of a transfer that a device sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferPacket {
    /// The position of the sender.
    pub sender: usize,
    /// The key reference of the receiver.
    pub receiver: Vec<u8>,
    /// The number of the transfer.
    pub transfer_number: u32,
    /// The number of the data packet, or `SETUP_PACKET_NUMBER`.
    pub packet_number: u32,
    /// Whether it carries the end-of-transfer flag.
    pub is_last: bool,
}

/// The number of the setup packet of a transfer (format 9.5).
pub const SETUP_PACKET_NUMBER: u32 = 0;

/// The simulation.
#[derive(Debug)]
pub struct World {
    /// The seed every choice comes from.
    pub seed: u64,
    /// The time, in milliseconds of the simulation's monotonic clock.
    pub now: u64,
    /// The devices.
    pub devices: Vec<Device>,
    /// The libraries of the devices that name none, in turns: the first device has the first one. With none, every
    /// device has the library that the program links.
    pub libraries: Vec<Library>,
    /// The group owners, each with the keys of its group.
    pub owners: Vec<GroupOwner>,
    /// The owner key update each group owner, by its position, gave last and has not heard of since.
    pub updates_given: BTreeMap<usize, GivenUpdate>,
    /// The messages in flight.
    pub network: Network,
    /// Everything that happened.
    pub history: Vec<Entry>,
    /// How store requests are answered.
    pub store_policy: StorePolicy,
    /// The kinds of record whose writes and deletions stay unconfirmed, each with its device: the
    /// writes of everything else are answered as `store_policy` says.
    pub left_unconfirmed: Vec<(usize, cpb_record_kind)>,
    /// The devices whose store requests all wait for the test to answer them, as with `StorePolicy::hold`, while
    /// those of the others are answered.
    pub stores_held: Vec<usize>,
    /// Whether a store request for a record whose earlier request is not confirmed breaks a rule of the
    /// interface; as `ONE_STORE_REQUEST_VARIABLE` says when the world is made.
    pub one_store_request_for_a_record: bool,
    /// The kinds of record whose deletions fail, each with its device: the record stays, and the deletion is
    /// confirmed with `CPB_STATUS_STORAGE_FAILED`.
    pub kept_at_deletion: Vec<(usize, cpb_record_kind)>,
    /// The kinds of records of which each write of a device fails.
    pub fails_at_write: Vec<(usize, cpb_record_kind)>,
    /// How many deletions have failed because of `kept_at_deletion`.
    pub kept_deletions: usize,
    /// How many store requests failed since the device that asked was last quiet.
    failures_without_quiet: usize,
    /// What the network does in `run`.
    pub faults: Faults,
    /// The key store outside the library, for every key no group owner of the world holds.
    pub signer: Box<dyn Signer>,
    /// The messages the cores gave to their application, in order, each with the device that gave it.
    pub given_to_application: Vec<(usize, Vec<u8>)>,
    /// Signature requests that wait for the test: those a key store holds.
    pub held_signatures: Vec<(Participant, SignatureRequest)>,
    /// The requests to sign a group state so far: who asked, the request and the epoch and
    /// number of the group state.
    group_states_to_sign: Vec<(Participant, u32, GroupStateOrder)>,
    /// The next deadline of each device, by position.
    pub deadlines: Vec<Option<u64>>,
    /// Every message put in flight, in order, as the attacker who owns the network saw it, to
    /// repeat it later or deliver it elsewhere.
    pub seen: Vec<Envelope>,
    /// The packets that `open_transfer` and `send_data` put in flight, by the number of the message.
    pub transfer_packets: BTreeMap<u64, TransferPacket>,
    /// The messages that the network made as copies, by number, and the message in `seen` that each copies.
    copied_messages: BTreeMap<u64, u64>,
    /// The messages, by number, that someone was given with other bytes than those put in flight.
    pub changed: BTreeSet<u64>,
    /// Participants the network does not reach: a message for them is not delivered to them,
    /// though the attacker may still give it to them with `deliver_to` or `inject`.
    pub isolated: Vec<Participant>,
    /// The check run after every step, if any (`observe`).
    pub observer: Option<Box<dyn Observer>>,
    /// The captured devices, which the test runs itself.
    pub captured: Vec<CapturedSlot>,
    /// Who was delivered a message from which address, and who put that message in flight.
    pub heard: BTreeSet<Heard>,
    /// Participants whose outputs the application does not poll until the test lets it: their
    /// queues fill (api.md 6.1). `settle` leaves them as they are.
    pub unpolled: Vec<Participant>,
    /// How many messages `inject_quietly` gave, none of which the history shows.
    pub quiet_deliveries: u64,
    /// What answers the messages given to the captured devices.
    pub captured_devices: Option<Box<dyn CapturedDevices>>,
    /// What says in which order the events happen when the network settles; none for the order of the messages.
    pub event_order: Option<Box<dyn EventOrder>>,
    random: Random,
    /// What the network does with the messages in `step`, if a test gives it choices of their own: `random` then
    /// has no part in it.
    pub network_random: Option<Random>,
    /// The one store request that is to go wrong, until it is made.
    pub planned_fault: Option<PlannedFault>,
    /// The one store request for a record of a kind that is to go wrong, until it is made.
    pub planned_record_fault: Option<RecordFault>,
    /// The request that the last planned fault met.
    pub met_fault: Option<MetFault>,
    /// Where in the history that was.
    pub met_fault_at: usize,
    /// What a planned fault still brings.
    power_cut_due: Option<PowerCutDue>,
    /// How many store requests the application answered; a test may set it back to 0.
    pub stores_answered: u64,
    /// How often a device lost its power and started again at once: what its core asked for before is gone.
    power_cuts: u64,
    /// The devices that lost a write or a deletion since they started.
    failed_since_a_start: BTreeSet<usize>,
    /// The number of the first of the store requests that a device made at once, as `stores_answered` counts, and
    /// how many they were; a test may empty it.
    pub asked_at_once: Vec<(u64, usize)>,
    /// Whether a check of the run failed (`note_a_failure`).
    has_failed: Cell<bool>,
    /// Whether the run was put to the ending of its observer.
    has_ended: bool,
    /// The random values of owner keys and of their confirmations. They have a generator of their own, so
    /// that the group owner takes nothing for them from the choices a seed gives a run.
    owner_key_random: Random,
}

/// The public key of `epoch` among `keys`, one for each epoch from the first.
fn key_at(keys: &[OwnerKeyPair], epoch: u16) -> Result<Vec<u8>, String> {
    let pair = keys.get(usize::from(epoch)).ok_or_else(|| format!("no key of epoch {epoch}"))?;
    Ok(pair.public_key.clone())
}

/// A run that ended well is put to the ending of its observer: a test need not ask for it, and no test
/// leaves it out. A run in which a check failed or a rule of the interface was broken has none.
impl Drop for World {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let ended = self.end();
        crate::times::world_ends();
        if let Err(failure) = ended {
            std::panic::panic_any(failure);
        }
    }
}

impl World {
    /// An empty world for `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            now: 0,
            devices: Vec::new(),
            libraries: Vec::new(),
            owners: Vec::new(),
            updates_given: BTreeMap::new(),
            network: Network::new(),
            history: Vec::new(),
            store_policy: StorePolicy::default(),
            left_unconfirmed: Vec::new(),
            stores_held: Vec::new(),
            one_store_request_for_a_record: std::env::var(ONE_STORE_REQUEST_VARIABLE).is_ok_and(|value| value == "1"),
            kept_at_deletion: Vec::new(),
            fails_at_write: Vec::new(),
            kept_deletions: 0,
            failures_without_quiet: 0,
            faults: Faults::default(),
            signer: Box::new(HoldingSigner),
            given_to_application: Vec::new(),
            held_signatures: Vec::new(),
            group_states_to_sign: Vec::new(),
            deadlines: Vec::new(),
            seen: Vec::new(),
            isolated: Vec::new(),
            observer: None,
            captured: Vec::new(),
            heard: BTreeSet::new(),
            unpolled: Vec::new(),
            transfer_packets: BTreeMap::new(),
            copied_messages: BTreeMap::new(),
            changed: BTreeSet::new(),
            quiet_deliveries: 0,
            captured_devices: None,
            event_order: None,
            random: Random::new(seed),
            network_random: None,
            planned_fault: None,
            planned_record_fault: None,
            met_fault: None,
            met_fault_at: 0,
            power_cut_due: None,
            stores_answered: 0,
            power_cuts: 0,
            failed_since_a_start: BTreeSet::new(),
            asked_at_once: Vec::new(),
            has_failed: Cell::new(false),
            has_ended: false,
            owner_key_random: Random::new(!seed),
        }
    }

    /// Another run that goes on from this one, whose devices all have no power: the same devices with the records
    /// they hold, the same group owners, messages and history, and an observer that knows what this one does. Its
    /// choices follow from `seed`; no key or random value of this run comes again.
    ///
    /// # Errors
    ///
    /// A device has power, the world has captured devices or a key store of a test, or its observer cannot go on
    /// in another run.
    pub fn begun_again(&self, seed: u64) -> Result<Self, String> {
        if !self.captured.is_empty() || self.captured_devices.is_some() || !self.held_signatures.is_empty() {
            return Err("a world with captured devices or signatures that wait does not begin again".to_owned());
        }
        let devices = self.devices.iter().map(Device::without_power).collect::<Result<Vec<Device>, String>>()?;
        let observer = match &self.observer {
            Some(observer) => Some(observer.again().ok_or("the observer cannot go on in another run")?),
            None => None,
        };
        let mut begun = Self::new(seed);
        begun.now = self.now;
        begun.devices = devices;
        begun.owners.clone_from(&self.owners);
        begun.updates_given.clone_from(&self.updates_given);
        begun.network.clone_from(&self.network);
        begun.history.clone_from(&self.history);
        begun.store_policy = self.store_policy;
        begun.left_unconfirmed.clone_from(&self.left_unconfirmed);
        begun.stores_held.clone_from(&self.stores_held);
        begun.kept_at_deletion.clone_from(&self.kept_at_deletion);
        begun.fails_at_write.clone_from(&self.fails_at_write);
        begun.kept_deletions = self.kept_deletions;
        begun.faults = self.faults;
        begun.given_to_application.clone_from(&self.given_to_application);
        begun.group_states_to_sign.clone_from(&self.group_states_to_sign);
        begun.deadlines.clone_from(&self.deadlines);
        begun.seen.clone_from(&self.seen);
        begun.isolated.clone_from(&self.isolated);
        begun.observer = observer;
        begun.heard.clone_from(&self.heard);
        begun.unpolled.clone_from(&self.unpolled);
        begun.transfer_packets.clone_from(&self.transfer_packets);
        begun.copied_messages.clone_from(&self.copied_messages);
        begun.changed.clone_from(&self.changed);
        begun.quiet_deliveries = self.quiet_deliveries;
        begun.random = Random::new(self.random.clone().next_u64() ^ seed);
        begun.owner_key_random = Random::new(self.owner_key_random.clone().next_u64() ^ seed);
        Ok(begun)
    }

    /// Leaves out the ending of the observer: the run had what a test wants of it.
    pub fn leave_out_the_ending(&mut self) {
        self.has_ended = true;
    }

    /// Puts the run to the ending of its observer, once: a world that goes away does so by itself, and a test of
    /// many runs calls it to go on after a failure.
    ///
    /// # Errors
    ///
    /// The ending found a failure.
    pub fn end(&mut self) -> Result<(), String> {
        if self.has_ended || self.has_failed.get() || !self.violations().is_empty() {
            return Ok(());
        }
        self.has_ended = true;
        let ending = self.observer.as_ref().and_then(|observer| observer.ending());
        ending.map_or(Ok(()), |ending| ending(self))
    }

    /// Notes that a check of the run failed: the run has no ending then.
    pub fn note_a_failure(&self) {
        self.has_failed.set(true);
    }

    /// Ends every disturbance the test set up: from now on the network loses nothing and reaches everyone,
    /// every store request is answered and carried out, those that wait included, the application polls every
    /// device, and the signatures that wait for the test are cancelled. A core that gives no state, as one that was
    /// wiped, is taken away.
    ///
    /// # Errors
    ///
    /// A device broke a rule of the interface.
    pub fn calm(&mut self) -> Result<(), String> {
        self.faults = Faults::default();
        self.store_policy = StorePolicy::default();
        self.planned_fault = None;
        self.planned_record_fault = None;
        self.power_cut_due = None;
        self.isolated.clear();
        self.left_unconfirmed.clear();
        self.stores_held.clear();
        self.kept_at_deletion.clear();
        self.fails_at_write.clear();
        self.unpolled.clear();
        for (position, device) in self.devices.iter_mut().enumerate() {
            device.leaves_events = false;
            device.leaves_transmits = false;
            device.leaves_signature_requests = false;
            if !device.gives_a_state() {
                device.power_off();
                if let Some(deadline) = self.deadlines.get_mut(position) {
                    *deadline = None;
                }
            }
        }
        let powered: Vec<usize> = (0..self.devices.len())
            .filter(|position| self.devices.get(*position).is_some_and(Device::is_powered))
            .collect();
        for position in &powered {
            self.answer_held_stores(*position)?;
        }
        for (participant, request) in std::mem::take(&mut self.held_signatures) {
            if powered.iter().any(|position| Participant::Device(*position) == participant) {
                self.cancel_signature(participant, request.request_id)?;
            }
        }
        Ok(())
    }

    /// Runs the observer, if there is one, on the world as it is now. The simulator runs it after
    /// every step of a run, after a time is told and after a message is given.
    ///
    /// # Errors
    ///
    /// The observer found what it holds to broken.
    pub fn observe(&mut self) -> Result<(), String> {
        let Some(mut observer) = self.observer.take() else {
            return Ok(());
        };
        let result = observer.after_step(self);
        self.observer = Some(observer);
        result
    }

    /// Gives a device without power the records `copy`: an older copy of its own, or those of
    /// another device (api.md 5.2 forbids both; the result is a copied key).
    ///
    /// # Errors
    ///
    /// The device does not exist.
    pub fn restore_records(&mut self, position: usize, copy: &crate::storage::RecordStore) -> Result<(), String> {
        self.device(position)?.store.restore(copy);
        self.log(Participant::Device(position), Happening::RecordsRestored);
        Ok(())
    }

    /// Notes that the group owner signed the group state of the epoch and number `order` with a key
    /// store outside the devices of the world (`Happening::OwnerSignedGroupState`). The entry stands
    /// under the attacker, the place of the test itself, which holds the key store.
    pub fn owner_signed_group_state(&mut self, order: GroupStateOrder) {
        self.log(Participant::Attacker, Happening::OwnerSignedGroupState { order });
    }

    /// The generator of the run, for choices a test makes itself.
    pub fn random(&mut self) -> &mut Random {
        &mut self.random
    }

    pub(crate) fn log(&mut self, participant: Participant, happening: Happening) {
        self.history.push(Entry { time: self.now, participant, happening });
    }

    /// Adds a captured device with the key reference of its device key; gives its position. The
    /// test runs it through `captured_devices`.
    pub fn add_captured(&mut self, name: &str, key_reference: &[u8]) -> usize {
        let position = self.captured.len();
        let address = format!("captured-{position}").into_bytes();
        self.captured.push(CapturedSlot { name: name.to_owned(), address, key_reference: key_reference.to_vec() });
        position
    }

    /// Puts in flight what a captured device sends and keeps the steps it took in the history.
    pub fn take_captured_outputs(&mut self, position: usize, outputs: CapturedOutputs) {
        let participant = Participant::Captured(position);
        let address = self.captured.get(position).map(|slot| slot.address.clone()).unwrap_or_default();
        for (destination, bytes) in outputs.transmits {
            self.put_in_flight(participant, &address, destination, bytes);
        }
        for event in outputs.events {
            self.log(participant, Happening::CapturedEvent(event));
        }
    }

    /// The steps a captured device took since `mark`, in order.
    #[must_use]
    pub fn captured_events_since(&self, position: usize, mark: usize) -> Vec<&str> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == Participant::Captured(position))
            .filter_map(|entry| match &entry.happening {
                Happening::CapturedEvent(event) => Some(event.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Adds a device without power and records; gives its position.
    pub fn add_device(&mut self, name: &str, mut config: DeviceConfig) -> usize {
        let position = self.devices.len();
        let turn = position.checked_rem(self.libraries.len()).unwrap_or_default();
        config.library = config.library.or_else(|| self.libraries.get(turn).copied());
        let address = format!("device-{position}");
        self.devices.push(Device::new(name, address.as_bytes(), config));
        self.deadlines.push(None);
        position
    }

    /// Adds a group owner without keys; gives its position.
    pub fn add_owner(&mut self, name: &str, cipher_suite: cpb_cipher_suite) -> usize {
        let position = self.owners.len();
        let address = format!("owner-{position}");
        self.owners.push(GroupOwner::new(name, address.as_bytes(), cipher_suite));
        position
    }

    /// The public confirming key of `epoch` of the group owner at `position`, which is the recovery key of
    /// the epoch before, made now, with every key before it, if the group owner has not made it yet.
    ///
    /// # Errors
    ///
    /// The group owner does not exist, or `cpb_make_owner_key_pair` did not return `CPB_STATUS_OK`.
    pub fn confirming_key(&mut self, position: usize, epoch: u16) -> Result<Vec<u8>, String> {
        while let Some(suite) = self.suite_of_a_missing_key(position, epoch, |owner| &owner.confirming_keys)? {
            let random = self.random.bytes(CPB_MIN_ENTROPY_LENGTH as usize);
            self.owner_at(position)?.confirming_keys.push(OwnerKeyPair::make(suite, &random)?);
        }
        key_at(&self.owner_at(position)?.confirming_keys, epoch)
    }

    /// As `confirming_key`, for the owner key of `epoch`, which signs the group states of that epoch.
    ///
    /// # Errors
    ///
    /// As `confirming_key`.
    pub fn owner_key(&mut self, position: usize, epoch: u16) -> Result<Vec<u8>, String> {
        while let Some(suite) = self.suite_of_a_missing_key(position, epoch, |owner| &owner.owner_keys)? {
            let random = self.owner_key_random.bytes(CPB_MIN_ENTROPY_LENGTH as usize);
            self.owner_at(position)?.owner_keys.push(OwnerKeyPair::make(suite, &random)?);
        }
        key_at(&self.owner_at(position)?.owner_keys, epoch)
    }

    fn owner_at(&mut self, position: usize) -> Result<&mut GroupOwner, String> {
        self.owners.get_mut(position).ok_or_else(|| format!("no group owner {position}"))
    }

    /// The cipher suite of the group owner at `position` while it has no key of `epoch` among `keys`.
    fn suite_of_a_missing_key(
        &mut self,
        position: usize,
        epoch: u16,
        keys: impl Fn(&GroupOwner) -> &Vec<OwnerKeyPair>,
    ) -> Result<Option<cpb_cipher_suite>, String> {
        let owner = self.owner_at(position)?;
        Ok((keys(owner).len() <= usize::from(epoch)).then_some(owner.cipher_suite))
    }

    /// Has a message given to every device, as the group owner has a group closure given (api.md 8.4):
    /// it goes in flight from the address of the group owner.
    ///
    /// # Errors
    ///
    /// The group owner does not exist.
    pub fn send_from_owner(&mut self, position: usize, bytes: Vec<u8>) -> Result<(), String> {
        let owner = self.owners.get(position).ok_or_else(|| format!("no group owner {position}"))?;
        let address = owner.address.clone();
        self.put_in_flight(Participant::Owner(position), &address, Destination::AllDevices, bytes);
        Ok(())
    }

    fn device(&mut self, position: usize) -> Result<&mut Device, String> {
        self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))
    }

    fn called(&mut self, participant: Participant, call: Call) -> Call {
        self.log(participant, Happening::Call(call));
        call
    }

    /// Notes in the history what a test did with the layer above the core of a device
    /// (`Happening::Layer`), and answers what follows.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or broke a rule of the interface.
    pub fn after_layer_call(&mut self, position: usize, line: String) -> Result<(), String> {
        self.log(Participant::Device(position), Happening::Layer(line));
        self.settle(Participant::Device(position))
    }

    /// Records a call made outside the methods of the world, as `core_command` makes them.
    pub(crate) fn record_call(&mut self, participant: Participant, call: Call) {
        self.log(participant, Happening::Call(call));
    }

    /// Starts a device as api.md 3.1 says: `prepare_device`, then `start_session`. Returns the
    /// first call that did not return `CPB_STATUS_OK`, or the start of the session.
    ///
    /// # Errors
    ///
    /// The device does not exist or already has power, or its outputs broke a rule of the interface.
    pub fn start_device(&mut self, position: usize, start: Start) -> Result<Call, String> {
        let call = self.prepare_device(position, start)?;
        if !call.is_ok() {
            return Ok(call);
        }
        self.start_session(position)
    }

    /// Steps 1 to 3 of api.md 3.1: memory and init, random bytes, the records it holds, and a device
    /// key if it holds none and `start` asks for one; then answers its outputs. Returns the first
    /// call that did not return `CPB_STATUS_OK`, or the last call made.
    ///
    /// # Errors
    ///
    /// The device does not exist or already has power, or its outputs broke a rule of the interface.
    pub fn prepare_device(&mut self, position: usize, start: Start) -> Result<Call, String> {
        let participant = Participant::Device(position);
        self.failed_since_a_start.remove(&position);
        let places = self.device(position)?.config.limits.max_queued_outputs;
        self.log(participant, Happening::Places(places));
        let call = self.device(position)?.power_on()?;
        if !self.called(participant, call).is_ok() {
            return Ok(call);
        }
        if start.entropy > 0 {
            let bytes = self.random.bytes(start.entropy);
            let call = self.device(position)?.add_entropy(&bytes)?;
            if !self.called(participant, call).is_ok() {
                return Ok(call);
            }
        }
        let empty = self.device(position)?.store.is_empty();
        let names = self.device(position)?.store.names();
        let store = &self.device(position)?.store;
        let held = store.records().map(|(name, record)| (*name, RecordMark::of(record))).collect();
        self.log(participant, Happening::RecordsHeld(held));
        let mut order = self.record_order(names, start.record_order);
        order.truncate(start.first_records);
        let (last, before) = if start.polls_between_records {
            order
                .split_last()
                .map_or((order.as_slice(), order.as_slice()), |(last, before)| (std::slice::from_ref(last), before))
        } else {
            (order.as_slice(), [].as_slice())
        };
        for name in before {
            let call = self.device(position)?.load_records(start.record_part, std::slice::from_ref(name))?;
            if !self.called(participant, call).is_ok() {
                return Ok(call);
            }
            self.settle(participant)?;
        }
        let call = self.device(position)?.load_records(start.record_part, last)?;
        if !self.called(participant, call).is_ok() {
            return Ok(call);
        }
        if start.polls_between_records {
            self.settle(participant)?;
        }
        if let (true, Some(suite)) = (empty, start.generate_key) {
            return self.make_device_key(position, suite);
        }
        Ok(call)
    }

    /// Gives back the records `names` that a device holds, in that order, and answers its outputs. Returns the
    /// first call that did not return `CPB_STATUS_OK`, or the last call made.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or its outputs broke a rule of the interface.
    pub fn give_back(&mut self, position: usize, names: &[RecordName]) -> Result<Call, String> {
        let participant = Participant::Device(position);
        let call = self.device(position)?.load_records(WHOLE, names)?;
        self.called(participant, call);
        self.settle(participant)?;
        Ok(call)
    }

    /// Makes the device key with `cpb_core_generate_device_key` and answers the outputs. The first
    /// random value of a startup waits for the record of the random seed (api.md 2.5): a call that
    /// gives `CPB_STATUS_SEED_NOT_STORED` is made once more after the record is answered. Returns the
    /// last call made.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or its outputs broke a rule of the interface.
    pub fn make_device_key(&mut self, position: usize, suite: cpb_cipher_suite) -> Result<Call, String> {
        let participant = Participant::Device(position);
        let mut call = self.device(position)?.generate_device_key(suite)?;
        self.called(participant, call);
        self.settle(participant)?;
        if call.status == cpb_status::CPB_STATUS_SEED_NOT_STORED {
            call = self.device(position)?.generate_device_key(suite)?;
            self.called(participant, call);
            self.settle(participant)?;
        }
        Ok(call)
    }

    /// Step 4 of api.md 3.1: starts the session at the time of the world and answers the outputs.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or its outputs broke a rule of the interface.
    pub fn start_session(&mut self, position: usize) -> Result<Call, String> {
        let participant = Participant::Device(position);
        let now = self.now;
        let call = self.device(position)?.start_session(now)?;
        self.called(participant, call);
        self.settle(participant)?;
        Ok(call)
    }

    /// The record names in the order `order` asks for; an order from the seed is a shuffle by the
    /// generator of the run (Fisher and Yates).
    fn record_order(&mut self, mut names: Vec<RecordName>, order: RecordOrder) -> Vec<RecordName> {
        match order {
            RecordOrder::Reversed => names.reverse(),
            RecordOrder::First(place) if place < names.len() => {
                let name = names.remove(place);
                names.insert(0, name);
            }
            RecordOrder::Last(place) if place < names.len() => {
                let name = names.remove(place);
                names.push(name);
            }
            RecordOrder::ByName | RecordOrder::First(_) | RecordOrder::Last(_) => {}
            RecordOrder::FromTheSeed => {
                for last in (1..names.len()).rev() {
                    let bound = u64::try_from(last).unwrap_or(u64::MAX).saturating_add(1);
                    let chosen = usize::try_from(self.random.below(bound)).unwrap_or(0);
                    names.swap(last, chosen);
                }
            }
        }
        names
    }

    /// Everything a device gives now, with the time of the world for the layer above its core.
    fn poll_device(&mut self, position: usize) -> Result<Outputs, String> {
        let now = self.now;
        let device = self.device(position)?;
        device.now = now;
        let polled = device.poll();
        let refused = device.take_refused();
        if let Ok(outputs) = &polled {
            for (call, gives_more) in &outputs.told_at_once {
                let told = Happening::ToldAtOnce { call: *call, gives_more: *gives_more };
                self.log(Participant::Device(position), told);
            }
        }
        if let Some((call, logs)) = refused {
            let participant = Participant::Device(position);
            self.log(participant, Happening::Call(call));
            for record in logs {
                self.log(participant, Happening::Log(record));
            }
        }
        polled
    }

    /// Polls a participant until it is quiet and answers what it gave: messages go in flight,
    /// store requests are answered as `store_policy` says, signature requests go to the signer.
    ///
    /// # Errors
    ///
    /// The participant does not exist or broke a rule of the interface.
    pub fn settle(&mut self, participant: Participant) -> Result<(), String> {
        if self.unpolled.contains(&participant) {
            return Ok(());
        }
        let Participant::Device(position) = participant else {
            return Ok(());
        };
        loop {
            let outputs = self.poll_device(position)?;
            if let Some(slot) = self.deadlines.get_mut(position) {
                *slot = outputs.deadline;
            }
            if self.device(position)?.leaves_events {
                let shown = self.device(position)?.keys_shown()?;
                self.log(participant, Happening::KeysShown(shown));
            }
            let asked = self.take_device_outputs(position, outputs)?;
            let stores = self.answered_at_once(position, asked)?;
            if stores.is_empty() {
                self.failures_without_quiet = 0;
                self.device(position)?.is_quiet_now();
                return self.cut_the_power_if_due(position, true);
            }
            if !self.answer_in_order(participant, &stores)? {
                return Ok(());
            }
        }
    }

    /// Answers store requests of a device one after another; false if a planned fault took its power, after which
    /// it started again and settled: the core that made the rest is gone.
    fn answer_in_order(&mut self, participant: Participant, stores: &[StoreRequest]) -> Result<bool, String> {
        let cuts = self.power_cuts;
        if matches!(participant, Participant::Device(_)) {
            self.asked_at_once.push((self.stores_answered, stores.len()));
            self.log(participant, Happening::AnswersStores { requests: stores.len() });
        }
        for store in stores {
            self.answer_store(participant, store)?;
            if self.power_cuts != cuts {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Those of the store requests a device just made that the application answers at once; the others wait.
    fn answered_at_once(&mut self, position: usize, asked: Vec<StoreRequest>) -> Result<Vec<StoreRequest>, String> {
        let asked_now: Vec<u32> = asked.iter().map(|store| store.store_id).collect();
        let mut waiting = self.device(position)?.store.names_asked_before(&asked_now);
        let mut answered = Vec::new();
        for store in asked {
            if self.is_answered(position, &store, &waiting) {
                answered.push(store);
            } else {
                waiting.push(store.name);
                self.log(Participant::Device(position), Happening::StoreWaits { store_id: store.store_id });
            }
        }
        Ok(answered)
    }

    /// Whether the application answers a store request of a device at once; `waiting` names the records of the
    /// requests made before it that wait.
    fn is_answered(&mut self, position: usize, store: &StoreRequest, waiting: &[RecordName]) -> bool {
        let StorePolicy { hold, wait_one_in, .. } = self.store_policy;
        let is_held = hold || self.stores_held.contains(&position);
        let waits = is_held || (wait_one_in != 0 && self.random.chance(1, wait_one_in));
        !waits
            && !waiting.contains(&store.name)
            && !self.left_unconfirmed.iter().any(|(device, kind)| *device == position && kind.0 == store.name.kind)
    }

    /// Takes what a device gave; gives its store requests, which the application has still to answer. A signature brings
    /// about more of them, and the power may fail at one: then those given here are lost with the core that made them.
    fn take_device_outputs(&mut self, position: usize, outputs: Outputs) -> Result<Vec<StoreRequest>, String> {
        let cuts = self.power_cuts;
        let participant = Participant::Device(position);
        let address = self.devices.get(position).map(|device| device.address.clone()).unwrap_or_default();
        for store in &outputs.stores {
            let record = match &store.operation {
                Operation::Write(record) => Some(RecordMark::of(record)),
                Operation::Delete => None,
            };
            self.log(participant, Happening::StoreAsked { store_id: store.store_id, name: store.name, record });
            if self.one_store_request_for_a_record {
                self.check_no_earlier_request(position, store)?;
            }
        }
        for transmit in outputs.transmits {
            if transmit.destination == Destination::Application {
                self.log(participant, Happening::GivenToApplication { length: transmit.bytes.len() });
                self.given_to_application.push((position, transmit.bytes));
                continue;
            }
            self.check_device_address(position, &transmit.destination, &transmit.bytes)?;
            self.put_in_flight(participant, &address, transmit.destination, transmit.bytes);
        }
        for event in outputs.events {
            self.log(participant, Happening::Event(event));
        }
        for record in outputs.logs {
            self.log(participant, Happening::Log(record));
        }
        for record in outputs.steps {
            self.log(participant, Happening::Step(record));
        }
        for line in outputs.layer {
            self.log(participant, Happening::Layer(line));
        }
        for request in outputs.signature_requests {
            self.ask_signer(participant, request)?;
            if self.power_cuts != cuts {
                return Ok(Vec::new());
            }
        }
        Ok(outputs.stores)
    }

    /// A core asks to write or delete a record only once its earlier request for that record is confirmed
    /// (api.md 5.2). A second one is noted once for each record of a device; the run goes on, since the
    /// application carries the requests out in their order.
    fn check_no_earlier_request(&mut self, position: usize, asked: &StoreRequest) -> Result<(), String> {
        let device = self.device(position)?;
        if device.store.asked_earlier(asked.store_id, asked.name).is_none() {
            return Ok(());
        }
        let RecordName { kind, index } = asked.name;
        let detail = format!("a request for the record {kind:#06x} [{index}], whose earlier request is not confirmed");
        let violation = Violation { function: "cpb_core_poll_store", detail };
        if !device.violations.contains(&violation) {
            device.violations.push(violation);
        }
        Ok(())
    }

    /// A message for one device carries the address the last message of that device came from, or
    /// none (api.md 5.1): an address the sender was never given a message from, or one only other
    /// participants sent from, breaks the rule. A device whose session the sender holds sent it a
    /// message, so there the address is the one `cpb_core_get_peer_address` gives first. A group
    /// member sends a device whose key it keeps as copied nothing but the evidence, to the host (format
    /// 7.3, C.3).
    fn check_device_address(
        &mut self,
        position: usize,
        destination: &Destination,
        message: &[u8],
    ) -> Result<(), String> {
        let Destination::Device { key_reference, address } = destination else {
            return Ok(());
        };
        let sender = Participant::Device(position);
        let device = self.device(position)?;
        let never_given = !address.is_empty() && !device.heard_from.contains(address);
        let is_member = device.state()?.role == cpb_role::CPB_ROLE_MEMBER;
        let peer = device.peer_named(key_reference)?;
        let (latest_call, latest, _) = device.peer_address(key_reference, MOST_RECENT_ADDRESS)?;
        let shown = ShownPeer {
            is_member,
            keeps_key_as_copied: peer.is_some_and(|peer| peer.key_copied),
            is_listed: peer.is_some(),
            latest: (latest_call.status, latest),
        };
        let to_the_host = peer.is_some_and(|peer| peer.is_host);
        let copied = shown.sent_to_a_copied_key(key_reference).filter(|_| !(to_the_host && is_evidence(message)));
        if let Some(violation) = copied {
            return Err(self.broken(sender, violation));
        }
        self.check_origin(sender, "cpb_core_poll_transmit", key_reference, address, never_given)?;
        // An announcement sent back alone goes where the earlier one came from, a message the device did not
        // accept (format 7.3): `check_origin` alone judges its address. Those a host makes itself have no line
        // either; one it sends back is another's.
        let wrong = shown
            .wrong_address(key_reference, address)
            .filter(|_| !(is_bare_announcement(message) && (is_member || self.is_of_another(sender, message))));
        wrong.map_or(Ok(()), |violation| Err(self.broken(sender, violation)))
    }

    /// Whether the announcement `message` was first put in flight by another participant than `sender`, alone or
    /// at the end of an announcement with line (format 7.5).
    fn is_of_another(&self, sender: Participant, message: &[u8]) -> bool {
        let first = self.seen.iter().find(|envelope| envelope.bytes.ends_with(message));
        first.is_some_and(|envelope| envelope.from != sender)
    }

    /// Checks that `address`, unless it is empty, is one from which `sender` was given a message of
    /// the device with `key_reference`, which may have lost its power since, or one the attacker sent
    /// it. `never_given` is whether it was given none at all from there.
    fn check_origin(
        &mut self,
        sender: Participant,
        function: &'static str,
        key_reference: &[u8],
        address: &[u8],
        never_given: bool,
    ) -> Result<(), String> {
        let origins: Vec<Participant> = self
            .heard
            .iter()
            .filter(|heard| heard.recipient == sender && heard.address == address)
            .map(|heard| heard.origin)
            .collect();
        let mut of_that_device = false;
        for origin in &origins {
            of_that_device |= match *origin {
                Participant::Attacker => true,
                Participant::Device(other) => self.devices.get_mut(other).is_some_and(|device| {
                    device.key_reference().is_ok_and(|reference| reference == key_reference)
                        || device.key_references.contains(key_reference)
                }),
                Participant::Captured(other) => {
                    self.captured.get(other).is_some_and(|slot| slot.key_reference == key_reference)
                }
                Participant::Owner(_) => false,
            };
        }
        if !never_given && (origins.is_empty() || of_that_device) {
            return Ok(());
        }
        let detail = format!(
            "a message for the device {key_reference:02x?} carries the address {address:02x?}, from which the sender \
             was given no message of that device"
        );
        Err(self.broken(sender, Violation { function, detail }))
    }

    fn put_in_flight(&mut self, participant: Participant, address: &[u8], destination: Destination, bytes: Vec<u8>) {
        let length = bytes.len();
        let id = self.network.send(participant, address, destination, bytes, self.now);
        if let Some(envelope) = self.network.in_flight().find(|envelope| envelope.id == id) {
            self.seen.push(envelope.clone());
        }
        self.log(participant, Happening::Sent { id, length });
    }

    /// Records a broken rule of the interface at the device that broke it, and gives it as text.
    pub(crate) fn broken(&mut self, participant: Participant, violation: Violation) -> String {
        let (name, violations) = match participant {
            Participant::Device(position) => match self.devices.get_mut(position) {
                Some(device) => (device.name.as_str(), &mut device.violations),
                None => return violation.to_string(),
            },
            Participant::Attacker | Participant::Owner(_) | Participant::Captured(_) => return violation.to_string(),
        };
        let message = format!("{name}: {violation}");
        violations.push(violation);
        message
    }

    /// Every rule of the interface that the library broke in this run, with the device that broke it. A test may pass over the error the simulator gave at that point; the result of its
    /// checks may not.
    #[must_use]
    pub fn violations(&self) -> Vec<String> {
        self.devices
            .iter()
            .flat_map(|device| device.violations.iter().map(|violation| format!("{}: {violation}", device.name)))
            .collect()
    }

    fn ask_signer(&mut self, participant: Participant, request: SignatureRequest) -> Result<(), String> {
        let request_id = request.request_id;
        self.log(
            participant,
            Happening::SignatureRequest {
                request_id,
                message_kind: request.message_kind,
                signing_key: request.signing_key,
                public_key: request.public_key.clone(),
            },
        );
        if let Some(order) = crate::owner::group_state_to_sign(&request) {
            self.group_states_to_sign.push((participant, request_id, order));
        }
        let answer = match self.answer_of_an_owner(&request)? {
            Some(answer) => answer,
            None => self.signer.answer(participant, &request),
        };
        match answer {
            Answer::Hold => self.held_signatures.push((participant, request)),
            Answer::Supply(signature) => self.supply_signature(participant, request.request_id, &signature)?,
            Answer::Cancel => self.cancel_signature(participant, request.request_id)?,
        }
        Ok(())
    }

    /// What the group owner that holds the key `request` names answers; none if no group owner of
    /// the world holds it.
    fn answer_of_an_owner(&mut self, request: &SignatureRequest) -> Result<Option<Answer>, String> {
        let found =
            self.owners.iter().find_map(|owner| owner.key_for(request).map(|pair| (owner.answer, pair.clone())));
        let Some((answer, pair)) = found else {
            return Ok(None);
        };
        Ok(Some(match answer {
            OwnerAnswer::Hold => Answer::Hold,
            OwnerAnswer::Cancel => Answer::Cancel,
            OwnerAnswer::Sign => Answer::Supply(self.owner_signature(&pair, request)?),
        }))
    }

    fn owner_signature(&mut self, pair: &OwnerKeyPair, request: &SignatureRequest) -> Result<Vec<u8>, String> {
        let confirms = request.signing_key == cpb_signing_key::CPB_SIGNING_KEY_CONFIRMING;
        let source = if confirms { &mut self.owner_key_random } else { &mut self.random };
        let random = source.bytes(CPB_MIN_ENTROPY_LENGTH as usize);
        pair.sign(request.cipher_suite, &random, &request.signed_content)
    }

    /// Has the group owner sign a request it held (`OwnerAnswer::Hold`) and answers with it.
    ///
    /// # Errors
    ///
    /// No group owner of the world holds the key of the request, or the device broke a rule of the
    /// interface.
    pub fn sign_held(&mut self, participant: Participant, request: &SignatureRequest) -> Result<(), String> {
        let pair = self.owners.iter().find_map(|owner| owner.key_for(request).cloned());
        let pair = pair.ok_or("no group owner holds the key of the request")?;
        let signature = self.owner_signature(&pair, request)?;
        self.supply_signature(participant, request.request_id, &signature)
    }

    /// Answers a signature request with a signature.
    ///
    /// # Errors
    ///
    /// The participant does not exist or has no power.
    pub fn supply_signature(
        &mut self,
        participant: Participant,
        request_id: u32,
        signature: &[u8],
    ) -> Result<(), String> {
        let call = match participant {
            Participant::Device(position) => {
                let core = self.device(position)?.core()?;
                // SAFETY: the core is live; the signature is valid for the call.
                let status = crate::times::of_library(|| unsafe {
                    cpb_sys::cpb_core_supply_signature(core, request_id, signature.as_ptr(), signature.len())
                });
                Call { function: "cpb_core_supply_signature", status }
            }
            Participant::Attacker | Participant::Owner(_) | Participant::Captured(_) => return Ok(()),
        };
        self.called(participant, call);
        let signed = self
            .group_states_to_sign
            .iter()
            .rev()
            .find_map(|(asked_by, id, order)| ((*asked_by, *id) == (participant, request_id)).then_some(*order));
        if let (true, Some(order)) = (call.is_ok(), signed) {
            self.log(participant, Happening::OwnerSignedGroupState { order });
        }
        self.settle(participant)
    }

    /// Answers a signature request with a cancellation.
    ///
    /// # Errors
    ///
    /// The participant does not exist or has no power.
    pub fn cancel_signature(&mut self, participant: Participant, request_id: u32) -> Result<(), String> {
        let call = match participant {
            Participant::Device(position) => {
                let core = self.device(position)?.core()?;
                // SAFETY: the core is live.
                let status = unsafe { cpb_sys::cpb_core_cancel_signature_request(core, request_id) };
                Call { function: "cpb_core_cancel_signature_request", status }
            }
            Participant::Attacker | Participant::Owner(_) | Participant::Captured(_) => return Ok(()),
        };
        self.called(participant, call);
        self.settle(participant)
    }

    /// Answers one store request: written, or failed one time in `failure_one_in`, or as `kept_at_deletion`
    /// says. The library takes either answer to a request it made (api.md 5.2).
    ///
    /// # Errors
    ///
    /// The participant does not exist or has no power, the library refused the answer, or it asks again at
    /// once each time a request fails and is never quiet; or an earlier request for the same record still waits,
    /// which is an error of the test.
    pub fn answer_store(&mut self, participant: Participant, store: &StoreRequest) -> Result<(), String> {
        if let Participant::Device(position) = participant {
            if let Some(earlier) = self.device(position)?.store.asked_earlier(store.store_id, store.name) {
                return Err(format!(
                    "the test answers the store request {} of {participant:?} before the earlier one {earlier} for the \
                     same record {:?}",
                    store.store_id, store.name
                ));
            }
        }
        let fault = self.fault_of(participant, store);
        if let (Some(fault), Participant::Device(position)) = (fault, participant) {
            if fault.left_by_the_power(0).is_some() {
                // The requests a device makes at once have numbers in a row.
                let left =
                    |pending: u32| pending.checked_sub(store.store_id).and_then(|after| fault.left_by_the_power(after));
                return self.cut_the_power(position, |pending| left(pending).unwrap_or(AfterPowerLoss::Old));
            }
        }
        let is_named = |(device, kind): &(usize, cpb_record_kind)| {
            Participant::Device(*device) == participant && kind.0 == store.name.kind
        };
        let has_failed = fault.is_some_and(StoreFault::is_told)
            || (matches!(store.operation, Operation::Write(_)) && self.fails_at_write.iter().any(is_named));
        let policy = self.store_policy;
        let is_kept = matches!(store.operation, Operation::Delete) && self.kept_at_deletion.iter().any(is_named);
        if is_kept {
            self.kept_deletions = self.kept_deletions.saturating_add(1);
        }
        let written =
            !is_kept && !has_failed && (policy.failure_one_in == 0 || !self.random.chance(1, policy.failure_one_in));
        if !written {
            if let Participant::Device(position) = participant {
                self.failed_since_a_start.insert(position);
            }
            self.failures_without_quiet = self.failures_without_quiet.saturating_add(1);
            if self.failures_without_quiet > MOST_FAILURES_WITHOUT_QUIET {
                return Err(format!(
                    "{participant:?} asked for a write or a deletion again at once after each of \
                     {MOST_FAILURES_WITHOUT_QUIET} that failed, the last of record {:?}",
                    store.name
                ));
            }
        }
        let carried_out_one_in = if is_kept || fault.is_some() { 0 } else { policy.carried_out_one_in };
        let is_carried_out = fault.is_some_and(StoreFault::is_carried_out_all_the_same)
            || (!written && carried_out_one_in > 0 && self.random.chance(1, carried_out_one_in));
        let code = if written { NO_PLATFORM_CODE } else { policy.underlying_code };
        let call = match participant {
            Participant::Device(position) => {
                let device = self.device(position)?;
                if written || is_carried_out {
                    device.store.commit(store.store_id)
                } else {
                    device.store.fail(store.store_id)
                };
                device.confirm_store(store.store_id, written, code)?
            }
            Participant::Attacker | Participant::Owner(_) | Participant::Captured(_) => return Ok(()),
        };
        if is_carried_out {
            self.log(participant, Happening::CarriedOutYetFailed { store_id: store.store_id });
        }
        self.log(participant, Happening::Stored { store_id: store.store_id, written });
        if self.called(participant, call).is_ok() {
            if let (Participant::Device(position), None) = (participant, fault) {
                self.cut_the_power_if_due(position, false)?;
            }
            return Ok(());
        }
        let detail = format!(
            "returned {:?} for the store request {} the library made, written {written}, code {code}",
            call.status, store.store_id
        );
        Err(self.broken(participant, Violation { function: call.function, detail }))
    }

    /// The planned fault, if it is that of this store request, which is counted.
    fn fault_of(&mut self, participant: Participant, store: &StoreRequest) -> Option<StoreFault> {
        let Participant::Device(device) = participant else { return None };
        let number = self.stores_answered;
        self.stores_answered = number.saturating_add(1);
        let is_deletion = matches!(store.operation, Operation::Delete);
        let is_for_the_record = |planned: &mut RecordFault| {
            let is_of_the_kind = planned.kind.0 == store.name.kind && planned.is_deletion == is_deletion;
            is_of_the_kind && planned.devices.contains(&device)
        };
        let by_number = self.planned_fault.take_if(|planned| planned.request == number).map(|planned| planned.fault);
        let by_record = || self.planned_record_fault.take_if(is_for_the_record).map(|planned| planned.fault);
        let fault = by_number.or_else(by_record)?;
        self.met_fault = Some(MetFault { device, name: store.name, is_deletion });
        self.met_fault_at = self.history.len();
        if let StoreFault::FailsAndPowerIsLost { after } | StoreFault::FailsYetIsCarriedOutAndPowerIsLost { after } =
            fault
        {
            self.power_cut_due = Some(PowerCutDue { device, after });
        }
        Some(fault)
    }

    /// Counts a request that `position` made after one that failed, or that it makes none now, `is_quiet`, and
    /// cuts its power if that is due.
    fn cut_the_power_if_due(&mut self, position: usize, is_quiet: bool) -> Result<(), String> {
        let Some(due) = self.power_cut_due.as_mut().filter(|due| due.device == position) else { return Ok(()) };
        due.after = due.after.saturating_sub(1);
        if due.after > 0 && !is_quiet {
            return Ok(());
        }
        self.power_cut_due = None;
        self.cut_the_power(position, |_| AfterPowerLoss::Old)
    }

    /// The power of a device fails; `left` says what is left of each store request that waits, by its number. It
    /// starts again from the records it holds: a host without a group state begins no session and is told the time,
    /// and a device whose records say that it stopped refuses one (api.md 3.1, 8.3).
    fn cut_the_power(&mut self, position: usize, left: impl Fn(u32) -> AfterPowerLoss) -> Result<(), String> {
        self.lose_power_choosing(position, |pending| left(pending.store_id))?;
        self.power_cuts = self.power_cuts.saturating_add(1);
        let mut call = self.prepare_device(position, Start::default())?;
        if call.is_ok() {
            let role = self.device(position)?.state()?.role;
            call = if role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
                let now = self.now;
                let told = self.device(position)?.handle_timeout(now)?;
                self.called(Participant::Device(position), told);
                self.settle(Participant::Device(position))?;
                told
            } else {
                self.start_session(position)?
            };
        }
        if call.is_ok() || call.status == cpb_status::CPB_STATUS_STOPPED {
            return Ok(());
        }
        Err(format!(
            "device {position} did not start from the records it holds (api.md 3.1, 5.2) after its power failed: {} \
             returned {:?}; the store request that went wrong: {:?}",
            call.function, call.status, self.met_fault
        ))
    }

    /// The power of a device fails now, with every store request that waits carried out or none, as `left` says; it
    /// starts again from the records it holds.
    ///
    /// # Errors
    ///
    /// The device did not start, or broke a rule of the interface.
    pub fn lose_power_and_start(&mut self, position: usize, left: AfterPowerLoss) -> Result<(), String> {
        self.cut_the_power(position, |_| left)
    }

    /// Whether the power of a device failed in the run, which started again at once: at a planned fault, or with
    /// `lose_power_and_start`.
    #[must_use]
    pub const fn has_lost_power(&self) -> bool {
        self.power_cuts > 0
    }

    /// Whether an `event_order` let a message reach a device before an earlier one of the same sender.
    #[must_use]
    pub fn has_overtaken(&self) -> bool {
        self.event_order.as_ref().is_some_and(|order| order.has_overtaken())
    }

    /// Whether a write or a deletion of a device failed since it started.
    #[must_use]
    pub fn has_failed_since_a_start(&self, position: usize) -> bool {
        self.failed_since_a_start.contains(&position)
    }

    /// Every device with power that lost a write or a deletion since it started loses its power, and starts again
    /// from the records it holds: until then it may hold more or less than its state asks for. Whether there was
    /// one.
    ///
    /// # Errors
    ///
    /// A device did not start, or broke a rule of the interface.
    pub fn start_again_after_failures(&mut self) -> Result<bool, String> {
        let is_powered = |position: &usize| self.devices.get(*position).is_some_and(Device::is_powered);
        let failed: Vec<usize> = self.failed_since_a_start.iter().copied().filter(is_powered).collect();
        for position in &failed {
            self.cut_the_power(*position, |_| AfterPowerLoss::Old)?;
        }
        Ok(!failed.is_empty())
    }

    /// Writes the records a device asks to store, until it asks for none, and polls nothing else of it:
    /// its messages and events stay in the core, also while it is in `unpolled`.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or a store request broke a rule of the interface.
    pub fn answer_stores_alone(&mut self, position: usize) -> Result<(), String> {
        loop {
            let stores = self.device(position)?.poll_stores()?;
            if stores.is_empty() {
                self.failures_without_quiet = 0;
                self.device(position)?.is_quiet_now();
                return Ok(());
            }
            if !self.answer_in_order(Participant::Device(position), &stores)? {
                return Ok(());
            }
        }
    }

    /// Gives the signer the signature requests of a device, until it has none, and polls nothing else of it: its
    /// messages and events stay in the core while it is in `unpolled`.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or a signature request broke a rule of the interface.
    pub fn answer_signatures_alone(&mut self, position: usize) -> Result<(), String> {
        loop {
            let requests = self.device(position)?.poll_signature_requests()?;
            if requests.is_empty() {
                return Ok(());
            }
            for request in requests {
                self.ask_signer(Participant::Device(position), request)?;
            }
        }
    }

    /// Asks a device for its next deadline and polls nothing else of it: what it has to give stays in the core.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or the answer broke a rule of the interface.
    pub fn deadline_alone(&mut self, position: usize) -> Result<Option<u64>, String> {
        self.device(position)?.poll_deadline()
    }

    /// Takes one event of a device and polls nothing else of it; false if it has none.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or the event broke a rule of the interface.
    pub fn take_event_alone(&mut self, position: usize) -> Result<bool, String> {
        let Some(event) = self.device(position)?.poll_event_alone()? else { return Ok(false) };
        self.log(Participant::Device(position), Happening::Event(event));
        Ok(true)
    }

    /// Sends what a device has to send, one part after another, and polls nothing else of it, until it lends the first
    /// part of a message that `is_wanted` chooses by that part and that goes on; false if it lends none.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or a part broke a rule of the interface.
    pub fn send_until_a_first_part(
        &mut self,
        position: usize,
        is_wanted: impl Fn(&[u8]) -> bool,
    ) -> Result<bool, String> {
        let mut is_first = true;
        loop {
            match self.device(position)?.poll_transmit_part()? {
                Lent::Nothing => return Ok(false),
                Lent::Part if is_first && is_wanted(self.device(position)?.sent_in_part()) => return Ok(true),
                Lent::Part => is_first = false,
                Lent::Whole(transmit) => {
                    is_first = true;
                    let _ = self
                        .take_device_outputs(position, Outputs { transmits: vec![transmit], ..Outputs::default() })?;
                }
            }
        }
    }

    /// Answers every store request a device holds unconfirmed, as `store_policy` says but without
    /// holding, then answers what follows.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or its outputs broke a rule of the interface.
    pub fn answer_held_stores(&mut self, position: usize) -> Result<(), String> {
        let participant = Participant::Device(position);
        let unconfirmed: Vec<StoreRequest> = self
            .device(position)?
            .store
            .pending()
            .iter()
            .map(|pending| StoreRequest {
                store_id: pending.store_id,
                name: pending.name,
                operation: pending.operation.clone(),
            })
            .collect();
        if !self.answer_in_order(participant, &unconfirmed)? {
            return Ok(());
        }
        let policy = self.store_policy;
        self.store_policy = StorePolicy { hold: false, wait_one_in: 0, ..policy };
        let settled = self.settle(participant);
        self.store_policy = policy;
        settled
    }

    /// Answers the store requests a device holds unconfirmed that `picked` chooses, as
    /// `store_policy` says, then runs the device on as the policy says: with `hold` set, the
    /// requests left and the ones that follow stay unconfirmed.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or its outputs broke a rule of the interface.
    pub fn answer_picked_stores(&mut self, position: usize, picked: impl Fn(&Pending) -> bool) -> Result<(), String> {
        let participant = Participant::Device(position);
        let chosen: Vec<StoreRequest> = self
            .device(position)?
            .store
            .pending()
            .iter()
            .filter(|pending| picked(pending))
            .map(|pending| StoreRequest {
                store_id: pending.store_id,
                name: pending.name,
                operation: pending.operation.clone(),
            })
            .collect();
        if self.answer_in_order(participant, &chosen)? { self.settle(participant) } else { Ok(()) }
    }

    /// The events a participant gave, in order.
    #[must_use]
    pub fn events_of(&self, participant: Participant) -> Vec<&Event> {
        self.history
            .iter()
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Event(event) => Some(event),
                _ => None,
            })
            .collect()
    }

    /// `cpb_core_wipe` on a device (api.md 3.4): the call and the number of bytes of its memory
    /// still not zero. The call enters the history, so the oracle forgets what the device was. A
    /// wiped core has no deadline left.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power.
    pub fn wipe_device(&mut self, position: usize) -> Result<(Call, usize), String> {
        let (call, nonzero) = self.device(position)?.wipe()?;
        let call = self.called(Participant::Device(position), call);
        if let Some(slot) = self.deadlines.get_mut(position) {
            *slot = None;
        }
        Ok((call, nonzero))
    }

    /// Takes the power away from a device at this point: its core is gone, and each store request
    /// it has not confirmed is lost or written whole, chosen at random (api.md 5.2).
    ///
    /// # Errors
    ///
    /// The device does not exist.
    pub fn lose_power(&mut self, position: usize) -> Result<(), String> {
        let choices: Vec<AfterPowerLoss> = (0..self.device(position)?.store.pending().len())
            .map(|_| if self.random.chance(1, 2) { AfterPowerLoss::New } else { AfterPowerLoss::Old })
            .collect();
        let mut chosen = choices.into_iter();
        self.lose_power_choosing(position, |_| chosen.next().unwrap_or(AfterPowerLoss::Old))
    }

    /// Takes the power away from a device at this point, as `lose_power` does, with `choose`
    /// saying for each store request it has not confirmed whether it was lost or written whole.
    ///
    /// # Errors
    ///
    /// The device does not exist.
    pub fn lose_power_choosing(
        &mut self,
        position: usize,
        mut choose: impl FnMut(&Pending) -> AfterPowerLoss,
    ) -> Result<(), String> {
        let mut fates = Vec::new();
        self.device(position)?.lose_power(|pending| {
            let left = choose(pending);
            fates.push((pending.store_id, left));
            left
        });
        if let Some(slot) = self.deadlines.get_mut(position) {
            *slot = None;
        }
        self.log(Participant::Device(position), Happening::PowerLost);
        for (store_id, left) in fates {
            self.log(Participant::Device(position), Happening::StoreAfterPowerLoss { store_id, left });
        }
        Ok(())
    }

    /// The participants a message goes to: every device but the sender for all devices, the
    /// device with that key reference, or the participant with that address, each while it has power.
    pub fn recipients(&mut self, envelope: &Envelope) -> Vec<Participant> {
        match &envelope.destination {
            Destination::AllDevices => (0..self.devices.len())
                .map(Participant::Device)
                .filter(|participant| *participant != envelope.from)
                .filter(|participant| matches!(participant, Participant::Device(position) if self.devices.get(*position).is_some_and(Device::is_powered)))
                .chain((0..self.captured.len()).map(Participant::Captured).filter(|participant| *participant != envelope.from))
                .collect(),
            Destination::Device { key_reference, .. } => (0..self.devices.len())
                .filter(|position| {
                    self.devices.get_mut(*position).is_some_and(|device| {
                        device.is_powered() && device.key_reference().is_ok_and(|reference| &reference == key_reference)
                    })
                })
                .map(Participant::Device)
                .chain(
                    self.captured
                        .iter()
                        .enumerate()
                        .filter(|(_, slot)| &slot.key_reference == key_reference)
                        .map(|(position, _)| Participant::Captured(position)),
                )
                .collect(),
            Destination::Reply { address } => {
                let devices = self
                    .devices
                    .iter()
                    .enumerate()
                    .filter(|(_, device)| device.is_powered() && &device.address == address);
                let captured = self.captured.iter().enumerate().filter(|(_, slot)| &slot.address == address);
                devices
                    .map(|(position, _)| Participant::Device(position))
                    .chain(captured.map(|(position, _)| Participant::Captured(position)))
                    .collect()
            }
            Destination::Application => Vec::new(),
        }
    }

    /// Delivers a message in flight to every recipient and answers their outputs; returns the
    /// statuses of `receive`.
    ///
    /// # Errors
    ///
    /// A recipient broke a rule of the interface.
    pub fn deliver(&mut self, id: u64) -> Result<Vec<Call>, String> {
        let Some(envelope) = self.network.take(id) else {
            return Ok(Vec::new());
        };
        let recipients: Vec<Participant> =
            self.recipients(&envelope).into_iter().filter(|recipient| !self.isolated.contains(recipient)).collect();
        let mut calls = Vec::new();
        for recipient in recipients {
            calls.push(self.deliver_to(&envelope, recipient)?);
        }
        Ok(calls)
    }

    /// Gives a message to one participant, whoever the sender meant it for: the transport is the
    /// attacker's (format 12).
    ///
    /// # Errors
    ///
    /// The participant broke a rule of the interface or has no power.
    pub fn deliver_to(&mut self, envelope: &Envelope, recipient: Participant) -> Result<Call, String> {
        let now = self.now;
        self.note_a_change(envelope);
        self.heard.insert(Heard { recipient, address: envelope.from_address.clone(), origin: envelope.from });
        let call = match recipient {
            Participant::Device(position) => {
                self.device(position)?.receive(now, &envelope.from_address, &envelope.bytes, WHOLE)?
            }
            Participant::Attacker | Participant::Owner(_) => {
                return Ok(Call { function: "none", status: cpb_status::CPB_STATUS_OK });
            }
            Participant::Captured(position) => {
                let mut driver = self.captured_devices.take().ok_or("no driver runs the captured devices")?;
                let outputs = driver.receive(position, &envelope.from_address, &envelope.bytes);
                self.captured_devices = Some(driver);
                let call = Call { function: "captured device", status: cpb_status::CPB_STATUS_OK };
                self.log(recipient, Happening::Delivered { id: envelope.id, call });
                self.take_captured_outputs(position, outputs?);
                return Ok(call);
            }
        };
        self.log(recipient, Happening::Delivered { id: envelope.id, call });
        self.settle(recipient)?;
        Ok(call)
    }

    /// Notes a message that is given with other bytes than those put in flight.
    fn note_a_change(&mut self, given: &Envelope) {
        let sent = self.seen.iter().rev().find(|envelope| envelope.id == given.id);
        if sent.is_some_and(|sent| sent.bytes != given.bytes) {
            self.changed.insert(given.id);
        }
    }

    /// Keeps the packet that a command of a transfer put in flight since `mark`: the one message for the
    /// receiver. What the command sent is not known if there are more.
    pub(crate) fn note_transfer_packet(&mut self, mark: usize, packet: TransferPacket) {
        let sender = Participant::Device(packet.sender);
        let is_for_the_receiver = |id: u64| {
            let sent = self.seen.iter().rev().find(|envelope| envelope.id == id);
            sent.is_some_and(|envelope| {
                matches!(&envelope.destination, Destination::Device { key_reference, .. } if *key_reference == packet.receiver)
            })
        };
        let entries = self.history.get(mark..).unwrap_or_default().iter();
        let ids: Vec<u64> = entries
            .filter(|entry| entry.participant == sender)
            .filter_map(|entry| match entry.happening {
                Happening::Sent { id, .. } if is_for_the_receiver(id) => Some(id),
                _ => None,
            })
            .collect();
        if let [id] = ids.as_slice() {
            self.transfer_packets.insert(*id, packet);
        }
    }

    /// Gives a participant a message that the attacker sends from `from_address`, as the network
    /// would deliver it, and answers what follows; returns the status of `receive`.
    ///
    /// # Errors
    ///
    /// The participant does not exist or has no power, or broke a rule of the interface.
    pub fn inject(&mut self, recipient: Participant, from_address: &[u8], bytes: Vec<u8>) -> Result<Call, String> {
        let destination = match recipient {
            Participant::Device(position) => self.devices.get(position).map(|device| device.address.clone()),
            Participant::Captured(position) => self.captured.get(position).map(|slot| slot.address.clone()),
            Participant::Attacker | Participant::Owner(_) => None,
        }
        .ok_or_else(|| format!("no participant {recipient:?}"))?;
        self.put_in_flight(Participant::Attacker, from_address, Destination::Reply { address: destination }, bytes);
        let envelope = self.network.in_flight().last().cloned().ok_or("the message did not go in flight")?;
        self.network.take(envelope.id);
        let call = self.deliver_to(&envelope, recipient)?;
        self.observe()?;
        Ok(call)
    }

    /// Gives a device a message from `from_address` as `inject` does, without keeping the message
    /// or the log records it gave in the history: for runs of millions of messages. The checks
    /// those log records name are given back; everything else the device does (messages, events,
    /// writes) is kept and answered as usual.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or broke a rule of the interface.
    pub fn inject_quietly(
        &mut self,
        position: usize,
        from_address: &[u8],
        bytes: &[u8],
    ) -> Result<QuietDelivery, String> {
        let now = self.now;
        self.quiet_deliveries = self.quiet_deliveries.saturating_add(1);
        let call = self.device(position)?.receive(now, from_address, bytes, WHOLE)?;
        let mut delivery =
            QuietDelivery { call, checks: Vec::new(), more: false, transmits: Vec::new(), changed: false };
        loop {
            let mut outputs = self.poll_device(position)?;
            if let Some(slot) = self.deadlines.get_mut(position) {
                *slot = outputs.deadline;
            }
            delivery.checks.extend(outputs.logs.drain(..).map(|record| record.check));
            outputs.steps.clear();
            delivery.changed |=
                !outputs.events.is_empty() || !outputs.stores.is_empty() || !outputs.signature_requests.is_empty();
            delivery.more |= delivery.changed || !outputs.transmits.is_empty();
            delivery.transmits.extend(outputs.transmits.iter().cloned());
            let asked = self.take_device_outputs(position, outputs)?;
            let stores = self.answered_at_once(position, asked)?;
            if stores.is_empty() {
                self.device(position)?.is_quiet_now();
                return Ok(delivery);
            }
            if !self.answer_in_order(Participant::Device(position), &stores)? {
                return Ok(delivery);
            }
        }
    }

    /// Whether the core of a device says only that its application left outputs in it: its deadline stays the time until
    /// these are taken, and hides the one after it (api.md 3.2).
    fn waits_for_its_application(&self, position: usize, deadline: u64) -> bool {
        deadline <= self.now && self.devices.get(position).is_some_and(Device::leaves_outputs)
    }

    /// The deadlines that devices can be told, each with its device. One without power has none, nor has one whose
    /// application leaves outputs in the core.
    fn deadlines_to_tell(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        let given = self.deadlines.iter().enumerate();
        let given = given.filter_map(|(position, deadline)| deadline.map(|time| (time, position)));
        given.filter(|(time, position)| {
            self.devices.get(*position).is_some_and(Device::is_powered)
                && !self.waits_for_its_application(*position, *time)
        })
    }

    /// Moves the time to the earliest deadline of a device and tells that device; false if no
    /// device has one. A device whose application leaves outputs in the core has none.
    ///
    /// # Errors
    ///
    /// The device broke a rule of the interface.
    pub fn advance_to_next_deadline(&mut self) -> Result<bool, String> {
        let next = self.deadlines_to_tell().min();
        let Some((time, position)) = next else {
            return Ok(false);
        };
        self.now = self.now.max(time);
        let now = self.now;
        let call = self.device(position)?.handle_timeout(now)?;
        self.called(Participant::Device(position), call);
        self.settle(Participant::Device(position))?;
        Ok(true)
    }

    /// Whether the deadline of a device has come that was not told so: `advance_to_next_deadline` tells one device at a
    /// time, and others may have the same deadline.
    #[must_use]
    pub fn has_a_due_deadline(&self) -> bool {
        self.deadlines_to_tell().any(|(time, _)| time <= self.now)
    }

    /// Tells one device the time `time` with `cpb_core_handle_timeout`, whether or not it asked for
    /// it and whatever time it was told before, and answers what follows: the clock of the
    /// application may jump (api.md 4.2, 10). The world's time becomes `time`.
    ///
    /// # Errors
    ///
    /// The device broke a rule of the interface or has no power.
    pub fn tell_time(&mut self, position: usize, time: u64) -> Result<Call, String> {
        self.now = time;
        let call = self.device(position)?.handle_timeout(time)?;
        let call = self.called(Participant::Device(position), call);
        self.settle(Participant::Device(position))?;
        self.observe()?;
        Ok(call)
    }

    /// One step of a run: deliver, drop or repeat a message in flight as `faults` says, or, with
    /// nothing in flight, move to the next deadline. False when there is nothing left to do.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface.
    pub fn step(&mut self) -> Result<bool, String> {
        let taken = self.step_unobserved()?;
        self.observe()?;
        Ok(taken)
    }

    /// Whether `envelope` is a display name packet. The kind of a packet is sealed, its length is not: a state request, a
    /// setup packet and the data packets of the tests are shorter, but for a data packet that the application of a core
    /// filled, which the world knows, and every other packet is longer.
    #[must_use]
    pub fn brings_a_name(&self, envelope: &Envelope) -> bool {
        Self::is_as_long_as_a_name(envelope) && !self.transfer_packets.contains_key(&self.original_of(envelope.id))
    }

    /// The number of the message in `seen` that message `id` copies, if the network made it, and `id` otherwise.
    #[must_use]
    pub fn original_of(&self, id: u64) -> u64 {
        self.copied_messages.get(&id).copied().unwrap_or(id)
    }

    /// Whether `envelope` is a packet with the length of a display name packet: one, unless the application of a core
    /// filled it.
    #[must_use]
    pub fn is_as_long_as_a_name(envelope: &Envelope) -> bool {
        let shortest = PACKET_BESIDE_ITS_CONTENT.saturating_add(CONTENT_BESIDE_THE_NAME);
        let name_length = envelope.bytes.len().saturating_sub(shortest);
        envelope.bytes.get(KIND_OFFSET) == cpb_message_kind::CPB_MESSAGE_PACKET.0.to_le_bytes().first()
            && (1..=LONGEST_NAME_TOLD_APART).contains(&name_length)
    }

    /// Whether the message in flight at `position` is a display name packet that the network treats in a way of its own.
    fn treats_a_name_at(&self, position: usize) -> bool {
        self.faults.names != NamePackets::AsOthers
            && self.network.in_flight().nth(position).is_some_and(|envelope| self.brings_a_name(envelope))
    }

    fn step_unobserved(&mut self) -> Result<bool, String> {
        if self.network.is_empty() {
            return self.advance_to_next_deadline();
        }
        let length = u64::try_from(self.network.len()).unwrap_or(u64::MAX);
        let faults = self.faults;
        let random = self.network_random.as_mut().unwrap_or(&mut self.random);
        let mut position = if faults.reorder { usize::try_from(random.below(length)).unwrap_or(0) } else { 0 };
        if self.treats_a_name_at(position) && faults.names == NamePackets::Disturbed {
            let random = self.network_random.as_mut().unwrap_or(&mut self.random);
            if random.chance(1, 2) {
                position = usize::try_from(random.below(length)).unwrap_or(0);
            }
        }
        // Another message may have overtaken it.
        let names = if self.treats_a_name_at(position) { faults.names } else { NamePackets::AsOthers };
        let (drop_one_in, duplicate_one_in) = match names {
            NamePackets::AsOthers => (faults.drop_one_in, faults.duplicate_one_in),
            NamePackets::Lost => (1, 0),
            NamePackets::Disturbed => (DISTURBED_ONE_IN, DISTURBED_ONE_IN),
        };
        let Some(id) = self.network.in_flight().nth(position).map(|envelope| envelope.id) else {
            return Ok(false);
        };
        let random = self.network_random.as_mut().unwrap_or(&mut self.random);
        // A message that is lost is not repeated.
        let is_lost = drop_one_in > 0 && random.chance(1, drop_one_in);
        let is_repeated = !is_lost && duplicate_one_in > 0 && random.chance(1, duplicate_one_in);
        if is_lost {
            self.network.take(id);
            self.log(Participant::Attacker, Happening::Dropped { id });
            return Ok(true);
        }
        if is_repeated {
            if let Some(copy) = self.network.duplicate(id) {
                self.copied_messages.insert(copy, self.original_of(id));
                self.log(Participant::Attacker, Happening::Repeated { id: copy, copied: id });
            }
        }
        self.deliver(id)?;
        Ok(true)
    }

    /// Delivers messages in flight, as `faults` says, until none is left or `steps` are taken,
    /// without moving the time: deadlines wait for the test. Gives the steps taken. With an `event_order` that settles
    /// the network, and the steps are its own.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface, or the messages of these steps together are longer than
    /// `MOST_BYTES_BEFORE_QUIET`.
    pub fn run_messages(&mut self, steps: usize) -> Result<usize, String> {
        if let Some(mut order) = self.event_order.take() {
            let settled = order.settle(self);
            self.event_order = Some(order);
            return settled.map(|()| 0);
        }
        let mut counted = self.seen.len();
        let mut bytes = 0_usize;
        for taken in 0..steps {
            if self.network.is_empty() {
                self.observe()?;
                return Ok(taken);
            }
            self.step()?;
            let sent = self.seen.get(counted..).unwrap_or_default();
            bytes = sent.iter().fold(bytes, |sum, envelope| sum.saturating_add(envelope.bytes.len()));
            counted = self.seen.len();
            if bytes > MOST_BYTES_BEFORE_QUIET {
                let last: Vec<Participant> =
                    self.seen.iter().rev().take(SENDERS_TOLD).map(|envelope| envelope.from).collect();
                return Err(format!(
                    "the network is not quiet after {taken} deliveries, which gave rise to {bytes} bytes of messages, \
                     the last of them from {last:?}"
                ));
            }
        }
        Ok(steps)
    }

    /// Takes every message in flight off the network, undelivered, and gives them in order: what
    /// the attacker who owns the network holds back.
    pub fn take_in_flight(&mut self) -> Vec<Envelope> {
        let mut taken = Vec::new();
        while let Some(envelope) = self.network.take_at(0) {
            taken.push(envelope);
        }
        taken
    }

    /// The place in the history now, from which `events_since` and the others read.
    #[must_use]
    pub fn mark(&self) -> usize {
        self.history.len()
    }

    /// The events of a core since `mark`, in order.
    #[must_use]
    pub fn events_since(&self, participant: Participant, mark: usize) -> Vec<&Event> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Event(event) => Some(event),
                _ => None,
            })
            .collect()
    }

    /// The events of a core since `mark`, in order, each with the number of messages given to that
    /// core since `mark` before it: events with the same number came from the same message.
    #[must_use]
    pub fn events_by_delivery(&self, participant: Participant, mark: usize) -> Vec<(usize, &Event)> {
        let mut delivered = 0;
        let mut events = Vec::new();
        for entry in self.history.iter().skip(mark).filter(|entry| entry.participant == participant) {
            match &entry.happening {
                Happening::Delivered { .. } => delivered += 1,
                Happening::Event(event) => events.push((delivered, event)),
                _ => {}
            }
        }
        events
    }

    /// The messages given to a participant since `mark`, in order, each with the call that took it.
    #[must_use]
    pub fn deliveries_since(&self, participant: Participant, mark: usize) -> Vec<(&Envelope, Call)> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Delivered { id, call } => {
                    self.seen.iter().find(|envelope| envelope.id == *id).map(|envelope| (envelope, *call))
                }
                _ => None,
            })
            .collect()
    }

    /// The records a participant asked to write or to delete since `mark`, in order, each with whether it
    /// asked to write it.
    #[must_use]
    pub fn stores_asked_since(&self, participant: Participant, mark: usize) -> Vec<(RecordName, bool)> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::StoreAsked { name, record, .. } => Some((*name, record.is_some())),
                _ => None,
            })
            .collect()
    }

    /// The signature requests a participant made since `mark`, by their numbers, in order.
    #[must_use]
    pub fn signature_requests_since(&self, participant: Participant, mark: usize) -> Vec<u32> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match entry.happening {
                Happening::SignatureRequest { request_id, .. } => Some(request_id),
                _ => None,
            })
            .collect()
    }

    /// The keys, with their public keys, that a participant asked signatures of since `mark`, in order.
    #[must_use]
    pub fn keys_asked_to_sign_since(&self, participant: Participant, mark: usize) -> Vec<(cpb_signing_key, &[u8])> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::SignatureRequest { signing_key, public_key, .. } => {
                    Some((*signing_key, public_key.as_slice()))
                }
                _ => None,
            })
            .collect()
    }

    /// The answers the application gave to the store requests of a participant since `mark`, in
    /// order: `true` for a write it made, `false` for one it confirmed as failed.
    #[must_use]
    pub fn writes_since(&self, participant: Participant, mark: usize) -> Vec<bool> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match entry.happening {
                Happening::Stored { written, .. } => Some(written),
                _ => None,
            })
            .collect()
    }

    /// The time of the first event of a core since `mark` that `matches`, if there is one.
    #[must_use]
    pub fn time_of_event(
        &self,
        participant: Participant,
        mark: usize,
        matches: impl Fn(&Event) -> bool,
    ) -> Option<u64> {
        self.history.iter().skip(mark).filter(|entry| entry.participant == participant).find_map(|entry| {
            match &entry.happening {
                Happening::Event(event) if matches(event) => Some(entry.time),
                _ => None,
            }
        })
    }

    /// The calls made on a participant since `mark`, in order.
    #[must_use]
    pub fn calls_since(&self, participant: Participant, mark: usize) -> Vec<&Call> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Call(call) => Some(call),
                _ => None,
            })
            .collect()
    }

    /// The log records of a participant since `mark`, in order, those of steps apart: what a test reads from the
    /// log is the same in debug and in release mode.
    #[must_use]
    pub fn logs_since(&self, participant: Participant, mark: usize) -> Vec<&LogRecord> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Log(record) => Some(record),
                _ => None,
            })
            .collect()
    }

    /// The log records of the steps of a participant since `mark`, in order (api.md 9.3).
    #[must_use]
    pub fn steps_since(&self, participant: Participant, mark: usize) -> Vec<&LogRecord> {
        self.history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match &entry.happening {
                Happening::Step(record) => Some(record),
                _ => None,
            })
            .collect()
    }

    /// The messages a participant put in flight since `mark`, as the attacker saw them.
    #[must_use]
    pub fn sent_since(&self, participant: Participant, mark: usize) -> Vec<&Envelope> {
        let ids: Vec<u64> = self
            .history
            .iter()
            .skip(mark)
            .filter(|entry| entry.participant == participant)
            .filter_map(|entry| match entry.happening {
                Happening::Sent { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        self.seen.iter().filter(|envelope| ids.contains(&envelope.id)).collect()
    }

    /// Runs at most `steps` steps, or until nothing is left to do; gives the steps taken.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface.
    pub fn run(&mut self, steps: usize) -> Result<usize, String> {
        for taken in 0..steps {
            if !self.step()? {
                return Ok(taken);
            }
        }
        Ok(steps)
    }

    /// The history, one line for each entry, to show where a run went wrong.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut text = format!("seed {}\n", self.seed);
        for entry in &self.history {
            let _ = writeln!(text, "{:>10} {:?} {:?}", entry.time, entry.participant, entry.happening);
        }
        text
    }
}

/// Whether `message` is copied key evidence, which a group member sends to the host also when it is about
/// the key of the host (format C.3).
fn is_evidence(message: &[u8]) -> bool {
    let kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE.0.to_le_bytes();
    message.get(KIND_OFFSET) == kind.first()
}

/// Whether `message` is a session announcement or an addressed one without a line: a group member sends its
/// own with its line, and alone only one it sends back (format 7.3, 7.5).
fn is_bare_announcement(message: &[u8]) -> bool {
    [cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT]
        .iter()
        .any(|kind| message.get(KIND_OFFSET) == kind.0.to_le_bytes().first())
}

/// What a device shows of another when it sends it a message.
struct ShownPeer {
    /// Whether the device that sends is a group member and not the host.
    is_member: bool,
    /// Whether it keeps the other's key as copied: the other then stays among the devices
    /// `cpb_core_get_peer` gives, without a session and without an address (api.md 5.3).
    keeps_key_as_copied: bool,
    /// Whether `cpb_core_get_peer` gives the other.
    is_listed: bool,
    /// What `cpb_core_get_peer_address` gives as its most recent address.
    latest: (cpb_status, Vec<u8>),
}

impl ShownPeer {
    /// The rule a group member breaks that sends a message to a device whose key it keeps as copied.
    fn sent_to_a_copied_key(&self, key_reference: &[u8]) -> Option<Violation> {
        (self.is_member && self.keeps_key_as_copied).then(|| Violation {
            function: "cpb_core_poll_transmit",
            detail: format!(
                "gave a message for the device {key_reference:02x?}, whose key the group member keeps as copied and \
                 to which it sends nothing (format 7.3)"
            ),
        })
    }

    /// The rule broken by a message that carries `address`: a device whose session is held has an
    /// address, and the message carries the most recent one.
    fn wrong_address(&self, key_reference: &[u8], address: &[u8]) -> Option<Violation> {
        let (status, latest) = &self.latest;
        let is_given = *status == cpb_status::CPB_STATUS_OK;
        if self.is_listed && !self.keeps_key_as_copied && (!is_given || latest.is_empty()) {
            let detail = format!(
                "returned {status:?} and the address {latest:02x?} for the device {key_reference:02x?}, whose session \
                 the core holds"
            );
            return Some(Violation { function: "cpb_core_get_peer_address", detail });
        }
        (is_given && latest != address).then(|| Violation {
            function: "cpb_core_poll_transmit",
            detail: format!(
                "a message for the device {key_reference:02x?} carries the address {address:02x?}, not {latest:02x?}, \
                 the address of its last message that cpb_core_get_peer_address gives first"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_status};

    use super::{
        CONTENT_BESIDE_THE_NAME, DEFAULT_STORAGE_FAILURE_CODE, Ending, Faults, Happening, Heard, NamePackets, Observer,
        PACKET_BESIDE_ITS_CONTENT, PlannedFault, RecordFault, RecordOrder, ShownPeer, StoreFault, World, is_evidence,
    };
    use crate::device::{DeviceConfig, Outputs, StoreRequest};
    use crate::interface::Destination;
    use crate::network::{Envelope, Participant};
    use crate::storage::{AfterPowerLoss, Operation, Pending, RecordName};

    const SEED: u64 = 1;
    const SUITE: cpb_cipher_suite = cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
    /// A store request the library of these tests never made, so it refuses the answer.
    const NEVER_MADE: StoreRequest =
        StoreRequest { store_id: 1, name: RecordName { kind: 1, index: 0 }, operation: Operation::Delete };

    /// What an ending that failed says.
    const ENDED: &str = "ended";

    /// An observer whose runs end badly.
    #[derive(Debug)]
    struct EndsBadly;

    impl Observer for EndsBadly {
        fn after_step(&mut self, _world: &mut World) -> Result<(), String> {
            Ok(())
        }

        fn ending(&self) -> Option<Ending> {
            Some(Box::new(|world| {
                if world.observer.is_none() {
                    return Err("the observer is not in place".to_owned());
                }
                Err(ENDED.to_owned())
            }))
        }
    }

    /// The ending runs when the world of a run is dropped, and what it says fails the test, unless a check of
    /// the run failed before.
    #[test]
    fn a_run_without_a_failure_is_put_to_its_ending() {
        for has_failed in [false, true] {
            let ended = std::panic::catch_unwind(|| {
                let mut world = World::new(SEED);
                world.observer = Some(Box::new(EndsBadly));
                if has_failed {
                    world.note_a_failure();
                }
            });
            let said = ended.err().and_then(|said| said.downcast::<String>().ok()).map(|said| *said);
            assert_eq!(said, (!has_failed).then(|| ENDED.to_owned()));
        }
    }

    #[test]
    fn a_store_fault_is_found_by_its_name() {
        for fault in StoreFault::WAYS.into_iter().chain(StoreFault::CARRIED_OUT) {
            assert_eq!(StoreFault::named(&fault.to_string()), Some(fault), "{fault}");
        }
        assert_eq!(StoreFault::named("Never"), None);
    }

    #[test]
    fn every_choice_among_requests_made_at_once_is_met() {
        let kept = |fault: StoreFault, waiting: u32| -> Vec<bool> {
            (0..waiting).map(|after| fault.left_by_the_power(after) == Some(AfterPowerLoss::New)).collect()
        };
        for (waiting, others) in [(0, 0), (1, 0), (2, 0), (3, 2), (4, 8), (5, 22)] {
            let choices = StoreFault::choices_among(waiting);
            assert_eq!(choices.len(), others);
            let waiting = u32::try_from(waiting).unwrap_or(0);
            let mut met: BTreeSet<Vec<bool>> = choices.iter().map(|fault| kept(*fault, waiting)).collect();
            assert_eq!(met.len(), others);
            for at in 0..waiting {
                // The requests before the one the fault meets were carried out.
                for fault in
                    [StoreFault::PowerLostBefore, StoreFault::PowerLostAfter, StoreFault::PowerLostBeforeItAlone]
                {
                    let before = std::iter::repeat_n(true, usize::try_from(at).unwrap_or(0));
                    met.insert(before.chain(kept(fault, waiting.saturating_sub(at))).collect());
                }
            }
            assert!(waiting == 0 || met.len() == 1 << waiting, "{waiting} requests: {met:?}");
        }
    }

    #[test]
    fn a_planned_fault_meets_one_request_of_a_device() -> Result<(), String> {
        const MET: u64 = 1;
        const REQUESTS: u64 = 3;
        let (mut world, position) = world_with_a_device()?;
        world.planned_fault = Some(PlannedFault { request: MET, fault: StoreFault::PowerLostAfter });
        for number in 0..REQUESTS {
            let expected = (number == MET).then_some(StoreFault::PowerLostAfter);
            assert_eq!(world.fault_of(Participant::Attacker, &NEVER_MADE), None);
            assert_eq!(world.fault_of(Participant::Device(position), &NEVER_MADE), expected);
        }
        assert_eq!(world.stores_answered, REQUESTS);
        assert_eq!(world.met_fault.map(|met| (met.device, met.name)), Some((position, NEVER_MADE.name)));
        Ok(())
    }

    #[test]
    fn a_record_fault_meets_the_next_request_for_its_record() -> Result<(), String> {
        const FAULT: StoreFault = StoreFault::PowerLostAfter;
        let (mut world, position) = world_with_a_device()?;
        let asked = |world: &mut World| world.fault_of(Participant::Device(position), &NEVER_MADE);
        let wanted = RecordFault {
            devices: vec![position],
            kind: cpb_record_kind(NEVER_MADE.name.kind),
            is_deletion: true,
            fault: FAULT,
        };
        for other in [
            RecordFault { devices: Vec::new(), ..wanted.clone() },
            RecordFault { kind: cpb_record_kind::CPB_RECORD_REMOVED, ..wanted.clone() },
            RecordFault { is_deletion: false, ..wanted.clone() },
        ] {
            world.planned_record_fault = Some(other);
            assert_eq!(asked(&mut world), None);
            assert!(world.planned_record_fault.is_some());
        }
        world.planned_record_fault = Some(wanted);
        assert_eq!((asked(&mut world), asked(&mut world)), (Some(FAULT), None));
        Ok(())
    }

    #[test]
    fn the_power_a_failed_request_costs_later_is_due_once_and_of_its_device_alone() -> Result<(), String> {
        const AFTER: u64 = 2;
        let (mut world, position) = world_with_a_device()?;
        world.planned_fault =
            Some(PlannedFault { request: 0, fault: StoreFault::FailsAndPowerIsLost { after: AFTER } });
        assert!(world.fault_of(Participant::Device(position), &NEVER_MADE).is_some());
        world.cut_the_power_if_due(position.saturating_add(1), true)?;
        world.cut_the_power_if_due(position, false)?;
        assert_eq!(world.power_cut_due.map(|due| (due.device, due.after)), Some((position, AFTER.saturating_sub(1))));
        assert_eq!(world.power_cuts, 0);
        Ok(())
    }

    #[test]
    fn a_world_begins_again_only_without_power_and_with_choices_of_its_own() -> Result<(), String> {
        let (mut world, position) = world_with_a_device()?;
        world.devices.get_mut(position).ok_or("no device")?.power_off();
        world.now = 1;
        let mut again = world.begun_again(SEED)?;
        assert_eq!((again.now, again.devices.len(), again.history.len()), (1, 1, world.history.len()));
        assert_ne!(again.random().next_u64(), world.random().next_u64());
        world.observer = Some(Box::new(EndsBadly));
        assert!(world.begun_again(SEED).is_err());
        world.leave_out_the_ending();
        assert_eq!(world.end(), Ok(()));
        Ok(())
    }

    #[test]
    fn a_run_put_to_its_ending_by_a_test_has_no_second_one() {
        let mut world = World::new(SEED);
        world.observer = Some(Box::new(EndsBadly));
        assert_eq!(world.end(), Err(ENDED.to_owned()));
        assert_eq!(world.end(), Ok(()));
        drop(world);
    }

    fn world_with_a_device() -> Result<(World, usize), String> {
        let mut world = World::new(SEED);
        let position = world.add_device("device", DeviceConfig::new(SUITE));
        let made = world.device(position)?.power_on()?;
        if made.is_ok() { Ok((world, position)) } else { Err(format!("{made:?}")) }
    }

    #[test]
    fn a_write_that_was_made_carries_no_code_of_the_platform() -> Result<(), String> {
        for (failure_one_in, code) in [(0, 0), (1, DEFAULT_STORAGE_FAILURE_CODE)] {
            let (mut world, position) = world_with_a_device()?;
            world.store_policy.failure_one_in = failure_one_in;
            assert!(world.answer_store(Participant::Device(position), &NEVER_MADE).is_err());
            let broken = world.violations();
            assert_eq!(broken.len(), 1, "{broken:?}");
            assert!(broken.iter().all(|violation| violation.ends_with(&format!("code {code}"))), "{broken:?}");
        }
        Ok(())
    }

    /// The orders that name a place move that record alone, and a place past the last moves none.
    #[test]
    fn a_record_is_given_back_before_or_after_all_others() {
        let mut world = World::new(SEED);
        let mut in_order = |order| -> Vec<u32> {
            let names = (0..4).map(|index| RecordName { kind: 1, index }).collect();
            world.record_order(names, order).into_iter().map(|name| name.index).collect()
        };
        assert_eq!(in_order(RecordOrder::ByName), [0, 1, 2, 3]);
        assert_eq!(in_order(RecordOrder::Reversed), [3, 2, 1, 0]);
        assert_eq!(in_order(RecordOrder::First(2)), [2, 0, 1, 3]);
        assert_eq!(in_order(RecordOrder::Last(1)), [0, 2, 3, 1]);
        assert_eq!(in_order(RecordOrder::Last(4)), [0, 1, 2, 3]);
    }

    /// Whatever the policy, a request waits behind an earlier one for its record, and none is answered before it.
    #[test]
    fn a_request_waits_while_an_earlier_one_for_its_record_does() -> Result<(), String> {
        const EARLIER: u32 = 1;
        const LATER: u32 = 2;
        const OF_ANOTHER_RECORD: u32 = 3;
        const NAME: RecordName = RecordName { kind: 1, index: 0 };
        const OTHER_NAME: RecordName = RecordName { kind: 1, index: 1 };
        let request = |store_id, name| StoreRequest { store_id, name, operation: Operation::Delete };
        let (mut world, position) = world_with_a_device()?;
        for (store_id, name) in [(EARLIER, NAME), (LATER, NAME), (OF_ANOTHER_RECORD, OTHER_NAME)] {
            let pending = Pending { store_id, name, operation: Operation::Delete };
            world.device(position)?.store.request(pending);
        }
        let asked = vec![request(LATER, NAME), request(OF_ANOTHER_RECORD, OTHER_NAME)];
        let answered = world.answered_at_once(position, asked)?;
        assert_eq!(answered.iter().map(|store| store.store_id).collect::<Vec<_>>(), [OF_ANOTHER_RECORD]);
        let refused = world.answer_store(Participant::Device(position), &request(LATER, NAME));
        assert!(refused.is_err_and(|error| error.contains("before the earlier one 1")));
        Ok(())
    }

    /// With the check on, a second request for a record is a broken rule, noted once; without it, none is.
    #[test]
    fn a_second_request_for_a_record_breaks_a_rule_when_it_is_checked() -> Result<(), String> {
        const FIRST: u32 = 1;
        const SECOND: u32 = 2;
        const THIRD: u32 = 3;
        const NAME: RecordName = RecordName { kind: 1, index: 0 };
        for (is_checked, broken_rules) in [(false, 0), (true, 1)] {
            let (mut world, position) = world_with_a_device()?;
            world.one_store_request_for_a_record = is_checked;
            for store_id in [FIRST, SECOND, THIRD] {
                world.device(position)?.store.request(Pending { store_id, name: NAME, operation: Operation::Delete });
                let stores = vec![StoreRequest { store_id, name: NAME, operation: Operation::Delete }];
                world.take_device_outputs(position, Outputs { stores, ..Outputs::default() })?;
            }
            let broken = world.violations();
            assert_eq!(broken.len(), broken_rules, "{broken:?}");
        }
        Ok(())
    }

    /// A network that treats the display name packets in a way of its own does what it does to them alone.
    #[test]
    fn a_network_loses_and_repeats_the_names_alone() -> Result<(), String> {
        const NAME: &[u8] = b"a name";
        const MANY: u64 = 60;
        let nameless = PACKET_BESIDE_ITS_CONTENT.saturating_add(CONTENT_BESIDE_THE_NAME);
        let packet = |length: usize| {
            let mut bytes = vec![0; length];
            bytes.splice(
                super::KIND_OFFSET..=super::KIND_OFFSET,
                cpb_message_kind::CPB_MESSAGE_PACKET.0.to_le_bytes().into_iter().take(1),
            );
            bytes
        };
        for (names, loses_all, repeats) in [
            (NamePackets::AsOthers, false, false),
            (NamePackets::Lost, true, false),
            (NamePackets::Disturbed, false, true),
        ] {
            let mut world = World::new(SEED);
            world.faults = Faults { names, ..Faults::default() };
            let mut sent = BTreeSet::new();
            for _ in 0..MANY {
                for length in [nameless, nameless.saturating_add(NAME.len())] {
                    let id =
                        world.network.send(Participant::Attacker, NAME, Destination::Application, packet(length), 0);
                    if length != nameless {
                        sent.insert(id);
                    }
                }
            }
            while !world.network.is_empty() {
                world.step()?;
            }
            let of = |wanted: fn(&Happening) -> Option<u64>| -> Vec<u64> {
                world.history.iter().filter_map(|entry| wanted(&entry.happening)).collect()
            };
            let lost = of(|happening| if let Happening::Dropped { id } = happening { Some(*id) } else { None });
            let repeated =
                of(|happening| if let Happening::Repeated { copied, .. } = happening { Some(*copied) } else { None });
            assert_eq!(!lost.is_empty(), names != NamePackets::AsOthers, "{names:?}");
            assert_eq!(sent.iter().all(|id| lost.contains(id)), loses_all, "{names:?}");
            assert_eq!(!repeated.is_empty(), repeats, "{names:?}");
            let copies = of(|happening| if let Happening::Repeated { id, .. } = happening { Some(*id) } else { None });
            assert!(lost.iter().chain(&repeated).all(|id| sent.contains(id) || copies.contains(id)), "{names:?}");
        }
        Ok(())
    }

    /// A copy of a data packet with the length of a display name packet is no display name packet either, nor is a copy
    /// of that copy.
    #[test]
    fn a_copy_of_a_data_packet_is_no_name() -> Result<(), String> {
        const NAME_LENGTH: usize = 6;
        const COPIES: usize = 2;
        let length = PACKET_BESIDE_ITS_CONTENT.saturating_add(CONTENT_BESIDE_THE_NAME).saturating_add(NAME_LENGTH);
        let mut bytes = vec![0; length];
        bytes.splice(
            super::KIND_OFFSET..=super::KIND_OFFSET,
            cpb_message_kind::CPB_MESSAGE_PACKET.0.to_le_bytes().into_iter().take(1),
        );
        for is_of_a_transfer in [false, true] {
            let (mut world, sender) = world_with_a_device()?;
            world.faults.duplicate_one_in = 1;
            world.put_in_flight(Participant::Attacker, OTHER_ADDRESS, Destination::AllDevices, bytes.clone());
            let original = world.seen.last().map(|envelope| envelope.id).ok_or("nothing in flight")?;
            if is_of_a_transfer {
                let receiver = Vec::new();
                let packet =
                    super::TransferPacket { sender, receiver, transfer_number: 1, packet_number: 1, is_last: false };
                world.transfer_packets.insert(original, packet);
            }
            for _ in 0..COPIES {
                world.step()?;
                let copy = world.network.in_flight().next().ok_or("the network made no copy")?;
                assert_ne!(copy.id, original);
                assert_eq!(world.original_of(copy.id), original);
                assert_eq!(world.brings_a_name(copy), !is_of_a_transfer);
            }
        }
        Ok(())
    }

    #[test]
    fn a_copy_that_the_network_makes_names_the_message_it_copies() -> Result<(), String> {
        let (mut world, _) = world_with_a_device()?;
        world.faults.duplicate_one_in = 1;
        world.put_in_flight(Participant::Attacker, OTHER_ADDRESS, Destination::AllDevices, ANNOUNCEMENT.to_vec());
        world.step()?;
        let copies = world.history.iter().filter_map(|entry| match entry.happening {
            Happening::Repeated { id, copied } => Some((id, copied)),
            _ => None,
        });
        let sent: Vec<u64> = world.seen.iter().map(|envelope| envelope.id).collect();
        let waiting = world.network.in_flight().map(|envelope| envelope.id);
        assert_eq!(copies.collect::<Vec<_>>(), waiting.zip(sent).collect::<Vec<_>>());
        assert_eq!(world.seen.len(), 1);
        assert_eq!(world.network.len(), 1);
        Ok(())
    }

    /// The key reference and the address of the other device in the tests of `ShownPeer`.
    const OTHER: &[u8] = b"other";
    const OTHER_ADDRESS: &[u8] = b"address";
    /// The version and the kind at the start of two messages.
    const EVIDENCE: [u8; 3] = [1, 0, 0x0A];
    const ANNOUNCEMENT: [u8; 3] = [1, 0, 0x08];

    fn without_an_address(is_member: bool, keeps_key_as_copied: bool) -> ShownPeer {
        let latest = (cpb_status::CPB_STATUS_EMPTY, Vec::new());
        ShownPeer { is_member, keeps_key_as_copied, is_listed: true, latest }
    }

    #[test]
    fn a_member_that_sends_to_a_copied_key_breaks_a_rule_of_its_own() {
        let broken = without_an_address(true, true).sent_to_a_copied_key(OTHER);
        assert!(broken.is_some_and(|violation| violation.detail.contains("keeps as copied")));
        assert!(without_an_address(true, false).sent_to_a_copied_key(OTHER).is_none());
        // The text does not say that the host sends such a device nothing.
        assert!(without_an_address(false, true).sent_to_a_copied_key(OTHER).is_none());
        assert!(is_evidence(&EVIDENCE) && !is_evidence(&ANNOUNCEMENT));
    }

    #[test]
    fn a_device_whose_key_is_kept_as_copied_has_no_session_and_no_address() {
        let copied = without_an_address(false, true);
        assert!(copied.wrong_address(OTHER, OTHER_ADDRESS).is_none());
        let held = without_an_address(false, false);
        let broken = held.wrong_address(OTHER, OTHER_ADDRESS);
        assert!(broken.is_some_and(|violation| violation.detail.contains("whose session the core holds")));
        let latest = (cpb_status::CPB_STATUS_OK, OTHER_ADDRESS.to_vec());
        let held = ShownPeer { latest, ..held };
        assert!(held.wrong_address(OTHER, OTHER_ADDRESS).is_none());
        assert!(held.wrong_address(OTHER, OTHER).is_some());
    }

    #[test]
    fn an_announcement_sent_back_is_of_the_device_that_made_it_with_its_line() -> Result<(), String> {
        const LINE_BEFORE: &[u8] = b"line";
        let (mut world, host) = world_with_a_device()?;
        let maker = Participant::Device(world.add_device("maker", DeviceConfig::new(SUITE)));
        let with_line = [LINE_BEFORE, &ANNOUNCEMENT].concat();
        world.put_in_flight(maker, OTHER_ADDRESS, Destination::AllDevices, with_line);
        assert!(world.is_of_another(Participant::Device(host), &ANNOUNCEMENT));
        assert!(!world.is_of_another(maker, &ANNOUNCEMENT));
        assert!(!world.is_of_another(Participant::Device(host), &EVIDENCE));
        Ok(())
    }

    #[test]
    fn a_reply_reaches_no_participant_without_power() -> Result<(), String> {
        let (mut world, position) = world_with_a_device()?;
        let address = world.device(position)?.address.clone();
        let reply = Envelope {
            id: 0,
            from: Participant::Attacker,
            from_address: Vec::new(),
            destination: Destination::Reply { address },
            bytes: Vec::new(),
            sent_at: 0,
        };
        assert_eq!(world.recipients(&reply), vec![Participant::Device(position)]);
        world.lose_power(position)?;
        assert!(world.recipients(&reply).is_empty());
        Ok(())
    }

    #[test]
    fn a_message_for_a_device_without_power_carries_the_address_it_was_heard_from() -> Result<(), String> {
        let (mut world, sender) = world_with_a_device()?;
        let other = world.add_device("other", DeviceConfig::new(SUITE));
        let address = world.device(other)?.address.clone();
        world.device(other)?.key_references.insert(OTHER.to_vec());
        let (recipient, origin) = (Participant::Device(sender), Participant::Device(other));
        world.heard.insert(Heard { recipient, address: address.clone(), origin });
        assert!(!world.device(other)?.is_powered());
        assert!(world.check_origin(recipient, "", OTHER, &address, false).is_ok());
        assert!(world.check_origin(recipient, "", OTHER_ADDRESS, &address, false).is_err());
        Ok(())
    }

    #[test]
    fn a_wiped_device_has_no_deadline() -> Result<(), String> {
        let (mut world, position) = world_with_a_device()?;
        world.deadlines = vec![Some(SEED)];
        let (wiped, _) = world.wipe_device(position)?;
        assert!(wiped.is_ok());
        assert_eq!(world.deadlines, vec![None]);
        Ok(())
    }
}
