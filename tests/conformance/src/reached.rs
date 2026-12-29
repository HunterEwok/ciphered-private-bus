// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a life came to, in terms that a test sees at the interface: which store request went wrong and how, what
//! became of the others, which message was refused and by which check, which status a call returned and which event a
//! device reported, each with the role of the device in the group. A life that is kept for a situation names it so in
//! its file (`crate::scripts`), and one that no longer comes to it fails its test, although nothing went wrong in it.
//!
//! A `Situation` has one form as text, for the files and for what is printed:
//!
//! - `ROLE store-fault WAY write RECORD`, or `delete`: a planned fault met this store request (`StoreFault`);
//! - `ROLE store carried-out write RECORD`, or `failed` or `lost`: what became of a store request, `lost` with the
//!   power of the device;
//! - `ROLE refused CHECK MESSAGE`: a log record names the check, for a message of this kind; a file may leave out the
//!   kind;
//! - `ROLE returned FUNCTION STATUS`: a call returned another status than `CPB_STATUS_OK` and `CPB_STATUS_EMPTY`;
//! - `ROLE reported EVENT`, with the reason after `CPB_EVENT_STOPPED`;
//! - `story WORDS`: a move of several steps came to its last one (`Move::last_situations`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::world::{Entry, Happening, MetFault, StoreFault};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status, cpb_stop_reason};

use crate::lives::Move;

/// The words of the text.
const STORE_FAULT: &str = "store-fault";
const STORE: &str = "store";
const REFUSED: &str = "refused";
const RETURNED: &str = "returned";
const REPORTED: &str = "reported";
const STORY: &str = "story";
const WRITE: &str = "write";
const DELETE: &str = "delete";
/// What stands for the kind of a message where a log record names none.
const NO_MESSAGE: &str = "no-message";

/// What a device is in the group when something happens to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// The host.
    Host,
    /// A group member that holds a group state.
    Member,
    /// A group member whose records run on a second device too.
    CopiedMember,
    /// That second device.
    Copy,
    /// A device that has not stored a group state yet.
    NewDevice,
    /// A device that the group owner removed.
    RemovedDevice,
}

impl Role {
    /// Every role with its word. A step gives the number of its place: a new one comes last.
    pub const ALL: [(Self, &'static str); 6] = [
        (Self::Host, "host"),
        (Self::Member, "member"),
        (Self::CopiedMember, "copied-member"),
        (Self::Copy, "copy"),
        (Self::NewDevice, "new-device"),
        (Self::RemovedDevice, "removed-device"),
    ];
}

/// What became of a store request that no planned fault met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fate {
    /// It was carried out.
    CarriedOut,
    /// It failed.
    Failed,
    /// The power failed before it was carried out.
    Lost,
}

impl Fate {
    const ALL: [(Self, &'static str); 3] =
        [(Self::CarriedOut, "carried-out"), (Self::Failed, "failed"), (Self::Lost, "lost")];
}

/// A write or a deletion of a record of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Request {
    /// The number of the kind of the record.
    kind: u32,
    is_deletion: bool,
}

/// What happened to a device. The interface gives the kinds their numbers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    /// A planned fault met its store request.
    StoreFault(StoreFault, Request),
    /// What became of a store request.
    Store(Fate, Request),
    /// A check refused a message of a kind; any kind where a file names none.
    Refused(u32, Option<u32>),
    /// A call returned a status.
    Returned(String, u32),
    /// It reported an event; for one of a stop with the reason.
    Reported(u32, Option<u32>),
}

/// Something that a life came to, or has to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Situation {
    /// Something happened to a device of a role.
    Of(Role, What),
    /// A move of several steps came to its last one.
    Story(&'static str),
}

/// The place of `word` among the names that `name` gives `all`.
fn named<Kind: Copy>(all: &[Kind], name: impl Fn(Kind) -> Option<&'static str>, word: &str) -> Option<Kind> {
    all.iter().copied().find(|kind| name(*kind) == Some(word))
}

fn by_word<Kind: Copy>(all: &[(Kind, &'static str)], word: &str) -> Option<Kind> {
    all.iter().find(|(_, name)| *name == word).map(|(kind, _)| *kind)
}

fn word_of<Kind: Copy + PartialEq>(all: &[(Kind, &'static str)], kind: Kind) -> &'static str {
    all.iter().find(|(one, _)| *one == kind).map_or("", |(_, name)| *name)
}

/// The ends of the stories, in the words of `Life::met`.
fn ends_of_stories() -> impl Iterator<Item = &'static str> {
    Move::STORIES.into_iter().flat_map(|story| story.last_situations().iter().copied())
}

/// Whether a call that returned `status` did what it was called for.
fn says_nothing(status: cpb_status) -> bool {
    matches!(status, cpb_status::CPB_STATUS_OK | cpb_status::CPB_STATUS_EMPTY)
}

impl Request {
    /// A store request for a record of the kind.
    #[must_use]
    pub const fn new(kind: cpb_record_kind, is_deletion: bool) -> Self {
        Self { kind: kind.0, is_deletion }
    }

    fn from_words(operation: &str, record: &str) -> Option<Self> {
        let is_deletion = match operation {
            WRITE => false,
            DELETE => true,
            _ => return None,
        };
        Some(Self::new(named(&cpb_record_kind::ALL, cpb_record_kind::name, record)?, is_deletion))
    }
}

impl fmt::Display for Request {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(text, "{} {:?}", if self.is_deletion { DELETE } else { WRITE }, cpb_record_kind(self.kind))
    }
}

impl What {
    fn from_words(words: &[&str]) -> Option<Self> {
        let message = |word: &str| {
            let kind = named(&cpb_message_kind::ALL, cpb_message_kind::name, word).map(|kind| kind.0);
            kind.or_else(|| (word == NO_MESSAGE).then(|| cpb_message_kind::default().0))
        };
        match words {
            [STORE_FAULT, way, operation, record] => {
                Some(Self::StoreFault(StoreFault::named(way)?, Request::from_words(operation, record)?))
            }
            [STORE, fate, operation, record] => {
                Some(Self::Store(by_word(&Fate::ALL, fate)?, Request::from_words(operation, record)?))
            }
            [REFUSED, check, kind @ ..] => {
                let check = named(&cpb_check::ALL, cpb_check::name, check)?;
                let kind = match kind {
                    [] => None,
                    [kind] => Some(message(kind)?),
                    _ => return None,
                };
                (check != cpb_check::CPB_CHECK_NONE).then_some(Self::Refused(check.0, kind))
            }
            [RETURNED, function, status] => {
                let status = named(&cpb_status::ALL, cpb_status::name, status)?;
                (!says_nothing(status)).then(|| Self::Returned((*function).to_owned(), status.0))
            }
            [REPORTED, event, reason @ ..] => {
                let event = named(&cpb_event_kind::ALL, cpb_event_kind::name, event)?;
                match (event == cpb_event_kind::CPB_EVENT_STOPPED, reason) {
                    (true, [reason]) => {
                        let reason = named(&cpb_stop_reason::ALL, cpb_stop_reason::name, reason)?;
                        Some(Self::Reported(event.0, Some(reason.0)))
                    }
                    (false, []) => Some(Self::Reported(event.0, None)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

impl fmt::Display for What {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoreFault(way, request) => write!(text, "{STORE_FAULT} {way} {request}"),
            Self::Store(fate, request) => write!(text, "{STORE} {} {request}", word_of(&Fate::ALL, *fate)),
            Self::Refused(check, None) => write!(text, "{REFUSED} {:?}", cpb_check(*check)),
            Self::Refused(check, Some(message)) => {
                write!(text, "{REFUSED} {:?} ", cpb_check(*check))?;
                match cpb_message_kind(*message).name() {
                    Some(name) => text.write_str(name),
                    None => text.write_str(NO_MESSAGE),
                }
            }
            Self::Returned(function, status) => write!(text, "{RETURNED} {function} {:?}", cpb_status(*status)),
            Self::Reported(event, None) => write!(text, "{REPORTED} {:?}", cpb_event_kind(*event)),
            Self::Reported(event, Some(reason)) => {
                write!(text, "{REPORTED} {:?} {:?}", cpb_event_kind(*event), cpb_stop_reason(*reason))
            }
        }
    }
}

impl Situation {
    /// The situation that `words` tell; none if they tell none.
    #[must_use]
    pub fn from_words(words: &[&str]) -> Option<Self> {
        match words {
            [STORY, words @ ..] => {
                let told = words.join(" ");
                ends_of_stories().find(|end| *end == told).map(Self::Story)
            }
            [role, what @ ..] => Some(Self::Of(by_word(&Role::ALL, role)?, What::from_words(what)?)),
            [] => None,
        }
    }

    /// The function of the interface that it names, if it names one.
    #[must_use]
    pub fn function(&self) -> Option<&str> {
        match self {
            Self::Of(_, What::Returned(function, _)) => Some(function),
            _ => None,
        }
    }

    /// Whether a life that came to `reached` came to this.
    fn is_met_by(&self, reached: &Self) -> bool {
        match (self, reached) {
            (Self::Of(role, What::Refused(check, None)), Self::Of(other, What::Refused(named, _))) => {
                (role, check) == (other, named)
            }
            _ => self == reached,
        }
    }
}

impl fmt::Display for Situation {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Of(role, what) => write!(text, "{} {what}", word_of(&Role::ALL, *role)),
            Self::Story(end) => write!(text, "{STORY} {end}"),
        }
    }
}

/// The first of `expected` that a life did not come to: it has to come to each of them after the one before.
#[must_use]
pub fn first_missed<'a>(expected: &'a [Situation], reached: &[Situation]) -> Option<&'a Situation> {
    let mut left = reached.iter();
    expected.iter().find(|wanted| !left.any(|one| wanted.is_met_by(one)))
}

/// What a life came to, each once with how often, in order of its words.
#[must_use]
pub fn counted(reached: &[Situation]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for one in reached {
        let count: &mut usize = counts.entry(one.to_string()).or_default();
        *count = count.saturating_add(1);
    }
    counts
}

/// A planned fault that met a store request.
#[derive(Clone, Copy, Debug)]
pub struct Met {
    /// Where in the history.
    pub at: usize,
    /// How the request went wrong.
    pub fault: StoreFault,
    /// The request.
    pub request: MetFault,
}

/// Reads the history of a life as it goes on.
#[derive(Clone, Debug, Default)]
pub struct Reached {
    /// The place in the history up to which it was read.
    read: usize,
    /// The record that each store request of a device names, by the device and the number of the request.
    asked: BTreeMap<(usize, u32), Request>,
    /// The devices that have stored a group state.
    hold_a_group_state: BTreeSet<usize>,
    /// What the life came to, in order.
    pub situations: Vec<Situation>,
}

impl Reached {
    /// Reads what `world` went through before the life began: only which device holds a group state matters of it.
    #[must_use]
    pub fn begin(world: &World) -> Self {
        let mut reached = Self::default();
        reached.go_on(world, |_| None, None);
        reached.situations.clear();
        reached
    }

    /// Reads on to the end of the history. `role` says what each device is in the group as the group owner knows it,
    /// and `met` the planned fault that met a store request since the last time, if one did.
    pub fn go_on(&mut self, world: &World, role: impl Fn(usize) -> Option<Role>, met: Option<Met>) {
        let history = world.history.get(self.read..).unwrap_or_default();
        for (place, entry) in (self.read..).zip(history) {
            if let Some(met) = met.filter(|met| met.at == place) {
                self.meet(&role, met);
            }
            if let Participant::Device(device) = entry.participant {
                if let Some(what) = self.what_happened(device, entry) {
                    let role = self.role_of(device, &role);
                    self.situations.push(Situation::Of(role, what.clone()));
                    self.keep(device, &what);
                }
            }
        }
        // The fault may be the last thing that happened.
        if let Some(met) = met.filter(|met| met.at >= world.history.len()) {
            self.meet(&role, met);
        }
        self.read = world.history.len();
    }

    fn meet(&mut self, role: &impl Fn(usize) -> Option<Role>, met: Met) {
        let request = Request { kind: met.request.name.kind, is_deletion: met.request.is_deletion };
        let role = self.role_of(met.request.device, role);
        self.situations.push(Situation::Of(role, What::StoreFault(met.fault, request)));
    }

    /// What a device is: a group member that has not stored a group state is still a new device.
    pub fn role_of(&self, device: usize, role: &impl Fn(usize) -> Option<Role>) -> Role {
        match role(device) {
            Some(Role::Member) | None if !self.hold_a_group_state.contains(&device) => Role::NewDevice,
            Some(role) => role,
            None => Role::Member,
        }
    }

    fn keep(&mut self, device: usize, what: &What) {
        // The host holds its group state in a record of its own.
        const GROUP_STATES: [cpb_record_kind; 2] =
            [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE];
        if GROUP_STATES.iter().any(|kind| *what == What::Store(Fate::CarriedOut, Request::new(*kind, false))) {
            self.hold_a_group_state.insert(device);
        }
    }

    fn what_happened(&mut self, device: usize, entry: &Entry) -> Option<What> {
        let of_a_store =
            |store_id: u32, fate: Fate| self.asked.get(&(device, store_id)).map(|request| What::Store(fate, *request));
        match &entry.happening {
            Happening::StoreAsked { store_id, name, record } => {
                let request = Request { kind: name.kind, is_deletion: record.is_none() };
                self.asked.insert((device, *store_id), request);
                None
            }
            Happening::Stored { store_id, written } => {
                of_a_store(*store_id, if *written { Fate::CarriedOut } else { Fate::Failed })
            }
            Happening::StoreAfterPowerLoss { store_id, left } => of_a_store(
                *store_id,
                match left {
                    AfterPowerLoss::New => Fate::CarriedOut,
                    AfterPowerLoss::Old => Fate::Lost,
                },
            ),
            Happening::Log(logged) => (logged.check != cpb_check::CPB_CHECK_NONE)
                .then_some(What::Refused(logged.check.0, Some(logged.message_kind.0))),
            Happening::Call(call) | Happening::Delivered { call, .. } => {
                (!says_nothing(call.status)).then(|| What::Returned(call.function.to_owned(), call.status.0))
            }
            Happening::Event(event) => {
                let reason = match event.detail {
                    EventDetail::Stopped { reason } => Some(reason),
                    _ => None,
                };
                Some(What::Reported(event.kind.0, reason))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::{AfterPowerLoss, RecordName};
    use cpb_simulator::world::{Entry, Happening, MetFault, RecordMark, StoreFault};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_status, cpb_stop_reason};

    use super::{Met, Reached, Role, Situation, first_missed};

    const SEED: u64 = 1;
    const DEVICE: usize = 0;
    const FIRST: u32 = 1;
    const SECOND: u32 = 2;
    const MARK: RecordMark = RecordMark { length: 1, hash: 1 };

    fn name_of(kind: cpb_record_kind) -> RecordName {
        RecordName { kind: kind.0, index: 0 }
    }

    fn told(text: &str) -> Option<Situation> {
        Situation::from_words(&text.split_whitespace().collect::<Vec<_>>())
    }

    fn all(texts: &[&str]) -> Vec<Situation> {
        texts.iter().filter_map(|text| told(text)).collect()
    }

    #[test]
    fn a_situation_is_read_from_its_text_and_a_wrong_word_is_none() {
        for text in [
            "new-device store-fault PowerLostBeforeItAlone write CPB_RECORD_GROUP_STATE",
            "copied-member store-fault FailsAndPowerIsLostAfter1 delete CPB_RECORD_GROUP",
            "copy store carried-out write CPB_RECORD_BOOT_COUNT_AND_SEED",
            "removed-device refused CPB_CHECK_ADDRESSEE CPB_MESSAGE_KEY_NOT_IN_GROUP",
            "host refused CPB_CHECK_CAPACITY no-message",
            "host refused CPB_CHECK_CAPACITY",
            "member returned cpb_core_start_session CPB_STATUS_STOPPED",
            "member reported CPB_EVENT_READY",
            "member reported CPB_EVENT_STOPPED CPB_STOP_REMOVED",
            "story transfers to the host that overtook the packets before them",
        ] {
            assert_eq!(told(text).map(|situation| situation.to_string()).as_deref(), Some(text));
        }
        for text in [
            "",
            "member",
            "guest reported CPB_EVENT_READY",
            "member reported CPB_EVENT_NONE",
            "member reported CPB_EVENT_STOPPED",
            "member returned cpb_core_start_session CPB_STATUS_OK",
            "member store-fault Never write CPB_RECORD_GROUP",
            "member store-fault Fails read CPB_RECORD_GROUP",
            "member refused CPB_CHECK_NONE",
            "story of another end",
        ] {
            assert_eq!(told(text), None, "{text}");
        }
    }

    /// The power of a new device fails at the write of its group state, and it starts again as a new device; then it
    /// stores a group state and is a group member.
    #[test]
    fn a_history_is_told_with_the_role_of_the_device_at_the_time() {
        let of_the_device = |happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening };
        let asks = |store_id, kind| Happening::StoreAsked { store_id, name: name_of(kind), record: Some(MARK) };
        let mut world = World::new(SEED);
        let mut reached = Reached::begin(&world);
        world.history.extend(
            [
                asks(FIRST, cpb_record_kind::CPB_RECORD_GROUP),
                asks(SECOND, cpb_record_kind::CPB_RECORD_GROUP_STATE),
                Happening::PowerLost,
                Happening::StoreAfterPowerLoss { store_id: FIRST, left: AfterPowerLoss::New },
                Happening::StoreAfterPowerLoss { store_id: SECOND, left: AfterPowerLoss::Old },
            ]
            .map(of_the_device),
        );
        let request =
            MetFault { device: DEVICE, name: name_of(cpb_record_kind::CPB_RECORD_GROUP_STATE), is_deletion: false };
        let met = Met { at: 2, fault: StoreFault::PowerLostBeforeItAlone, request };
        let role = |_: usize| Some(Role::Member);
        reached.go_on(&world, role, Some(met));
        let stopped = EventDetail::Stopped { reason: cpb_stop_reason::CPB_STOP_REMOVED.0 };
        world.history.extend(
            [
                asks(FIRST, cpb_record_kind::CPB_RECORD_GROUP_STATE),
                Happening::Stored { store_id: FIRST, written: true },
                Happening::Call(Call { function: "cpb_core_confirm_store", status: cpb_status::CPB_STATUS_OK }),
                Happening::Event(Event { kind: cpb_event_kind::CPB_EVENT_STOPPED, state_version: 0, detail: stopped }),
            ]
            .map(of_the_device),
        );
        reached.go_on(&world, role, None);
        let expected = [
            "new-device store-fault PowerLostBeforeItAlone write CPB_RECORD_GROUP_STATE",
            "new-device store carried-out write CPB_RECORD_GROUP",
            "new-device store lost write CPB_RECORD_GROUP_STATE",
            "new-device store carried-out write CPB_RECORD_GROUP_STATE",
            "member reported CPB_EVENT_STOPPED CPB_STOP_REMOVED",
        ];
        assert_eq!(reached.situations.iter().map(ToString::to_string).collect::<Vec<_>>(), expected);
        // What came before a life is none of what it came to, but the group member is known for one.
        let mut later = Reached::begin(&world);
        assert_eq!(later.situations, []);
        world.history.push(of_the_device(Happening::Stored { store_id: SECOND, written: false }));
        later.go_on(&world, role, None);
        assert_eq!(later.situations, all(&["member store failed write CPB_RECORD_GROUP_STATE"]));
    }

    #[test]
    fn situations_are_met_in_their_order() {
        const READY: &str = "member reported CPB_EVENT_READY";
        const REFUSED: &str = "host refused CPB_CHECK_SESSION CPB_MESSAGE_PACKET";
        let reached = all(&[READY, REFUSED]);
        let missed = |expected: &[&str]| first_missed(&all(expected), &reached).map(ToString::to_string);
        assert_eq!(missed(&[READY, REFUSED]), None);
        assert_eq!(missed(&["host refused CPB_CHECK_SESSION"]), None);
        assert_eq!(missed(&[REFUSED, READY]).as_deref(), Some(READY));
        assert_eq!(missed(&[READY, READY]).as_deref(), Some(READY));
        assert_eq!(missed(&["member refused CPB_CHECK_SESSION"]).as_deref(), Some("member refused CPB_CHECK_SESSION"));
    }
}
