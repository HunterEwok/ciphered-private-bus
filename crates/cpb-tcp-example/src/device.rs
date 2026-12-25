// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The logical device of this program with its application protocols, its records on the disk and
//! its connections: everything that the logical device asks for is done here, in the order that
//! its interface gives (`api.md` 5).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use core::time::Duration;

use cpb::codec::{CipherSuite, MessageKind};
use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::config::{Config, Limits as DeviceLimits};
use cpb::device::events::Event;
use cpb::device::log::{KeyReference, LogRecord};
use cpb::device::names::{DiagnosticsMode, KeyLocation, LogLevel, RecordKind, StopReason, StoreOperation};
use cpb::device::random::MIN_ENTROPY_LENGTH;
use cpb::device::transfers::Direction;
use cpb::device::transmit::{Destination, TransportAddress};
use cpb::device::{Core, StorePart, Tables as DeviceTables};
use cpb::status::Status;
use cpb_application_protocols::{
    ApplicationProtocols, DescriptionTexts, Form, Handled, Limits, Notifications, ProtocolDefinition, RequestMode,
    RequestModes, RequestResponse, Tables,
};

use crate::errors::{Details, Errors};
use crate::failure::{Cause, Failure};
use crate::files::SecretBytes;
use crate::frame::LONGEST_MESSAGE;
use crate::links::{LinkId, Links};
use crate::owner::{Owner, OwnerPublicKeys};
use crate::random::random_bytes;
use crate::screen::say;
use crate::storage::{RecordName, Storage};

/// The cipher suite of the groups this program makes.
pub(crate) const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;

/// The devices of a group, at most.
pub(crate) const MOST_DEVICES: u32 = 8;

/// The transfers the logical device holds open at once.
const OPEN_TRANSFERS: u32 = 8;
/// The packet numbers per received transfer the logical device remembers.
const RECEIVE_WINDOW: u32 = 64;
/// The addresses the logical device keeps for each other device.
const ADDRESSES_PER_PEER: u32 = 2;

/// The memory of the logical device. The crate may give its limits more fields, so they start from
/// the default.
fn device_limits() -> DeviceLimits {
    let mut limits = DeviceLimits::default();
    limits.max_peers = MOST_DEVICES;
    limits.max_open_transfers = OPEN_TRANSFERS;
    limits.max_queued_packets = 8;
    limits.receive_window = RECEIVE_WINDOW;
    limits.max_hosted_members = MOST_DEVICES;
    limits.kept_owner_key_updates = 2;
    limits.max_hosted_epochs = 2;
    limits.max_admission_requests = 1;
    limits.max_bootstrapping_codes = 1;
    limits.max_copied_keys = MOST_DEVICES;
    limits.max_message_part = 4096;
    limits.max_queued_outputs = 64;
    limits.max_log_records = 256;
    limits.max_addresses_per_peer = ADDRESSES_PER_PEER;
    limits
}

/// The most data packets of one message of the protocols of this program.
const LONGEST_MESSAGE_IN_PACKETS: u32 = 2;

/// The memory of the application protocols.
const PROTOCOL_LIMITS: Limits = Limits {
    max_exchanges: 8,
    longest_request_sent: LONGEST_MESSAGE_IN_PACKETS,
    max_outgoing_messages: 8,
    longest_message_sent: LONGEST_MESSAGE_IN_PACKETS,
    max_incoming_messages: 8,
    longest_message_taken: LONGEST_MESSAGE_IN_PACKETS,
    max_messages_per_sender: 4,
    max_request_records: 8,
    max_request_sources: 8,
    max_remembered_transfers: 16,
    max_protocols: 8,
    max_exceptions: 1,
    max_log_records: 64,
};

/// The protocol of this program with requests: the other device shows a note and answers with the
/// number of notes it has shown since it started. A second showing would be a second effect, so
/// the mode is at most once.
pub(crate) const NOTE: u16 = 0xF001;
const NOTE_NAME: &str = "com.example.cpb-tcp.note";
/// The protocol of this program whose transfers carry a text, without a response. Whether one
/// arrived is asked with Transfer Receipt.
pub(crate) const TEXT: u16 = 0xF002;
const TEXT_NAME: &str = "com.example.cpb-tcp.text";
/// The longest text, in data packets.
const LONGEST_TEXT_IN_PACKETS: u32 = 1;

/// What the program says of itself in a device description.
const DESCRIPTION: DescriptionTexts<'static> = DescriptionTexts {
    manufacturer: "Ciphered Private Bus",
    model: "TCP example",
    software_version: env!("CARGO_PKG_VERSION"),
};

/// The result of a record that is stored, as `cpb_core_confirm_store` takes it.
const STORED: u32 = 0;
/// The error code that goes with [`STORED`].
const NO_ERROR_CODE: i32 = 0;

/// What the logical device tells, for the command that runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum News {
    /// A pipe to another device is there.
    PeerConnected(KeyReference),
    /// The name of another device in the group is known.
    PeerNamed(KeyReference),
    /// A new group state is held.
    GroupStateAccepted,
    /// The host let this new device in; the group owner decides next.
    Bootstrapped,
    /// A new device waits for the decision of the group owner.
    AdmissionRequest,
    /// The bootstrapping code is closed.
    CodeClosed(CodeCloseReason),
    /// The device goes on no more in its group.
    Stopped(StopReason),
    /// A text came in a transfer of its own.
    Text { from: KeyReference, bytes: Vec<u8> },
}

/// The logical device and all that belongs to it.
#[derive(Debug)]
pub(crate) struct Device {
    pub(crate) core: Core<'static>,
    pub(crate) protocols: ApplicationProtocols<'static>,
    pub(crate) links: Links,
    pub(crate) errors: Errors,
    storage: Storage,
    owner: Option<Owner>,
    /// The parts of the record or message that is being given.
    parts: SecretBytes,
    /// The last announcement to all devices in this session: a device that connects later has not
    /// got it.
    announcement: Option<Arc<[u8]>>,
    started: Instant,
    /// Whether the records that were given back name a group.
    pub(crate) holds_group: bool,
    /// Why each address that does not answer did not the last time.
    pub(crate) last_not_reached: BTreeMap<String, String>,
}

fn entries<T: Default>(length: usize) -> &'static mut [T] {
    // The one logical device lives as long as the program.
    Box::leak((0..length).map(|_| T::default()).collect())
}

fn new_core() -> Result<Core<'static>, cpb::device::failure::Failure> {
    let config = Config::new(&[SUITE], device_limits(), KeyLocation::InLibrary, LONGEST_MESSAGE_IN_PACKETS)?;
    let plan = config.plan()?;
    let tables = DeviceTables {
        store: entries(plan.store_slots),
        events: entries(plan.event_slots),
        log: entries(plan.log_slots),
        peers: entries(plan.peer_slots),
        addresses: entries(plan.address_slots),
        copied: entries(plan.copied_slots),
        taken_sessions: entries(plan.taken_session_slots),
        transfers: entries(plan.transfer_slots),
        queue: entries(plan.queue_slots),
        codes: entries(plan.code_slots),
        exchanges: entries(plan.exchange_slots),
        requests: entries(plan.request_slots),
        bytes: entries(plan.areas.total()?),
    };
    Core::new(config, tables)
}

fn new_protocols(core: &mut Core<'static>) -> Result<ApplicationProtocols<'static>, Failure> {
    let plan = PROTOCOL_LIMITS
        .plan(OPEN_TRANSFERS, RECEIVE_WINDOW)
        .ok_or_else(|| Failure::program(START_PHRASE, "the limits of the application protocols have no plan"))?;
    let tables = Tables {
        exchanges: entries(plan.exchanges),
        outgoing: entries(plan.outgoing),
        incoming: entries(plan.incoming),
        records: entries(plan.records),
        sources: entries(plan.sources),
        transfers: entries(plan.transfers),
        protocols: entries(plan.protocols),
        exceptions: entries(plan.exceptions),
        log: entries(plan.log),
        requests: entries(plan.request_bytes),
        outgoing_messages: entries(plan.outgoing_bytes),
        incoming_messages: entries(plan.incoming_bytes),
        windows: entries(plan.window_bytes),
    };
    let mut protocols = ApplicationProtocols::new(PROTOCOL_LIMITS, tables, core).map_err(Failure::refused)?;
    let note = RequestResponse {
        longest_request: LONGEST_MESSAGE_IN_PACKETS,
        longest_response: LONGEST_MESSAGE_IN_PACKETS,
        modes: RequestModes::All(RequestMode::AtMostOnce),
        notifications: Notifications::NotTaken,
    };
    let own = |number, private_name, form| ProtocolDefinition { number, private_name, form };
    for definition in [
        ProtocolDefinition::echo(true),
        ProtocolDefinition::device_description(true, Notifications::NotTaken, LONGEST_MESSAGE_IN_PACKETS),
        ProtocolDefinition::transfer_receipt(true),
        own(NOTE, NOTE_NAME, Form::RequestResponse(note)),
        own(TEXT, TEXT_NAME, Form::Other { longest_transfer: LONGEST_TEXT_IN_PACKETS }),
    ] {
        protocols.define_protocol(core, definition).map_err(Failure::refused)?;
    }
    protocols.set_description_texts(DESCRIPTION).map_err(Failure::refused)?;
    Ok(protocols)
}

/// What the person reads if the device does not start.
const START_PHRASE: &str = "The device could not start.";
/// The cause if something needs the group owner in a command that was started without it.
const NO_OWNER_CAUSE: &str = "the directory of the group owner is not given";

/// The description of a log record with its cause, whatever the diagnostics mode of the device is.
fn describe(record: &LogRecord) -> String {
    let mut text = String::new();
    let mut with_cause = *record;
    with_cause.diagnostics = DiagnosticsMode::Debug;
    // Writing into a string does not fail.
    let _ = with_cause.describe(&mut text);
    text
}

impl Device {
    /// Starts a logical device with the records in `storage`. It is in no session yet.
    pub(crate) fn open(storage: Storage, owner: Option<Owner>, errors: Errors) -> Result<Self, (Failure, Errors)> {
        let mut core = match new_core() {
            Ok(core) => core,
            Err(failure) => {
                let record = format!("{failure:?}");
                let cause = Cause::LogicalDevice { status: failure.status, record };
                return Err((Failure { phrase: START_PHRASE.to_owned(), cause }, errors));
            }
        };
        let protocols = match new_protocols(&mut core) {
            Ok(protocols) => protocols,
            Err(failure) => return Err((failure, errors)),
        };
        let mut device = Self {
            core,
            protocols,
            links: Links::new(),
            errors,
            storage,
            owner,
            parts: SecretBytes::zeroed(0),
            announcement: None,
            started: Instant::now(),
            holds_group: false,
            last_not_reached: BTreeMap::new(),
        };
        match device.load() {
            Ok(()) => Ok(device),
            Err(failure) => Err((failure, device.errors)),
        }
    }

    fn load(&mut self) -> Result<(), Failure> {
        let mode = match self.errors.details() {
            Details::Shown => DiagnosticsMode::Debug,
            Details::InLogOnly => DiagnosticsMode::Release,
        };
        self.protocols.set_diagnostics_mode(mode);
        self.call(START_PHRASE, |core, _| core.set_diagnostics_mode(mode.value()))?;
        let random = random_bytes(MIN_ENTROPY_LENGTH)?;
        self.call(START_PHRASE, |core, _| core.add_entropy(random.as_slice()))?;
        for (name, bytes) in self.storage.load()? {
            self.holds_group |= name.kind == RecordKind::Group.value();
            let length = u64::try_from(bytes.as_slice().len()).unwrap_or(u64::MAX);
            self.call("The files of this device are damaged.", |core, _| {
                core.load_record(name.kind, name.index, length, 0, bytes.as_slice())
            })?;
        }
        Ok(())
    }

    /// Makes the keys of the group owner in the directory of the owner.
    pub(crate) fn make_owner_keys(&self, cipher_suite: u32) -> Result<OwnerPublicKeys, Failure> {
        let owner = self.owner.as_ref().ok_or_else(|| Failure::program(START_PHRASE, NO_OWNER_CAUSE))?;
        owner.make_keys(cipher_suite)
    }

    /// The time for the logical device: milliseconds since the program started, which never go back.
    pub(crate) fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The moment of a time of the logical device.
    pub(crate) fn moment(&self, time: u64) -> Option<Instant> {
        self.started.checked_add(Duration::from_millis(time))
    }

    /// Calls the logical device with the time. A refusal becomes a failure with `phrase` and the
    /// record that the logical device left of it.
    pub(crate) fn call<T>(
        &mut self,
        phrase: &str,
        work: impl FnOnce(&mut Core<'static>, u64) -> Result<T, Status>,
    ) -> Result<T, Failure> {
        let now = self.now();
        work(&mut self.core, now).map_err(|status| {
            let record = self.core.last_error().map(describe).unwrap_or_default();
            // The record of this error goes into the log now, not once more as one that came by itself.
            self.take_log(false);
            Failure { phrase: phrase.to_owned(), cause: Cause::LogicalDevice { status, record } }
        })
    }

    /// Makes the key of this device. The first random value of a start waits until the random seed is
    /// stored (`api.md` 2.5): the refused call asks for the record, and the next one passes.
    pub(crate) fn make_device_key(&mut self, cipher_suite: u32) -> Result<(), Failure> {
        const PHRASE: &str = "The key of the device could not be made.";
        if let Err(refused) = self.call(PHRASE, |core, _| core.generate_device_key(cipher_suite)) {
            if !matches!(refused.cause, Cause::LogicalDevice { status: Status::SeedNotStored, .. }) {
                return Err(refused);
            }
            self.work()?;
            self.call(PHRASE, |core, _| core.generate_device_key(cipher_suite))?;
        }
        self.work().map(|_| ())
    }

    /// Gives a message that came over `link` to the logical device.
    pub(crate) fn receive(&mut self, link: LinkId, bytes: &[u8]) {
        let Some(from) = TransportAddress::new(&link.0.to_be_bytes()) else { return };
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let now = self.now();
        // Whoever reaches the port can send anything: what the logical device refuses is in the log.
        let _ = self.core.receive(now, &from, length, 0, bytes);
    }

    /// Tells a device that has just connected of the current session.
    pub(crate) fn greet(&mut self, link: LinkId) {
        if let Some(announcement) = &self.announcement {
            self.links.send(link, announcement);
        }
    }

    /// Closes the connections of a device that answers no more. TCP may notice only after a long time
    /// that nobody is at the other end, and the program dials again only once a connection has ended.
    pub(crate) fn close_connections_of(&mut self, device: &KeyReference) -> Result<(), Failure> {
        for position in 0..ADDRESSES_PER_PEER {
            let Ok((address, _)) = self.core.peer_address(device.as_bytes(), position) else { break };
            if let Some(peer) = link_of(&address).and_then(|link| self.links.close(link)) {
                say(format!("TCP connection with {peer} closed: the device did not answer."))?;
            }
        }
        Ok(())
    }

    /// Does everything that the logical device asks for, until it asks for nothing more. Gives what
    /// it told.
    pub(crate) fn work(&mut self) -> Result<Vec<News>, Failure> {
        let mut news = Vec::new();
        loop {
            let stored = self.store()?;
            let sent = self.transmit()?;
            let told = self.take_events(&mut news)?;
            let signed = self.sign()?;
            self.take_log(true);
            if !(stored || sent || told || signed) {
                return Ok(news);
            }
        }
    }

    /// Stores every record; the logical device goes on with each once it is on the disk.
    fn store(&mut self) -> Result<bool, Failure> {
        const PHRASE: &str = "This device could not save its state and stops.";
        let mut any = false;
        while let Some(record) = self.next_record()? {
            any = true;
            let bytes = core::mem::replace(&mut self.parts, SecretBytes::zeroed(0));
            let name = record.name;
            let shown = format!("store record {} {}", name.kind, name.index);
            let failed = |error| Failure::system(PHRASE, shown.clone(), error);
            let earlier = match record.operation {
                StoreOperation::Write if name.kind == RecordKind::GroupCopy.value() => {
                    let owner = self.owner.as_ref().ok_or_else(|| {
                        Failure::program(
                            "A change of the group is not finished. Please start this command with --owner and the \
                             directory of the group owner.",
                            NO_OWNER_CAUSE,
                        )
                    })?;
                    owner.save_group_copy(bytes.as_slice()).map_err(failed)?;
                    None
                }
                StoreOperation::Write => Some(self.storage.write(name, bytes.as_slice()).map_err(failed)?),
                StoreOperation::Delete => Some(self.storage.delete(name).map_err(failed)?),
            };
            self.call(PHRASE, |core, _| core.confirm_store(record.store_id, STORED, NO_ERROR_CODE))?;
            // Only now is the earlier copy needed no more (`api.md` 5.2).
            if let Some(earlier) = earlier.filter(|_| record.secret) {
                earlier.erase().map_err(|error| Failure::system(PHRASE, "erase an earlier record", error))?;
            }
        }
        Ok(any)
    }

    /// Takes the next record whole, its bytes in `parts`.
    fn next_record(&mut self) -> Result<Option<RecordToStore>, Failure> {
        const PHRASE: &str = "This device could not give its state to be saved.";
        loop {
            let polled = match self.core.poll_store() {
                Ok(Some(part)) => {
                    if part.offset == 0 {
                        self.parts = SecretBytes::zeroed(length_of(part.record_length));
                    }
                    put(self.parts.as_mut_slice(), part.offset, part.part);
                    let whole = is_last(part.offset, part.part, part.record_length);
                    Ok(Some((RecordToStore::of(&part), whole)))
                }
                Ok(None) => Ok(None),
                Err(status) => Err(status),
            };
            match self.call(PHRASE, |_, _| polled)? {
                Some((record, true)) => return Ok(Some(record)),
                Some((_, false)) => {}
                None => return Ok(None),
            }
        }
    }

    /// Sends every message.
    fn transmit(&mut self) -> Result<bool, Failure> {
        let mut any = false;
        let mut message = Vec::new();
        loop {
            let polled = self.core.poll_transmit().map(|part| {
                part.map(|part| {
                    message.extend_from_slice(part.part);
                    is_last(part.offset, part.part, part.message_length).then_some(part.destination)
                })
            });
            match self.call("The device could not send.", |_, _| polled)? {
                Some(Some(destination)) => {
                    any = true;
                    self.send(&destination, core::mem::take(&mut message).into());
                }
                Some(None) => {}
                None => return Ok(any),
            }
        }
    }

    fn send(&mut self, destination: &Destination, message: Arc<[u8]>) {
        if message.len() > LONGEST_MESSAGE {
            self.errors.note(&format!("not sent: a message of {} bytes is too long", message.len()));
            return;
        }
        let taken = match destination {
            Destination::AllDevices => {
                let taken = self.links.send_to_all(&message);
                if is_announcement(&message) {
                    self.announcement = Some(message);
                    // Whoever connects later gets it then.
                    return;
                }
                taken
            }
            // The device may have come back over another connection since its last message.
            Destination::Device { address, .. } => {
                link_of(address).is_some_and(|link| self.links.send(link, &message)) || self.links.send_to_all(&message)
            }
            Destination::Reply { address } => link_of(address).is_some_and(|link| self.links.send(link, &message)),
            // Only a group closure goes to the application, and this program closes no group.
            Destination::Application => false,
        };
        if !taken {
            self.errors.note("not sent: no connection took the message");
        }
    }

    /// Takes the events, first for the application protocols.
    fn take_events(&mut self, news: &mut Vec<News>) -> Result<bool, Failure> {
        let mut any = false;
        while let Some((event, version)) = self.call("The device could not go on.", |core, _| core.poll_event())? {
            any = true;
            let now = self.now();
            if self.protocols.handle_event(&mut self.core, now, &event, version) == Handled::ForApplication {
                news.extend(self.news_of(&event));
            }
        }
        Ok(any)
    }

    fn news_of(&self, event: &Event) -> Option<News> {
        match *event {
            Event::PeerSessionStarted { device } => Some(News::PeerConnected(device)),
            Event::PeerDisplayName { device, .. } => Some(News::PeerNamed(device)),
            Event::GroupStateAccepted { .. } => Some(News::GroupStateAccepted),
            Event::Bootstrapped { .. } => Some(News::Bootstrapped),
            Event::AdmissionRequestHeld { .. } => Some(News::AdmissionRequest),
            Event::BootstrappingCodeClosed { reason, .. } => Some(News::CodeClosed(reason)),
            Event::Stopped { reason } => Some(News::Stopped(reason)),
            // The longest text has one data packet, so each packet is a whole text.
            Event::PacketAccepted { transfer, payload, .. } if transfer.direction == Direction::Incoming => {
                Some(News::Text { from: transfer.device, bytes: self.core.event_bytes(payload).to_vec() })
            }
            _ => None,
        }
    }

    /// Gives every signature of the group owner that is asked for.
    fn sign(&mut self) -> Result<bool, Failure> {
        const PHRASE: &str = "The group owner could not sign.";
        let mut any = false;
        loop {
            let owner = self.owner.as_ref();
            let signed = self.core.poll_signature_request().map(|request| {
                request.map(|request| {
                    let owner = owner.ok_or_else(|| {
                        Failure::program(
                            "This needs the keys of the group owner. Please add --owner and their directory.",
                            NO_OWNER_CAUSE,
                        )
                    })?;
                    Ok((request.request_id, owner.sign(&request)?))
                })
            });
            let Some(signed) = self.call(PHRASE, |_, _| signed)? else { return Ok(any) };
            let (request_id, signature) = signed?;
            self.call(PHRASE, |core, _| core.supply_signature(request_id, &signature))?;
            any = true;
        }
    }

    /// Moves the log records into the log of the program. With `show`, those of errors and warnings
    /// that no call reported are shown to the person too.
    fn take_log(&mut self, show: bool) {
        while let Ok(Some(record)) = self.core.poll_log() {
            let entry = format!("{:?}: {}", record.level, describe(&record));
            if show && matches!(record.level, LogLevel::Error | LogLevel::Warning) {
                let cause = Cause::LogicalDevice { status: record.status, record: describe(&record) };
                self.errors.show(&Failure { phrase: "The device reported a problem.".to_owned(), cause });
            } else {
                self.errors.note(&entry);
            }
        }
        while let Some(record) = self.protocols.poll_log() {
            self.errors.note(&format!("application protocols: {record}"));
        }
    }

    /// Writes what waits, closes the connections and erases the keys in memory.
    pub(crate) fn finish(mut self) -> Errors {
        self.links.finish();
        self.protocols.wipe();
        if let Err(failure) = self.call("The device could not erase its memory.", |core, _| core.wipe()) {
            self.errors.show(&failure);
        }
        self.errors
    }
}

/// A record that the logical device gave whole.
#[derive(Clone, Copy, Debug)]
struct RecordToStore {
    store_id: u32,
    operation: StoreOperation,
    secret: bool,
    name: RecordName,
}

impl RecordToStore {
    fn of(part: &StorePart<'_>) -> Self {
        Self {
            store_id: part.store_id,
            operation: part.operation,
            secret: part.secret,
            name: RecordName { kind: part.record_kind.value(), index: part.record_index },
        }
    }
}

fn length_of(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}

/// Puts a part at its place.
fn put(place: &mut [u8], offset: u64, part: &[u8]) {
    let start = length_of(offset);
    if let Some(place) = place.get_mut(start..start.saturating_add(part.len())) {
        place.copy_from_slice(part);
    }
}

/// Whether `part` ends what has `length` bytes.
fn is_last(offset: u64, part: &[u8], length: u64) -> bool {
    offset.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX)) >= length
}

fn link_of(address: &TransportAddress) -> Option<LinkId> {
    address.as_bytes().try_into().ok().map(u64::from_be_bytes).map(LinkId)
}

/// Whether `message` announces a session, or a new device, to all devices.
fn is_announcement(message: &[u8]) -> bool {
    matches!(
        MessageKind::of_message(message),
        Some(
            MessageKind::SessionAnnouncement
                | MessageKind::AnnouncementWithLine
                | MessageKind::AnnouncementWithState
                | MessageKind::NewDeviceAnnouncement
        )
    )
}
