// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests share: devices of one group in one process, each a real core with the protocols
//! above it, and a network between them that loses, repeats and reorders messages as a test says.

use core::num::NonZeroU16;
use std::collections::VecDeque;

use cpb::codec::{CipherSuite, Number};
use cpb::device::config::{Config, Limits as CoreLimits};
use cpb::device::events::Event;
use cpb::device::log::KeyReference;
use cpb::device::names::{KeyLocation, RecordKind, StoreOperation};
use cpb::device::transmit::{Destination, TransportAddress};
use cpb::device::{Core, Tables as CoreTables};
use cpb::status::Status;

use crate::*;

/// The records of a group of four devices, of which the tests start three (its form is in
/// `crates/cpb/src/device/unit_interface_group.rs`).
const GROUP: &[u8] = include_bytes!("../../cpb-ffi/testdata/group-of-four.bin");
const ENTRY_HEADER: usize = 12;
/// The host of the group.
pub(crate) const HOST: usize = 0;
/// A group member that may exchange transfers with every other.
pub(crate) const LAMP: usize = 1;
/// Another one.
pub(crate) const PHONE: usize = 2;
const DEVICES: usize = 3;
const START: u64 = 1000;
/// Rounds after which a network that still carries messages is taken for one that never stops.
const MANY_ROUNDS: usize = 64;

/// A protocol for private use with requests of the mode at most once.
pub(crate) const LOCK: u16 = 0xF001;
/// A protocol for private use whose requests say their mode in their first byte.
pub(crate) const MIXED: u16 = 0xF002;
/// A protocol for private use that does not use the form.
pub(crate) const FILES: u16 = 0xF003;

/// The number `value`, which a test knows to be one.
pub(crate) fn number_of(value: u32) -> Number {
    Number::new(value).unwrap()
}

pub(crate) fn core_limits() -> CoreLimits {
    let mut limits = CoreLimits::default();
    limits.max_peers = 4;
    limits.max_open_transfers = 4;
    limits.max_queued_packets = 2;
    limits.receive_window = 64;
    limits.max_hosted_members = 4;
    limits.kept_owner_key_updates = 2;
    limits.max_hosted_epochs = 2;
    limits.max_admission_requests = 1;
    limits.max_bootstrapping_codes = 1;
    limits.max_copied_keys = 4;
    limits.max_message_part = 4096;
    limits.max_queued_outputs = 32;
    limits.max_log_records = 64;
    limits.max_addresses_per_peer = 2;
    limits
}

pub(crate) fn limits() -> Limits {
    Limits {
        max_exchanges: 3,
        longest_request_sent: 3,
        max_outgoing_messages: 3,
        longest_message_sent: 3,
        max_incoming_messages: 3,
        longest_message_taken: 3,
        max_messages_per_sender: 2,
        max_request_records: 3,
        max_request_sources: 3,
        max_remembered_transfers: 4,
        max_protocols: 8,
        max_exceptions: 2,
        max_log_records: 32,
    }
}

fn table<'m, T: 'm>(length: usize) -> &'m mut [Option<T>] {
    Box::leak((0..length).map(|_| None).collect())
}

pub(crate) fn entries<'m, T: Default + 'm>(length: usize) -> &'m mut [T] {
    Box::leak((0..length).map(|_| T::default()).collect())
}

/// What the memory for messages is full of before the protocols write into it: any message in which it
/// shows has bytes that nobody gave.
pub(crate) const UNWRITTEN: u8 = 0xA5;

fn unwritten<'m>(length: usize) -> &'m mut [u8] {
    Box::leak(vec![UNWRITTEN; length].into_boxed_slice())
}

pub(crate) fn tables_of<'m>(plan: &Plan) -> Tables<'m> {
    Tables {
        exchanges: table(plan.exchanges),
        outgoing: table(plan.outgoing),
        incoming: table(plan.incoming),
        records: table(plan.records),
        sources: table(plan.sources),
        transfers: table(plan.transfers),
        protocols: table(plan.protocols),
        exceptions: table(plan.exceptions),
        log: table(plan.log),
        requests: unwritten(plan.request_bytes),
        outgoing_messages: unwritten(plan.outgoing_bytes),
        incoming_messages: unwritten(plan.incoming_bytes),
        windows: entries(plan.window_bytes),
    }
}

/// Protocols as an application makes them.
pub(crate) fn new_protocols<D: LogicalDevice>(limits: Limits, device: &D) -> ApplicationProtocols<'static> {
    let plan = limits.plan(device.max_open_transfers(), device.receive_window()).unwrap();
    ApplicationProtocols::new(limits, tables_of(&plan), device).unwrap()
}

/// Protocols whose errors carry their cause in every build, which the tests compare.
pub(crate) fn protocols_with<D: LogicalDevice>(limits: Limits, device: &D) -> ApplicationProtocols<'static> {
    let mut protocols = new_protocols(limits, device);
    protocols.set_diagnostics_mode(DiagnosticsMode::Debug);
    protocols
}

/// The first byte of a request of [`MIXED`] that is idempotent.
pub(crate) const READ: u8 = 1;
/// That of one of the mode at most once.
pub(crate) const WRITE: u8 = 2;

fn mode_of_mixed(body: &[u8]) -> Option<RequestMode> {
    match body.first() {
        Some(&READ) => Some(RequestMode::Idempotent),
        Some(&WRITE) => Some(RequestMode::AtMostOnce),
        _ => None,
    }
}

pub(crate) fn definitions() -> [ProtocolDefinition<'static>; 6] {
    let form = |modes, notifications| {
        Form::RequestResponse(RequestResponse { longest_request: 2, longest_response: 3, modes, notifications })
    };
    [
        ProtocolDefinition::echo(true),
        ProtocolDefinition {
            number: LOCK,
            private_name: "com.example.lock",
            form: form(RequestModes::All(RequestMode::AtMostOnce), Notifications::OnceEach { longest: 3 }),
        },
        ProtocolDefinition {
            number: MIXED,
            private_name: "com.example.mixed",
            form: form(RequestModes::ByBody(&mode_of_mixed), Notifications::Every { longest: 1 }),
        },
        ProtocolDefinition {
            number: FILES,
            private_name: "com.example.files",
            form: Form::Other { longest_transfer: 8 },
        },
        ProtocolDefinition::device_description(true, Notifications::Every { longest: 1 }, 3),
        ProtocolDefinition::transfer_receipt(true),
    ]
}

fn define_all<D: LogicalDevice>(protocols: &mut ApplicationProtocols<'static>, device: &mut D) {
    for definition in definitions() {
        protocols.define_protocol(device, definition).unwrap();
    }
}

/// The bytes that `text` writes in hexadecimal digits.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.chars().filter(char::is_ascii_hexdigit).collect();
    let pairs = digits.as_bytes().chunks(2).map(|pair| str::from_utf8(pair).unwrap());
    pairs.map(|pair| u8::from_str_radix(pair, 16).unwrap()).collect()
}

/// An event of the protocols with bytes of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    Response {
        exchange: ExchangeId,
        body: Vec<u8>,
    },
    Echo {
        exchange: ExchangeId,
        round_trip_time: Option<u64>,
    },
    Error {
        exchange: ExchangeId,
        code: ErrorCode,
        execution: Execution,
        diagnostic: String,
    },
    Description {
        exchange: ExchangeId,
        texts: [String; 3],
        appearance: Option<NonZeroU16>,
        system: [String; 2],
        protocols: Vec<(u16, Option<u32>, String)>,
    },
    Receipt {
        exchange: ExchangeId,
        receipt: TransferReceipt,
    },
    NotUnderstood {
        exchange: ExchangeId,
    },
    Request {
        request: RequestHandle,
        exchange: ExchangeId,
        mode: RequestMode,
        body: Vec<u8>,
    },
    Notification {
        protocol: u16,
        exchange: ExchangeId,
        body: Vec<u8>,
    },
}

fn described(exchange: ExchangeId, description: &DeviceDescription<'_>) -> Seen {
    let DescriptionTexts { manufacturer, model, software_version } = description.texts;
    let DeviceKind { appearance, os_name, os_version } = description.kind;
    let entries = description.protocols();
    Seen::Description {
        exchange,
        texts: [manufacturer, model, software_version].map(str::to_owned),
        appearance,
        system: [os_name, os_version].map(str::to_owned),
        protocols: entries
            .map(|entry| (entry.number, entry.max_transfer_length, entry.private_name.to_owned()))
            .collect(),
    }
}

pub(crate) fn seen(protocols: &mut ApplicationProtocols<'_>) -> Vec<Seen> {
    let mut all = Vec::new();
    while let Some(event) = protocols.poll_event() {
        all.push(match event {
            ProtocolEvent::ExchangeEnded { exchange, outcome, .. } => match outcome {
                Outcome::Response(body) => Seen::Response { exchange, body: body.to_vec() },
                Outcome::Description(description) => described(exchange, &description),
                Outcome::Receipt(receipt) => Seen::Receipt { exchange, receipt },
                Outcome::Echo { round_trip_time } => Seen::Echo { exchange, round_trip_time },
                Outcome::Error { code, execution, diagnostic } => {
                    Seen::Error { exchange, code, execution, diagnostic: diagnostic.to_owned() }
                }
                Outcome::NotUnderstood => Seen::NotUnderstood { exchange },
            },
            ProtocolEvent::Description { exchange, description, .. } => described(exchange, &description),
            ProtocolEvent::Request { request, exchange, mode, body, .. } => {
                Seen::Request { request, exchange, mode, body: body.to_vec() }
            }
            ProtocolEvent::Notification { protocol, exchange, body, .. } => {
                Seen::Notification { protocol, exchange, body: body.to_vec() }
            }
        });
    }
    all
}

pub(crate) fn causes(protocols: &mut ApplicationProtocols<'_>) -> Vec<LogCause> {
    core::iter::from_fn(|| protocols.poll_log()).map(|record| record.cause).collect()
}

/// One device.
pub(crate) struct Device {
    pub(crate) core: Core<'static>,
    pub(crate) protocols: ApplicationProtocols<'static>,
    /// The events of the core that are for the application.
    pub(crate) for_application: Vec<Event>,
    /// What was done to its storage, in order.
    storage: Vec<StorageChange>,
}

/// A record that a device wrote, or `None` in place of one that it deleted.
struct StorageChange {
    kind: u32,
    index: u32,
    record: Option<Vec<u8>>,
}

fn new_core(limits: CoreLimits) -> Core<'static> {
    const DEFAULT_RECEIVE_LIMIT: u32 = 4;
    let suites = [CipherSuite::P256ChaCha20Poly1305Sha256];
    let config = Config::new(&suites, limits, KeyLocation::InLibrary, DEFAULT_RECEIVE_LIMIT).unwrap();
    let plan = config.plan().unwrap();
    let tables = CoreTables {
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
        bytes: entries(plan.areas.total().unwrap()),
    };
    Core::new(config, tables).unwrap()
}

fn write_records(core: &mut Core<'_>, storage: &mut Vec<StorageChange>) {
    let mut record = Vec::new();
    while let Some(part) = core.poll_store().unwrap() {
        record.extend_from_slice(part.part);
        let whole = is_last_part(part.offset, part.part, part.record_length);
        if whole {
            let written = core::mem::take(&mut record);
            storage.push(StorageChange {
                kind: part.record_kind.value(),
                index: part.record_index,
                record: (part.operation == StoreOperation::Write).then_some(written),
            });
        }
        let store_id = part.store_id;
        if whole {
            core.confirm_store(store_id, 0, 0).unwrap();
        }
    }
}

/// Whether a part that the core gives ends its record or message.
fn is_last_part(offset: u64, part: &[u8], length: u64) -> bool {
    offset.checked_add(u64::try_from(part.len()).unwrap()).unwrap() >= length
}

fn number(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |value, byte| value << 8 | u32::from(*byte))
}

impl Device {
    fn start(device: usize, limits: Limits, core_limits: CoreLimits) -> Self {
        let mut storage = Vec::new();
        let mut rest = GROUP;
        while !rest.is_empty() {
            let (header, after) = rest.split_at(ENTRY_HEADER);
            let length = number(&header[8..12]);
            let (record, after) = after.split_at(usize::try_from(length).unwrap());
            if usize::from(header[0]) == device {
                let (kind, index) = (number(&header[2..4]), number(&header[4..8]));
                storage.push(StorageChange { kind, index, record: Some(record.to_vec()) });
            }
            rest = after;
        }
        Self::start_with(device, storage, START, limits, core_limits)
    }

    /// Starts `device` with what is in its storage.
    fn start_with(
        device: usize,
        mut storage: Vec<StorageChange>,
        now: u64,
        limits: Limits,
        core_limits: CoreLimits,
    ) -> Self {
        let mut core = new_core(core_limits);
        let mut protocols = protocols_with(limits, &core);
        define_all(&mut protocols, &mut core);
        core.add_entropy(&[address_of(device); 64]).unwrap();
        for (place, change) in storage.iter().enumerate() {
            let is_replaced = |later: &StorageChange| (later.kind, later.index) == (change.kind, change.index);
            if let (Some(record), false) = (&change.record, storage.iter().skip(place).skip(1).any(is_replaced)) {
                let length = u64::try_from(record.len()).unwrap();
                core.load_record(change.kind, change.index, length, 0, record).unwrap();
            }
        }
        write_records(&mut core, &mut storage);
        core.start_session(now).unwrap();
        Self { core, protocols, for_application: Vec::new(), storage }
    }

    pub(crate) fn reference(&self) -> KeyReference {
        self.core.state().device
    }

    /// Gives the events of the core to the protocols.
    pub(crate) fn take_events(&mut self, now: u64) {
        write_records(&mut self.core, &mut self.storage);
        while let Some((event, version)) = self.core.poll_event().unwrap() {
            if self.protocols.handle_event(&mut self.core, now, &event, version) == Handled::ForApplication {
                self.for_application.push(event);
            }
        }
    }

    pub(crate) fn seen(&mut self) -> Vec<Seen> {
        seen(&mut self.protocols)
    }

    pub(crate) fn causes(&mut self) -> Vec<LogCause> {
        causes(&mut self.protocols)
    }
}

/// A message of the bus on its way.
#[derive(Clone, Debug)]
pub(crate) struct Message {
    pub(crate) from: usize,
    pub(crate) to: usize,
    pub(crate) bytes: Vec<u8>,
}

/// The devices and the time.
pub(crate) struct Network {
    pub(crate) devices: Vec<Device>,
    pub(crate) now: u64,
}

impl Network {
    pub(crate) fn new() -> Self {
        Self::with(limits(), core_limits())
    }

    pub(crate) fn with(limits: Limits, core_limits: CoreLimits) -> Self {
        let devices = (0..DEVICES).map(|device| Device::start(device, limits, core_limits)).collect();
        let mut network = Self { devices, now: START };
        network.run();
        for device in &mut network.devices {
            assert!(device.core.state().ready);
            device.for_application.clear();
            assert_eq!(device.causes(), []);
        }
        network
    }

    pub(crate) fn reference(&self, device: usize) -> KeyReference {
        self.devices[device].reference()
    }

    /// The core and the protocols of `device`, and the time.
    pub(crate) fn at(&mut self, device: usize) -> (&mut Core<'static>, &mut ApplicationProtocols<'static>, u64) {
        let now = self.now;
        let device = &mut self.devices[device];
        (&mut device.core, &mut device.protocols, now)
    }

    /// Takes the messages that `from` has to send now.
    pub(crate) fn messages_of(&mut self, from: usize) -> Vec<Message> {
        let references: Vec<_> = self.devices.iter().map(Device::reference).collect();
        let Device { core, storage, .. } = &mut self.devices[from];
        write_records(core, storage);
        let mut messages = Vec::new();
        let mut bytes = Vec::new();
        while let Some(part) = core.poll_transmit().unwrap() {
            bytes.extend_from_slice(part.part);
            if !is_last_part(part.offset, part.part, part.message_length) {
                continue;
            }
            let sent = core::mem::take(&mut bytes);
            for to in (0..references.len()).filter(|to| *to != from) {
                let reaches = match &part.destination {
                    Destination::AllDevices => true,
                    Destination::Device { device, .. } => *device == references[to],
                    Destination::Reply { address } => address.as_bytes() == [address_of(to)],
                    Destination::Application => false,
                };
                if reaches {
                    messages.push(Message { from, to, bytes: sent.clone() });
                }
            }
        }
        messages
    }

    /// Delivers a message and lets the receiver take what came of it; what the core discards is lost.
    pub(crate) fn deliver(&mut self, message: &Message) {
        let now = self.now;
        let device = &mut self.devices[message.to];
        let from = TransportAddress::new(&[address_of(message.from)]).unwrap();
        let _ = device.core.receive(now, &from, u64::try_from(message.bytes.len()).unwrap(), 0, &message.bytes);
        device.take_events(now);
    }

    /// Carries messages until there are none; `change` may drop, repeat or reorder those of a round.
    pub(crate) fn run_with(&mut self, mut change: impl FnMut(&mut VecDeque<Message>)) {
        for _ in 0..MANY_ROUNDS {
            let mut round = VecDeque::new();
            for device in 0..self.devices.len() {
                let now = self.now;
                self.devices[device].take_events(now);
                round.extend(self.messages_of(device));
            }
            if round.is_empty() {
                return;
            }
            change(&mut round);
            for message in round {
                self.deliver(&message);
            }
        }
        panic!("the devices go on sending");
    }

    /// Adds a device outside the group, with a device key; its place among the devices.
    pub(crate) fn add_new_device(&mut self) -> usize {
        let place = self.devices.len();
        let mut core = new_core(core_limits());
        let mut storage = Vec::new();
        let protocols = protocols_with(limits(), &core);
        core.add_entropy(&[address_of(place); 64]).unwrap();
        let suite = CipherSuite::P256ChaCha20Poly1305Sha256.value().into();
        // The record of the random seed is written before a key is made of it.
        assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
        write_records(&mut core, &mut storage);
        core.generate_device_key(suite).unwrap();
        write_records(&mut core, &mut storage);
        self.devices.push(Device { core, protocols, for_application: Vec::new(), storage });
        place
    }

    pub(crate) fn run(&mut self) {
        self.run_with(|_| {});
    }

    /// Carries messages, but loses those that `device` sends.
    pub(crate) fn run_losing(&mut self, device: usize) {
        self.run_with(|round| round.retain(|message| message.from != device));
    }

    /// Begins a new session of `device`.
    pub(crate) fn restart_session(&mut self, device: usize) {
        let now = self.now.checked_add(1).unwrap();
        self.now = now;
        self.devices[device].core.start_session(now).unwrap();
        self.run();
    }

    /// The power of `device` failed right after it stored its last record of `kind`: it starts with what its storage
    /// held then.
    pub(crate) fn restart_after_record(&mut self, device: usize, kind: RecordKind) {
        let is_last = |change: &StorageChange| change.kind == kind.value() && change.record.is_some();
        let mut storage = core::mem::take(&mut self.devices[device].storage);
        let last = storage.iter().rposition(is_last).unwrap();
        storage.truncate(last.checked_add(1).unwrap());
        self.now = self.now.checked_add(1).unwrap();
        self.devices[device] = Device::start_with(device, storage, self.now, limits(), core_limits());
    }

    /// Sends a request to the lock.
    pub(crate) fn ask(&mut self, protocol: u16, body: &[u8]) -> ExchangeId {
        let lamp = self.reference(LAMP);
        let (core, protocols, now) = self.at(PHONE);
        protocols.send_request(core, now, &lamp, protocol, 3, body).unwrap()
    }

    /// The only request the lamp has to execute.
    pub(crate) fn request_at_lamp(&mut self) -> RequestHandle {
        match self.devices[LAMP].seen().as_slice() {
            [Seen::Request { request, .. }] => *request,
            other => panic!("one request expected: {other:?}"),
        }
    }

    pub(crate) fn respond(&mut self, request: RequestHandle, body: &[u8]) -> Result<bool, Refusal> {
        let (core, protocols, now) = self.at(LAMP);
        protocols.send_response(core, now, request, body)
    }

    pub(crate) fn repeat(&mut self, exchange: ExchangeId) -> Result<u32, Refusal> {
        let (core, protocols, now) = self.at(PHONE);
        protocols.repeat_request(core, now, exchange)
    }
}

fn address_of(device: usize) -> u8 {
    u8::try_from(device).unwrap()
}
