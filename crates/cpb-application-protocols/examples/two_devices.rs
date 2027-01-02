// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Two devices on one bus, in one file: a phone joins the group of a camera, sends it a command, and gets a
//! picture as an object, encrypted all the way. What an application does for the bus is here: memory, random
//! numbers and the time, the records, the signatures of the group owner, the messages and the events. Only the
//! disk and the network are replaced by memory.
//!
//! In the repository: `cargo run --example two_devices`. In a project of your own, which `cargo new` makes, put
//! this file in the place of its `main.rs` after
//!
//! ```text
//! cargo add ciphered-private-bus --rename cpb --features host,key-in-library,suite-0x0001
//! cargo add ciphered-private-bus-protocols getrandom
//! ```
//!
//! The log of the last run is `cpb-two-devices.log` in the directory for temporary files. A debug build also
//! shows the cause of an error on the screen, and `CPB_EXAMPLE_DETAILS=1` makes every build do so.
//!
//! Begin to read at `run`.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "the program shows each step on the screen")]

use core::fmt::{Debug, Display};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::process::ExitCode;
use std::time::Instant;

use cpb::codec::CipherSuite;
use cpb::device::config::{Config, Limits as CoreLimits};
use cpb::device::events::Event;
use cpb::device::log::{KeyReference, LogRecord};
use cpb::device::names::{DiagnosticsMode, KeyLocation, RecordKind, Role, StoreOperation};
use cpb::device::random::MIN_ENTROPY_LENGTH;
use cpb::device::session::{SIGNING_KEY_CONFIRMING, SIGNING_KEY_OWNER, SIGNING_KEY_RECOVERY};
use cpb::device::transmit::TransportAddress;
use cpb::device::{Core, Tables as CoreTables};
use cpb::owner_key::{make_owner_key_pair, owner_key_pair_lengths, owner_signature_length, sign_with_owner_key};
use cpb::status::Status;
use cpb_application_protocols::{
    ApplicationProtocols, ErrorCode, Form, Handled, Limits, NotedOffer, Notifications, ObjectHash, ObjectHasher,
    ObjectOffer, ObjectReading, ObjectRequest, ObjectResult, OfferAnswer, Outcome, ProtocolDefinition, ProtocolEvent,
    ReadingStep, Refusal, RequestHandle, RequestMode, RequestModes, RequestResponse, Tables, object_range_length,
};

/// The algorithms of the group: P-256, ChaCha20-Poly1305 and SHA-256.
const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
/// The protocol of this application, from the numbers for private use: a command and its answer.
const COMMAND: u16 = 0xF001;
const TAKE_A_PICTURE: &[u8] = b"take a picture";
const PICTURE_TAKEN: &[u8] = b"picture taken";
/// The most data packets of one message here.
const LONGEST_MESSAGE: u32 = 1;
/// The longest object that the phone takes, in bytes.
const LONGEST_PICTURE: u64 = 1 << 20;
/// How long a code can be used, and how long a session lasts.
const CODE_SECONDS: u32 = 10 * 60;
const SESSION_SECONDS: u32 = 24 * 60 * 60;

fn main() -> ExitCode {
    // Each run begins its log anew. If that fails, so does the first line of the log, which is told then.
    let _ = std::fs::write(log_file(), "");
    let Err(failure) = run() else { return ExitCode::SUCCESS };
    failure.report();
    ExitCode::FAILURE
}

fn run() -> Result<(), Failure> {
    let (mut camera, mut phone) = (Device::new("camera")?, Device::new("phone")?);

    println!("1. The owner makes a group, whose host is the camera.");
    camera.create_group()?;
    work(&mut camera, &mut phone, false)?;

    println!("2. The camera issues a code, which reaches the phone outside the bus, for example as a QR code.");
    let code = camera.issue_code()?;
    work(&mut camera, &mut phone, false)?;

    println!("3. The phone asks to join with the code of {} bytes.", code.len());
    phone.call("use the code", |core, now| core.start_bootstrapping(now, &code, b"my phone"))?;
    work(&mut camera, &mut phone, false)?;

    println!("4. The owner approves the phone.");
    camera.approve_new_device()?;
    work(&mut camera, &mut phone, false)?;
    if phone.core.state().role != Role::Member {
        return Err(Failure::new("The phone did not join.", format!("{:?}", phone.core.state())));
    }

    println!("5. The phone sends the command \"{}\".", TAKE_A_PICTURE.escape_ascii());
    phone.send_command()?;
    work(&mut camera, &mut phone, true)?;
    if phone.picture.is_none() || !camera.is_picture_stored {
        return Err(Failure::new("The picture did not arrive.", "the phone did not say that it stored it"));
    }
    println!("No message on the way held the command, its answer or a piece of the picture in clear.");
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// The network: it carries the messages of each device to the other, and sees what anybody on the way sees.

/// Lets both devices work until neither has anything to do. `shows_each` shows every message on the way too.
fn work(camera: &mut Device, phone: &mut Device, shows_each: bool) -> Result<(), Failure> {
    while camera.work()? | phone.work()? | carry(camera, phone, shows_each)? | carry(phone, camera, shows_each)? {}
    let [camera, phone] = [camera, phone].map(|device| core::mem::take(&mut device.sent));
    if camera.0 > 0 || phone.0 > 0 {
        println!("   messages sent: camera {} ({} bytes), phone {} ({} bytes)", camera.0, camera.1, phone.0, phone.1);
    }
    Ok(())
}

fn carry(from: &mut Device, to: &mut Device, shows_each: bool) -> Result<bool, Failure> {
    const TAG_LENGTH: usize = 16;
    const SHOWN: usize = 12;
    let any = !from.outbox.is_empty();
    for message in from.outbox.drain(..) {
        if is_anything_readable(&message) {
            return Err(Failure::new("A message can be read on the way.", message.escape_ascii()));
        }
        let length = message.len();
        from.sent = (from.sent.0.saturating_add(1), from.sent.1.saturating_add(length));
        // Before the encrypted bytes is the header, and behind them the authentication tag.
        let sealed = message.split_last_chunk::<TAG_LENGTH>().and_then(|(sealed, _)| sealed.last_chunk::<SHOWN>());
        if let (true, Some(end)) = (shows_each, sealed) {
            let end = end.iter().fold(String::new(), |text, byte| format!("{text}{byte:02x}"));
            println!("   {:<6} -> {:<6} {length:>4} bytes, encrypted: ..{end}", from.name, to.name);
        }
        // An address is whatever the application can send an answer to. Here there is only one.
        let address = TransportAddress::new(b"memory").ok_or_else(|| refused(to.name, "use an address", "memory"))?;
        let now = to.now();
        // Anybody may send anything: what the bus discards is no error, and its log says why.
        let _ = to.core.receive(now, &address, length_of(&message), 0, &message);
    }
    Ok(any)
}

/// Whether `message` holds anything in clear that only the two devices may read.
fn is_anything_readable(message: &[u8]) -> bool {
    const PIECE: usize = 16;
    let picture = picture();
    let mut secrets = picture.chunks(PIECE).chain([TAKE_A_PICTURE, PICTURE_TAKEN]);
    secrets.any(|secret| message.windows(secret.len()).any(|part| part == secret))
}

/// What the camera sees: numbers that count up, so that no piece of the picture is like another.
fn picture() -> Vec<u8> {
    const PIXELS: u32 = 750;
    (0..PIXELS).flat_map(u32::to_be_bytes).collect()
}

/// The number of bytes as the bus counts them.
fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

// ------------------------------------------------------------------------------------------------
// A device: the core of the bus with the application protocols, and what the application does for them.

struct Device {
    name: &'static str,
    core: Core<'static>,
    protocols: ApplicationProtocols<'static>,
    started: Instant,
    /// The disk: the records by kind and index.
    disk: BTreeMap<(u32, u32), Vec<u8>>,
    /// The network: messages to send, and how many messages and bytes were sent in this step.
    outbox: Vec<Vec<u8>>,
    sent: (usize, usize),
    /// The keys of the group owner, on the device where the owner approves.
    owner: Option<Owner>,
    /// The other device, once there is a session with it.
    peer: Option<KeyReference>,
    /// The picture that the camera took, or that the phone got whole.
    picture: Option<(ObjectHash, Vec<u8>)>,
    download: Option<Download>,
    /// The phone has told the camera that it stored the picture.
    is_picture_stored: bool,
}

/// The picture that the phone is reading.
struct Download {
    reading: ObjectReading,
    offer: NotedOffer,
    /// What came so far. Nobody has checked it before the reading says that it is whole.
    bytes: Vec<u8>,
}

/// Memory for the life of the program. The bus itself allocates nothing: it says how much it needs.
fn entries<T: Default>(length: usize) -> &'static mut [T] {
    Box::leak((0..length).map(|_| T::default()).collect())
}

fn random_bytes() -> Result<[u8; MIN_ENTROPY_LENGTH], Failure> {
    let mut bytes = [0; MIN_ENTROPY_LENGTH];
    getrandom::fill(&mut bytes).map_err(|error| Failure::new("This computer gave no random numbers.", error))?;
    Ok(bytes)
}

fn new_core() -> Result<Core<'static>, cpb::device::failure::Failure> {
    let mut limits = CoreLimits::default();
    limits.max_peers = 2;
    limits.max_open_transfers = 8;
    limits.max_queued_packets = 8;
    limits.receive_window = 64;
    limits.max_hosted_members = 2;
    limits.kept_owner_key_updates = 2;
    limits.max_hosted_epochs = 2;
    limits.max_admission_requests = 1;
    limits.max_bootstrapping_codes = 1;
    limits.max_copied_keys = 2;
    limits.max_message_part = 4096;
    limits.max_queued_outputs = 32;
    limits.max_log_records = 64;
    limits.max_addresses_per_peer = 1;
    let config = Config::new(&[SUITE], limits, KeyLocation::InLibrary, LONGEST_MESSAGE)?;
    let plan = config.plan()?;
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
        bytes: entries(plan.areas.total()?),
    };
    Core::new(config, tables)
}

fn new_protocols(core: &mut Core<'static>) -> Result<ApplicationProtocols<'static>, Failure> {
    const PHRASE: &str = "The application protocols could not start.";
    let limits = Limits {
        max_exchanges: 4,
        longest_request_sent: LONGEST_MESSAGE,
        max_outgoing_messages: 4,
        longest_message_sent: LONGEST_MESSAGE,
        max_incoming_messages: 4,
        longest_message_taken: LONGEST_MESSAGE,
        max_messages_per_sender: 4,
        max_request_records: 4,
        max_request_sources: 2,
        max_remembered_transfers: 8,
        max_protocols: 2,
        max_exceptions: 1,
        max_log_records: 32,
    };
    let core_limits = core.config().limits();
    let plan = limits
        .plan(core_limits.max_open_transfers, core_limits.receive_window)
        .ok_or_else(|| Failure::new(PHRASE, "the limits have no plan"))?;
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
    let mut protocols = ApplicationProtocols::new(limits, tables, core).map_err(|error| Failure::new(PHRASE, error))?;
    let command = ProtocolDefinition {
        number: COMMAND,
        private_name: "com.example.camera",
        form: Form::RequestResponse(RequestResponse {
            longest_request: LONGEST_MESSAGE,
            longest_response: LONGEST_MESSAGE,
            // A second picture would be a second effect, so a repeated request is executed once.
            modes: RequestModes::All(RequestMode::AtMostOnce),
            notifications: Notifications::NotTaken,
        }),
    };
    for definition in [command, ProtocolDefinition::object_transfer(true, LONGEST_MESSAGE)] {
        protocols.define_protocol(core, definition).map_err(|error| Failure::new(PHRASE, error))?;
    }
    Ok(protocols)
}

impl Device {
    /// A device with a key of its own, in no group yet. After a restart an application would first give
    /// back the records it stored, with `load_record`, and then call `start_session`.
    fn new(name: &'static str) -> Result<Self, Failure> {
        let mut core = new_core().map_err(|error| Failure::new("A device could not start.", format!("{error:?}")))?;
        let protocols = new_protocols(&mut core)?;
        let mut device = Self {
            name,
            core,
            protocols,
            started: Instant::now(),
            disk: BTreeMap::new(),
            outbox: Vec::new(),
            sent: (0, 0),
            owner: None,
            peer: None,
            picture: None,
            download: None,
            is_picture_stored: false,
        };
        let random = random_bytes()?;
        device.call("take random numbers", |core, _| core.add_entropy(&random))?;
        // The bus makes no key before its random seed is stored: the first call asks for that.
        if device.core.generate_device_key(SUITE.value().into()) == Err(Status::SeedNotStored) {
            device.store_records()?;
            device.call("make its key", |core, _| core.generate_device_key(SUITE.value().into()))?;
        }
        device.store_records()?;
        Ok(device)
    }

    /// The time for the bus: milliseconds that never go back. It needs no date.
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Calls the core with the time. A refusal becomes a failure with the record that the core made of it.
    fn call<T>(
        &mut self,
        action: &str,
        work: impl FnOnce(&mut Core<'static>, u64) -> Result<T, Status>,
    ) -> Result<T, Failure> {
        let now = self.now();
        work(&mut self.core, now).map_err(|status| {
            let record = self.core.last_error().copied().map(describe).unwrap_or_default();
            Failure { cause: format!("{status:?}, {record}"), ..refused(self.name, action, status) }
        })
    }

    /// Does all that the bus asks for after any call: records, signatures, messages and events.
    fn work(&mut self) -> Result<bool, Failure> {
        let mut worked = self.store_records()? | self.sign()? | self.send()?;
        let now = self.now();
        // There is room again for the rest of a long message.
        self.protocols.advance(&mut self.core, now);
        worked |= self.take_events()? | self.take_protocol_event()?;
        self.write_log()?;
        let deadline = self.call("tell when it goes on", |core, _| core.poll_deadline())?;
        if !worked && deadline.is_some_and(|time| time <= now) {
            self.call("go on with the time", Core::handle_timeout)?;
            return Ok(true);
        }
        Ok(worked)
    }

    /// Records are written whole, and confirmed once they are safe. The bus sends nothing that depends on
    /// a record before that.
    fn store_records(&mut self) -> Result<bool, Failure> {
        let mut any = false;
        let mut bytes = Vec::new();
        while let Some(part) = self.core.poll_store().map_err(|status| refused(self.name, "give a record", status))? {
            bytes.extend_from_slice(part.part);
            if length_of(&bytes) < part.record_length {
                continue;
            }
            let (store_id, name) = (part.store_id, (part.record_kind.value(), part.record_index));
            let record = core::mem::take(&mut bytes);
            match (part.operation, &mut self.owner) {
                // The copy of the group for a new host belongs to the owner. Once it is safe, the key that
                // confirmed the first owner key has nothing more to sign.
                (StoreOperation::Write, Some(owner)) if part.record_kind == RecordKind::GroupCopy => {
                    owner.group_copy = record;
                    owner.keys.remove(&SIGNING_KEY_CONFIRMING);
                }
                (StoreOperation::Write, _) => drop(self.disk.insert(name, record)),
                (StoreOperation::Delete, _) => drop(self.disk.remove(&name)),
            }
            self.call("store a record", |core, _| core.confirm_store(store_id, Status::Ok.value(), 0))?;
            any = true;
        }
        Ok(any)
    }

    /// Signatures of the group owner, whose keys the bus never holds.
    fn sign(&mut self) -> Result<bool, Failure> {
        let (name, mut any) = (self.name, false);
        let refusal = |cause| refused(name, "get a signature", cause);
        while let Some(request) = self.core.poll_signature_request().map_err(refusal)? {
            let owner = self.owner.as_ref().ok_or_else(|| refusal(Status::WrongState))?;
            let signature = owner.sign(request.signing_key, request.signed_content)?;
            let request_id = request.request_id;
            self.call("take a signature", |core, _| core.supply_signature(request_id, &signature))?;
            any = true;
        }
        Ok(any)
    }

    /// Messages. `part.destination` says whom each is for: here there is only one other device.
    fn send(&mut self) -> Result<bool, Failure> {
        let mut any = false;
        let mut message = Vec::new();
        while let Some(part) = self.core.poll_transmit().map_err(|status| refused(self.name, "send", status))? {
            message.extend_from_slice(part.part);
            if length_of(&message) >= part.message_length {
                self.outbox.push(core::mem::take(&mut message));
                any = true;
            }
        }
        Ok(any)
    }

    /// Events of the core go to the application protocols first, which leave the others to the application.
    fn take_events(&mut self) -> Result<bool, Failure> {
        let mut any = false;
        while let Some((event, version)) = self.call("tell what happened", |core, _| core.poll_event())? {
            any = true;
            let now = self.now();
            if self.protocols.handle_event(&mut self.core, now, &event, version) == Handled::Taken {
                continue;
            }
            match event {
                Event::PeerSessionStarted { device } => {
                    println!("   {}: the session with the other device has begun", self.name);
                    self.peer = Some(device);
                }
                Event::AdmissionRequestHeld { .. } => println!("   {}: a new device waits for the owner", self.name),
                Event::GroupStateAccepted { .. } => println!("   {}: has the approved state of the group", self.name),
                Event::Stopped { reason } => return Err(refused(self.name, "go on in its group", reason)),
                _ => {}
            }
        }
        Ok(any)
    }

    fn write_log(&mut self) -> Result<(), Failure> {
        let failed = |error| Failure::new("The log could not be written.", error);
        while let Some(record) = self.call("give its log", |core, _| core.poll_log())? {
            log(format_args!("{}: {}", self.name, describe(record))).map_err(failed)?;
        }
        while let Some(record) = self.protocols.poll_log() {
            log(format_args!("{}: {record}", self.name)).map_err(failed)?;
        }
        Ok(())
    }

    // --------------------------------------------------------------------------------------------
    // The group: what the owner does on the host.

    fn create_group(&mut self) -> Result<(), Failure> {
        let owner = Owner::new()?;
        let [owner_key, confirming, recovery] =
            [SIGNING_KEY_OWNER, SIGNING_KEY_CONFIRMING, SIGNING_KEY_RECOVERY].map(|key| owner.public(key));
        self.call("make a group", |core, _| core.create_group(SUITE.value().into(), &confirming, &recovery))?;
        self.owner = Some(owner);
        // The group is there once its records are stored and the owner has signed.
        while self.store_records()? | self.sign()? {}
        // Its first state names one device, the host.
        self.call("approve the group", |core, now| {
            core.draft_begin()?;
            core.draft_add_member(None, b"my camera")?;
            core.draft_set_group_name(b"home")?;
            core.draft_set_session_lifetime(SESSION_SECONDS)?;
            core.approve_draft(now, &owner_key)
        })
    }

    fn issue_code(&mut self) -> Result<Vec<u8>, Failure> {
        let length = self.core.issued_code_length(false);
        let mut code = vec![0; length.ok_or_else(|| refused(self.name, "issue a code", "it has no group"))?];
        self.call("issue a code", |core, now| core.issue_bootstrapping_code(now, CODE_SECONDS, None, &mut code))?;
        Ok(code)
    }

    /// The next state of the group names the new device too, and each may send to the other. A person would
    /// look at the name and the key of the device first.
    fn approve_new_device(&mut self) -> Result<(), Failure> {
        const HOST_LINE: u16 = 0;
        let owner = self.owner.as_ref().ok_or_else(|| refused(self.name, "approve", "the owner is not here"))?;
        let owner_key = owner.public(SIGNING_KEY_OWNER);
        self.call("add the new device", |core, now| {
            let request = core.admission_request(0)?;
            let (code_number, name) = (request.code_number.to_vec(), request.proposed_display_name.to_vec());
            core.draft_begin()?;
            let line = core.draft_add_member(Some(&code_number), &name)?.get();
            core.draft_set_permissions(HOST_LINE, line, 1, true)?;
            core.draft_set_permissions(line, HOST_LINE, 1, true)?;
            core.approve_draft(now, &owner_key)
        })
    }

    // --------------------------------------------------------------------------------------------
    // The application: a command, a picture as an object, and the word that it is stored.

    fn send_command(&mut self) -> Result<(), Failure> {
        let camera = self.peer.ok_or_else(|| refused(self.name, "send a command", "there is no session"))?;
        let now = self.now();
        let core = &mut self.core;
        let sent = self.protocols.send_request(core, now, &camera, COMMAND, LONGEST_MESSAGE, TAKE_A_PICTURE);
        sent.map(|_| ()).map_err(|refusal| refused(self.name, "send a command", refusal))
    }

    fn take_protocol_event(&mut self) -> Result<bool, Failure> {
        let Some(event) = self.protocols.poll_event() else { return Ok(false) };
        match event {
            ProtocolEvent::Request { request, device, protocol: COMMAND, body, .. } => {
                println!("   {}: got the command \"{}\"", self.name, body.escape_ascii());
                self.take_picture(request, &device)
            }
            // The only other protocol is Object Transfer.
            ProtocolEvent::Request { request, .. } => self.take_object_request(request),
            ProtocolEvent::ExchangeEnded { protocol: COMMAND, outcome: Outcome::Response(body), .. } => {
                println!("   {}: the answer is \"{}\"", self.name, body.escape_ascii());
                return Ok(true);
            }
            ProtocolEvent::ExchangeEnded { exchange, outcome: outcome @ Outcome::Response(_), .. } => {
                let Some(download) = &mut self.download else { return Ok(true) };
                let step = download.reading.take(exchange, &outcome);
                if let ReadingStep::Part { data, .. } | ReadingStep::Whole { data, .. } = step {
                    download.bytes.extend_from_slice(data);
                }
                match step {
                    ReadingStep::OfAnotherExchange => Ok(()),
                    ReadingStep::Part { .. } => self.read_on(),
                    ReadingStep::Whole { .. } => self.keep_picture(),
                    step => return Err(refused(self.name, "read the picture", step)),
                }
            }
            ProtocolEvent::ExchangeEnded { outcome, .. } => return Err(refused(self.name, "get an answer", outcome)),
            _ => Ok(()),
        }
        .map_err(|refusal| refused(self.name, "answer", refusal))?;
        Ok(true)
    }

    /// The camera executes the command, answers it, and offers the picture as an object.
    fn take_picture(&mut self, request: RequestHandle, phone: &KeyReference) -> Result<(), Refusal> {
        let (now, picture) = (self.now(), picture());
        let mut hasher = ObjectHasher::new(SUITE)?;
        hasher.update(&picture);
        let (object, object_length) = (hasher.finish(), length_of(&picture));
        let offer = ObjectOffer { object, object_length, name: "picture.raw", media_type: "image/x-raw" };
        self.protocols.send_response(&mut self.core, now, request, PICTURE_TAKEN)?;
        self.protocols.send_object_offer(&mut self.core, now, phone, &offer)?;
        self.picture = Some((object, picture));
        Ok(())
    }

    fn take_object_request(&mut self, request: RequestHandle) -> Result<(), Refusal> {
        let now = self.now();
        match self.protocols.object_request(request).ok_or(Refusal::NotHeld)? {
            // The phone notes the offer and begins to read the object.
            ObjectRequest::Offer(ObjectOffer { object, object_length, name, .. }) => {
                println!("   {}: is offered {name:?} of {object_length} bytes", self.name);
                let reading = ObjectReading::new(&self.core, object, LONGEST_PICTURE, Some(object_length))?;
                let noted = self.protocols.answer_object_offer(&mut self.core, now, request, OfferAnswer::Noted)?;
                self.download = noted.map(|offer| Download { reading, offer, bytes: Vec::new() });
                self.read_on()
            }
            // The camera answers with a range of the object, as much of it as the phone asked for.
            ObjectRequest::Read { object, offset, .. } => {
                let Some((_, picture)) = self.picture.as_ref().filter(|(held, _)| *held == object) else {
                    let code = ErrorCode::OBJECT_NOT_AVAILABLE;
                    return self.protocols.send_error(&mut self.core, now, request, code, "");
                };
                // Of an offset behind the end the protocol makes an error for the phone.
                let rest = usize::try_from(offset).ok().and_then(|offset| picture.get(offset..)).unwrap_or(&[]);
                self.protocols.send_object_range(&mut self.core, now, request, length_of(picture), rest).map(|_| ())
            }
            ObjectRequest::Result { .. } => {
                let (_, result) = self.protocols.take_object_result(&mut self.core, now, request)?;
                self.is_picture_stored = result == ObjectResult::Stored;
                match result {
                    ObjectResult::Stored => println!("   {}: the phone says that it stored the picture", self.name),
                    other => println!("   {}: the phone did not store the picture: {other:?}", self.name),
                }
                Ok(())
            }
        }
    }

    /// The phone asks for the next range of the picture.
    fn read_on(&mut self) -> Result<(), Refusal> {
        let now = self.now();
        let Some(Download { reading, offer, .. }) = &mut self.download else { return Ok(()) };
        let range = object_range_length(LONGEST_MESSAGE);
        reading.ask(&mut self.protocols, &mut self.core, now, offer.source(), range).map(|_| ())
    }

    /// The phone has the picture whole, its hash is right, and the camera may know.
    fn keep_picture(&mut self) -> Result<(), Refusal> {
        let now = self.now();
        let Some(Download { offer, bytes, .. }) = self.download.take() else { return Ok(()) };
        println!("   {}: has the whole picture of {} bytes", self.name, bytes.len());
        self.picture = Some((*offer.object(), bytes));
        self.protocols.send_object_result(&mut self.core, now, &offer, ObjectResult::Stored).map(|_| ())
    }
}

// ------------------------------------------------------------------------------------------------
// The group owner: a person, with keys that are kept apart from the devices.

struct Owner {
    /// The private and the public key for each number of a signature request.
    keys: BTreeMap<u32, (Vec<u8>, Vec<u8>)>,
    /// What a new host would need if this one were lost.
    group_copy: Vec<u8>,
}

impl Owner {
    fn new() -> Result<Self, Failure> {
        let mut keys = BTreeMap::new();
        let failed = |status| Failure::new("The keys of the owner could not be made.", format!("{status:?}"));
        for name in [SIGNING_KEY_OWNER, SIGNING_KEY_CONFIRMING, SIGNING_KEY_RECOVERY] {
            let suite = SUITE.value().into();
            let lengths = owner_key_pair_lengths(suite).map_err(failed)?;
            let (mut private, mut public) = (vec![0; lengths.private_key], vec![0; lengths.public_key]);
            make_owner_key_pair(suite, &random_bytes()?, &mut private, &mut public).map_err(failed)?;
            keys.insert(name, (private, public));
        }
        Ok(Self { keys, group_copy: Vec::new() })
    }

    fn public(&self, name: u32) -> Vec<u8> {
        self.keys.get(&name).map(|(_, public)| public.clone()).unwrap_or_default()
    }

    fn sign(&self, name: u32, content: &[u8]) -> Result<Vec<u8>, Failure> {
        let failed = |status| Failure::new("The owner could not sign.", format!("key {name}: {status:?}"));
        let suite = SUITE.value().into();
        let (private, _) = self.keys.get(&name).ok_or_else(|| failed(Status::InvalidArgument))?;
        let mut signature = vec![0; owner_signature_length(suite).map_err(failed)?];
        sign_with_owner_key(suite, private, &random_bytes()?, content, &mut signature).map_err(failed)?;
        Ok(signature)
    }
}

// ------------------------------------------------------------------------------------------------
// Errors: a short message for the person, and the cause for whoever looks for it.

/// Set to 1 or 0, this shows or hides the causes of errors. Without it a debug build shows them.
const DETAILS_VARIABLE: &str = "CPB_EXAMPLE_DETAILS";

struct Failure {
    message: String,
    cause: String,
}

impl Failure {
    fn new(message: &str, cause: impl Display) -> Self {
        Self { message: message.to_owned(), cause: cause.to_string() }
    }

    /// The cause is always in the log. It is on the screen in a debug build, if somebody asks, or without a log.
    fn report(&self) {
        let is_logged = log(format_args!("error: {} {}", self.message, self.cause)).is_ok();
        eprintln!("{}", self.message);
        let shows_details = std::env::var(DETAILS_VARIABLE).map_or(cfg!(debug_assertions), |value| value == "1");
        if shows_details || !is_logged {
            eprintln!("   cause: {}", self.cause);
        }
        eprintln!("   log: {}", log_file().display());
    }
}

fn refused(device: &str, action: &str, cause: impl Debug) -> Failure {
    Failure::new(&format!("The {device} could not {action}."), format!("{cause:?}"))
}

/// The text of a log record with its cause, whatever the build is.
fn describe(mut record: LogRecord) -> String {
    let mut text = String::new();
    record.diagnostics = DiagnosticsMode::Debug;
    // Writing into a string does not fail.
    let _ = record.describe(&mut text);
    text
}

fn log_file() -> std::path::PathBuf {
    std::env::temp_dir().join("cpb-two-devices.log")
}

fn log(line: impl Display) -> io::Result<()> {
    writeln!(OpenOptions::new().create(true).append(true).open(log_file())?, "{line}")
}
