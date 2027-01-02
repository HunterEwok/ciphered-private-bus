// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The captured devices of a test: devices whose keys the attacker holds (goals, Outside the Bus),
//! run by `tools/captured_device.py`, a second implementation of the format built only from
//! `tools/cpb_format` and the suites of `tools/cpb_crypto`. It joins a group as any device does and
//! then sends, under its own keys, what the test asks of it, an honest device would not send.
//!
//! The process speaks one JSON request and one JSON answer a line (`tools/cpb_device/server.py`).
//! The world reaches it through `cpb_simulator::CapturedDevices`; the test reaches it through
//! `Captured`, which shares the same process.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::thread::{self, JoinHandle};

use cpb_simulator::interface::{Destination, SignatureRequest};
use cpb_simulator::owner::GroupStateOrder;
use cpb_simulator::world::{Answer as SignerAnswer, Signer};
use cpb_simulator::{CapturedDevices, CapturedOutputs, World, times};
use cpb_sys::cpb_cipher_suite;

use cpb_simulator::{AdmissionRequest, DeviceConfig, Participant, Start};
use cpb_sys::{CPB_FIRST_GROUP_STATE_NUMBER, cpb_event_kind, cpb_key_location, cpb_message_kind};

use crate::Failure;
use crate::format_numbers::MAX_TAIL_LENGTH;
use crate::group::{
    CODE_VALID_SECONDS, GROUP_SESSION_LIFETIME_SECONDS, Group, HOST_NAME, Member, admit_held_devices,
    approve_first_state, approve_held_devices, begin_member_sessions, bootstrap_with_host_code, created_group_of,
    event_kinds, new_device, reported, settle_network, step, step_ok,
};
use crate::json::{self, Value};
use crate::manage::{KeyStore, epoch_of_owner};
use crate::oracle::ensure_oracle;

/// The script that runs the captured devices.
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/captured_device.py");

/// The variable that names the Python to run it with; the pinned environment of
/// `tools/requirements.txt` in CI.
pub const PYTHON_VARIABLE: &str = "CPB_PYTHON";

/// The Python run when the variable is not set.
const DEFAULT_PYTHON: &str = "python3";

/// The most bytes of the error output of the process a failure quotes, from its end.
const QUOTED_ERROR_OUTPUT: usize = 4096;

/// The process that runs the captured devices.
#[derive(Debug)]
struct Process {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    /// The names of the devices by their positions in the world.
    names: Vec<String>,
    /// The Python the process runs with, and how it was chosen.
    python: String,
    /// Reads the error output of the process until it ends, so that it never fills.
    errors: Option<JoinHandle<Vec<u8>>>,
}

impl Process {
    /// Why the process stopped, for a failure: the Python it ran with and how it was chosen, its
    /// exit status and the end of its error output.
    fn why_stopped(&mut self) -> String {
        let _ = self.child.kill();
        let status = self.child.wait().map_or_else(|error| error.to_string(), |status| status.to_string());
        let errors = self.errors.take().and_then(|reader| reader.join().ok()).unwrap_or_default();
        let tail = errors.get(errors.len().saturating_sub(QUOTED_ERROR_OUTPUT)..).unwrap_or_default();
        format!(
            "the captured device stopped ({status}); it runs {SCRIPT} with {}, which needs the libraries of \
             tools/requirements.txt; its error output: {:?}",
            self.python,
            String::from_utf8_lossy(tail),
        )
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // The process ends when its input closes; a test that stops early must not leave it.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the process answered to one request.
#[derive(Debug)]
pub struct Answer {
    /// The result of the command.
    pub result: Value,
    /// What the device sent and the steps it took.
    pub outputs: CapturedOutputs,
}

/// The byte the tails of a later minor version are filled with.
const TAIL_BYTE: u8 = 0x5a;
/// The fewest bytes of a tail, and more than a device has to take.
const SHORT_TAIL: usize = 1;
const LONG_TAIL: usize = 289;
/// The tails of a group state in a packet of its host and of the owner key confirmation in it.
pub const TAILS: [(usize, usize); 9] = [
    (SHORT_TAIL, 0),
    (MAX_TAIL_LENGTH, 0),
    (LONG_TAIL, 0),
    (0, SHORT_TAIL),
    (0, MAX_TAIL_LENGTH),
    (0, LONG_TAIL),
    (SHORT_TAIL, SHORT_TAIL),
    (MAX_TAIL_LENGTH, MAX_TAIL_LENGTH),
    (LONG_TAIL, LONG_TAIL),
];

/// Whether a device has to take a message with these tails: none is longer than a later minor version adds.
#[must_use]
pub const fn has_to_be_taken((tail, inner_tail): (usize, usize)) -> bool {
    tail <= MAX_TAIL_LENGTH && inner_tail <= MAX_TAIL_LENGTH
}

/// The captured devices of one test.
#[derive(Clone, Debug)]
pub struct Captured {
    process: Rc<RefCell<Process>>,
}

/// One captured device of the world.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedDevice {
    /// Its position among the captured devices of the world.
    pub position: usize,
    /// Its name in the test.
    pub name: String,
    /// Its public device key.
    pub key: Vec<u8>,
    /// The key reference of that key.
    pub reference: Vec<u8>,
    /// The transport address its messages come from.
    pub address: Vec<u8>,
}

/// The second reader of the format (`tools/cpb_format`) in every cipher suite a test asks for, beside the worlds
/// of the test.
#[derive(Debug)]
pub struct FormatReaders {
    world: World,
    captured: Captured,
    of_suites: Vec<(cpb_cipher_suite, CapturedDevice)>,
}

impl FormatReaders {
    /// Starts the readers.
    ///
    /// # Errors
    ///
    /// The process cannot be started.
    pub fn start(seed: u64) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let captured = Captured::attach(&mut world)?;
        Ok(Self { world, captured, of_suites: Vec::new() })
    }

    /// As `Captured::reading_check`, for a receiver of `suite`.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn reading_check(&mut self, suite: cpb_cipher_suite, bytes: &[u8]) -> Result<Option<String>, Failure> {
        let known = self.of_suites.iter().find(|(of, _)| *of == suite).map(|(_, reader)| reader.clone());
        let reader = if let Some(reader) = known {
            reader
        } else {
            let name = format!("reader of suite {:#06x}", suite.0);
            let reader = self.captured.add_detached(&mut self.world, &name, suite)?;
            self.of_suites.push((suite, reader.clone()));
            reader
        };
        self.captured.reading_check(&mut self.world, &reader, bytes)
    }
}

impl Captured {
    /// Starts the process and gives it to `world`, which hands it every message for a captured
    /// device.
    ///
    /// # Errors
    ///
    /// The process cannot be started.
    pub fn attach(world: &mut World) -> Result<Self, Failure> {
        let (python, chosen) = std::env::var(PYTHON_VARIABLE).map_or_else(
            |_| (DEFAULT_PYTHON.to_owned(), format!("{DEFAULT_PYTHON}, since {PYTHON_VARIABLE} is not set")),
            |python| (python.clone(), format!("{python}, named by {PYTHON_VARIABLE}")),
        );
        let mut child = Command::new(&python)
            .arg(SCRIPT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| Failure::from(format!("cannot start {SCRIPT} with {chosen}: {error}")))?;
        let input = child.stdin.take().ok_or("the captured device has no input")?;
        let output = BufReader::new(child.stdout.take().ok_or("the captured device has no output")?);
        let mut error_output = child.stderr.take().ok_or("the captured device has no error output")?;
        let errors = thread::spawn(move || {
            let mut errors = Vec::new();
            let _ = error_output.read_to_end(&mut errors);
            errors
        });
        let process = Process { child, input, output, names: Vec::new(), python: chosen, errors: Some(errors) };
        let captured = Self { process: Rc::new(RefCell::new(process)) };
        world.captured_devices = Some(Box::new(captured.clone()));
        Ok(captured)
    }

    /// As `attach`, with devices and owners that write as the next minor version, which adds `tail` bytes to every
    /// message, and to every message inside it, before the signature or at the end of an unsigned one (format 3.3).
    /// They read the messages of this version.
    ///
    /// # Errors
    ///
    /// The process cannot be started.
    pub fn attach_a_later_minor_version(world: &mut World, tail: usize) -> Result<Self, Failure> {
        let captured = Self::attach(world)?;
        let tail = json::hex(&vec![TAIL_BYTE; tail]);
        captured.request(&json::object([("command", Value::Text("write_tails".to_owned())), ("tail", tail)]))?;
        Ok(captured)
    }

    /// Makes a captured device with a device key of `suite`, derived from the seed of the world and
    /// its name, and gives it an address in the world.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn add(&self, world: &mut World, name: &str, suite: cpb_cipher_suite) -> Result<CapturedDevice, Failure> {
        let mut seed = world.seed.to_be_bytes().to_vec();
        seed.extend_from_slice(name.as_bytes());
        times::suite_begins(suite);
        let answer = self.request(&json::object([
            ("command", Value::Text("new".to_owned())),
            ("device", Value::Text(name.to_owned())),
            ("suite", Value::Number(i128::from(suite.0))),
            ("seed", json::hex(&seed)),
            ("name", json::hex(name.as_bytes())),
        ]))?;
        let key = bytes_of(&answer.result, "key")?;
        let reference = bytes_of(&answer.result, "reference")?;
        let position = world.add_captured(name, &reference);
        self.process.borrow_mut().names.push(name.to_owned());
        let address = world.captured.get(position).map(|slot| slot.address.clone()).unwrap_or_default();
        let device = CapturedDevice { position, name: name.to_owned(), key, reference, address };
        self.command(world, &device, "set_address", [("address", json::hex(&device.address))])?;
        Ok(device)
    }

    /// As `add`, for a key holder that no message is addressed to: it has an address in the world
    /// and an empty key reference.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn add_detached(
        &self,
        world: &mut World,
        name: &str,
        suite: cpb_cipher_suite,
    ) -> Result<CapturedDevice, Failure> {
        let device = self.add(world, name, suite)?;
        if let Some(slot) = world.captured.get_mut(device.position) {
            slot.key_reference.clear();
        }
        Ok(device)
    }

    /// Runs `command` on `device` with the members given; puts what it sends in flight and keeps the
    /// steps it took in the history; gives the result.
    ///
    /// # Errors
    ///
    /// The process failed or refused the command.
    pub fn command<'a>(
        &self,
        world: &mut World,
        device: &CapturedDevice,
        command: &str,
        members: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Value, Failure> {
        let mut request =
            vec![("command", Value::Text(command.to_owned())), ("device", Value::Text(device.name.clone()))];
        request.extend(members);
        let answer = self.request(&json::object(request))?;
        world.take_captured_outputs(device.position, answer.outputs);
        Ok(answer.result)
    }

    /// Runs `command` on `device` and gives its result and what it sent, without putting the
    /// messages in flight: for a test that gives them to one device itself.
    ///
    /// # Errors
    ///
    /// The process failed or refused the command.
    pub fn quietly<'a>(
        &self,
        world: &mut World,
        device: &CapturedDevice,
        command: &str,
        members: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<(Value, Vec<Vec<u8>>), Failure> {
        let mut request =
            vec![("command", Value::Text(command.to_owned())), ("device", Value::Text(device.name.clone()))];
        request.extend(members);
        let answer = self.request(&json::object(request))?;
        let sent = answer.outputs.transmits.into_iter().map(|(_, bytes)| bytes).collect();
        world.take_captured_outputs(
            device.position,
            CapturedOutputs { transmits: Vec::new(), events: answer.outputs.events },
        );
        Ok((answer.result, sent))
    }

    /// A message as the second reader of the format (`tools/cpb_format`) reads it.
    ///
    /// # Errors
    ///
    /// The process failed or the reader refused the message.
    pub fn read(&self, world: &mut World, reader: &CapturedDevice, bytes: &[u8]) -> Result<ReadMessage, Failure> {
        let result = self.command(world, reader, "read", [("bytes", json::hex(bytes))])?;
        let type_name = result.get("type").and_then(Value::as_text).ok_or("the reader named no type")?.to_owned();
        let value = result.get("value").cloned().ok_or("the reader gave no value")?;
        Ok(ReadMessage { type_name, value })
    }

    /// The check of api.md A.5 that a message fails as the second reader of the format reads it, whatever the
    /// state of its receiver (format 3.5); none for one that reads without an error.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn reading_check(
        &self,
        world: &mut World,
        reader: &CapturedDevice,
        bytes: &[u8],
    ) -> Result<Option<String>, Failure> {
        let result = self.command(world, reader, "reading_check", [("bytes", json::hex(bytes))])?;
        Ok(result.get("check").and_then(Value::as_text).map(str::to_owned))
    }

    /// What the captured device `reader` finds in a group copy given with the public `recovery_key`. The
    /// device takes nothing of the copy.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn check_group_copy(
        &self,
        world: &mut World,
        reader: &CapturedDevice,
        (copy, recovery_key): (&[u8], &[u8]),
    ) -> Result<CheckedCopy, Failure> {
        let fields = [("bytes", json::hex(copy)), ("recovery_key", json::hex(recovery_key))];
        let result = self.command(world, reader, "group_copy_check", fields)?;
        Ok(CheckedCopy {
            failed: result.get("failed").and_then(Value::as_text).map(str::to_owned),
            lines: result.get("lines").and_then(Value::as_number),
            holds_a_later_tail: result.get("holds_a_later_tail") == Some(&Value::Bool(true)),
        })
    }

    /// Makes a group owner's key store of `tools/cpb_device/owner.py` named `name`, which holds
    /// owner keys of `suite`.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn new_owner(&self, world: &World, name: &str, suite: cpb_cipher_suite) -> Result<OwnerKeys, Failure> {
        self.new_owner_in_epoch(world, name, suite, FIRST_EPOCH)
    }

    /// As `new_owner`, with the first Group of the key store in the epoch `epoch`, as that of a group which
    /// went through the epochs before it.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn new_owner_in_epoch(
        &self,
        world: &World,
        name: &str,
        suite: cpb_cipher_suite,
        epoch: u16,
    ) -> Result<OwnerKeys, Failure> {
        let mut seed = world.seed.to_be_bytes().to_vec();
        seed.extend_from_slice(name.as_bytes());
        self.request(&json::object([
            ("command", Value::Text("new_owner".to_owned())),
            ("device", Value::Text(name.to_owned())),
            ("suite", Value::Number(i128::from(suite.0))),
            ("seed", json::hex(&seed)),
            ("epoch", Value::Number(i128::from(epoch))),
        ]))?;
        Ok(OwnerKeys { name: name.to_owned() })
    }

    /// Runs `command` on the key store `owner` with the members given, and gives its result.
    fn owner_command<'a>(
        &self,
        owner: &OwnerKeys,
        command: &str,
        members: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Value, Failure> {
        let mut request =
            vec![("command", Value::Text(command.to_owned())), ("device", Value::Text(owner.name.clone()))];
        request.extend(members);
        Ok(self.request(&json::object(request))?.result)
    }

    /// The public owner key of the epoch the key store `owner` is in, which signs its group states.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_key(&self, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
        Ok(bytes_of(&self.owner_command(owner, "owner_group", [])?, "owner_key")?)
    }

    /// A new key of the key store `owner`; gives its public key.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn new_recovery_key(&self, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
        Ok(bytes_of(&self.owner_command(owner, "new_recovery_key", [])?, "key")?)
    }

    /// The Group the key store `owner` signs over.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_group(&self, owner: &OwnerKeys) -> Result<Value, Failure> {
        let result = self.owner_command(owner, "owner_group", [])?;
        Ok(result.get("group").cloned().ok_or("the owner has no Group")?)
    }

    /// The epoch of the Group the key store `owner` signs over.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_epoch(&self, owner: &OwnerKeys) -> Result<u16, Failure> {
        let group = self.owner_group(owner)?;
        let epoch = group.get("epoch").and_then(Value::as_number).ok_or("a Group without an epoch")?;
        Ok(u16::try_from(epoch).map_err(|_| "an epoch beyond its field")?)
    }

    /// The public recovery key of the key store `owner`.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn recovery_key(&self, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
        Ok(bytes_of(&self.owner_command(owner, "owner_group", [])?, "recovery_key")?)
    }

    /// Moves the key store `owner` to the epoch a core reached with an owner key update that named the
    /// public key `after` as the key after the one it revealed.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_follows(&self, owner: &OwnerKeys, after: &[u8]) -> Result<(), Failure> {
        self.owner_command(owner, "owner_follow_update", [("recovery_key", json::hex(after))])?;
        Ok(())
    }

    /// Notes for the oracle that the key store `owner` signed a group state under `number` in the epoch
    /// it is in.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_signed(&self, world: &mut World, owner: &OwnerKeys, number: u32) -> Result<(), Failure> {
        world.owner_signed_group_state(GroupStateOrder { epoch: self.owner_epoch(owner)?, number });
        Ok(())
    }

    /// The Group that `group` is in, as the captured devices take it.
    ///
    /// # Errors
    ///
    /// The group has no owner, or the process failed.
    pub fn group_of(&self, world: &mut World, group: &Group) -> Result<Value, Failure> {
        if let Some(store) = &group.store {
            return store.captured.owner_group(&store.keys);
        }
        let epoch = epoch_of_owner(world, group)?;
        let confirming_key = world.confirming_key(group.owner, epoch)?;
        let recovery_key = world.confirming_key(group.owner, epoch.saturating_add(1))?;
        let answer = self.request(&json::object([
            ("command", Value::Text("group_of_keys".to_owned())),
            ("suite", Value::Number(i128::from(group.suite.0))),
            ("confirming_key", json::hex(&confirming_key)),
            ("epoch", Value::Number(i128::from(epoch))),
            ("recovery_key", json::hex(&recovery_key)),
        ]))?;
        Ok(answer.result.get("group").cloned().ok_or("no Group of the keys")?)
    }

    /// The full group state the group owner approves next, as `owner_next_group_state` of
    /// `tools/cpb_device/server.py` makes it from the members given.
    ///
    /// # Errors
    ///
    /// The process failed or refused the command.
    pub fn next_group_state<'a>(
        &self,
        world: &mut World,
        owner: &OwnerKeys,
        members: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Vec<u8>, Failure> {
        let result = self.owner_command(owner, "owner_next_group_state", members)?;
        let number = result.get("number").and_then(Value::as_number).ok_or("a group state without a number")?;
        self.owner_signed(world, owner, u32::try_from(number).map_err(|_| "a number beyond its field")?)?;
        Ok(bytes_of(&result, "bytes")?)
    }

    /// The group copy with what the captured host `host` hosts, and the recovery key proof the key
    /// store `owner` signs (format 11.5).
    ///
    /// # Errors
    ///
    /// The device hosts no group state, or the process failed.
    pub fn group_copy_of(&self, owner: &OwnerKeys, host: &CapturedDevice) -> Result<Vec<u8>, Failure> {
        let answer = self.request(&json::object([
            ("command", Value::Text("hosted".to_owned())),
            ("device", Value::Text(host.name.clone())),
        ]))?;
        let held = |name: &str| answer.result.get(name).cloned().ok_or("the host named nothing it hosts");
        self.owner_message(
            owner,
            "owner_group_copy",
            [("full_group_state", held("full_group_state")?), ("updates", held("updates")?)],
        )
    }

    /// The owner key updates the captured host `host` keeps, in order of epoch (format 13.3).
    ///
    /// # Errors
    ///
    /// The device hosts no group state, or the process failed.
    pub fn updates_kept_by(&self, world: &mut World, host: &CapturedDevice) -> Result<Vec<Vec<u8>>, Failure> {
        let hosted = self.command(world, host, "hosted", [])?;
        let updates = hosted.get("updates").and_then(Value::as_array).ok_or("the host named no updates it keeps")?;
        let bytes = |update: &Value| crate::vectors::hex(update.as_text().ok_or("an update that is no text")?);
        Ok(updates.iter().map(bytes).collect::<Result<_, String>>()?)
    }

    /// The group copy with the full group state `full_group_state`, the owner key updates `updates` and the
    /// recovery key proof the key store `owner` signs (format 11.5).
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn group_copy_with(
        &self,
        owner: &OwnerKeys,
        full_group_state: &[u8],
        updates: &[&[u8]],
    ) -> Result<Vec<u8>, Failure> {
        let updates = updates.iter().map(|update| json::hex(update)).collect();
        self.owner_message(
            owner,
            "owner_group_copy",
            [("full_group_state", json::hex(full_group_state)), ("updates", Value::Array(updates))],
        )
    }

    /// The admission requests the captured host `host` holds, in the order of bootstrapping; it then
    /// holds them no more.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn take_admission_requests(
        &self,
        world: &mut World,
        host: &CapturedDevice,
    ) -> Result<Vec<AdmissionRequest>, Failure> {
        let result = self.command(world, host, "take_admission_requests", [])?;
        let requests = result.get("requests").and_then(Value::as_array).ok_or("no list of admission requests")?;
        requests
            .iter()
            .map(|request| {
                Ok(AdmissionRequest {
                    device: bytes_of(request, "device")?,
                    device_key: bytes_of(request, "new_device_key")?,
                    proposed_display_name: bytes_of(request, "proposed_display_name")?,
                    code_number: bytes_of(request, "code_number")?,
                    // The second implementation keeps no notes: they are a matter of the interface alone.
                    code_note: Vec::new(),
                })
            })
            .collect()
    }

    /// A signature over `content` by the captured device or owner key store that holds the key of
    /// `public_key`, if one does.
    fn sign_with(&self, public_key: &[u8], content: &[u8]) -> Option<Vec<u8>> {
        let answer = self
            .request(&json::object([
                ("command", Value::Text("sign_with".to_owned())),
                ("public_key", json::hex(public_key)),
                ("content", json::hex(content)),
            ]))
            .ok()?;
        bytes_of(&answer.result, "signature").ok()
    }

    /// Makes the key store outside the library (`World::signer`) sign with the keys the captured
    /// devices and owner key stores hold; a request for any other key waits.
    pub fn sign_for(&self, world: &mut World) {
        world.signer = Box::new(CapturedSigner { captured: self.clone(), held_back: None });
    }

    /// As `sign_for`, but a request to sign a message of `kind` waits until `sign_held`.
    pub fn sign_all_but(&self, world: &mut World, kind: cpb_message_kind) {
        world.signer = Box::new(CapturedSigner { captured: self.clone(), held_back: Some(kind) });
    }

    /// Signs the request that has waited longest, and lets the signer go on holding back what it
    /// holds back; gives whether one waited whose key a captured device or key store holds.
    ///
    /// # Errors
    ///
    /// The participant that asked has no power.
    pub fn sign_oldest_held(&self, world: &mut World) -> Result<bool, Failure> {
        if world.held_signatures.is_empty() {
            return Ok(false);
        }
        let (participant, request) = world.held_signatures.remove(0);
        let Some(signature) = self.sign_with(&request.public_key, &request.signed_content) else { return Ok(false) };
        world.supply_signature(participant, request.request_id, &signature)?;
        Ok(true)
    }

    /// Signs from now on as `sign_for`, and answers the requests that wait; gives how many it signed.
    ///
    /// # Errors
    ///
    /// A participant that asked has no power.
    pub fn sign_held(&self, world: &mut World) -> Result<usize, Failure> {
        self.sign_for(world);
        let mut signed: usize = 0;
        for (participant, request) in std::mem::take(&mut world.held_signatures) {
            match self.sign_with(&request.public_key, &request.signed_content) {
                Some(signature) => {
                    world.supply_signature(participant, request.request_id, &signature)?;
                    signed = signed.saturating_add(1);
                }
                None => world.held_signatures.push((participant, request)),
            }
        }
        Ok(signed)
    }

    /// Sets a switch or a number of a captured device (`set` of `tools/cpb_device/server.py`).
    ///
    /// # Errors
    ///
    /// The process failed or refused the name.
    pub fn set(&self, world: &mut World, device: &CapturedDevice, name: &str, value: Value) -> Result<(), Failure> {
        self.command(world, device, "set", [("name", Value::Text(name.to_owned())), ("value", value)])?;
        Ok(())
    }

    /// Sends one request and reads its answer.
    fn request(&self, request: &Value) -> Result<Answer, String> {
        times::of(times::Worker::CapturedDevices, || self.answer_of(request))
    }

    fn answer_of(&self, request: &Value) -> Result<Answer, String> {
        let mut process = self.process.borrow_mut();
        let line = request.to_text();
        let written = writeln!(process.input, "{line}").and_then(|()| process.input.flush());
        if let Err(error) = written {
            return Err(format!("cannot write to the captured device ({error}); {}", process.why_stopped()));
        }
        let mut text = String::new();
        let read =
            process.output.read_line(&mut text).map_err(|error| format!("cannot read the captured device: {error}"))?;
        if read == 0 {
            return Err(process.why_stopped());
        }
        let answer = json::parse(&text).map_err(|error| format!("the captured device answered {text:?}: {error:?}"))?;
        if answer.get("ok") != Some(&Value::Bool(true)) {
            let error = answer.get("error").and_then(Value::as_text).unwrap_or("no reason");
            return Err(format!("the captured device refused {line}: {error}"));
        }
        let result = answer.get("result").cloned().unwrap_or(Value::Null);
        let mut outputs = CapturedOutputs::default();
        for output in answer.get("outputs").and_then(Value::as_array).unwrap_or_default() {
            let destination = destination_of(output.get("destination").ok_or("an output without a destination")?)?;
            outputs.transmits.push((destination, bytes_of(output, "bytes")?));
        }
        for event in answer.get("events").and_then(Value::as_array).unwrap_or_default() {
            outputs.events.push(event.to_text());
        }
        Ok(Answer { result, outputs })
    }
}

/// A message as the second reader of the format reads it: bytes are hexadecimal strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadMessage {
    /// Its structure, as `docs/spec/format-schema.json` names it.
    pub type_name: String,
    /// Its fields.
    pub value: Value,
}

/// What the second reader of the format finds in a group copy (`tools/cpb_device/group_copy.py`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedCopy {
    /// The first check of format 11.5 that the copy fails, if it fails one, or that it is malformed.
    pub failed: Option<String>,
    /// How many lines its group state has; none if the copy cannot be read.
    pub lines: Option<i128>,
    /// Whether a message inside it is of a later minor version and longer than the fields the reader knows
    /// (format 3.3), whatever else is wrong with the copy after it.
    pub holds_a_later_tail: bool,
}

/// The owner keys of a key store the captured devices' process holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerKeys {
    /// The name of the key store.
    pub name: String,
}

/// The key store outside the library: the process of the captured devices signs.
#[derive(Debug)]
struct CapturedSigner {
    captured: Captured,
    /// The kind of message it leaves unsigned for now.
    held_back: Option<cpb_message_kind>,
}

impl Signer for CapturedSigner {
    fn answer(&mut self, _participant: Participant, request: &SignatureRequest) -> SignerAnswer {
        if self.held_back == Some(request.message_kind) {
            return SignerAnswer::Hold;
        }
        self.captured
            .sign_with(&request.public_key, &request.signed_content)
            .map_or(SignerAnswer::Hold, SignerAnswer::Supply)
    }
}

impl CapturedDevices for Captured {
    fn receive(&mut self, position: usize, from_address: &[u8], bytes: &[u8]) -> Result<CapturedOutputs, String> {
        let name = self.process.borrow().names.get(position).cloned().ok_or("no captured device there")?;
        let answer = self.request(&json::object([
            ("command", Value::Text("receive".to_owned())),
            ("device", Value::Text(name)),
            ("from_address", json::hex(from_address)),
            ("bytes", json::hex(bytes)),
        ]))?;
        Ok(answer.outputs)
    }
}

/// The bytes a member of an answer holds as hexadecimal digits.
///
/// # Errors
///
/// The member is missing or not hexadecimal digits.
pub fn bytes_of(value: &Value, name: &str) -> Result<Vec<u8>, String> {
    let text = value.get(name).and_then(Value::as_text).ok_or_else(|| format!("no member {name:?}"))?;
    crate::vectors::hex(text)
}

fn destination_of(value: &Value) -> Result<Destination, String> {
    match value.get("kind").and_then(Value::as_text) {
        Some("all") => Ok(Destination::AllDevices),
        Some("device") => Ok(Destination::Device {
            key_reference: bytes_of(value, "key_reference")?,
            address: bytes_of(value, "address")?,
        }),
        Some("reply") => Ok(Destination::Reply { address: bytes_of(value, "address")? }),
        other => Err(format!("a destination of kind {other:?}")),
    }
}

/// The change that flips the last bit of bytes, as a captured device takes it.
#[must_use]
pub fn flip() -> Value {
    json::object([("flip", Value::Bool(true))])
}

/// The key `Owner.owner_key` of `tools/cpb_device/owner.py` gives under a name: the recovery key of the
/// Group, the confirming key of the Group itself, the owner key of its epoch, that of the epoch before, and a
/// new key the group owner named nowhere.
pub const RECOVERY: &str = "recovery";
/// See `RECOVERY`.
pub const CONFIRMING: &str = "confirming";
/// See `RECOVERY`.
pub const CURRENT: &str = "current";
/// See `RECOVERY`.
pub const PREVIOUS: &str = "previous";
/// See `RECOVERY`.
pub const FRESH: &str = "fresh";

/// The changes of a group state that make `change` to `field` of the owner key confirmation in it, which holds
/// the Group (format 6.1, 6.10).
#[must_use]
pub fn confirmation_changes(field: &str, change: Value) -> Value {
    json::object([("owner_key_confirmation", json::object([(field, change)]))])
}

/// The cipher suites the library supports, or a failure in `failed` if it supports none.
#[must_use]
pub fn supported_suites(test: &str, failed: &mut Vec<String>) -> Vec<cpb_cipher_suite> {
    let suites = crate::observe::supported_suites();
    if suites.is_empty() {
        failed.push(format!("{test}: the library supports no cipher suite (format 4.11)"));
    }
    suites
}

/// Bytes as a value of the changes a captured device takes: `{"hex": "..."}`.
#[must_use]
pub fn bytes_change(bytes: &[u8]) -> Value {
    json::object([("hex", json::hex(bytes))])
}

/// The steps a captured device took since `mark`, each as `name` and its details, as text for a
/// result line.
#[must_use]
pub fn steps_since(world: &World, device: &CapturedDevice, mark: usize) -> String {
    let steps = world.captured_events_since(device.position, mark);
    if steps.is_empty() {
        return "no step".to_owned();
    }
    let mut text = String::new();
    for step in steps {
        let _ = write!(text, "{}{step}", if text.is_empty() { "" } else { ", " });
    }
    text
}

/// Whether a captured device took a step named `name` since `mark`.
#[must_use]
pub fn took_step(world: &World, device: &CapturedDevice, mark: usize, name: &str) -> bool {
    let wanted = format!("\"event\":\"{name}\"");
    world.captured_events_since(device.position, mark).iter().any(|step| step.contains(&wanted))
}

/// The steps named `name` of a captured device since `mark`, oldest first.
#[must_use]
pub fn steps_named(world: &World, device: &CapturedDevice, mark: usize, name: &str) -> Vec<Value> {
    world
        .captured_events_since(device.position, mark)
        .iter()
        .filter_map(|step| json::parse(step).ok())
        .filter(|step| step.get("event").and_then(Value::as_text) == Some(name))
        .collect()
}

/// Brings a captured device into `group` as a group member, as any new device comes: the host
/// issues a code, the captured device bootstraps with it (format 8.2 to 8.4, 9.9), the group owner
/// admits it, and it takes the group state update packet that names it with the group state certificate
/// (format 9.7). Afterwards it holds a pipe with the host and is a group member with a certificate.
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn join(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &mut Group,
    name: &str,
) -> Result<CapturedDevice, Failure> {
    let device = bootstrap_captured(world, test, captured, group, name)?;
    let mark = world.mark();
    approve_held_devices(world, test, group)?;
    let named = is_named(captured, world, &device)?;
    step(
        world,
        test,
        "format 9.7, 6.7",
        "the host sends the captured device the group state update packet that names it, with the group \
         state certificate",
        &steps_since(world, &device, mark),
        took_step(world, &device, mark, "certificate_taken") && named,
    )?;
    Ok(device)
}

/// Bootstraps a captured device with a code the host of `group` issues (format 8.2 to 8.4, 9.9):
/// afterwards it is bootstrapped, holds a pipe with the host, and the host holds its admission
/// request.
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn bootstrap_captured(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    name: &str,
) -> Result<CapturedDevice, Failure> {
    let device = captured.add(world, name, group.suite)?;
    bootstrap_captured_device(world, test, captured, group, &device, name)?;
    Ok(device)
}

/// As `bootstrap_captured`, with a captured device that exists, also one the group owner removed.
///
/// # Errors
///
/// As `bootstrap_captured`.
pub fn bootstrap_captured_device(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &Group,
    device: &CapturedDevice,
    name: &str,
) -> Result<(), Failure> {
    let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
    let mark = world.mark();
    captured.command(
        world,
        device,
        "accept_code",
        [("code", json::hex(&code.code)), ("proposed_name", json::hex(name.as_bytes()))],
    )?;
    settle_network(world, test)?;
    let host = Participant::Device(group.host.device);
    step(
        world,
        test,
        "api.md 7.2, format 8.3, 8.4, 9.9",
        "a captured device that bootstraps as the format says is bootstrapped, and the host reports \
         CPB_EVENT_ADMISSION_REQUEST_HELD",
        &format!("captured device: {}; host: {}", steps_since(world, device, mark), event_kinds(world, host, mark)),
        took_step(world, device, mark, "bootstrapped")
            && reported(world, host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD),
    )
}

/// Adds a core device whose device key the captured devices' process holds (`CPB_KEY_EXTERNAL`,
/// api.md 5.4), and starts it: the test then signs in its name what the device never signed.
/// Gives the device and the captured key holder, which has an address in the world but a key
/// reference no message is addressed by, so that it takes no message meant for the device.
///
/// # Errors
///
/// A step of the start did not return `CPB_STATUS_OK`, or the process failed.
pub fn device_with_held_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    name: &str,
    suite: cpb_cipher_suite,
) -> Result<(usize, CapturedDevice), Failure> {
    ensure_oracle(world, test);
    let holder = captured.add_detached(world, &format!("{name} key"), suite)?;
    captured.sign_for(world);
    let mut config = DeviceConfig::new(suite);
    config.device_key_location = cpb_key_location::CPB_KEY_EXTERNAL;
    let device = world.add_device(name, config);
    let call = world.prepare_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    let call = world.set_external_device_key(device, suite, &holder.key)?;
    step_ok(world, test, "api.md 5.4", call)?;
    let call = world.start_session(device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    Ok((device, holder))
}

/// A group whose owner keys stand in a key store of the captured devices' process, with a core host
/// that holds its first group state and certificate: the test can then sign as the group owner what
/// no core asked for.
///
/// # Errors
///
/// A step did not give what the text says, or the process failed.
pub fn owner_held_group(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, OwnerKeys), Failure> {
    let (owner, store) = key_store(world, captured, suite, FIRST_EPOCH)?;
    let owner_keys = store.keys.clone();
    let group = captured.owner_group(&owner_keys)?;
    let keys = (bytes_of(&group, "confirming_key")?, captured.recovery_key(&owner_keys)?);
    let group = created_group_of(world, test, DeviceConfig::new(suite), (owner, Some(store)), keys)?;
    approve_first_state(world, test, &group)?;
    Ok((group, owner_keys))
}

/// A group whose owner keys stand in a key store, with a core host and one core group member.
///
/// # Errors
///
/// A step did not give what the text says, or the process failed.
pub fn owner_held_group_with_a_member(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, OwnerKeys, Member), Failure> {
    let (mut group, owner) = owner_held_group(world, test, captured, suite)?;
    let device = new_device(world, test, "member", suite)?;
    bootstrap_with_host_code(world, test, &group, device, b"member")?;
    admit_held_devices(world, test, &mut group)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    Ok((group, owner, member))
}

/// The group owner of a group whose owner keys stand in a key store of the captured devices'
/// process, which signs with them for every core: its position in the world and the key store.
fn key_store(
    world: &mut World,
    captured: &Captured,
    suite: cpb_cipher_suite,
    epoch: u16,
) -> Result<(usize, KeyStore), Failure> {
    captured.sign_for(world);
    let owner = world.add_owner("group owner", suite);
    let keys = captured.new_owner_in_epoch(world, "owner", suite, epoch)?;
    Ok((owner, KeyStore { captured: captured.clone(), keys }))
}

impl Captured {
    /// A message the key store `owner` makes with its owner key, `owner_full_group_state` or another of
    /// `OWNER_COMMANDS` of `tools/cpb_device/server.py`, with the members given.
    ///
    /// # Errors
    ///
    /// The process failed or refused the command.
    pub fn owner_message<'a>(
        &self,
        owner: &OwnerKeys,
        command: &str,
        members: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Vec<u8>, Failure> {
        let mut request =
            vec![("command", Value::Text(command.to_owned())), ("device", Value::Text(owner.name.clone()))];
        request.extend(members);
        let answer = self.request(&json::object(request))?;
        Ok(bytes_of(&answer.result, "bytes")?)
    }
}

impl Captured {
    /// The full group state the key store `owner` signs under `number` with `members`, the first as host
    /// (`owner_full_group_state` of `tools/cpb_device/server.py`); the oracle learns that the group owner
    /// approved it.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn full_group_state(
        &self,
        world: &mut World,
        owner: &OwnerKeys,
        members: &[&Member],
        number: u32,
    ) -> Result<Vec<u8>, Failure> {
        self.owner_signed(world, owner, number)?;
        self.full_group_state_with(owner, members, number, Vec::new())
    }

    /// As `full_group_state`, with `fields` in the request, of which `confirmation` makes another owner key
    /// confirmation and `signing` names another key that signs. The oracle learns nothing of it, so that no
    /// device may take it.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn full_group_state_with(
        &self,
        owner: &OwnerKeys,
        members: &[&Member],
        number: u32,
        fields: Vec<(&'static str, Value)>,
    ) -> Result<Vec<u8>, Failure> {
        let lines = members
            .iter()
            .map(|member| json::object([("key", json::hex(&member.key)), ("name", json::hex(&member.name))]))
            .collect();
        let mut request = vec![("members", Value::Array(lines)), ("number", Value::Number(i128::from(number)))];
        request.extend(fields);
        self.owner_message(owner, "owner_full_group_state", request)
    }

    /// The `HostLine` for the device `receiver` of the full group state `full_group_state`, whoever is its
    /// host, with the owner key updates `updates`, as the captured device `bearer` makes it (format 7.4): with
    /// the line of the device, or the proof that its key is absent.
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn host_line_of(
        &self,
        world: &mut World,
        bearer: &CapturedDevice,
        full_group_state: &[u8],
        receiver: &[u8],
        updates: &[&[u8]],
    ) -> Result<Vec<u8>, Failure> {
        let updates = updates.iter().map(|update| json::hex(update)).collect();
        let request = [
            ("full_group_state", json::hex(full_group_state)),
            ("peer", json::hex(receiver)),
            ("updates", Value::Array(updates)),
        ];
        Ok(bytes_of(&self.quietly(world, bearer, "host_line_of", request)?.0, "bytes")?)
    }

    /// The line of the device `member` in the group state `host` hosts, with its right inclusion proof, as
    /// `changes` to a message take it: its members are `line` and `proof` (format 6.2, 7.4).
    ///
    /// # Errors
    ///
    /// The group state does not name the device, or the process failed.
    pub fn proven_line(
        &self,
        world: &mut World,
        host: &CapturedDevice,
        member: &[u8],
    ) -> Result<(Value, Value), Failure> {
        let (proven, _) = self.quietly(world, host, "proven_line", [("peer", json::hex(member))])?;
        let part = |name| proven.get(name).cloned().ok_or_else(|| format!("the line of the device has no {name}"));
        Ok((part("line")?, part("proof")?))
    }

    /// As `host_line_of`, of the full group state in the group copy `copy` (format 11.5), without owner key
    /// updates.
    ///
    /// # Errors
    ///
    /// As `host_line_of`.
    pub fn host_line_of_copy(
        &self,
        world: &mut World,
        bearer: &CapturedDevice,
        copy: &[u8],
        receiver: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let request = [("copy", json::hex(copy)), ("peer", json::hex(receiver))];
        Ok(bytes_of(&self.quietly(world, bearer, "host_line_of", request)?.0, "bytes")?)
    }

    /// The content of the bootstrap packet the captured host `host` sends, made by the next minor version: the
    /// group state in it with `tail` bytes before the owner signature, and the owner key confirmation in that
    /// with `inner_tail` bytes before the confirming signature, each signed over its tail (format 3.3).
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn bootstrap_with_tails(
        &self,
        owner: &OwnerKeys,
        host: &CapturedDevice,
        (tail, inner_tail): (usize, usize),
    ) -> Result<Vec<u8>, Failure> {
        let [tail, inner_tail] = [tail, inner_tail].map(|length| json::hex(&vec![TAIL_BYTE; length]));
        let holder = Value::Text(host.name.clone());
        let fields = [("holder", holder), ("tail", tail), ("inner_tail", inner_tail)];
        self.owner_message(owner, "owner_bootstrap_with_tails", fields)
    }

    /// As `bootstrap_with_tails`, of the group state update packet for the group member `peer`, which holds the
    /// group state with the number `held` (format 9.7).
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn update_with_tails(
        &self,
        owner: &OwnerKeys,
        host: &CapturedDevice,
        (peer, held): (&[u8], u32),
        (tail, inner_tail): (usize, usize),
    ) -> Result<Vec<u8>, Failure> {
        let [tail, inner_tail] = [tail, inner_tail].map(|length| json::hex(&vec![TAIL_BYTE; length]));
        let fields = [
            ("holder", Value::Text(host.name.clone())),
            ("peer", json::hex(peer)),
            ("held_number", Value::Number(i128::from(held))),
            ("tail", tail),
            ("inner_tail", inner_tail),
        ];
        self.owner_message(owner, "owner_update_with_tails", fields)
    }

    /// The signature of the group owner over the group state the captured device `holder` holds, were
    /// its Group another one with `group_changes`: in the signature content, and unless
    /// `in_context_alone` in the group state too (`owner_signature_of_state` of
    /// `tools/cpb_device/server.py`).
    ///
    /// # Errors
    ///
    /// The process failed.
    pub fn owner_signature_of_state(
        &self,
        owner: &OwnerKeys,
        holder: &CapturedDevice,
        group_changes: Value,
        in_context_alone: bool,
    ) -> Result<Vec<u8>, Failure> {
        let fields = [
            ("holder", Value::Text(holder.name.clone())),
            ("group", group_changes),
            ("in_context_alone", Value::Bool(in_context_alone)),
        ];
        self.owner_message(owner, "owner_signature_of_state", fields)
    }
}

/// The sealing variants of `tools/cpb_device/device.py`: the content in the clear between the right
/// header and a filler in place of the authentication tag; the right packet with another
/// authentication tag; the packet key of the sender's secret alone, or of a context with another
/// group; the header left out of the associated data; a group state certificate signed by the device
/// itself.
pub const CLEAR: &str = "clear";
/// See `CLEAR`.
pub const TAG_CHANGED: &str = "tag_changed";
/// See `CLEAR`.
pub const SENDER_ONLY: &str = "sender_only";
/// See `CLEAR`.
pub const OTHER_GROUP: &str = "other_group";
/// See `CLEAR`.
pub const HEADER_OPEN: &str = "header_open";
/// See `CLEAR`.
pub const SIGNED_BY_SENDER: &str = "signed_by_sender";
/// The packet keys that a second addressed session announcement to the same session would give, which
/// a device that keeps its pipe never derives (format 7.2).
pub const SECOND_ANNOUNCEMENT: &str = "second_announcement";

/// The exchange of the keys between two group members, or a group member and its host.
pub const PAIR: &str = "pair";
/// The exchange of the keys of a bootstrapping (format 9.9).
pub const BOOTSTRAPPING: &str = "bootstrapping";
/// The exchange of a short bootstrapping code (format 8.6).
pub const SHORT_CODE: &str = "short_code";
/// The keys of a bootstrapping exchange derived without the code secret, or of a short code exchange
/// derived without its shared key.
pub const TAG_ONLY_KEYS: &str = "tag_only_keys";

/// What a captured device seals to the session of `peer` under the sending key of its pipe of
/// `exchange`, without sending it: a content of `type_name` an honest device of its role would
/// send with `changes` merged into it, or with `sample` a well-formed sample of the structure.
///
/// # Errors
///
/// The captured device holds no such pipe, or the process failed.
pub fn sealed(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    peer: &[u8],
    content: Content<'_>,
) -> Result<Vec<u8>, Failure> {
    let mut request = vec![
        ("peer", json::hex(peer)),
        ("type", Value::Text(content.type_name.to_owned())),
        ("exchange", Value::Text(content.exchange.to_owned())),
        ("changes", content.changes),
        ("sample", Value::Bool(content.sample)),
        ("variant", Value::Text(content.variant.to_owned())),
    ];
    if let Some(maker) = content.maker {
        request.push(("lender", Value::Text(maker.name.clone())));
    }
    let (result, _) = captured.quietly(world, sender, "send_content", request)?;
    Ok(bytes_of(&result, "packet")?)
}

/// What a captured device seals to the session of `peer` under the pair key of their pipe, without
/// sending it: `content` as it is, whatever it holds.
///
/// # Errors
///
/// The captured device holds no such pipe, or the process failed.
pub fn sealed_bytes(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    peer: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, Failure> {
    sealed_bytes_under(world, captured, (sender, PAIR), peer, content)
}

/// As `sealed_bytes`, under the key that the first member of `from` holds of the exchange its second names.
///
/// # Errors
///
/// As `sealed_bytes`.
pub fn sealed_bytes_under(
    world: &mut World,
    captured: &Captured,
    (sender, exchange): (&CapturedDevice, &str),
    peer: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, Failure> {
    let (result, _) = captured.quietly(
        world,
        sender,
        "send_content",
        [("peer", json::hex(peer)), ("exchange", Value::Text(exchange.to_owned())), ("raw", json::hex(content))],
    )?;
    Ok(bytes_of(&result, "packet")?)
}

/// A packet content for `sealed`.
#[derive(Clone, Debug)]
pub struct Content<'a> {
    /// Its structure, as `docs/spec/format-schema.json` names it.
    pub type_name: &'a str,
    /// The exchange of the key that seals it.
    pub exchange: &'a str,
    /// The changes to the honest content, as `tools/cpb_device/server.py` takes them.
    pub changes: Value,
    /// Whether it is a sample of the structure in place of an honest content.
    pub sample: bool,
    /// A change to the sealing that a variant of the keys model makes (`tools/cpb_device/device.py`):
    /// empty for the sealing of the format.
    pub variant: &'a str,
    /// The captured device that would send the content itself, when the one that seals it passes it
    /// on.
    pub maker: Option<&'a CapturedDevice>,
}

impl<'a> Content<'a> {
    /// A well-formed sample of `type_name` under the key of `exchange`.
    #[must_use]
    pub fn sample(type_name: &'a str, exchange: &'a str) -> Self {
        Self { type_name, exchange, changes: json::object([]), sample: true, variant: "", maker: None }
    }

    /// What an honest device would seal under the key of `exchange`, with `changes`.
    #[must_use]
    pub fn under(type_name: &'a str, exchange: &'a str, changes: Value) -> Self {
        Self { type_name, exchange, changes, sample: false, variant: "", maker: None }
    }

    /// The same content with the sealing of a variant of the keys model.
    #[must_use]
    pub fn with_variant(self, variant: &'a str) -> Self {
        Self { variant, ..self }
    }

    /// The same content as `maker` would send it, passed on by the device that seals it.
    #[must_use]
    pub fn made_by(self, maker: &'a CapturedDevice) -> Self {
        Self { maker: Some(maker), ..self }
    }

    /// What an honest device would seal under the pair key, with `changes`.
    #[must_use]
    pub fn honest(type_name: &'a str, changes: Value) -> Self {
        Self { type_name, exchange: PAIR, changes, sample: false, variant: "", maker: None }
    }
}

/// Whether a captured device holds a group state that names it.
///
/// # Errors
///
/// The captured device failed.
pub fn is_named(captured: &Captured, world: &mut World, device: &CapturedDevice) -> Result<bool, Failure> {
    let state = captured.command(world, device, "state", [])?;
    Ok(state.get("named") == Some(&Value::Bool(true)))
}

/// The epoch in which a group is created (format 6.5).
const FIRST_EPOCH: u16 = 0;

/// A group whose host is a captured device: the group owner gives it the Group and the first full
/// group state, which names it as host (format 11.2). The owner keys stand in a key store of the
/// captured devices' process. Gives the group and the captured host.
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn captured_host_group(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, CapturedDevice), Failure> {
    captured_host_group_from(world, test, captured, suite, Beginning::default())
}

/// The epoch of a group and the number of the first group state that a captured host takes in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beginning {
    /// The epoch of the Group.
    pub epoch: u16,
    /// The number of the group state.
    pub group_state_number: u32,
}

impl Default for Beginning {
    fn default() -> Self {
        Self { epoch: FIRST_EPOCH, group_state_number: CPB_FIRST_GROUP_STATE_NUMBER }
    }
}

/// As `captured_host_group`, of a group that has been through the epochs and the group states before
/// `beginning`: no device that enters it now can tell (format 6.1, 7.5).
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn captured_host_group_from(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
    beginning: Beginning,
) -> Result<(Group, CapturedDevice), Failure> {
    ensure_oracle(world, test);
    let (owner, store) = key_store(world, captured, suite, beginning.epoch)?;
    let host = captured.add(world, "captured host", suite)?;
    let group = captured.owner_group(&store.keys)?;
    captured.command(world, &host, "bind_group", [("group", group)])?;
    let line = json::object([("key", json::hex(&host.key)), ("name", json::hex(HOST_NAME))]);
    let lifetime = Value::Number(i128::from(GROUP_SESSION_LIFETIME_SECONDS));
    let state = captured.owner_message(
        &store.keys,
        "owner_full_group_state",
        [
            ("number", Value::Number(i128::from(beginning.group_state_number))),
            ("members", Value::Array(vec![line])),
            ("state_changes", json::object([("max_session_lifetime", lifetime)])),
        ],
    )?;
    captured.owner_signed(world, &store.keys, beginning.group_state_number)?;
    let mark = world.mark();
    captured.command(world, &host, "start_session", [])?;
    captured.command(world, &host, "take_from_owner", [("messages", Value::Array(vec![json::hex(&state)]))])?;
    settle_network(world, test)?;
    step(
        world,
        test,
        "format 11.2, 6.7",
        "the captured host takes the first full group state and issues its first group state certificate",
        &steps_since(world, &host, mark),
        took_step(world, &host, mark, "certificate_issued"),
    )?;
    let member = Member {
        device: host.position,
        key: host.key.clone(),
        reference: host.reference.clone(),
        line: 0,
        name: HOST_NAME.to_vec(),
    };
    let group = Group {
        suite,
        owner,
        store: Some(store),
        host: member,
        members: Vec::new(),
        captured: Vec::new(),
        captured_host: Some(host.clone()),
    };
    Ok((group, host))
}

/// As `captured_host_group`, with the key store that holds the owner keys.
///
/// # Errors
///
/// As `captured_host_group`.
pub fn owner_held_group_of_a_captured_host(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, CapturedDevice, OwnerKeys), Failure> {
    let (group, host) = captured_host_group(world, test, captured, suite)?;
    let owner = group.store.as_ref().ok_or("the group has no key store")?.keys.clone();
    Ok((group, host, owner))
}

/// Bootstraps a core device with a code the captured host issues (format 8.1 to 8.4, 9.9):
/// afterwards the device is bootstrapped and the captured host holds its admission request.
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn bootstrap_with_captured_code(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    device: usize,
    proposed_name: &[u8],
) -> Result<(), Failure> {
    let issued = captured.command(world, host, "issue_code", [])?;
    let code = bytes_of(&issued, "code")?;
    let mark = world.mark();
    let call = world.start_bootstrapping(device, &code, proposed_name)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    settle_network(world, test)?;
    let participant = Participant::Device(device);
    step(
        world,
        test,
        "api.md 7.2, format 8.3, 8.4, 9.9",
        "the new device reports CPB_EVENT_BOOTSTRAPPED with a host that follows the format",
        &format!(
            "new device: {}; captured host: {}",
            event_kinds(world, participant, mark),
            steps_since(world, host, mark)
        ),
        reported(world, participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED)
            && took_step(world, host, mark, "admission_request_held"),
    )
}

/// Whether the captured device holds a pipe with the device of `peer` whose keys both have.
///
/// # Errors
///
/// The captured device failed.
pub fn holds_pipe_with(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    peer: &[u8],
) -> Result<bool, Failure> {
    let state = captured.command(world, device, "state", [])?;
    let wanted = json::hex(peer);
    Ok(state.get("pipes").and_then(Value::as_array).unwrap_or_default().iter().any(|pipe| {
        pipe.get("device") == Some(&wanted)
            && pipe.get("exchange").and_then(Value::as_text) == Some(PAIR)
            && pipe.get("ready") == Some(&Value::Bool(true))
    }))
}

/// The captured device begins a session and then holds a pipe with the device of `peer`.
///
/// # Errors
///
/// It holds none, or the captured device failed.
pub fn start_and_pair(
    world: &mut World,
    test: &str,
    captured: &Captured,
    device: &CapturedDevice,
    peer: &[u8],
) -> Result<(), Failure> {
    captured.command(world, device, "start_session", [])?;
    settle_network(world, test)?;
    let paired = holds_pipe_with(world, captured, device, peer)?;
    let state = captured.command(world, device, "state", [])?;
    step(
        world,
        test,
        "format 7.2, 7.5",
        "a device that begins a session holds a pipe with each device its group state links it with",
        &state.to_text(),
        paired,
    )
}

/// Brings a captured device into a group with a captured host, as `join` does into a group with a
/// core host.
///
/// # Errors
///
/// A step did not give what the text says, or a captured device failed.
pub fn join_captured_host(
    world: &mut World,
    test: &str,
    captured: &Captured,
    group: &mut Group,
    host: &CapturedDevice,
    name: &str,
) -> Result<CapturedDevice, Failure> {
    let device = captured.add(world, name, group.suite)?;
    let issued = captured.command(world, host, "issue_code", [])?;
    let code = json::hex(&bytes_of(&issued, "code")?);
    let mark = world.mark();
    captured.command(world, &device, "accept_code", [("code", code), ("proposed_name", json::hex(name.as_bytes()))])?;
    settle_network(world, test)?;
    approve_held_devices(world, test, group)?;
    let named = is_named(captured, world, &device)?;
    step(
        world,
        test,
        "format 8.2 to 8.4, 9.7, 6.7",
        "a captured device bootstraps with a captured host and takes the group state that names it",
        &steps_since(world, &device, mark),
        named && took_step(world, &device, mark, "certificate_taken"),
    )?;
    Ok(device)
}

/// A group with a captured host and `count` core group members, each bootstrapped with a code the
/// captured host issued and admitted by the group owner, all ready, each in a session in which it holds the
/// lines of the others (format 7.5, 9.13).
///
/// # Errors
///
/// A step did not give what the text says, or the captured device failed.
pub fn captured_host_with_members(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
    count: usize,
) -> Result<(Group, CapturedDevice), Failure> {
    let (mut group, host) = captured_host_group(world, test, captured, suite)?;
    for number in 1..=count {
        let name = format!("member {number}");
        let device = new_device(world, test, &name, suite)?;
        bootstrap_with_captured_code(world, test, captured, &host, device, name.as_bytes())?;
    }
    if count > 0 {
        admit_held_devices(world, test, &mut group)?;
        begin_member_sessions(world, test, &group)?;
    }
    Ok((group, host))
}

#[cfg(test)]
mod tests {
    use cpb_simulator::World;

    use cpb_sys::{CPB_CLOSURE_STATE_NUMBER, CPB_FIRST_GROUP_STATE_NUMBER, CPB_MAX_EPOCH};

    use super::{Beginning, Captured, CapturedDevice, captured_host_group_from, join_captured_host, took_step};
    use crate::Failure;
    use crate::group::{SETTLE_STEPS, settle_network};
    use crate::json::{self, Value};
    use crate::manage::{FormerHost, move_host_to_captured};

    /// The seed of the world of the test.
    const SEED: u64 = 0x00ca_9701;

    /// Two captured devices of one Group, the Group of an owner's key store of the process with the
    /// hash length of the suite, announce their sessions through the network of the simulator and
    /// each takes the other's announcement: the process, the routing of the world and
    /// the history of the steps work without a core.
    #[test]
    fn captured_devices_take_each_others_announcements_through_the_simulator() -> Result<(), Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let suite = crate::life_cycle_suite();
        let answer = captured.request(&json::object([
            ("command", Value::Text("new_owner".to_owned())),
            ("device", Value::Text("owner".to_owned())),
            ("suite", Value::Number(i128::from(suite.0))),
            ("seed", json::hex(&SEED.to_be_bytes())),
        ]))?;
        let group = answer.result.get("group").cloned().ok_or("the owner has no Group")?;
        let first = captured.add(&mut world, "first", suite)?;
        let second = captured.add(&mut world, "second", suite)?;
        for device in [&first, &second] {
            captured.command(&mut world, device, "bind_group", [("group", group.clone())])?;
        }
        let mark = world.mark();
        for device in [&first, &second] {
            captured.command(&mut world, device, "start_session", [])?;
        }
        world.run_messages(SETTLE_STEPS)?;
        let taken = [&first, &second].iter().all(|device| took_step(&world, device, mark, "announcement_taken"));
        if !taken {
            return Err(Failure::from(format!(
                "the captured devices did not take each other's announcements:\n{}",
                world.describe()
            )));
        }
        Ok(())
    }

    /// A group of captured devices takes the last numbers of an epoch and then the last epoch.
    #[test]
    fn captured_devices_reach_the_largest_numbers() -> Result<(), Failure> {
        const TEST: &str = "tests/conformance/src/captured.rs::captured_devices_reach_the_largest_numbers";
        let last_epoch = u16::try_from(CPB_MAX_EPOCH).map_err(|_| "an epoch beyond its field")?;
        let last_state = CPB_CLOSURE_STATE_NUMBER.saturating_sub(1);
        let beginning =
            Beginning { epoch: last_epoch.saturating_sub(1), group_state_number: last_state.saturating_sub(1) };
        let suite = crate::life_cycle_suite();
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group_from(&mut world, TEST, &captured, suite, beginning)?;
        let member = join_captured_host(&mut world, TEST, &captured, &mut group, &host, "member")?;
        let changes = json::object([("host_number", Value::Number(i128::from(u32::MAX)))]);
        captured.command(&mut world, &host, "certify", [("changes", changes)])?;
        settle_network(&mut world, TEST)?;
        let shown = |captured: &Captured, world: &mut World, device: &CapturedDevice| -> Result<_, Failure> {
            let state = captured.command(world, device, "state", [])?;
            let number = |name: &str| state.get(name).and_then(Value::as_number);
            Ok((number("epoch"), number("group_state_number")))
        };
        let of = |epoch: u16, number: u32| (Some(i128::from(epoch)), Some(i128::from(number)));
        assert_eq!(shown(&captured, &mut world, &member)?, of(beginning.epoch, last_state));
        move_host_to_captured(&mut world, TEST, &mut group, &member, FormerHost::Stays)?;
        for device in [&member, &host] {
            assert_eq!(shown(&captured, &mut world, device)?, of(last_epoch, CPB_FIRST_GROUP_STATE_NUMBER));
        }
        Ok(())
    }
}
