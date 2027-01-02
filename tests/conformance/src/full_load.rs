// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Whether each device still has the room that its limits state (`cpb_core_limits`; api.md 6.1, 10). The
//! interface does not show how full the tables of a core are, so they are filled: as many transfers as the
//! sender and the receiver have places for, twice, as many open bootstrapping codes as the host has places
//! for, twice, and after new sessions of all the session of every device a permission links. What a run left
//! behind in a table shows as a transfer, a code or a session that has no place.
//!
//! Transfers are filled first in the sessions the run left, with the places that open transfers still take,
//! and then in new sessions. Before that every two devices that a permission links open the packets of each other
//! in the sessions the run left, unless a loss may have left them without keys (`crate::unheard`). A life of a group
//! ends with new sessions, so its devices do so before these begin (`check_common_keys`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::{Happening, SETUP_PACKET_NUMBER};
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_MAX_CODE_NOTE_LENGTH, cpb_core_state, cpb_event_kind, cpb_group_state_source, cpb_peer_state, cpb_role,
    cpb_status, cpb_transfer_direction,
};

use crate::at_rest::{said, state_if_any};
use crate::group::{CODE_VALID_SECONDS, settle_network};
use crate::observe::milliseconds;
use crate::unheard::{Missed, may_lack};
use crate::{Claim, Failure, Strength, check};

/// The runs of one test that end with a full load: one for each cipher suite and a few more. A fuzzer ends
/// each of its runs so.
const LOADED_RUNS: usize = 8;
/// How the names of the tests of random runs begin.
const RANDOM_RUNS: [&str; 2] = ["::fuzz_", "::long_"];
/// The most transfers opened at once, whatever the limits.
const MOST_TRANSFERS: usize = 64;
/// The most codes opened at once, whatever the limits.
const MOST_CODES: usize = 16;
/// The most deadlines that have come, told one after the other: a core that always has one more does not stop a run.
const MOST_DUE_DEADLINES: usize = 64;
/// The transfers opened at once to see whether two devices have common keys.
const ONE_TRANSFER: usize = 1;
/// How often each table is filled within one session: what the first load left behind shows in the second.
const ROUNDS: usize = 2;
/// The declared length of each transfer, its only data packet and its application protocol.
const LOAD_LENGTH: u32 = 1;
const LOAD_PACKET: u32 = 1;
const LOAD_PROTOCOL: u16 = 7;
const LOAD_PAYLOAD: &[u8] = b"full load";
/// The numbers of `CPB_EVENT_TRANSFER_OPENED` and `CPB_EVENT_PACKET_ACCEPTED`.
const OPENED_LENGTH: usize = 0;
const ACCEPTED_NUMBER: usize = 0;
const ACCEPTED_END: usize = 1;

const OPEN_TRANSFER: &str = "cpb_core_open_transfer";
/// The functions by which the application of a receiver changes what it takes.
const CHANGES_OF_A_RECEIVER: [&str; 3] =
    ["cpb_core_forget_transfers", "cpb_core_forget_packets", "cpb_core_set_receive_limit"];
/// The functions that take a place among the bootstrapping codes of a host.
const OPENING_A_CODE: [&str; 3] =
    ["cpb_core_issue_bootstrapping_code", "cpb_core_accept_bootstrapping_code", "cpb_core_enter_short_code"];

thread_local! {
    static RUNS: RefCell<BTreeMap<String, usize>> = const { RefCell::new(BTreeMap::new()) };
}

/// Whether the next run of `test` ends with a full load.
#[must_use]
pub fn is_due(test: &str) -> bool {
    if RANDOM_RUNS.iter().any(|name| test.contains(name)) {
        return true;
    }
    RUNS.with_borrow_mut(|runs| {
        let count = runs.entry(test.to_owned()).or_default();
        *count = count.saturating_add(1);
        *count <= LOADED_RUNS
    })
}

/// The sessions in which the transfers are filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    /// Those the run left.
    InTheSessionsOfTheRun,
    /// Those all devices began since, one after another and with nothing lost.
    InNewSessions,
}

impl When {
    const fn name(self) -> &'static str {
        match self {
            Self::InTheSessionsOfTheRun => "in the sessions of the run",
            Self::InNewSessions => "in new sessions",
        }
    }
}

/// An incoming transfer as far as it was taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Incoming {
    length: u64,
    taken: BTreeSet<u64>,
    end: Option<u64>,
}

impl Incoming {
    /// A transfer taken whole gives its place to the next (goal 4; format 9.5).
    fn is_whole(&self) -> bool {
        let packets = self.end.unwrap_or(self.length);
        u64::try_from(self.taken.len()).unwrap_or(u64::MAX) >= packets
    }
}

/// The transfers of a device in its current session, as far as the history tells them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Transfers {
    /// How many of each name: the end of one may be reported after the next one of its name was opened.
    outgoing: BTreeMap<(Vec<u8>, u32), usize>,
    incoming: BTreeMap<(Vec<u8>, u32), Incoming>,
    /// Calls that opened a transfer, and the setup packets seen of them.
    opened: usize,
    setups: usize,
    /// Its application changed what it takes.
    is_changed: bool,
}

impl Transfers {
    fn of(world: &World, device: usize) -> Self {
        let mut transfers = Self::default();
        for entry in world.history.iter().filter(|entry| entry.participant == Participant::Device(device)) {
            match &entry.happening {
                Happening::PowerLost => transfers = Self::default(),
                Happening::Call(call) if call.is_ok() && call.function == OPEN_TRANSFER => {
                    transfers.opened = transfers.opened.saturating_add(1);
                }
                Happening::Call(call) if CHANGES_OF_A_RECEIVER.contains(&call.function) => transfers.is_changed = true,
                Happening::Sent { id, .. } => transfers.sent(world, *id),
                Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                    transfers = Self::default();
                }
                Happening::Event(event) => transfers.reported(event.kind, &event.detail),
                _ => {}
            }
        }
        transfers
    }

    fn sent(&mut self, world: &World, message: u64) {
        let Some(packet) = world.transfer_packets.get(&message) else { return };
        let name = (packet.receiver.clone(), packet.transfer_number);
        if packet.packet_number == SETUP_PACKET_NUMBER {
            self.setups = self.setups.saturating_add(1);
            let count = self.outgoing.entry(name).or_default();
            *count = count.saturating_add(1);
        } else if packet.is_last {
            self.outgoing_ends(&name);
        }
    }

    fn outgoing_ends(&mut self, name: &(Vec<u8>, u32)) {
        if let Some(count) = self.outgoing.get_mut(name) {
            *count = count.saturating_sub(1);
        }
    }

    fn reported(&mut self, kind: cpb_event_kind, detail: &EventDetail) {
        let EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } = detail else { return };
        let name = (peer.clone(), *transfer_number);
        match kind {
            cpb_event_kind::CPB_EVENT_TRANSFER_OPENED => {
                let length = numbers.get(OPENED_LENGTH).copied().unwrap_or(u64::MAX);
                self.incoming.insert(name, Incoming { length, ..Incoming::default() });
            }
            cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED => {
                let Some(number) = numbers.get(ACCEPTED_NUMBER).copied() else { return };
                if let Some(transfer) = self.incoming.get_mut(&name) {
                    transfer.taken.insert(number);
                    if numbers.get(ACCEPTED_END).is_some_and(|end| *end != 0) {
                        transfer.end = Some(number);
                    }
                }
            }
            cpb_event_kind::CPB_EVENT_TRANSFER_ENDED
                if *direction == cpb_transfer_direction::CPB_TRANSFER_OUTGOING.0 =>
            {
                self.outgoing_ends(&name);
            }
            cpb_event_kind::CPB_EVENT_TRANSFER_ENDED => {
                self.incoming.remove(&name);
            }
            _ => {}
        }
    }

    /// The places that may be taken: more rather than fewer where the history does not tell it.
    fn places_taken(&self) -> usize {
        let unseen = self.opened.saturating_sub(self.setups);
        let incoming = self.incoming.values().filter(|transfer| !transfer.is_whole()).count();
        self.outgoing.values().sum::<usize>().saturating_add(incoming).saturating_add(unseen)
    }
}

/// A device that takes part in the full load.
#[derive(Clone, Debug)]
struct Loaded {
    device: usize,
    reference: Vec<u8>,
}

/// The group members and hosts whose key no other device holds.
fn sound_devices(world: &mut World) -> Result<Vec<Loaded>, Failure> {
    let restored: BTreeSet<usize> = world
        .history
        .iter()
        .filter(|entry| entry.happening == Happening::RecordsRestored)
        .filter_map(|entry| match entry.participant {
            Participant::Device(device) => Some(device),
            _ => None,
        })
        .collect();
    let mut references = BTreeMap::new();
    for device in 0..world.devices.len() {
        for reference in &world.devices.get(device).ok_or("no such device")?.key_references {
            let holders: &mut Vec<usize> = references.entry(reference.clone()).or_default();
            holders.push(device);
        }
    }
    let mut devices = Vec::new();
    for (reference, holders) in references {
        let [device] = holders.as_slice() else { continue };
        let is_captured = world.captured.iter().any(|slot| slot.key_reference == reference);
        if is_captured || restored.contains(device) {
            continue;
        }
        let Some(state) = state_if_any(world, *device)? else { continue };
        if state.role == cpb_role::CPB_ROLE_MEMBER || state.role == cpb_role::CPB_ROLE_HOST {
            devices.push(Loaded { device: *device, reference });
        }
    }
    devices.sort_by_key(|loaded| loaded.device);
    Ok(devices)
}

/// Whether two devices are ready in one group state.
fn are_together(one: &cpb_core_state, other: &cpb_core_state) -> bool {
    one.ready && other.ready && (one.epoch, one.group_state_number) == (other.epoch, other.group_state_number)
}

/// Whether the device of `peer` is held back, or the session held of it is not the one it is in.
const fn is_barred(peer: &cpb_peer_state, state: &cpb_core_state) -> bool {
    peer.key_revoked || peer.key_copied || peer.boot_count != state.boot_count
}

/// Whether `sender` may open a transfer that `receiver` has to take: both ready in one group state that
/// permits it, each with the session of the other, and none held back (format 9.5).
fn may_send(world: &mut World, sender: &Loaded, receiver: &Loaded) -> Result<bool, Failure> {
    Ok(permitted_by(world, sender, receiver)? == Some([true, true]))
}

/// As `may_send`, but whether the sender and whether the receiver shows the permission; none if another condition
/// is not met. A device that lacks the line of the other in the group state it holds may not know of a permission.
fn permitted_by(world: &mut World, sender: &Loaded, receiver: &Loaded) -> Result<Option<[bool; 2]>, Failure> {
    let (Some(from), Some(to)) = (state_if_any(world, sender.device)?, state_if_any(world, receiver.device)?) else {
        return Ok(None);
    };
    if !are_together(&from, &to) || from.suspended {
        return Ok(None);
    }
    let shown = world.devices.get_mut(sender.device).ok_or("no such device")?.peer_named(&receiver.reference)?;
    let back = world.devices.get_mut(receiver.device).ok_or("no such device")?.peer_named(&sender.reference)?;
    let (Some(shown), Some(back)) = (shown, back) else { return Ok(None) };
    let is_free = !is_barred(&shown, &to) && !is_barred(&back, &from) && !back.suspended;
    Ok(is_free.then_some([shown.may_send_to, back.may_receive_from]))
}

/// Whether the sender has to reach the receiver in the sessions both are in: a permission lets it, as one of the
/// two shows at least, and nothing was lost that the other did not learn of it for, or that left one without keys.
fn has_to_reach(world: &mut World, sender: &Loaded, receiver: &Loaded) -> Result<bool, Failure> {
    let Some(permitted) = permitted_by(world, sender, receiver)? else { return Ok(false) };
    let missed = missed_of_each_other(world, sender, receiver)?;
    Ok(match permitted {
        [true, true] => !missed.keys,
        [false, false] => false,
        _ => !missed.line,
    })
}

/// The places for transfers that a device has left.
fn places_left(world: &World, device: usize) -> Result<usize, Failure> {
    let transfers = Transfers::of(world, device);
    let config = &world.devices.get(device).ok_or("no such device")?.config;
    if transfers.is_changed || config.default_receive_limit < LOAD_LENGTH {
        return Ok(0);
    }
    let places = usize::try_from(config.limits.max_open_transfers).unwrap_or(usize::MAX);
    Ok(places.saturating_sub(transfers.places_taken()).min(MOST_TRANSFERS))
}

/// What the receiver discarded since `mark`.
fn discards(world: &World, device: usize, mark: usize) -> String {
    let logs = world.logs_since(Participant::Device(device), mark);
    let lines: BTreeSet<String> =
        logs.iter().map(|record| format!("{:?} {:?} {}", record.status, record.check, record.section)).collect();
    if lines.is_empty() { "nothing".to_owned() } else { lines.into_iter().collect::<Vec<_>>().join(", ") }
}

fn count_of(world: &World, device: usize, mark: usize, wanted: cpb_event_kind, sender: &[u8]) -> usize {
    let events = world.events_since(Participant::Device(device), mark);
    let from_the_sender =
        |detail: &EventDetail| matches!(detail, EventDetail::Transfer { peer, .. } if peer.as_slice() == sender);
    events.iter().filter(|event| event.kind == wanted && from_the_sender(&event.detail)).count()
}

/// One transfer whose fate is not judged: the first packets between two group members may be lost, because the
/// receiver lacks the line of the sender (format 9.13).
fn open_the_pipe(world: &mut World, test: &str, sender: &Loaded, receiver: &Loaded) -> Result<(), Failure> {
    let (call, number) = world.open_transfer(sender.device, &receiver.reference, LOAD_LENGTH, LOAD_PROTOCOL)?;
    settle_network(world, test)?;
    if call.is_ok() {
        world.send_data(sender.device, &receiver.reference, number, LOAD_PACKET, true, LOAD_PAYLOAD)?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// What the two may lack of each other, since something of one for the other was lost.
fn missed_of_each_other(world: &mut World, one: &Loaded, other: &Loaded) -> Result<Missed, Failure> {
    let mut is_with_the_host = false;
    for loaded in [one, other] {
        let state = state_if_any(world, loaded.device)?;
        is_with_the_host |= state.is_some_and(|state| state.role == cpb_role::CPB_ROLE_HOST);
    }
    let [one, other] = [one, other].map(|loaded| (loaded.device, loaded.reference.as_slice()));
    Ok(may_lack(world, one, other, is_with_the_host))
}

/// The boot counts of the two: another one is that of a new session.
fn boot_counts(world: &mut World, devices: [&Loaded; 2]) -> Result<Vec<Option<u32>>, Failure> {
    let of = |loaded: &Loaded| Ok(state_if_any(world, loaded.device)?.map(|state| state.boot_count));
    devices.into_iter().map(of).collect()
}

/// Tells every device whose deadline has come so: a session that ends now would end in the middle of a check.
fn tell_the_due(world: &mut World, test: &str) -> Result<(), Failure> {
    for _ in 0..MOST_DUE_DEADLINES {
        if !world.has_a_due_deadline() {
            break;
        }
        world.advance_to_next_deadline()?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// Every two devices ready in one group state that permits it, each with the session of the other and none held
/// back, open the packets of each other without a new session, once whatever they announced since they are in that
/// group state has arrived. Gives how many ways between two devices were tried.
///
/// # Errors
///
/// Two devices did not, or a device broke a rule of the interface.
pub fn check_common_keys(world: &mut World, test: &str) -> Result<usize, Failure> {
    tell_the_due(world, test)?;
    let devices = sound_devices(world)?;
    check_common_keys_among(world, test, &devices)
}

/// As `check_common_keys`, for two devices alone.
///
/// # Errors
///
/// The two did not, or a device broke a rule of the interface.
pub fn check_common_keys_of(world: &mut World, test: &str, pair: [usize; 2]) -> Result<usize, Failure> {
    tell_the_due(world, test)?;
    let mut devices = sound_devices(world)?;
    devices.retain(|loaded| pair.contains(&loaded.device));
    check_common_keys_among(world, test, &devices)
}

fn check_common_keys_among(world: &mut World, test: &str, devices: &[Loaded]) -> Result<usize, Failure> {
    let mut found = Vec::new();
    let mut ways = 0usize;
    for sender in devices {
        for receiver in devices.iter().filter(|receiver| receiver.device != sender.device) {
            let places = places_left(world, sender.device)?.min(places_left(world, receiver.device)?);
            if places == 0 || !has_to_reach(world, sender, receiver)? {
                continue;
            }
            let before = boot_counts(world, [sender, receiver])?;
            open_the_pipe(world, test, sender, receiver)?;
            found.extend(fill_with_transfers(world, test, (sender, receiver), ONE_TRANSFER)?);
            let after = boot_counts(world, [sender, receiver])?;
            if after != before {
                found.push(format!(
                    "from device {} to device {}: their boot counts went from {before:?} to {after:?}",
                    sender.device, receiver.device
                ));
            }
            ways = ways.saturating_add(1);
        }
    }
    if ways == 0 {
        return Ok(ways);
    }
    let claim = Claim {
        test,
        requirements: &["R-105"],
        section: "format 7.1, 7.2, 7.5, 9.5",
        expected: "at rest two devices that are ready in one group state, that a permission links and that heard each \
                   other's announcements there have the keys of their pipe and take the transfers of each other, \
                   without a new session",
        strength: Strength::Required,
    };
    let is_right = found.is_empty();
    check(world, claim, &format!("{ways} ways between two devices: {}", said(&found)), is_right)?;
    Ok(ways)
}

/// Opens `places` transfers at once, ends them all and does it again; gives what did not go through.
fn fill_with_transfers(
    world: &mut World,
    test: &str,
    (sender, receiver): (&Loaded, &Loaded),
    places: usize,
) -> Result<Option<String>, Failure> {
    for round in 1..=ROUNDS {
        let mark = world.mark();
        let mut opened = Vec::new();
        for _ in 0..places {
            let (call, number) = world.open_transfer(sender.device, &receiver.reference, LOAD_LENGTH, LOAD_PROTOCOL)?;
            match call.status {
                cpb_status::CPB_STATUS_OK => opened.push(number),
                // A run near the largest transfer number says nothing about the places.
                cpb_status::CPB_STATUS_NUMBER_EXHAUSTED => return Ok(None),
                status => {
                    return Ok(Some(format!(
                        "from device {} to device {}, round {round}: transfer {} of {places} gave {status:?}",
                        sender.device,
                        receiver.device,
                        opened.len().saturating_add(1)
                    )));
                }
            }
        }
        settle_network(world, test)?;
        let taken =
            count_of(world, receiver.device, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, &sender.reference);
        for number in opened {
            world.send_data(sender.device, &receiver.reference, number, LOAD_PACKET, true, LOAD_PAYLOAD)?;
        }
        settle_network(world, test)?;
        let accepted =
            count_of(world, receiver.device, mark, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED, &sender.reference);
        if taken != places || accepted != places {
            return Ok(Some(format!(
                "from device {} to device {}, round {round}: of {places} transfers the receiver took {taken}, and \
                 {accepted} of their data packets; it discarded: {}",
                sender.device,
                receiver.device,
                discards(world, receiver.device, mark)
            )));
        }
    }
    Ok(None)
}

/// Every device takes as many transfers as it has places for, each from another sender where there is one.
/// Gives how many devices took them. In the sessions of a run two devices may have missed each other.
fn load_with_transfers(world: &mut World, test: &str, when: When) -> Result<usize, Failure> {
    let devices = sound_devices(world)?;
    let mut sent: BTreeMap<usize, usize> = BTreeMap::new();
    let mut found = Vec::new();
    let mut loads = 0usize;
    for receiver in &devices {
        let mut senders: Vec<&Loaded> = devices.iter().filter(|sender| sender.device != receiver.device).collect();
        senders.sort_by_key(|sender| sent.get(&sender.device).copied().unwrap_or(0));
        for sender in senders {
            let places = places_left(world, sender.device)?.min(places_left(world, receiver.device)?);
            if places == 0 || !may_send(world, sender, receiver)? {
                continue;
            }
            if when == When::InTheSessionsOfTheRun && missed_of_each_other(world, sender, receiver)?.keys {
                continue;
            }
            open_the_pipe(world, test, sender, receiver)?;
            found.extend(fill_with_transfers(world, test, (sender, receiver), places)?);
            loads = loads.saturating_add(1);
            *sent.entry(sender.device).or_default() += 1;
            break;
        }
    }
    if loads == 0 {
        return Ok(loads);
    }
    let claim = Claim {
        test,
        requirements: &[],
        section: "goals 3, 4; format 9.5; api.md 6.1, 10",
        expected: "at rest a device opens and another takes as many transfers at once as max_open_transfers has \
                   places for, and again once these have ended",
        strength: Strength::Required,
    };
    let is_right = found.is_empty();
    check(world, claim, &format!("{}, {loads} pairs of devices: {}", when.name(), said(&found)), is_right)?;
    Ok(loads)
}

/// The bootstrapping codes of a host that may be open.
fn codes_open(world: &World, host: usize) -> usize {
    let mut open = 0usize;
    for entry in world.history.iter().filter(|entry| entry.participant == Participant::Device(host)) {
        match &entry.happening {
            Happening::PowerLost => open = 0,
            Happening::Call(call) if call.is_ok() && OPENING_A_CODE.contains(&call.function) => {
                open = open.saturating_add(1);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED => {
                open = open.saturating_sub(1);
            }
            _ => {}
        }
    }
    open
}

/// The longest note an application keeps with a code.
const LONGEST_NOTE: [u8; CPB_MAX_CODE_NOTE_LENGTH as usize] = [0xFF; CPB_MAX_CODE_NOTE_LENGTH as usize];

/// The host opens as many codes as it has places for, with the longest note each, revokes them and does it again. Gives the places.
fn load_with_codes(world: &mut World, test: &str, host: usize) -> Result<usize, Failure> {
    let limits = world.devices.get(host).ok_or("no such device")?.config.limits;
    let limit = usize::try_from(limits.max_bootstrapping_codes).unwrap_or(usize::MAX);
    let places = limit.saturating_sub(codes_open(world, host)).min(MOST_CODES);
    // At the last time a clock can tell every code is open until then, and so closes at once.
    let has_time = world.now.checked_add(milliseconds(CODE_VALID_SECONDS)).is_some();
    if places == 0 || !has_time {
        return Ok(0);
    }
    let mut found = Vec::new();
    for round in 1..=ROUNDS {
        let mut issued = Vec::new();
        for place in 1..=places {
            let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            if call.is_ok() {
                issued.push(code.code_id);
                let noted = world.set_code_note(host, code.code_id, &LONGEST_NOTE)?;
                if !noted.is_ok() {
                    found.push(format!("round {round}: the note of code {place} gave {:?}", noted.status));
                }
            } else {
                found.push(format!("round {round}: code {place} of {places} gave {:?}", call.status));
            }
        }
        for code in issued {
            let call = world.revoke_bootstrapping_code(host, code)?;
            if !call.is_ok() {
                found.push(format!("round {round}: the revocation of code {code} gave {:?}", call.status));
            }
        }
        settle_network(world, test)?;
    }
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 8.1; api.md 7.2, 10",
        expected: "at rest a host opens as many bootstrapping codes as max_bootstrapping_codes has places for, with a note \
                   of CPB_MAX_CODE_NOTE_LENGTH bytes each, and again once these are revoked",
        strength: Strength::Required,
    };
    let is_right = found.is_empty();
    check(world, claim, &format!("host {host}, {places} places: {}", said(&found)), is_right)?;
    Ok(places)
}

/// The host, if one core of the world is the host and ready.
fn host_among(world: &mut World, devices: &[Loaded]) -> Result<Option<usize>, Failure> {
    let mut hosts = Vec::new();
    for loaded in devices {
        let state = state_if_any(world, loaded.device)?;
        if state.is_some_and(|state| state.role == cpb_role::CPB_ROLE_HOST && state.ready) {
            hosts.push(loaded.device);
        }
    }
    let [host] = hosts.as_slice() else { return Ok(None) };
    Ok(Some(*host))
}

/// Every device begins a session, the host first.
fn begin_sessions(world: &mut World, test: &str, host: usize, devices: &[Loaded]) -> Result<(), Failure> {
    let others = devices.iter().map(|loaded| loaded.device).filter(|device| *device != host);
    for device in std::iter::once(host).chain(others) {
        // The session of another device may have told this one that it is removed or copied, and at the
        // largest boot count it begins none.
        let state = state_if_any(world, device)?;
        if state.is_some_and(|state| state.role != cpb_role::CPB_ROLE_STOPPED) {
            world.start_session(device)?;
            settle_network(world, test)?;
        }
    }
    Ok(())
}

/// After new sessions of all, a device that is ready in the group state of the host holds the session of the
/// host, and the host that of the device, as long as the host has a place for each line and each admission
/// request (format 7.5; `cpb_core_limits.max_peers`). Gives the devices beside the host.
fn find_missing_sessions(world: &mut World, test: &str, host: usize, devices: &[Loaded]) -> Result<usize, Failure> {
    let (_, lines) = world.shown_lines(host, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_HOSTED)?;
    let (_, requests) = world.admission_requests(host)?;
    let named = lines.len().saturating_add(requests.len());
    let has_room = |world: &World, device: usize| {
        let peers = world.devices.get(device).map(|holder| holder.config.limits.max_peers);
        peers.is_some_and(|peers| usize::try_from(peers).is_ok_and(|peers| peers >= named))
    };
    let Some(of_the_host) = state_if_any(world, host)? else { return Ok(0) };
    let host_reference = devices.iter().find(|loaded| loaded.device == host).ok_or("no host")?.reference.clone();
    let mut found = Vec::new();
    let mut pairs = 0usize;
    for loaded in devices.iter().filter(|loaded| loaded.device != host) {
        let Some(state) = state_if_any(world, loaded.device)? else { continue };
        let is_named = lines.iter().any(|line| line.device == loaded.reference);
        if !is_named || !are_together(&state, &of_the_host) || !has_room(world, host) || !has_room(world, loaded.device)
        {
            continue;
        }
        pairs = pairs.saturating_add(1);
        let sides =
            [(host, &loaded.reference, state.boot_count), (loaded.device, &host_reference, of_the_host.boot_count)];
        for (device, other, boot_count) in sides {
            let peer = world.devices.get_mut(device).ok_or("no such device")?.peer_named(other)?;
            if !peer.is_some_and(|peer| peer.boot_count == boot_count || peer.key_copied || peer.key_revoked) {
                let shown = peer.map(|peer| peer.boot_count);
                found.push(format!(
                    "device {device} shows the boot count {shown:?} of the other of the pair {host} and {}, which is in \
                     session {boot_count}",
                    loaded.device
                ));
            }
        }
    }
    if pairs == 0 {
        return Ok(pairs);
    }
    let claim = Claim {
        test,
        requirements: &[],
        section: "format 7.1, 7.5; api.md 5.3, 10",
        expected: "once every device has begun a session at rest, the host and each ready group member hold the \
                   session of each other",
        strength: Strength::Required,
    };
    let is_right = found.is_empty();
    check(world, claim, &format!("{pairs} group members: {}", said(&found)), is_right)?;
    Ok(pairs)
}

/// What a full load filled: a run that filled nothing shows nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// The ways between two devices whose transfers went through in the sessions of the run.
    pub ways: usize,
    /// The devices that took as many transfers as they have places for in the sessions of the run.
    pub receivers: usize,
    /// The places for bootstrapping codes the host filled.
    pub codes: usize,
    /// The group members that hold the session of the host, and it theirs, after new sessions of all.
    pub sessions: usize,
    /// As `receivers`, in the new sessions.
    pub receivers_anew: usize,
}

/// Every device takes its full load, in the sessions the run left and in new ones.
///
/// # Errors
///
/// A device had no room for what its limits state.
pub fn check_full_load(world: &mut World, test: &str) -> Result<Load, Failure> {
    let ways = check_common_keys(world, test)?;
    let receivers = load_with_transfers(world, test, When::InTheSessionsOfTheRun)?;
    let mut load = Load { ways, receivers, ..Load::default() };
    let devices = sound_devices(world)?;
    let Some(host) = host_among(world, &devices)? else { return Ok(load) };
    load.codes = load_with_codes(world, test, host)?;
    begin_sessions(world, test, host, &devices)?;
    let devices = sound_devices(world)?;
    if host_among(world, &devices)? != Some(host) {
        return Ok(load);
    }
    load.sessions = find_missing_sessions(world, test, host, &devices)?;
    load.receivers_anew = load_with_transfers(world, test, When::InNewSessions)?;
    Ok(load)
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::world::{Entry, Happening, SETUP_PACKET_NUMBER, TransferPacket};
    use cpb_simulator::{Participant, World};
    use cpb_sys::{cpb_event_kind, cpb_status, cpb_transfer_direction};

    use super::{LOADED_RUNS, OPEN_TRANSFER, OPENING_A_CODE, Transfers, codes_open, is_due};

    const OTHER: &[u8] = b"other device";
    const FIRST: u32 = 1;
    const SECOND: u32 = 2;
    const LENGTH: u64 = 2;

    fn transfer(kind: cpb_event_kind, direction: cpb_transfer_direction, number: u32, numbers: &[u64]) -> Happening {
        let detail = EventDetail::Transfer {
            peer: OTHER.to_vec(),
            direction: direction.0,
            transfer_number: number,
            numbers: numbers.to_vec(),
            payload: Vec::new(),
        };
        Happening::Event(Event { kind, state_version: 0, detail })
    }

    fn call(function: &'static str) -> Happening {
        Happening::Call(Call { function, status: cpb_status::CPB_STATUS_OK })
    }

    fn event(kind: cpb_event_kind) -> Happening {
        Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None })
    }

    fn world_of(happenings: Vec<Happening>) -> World {
        let mut world = World::new(0);
        world.history.extend(happenings.into_iter().map(|happening| Entry {
            time: 0,
            participant: Participant::Device(0),
            happening,
        }));
        world
    }

    #[test]
    fn an_incoming_transfer_takes_a_place_until_it_is_whole_or_ended() {
        const OPENED: cpb_event_kind = cpb_event_kind::CPB_EVENT_TRANSFER_OPENED;
        const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED;
        const INCOMING: cpb_transfer_direction = cpb_transfer_direction::CPB_TRANSFER_INCOMING;
        let mut happenings =
            vec![transfer(OPENED, INCOMING, FIRST, &[LENGTH]), transfer(OPENED, INCOMING, SECOND, &[LENGTH])];
        let places = |happenings: &[Happening]| Transfers::of(&world_of(happenings.to_vec()), 0).places_taken();
        assert_eq!(places(&happenings), 2);
        happenings.push(transfer(ACCEPTED, INCOMING, FIRST, &[LENGTH, 1]));
        assert_eq!(places(&happenings), 2);
        happenings.push(transfer(ACCEPTED, INCOMING, FIRST, &[LENGTH.saturating_sub(1), 0]));
        assert_eq!(places(&happenings), 1);
        happenings.push(transfer(cpb_event_kind::CPB_EVENT_TRANSFER_ENDED, INCOMING, SECOND, &[0]));
        assert_eq!(places(&happenings), 0);
    }

    /// The setup packet of a transfer opened by the device; a call whose packet was not seen counts too, and a
    /// new session ends them all.
    #[test]
    fn an_outgoing_transfer_takes_a_place_until_its_last_packet() {
        let sent = |id| Happening::Sent { id, length: 0 };
        let packet = |packet_number, is_last| TransferPacket {
            sender: 0,
            receiver: OTHER.to_vec(),
            transfer_number: FIRST,
            packet_number,
            is_last,
        };
        let mut world = world_of(vec![call(OPEN_TRANSFER), sent(1), call(OPEN_TRANSFER)]);
        world.transfer_packets.insert(1, packet(SETUP_PACKET_NUMBER, false));
        world.transfer_packets.insert(2, packet(1, true));
        assert_eq!(Transfers::of(&world, 0).places_taken(), 2);
        let entry = |happening| Entry { time: 0, participant: Participant::Device(0), happening };
        world.history.push(entry(sent(2)));
        assert_eq!(Transfers::of(&world, 0).places_taken(), 1);
        world.history.push(entry(event(cpb_event_kind::CPB_EVENT_SESSION_STARTED)));
        assert_eq!(Transfers::of(&world, 0).places_taken(), 0);
    }

    #[test]
    fn a_code_is_open_until_the_host_reports_it_closed() {
        let [issue, accept, _] = OPENING_A_CODE;
        let closed = event(cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED);
        assert_eq!(codes_open(&world_of(vec![call(issue), call(accept), closed]), 0), 1);
        assert_eq!(codes_open(&world_of(vec![call(issue), Happening::PowerLost]), 0), 0);
    }

    #[test]
    fn a_test_of_many_runs_loads_the_first_ones_and_a_fuzzer_all() {
        let count = |test: &str| (0..=LOADED_RUNS).filter(|_| is_due(test)).count();
        assert_eq!(count("file.rs::a_test"), LOADED_RUNS);
        assert_eq!(count("file.rs::fuzz_lives"), LOADED_RUNS + 1);
    }
}
