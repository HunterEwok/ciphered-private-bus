// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The flows of a group that the tests drive besides the life cycle of `group` (bootstrapping
//! with a short code, removal, a copied key, an owner key update, the group closure), and a
//! catalog: one run of a group through all of them, whose messages the attacker who owns the
//! network keeps (format 12), so that a test can give a message of any kind to a device in any
//! state of format Appendix C.1.

use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{CPB_MIN_PBKDF_ITERATIONS, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status, cpb_suite_lengths};

use crate::group::{
    CODE_VALID_SECONDS, Group, Member, approve_held_devices, bootstrap_with_host_code, event_kinds, new_device,
    reported, settle_network, state_of, step, step_ok,
};
use crate::manage::{self, Change};
use crate::states::message_kind;
use crate::{Failure, supports};

/// How long a window for a short bootstrapping code stays open in these tests, in seconds.
pub const SHORT_CODE_WINDOW_SECONDS: u32 = 300;
/// The application protocol of the transfers of the catalog.
pub const CATALOG_PROTOCOL: u16 = 9;
/// The payload of the one data packet of a catalog transfer.
pub const CATALOG_PAYLOAD: &[u8] = b"catalog";

/// The digits of a short bootstrapping code in a cipher suite, or 0 if it has none.
#[must_use]
pub fn short_code_digits(suite: cpb_sys::cpb_cipher_suite) -> u32 {
    let mut lengths = cpb_suite_lengths { struct_size: 0, ..Default::default() };
    lengths.struct_size = u32::try_from(size_of::<cpb_suite_lengths>()).unwrap_or(u32::MAX);
    // SAFETY: the structure is valid for writing during the call; the function keeps nothing.
    let status = unsafe { cpb_sys::cpb_get_suite_lengths(suite, &raw mut lengths) };
    if status == cpb_status::CPB_STATUS_OK { lengths.short_code_digits } else { 0 }
}

/// The cipher suites the library supports that have a short bootstrapping code.
#[must_use]
pub fn short_code_suites() -> Vec<cpb_sys::cpb_cipher_suite> {
    crate::observe::supported_suites().into_iter().filter(|suite| short_code_digits(*suite) > 0).collect()
}

/// Records a test of short bootstrapping codes as skipped, for a build of the library with no
/// cipher suite that has one (format 4.11 allows a build of suite 0x0006 alone, which has none, 4.2).
///
/// # Errors
///
/// The result line cannot be written.
pub fn skip_without_short_code(seed: u64, test: &str) -> Result<(), Failure> {
    crate::skip(
        seed,
        test,
        "format 4.2, 4.11, 8.6",
        "a cipher suite with a short bootstrapping code",
        "the build of the library supports no cipher suite whose short code has digits",
    )
}

/// Bootstraps a new device with a short bootstrapping code (format 8.6, api.md 7.3): the device
/// makes the code, a person types it on the host, then opens the window on the device.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn bootstrap_with_short_code(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
    proposed_name: &[u8],
) -> Result<(), Failure> {
    let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3, format 8.6", issued)?;
    bootstrap_with_registered_code(world, test, group, (device, &digits), proposed_name)
}

/// Bootstraps a new device that holds the registration of the short code `digits`, made on it or by its maker
/// (format 8.6, api.md 7.3): a person types the code on the host, then opens the window on the device.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn bootstrap_with_registered_code(
    world: &mut World,
    test: &str,
    group: &Group,
    (device, digits): (usize, &str),
    proposed_name: &[u8],
) -> Result<(), Failure> {
    let (entered, _) = world.enter_short_code(group.host.device, CODE_VALID_SECONDS, digits)?;
    step_ok(world, test, "api.md 7.3, format 8.6", entered)?;
    let mark = world.mark();
    let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, proposed_name)?;
    step_ok(world, test, "api.md 7.3, format 8.6", opened)?;
    settle_network(world, test)?;
    let participant = Participant::Device(device);
    step(
        world,
        test,
        "api.md 7.3, format 8.6, 9.9",
        "the new device reports CPB_EVENT_BOOTSTRAPPED once the exchange with the host ends",
        &event_kinds(world, participant, mark),
        reported(world, participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
    )
}

/// The group owner approves a group state without `member` (api.md 8.3, format 11.3); the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn remove_member(world: &mut World, test: &str, group: &mut Group, member: &Member) -> Result<(), Failure> {
    manage::approve(world, test, group, &[Change::Remove(&member.reference)])?;
    group.members.retain(|kept| kept.reference != member.reference);
    group.captured.retain(|kept| kept.reference != member.reference);
    for kept in group.members.iter_mut().chain(&mut group.captured).chain([&mut group.host]) {
        if kept.line > member.line {
            kept.line = kept.line.saturating_sub(1);
        }
    }
    Ok(())
}

/// [`remove_member`], then the next session of `member`, in which the host shows it the group state
/// without it (format 7.6): the host ends its pipe with a device as soon as it takes the group state
/// that leaves the device out (format 7.2), so the device learns of it no earlier.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn remove_member_and_tell_it(
    world: &mut World,
    test: &str,
    group: &mut Group,
    member: &Member,
) -> Result<(), Failure> {
    remove_member(world, test, group, member)?;
    let call = world.start_session(member.device)?;
    step_ok(world, test, "api.md 3.1, format 7.6", call)?;
    settle_network(world, test)
}

/// The group owner approves a next group state that only gives the group the display name `name`
/// (api.md 8.3, format 11.3); the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn rename_group(world: &mut World, test: &str, group: &Group, name: &[u8]) -> Result<(), Failure> {
    manage::approve(world, test, group, &[Change::GroupName(name)])
}

/// The group owner moves the group to the recovery key (api.md 8.4, format 6.5, 11.4); the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn update_owner_key(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    manage::update_owner_key_in_flight(world, test, group)?;
    settle_network(world, test)
}

/// The power of `device` fails and it starts again from its records, with a new session; a host without a
/// group state begins none and is told the time (api.md 3.1, 8.3). The network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn restart(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let role = state_of(world, device)?.role;
    world.lose_power(device)?;
    if role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
        let call = world.prepare_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1, 8.3", call)?;
        let call = world.tell_time(device, world.now)?;
        step_ok(world, test, "api.md 4.2, 8.3", call)?;
    } else {
        let call = world.start_device(device, Start::default())?;
        step_ok(world, test, "api.md 3.1", call)?;
    }
    settle_network(world, test)
}

/// A device starts again from an older copy of its records, as api.md 5.2 says it must not: it
/// announces a boot count it has used before, with another session key pair, and the devices that
/// hold its session then hold evidence that its key is copied (format 7.3).
///
/// # Errors
///
/// A step did not give what the text says.
pub fn start_from_older_records(world: &mut World, test: &str, device: usize) -> Result<(), Failure> {
    let older = world.devices.get(device).ok_or("no such device")?.store.clone();
    let call = world.start_session(device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    settle_network(world, test)?;
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    holder.power_off();
    world.restore_records(device, &older)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1, 5.2", call)?;
    settle_network(world, test)
}

/// What a catalog run made: every message the attacker saw during it.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    /// The messages, oldest first.
    pub messages: Vec<Envelope>,
}

impl Catalog {
    /// The messages of one kind, oldest first.
    #[must_use]
    pub fn of_kind(&self, kind: cpb_message_kind) -> Vec<&Envelope> {
        self.messages.iter().filter(|envelope| message_kind(&envelope.bytes) == Some(kind)).collect()
    }

    /// The kinds of the messages it holds, each once, in the order of their values.
    #[must_use]
    pub fn kinds(&self) -> Vec<cpb_message_kind> {
        let mut kinds: Vec<cpb_message_kind> =
            self.messages.iter().filter_map(|envelope| message_kind(&envelope.bytes)).collect();
        kinds.sort_by_key(|kind| kind.0);
        kinds.dedup();
        kinds
    }
}

/// Runs a group through every flow of the bus while `isolated` gets none of its messages: two
/// devices are bootstrapped, one with a code of the host and one with a short code where the suite
/// has short codes, and admitted; the group members begin sessions and one sends another a
/// transfer; a group member starts from an older copy of its records, so that its key shows as
/// copied; a group member that never got the group state that removes it begins a session, and
/// learns its removal from the host; the group owner updates the owner key and closes the group. The
/// group needs no member before the run. Gives every message of the run.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn run_catalog(world: &mut World, test: &str, group: &mut Group, isolated: &[usize]) -> Result<Catalog, Failure> {
    let start = world.seen.len();
    world.isolated.extend(isolated.iter().map(|device| Participant::Device(*device)));
    let suite = group.suite;
    let with_host_code = new_device(world, test, "catalog: host code", suite)?;
    bootstrap_with_host_code(world, test, group, with_host_code, b"catalog: host code")?;
    let copied = new_device(world, test, "catalog: copied key", suite)?;
    bootstrap_with_host_code(world, test, group, copied, b"catalog: copied key")?;
    let removed = new_device(world, test, "catalog: removed", suite)?;
    bootstrap_with_host_code(world, test, group, removed, b"catalog: removed")?;
    if short_code_digits(suite) > 0 {
        let with_short_code = new_device(world, test, "catalog: short code", suite)?;
        bootstrap_with_short_code(world, test, group, with_short_code, b"catalog: short code")?;
    }
    let mark = world.mark();
    let added: Vec<Member> = approve_held_devices(world, test, group)?
        .into_iter()
        .filter(|member| !isolated.contains(&member.device))
        .collect();
    for member in &added {
        let participant = Participant::Device(member.device);
        step(
            world,
            test,
            "format 9.7, 6.7; api.md A.2",
            "the bootstrapped device takes the group state update packet that names it and reports CPB_EVENT_READY",
            &event_kinds(world, participant, mark),
            reported(world, participant, mark, cpb_event_kind::CPB_EVENT_READY),
        )?;
    }
    for member in &added {
        let call = world.start_session(member.device)?;
        step_ok(world, test, "api.md 3.1", call)?;
        settle_network(world, test)?;
    }
    if let [sender, receiver, ..] = added.as_slice() {
        let (opened, transfer) = world.open_transfer(sender.device, &receiver.reference, 1, CATALOG_PROTOCOL)?;
        step_ok(world, test, "api.md 6.1", opened)?;
        let sent = world.send_data(sender.device, &receiver.reference, transfer, 1, true, CATALOG_PAYLOAD)?;
        step_ok(world, test, "api.md 6.1", sent)?;
        settle_network(world, test)?;
    }
    start_from_older_records(world, test, copied)?;
    let removed_member = added.iter().find(|member| member.device == removed).cloned();
    if let Some(member) = removed_member {
        world.isolated.push(Participant::Device(removed));
        remove_member(world, test, group, &member)?;
        world.isolated.retain(|participant| *participant != Participant::Device(removed));
        let call = world.start_session(removed)?;
        step_ok(world, test, "api.md 3.1, 7.4", call)?;
        settle_network(world, test)?;
    }
    update_owner_key(world, test, group)?;
    manage::close_group(world, test, group)?;
    world.isolated.retain(|participant| !isolated.iter().any(|device| *participant == Participant::Device(*device)));
    let messages = world.seen.get(start..).unwrap_or_default().to_vec();
    Ok(Catalog { messages })
}

/// Whether the library supports a suite; a test of a suite it does not support has nothing to run.
#[must_use]
pub fn suite_supported(suite: cpb_sys::cpb_cipher_suite) -> bool {
    supports(suite).0
}
