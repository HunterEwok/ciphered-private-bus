// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `init-host`: makes a group on this device, which becomes its host.

use cpb::device::names::Role;

use crate::device::{Device, SUITE};
use crate::failure::Failure;
use crate::screen::{quoted, say};

/// How long a session of a device of the group lasts, in seconds: a day. The keys of the packets
/// are new after it.
const SESSION_LIFETIME: u32 = 24 * 60 * 60;

/// Makes the owner keys, the device key and the first group state.
pub(super) fn init_host(device: &mut Device, name: &str, group: &str) -> Result<(), Failure> {
    const PHRASE: &str = "The group could not be made.";
    if device.core.device_public_key().is_some() {
        let phrase = "This directory holds a device already. Please choose an empty one.";
        return Err(Failure::program(phrase, "the directory holds the record of a device key"));
    }
    let suite = u32::from(SUITE.value());
    let keys = device.make_owner_keys(suite)?;
    device.make_device_key(suite)?;
    device.call(PHRASE, |core, _| core.create_group(suite, &keys.owner, &keys.next_owner))?;
    device.work()?;
    device.call(PHRASE, |core, _| core.draft_begin())?;
    device.call("This name cannot be used.", |core, _| core.draft_add_member(None, name.as_bytes()))?;
    device.call("This name of the group cannot be used.", |core, _| core.draft_set_group_name(group.as_bytes()))?;
    device.call(PHRASE, |core, _| core.draft_set_session_lifetime(SESSION_LIFETIME))?;
    device.call(PHRASE, cpb::device::Core::approve_draft)?;
    device.work()?;
    let role = device.core.state().role;
    if role != Role::Host {
        return Err(Failure::program(PHRASE, format!("the role of the device is {role:?} after the approval")));
    }
    say(format!(
        "The group {} is made. Its host is this device, {}.",
        quoted(group.as_bytes()),
        quoted(name.as_bytes())
    ))?;
    say("Keep the directory of the owner apart from the devices: whoever has it decides who is in the group.")
}
