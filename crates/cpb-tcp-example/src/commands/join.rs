// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `join`: makes this device a member of a group with the code of its host.

use cpb::device::names::Role;

use crate::device::{Device, News, SUITE};
use crate::failure::Failure;
use crate::files::SecretBytes;
use crate::screen::{from_hexadecimal, say};
use crate::session::{Addresses, Heard};

/// Joins the group of the host at `addresses`.
pub(super) fn join(device: &mut Device, name: &str, addresses: Addresses) -> Result<(), Failure> {
    if device.holds_group {
        let role = device.begin_session()?;
        if role != Role::NewDevice {
            let phrase = "This device is in a group already. Please go on with run.";
            return Err(Failure::program(phrase, format!("the role of the device is {role:?}")));
        }
        device.connect(addresses)?;
        say("This device asked to join before and waits for the decision of the group owner.")?;
    } else {
        if device.core.device_public_key().is_none() {
            device.make_device_key(u32::from(SUITE.value()))?;
        }
        device.read_lines()?;
        // The code does not stand on the command line, which other users of the computer can see.
        say("Please paste the code that the host shows, and press Enter.")?;
        let code = read_code(device)?;
        device.call("This code cannot be used. Please copy the whole code of the host.", |core, now| {
            core.start_bootstrapping(now, code.as_slice(), name.as_bytes())
        })?;
        // Only a device in a session takes messages.
        device.connect(addresses)?;
        say("Asking the host. If nothing comes, the code may be used up: stop with Ctrl-C and ask for a new one.")?;
    }
    loop {
        for heard in device.hear(None)? {
            match heard {
                Heard::News(News::Bootstrapped) => {
                    say("The host knows this device. The group owner decides now whether to add it.")?;
                }
                Heard::News(News::GroupStateAccepted) if device.core.state().role == Role::Member => {
                    return say("This device is in the group. Go on with run.");
                }
                _ => {}
            }
        }
    }
}

fn read_code(device: &mut Device) -> Result<SecretBytes, Failure> {
    loop {
        for heard in device.hear(None)? {
            match heard {
                Heard::Line(line) => {
                    let line = SecretBytes::from(line.into_bytes());
                    let text = core::str::from_utf8(line.as_slice()).unwrap_or_default();
                    if text.trim().is_empty() {
                        continue;
                    }
                    let phrase = "This is not a code of the host. Please copy the whole code.";
                    return from_hexadecimal(text)
                        .map(SecretBytes::from)
                        .ok_or_else(|| Failure::program(phrase, "the text is not whole bytes in hexadecimal digits"));
                }
                Heard::InputEnded => {
                    return Err(Failure::program("There is no code to join with.", "the standard input ended"));
                }
                Heard::News(_) => {}
            }
        }
    }
}
