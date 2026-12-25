// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `issue-code`: lets one new device in, after the person has looked at it. The code is open only
//! in the memory of this process, so the same process waits for the device (`api.md` 7.1).

use std::time::Instant;

use core::time::Duration;

use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::log::KeyReference;
use cpb::device::names::Role;
use cpb::status::Status;

use crate::device::{Device, MOST_DEVICES, News};
use crate::failure::{Cause, Failure};
use crate::files::SecretBytes;
use crate::screen::{hexadecimal, quoted, say};
use crate::session::{Addresses, CLOSED_ON_HOST, Heard};

/// How long a code can be used, in seconds.
const CODE_LIFETIME: u32 = 10 * 60;
/// How long the program waits for the session with a device that is added: a little longer than a
/// device waits before it dials again.
const LONGEST_SESSION_WAIT: Duration = Duration::from_secs(10);
/// Seconds of a minute.
const MINUTE: u32 = 60;

/// Where the bootstrapping stands.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    /// The code is open.
    CodeOpen,
    /// The person was asked about the device of the admission request with this code number, at the
    /// time `at`.
    Asked { code_number: Vec<u8>, at: Instant },
}

/// Lets one new device in.
pub(super) fn issue_code(device: &mut Device, addresses: Addresses) -> Result<(), Failure> {
    match device.begin_session()? {
        Role::Host => {}
        Role::HostAfterClosure => {
            return Err(Failure::program(CLOSED_ON_HOST, "the host holds the group closure"));
        }
        role => {
            let cause = format!("the role of the device is {role:?}");
            return Err(Failure::program("Only the host of the group can let a device in.", cause));
        }
    }
    check_room(device)?;
    device.read_lines()?;
    device.connect(addresses)?;
    let stage = begin(device, CODE_LIFETIME)?;
    decide(device, stage)
}

/// Refuses to begin if the group takes no more devices: the group owner is not to look at a device that
/// cannot be added.
fn check_room(device: &mut Device) -> Result<(), Failure> {
    /// The line of the group owner's first device, which every group state has.
    const FIRST_LINE: u16 = 0;
    const ONE_LINE: u16 = 1;
    let phrase = format!("The group has {MOST_DEVICES} devices already, which is the most this program takes.");
    // A draft takes a permission only for a line that it has. Nobody approves this draft, and the next
    // one takes its place.
    let last_line = u16::try_from(MOST_DEVICES).ok().and_then(|most| most.checked_sub(ONE_LINE)).unwrap_or(FIRST_LINE);
    device.call("The state of the group could not be read.", |core, _| core.draft_begin())?;
    let last = device.call(&phrase, |core, _| core.draft_set_permissions(FIRST_LINE, last_line, ONE_LINE, false));
    match last {
        Err(Failure { cause: Cause::LogicalDevice { status: Status::InvalidArgument, .. }, .. }) => Ok(()),
        Err(failure) => Err(failure),
        Ok(()) => Err(Failure::program(phrase, format!("the group state has the line {last_line}"))),
    }
}

/// Asks about a device that came before this program was stopped and still waits for the decision, or
/// opens a code for a new one.
fn begin(device: &mut Device, code_lifetime: u32) -> Result<Stage, Failure> {
    if let Some(asked) = ask(device)? {
        return Ok(asked);
    }
    open_code(device, code_lifetime)?;
    Ok(Stage::CodeOpen)
}

/// Waits for the new device and for the answer of the person.
fn decide(device: &mut Device, mut stage: Stage) -> Result<(), Failure> {
    loop {
        for heard in device.hear(None)? {
            match (&stage, heard) {
                (Stage::CodeOpen, Heard::News(News::AdmissionRequest)) => {
                    stage = ask(device)?.unwrap_or(stage);
                }
                (Stage::CodeOpen, Heard::News(News::CodeClosed(reason))) if reason != CodeCloseReason::Used => {
                    let cause = format!("the bootstrapping code closed: {reason:?}");
                    return Err(Failure::program("No device came while the code could be used.", cause));
                }
                // What was typed before the question does not answer it.
                (Stage::Asked { code_number, at }, Heard::Line { at: typed, text }) if typed > *at => {
                    match text.trim() {
                        "yes" => return let_in(device, code_number),
                        "no" => {
                            refuse(device, code_number)?;
                            return say("The device is not added.");
                        }
                        _ => say("Please type yes or no.")?,
                    }
                }
                (_, Heard::InputEnded) => {
                    let cause = "the standard input ended before an answer";
                    return Err(Failure::program("The device is not added, because nobody answered.", cause));
                }
                _ => {}
            }
        }
    }
}

fn open_code(device: &mut Device, lifetime: u32) -> Result<(), Failure> {
    const PHRASE: &str = "The code could not be made.";
    let length = device.core.issued_code_length(false).unwrap_or_default();
    let mut code = SecretBytes::zeroed(length);
    device.call(PHRASE, |core, now| core.issue_bootstrapping_code(now, lifetime, None, code.as_mut_slice()))?;
    let minutes = lifetime.div_euclid(MINUTE);
    say(format!("The code for one new device, to be used within {minutes} minutes. Whoever has it can ask to join:"))?;
    say(hexadecimal(code.as_slice()))
}

/// Shows the device that waits, if one does, and asks about it.
fn ask(device: &Device) -> Result<Option<Stage>, Failure> {
    let Ok(request) = device.core.admission_request(0) else { return Ok(None) };
    // Whoever answers has seen what is printed from here on.
    let at = Instant::now();
    say(format!("A new device asks to join. It calls itself {}.", quoted(request.proposed_display_name)))?;
    say(format!("Its key is {}.", hexadecimal(request.device.as_bytes())))?;
    say("Add it to the group? Type yes or no.")?;
    Ok(Some(Stage::Asked { code_number: request.code_number.to_vec(), at }))
}

fn refuse(device: &mut Device, code_number: &[u8]) -> Result<(), Failure> {
    device.call("The new device could not be refused.", |core, _| core.drop_admission_request(code_number))?;
    // The program ends next.
    device.work_and_hear().map(|_| ())
}

/// Adds the device that the person said yes to, and gives it the new state of the group.
fn let_in(device: &mut Device, code_number: &[u8]) -> Result<(), Failure> {
    let added = add(device, code_number)?;
    say("The device is added. Every other device learns it when this host runs.")?;
    if device.is_connected(&added) { Ok(()) } else { wait_for_session(device, &added) }
}

/// Puts the new device into the next group state, which the group owner approves with the answer of
/// the person. Every device may send to every other. Gives the key of the new device.
fn add(device: &mut Device, code_number: &[u8]) -> Result<KeyReference, Failure> {
    let added = device.call("The new device could not be added.", |core, now| {
        let request = core.admission_request(0)?;
        // The device that the person looked at, and no other.
        if request.code_number != code_number {
            return Err(Status::InvalidArgument);
        }
        let (added, name) = (request.device, request.proposed_display_name.to_vec());
        core.draft_begin()?;
        let line = core.draft_add_member(Some(code_number), &name)?;
        // This program removes no device, so the lines before the new one are those of the others.
        for other in 0..line {
            core.draft_set_permissions(other, line, 1, true)?;
        }
        let lines = line.checked_add(1).ok_or(Status::Capacity)?;
        core.draft_set_permissions(line, 0, lines, true)?;
        core.approve_draft(now)?;
        Ok(added)
    })?;
    // The approval is stored, and the group state goes to every device that is in a session.
    device.work_and_hear()?;
    Ok(added)
}

/// Waits for the session with the device that is added: the answer of the person can come before it,
/// and the logical device sends the group state only in a session.
fn wait_for_session(device: &mut Device, added: &KeyReference) -> Result<(), Failure> {
    say("Waiting for the new device, to give it the new state of the group.")?;
    let wait = u64::try_from(LONGEST_SESSION_WAIT.as_millis()).unwrap_or(u64::MAX);
    let deadline = device.now().saturating_add(wait);
    while device.now() < deadline {
        device.hear(Some(deadline))?;
        if device.is_connected(added) {
            return Ok(());
        }
    }
    say("The new device is not connected now. It learns that it is added when this host runs.")
}

#[cfg(test)]
#[path = "unit_issue_code.rs"]
mod unit_issue_code;
