// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `issue-code`: lets one new device in, after the person has looked at it. The code is open only
//! in the memory of this process, so the same process waits for the device (`api.md` 7.1).

use core::time::Duration;

use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::log::KeyReference;
use cpb::device::names::Role;
use cpb::status::Status;

use crate::device::{Device, News};
use crate::failure::Failure;
use crate::files::SecretBytes;
use crate::screen::{hexadecimal, quoted, say};
use crate::session::{Addresses, Heard};

/// How long a code can be used, in seconds.
const CODE_LIFETIME: u32 = 10 * 60;
/// How long the program waits for the session with a device that is added: a little longer than a
/// device waits before it dials again.
const LONGEST_SESSION_WAIT: Duration = Duration::from_secs(10);
/// Seconds of a minute.
const MINUTE: u32 = 60;

/// Where the bootstrapping stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The code is open.
    CodeOpen,
    /// The person is asked about the device.
    Asked,
}

/// Lets one new device in.
pub(super) fn issue_code(device: &mut Device, addresses: Addresses) -> Result<(), Failure> {
    if device.begin_session()? != Role::Host {
        let cause = "the device is a member of its group and not its host";
        return Err(Failure::program("Only the host of the group can let a device in.", cause));
    }
    device.read_lines()?;
    device.connect(addresses)?;
    // A device that came before this program was stopped still waits for the decision.
    let mut stage = if let Some(asked) = ask(device)? {
        asked
    } else {
        open_code(device)?;
        Stage::CodeOpen
    };
    let mut connected = Vec::new();
    loop {
        for heard in device.hear(None)? {
            stage = match (stage, heard) {
                (stage, Heard::News(News::PeerConnected(peer))) => {
                    connected.push(peer);
                    stage
                }
                (Stage::CodeOpen, Heard::News(News::AdmissionRequest)) => ask(device)?.unwrap_or(stage),
                (Stage::CodeOpen, Heard::News(News::CodeClosed(reason))) if reason != CodeCloseReason::Used => {
                    let cause = format!("the bootstrapping code closed: {reason:?}");
                    return Err(Failure::program("No device came while the code could be used.", cause));
                }
                (Stage::Asked, Heard::Line(line)) => match line.trim() {
                    "yes" => {
                        let added = add(device)?;
                        say("The device is added. Every other device learns it when this host runs.")?;
                        return if connected.contains(&added) { Ok(()) } else { wait_for_session(device, &added) };
                    }
                    "no" => {
                        refuse(device)?;
                        return say("The device is not added.");
                    }
                    _ => {
                        say("Please type yes or no.")?;
                        stage
                    }
                },
                (_, Heard::InputEnded) => {
                    let cause = "the standard input ended before an answer";
                    return Err(Failure::program("The device is not added, because nobody answered.", cause));
                }
                (stage, _) => stage,
            };
        }
    }
}

fn open_code(device: &mut Device) -> Result<(), Failure> {
    const PHRASE: &str = "The code could not be made.";
    let length = device.core.issued_code_length(false).unwrap_or_default();
    let mut code = SecretBytes::zeroed(length);
    device.call(PHRASE, |core, now| core.issue_bootstrapping_code(now, CODE_LIFETIME, None, code.as_mut_slice()))?;
    let minutes = CODE_LIFETIME.div_euclid(MINUTE);
    say(format!("The code for one new device, to be used within {minutes} minutes. Whoever has it can ask to join:"))?;
    say(hexadecimal(code.as_slice()))
}

/// Shows the device that waits, if one does, and asks about it.
fn ask(device: &Device) -> Result<Option<Stage>, Failure> {
    let Ok(request) = device.core.admission_request(0) else { return Ok(None) };
    say(format!("A new device asks to join. It calls itself {}.", quoted(request.proposed_display_name)))?;
    say(format!("Its key is {}.", hexadecimal(request.device.as_bytes())))?;
    say("Add it to the group? Type yes or no.")?;
    Ok(Some(Stage::Asked))
}

fn code_number(device: &mut Device) -> Result<Vec<u8>, Failure> {
    device.call("The new device waits no longer.", |core, _| {
        core.admission_request(0).map(|request| request.code_number.to_vec())
    })
}

fn refuse(device: &mut Device) -> Result<(), Failure> {
    let code_number = code_number(device)?;
    device.call("The new device could not be refused.", |core, _| core.drop_admission_request(&code_number))?;
    // The program ends next.
    device.work().map(|_| ())
}

/// Puts the new device into the next group state, which the group owner approves with the answer of
/// the person. Every device may send to every other. Gives the key of the new device.
fn add(device: &mut Device) -> Result<KeyReference, Failure> {
    let code_number = code_number(device)?;
    let added = device.call("The new device could not be added.", |core, now| {
        let request = core.admission_request(0)?;
        let (added, name) = (request.device, request.proposed_display_name.to_vec());
        core.draft_begin()?;
        let line = core.draft_add_member(Some(&code_number), &name)?;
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
    device.work()?;
    Ok(added)
}

/// Waits for the session with the device that is added: the answer of the person can come before it,
/// and the logical device sends the group state only in a session.
fn wait_for_session(device: &mut Device, added: &KeyReference) -> Result<(), Failure> {
    say("Waiting for the new device, to give it the new state of the group.")?;
    let wait = u64::try_from(LONGEST_SESSION_WAIT.as_millis()).unwrap_or(u64::MAX);
    let deadline = device.now().saturating_add(wait);
    while device.now() < deadline {
        let heard = device.hear(Some(deadline))?;
        if heard.iter().any(|heard| matches!(heard, Heard::News(News::PeerConnected(peer)) if peer == added)) {
            return Ok(());
        }
    }
    say("The new device is not connected now. It learns that it is added when this host runs.")
}
