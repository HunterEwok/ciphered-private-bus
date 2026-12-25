// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;
use crate::commands::init_host::init_host;
use crate::unit_support::HostPlace;

#[test]
fn a_code_that_nobody_used_in_its_time_ends_the_command() {
    /// Seconds; the shortest time a code can have.
    const SHORTEST_LIFETIME: u32 = 1;
    let place = HostPlace::new("code-time");
    let mut device = place.open();
    init_host(&mut device, "Server", "Home").unwrap();
    let stage = begin(&mut device, SHORTEST_LIFETIME).unwrap();
    assert_eq!(stage, Stage::CodeOpen);
    let failure = decide(&mut device, stage).unwrap_err();
    assert_eq!(failure.phrase, "No device came while the code could be used.");
}

#[test]
fn a_group_with_room_takes_one_more_device() {
    let place = HostPlace::new("code-room");
    let mut device = place.open();
    init_host(&mut device, "Server", "Home").unwrap();
    check_room(&mut device).unwrap();
}

#[test]
fn what_was_typed_before_the_question_does_not_answer_it() {
    let place = HostPlace::new("typed-ahead");
    let mut device = place.open();
    init_host(&mut device, "Server", "Home").unwrap();
    let before = Instant::now();
    let asked = before + Duration::from_millis(1);
    let stage = Stage::Asked { code_number: Vec::new(), at: asked };
    device.links.type_line(before, "yes");
    device.links.type_line(asked + Duration::from_millis(1), "no");
    // No device waits here, so the answer that counts fails: it is the refusal.
    let failure = decide(&mut device, stage).unwrap_err();
    assert_eq!(failure.phrase, "The new device could not be refused.");
}

#[test]
fn an_answer_is_for_the_device_that_was_shown_and_for_no_other() {
    let place = HostPlace::new("other-device");
    let mut device = place.open();
    init_host(&mut device, "Server", "Home").unwrap();
    let failure = let_in(&mut device, b"of a device that is gone").unwrap_err();
    assert_eq!(failure.phrase, "The new device could not be added.");
}
