// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;
use crate::unit_support::HostPlace;

const NAME: &str = "Server";
const GROUP: &str = "Home";

/// Stops a host in the middle of its first approval: the approved change is stored, the group copy is
/// not. Gives the obstacle that kept the copy away.
fn stopped_after_the_approval(place: &HostPlace) -> std::path::PathBuf {
    let mut device = place.open();
    create(&mut device).unwrap();
    let obstacle = place.owner().join("group.copy");
    std::fs::create_dir(&obstacle).unwrap();
    approve(&mut device, NAME, GROUP).unwrap_err();
    device.finish();
    obstacle
}

fn names(device: &Device) -> (&[u8], &[u8]) {
    device.core.held_names()
}

#[test]
fn what_was_approved_before_the_stop_is_finished_by_the_same_command() {
    let place = HostPlace::new("init-approved");
    let obstacle = stopped_after_the_approval(&place);
    std::fs::remove_dir(obstacle).unwrap();
    let mut device = place.open();
    init_host(&mut device, "Another name", "Another group").unwrap();
    // What the group owner approved stands.
    assert_eq!(names(&device), (NAME.as_bytes(), GROUP.as_bytes()));
    assert_eq!(device.core.state().role, Role::Host);
}

#[test]
fn what_was_approved_before_the_stop_is_finished_by_any_command() {
    let place = HostPlace::new("run-approved");
    let obstacle = stopped_after_the_approval(&place);
    std::fs::remove_dir(obstacle).unwrap();
    let mut device = place.open();
    assert_eq!(device.begin_session().unwrap(), Role::Host);
    assert_eq!(names(&device), (NAME.as_bytes(), GROUP.as_bytes()));
}

#[test]
fn a_group_without_an_approved_state_is_finished_by_init_host_only() {
    let place = HostPlace::new("init-not-approved");
    let mut device = place.open();
    create(&mut device).unwrap();
    device.finish();
    let mut device = place.open();
    let failure = device.begin_session().unwrap_err();
    assert!(failure.phrase.contains("start init-host again"), "{}", failure.phrase);
    device.finish();
    let mut device = place.open();
    init_host(&mut device, NAME, GROUP).unwrap();
    assert_eq!(names(&device), (NAME.as_bytes(), GROUP.as_bytes()));
}

#[test]
fn a_write_that_failed_is_told_to_the_logical_device() {
    let place = HostPlace::new("init-failed-write");
    stopped_after_the_approval(&place);
    let log = place.log();
    assert!(log.contains("CPB_STATUS_STORAGE_FAILED"), "{log}");
}

#[test]
fn a_signature_that_does_not_come_is_cancelled() {
    let place = HostPlace::new("init-no-signature");
    let mut device = place.open();
    create(&mut device).unwrap();
    std::fs::remove_file(place.owner().join("owner.private-key")).unwrap();
    approve(&mut device, NAME, GROUP).unwrap_err();
    assert!(device.core.poll_signature_request().unwrap().is_none());
    device.finish();
    let log = place.log();
    assert!(log.contains("CPB_STATUS_SIGNATURE_CANCELLED"), "{log}");
}

#[test]
fn the_directories_of_a_new_group_owner_must_be_empty() {
    let place = HostPlace::new("init-owner-used");
    let mut device = place.open();
    std::fs::write(place.owner().join("group.copy"), b"of another group").unwrap();
    let failure = init_host(&mut device, NAME, GROUP).unwrap_err();
    assert!(failure.phrase.contains("must be empty"), "{}", failure.phrase);
    assert_eq!(std::fs::read(place.owner().join("group.copy")).unwrap(), b"of another group");
    assert!(device.core.device_public_key().is_none());
}

#[test]
fn a_host_that_is_made_is_not_made_again() {
    let place = HostPlace::new("init-twice");
    let mut device = place.open();
    init_host(&mut device, NAME, GROUP).unwrap();
    device.finish();
    let failure = init_host(&mut place.open(), NAME, GROUP).unwrap_err();
    assert!(failure.phrase.contains("holds a device already"), "{}", failure.phrase);
}

/// The files in a directory of the group owner, without its lock.
fn files(directory: &std::path::Path) -> Vec<String> {
    let names = std::fs::read_dir(directory).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.filter(|name| name != "lock").collect();
    names.sort();
    names
}

#[test]
fn the_key_that_confirmed_the_owner_key_is_erased_once_the_group_copy_is_saved() {
    const OWNER_FILES: [&str; 2] = ["owner.private-key", "owner.public-key"];
    const CONFIRMING_FILES: [&str; 2] = ["confirming.private-key", "confirming.public-key"];
    let place = HostPlace::new("init-confirming");
    let obstacle = stopped_after_the_approval(&place);
    // The group copy is not saved yet: a directory stands in its place.
    assert_eq!(files(&place.owner()), [&CONFIRMING_FILES[..], &["group.copy"], &OWNER_FILES].concat());
    std::fs::remove_dir(obstacle).unwrap();
    init_host(&mut place.open(), NAME, GROUP).unwrap();
    assert_eq!(files(&place.owner()), [&["group.copy"][..], &OWNER_FILES].concat());
    assert_eq!(files(&place.recovery()), ["recovery.private-key", "recovery.public-key"]);
}

#[test]
fn an_approval_stopped_before_its_end_takes_the_same_owner_key_again() {
    let place = HostPlace::new("init-same-owner-key");
    let mut device = place.open();
    create(&mut device).unwrap();
    let key = place.owner().join("owner.private-key");
    let public = std::fs::read(place.owner().join("owner.public-key")).unwrap();
    let away = place.data().join("away");
    // The confirming key signs, and then the owner key is not there to sign.
    std::fs::rename(&key, &away).unwrap();
    approve(&mut device, NAME, GROUP).unwrap_err();
    device.finish();
    std::fs::rename(&away, &key).unwrap();
    let mut device = place.open();
    init_host(&mut device, NAME, GROUP).unwrap();
    assert_eq!(device.core.state().role, Role::Host);
    assert_eq!(std::fs::read(place.owner().join("owner.public-key")).unwrap(), public);
}

#[test]
fn the_keys_of_another_group_owner_are_named_so() {
    let (place, other) = (HostPlace::new("owner-one"), HostPlace::new("owner-other"));
    let mut device = place.open();
    init_host(&mut device, NAME, GROUP).unwrap();
    init_host(&mut other.open(), NAME, GROUP).unwrap();
    for file in ["owner.private-key", "owner.public-key"] {
        std::fs::copy(other.owner().join(file), place.owner().join(file)).unwrap();
    }
    device.call(PHRASE, |core, _| core.draft_begin()).unwrap();
    let failure = device.approve_draft(PHRASE).unwrap_err();
    assert_eq!(failure.phrase, "These are the keys of the owner of another group.");
    assert!(failure.cause.to_string().contains("CPB_CHECK_OWNER_KEY"), "{}", failure.cause);
}
