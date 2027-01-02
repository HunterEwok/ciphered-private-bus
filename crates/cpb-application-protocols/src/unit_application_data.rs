// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Application data (`object-transfer.md` 6) and the example of Appendix A.5.

use crate::unit_object_transfer::{bench, hash_of};
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

const LAMP_NAME: &str = "com.example.lamp";
const CHAT_NAME: &str = "org.example.chat";
const EXAMPLE: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 0029
    10 636f6d2e6578616d706c652e6c616d70 0001 02
    10 6f72672e6578616d706c652e63686174 0002 656e";
const EXAMPLE_HASH: &str = "f1b3fc62d9ab9338309820615ba6782fa3bc7b633389bcf33ef8733e06c5852c";
const ANOTHER_SALT: [u8; APPLICATION_DATA_SALT_LENGTH] = [9; APPLICATION_DATA_SALT_LENGTH];
const LONGEST: usize = 65_569;

fn salt() -> [u8; APPLICATION_DATA_SALT_LENGTH] {
    core::array::from_fn(|position| u8::try_from(position).unwrap())
}

fn written_entries(entries: &[(&str, &[u8])], salt: &[u8; APPLICATION_DATA_SALT_LENGTH]) -> Vec<u8> {
    let mut buffer = vec![UNWRITTEN; LONGEST];
    let mut writer = ApplicationDataWriter::new(&mut buffer, salt).unwrap();
    for (name, value) in entries {
        writer.entry(name, value).unwrap();
    }
    let length = writer.finish();
    buffer.truncate(length);
    buffer
}

fn entries_of(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let data = ApplicationData::read(bytes).unwrap();
    data.entries().map(|entry| (entry.name.to_owned(), entry.value.to_vec())).collect()
}

#[test]
fn the_data_are_those_of_the_example() {
    let example = hex(EXAMPLE);
    assert_eq!(written_entries(&[(LAMP_NAME, &[2]), (CHAT_NAME, b"en")], &salt()), example);
    assert_eq!(hash_of(&example).as_bytes(), hex(EXAMPLE_HASH));
    let data = ApplicationData::read(&example).unwrap();
    assert_eq!(data.salt(), &salt());
    assert_eq!(entries_of(&example), [(LAMP_NAME.to_owned(), vec![2]), (CHAT_NAME.to_owned(), b"en".to_vec())]);
    assert_eq!(data.value_of(LAMP_NAME), Some([2].as_slice()));
    assert_eq!(data.value_of("com.example"), None);
}

#[test]
fn data_that_do_not_follow_the_specification_are_malformed() {
    let example = hex(EXAMPLE);
    for cut in 0..example.len() {
        assert_eq!(ApplicationData::read(&example[..cut]), None, "cut at {cut}");
    }
    assert_eq!(ApplicationData::read(&[example.as_slice(), &[0]].concat()), None);
    let list = |entries: &str| {
        let entries = hex(entries);
        let length = u16::try_from(entries.len()).unwrap();
        ApplicationData::read(&[salt().as_slice(), &length.to_be_bytes(), &entries].concat()).is_some()
    };
    assert!(list(""));
    assert!(list("01 61 0000"));
    assert!(list("01 61 0000 02 6161 0000"));
    // The same name again, a smaller one, none, and one with a space.
    assert!(!list("01 61 0000 01 61 0000"));
    assert!(!list("01 62 0000 01 61 0000"));
    assert!(!list("00 0000"));
    assert!(!list("02 6120 0000"));
    // The value is cut, or a length is.
    assert!(!list("01 61 0001"));
    assert!(!list("01 61 00"));
}

#[test]
fn entries_are_written_in_the_order_of_their_names() {
    let mut buffer = [0; 128];
    let mut writer = ApplicationDataWriter::new(&mut buffer, &salt()).unwrap();
    writer.entry(CHAT_NAME, b"en").unwrap();
    for wrong in [LAMP_NAME, CHAT_NAME, "", "chat", "org.example.\u{e9}", "org.example.a b", "org..example"] {
        assert_eq!(writer.entry(wrong, b""), Err(Refusal::InvalidArgument), "{wrong}");
    }
    let long = format!("org.{}", "x".repeat(MAX_ENTRY_NAME_LENGTH));
    assert_eq!(writer.entry(&long, b""), Err(Refusal::InvalidArgument));
    // An entry that does not fit leaves what was written before.
    assert_eq!(writer.entry("org.example.x", &[0; 128]), Err(Refusal::TooLong));
    writer.entry("org.example.x", b"1").unwrap();
    let length = writer.finish();
    assert_eq!(entries_of(&buffer[..length]).len(), 2);
    assert!(ApplicationDataWriter::new(&mut [0; 33], &salt()).is_err());
    assert!(ApplicationDataWriter::new(&mut [0; 34], &salt()).is_ok());
}

#[test]
fn the_longest_data_are_written_and_read() {
    // Two values, since one is at most 65 535 bytes with its name and its lengths beside it.
    let first = vec![1; 40_000];
    let header = 1 + LAMP_NAME.len() + size_of::<u16>();
    let second = vec![2; usize::from(u16::MAX) - 2 * header - first.len()];
    let longest = written_entries(&[(LAMP_NAME, &first), (CHAT_NAME, &second)], &salt());
    assert_eq!(longest.len(), LONGEST);
    assert_eq!(MAX_APPLICATION_DATA_LENGTH, u64::try_from(LONGEST).unwrap());
    assert_eq!(entries_of(&longest).len(), 2);
    let mut buffer = vec![0; LONGEST + 1];
    let mut writer = ApplicationDataWriter::new(&mut buffer, &salt()).unwrap();
    writer.entry(LAMP_NAME, &first).unwrap();
    assert_eq!(writer.entry(CHAT_NAME, &[second.as_slice(), &[2]].concat()), Err(Refusal::TooLong));
}

#[test]
fn a_change_leaves_the_other_entries() {
    let earlier = hex(EXAMPLE);
    let data = ApplicationData::read(&earlier).unwrap();
    let change = |name: &str, value: Option<&[u8]>| {
        let mut buffer = [0; 256];
        let length = change_application_data(&data, name, value, &ANOTHER_SALT, &mut buffer).unwrap()?;
        assert_eq!(ApplicationData::read(&buffer[..length]).unwrap().salt(), &ANOTHER_SALT);
        Some(entries_of(&buffer[..length]).into_iter().map(|(name, value)| format!("{name}={value:?}")).collect())
    };
    let lines = |entries: &[&str]| Some(entries.iter().map(|&entry| entry.to_owned()).collect::<Vec<_>>());
    let (lamp, chat) = ("com.example.lamp=[2]", "org.example.chat=[101, 110]");
    assert_eq!(change(LAMP_NAME, Some(&[3])), lines(&["com.example.lamp=[3]", chat]));
    assert_eq!(change("net.example", Some(&[])), lines(&[lamp, "net.example=[]", chat]));
    assert_eq!(change("org.example.x", Some(&[1])), lines(&[lamp, chat, "org.example.x=[1]"]));
    assert_eq!(change(LAMP_NAME, None), lines(&[chat]));
    // Nothing changes, and nobody reads the data again.
    assert_eq!(change(LAMP_NAME, Some(&[2])), None);
    assert_eq!(change("net.example", None), None);
}

#[test]
fn the_first_entry_of_a_group_is_made_from_none() {
    let mut buffer = [0; 128];
    let value = Some([2].as_slice());
    let length = change_application_data(&ApplicationData::EMPTY, LAMP_NAME, value, &salt(), &mut buffer);
    let made = &buffer[..length.unwrap().unwrap()];
    assert_eq!(made, written_entries(&[(LAMP_NAME, &[2])], &salt()));
    // Zeros are no salt.
    let zeros = [0; APPLICATION_DATA_SALT_LENGTH];
    let refused = change_application_data(&ApplicationData::EMPTY, LAMP_NAME, value, &zeros, &mut buffer);
    assert_eq!(refused, Err(Refusal::InvalidArgument));
}

#[test]
fn a_change_has_a_new_salt_a_name_and_room() {
    let earlier = hex(EXAMPLE);
    let data = ApplicationData::read(&earlier).unwrap();
    let mut buffer = [0; 256];
    let same_salt = change_application_data(&data, LAMP_NAME, None, &salt(), &mut buffer);
    assert_eq!(same_salt, Err(Refusal::InvalidArgument));
    let zeros = [0; APPLICATION_DATA_SALT_LENGTH];
    let no_salt = change_application_data(&data, LAMP_NAME, None, &zeros, &mut buffer);
    assert_eq!(no_salt, Err(Refusal::InvalidArgument));
    assert_eq!(ApplicationDataWriter::new(&mut buffer, &zeros).err(), Some(Refusal::InvalidArgument));
    assert_eq!(buffer, [0; 256], "nothing is written");
    let no_name = change_application_data(&data, "lamp", Some(&[1]), &ANOTHER_SALT, &mut buffer);
    assert_eq!(no_name, Err(Refusal::InvalidArgument));
    let no_room = change_application_data(&data, LAMP_NAME, Some(&[3]), &ANOTHER_SALT, &mut buffer[..40]);
    assert_eq!(no_room, Err(Refusal::TooLong));
}

#[test]
fn only_the_data_of_the_present_group_state_are_received() {
    let mut bench = bench();
    let example = hex(EXAMPLE);
    let state = |bench: &mut Bench, held: Option<&'static [u8]>| {
        bench.protocols.application_data_state(&bench.device, NOW, held)
    };
    let held: &'static [u8] = Box::leak(example.into_boxed_slice());
    let data = ApplicationData::read(held).unwrap();
    assert_eq!(state(&mut bench, Some(held)), Ok(ApplicationDataState::NoData));
    bench.device.group.application_data_hash = hash_of(held);
    assert_eq!(state(&mut bench, None), Ok(ApplicationDataState::NotReceived));
    assert_eq!(state(&mut bench, Some(held)), Ok(ApplicationDataState::Received(data)));
    // The next group state has others.
    bench.device.group.application_data_hash = hash_of(b"others");
    assert_eq!(state(&mut bench, Some(held)), Ok(ApplicationDataState::NotReceived));
    assert_eq!(bench.causes(), []);
    // The hash is right, and the data are none.
    assert_eq!(state(&mut bench, Some(b"others")), Ok(ApplicationDataState::Malformed));
    assert_eq!(bench.causes(), [LogCause::MalformedApplicationData]);
    bench.device.group = GroupData::default();
    assert_eq!(state(&mut bench, None), Err(Refusal::NotReady));
}

#[test]
fn the_core_gives_the_data_of_its_group() {
    let network = Network::new();
    for (number, device) in network.devices.iter().enumerate() {
        let group = LogicalDevice::group(&device.core);
        assert_eq!(group.cipher_suite, Some(cpb::codec::CipherSuite::P256ChaCha20Poly1305Sha256));
        assert_eq!(group.is_host, number != LAMP && number != PHONE);
        assert_eq!(group.application_data_hash.as_bytes().len(), 32);
    }
}
