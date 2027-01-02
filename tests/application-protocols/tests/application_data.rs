// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application data of a group (object-transfer.md 6): their form, a change of one entry, what a device has
//! of the data its group state names, and how it reads them from another group member.

use cpb_application_protocols_sys::{cpb_application_data_state, cpb_protocols_log_cause, cpb_protocols_status};
use cpb_application_protocols_tests::messages::{Message, code};
use cpb_application_protocols_tests::object_calls::{
    DataChange, Reading, Step, find_entry, hash_length, object_hash, read_application_data, written_application_data,
};
use cpb_application_protocols_tests::object_scenes::{
    CHAT_APPLICATION, LAMP_APPLICATION, Shelf, StepKind, content_of, ends_whole, honest_range, put_together, salt_of,
    told_steps, with_objects,
};
use cpb_application_protocols_tests::objects::{
    ApplicationData, Asked, ENTRY_OVERHEAD, LIST_LENGTH_SIZE, MAX_APPLICATION_DATA_LENGTH, MAX_TEXT_LENGTH,
    OBJECT_NOT_AVAILABLE, SALT_LENGTH, packets_of_range, range_body,
};
use cpb_application_protocols_tests::protocols::{ObjectSetup, Setup};
use cpb_application_protocols_tests::scenes::{ANSWERER, ASKER, THIRD, told};
use cpb_application_protocols_tests::stand::{OK, Stand};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;

/// The seed of every run in this file.
const SEED: u64 = 0x4150_5044;
/// The bytes of application data without entries.
const WITHOUT_ENTRIES: usize = SALT_LENGTH + LIST_LENGTH_SIZE;
/// A range of one data packet, longer than the data of most tests.
const ONE_PACKET: u32 = 1007;
/// The places of a reader with the library and of the group member it asks.
const FROM_ANSWERER: (usize, usize) = (ASKER, ANSWERER);

type Status = cpb_protocols_status;
type State = cpb_application_data_state;

/// The data of two applications, as the second writer makes them.
fn two_entries(number: usize) -> ApplicationData {
    ApplicationData::new(&salt_of(number), &[(LAMP_APPLICATION, &[2]), (CHAT_APPLICATION, b"en")])
}

/// A reading of the application data of the asker's group state.
fn begin(stand: &Stand) -> Result<Reading, Failure> {
    let reading = stand.begin_reading_application_data(ASKER)?;
    reading.map_err(|status| Failure::from(format!("cpb_object_reading_init_application_data returned {status:?}")))
}

/// Members that all have the library and Object Transfer.
fn members(test: &str, count: usize) -> Result<Stand, Failure> {
    Stand::new(test, SEED, (0..count).map(|_| Some(with_objects())).collect())
}

/// Checks that the steps bring `data` and that the last of them has the whole.
fn is_whole(stand: &Stand, rows: &[&str], steps: &[Step], data: &[u8]) -> Result<(), Failure> {
    stand.check_object(
        rows,
        "6.3",
        &format!("the {} bytes of the data, and then that they are whole", data.len()),
        &told_steps(steps),
        ends_whole(steps, 0) && put_together(steps) == data,
    )
}

/// Whether the steps end with a mismatch that gives no bytes.
fn ends_as_mismatch(steps: &[Step]) -> bool {
    steps.last().is_some_and(|step| step.kind == StepKind::CPB_OBJECT_READING_MISMATCH && step.data.is_empty())
}

/// The library writes the salt and the entries in the order of their names, whatever the order of the changes, and
/// reads them back; the shortest data have 34 bytes.
///
/// Requirement: OS-040
/// Requirement: OS-041
/// Requirement: OS-058
/// Requirement: OL-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn entries_stand_in_the_order_of_their_names() -> Result<(), Failure> {
    let test = test_name!("entries_stand_in_the_order_of_their_names");
    let stand = members(test, 1)?;
    let (longest_name, long_value) = (format!("com.{}", "n".repeat(MAX_TEXT_LENGTH - 4)), content_of(300));
    let entries: [(&str, &[u8]); 7] = [
        ("com.Example.lamp", b"capital letters come first"),
        ("com.example", b""),
        ("com.example-2.lamp", b"a hyphen before a period"),
        ("com.example.lamp", &[2]),
        ("com.example.lamp2", &[0xFF, 0]),
        (longest_name.as_str(), &long_value),
        ("org.example.chat", b"en"),
    ];
    for turn in 0..entries.len() {
        let mut order = entries;
        order.rotate_left(turn);
        if turn % 2 == 1 {
            order.reverse();
        }
        let written = written_application_data(&order, salt_of)?;
        let expected = ApplicationData::new(&salt_of(entries.len() - 1), &entries);
        let size = entries.iter().map(|(name, value)| ENTRY_OVERHEAD + name.len() + value.len()).sum::<usize>();
        let (status, read) = read_application_data(&written)?;
        stand.check_object(
            &["OS-040", "OS-041", "OS-058", "OL-036"],
            "6.1, 7.2",
            &format!("{} bytes with the seven entries in the order of their names", WITHOUT_ENTRIES + size),
            &format!("{} bytes, {status:?}: {read:?}", written.len()).chars().take(400).collect::<String>(),
            written == expected.write()
                && written.len() == WITHOUT_ENTRIES + size
                && status == OK
                && read.as_ref() == Some(&expected),
        )?;
    }
    let empty = ApplicationData::new(&salt_of(0), &[]);
    let (status, read) = read_application_data(&empty.write())?;
    stand.check_object(
        &["OS-058"],
        "6.1, 7.2",
        "data without entries have 34 bytes",
        &format!("{status:?}: {read:?}"),
        empty.write().len() == WITHOUT_ENTRIES && status == OK && read == Some(empty),
    )?;
    stand.finish()
}

/// Application data that are malformed, and what is wrong with them.
fn malformed_data() -> Vec<(String, Vec<u8>)> {
    let good = two_entries(0);
    let bytes = good.write();
    let mut cases: Vec<(String, Vec<u8>)> = (0..bytes.len())
        .map(|length| (format!("cut to {length} bytes"), bytes.get(..length).unwrap_or_default().to_vec()))
        .collect();
    cases.push(("with a byte after the entries".to_owned(), [bytes.as_slice(), &[0]].concat()));
    let of = |entries: &[(&str, &[u8])]| ApplicationData::new(&salt_of(0), entries).write();
    cases.extend([
        ("in another order".to_owned(), of(&[(CHAT_APPLICATION, b"en"), (LAMP_APPLICATION, &[2])])),
        ("with two entries of one name".to_owned(), of(&[(LAMP_APPLICATION, &[1]), (LAMP_APPLICATION, &[2])])),
        ("with one entry twice".to_owned(), of(&[(LAMP_APPLICATION, &[2]), (LAMP_APPLICATION, &[2])])),
        ("with a longer name before the shorter".to_owned(), of(&[("com.example.lamp", b""), ("com.example", b"")])),
        ("with an entry without a name".to_owned(), of(&[("", b"a"), (LAMP_APPLICATION, &[2])])),
    ]);
    for other in
        ["com example", "com/example", "com_example", "com.example\0", "com.\u{e9}", ",", "@a", "[a", "`a", "{a", ":a"]
    {
        cases.push((format!("with the name {other:?}"), of(&[(other, &[2])])));
    }
    // The length of the list ends in the middle of an entry, and the data end with the list.
    let (salt, list) = bytes.split_at(SALT_LENGTH);
    let entries = list.get(LIST_LENGTH_SIZE..).unwrap_or_default();
    for length in 1..entries.len() {
        if length == ENTRY_OVERHEAD + LAMP_APPLICATION.len() + 1 {
            continue;
        }
        let list_length = u16::try_from(length).unwrap_or_default().to_be_bytes();
        let cut = [salt, &list_length, entries.get(..length).unwrap_or_default()].concat();
        cases.push((format!("with {length} bytes of its entries"), cut));
    }
    cases
}

/// Data that are cut, that have bytes after the entries, whose names do not increase, or hold another byte than letters,
/// digits, hyphens and periods, are malformed. A reader does not look whether a name is a domain name.
///
/// Requirement: OS-041
/// Requirement: OS-042
/// Requirement: OL-036
/// Requirement: OS-065
/// Requirement: OS-066
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn malformed_application_data_are_refused() -> Result<(), Failure> {
    let test = test_name!("malformed_application_data_are_refused");
    let stand = members(test, 1)?;
    for name in ["a", ".", "-", "0", "com", "A.Z-9"] {
        let data = ApplicationData::new(&salt_of(0), &[(name, &[2])]);
        let (status, read) = read_application_data(&data.write())?;
        stand.check_object(
            &["OS-041"],
            "6.1",
            &format!("data with the name {name:?} are well formed"),
            &format!("{status:?}: {read:?}"),
            status == OK && read == Some(data),
        )?;
    }
    for (what, bytes) in malformed_data() {
        let (status, _) = read_application_data(&bytes)?;
        stand.check_object(
            &["OS-041", "OS-042", "OL-036"],
            "6.1, 8",
            &format!("data {what} are malformed"),
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        )?;
        let (name, salt) = (b"com.example.other", salt_of(9));
        let change = DataChange {
            earlier: Some(&bytes),
            name,
            value: Some(&[1]),
            salt: &salt,
            capacity: MAX_APPLICATION_DATA_LENGTH,
        };
        // No data at all are the case of a group that has none.
        if !bytes.is_empty() {
            let (status, _) = change.write()?;
            stand.check_object(
                &["OS-042"],
                "6.1, 6.2",
                &format!("data {what} are not changed"),
                &format!("{status:?}"),
                status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
            )?;
        }
    }
    stand.finish()
}

/// A change of one entry leaves the bytes of the others as they are and takes the new salt; the entry of an application
/// can be added, changed and taken away.
///
/// Requirement: OP-020
/// Requirement: OP-021
/// Requirement: OS-055
/// Requirement: OS-056
/// Requirement: OL-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_change_leaves_the_other_entries() -> Result<(), Failure> {
    let test = test_name!("a_change_leaves_the_other_entries");
    let stand = members(test, 1)?;
    let (long, shorter) = (content_of(1000), content_of(999));
    let entries: [(&str, &[u8]); 3] =
        [(LAMP_APPLICATION, &[2]), ("com.example.lock", &long), (CHAT_APPLICATION, b"en")];
    let earlier = ApplicationData::new(&salt_of(0), &entries).write();
    let names = entries.map(|(name, _)| name).into_iter().chain(["com.example.a", "com.example.m", "org.zzz"]);
    for name in names {
        for value in [None, Some(&[][..]), Some(&[7][..]), Some(&shorter)] {
            let change = DataChange {
                earlier: Some(&earlier),
                name: name.as_bytes(),
                value,
                salt: &salt_of(1),
                capacity: MAX_APPLICATION_DATA_LENGTH,
            };
            let (status, written) = change.write()?;
            let mut expected: Vec<(&str, &[u8])> =
                entries.iter().copied().filter(|(other, _)| *other != name).collect();
            expected.extend(value.map(|value| (name, value)));
            expected.sort_unstable();
            if expected == entries {
                // Nobody took away an entry that was not there.
                stand.check_object(
                    &["OS-043"],
                    "6.2",
                    "without a change there are no new data",
                    &format!("{status:?}"),
                    status == Status::CPB_PROTOCOLS_STATUS_EMPTY,
                )?;
                continue;
            }
            stand.check_object(
                &["OP-020", "OP-021", "OL-036"],
                "6.2",
                &format!("the new salt, and the entry of {name} alone is another"),
                &format!("{status:?}: {} bytes", written.len()),
                status == OK && written == ApplicationData::new(&salt_of(1), &expected).write(),
            )?;
            let (status, found) = find_entry(&written, name.as_bytes())?;
            stand.check_object(
                &["OS-055", "OS-056"],
                "6.4",
                &format!("the entry of {name} is the one that was written, or none"),
                &format!("{status:?}: {found:?}").chars().take(200).collect::<String>(),
                found.as_deref() == value
                    && (status == OK || value.is_none() && status == Status::CPB_PROTOCOLS_STATUS_EMPTY),
            )?;
        }
    }
    stand.finish()
}

/// A change without a new salt, with a name that is none, or to data that are too long is refused; one that changes
/// nothing makes no new data.
///
/// Requirement: OP-020
/// Requirement: OS-040
/// Requirement: OS-043
/// Requirement: OS-058
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_change_that_breaks_a_rule_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_change_that_breaks_a_rule_is_refused");
    let stand = members(test, 1)?;
    let (earlier, new_salt, zeros) = (two_entries(0).write(), salt_of(1), vec![0; SALT_LENGTH]);
    let change = DataChange {
        earlier: Some(&earlier),
        name: LAMP_APPLICATION.as_bytes(),
        value: Some(&[3]),
        salt: &new_salt,
        capacity: MAX_APPLICATION_DATA_LENGTH,
    };
    let (old_salt, too_long_name) = (salt_of(0), "n".repeat(MAX_TEXT_LENGTH + 1));
    // The entries leave at most 65 529 bytes for a value, if its application has a name of three bytes.
    let (fits, too_long) = (content_of(65_529), content_of(65_530));
    let filled = DataChange { earlier: None, name: b"a.b", value: Some(&fits), ..change };
    let invalid = Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
    let cases = [
        ("the salt of the earlier data", DataChange { salt: &old_salt, ..change }, invalid),
        ("zeros as the first salt", DataChange { salt: &zeros, earlier: None, ..change }, invalid),
        ("no name", DataChange { name: b"", ..change }, invalid),
        ("a name with a space", DataChange { name: b"com.example lamp", ..change }, invalid),
        ("a name with a slash", DataChange { name: b"com.example/lamp", ..change }, invalid),
        ("a name with a low line", DataChange { name: b"com.example_lamp", ..change }, invalid),
        ("a name that is not ASCII", DataChange { name: "com.\u{e9}.lamp".as_bytes(), ..change }, invalid),
        ("the value it has", DataChange { value: Some(&[2]), ..change }, Status::CPB_PROTOCOLS_STATUS_EMPTY),
        ("nothing of nothing", DataChange { earlier: None, value: None, ..change }, Status::CPB_PROTOCOLS_STATUS_EMPTY),
        (
            "a value too long by one byte",
            DataChange { value: Some(&too_long), ..filled },
            Status::CPB_PROTOCOLS_STATUS_TOO_LONG,
        ),
        (
            "an entry for which there is no room",
            DataChange { value: Some(&fits), ..change },
            Status::CPB_PROTOCOLS_STATUS_TOO_LONG,
        ),
        (
            "a buffer too small by one byte",
            DataChange { capacity: earlier.len() - 1, ..change },
            Status::CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL,
        ),
    ];
    for (what, change, expected) in cases {
        let (status, _) = change.write()?;
        stand.check_object(
            &["OP-020", "OS-040", "OS-043", "OS-058"],
            "6.1, 6.2, 7.1, 7.2",
            &format!("with {what} {expected:?}"),
            &format!("{status:?}"),
            status == expected,
        )?;
    }
    let (status, _) = DataChange { name: too_long_name.as_bytes(), ..change }.write()?;
    stand.check_object(
        &["OS-040"],
        "6.1",
        "a name of 256 bytes is refused",
        &format!("{status:?}"),
        [invalid, Status::CPB_PROTOCOLS_STATUS_TOO_LONG].contains(&status),
    )?;
    let (status, written) = filled.write()?;
    stand.check_object(
        &["OS-058"],
        "7.1, 7.2",
        "the longest data have 65 569 bytes",
        &format!("{status:?}: {} bytes", written.len()),
        status == OK && written.len() == MAX_APPLICATION_DATA_LENGTH,
    )?;
    let (status, _) = DataChange { capacity: earlier.len(), ..change }.write()?;
    stand.check_object(&[], "6.2", "a buffer of their length is enough", &format!("{status:?}"), status == OK)?;
    stand.finish()
}

/// A salt of zeros is no random salt, whether or not the group has data already.
///
/// Requirement: OP-020
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_salt_of_zeros_is_refused() -> Result<(), Failure> {
    let test = test_name!("a_salt_of_zeros_is_refused");
    let stand = members(test, 1)?;
    let data = two_entries(0).write();
    for earlier in [None, Some(data.as_slice())] {
        let change = DataChange {
            earlier,
            name: LAMP_APPLICATION.as_bytes(),
            value: Some(&[3]),
            salt: &[0; SALT_LENGTH],
            capacity: MAX_APPLICATION_DATA_LENGTH,
        };
        let (status, _) = change.write()?;
        stand.check_object(
            &["OP-020"],
            "6.2",
            &format!("zeros are refused as the salt of a change, with earlier data: {}", earlier.is_some()),
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT,
        )?;
    }
    stand.finish()
}

/// A device has one of the three cases of the table for its group state, and data of an earlier group state are never
/// those of the present one; a group state that leaves the hash as it is leaves the data too.
///
/// Requirement: OP-028
/// Requirement: OS-038
/// Requirement: OS-039
/// Requirement: OS-043
/// Requirement: OS-046
/// Requirement: OS-047
/// Requirement: OS-052
/// Requirement: OL-019
/// Requirement: OL-020
/// Requirement: OL-021
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_has_the_data_of_its_group_state_or_none() -> Result<(), Failure> {
    let test = test_name!("a_device_has_the_data_of_its_group_state_or_none");
    let mut stand = members(test, 1)?;
    let (first, second) = (two_entries(0), two_entries(1));
    let (earlier, present) = (first.write(), second.write());
    let none = State::CPB_APPLICATION_DATA_NONE;
    let (received, missing) = (State::CPB_APPLICATION_DATA_RECEIVED, State::CPB_APPLICATION_DATA_NOT_RECEIVED);
    for held in [None, Some(earlier.as_slice())] {
        stand.application_data_is(ASKER, held, &["OS-039", "OS-046", "OS-052", "OL-019"], none)?;
    }
    let begun = stand.begin_reading_application_data(ASKER)?;
    stand.check_object(
        &["OS-039", "OS-046"],
        "6.3",
        "a group without application data has none to read",
        &format!("{begun:?}"),
        matches!(begun, Err(Status::CPB_PROTOCOLS_STATUS_EMPTY)),
    )?;
    let has = |stand: &mut Stand, held: &[u8], expected: &ApplicationData, rows: &[&str]| {
        let data = stand.application_data_is(ASKER, Some(held), rows, received)?;
        stand.check_object(
            rows,
            "6.4",
            "the entries of the data",
            &format!("{data:?}"),
            data.as_ref() == Some(expected),
        )
    };
    stand.approve_application_data(Some(&earlier))?;
    stand.application_data_is(ASKER, None, &["OS-052", "OL-020"], missing)?;
    stand.application_data_is(ASKER, Some(&present), &["OS-038", "OS-052", "OL-020"], missing)?;
    let cut = earlier.get(1..).unwrap_or_default();
    stand.application_data_is(ASKER, Some(cut), &["OS-038", "OL-020"], missing)?;
    has(&mut stand, &earlier, &first, &["OS-038", "OS-052", "OL-021"])?;
    stand.next_group_state(&[])?;
    has(&mut stand, &earlier, &first, &["OS-043", "OS-047", "OL-021"])?;
    stand.approve_application_data(Some(&present))?;
    stand.application_data_is(ASKER, Some(&earlier), &["OP-028", "OL-020"], missing)?;
    has(&mut stand, &present, &second, &["OS-038", "OL-021"])?;
    stand.restart(ASKER)?;
    has(&mut stand, &present, &second, &["OS-047", "OL-021"])?;
    stand.application_data_is(ASKER, Some(&earlier), &["OP-028", "OL-020"], missing)?;
    stand.approve_application_data(None)?;
    stand.application_data_is(ASKER, Some(&present), &["OP-028", "OS-039", "OL-019"], none)?;
    stand.finish()
}

/// Data with the right hash that are malformed were made so on the host: the application and the log are told, no entry
/// is given, and nobody is asked.
///
/// Requirement: OS-042
/// Requirement: OS-053
/// Requirement: OS-054
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn approved_data_that_are_malformed_give_no_entry() -> Result<(), Failure> {
    let test = test_name!("approved_data_that_are_malformed_give_no_entry");
    let mut stand = members(test, 2)?;
    let cause = cpb_protocols_log_cause::CPB_PROTOCOLS_LOG_MALFORMED_APPLICATION_DATA;
    let cases = malformed_data();
    let few = cases.iter().filter(|(what, bytes)| !what.starts_with("cut") || [1, 33].contains(&bytes.len())).take(8);
    for (what, bytes) in few {
        stand.approve_application_data(Some(bytes))?;
        stand.logs(ASKER)?;
        let (state, data) = stand.application_data_state(ASKER, Some(bytes))?;
        let logs = stand.logs(ASKER)?;
        stand.settle()?;
        let asked = stand.requests(ANSWERER)?;
        stand.check_object(
            &["OS-042", "OS-053", "OS-054"],
            "6.4",
            &format!("approved data {what} are told as malformed, in the log too, without an entry or a request"),
            &format!("{state:?}, {data:?}; {logs:?}; {asked:?}"),
            state == State::CPB_APPLICATION_DATA_MALFORMED
                && data.is_none()
                && logs.iter().any(|log| log.cause == cause)
                && asked.is_empty(),
        )?;
    }
    stand.finish()
}

/// A device reads the data its group state names from a group member that holds them, in reads of Object Transfer without
/// an offer or a result; before the whole is checked it has not received them.
///
/// Requirement: OP-030
/// Requirement: OS-045
/// Requirement: OS-048
/// Requirement: OS-050
/// Requirement: OL-021
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_reads_the_data_from_a_group_member() -> Result<(), Failure> {
    let test = test_name!("a_device_reads_the_data_from_a_group_member");
    let value = content_of(2000);
    let data = ApplicationData::new(&salt_of(0), &[(LAMP_APPLICATION, &value), (CHAT_APPLICATION, b"en")]).write();
    let mut stand = members(test, 2)?;
    let hash = stand.approve_application_data(Some(&data))?;
    let shelf = Shelf::of(&[&data])?;
    let mut reading = begin(&stand)?;
    let (mut steps, mut asked): (Vec<Step>, Vec<_>) = (Vec::new(), Vec::new());
    while steps.last().is_none_or(|step| step.kind == StepKind::CPB_OBJECT_READING_PART) {
        let so_far = put_together(&steps);
        let missing = State::CPB_APPLICATION_DATA_NOT_RECEIVED;
        stand.application_data_is(ASKER, Some(&so_far), &["OP-030", "OL-020"], missing)?;
        let exchange = stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
        stand.settle()?;
        asked.extend(stand.serve_objects(ANSWERER, &shelf)?);
        steps.extend(stand.step_of(ASKER, &mut reading, exchange)?);
    }
    is_whole(&stand, &["OS-048", "OS-050"], &steps, &data)?;
    stand.check_object(
        &["OS-045", "OS-048"],
        "6.3",
        "every request is a read of the object that the application data hash names",
        &format!("{asked:?}").chars().take(400).collect::<String>(),
        asked.iter().all(|request| request.object == hash && request.longest_data > 0) && asked.len() == steps.len(),
    )?;
    let received = State::CPB_APPLICATION_DATA_RECEIVED;
    stand.application_data_is(ASKER, Some(&put_together(&steps)), &["OL-021"], received)?;
    let left = stand.requests(ANSWERER)?;
    stand.check_object(&["OS-045"], "6.3", "no result is sent", &format!("{left:?}"), left.is_empty())?;
    stand.finish()
}

/// A device that one group member gave false data, or none, asks another; the one whose data were a mismatch is asked only
/// by a reading that the application begins.
///
/// Requirement: OP-025
/// Requirement: OS-049
/// Requirement: OS-050
/// Requirement: OL-048
/// Requirement: OL-049
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_asks_another_group_member() -> Result<(), Failure> {
    let test = test_name!("a_device_asks_another_group_member");
    let data = two_entries(0).write();
    let false_data = two_entries(1).write();
    let shelf = Shelf::of(&[&data])?;
    let mut stand = Stand::new(test, SEED, vec![Some(with_objects()), None, Some(with_objects())])?;
    stand.approve_application_data(Some(&data))?;
    let missing = State::CPB_APPLICATION_DATA_NOT_RECEIVED;
    let mut reading = begin(&stand)?;
    for error in [OBJECT_NOT_AVAILABLE, code::BUSY] {
        let step = stand.is_given_range(&mut reading, ONE_PACKET, |exchange, _| Message::error(exchange, error))?;
        stand.check_object(
            &["OS-049", "OL-048", "OL-049"],
            "6.3, B",
            &format!("the error {error:#06x} is told and ends nothing"),
            &told_steps(&step.clone().into_iter().collect::<Vec<_>>()),
            step.is_some_and(|step| step.kind == StepKind::CPB_OBJECT_READING_REFUSED && step.error_code == error),
        )?;
        stand.application_data_is(ASKER, None, &["OL-049"], missing)?;
    }
    // No response: nothing is sent back, and the next request goes to another device.
    stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
    stand.settle()?;
    stand.plain_messages(ANSWERER)?;
    let steps = stand.reads_to_the_end((ASKER, THIRD), &mut reading, ONE_PACKET, &shelf)?;
    is_whole(&stand, &["OS-049", "OL-048"], &steps, &data)?;

    let mut reading = begin(&stand)?;
    let step =
        stand.is_given_range(&mut reading, ONE_PACKET, |exchange, asked| honest_range(exchange, asked, &false_data))?;
    let steps: Vec<Step> = step.into_iter().collect();
    let (again, _) = stand.ask_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
    stand.settle()?;
    let asked = stand.plain_messages(ANSWERER)?;
    stand.check_object(
        &["OP-025", "OS-050"],
        "6.3",
        "false data are a mismatch, after which the reading asks nobody",
        &format!("{}; {again:?}; {}", told_steps(&steps), told(&asked)),
        ends_as_mismatch(&steps) && again == Status::CPB_PROTOCOLS_STATUS_ALREADY_DECIDED && asked.is_empty(),
    )?;
    stand.application_data_is(ASKER, Some(&false_data), &["OS-050"], missing)?;
    let mut reading = begin(&stand)?;
    let steps = stand.reads_to_the_end((ASKER, THIRD), &mut reading, ONE_PACKET, &shelf)?;
    is_whole(&stand, &["OP-025", "OS-049", "OS-050"], &steps, &data)?;
    stand.finish()
}

/// An object longer than application data can be is a mismatch with its first response, not an object that is too long.
///
/// Requirement: OP-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_length_above_the_longest_data_is_a_mismatch() -> Result<(), Failure> {
    let test = test_name!("a_length_above_the_longest_data_is_a_mismatch");
    let data = two_entries(0).write();
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    stand.approve_application_data(Some(&data))?;
    let longest = u64::try_from(MAX_APPLICATION_DATA_LENGTH).unwrap_or(u64::MAX);
    for (length, kind) in [
        (longest, StepKind::CPB_OBJECT_READING_PART),
        (longest + 1, StepKind::CPB_OBJECT_READING_MISMATCH),
        (u64::MAX, StepKind::CPB_OBJECT_READING_MISMATCH),
    ] {
        let mut reading = begin(&stand)?;
        let step = stand.is_given_range(&mut reading, ONE_PACKET, |exchange, _| {
            Message::response(exchange, &range_body(length, &data))
        })?;
        let mismatch = kind == StepKind::CPB_OBJECT_READING_MISMATCH;
        stand.check_object(
            &["OP-026"],
            "6.3",
            &format!("a length of {length} brings {kind:?}"),
            &told_steps(&step.clone().into_iter().collect::<Vec<_>>()),
            step.is_some_and(|step| step.kind == kind && step.data.is_empty() == mismatch),
        )?;
    }
    stand.finish()
}

/// The longest application data come in one response of 65 data packets.
///
/// Requirement: OS-058
/// Requirement: OS-059
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_longest_data_come_in_one_response() -> Result<(), Failure> {
    const PACKETS: u32 = 65;
    const LENGTH: u32 = 65_569;
    let test = test_name!("the_longest_data_come_in_one_response");
    let setup = || {
        let objects = Some(ObjectSetup { answers: true, longest_response: PACKETS });
        let mut setup = Setup { objects, ..with_objects() };
        setup.limits.longest_message_sent = PACKETS;
        setup.limits.longest_message_taken = PACKETS;
        setup.max_queued_packets = setup.max_queued_packets.max(2 * PACKETS);
        Some(setup)
    };
    let value = content_of(65_529);
    let data = ApplicationData::new(&salt_of(0), &[("a.b", &value)]).write();
    let mut stand = Stand::new(test, SEED, vec![setup(), setup()])?;
    stand.approve_application_data(Some(&data))?;
    let mut reading = begin(&stand)?;
    let steps = stand.reads_to_the_end(FROM_ANSWERER, &mut reading, LENGTH, &Shelf::of(&[&data])?)?;
    stand.check_object(
        &["OS-058", "OS-059"],
        "7.2, 7.3",
        "65 569 bytes in one response of 65 data packets",
        &told_steps(&steps),
        steps.len() == 1 && packets_of_range(LENGTH) == PACKETS && data.len() == MAX_APPLICATION_DATA_LENGTH,
    )?;
    is_whole(&stand, &["OS-058"], &steps, &data)?;
    let received = State::CPB_APPLICATION_DATA_RECEIVED;
    stand.application_data_is(ASKER, Some(&put_together(&steps)), &["OS-058"], received)?;
    stand.finish()
}

/// A device that takes a new group state with other data while it reads the earlier ones does not take the earlier ones
/// for the present, and reads the present ones anew.
///
/// Requirement: OP-028
/// Requirement: OS-047
/// Requirement: OL-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn data_of_an_earlier_group_state_are_not_the_present_ones() -> Result<(), Failure> {
    let test = test_name!("data_of_an_earlier_group_state_are_not_the_present_ones");
    let mut stand = members(test, 2)?;
    let (earlier, present) = (two_entries(0).write(), two_entries(1).write());
    let shelf = Shelf::of(&[&earlier, &present])?;
    stand.approve_application_data(Some(&earlier))?;
    let mut reading = begin(&stand)?;
    let hash = stand.approve_application_data(Some(&present))?;
    let steps = stand.reads_to_the_end(FROM_ANSWERER, &mut reading, ONE_PACKET, &shelf)?;
    let missing = State::CPB_APPLICATION_DATA_NOT_RECEIVED;
    stand.application_data_is(ASKER, Some(&put_together(&steps)), &["OP-028"], missing)?;
    let mut reading = begin(&stand)?;
    let named = reading.state()?.object;
    stand.check_object(
        &["OS-047", "OS-048"],
        "6.3",
        "a new reading asks for the data of the present group state",
        &format!("{named:02x?}"),
        named == hash && hash.len() == hash_length()?,
    )?;
    let steps = stand.reads_to_the_end(FROM_ANSWERER, &mut reading, ONE_PACKET, &shelf)?;
    is_whole(&stand, &["OL-040"], &steps, &present)?;
    let received = State::CPB_APPLICATION_DATA_RECEIVED;
    stand.application_data_is(ASKER, Some(&present), &["OS-047"], received)?;
    stand.finish()
}

/// What a reading of application data asks for is the same object hash that the library computes for the data.
///
/// Requirement: OS-038
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_hash_is_the_object_hash_of_the_data() -> Result<(), Failure> {
    let test = test_name!("the_hash_is_the_object_hash_of_the_data");
    let data = two_entries(0).write();
    let mut stand = Stand::plain_answerer(test, SEED, with_objects())?;
    stand.approve_application_data(Some(&data))?;
    let mut reading = begin(&stand)?;
    stand.asks_range(FROM_ANSWERER, &mut reading, ONE_PACKET)?;
    stand.settle()?;
    let asked = stand.one_object_request(ANSWERER)?;
    stand.check_object(
        &["OS-038"],
        "6.1, 6.3",
        "a read of the object hash of the encoded data from their beginning",
        &format!("{asked:?}"),
        asked == Asked::read_of(&object_hash(&data)?, 0, ONE_PACKET),
    )?;
    stand.finish()
}
