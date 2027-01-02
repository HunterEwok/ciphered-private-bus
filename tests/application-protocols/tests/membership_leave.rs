// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host keeps (membership-request.md 4.3, 5): the group members that said they are leaving, and who brought the code
//! of a new device, also when its power fails or its nonvolatile memory does.

use cpb_application_protocols_sys::{cpb_code_means, cpb_membership_notice_kind, cpb_protocols_status};
use cpb_application_protocols_tests::membership::{MembershipBody, state};
use cpb_application_protocols_tests::membership_calls::{Notice, Storing, read_code_note};
use cpb_application_protocols_tests::membership_scenes::{
    CODE_SECONDS, CodeKind, HOST, NewCode, OTHER, REQUESTER, Scene, as_host, code_kinds, roomy_host,
};
use cpb_application_protocols_tests::messages::{ECHO, ExchangeId, Message, code};
use cpb_application_protocols_tests::protocols::HostSetup;
use cpb_application_protocols_tests::scenes::{code_of, told};
use cpb_application_protocols_tests::stand::OK;
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::manage::Change;
use cpb_simulator::world::{RecordFault, StoreFault};
use cpb_sys::{CPB_MAX_CODE_NOTE_LENGTH, cpb_record_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4C45_4156;

type Status = cpb_protocols_status;
type Kind = cpb_membership_notice_kind;

/// The word that a group member is leaving, as the library gives it to the application.
fn leaving(member: &[u8]) -> Notice {
    (Kind::CPB_MEMBERSHIP_NOTICE_LEAVING, member.to_vec())
}

/// A host that suspends the devices that are leaving.
const fn suspending_host() -> HostSetup {
    HostSetup { suspends_leaving_members: true, ..roomy_host() }
}

/// How many group members the host has a record of.
fn records_of(scene: &Scene) -> Result<usize, Failure> {
    Ok(scene.stand.membership_host(HOST)?.records().len())
}

/// Checks whether the host holds the requester for suspended.
fn is_suspended(scene: &mut Scene, rows: &[&str], expected: &str, suspended: bool) -> Result<(), Failure> {
    let held = scene.stand.peer(HOST, REQUESTER)?.suspended;
    scene.stand.check_membership(rows, "5.2", expected, &format!("suspended: {held}"), held == suspended)
}

/// The host answers `leave` once it has it in nonvolatile memory, and then tells its application; a second request and a
/// copy of the first, also after a restart, get the same answer and change nothing.
///
/// Requirement: MP-012
/// Requirement: MS-017
/// Requirement: MS-018
/// Requirement: ML-027
/// Requirement: ML-028
/// Requirement: ML-040
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_is_leaving_once_it_is_recorded() -> Result<(), Failure> {
    let test = test_name!("a_device_is_leaving_once_it_is_recorded");
    let recorded = (["MP-012", "MS-017"].as_slice(), "3.4, 5.2");
    let again = (["MS-018", "ML-028", "ML-040"].as_slice(), "3.4, B");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let member = scene.stand.reference(REQUESTER)?;
    let host = scene.stand.membership_host(HOST)?;
    host.set_storing(Storing::Waits);
    let request = scene.request_of(REQUESTER, &MembershipBody::Leave.write())?;
    let length = Message::Request(request.clone()).write().len();
    scene.stand.check_membership(&["ML-027"], "6.2", "the request has 18 bytes", &length.to_string(), length == 18)?;
    let early = scene.sends(REQUESTER, &request)?;
    let waiting = host.records_waiting();
    scene.stand.check_membership(
        recorded.0,
        recorded.1,
        "the host gives out a record of the device and sends no response before it is stored",
        &format!("{} records; {}", waiting.len(), told(&early)),
        early.is_empty() && waiting.iter().map(|(of, _)| of).eq([&member]),
    )?;
    host.set_storing(Storing::Stores);
    scene.stand.answer_records(HOST, true)?;
    scene.stand.settle()?;
    let answers = scene.stand.plain_messages(REQUESTER)?;
    let response = [Message::response(request.exchange, &[])];
    scene.stand.check_membership(
        recorded.0,
        recorded.1,
        "it is stored and answered",
        &told(&answers),
        answers == response,
    )?;
    let notices = host.take_notices();
    let shown = notices == [leaving(&member)];
    scene.stand.check_membership(
        &["MS-017"],
        "5.2",
        "the application is told once",
        &format!("{notices:02x?}"),
        shown,
    )?;
    let records = host.records();
    for restarts in [false, true] {
        if restarts {
            scene.stand.restart(HOST)?;
        }
        let copy = scene.sends(REQUESTER, &request)?;
        scene.stand.check_membership(
            again.0,
            again.1,
            "a copy gets the same answer",
            &told(&copy),
            copy == response,
        )?;
        scene.is_taken(again, REQUESTER, &MembershipBody::Leave)?;
        let now = scene.stand.membership_host(HOST)?.records();
        let observed = format!("{} records, as before: {}", now.len(), now == records);
        scene.stand.check_membership(
            again.0,
            again.1,
            "a second request changes nothing",
            &observed,
            now == records,
        )?;
    }
    scene.stand.finish()
}

/// A request whose record the nonvolatile memory does not take gets `execution_failed`, and nothing has happened: the device is
/// not leaving. The next one is taken. A code is taken all the same: the host writes no record of it.
///
/// Requirement: MP-012
/// Requirement: MS-017
/// Requirement: MS-019
/// Requirement: MS-026
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_record_that_fails_leaves_nothing_behind() -> Result<(), Failure> {
    let test = test_name!("a_record_that_fails_leaves_nothing_behind");
    let failed = (["MP-012", "MS-017", "MS-019"].as_slice(), "3.4, 5.2; application-protocols.md 3.9");
    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    let host = scene.stand.membership_host(HOST)?;
    host.set_storing(Storing::Fails);
    scene.is_refused(failed, REQUESTER, &MembershipBody::Leave.write(), code::EXECUTION_FAILED)?;
    host.set_storing(Storing::Stores);
    scene.stand.next_group_state(&[])?;
    let (notices, records) = (host.take_notices(), records_of(&scene)?);
    scene.stand.check_membership(
        failed.0,
        failed.1,
        "no device is leaving",
        &format!("{notices:02x?}; {records} records"),
        notices.is_empty() && records == 0,
    )?;
    for kind in code_kinds()? {
        let (device, shown) = scene.device_with_code(kind)?;
        // A code needs no record of the host: the core keeps who brought it.
        host.set_storing(Storing::Fails);
        scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
        host.set_storing(Storing::Stores);
        scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
        scene.admits()?;
    }
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
    scene.stand.finish()
}

/// The host keeps the word of a device that is leaving until a group state leaves the device out, through restarts and group
/// states that name it, and tells its application again after each restart; then it forgets it.
///
/// Requirement: MP-012
/// Requirement: MS-018
/// Requirement: MS-032
/// Requirement: ML-041
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_leaving_device_is_held_until_it_is_removed() -> Result<(), Failure> {
    let test = test_name!("a_leaving_device_is_held_until_it_is_removed");
    let held = (["MP-012", "MS-032"].as_slice(), "5.2");
    for setup in [roomy_host(), suspending_host()] {
        let mut scene = Scene::plain(test, SEED, setup)?;
        let (requester, other) = (scene.stand.reference(REQUESTER)?, scene.stand.reference(OTHER)?);
        scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
        // The device erases its key: nobody hears of it again.
        let position = scene.stand.position(REQUESTER)?;
        scene.stand.world.lose_power(position)?;
        scene.stand.next_group_state(&[Change::GroupName(b"another name")])?;
        scene.stand.next_group_state(&[])?;
        for restart in 1..=2 {
            scene.stand.restart(HOST)?;
            let (notices, records) = (scene.stand.membership_host(HOST)?.take_notices(), records_of(&scene)?);
            scene.stand.check_membership(
                held.0,
                held.1,
                &format!("after restart {restart} the host holds the device for leaving and says so again"),
                &format!("{notices:02x?}; {records} records"),
                notices == [leaving(&requester)] && records == 1,
            )?;
        }
        let member = scene.stand.peer(OTHER, REQUESTER).is_ok();
        scene.stand.check_membership(held.0, held.1, "the device is a group member", &member.to_string(), member)?;
        scene.removes(REQUESTER)?;
        let records = records_of(&scene)?;
        let forgotten = (["MP-012", "MS-032", "ML-041"].as_slice(), "5.2, B");
        scene.stand.check_membership(
            forgotten.0,
            forgotten.1,
            "once the group state does not name it, the host needs no record of it",
            &format!("{records} records"),
            records == 0,
        )?;
        scene.stand.restart(HOST)?;
        let notices = scene.stand.membership_host(HOST)?.take_notices();
        let silent = notices.is_empty();
        scene.stand.check_membership(
            forgotten.0,
            forgotten.1,
            "nobody is leaving",
            &format!("{notices:02x?}"),
            silent,
        )?;
        let status = scene.stand.keep_member(HOST, &other)?;
        scene.stand.check_membership(
            &["MS-034"],
            "5.2",
            "a device that is not leaving is none whose leaving can be forgotten",
            &format!("{status:?}"),
            status == Status::CPB_PROTOCOLS_STATUS_NOT_HELD,
        )?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// A host that suspends leaving devices does it once the word is recorded and anew with each group state that names the device,
/// also after a restart; a host that does not leaves the device as it is, and a person can still suspend it.
///
/// Requirement: MP-014
/// Requirement: MS-030
/// Requirement: MS-033
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_leaving_device_may_be_suspended() -> Result<(), Failure> {
    let test = test_name!("a_leaving_device_may_be_suspended");
    let mut scene = Scene::plain(test, SEED, suspending_host())?;
    is_suspended(&mut scene, &["MP-014"], "nobody is suspended at first", false)?;
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
    scene.stand.settle()?;
    is_suspended(&mut scene, &["MP-014"], "the host suspends the device that is leaving", true)?;
    let other = scene.stand.peer(HOST, OTHER)?.suspended;
    scene.stand.check_membership(&["MP-014"], "5.2", "and no other device", &other.to_string(), !other)?;
    for name in [b"second name", b"another one"] {
        scene.stand.next_group_state(&[Change::GroupName(name)])?;
        is_suspended(&mut scene, &["MP-014", "MS-033"], "a new group state suspends the device anew", true)?;
        scene.stand.restart(HOST)?;
        is_suspended(&mut scene, &["MP-014", "MS-033"], "and a restart of the host leaves it so", true)?;
    }
    scene.stand.restart(HOST)?;
    scene.stand.next_group_state(&[])?;
    is_suspended(&mut scene, &["MS-033"], "a new group state after a restart suspends it anew", true)?;
    scene.stand.finish()?;

    let mut scene = Scene::plain(test, SEED, roomy_host())?;
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
    is_suspended(&mut scene, &["MP-014", "MS-030"], "the host leaves the device as it is", false)?;
    // It is a group member still, and the host deals with its requests as before.
    let (_, _) = scene.is_issued(&["MS-030"], REQUESTER)?;
    scene.stand.suspend(REQUESTER, true)?;
    is_suspended(&mut scene, &["MS-030"], "a person can suspend it", true)?;
    scene.stand.finish()
}

/// A device that begins a session after it said that it is leaving has kept its key: the host leaves it suspended and tells the
/// application that it is still there.
///
/// Requirement: MP-015
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_leaving_device_that_comes_back_is_shown() -> Result<(), Failure> {
    let test = test_name!("a_leaving_device_that_comes_back_is_shown");
    for setup in [roomy_host(), suspending_host()] {
        for restarts in [false, true] {
            let mut scene = Scene::plain(test, SEED, setup)?;
            let member = scene.stand.reference(REQUESTER)?;
            scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
            if restarts {
                scene.stand.restart(HOST)?;
            }
            let _ = scene.stand.membership_host(HOST)?.take_notices();
            scene.stand.new_session(OTHER)?;
            let others = scene.stand.membership_host(HOST)?.take_notices();
            let silent = others.is_empty();
            scene.stand.check_membership(
                &["MP-015"],
                "5.2",
                "the session of a device that is not leaving is nothing to show",
                &format!("{others:02x?}"),
                silent,
            )?;
            scene.stand.new_session(REQUESTER)?;
            let notices = scene.stand.membership_host(HOST)?.take_notices();
            scene.stand.check_membership(
                &["MP-015"],
                "5.2",
                "the host tells the application that the device is still there",
                &format!("{notices:02x?}"),
                notices.contains(&(Kind::CPB_MEMBERSHIP_NOTICE_STILL_HERE, member)),
            )?;
            let suspends = setup.suspends_leaving_members;
            is_suspended(&mut scene, &["MP-015"], "the device is suspended if it was", suspends)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// The group owner decides that the device stays: the host forgets its word, also after a restart, and lifts the suspension it
/// made for it, but not one that a person made.
///
/// Requirement: MS-034
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_device_that_stays_is_leaving_no_more() -> Result<(), Failure> {
    let test = test_name!("a_device_that_stays_is_leaving_no_more");
    let stays = (["MS-034"].as_slice(), "5.2");
    for setup in [roomy_host(), suspending_host()] {
        for restarts in [false, true] {
            let suspends = setup.suspends_leaving_members;
            let mut scene = Scene::plain(test, SEED, setup)?;
            let member = scene.stand.reference(REQUESTER)?;
            scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
            if restarts {
                scene.stand.restart(HOST)?;
            }
            if !suspends {
                scene.stand.suspend(REQUESTER, true)?;
            }
            let status = scene.stand.keep_member(HOST, &member)?;
            let records = records_of(&scene)?;
            scene.stand.check_membership(
                stays.0,
                stays.1,
                "the host forgets that the device is leaving",
                &format!("{status:?}; {records} records"),
                status == OK && records == 0,
            )?;
            let kept = if suspends { "the host lifts its suspension" } else { "the suspension of a person stays" };
            is_suspended(&mut scene, stays.0, kept, !suspends)?;
            scene.stand.next_group_state(&[])?;
            is_suspended(&mut scene, stays.0, "a new group state suspends nobody", false)?;
            scene.stand.restart(HOST)?;
            let notices = scene.stand.membership_host(HOST)?.take_notices();
            let silent = notices.is_empty();
            scene.stand.check_membership(stays.0, stays.1, "nobody is leaving", &format!("{notices:02x?}"), silent)?;
            let status = scene.stand.keep_member(HOST, &member)?;
            let held = status == Status::CPB_PROTOCOLS_STATUS_NOT_HELD;
            scene.stand.check_membership(
                stays.0,
                stays.1,
                "there is nothing to forget",
                &format!("{status:?}"),
                held,
            )?;
            // It can say so again.
            scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
            let notices = scene.stand.membership_host(HOST)?.take_notices();
            let told = notices == [leaving(&member)];
            scene.stand.check_membership(stays.0, stays.1, "it is leaving again", &format!("{notices:02x?}"), told)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// The other group members hear nothing of a device that is leaving: they hold it for a group member until the group state says
/// otherwise, and what they send to it stays without a response once it has erased its key.
///
/// Requirement: MS-035
/// Requirement: MS-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_others_hear_nothing_of_it() -> Result<(), Failure> {
    let test = test_name!("the_others_hear_nothing_of_it");
    for setup in [roomy_host(), suspending_host()] {
        let mut scene = Scene::plain(test, SEED, setup)?;
        scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
        let taken = scene.stand.plain_taken(OTHER)?.len();
        let peer = scene.stand.peer(OTHER, REQUESTER)?;
        scene.stand.check_membership(
            &["MS-035", "MS-036"],
            "5.2",
            "another group member takes no transfer and may still send to the device",
            &format!("{taken} transfers; may send to it: {}", peer.may_send_to),
            taken == 0 && peer.may_send_to,
        )?;
        let position = scene.stand.position(REQUESTER)?;
        let request = scene.stand.plain_request(OTHER, REQUESTER, 1000, 1, b"still there?")?;
        scene.stand.world.lose_power(position)?;
        scene.stand.plain_message(OTHER, REQUESTER, ECHO, &Message::Request(request))?;
        let answers = scene.stand.plain_messages(OTHER)?;
        let silent = answers.is_empty();
        scene.stand.check_membership(&["MS-036"], "5.2", "a transfer brings no response", &told(&answers), silent)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// How the code of a new device comes to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Conveyed(CodeKind),
    Obtained,
}

/// Every way of the cipher suite of the run.
fn ways() -> Result<Vec<Way>, Failure> {
    Ok(code_kinds()?.into_iter().map(Way::Conveyed).chain([Way::Obtained]).collect())
}

/// A group member brings a code in this way, which is then open: its exchange, the new device and what it begins with.
fn bring_code(scene: &mut Scene, from: usize, way: Way) -> Result<(ExchangeId, usize, NewCode), Failure> {
    let device = scene.new_device()?;
    let (exchange, shown) = match way {
        Way::Conveyed(kind) => {
            let shown = scene.shows(device, kind)?;
            (scene.is_taken((&["MS-006"], "3.1"), from, &shown.conveyed())?, shown)
        }
        Way::Obtained => scene.is_issued(&["MS-008"], from)?,
    };
    Ok((exchange, device, shown))
}

/// What the host has to say of a code that the requester brought in this way.
fn origin_in(scene: &Scene, way: Way) -> Result<(Vec<u8>, cpb_code_means), Failure> {
    let means = match way {
        Way::Conveyed(_) => cpb_code_means::CPB_CODE_MEANS_CONVEYED,
        Way::Obtained => cpb_code_means::CPB_CODE_MEANS_OBTAINED,
    };
    Ok((scene.stand.reference(REQUESTER)?, means))
}

/// The host knows who brought the code of a new device for as long as it holds the admission request, through restarts, and
/// says that the code awaits the decision; what the group owner then decides is no longer undecided.
///
/// Requirement: MP-007
/// Requirement: MS-013
/// Requirement: MS-026
/// Requirement: ML-002
/// Requirement: ML-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn the_host_remembers_who_brought_a_device() -> Result<(), Failure> {
    let test = test_name!("the_host_remembers_who_brought_a_device");
    let remembered = (["MP-007", "MS-013", "MS-026", "ML-036"].as_slice(), "3.3, 4.3, B");
    for way in ways()? {
        for admitted in [true, false] {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (exchange, device, shown) = bring_code(&mut scene, REQUESTER, way)?;
            scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
            let expected = Some(origin_in(&scene, way)?);
            for restarts in 0..3 {
                if restarts > 0 {
                    scene.stand.restart(HOST)?;
                }
                let origin = scene.origin_of(device)?;
                scene.stand.check_membership(
                    remembered.0,
                    remembered.1,
                    &format!("after {restarts} restarts the host knows who brought the code: {way:?}"),
                    &format!("{origin:02x?}"),
                    origin == expected,
                )?;
                scene.is_in_state(remembered, REQUESTER, exchange, &[state::AWAITING_DECISION])?;
                scene.is_in_state((&["MS-011"], "3.3"), OTHER, exchange, &[state::UNKNOWN])?;
                scene.stand.next_group_state(&[])?;
            }
            let decided = if admitted {
                scene.admits()?;
                state::ADMITTED
            } else {
                scene.refuses(device)?;
                state::REFUSED
            };
            let allowed = [decided, state::UNKNOWN];
            scene.is_in_state((&["ML-003", "ML-004"], "3.3"), REQUESTER, exchange, &allowed)?;
            scene.stand.restart(HOST)?;
            scene.is_in_state((&["ML-003", "ML-004"], "3.3"), REQUESTER, exchange, &allowed)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A loss of power at the record with which the core of the host stores a new device. Each leaves the host with the
/// records the core asked for before that moment and no other.
const LOSSES: [StoreFault; 2] =
    [StoreFault::PowerLostAfter, StoreFault::FailsYetIsCarriedOutAndPowerIsLost { after: 0 }];

/// The power of the host fails as soon as its core has written the new device that waits for the group owner, for a code of
/// each kind: after the restart the host knows who brought the code, and how, says that it awaits the decision, and takes no
/// other code of the requester before that. It gave its application no record to store for it.
///
/// Requirement: MP-007
/// Requirement: MS-013
/// Requirement: MS-024
/// Requirement: MS-026
/// Requirement: MS-039
/// Requirement: ML-036
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn who_brought_a_device_is_stored_with_it() -> Result<(), Failure> {
    let test = test_name!("who_brought_a_device_is_stored_with_it");
    let known = (["MP-007", "MS-013", "MS-026", "MS-039", "ML-036"].as_slice(), "3.3, 4.3, B");
    for way in ways()? {
        for fault in LOSSES {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (exchange, device, shown) = bring_code(&mut scene, REQUESTER, way)?;
            let devices = vec![scene.stand.group.host.device];
            let kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
            scene.stand.world.planned_record_fault = Some(RecordFault { devices, kind, is_deletion: false, fault });
            scene.begins(device, &shown)?;
            let met = scene.stand.world.met_fault.is_some();
            let given = scene.stand.membership_host(HOST)?.records_given().len();
            scene.stand.restart(HOST)?;
            let (origin, expected) = (scene.origin_of(device)?, Some(origin_in(&scene, way)?));
            scene.stand.check_membership(
                known.0,
                known.1,
                &format!(
                    "{way:?}, {fault}: the host knows who brought the code, and had no record of its own to store"
                ),
                &format!("the power failed: {met}; {given} records; {origin:02x?}"),
                met && given == 0 && origin == expected,
            )?;
            scene.is_in_state(known, REQUESTER, exchange, &[state::AWAITING_DECISION])?;
            scene.is_in_state((&["MS-011"], "3.3"), OTHER, exchange, &[state::UNKNOWN])?;
            let next = MembershipBody::Issue.write();
            scene.is_refused((&["MS-024", "ML-012"], "4.2"), REQUESTER, &next, code::BUSY)?;
            scene.admits()?;
            let decided = [state::ADMITTED, state::UNKNOWN];
            scene.is_in_state((&["ML-003"], "3.3"), REQUESTER, exchange, &decided)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// The host answers `convey_code` and `issue_code` while its application has stored nothing yet, and opens the code.
///
/// Requirement: MS-006
/// Requirement: MS-008
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_code_waits_for_no_record() -> Result<(), Failure> {
    let test = test_name!("a_code_waits_for_no_record");
    for way in ways()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let host = scene.stand.membership_host(HOST)?;
        host.set_storing(Storing::Waits);
        // The record of the requester itself waits, too.
        scene.asks(REQUESTER, &MembershipBody::Leave)?;
        let (exchange, device, shown) = bring_code(&mut scene, REQUESTER, way)?;
        scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
        scene.is_in_state((&["ML-002"], "3.3"), REQUESTER, exchange, &[state::AWAITING_DECISION])?;
        let given = host.records_given().len();
        let (observed, is_right) = (format!("{given} records"), given == 1);
        scene.stand.check_membership(&["MP-012"], "5.2", "a record of the leaving alone", &observed, is_right)?;
        scene.stand.answer_records(HOST, true)?;
        scene.stand.finish()?;
    }
    Ok(())
}

/// How the code that a group member conveyed is closed before the same code comes to the host another way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    AtRestart,
    ByPerson,
    AfterItsTime,
    ByLaterCode,
}

/// How the same code comes to the host again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Again {
    /// A person enters it there, and the application keeps this note with it.
    Entered(&'static [u8]),
    /// Another group member conveys it.
    Conveyed,
}

/// A code that a group member conveyed is closed, and the same code comes to the host again: entered on it, or conveyed by
/// another group member. The host never says that the first one brought the new device, and of a code entered on the host it
/// names nobody, whether its application kept a note of its own or none.
///
/// Requirement: MP-007
/// Requirement: MP-008
/// Requirement: MP-009
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn who_brought_a_code_in_vain_did_not_bring_the_device() -> Result<(), Failure> {
    let test = test_name!("who_brought_a_code_in_vain_did_not_bring_the_device");
    let ways = [Again::Entered(&[]), Again::Entered(b"entered at the panel of the host"), Again::Conveyed];
    let ends = [Closed::AtRestart, Closed::ByPerson, Closed::AfterItsTime, Closed::ByLaterCode];
    for (kind, closed) in code_kinds()?.into_iter().flat_map(|kind| ends.map(|closed| (kind, closed))) {
        for (again, restarts) in ways.into_iter().flat_map(|again| [(again, false), (again, true)]) {
            let mut scene = Scene::plain(test, SEED, roomy_host())?;
            let (device, shown) = scene.device_with_code(kind)?;
            let in_vain = scene.is_taken((&["MS-006"], "3.1"), REQUESTER, &shown.conveyed())?;
            match closed {
                Closed::AtRestart => scene.stand.restart(HOST)?,
                Closed::ByPerson => {
                    scene.a_person_closes_the_last_code()?;
                }
                Closed::AfterItsTime => scene.passes(CODE_SECONDS)?,
                Closed::ByLaterCode => {
                    scene.is_issued(&["MS-023"], REQUESTER)?;
                }
            }
            let expected = match again {
                Again::Entered(note) => {
                    scene.a_person_enters(&shown, note)?;
                    None
                }
                Again::Conveyed => {
                    scene.is_taken((&["MS-006"], "3.1"), OTHER, &shown.conveyed())?;
                    Some(scene.stand.reference(OTHER)?)
                }
            };
            scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
            if restarts {
                scene.stand.restart(HOST)?;
            }
            let origin = scene.origin_of(device)?.map(|(member, _)| member);
            let note = scene.admission_request_of(device)?.code_note;
            let is_kept = match again {
                Again::Entered(own) => note == own,
                Again::Conveyed => true,
            };
            scene.stand.check_membership(
                &["MP-007", "MP-008", "MP-009"],
                "4.3",
                &format!(
                    "{kind:?}, closed {closed:?}, then {again:?}, then a restart: {restarts}: the host does not name the one \
                     who conveyed the code in vain, and a note of its application is as it was"
                ),
                &format!("{origin:02x?}, where {expected:02x?} brought it; the note {note:02x?}"),
                origin == expected && is_kept,
            )?;
            let ended = [state::REVOKED, state::EXPIRED, state::UNKNOWN];
            scene.is_in_state((&["ML-008"], "3.3"), REQUESTER, in_vain, &ended)?;
            scene.stand.finish()?;
        }
    }
    Ok(())
}

/// A note names the one who brought the code only if the host wrote it: none that is cut short or made longer does, no text of
/// an application and none of one byte again and again. The host gives each of its two notes another means.
///
/// Requirement: MP-008
/// Requirement: MP-009
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_note_of_another_application_names_nobody() -> Result<(), Failure> {
    const LONGEST: usize = CPB_MAX_CODE_NOTE_LENGTH as usize;
    let test = test_name!("a_note_of_another_application_names_nobody");
    for way in ways()? {
        let mut scene = Scene::plain(test, SEED, roomy_host())?;
        let (_, device, shown) = bring_code(&mut scene, REQUESTER, way)?;
        scene.opens((&["MS-005"], "3.1"), device, &shown, true)?;
        let note = scene.admission_request_of(device)?.code_note;
        let (status, member, means) = read_code_note(&note)?;
        scene.stand.check_membership(
            &["MP-007"],
            "4.3",
            "the note of the host is read",
            &format!("{status:?}: {member:02x?}, {means:?}"),
            status == OK && (member, means) == origin_in(&scene, way)?,
        )?;
        let cut = (0..note.len()).filter_map(|length| note.get(..length).map(<[u8]>::to_vec));
        let longer = (note.len().saturating_add(1)..=LONGEST.saturating_add(1)).map(|length| {
            let mut longer = note.clone();
            longer.resize(length, 0);
            longer
        });
        let texts = ["entered at the panel", "Membership Request", "1"].map(|text| text.as_bytes().to_vec());
        let the_same_bytes =
            [0, 1, u8::MAX].into_iter().flat_map(|byte| (1..=LONGEST).map(move |length| vec![byte; length]));
        for other in cut.chain(longer).chain(texts).chain(the_same_bytes) {
            let (status, ..) = read_code_note(&other)?;
            scene.stand.check_membership(
                &["MP-008", "MP-009"],
                "4.3",
                &format!("{way:?}: {other:02x?} is no note of the host"),
                &format!("{status:?}"),
                status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_EMPTY,
            )?;
        }
        scene.stand.finish()?;
    }
    Ok(())
}

/// A host has room for the group members its application said: one more that is leaving hears an error, and nobody takes it for
/// recorded.
///
/// Requirement: MP-012
/// Requirement: MS-017
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_host_without_room_records_no_leaving() -> Result<(), Failure> {
    let test = test_name!("a_host_without_room_records_no_leaving");
    let setup = HostSetup { max_members: 1, ..roomy_host() };
    let mut scene = Scene::with(test, SEED, Some(as_host(setup)), vec![None, None])?;
    let (requester, other) = (scene.stand.reference(REQUESTER)?, scene.stand.reference(OTHER)?);
    scene.stand.allow(HOST, &requester, true, true)?;
    let host = scene.stand.membership_host(HOST)?;
    let status = host.allow(&other, true, true)?;
    let refused = status == Status::CPB_PROTOCOLS_STATUS_NO_ROOM;
    scene.stand.check_membership(&[], "4.1", "there is no room for another", &format!("{status:?}"), refused)?;
    let (_, answers) = scene.asks(OTHER, &MembershipBody::Leave)?;
    let (records, notices) = (host.records().len(), host.take_notices());
    scene.stand.check_membership(
        &["MP-012", "MS-017"],
        "3.4, 5.2",
        "the device hears that the host is busy, and is not recorded",
        &format!("{}; {records} records; {notices:02x?}", told(&answers)),
        code_of(&answers) == Some(code::BUSY) && records == 0 && notices.is_empty(),
    )?;
    scene.is_taken((&["MS-017"], "3.4"), REQUESTER, &MembershipBody::Leave)?;
    scene.stand.finish()
}
