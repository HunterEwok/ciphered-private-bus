// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The devices of a group in every cipher suite of the build, whose calls leave no secret on the stack.

#![allow(unsafe_code, reason = "the test calls the exported functions with the pointers it makes")]

use core::slice;
use std::collections::HashSet;

use cpb::codec::{CipherSuite, REGISTERED_SUITES};
use cpb::crypto::suite_crypto;
use cpb::device::names::{KeyLocation, RecordKind, Role};
use cpb::device::transmit::DESTINATION_APPLICATION;
use cpb::owner_key::{owner_key_pair_lengths, owner_key_seed_length, owner_signature_length};
use cpb::status::Status;

use super::unit_watching::{Left, Piece, Seen, make_public, on_own_stack, secrets, watch};
use crate::core_api::*;
use crate::device_tests::*;
use crate::host_api::{cpb_core_cancel_suspension, cpb_core_certify_group_state, cpb_core_suspend_member};
use crate::made_group_tests::*;
use crate::manage_api::{
    cpb_core_draft_begin, cpb_core_draft_remove_member, cpb_core_sign_group_closure, cpb_core_take_group_copy,
    cpb_core_update_owner_key,
};
use crate::manage_tests::life::sign;
use crate::owner_key_api::{cpb_make_owner_key_pair, cpb_make_owner_key_pair_from_seed, cpb_sign_with_owner_key};
use crate::repeated_announcement_tests::type_short_code;
use crate::session_api::{Transmit, cpb_core_poll_transmit};
use crate::transfer_api::{cpb_core_open_transfer, cpb_core_send_data};

/// The device bootstrapped with a short code.
const THIRD: usize = 2;
/// The room of each core for what the test drives.
const LIMITS: CoreLimits = CoreLimits {
    kept_owner_key_updates: KEPT_UPDATES,
    max_hosted_epochs: KEPT_UPDATES,
    max_admission_requests: 1,
    max_bootstrapping_codes: 1,
    ..GROUP_LIMITS
};
/// The owner key updates that each core keeps: that of the test, and one more that a host leaves to the device that
/// takes its group copy.
const KEPT_UPDATES: u32 = 2;
/// The name of each new device, and the lines that they get.
const NAME: &[u8] = b"kitchen lamp";
const OTHER_LINE: u16 = 1;
const THIRD_LINE: u16 = 2;
/// The first bytes of the candidates of the owner key, and of the recovery keys of the first epoch and of the next.
const OWNER_KEYS: [u8; 3] = [0x20, 0x28, 0x30];
/// The epoch after the change of the owner key.
const NEXT_EPOCH: u16 = 1;
/// The application protocol and the length of the transfer, and how many of its packets are sent.
const PROTOCOL: u16 = 9;
const TRANSFER_LENGTH: u32 = 128;
const PACKETS: core::ops::RangeInclusive<u32> = 1..=3;
const PAYLOAD: &[u8] = b"payload of a transfer";
/// Random bytes of the group owner, and the byte of a seed, which is a private key in every suite.
const OWNER_RANDOM: [u8; 48] = [0x77; 48];
const SEED_BYTE: u8 = 0x21;

/// The devices of one suite: what the calls of each operation left of what their cores held, and what of it
/// everyone may know.
struct Life {
    suite: CipherSuite,
    left: Vec<(&'static str, HashSet<Piece>)>,
    public: Vec<Vec<u8>>,
}

impl Life {
    /// Keeps what the calls of `operation` left and made public.
    fn keep(&mut self, operation: &'static str, seen: Seen) {
        assert!(!seen.left.is_empty(), "{:?}, {operation}: no call was watched", self.suite);
        self.left.push((operation, seen.left.iter().flat_map(Left::held_pieces).collect()));
        self.public.extend(seen.public);
    }

    /// Checks that no call left anything but what was public or has become so.
    fn check(&self) {
        for (operation, pieces) in &self.left {
            let secrets = secrets(pieces, &self.public);
            assert!(secrets.is_empty(), "{:?}, {operation} left {secrets:02x?}", self.suite);
        }
    }

    /// Does `work`, calls that each work with secrets.
    fn erases<T>(&mut self, operation: &'static str, work: impl FnOnce() -> T) -> T {
        let (answer, seen) = watch(work);
        for left in &seen.left {
            assert!(left.is_erased(), "{:?}, {operation}: {:?}", self.suite, left.zeros);
        }
        self.keep(operation, seen);
        answer
    }

    /// Does `work`, calls of which some work with secrets and others, such as one that asks for the next record when
    /// there is none, do not.
    fn erases_some<T>(&mut self, operation: &'static str, work: impl FnOnce() -> T) -> T {
        let (answer, seen) = watch(work);
        assert!(seen.left.iter().any(Left::is_erased), "{:?}, {operation}: nothing is erased", self.suite);
        self.keep(operation, seen);
        answer
    }

    /// Does `work`, a call without a core that works with a secret.
    fn erases_without_core(&self, operation: &str, work: impl FnOnce() -> u32) {
        let (answer, left) = on_own_stack(work);
        assert_eq!(status(answer), Status::Ok, "{:?}, {operation}", self.suite);
        assert!(left.is_erased(), "{:?}, {operation}: {:?}", self.suite, left.zeros);
    }

    /// Carries the messages of `devices`.
    fn settle(&mut self, operation: &'static str, devices: &[Device]) {
        let ((), seen) = watch(|| settle_whole(devices));
        self.keep(operation, seen);
    }

    /// The host takes the new device whose request it holds into the group.
    fn admit(&mut self, devices: &[Device], line: u16) {
        let host = &devices[HOST];
        let number = code_number_of_request(host);
        let keys = owner_keys(self.suite, OWNER_KEYS);
        self.erases_some("the host takes a device into the group", || {
            // SAFETY: the core is live.
            ok(unsafe { cpb_core_draft_begin(host.core) });
            add_line(host, &number, NAME, line);
            approve(host, &keys);
        });
        self.settle("the group takes a group state", devices);
    }
}

/// The group owner makes keys and signs, without a core.
fn work_of_the_group_owner(life: &Life) {
    let suite = u32::from(life.suite.value());
    let lengths = owner_key_pair_lengths(suite).unwrap();
    let (mut private, mut public) = (vec![0; lengths.private_key], vec![0; lengths.public_key]);
    let mut signature = vec![0; owner_signature_length(suite).unwrap()];
    let seed = vec![SEED_BYTE; owner_key_seed_length(suite).unwrap()];
    let (mut first, mut second) = (0, 0);
    // SAFETY: every pointer is to values of the test, here and below.
    life.erases_without_core("an owner key pair from a seed", || unsafe {
        cpb_make_owner_key_pair_from_seed(
            suite,
            seed.as_ptr(),
            seed.len(),
            private.as_mut_ptr(),
            private.len(),
            &raw mut first,
            public.as_mut_ptr(),
            public.len(),
            &raw mut second,
        )
    });
    // SAFETY: as above.
    life.erases_without_core("an owner key pair", || unsafe {
        cpb_make_owner_key_pair(
            suite,
            OWNER_RANDOM.as_ptr(),
            OWNER_RANDOM.len(),
            private.as_mut_ptr(),
            private.len(),
            &raw mut first,
            public.as_mut_ptr(),
            public.len(),
            &raw mut second,
        )
    });
    // SAFETY: as above.
    life.erases_without_core("a signature of the group owner", || unsafe {
        cpb_sign_with_owner_key(
            suite,
            private.as_ptr(),
            private.len(),
            OWNER_RANDOM.as_ptr(),
            OWNER_RANDOM.len(),
            PAYLOAD.as_ptr(),
            PAYLOAD.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &raw mut first,
        )
    });
}

/// A device takes back its records, the device key and the random seed among them, and starts a session.
fn restart(life: &mut Life) {
    let suite = u32::from(life.suite.value());
    let before = fresh_device(life.suite, OTHER, KeyLocation::InLibrary, LIMITS);
    let mut records = Vec::new();
    for answer in [Status::SeedNotStored, Status::Ok] {
        // SAFETY: the core is live, here and below.
        let made = life.erases("a device key", || unsafe { cpb_core_generate_device_key(before.core, suite) });
        assert_eq!(status(made), answer);
        records.extend(life.erases_some("the records of a device key", || written_records(before.core)));
    }
    let after = fresh_device(life.suite, OTHER, KeyLocation::InLibrary, LIMITS);
    for (kind, bytes) in &records {
        let length = u64::try_from(bytes.len()).unwrap();
        // SAFETY: as above, and the bytes are the test's.
        let given = life.erases("a record given back", || unsafe {
            cpb_core_load_record(after.core, *kind, 0, length, 0, bytes.as_ptr(), bytes.len())
        });
        ok(given);
    }
    // SAFETY: as above.
    ok(life.erases("a session", || unsafe { cpb_core_start_session(after.core, TIME) }));
}

/// A transfer of the host to `receiver`: what its packets leave.
fn send_a_transfer(life: &mut Life, devices: &[Device], receiver: usize) {
    let (host, to) = (devices[HOST].core, devices[receiver].reference);
    let mut number = 0;
    // SAFETY: the core is live and every pointer is to a value of the test, here and below.
    let (opened, seen) = watch(|| unsafe {
        cpb_core_open_transfer(host, TIME, &raw const to, TRANSFER_LENGTH, PROTOCOL, &raw mut number)
    });
    ok(opened);
    life.keep("a transfer opened", seen);
    life.settle("the setup packet of a transfer", devices);
    for packet in PACKETS {
        // SAFETY: as above.
        let (sent, seen) = watch(|| unsafe {
            cpb_core_send_data(host, TIME, &raw const to, number, packet, false, PAYLOAD.as_ptr(), PAYLOAD.len())
        });
        ok(sent);
        life.keep("a packet given", seen);
        life.settle("a packet of a transfer", devices);
    }
}

/// The host suspends `member`, and lifts the suspension.
fn suspend_and_lift(life: &mut Life, devices: &[Device], member: usize) {
    let (host, suspended) = (devices[HOST].core, devices[member].reference);
    life.erases_some("the host suspends a device", || {
        // SAFETY: the core is live and the reference is the test's, here and below.
        ok(unsafe { cpb_core_suspend_member(host, TIME, &raw const suspended) });
        store_all(host);
    });
    life.settle("the group takes a suspension", devices);
    assert!(state_of(devices[member].core).suspended);
    life.erases_some("the host lifts a suspension", || {
        // SAFETY: as above.
        unsafe {
            ok(cpb_core_cancel_suspension(host, TIME, &raw const suspended));
            ok(cpb_core_certify_group_state(host, TIME));
        }
        store_all(host);
    });
    life.settle("the group takes the end of a suspension", devices);
    assert!(!state_of(devices[member].core).suspended);
}

/// The group owner changes the owner key on the host, and `member` learns of it from a group copy.
fn change_the_owner_key(life: &mut Life, devices: &[Device], member: usize, keys: &[(Vec<u8>, Vec<u8>)]) {
    let [(_, _), (_, recovery), (_, next)] = keys else { panic!("the change needs two recovery keys") };
    let (host, member) = (devices[HOST].core, devices[member].core);
    let records = life.erases_some("a change of the owner key", || {
        // SAFETY: the core is live and the bytes are the test's, here and below.
        ok(unsafe {
            cpb_core_update_owner_key(host, TIME, recovery.as_ptr(), recovery.len(), next.as_ptr(), next.len())
        });
        store_all(host);
        sign(host, keys);
        written_records(host)
    });
    let is_copy = |(kind, _): &(u32, Vec<u8>)| *kind == RecordKind::GroupCopy.value();
    let (_, copy) = records.into_iter().rfind(is_copy).unwrap();
    let length = u64::try_from(copy.len()).unwrap();
    life.erases_some("a group copy", || {
        // SAFETY: as above.
        ok(unsafe {
            cpb_core_take_group_copy(member, TIME, length, 0, copy.as_ptr(), copy.len(), next.as_ptr(), next.len())
        });
        store_all(member);
        poll_all(member);
    });
    assert_eq!(state_of(member).epoch, NEXT_EPOCH);
    life.settle("the group takes a new owner key", devices);
}

/// The group owner closes the group on `host`, which gives the group closure to the application.
fn close(life: &mut Life, host: &Device, keys: &[(Vec<u8>, Vec<u8>)]) {
    let [(_, _), (_, _), (_, recovery)] = keys else { panic!("the closure needs the recovery key of the epoch") };
    life.erases_some("the closure of the group", || {
        // SAFETY: the core is live and the bytes are the test's.
        ok(unsafe { cpb_core_sign_group_closure(host.core, recovery.as_ptr(), recovery.len()) });
        sign(host.core, keys);
        let mut is_whole = false;
        while !is_whole {
            // SAFETY: plain data, filled by the call.
            let mut closure: Transmit = unsafe { core::mem::zeroed() };
            closure.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
            // SAFETY: the core is live and the structure is the test's.
            ok(unsafe { cpb_core_poll_transmit(host.core, &raw mut closure) });
            assert_eq!(closure.destination.kind, DESTINATION_APPLICATION);
            // SAFETY: the core lends the part until the next call into it.
            make_public(closure.offset, unsafe { slice::from_raw_parts(closure.part.bytes, closure.part.length) });
            let end = closure.offset.checked_add(u64::try_from(closure.part.length).unwrap()).unwrap();
            is_whole = end == closure.message_length;
        }
    });
}

#[test]
fn no_call_leaves_a_secret_on_the_stack() {
    for suite in REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()) {
        let mut life = Life { suite, left: Vec::new(), public: Vec::new() };
        work_of_the_group_owner(&life);
        restart(&mut life);

        let mut devices = Vec::from([HOST, OTHER].map(|place| device_with_key(suite, place, LIMITS)));
        life.public.extend(devices.iter().map(|device| device.reference.bytes.to_vec()));
        let keys = owner_keys(suite, OWNER_KEYS);
        life.erases_some("a group", || make_group(suite, &devices[HOST], &keys));
        life.erases("a bootstrapping code", || begin_with_long_code(&devices[HOST], &devices[OTHER], NAME));
        life.settle("a bootstrapping", &devices);
        life.admit(&devices, OTHER_LINE);
        send_a_transfer(&mut life, &devices, OTHER);
        suspend_and_lift(&mut life, &devices, OTHER);

        if suite.lengths().short_code_digits.is_some() {
            let third = device_with_key(suite, THIRD, LIMITS);
            life.public.push(third.reference.bytes.to_vec());
            devices.push(third);
            life.erases_some("a short code", || type_short_code(suite, &devices[HOST], &devices[THIRD]));
            life.settle("a bootstrapping with a short code", &devices);
            life.admit(&devices, THIRD_LINE);
        }

        change_the_owner_key(&mut life, &devices, OTHER, &keys);
        let (host, removed) = (&devices[HOST], devices[OTHER].reference);
        life.erases_some("the host removes a device", || {
            // SAFETY: the core is live and the reference is the test's.
            unsafe {
                ok(cpb_core_draft_begin(host.core));
                ok(cpb_core_draft_remove_member(host.core, &raw const removed));
            }
            approve(host, &keys);
        });
        // The host tells a removed device so when that device begins a session.
        // SAFETY: the core is live.
        ok(life.erases("a session again", || unsafe { cpb_core_start_session(devices[OTHER].core, TIME) }));
        life.settle("a device stops", &devices);
        assert_eq!(state_of(devices[OTHER].core).role, Role::Stopped.value());
        close(&mut life, host, &keys);
        life.check();
        for device in &devices {
            // SAFETY: the core is live.
            life.erases_without_core("a core is wiped", || unsafe { cpb_core_wipe(device.core) });
        }
    }
}
