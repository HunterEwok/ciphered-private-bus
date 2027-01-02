// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the group owner, called as a C program calls them: with null pointers, on a wiped core
//! and on one outside any group, and from the creation of a group to a change of its host.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ptr::{null, null_mut};

use cpb::device::log::MAX_HASH_LENGTH;
use cpb::device::names::{GroupStateSource, KeyLocation};
use cpb::status::Status;

use crate::core_api::*;
use crate::core_tests::{START_TIME, add_entropy, config, make_core, set_external_key, store_all, suite_values};
use crate::manage_api::*;

/// A number of bytes that a null pointer cannot have.
const SOME_LENGTH: usize = 4;
/// A line index before a call writes it.
const UNWRITTEN: u16 = 0x5A5A;

/// An empty `cpb_admission_request` of the first minor version.
fn empty_request() -> AdmissionRequestFields {
    let none = LentBytes { bytes: null(), length: 0 };
    AdmissionRequestFields {
        struct_size: u32::try_from(size_of::<AdmissionRequestFields>()).unwrap(),
        device: KeyReferenceFields { length: 0, bytes: [0; MAX_HASH_LENGTH] },
        device_key: none,
        proposed_display_name: none,
        code_number: none,
        code_note: none,
    }
}

/// The functions that read a group state.
const READINGS: usize = 3;

/// An empty `cpb_group_state` of the first minor version.
fn empty_group_state() -> GroupStateFields {
    GroupStateFields {
        struct_size: u32::try_from(size_of::<GroupStateFields>()).unwrap(),
        epoch: 0,
        group_state_number: 0,
        application_data_hash: ApplicationDataHashFields { length: 0, bytes: [0; MAX_HASH_LENGTH] },
        group_name: LentBytes { bytes: null(), length: 0 },
        line_count: 0,
        max_session_lifetime: 0,
    }
}

/// An empty `cpb_permission_run` of the first minor version.
fn empty_run() -> PermissionRunFields {
    PermissionRunFields {
        struct_size: u32::try_from(size_of::<PermissionRunFields>()).unwrap(),
        allowed: false,
        receiver_count: 0,
    }
}

/// An empty `cpb_group_state_line` of the first minor version.
fn empty_line() -> GroupStateLineFields {
    GroupStateLineFields {
        struct_size: u32::try_from(size_of::<GroupStateLineFields>()).unwrap(),
        device: KeyReferenceFields { length: 0, bytes: [0; MAX_HASH_LENGTH] },
        display_name: LentBytes { bytes: null(), length: 0 },
        is_host: false,
    }
}

/// What the functions that read a group state answer on `core` for `source`.
fn reading(core: *const CoreHandle, source: u32) -> [Status; READINGS] {
    let (mut state, mut line, mut run) = (empty_group_state(), empty_line(), empty_run());
    // SAFETY: a core of the test or null, and structures of the test of the sizes they state.
    let answers = unsafe {
        [
            cpb_core_get_group_state(core, source, &raw mut state),
            cpb_core_get_group_state_line(core, source, 0, &raw mut line),
            cpb_core_get_permissions(core, source, 0, 0, &raw mut run),
        ]
    };
    answers.map(|value| Status::from_value(value).unwrap())
}

/// A reference of a device no group names.
fn unknown_device() -> KeyReferenceFields {
    let length = u8::try_from(MAX_HASH_LENGTH).unwrap();
    KeyReferenceFields { length, bytes: [1; MAX_HASH_LENGTH] }
}

/// What each function of the group owner answers on `core`, in the order of the header: with arguments
/// that are null where a pointer may not be, and with ones that are not.
fn answers(core: *mut CoreHandle) -> [Vec<Status>; 2] {
    let suite = suite_values()[0];
    let (bytes, name) = ([1_u8; SOME_LENGTH], b"name");
    let (mut request, device) = (empty_request(), unknown_device());
    let mut index = UNWRITTEN;
    let index = &raw mut index;
    let (at, few) = (bytes.as_ptr(), bytes.len());
    // SAFETY: a core of the test or null, and pointers that are null or to values of the test.
    let (refused, given) = unsafe {
        (
            vec![
                cpb_core_create_group(core, suite, null(), few, at, few),
                cpb_core_create_group(core, suite, at, few, null(), few),
                cpb_core_take_group_copy(core, START_TIME, 1, 0, null(), few, at, few),
                cpb_core_take_group_copy(core, START_TIME, 1, 0, at, few, null(), few),
                cpb_core_get_admission_request(core, 0, null_mut()),
                cpb_core_drop_admission_request(core, null(), few),
                cpb_core_draft_add_member(core, null(), few, name.as_ptr(), name.len(), index),
                cpb_core_draft_add_member(core, null(), 0, null(), few, index),
                cpb_core_draft_add_member(core, null(), 0, name.as_ptr(), name.len(), null_mut()),
                cpb_core_draft_remove_member(core, null()),
                cpb_core_draft_find_member(core, null(), index),
                cpb_core_draft_find_member(core, &raw const device, null_mut()),
                cpb_core_draft_set_group_name(core, null(), few),
                cpb_core_draft_set_application_data_hash(core, null(), few),
                cpb_core_approve_draft(core, START_TIME, null(), few),
                cpb_core_update_owner_key(core, START_TIME, null(), few, at, few),
                cpb_core_update_owner_key(core, START_TIME, at, few, null(), few),
                cpb_core_sign_group_closure(core, null(), few),
            ],
            vec![
                cpb_core_get_admission_request(core, 0, &raw mut request),
                cpb_core_drop_admission_request(core, at, few),
                cpb_core_draft_begin(core),
                cpb_core_draft_add_member(core, null(), 0, name.as_ptr(), name.len(), index),
                cpb_core_draft_remove_member(core, &raw const device),
                cpb_core_draft_find_member(core, &raw const device, index),
                cpb_core_draft_set_permissions(core, 0, 0, 1, true),
                cpb_core_draft_set_session_lifetime(core, 1),
                cpb_core_draft_set_group_name(core, name.as_ptr(), name.len()),
                cpb_core_draft_set_application_data_hash(core, at, few),
                cpb_core_approve_draft(core, START_TIME, at, few),
                cpb_core_update_owner_key(core, START_TIME, at, few, at, few),
                cpb_core_sign_group_closure(core, at, few),
            ],
        )
    };
    // SAFETY: the index of the test, which outlives the calls.
    assert_eq!(unsafe { index.read() }, UNWRITTEN, "no call that fails writes a line index");
    [refused, given].map(|values| values.into_iter().map(|value| Status::from_value(value).unwrap()).collect())
}

/// `status` in a build with the host part, and else `CPB_STATUS_NOT_BUILT`.
fn built(status: Status) -> Status {
    if cfg!(feature = "host") { status } else { Status::NotBuilt }
}

/// Checks that every one of `statuses` is `expected`.
fn assert_all(statuses: &[Status], expected: Status) {
    assert!(statuses.iter().all(|status| *status == expected), "not {expected:?}: {statuses:?}");
}

#[test]
fn each_function_refuses_a_null_core_a_null_argument_and_a_device_that_does_not_manage_the_group() {
    for statuses in answers(null_mut()) {
        assert_all(&statuses, built(Status::InvalidArgument));
    }
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    add_entropy(handle);
    set_external_key(handle);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Ok.value());
    store_all(handle);
    let [refused, given] = answers(handle);
    assert_all(&refused, built(Status::InvalidArgument));
    assert_all(&given, built(Status::NotHost));
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_wipe(handle) }, Status::Ok.value());
    for statuses in answers(handle) {
        assert_all(&statuses, built(Status::WrongState));
    }
    drop(memory);
}

#[test]
fn reading_a_group_state_refuses_what_it_cannot_take_and_a_core_that_holds_none() {
    let sources = GroupStateSource::ALL.map(GroupStateSource::value);
    for source in sources {
        assert_eq!(reading(null(), source), [built(Status::InvalidArgument); READINGS]);
    }
    let suites = suite_values();
    let (memory, handle) = make_core(&config(&suites, KeyLocation::External));
    add_entropy(handle);
    set_external_key(handle);
    // SAFETY: a live core.
    assert_eq!(unsafe { cpb_core_start_session(handle, START_TIME) }, Status::Ok.value());
    store_all(handle);
    // A device outside any group holds no group state, whichever one is asked for.
    for source in sources {
        assert_eq!(reading(handle, source), [built(Status::WrongState); READINGS]);
    }
    let hosted = GroupStateSource::Hosted.value();
    for unknown in [NO_SOURCE, AFTER_THE_SOURCES, u32::MAX] {
        assert_eq!(reading(handle, unknown), [built(Status::InvalidArgument); READINGS]);
    }
    let (mut state, mut line, mut run) = (empty_group_state(), empty_line(), empty_run());
    state.struct_size -= 1;
    line.struct_size -= 1;
    run.struct_size -= 1;
    // SAFETY: a live core, and pointers that are null or to structures of the test.
    let refused = unsafe {
        [
            cpb_core_get_group_state(handle, hosted, null_mut()),
            cpb_core_get_group_state_line(handle, hosted, 0, null_mut()),
            cpb_core_get_permissions(handle, hosted, 0, 0, null_mut()),
            cpb_core_get_group_state(handle, hosted, &raw mut state),
            cpb_core_get_group_state_line(handle, hosted, 0, &raw mut line),
            cpb_core_get_permissions(handle, hosted, 0, 0, &raw mut run),
        ]
    };
    assert_all(&refused.map(|value| Status::from_value(value).unwrap()), built(Status::InvalidArgument));
    drop(memory);
}

/// Values of `cpb_group_state_source` that name no group state: the one before the first and the one after the
/// last.
const NO_SOURCE: u32 = 0;
const AFTER_THE_SOURCES: u32 = 4;

#[cfg(all(feature = "host", feature = "key-in-library"))]
pub(crate) mod life {
    use core::ffi::CStr;
    use core::slice;

    use cpb::codec::{CipherSuite, MESSAGE_HEADER_LENGTH, MessageKind};
    use cpb::crypto::{Signer, SuiteCrypto, suite_crypto};
    use cpb::device::events::EVENT_KIND_GROUP_STATE_ACCEPTED;
    use cpb::device::names::{RecordKind, Role};
    use cpb::device::transmit::DESTINATION_APPLICATION;

    use super::*;
    use crate::core_tests::{ENTROPY_LENGTH, Memory, empty_state, first_suite};
    use crate::session_api::{
        SignatureRequestFields, Transmit, cpb_core_poll_signature_request, cpb_core_poll_transmit,
        cpb_core_supply_signature,
    };
    use crate::stack_tests::make_public;

    /// The devices a host of these tests holds lines of.
    const LINES: u32 = 2;
    /// The owner key updates it keeps: the fewest of a host.
    const UPDATES: u32 = 2;
    /// The parts a group copy is given in.
    const COPY_PART: usize = 100;
    /// The byte of the randomness of the owner signatures.
    const SIGNING_BYTE: u8 = 0x6B;
    /// The first bytes of the candidates of the keys of the group owner that a test gives: the confirming key of
    /// the first epoch, then the recovery key of each epoch.
    const OWNER_KEYS: [u8; 3] = [0x20, 0x28, 0x30];
    /// The first byte of the candidate of the owner key of the first epoch; each epoch after it has the next one.
    const FIRST_EPOCH_OWNER_KEY: u8 = 0x21;
    /// The epochs whose owner keys the tests have.
    const EPOCHS_WITH_OWNER_KEYS: u16 = 4;
    /// What the group owner signs in an approval: the owner key confirmation in the first one of an epoch, and
    /// the group state.
    const PURPOSE_CONFIRMATION: &str = "confirm the owner key of the epoch";
    const PURPOSE_GROUP_STATE: &str = "approve a group state";
    /// The label of the hash of a group state, and the bytes of a cipher suite and of an epoch in what is signed.
    const GROUP_STATE_LABEL: &[u8] = b"CPB group state";
    const CIPHER_SUITE_LENGTH: usize = 2;
    const EPOCH_LENGTH: usize = 2;
    /// The session lifetime of the group, in seconds.
    const LIFETIME: u32 = 600;
    /// The bytes of the application data hash of the group.
    const DATA_HASH_BYTE: u8 = 0xDA;
    /// A line no group of these tests has.
    const NO_LINE: u16 = 9;
    /// The random bytes of the two devices: another device key for each.
    const ENTROPY: [u8; 2] = [0x11, 0x22];

    /// The key pair whose candidate is of the bytes from `first` on.
    pub(crate) fn owner_key(crypto: &dyn SuiteCrypto, first: u8) -> (Vec<u8>, Vec<u8>) {
        let lengths = crypto.private_lengths().signature(Signer::Owner);
        let mut private = vec![0; lengths.private_key];
        let mut public = vec![0; crypto.suite().lengths().owner_key];
        let made = (first..=u8::MAX).any(|byte| {
            let candidate = vec![byte; lengths.candidate];
            crypto.signature_key_pair(Signer::Owner, &candidate, &mut private, &mut public).is_ok()
        });
        assert!(made);
        (private, public)
    }

    /// The owner key pair of `epoch` in the tests: another one in each epoch, and none of the keys that a test
    /// gives by its first byte.
    pub(crate) fn epoch_owner_key(crypto: &dyn SuiteCrypto, epoch: u16) -> (Vec<u8>, Vec<u8>) {
        owner_key(crypto, FIRST_EPOCH_OWNER_KEY.checked_add(u8::try_from(epoch).unwrap()).unwrap())
    }

    /// The group owner approves the draft of `core` at `now` with the owner key of its epoch.
    pub(crate) fn approve_draft(core: *mut CoreHandle, now: u64) {
        let mut state = empty_state();
        // SAFETY: a live core and a structure of the test of the size it states.
        ok(unsafe { cpb_core_get_state(core, &raw mut state) });
        let suite = u16::try_from(state.cipher_suite).ok().and_then(CipherSuite::from_value).unwrap();
        let (_, key) = epoch_owner_key(suite_crypto(suite).unwrap(), state.epoch);
        // SAFETY: a live core and bytes of the test.
        ok(unsafe { cpb_core_approve_draft(core, now, key.as_ptr(), key.len()) });
    }

    /// Answers the signature requests of an approval on `core`: that of the owner key confirmation first, in the
    /// first approval of an epoch, then that of the group state.
    pub(crate) fn sign_approval(core: *mut CoreHandle, keys: &[(Vec<u8>, Vec<u8>)]) {
        let purposes = sign(core, keys);
        let (state, confirmation) = purposes.split_last().unwrap();
        assert_eq!(state, PURPOSE_GROUP_STATE);
        assert!(confirmation.iter().eq(confirmation.first().filter(|first| *first == PURPOSE_CONFIRMATION)));
    }

    /// Checks that a call answered `CPB_STATUS_OK`.
    #[track_caller]
    fn ok(status: u32) {
        assert_eq!(Status::from_value(status), Some(Status::Ok));
    }

    /// A core that hosts, with a device key made in it from random bytes `entropy`.
    fn device(entropy: u8) -> (Memory, *mut CoreHandle) {
        let suites = suite_values();
        let mut config = config(&suites, KeyLocation::InLibrary);
        config.limits.max_hosted_members = LINES;
        config.limits.kept_owner_key_updates = UPDATES;
        config.limits.max_hosted_epochs = UPDATES;
        let (memory, handle) = make_core(&config);
        let entropy = [entropy; ENTROPY_LENGTH];
        // SAFETY: a live core and bytes of the test.
        ok(unsafe { cpb_core_add_entropy(handle, entropy.as_ptr(), entropy.len()) });
        // SAFETY: a live core.
        let waits = unsafe { cpb_core_generate_device_key(handle, suites[0]) };
        assert_eq!(waits, Status::SeedNotStored.value());
        store_all(handle);
        // SAFETY: a live core.
        ok(unsafe { cpb_core_generate_device_key(handle, suites[0]) });
        store_all(handle);
        (memory, handle)
    }

    /// The hash of the group state that `content` is signed for (format 10.4): it is no secret, since every device that
    /// holds the group state computes it.
    fn group_state_hash(suite: CipherSuite, content: &[u8]) -> Vec<u8> {
        let lengths = suite.lengths();
        let group = [CIPHER_SUITE_LENGTH, lengths.owner_key, EPOCH_LENGTH, lengths.hash];
        let state = &content[group.iter().sum()..];
        let label_length = [u8::try_from(GROUP_STATE_LABEL.len()).unwrap()];
        let state_length = u32::try_from(state.len()).unwrap().to_be_bytes();
        let mut hash = vec![0; lengths.hash];
        let parts: [&[u8]; 4] = [&label_length, GROUP_STATE_LABEL, &state_length, state];
        suite_crypto(suite).unwrap().hash(&parts, &mut hash).unwrap();
        hash
    }

    /// Answers every owner signature request of `core` with the key it names, one of `keys` or the owner key of
    /// an epoch; their purposes.
    pub(crate) fn sign(core: *mut CoreHandle, keys: &[(Vec<u8>, Vec<u8>)]) -> Vec<String> {
        let mut purposes = Vec::new();
        loop {
            // SAFETY: integers and pointers, for which zeros are values.
            let mut request: SignatureRequestFields = unsafe { core::mem::zeroed() };
            request.struct_size = u32::try_from(size_of::<SignatureRequestFields>()).unwrap();
            // SAFETY: a live core and a structure of the test of the size it states.
            let status = unsafe { cpb_core_poll_signature_request(core, &raw mut request) };
            if status == Status::Empty.value() {
                return purposes;
            }
            ok(status);
            // SAFETY: the core lends both until the next call into it.
            let [public, content] = [request.public_key, request.signed_content]
                .map(|lent| unsafe { slice::from_raw_parts(lent.bytes, lent.length) }.to_vec());
            // SAFETY: a text of the library that ends with a zero.
            purposes.push(unsafe { CStr::from_ptr(request.purpose) }.to_str().unwrap().to_owned());
            let suite = u16::try_from(request.cipher_suite).ok().and_then(CipherSuite::from_value).unwrap();
            let crypto = suite_crypto(suite).unwrap();
            if purposes.last().is_some_and(|purpose| purpose == PURPOSE_GROUP_STATE) {
                make_public(0, &group_state_hash(suite, &content));
            }
            let of_epochs = (0..EPOCHS_WITH_OWNER_KEYS).map(|epoch| epoch_owner_key(crypto, epoch));
            let given = keys.iter().find(|(_, key)| *key == public).cloned();
            let (private, _) = given.or_else(|| of_epochs.into_iter().find(|(_, key)| *key == public)).unwrap();
            let lengths = crypto.private_lengths().signature(Signer::Owner);
            let mut signature = vec![0; suite.lengths().owner_signature];
            crypto
                .sign(Signer::Owner, &private, &[&content], &vec![SIGNING_BYTE; lengths.randomness], &mut signature)
                .unwrap();
            // SAFETY: a live core and bytes of the test.
            ok(unsafe { cpb_core_supply_signature(core, request.request_id, signature.as_ptr(), signature.len()) });
        }
    }

    /// What `core` shows of the group state `source` names: its epoch, number, application data hash and name,
    /// and of each line the key reference, the name and whether it is the host.
    type Shown = (u16, u32, Vec<u8>, Vec<u8>, Vec<(Vec<u8>, Vec<u8>, bool)>);

    /// The group state `source` names as `core` shows it; past its last line it gives `CPB_STATUS_EMPTY`.
    fn shown(core: *mut CoreHandle, source: GroupStateSource) -> Shown {
        let source = source.value();
        let mut state = empty_group_state();
        // SAFETY: a live core and a structure of the test of the size it states; the core lends the bytes until
        // the next call into it, here and below.
        let (hash, name) = unsafe {
            ok(cpb_core_get_group_state(core, source, &raw mut state));
            let hash = state.application_data_hash;
            let name = slice::from_raw_parts(state.group_name.bytes, state.group_name.length).to_vec();
            (hash.bytes[..usize::from(hash.length)].to_vec(), name)
        };
        let lines = (0..state.line_count).map(|index| {
            let mut line = empty_line();
            // SAFETY: as above.
            unsafe {
                ok(cpb_core_get_group_state_line(core, source, index, &raw mut line));
                let name = slice::from_raw_parts(line.display_name.bytes, line.display_name.length).to_vec();
                (line.device.bytes[..usize::from(line.device.length)].to_vec(), name, line.is_host)
            }
        });
        let lines = lines.collect();
        let mut line = empty_line();
        // SAFETY: as above.
        let past = unsafe { cpb_core_get_group_state_line(core, source, state.line_count, &raw mut line) };
        assert_eq!(past, Status::Empty.value());
        assert_eq!(state.max_session_lifetime, LIFETIME);
        // No device of these groups may send to another: each line has one answer for all of them.
        for sender in 0..state.line_count {
            let mut run = empty_run();
            // SAFETY: as above.
            ok(unsafe { cpb_core_get_permissions(core, source, sender, 0, &raw mut run) });
            assert_eq!((run.allowed, run.receiver_count), (false, state.line_count));
        }
        (state.epoch, state.group_state_number, hash, name, lines)
    }

    /// The key reference of the device of `core`.
    fn device_of(core: *mut CoreHandle) -> Vec<u8> {
        let mut state = empty_state();
        // SAFETY: a live core and a structure of the test of the size it states.
        ok(unsafe { cpb_core_get_state(core, &raw mut state) });
        state.device.bytes[..usize::from(state.device.length)].to_vec()
    }

    /// The role, epoch and group state number of `core`.
    fn state_of(core: *mut CoreHandle) -> (Role, u16, u32) {
        let mut state = empty_state();
        // SAFETY: a live core and a structure of the test of the size it states.
        ok(unsafe { cpb_core_get_state(core, &raw mut state) });
        (Role::from_value(state.role).unwrap(), state.epoch, state.group_state_number)
    }

    /// The application data hash the state snapshot of `core` shows.
    fn data_hash_of(core: *mut CoreHandle) -> Vec<u8> {
        let mut state = empty_state();
        // SAFETY: a live core and a structure of the test of the size it states.
        ok(unsafe { cpb_core_get_state(core, &raw mut state) });
        let (hash, rest) = state.application_data_hash.bytes.split_at(state.application_data_hash.length.into());
        assert!(rest.iter().all(|byte| *byte == 0));
        hash.to_vec()
    }

    /// The application data hash that `CPB_EVENT_GROUP_STATE_ACCEPTED`, the next of its kind, lends.
    fn accepted_data_hash(core: *mut CoreHandle) -> Vec<u8> {
        loop {
            // SAFETY: a structure of integers and pointers, for which zeros are values.
            let mut event: EventFields = unsafe { core::mem::zeroed() };
            event.struct_size = u32::try_from(size_of::<EventFields>()).unwrap();
            // SAFETY: a live core and a structure of the test of the size it states.
            ok(unsafe { cpb_core_poll_event(core, &raw mut event) });
            if event.kind == EVENT_KIND_GROUP_STATE_ACCEPTED {
                // SAFETY: the kind names the member, and the core lends the bytes until the next call into it.
                return unsafe {
                    let hash = event.detail.group_state.application_data_hash;
                    slice::from_raw_parts(hash.bytes, hash.length).to_vec()
                };
            }
        }
    }

    /// Adds a line for the device of `core` itself to its draft, approves the draft and writes its records;
    /// the group copy among them.
    fn approve_with_own_line(core: *mut CoreHandle, keys: &[(Vec<u8>, Vec<u8>)], name: &[u8], line: u16) -> Vec<u8> {
        let mut index = UNWRITTEN;
        // SAFETY: a live core and values of the test.
        unsafe {
            ok(cpb_core_draft_add_member(core, null(), 0, name.as_ptr(), name.len(), &raw mut index));
            assert_eq!(index, line);
            let mut device = unknown_device();
            assert_eq!(
                cpb_core_draft_find_member(core, &raw const device, &raw mut index),
                Status::InvalidArgument.value()
            );
            let mut state = empty_state();
            ok(cpb_core_get_state(core, &raw mut state));
            device = state.device;
            index = UNWRITTEN;
            ok(cpb_core_draft_find_member(core, &raw const device, &raw mut index));
            assert_eq!(index, line);
            ok(cpb_core_draft_set_session_lifetime(core, LIFETIME));
            ok(cpb_core_draft_set_group_name(core, name.as_ptr(), name.len()));
            assert_eq!(cpb_core_draft_set_permissions(core, NO_LINE, 0, 1, true), Status::InvalidArgument.value());
        }
        approve_draft(core, START_TIME);
        // The random seed of the salts is written before the group owner is asked to sign.
        let mut records = store_all(core);
        sign_approval(core, keys);
        records.append(&mut store_all(core));
        records.into_iter().find(|record| record.kind == RecordKind::GroupCopy.value()).unwrap().bytes
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "two cores and the group owner sign and check P-256 signatures, about half an hour under Miri; \
                  the other tests call every function of the group owner under it"
    )]
    fn a_group_is_created_and_moved_to_another_host_through_the_exported_functions() {
        let crypto = suite_crypto(first_suite()).unwrap();
        let keys = OWNER_KEYS.map(|first| owner_key(crypto, first));
        let [(_, confirming), (_, next), (_, after)] = &keys;
        let suite = suite_values()[0];

        let (memory, first) = device(ENTROPY[0]);
        // SAFETY: a live core and bytes of the test, here and below.
        ok(unsafe {
            cpb_core_create_group(first, suite, confirming.as_ptr(), confirming.len(), next.as_ptr(), next.len())
        });
        assert_eq!(sign(first, &keys).len(), 1);
        store_all(first);
        assert_eq!(state_of(first), (Role::HostWithoutGroupState, 0, 0));
        // SAFETY: as above.
        let data_hash = vec![DATA_HASH_BYTE; first_suite().lengths().hash];
        assert_eq!(data_hash_of(first), []);
        // SAFETY: as above.
        unsafe {
            ok(cpb_core_draft_begin(first));
            let short = data_hash.len().checked_sub(1).unwrap();
            assert_eq!(
                cpb_core_draft_set_application_data_hash(first, data_hash.as_ptr(), short),
                Status::InvalidArgument.value()
            );
            ok(cpb_core_draft_set_application_data_hash(first, data_hash.as_ptr(), data_hash.len()));
        }
        let copy = approve_with_own_line(first, &keys, b"first", 0);
        assert_eq!(state_of(first), (Role::Host, 0, 1));
        assert_eq!([data_hash_of(first), accepted_data_hash(first)], [data_hash.clone(), data_hash.clone()]);
        // The host shows the group state it holds with its one line.
        let first_line = (device_of(first), b"first".to_vec(), true);
        let hosted = (0, 1, data_hash.clone(), b"first".to_vec(), vec![first_line.clone()]);
        assert_eq!(shown(first, GroupStateSource::Hosted), hosted);
        assert_eq!(reading(first, GroupStateSource::Copy.value()), [Status::WrongState; READINGS]);

        // The other device takes the copy in parts.
        let (other_memory, second) = device(ENTROPY[1]);
        let mut offset = 0_u64;
        let length = u64::try_from(copy.len()).unwrap();
        for part in copy.chunks(COPY_PART) {
            let (bytes, count) = (part.as_ptr(), part.len());
            // SAFETY: as above.
            ok(unsafe {
                cpb_core_take_group_copy(second, START_TIME, length, offset, bytes, count, next.as_ptr(), next.len())
            });
            offset = offset.checked_add(u64::try_from(count).unwrap()).unwrap();
        }
        store_all(second);
        assert_eq!(state_of(second), (Role::HostWithoutGroupState, 0, 0));
        // It shows the group state of the copy, in which the first device is the host.
        assert_eq!(shown(second, GroupStateSource::Copy), hosted);
        assert_eq!(reading(second, GroupStateSource::Hosted.value()), [Status::WrongState; READINGS]);
        let (from, to) = ((next.as_ptr(), next.len()), (after.as_ptr(), after.len()));
        // SAFETY: as above.
        ok(unsafe { cpb_core_update_owner_key(second, START_TIME, from.0, from.1, to.0, to.1) });
        assert_eq!(sign(second, &keys).len(), 2);
        store_all(second);
        assert_eq!(state_of(second), (Role::HostWithoutGroupState, 1, 0));
        // SAFETY: as above.
        ok(unsafe { cpb_core_draft_begin(second) });
        // Its draft begins with the line of the copy, which is not its own, in the epoch it holds.
        let drafted =
            (1, 0, data_hash.clone(), b"first".to_vec(), vec![(first_line.0.clone(), first_line.1.clone(), false)]);
        assert_eq!(shown(second, GroupStateSource::Draft), drafted);
        approve_with_own_line(second, &keys, b"second", 1);
        assert_eq!(state_of(second), (Role::Host, 1, 1));
        let lines = vec![drafted.4[0].clone(), (device_of(second), b"second".to_vec(), true)];
        assert_eq!(shown(second, GroupStateSource::Hosted), (1, 1, data_hash.clone(), b"second".to_vec(), lines));
        assert_eq!(reading(second, GroupStateSource::Copy.value()), [Status::WrongState; READINGS]);
        // The copy carried the application data hash to the draft of the new host.
        assert_eq!([data_hash_of(second), accepted_data_hash(second)], [data_hash.clone(), data_hash]);

        close(first, &keys, next);
        drop((memory, other_memory));
    }

    /// Has `core` make the group closure, which goes to the application.
    fn close(core: *mut CoreHandle, keys: &[(Vec<u8>, Vec<u8>)], next: &[u8]) {
        // SAFETY: a live core and bytes of the test.
        ok(unsafe { cpb_core_sign_group_closure(core, next.as_ptr(), next.len()) });
        assert_eq!(sign(core, keys), ["close the group"]);
        // SAFETY: integers and pointers, for which zeros are values.
        let mut sent: Transmit = unsafe { core::mem::zeroed() };
        sent.struct_size = u32::try_from(size_of::<Transmit>()).unwrap();
        // SAFETY: a live core and a structure of the test of the size it states.
        ok(unsafe { cpb_core_poll_transmit(core, &raw mut sent) });
        assert_eq!(sent.destination.kind, DESTINATION_APPLICATION);
        // SAFETY: the core lends the part until the next call into it.
        let part = unsafe { slice::from_raw_parts(sent.part.bytes, sent.part.length) };
        assert!(part.len() > MESSAGE_HEADER_LENGTH);
        assert!(part[..MESSAGE_HEADER_LENGTH].contains(&MessageKind::GroupClosure.value()));
    }
}
