// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Calls on a core whose output is given memory the call uses otherwise: the memory of the core,
//! what the call reads, or another output. Each is refused, and nothing is written.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use core::ffi::c_void;
use core::ptr::null_mut;

use cpb::device::log::MAX_HASH_LENGTH;
use cpb::device::names::KeyLocation;
use cpb::status::Status;

use crate::bootstrap_api::cpb_core_issue_device_bootstrapping_code;
use crate::core_api::*;
use crate::core_tests::{Memory, NO_SUCH_STORE, START_TIME, config, make_core, suite_values};
use crate::overlap_tests::{APART, FILL, Shared, status_of};
use crate::peer_api::{PeerStateFields, cpb_core_get_peer, cpb_core_get_peer_address};
use crate::session_api::{
    SignatureRequestFields, Transmit, cpb_core_poll_deadline, cpb_core_poll_signature_request, cpb_core_poll_transmit,
};
use crate::short_code_api::cpb_core_issue_short_code;
use crate::transfer_api::cpb_core_open_transfer;

/// Bytes of the memory of a core of these tests past what the core needs: room for any output.
pub(super) const ROOM: usize = 4_096;
/// Bytes of an output that a test keeps apart from everything else.
const OWN_ROOM: usize = 4_096;
/// The bytes of a key reference of these tests, and each of them.
const REFERENCE_LENGTH: u8 = 32;
const REFERENCE_BYTE: u8 = 0x31;
/// The longest transfer and the application protocol of the transfer a test opens.
const TRANSFER_LENGTH: u32 = 16;
const APPLICATION_PROTOCOL: u16 = 1;
/// The iterations of the short code a test asks for.
const ITERATIONS: u32 = 1_000;
/// The word of memory given twice at which a number lies inside what the memory starts with.
const INSIDE: usize = 1;

/// A core whose memory is longer than it needs, and the first byte past what it needs.
pub(super) struct Roomy {
    memory: Memory,
    pub(super) handle: *mut CoreHandle,
    pub(super) room: *mut c_void,
}

impl Roomy {
    /// The bytes past what the core needs.
    pub(super) fn room_bytes(&self) -> Vec<u8> {
        self.memory.last_bytes(ROOM)
    }
}

/// The configuration of the cores of these tests.
pub(super) fn own_config(suites: &[u32]) -> CoreConfig {
    config(suites, KeyLocation::External)
}

/// The memory a core of `config` needs, as a multiple of the alignment of the memory.
fn needed_memory(config: &CoreConfig) -> usize {
    let mut size = 0;
    // SAFETY: both pointers are to values of the test.
    assert_eq!(status_of(unsafe { cpb_core_memory_size(config, &raw mut size) }), Status::Ok);
    size.next_multiple_of(MEMORY_ALIGNMENT)
}

/// A core in memory with [`ROOM`] bytes more than it needs, each [`FILL`].
pub(super) fn core_with_room() -> Roomy {
    let suites = suite_values();
    let config = own_config(&suites);
    let needed = needed_memory(&config);
    let size = needed.checked_add(ROOM).unwrap();
    let mut memory = Memory::new(size);
    let mut handle = null_mut();
    // SAFETY: the memory is aligned, has as many bytes as given and lives as long as the core.
    let status = unsafe { cpb_core_init(&raw mut handle, memory.start(), size, &raw const config) };
    assert_eq!(status_of(status), Status::Ok);
    // SAFETY: inside the memory.
    let room = unsafe { memory.start().byte_add(needed) };
    // SAFETY: the bytes past what the core needs, which it leaves alone.
    unsafe { room.cast::<u8>().write_bytes(FILL, ROOM) };
    Roomy { memory, handle, room }
}

/// A key reference that names no device of a core.
pub(super) fn reference() -> KeyReferenceFields {
    KeyReferenceFields { length: REFERENCE_LENGTH, bytes: [REFERENCE_BYTE; MAX_HASH_LENGTH] }
}

/// The bytes of [`reference`].
pub(super) fn reference_bytes() -> Vec<u8> {
    let mut bytes = vec![REFERENCE_LENGTH];
    bytes.extend_from_slice(&[REFERENCE_BYTE; MAX_HASH_LENGTH]);
    bytes
}

/// A transport address a call writes over.
fn empty_address() -> TransportAddressFields {
    TransportAddressFields { length: 0, bytes: [0; MAX_TRANSPORT_ADDRESS_LENGTH] }
}

/// Calls an exported function on a live core, with pointers to memory of the test.
macro_rules! call {
    ($function:ident($($argument:expr),* $(,)?)) => {
        // SAFETY: a live core, and memory of the test that is as long as the lengths beside it say.
        unsafe { $function($($argument),*) }
    };
}
pub(super) use call;

/// A call on a core with one of its outputs at the place given.
type CallAt = fn(*mut CoreHandle, *mut c_void) -> u32;

/// A call with an output in the memory of its core.
pub(super) struct InRoom {
    /// The function and the output.
    pub(super) name: &'static str,
    /// The size the output states in its first field, or 0 for an output that states none.
    pub(super) stated_size: usize,
    pub(super) call: CallAt,
}

/// A call whose output is a structure of type `T`.
fn structure<T>(name: &'static str, call: CallAt) -> InRoom {
    InRoom { name, stated_size: size_of::<T>(), call }
}

/// A call whose output states no size.
fn plain(name: &'static str, call: CallAt) -> InRoom {
    InRoom { name, stated_size: 0, call }
}

/// Every call of every build with an output, once for each output.
pub(super) fn calls_with_an_output() -> Vec<InRoom> {
    vec![
        plain("cpb_core_get_device_key, the key", |core, place| {
            let mut length = 0;
            call!(cpb_core_get_device_key(core, place.cast(), ROOM, &raw mut length))
        }),
        plain("cpb_core_get_device_key, the length", |core, place| {
            let mut key = [0; OWN_ROOM];
            call!(cpb_core_get_device_key(core, key.as_mut_ptr(), OWN_ROOM, place.cast()))
        }),
        structure::<Store>("cpb_core_poll_store", |core, place| call!(cpb_core_poll_store(core, place.cast()))),
        structure::<EventFields>("cpb_core_poll_event", |core, place| call!(cpb_core_poll_event(core, place.cast()))),
        structure::<LogRecordFields>("cpb_core_poll_log", |core, place| call!(cpb_core_poll_log(core, place.cast()))),
        structure::<LogRecordFields>("cpb_core_last_error", |core, place| {
            call!(cpb_core_last_error(core, place.cast()))
        }),
        structure::<CoreStateFields>("cpb_core_get_state", |core, place| call!(cpb_core_get_state(core, place.cast()))),
        plain("cpb_core_issue_device_bootstrapping_code, the code", |core, place| {
            let mut length = 0;
            call!(cpb_core_issue_device_bootstrapping_code(core, place.cast(), ROOM, &raw mut length))
        }),
        plain("cpb_core_issue_device_bootstrapping_code, the length", |core, place| {
            let mut code = [0; OWN_ROOM];
            call!(cpb_core_issue_device_bootstrapping_code(core, code.as_mut_ptr(), OWN_ROOM, place.cast()))
        }),
        structure::<PeerStateFields>("cpb_core_get_peer", |core, place| {
            call!(cpb_core_get_peer(core, 0, place.cast()))
        }),
        plain("cpb_core_get_peer_address, the address", |core, place| {
            let (device, mut when) = (reference(), 0);
            call!(cpb_core_get_peer_address(core, &raw const device, 0, place.cast(), &raw mut when))
        }),
        plain("cpb_core_get_peer_address, the time", |core, place| {
            let (device, mut address) = (reference(), empty_address());
            call!(cpb_core_get_peer_address(core, &raw const device, 0, &raw mut address, place.cast()))
        }),
        plain("cpb_core_poll_deadline", |core, place| call!(cpb_core_poll_deadline(core, place.cast()))),
        structure::<Transmit>("cpb_core_poll_transmit", |core, place| {
            call!(cpb_core_poll_transmit(core, place.cast()))
        }),
        structure::<SignatureRequestFields>("cpb_core_poll_signature_request", |core, place| {
            call!(cpb_core_poll_signature_request(core, place.cast()))
        }),
        plain("cpb_core_issue_short_code, the digits", |core, place| {
            let mut length = 0;
            call!(cpb_core_issue_short_code(core, ITERATIONS, place.cast(), ROOM, &raw mut length))
        }),
        plain("cpb_core_issue_short_code, the length", |core, place| {
            let mut digits = [0; OWN_ROOM];
            call!(cpb_core_issue_short_code(core, ITERATIONS, digits.as_mut_ptr(), OWN_ROOM, place.cast()))
        }),
        plain("cpb_core_open_transfer", |core, place| {
            let receiver = reference();
            call!(cpb_core_open_transfer(
                core,
                START_TIME,
                &raw const receiver,
                TRANSFER_LENGTH,
                APPLICATION_PROTOCOL,
                place.cast(),
            ))
        }),
    ]
}

/// The calls of `calls` that are not refused, or that write: each with its status.
fn taken_in_room(calls: Vec<InRoom>) -> Vec<(&'static str, Status)> {
    let mut taken = Vec::new();
    for case in calls {
        let core = core_with_room();
        if case.stated_size != 0 {
            // SAFETY: the room is aligned as the memory is, and holds a `uint32_t`.
            unsafe { core.room.cast::<u32>().write(u32::try_from(case.stated_size).unwrap()) };
        }
        let before = core.room_bytes();
        let status = status_of((case.call)(core.handle, core.room));
        if status != Status::InvalidArgument || core.room_bytes() != before {
            taken.push((case.name, status));
        }
    }
    taken
}

#[test]
fn no_output_of_a_call_lies_in_the_memory_of_its_core() {
    assert_eq!(taken_in_room(calls_with_an_output()), []);
}

/// The calls of `calls` that are not refused, or that write, when the structure they fill states fewer bytes
/// than it has: each with the size stated and its status.
fn taken_too_small(calls: Vec<InRoom>) -> Vec<(&'static str, usize, Status)> {
    /// The size a structure never filled in states.
    const NO_SIZE: usize = 0;
    let suites = suite_values();
    let (_memory, handle) = make_core(&own_config(&suites));
    let mut taken = Vec::new();
    for case in calls.into_iter().filter(|case| case.stated_size != 0) {
        for stated in [case.stated_size.checked_sub(1).unwrap(), NO_SIZE] {
            let mut structure = Memory::new(case.stated_size);
            // SAFETY: the structure is aligned and starts with a `uint32_t`.
            unsafe { structure.start().cast::<u32>().write(u32::try_from(stated).unwrap()) };
            let before = structure.bytes().to_vec();
            let status = status_of((case.call)(handle, structure.start()));
            if status != Status::InvalidArgument || structure.bytes() != before {
                taken.push((case.name, stated, status));
            }
        }
    }
    taken
}

#[test]
fn no_structure_that_states_too_small_a_size_is_written() {
    assert_eq!(taken_too_small(calls_with_an_output()), []);
}

/// A call on a core with its pointers in memory given twice.
type CallTwice = fn(*mut CoreHandle, &mut Shared) -> u32;

/// A call with an output over another pointer of the call.
struct Twice {
    /// The function and the two pointers.
    name: &'static str,
    /// What the memory given twice starts with: what the call reads there.
    start: Vec<u8>,
    call: CallTwice,
}

/// Every such call of every build.
fn calls_given_memory_twice() -> Vec<Twice> {
    vec![
        Twice {
            name: "cpb_core_get_device_key, the key over the length",
            start: Vec::new(),
            call: |core, shared| {
                call!(cpb_core_get_device_key(core, shared.at(0), shared.length_from(0), shared.at(INSIDE)))
            },
        },
        Twice {
            name: "cpb_core_issue_device_bootstrapping_code, the code over the length",
            start: Vec::new(),
            call: |core, shared| {
                let (code, room, length) = (shared.at(0), shared.length_from(0), shared.at(INSIDE));
                call!(cpb_core_issue_device_bootstrapping_code(core, code, room, length))
            },
        },
        Twice {
            name: "cpb_core_get_peer_address, the address over the device",
            start: reference_bytes(),
            call: |core, shared| {
                let mut when = 0;
                call!(cpb_core_get_peer_address(core, shared.at(0), 0, shared.at(0), &raw mut when))
            },
        },
        Twice {
            name: "cpb_core_get_peer_address, the time in the device",
            start: reference_bytes(),
            call: |core, shared| {
                let mut address = empty_address();
                let when = shared.at(INSIDE);
                call!(cpb_core_get_peer_address(core, shared.at(0), 0, &raw mut address, when))
            },
        },
        Twice {
            name: "cpb_core_get_peer_address, the address over the time",
            start: Vec::new(),
            call: |core, shared| {
                let device = reference();
                let (address, when) = (shared.at(0), shared.at(INSIDE));
                call!(cpb_core_get_peer_address(core, &raw const device, 0, address, when))
            },
        },
        Twice {
            name: "cpb_core_issue_short_code, the digits over the length",
            start: Vec::new(),
            call: |core, shared| {
                let (digits, room, length) = (shared.at(0), shared.length_from(0), shared.at(INSIDE));
                call!(cpb_core_issue_short_code(core, ITERATIONS, digits, room, length))
            },
        },
        Twice {
            name: "cpb_core_open_transfer, the number in the receiver",
            start: reference_bytes(),
            call: |core, shared| {
                call!(cpb_core_open_transfer(
                    core,
                    START_TIME,
                    shared.at(0),
                    TRANSFER_LENGTH,
                    APPLICATION_PROTOCOL,
                    shared.at(INSIDE),
                ))
            },
        },
    ]
}

/// The calls of `calls` that are not refused, or that write: each with its status.
fn taken_twice(calls: Vec<Twice>) -> Vec<(&'static str, Status)> {
    let mut taken = Vec::new();
    for case in calls {
        let suites = suite_values();
        let (_memory, handle) = make_core(&own_config(&suites));
        let mut shared = Shared::starting_with(&case.start);
        let status = status_of((case.call)(handle, &mut shared));
        if status != Status::InvalidArgument || !shared.is_unchanged() {
            taken.push((case.name, status));
        }
    }
    taken
}

#[test]
fn no_output_of_a_call_on_a_core_lies_over_another_pointer_of_the_call() {
    assert_eq!(taken_twice(calls_given_memory_twice()), []);
}

pub(super) mod of_a_host {
    use core::ptr::null;

    use cpb::device::names::GroupStateSource;

    use super::*;
    use crate::bootstrap_api::{cpb_core_accept_bootstrapping_code, cpb_core_issue_bootstrapping_code};
    use crate::manage_api::{
        AdmissionRequestFields, GroupStateFields, GroupStateLineFields, PermissionRunFields, cpb_core_draft_add_member,
        cpb_core_draft_find_member, cpb_core_get_admission_request, cpb_core_get_group_state,
        cpb_core_get_group_state_line, cpb_core_get_permissions,
    };
    use crate::short_code_api::cpb_core_enter_short_code;

    /// How long a code of these tests is valid, in seconds.
    const VALID_SECONDS: u32 = 60;
    /// What a test gives for a code, a code number, a name or digits: its length is two words.
    const GIVEN: &[u8; 16] = b"1234567812345678";

    /// The source of the group state these tests ask for.
    fn source() -> u32 {
        GroupStateSource::Hosted.value()
    }

    pub(crate) fn calls_with_an_output() -> Vec<InRoom> {
        vec![
            plain("cpb_core_issue_bootstrapping_code, the code", |core, place| {
                let (mut length, mut number) = (0, 0);
                {
                    let (to, to_length, to_number) = (place.cast(), &raw mut length, &raw mut number);
                    call!(cpb_core_issue_bootstrapping_code(
                        core,
                        START_TIME,
                        VALID_SECONDS,
                        null(),
                        to,
                        ROOM,
                        to_length,
                        to_number,
                    ))
                }
            }),
            plain("cpb_core_issue_bootstrapping_code, the length", |core, place| {
                let (mut code, mut number) = ([0; OWN_ROOM], 0);
                {
                    let (to, to_length, to_number) = (code.as_mut_ptr(), place.cast(), &raw mut number);
                    call!(cpb_core_issue_bootstrapping_code(
                        core,
                        START_TIME,
                        VALID_SECONDS,
                        null(),
                        to,
                        OWN_ROOM,
                        to_length,
                        to_number,
                    ))
                }
            }),
            plain("cpb_core_issue_bootstrapping_code, the number", |core, place| {
                let (mut code, mut length) = ([0; OWN_ROOM], 0);
                {
                    let (to, to_length, to_number) = (code.as_mut_ptr(), &raw mut length, place.cast());
                    call!(cpb_core_issue_bootstrapping_code(
                        core,
                        START_TIME,
                        VALID_SECONDS,
                        null(),
                        to,
                        OWN_ROOM,
                        to_length,
                        to_number,
                    ))
                }
            }),
            plain("cpb_core_accept_bootstrapping_code", |core, place| {
                call!(cpb_core_accept_bootstrapping_code(
                    core,
                    START_TIME,
                    VALID_SECONDS,
                    GIVEN.as_ptr(),
                    GIVEN.len(),
                    place.cast(),
                ))
            }),
            structure::<AdmissionRequestFields>("cpb_core_get_admission_request", |core, place| {
                call!(cpb_core_get_admission_request(core, 0, place.cast()))
            }),
            plain("cpb_core_draft_add_member", |core, place| {
                call!(cpb_core_draft_add_member(core, null(), 0, GIVEN.as_ptr(), GIVEN.len(), place.cast()))
            }),
            structure::<GroupStateFields>("cpb_core_get_group_state", |core, place| {
                call!(cpb_core_get_group_state(core, source(), place.cast()))
            }),
            structure::<GroupStateLineFields>("cpb_core_get_group_state_line", |core, place| {
                call!(cpb_core_get_group_state_line(core, source(), 0, place.cast()))
            }),
            structure::<PermissionRunFields>("cpb_core_get_permissions", |core, place| {
                call!(cpb_core_get_permissions(core, source(), 0, 0, place.cast()))
            }),
            plain("cpb_core_draft_find_member", |core, place| {
                let device = reference();
                call!(cpb_core_draft_find_member(core, &raw const device, place.cast()))
            }),
            plain("cpb_core_enter_short_code", |core, place| {
                call!(cpb_core_enter_short_code(
                    core,
                    START_TIME,
                    VALID_SECONDS,
                    GIVEN.as_ptr().cast(),
                    GIVEN.len(),
                    place.cast(),
                ))
            }),
        ]
    }

    #[cfg(feature = "host")]
    #[test]
    fn no_output_of_a_call_of_a_host_lies_in_the_memory_of_its_core() {
        assert_eq!(taken_in_room(calls_with_an_output()), []);
    }

    #[cfg(feature = "host")]
    #[test]
    fn no_structure_of_a_host_that_states_too_small_a_size_is_written() {
        assert_eq!(taken_too_small(calls_with_an_output()), []);
    }

    /// The pointers of a call that issues a code, in the order of the header after the time it is
    /// valid: the device, the code, its room, its length and its number.
    #[cfg(feature = "host")]
    type Issued = (*const KeyReferenceFields, *mut u8, usize, *mut usize, *mut u32);

    /// Issues a code with the pointers given.
    #[cfg(feature = "host")]
    fn issue(core: *mut CoreHandle, (device, to, room, length, number): Issued) -> u32 {
        call!(cpb_core_issue_bootstrapping_code(core, START_TIME, VALID_SECONDS, device, to, room, length, number))
    }

    #[cfg(feature = "host")]
    fn calls_given_memory_twice() -> Vec<Twice> {
        vec![
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the code over the device",
                start: reference_bytes(),
                call: |core, shared| {
                    let (mut length, mut number) = (0, 0);
                    let (device, start, room) = (shared.at(0), shared.at(0), shared.length_from(0));
                    issue(core, (device, start, room, &raw mut length, &raw mut number))
                },
            },
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the length in the device",
                start: reference_bytes(),
                call: |core, shared| {
                    let (mut code, mut number) = ([0; OWN_ROOM], 0);
                    let (device, length) = (shared.at(0), shared.at(INSIDE));
                    issue(core, (device, code.as_mut_ptr(), OWN_ROOM, length, &raw mut number))
                },
            },
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the number in the device",
                start: reference_bytes(),
                call: |core, shared| {
                    let (mut code, mut length) = ([0; OWN_ROOM], 0);
                    let (device, number) = (shared.at(0), shared.at(INSIDE));
                    issue(core, (device, code.as_mut_ptr(), OWN_ROOM, &raw mut length, number))
                },
            },
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the code over the length",
                start: Vec::new(),
                call: |core, shared| {
                    let mut number = 0;
                    let (start, room, length) = (shared.at(0), shared.length_from(0), shared.at(INSIDE));
                    issue(core, (null(), start, room, length, &raw mut number))
                },
            },
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the code over the number",
                start: Vec::new(),
                call: |core, shared| {
                    let mut length = 0;
                    let (start, room, number) = (shared.at(0), shared.length_from(0), shared.at(INSIDE));
                    issue(core, (null(), start, room, &raw mut length, number))
                },
            },
            Twice {
                name: "cpb_core_issue_bootstrapping_code, the length over the number",
                start: Vec::new(),
                call: |core, shared| {
                    let mut code = [0; OWN_ROOM];
                    let (length, number) = (shared.at(0), shared.at(0));
                    issue(core, (null(), code.as_mut_ptr(), OWN_ROOM, length, number))
                },
            },
            Twice {
                name: "cpb_core_accept_bootstrapping_code, the number in the code",
                start: GIVEN.to_vec(),
                call: |core, shared| {
                    let (code, number) = (shared.at(0), shared.at(INSIDE));
                    call!(cpb_core_accept_bootstrapping_code(
                        core,
                        START_TIME,
                        VALID_SECONDS,
                        code,
                        GIVEN.len(),
                        number
                    ))
                },
            },
            Twice {
                name: "cpb_core_draft_add_member, the line index in the code number",
                start: GIVEN.to_vec(),
                call: |core, shared| {
                    let (number, index) = (shared.at(0), shared.at(INSIDE));
                    call!(cpb_core_draft_add_member(core, number, GIVEN.len(), GIVEN.as_ptr(), GIVEN.len(), index))
                },
            },
            Twice {
                name: "cpb_core_draft_add_member, the line index in the name",
                start: GIVEN.to_vec(),
                call: |core, shared| {
                    let (name, index) = (shared.at(0), shared.at(INSIDE));
                    call!(cpb_core_draft_add_member(core, null(), 0, name, GIVEN.len(), index))
                },
            },
            Twice {
                name: "cpb_core_draft_find_member, the line index in the device",
                start: reference_bytes(),
                call: |core, shared| call!(cpb_core_draft_find_member(core, shared.at(0), shared.at(INSIDE))),
            },
            Twice {
                name: "cpb_core_enter_short_code, the number in the digits",
                start: GIVEN.to_vec(),
                call: |core, shared| {
                    let (digits, number) = (shared.at(0), shared.at(INSIDE));
                    call!(cpb_core_enter_short_code(core, START_TIME, VALID_SECONDS, digits, GIVEN.len(), number))
                },
            },
        ]
    }

    #[cfg(feature = "host")]
    #[test]
    fn no_output_of_a_call_of_a_host_lies_over_another_pointer_of_the_call() {
        assert_eq!(taken_twice(calls_given_memory_twice()), []);
    }
}

/// Writes `config` at `place` field by field, so that the bytes between its fields stay as they
/// are.
fn put_config(place: *mut CoreConfig, config: &CoreConfig) {
    // SAFETY: the tests give a place aligned for a configuration, with room for one.
    unsafe {
        (&raw mut (*place).struct_size).write(config.struct_size);
        (&raw mut (*place).cipher_suites).write(config.cipher_suites);
        (&raw mut (*place).cipher_suite_count).write(config.cipher_suite_count);
        (&raw mut (*place).limits).write(config.limits);
        (&raw mut (*place).device_key_location).write(config.device_key_location);
        (&raw mut (*place).default_receive_limit).write(config.default_receive_limit);
    }
}

/// The word of a configuration in memory given twice at which a pointer or a size lies inside it.
const INSIDE_CONFIGURATION: usize = 2;

const _: () = assert!(
    INSIDE_CONFIGURATION * size_of::<u64>() + size_of::<usize>() <= size_of::<CoreConfig>(),
    "the word lies inside a configuration"
);

#[test]
fn the_size_of_the_memory_is_not_written_into_the_configuration_nor_into_its_suites() {
    let suites = suite_values();
    let mut shared = Shared::new();
    put_config(shared.at(0), &own_config(&suites));
    shared.keep();
    // SAFETY: memory of the test, with a configuration at its start.
    let status = unsafe { cpb_core_memory_size(shared.at(0), shared.at(INSIDE_CONFIGURATION)) };
    assert_eq!(status_of(status), Status::InvalidArgument);
    assert!(shared.is_unchanged());

    let mut shared = Shared::new();
    let config = CoreConfig { cipher_suites: shared.at(0), ..own_config(&suites) };
    // SAFETY: memory of the test, with room for the suite.
    unsafe { shared.at::<u32>(0).write(suites[0]) };
    shared.keep();
    // SAFETY: a configuration of the test with its suite in the memory given for the size.
    let status = unsafe { cpb_core_memory_size(&raw const config, shared.at(0)) };
    assert_eq!(status_of(status), Status::InvalidArgument);
    assert!(shared.is_unchanged());
}

/// What a call that makes a core is given inside the memory for the core.
#[derive(Clone, Copy, Debug)]
enum Within {
    Handle,
    Configuration,
    Suites,
}

#[test]
fn a_core_is_not_made_in_memory_that_holds_its_handle_its_configuration_or_its_suites() {
    for within in [Within::Handle, Within::Configuration, Within::Suites] {
        let suites = suite_values();
        let own = own_config(&suites);
        let needed = needed_memory(&own);
        let size = needed.checked_add(ROOM).unwrap();
        let mut memory = Memory::new(size);
        let start = memory.start();
        // SAFETY: inside the memory.
        let room = unsafe { start.byte_add(needed) };
        let in_room = CoreConfig { cipher_suites: room.cast(), ..own };
        match within {
            Within::Handle => {}
            Within::Configuration => put_config(room.cast(), &own),
            // SAFETY: the room is aligned as the memory is, and holds a suite.
            Within::Suites => unsafe { room.cast::<u32>().write(suites[0]) },
        }
        let before = memory.bytes().to_vec();
        let mut handle: *mut CoreHandle = null_mut();
        let (to, config) = match within {
            Within::Handle => (room.cast(), &raw const own),
            Within::Configuration => (&raw mut handle, room.cast_const().cast()),
            Within::Suites => (&raw mut handle, &raw const in_room),
        };
        // SAFETY: memory of the test, aligned and as long as given.
        let status = unsafe { cpb_core_init(to, start, size, config) };
        assert_eq!(status_of(status), Status::InvalidArgument, "{within:?}");
        assert!(memory.bytes() == before && handle.is_null(), "{within:?}");
    }
}

#[test]
fn the_handle_of_a_core_is_not_written_into_its_configuration() {
    let suites = suite_values();
    let own = own_config(&suites);
    let needed = needed_memory(&own);
    let mut memory = Memory::new(needed);
    let before = memory.bytes().to_vec();
    let mut shared = Shared::new();
    put_config(shared.at(0), &own);
    shared.keep();
    let (to, config) = (shared.at(INSIDE_CONFIGURATION), shared.at(0));
    // SAFETY: memory of the test, aligned and as long as given.
    let status = unsafe { cpb_core_init(to, memory.start(), needed, config) };
    assert_eq!(status_of(status), Status::InvalidArgument);
    assert!(shared.is_unchanged() && memory.bytes() == before);
}

/// Where a description and its length go, in memory that holds the record described.
#[derive(Clone, Copy, Debug)]
enum Described {
    TextOverRecord,
    LengthInRecord,
    TextOverLength,
}

#[test]
fn a_description_is_not_written_over_the_record_it_describes_nor_over_its_length() {
    for described in [Described::TextOverRecord, Described::LengthInRecord, Described::TextOverLength] {
        let suites = suite_values();
        let (_memory, handle) = make_core(&own_config(&suites));
        // SAFETY: a live core; the store names no record, so that the call is the last error.
        let refused = unsafe { cpb_core_confirm_store(handle, NO_SUCH_STORE, Status::Ok.value(), 0) };
        assert_eq!(status_of(refused), Status::InvalidArgument);
        let mut shared = Shared::new();
        let record: *mut LogRecordFields = shared.at(0);
        // SAFETY: memory of the test, with room for the record that the library writes whole.
        unsafe {
            record.cast::<u32>().write(u32::try_from(size_of::<LogRecordFields>()).unwrap());
            assert_eq!(status_of(cpb_core_last_error(handle, record)), Status::Ok);
        }
        shared.keep();
        let (mut text, mut length) = ([0; OWN_ROOM], usize::MAX);
        let own = (text.as_mut_ptr(), OWN_ROOM, &raw mut length);
        let (to, room, to_length) = match described {
            Described::TextOverRecord => (shared.at(0), shared.length_from(0), own.2),
            Described::LengthInRecord => (own.0, own.1, shared.at(INSIDE)),
            Described::TextOverLength => (shared.at(APART), shared.length_from(APART), shared.at(APART)),
        };
        // SAFETY: a record the library wrote, memory of the test.
        let status = unsafe { cpb_describe_log_record(record, to, room, to_length) };
        assert_eq!(status_of(status), Status::InvalidArgument, "{described:?}");
        assert!(shared.is_unchanged() && length == usize::MAX, "{described:?}");
        assert!(text.iter().all(|byte| *byte == 0), "{described:?}");
    }
}
