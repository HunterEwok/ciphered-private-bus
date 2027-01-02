# cpb-application-protocols-ffi

The C interface of the application protocols of **Ciphered Private Bus** (CPB): the static library
behind
[`include/cpb_application_protocols.h`](../../include/cpb_application_protocols.h),
built from the crate `cpb-application-protocols`. The header and the reference of every function in
it are built from
[`include/cpb_application_protocols.toml`](../../include/cpb_application_protocols.toml).

The library holds the one behind `include/cpb.h` too. A program that uses the application protocols
links this library instead of that of the crate `cpb-ffi`, not beside it, and includes both headers.
What the README of `cpb-ffi` says about panics, about devices without an operating system and about
other Rust libraries in the program holds for this library as well, and the cargo features are the
same.

## Use

The application makes the core with `cpb_core_init`, then its protocols with `cpb_protocols_init`,
in memory of its own of the size that `cpb_protocols_memory_size` gives. It defines the protocols the
device takes part in and then starts the first session of the core. From then on it

1. passes each event of `cpb_core_poll_event` to `cpb_protocols_handle_event` before it calls the
   core again; the function tells whether the event is for the application itself. It reads the bytes
   that the event lends and then calls the core, so an application that wants them for itself copies
   them before;
2. polls what happened with `cpb_protocols_poll_event`;
3. polls what was discarded or refused, with the reason, with `cpb_protocols_poll_log`;
4. polls what the core has to send, as after every call of the core;
5. calls `cpb_protocols_advance` once the core has given everything, and goes on with step 4 if that
   gave it more: no event says that the core has room again for the rest of a message.

Every function that needs the core takes it as an argument, and it is the same one each time. The
library calls it only through the functions of `include/cpb.h`. When the core refuses, the function
returns `CPB_PROTOCOLS_STATUS_CORE_REFUSED`, and `cpb_protocols_last_core_status` gives the status of
the core.

The library keeps the pointers to definitions, names and texts, and the application keeps what they
point to. It allocates nothing. After `cpb_protocols_wipe` every byte of the memory of the protocols
is zero but a four-byte mark at its start, by which every later call returns
`CPB_PROTOCOLS_STATUS_WRONG_STATE`.

Two objects of Object Transfer have memory of their own, which the application gives: a hash being
computed (`cpb_object_hasher_init`) and an object being read (`cpb_object_reading_init`). The functions
`cpb_object_hasher_size` and `cpb_object_reading_size` give their sizes, and `cpb_object_hasher_finish`
and `cpb_object_reading_wipe` erase them.

The host of a group that answers Membership Request has one more object, `cpb_membership_host`, in
memory of the size that `cpb_membership_host_size` gives (`cpb_membership_host_init`). It then passes
each event of the core to `cpb_membership_host_handle_event` in place of `cpb_protocols_handle_event`,
which that function calls itself: both need the bytes that the event lends. Its configuration repeats
`max_admission_requests` of the core, because no function of `include/cpb.h` tells it. Who brought the
code of a new device is in the note of its admission request, which `cpb_read_code_note` reads.

What the protocols do, what they leave to the application and what a receiver remembers is in the
README of the crate `cpb-application-protocols`.
