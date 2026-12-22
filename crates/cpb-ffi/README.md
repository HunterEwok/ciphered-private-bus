# cpb-ffi

The C interface of **Ciphered Private Bus** (CPB): the static library behind
[`include/cpb.h`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/include/cpb.h),
built from the core in the crate `cpb`. The interface is specified in
[`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md).

The library is built without the standard library and stops rather than unwinds on a panic;
no panic crosses the interface. The cargo features `host`, `tool` and `key-in-library` select
the parts of the interface a build has (`cpb_build_features`); a part whose functions this
version of the library does not yet carry is not named there.

The host part is the functions of a device that hosts a group: `cpb_core_bind_group`,
`cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state`,
`cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`,
`cpb_core_revoke_bootstrapping_code` and `cpb_core_enter_short_code`. The tool part is every function
whose name begins with `cpb_tool_`, and the key-in-library part is `cpb_core_generate_device_key`.

On a device without an operating system the panic handler waits in a loop until the device
resets: on a device without a watchdog timer that means until the power is cycled.

A program has one copy of this library. A Rust program uses the crate `cpb` directly rather than
this static library: the library defines the symbols that the Rust runtime of a hosted target
otherwise brings (`rust_eh_personality`), so two Rust static libraries in one program would
define them twice.

A core lives in the memory the application gives to `cpb_core_init`, aligned to
`CPB_MEMORY_ALIGNMENT`; the library allocates nothing. After `cpb_core_wipe` every byte of that
memory is zero but a four-byte mark at its start, by which every later call on the core returns
`CPB_STATUS_WRONG_STATE`.

Every function of the header is defined, so a program written against the whole header links.
A function this version of the library does not yet carry reads none of its arguments and
returns `CPB_STATUS_NOT_BUILT`.
