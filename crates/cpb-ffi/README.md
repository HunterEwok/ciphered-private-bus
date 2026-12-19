# cpb-ffi

The C interface of **Ciphered Private Bus** (CPB): the static library behind
[`include/cpb.h`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/include/cpb.h),
built from the core in the crate `cpb`. The interface is specified in
[`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md).

The library is built without the standard library and stops rather than unwinds on a panic;
no panic crosses the interface. The cargo features `host`, `tool` and `key-in-library` select
the parts of the interface a build has (`cpb_build_features`).

On a device without an operating system the panic handler waits in a loop until the device
resets: on a device without a watchdog timer that means until the power is cycled.

A program has one copy of this library. A Rust program uses the crate `cpb` directly rather than
this static library: the library defines the symbols that the Rust runtime of a hosted target
otherwise brings (`rust_eh_personality`), so two Rust static libraries in one program would
define them twice.
