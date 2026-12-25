# cpb-ffi

The C interface of **Ciphered Private Bus** (CPB): the static library behind
[`include/cpb.h`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/include/cpb.h),
built from the core in the crate `cpb`. The interface is specified in
[`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md).

The library is built without the standard library and stops rather than unwinds on a panic;
no panic crosses the interface. (Only the tests of a crate above it build it with unwinding, and
then with the standard library.) The cargo features `host` and `key-in-library` select the parts
of the interface a build has (`cpb_build_features`).

The host part is the functions of a device that hosts a group, with which the group owner manages
it: the functions of [`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md)
that are marked there as the part of the host. A build without it holds none of their code: on a
Cortex-M4F with the cipher suite 0x0001 the library is about a fifth smaller. The key-in-library part is
`cpb_core_generate_device_key`, `cpb_make_owner_key_pair` and `cpb_sign_with_owner_key`.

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

The deepest stack that a call may use is a limit of every build target
([`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md),
Section 2.7). The targets, the builds and the limits are in `.github/measurements.toml`; CI measures
every call and fails when one exceeds the limit. The builds listed there without a limit hold the
signature ML-DSA, and CI prints what they take. To measure a build, and the size of the library on
a microcontroller:

```sh
rustup component add rust-src
python3 .github/scripts/measure_library.py stack cortex-m4f without-host
python3 .github/scripts/measure_library.py size cortex-m4f without-host
```
