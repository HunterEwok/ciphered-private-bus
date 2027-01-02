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
that are marked there as the part of the host. A build without it holds none of their code. The
key-in-library part is `cpb_core_generate_device_key`, `cpb_make_owner_key_pair`,
`cpb_make_owner_key_pair_from_seed` and `cpb_sign_with_owner_key`.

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

The deepest stack that a call may use is a limit of a build target
([`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md),
Section 2.7). The targets, the builds and the limits are in `.github/measurements.toml`; CI measures
every call and fails when one exceeds the limit. The builds listed there without a limit hold the
signature ML-DSA, and CI prints what they take; the target `aarch64` has no limits. To measure a
build, and the size of the library on a microcontroller:

```sh
rustup component add rust-src
python3 .github/scripts/measure_library.py stack cortex-m4f without-host
python3 .github/scripts/measure_library.py size cortex-m4f without-host
```

## A smaller library

For a microcontroller with little flash the workspace has the Cargo profile `microcontroller` beside
`release`: the crates of this repository are optimized for size, the whole library at once, and
their dependencies, which are the cryptography, stay optimized for speed. Cargo optimizes a whole
library at once only when it is asked for the static library alone:

```sh
cargo rustc --package cpb-ffi --crate-type staticlib --profile microcontroller \
    --target thumbv7em-none-eabihf --no-default-features --features key-in-library,suite-0x0001
```

Cargo writes the library where it writes that of `release`, in a folder with the name of the profile
instead. The archives of a release for microcontrollers are built with this profile, and all others with
`release`.

The profile gives flash and takes speed. Measured on the build above, a group member that never
hosts a group, with the cipher suite 0x0001:

| | `release` | `microcontroller` |
| --- | ---: | ---: |
| Flash on an Arm Cortex-M4F, bytes | 548 520 | 356 324 |
| Flash on a 32-bit RISC-V, bytes | 639 832 | 438 936 |
| Deepest stack of a call on an Arm Cortex-M4F, bytes | 20 560 | 19 920 |
| Deepest stack of a call on a 32-bit RISC-V, bytes | 20 528 | 19 872 |
| Packet of 16 bytes, millions of instructions | 0.381 | 0.535 |
| Packet of 1024 bytes, millions of instructions | 0.421 | 0.662 |
| New session, millions of instructions | 43.930 | 46.538 |
| New group state, millions of instructions | 36.589 | 37.801 |

The instructions are those of a 64-bit x86 processor for the operations of
`.github/measurements.toml`, counted as `.github/scripts/measure_speed.py` counts them, in a library
with every cipher suite. In the post-quantum cipher suites 0x0003 and 0x0004 the profile takes more:
a new session costs 36 and 39 percent more instructions than with `release`, a new group state 19
and 20 percent more, a packet 11 to 26 percent more. The deepest stack of a call grows there
too, by 6 and 11 percent on both microcontrollers, and by 48 percent in the suite 0x0002, all with
the implementation of ML-DSA for little memory. The size and the stack are measured by:

```sh
python3 .github/scripts/measure_library.py size cortex-m4f without-host-suite-0x0001-microcontroller
python3 .github/scripts/measure_library.py stack cortex-m4f without-host-suite-0x0001-microcontroller
```

Cargo reads profiles only from the workspace it builds. A Rust program, which uses the crate `cpb`
directly, sets the same in the profile of its own `Cargo.toml`, with `opt-level = "z"` for the
packages of this repository it depends on. With any profile it sets `codegen-units = 1`, and
`codegen-units = 2` for the crate `p256` in a profile for speed, as the profiles here do.

How much stack a call erases after its work with a secret
([`docs/spec/api.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/api.md),
Section 2.7) follows the same choice: the crate `cpb` built with `opt-level` `"s"` or `"z"` takes the
numbers measured with the profile `microcontroller`, and any other build those measured with
`release`. A program with another profile, or with crates compiled in other pieces, may use more stack
than is erased.
