# cpb

Reference implementation of **Ciphered Private Bus** (CPB), a bus that connects the devices
of a single group owner in a private group over any transport and any network. The crate is
the core of the bus: a state machine without input or output, written without the standard
library and without allocation. It reads and writes every message and packet of the message
format and counts toward the limits of the format. See the
[repository README](https://github.com/HunterEwok/ciphered-private-bus) for the project
overview and the specification in
[`docs/spec/`](https://github.com/HunterEwok/ciphered-private-bus/tree/main/docs/spec).

On crates.io the package is `ciphered-private-bus`; in the code of a program the crate is `cpb`.

The crate builds for targets whose `usize` has at least 32 bits, such as 32-bit
microcontrollers of the Cortex-M class; the build stops on a narrower one.
The constant-time behavior of the cryptographic primitives assumes a processor whose
multiplication takes the same time for every operand. Targets where it does not, such as the
Cortex-M3 (`thumbv7m-none-eabi`), are not supported with any cipher suite.

Each cipher suite is a Cargo feature: `suite-0x0001` to `suite-0x0004` are on by default, and
`suite-0x0005` (GOST) and `suite-0x0006` (ShangMi) are switched on by name. The feature
`key-in-library`, also on by default, lets the library hold private keys and sign with them; a
build without it contains no signing, and the device key lies outside the library.

The feature `host`, on by default as well, is what a device that hosts a group does, and with which
the group owner manages the group: bootstrapping codes, group state certificates, group states and
owner key updates, the group copy. A group member needs none of it. Without the feature those
functions return `CPB_STATUS_NOT_BUILT`, and the compiler leaves their code out of the program.

Known limitation: the block ciphers Kuznyechik (suite 0x0005) and SM4 (suite 0x0006) and the hash
function GOST R 34.11-2012 (suite 0x0005) come from crates that look bytes up in tables by indices
that depend on keys and data. On a processor with a data cache, or with a cache in front of the
memory that holds the tables, their timing can depend on keys and data. No implementation of
these algorithms without such tables is in the crate.

## ML-DSA for little memory

The signature ML-DSA of the cipher suites 0x0002 to 0x0004 has two implementations, and a build
holds exactly one of them. The default is the crate `ml-dsa`, written in Rust. The other is the C
library mldsa-native in the crate `cpb-mldsa-native`, compiled for less memory on the stack. The
messages of the bus, the interface and `cpb_build_features` are the same with both.

A cfg chooses the second one, not a Cargo feature, because features only add up and a build with
every feature would hold both:

```sh
RUSTFLAGS='--cfg cpb_mldsa_backend="mldsa_native"' cargo build -p cpb-ffi --release
```

- `cargo doc` and tests in the documentation need the same flags in `RUSTDOCFLAGS`.
- Cargo reads `RUSTFLAGS` in place of the `rustflags` of its configuration files, so a project that
  has some there adds the cfg to them.
- A build with another value of the cfg fails. A cfg with another name is no error: the build then
  holds the default. The library holds the second implementation if `cargo tree`, run with the same
  flags, lists `ciphered-private-bus-lowmem`.
- The build needs a C compiler for the target. For a microcontroller, Clang and the archiver of LLVM
  serve every target:

```sh
CC=clang AR=llvm-ar RUSTFLAGS='--cfg cpb_mldsa_backend="mldsa_native"' \
  cargo build -p cpb-ffi --release --target thumbv7em-none-eabihf \
  --no-default-features --features key-in-library,suite-0x0003
```

The builds of `.github/measurements.toml` whose names end in `mldsa-native` measure the stack of the
library with it, and each has a limit that CI holds it to: on a Cortex-M4 a group member with one of
these cipher suites stays within 72 704 bytes of stack. The builds with the default implementation
are builds for computers: their stack, several times deeper, is measured and has no limit.

```sh
python3 .github/scripts/measure_library.py stack cortex-m4f without-host-suite-0x0003-mldsa-native
```

## Tests

`cargo test` runs the unit tests, the vectors of the bus in the folder `vectors/` of the repository
included, without any network access. The tests against the vectors that the standards of the algorithms and Project
Wycheproof publish read files that are not kept in the repository. `testdata/sources.txt` names
each file, its source at a pinned commit and its SHA-256. Fetch them, then build the tests with
the cfg `cpb_published_vectors`:

```sh
sh crates/cpb/testdata/fetch-sources.sh
RUSTFLAGS="--cfg cpb_published_vectors" cargo test -p ciphered-private-bus --all-features
```

The files go to the folder published-vectors in the target directory of Cargo, or to the folder
that the environment variable `CPB_PUBLISHED_VECTORS` names for both commands. A missing file, or one whose SHA-256 differs, fails its test.
