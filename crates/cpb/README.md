# cpb

Reference implementation of **Ciphered Private Bus** (CPB), a bus that connects the devices
of a single group owner in a private group over any transport and any network. The crate is
the core of the bus: a state machine without input or output, written without the standard
library and without allocation. It reads and writes every message and packet of the message
format and counts toward the limits of the format. See the
[repository README](https://github.com/HunterEwok/ciphered-private-bus) for the project
overview and the specification in
[`docs/spec/`](https://github.com/HunterEwok/ciphered-private-bus/tree/main/docs/spec).

The crate builds for targets whose `usize` has at least 32 bits, such as 32-bit
microcontrollers of the Cortex-M class; the build stops on a narrower one.
The constant-time behavior of the cryptographic primitives assumes a processor whose
multiplication takes the same time for every operand. Targets where it does not, such as the
Cortex-M3 (`thumbv7m-none-eabi`), are not supported with any cipher suite.

Each cipher suite is a Cargo feature: `suite-0x0001` to `suite-0x0004` are on by default, and
`suite-0x0005` (GOST) and `suite-0x0006` (ShangMi) are switched on by name. The feature
`key-in-library`, also on by default, lets the library hold private keys and sign with them; a
build without it contains no signing, and the device key lies outside the library.

Known limitation: the block ciphers Kuznyechik (suite 0x0005) and SM4 (suite 0x0006) and the hash
function GOST R 34.11-2012 (suite 0x0005) come from crates that look bytes up in tables by indices
that depend on keys and data. On a processor with a data cache, or with a cache in front of the
memory that holds the tables, their timing can depend on keys and data. No implementation of
these algorithms without such tables is in the crate.

## Tests

`cargo test` runs the unit tests, the vectors of the bus in `testdata/` included, without any
network access. The tests against the vectors that the standards of the algorithms and Project
Wycheproof publish read files that are not kept in the repository. `testdata/sources.txt` names
each file, its source at a pinned commit and its SHA-256. Fetch them, then build the tests with
the cfg `cpb_published_vectors`:

```sh
sh crates/cpb/testdata/fetch-sources.sh
RUSTFLAGS="--cfg cpb_published_vectors" cargo test -p cpb --all-features
```

The files go to the folder published-vectors in the target directory of Cargo, or to the folder
that the environment variable `CPB_PUBLISHED_VECTORS` names for both commands. A missing file, or one whose SHA-256 differs, fails its test.
