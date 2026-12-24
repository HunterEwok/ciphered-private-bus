# cpb-mldsa-native

ML-DSA (FIPS 204) from the C library
[mldsa-native](https://github.com/pq-code-package/mldsa-native), behind safe Rust functions. The
crate `cpb`, the core of **Ciphered Private Bus**, uses it in a build for a device with little
memory; every other build uses a crate in Rust.

The crate has something in it only in a build with the cfg below, and only such a build needs a C
compiler:

```sh
RUSTFLAGS='--cfg cpb_mldsa_backend="mldsa_native"' cargo test -p ciphered-private-bus-mldsa-native
```

The section "ML-DSA for little memory" of
[`crates/cpb/README.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/crates/cpb/README.md)
says how to build the bus with it.

On crates.io the package is `ciphered-private-bus-mldsa-native`. A program does not name it: the package
`ciphered-private-bus` depends on it.

## What is in it

- `mldsa-native/` holds the folder `mldsa-native/mldsa/` and the file `mldsa-native/LICENSE` of the release
  [v2.0.0](https://github.com/pq-code-package/mldsa-native/tree/v2.0.0) of the library, commit
  `834a90d5e846ffa1e1611bd24e160bb2e9b86d35`, byte for byte. CI compares them with that commit.
- `c/all_parameter_sets.c` compiles ML-DSA-44, ML-DSA-65 and ML-DSA-87 as one unit, with the option
  `MLD_CONFIG_REDUCE_RAM` of the library: less memory for more time. It uses no assembly code.
- `c/include/string.h` declares the four memory functions for a target without an operating system.
- `src/` holds the functions for Rust: a key pair from a seed, a signature and its check, each over
  the message representative mu, which the caller computes.

To compare the sources with the release in a clone of this repository:

```sh
git fetch --depth 1 https://github.com/pq-code-package/mldsa-native.git \
  834a90d5e846ffa1e1611bd24e160bb2e9b86d35
git diff --exit-code FETCH_HEAD:mldsa HEAD:crates/cpb-mldsa-native/mldsa-native/mldsa
git diff --exit-code FETCH_HEAD:LICENSE HEAD:crates/cpb-mldsa-native/mldsa-native/LICENSE
```

## The C compiler

The crate `cc` runs the compiler. The environment variables `CC`, `AR` and `CFLAGS` choose the
compiler, the archiver and further flags, also for one target with its name after them, such as
`CC_thumbv7em_none_eabihf`. Without them `cc` looks for the usual compiler of the target.

## License

The files of this crate are under the
[Mozilla Public License 2.0](https://github.com/HunterEwok/ciphered-private-bus/blob/main/LICENSE).
The library in `mldsa-native/` is under Apache-2.0, ISC or MIT, at the choice of its user, and its
documents under CC-BY-4.0.
