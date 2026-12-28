<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Releases

A release is built by GitHub from a signed tag of the branch `main` (`.github/workflows/release.yml`) and published
by the maintainer. [Versions and Compatibility](versioning.md) says what its version means.

## What a release holds

| File | What it is |
| --- | --- |
| `ciphered-private-bus-VERSION-PLATFORM.tar.gz`, for Windows and iOS `.zip` | The static libraries of both C interfaces, their headers, and the licenses |
| `ciphered-private-bus-VERSION-source.tar.gz` | The files of the repository at the tag |
| `ciphered-private-bus-VERSION.cdx.json` | The crates that a build may hold, in the format [CycloneDX](https://cyclonedx.org) |
| `SHA256SUMS` | The SHA-256 of every file above |
| `ciphered-private-bus-VERSION.intoto.jsonl` | The attestations of the files above, one in a line |

The archives with ready libraries are in `.github/release.toml`:

| Archive | For | What it holds |
| --- | --- | --- |
| `linux-x86_64`, `linux-arm64`, `linux-armv7`, `linux-x86` | Linux with glibc: x86-64, 64-bit Arm, 32-bit Arm (ARMv7), 32-bit x86 | The whole interface, cipher suites 0x0001 to 0x0004 |
| `macos-x86_64`, `macos-arm64` | macOS | The same |
| `windows-x86_64`, `windows-arm64` | Windows with the Microsoft C library | The same |
| `android` | Android, a folder for each of its four processors | The same |
| `ios` | iOS and iPadOS with their simulators, as XCFrameworks | The same |
| `harmonyos-arm64` | HarmonyOS and OpenHarmony, 64-bit Arm | The same |
| `cortex-m4f`, `riscv32` | Microcontrollers: Arm Cortex-M4F and Cortex-M7F, 32-bit RISC-V | A device that never hosts a group, a build for each cipher suite, optimized for size; the post-quantum ones with ML-DSA for little memory |

The README of an archive names its files, and for a microcontroller what a device needs: the flash of the library
and the deepest stack of a call, from `.github/measurements.toml`, and the memory of the core for two devices, which
the library itself counts when the archive is packed. The archives for microcontrollers are built with the Cargo
profile `microcontroller`; what it costs in speed is in the [README of the library](../crates/cpb-ffi/README.md).
Every other target of [Platforms](platforms.md) builds the libraries from the source.

A program in Rust takes the packages from [crates.io](https://crates.io) instead:

| Package | Name in the code | What it is |
| --- | --- | --- |
| `ciphered-private-bus` | `cpb` | The core of the bus |
| `ciphered-private-bus-protocols` | `cpb_application_protocols` | The standard application protocols |
| `ciphered-private-bus-lowmem` | `cpb_mldsa_native` | ML-DSA for little memory, a dependency of the core |

## What was tested

A release is made only after these checks have passed with the very files it holds:

- the libraries of each archive are built twice, in different folders, and both builds have the same bytes;
- each library defines every function of its header;
- on Linux, on x86-64 and on 64-bit Arm, the whole conformance suite of the bus and that of the application
  protocols run with the libraries of the archives;
- on Linux, macOS and Windows, on x86-64 and on 64-bit Arm, a program in C runs with each library of the archive;
- on a Mac, the tools of Xcode read each XCFramework, and a program in C is linked with each of its libraries;
- the packages build from what is sent to crates.io.

The other archives are built and not run: those for Linux on 32-bit processors, for Android, for HarmonyOS and for
microcontrollers, and the libraries for iOS beyond their linking. The tests of the crates run on emulated 32-bit Arm
for every change ([Platforms](platforms.md)), and the deepest stack and the size of the builds for microcontrollers
are measured for every change (`.github/measurements.toml`).

## Check a file

The commands need the [command line of GitHub](https://cli.github.com), here for the version 1.0.0:

```sh
gh release verify v1.0.0 --repo HunterEwok/ciphered-private-bus
gh attestation verify ciphered-private-bus-1.0.0-linux-x86_64.tar.gz \
  --repo HunterEwok/ciphered-private-bus \
  --signer-workflow HunterEwok/ciphered-private-bus/.github/workflows/release-attestation.yml \
  --source-ref refs/tags/v1.0.0 --deny-self-hosted-runners
sha256sum --check --ignore-missing SHA256SUMS
```

The first shows that the release has not changed since it was published, the second that GitHub built the file from
this tag with the workflow of this repository, and the third that the file arrived whole. With
`--predicate-type https://cyclonedx.org/bom` the second shows the attested list of dependencies of an archive, and
with `--bundle ciphered-private-bus-1.0.0.intoto.jsonl` it takes the attestations from the file of the release
instead of from GitHub.

The files are built and attested in a workflow that the workflow of the release calls
(`.github/workflows/release-attestation.yml`), apart from the workflow that starts the build. This is how a build on
GitHub meets Build Level 3 of [SLSA](https://slsa.dev) version 1.0.

The tag of a release carries the signature of the maintainer. GitHub verifies it before the files are built, and shows
the result beside the tag.

## Build the same files

An archive holds the same bytes when it is built again from its tag, on Linux with
[rustup](https://rustup.rs) and Python 3.12 or later:

```sh
git clone --branch v1.0.0 https://github.com/HunterEwok/ciphered-private-bus.git
cd ciphered-private-bus
rustup toolchain install && rustup component add llvm-tools
python3 .github/scripts/release_kit.py pack linux-x86_64 ../files
```

The archives for microcontrollers also need Clang and the archiver of LLVM, `llvm-ar`, for the library in C that
their post-quantum builds hold, and a C compiler for 32-bit Arm with the emulator `qemu-arm`, for the program that
counts the memory of the core.

The bytes of the compressed files also depend on the version of zlib in Python. If only those differ, compare
the unpacked files.

## Make a release

These are the steps of the maintainer.

1. In a pull request, set the version in `Cargo.toml`, in both places of the workspace, and name the section of the
   changes in `CHANGELOG.md` by the version and the date.
2. Rehearse: run the workflow `release` by hand on `main` (**Actions**, **release**, **Run workflow**). It does all
   of the above without a tag, and leaves the files as the artifact `release` of the run.
3. Set a signed tag `vVERSION` on the commit of `main` (`git tag -s vVERSION`) and push it. The workflow makes a draft
   of the release; it stops at a tag without a signature that GitHub has verified.
4. Read the draft and publish it. A published release cannot be changed; an error is corrected with a new version.
5. Approve the run of the workflow `publish` in the environment `crates-io`. It sends the packages that crates.io does
   not have in this version, with a key that crates.io gives it for some minutes.

crates.io takes the first version of a package only from a person. While it lacks one of the packages, the workflow
sends nothing, and the maintainer does it from the tag:

```sh
cargo login
cargo publish --workspace --locked
cargo logout
```

What has to be set once:

- in the GitHub account of the maintainer, the public key that signs the tags, GPG or SSH, added as a key that signs;
- in the settings of the repository, immutable releases, a ruleset that forbids to change or delete a tag `v*`, and
  the environment `crates-io` with the maintainer as reviewer, for tags `v*` alone;
- on crates.io, for each package after its first version, a trusted publisher: this repository, the workflow
  `publish.yml` and the environment `crates-io`.
