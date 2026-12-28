<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Platforms

Both static libraries of the C interfaces, `cpb-ffi` and `cpb-application-protocols-ffi`, build for every
platform below. Each pull request builds all of them.

<!-- The table is built from .github/platforms.toml by .github/scripts/build_platforms.py. -->

| Platform | Rust target | In CI |
| --- | --- | --- |
| Linux with glibc, x86-64 | `x86_64-unknown-linux-gnu` | Built; tests run on this platform |
| Linux with glibc, 64-bit Arm | `aarch64-unknown-linux-gnu` | Built |
| Linux with glibc, 32-bit Arm (ARMv7) | `armv7-unknown-linux-gnueabihf` | Built; tests run on an emulator |
| Linux with glibc, 32-bit x86 | `i686-unknown-linux-gnu` | Built |
| Linux with musl, x86-64 | `x86_64-unknown-linux-musl` | Built |
| Linux with musl, 64-bit Arm | `aarch64-unknown-linux-musl` | Built |
| Linux with musl, 32-bit Arm (ARMv7) | `armv7-unknown-linux-musleabihf` | Built |
| Linux with musl, 32-bit Arm (ARMv6) | `arm-unknown-linux-musleabihf` | Built |
| Linux with musl, MIPS, big-endian | `mips-unknown-linux-musl` | Built |
| Linux with musl, MIPS, little-endian | `mipsel-unknown-linux-musl` | Built |
| Linux with glibc, 32-bit PowerPC, big-endian | `powerpc-unknown-linux-gnu` | Built; tests run on an emulator |
| macOS, x86-64 | `x86_64-apple-darwin` | Built |
| macOS, 64-bit Arm | `aarch64-apple-darwin` | Built; tests run on this platform |
| iOS and iPadOS | `aarch64-apple-ios` | Built |
| iOS simulator, 64-bit Arm | `aarch64-apple-ios-sim` | Built |
| iOS simulator, x86-64 | `x86_64-apple-ios` | Built |
| watchOS, 64-bit Arm | `aarch64-apple-watchos` | Built |
| watchOS, 64-bit Arm with 32-bit pointers | `arm64_32-apple-watchos` | Built |
| watchOS simulator, 64-bit Arm | `aarch64-apple-watchos-sim` | Built |
| Windows with the Microsoft C library, x86-64 | `x86_64-pc-windows-msvc` | Built; tests run on this platform |
| Windows with the Microsoft C library, 64-bit Arm | `aarch64-pc-windows-msvc` | Built |
| Windows with MinGW-w64, x86-64 | `x86_64-pc-windows-gnu` | Built |
| Windows with MinGW-w64 and LLVM, 64-bit Arm | `aarch64-pc-windows-gnullvm` | Built |
| FreeBSD, x86-64 | `x86_64-unknown-freebsd` | Built |
| FreeBSD, 64-bit Arm | `aarch64-unknown-freebsd` | Built |
| Android, 64-bit Arm | `aarch64-linux-android` | Built |
| Android, 32-bit Arm (ARMv7) | `armv7-linux-androideabi` | Built |
| Android, x86-64 | `x86_64-linux-android` | Built |
| Android, 32-bit x86 | `i686-linux-android` | Built |
| HarmonyOS and OpenHarmony, 64-bit Arm | `aarch64-unknown-linux-ohos` | Built |
| No operating system, Arm Cortex-M4F and Cortex-M7F | `thumbv7em-none-eabihf` | Built |
| No operating system, 32-bit RISC-V, such as ESP32-C6 | `riscv32imac-unknown-none-elf` | Built |
| No operating system, ESP32-S3 (Xtensa) | `xtensa-esp32s3-none-elf` | Built |

<!-- End of the table. -->

The bus needs pointers of at least 32 bits. It works the same in either byte order: the message format fixes the
bytes of every message ([Message Format](spec/format.md)), and the tests of the crates run on a little-endian and on
a big-endian processor.

Three kinds of targets need more than the compiler named in `rust-toolchain.toml`:

- **Targets that come without a standard library** (MIPS, FreeBSD on 64-bit Arm, watchOS with 32-bit
  pointers). The same compiler builds it from the component `rust-src`:

  ```sh
  rustup component add rust-src
  RUSTC_BOOTSTRAP=1 cargo build --release --locked -p cpb-ffi \
    -Z build-std=std,panic_abort --target mips-unknown-linux-musl
  ```

- **ESP32-S3.** The processor is known only to the compiler that Espressif publishes;
  `.github/scripts/install_xtensa_toolchain.sh` installs the version used in CI.
- **Targets without an operating system** use `core` alone. `crates/cpb-ffi/README.md` says which parts of the
  library can be left out on a small device.
