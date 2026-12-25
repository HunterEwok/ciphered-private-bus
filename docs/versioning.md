<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Versions and Compatibility

Every release has one version, `MAJOR.MINOR.PATCH`, for all crates and both C libraries. It follows
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The first release is 1.0.0. The
candidates before it, `1.0.0-rc.1` and so on, may change anything from one to the next.

## What a release keeps

Within a major version, a later release keeps working, without a change in the application:

- a program in C written against the header of the bus, `include/cpb.h`, or of the application protocols,
  `include/cpb_application_protocols.h`;
- a program in Rust that uses the modules `device`, `owner_key` and `status` of the crate `cpb`, and the types
  of its module `codec` that stand in them;
- the exchange with devices that run another release of the same major version;
- the records that a device has stored.

Everything else may change in any release: other modules of the crates, items hidden from their documentation,
the text of log messages, the size of a core in memory, and the depth of the stack below the limit of its
platform.

## Versions inside a release

Three things have a version of their own, because each changes at its own pace. A new major version of any of
them comes only with a new major version of the release.

| What | Where its version stands | Within one major version |
| --- | --- | --- |
| [Message format](spec/format.md) | In every message | Devices work together; a device discards a message with another major version |
| [C interface of the bus](spec/api.md) | `cpb_api_version` | The interface only grows: functions, values of enumerations, and fields at the end of a structure that begins with `struct_size` |
| C interface of the application protocols | `cpb_protocols_api_version` | The same |

Release 1.0.0 and every later one have C interfaces of version 1.0.0 or higher. A new function, value or field
raises the minor version of its interface and of the release. CI compares both interfaces with those of the last
release (`.github/scripts/check_versions.py`) and fails if a change lacks the version it needs. It does the same
with the public interface of the crates (`.github/scripts/check_rust_interface.py`).

## Stored records

A release reads the records written by every earlier release. It writes them in its own form, so going back to an
earlier release is not supported once a later one has run.

## Minimum version of Rust

The minimum version of Rust, `rust-version` in `Cargo.toml`, may rise in a minor release and never in a patch
release.

## Security fixes

Security fixes are made for the latest release of the current major version. Before 1.0.0 they are made on the
branch `main` and for the latest candidate. A weakness of one cipher suite is answered with a new suite in a
minor release. A defect that only an incompatible message format removes is answered with a new major version, and
the security advisory names the affected versions.
