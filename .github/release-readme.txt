<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus {version}

Static libraries of the C interfaces of Ciphered Private Bus for {system}, built for the Rust
{targets}.

| File | What it is |
| --- | --- |
| `include/cpb.h` | The interface of the bus, version {api_version} |
| `include/cpb_application_protocols.h` | The interface of the application protocols, version {protocols_version} |
{libraries}
| `LICENSE` | The license of Ciphered Private Bus, MPL-2.0 |
| `THIRD-PARTY-LICENSES.txt` | The crates in the libraries, each with its license |

**Link one of the two libraries of a build, not both.** `cpb_application_protocols_ffi` already holds everything of
`cpb_ffi`; a program that does not use the application protocols links `cpb_ffi` alone.

{use}
{memory}
The libraries work with devices that speak version {format_version} of the message format. The source, the
specification and the documentation are at <{repository}/tree/v{version}>.
