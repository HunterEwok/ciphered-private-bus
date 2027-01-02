# Ciphered Private Bus

[![REUSE status](https://api.reuse.software/badge/github.com/HunterEwok/ciphered-private-bus)](https://api.reuse.software/info/github.com/HunterEwok/ciphered-private-bus)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/HunterEwok/ciphered-private-bus/badge)](https://scorecard.dev/viewer/?uri=github.com/HunterEwok/ciphered-private-bus)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18672/badge)](https://www.bestpractices.dev/projects/18672)

**Ciphered Private Bus** (**CPB**) is a specification of a secure logical bus for the devices of
one group owner, with formal models of the bus and of its keys and messages.

## The bus

<!-- from docs/spec/goals.md: Purpose and Scope -->
The bus connects the devices of a single group owner in a private group over any transport and any network. Group members exchange data directly under permissions the group owner approves. The bus trusts neither the network nor intermediaries.

The specification aims to let devices from different manufacturers and ecosystems work together in the same group when implemented from the specification alone.

The specification describes how the bus handles the group and its permissions, sessions, transfers and their protection, and bootstrapping a new device for the group. Its scope excludes the transport below the bus and the applications above it. The specification consists of these goals, the glossary, which defines the terms they use, the message format and the interface of the bus.
<!-- end -->

<!-- from docs/spec/goals.md: Bus Properties -->
These five properties follow from the bus topology.

1. Data goes directly from sender to receiver because there is no intermediary in the data path.
2. Data exchange has no single point of failure because a group member's failure does not disrupt transfers for which it is neither sender nor receiver, and because data exchange continues in current sessions while the host is unavailable.
3. Compromising one group member exposes only its own links.
4. A permission is one-way, so permission to send does not grant permission to send in response.
5. Removing a group member does not require the remaining group members to exchange keys again.
<!-- end -->

The text above is quoted from the [goals](docs/spec/goals.md) of the bus.

## Status

Version 1.0.0 is not released yet. It is prepared in release candidates, of which `1.0.0-rc.3` is the
latest; a candidate may change anything from the one before it
([Versions and Compatibility](docs/versioning.md), [Releases](docs/releases.md)). The documents are drafts of
specification version 1.0.0:

- [Goals](docs/spec/goals.md): what the bus does and does not do, the attacker and the assumptions.
- [Glossary](docs/spec/glossary.md): the terms of the specification.
- [Message format](docs/spec/format.md), given as data: [format.toml](docs/spec/format.toml) holds the
  bytes of every message, the cipher suites, the key derivation and the registries, and
  [format-schema.json](docs/spec/format-schema.json) is built from it;
  [format-rules.toml](docs/spec/format-rules.toml) holds what a device does with each message,
  packet, command and event. The document says how to read them and holds the security considerations.
- [C interface](docs/spec/api.md): the functions with which an application drives a device of
  the bus and the group owner manages the group on the host; [include/cpb.h](include/cpb.h) is
  built from [api.toml](docs/spec/api.toml).
- [Application protocols](docs/spec/application-protocols.md): protocols that applications use above
  the bus, with a common form of request and response: Echo, Device Description and Transfer Receipt.
- [Object transfer](docs/spec/object-transfer.md): the application protocol that carries files and
  other large data between group members, and the data of the applications that the group owner
  approves.
- [Membership request](docs/spec/membership-request.md): the application protocol with which a group
  member conveys the bootstrapping code of a new device to the host, or asks to leave the group.

The [models](models/README.md) of the bus and of its keys and messages are checked by the
commands listed there. Second, independent models of the bus and of its keys and messages, written
from the specification, are proved in Ivy and in ProVerif.
The reference implementation in Rust is in development: it reads and writes every message and
packet of the format and holds the cryptography of the six cipher suites. The core that drives a
device on top of them runs the sessions, pipes and transfers of group members, and on the host also
bootstrapping, updates of the group state, owner key updates and group closure.

To see how an application uses the bus, read the example in one file,
[two_devices.rs](crates/cpb-application-protocols/examples/two_devices.rs): a phone joins the group
of a camera, sends it a command, and gets a picture as an object, with both devices in one process.
`cargo run -p ciphered-private-bus-protocols --example two_devices` runs it. To try the bus in two
terminals of one computer, or on two computers, see the example application
[cpb-tcp-example](crates/cpb-tcp-example/README.md).

## Repository layout

| Path | Contents | License |
| --- | --- | --- |
| `docs/spec/` | Goals, glossary, message format and C interface of the bus, and application protocols above it | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |
| `docs/` | What stays compatible from release to release, and the platforms the libraries build for | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |
| `include/` | C headers: the interface of the bus, built from `docs/spec/api.toml`, and that of the application protocols with its description | [MPL-2.0](LICENSE) |
| `models/` | Formal models of the bus and of its keys and messages, and their checks | [MPL-2.0](LICENSE) |
| `crates/` | Rust reference implementation (Cargo workspace), in development | [MPL-2.0](LICENSE) |
| `crates/cpb-mldsa-native/mldsa-native/` | The C library mldsa-native, unchanged, for builds with little memory | [Apache-2.0](LICENSES/Apache-2.0.txt), [ISC](LICENSES/ISC.txt) or [MIT](LICENSES/MIT.txt) |
| `.github/` | Checks run in CI and in the Git hooks | [MPL-2.0](LICENSE) |

## Contributing

Bug reports, questions, and proposals are welcome as issues. Code from outside is not
accepted: the repository is written by its maintainer alone. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Do not report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) for
private reporting instructions.

## License, brand and citation

- **Code, models and tooling:** [Mozilla Public License 2.0](LICENSE) (`MPL-2.0`).
- **The C library mldsa-native (`crates/cpb-mldsa-native/mldsa-native/`):** `Apache-2.0`, `ISC` or
  `MIT`, at the choice of its user.
- **Specification and documentation (`docs/`):** [Creative Commons Attribution 4.0 International](LICENSES/CC-BY-4.0.txt) (`CC-BY-4.0`).
- **Name and official releases:** see [BRAND.md](BRAND.md) for trademark, naming, and
  compatibility rules.
- **Citation:** [CITATION.cff](CITATION.cff).

Every file's license and copyright is machine-readable via [REUSE.toml](REUSE.toml).
