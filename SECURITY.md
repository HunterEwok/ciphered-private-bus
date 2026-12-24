# Security Policy

## Supported versions

Security fixes are made for the latest release of the current major version. CPB is in early
development and has no release yet: until 1.0.0 they are made on the branch `main` and for the
latest release candidate. [Versions and Compatibility](docs/versioning.md) says what a release keeps.

## Reporting a vulnerability

Please report security vulnerabilities privately. Do not open a public issue, pull request,
or discussion.

Use GitHub private vulnerability reporting: open the
[Security tab](https://github.com/HunterEwok/ciphered-private-bus/security) of the
repository and choose **Report a vulnerability**. Only the maintainer can see the report.

Include, if you can:

- the affected part and the version or commit. The parts of the bus are: the group state
  and its approval by the group owner (owner key update, group closure); session
  announcements and the detection of a copied device key; bootstrapping and the
  bootstrapping code; packets, transfers and their keys; permissions and suspension; the
  exchange with the group owner's tool; the cipher suites and the encoding of messages. Name
  also where it is: the goals, the glossary or the message format in `docs/spec/`, a formal
  model in `models/`, or a module of the Rust crate in `crates/`;
- steps to reproduce or a proof of concept;
- the security impact (what an attacker can read, forge, replay, or disrupt).

## What to expect

- An acknowledgement within 7 days.
- An assessment within 30 days: a plan for a fix, or the reason the report is not accepted.
- For an accepted report: a fix, a published GitHub security advisory, and credit if you
  want it.

Please keep the details private until the advisory is published.

## Scope

In scope:

- the specification in `docs/spec/`: the goals, the glossary and the message format;
- the formal models of the bus and of its keys and messages in `models/`;
- the Rust reference implementation in `crates/`;
- the cryptographic constructions: signatures, the key schedule of packets, the
  bootstrapping code and its binder, and the sealing of the exchange with the group owner's
  tool.

Out of scope:

- attacks that need control of a device itself, such as physical access to a device whose
  private keys are not protected; the bus detects a copied device key, and only when the
  device can reach at least one group member;
- concealing when and how much data is exchanged, or who exchanges data with whom: that is
  the work of the transport, which the bus treats as under the attacker's control.

## Good faith

Test only against your own instances and test environments. The maintainer will not take
legal action against security research conducted in good faith under this policy.
