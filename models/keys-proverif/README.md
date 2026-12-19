<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 HunterEwok -->
# The keys and messages of the bus in ProVerif

This model is in development and proves nothing yet.

`keys.pv` will be a second, independent model of the keys and messages of the bus, written from the
text of the specification ([goals](../../docs/spec/goals.md),
[glossary](../../docs/spec/glossary.md), [message format](../../docs/spec/format.md)) in another
tool, ProVerif [1]. Like the model in [`../keys/`](../keys/README.md), it is a symbolic model with
an attacker that controls the network [2], for any number of devices and sessions.

## What it is to check

The goals about the origin and secrecy of the messages of the bus:

- [confidentiality and authenticity](../../docs/spec/goals.md#7-confidentiality-and-authenticity):
  a group member accepts a packet only if it has not been modified, and only the sender and
  receiver of a packet can read its payload;
- the origin of what the group owner approves and of the group state certificate the host signs
  ([group integrity](../../docs/spec/goals.md#2-group-integrity)), and of session announcements
  and evidence of a copied key ([limiting damage](../../docs/spec/goals.md#8-limiting-damage));
- sessions a device ended before its compromise stay secret
  ([limiting damage](../../docs/spec/goals.md#8-limiting-damage));
- bootstrapping of a new device with a bootstrapping code
  ([group integrity](../../docs/spec/goals.md#2-group-integrity));
- the sealed exchange of the group owner's tool with the host on admission
  ([group life cycle](../../docs/spec/goals.md#group-life-cycle)).

## Tool

| Program | Version | Source |
| --- | --- | --- |
| ProVerif | 2.05 | <https://bblanche.gitlabpages.inria.fr/proverif/> |

`proverif keys.pv` reads the skeleton and reports that it has no query. That is a check that the
file is read, not a proof.

## What it does not have yet

`keys.pv` declares the network and the primitives of a cipher suite (signature, key encapsulation,
authenticated encryption, hash and key derivation, as in Section 4.9 of the message format) as ideal
functions, and an empty process. It has no roles, no events, no queries and no check in CI.

## References

1. B. Blanchet. Modeling and Verifying Security Protocols with the Applied Pi Calculus and
   ProVerif. Foundations and Trends in Privacy and Security 1(1-2), pp. 1-135, 2016.
   doi:10.1561/3300000004
2. D. Dolev, A. Yao. On the security of public key protocols. IEEE Transactions on Information
   Theory 29(2), pp. 198-208, 1983. doi:10.1109/TIT.1983.1056650
