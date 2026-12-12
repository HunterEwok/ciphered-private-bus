<!-- SPDX-License-Identifier: MPL-2.0 -->
# Models of the bus

| Directory | Model | Tool | Check |
|---|---|---|---|
| [`bus/`](bus/README.md) | The bus: groups, stars, sessions, transfers, the receiver's window, and an adversary that owns the network and may capture any device. Proved for any size. | mypyvy with Z3; the proof also with CVC4 | `sh check_bus.sh` |
| [`keys/`](keys/README.md) | The keys and messages of the bus: what proves the origin of every message, and the introduction of a new device by an invitation. | Tamarin | `sh check_keys.sh` |

The bus model takes the origin of messages as assumptions on the environment; the keys model
proves them as lemmas. Each check prints one `PASS` or `FAIL` line per check and ends with
`ALL PASS`.
