# cpb

Reference implementation of **Ciphered Private Bus** (CPB), a bus that connects the devices
of a single group owner in a private group over any transport and any network. The crate is
the core of the bus: a state machine without input or output, written without the standard
library and without allocation. It reads and writes every message and packet of the message
format and counts toward the limits of the format. See the
[repository README](https://github.com/HunterEwok/ciphered-private-bus) for the project
overview and the specification in
[`docs/spec/`](https://github.com/HunterEwok/ciphered-private-bus/tree/main/docs/spec).
