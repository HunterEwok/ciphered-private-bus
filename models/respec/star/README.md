# Bus as stars

`bus.qnt` (Quint) models the bus as a set of one-way stars derived from one
group state approved by the owner: the main host, device sessions that start
anew at every restart, decisions on stars, transfers with a greeting and a
declared length, and an adversary who holds the network and any captured
device.

`run.sh [samples] [steps]` runs random simulation: `Safety` must hold, every
`wit*` scenario must be reachable, every `mut_*` instance (one check switched
off) must break the named property. `stepHonest` is a sub-relation of `step`
used only to reach rare scenarios faster; each of its traces is a trace of
`step`.

Random simulation is evidence, not proof.
