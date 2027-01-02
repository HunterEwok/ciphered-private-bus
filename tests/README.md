# Conformance Suite

The conformance suite checks an implementation of the bus against the specification. It drives an
implementation only through the C interface, `include/cpb.h`, and builds nothing from its sources:
it links a static library of the implementation and calls the functions of the header
([C interface](../docs/spec/api.md), Section 11.3). It is written apart from the implementation.
A second set of tests checks an implementation of the
[application protocols](../docs/spec/application-protocols.md) in the same way, through
`include/cpb_application_protocols.h` ([below](#tests-of-the-application-protocols)).

## Layout

| Path | What | Language |
| --- | --- | --- |
| `tests/requirements.toml` | every requirement of the message format and the interface, and the tests that check it | TOML |
| `tests/model.toml` | every property and run of the models of the bus, and what checks or reproduces it | TOML |
| `tests/cpb-sys/` | the declarations of `include/cpb.h` and a check, at build time, that each structure has the layout the C compiler gives it | Rust, written by `tools/make_ffi.py` from `docs/spec/api.toml` |
| `tests/simulator/` | the group simulator | Rust |
| `tests/conformance/` | the tests of the bus from the text | Rust |
| `tests/application-protocols.toml` | every requirement of the application protocols, and the tests that check it | TOML |
| `tests/object-transfer.toml` | every requirement of the application protocol Object Transfer, and the tests that check it | TOML |
| `tests/membership-request.toml` | every requirement of the application protocol Membership Request, and the tests that check it | TOML |
| `tests/cpb-application-protocols-sys/` | the declarations of `include/cpb_application_protocols.h` and the check of their layout | Rust, written by `tools/make_ffi.py` from `include/cpb_application_protocols.toml` |
| `tests/application-protocols/` | the tests of the application protocols from the text | Rust |
| `tests/stub/` | a library of each header that does nothing on the bus | C, written by `tools/make_ffi.py` |
| `tools/build_stub.sh`, `tools/build_core_library.sh`, `tools/wrap_library.sh` | the builds of the library the tests link | shell |
| `tools/run_conformance.sh`, `tools/library_features.py`, `tools/run_tests.py`, `tools/write_results.py` | a run against one commit of the implementation, whole and without the host, and its results files | shell, Python |
| `tools/cpb_format/` | a second reader and writer of the message format, read from `docs/spec/format-schema.json`, which is built from `docs/spec/format.toml` | Python |
| `tools/make_vectors.py` | the generator of the message vectors | Python |
| `tools/cpb_device/`, `tools/captured_device.py` | devices whose keys the attacker holds, and a group owner with the owner keys, for the simulator | Python, on `tools/cpb_format` and `tools/cpb_crypto` |
| `vectors/format/` | message vectors, one file for each cipher suite | JSON, `vectors/schema.json` |
| `tools/cpb_application_protocols.py`, `tools/cpb_object_transfer.py`, `tools/cpb_membership_request.py` | a second reader and writer of the messages of the application protocols, of those of Object Transfer with application data, and of those of Membership Request | Python |
| `tools/make_application_protocol_vectors.py`, `tools/make_object_transfer_vectors.py`, `tools/make_membership_request_vectors.py`, `vectors/application-protocols/` | the vectors of the application protocols | Python, JSON, `vectors/application-protocols-schema.json`, `vectors/object-transfer-schema.json`, `vectors/membership-request-schema.json` |
| `tools/cpb_crypto/` | the algorithms of the cipher suites | Python, on the libraries of `tools/requirements.txt` |
| `tools/crypto_tests/` | the check of each algorithm against the vectors of its source | Python |
| `tools/extract_source_vectors.py`, `vectors/sources/` | the vectors that the defining texts print, and a few key pairs of the published tests of the NIST ACVP server and of OpenSSL, copied from those texts by a program | Python, JSON |
| `tools/fetch_vector_sources.py` | the vectors of Project Wycheproof and the NIST ACVP server, each file pinned by commit and SHA-256 | Python |
| `tools/make_crypto_vectors.py`, `vectors/crypto/` | the cryptographic vectors of the bus, one file for each cipher suite | Python, JSON, `vectors/crypto-schema.json` |

## Requirements

`tests/requirements.toml` has one row for each requirement:

- every statement of the [rules of the message format](../docs/spec/format-rules.toml) that has an `id`:
  those with a key word of BCP 14, and the others, which say what a device discards or takes;
- every outcome of those rules, by its states and inputs;
- every sentence of the [interface](../docs/spec/api.md) with a key word of BCP 14.

Each row has a permanent identifier, the place of the requirement and the tests that check it, or
says why no test can check it through the interface (`outside`), or what its test still needs
(`awaits`), which the check lists on each run. A row with tests may say what of the requirement they
do not reach (`not_reached`). A test names the rows it checks with a comment
`Requirement: <identifier>` above its function. `.github/scripts/check_requirements.py` checks that
every requirement has its row, that every row says the words of its requirement, and that every row
names a test that exists; `check_requirements.py --missing` prints a row for each requirement that
has none.

## Algorithms of the Cipher Suites

`tools/cpb_crypto/` gives every algorithm of the cipher suites of the
[message format](../docs/spec/format.md), Section 4, to the tools that write vectors. Each one is
taken from a library pinned by hash in `tools/requirements.txt` or written in `tools/cpb_crypto/`
from the text that defines it, apart from the implementation under test. Keys come from
seeds, and every signature and encapsulation is deterministic, so that a vector is the same every
time it is written: ML-DSA and ML-KEM are made by pure Python libraries and checked again by OpenSSL,
whose own signatures and encapsulations are randomized. The GOST and SM2 signatures take their
nonce from an HMAC of the message under the private key, by a rule of these tools, and every one is
checked by a second implementation.

Before any algorithm writes a vector of the bus, `tools/crypto_tests/` checks it, and the library
under it, against the vectors of its source:

| Source | Where | Algorithms |
| --- | --- | --- |
| the text that defines the algorithm | `vectors/sources/`, written from the text by `tools/extract_source_vectors.py` | SHA-256, SHA-384 (RFC 6234), HMAC (RFC 4231), HKDF (RFC 5869), ChaCha20-Poly1305 (RFC 8439), SM4-GCM (RFC 8998), DHKEM(P-256) (RFC 9180), ECDSA P-256 (RFC 6979), X-Wing (its draft, revision 11), SM3 and SM2 (the examples of GB/T 32905 and GB/T 32918.2 in their drafts), GOST R 34.11-2012 (RFC 6986), Kuznyechik (RFC 7801), MGM (RFC 9058), HMAC, the key derivation and the parameter sets of GOST (RFC 7836), GOST R 34.10-2012 (RFC 7091), key pairs of ML-DSA-87 and SLH-DSA-SHA2-192s (the ACVP server) and of SM2 on curveSM2 (OpenSSL, one of them from GM/T 0003.5), and HKDF, TLSTREE, Kuznyechik-MGM records, ECDHE and signatures as TLS 1.3 uses them (RFC 9367, Example 1), the key encapsulation of the HPKE cases with ML-KEM-1024 and X-Wing (draft-ietf-hpke-pq, revision 05, A.3.1 and A.5.1), SPAKE2+ on P-256 and P-384 (RFC 9383, Appendix C), SESPAKE on id-tc26-gost-3410-2012-256-paramSetA (RFC 8133, Appendix A.2.6) |
| Project Wycheproof | fetched by `tools/fetch_vector_sources.py` | HMAC, HKDF, ChaCha20-Poly1305, AES-GCM, SM4-GCM, ECDSA P-256, ECDH P-256, X25519, ML-DSA, ML-KEM |
| NIST ACVP server | fetched by `tools/fetch_vector_sources.py` | ML-DSA, ML-KEM, SLH-DSA-SHA2-192s |

```sh
python3 tools/fetch_vector_sources.py
python3 -m venv /tmp/cpb-crypto
/tmp/cpb-crypto/bin/pip install --require-hashes --no-deps --only-binary :all: -r tools/requirements.txt
/tmp/cpb-crypto/bin/python -m unittest discover -s tools/crypto_tests
```

The fetched files are kept outside the repository, in the folder vector-sources of the build output.
A file that cannot be fetched skips its test with "source unavailable"; a file that is not the one
pinned fails.

## Cryptographic Vectors of the Bus

Each file of `vectors/crypto/` holds, for one cipher suite, what the algorithms of the suite give
in the places where the [message format](../docs/spec/format.md) uses them: `ExpandWithLabel` and the
key schedule of each key exchange in both directions (Sections 10.1 and 10.2), every `RefHash` label
(Section 10.4), the binder (Section 10.3), signatures over `SignatureContent` (Section 3.4), those
of a recovery key proof and of an owner key confirmation with them (Sections 6.9 and 6.10), `Encap` and `Decap` to the session key pairs
(Section 4.9), packets sealed at chosen sequence numbers (Section 9.2), and the exchange of the short
bootstrapping code with the cases each side refuses (Section 8.6). With them stand seeds that a group
owner may keep and the public key of the key pair each determines ([interface](../docs/spec/api.md),
Section 8.1): published key pairs, the ends of the range of the private keys and seeds that determine
none. Every other input comes from SHAKE256 of a label, so the files are the same on every run, and `tools/make_crypto_vectors.py --check` fails if a
file differs from what the generator writes.

A case has the result `valid` where a receiver accepts it, `invalid` where it refuses it, and
`acceptable` where the text allows either. A signature or an encapsulation in these files is an input
to signature verification or `Decap`: an implementation signs and encapsulates with its own fresh
randomness, and those bytes are never compared with the vectors. The private keys are in the form
each file names, since the format does not define one.

`KeyContext` (Section 10.2) names the encapsulation that carried each side's secret by its
`EncapsulationRef`, the `RefHash` of the encapsulation under the label
`"CPB encapsulation reference"`.

`tools/crypto_tests/test_bus_vectors.py` checks every file a second way: it reads each structure
back with the reader of `tools/cpb_format/`, computes every hash, HMAC and HKDF value with other
libraries, verifies every signature, and opens every encapsulation and packet.
`test_second_implementations.py` beside it opens the packets and verifies the signatures whose keys
are points with code apart from `tools/cpb_crypto/`, which first passes the published examples, and makes
the public key of every seed again.

## Message Vectors

Each file of `vectors/format/` holds the vectors of one cipher suite. A vector is bytes, how a
receiver comes to read them (from the transport, as the plaintext of a packet, or as a structure
the implementation builds itself), and what the receiver does: it takes them, with the value it
reads, or discards them, with the check of the [interface](../docs/spec/api.md), Appendix A.5, that
the format names, or `null` where the format says that the bytes are discarded without naming a
check. Every vector names the section of the format that says so and the rows of
`tests/requirements.toml` it shows. Where bytes break more than one rule, the vector names the check
that comes first: the major version (Section 3.6), then the checks of Section 3.5 in the order it
lists them, the kind before the cipher suite, the cipher suite before the length, and the length
before a malformed list, a number outside its values or a tail. A message of a kind that the cipher
suite does not define, such as a short code message in suite 0x0006, is discarded at its kind
(Section 4.2).

The expected outcome of each vector is written by hand in `tools/make_vectors.py` from the text, and
the reader of `tools/cpb_format/` must agree with it before the file is written. Every signature in
an accepted vector verifies, by the algorithms of `tools/cpb_crypto/`, under one of the signing keys
that the file lists, and every field that names a signing key holds it; an accepted signed structure
also gives the content its signature covers (Section 3.4), and `tools/crypto_tests/` verifies each, and
each signature inside an accepted vector over the Group the text gives it.
A signature here is an input to signature verification: an implementation signs with its own fresh
randomness, and those bytes are never compared with these. The other bytes, such as hashes, come
from SHAKE256 of a label and do not match what they name, so the files are the same on every run.
`tools/make_vectors.py --check`, run with the libraries of `tools/requirements.txt`, fails if a file
differs from what the generator writes, and the sizes the writer gives the messages of a fixed size
are those of the format, Section 13.4.

The cases that do not depend on the cipher suite, such as a value outside its range, a line set in
another form, or the length of a list set to one more than the bytes that follow it and to the
largest value of its width, are in the file of suite 0x0001; every file has a well-formed instance of every
structure the suite defines and the cases whose bytes the suite changes.

## Simulator

`tests/simulator/` runs many cores of one library in one program, as the
[interface](../docs/spec/api.md), Section 11.3, describes, each only through the header. Everything
around them comes from one seed: the network, which delivers, delays, repeats, reorders, drops,
changes or adds messages; the time; the random bytes of the platform; the key store outside the
library, with the device keys, the owner keys and the recovery keys; and the nonvolatile memory. A store request waits for its confirmation as long as a test
wants, and the power can fail at any point between the two: the memory then gives back the old
record or the new one, whole, as Section 5.2 of the interface says. A write or a deletion can also fail, and
the memory may have carried it out all the same: a failure that is reported says nothing of what is kept. Each
call, output and fault goes into the history of the run, which a failed test prints with its seed;
the same seed repeats the run.

The simulator reads every output the library gives and checks the rules of the interface on it,
such as the order of the parts of a message (Section 2.6); a library that breaks one fails the test
that met it.

## Captured Devices

The goals leave outside the bus a device whose keys the attacker holds: what it sends under its own
keys is its own. What the other devices do with it is not: a core must still discard what the text
says it discards, whoever sealed it. `tools/cpb_device/` is such a device, written from the format
alone with `tools/cpb_format` and `tools/cpb_crypto`, apart from the implementation under test. It
joins a group as any device does: it bootstraps with a code, takes its group state, announces its
sessions and exchanges packets; it can also be the host. A test then has it seal, under the keys
it holds, what an honest device does not send: a packet of a kind its key does not carry, a group
state certificate under a number it already used, a group state update packet that is malformed, a
packet under the keys of a session it has ended. Beside it stands the group owner, with the owner keys
and the recovery keys that no core holds ([interface](../docs/spec/api.md), Section 8.1): it signs what a core asks it to,
and writes owner key confirmations, full group states, owner key updates, group closures, recovery key proofs and group
copies that no honest host makes. The device key of a core that keeps its key outside is there too, so
that a test signs what that device never signed.

`tools/captured_device.py` serves these devices to the simulator, one JSON line for each request
and each answer; the simulator delivers what they send and gives them what is sent to them, as for
any other participant. It runs in the Python of `CPB_PYTHON`, which has the libraries of
`tools/requirements.txt`, each pinned by hash.

## Tests of the Bus

A test in `tests/conformance/` names its requirement rows and section, says what the text expects
at the interface and what the library did, and fails on a missed MUST; a missed SHOULD is a
deviation, listed apart. Each check appends one line to the file named by `CPB_RESULTS_LOG`.

A test that needs a library that works on the bus is marked
`#[ignore = "needs an implementation of include/cpb.h"]`. Every test is built on every change, and
those that any library passes run on the stub:

```sh
sh tools/build_stub.sh /tmp/cpb-stub
cd tests && CPB_PYTHON=/tmp/cpb-crypto/bin/python CPB_LIBRARY_DIR=/tmp/cpb-stub cargo test --workspace
```

## Tests of the Application Protocols

`tests/application-protocols/` checks an implementation of the
[application protocols](../docs/spec/application-protocols.md), with
[Object Transfer](../docs/spec/object-transfer.md) and
[Membership Request](../docs/spec/membership-request.md), through `include/cpb_application_protocols.h`, over the core of the same library: one static library has the
functions of both headers. The simulator runs the devices, with the network, the time, the
nonvolatile memory and the power failures of the tests of the bus, and the library of the protocols
stands on the core of a device as an application puts it there. Beside such a device stands one that
has the core alone. The test writes the bytes of its transfers and reads those it is sent, so it can
send what a library would not, such as a malformed message, a copy with another boot count or an
answer to no request, and it sees each message as it is on the bus.

`tests/application-protocols.toml` has one row for each requirement of the document: every sentence
with a key word of BCP 14; every other sentence of Sections 2 to 7 that says what a device discards,
sends or executes; every row of the tables of outcomes (Section 3.5), of the responder (3.6), of
errors (3.9), of receipts (6.1) and of failures (Appendix B); and every example of Appendix A.
`tests/object-transfer.toml` has the same rows for Object Transfer, whose tables are those of Sections 3
to 5, 6.4, 7 and 8 and of Appendix B, and `tests/membership-request.toml` for
[Membership Request](../docs/spec/membership-request.md), whose tables are those of Sections 3, 6 and 7 and of
Appendix B.
`outside`, `awaits` and `not_reached` mean what they mean in `tests/requirements.toml`, and
`.github/scripts/check_protocol_requirements.py` checks these tables as described above for the other one.

`tests/application-protocols/tests/schedules.rs` plays random schedules of three devices: requests
of both modes, copies, answers and refusals in any order, notifications, questions about transfers,
packets lost, repeated and delivered late, new sessions, restarts and new group states. At the end a
judge compares what each side reports with what the other did: no request of the mode at most once is
executed twice, a response is the one its responder gave, an exchange has one outcome, no notification
is given twice, and no receipt calls a transfer complete whose last packet was never sent. `fuzz_messages.rs` changes the bytes of
messages, `fuzz_objects.rs` those of the requests and responses of Object Transfer and of application
data, and `fuzz_membership.rs` those of Membership Request and of the records of its host, and the second reader of the tests says what a device has to do with each. All of them take their
number of inputs from `CPB_FUZZ_INPUTS` and their seed from `CPB_FUZZ_SEED`, or a fixed one without it, and
a finding begins with the variables that repeat it, as one of the fuzzers of the bus does.

Each of these tests uses one cipher suite: the one that `CPB_CONFORMANCE_ONLY_SUITE` names or, without it, the
first that the library supports. With `--suite application-protocols --cipher-suites 0x0001 0x0003`,
`tools/run_tests.py` runs every test in each suite named there, and the name of the suite stands beside that of
the test. CI runs them in the quick suites for every pull request and in 0x0002 and 0x0005 every night.

Each vector of `vectors/application-protocols/messages.json` is the bytes of one message and what its receiver
does: it takes it, with the value it reads, discards it, answers `malformed_request`, or ends the
exchange with the outcome "response not understood". The examples of Appendix A are read from the
document; the others are written by hand in `tools/make_application_protocol_vectors.py`, and the reader
of `tools/cpb_application_protocols.py` must agree with every one before the file is written. The tests
in Rust have a reader of their own, which has to agree too, and give each vector to the library. The
vectors of Object Transfer are written and read in the same way by `tools/make_object_transfer_vectors.py`
and `tools/cpb_object_transfer.py`, and those of Membership Request by
`tools/make_membership_request_vectors.py` and `tools/cpb_membership_request.py`.

A test that needs a library that works on the bus is marked
`#[ignore = "needs an implementation of include/cpb_application_protocols.h"]`; the others run on the
stub with those of the bus. With `CPB_CONFORMANCE_SUITE=application-protocols` before it, the command
[below](#a-run-against-an-implementation) builds the package `cpb-application-protocols-ffi` in place of
`cpb-ffi`, runs these tests alone, and writes one results file: their groups need a host, so there is
no run without it.

## Models of the Bus

`tests/model.toml` ties the [bus model](../models/bus/) and the [keys model](../models/keys/) to
the tests. It has a row for each `safety` line of `models/bus/bus.pyv`, for each run of
`bus_traces.pyv.part`, which a core can take, and of `bus_impossible.pyv.part`, which no core may
take, for each lemma of `models/keys/keys.spthy` that its comment calls a run and for each variant
its header lists that breaks a lemma. A row names the tests that reproduce the run or check the property, or says what the tests
still need (`awaits`) or why the interface does not show it (`outside`); a row of an impossible run
with tests also says how the core refuses it (`refused_by`), and a row of a run the format allows
only in part says which part a core does not reach and why (`narrowed_by`). A test named by a run passes through
the steps that make the run what it is and checks its outcome; it does not repeat the run step by
step. A variant of the keys model leaves out
one check of a device: the tests of its row make sure the core makes that check.
`.github/scripts/check_model_table.py` checks that every property, run, lemma and variant has
exactly one row, that the description of a run or a variant is the one of the model, and that every
test a row names exists; with `--coverage` it lists the steps of the bus model that no run with a
test takes, and the rows of `docs/spec/api-trace.toml` none of whose elements a test names.

The properties marked `oracle = true` are checked after every step of every test that builds a
group (`tests/conformance/src/oracle.rs`), on what the simulator sees of each core, read as the
model reads its relations:

| What the simulator sees | Relation of the bus model |
| --- | --- |
| `group_state_number` of the state snapshot (`cpb_core_get_state`), `CPB_EVENT_GROUP_STATE_ACCEPTED` | `known(D)`, the group state a device holds |
| a group state the group owner signs, asked with `cpb_core_poll_signature_request` | `issued(E)` |
| `epoch` of the state snapshot; the epoch of `CPB_EVENT_GROUP_STATE_ACCEPTED` | `oepoch(D)`; `g_epoch(known(D))` |
| `role` other than `CPB_ROLE_OUTSIDE` | `bound(D)` |
| `CPB_EVENT_STOPPED`; `CPB_EVENT_GROUP_CLOSED` of the host | `stopped(D)`; `closing(D)` |
| `CPB_EVENT_SESSION_STARTED`, a power failure | the device starts a session (`restart`): what it held of others' sessions ends |
| `CPB_EVENT_READY`; `ready`, `host_number` of the state snapshot | `has_l(D)`; `held_l(D)` |
| `CPB_EVENT_PEER_SESSION_STARTED` | `peer(D, F, X)`: the session of another device it holds |
| `CPB_EVENT_TRANSFER_OPENED` (incoming), with the declared length and the receiver's limit | `acc_setup(K, L)` and `lim(K)` |
| `CPB_EVENT_PACKET_ACCEPTED` (incoming), with the packet number and the end flag | `acc_d(K, Q, C)`, `acc_end(K, Q)` |
| `CPB_EVENT_SUSPENSION_CHANGED`, `CPB_EVENT_KEY_REVOCATION_CHANGED` | `l_susp`, `l_copied` of the certified group state it holds |
| `CPB_EVENT_COPIED_KEY_EVIDENCE` | `copied(D, F)` |
| a message a core puts in flight, by its kind and the key reference it is addressed to | `sent_setup`, `sent_d`, `hstate_packet` and the other steps that send |
| the records of a device given to another core or put back older | `bad(D)`: the oracle checks nothing of what that device does |

The properties of the model say what a device must not do, and a device that discarded everything would
keep to them. So the oracle also holds a device to the packets it has to take
(`tests/conformance/src/owed.rs`): a setup or data packet of an honest sender, given unchanged and for
the first time, has to be accepted where the interface shows that every condition of
`docs/spec/format.md`, Sections 9.5 and 9.13, holds, whatever the network delivered before it or lost.
Where a condition does not show, such as whether a group member holds the line of another, the packet is
not judged. The fuzzers of schedules and of lives say how many packets they judged and which condition kept
the others out, and that of lives fails if there were none; `tests/conformance/tests/owed_packets.rs` checks that in a group that
nothing disturbs every packet is judged. A display name is for people, and no exchange waits for one (Sections 6.3 and
9.15): none of these checks asks whether a device holds a name, and a display name packet that is lost, late or
repeated excuses nothing. `tests/conformance/tests/display_name_packets.rs` plays each of these cases on its own.

A third part (`tests/conformance/src/deliveries.rs`) looks at the message each event came from, which no
snapshot tells: a device takes the bytes of a setup or data packet at most once, whatever began or ended
in between (`docs/spec/format.md`, Section 9.5); a group member becomes ready only by a message of the
host that it then shows (Section 9.6); and a device that is given an announcement of a copy of itself
stops (Sections 7.2 and 7.3).

A run that ended well is not over: when its world is dropped, the network loses nothing more and reaches
everyone, every waiting store request is carried out and the time passes on, and then two things are
checked of every device (`tests/conformance/src/at_rest.rs`, `full_load.rs`). Its nonvolatile memory holds
the records of the state it is in, as `docs/spec/format.md`, Appendix C.1, and `docs/spec/api.md`, Appendix
A.3, list them, and no other; a stopped device may also hold what it held when it stopped, but for what it had
to delete before. And it still has the room its limits state: it is filled with transfers, the
host with bootstrapping codes, both twice, and after new sessions of all the host and each ready group
member hold the session of each other. No test asks for this ending and none can leave it out; a test that
fails or whose library broke a rule of the interface has none, and of a test that builds many groups the
first eight take the full load, of a fuzzer every one. `tests/conformance/tests/at_rest.rs` checks that in
a quiet group the ending reaches every device.

The interface does not show the memory of a device that no event, record or snapshot reports: the
owner key update records it keeps, the rank of a packet under the receiver's limit, the sessions of
the attacker. The properties about them are `outside` or are checked by the tests their rows name.

## A Run against an Implementation

```sh
sh tools/run_conformance.sh COMMIT RESULTS_FILE
CPB_CONFORMANCE_SUITE=application-protocols sh tools/run_conformance.sh COMMIT RESULTS_FILE
```

The first command builds the library of one commit of the implementation with `tools/build_core_library.sh`, checks
that it exports every function of the header, runs every test, the marked ones included, and writes
the results file with `tools/write_results.py`: for each check the test, the requirement rows and
the section, what the text expects, what the library did, and the seed; the tests that stopped
without a result; those that stopped on `CPB_STATUS_NOT_BUILT`, apart where `cpb_build_features`
does not say that the function is left out; the deviations from a SHOULD; and the requirements on
the implementation that no test can check through the interface.

Then it does the same with the library built without the part of the host, as a device that never
hosts a group has it (`docs/spec/api.md`, Section 2.7), and writes a second file beside the first,
whose name ends with `-without-host`. There a function of the host has to return
`CPB_STATUS_NOT_BUILT`, and the tests whose group has a core as its host stop at the first such
function; the rest, those with a captured host among them, check a group member without that part.

`tools/run_tests.py` runs the tests: it builds the test programs once and gives each test a process
of its own, as many at once as `CPB_CONFORMANCE_JOBS` says or, without it, one for each processor.
A test that crashes ends no other.

`long-tests.toml` names the tests that take long, with their seconds. `tools/run_tests.py` starts the longest
first, and one that goes through every cipher suite gets a process for each suite of the library; with
`CPB_CONFORMANCE_ONLY_SUITE=0x0002` before a command the tests of every suite go through that one alone. At the end
it prints a table of the tests that took five seconds or more: the seconds each took, those in which it waited for the library and for
the captured devices, and the same for each cipher suite. The numbers of `long-tests.toml` come from that table.

The long tests, whose names begin with `long_`, such as the one that brings a key of suite 0x0005
to its limit of 2^21 failed packets, are left out of that run and are run with
`CPB_CONFORMANCE_LONG=1` before the command.

A core that gives outputs without end, such as one log record again and again, breaks a rule of the interface:
the simulator stops polling it after 65536 outputs or 256 MiB of messages and records, and the result line tells
how many of each kind it gave and its first log records.

With `CPB_CHECK_ONE_STORE_REQUEST=1` before the command, the simulator checks in every test that a core asks
to write or delete a record only once its earlier request for that record is confirmed; a core that asks before
fails each check made after it in that run, and the result line names the record.

What a test reads from the log is the same in debug and in release mode ([api.md](../docs/spec/api.md), Section
9.3): the simulator keeps the records of level `CPB_LOG_DEBUG` apart. With `CPB_CHECK_DIAGNOSTICS_MODE=debug` or
`=release` before the command, it puts every core in that mode as soon as it is made; without it a core keeps the
mode that follows the build of the library.

The fuzzers, in the test files whose names begin with `fuzz_`, change the messages, records,
bootstrapping codes and group copies a run of the bus gave and give them to the implementation through
every path by which bytes enter it (`docs/spec/api.md`, Sections 4.1, 5.2, 7.2, 7.3 and 8.5), and play
random schedules of a group: deliveries in any order, lost and repeated messages, transfers, new
sessions, power failures, the next deadline, suspensions, next group states, owner key updates, group
copies and changes of the host, with the oracle of the bus model after every step.
`fuzz_failing_storage.rs` plays such schedules while the applications carry out, fail or delay each write
and deletion that a core asks for and the power fails at any moment, also between a request and its
answer; a request that is reported as failed may have been carried out. Every device has to start again from the
records it holds, in the state in which it worked before. Requests for one record are carried out in
the order in which the core made them, those for different records in any order. One of its two fuzzers also
bootstraps new devices, which the group owner admits or refuses; one of its steps lets the deletion of the
record of a decided request fail, brings another new device and restarts the host, and the run says in how
many of its schedules a host started from both records. In both a device misses a group state and takes it from
a `HostLine`, so that it stores the display names when they come, while requests fail and the power is lost;
`tests/conformance/tests/display_name_records.rs` takes each store request of the two names on its own.
`fuzz_storage_faults.rs` lets one store request go
wrong in each of its runs: a group goes through one act, such as an admission or a new host, some of them also
after an owner key update, another new host or an approval whose group copy was not saved, and that write or deletion fails, or the device loses its power
right before it, right after it, or before it while the requests that wait with it are carried out; or the
request fails, carried out all the same or not, and the power is lost later, after the next request or once
the device asks for none. Of requests
that a device makes at once any may have been carried out when its power fails. The act has to come about once it
is done again, and a device that lost a write and went on is started again before its records are looked at. The tests whose names begin with
`long_store_faults_`, one for each act and what went before it, take every request of the act, one run for
each way, and one for each choice among requests made at once. Both name each kind of finding once, with the number
of its runs and the account of the first, which begins with `CPB_FUZZ_STORE_FAULT=` and the name of the run; with
that variable the test that the account names plays that run alone, and the tests of the other acts play none. `fuzz_one_group_lives_on` keeps one group through cycles of admissions, new hosts, owner keys and
removals, a cycle for every 100 inputs, and after each cycle the group is put to the rest described above;
the seed of the run says its suite. `orders_of_events.rs`
leaves nothing to chance: a group goes through one act once for each order of a few of its events, which are the
deliveries, the confirmations of store requests, one power loss of any device and one group state that the group
owner approves beside the act. A run leaves the plain course at any one event, and two or three events in a row, by
the length of the act, come in any order; of the orders that differ only in events which change nothing for each other
one is played. `CPB_EVENTS_IN_ANY_ORDER` gives the row another length, and each event more makes three to five times
the runs. A finding names the events of its run and comes again when its test is run again. No run lives long enough to reach the largest epoch or group state
number, so in `near_the_limits.rs` a captured host begins a group just below them, and the group is put to the
same rest at each. `fuzz_lives.rs` plays the lives of a group among the
devices of an attacker: the host is a core device or a captured one and two more captured devices are group
members; the group owner admits and removes devices and closes the group; some of the transfers go on until the
session ends, a group state changes or the device stops, and each end is told once; a captured host revokes keys and
takes the revocations back, a captured device passes on in its own session what the host signed, and the
attacker gives earlier messages again, to their receiver or to another device, brings an owner key update
alone, cuts a device off and starts a copy of one. In a part of the lives the network treats the display name packets in a
way of their own: it loses all of them, or loses, repeats and reorders them where the others arrive in order. The storage of a core device fails or loses its power at a request,
its application is slow to confirm its records, to send its messages or to take its events, and a device runs
out of sessions. Each life takes about half of these kinds of steps, and at least one of the stories
(`Move::STORIES` in `conformance/src/lives.rs`), which are several steps in a row, such as a device that hears what
a copy of it announced, or packets that come again after a revocation was taken back. A life takes its story more
often than any other step, after a move of the host to a device of the kind it needs; lives in a row have one story
after another. The last result line of a run, and each life that fails, says how often each situation came about, and
a run of many lives that all ended well fails if a story never came to its last step. `kept_lives.rs` plays
lives that are written down, as the next section says. Every run of the schedules of `fuzz_schedules.rs`
also plays the ones named in `KEPT_SCHEDULES`, whatever its number of inputs. A message or a code that is
taken is judged as well as one that is refused: what a signature or an authentication tag covers has to
be what a participant made, and a refusal has to name its check and to change nothing. The messages of
the exchange of a short bootstrapping code go to the host or to the new device while it stands at the
step that awaits them; a confirmation of the host with a wrong `confirmP` has to fail the attempt, and
after any other changed message the exchange has to end with the new device bootstrapped. A changed group
copy goes to the second reader of the format too, and a copy that it finds wrong must not be taken. What
is right is given too, a record, a code or a copy as it was made or the next step of the bus after the
inputs, so an implementation that answers every input alike does not pass.

Each fuzzer gives 200 inputs in that run to each of its parts, such as the states of a device. The inputs go
to the cipher suites of the library in turns, so the run meets each suite in some part, and a long run meets
each in every part:

| Fuzzer | One suite after the other gets | Every suite has inputs from |
| --- | --- | --- |
| `fuzz_messages_to_a_device_in_each_state`, `fuzz_records_given_back_at_a_start`, `fuzz_group_copies` | 200 inputs | 1200 inputs of each part |
| `fuzz_bootstrapping_codes` | 20 inputs | 120 inputs |
| `fuzz_short_code_messages` | one exchange, of at most 10 inputs | 50 inputs; at every step of the exchange 210 |
| `fuzz_schedules_of_a_group`, `fuzz_lives_of_a_group`, `fuzz_schedules_with_failing_storage`, `fuzz_new_devices_with_failing_storage` | two schedules of 100 inputs | 1600 inputs |
| `fuzz_written_lives_of_a_group` | one life of 64 inputs | 384 inputs |
| `fuzz_one_store_request_goes_wrong` | twenty acts of 25 inputs | 3000 inputs |

These variables before the command change the run:

| Variable | Meaning | Without it |
| --- | --- | --- |
| `CPB_CONFORMANCE_FILTER=fuzz_` | runs the fuzzers alone | every test runs |
| `CPB_FUZZ_INPUTS` | the inputs of each part of each fuzzer | 200 |
| `CPB_FUZZ_SEED` | the seed of the fuzzers, a number of 64 bits, decimal or hexadecimal after `0x`; another seed gives other inputs | a seed fixed in each file, so every run gives the same inputs |
| `CPB_FUZZ_INPUT_SECONDS` | the longest a call on one input may take, in seconds | 5 |
| `CPB_FUZZ_PROGRESS` | a file to which each fuzzer appends how many of its inputs it has given, every thousand | nothing is written |
| `CPB_FUZZ_SCHEDULE_SEED` | the seed of the one schedule to play again | every schedule of the run |
| `CPB_FUZZ_STORE_FAULT` | the one run of the tests `long_store_faults_` to play again, by the test that the finding names, as `0x0001,GroupStateNotSaved+NewHost,24,PowerLostAfter` | every run |
| `CPB_FUZZ_TALLY` | a file that gets what the lives of a run of a whole group came to, as one JSON object ([What a Run Comes To](#what-a-run-comes-to)) | nothing is counted |
| `CPB_MEMBER_LIBRARIES` | the folders of further libraries for the group members, separated by colons ([Devices with Different Builds](#devices-with-different-builds)) | every device has the library of `CPB_LIBRARY_DIR` |
| `CPB_KEPT_LIVES` | a file or a folder of lives that `kept_lives_of_a_group` plays, with the account of each that fails, and of which it notes in `CPB_FUZZ_PROGRESS` what each came to | the folder `conformance/kept-lives` |

Everything comes from the seed. The result line of a finding begins with what repeats it, such as
`CPB_FUZZ_SEED=20261224 CPB_FUZZ_INPUTS=4321`: with these two and the name of the fuzzer in
`CPB_CONFORMANCE_FILTER`, a run with the same library gives the same inputs, and that of the finding is the
last. A finding of the schedules begins with `CPB_FUZZ_SCHEDULE_SEED` instead: with it and
the name of the fuzzer in `CPB_CONFORMANCE_FILTER` only that schedule is played again, in its cipher suite, and
if it fails, the test prints the account of its run, which a further result line gives too: what every device
was asked, sent, took, reported and logged, each write and deletion its core asked for and what became of it,
the records it held at each startup, in order, and what it holds at the end. A value of a seed
that is no number ends the run. An input whose calls have not returned within the limit ends the run with the
result line of that input, which names the limit, as a fuzzer does with a hang.

### What a Run Comes To

A run that finds nothing says little as long as nobody knows what it tried. The runs of a whole group
(`fuzz_lives_of_a_group`, `fuzz_written_lives_of_a_group`, `fuzz_schedules_with_failing_storage`,
`fuzz_new_devices_with_failing_storage`, `fuzz_one_group_lives_on`) count what their lives came to
(`conformance/src/tally.rs`) and write it to the file that `CPB_FUZZ_TALLY` names:

| Name | What it counts |
| --- | --- |
| `moves` | for each kind of move, how often it was `taken`, and how often it `changed` something: a device did more than answer the call |
| `lives_by_moves_that_changed` | the lives by their length: how many moves changed something, without those that only deliver messages |
| `lives_with_a_transfer_without_a_name` | the lives in which a device took a transfer of another whose display name it did not hold |
| `store_faults` | for each way in which a store request goes wrong and each kind of record, how many were `planned`; the requests they `met`; how many another one `replaced`, and how many `never_came` about |
| `store_requests` | for each kind of record, what became of the requests to write and to delete it |
| `statuses`, `refusals`, `events` | the statuses each function returned, the checks by which messages were refused, and the events |
| `situations` | how often each situation came about that chance seldom brings, such as a message that comes while records wait, and how many lives came to all that a life of `conformance/kept-lives` is kept for; `never_came_to` names those that never did |
| `standings` | how two devices stood to each other: whose group state is the later one, which of them is the host, which holds the current session of the other, which shows the permission, whether the first answered the session of the second, and what became of that answer. `Unknown` is what the interface and the network do not show |
| `transitions` | a standing, what happened, and the standing after it |
| `milliseconds` | how long the lives took: to begin, for their moves, to come to rest, and for the checks there |

No epoch, group state number or boot count is part of a standing: a run that lasts longer does not come to new ones only
because its numbers grow. The counts change no choice of a run.

`tools/run_random_tests.py` adds the counts of its rounds up, by run and cipher suite. It shares the processor time out as
`tools/random_shares.py` says: three quarters go to these five runs. A life in a suite with slow signatures takes up to
some hundred times as long as one in the suite 0x0001, which therefore gets half of the time of each run.

### Devices with Different Builds

A group in use has a host with the whole library and group members whose build hosts no group and is made for little
flash. The runs of a whole group and the test file `group_of_builds.rs` give the devices of one group such libraries
in turns: the first device has that of `CPB_LIBRARY_DIR`, and the others also those whose folders
`CPB_MEMBER_LIBRARIES` names, as far as they support the cipher suite. A device whose build cannot host is never made
the host. The same seed plays another life with other libraries: what repeats a finding of such a group includes
`CPB_MEMBER_LIBRARIES`, with the folders in the same order.

```sh
sh tools/build_core_library.sh COMMIT /tmp/whole
sh tools/build_core_library.sh COMMIT /tmp/without-host host
CPB_LIBRARY_PROFILE=microcontroller CPB_LIBRARY_FEATURES=key-in-library,suite-0x0001 \
    sh tools/build_core_library.sh COMMIT /tmp/small
cd tests && CPB_LIBRARY_DIR=/tmp/whole CPB_MEMBER_LIBRARIES=/tmp/without-host:/tmp/small CPB_PYTHON=/tmp/cpb-crypto/bin/python \
    cargo test --package cpb-conformance --test group_of_builds --test fuzz_lives -- --include-ignored
```

A core belongs to the library that made it, and every call with that core goes there (`cpb-sys/src/libraries.rs`). The
library of a device is part of its configuration: a device that is given another one while it has no power goes on
with it from the records it holds.

With 32-bit addresses the library and the tests are built for another target, on a computer that runs it and has the
C libraries for `cc -m32`:

```sh
rustup target add i686-unknown-linux-gnu
CPB_LIBRARY_TARGET=i686-unknown-linux-gnu sh tools/build_core_library.sh COMMIT /tmp/small-addresses
cd tests && CPB_LIBRARY_DIR=/tmp/small-addresses CPB_PYTHON=/tmp/cpb-crypto/bin/python \
    cargo test --target i686-unknown-linux-gnu --package cpb-conformance -- --include-ignored --skip long_
```

### A Bug Fix and the Run That Finds the Bug

A change that corrects a bug comes with a test that shows the bug, and says which run would have found it. If a random
life comes to the situation, the count of what the runs come to shows how often. If it never does, or too seldom for a run
of minutes, the change gives the random lives what they lack:

- a kind of step (`Move` in `conformance/src/lives.rs`), when no step does what the bug needs;
- a story, a step of several in a row, when each step exists but chance does not put them one after another;
- a way in which a store request or an application goes wrong (`conformance/src/lives/store_faults.rs`,
  `conformance/src/lives/applications.rs`), when the bug needs a record or an event to wait;
- a situation to count (`conformance/src/tally/rare.rs`), so that a later change of the lives or of the library that
  leads past it shows among those that `never_came_to` it.

A test plays one order of events; the random lives play the same situation in the middle of others, where the next bug
of its kind is.

### Lives That Are Written Down

A life of a group of core devices can be written down, and the same text gives the same life
(`conformance/src/scripts.rs`): a line each for the cipher suite, how the group stands at the beginning, what the
network does with the messages, how the life ends and the seed of the random values of the devices, and then a line
for each step, whose name the numbers of its choices follow. The network `loses`, `repeats` or `reorders` messages, and
`loses-names` or `disturbs-names`, the display name packets alone. A step is one of a random life that needs no captured
device, the delivery or the loss of one message, or a store request that goes wrong: `store-fault` for one of the next
requests by its number, `record-fault` for the next one of a device of one role for a record of one kind, which means
the same when a library asks for its records in another order:

```text
suite 0x0001
beginning later-epoch
network loses reorders
end working
seed 7
store-fault 3 4
new-session 1
rest
```

A life begins from the records of a group that is made once, so that short lives are quick. The choices of a step
stand in its own line alone: a line changed, added or taken out leaves the other steps as they were. A script
has a form of bytes too, in which any bytes are one, for a search that changes them.

`kept_lives_of_a_group` plays the files of `conformance/kept-lives`. Each is kept for a situation, and says it in lines
`reaches` between the seed and the steps, which the life has to come to in their order (`conformance/src/reached.rs`
says what a line can name):

```text
reaches new-device store-fault PowerLostBeforeItAlone write CPB_RECORD_GROUP_STATE
reaches member refused CPB_CHECK_GROUP_STATE_NUMBER CPB_MESSAGE_PACKET
reaches copied-member returned cpb_core_start_session CPB_STATUS_STOPPED
reaches host reported CPB_EVENT_READY
```

A life so has one of three outcomes: it passes; it fails, when a device breaks a rule; or it MISSED its situation, when it
ends well without coming to what it says, or one of its store faults meets no request. A miss fails the test too, and
names what was missed and what the life came to in its place: a library that takes other steps can lead a life past
what it was kept for, which then tries nothing. Such a life is written anew.

The finding of each test of `kept_lives.rs` ends with the script of its life. `tools/play_life.py` plays such a file,
shows its outcome and what it came to in the words of the lines `reaches`, and can take out of it the steps that the
finding, or the situation, does not need. With the lines that name its situation and saved in the folder, the life is
played from then on. One in eight lives of `fuzz_written_lives_of_a_group` begins with the steps of a kept life and goes on
by chance, so that chance also tries what may follow the situations it does not come to alone.
`long_speed_of_written_lives` measures how many lives a core plays in a second in each cipher suite and what takes the time, and writes that to the
file `CPB_FUZZ_PROGRESS` names.

The build fetches the commit into a temporary folder, builds the package `cpb-ffi` there with
`cargo rustc --release --locked`, keeps only the static library and deletes the folder. It shows
nothing of the build's output, since the warnings and errors of a compiler quote the sources; a
failed build gives its exit status, and the build of that commit shows the rest. The tests link a
shared library made of the static one, in which only the functions of the header are visible
(`tools/wrap_library.sh`), so that the runtime of the library never meets that of the tests in one
link.
