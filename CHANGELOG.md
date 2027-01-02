# Changelog

All notable changes to Ciphered Private Bus are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `cpb_core_set_code_note` and the field `code_note` of `cpb_admission_request`: the application of a host keeps a
  note of at most `CPB_MAX_CODE_NOTE_LENGTH` (80) bytes with an open bootstrapping code, such as who brought the
  code. The core writes the note into the record of the admission request made with the code and gives it back
  with the request, also after a restart, so a loss of power cannot leave a new device that waits for the group
  owner without it. The record of an admission request has a new form; one of an earlier version is still read.
  The host of Membership Request keeps there which group member brought a code; `cpb_read_code_note` reads it.
- The application protocols Object Transfer (0x0004) and Membership Request (0x0005) in the crate
  `ciphered-private-bus-protocols` and in its C interface, `cpb_application_protocols.h`. A device offers an object,
  another reads it in ranges and checks it against its hash; the application data of a group are read and written
  with `cpb_read_application_data` and `cpb_change_application_data`. A group member
  conveys the code of a new device to the host, obtains a code from it, asks what became of a code, and says that
  it leaves; the host side is the object `cpb_membership_host`.
- The example `two_devices` of the crate `ciphered-private-bus-protocols`: a whole application in one file, in which
  a phone joins the group of a camera, sends it a command, and gets a picture as an object.
- `cpb_core_get_permissions` and the field `max_session_lifetime` of `cpb_group_state`: the group owner can read the
  permissions of each line and the longest session lifetime of a group state, of a group copy and of a draft, and so
  sees all that an approval signs before it is made.

### Changed

- The example `cpb-tcp-example` no longer calls it an error when the other device does not listen yet: it says that
  the address does not answer yet and goes on trying.
- A session ends at its lifetime in every call that is given the time, also when a table of the device has no room
  for the next session. The device is then without a session, sends nothing, and begins the next session by itself
  once there is room. Before, such a session went on past its lifetime.
- After each start the host reports `CPB_EVENT_ADMISSION_REQUEST_HELD` for every admission request it holds. A
  refusal of a new device is in force once the record of its request is deleted; until then its code number stays
  taken.
- A device that stops for good reports `CPB_EVENT_TRANSFER_ENDED` for each transfer that was not finished and then
  `CPB_EVENT_STOPPED`, its last event. It stops at once also when the table of events is full, and only the events
  wait for room.
- `cpb_core_send_data` returns `CPB_STATUS_NOT_READY` before any refusal for the transfer on a device that may not
  send yet, and the transfer commands return `CPB_STATUS_WRONG_STATE` while records are given back to the core.
- A device without a session is not ready, a host included: `ready` of the state snapshot is false, and
  `cpb_core_open_transfer` and `cpb_core_send_data` return `CPB_STATUS_NOT_READY` for every receiver. A host
  reports `CPB_EVENT_READY` after the `CPB_EVENT_SESSION_STARTED` of its session, not before.
- `cpb_core_poll_deadline` gives the present time while a packet of a transfer can be given.
- In suite 0x0005 a `ShortCodeDeviceConfirmation` with a bad signature ends only the attempt of the new device that
  sends from the same transport address. From any other address it is discarded and counts against no code.
- The host answers a new device only while a place for its admission request is left beside the exchanges that go
  on. An exchange with a short bootstrapping code whose device has been silent for a minute keeps none.
- The record that a device was removed names the epoch. A record of an earlier version is still read.
- Sending and receiving a packet takes fewer processor instructions: about 45 % fewer with suite 0x0001, 18 % with
  0x0003 and 22 % with 0x0004.
- The application protocols write into the memory for messages only the messages themselves.
  `ApplicationProtocols::new` neither reads nor writes that memory, and the place of a message is erased as far as
  it was written. Memory that the system provides at the first write is therefore in use only as far as messages
  need it. Before, all of it was filled with zeros at the start. `cpb_protocols_init` of the C interface writes its
  memory as before.
- A release build of the library gives Valgrind nothing false to report: the file of suppressions
  `crates/cpb-ffi/valgrind.supp` holds none, and every report of Memcheck about the library is a fault.
- A call that works with a secret overwrites with zeros the stack that its work used, before it returns; every
  call of `cpb_core_wipe` and the functions for owner keys kept as bytes do so too. Before, copies of a private
  key, of a private number of a signature and of the state of the random generator could stay on the stack after
  a call, also after `cpb_core_wipe`. The erasing needs no more stack than the build states, but such a call now
  uses that stack whole each time. On a 64-bit x86 processor a packet takes 1 to 2 percent longer, a new session
  and a new group state up to 5 percent longer with the cipher suite 0x0001, and up to 8 percent in a build for
  computers with the cipher suites 0x0003 and 0x0004. The call also overwrites the registers that a function
  need not preserve for its caller, so that a part of a key left in one cannot come back to the stack; the upper
  parts of wide vector registers, the floating-point registers of a microcontroller and the stack of the
  application are not erased. The promise holds for the build profiles `release` and `microcontroller` of this
  repository on the measured processors: 64-bit x86, 64-bit Arm, Arm Cortex-M4F and 32-bit RISC-V
  (`docs/spec/api.md`, Section 2.7).
- The profile `release` compiles each crate in one piece, and the crate `p256` in two, as the library is compiled
  when its stack is measured: in more pieces a call used more stack than was erased after it. The library for a
  microcontroller built with `release` is 9 to 10 percent smaller for it. A Rust program that uses the crates
  directly sets the same `codegen-units` in its own profile (`crates/cpb-ffi/README.md`).

### Fixed

- A device starts with any mix of earlier and later records that failed writes and deletions can leave. Before, a
  record whose write was reported as failed and that storage kept all the same could stop a device at its next start
  or make it refuse all its records: after a group closure or a removal that a later change had overtaken, and on a
  new device that gave up a bootstrapping.
- A host no longer holds two admission requests with one code number after a restart, a refusal whose deletion was
  lost no longer returns unnoticed, and a request stored just before a loss of power is reported.
- A host sends its own owner key updates again after a restart.
- A long message made on the device, such as an owner key update, is given to its last part also through a new
  session.
- The end of a transfer is reported before its number is used again.
- `cpb_describe_log_record` reads no text pointer of a record made in release mode, so such a record can be kept as
  bytes and described later. Before, the call followed both pointers of any record.
- Random bytes that the application gives while the record of a new random seed waits are mixed into the next seed
  too if that record cannot be written. Before, they were lost with the seed.
- The log record of a refused transfer command names the device and the numbers of the transfer and of the packet.
- The application protocols discard a message some of whose packets went to the application because its protocol
  was defined again while the transfer was open. Before, the message was given to the application with zeros in
  place of those packets.
- The application protocols use a table of exchanges or of messages only as far as the limits give places for the
  bytes. Before, an entry beyond them could be taken for an exchange that had no place.

## [1.0.0-rc.3] - 2027-01-01

### Added

- `CPB_EVENT_GROUP_DISPLAY_NAMES`: the display names of the group and of the device, when the host gives them for a
  group state that the device took from a `HostLine`, which carries no names. Before, the application was told of such
  a group state without its names and heard nothing more. The event also comes once after every start of a device that
  holds a group state with its names, so that an application needs no copy of them.
- Ready libraries for five more platforms in a release: Linux with glibc on 32-bit Arm (ARMv7) and on 32-bit x86,
  Android, iOS with its simulators as XCFrameworks, and HarmonyOS. Linux with glibc on 32-bit x86 is a new platform
  of [Platforms](docs/platforms.md).
- The Cargo profile `microcontroller`, for a microcontroller with little flash: with the cipher suite 0x0001 a group
  member takes 354 KB on an Arm Cortex-M4F, and its packets and sessions take more time. The price is in the
  [README of the C library](crates/cpb-ffi/README.md).
- The random runs of a whole group count what their lives come to, such as rare situations, store faults and how two
  devices stand to each other, and `tools/run_random_tests.py` gives them most of the processor time.
- `tools/play_life.py` plays several lives, shows what each came to, and keeps the situation a life is kept for when it
  takes steps out of it.
- `tools/build_core_library.sh` builds the library with a chosen Cargo profile, features or target, and the devices of
  one group in the conformance suite can have different builds of it.

### Changed

- A display name no longer has a say in whether two devices exchange transfers, and travels in a packet of its own, the
  display name packet. Before, a device that did not hold its own name yet, because the packet with it was lost, could
  not show other devices its line, and they discarded its transfers. The host now sends the names of the group and of a
  group member after each certificate packet. The line packet no longer carries a name, so devices with this version
  and with 1.0.0-rc.2 do not work together.
- A device names the same check for a message that is longer than its area for messages as for one that fits it: a
  stopped device answers `CPB_CHECK_STOPPED`, and a link of an owner key update that runs past its list answers
  `CPB_CHECK_LENGTH`.
- `cpb_core_open_transfer` and `cpb_core_send_data` return `CPB_STATUS_NOT_READY` before any other refusal on a device
  that no group state names yet and on a member that holds no group state of its epoch.
- A group copy with more lines than the device hosts is refused with `CPB_CHECK_CAPACITY` before the signature of its
  group state is checked.
- A request for the signature of a group closure and one for the signature of a change can be open together. An owner
  key update ends the request for the closure, and a later answer to it returns `CPB_STATUS_INVALID_ARGUMENT`.
- The archives of a release are named by what they are for, such as `linux-x86_64`, `macos-arm64` and
  `windows-x86_64`, not by the target of Rust.
- An archive for a microcontroller holds a build for each cipher suite, in a folder of its own. The post-quantum
  ones are built with ML-DSA for little memory, all of them with the Cargo profile `microcontroller`, and the README
  of the archive gives what a device needs: the flash of the library, the deepest stack of a call and the memory of
  the core.
- The library takes less flash on a microcontroller. A build without the host part no longer holds the code of a host:
  with the cipher suite 0x0001 it takes 596 KB on an Arm Cortex-M4F instead of 806 KB, and its deepest stack is 19 KB
  instead of 32 KB.
- The part of a host is a Cargo feature of the crate `ciphered-private-bus`, `host`, on by default. A program that
  takes the crate with `default-features = false` and hosts a group, or manages one as its owner, names it.
- `source_location` of a log record names the file without its folders, as in `receive.rs:230`.
- A later minor version of the message format adds at most 256 bytes to a message, and a device takes a tail of up to
  that length in every message. Before, whether there was room for a tail depended on the message. The memory of a core
  grows by 5 to 6 KB on a group member and by 12 to 13 KB on a host of a group of eight.
- Host numbers and boot counts start at 1, as the other numbers do, and 0 means that there is none: a message with a
  host number or a boot count of 0 is malformed, and so is one that names the line index 65535. In the Rust interface
  a number is a `Number` and a line index a `LineIndex`, neither of which can hold the value that means none.
- After a record that the core refused, every function returns `CPB_STATUS_WRONG_STATE` but the four that the
  description of `cpb_core_load_record` names. Before, twelve functions answered otherwise.
- `cpb_core_load_record` returns `CPB_STATUS_WRONG_STATE` once the device key was made or named.
- A registration of a short bootstrapping code of another cipher suite, or with a value that no code gives, is refused
  when the records are loaded, and so is a group closure without its group.
- A configuration with `max_hosted_members` above 0 returns `CPB_STATUS_NOT_BUILT` in a build without the host.
- `CPB_EVENT_TRANSFER_ENDED` of the transfers of a session comes before `CPB_EVENT_SESSION_STARTED` of the next one.
- A host whose session has no record of its boot count and random seed discards the announcements of new devices, and
  its bootstrapping codes stay open. Before, it answered some of them with silence.
- One pass over the poll functions after every input is enough. The core takes every step it can before a call
  returns, and `cpb_core_poll_deadline` gives the time the application gave last while a record, an event or a message
  waits to be polled. Before, a request to store a record could appear only when the application polled a second time,
  and waited for the next input otherwise.
- A host that takes the group closure deletes the admission requests it holds and closes its bootstrapping codes:
  `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` with `CPB_CODE_REVOKED` comes for each before `CPB_EVENT_GROUP_CLOSED`. Before,
  the requests stayed for ever, and a code closed only when its time passed.
- When the core takes the records given back, it refuses with `CPB_STATUS_INVALID_RECORD` a full group state, an
  approved group state or an approved owner key update that the group owner did not sign, an approved group state that
  is not later than the full group state, and a Group that names its own confirming key as its recovery key.
- After a start, `CPB_EVENT_GROUP_DISPLAY_NAMES` comes before `CPB_EVENT_SESSION_STARTED`.

### Fixed

- A new device whose announcement waited to be sent again when the answer of the host came no longer stays in
  `CPB_STATUS_INTERNAL`, nor does one on which a group is created while its announcement waits.
- A group state certificate that came while the records of the one before it, or of a group state, were being written
  could be lost or come into force before its record, so that a suspension or a key revocation did not take effect
  until the next session. The certificate with the highest host number whose record is confirmed is now in force, whole
  and at once, and the events report the difference.
- A record that the application could not write is asked for again, with the same bytes, for copied key evidence, for
  what the group owner approved, for the next group state and for the Group of an owner key update. Before, the core
  could drop what the record held without a word.
- An owner key update no longer waits for the signature of a group closure of the epoch it ends.
- A device whose key was revoked while the answer to it waited to be sent, and then no longer revoked, holds the same
  pipe keys as the other device.
- The host deletes the admission request of a device whose key is copied, and a device that the group owner admits
  again after its removal gets no proof that it is absent.
- The line and the display name of another device are taken also when the queue of events is full, and a setup packet
  also when the line of its sender came beside the session announcement.
- A device that cannot begin another session refuses a message or a command that calls for one, and names the check,
  before it stops.
- A long packet that does not open counts against the host key it was tried under alone, and a data packet of another
  epoch names the group state number.
- A host whose group owner removes a device with a copied key writes the key reference and deletes the evidence at
  once, not after the next start. A removed host that starts again deletes every group it kept.
- A device that was the host and took a group state of a new host could not start again after a loss of power at
  certain moments. It now deletes its records of a host only once the record of its new group is written, and a
  library of this version also starts from the records that an earlier one left behind.
- A host whose record of a hosted group could not be written, and then one of its records of the next group state,
  starts again.
- A device that was removed while it was the host stops after a restart whatever is left of its records. Before, it
  could stay a host without a group state for ever.
- A host no longer asks to delete the evidence of a copied key when it is polled or told the time while the
  application still gives back its records.
- A session whose lifetime ends while a table of the core is full goes on until the next one can begin. Before, the
  device was left without a session.
- A start that is refused for want of random bytes or room takes nothing of the records given back.
- With the cipher suite 0x0005 the counts of a spent short bootstrapping code no longer spend the next one after a
  failed write or a loss of power.
- Every write and deletion that failed is asked for again as time passes, also those of admission requests, of a group
  shown in bootstrapping, of the removal and the group closure, and of short bootstrapping codes.
- Nothing that waits to be sent goes to a device whose key was meanwhile found copied.
- The keys that a short bootstrapping code gives are erased once the keys of the exchange are derived, and the `Debug`
  form of a core shows no byte of its memory.
- A removal or a group closure whose record could not be written is asked for again until it is written. Before, a
  device that wrote its other records of the group again could forget it, and did not know after a restart that it
  was removed or that the group was closed.
- A device stops when another device uses its key, also when the copy announces itself under the boot count of the
  device while the device holds no session, and in the session in which the device was bootstrapped. Before, it took
  the first for its own announcement come back, and did not complete the evidence in the second.
- A host on which an owner key update is approved knows the same update from the network by its fields and the
  signature of the group owner, and discards one with these fields that the group owner did not sign with
  `CPB_CHECK_SIGNATURE`.
- A host sends no `KeyNotInGroup` to a device of an epoch from which it no longer holds every owner key update: it
  could not show that device its removal.

## [1.0.0-rc.2] - 2026-12-28

### Changed

- Shorter names of two packages for crates.io, the first version of which is this one: `ciphered-private-bus-protocols`
  is the crate `cpb_application_protocols`, and `ciphered-private-bus-lowmem` is ML-DSA for little memory, the crate
  `cpb_mldsa_native`, on which the core depends. The names in the code stay, and so does the package
  `ciphered-private-bus`.

## [1.0.0-rc.1] - 2026-12-28

### Added

- The message format as data, in two normative files: `docs/spec/format.toml` holds the bytes (numbers,
  cipher suites, structures, labels, key derivation, registries), and `docs/spec/format-schema.json` is built
  from it; `docs/spec/format-rules.toml` holds what a device checks, takes, keeps, sends and reports, with
  one outcome for each pair of a state and an input. `docs/spec/format.md` keeps its sections and their
  numbers, names the data of each, and holds how to read the data, the security considerations and the
  references.
- The core confirms the owner key of each epoch: every group state it writes carries the owner key
  confirmation, the first approval of an epoch asks for two signatures in turn, and a device takes no
  group state of an epoch signed with another owner key than the one it holds for that epoch.
  `cpb_core_approve_draft` takes the owner key, and `cpb_core_create_group` the confirming key.
- Reading of a whole group state through `cpb_core_get_group_state` and
  `cpb_core_get_group_state_line`: the one a host holds, the group copy of a device, or the open draft.
- `cpb_make_owner_key_pair_from_seed` makes an owner key pair from a seed whose length
  `cpb_suite_lengths` gives in `owner_key_seed`.
- Release from a tag (`docs/releases.md`): archives of the static libraries for eight targets, the source, a list
  of dependencies and checksums, each with an attestation of its build. The conformance suite and a program
  in C run with the libraries of the archives before the draft of a release is made. A release is built only
  from a signed tag whose signature GitHub has verified, in a workflow apart from the one that starts the build
  (SLSA version 1.0, Build Level 3), and holds the attestations as a file too.
- Publication of the packages on crates.io without a stored key, and a comparison of their public interface
  with that of the last release in CI.
- Packages for crates.io: `ciphered-private-bus` is the core, whose library in the code stays `cpb`;
  `ciphered-private-bus-application-protocols` is the crate `cpb_application_protocols`; and
  `ciphered-private-bus-mldsa-native` is the C library for little memory. CI packs all three and builds
  them from the packages; nothing is published yet.
- Rules of versions and compatibility in `docs/versioning.md`; CI compares both C interfaces with those
  of the last release and fails if a change lacks the version it needs.
- List of the platforms the static libraries build for in `docs/platforms.md`; CI builds every one of
  them and runs the tests on an emulated big-endian and an emulated 32-bit Arm processor.
- Reproducible build of the static libraries (`.github/scripts/reproducible_build.py`): two builds of the same
  source in different folders give the same bytes, which CI checks for five targets.
- Reference implementation of the core in development: `crates/cpb` reads and writes every
  message and packet of the format, counts toward its limits, and provides the six cipher suites
  (0x0001 to 0x0004 by default, 0x0005 and 0x0006 by Cargo feature) with the key derivation of the
  format, checked against the vectors of the format and of the sources of each algorithm, and
  runs the life of a core: its memory, the records it stores and reads back with their forms,
  the boot count and random seed, the device key, the start of a session, events, log records
  and the wipe; and, for a group member, the group it keeps in its records, the announcement
  of its session and the sessions of other devices, of which it takes none earlier than one it took
  before in its own session, the pipes between devices with their packet
  keys, group state certificate and line packets, and transfers of data packets with flow
  control and receive limits; for a host, the whole group state, group state certificates with
  suspensions and key revocations, the host lines, update packets and requests for the group
  state it answers, the host lines by which a new host makes itself known to the group members,
  and the removal notice to a device its group state no longer names; and,
  for every device, a later group state taken from an update packet or a host line, which ends
  the transfers open under the earlier one, and the evidence of a copied device key, kept in
  its records, passed on to the host and its members, and refusing that device for good, the
  device itself stopping on evidence of its own key; and the epochs of a group: owner key updates
  taken on their own or, for a group member several epochs behind, in a host line or an update
  packet of any length, the owner key updates a host keeps to bring group members to its epoch, the
  update unavailable packet when it no longer holds them, after which the group member waits for
  them and goes on, the group closure at a group member and at the host, and the one host of each
  epoch, which an owner key update made elsewhere or a group state with another host replaces;
  and the work of the group owner on the host: a group created on a new device, drafts of a group
  state, with the application data hash the application gives, and their approval, the owner key update and the group closure, each signed through
  a signature request, the group copy the application saves with every change, and a
  device that takes a group copy and becomes the host; the bootstrapping of a new device by a
  bootstrapping code of the host or of the device, or by a short code, with SPAKE2+ or SESPAKE by
  the cipher suite and the failed attempts counted in nonvolatile memory, where the records of a
  short code are deleted once the device needs it no more, and the admission request the host keeps
  for the group owner; and
  owner keys kept as bytes, a key pair made from random bytes and a
  signature with it. `crates/cpb-ffi` exports every
  function of `include/cpb.h`; one of a part left out of the build returns
  `CPB_STATUS_NOT_BUILT`. CI
  builds both crates for a microcontroller without an operating system, links the library into
  a C program that walks the life of a core, and runs Miri on the C boundary. The crate README
  states the known timing limitation of the table-based Kuznyechik, SM4 and
  GOST R 34.11-2012.
- Implementation of the application protocols in development: `crates/cpb-application-protocols`
  has the form Request and Response, with requests executed at most once, notifications and errors,
  and the protocols Echo, Device Description and Transfer Receipt, over the core and without the
  standard library. `crates/cpb-application-protocols-ffi` is its C interface, the functions of
  `include/cpb_application_protocols.h`, in one static library with those of `include/cpb.h`. CI
  links it into a C program in which two devices use each protocol.
- Example application `crates/cpb-tcp-example`: a command-line program for macOS and Linux that
  makes a group, lets a device join it with a bootstrapping code and exchanges messages over TCP
  with the application protocols. It is not a part of the bus. It keeps the recovery key in a
  directory of its own, refuses files that other users can read, and goes on with a group that it was
  stopped while making. It states the kind of device and the operating system in its description, and
  shows what another device states. On the host it lists the devices of the group.
- Second implementation of ML-DSA for devices with little memory, chosen when the library is built:
  the C library mldsa-native v2.0.0, unchanged, in `crates/cpb-mldsa-native`. The default stays the
  crate `ml-dsa`. `crates/cpb/README.md` says how to build with it, and CI tests and measures it.
- Second, independent model of the rules of the bus in Ivy, `models/bus-ivy/`, written from the
  specification: its properties are proved for any number of devices, sessions and transfers,
  each fails when a rule it rests on is taken away, and runs from the creation of the group show
  that what they speak about happens. CI runs the whole of it.
- Second, independent model of the keys and messages of the bus in ProVerif,
  `models/keys-proverif/`, written from the specification: it proves 37 properties for any number of
  devices, groups and sessions, reaches their events, or shows that an exception is needed, in 40
  runs, and breaks each but one by removing a check or exposing a key it rests on. CI runs every
  check when the model changes. The table of
  models gains a status column.
- Goals and glossary of the bus in `docs/spec/`: six axioms (permitted actions, membership,
  hierarchy, subordination, no rollback and the pipe), what the bus guarantees, against whom,
  what an application receives from it, and the terms the specification is written in; the
  specification consists of the goals, the glossary, the message format and the interface. The
  glossary defines a message as a unit of bus exchange whose kind its header names, a packet as
  a message sent within a pipe and sealed with its keys, the sender and the receiver of any
  message, a session as the operation of a device between two of the events that end one, a
  current signature, key revocation, and a device that stops as one that
  takes no further part in the group, also after a restart; a device that has stopped and the host
  that has taken the group closure have no key in force. The assumptions list by
  role what every device, the host and a group member keep in nonvolatile memory, and say how the
  first host of a group receives the owner key and where the first random seed of a device comes
  from.
- Message format of the bus in `docs/spec/format.md`: the bytes of every message, packets included,
  six cipher suites (classical, post-quantum with ML-DSA keys that hardware key stores hold,
  CNSA 2.0, GOST and SM), key derivation, the management of the group on the host, limits,
  registries, and the states of a device as a normative state machine, each state with the outcome
  of every input. The host issues a group state certificate for each
  group state, with the suspensions and the key revocations, and sends it in a certificate
  packet; a group member keeps the host number and the hash of the last one it accepted, so no
  other certificate replaces it under the same number, also after a restart. A group member
  keeps only its own line, the host's line and the group state; each device brings its line,
  with the epoch and number of its group state, with its session announcement. Each epoch names the recovery key by its hash, and only that
  key moves the group to the next epoch, confirms the owner key of that epoch or closes the group;
  every group state carries the owner key confirmation. A group member takes an owner key update
  from anyone. Only the group owner closes the group: a group member that takes the group
  closure stops, and the host from then on only brings group members that fell behind to the
  epoch of the closure. A host line carries a later group state with the receiver's own line or
  the proof that its key is absent, so a removed device learns of its removal; a removed or
  stopped device returns only by bootstrapping with a new device key. A new device can also be
  bootstrapped with a short numeric code checked with SPAKE2+, or with SESPAKE in the GOST
  suite, where the new device signs its key confirmation; the host keeps a short code only in
  volatile memory, and the new device deletes its registration of the code once it is
  bootstrapped, creates a group or takes a group copy. A group member receives the
  evidence of a copied key only about the devices it exchanges packets with, and the host
  revokes the copied key in its certificates. A device holds one session of each other device and
  takes a later one only with a higher boot count; until its own session ends it takes none
  older than the last one it took, also after the two were no longer linked. A group member
  without room for one more session forgets those of the devices that have not shown their line in
  the group state it holds, and begins a new session. A pipe ends with either of its sessions or when
  a later session or group state replaces it; a device then erases the keys of the pipe and the
  secrets of both encapsulations, and makes one answer to a session announcement for each pipe. A device
  erases its session private key whenever its session ends. A device keeps a random seed in
  nonvolatile memory and writes a new one at each startup before it makes any key or random
  value. A group state certificate that
  revokes its own host is malformed. A host issues the first group state certificate of a group
  state at once and keeps the full group state it hosts in nonvolatile memory; any device but the host stops on
  the group closure; a device that takes the first line packet of a group state from a session it
  has already sent its own to sends its own once more. All group states of one epoch name one host.
  A group state carries, under the owner signature, an application data hash, which the application
  gives and the bus does not interpret. The group owner approves group states, updates the owner key
  and closes the group on the host, and holds the owner keys outside the bus. A group copy, which
  the application carries to a new host, holds the group state, the display names, the owner key
  updates and a proof made with the recovery key; a device that takes it with that key becomes
  the host once the group owner updates the owner key and approves a group state on it, whether
  the former host works or is lost.
- Application protocols above the bus in `docs/spec/application-protocols.md`: the form Request and
  Response, with which a device answers a request and recognizes repeated copies of it, and the protocols
  Echo (0x0001), Device Description (0x0002) and Transfer Receipt (0x0003), the first numbers in the
  registry of application protocols of the message format. A description can state the kind of
  device, as a Bluetooth appearance value, and the name and version of its operating system.
- Application protocol Object Transfer (0x0004) in `docs/spec/object-transfer.md`: the recipient of
  a file or other large object reads it in ranges, goes on after a new session or a new group state,
  and checks the whole by its hash. The same protocol carries the application data whose hash the
  group owner approves with the group state. It is not implemented yet.
- Application protocol Membership Request (0x0005) in `docs/spec/membership-request.md`: a group
  member conveys the bootstrapping code of a new device to the host, obtains a code that the host
  issues, asks what has become of a code, and tells the host that it is leaving the group. The group
  owner decides on the host as before. A short bootstrapping code can thus be entered on the host
  through a group member, which the goals and the message format now say. The protocol is not
  implemented yet.
- C interface of the bus in `docs/spec/api.md`, part of the specification with the goals, the
  glossary and the message format: a core without input or output that the
  application drives with messages, time, random bytes and commands, and that answers with
  messages to send, records to keep with confirmation, events, signature requests and log
  records. On the host the group owner creates the group, decides on admission requests, approves
  group states from a draft, updates the owner key and signs the group closure in advance; every
  signature of the group owner is a signature request, so the core never holds a private key of theirs.
  Each approval gives the application a group copy to keep outside the host. Records stay on the device and carry the version of their form.
  The sender can cancel a transfer it opened, the host can revoke a bootstrapping code and a new
  device can close the window of its short code before their time, an owner key update on the host
  closes the bootstrapping codes that the host issued, and the application wipes a
  core before it frees its memory. The core keeps a random seed in one record with the
  boot count, writes a new one at each startup before it makes any key or random value, and needs
  bytes from a random source only for its first one.
  `docs/spec/api.toml` describes it; `check_api.py`
  builds `include/cpb.h` and the reference tables from it, checks it against the message
  format and the traceability table `docs/spec/api-trace.toml`, and CI compiles the header
  with GCC and Clang.
- Fuzz targets for cargo-fuzz in `tools/fuzz/`: any bytes as a message, as the content of a packet and as
  a stored record. CI runs them every night, gives the fuzzers of the conformance suite inputs that no run
  before had, and measures which lines of the core the suite reaches.
- `tools/play_life.py`: plays one life of a group of devices from its file again, and takes out of it the steps that
  its failure does not need.
- Model of the bus in first-order logic, proved for any number of devices, sessions and
  transfers, in `models/bus/`, with checks that the proof is not empty.
- Traceability of the goals to the models in `models/goals-trace.toml`: each sentence of the goals
  names the properties that bear on it, and a sentence that says that a device or the group owner
  does something also names a run of a model in which it does it; `check_goals_trace.py` checks
  that every run named is reachable.
- Record of the last whole check of each model in `models/proofs.toml`: the hash of the code of the
  model, the tools and what they proved. `check_proof_records.py` fails in CI when the code of a
  model changed and its record did not, and writes a record only from an output that ends with
  `ALL PASS`.
- Symbolic model of the keys and messages of the bus in `models/keys/`: the origin of every
  message, and bootstrapping of a new device with a bootstrapping code.
- The conformance suite runs in CI on the library that each change builds: the tests of
  the core dealt out to four jobs with `tools/run_tests.py --part`, and the tests of the application
  protocols.
- Terminology check with [Vale](https://vale.sh) in the hygiene check (CI and Git hooks);
  rules in `.github/vale/`.
- One required check for pull requests: `ci-ok`, the last job of `ci.yml`, which calls the other workflows, is
  green only when every job passed, except the check of the links over the network, whose failure it only
  reports. `check_required_jobs.py` fails when it does not wait for a job.
- Linters in CI and the pre-commit hook: ShellCheck, Ruff, wemake-python-styleguide (bare
  numbers and long names), typos, markdownlint-cli2, actionlint, editorconfig-checker, and
  lychee for links on every pull request and weekly.
- Coverage of the crates in CI: `check_coverage.py` counts the lines that the tests of each crate
  reach and fails when a crate falls below its floor in `.github/coverage-floors.toml`.
- Initial repository setup, licensing (`MPL-2.0` for code, `CC-BY-4.0` for specification),
  branding policy, and contributor documentation.
- Rust Cargo workspace with a pinned toolchain, shared lints, and a placeholder `cpb`
  crate.
- CI for Rust (formatting, Clippy, tests on Linux, macOS, and Windows, MSRV check) and
  dependency policy checks with `cargo-deny`.
- OpenSSF Scorecard and GitHub Actions workflow auditing.
- Speed check in CI: `measure_speed.py` counts the instructions of a packet, a session, a group state
  and a request before and after each change, and fails when one grows beyond its limit in
  `.github/measurements.toml`.

### Changed

- Goal 10 is shorter, and each epoch has a new owner key, which approves only the group states of that epoch.
  The recovery key that began the epoch no longer becomes its owner key: it confirms the owner key once. The
  group owner destroys it once a group copy made after that confirmation, or after the end of that epoch, is
  saved outside the host: until then it repeats the owner key update on another device if the new host is lost.
- Message format: a `GroupState` begins with an `OwnerKeyConfirmation` (0x22) in place of its cipher suite and
  Group, and the first key of a `Group` is `confirming_key`.
- Message format: the specification now states what the library does. `KeyContext` holds references to
  both encapsulations of the exchange. In suite 0x0005 each failed packet adds 1 to the count of its key,
  whatever its length, and the limit is 2^21 packets; a receiver discards a packet longer than the longest
  of that suite without opening or counting it.
- The builds of one post-quantum cipher suite with the implementation of ML-DSA for little memory have a
  limit of the deepest stack on every measured target, which CI holds them to; the builds with the default
  implementation are builds for computers and are measured without a limit.
- Message format: a device takes no Group that names its own confirming key as its recovery key, so an owner key
  update names a new recovery key, never the one it reveals, and a group is created with two different keys.
  `cpb_core_update_owner_key` and `cpb_core_create_group` give `CPB_STATUS_INVALID_ARGUMENT` for the same key,
  as does `cpb_core_start_bootstrapping` for a bootstrapping code with such a Group.
- C interface: `CPB_EVENT_CONFLICTING_GROUP_STATE` is new. The core gives it when it discards a group state that
  is validly signed under the number of the group state it holds and differs from it, which shows a stolen owner
  key or an error of the group owner.
- C interface: the specification now states, without a change of behavior, what still works on a stopped core,
  which member of `cpb_event_detail` each event fills, which calls queue no log record, in which order the core
  gives requests for one record, when a transfer received whole frees its place, when a suspension is in force
  on the host, and more reasons for a status or a check. An application gives a time that counts the sleep of
  the device or begins a new session after each sleep, and lets no copy of the memory of a core run.
- Message format: the specification now states, without a change of the bytes, the order in
  which a device checks a message, more values that make a message malformed, that a signature with a
  device key takes fresh randomness, that a group member announces its session again after it takes a later
  group state and gives its display name only to devices that state names, that a host revokes a copied key
  of which it holds only the reference, when a receiver raises its threshold of transfer numbers by itself,
  what a device keeps of a group copy, how it takes a packet longer than other devices send, how the hash
  of a signature is read as a number in suite 0x0005, when a new device becomes a group member by the group
  state it was shown, and which Groups of earlier epochs and which answered sessions a host forgets. Appendix C
  has the commands `cpb_core_cancel_transfer`, `cpb_core_revoke_bootstrapping_code` and
  `cpb_core_close_short_code_window`.
- Application protocols: the specification now states that `max_transfer_length` in a device description is, for
  a protocol of the form Request and Response, the longest request or notification that the device takes.
- C interface: `cpb_core_approve_draft` takes the owner key of the epoch, `cpb_core_create_group` takes the
  confirming key of epoch 0, and `CPB_SIGNING_KEY_CONFIRMING`, `CPB_MESSAGE_OWNER_KEY_CONFIRMATION` and
  `CPB_CHECK_OWNER_KEY` are new.
- C interface: `cpb_core_get_group_state` and `cpb_core_get_group_state_line` read a whole group state, that of
  the host, of a group copy taken or of the draft; `cpb_make_owner_key_pair_from_seed` makes an owner key pair
  from a seed the group owner keeps, whose length `cpb_get_suite_lengths` gives.
- Contribution policy: code from outside is not accepted; the repository is written by its
  maintainer alone. Issues and private security reports stay open.
- The repository hygiene check now also scans dot-files and directories (previously
  skipped), rejects more traces of AI tooling (notices, trailers, vendor and model names,
  tool configuration files, bot identities, and tool-named branches), and limits commit identities to the
  maintainer's only on the maintainer's own pull requests. A pre-push hook checks the
  branch name and the commits before they leave the machine. It has unit tests.
- The crate `cpb` shows a program in Rust only what `docs/versioning.md` promises: the modules `device`,
  `owner_key` and `status`, and of `codec` the cipher suites, their lengths and the kinds of message. The
  reading and writing of messages and records, the cryptography of the suites and the counting toward
  the limits are no longer part of its interface. The enumerations and structures that may grow
  (`Status`, `Event`, `Rule`, `RecordKind`, `StopReason`, `EndReason`, `MessageKind`, `CipherSuite`,
  `LogRecord`, `CoreState`, `Limits`) are marked `#[non_exhaustive]`: a program handles a value it does
  not know, and fills `Limits` and `LogRecord` starting from their defaults. New are
  `CipherSuite::is_built`, which says whether the build holds a suite, and `MessageKind::of_message`,
  which gives the kind of a message from its first bytes. The interface in C does not change.
- Removal notice (format 7.6): a host answers each session of a key that its group state does
  not name at most once in each of its own sessions, and no longer each such key once. A removed device
  that begins a new session is told again.
- C interface: `cpb_core_memory_size` and `cpb_core_init` give `CPB_STATUS_INVALID_ARGUMENT` for a
  `max_queued_outputs` below 3 and for a `max_hosted_members` above 65535. Before, a core was made with a
  table of one or two outputs, which has no room for the records of a group state it takes, and a larger
  `max_hosted_members` counted as 65535.
- C interface: `cpb_core_update_owner_key` leaves room in the group copy for the owner key update with which
  another device becomes the host. Of the owner key updates after the full group state a device holds, a
  device that took a group copy and made none on itself yet makes one while they are no more than
  `kept_owner_key_updates` with it, and any other device while they are fewer; one more gives
  `CPB_STATUS_CAPACITY` until a group state of the epoch reached is approved. Before, a host made as many
  as it keeps, and no device that took the group copy saved then could make its own.
  `cpb_core_memory_size` and `cpb_core_init` give `CPB_STATUS_INVALID_ARGUMENT` for a
  `kept_owner_key_updates` below 2 with a `max_hosted_members` above 0.
- C interface: a call whose output shares a byte with another pointer of the same call gives
  `CPB_STATUS_INVALID_ARGUMENT` and writes nothing. An output is a buffer over its whole capacity, the place
  of a length or a number, or a structure the call fills; the other pointer is anything the call reads,
  another output, or the memory of the core the call is made on. Before, such a call wrote the output over
  what it had not read yet, or over the core.
- C interface: a call on a core that is given something to read in the memory of that core gives
  `CPB_STATUS_INVALID_ARGUMENT`. Before, the core read it while it changed the memory it lies in. A buffer of
  length 0 lies nowhere.
- C interface: bytes the core lends in a `cpb_bytes` are copied before they are given back to the same core,
  since they lie in its memory. The `code_number` and the `proposed_display_name` of an admission request, from
  `cpb_core_get_admission_request` or from the event, were taken as they were lent by
  `cpb_core_draft_add_member` and `cpb_core_drop_admission_request`, which now give
  `CPB_STATUS_INVALID_ARGUMENT` for them.

### Fixed

- Two linked devices could stay without common keys: when a group state changed between a session announcement
  and its answer, or a permission was withdrawn and given back, one of them discarded what the other sent only
  once. A device now sends the answer it keeps again with each later group state and each time the same
  announcement comes again, also to a new host, and begins a new session when a pipe ended because the
  permission was withdrawn (format 7.1, 7.2 and 7.4).
- A bootstrapped device that takes a group copy reports `CPB_EVENT_EPOCH_CHANGED` once for each owner key
  update of the copy, as a group member does; it reported one event, with the last epoch, for all of them.
- A device that becomes a group member by a group state update packet with the group state it was shown at
  bootstrapping reports `CPB_EVENT_GROUP_STATE_ACCEPTED`; it became a member without the event.
- A new device whose bootstrapping was cut short by a failed write or a loss of power deletes, at its next
  start, every record of the group it was shown. It kept `CPB_RECORD_GROUP` and
  `CPB_RECORD_SHOWN_GROUP_STATE`, and a later bootstrapping into another group that was cut short in the
  same way left records of two groups, with which every start returned `CPB_STATUS_INVALID_RECORD`.
- A core of the Rust crate that is dropped without `Core::wipe` erases its tables too, with the keys of its
  pipes and the secrets of its codes, not only its areas: they stayed in the memory of the caller. The copies
  of secrets on the stack that the core made while it read the record of the random seed and while it
  encoded a point of suite 0x0005 are erased, and the random bytes waiting for the generator are erased
  with writes the compiler may not remove. `cpb_core_wipe` erased the whole memory before and still does.
- Suites 0x0005 and 0x0006: a signature whose random value `k`, or whose `r` or `s`, is zero is made again
  with the next random bytes, as GOST R 34.10-2012 and SM2 have it, with at most three draws for one
  signature. Before, such a draw, which has a probability of about `1 / q`, ended the call with
  `CPB_STATUS_INTERNAL`. This holds for a signature with the device key held in the library and for
  `cpb_sign_with_owner_key`.
- `cpb_core_poll_store` took the records given back as soon as they made the device a host without
  a group state: a record given back after it was refused with `CPB_STATUS_WRONG_STATE`, so the
  records could not be given back in any order by an application that polls after every input. A
  command called between two records did the same, and acted on the part of the records given so
  far: a group could be created over records not read yet. The core now takes the records only with
  the first `cpb_core_start_session`, or with the next `cpb_core_handle_timeout` when they make the
  device a host without a group state. From the first record given back until then,
  `cpb_core_load_record` is accepted whatever is polled in between, and a call that changes the
  device, its group, its codes or its records gives `CPB_STATUS_WRONG_STATE`, changes nothing and
  queues nothing, the record of the random seed neither. A new device that was given back its
  records therefore calls `cpb_core_start_session` before it issues a code or begins its
  bootstrapping. A device that was given no record of a device key takes what it was given with
  `cpb_core_generate_device_key` or `cpb_core_set_external_device_key` instead: the record of the
  boot count and the random seed, which it wrote before its key, and the registration of a printed
  short bootstrapping code. Any other record without a device key gives
  `CPB_STATUS_INVALID_RECORD` there.
- After a `cpb_core_start_session` that failed, for want of random bytes or because the core could
  not go on yet, the state snapshot of a host that had issued no group state certificate showed
  the group of its records. A host without a group state whose records of copied keys were refused
  kept that role in the snapshot. Both now show a device outside a group, as before the start.
- A `GroupState` whose `OwnerKeyConfirmation` had a header of another major version, of an unknown
  kind or of another kind, or a length that ended it before its cipher suite, was discarded with
  `CPB_CHECK_CIPHER_SUITE` when the two bytes after that header named another cipher suite. Those
  bytes are now read as the cipher suite only behind the header of an `OwnerKeyConfirmation` and
  within its length, and the message is discarded with the check its header breaks.
- A device outside a group that had begun no bootstrapping read a message only by its header when
  the message named no cipher suite the device has: a message that broke a rule of reading was
  discarded with `CPB_CHECK_NONE`, or with the check of a code that is not open, as one the
  device does not take in its state. Such a device now reads the message in every cipher suite
  of its configuration, and a message that none of them reads is discarded with the check of
  the rule it breaks: `CPB_CHECK_CIPHER_SUITE` for a cipher suite the device does not have,
  `CPB_CHECK_MALFORMED` for bytes past the last field.
- `cpb_core_issue_bootstrapping_code` drew the random bytes of the code before it checked the room
  for it: a call with too little room, as one that only asks for the length, gave
  `CPB_STATUS_SEED_NOT_STORED` or `CPB_STATUS_NEEDS_ENTROPY` on a host whose random seed was not
  stored yet. The room is checked first now, and such a call gives `CPB_STATUS_BUFFER_TOO_SMALL`
  and the length, as `cpb_core_issue_device_bootstrapping_code` does.
- `cpb_core_forget_transfers` raised the threshold of transfer numbers of a sender on a device that
  takes no transfer: one that is bootstrapped and that no group state names yet, and the host after
  the group closure. The function changes nothing there now, as the reactions of the format say.
- `cpb_core_open_short_code_window` opened a window over an open one while the table of events was
  full; when the new window closed before the application polled an event, the report of its end
  took the place of the report of the first, and `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` of the first
  window was never given. The function now gives `CPB_STATUS_CAPACITY` and leaves the open window as
  it is when the table of events has no room for what the end of that window reports.
- A new device kept its count of failed attempts with a short bootstrapping code raised after the
  record of that count could not be written, although the attempt ended with nothing sent and
  nonvolatile memory held the count before it. In the suite with SESPAKE the twentieth such attempt
  was reported with `CPB_SHORT_CODE_SPENT` and no window opened any more, while the registration
  stayed and the code worked again after a restart. After a failed write the device now holds the
  counts that nonvolatile memory holds: `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` gives the counts
  before the attempt, and the window stays open. Counts lowered after the tag of the host verified
  go back to the raised ones in the same way when their record cannot be written.
- The core gave the request for a record while an earlier request for the record of the same kind
  and index was not confirmed: two records of the boot count of sessions started one after the
  other, two records of the count of failed attempts with a short bootstrapping code, or of the
  registration of two such codes issued one after the other. An application that carried the two
  requests out in the other order kept the earlier bytes: a boot count the device had passed, after
  which the next startup announces a boot count again and the device is stopped as copied, or a
  short code the device no longer takes. `cpb_core_poll_store` now gives the later request only
  after `cpb_core_confirm_store` for the earlier one; requests for other records are not held back.
- A host could hold two admission requests with one code number, which is how the application names
  a request: the code number of a short code comes from the salt that the new device chooses and
  sends in the clear, and a code issued by a new device could be accepted again after it was used.
  `cpb_core_draft_add_member` and `cpb_core_drop_admission_request` then took the first of the two.
  The host now discards with `CPB_CHECK_ONCE` a short code announcement and a bootstrap
  acknowledgement whose admission request would have the code number of one it holds, and the code
  stays open; `cpb_core_accept_bootstrapping_code` gives `CPB_STATUS_INVALID_ARGUMENT` for such a
  code.
- A new device took a group state shown to it in a bootstrap packet that was longer than the core
  holds, one of a later minor version with more fields, when the record had room for it without the
  display name of the group. The core then could not read its own record: it queued log records with
  `CPB_STATUS_INTERNAL` at every call, and after a restart refused the record with
  `CPB_STATUS_INVALID_RECORD`. Such a packet is now discarded with `CPB_CHECK_CAPACITY` and nothing of
  it is written. A group state that long offered to a group member is discarded with
  `CPB_CHECK_CAPACITY` too, where the log record named `CPB_CHECK_MALFORMED`.
- `cpb_core_approve_draft` gave `CPB_STATUS_OK` while the record of the random seed of this startup
  was not confirmed, and the approval then waited for it without telling the application; if that
  record failed, a host without a group state stayed there until it was told the time. It now gives
  `CPB_STATUS_SEED_NOT_STORED`, begins nothing and asks for no owner signature; the same draft is
  approved by the next call after the record is confirmed.
- A new device whose bootstrapping ended after it had written some of the records of the group state
  shown, by a loss of power, a record that failed, or a group created on it or a group copy given to
  it meanwhile, kept those records. Once a group was created on it or it took a group copy, the next
  start read them as the records of a group member and `cpb_core_start_session` gave
  `CPB_STATUS_INVALID_RECORD` from then on. The device now has what is left of them deleted, before
  the first record of the group or of the group copy and before the records of the next group state
  it is shown.
- A record of what the group owner makes on a device, or the deletion of one, that the application
  reported as failed was asked for again only at the next `cpb_core_handle_timeout` or after a
  restart. `cpb_core_start_session` now has it asked for again too, as it does for the other records.
- A former host on which the group owner had approved a group state that it did not take did not start
  again if it lost its power, or a record failed, while it wrote the records of the group state of the new
  host: `cpb_core_start_session` gave `CPB_STATUS_INTERNAL`. The start read the full group state of the
  host it had been after erasing it. Such a device now starts as a group member of the new host and has
  its records of a host deleted.
- A host answered a key that its group state does not name once in each of its own sessions, whatever
  session that device was in. A removed device that missed the answer, or that began a new session
  while the host answered the one before, was told no more and did not learn of its removal before
  the host started again. The host now answers each session of such a key once, in both steps of the
  removal notice, and keeps the session reference beside the key reference for that.
- A host given back the evidence about a device that its group state no longer names deleted the
  record of the evidence and wrote none of the key reference: it kept the key as copied until its
  next start and no longer after it. It now writes the record of the key reference first, as a group
  member that passed the evidence on does.
- A new name of an approved draft was marked as salted before the generator gave its salt. If the
  generator had served its last request at that moment, the next step took the name with a salt of
  zeros into the group state. A name now has a salt only once the generator gave it, and the group
  state waits.
- A packet longer than the area for messages received was opened only under the first key that had
  its key pointer. If the receiving key of another pipe had the pointer of the host's, a group
  state update packet of the host was discarded. Such a packet is now opened under the key of the
  host, and one with the pointer of another key alone is discarded with `CPB_CHECK_PACKET_KEY`
  before any of it is opened.
- The first line packet after a new group state from a device whose key the group state certificate
  revokes was taken: its display name was kept and reported with `CPB_EVENT_PEER_DISPLAY_NAME`. The
  core now takes only the place of that device from it, reports
  `CPB_EVENT_KEY_REVOCATION_CHANGED`, and discards the packet with `CPB_CHECK_KEY_REVOKED`, as it
  discards every later packet of that device while the revocation stands.
- A former host did not start again from its own records: `cpb_core_start_session` returned
  `CPB_STATUS_INVALID_RECORD` with `CPB_CHECK_RECOVERY_KEY`. It happened when the group owner had
  approved an owner key update on the host, another device made the same update and became the host,
  the former host took its group state, and the power was lost after a write or a deletion among the
  records of the host it was had failed. The start took the device for a host without a group state
  when the group state it held was under the second record index. It now starts as the group member
  it is and deletes what is left.
- A packet longer than the area for messages received with more text than its key opens made
  `cpb_core_receive` return `CPB_STATUS_INTERNAL`, and the same part given again returned it too.
  The packet is now discarded as its last part comes, with `CPB_CHECK_MALFORMED`. After any part
  that the core fails to read it holds nothing of the message any more.
- While a group copy moved a group member through several epochs and the table of events had no
  room for all of them at once, `cpb_core_get_state` still gave the epoch before the first of them
  with the `state_version` of a `CPB_EVENT_EPOCH_CHANGED` already reported. The snapshot now gives
  the epoch of the last such event.
- A host owed a group member a `HostLine` again when the announcement of its session came once
  more without its line in the group state of the host, after the group member had shown that
  line in the same session. It owes none any more once the line was shown (format 7.4).
- A host that had made an owner key update and held the group state of the epoch before answered
  a device of the epoch reached, which that group state does not name, with a `HostLine` of the
  epoch before. The device could not check it over its Group, and the host answered that device
  no more in its session. The host now discards the session announcement and the
  `AnnouncementWithState` of such a device with `CPB_CHECK_EPOCH` until the group owner has
  approved a group state in that epoch, and answers them then.
- The owner key updates of a group copy that a device refused, or that never came whole, stayed in
  its memory, and the next copy it took kept them beside its own: the device later asked to delete
  records of owner key updates that it had never written. A copy now begins with none.
- A device that holds a Group refused a group copy whose owner key update of its epoch was of
  another Group with `CPB_CHECK_EPOCH`, before it checked the signature of that update, the group
  state and the recovery key proof of the copy. The checks now follow the order of format 11.5, so
  the log names the first one that the copy does not pass.
- A host that lost power while the Group of one epoch made room for that of another could delete
  the Group of an epoch whose owner key update it no longer keeps, and so serve the group members
  of that epoch no longer, when it started again. It now has the same Group make room as it did
  before the loss of power. One rule chooses that Group everywhere: the earliest one whose owner
  key update is kept, or else the earliest. A Group that an update kept names no longer takes a
  place of `max_hosted_epochs` while the Group of an earlier epoch has none, so a host with more
  than one such place serves more earlier epochs than before.
- An owner key update that came from the network while the same one, approved on the device, was
  being taken was logged as discarded by `CPB_CHECK_CAPACITY` of `api 5.2`. It fails no check: the
  log now names `CPB_CHECK_NONE` and `format 11.4`.
- A host whose device key is held outside the library asked for the signature of a group state
  certificate after the group closure, when it started again before it had issued its first
  certificate, and before its first session had begun, and wrote the record of that certificate.
  It asks for it only in a session of its own now, and never after the group closure.
- A host that took the group closure still asked for the signature of a group closure the group
  owner had begun on it, sent an owner key update not yet sent to all devices, and wrote the record
  of an admission request, reported it and answered its device. It drops all three as it takes the
  group closure; an admission request the application was already told of stays.
- A group member that was making a pipe with a device when a group state certificate revoked the
  key of that device still sent it its addressed session announcement, made the pipe and reported
  `CPB_EVENT_PEER_SESSION_STARTED`. It now sends nothing to that device and makes no pipe with it
  while the revocation stands, and goes on with the pipe once a later certificate lifts it.
- The host discarded the setup packet of a group member with `CPB_CHECK_LINE_NOT_HELD` until the
  line packet of that member came, though it holds every line of the group state it hosts. A
  transfer that a member opened to the host right after their pipe was made could be lost.
- `cpb_core_update_owner_key` made one owner key update more after a group state than the device
  keeps, and the group copy saved then was refused with `CPB_STATUS_CAPACITY` by every device of the
  same limits: the latest copy could restore no device. The call now returns `CPB_STATUS_CAPACITY`
  until a group state of the epoch reached is approved.
- A suspended group member that began a new session sent setup and data packets to the host until it took
  a group state certificate in that session: `cpb_core_open_transfer` and `cpb_core_send_data` returned
  `CPB_STATUS_OK`, though `cpb_core_state` showed the device as suspended, and the host discarded the
  packets. They now return `CPB_STATUS_SUSPENDED` while the group state certificate the device holds
  names its line as suspended, whichever session it was taken in, until a later certificate or a new group
  state.
- A host that took copied key evidence while it held a pipe with a device it had bootstrapped, which
  its group state did not name yet, returned `CPB_STATUS_INTERNAL` from every
  `cpb_core_poll_transmit` as long as that pipe lasted. It owes such a device no evidence now.
- `cpb_core_update_owner_key`, `cpb_core_sign_group_closure` and `cpb_core_approve_draft` began a
  change while another change of the group held was being written, for example while a group copy
  taken waited for room to report its epoch. The change was then made from a Group that the device
  left a moment later. They now return `CPB_STATUS_WRONG_STATE` until the other change is taken.
- A group state certificate that reported more events than `max_queued_outputs` was never taken by a
  group member, which discarded it with `CPB_CHECK_CAPACITY` each time, and never issued by the host
  that had signed and stored it. Such a certificate now waits for an empty table of events, and what
  it changes is reported as the application takes the events before.
- A transfer that was being taken when a group state certificate revoked the key of its sender ended
  and left nothing behind. Once a later certificate lifted the revocation in the same session, its
  setup packet and its data packets, given again, were taken a second time. The threshold of the
  sender now rises to the number of such a transfer, and they are discarded with
  `CPB_CHECK_THRESHOLD` (format 9.5).
- A device discarded an addressed session announcement signed with its own device key and addressed to
  another device or session, with `CPB_CHECK_ADDRESSEE`, before it looked at the key: a copy of its key
  that answered other devices was not found. Such an announcement is now taken as the announcement of
  a session under the own key (format 7.2, 7.3).
- A group member that had moved into an epoch by the owner key update alone took, from the host of the
  group state it still held, a group state update packet with the group state, the line and the
  certificate of another host of that epoch, and was ready without a session of that host. It now
  discards a group state update packet whose host line is not that of its sender, with `CPB_CHECK_HOST`
  (format 9.6, 9.7).
- A bootstrapped device refused a group copy whose group state was later than the one it was shown and
  did not name it, with `CPB_CHECK_LINE_NOT_HELD`. No group state it held named it, so nothing removed
  it: it now takes the copy.
- A host started again with the record of an admission request that had ended and the record of a later
  one refused both with `CPB_STATUS_INVALID_RECORD` and went no further. That happened when the deletion of
  the first record failed, or the power failed before it, and the next device was bootstrapped meanwhile:
  both records had the same place in the order of bootstrapping. A request now stands after every request
  the host made or was given back since it started. Two records with one place that a host already has
  are both taken at its start, in the order of their record indexes.
- A host that took the group state of another host and lost the power, or was started again after a
  failed write, with only a part of the three records of that group state written refused its records with
  `CPB_STATUS_INVALID_RECORD` and was outside the group. It now starts as the host of the group state it
  keeps, as before the other group state came, and has what is left of the three records deleted
  (`api.md` 5.2).
- Records of two group states that were not all written, one after the other, could stand under one
  record index as one generation; a group member refused them with `CPB_STATUS_INVALID_RECORD` at its
  start. Such records are no set now: the records of a group state and its lines are taken together only
  when both lines lead to the root of that group state, and the device starts from the set before.
- A host that had stored its group state certificate gave the application, after a restart, the admission
  request of a device that its group state names, if the record of that request had not been deleted. It
  now has that record deleted at its first session and does not give the request (format 8.5).
- A call that needed a random value before the random seed of this startup was stored returned
  `CPB_STATUS_NUMBER_EXHAUSTED`, whose class is unrecoverable, wherever the value was needed for a message
  taken: `cpb_core_receive` of a session announcement or of a short code announcement. It now returns
  `CPB_STATUS_SEED_NOT_STORED`, and the message is taken when it is given again after the record is
  confirmed. Where the write of that record had failed, the core makes a new random seed and asks to store
  it, as for a command (`api.md` 2.5, 5.2).
- A session whose record was stored after the write of an earlier record with the same random seed had
  failed was never announced. The core now makes a new random seed, and announces the session once that is
  stored.
- A host whose session has no stored record returned `CPB_STATUS_INTERNAL` for a bootstrap device
  announcement and for a short code device confirmation. It now discards them: the exchange they answer
  ended with the session before.
- A device that became the host after two or more owner key updates made on it in a row was followed by no
  other device: its `HostLine` carried only the last of them, and every group member and the former host
  discarded it. It now carries every owner key update made on the device since the group copy it took, as
  format 7.4 says, also after a loss of power between them and when the copy itself came with updates. The
  record `CPB_RECORD_OWNER_KEY_UPDATE` says for that whether its update came in a group copy.
- The place of a bootstrapping code that closed is free for the next code at once, whatever closed it: its
  time, the checks of a short code, the application, or a bootstrapping, from when its admission request
  is reported. It was held until the application had taken `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`, so a
  host whose events were not taken refused new codes with `CPB_STATUS_CAPACITY`. A place keeps one closed
  code that the application is not told of yet; a second one that closes there keeps the place until
  the first is told. No event is lost.
- `cpb_core_drop_admission_request` for a new device that the draft adds takes its line out of the draft
  too, so a group state approved afterwards does not name the device refused. Between the approval of a
  group state that adds the device and its acceptance the call gives `CPB_STATUS_WRONG_STATE`.
- `cpb_core_start_bootstrapping` with a code of a later minor version that has no place beside a long
  display name gives `CPB_STATUS_CAPACITY`, not `CPB_STATUS_INTERNAL`.
- `cpb_core_wipe`, `cpb_protocols_wipe`, `cpb_core_get_device_key` and `cpb_describe_log_record` make no
  reference to memory of the caller that no one has written yet.
- A new device being bootstrapped takes the bootstrap packet of its host after a discarded message
  longer than its area for messages received; the core gave `CPB_STATUS_INTERNAL` for it.
- A group member that takes a group copy between the parts of a message longer than its area for
  messages received keeps the group of the copy: an owner key update of that message no longer
  replaces it.
- A host answers the announcement of a new device again only when the same bytes come again, with a
  bootstrapping code and with a short code: it no longer answers one whose signature or minor
  version was changed.
- A new device that has taken a group copy starts again after a loss of power in the middle of an owner
  key update made on it, and goes on with the update. Its records were refused at every start.
- Application protocols: a message that is not used gets the receipt `unknown` whatever its length;
  a transfer is counted whole as the core counts it, by the width of its receive window; a new group
  state or session no longer makes the core refuse the first new transfers of a sender; an error kept
  in debug mode loses its diagnostic when the diagnostics mode changes to release. The memory plan
  of the protocols takes the receive window of the core.
- C interface of the application protocols: `NULL` in place of the core is
  `CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT`, no longer a refusal of the core; the bytes of an event are read
  before the core is called again; a definition is read only in the fields that its form uses; and the
  header says which bytes an application copies, when it calls `cpb_protocols_advance` and which refusals
  last. CI compares the functions of both static libraries with their headers.
