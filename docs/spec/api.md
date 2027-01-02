<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: C Interface

## Abstract

This document defines the C interface of the Ciphered Private Bus (CPB): the functions with which an
application drives one CPB logical device, called the core. The core performs no input or output of
its own. The application gives it the messages that the transport delivered, the time and random
bytes; the core gives back messages to send, records to keep in nonvolatile memory, events for the
application and signatures it needs. The interface is one C header, `include/cpb.h`, built from one
machine-readable description, `docs/spec/api.toml`.

## Status of This Document

This document is part of specification version 1.0.0 of the Ciphered Private Bus
([GLOSSARY], Specification version). It describes interface version 0.1.0. Until the major version
is 1, a minor version may change the interface. Sections 1 to 13 and Appendix A are normative.

## Contents

- 1\. Introduction
  - 1.1. Requirements Language
  - 1.2. Terminology
  - 1.3. Overview
  - 1.4. The Description and the Header
- 2\. Conventions of the C Interface
  - 2.1. Names
  - 2.2. Memory
  - 2.3. Versions and Structure Sizes
  - 2.4. Threads
  - 2.5. Randomness
  - 2.6. Lent Bytes
  - 2.7. Builds and Platforms
- 3\. Life of a Core
  - 3.1. Start
  - 3.2. The Loop
  - 3.3. Stop
  - 3.4. End of a Core
- 4\. Inputs
  - 4.1. Messages from the Transport
  - 4.2. Time
  - 4.3. Commands of the Application
- 5\. Outputs
  - 5.1. Messages to Send
  - 5.2. Records and Their Confirmation
  - 5.3. Events and the State Snapshot
  - 5.4. Signature Requests
  - 5.5. Log Records
- 6\. Transfers
  - 6.1. Sending and Flow Control
  - 6.2. Receiving
  - 6.3. Files and Streams above the Core
- 7\. Host and Bootstrapping
  - 7.1. The Host
  - 7.2. Bootstrapping
  - 7.3. Short Bootstrapping Code
  - 7.4. Removal from the Group
- 8\. Group Management on the Host
  - 8.1. Owner Keys and Owner Signatures
  - 8.2. Creation of the Group
  - 8.3. Drafts and Their Approval
  - 8.4. Owner Key Update and Group Closure
  - 8.5. Group Copy and New Host
- 9\. Errors and Diagnostics
  - 9.1. Status Codes and Their Classes
  - 9.2. Log Records
  - 9.3. Debug and Release
- 10\. Limits
- 11\. Outside the Core
  - 11.1. Paths and Discovery
  - 11.2. Key Store Adapters
  - 11.3. Group Simulator
  - 11.4. What Applications Build above the Bus
- 12\. Security Considerations
- 13\. Traceability
- 14\. References
  - 14.1. Normative References
  - 14.2. Informative References
- Appendix A. Reference (normative)

## 1. Introduction

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus are used as the Glossary [GLOSSARY] defines them, and the terms of the message
format (key reference, group state line, group state certificate, host number, copied key evidence,
bootstrapping code, admission request) as the Message Format [FORMAT] defines them. This document
adds the following terms.

- **Core.** One CPB logical device in one group, as an object of the interface (`cpb_core`). A
  group member, the host and a new device in bootstrapping are one core; what it is follows from
  the group state it holds ([GOALS], goal 6).
- **Application.** The program that owns a core, calls its functions and performs the
  input and output for it. A platform layer that the application uses for this is part of the
  application here.
- **Record.** Bytes that the core asks the application to keep in nonvolatile memory and to give
  back at the next start; a group copy alone is kept outside the device (Section 5.2).
- **Poll function.** A function whose name begins with `cpb_core_poll_`: it gives the next output of
  one kind, or `CPB_STATUS_EMPTY`.

### 1.3. Overview

The core is a state machine without input or output, as the Goals require ([GOALS], goal 6): one
reaction to each input. The interface follows two established designs. The QUIC implementation
quinn-proto exposes a connection with handlers for incoming events named `handle_*`, mutators for
commands of the application, and polling functions for outgoing actions named `poll_*`, and "none of
the functions actually perform system-level I/O" [QUINN]. A sans-I/O protocol implementation
"contains no code that does any form of network I/O or any form of asynchronous flow control"
[SANSIO]. The libdbus connection likewise leaves the main loop to the application, which watches
file descriptors and timeouts for it and calls `dbus_connection_dispatch` [LIBDBUS].

Four kinds of things cross the interface.

| Direction | What | Functions |
| --- | --- | --- |
| In | a bus message the transport delivered, with its transport address | `cpb_core_receive` |
| In | the time, when the deadline the core gave has come | `cpb_core_handle_timeout` |
| In | a command of the application | `cpb_core_open_transfer`, `cpb_core_send_data`, and the others of Section 4.3 |
| Out | a message to send, a record to keep, an event, a signature request, a log record, a deadline | the poll functions of Section 5 |

The application calls an input function, then every poll function until each returns
`CPB_STATUS_EMPTY`, then waits for the next input. Nothing in the core waits, blocks or calls back.

### 1.4. The Description and the Header

The interface is described once, in `docs/spec/api.toml`: every constant, enumeration, structure,
function, parameter and error code with its meaning. The program `.github/scripts/check_api.py`
builds `include/cpb.h`, a compilation test of the header and Appendix A of this document from it,
and checks that the files in the repository are the files it builds. The same file can generate
bindings for other languages. This follows the Vulkan registry, in which `vk.xml` generates the
headers and the build "runs a simple compilation test of the headers" [VKREG], and the D-Bus
introspection format, which "may be used ... as an "IDL" for generating static language bindings"
[DBUS].

The same program checks that the constants equal the values of the message format
(`docs/spec/format-schema.json`), and that the traceability table `docs/spec/api-trace.toml` is
complete (Section 13).

## 2. Conventions of the C Interface

### 2.1. Names

Every type and function begins with `cpb_`, and every constant and enumeration value with `CPB_`.
Names say what they name, in words, and are at most 64 characters long. No meaningful number
appears without a name: every limit, length and code is a constant or an enumeration value.
`check_api.py` checks the prefix, the case and the length of every name.

Functions of the core begin with `cpb_core_`; a function without `core` in its name takes no object.

### 2.2. Memory

The library never allocates memory. The application asks for the size an object needs, allocates it
aligned to `CPB_MEMORY_ALIGNMENT`, and gives it to the init function, which places the object in it:

```c
size_t size;
cpb_core_memory_size(&config, &size);
void *memory = aligned_alloc(CPB_MEMORY_ALIGNMENT, size);
cpb_core *core;
cpb_core_init(&core, memory, size, &config);
```

The size depends only on the configuration: the cipher suites and the limits of Section 10. The
object holds everything the core needs, so its tables are fixed when it is made; a table that is
full gives `CPB_STATUS_CAPACITY`. When the application no longer uses the object, it wipes it with
`cpb_core_wipe` and then frees the memory (Section 3.4); there is no other memory to free. BearSSL
works the same way: it "does not perform any dynamic allocation; the calling application is supposed
to perform necessary allocations" [BEARSSL].

A structure that the application passes to the library stays the application's; the library copies
what it keeps before the function returns.

The buffers of one call are apart. An output of a call shares no byte with another pointer of the
same call, and no buffer of a call, read or written, lies in the memory of the object the call is
made on. An output is a buffer over the whole capacity stated for it, the place of a length
or a number, or a structure the call fills. A call that breaks this returns
`CPB_STATUS_INVALID_ARGUMENT` and writes nothing. The library compares the addresses as the call
states them, so a capacity stated larger than the buffer is may reach another pointer of the call;
a pointer to no bytes overlaps nothing. A structure the call fills counts with the size it has in
the version of the library, which is all the library writes, also when its `struct_size` states
more (Section 2.3).

With any other status than `CPB_STATUS_OK`, the bytes in the output buffers of a call have no
meaning, and a length it gives back has one only with `CPB_STATUS_BUFFER_TOO_SMALL`.

### 2.3. Versions and Structure Sizes

`CPB_API_VERSION_MAJOR`, `CPB_API_VERSION_MINOR` and `CPB_API_VERSION_PATCH` give the version of the
header; `cpb_api_version` returns the version the library was built with. An application MUST
compare the major version of the library with `CPB_API_VERSION_MAJOR` at start and MUST NOT use a
library of another major version. From major version 1 on, a minor version only adds: functions,
enumeration values, and fields at the end of structures.

Every structure that the library fills or reads and that may grow has `struct_size` as its first
field. The caller sets it to `sizeof` the structure of its header. The library reads and writes
only that many bytes, so an application built with an older header works with a newer library.
A `struct_size` smaller than the structure of the first minor version gives
`CPB_STATUS_INVALID_ARGUMENT`.

Every enumeration has a last value `..._MAX_ENUM` equal to `CPB_ENUM_MAX_VALUE`, which no function
uses. It makes every enumeration 32 bits wide in every C compiler, and the compilation test
checks it.

A new cipher suite changes no structure of the interface. The lengths of a cipher suite (Nkd, Nsd,
Nko, Nso, Nh; [FORMAT], Section 4.2) are not part of the interface: `cpb_get_suite_lengths` gives
them for a suite the library supports, and an application MUST NOT write them in its code. Keys and
signatures never sit in a structure as arrays: the library lends them as `cpb_bytes`, and the
application gives them, or a buffer for them, as a pointer and a length; a buffer that is too small
gives `CPB_STATUS_BUFFER_TOO_SMALL` and the length needed. A hash is the one value of a suite that a
structure holds, in a key reference or an application data hash, with its length: its array is
`CPB_MAX_HASH_LENGTH` bytes, a ceiling of the interface as long as the output of SHA-512, and
`check_api.py` checks that Nh of every registered suite is at most this ceiling. A suite that needs
a longer hash needs a new major version of the interface. Values of a fixed length that do not
depend on the suite, such as a salt or a code secret, keep their constants.

### 2.4. Threads

A core is not thread-safe. An application MUST NOT call functions of one object from two
threads at the same time; it MAY call them from different threads one after another, and it MAY
use any number of objects in parallel, each in one thread at a time. The library has no global
state, no locks and no atomic operations, so it needs no 64-bit atomic operations on any platform.
BearSSL states the same property: connections "can run without impacting each other, even in
different threads, as long as they use distinct context structures and buffers" [BEARSSL].

Every function states in the header which of the two it is. The functions that take no object
(`cpb_api_version`, `cpb_build_features`, `cpb_get_suite_lengths`, `cpb_status_class`,
`cpb_status_text`, `cpb_describe_log_record`, `cpb_make_owner_key_pair`,
`cpb_make_owner_key_pair_from_seed`, `cpb_sign_with_owner_key`, `cpb_core_memory_size`) are
thread-safe.

The usual ways to own a core are a single-threaded event loop (`poll`, `epoll`, `kqueue`, a loop of
a user interface framework, the main loop of firmware), an actor or a single-threaded dispatcher
that owns the object, or a worker thread to which other threads send commands. Long operations of
the platform, such as a signature that waits for a person, never run inside a call of the core
(Section 5.4).

### 2.5. Randomness

The core keeps a random seed in nonvolatile memory, and random bytes from the platform are an
input, as the time is ([FORMAT], Section 15; [GLOSSARY], Random seed). The core takes every key and
random value from deterministic random bit generators, HMAC_DRBG with SHA-256 of NIST SP 800-90A
[SP800-90A], and derives none from its device key.

The record `CPB_RECORD_BOOT_COUNT_AND_SEED` holds the boot count and the random seed, the state of a
generator that lasts from one startup to the next. NIST SP 800-90C calls it the DRBG of an RBG1
construction, which serves "a device that has no internal randomness source", with sub-DRBGs "for
implementations that use flash memory for the internal state" ([SP800-90C], Section 4). The first
time in a startup that the core needs a random value, and at the latest when the session starts,
that generator gives `CPB_MIN_ENTROPY_LENGTH` bytes, with every byte the application has given as
additional input. The core queues its new state as the record and seeds from those bytes the
generator of this startup, from which it takes every key and random value; later bytes of the
application go to that generator as additional input. As an RBG1 construction "shall verify that
the internal state has been updated before the generated output is provided to the requesting
entity" ([SP800-90C], Section 4.3.1, item 9), the core makes no key or random value before the
application confirms the record (Section 5.2): until then such a call gives
`CPB_STATUS_SEED_NOT_STORED`. A message for which `cpb_core_receive` gives this status is not kept:
the application gives it again after the confirmation. If the power fails before the confirmation,
nothing has left the core, so the next startup repeats no value that anyone has seen. The new random
seed does not give back the one before it or the values made from it, since every HMAC_DRBG of SP
800-90A provides backtracking resistance: "The prior internal state values themselves ... cannot be
recovered" ([SP800-90A], Section 8.8). `cpb_core_start_session` writes the record once, with the
next boot count and the new random seed, so a startup costs one write; a startup that needed a
random value before its session, such as that of a new device that makes its device key, writes it
twice. The record is secret: the application seals it and erases its earlier copy (Section 5.2).

The application gives bytes from the random source of the platform, if it has one, with
`cpb_core_add_entropy`, at any time. They only add: with bad bytes, the values are as good as those
from the random seed alone. A core that holds no random seed makes its first one from those bytes
and needs `CPB_MIN_ENTROPY_LENGTH` of them, 3s/2 for the security strength s of 256 bits: seeding
such a generator "requires at least 3s/2 bits of min-entropy" ([SP800-90C], Section 2.6, item 11).
Until then a call that needs a random value gives `CPB_STATUS_NEEDS_ENTROPY`. A device without a
random number generator of its own is given its first random seed when it is made ([GOALS],
assumption 10): its maker runs the core once with bytes from a random number generator fit for
making keys, as it writes the registration of a printed short code (Section 7.3), and the device
keeps the record. A device with a random number generator of its own uses the same construction,
with the bytes of that generator as additional input; in a startup in which the application gives
none of them, the device makes its values as a device without a random number generator of its own
does (Section 12). SP 800-90A does not count such input toward
the security strength (Section 8.6.3), so the construction is then not the RBG2 construction of
[SP800-90C], Section 5, and a build that must claim that construction uses the certified generator
of the platform in place of the core's own.

BearSSL takes its randomness as an input too, with `br_ssl_engine_inject_entropy`, which injects
"initial entropy" into the context [BEARSSL-API]. The interface has no callback for randomness for
two reasons: a callback would be the only call from the library into the application, and with the
random seed and the bytes as inputs a test that gives the same records, the same bytes and the same
time gets the same outputs, so a failed run can be repeated from its seed (Section 11.3).

### 2.6. Lent Bytes

A function that gives bytes in a `cpb_bytes` (a message, a record, an event payload, content to
sign, a display name) lends them. The bytes stay valid until the next call into the same object. An
application that needs them longer copies them, also to give them to that call: lent bytes lie in
the memory of the object, so a call into the object that is given them returns
`CPB_STATUS_INVALID_ARGUMENT` (Section 2.2). A code number that names an admission request for a
later call is such a copy. `cpb_protocols_handle_event` of `cpb_application_protocols.h` is not a
call into the core: it is made on the object of the application protocols, takes the core beside it
and is given an event with the bytes that this core lent, which it reads before it calls the core.
Nothing that the library lends is freed by the application.

A message or record longer than `max_message_part` is lent in parts, each with the offset of its
first byte and the length of the whole; the parts come in order. In the other direction, the
application may give a long message or record in parts in order. So neither side ever needs a
large message whole in memory: a HostLine or a group state update packet that carries owner key
updates ([FORMAT], Sections 7.4 and 13.3) passes through a small device as a stream.

### 2.7. Builds and Platforms

The library is written in Rust without the standard library (`no_std`) and without allocation, and
the C interface is one static library with one header. A build MAY leave out parts that a device
does not need: hosting a group, with which the group owner manages it (Section 8), and private keys
held in the library, with which the functions for owner keys kept as bytes go (Section 8.1). The
first part has also the functions that only a host uses (Sections 7.1 to 7.3). `cpb_build_features`
returns the parts the build has as a set of `cpb_build_feature` bits, a part being named only if
every function of it is in the build; a function of a part left out returns `CPB_STATUS_NOT_BUILT`,
whatever its arguments and the state of its object. A build for a microcontroller that never hosts
contains only the group member, bootstrapping as a new device, and the external signer.

No panic or other failure of the library crosses the interface: a defect of the library gives
`CPB_STATUS_INTERNAL` with a log record. A panic, which the library is built to have no path to,
stops the process or the device instead of returning. The interface uses only fixed-width integers,
`size_t`, `bool` and pointers.

The deepest stack that any call of the library uses is a requirement on the implementation: it is a
parameter of the build, stated for every build target, and CI measures it for every target and
fails when a call exceeds it. A device whose stack is small chooses the build accordingly. A build
with a post-quantum cipher suite has such a limit with the implementation of ML-DSA for little
memory; with the default implementation it is a build for computers, whose stack is measured and has
no limit. Which implementation a build has changes neither the interface nor the bytes the core
exchanges.

A call that works with a secret overwrites with zeros the stack that its work used, before it
returns, as the `zeroize` crate does [ZEROIZE]: no copy of a key, of a private number or of the state
of the random generator stays below the application's own frames. Every call of `cpb_core_wipe`
does so, and so do the functions for owner keys kept as bytes, which take no core (Section 8.1). The
erasing needs no more stack than the build states, but a call that works with a secret now uses that
stack whole each time, not only in its deepest case. Sealing or opening a packet erases only the
small part that this work uses. Before it erases the stack, the call overwrites the registers that a
function need not preserve for its caller: the general-purpose ones and, on a 64-bit x86 or 64-bit
Arm processor, the low 128 bits of the vector registers. A library cannot name a register, so this
part is checked in the compiled library, and a test reads the registers after every call on 64-bit
x86. The erasing goes as far as a library can: it reaches neither the upper part of a wider vector
register, nor the floating-point registers of a microcontroller, nor the stack above the call,
which is the application's, nor what an interrupt or the operating system saved of any of them. It
holds for the build profiles `release` and
`microcontroller` on the targets whose stack is measured; a build with other optimization, with its
crates compiled in another number of pieces, or for another processor, may use more stack than is
erased.

## 3. Life of a Core

### 3.1. Start

1. The application computes the size, allocates the memory and calls `cpb_core_init`
   (Section 2.2).
2. It gives random bytes with `cpb_core_add_entropy` if the platform has a random source; a core
   that holds no random seed needs them for its first one (Section 2.5). Optionally, it chooses the
   diagnostics mode (Section 9.3).
3. It gives back every record it holds with `cpb_core_load_record`, in any order of records and in
   order of the parts of each (Section 5.2). A device that holds no record of a device key is new:
   after its records it makes its device key with `cpb_core_generate_device_key`, or names a key
   held outside with `cpb_core_set_external_device_key`. Such a device can hold only the record of
   the boot count and the random seed, which it wrote before its key, and the registration of a
   printed short bootstrapping code (Section 7.3): the call takes them, any other record gives
   `CPB_STATUS_INVALID_RECORD`, and no record is given back after it. A device whose key is held
   outside keeps a record of the public key and gives it back at the next start as any record; it
   does not name the key again.
4. It calls `cpb_core_start_session`. The core raises the boot count, makes a new random seed and
   asks to store both in one record; once the application confirms the record, the core announces
   the session ([FORMAT], Section 7.1). A new device announces itself only in its bootstrapping
   ([FORMAT], Sections 8.2 and 8.6). A host without a group state starts no session: it goes on
   with what the group owner does on it (Section 8). The state snapshot shows that role before the
   first session (Section 5.3).

The core takes the records given back with the first `cpb_core_start_session`, or, when they make
the device a host without a group state, with the next `cpb_core_handle_timeout`. From the first
record given back until then, more records may come whatever is polled in between, and a call that
changes the device, its group, its codes or its records gives `CPB_STATUS_WRONG_STATE`, changes
nothing and queues nothing. `cpb_core_set_session_lifetime` and `cpb_core_set_receive_limit` change
none of these: the core takes them then too. A new device that was given back its records therefore starts its
session before it issues a code or begins its bootstrapping. The application calls
`cpb_core_handle_timeout` only after it has given back the last record: the core cannot tell a host
without a group state from a device whose other records are still to come, and a record that comes
after the core took the others gives `CPB_STATUS_WRONG_STATE`.

When the core takes the records, it checks what no record shows alone, and a check that fails
gives `CPB_STATUS_INVALID_RECORD`. No device takes a Group that names its own confirming key as its
recovery key ([FORMAT], Section 6.5). The group owner signed the full group state given back, and
the group state or the owner key update that was approved on the device and waits to be taken. An
approved group state is later than the full group state given back, by its epoch and then by its
number, and an approved owner key update reaches the Group of its recovery key proof. The signature
of the recovery key proof is not checked then: no record holds the key it verifies with ([FORMAT],
Section 6.9).

### 3.2. The Loop

After every input, the application calls the poll functions in this order, each until it gives
`CPB_STATUS_EMPTY`: `cpb_core_poll_store`, `cpb_core_poll_transmit`, `cpb_core_poll_event`,
`cpb_core_poll_signature_request` and `cpb_core_poll_log`. Last it calls `cpb_core_poll_deadline`
once: that function gives the next deadline and not an entry of a queue, so a second call gives the
same time. A message whose sending depends on a record is not given by `cpb_core_poll_transmit`
before the application confirms the record, so the order of polling never breaks the rule that a
record is stored before what depends on it is sent (Section 5.2).

One pass after every input is enough. Before a call returns, the core takes every step that it can
take without another input, so what the input leads to waits in the queues when the application
polls them. A step that the core takes while it is polled can still leave a record, an event or a
message in a queue that the application has polled in this pass already. While one of the three
waits to be polled, a data packet of a transfer among the messages, `cpb_core_poll_deadline` gives the time the application gave last, which has
come: the application calls `cpb_core_handle_timeout` with its present time and polls again, as
after any input, whatever status that call gives. Nothing therefore waits in the core for an input
that may never come. A signature request and a log record do not bring the deadline forward.

### 3.3. Stop

A core stops taking steps in its group when it holds evidence that its own key is copied, when the
group owner has removed it (Section 7.4), when it takes the group closure as a group member or as a
device that has been bootstrapped, or when its boot count can grow no more ([GOALS], goals 2, 8 and
10; [FORMAT], Sections 6.6, 7.3, 7.6 and 13.2). Its session and the keys of that session end at
once. The core reports `CPB_EVENT_TRANSFER_ENDED` for each transfer that was not finished (Section
6), so that every transfer the application was told of has one end, and then `CPB_EVENT_STOPPED`
with the reason, its last event. These events are queued as the table of events has room, so the
state snapshot can show the stop before the application has taken them. From the stop on every
command gives `CPB_STATUS_STOPPED`, and the role in the state snapshot is `CPB_ROLE_STOPPED`.
`cpb_core_wipe`, `cpb_core_get_state`, `cpb_core_get_device_key` and `cpb_core_set_diagnostics_mode`
still work; `cpb_core_add_entropy` gives `CPB_STATUS_STOPPED` too;
`cpb_core_get_peer` and `cpb_core_get_peer_address` give `CPB_STATUS_INVALID_ARGUMENT`, since the
core holds no session.
To take part in a group again the device is bootstrapped as a new device with a new device key, in a
new core.

A group member does not stop when the host reports that it cannot bring the device to the current
epoch: it waits for the missing owner key updates and otherwise goes on with what it holds ([GOALS],
goal 10; [FORMAT], Section 9.8). The core reports `CPB_EVENT_UPDATE_UNAVAILABLE` once and sets
`waits_for_owner_key_updates` in the state snapshot until it moves to a later epoch or takes a later
group state. The host says the same again in every session of the device; while the core waits, it
does not report it again, so an application shows it as a state and not as a new error. A core that
has restarted, or that has fallen behind again, reports it anew. The core takes the missing updates
from any message given to `cpb_core_receive`, whoever delivers it. Without them the device takes
part in the group again only as a new device with a new device key, in a new core.

The host of the group state does not stop when it takes the group closure: from then on it only
brings group members that fell behind (Section 7.1).

### 3.4. End of a Core

Before it frees the memory of a core, the application calls `cpb_core_wipe`. The call overwrites
with zeros everything the object holds in that memory: its keys, its secrets, its sessions and the
state of its random generator, with writes the compiler may not remove, as the `zeroize` crate does
[ZEROIZE]. It leaves only a mark in one field, by which every later call on the object returns
`CPB_STATUS_WRONG_STATE`, except a function of a part the build left out (Section 2.7); a new object
is made with `cpb_core_init`. Freed memory that was not wiped
still holds the keys of the device until it is written over.

The records in nonvolatile memory are the application's (Section 5.2); wiping the object does not
touch them. The application deletes them itself, all of them together, once the device has stopped
in its group (Section 3.3) or holds no group; a device without records is a new device with a new
device key, and one without a random number generator of its own also needs a new random seed
from its maker (Section 2.5). Deleting only some records of a group member, such as the boot count
and the random seed, breaks the rule that a record is stored before what depends on it is sent
(Section 5.2).

## 4. Inputs

### 4.1. Messages from the Transport

The transport delivers a bus message whole, with its length ([FORMAT], Section 12). The application
gives it to `cpb_core_receive` with the transport address it came from, as bytes the core keeps and
compares but does not read. A message the core does not accept is discarded without an answer
([FORMAT], Section 3.5): the function returns `CPB_STATUS_DISCARDED`, which is not an error of the
application, and queues a log record that names the check. In four cases the core takes nothing
from a message and still sends one of its own: to a repeated message of a bootstrapping exchange,
its own packet of that exchange again ([FORMAT], Section 9.9); to an announcement of an earlier
session of a device, the announcement it holds ([FORMAT], Section 7.3); to a session announcement of
a key that is not in the group, the KeyNotInGroup of the host ([FORMAT], Section 7.6); and after a
message that shows a later group state, a request to the host for that group state ([FORMAT],
Sections 7.5 and 9.11).

A device is named by its key reference, never by an address. The core accepts messages of one device
from any number of transport addresses and keeps one session of it; it remembers up to
`max_addresses_per_peer` addresses per device, most recent first (Section 11.1). A message from one
device that the core discards changes nothing for any other device, unless it is an announcement for
which the core has no room: the core may then forget sessions of other devices and begin a new
session of its own ([FORMAT], Section 7.5).

### 4.2. Time

The application gives the time as milliseconds of a monotonic clock of its choice with every input
that can depend on it. `cpb_core_poll_deadline` gives the next time at which the core needs to be
told the time; the application then calls `cpb_core_handle_timeout`. The core reads no clock. A
test that gives the same times gets the same outputs. The core takes each time as it is given and
keeps no greatest one: a time below an earlier one moves no deadline already set and brings back
nothing that has ended, and a new deadline counts from the time of its call.

A session ends when its lifetime has ended ([GOALS], goal 8; [FORMAT], Section 7.1): every call
that is given the time ends it then, `cpb_core_handle_timeout` among them, and the core erases its
keys and begins the next session in the same call. When a table of the core has no room for what
the next session needs, the session ends all the same, and the device is without a session until
there is room: the core reports `CPB_EVENT_TRANSFER_ENDED` for each transfer that was not finished,
`ready` in the state snapshot is false, `cpb_core_open_transfer` and `cpb_core_send_data` give
`CPB_STATUS_NOT_READY`, and the core sends nothing but an owner key update or a group closure that
the group owner made on it. `cpb_core_handle_timeout` gives `CPB_STATUS_OK` then, and
`cpb_core_poll_deadline` gives no time for the session. The next session begins by itself in the
first call that finds room, such as the confirmation of a record; `cpb_core_start_session` given
before that gives `CPB_STATUS_CAPACITY` and changes nothing. The application takes the requests and
events that wait and confirms the records.

### 4.3. Commands of the Application

| Command | Functions |
| --- | --- |
| Session | `cpb_core_start_session`, `cpb_core_set_session_lifetime` |
| Transfers | `cpb_core_open_transfer`, `cpb_core_send_data`, `cpb_core_cancel_transfer`, `cpb_core_set_receive_limit`, `cpb_core_forget_transfers`, `cpb_core_forget_packets` (Section 6) |
| Host | `cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state` (Section 7.1) |
| Bootstrapping | `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`, `cpb_core_revoke_bootstrapping_code`, `cpb_core_issue_device_bootstrapping_code`, `cpb_core_start_bootstrapping` (Section 7.2) |
| Short bootstrapping code | `cpb_core_issue_short_code`, `cpb_core_open_short_code_window`, `cpb_core_close_short_code_window`, `cpb_core_enter_short_code` (Section 7.3) |
| End | `cpb_core_wipe` (Section 3.4) |
| Group owner | `cpb_core_create_group`, `cpb_core_take_group_copy`, the functions of the draft, `cpb_core_approve_draft`, `cpb_core_drop_admission_request`, `cpb_core_update_owner_key`, `cpb_core_sign_group_closure` (Section 8) |
| Reading | `cpb_core_get_state`, `cpb_core_get_peer`, `cpb_core_get_peer_address` (Section 5.3), `cpb_core_get_device_key`, `cpb_core_get_admission_request`, `cpb_core_get_group_state`, `cpb_core_get_group_state_line`, `cpb_core_get_permissions` (Section 8.3) |

A command that the group state does not permit gives `CPB_STATUS_NOT_PERMITTED`; one that the device
may not make before it holds the group state certificate in this session, or on the host before it
holds a group state of the epoch of the receiver, gives `CPB_STATUS_NOT_READY`; one while the host
suspends the device gives `CPB_STATUS_SUSPENDED` ([GOALS], goals 7 and 9). A refusal for the state
of the device itself comes before `CPB_STATUS_NO_PEER_SESSION` and before a refusal for the
transfer; of other reasons that hold at once, any may be given.

## 5. Outputs

### 5.1. Messages to Send

`cpb_core_poll_transmit` gives the next part of a message to send and its destination: every device
the transport can reach for the group (`CPB_DESTINATION_ALL_DEVICES`), one device by its key
reference (`CPB_DESTINATION_DEVICE`), or the transport address of the message being answered
(`CPB_DESTINATION_REPLY`), for a device whose key the core does not know yet. A group closure signed
on this device goes to the application itself (`CPB_DESTINATION_APPLICATION`, Section 8.4). For one
device the destination also carries the address its last message came from; the application chooses
the path (Section 11.1). The bus treats the transport as under the control of the attacker
([FORMAT], Section 12), so the application may send a message on any path, several times or not at
all.

### 5.2. Records and Their Confirmation

The core keeps nothing in nonvolatile memory itself. `cpb_core_poll_store` gives a record to write
or to delete: its kind, its index, its length and its bytes in parts. The application writes the
record whole and atomically, replacing the record of the same kind and index, and then calls
`cpb_core_confirm_store` with its `store_id`. A write that failed is confirmed with
`CPB_STATUS_STORAGE_FAILED` and the code of the platform. Until a request is confirmed, the core
gives no other request for the record of the same kind and index.

The core asks again for a write or a deletion that failed at the next `cpb_core_handle_timeout`, at
`cpb_core_start_session` and, after a restart, once the records are loaded. `cpb_core_poll_deadline`
gives no time for it: the application calls `cpb_core_handle_timeout` with the time when it can
write again. A host without a group state has no session, so only that call and a restart bring the
request again. A raised count of failed attempts with a short bootstrapping code is not asked for
again: the core makes no attempt whose count could not be written (Section 7.3), and the count is
what it was before. A device key whose write failed is not asked for again either: the core erases
it, and the application gives the command again, which makes another key in a core that holds the
key itself. A request that a later change of the group has made needless, such as a later
group state or the next epoch, is not asked for again either, and a core that has stopped asks for
nothing.

A write that the application reported as failed may have left the new record in nonvolatile memory
all the same. So when the core gives up what that record was for, it asks to delete the record, as
it does for one that was written: the application deletes it if it is there and confirms the
deletion with `CPB_STATUS_OK` either way. A core given back such a record beside the records that
make it needless goes on with those and asks to delete it.

The core sends nothing that depends on a record before the application confirms it ([GOALS],
assumptions 4 to 6). The boot count and the random seed are stored before the session is announced,
and the random seed before any key or random value is made (Section 2.5); a group state, a group
state certificate, the evidence of a copied key, the removal of the device and the group closure are
stored before the core acts on them or passes them on, and the count of failed attempts with a short
bootstrapping code before each attempt (Section 7.3). After a failed write, or a restart before the
confirmation, the application gives back the record it holds, old or new; both are whole, and the
core continues from either without sending anything twice under one number. A failed write of the
boot count and the random seed leaves the session unannounced, and the core without random values
unless the random seed of this startup was stored before (Section 2.5).
The session stays unannounced until the application calls `cpb_core_start_session` or the core takes
an announcement under its own key with a higher boot count; `cpb_core_handle_timeout` does not ask
again for the write that a session waits for. Until then a host answers no new device: it discards
the announcements of new devices with `CPB_CHECK_NONE`, and its bootstrapping codes stay open.

A record with `secret` set holds a private key or a random seed. The application SHOULD seal it with
a key of the platform that never leaves it, and MAY seal every record. The core does not encrypt
records itself. Records are small and change only at a startup, which writes the boot count and the
random seed, or when the group state, the epoch or a held piece of evidence changes, so a device
writes few times; a device with flash memory can keep each record in two slots and write them in
turn. When a record with `secret` set is replaced or deleted, the application MUST erase the earlier
copy, in every slot and cache that holds it, once the new one is confirmed.

Every record of the core but one belongs to the device that wrote it. The application MUST keep
the records out of every backup and every copy to another device: for example as a keychain item
that is accessible on this device only, or as files left out of the backups of the platform. A
device that starts again from an older copy of its records announces boot counts it has used
before; the other devices then hold evidence that its key is copied ([FORMAT], Section 7.3), and it
stops ([GOALS], goal 8). This is the intended result, not a failure to work around. A group member
moves to a new device only by bootstrapping that device, with its own device key. The `secret` flag
says which records the application seals (above); it does not mark which records stay on the device.

The one exception is `CPB_RECORD_GROUP_COPY`, the group copy for a new host ([FORMAT], Section
11.5), which is made to leave the device: a copy that is only on the host is lost with it. The core
asks to store it and waits for the confirmation as for any record; the application confirms it once
the copy is saved outside this device. It holds no private key, but whoever reads it learns the
group members and their display names ([FORMAT], Section 15). The core does not take it back:
`cpb_core_load_record` refuses it, and a new host takes it with `cpb_core_take_group_copy` (Section
8.5). Its bytes are the GroupCopy message itself, from its message header on ([FORMAT], Section
11.5), with nothing before it, and `cpb_core_take_group_copy` takes them as they are, also from
another implementation.

Every other record begins with its kind and the version of its form, which `cpb_store` also gives as
`record_version`; the forms are the library's own, and this document does not state them; for the
group copy `record_version` is 0, its message header carries the version of the format, and the rest
of this paragraph does not apply to it. A library reads the current version of each form and every
earlier one, and writes only the current one: a record of an earlier form stays as it is until the
core writes that record again, and is then written in the current form. A library never writes an
earlier form back. A record of a later form than the library reads makes `cpb_core_load_record`
return `CPB_STATUS_RECORD_TOO_NEW`, whose class is unrecoverable: the device needs a newer library,
and there is no way back to an older one once a newer one has written a record.

The records of the core are listed in Appendix A.3. A group member keeps its own group state line,
the line of the host and the signed group state, not the lines of other devices; it holds those only
while it holds the session of the device.

### 5.3. Events and the State Snapshot

`cpb_core_get_state` gives one snapshot of what the core holds: its role, the epoch, the group state
number, the host number, the boot count, whether it is ready, whether it is suspended, whether it
waits for owner key updates (Section 3.3), the number of devices whose sessions it holds, and the
application data hash of the group state it holds. The host number of a group member is 0 until it
has taken a group state certificate in the epoch it is in; that of the host is the one it issued
last. The snapshot shows that the core has stopped, and why, from `CPB_EVENT_STOPPED` on.
`cpb_core_get_peer` gives each of those devices: whether it is the host, which way the group state
permits transfers, whether it is suspended, its display name once checked, its boot count, and when
the core last accepted a message from it.

After a start, the core takes the group from the records it was given back only with the first
`cpb_core_start_session`. Until then the snapshot is that of a device outside a group: the role is
`CPB_ROLE_OUTSIDE`, and the epoch and the group state number are 0. Only a host without a group
state, which starts no session, differs: once its records are loaded, the role is
`CPB_ROLE_HOST_WITHOUT_GROUP_STATE`, and the snapshot also gives its epoch after the next
`cpb_core_handle_timeout`. The snapshot holds no display names: once the first session after a start
has taken a group state with its names, `CPB_EVENT_GROUP_DISPLAY_NAMES` gives those of the group and
of the device.

The snapshot has a version, `state_version`, that grows by one with every event, and every event
carries the `state_version` after it. An application that shows the state reads the snapshot once,
then applies the events; an event with a version above the one it holds plus one means it missed
one, and it reads the snapshot again. The events are listed in Appendix A.2.

`CPB_EVENT_CONFLICTING_GROUP_STATE` tells the application that two different group states exist under
one number: the core discarded one whose owner signature verifies with the owner key it holds for the
epoch and which differs from the group state it holds under that epoch and number ([FORMAT],
Sections 7.4 and 9.7). The event describes the group state the core holds; the core does not give
the application the one it discarded. The device keeps what it held, and sessions and transfers go
on. The group owner does not approve two group states with the same number ([GOALS], Assumptions,
1), so the owner key of the epoch is stolen or the group owner has made an error, and the application
tells the group owner, who answers with an owner key update (Section 8.4). The core gives the event
at most once for each group state it holds, until a restart, and a log record with
`CPB_CHECK_CONFLICTING_GROUP_STATE` every time. While its queue of events has no room, the core gives
only the log record, and the next such group state brings the event.

Two things keep a group member away from another device ([GOALS], goal 8). The group state
certificate may revoke the key of the device (`key_revoked` of `cpb_peer_state`): while it does, the
core exchanges no packets with that device and takes no announcement of it, though it still sends
back the announcement it holds ([FORMAT], Section 7.3); it ends its transfers with
`CPB_TRANSFER_END_PEER_KEY_REVOKED` and returns `CPB_STATUS_PEER_KEY_REVOKED`, and this lasts only
as long as the host keeps the key revocation, as a suspension does;
`CPB_EVENT_KEY_REVOCATION_CHANGED` reports each change. Evidence that the core has received and
checked itself, about the key of a device whose line it holds, refuses that device for good
(`key_copied`, `CPB_STATUS_PEER_KEY_COPIED`). The core takes evidence only about a key whose line it
holds, from the device itself or in an evidence packet of the host, reports it with
`CPB_EVENT_COPIED_KEY_EVIDENCE`, passes it to the host and from then on keeps only a reference to
the key ([FORMAT], Sections 7.3 and 9.14). Evidence that it still holds, as after a restart or as a
former host, it passes when it takes the next announcement of the host.

### 5.4. Signature Requests

The device key may be held outside the library, in a secure element, a TPM or a security key
(`CPB_KEY_EXTERNAL`). The library then never sees the private key. The keys of the group owner are
always held outside the bus, by the group owner ([GOALS], System Components). When it needs a
signature, it queues a signature request with the content to sign, the cipher suite, the message
kind the signature is for, and a short English text of the purpose, from which the application can
write the text of a system dialog in the language of the person. The application answers it later,
from any input of the loop, with `cpb_core_supply_signature`, or with
`cpb_core_cancel_signature_request` if the signature will not come, for example because the person
cancelled the dialog. The core goes on with everything else meanwhile; only the message that waits
for the signature waits.

A device signs its session announcements, its addressed session announcements and the announcements
of bootstrapping ([FORMAT], Section 1.3); a new session needs at least one signature, and every
device it exchanges packets with needs one addressed announcement. A device key that asks a person
for every signature would ask at every session and every peer, so a device key SHOULD be usable
without a person present while the device is unlocked. The owner key signs only what the group owner
approves, and MAY ask a person every time. The core verifies each signature of the group owner
before it stores or sends anything made with it ([FORMAT], Section 11.1); one that does not verify
gives `CPB_STATUS_INVALID_ARGUMENT`, and the request stays open.

A request names the key that is to sign, `signing_key`, and its public key, so that an application
that holds several keys finds the right one: the device key, the owner key or the confirming key of
the current epoch, or the recovery key. The core holds only the hash of the recovery key, so the
public recovery key in a request is the one that the application gave with the call that needs the
signature. The group owner keeps the recovery key apart from the owner key ([GOALS], System
Components). The core asks it for at most three things: the recovery key proof, once, when the key
is made; the group closure of its epoch; and the owner key update that reveals it ([FORMAT],
Sections 6.5, 6.6 and 6.9). From that update on it is the confirming key of the new epoch, and the
core asks it for one thing more, once: the confirmation of the owner key of that epoch ([FORMAT],
Section 6.10). Section 8.4 says when the group owner destroys these keys.

### 5.5. Log Records

`cpb_core_poll_log` gives log records: every error a function returned, every message the core
discarded, every key the core dropped, and in debug mode its steps. A log record is a set of fields
(Section 9.2), never a formatted string, so an application can keep the values apart from the text
and send a report without personal data.

## 6. Transfers

### 6.1. Sending and Flow Control

`cpb_core_open_transfer` sends the setup packet of a transfer to one receiver, with its length in
data packets and its application protocol ([GOALS], goals 3 and 4); it gives the transfer number.
The application sends the data packets with `cpb_core_send_data`, choosing each packet number, so
that it can send a lost packet again; the core refuses a number beyond the declared length. The
packet marked last has a number above every one sent and ends the transfer for the sender: once the
application has given it, the core refuses every further packet of the transfer with
`CPB_STATUS_TRANSFER_LIMIT`, whatever its number, the last packet itself included, so the
application repeats a lost packet before it gives the last one.

The core holds at most `max_queued_packets` outgoing data packets that the application has not
polled. When the queue is full, `cpb_core_send_data` gives `CPB_STATUS_BLOCKED`. The core reports
`CPB_EVENT_TRANSFER_WRITABLE` when a transfer is opened and whenever the queue has room again after
`CPB_STATUS_BLOCKED`, with the number of packets it takes now and the lowest packet number not yet
given. The core remembers the numbers given only within `receive_window` of the highest one: a
number at least that far below it counts as given. So the application gives data only as fast as
the transport takes it, as a QUIC sender is limited by the flow control of its peer [RFC9000], and
never holds more than the queue in memory.

A transfer ends before its last packet when the group state changes, when either side restarts or
begins a new session, or when the core stops (Section 3.3); the core reports
`CPB_EVENT_TRANSFER_ENDED` with the reason, and the application starts the transfer again ([GOALS],
goal 3). The numbers of transfers then begin again, and the core reports the end of a transfer
before another one gets its number: while that event waits for room in the table of events,
`cpb_core_open_transfer` gives `CPB_STATUS_CAPACITY`, and a setup packet that would take the number
is discarded (`CPB_CHECK_CAPACITY`).

The sender may give up a transfer it opened with `cpb_core_cancel_transfer`: the core forgets the
transfer and the data packets it still queues for it, and `cpb_core_send_data` for it then gives
`CPB_STATUS_UNKNOWN_TRANSFER`, as for a transfer that has ended. Nothing is sent: the bus has no
packet that cancels a transfer, so the receiver keeps it until it forgets it
(`cpb_core_forget_transfers`, [GOALS], goal 4) or the transfer ends ([GOALS], goal 3). Every
transfer the core has opened and not ended takes one of the `max_open_transfers` places of its
configuration, which sent and received transfers share (Section 10); with no place free,
`cpb_core_open_transfer` gives `CPB_STATUS_CAPACITY`. Without cancelling, a transfer that the
application gives up holds its place until its last packet is sent or the transfer ends. The bus gives the sender no acknowledgement of delivery; an application
that needs one sends an answer in a transfer of its own, and decides how long to wait for it
([GOALS], goal 3).

### 6.2. Receiving

The core reports an accepted setup packet as `CPB_EVENT_TRANSFER_OPENED`, with the sender, the
transfer number, the declared length, its own limit and the application protocol, and every
accepted data packet as `CPB_EVENT_PACKET_ACCEPTED`, with its packet number, the end-of-transfer
flag and the payload of at most `CPB_MAX_PAYLOAD_LENGTH` bytes. Packets may arrive in any order;
the application restores the order by packet number ([GOALS], goal 3). The application sets how
many data packets the core accepts in a transfer of each application protocol with
`cpb_core_set_receive_limit`, and raises the thresholds below which the core forgets transfers and
packets with `cpb_core_forget_transfers` and `cpb_core_forget_packets` ([GOALS], goal 4).

The core discards a data packet with a number above its limit, with a log record of
`CPB_CHECK_TRANSFER_LENGTH` and without an event, and tells the sender nothing. Once it has accepted
or forgotten every packet up to the limit, the core has received the transfer whole: no event says
so, and `CPB_EVENT_TRANSFER_ENDED` does not follow. `CPB_EVENT_TRANSFER_OPENED` shows the application
that the declared length is above the limit.

A transfer that the core has received whole keeps its place among the `max_open_transfers` until
another transfer needs one. The core then forgets it and raises the threshold of its sender to its
transfer number; transfers of that sender that are open below the threshold go on.

### 6.3. Files and Streams above the Core

The core knows packets, not files. A layer above the core, outside this header, offers the
convenient forms: send a file by its path, send from a stream, receive into a file or a stream,
with nothing held whole in memory. The boundary is this:

- **Core.** Takes one data packet of at most `CPB_MAX_PAYLOAD_LENGTH` bytes at a time, says when it
  can take more (Section 6.1), and reports each accepted packet with its number. It opens no file
  and reads no stream.
- **Layer above.** Opens the transfer with a length of `ceil(size / CPB_MAX_PAYLOAD_LENGTH)` data
  packets, or, for a stream of unknown length, with an upper bound and the end-of-transfer flag on
  the last packet. It fills every packet but the last with `CPB_MAX_PAYLOAD_LENGTH` bytes, so the
  receiver writes packet n at offset `(n - 1) * CPB_MAX_PAYLOAD_LENGTH`. On
  `CPB_EVENT_TRANSFER_WRITABLE` it reads the next packets from the file or stream; on
  `CPB_EVENT_PACKET_ACCEPTED` it writes the payload at its offset. It keeps a list of the packet
  numbers received, sends the missing ones again on request of the receiver, and starts the
  transfer again after `CPB_EVENT_TRANSFER_ENDED`.

The application protocol [Object Transfer](object-transfer.md) carries a file in another way: the
receiver asks for it in ranges, asks again for a range that did not arrive whole, also in a new
session, and checks the whole by its hash.

The layer is a Rust library over the core, with the same form in C; it is not part of this version
of the interface.

## 7. Host and Bootstrapping

### 7.1. The Host

A core becomes the host when the group owner approves a group state on it (Section 8.3); the same
core then also issues group state certificates, suspends group members, revokes copied keys, serves
owner key updates and holds admission requests ([FORMAT], Sections 6.7, 8.5, 9.6 and 13.3). The host
functions are `cpb_core_suspend_member`, `cpb_core_cancel_suspension` and
`cpb_core_certify_group_state`; on another core they give `CPB_STATUS_NOT_HOST`. A core discards a
HostLine that names its own device as host ([FORMAT], Section 7.4). It issues the first group state
certificate of a group state at once, before it answers any session announcement or state request
([FORMAT], Section 6.7). A suspension, or its end, is in force on the host once the group state
certificate that carries it is signed and its record confirmed; if the signature is cancelled or the
write fails, what the last issued certificate says stays in force.

The host changes only when the group owner makes another device the host (Section 8.5). The former
host learns of it from the network: from an owner key update that was not made on it, or from a
HostLine whose group state names another host ([FORMAT], Section 11.6). It stops being the host at
once, as D-Bus tells a connection with `NameLost` that it no longer owns a name: it reports
`CPB_EVENT_HOST_LOST`, deletes its host records, keeping the evidence it has not yet passed on and
the references of copied keys, bootstraps no device and issues no group state certificate. It goes
on as a group member in the epoch it reached; if a group state it takes does not name the device, it
stops as a removed device (Section 7.4).

When the host takes the group closure of the group state it hosts, it does not stop ([GOALS], goal
10; [FORMAT], Section 6.6). It stores `CPB_RECORD_GROUP_CLOSURE`, reports `CPB_EVENT_GROUP_CLOSED`,
and its role in the state snapshot becomes `CPB_ROLE_HOST_AFTER_CLOSURE`. From then on, also after a
restart, it only brings group members that fell behind to the epoch of the group closure and gives
them the group closure. It takes no group state, HostLine or packet (`CPB_CHECK_GROUP_CLOSED`), and
a function that would send a transfer, bootstrap a device or issue a group state certificate returns
`CPB_STATUS_GROUP_CLOSED`. It stops only as any device does, when it holds evidence that its own key
is copied (Section 3.3). The group owner changes nothing more in a closed group: the functions of
Section 8 that take a core return `CPB_STATUS_WRONG_STATE` there. Only the group state that the host
holds can still be read (Section 8.3).

### 7.2. Bootstrapping

A bootstrapping code is made by the host or by the new device and is carried to the other side
outside the bus ([FORMAT], Section 8.1). The functions give and take the code as the bytes of its
message; the application shows them as it likes, for example as a QR code or as text to type.

- The host issues a code with `cpb_core_issue_bootstrapping_code`, optionally naming the key of the
  new device, or accepts the code a new device issued with
  `cpb_core_accept_bootstrapping_code`.
- A new device issues its own code with `cpb_core_issue_device_bootstrapping_code` and begins with
  either code and a proposed display name with `cpb_core_start_bootstrapping`, which refuses a code
  that names the key of another device with `CPB_STATUS_INVALID_ARGUMENT` and sends nothing. It
  refuses in the same way a code whose Group names its own confirming key as its recovery key
  ([FORMAT], Section 6.5), with `CPB_CHECK_RECOVERY_KEY` in the log record.

The new device reports `CPB_EVENT_BOOTSTRAPPED` and waits for a group state that names it; the host
reports `CPB_EVENT_ADMISSION_REQUEST_HELD` and `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`. The group
owner decides on the admission request on the host (Section 8.3). If the new device restarts before
the host has its acknowledgement, the host never holds the request and the new device waits in vain:
the application then erases the records of the core and the device key, and bootstraps the device
again as a new one ([FORMAT], Section 9.9).

The host keeps each admission request in a record, and after each start it reports
`CPB_EVENT_ADMISSION_REQUEST_HELD` again for every request it holds, as it tells the display names
after each start. A refusal (`cpb_core_drop_admission_request`, Section 8.3) takes the request out
of what `cpb_core_get_admission_request` gives at once and is in force once the deletion of that
record is confirmed: until then the code number stays taken, so no other request gets it, and a
host that restarts before the deletion holds the request again and reports it. The host answers a
new device only while a place for its admission request is left beside the exchanges that go on;
an exchange with a short code whose new device has been silent for a minute holds none ([FORMAT],
Section 8.6).

The issue, accept and enter functions of the host give each code a number, `code_id`. The host
closes a code when its time passes or its bootstrapping succeeds, and the codes it issued also when
the owner key is updated on it, since each names the Group of the epoch that ends ([FORMAT], Section
8.1); a code that a new device issued and a short code stay open. The application can close it at
once with `cpb_core_revoke_bootstrapping_code`, as when its time passes, and a bootstrapping begun
with it and not yet ended ends as failed. The time a host gives a code is an upper bound: the code
carries no expiry time, so closing it earlier changes nothing for the new device but the end of its
attempt. `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` names the code and the reason: used, its time passed,
a short code failed its checks, revoked, or the owner key updated. The core reports every such code,
as soon as its queue of events has room. The host keeps its open codes, and the closings still to be
reported, in volatile memory only: a restart ends both without an event.

The application can keep a note with an open code, of at most `CPB_MAX_CODE_NOTE_LENGTH` bytes, with
`cpb_core_set_code_note`: for example who brought the code to the host. The core does not read the
note. When a new device is bootstrapped with the code, the core MUST write the note in the record of
its admission request, from the first write of that record on, and MUST NOT send the note to any
device. `cpb_core_get_admission_request` gives it with the request, also after a restart. An
application that has to know, for as long as the host holds an admission request, how the code of
that request came to the host keeps it in the note: a record of its own could only be written after
that of the core, and a loss of power between the two would leave the request without it. A short
bootstrapping code has no number before a new device comes with it, so for such a code the note is
the only place. The record of an admission request is not secret, so the note holds no secret.

The place of a closed code is free at once, that of a used code once its admission request is
reported. It stays taken only while a code that closed in it earlier is still to be reported: the
issue, accept and enter functions may then give `CPB_STATUS_CAPACITY` until the application takes
events. Closing a code never waits.

A device that is the host no longer, or a core that has stopped, loses its open codes and the
closings still to be reported too: it reports `CPB_EVENT_HOST_LOST` or `CPB_EVENT_STOPPED` instead.

### 7.3. Short Bootstrapping Code

A short bootstrapping code is a number that a person reads off a new device, or off its label, and
enters on the host, directly or through a group member that conveys it ([FORMAT], Section 8.6).
`short_code_digits` of `cpb_suite_lengths` gives its number of digits in a cipher suite; a suite
without short codes gives zero, and the functions below return `CPB_STATUS_NOT_IN_SUITE` there.

- The new device makes the code with `cpb_core_issue_short_code`. The core keeps only the
  registration made from it, as a record, and writes the digits once for the application to show; a
  device whose code is printed gets that record at manufacture.
- A person opens a window on the new device with `cpb_core_open_short_code_window`, for at most
  `CPB_MAX_SHORT_CODE_WINDOW_SECONDS`. The core takes one attempt at a time and, before each, raises
  its count of failed attempts in a record and waits for its confirmation (Section 5.2), so that a
  restart gives no attempt back. Each failure gives `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` with the
  recorded counts. The window closes at its deadline, which comes through the time input (Section
  4.2), after `CPB_MAX_SHORT_CODE_FAILURES` failed attempts, after
  `CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW` in a row where the suite counts them, on success, at once
  with `cpb_core_close_short_code_window`, since the window lasts at most its time, or at a restart
  of the device, after which the core starts with no window open ([FORMAT], Section 8.6);
  `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` gives the reason. An attempt that is in progress when the
  window closes, early or at its deadline, has failed: the core reports
  `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` and then `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED`. In the suites
  with SPAKE2+ this is also how a wrongly typed code ends on the new device, since the host that
  finds it wrong sends nothing ([FORMAT], Section 8.6). Closing the window early sets back no count
  of failed attempts. `CPB_SHORT_CODE_SPENT` says that the window closed after
  `CPB_MAX_SHORT_CODE_FAILURES` failed attempts. In the suites with SPAKE2+ a person may open a new
  window with the same code, which sets the count back to zero. In the suite with SESPAKE the code
  is spent and is not taken again: a device that shows its code issues a new one, and a device whose
  code is printed is bootstrapped with a code of Section 7.2.
- The host takes the digits a person entered, directly or through a group member that conveys them,
  with `cpb_core_enter_short_code`, for one bootstrapping and a limited time, and closes the code
  after the failed checks the format allows.

The bootstrapping then goes on as with any code, with the same events (Section 7.2).

Once the new device is bootstrapped, with a short code or any other, creates a group or takes a
group copy (Section 8.5), the core asks to delete `CPB_RECORD_SHORT_CODE_REGISTRATION` and
`CPB_RECORD_SHORT_CODE_FAILURES`; in the suite with SESPAKE it asks to delete the registration also
once the code is spent, and keeps the counts until the device issues a new code. If a deletion
fails, the core asks again as for any record (Section 5.2), and it uses neither record of a device
that is a new device no more. A device whose code is printed needs the registration from its maker again, as
at manufacture, to be bootstrapped with that code after its records have been erased.

### 7.4. Removal from the Group

A device that the group owner has removed learns it from the host of the group: the host answers its
session announcement, the device shows its line of the group state it holds, and the host gives it a
HostLine whose later group state does not name its key, with the proof that its key is absent
([FORMAT], Sections 7.4 and 7.6). The core makes and takes these messages itself, with
`CPB_DESTINATION_REPLY` on both sides: the host holds no session of that device, and the device
answers whoever asked, since its group state may name a former host. The HostLine has no signature
of its own, so the device takes it whoever delivers it. A group member also learns its removal from
a group state update packet whose group state does not name it and that carries the proof that its
key is absent ([FORMAT], Section 9.7). After a removal that it has checked in either of these ways,
the core stores `CPB_RECORD_REMOVED`, reports `CPB_EVENT_STOPPED` with the reason
`CPB_STOP_REMOVED`, and takes no further step in the group, also after a restart; every function
that would act in the group returns `CPB_STATUS_STOPPED` ([GOALS], goal 2). A former host first asks
to delete its host records and stops once that is confirmed; after a restart in between it asks to
delete those that are left, sends and takes nothing meanwhile, and then stops. The device comes back
only by bootstrapping with a new device key.

## 8. Group Management on the Host

The group owner manages the group on the host ([GOALS], System Components; [FORMAT], Section 11),
with functions of the same core. A build MAY leave out the host (Section 2.7); these functions then
return `CPB_STATUS_NOT_BUILT`, and on a core that is not the host those that need one return
`CPB_STATUS_NOT_HOST` (Section 8.5 names the exception). Reading a group state needs no host, only a
core that holds that group state (Section 8.3).

| Task | Functions | Signatures the core asks for |
| --- | --- | --- |
| Create the group on this device | `cpb_core_create_group` | recovery key: the recovery key proof of epoch 0 |
| Take a group copy on a device that is to become the host | `cpb_core_take_group_copy` | none |
| See and refuse new devices | `cpb_core_get_admission_request`, `cpb_core_drop_admission_request` | none |
| See a group state, its lines and their permissions | `cpb_core_get_group_state`, `cpb_core_get_group_state_line`, `cpb_core_get_permissions` | none |
| Change the group state | `cpb_core_draft_begin`, `cpb_core_draft_add_member`, `cpb_core_draft_remove_member`, `cpb_core_draft_find_member`, `cpb_core_draft_set_permissions`, `cpb_core_draft_set_session_lifetime`, `cpb_core_draft_set_group_name`, `cpb_core_draft_set_application_data_hash`, `cpb_core_approve_draft` | confirming key, in the first approval of an epoch: the owner key confirmation; owner key: the group state |
| Change the owner key | `cpb_core_update_owner_key` | recovery key: the owner key update; new recovery key: its recovery key proof |
| Close the group, or prepare the group closure | `cpb_core_sign_group_closure` | recovery key: the group closure |
| Make and use an owner key kept as bytes | `cpb_make_owner_key_pair`, `cpb_make_owner_key_pair_from_seed`, `cpb_sign_with_owner_key` | none |

### 8.1. Owner Keys and Owner Signatures

The library holds no private key of the group owner, neither in a record nor in the core. Each
signature of the group owner is a signature request (Section 5.4), which the application answers
when the group owner has signed. Where the group owner keeps the keys is the choice of the
application and the group owner. Of the recovery key the core holds only the hash that the Group
names, so the application gives the public recovery key with each call that needs it. In
`cpb_core_update_owner_key` and `cpb_core_sign_group_closure`, one that does not have the hash in
the Group the core holds gives `CPB_STATUS_INVALID_ARGUMENT` with `CPB_CHECK_RECOVERY_KEY` in the
log record. `cpb_core_take_group_copy` checks the key against the copy instead, and a copy that the
key does not fit is discarded with `CPB_STATUS_DISCARDED`, as one that fails any other check
(Section 8.5).

For a group owner who keeps the keys as bytes, `cpb_make_owner_key_pair` makes a key pair of a
cipher suite, for an owner key, a recovery key or the confirming key of epoch 0, and
`cpb_sign_with_owner_key` signs the content of a request with any of them. Neither of them, nor
`cpb_make_owner_key_pair_from_seed`, takes a core. The private key is in the memory of the library
only during the call, and each call wipes its working memory before it returns; the application
wipes its own copy.

A group owner may keep a short seed in place of the private key, for example on paper.
`cpb_make_owner_key_pair_from_seed` makes the key pair from it: the same seed gives the same key
pair in every version and every build of the library. The seed comes from a random source suited for
keys and is kept as a private key is ([FIPS204], Section 3.6.3). Its length depends on the cipher
suite and is `owner_key_seed` of `cpb_get_suite_lengths`:

| Suites | Owner signature | Seed | Bytes |
| --- | --- | --- | --- |
| 0x0001 | ECDSA over P-256 | the private key d, in [1, n - 1] ([FIPS186-5], Appendix A.2.2) | 32 |
| 0x0002 | SLH-DSA-SHA2-192s | SK.seed, SK.prf and PK.seed concatenated, the input of `slh_keygen_internal` ([FIPS205], Section 9.1, Algorithm 18) | 3 x 24 = 72 |
| 0x0003, 0x0004 | ML-DSA-87 | the seed xi, the input of `ML-DSA.KeyGen_internal` ([FIPS204], Section 6.1, Algorithm 6) | 32 |
| 0x0005 | GOST R 34.10-2012 with a 512-bit key | the signature key d, 0 < d < q ([RFC7091], Section 5.2) | 64 |
| 0x0006 | SM2 | the private key d, in [1, n - 2] ([SM2], Section 6.1) | 32 |

An integer d has its most significant byte first. One outside its range gives
`CPB_STATUS_INVALID_ARGUMENT`, and the application takes another seed.

FIPS 204 and FIPS 205 leave making a key pair from a given seed to testing ([FIPS204], Section 6;
[FIPS205], Section 9). A build that needs validation against them leaves this function out, with its
part of the library (`CPB_BUILD_FEATURE_KEY_IN_LIBRARY`, Section 2.7).

A cancelled request undoes the call that made it: a draft stays as it was before its approval, and
the group and its owner key do not change.

### 8.2. Creation of the Group

`cpb_core_create_group` makes a new device the first host: the application gives the cipher suite of
its device key, the public confirming key of epoch 0, a key made for this alone, and the public
recovery key, which is another key ([FORMAT], Sections 6.5 and 11.2): the same key gives
`CPB_STATUS_INVALID_ARGUMENT` with `CPB_CHECK_RECOVERY_KEY` in the log record, and the core asks for
no signature and changes nothing. Once the recovery key proof is signed and the records are
confirmed, the role of the core is `CPB_ROLE_HOST_WITHOUT_GROUP_STATE`: it holds no session and
takes nothing from the network. The group owner begins a draft, which is empty, adds this device to
it with NULL in place of a code number, sets the maximum session lifetime and the display name of
the group and, if the applications have data that the group owner approves, the application data
hash, and approves it with the owner key of epoch 0 (Section 8.3). Every other device enters the
group by bootstrapping (Section 7.2).

### 8.3. Drafts and Their Approval

A new device that the host has bootstrapped waits as an admission request, which
`cpb_core_get_admission_request` gives: its key, the display name it proposed and its code number.
The group owner adds it to a draft with `cpb_core_draft_add_member`, naming the code number and the
display name the group owner chooses, or refuses the device with `cpb_core_drop_admission_request`,
which also removes its line from the draft, if it has one there. The host keeps the request until
the group owner has refused the device or the core has taken a group state that names it ([FORMAT],
Section 8.5); Section 7.2 says when a refusal is in force. It holds no two requests with one code number: it discards the message that would make
the second, with `CPB_CHECK_ONCE`.

A draft begins as the group state that the core hosts. It sets permissions for a range of receiver
lines at once; the core writes each set of line numbers in the shortest of its forms. The host of a
draft is this device, so its line cannot be removed, and a draft takes no more lines than the limits
of the core allow: one more gives `CPB_STATUS_CAPACITY`. A draft is only in the memory of the core:
a restart loses it.

`cpb_core_get_group_state` and `cpb_core_get_group_state_line` show a group state with all its lines
and change nothing. The application chooses which one: the group state that the host holds, that of
the group copy the device took (Section 8.5), or the draft. The first function gives its epoch,
number, application data hash, display name, number of lines and maximum session lifetime; the
second gives, by line index, the key reference of a device, its display name and whether it is the
host. `cpb_core_get_permissions` gives the permissions of a line: whether they name another line,
and how many lines from that one on have the same answer, so the application reads the permissions
of a sender run by run. The host sends to every group member without a permission, so its line has
none. With these the group owner sees all that an approval signs before it is made ([GOALS],
assumption 9). A core that does not
hold the group state chosen gives `CPB_STATUS_WRONG_STATE`; so does every group member that took no
copy, since it holds only its own line and that of the host. After a start, so does every core until
it has taken the group from its records (Section 5.3): with the first `cpb_core_start_session` or,
on a host without a group state, which starts no session, with the next `cpb_core_handle_timeout`.

The host holds a group state until it takes the next one: also while an approved one is not yet
taken, after an owner key update made on it, and after the group closure. The epoch given is that of
the group state; `cpb_core_get_state` gives the epoch the core holds. The draft can be read until
`cpb_core_approve_draft`, and again if that approval is cancelled (Section 8.1).

A draft also begins with the application data hash of that group state, and
`cpb_core_draft_set_application_data_hash` gives it another. The core neither computes nor checks
the hash ([FORMAT], Section 5). On every device the application learns the hash of the group state
the core holds from `CPB_EVENT_GROUP_STATE_ACCEPTED` and `CPB_EVENT_EPOCH_CHANGED`, and at any time
from `cpb_core_get_state`.

The application gives `cpb_core_approve_draft` the public owner key of the epoch. In the first
approval of an epoch the group owner makes a new owner key; once that approval is stored, each later
approval in the epoch takes the same one. Another key, or a first one that is the confirming key, the recovery key or the
owner key of the epoch before, gives `CPB_STATUS_INVALID_ARGUMENT` with `CPB_CHECK_OWNER_KEY` in the
log record. The call approves the draft in this order ([FORMAT], Section 11.3):

1. In the first approval of an epoch, the core asks for the signature of the owner key confirmation
   with the confirming key and verifies it. In every approval it asks for the signature of the owner
   key, verifies it and asks to store `CPB_RECORD_APPROVED_CHANGE`, which holds the group state and
   its number.
2. Once that record is confirmed, the core asks to store the group copy, `CPB_RECORD_GROUP_COPY`.
3. Once the copy is confirmed, the core takes the group state, reports it as any other
   (`CPB_EVENT_GROUP_STATE_ACCEPTED`) and sends what follows from it. If the power fails once the
   group state is recorded but before the application has polled the event, the event does not come
   again after the restart: `cpb_core_get_state` shows the group state.

Until step 3 the core begins no draft, no owner key update and no group closure, and refuses no new
device that the approved group state names: these calls give `CPB_STATUS_WRONG_STATE`. If the group
copy could not be saved, the core gives the same copy again at the next call of
`cpb_core_handle_timeout` and, after a restart, once the records are loaded (Section 5.2), and goes on
from there.
On a host without a group state, which begins its first session in step 3, the application calls
`cpb_core_handle_timeout` with the time before it confirms such a copy after a restart. If the core
meanwhile moves to another epoch by an owner key update that was not made on it, stops being the
host, takes the group closure or stops, it drops what was approved ([FORMAT], Section 11.3).

### 8.4. Owner Key Update and Group Closure

The owner key update follows pre-rotation: each Group names the hash of the recovery key ([FORMAT],
Section 6.5). The application gives `cpb_core_update_owner_key` the public recovery key, which the
update reveals, and the public key of a new recovery key, which is another key ([FORMAT], Section
6.5): the same key gives `CPB_STATUS_INVALID_ARGUMENT` with `CPB_CHECK_RECOVERY_KEY` in the log
record, and the core asks for no signature and changes nothing. The core asks each of the two for
one signature and then goes on in the order of Section 8.3; once the group copy is confirmed, it
takes the update and reports `CPB_EVENT_EPOCH_CHANGED`. The host then sends the update to all
devices, and after each start it sends the updates made on it again until it holds a group state of
its epoch; a device that took a group copy sends nothing and is from then on a host without a group
state (Section 8.5). The update gives the new epoch no owner key: the group owner confirms one with
the first approval of the epoch (Section 8.3), and an owner key that is lost is replaced by one more
update. An update or a group closure that the group owner made on the device is given to its last
part also when a new session begins meanwhile. The group owner destroys the owner key of an epoch
that has ended, and the confirming key of an epoch once a group copy made after its confirmation of
the owner key, or after the end of that epoch, is saved outside the host ([GOALS], goal 10). Two
updates may follow one another with no group state between them.

`cpb_core_sign_group_closure` makes the group closure of the current epoch and gives it to the
application (`CPB_DESTINATION_APPLICATION`). The core neither keeps it nor takes it. The group owner
closes the group by having it given to the host or to any group member, with `cpb_core_receive`, and
may keep one signed in advance ([FORMAT], Section 6.6). The owner key of an epoch signs neither an
update nor a closure, so a stolen owner key of the current epoch cannot end the group or move it.

### 8.5. Group Copy and New Host

Each approval and each owner key update gives a group copy, with which the group owner makes another
device the host, whether the current host works or is lost ([FORMAT], Sections 11.5 and 11.6). The
device is a group member, a bootstrapped device or a new device:

1. The application gives it the copy it saved last with `cpb_core_take_group_copy`, in parts as any
   long message, together with the public recovery key that the group owner holds. The key shows
   that the copy belongs to the group of that owner. The application can then show the group owner
   the group state of the copy and its lines, before any signature (`CPB_GROUP_STATE_SOURCE_COPY`,
   Section 8.3).
2. The group owner updates the owner key on the device with `cpb_core_update_owner_key` (Section
   8.4). Until then `cpb_core_draft_begin` and `cpb_core_approve_draft` give
   `CPB_STATUS_WRONG_STATE`.
3. The group owner begins a draft, looks through its lines (`cpb_core_get_group_state_line`), adds
   this device if it has no line, may remove the former host, and approves the draft with a new
   owner key (Section 8.3). The device is then the host.

The role of a new device is `CPB_ROLE_HOST_WITHOUT_GROUP_STATE` from the copy on. A group member and
a bootstrapped device keep their role, and the copy beside it in their records, until the owner key
is updated: the core then ends its session and has that role too, with the same device key. If such
a device moves to another epoch by an owner key update that was not made on it, it drops the copy,
and the functions of Section 8 that need a host give `CPB_STATUS_NOT_HOST` again. A copy whose later
group state has no line of the group member shows that the group owner has removed it; the group
member does not take it and can become the host only as a new device with a new device key, in a new
core. The host and a host without a group state take no copy.

The admission requests and the suspensions of the former host do not pass to the new one: the new
devices are bootstrapped again, and the application suspends again whom it needs to.

A copy that fails a check gives `CPB_STATUS_DISCARDED` and changes nothing; the log record names the
check (Section 9.2). A copy that the core has no room for gives `CPB_STATUS_CAPACITY` and changes
nothing either: the limits of the core cannot hold its full group state, or a message in it has a
tail longer than the format allows ([FORMAT], Section 3.3). This is a limit of
the core, not a fault of the copy.

## 9. Errors and Diagnostics

### 9.1. Status Codes and Their Classes

Every function that can fail returns a `cpb_status`. The codes are listed in Appendix A.4; their
values never change within a major version. `cpb_status_class` gives what the application can do
about a status; Appendix A.4 gives the class of every status:

| Class | Meaning |
| --- | --- |
| `CPB_ERROR_CLASS_NONE` | not an error |
| `CPB_ERROR_CLASS_EXPECTED` | expected on a network the attacker controls; nothing to do |
| `CPB_ERROR_CLASS_RETRY_LATER` | may succeed later without a person |
| `CPB_ERROR_CLASS_NEEDS_PERSON` | a person has to act |
| `CPB_ERROR_CLASS_UNRECOVERABLE` | cannot succeed with this object or these arguments |

An application shows a person its own text for the code, in the person's language; `cpb_status_text`
gives a short English text for people for a status, for applications without their own.

### 9.2. Log Records

A function that returns anything other than `CPB_STATUS_OK` or `CPB_STATUS_EMPTY` queues a log
record, and `cpb_core_last_error` gives the record of the last call that failed. A call that cannot
change a core gives its error only as its status: one that takes no core or a `const cpb_core *`,
and one on a wiped core. `CPB_STATUS_BLOCKED` is no failure and queues none either. A log record
holds the status, the check of the specification involved (Appendix A.5) and the section of the
document that states it, the message kind and packet kind, the device, the transfer and packet
numbers, the code of the platform underneath, the time, the diagnostics mode, and the place in the
source of the library that made it (`source_location`): the name of the file, without its folders,
and the line, as in `receive.rs:230`. It holds no key, no payload and no display name. An unexpected
failure is never reported as a bare general error: its record always names the cause.

### 9.3. Debug and Release

`cpb_describe_log_record` writes a description of a log record for people. The fields `section`
and `source_location` of a record point to static text of the library. For a record made in release
mode the call reads neither. For one made in debug mode it reads both, so it takes such a record
only as `cpb_core_poll_log` or `cpb_core_last_error` filled it in the same run of the program,
unchanged: a record kept as bytes is not described in a later run or by another program. An
application that keeps log records stores the two texts, not the pointers.

- **Release mode.** The description is the short message of the status. The cause is only in the
  log record, which the application writes to its log.
- **Debug mode.** The description shows the message and under it the cause: the status by name and
  number, the check, the section, the numbers involved and the code underneath. The core also queues
  a log record for each step, at level `CPB_LOG_DEBUG`.

The mode follows the build of the library by default (`CPB_DIAGNOSTICS_FOLLOW_BUILD`): debug in a
debug build, release in a release build. `cpb_core_set_diagnostics_mode`
is the one way to override it, at any time, so that a release build can show the cause when an error
needs to be understood. An application SHOULD connect it to one
obvious setting of its own, such as an environment variable or a hidden option.

## 10. Limits

The limits of the message format are constants of the header, derived from the message format and
checked against it ([FORMAT], Section 13; Appendix A.6). The limits of an object are fields of its
configuration, `cpb_core_limits`: how many devices' sessions, open transfers (sent and received
together, Section 6.1), queued outputs and log records it holds, how many packet numbers it
remembers per transfer, and for a host how many group members, earlier epochs, owner key updates and
admission requests. The memory of the object follows from them (Section 2.2).
`CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES` is the number of owner key updates a host keeps unless the
build chooses otherwise ([FORMAT], Section 13.3).

## 11. Outside the Core

### 11.1. Paths and Discovery

Finding devices (for example with mDNS), keeping transport connections, choosing the best of several
paths to a device and keeping statistics per path are the application's. The core names devices by
key and gives, for each, the transport addresses it accepted messages from, most recent first, and
when (`cpb_core_get_peer_address`). A device is reachable when the application has a working path to
it; the core does not decide this.

### 11.2. Key Store Adapters

Private keys held outside the library are reached through adapters of the platform, shipped
separately from the core so that the core keeps no code of any platform. Each adapter has one form:

- **Create** a key for a cipher suite, with a label and a rule of when a person must be present;
  give the public key.
- **Sign** content: begin a signature for a signature request and finish later with a signature or
  a cancellation, never blocking the loop of the core; show the platform's dialog with the text the
  application writes from the purpose of the request.
- **Delete** the key.

The adapters planned are for the secure element of Apple platforms, the Android key store, TPM 2.0
on Windows and Linux, and security keys over PKCS #11. Which algorithms a key store supports
varies; the lengths of a suite come from `cpb_get_suite_lengths` and never from the adapter's code.

### 11.3. Group Simulator

Because the core performs no input or output and takes its time and randomness as inputs, a
simulator can run many cores in one program, deliver, delay, duplicate, reorder and drop their
messages, move the time forward, and play an attacker, all from one seed. The simulator drives each
core through this same interface, so an application can run its tests against the simulator and
against real devices without change, and a failed run is repeated from its seed.

### 11.4. What Applications Build above the Bus

The bus gives transfers between devices that the group state permits. Applications build on them,
outside the core: roles such as administrators, named channels and their publications, stored copies
of data and their lifetimes, secrets that are delivered only to devices online and never stored,
recovery of the group owner's keys, and a device leaving the group by its own choice. For the last,
the application protocol [Membership Request](membership-request.md) defines a request to the host.

An application can keep the group copy in more than one place, for example in storage of the group
owner outside the devices and on other devices of the group owner in the group, sending it there in
an ordinary transfer. An application that keeps copies in several places gives a new host the one it
saved last.

## 12. Security Considerations

The interface keeps the guarantees of the bus only if the application gives the core what it asks
for and does what the core says; this section lists where an application can break them.

- **Records.** A record that is confirmed but not written, or written but lost, can make a device
  accept an older group state or reuse a boot count ([GOALS], assumptions 4 to 6). An application
  MUST confirm a record only after it is in nonvolatile memory, and MUST give back at start exactly
  the records it holds.
- **Time.** The time controls session lifetimes and the life of bootstrapping codes. A clock that
  goes back, or that stands still while the device sleeps, lets a session live longer. An
  application MUST give a monotonic time that counts the sleep of the device too; where the platform
  has no such clock, it MUST begin a new session with `cpb_core_start_session` after each sleep.
- **Session lifetime.** A group member that the network keeps from the host goes on with the group
  state and the group state certificate it holds until its session ends ([GOALS], goal 9). The
  maximum session lifetime is therefore the longest time that a removal, a suspension or a key
  revocation can be hidden from it; the group owner chooses it with that in mind.
- **Randomness.** Every key and random value comes from the random seed (Section 2.5), so the
  application answers only for the first one: it MUST give the bytes for it from a random source
  suited for keys, MUST NOT give two devices the same random seed, and MUST NOT keep a copy of one
  outside the device ([GOALS], assumption 10). An application with a random source on the device
  SHOULD give its bytes at each startup; in a startup in which it gives none, the device is, for
  that startup, a device without a random number generator of its own. Such a device
  pays the cost the goals state: "An attacker that has once copied the nonvolatile memory of a
  device without a random number generator of its own computes every key and random value that
  the device makes from its next startup on, and reads the device's exchanges without sending
  anything; the detection of copied keys does not see this" ([GOALS], Attacker and Assumptions).
- **Lent bytes.** A pointer kept past the next call into the object reads bytes that the library
  has replaced (Section 2.6).
- **End of a core.** Memory of a core that is freed without `cpb_core_wipe` still holds the keys of
  the device until it is written over (Section 3.4).
- **Secrets outside the memory of a core.** The library erases the stack that its work with a secret
  used and overwrites the registers that a function need not preserve, and no more (Section 2.7): the
  upper part of a wide vector register, a floating-point register of a microcontroller and a frame
  that an interrupt or the operating system saved can still hold a part of a secret after a call. A device whose attacker
  reads its memory needs the protection of its platform as well.
- **Secret records.** A record with `secret` set holds a private key or a random seed in the clear
  (Section 5.2).
- **Backups.** A record copied to another device or restored from a backup makes the device's key
  look copied, and the device stops (Section 5.2). An application MUST keep records on the device,
  the group copy excepted. An image of the whole storage of a device holds its records too, whether
  the maker of the device puts it back on the same device or on another one. Three kinds of record
  lose their purpose when an older copy comes back: `CPB_RECORD_BOOT_COUNT_AND_SEED`, since the
  device uses a boot count again; `CPB_RECORD_SHORT_CODE_FAILURES`, since the lower count gives an
  attacker further attempts with the same code; and the records that the device has stopped (Section
  3.3), since a device without them goes on in a group it has left. The core cannot tell an older
  copy from the latest record ([FORMAT], Section 15).
- **Recovery key.** A stolen recovery key gives the attacker control of the whole group ([GOALS],
  assumption 1). The application SHOULD keep it where the owner key of the current epoch is not, for
  example in another key store. A lost recovery key cannot be replaced: the owner key can then never
  be updated again, so the group owner keeps a copy of it in a second place.
- **Confirming keys, and owner keys of ended epochs.** A stolen confirming key, or a stolen owner
  key of an epoch the group has left, endangers the group members still in its epoch or in an
  earlier one ([FORMAT], Section 15). The bus holds no copy of either; the group owner destroys
  every copy as Section 8.4 says.
- **Group copy.** A group copy shows every device of the group and its display name to whoever reads
  it. An application that confirms a copy it has not saved outside the device leaves the group owner
  without one when the host is lost. A copy can lag behind the last change of the group; the draft
  on a new host then holds the lines of the copy until the group owner changes them ([FORMAT],
  Section 15).
- **What the group owner signs.** The group owner signs what the application of the host shows. A
  device that is captured at that moment can show one thing and ask to sign another ([GOALS],
  assumption 9).
- **Copies of a running core.** Two copies of one running core, as after a virtual machine is
  restored from a snapshot or a process is forked, send under the same keys with the same numbers.
  The core cannot see this. An application MUST NOT let a copy of the memory of a core run.
- **External keys.** A key store that signs any content without the application asking lets anyone
  who reaches it act as the device. The adapter MUST sign only content from a signature request.
- **Log records.** Log records hold no keys or payloads, but they show which devices talk and when;
  an application SHOULD treat its log as personal data.
- **Transport.** The transport and every path are under the control of the attacker ([FORMAT],
  Section 12); nothing in the interface trusts a transport address.

## 13. Traceability

The table `docs/spec/api-trace.toml` connects the interface to the documents and models of the bus.
It has a row for every step of the honest parties of the bus model, every rule of the honest
parties of the key model, every message kind and packet kind, every row of the table of format
Section 1.3, every sender and receiver of a packet, every sentence of the Goals that names the
application or a report, some rules of the message format, and every rule of this document that the interface itself adds. Each row
names the elements of the interface by which an application drives or observes its item; steps and
rules of the attacker are listed with a reason. `check_api.py` checks that every source has its
rows, that every element a row names exists, and that every function, event, record and destination
of the interface is named by a row. Appendix A.7 gives the number of rows.

## 14. References

### 14.1. Normative References

- [FIPS186-5] National Institute of Standards and Technology, "Digital Signature Standard (DSS)",
  FIPS 186-5, DOI 10.6028/NIST.FIPS.186-5, February 2023.
- [FIPS204] National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature
  Standard", FIPS 204, DOI 10.6028/NIST.FIPS.204, August 2024.
- [FIPS205] National Institute of Standards and Technology, "Stateless Hash-Based Digital Signature
  Standard", FIPS 205, DOI 10.6028/NIST.FIPS.205, August 2024.
- [FORMAT] "Ciphered Private Bus: Message Format", [format.md](format.md).
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC7091] Dolmatov, V., Ed. and A. Degtyarev, "GOST R 34.10-2012: Digital Signature Algorithm",
  RFC 7091, DOI 10.17487/RFC7091, December 2013.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.
- [SM2] State Cryptography Administration of China, "Public Key Cryptographic Algorithm SM2 Based on
  Elliptic Curves, Part 1: General", December 2010,
  <https://www.oscca.gov.cn/sca/xxgk/2010-12/17/1002386/files/b791a9f908bb4803875ab6aeeb7b4e03.pdf>.
- [SP800-90A] Barker, E. and J. Kelsey, "Recommendation for Random Number Generation Using
  Deterministic Random Bit Generators", NIST Special Publication 800-90A Revision 1,
  DOI 10.6028/NIST.SP.800-90Ar1, June 2015.
- [SP800-90C] Barker, E., Kelsey, J., McKay, K., Roginsky, A., and M. S. Turan, "Recommendation for
  Random Bit Generator (RBG) Constructions", NIST SP 800-90C, DOI 10.6028/NIST.SP.800-90C,
  September 2025.

### 14.2. Informative References

- [BEARSSL] BearSSL, "BearSSL API Overview", section Context Structures,
  <https://bearssl.org/api1.html>.
- [BEARSSL-API] BearSSL, API reference, `bearssl_ssl.h`, `br_ssl_engine_inject_entropy`,
  <https://bearssl.org/apidoc/bearssl__ssl_8h.html>.
- [DBUS] "D-Bus Specification", section Introspection Data Format,
  <https://dbus.freedesktop.org/doc/dbus-specification.html>.
- [LIBDBUS] D-Bus low-level public API, DBusConnection: `dbus_connection_set_watch_functions`,
  `dbus_connection_set_timeout_functions`, `dbus_connection_dispatch`,
  <https://dbus.freedesktop.org/doc/api/html/group__DBusConnection.html>.
- [QUINN] quinn-proto, `Connection`,
  <https://docs.rs/quinn-proto/latest/quinn_proto/struct.Connection.html>.
- [RFC9000] Iyengar, J., Ed. and M. Thomson, Ed., "QUIC: A UDP-Based Multiplexed and Secure
  Transport", RFC 9000, DOI 10.17487/RFC9000, May 2021, Section 4.
- [SANSIO] "Writing I/O-Free (Sans-I/O) Protocol Implementations",
  <https://sans-io.readthedocs.io/how-to-sans-io.html>.
- [VKREG] Khronos Group, Vulkan-Docs, README of the registry directory `xml`,
  <https://github.com/KhronosGroup/Vulkan-Docs/blob/main/xml/README.adoc>.
- [ZEROIZE] RustCrypto, `zeroize` crate,
  <https://docs.rs/zeroize/latest/zeroize/>.

## Appendix A. Reference (normative)

This appendix is built from `docs/spec/api.toml` by `.github/scripts/check_api.py`; the header
`include/cpb.h` is built from the same file and carries the same descriptions.

<!-- BEGIN REFERENCE: built from api.toml by .github/scripts/check_api.py -->

### A.1. Functions

| Function | Part | Threads | What it does |
| --- | --- | --- | --- |
| `cpb_api_version` | Common definitions | any | The version of the interface the library was built with: the major version shifted by CPB_API_VERSION_MAJOR_SHIFT, the minor version shifted by CPB_API_VERSION_MINOR_SHIFT, and the patch number, combined; CPB_API_VERSION is the same value for the header. An application compares the major version with CPB_API_VERSION_MAJOR at start. |
| `cpb_build_features` | Common definitions | any | The parts of the interface this build of the library has, as a set of cpb_build_feature bits. A function of a part left out returns CPB_STATUS_NOT_BUILT. |
| `cpb_get_suite_lengths` | Common definitions | any | Copies the lengths of a cipher suite this build supports; CPB_STATUS_UNSUPPORTED_CIPHER_SUITE for another. |
| `cpb_status_class` | Common definitions | any | What the application can do about a status. The class of a status never changes within a major version of the interface. For a number that is no status it is CPB_ERROR_CLASS_UNRECOVERABLE. |
| `cpb_status_text` | Common definitions | any | A short polite message for a status, as static English text, for people; "Unknown status." for a number that is no status. |
| `cpb_describe_log_record` | Common definitions | any | Writes a description of a log record for people, NUL-terminated. In release mode it is the short message of the status; in debug mode the cause follows under it: status, check, section and underlying code. A record made in debug mode is one that cpb_core_poll_log or cpb_core_last_error filled in the same run of the program, unchanged: for it the call reads the texts that section and source_location point to; for a record made in release mode it reads neither (api.md 9.3). |
| `cpb_make_owner_key_pair` | Common definitions | any | Makes an owner key pair of a cipher suite from random bytes, for a group owner who keeps the key as bytes: an owner key, a recovery key or the confirming key of epoch 0. The library keeps neither key and wipes its working memory before it returns. The private key is in the form of the library and begins with the version of that form, as a record does; cpb_sign_with_owner_key takes it. A buffer that is too small gives CPB_STATUS_BUFFER_TOO_SMALL and the lengths needed; fewer random bytes than CPB_MIN_ENTROPY_LENGTH give CPB_STATUS_NEEDS_ENTROPY. |
| `cpb_make_owner_key_pair_from_seed` | Common definitions | any | Makes the owner key pair that a seed determines (api.md 8.1), for a group owner who keeps the seed in place of the private key. The same seed gives the same key pair in every version and every build of the library. The library keeps neither the seed nor a key and wipes its working memory before it returns; the form of the keys and a buffer that is too small are as for cpb_make_owner_key_pair. CPB_STATUS_INVALID_ARGUMENT for a seed of another length than the cipher suite sets, or one that is outside the range of its private keys: the application takes another seed. The seed comes from a random source suited for keys and is kept as a private key is (FIPS 204, 3.6.3); FIPS 204 and FIPS 205 leave making a key pair from a given seed to testing, so a build that needs validation against them leaves this function out, with its part of the library (CPB_BUILD_FEATURE_KEY_IN_LIBRARY). |
| `cpb_sign_with_owner_key` | Common definitions | any | Signs the content of a signature request with a private key of the group owner that the application gives as bytes. The key is in the memory of the library only during the call, and the library wipes its working memory before it returns. CPB_STATUS_INVALID_ARGUMENT for a key of another cipher suite or form; fewer random bytes than CPB_MIN_ENTROPY_LENGTH give CPB_STATUS_NEEDS_ENTROPY. |
| `cpb_core_memory_size` | The CPB logical device | any | Computes the memory a core with this configuration needs. The application allocates it, aligned to CPB_MEMORY_ALIGNMENT, and keeps it for the life of the core. |
| `cpb_core_init` | The CPB logical device | one | Makes a core in the given memory. The core holds nothing of a group yet; the application loads its records and starts a session. |
| `cpb_core_wipe` | The CPB logical device | one | Overwrites with zeros everything the core holds in the memory given to cpb_core_init: keys, secrets, sessions and the state of its random generator, with writes the compiler may not remove. It leaves only a mark, by which every later call on the core returns CPB_STATUS_WRONG_STATE; the application may then free or reuse the memory. The records in nonvolatile memory are the application's, which deletes them itself. |
| `cpb_core_set_diagnostics_mode` | The CPB logical device | one | Chooses how much of the cause an error description shows. The default follows the build of the library; this call is the one way to override it, at any time. |
| `cpb_core_add_entropy` | The CPB logical device | one | Gives the core random bytes from the platform's random source. The core takes them as additional input to its generators (HMAC_DRBG, NIST SP 800-90A): they only add to its random seed, and a core that holds none makes its first one from CPB_MIN_ENTROPY_LENGTH of them. May be called at any time to add more (format 15). |
| `cpb_core_load_record` | The CPB logical device | one | Gives back one part of a record the core asked to store before. Called after init and before any other call that acts in the group, once for every record the application holds, parts in order. CPB_RECORD_GROUP_COPY is not given back: it gives CPB_STATUS_INVALID_ARGUMENT. A record of an earlier form is read as it is; one of a later form than the library reads, or of a kind it does not know, gives CPB_STATUS_RECORD_TOO_NEW (api.md 5.2), and parts out of order give CPB_STATUS_INVALID_ARGUMENT. After a record that it refused with CPB_STATUS_RECORD_TOO_NEW, CPB_STATUS_INVALID_RECORD or CPB_STATUS_UNSUPPORTED_CIPHER_SUITE, the core goes no further: later calls, the poll functions among them, give CPB_STATUS_WRONG_STATE, except cpb_core_get_state, cpb_core_poll_log, cpb_core_last_error and cpb_core_wipe; a function of a part that the build leaves out gives CPB_STATUS_NOT_BUILT then too. Once the core has made its device key or was named it, no record is given back: the call gives CPB_STATUS_WRONG_STATE. A record that only a host keeps gives CPB_STATUS_NOT_BUILT in a build without the host. |
| `cpb_core_generate_device_key` | The CPB logical device | one | Makes the key pair of the device for a cipher suite and queues it as a record. For a device whose key is in the core and that has none yet. |
| `cpb_core_set_external_device_key` | The CPB logical device | one | Gives the public key of a device key held outside the core (CPB_KEY_EXTERNAL). |
| `cpb_core_get_device_key` | The CPB logical device | one | Copies the public key of the device, for example for a bootstrapping code that names it (format 8.1). |
| `cpb_core_start_session` | The CPB logical device | one | Ends the current session, if any, and begins a new one: raises the boot count and, if this startup has not yet done so, makes a new random seed, queues both as one record, and announces the session once the application confirms the record (format 15). Called at every start, and when the application ends a session early. On a host without a group state it gives CPB_STATUS_WRONG_STATE: that core begins its first session when it takes a group state as its host (format 11.2). While the table of records is full it gives CPB_STATUS_CAPACITY and begins none: the session before goes on until its lifetime ends (api.md 4.2), and the application calls again once records are confirmed. |
| `cpb_core_set_session_lifetime` | The CPB logical device | one | Shortens the session lifetime below the maximum of the group state (goal 8). The lower of the two holds. |
| `cpb_core_receive` | The CPB logical device | one | Gives the core one part of a bus message that the transport delivered whole (format 12). A message the application holds whole is one part with offset 0. A long one, such as a HostLine, may come in parts in order; the core reads it as a stream (format 13.3). A part with offset 0 begins a new message and drops one that is not yet whole. A part out of order, or past the end of the message, gives CPB_STATUS_INVALID_ARGUMENT and changes nothing: the message can go on. Whether the core takes a message, the status of its last part says. |
| `cpb_core_handle_timeout` | The CPB logical device | one | Tells the core the time, when the deadline it gave has come: a session lifetime ends, a bootstrapping code closes. A session ends at its lifetime also when the next one has no room yet; the call gives CPB_STATUS_OK then, and the next session begins by itself once there is room (api.md 4.2). |
| `cpb_core_poll_deadline` | The CPB logical device | one | Gives the time at which the application calls cpb_core_handle_timeout, or CPB_STATUS_EMPTY if there is none. While a record, an event or a message waits to be polled, it is the time the application gave last (api.md 3.2). It takes nothing out of a queue: called again without another call in between, it gives the same time. |
| `cpb_core_poll_transmit` | The CPB logical device | one | Gives the next part of a message to send, or CPB_STATUS_EMPTY. A message that waits for a record to be confirmed is not given before the confirmation. |
| `cpb_core_poll_store` | The CPB logical device | one | Gives the next part of a record to write, or a record to delete, or CPB_STATUS_EMPTY. |
| `cpb_core_confirm_store` | The CPB logical device | one | Tells the core that a record is in nonvolatile memory, or that writing it failed. Only then does the core send what depends on it (assumptions 4, 5 and 6). The report of a failed write is a call that succeeds: it returns CPB_STATUS_OK and queues a log record at level CPB_LOG_WARNING. |
| `cpb_core_poll_event` | The CPB logical device | one | Gives the next event for the application, or CPB_STATUS_EMPTY. |
| `cpb_core_poll_log` | The CPB logical device | one | Gives the next log record, or CPB_STATUS_EMPTY. |
| `cpb_core_last_error` | The CPB logical device | one | Copies the log record of the last call that failed, for the application to show with cpb_describe_log_record; CPB_STATUS_EMPTY if none failed. |
| `cpb_core_poll_signature_request` | The CPB logical device | one | Gives the next content to sign with a key the core does not hold, or CPB_STATUS_EMPTY. |
| `cpb_core_supply_signature` | The CPB logical device | one | Gives the signature for a request; what waits for it then goes on. The core verifies each signature of the group owner before it stores or sends anything made with it: one that does not verify gives CPB_STATUS_INVALID_ARGUMENT, changes nothing, and the request stays open (format 11.1). |
| `cpb_core_cancel_signature_request` | The CPB logical device | one | Tells the core that the signature for a request will not come, for example because the person cancelled the dialog of the platform. The core drops the message that waited for it and queues a log record with CPB_STATUS_SIGNATURE_CANCELLED; a session that waited for its announcement stays unannounced until cpb_core_start_session. What the group owner was asked to sign is not made: a draft stays as it is, and the group and its owner key do not change. |
| `cpb_core_get_state` | The CPB logical device | one | Copies the snapshot of what the core holds: role, epoch, numbers, readiness, and its state_version, the number of the last event it includes. |
| `cpb_core_get_peer` | The CPB logical device | one | Copies what the core holds about one device whose session it holds, by position from 0 to peer_count - 1 of cpb_core_state. |
| `cpb_core_get_peer_address` | The CPB logical device | one | Copies one transport address from which the core accepted a message of a device, most recent first, and when. A device keeps one session over every address; the application chooses which to send on. |
| `cpb_core_open_transfer` | The CPB logical device | one | Begins a transfer to a receiver with a setup packet that states its length and application protocol (goals 3 and 4). Allowed only to a receiver the group state permits, while the device is ready and not suspended; to the host a group member that is not ready may open one too (format 9.5). The transfer takes a place among max_open_transfers until it ends, its last packet is sent, or the application cancels it (cpb_core_cancel_transfer); with no place free it returns CPB_STATUS_CAPACITY, and so it does while the end of the transfer that had the number before is not reported yet (api.md 6.1). A length of 0 gives CPB_STATUS_INVALID_ARGUMENT. When the session has no transfer number left, the call gives CPB_STATUS_NUMBER_EXHAUSTED and the core begins a new session (format 13.2). |
| `cpb_core_send_data` | The CPB logical device | one | Sends one data packet of a transfer the core opened. The application chooses the packet number, so it can send a lost packet again; the core refuses a number beyond the declared length and, once the packet marked last is sent, every further packet of the transfer, a repeated one included. A packet number of 0, a payload longer than CPB_MAX_PAYLOAD_LENGTH, and the mark of the last packet on a number not above every one given give CPB_STATUS_INVALID_ARGUMENT. When its queue is full it returns CPB_STATUS_BLOCKED, for which it queues no log record, and later reports CPB_EVENT_TRANSFER_WRITABLE. |
| `cpb_core_cancel_transfer` | The CPB logical device | one | Sender: forgets a transfer it opened and has not ended, with its queued data packets, and frees its place among the open transfers. Nothing is sent: the receiver keeps the transfer until it forgets it (goal 4) or the transfer ends (goal 3). Later calls of cpb_core_send_data for it return CPB_STATUS_UNKNOWN_TRANSFER. |
| `cpb_core_set_receive_limit` | The CPB logical device | one | Sets how many data packets the core accepts in a transfer of one application protocol (goal 4). The limit of a transfer is fixed when its setup packet is accepted. The core holds a limited number of such limits and gives CPB_STATUS_CAPACITY when it has no room for one more; a limit equal to default_receive_limit takes none. |
| `cpb_core_forget_transfers` | The CPB logical device | one | Raises the threshold of transfer numbers of one sender and drops its transfers at or below it (goal 4). |
| `cpb_core_forget_packets` | The CPB logical device | one | Raises the threshold of packet numbers of one received transfer and drops what it remembers at or below it (goal 4). |
| `cpb_core_suspend_member` | The CPB logical device | one | Host: suspends another group member's outgoing transfers, issues a new group state certificate and sends it (goal 9). The suspension is in force once that certificate is signed and its record confirmed (api.md 7.1). |
| `cpb_core_cancel_suspension` | The CPB logical device | one | Host: cancels a suspension, issues a new group state certificate and sends it (goal 9). |
| `cpb_core_certify_group_state` | The CPB logical device | one | Host: issues a group state certificate again for the group state it holds, with the suspensions and key revocations in force, under the next host number, and sends it to the sessions it holds (format 6.7, 9.6). |
| `cpb_core_issue_bootstrapping_code` | The CPB logical device | one | Host: makes a bootstrapping code for one new device, optionally naming its key, valid for a limited time, and writes it for the application to carry to the new device outside the bus (format 8.1). CPB_STATUS_CAPACITY if max_bootstrapping_codes places are taken; a closed code may hold its place until the application takes events. |
| `cpb_core_accept_bootstrapping_code` | The CPB logical device | one | Host: takes a bootstrapping code that a new device issued and that reached the host outside the bus, and keeps it open for a limited time (format 8.1). A code with the number of an admission request the host holds gives CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_ONCE in the log record. A code of a later minor version whose tail is longer than the format allows (format 3.3) gives CPB_STATUS_CAPACITY. |
| `cpb_core_issue_device_bootstrapping_code` | The CPB logical device | one | New device: makes a bootstrapping code that names this device, for the application to carry to the host outside the bus (format 8.1). |
| `cpb_core_start_bootstrapping` | The CPB logical device | one | New device: begins bootstrapping with a bootstrapping code, either one the host issued or the one this device issued, and sends the new device announcement (format 8.2). A code that names the key of another device gives CPB_STATUS_INVALID_ARGUMENT; so does a code whose Group names its own confirming key as its recovery key (format 6.5), with CPB_CHECK_RECOVERY_KEY in the log record. A code of a later minor version whose tail is longer than the format allows (format 3.3) gives CPB_STATUS_CAPACITY. In each of these cases nothing is sent and nothing changes. The proposed display name goes to the host in the bootstrap acknowledgement. |
| `cpb_core_issue_short_code` | The CPB logical device | one | New device: makes a short bootstrapping code at random, keeps only its registration as a record, and writes the digits for the application to show once; the core does not keep them (format 8.6). A device whose code is printed instead gets its registration record at manufacture. CPB_STATUS_NOT_IN_SUITE in a suite without short codes. |
| `cpb_core_open_short_code_window` | The CPB logical device | one | New device: a person opens a window for the short bootstrapping code, for at most CPB_MAX_SHORT_CODE_WINDOW_SECONDS; the core announces itself with ShortCodeAnnouncement and takes one attempt at a time. Before each attempt it raises its count of failed attempts in a record and waits for the confirmation. The window closes by its deadline (cpb_core_poll_deadline), by the limits of failed attempts, on success, by cpb_core_close_short_code_window, or at a restart, after which the core starts with no window open; opening it sets back the count the format lets a person set back (format 8.6). |
| `cpb_core_close_short_code_window` | The CPB logical device | one | New device: closes the open window for the short bootstrapping code at once, as at its deadline; an attempt in progress ends as failed. The counts of failed attempts stay as they are. The core reports CPB_EVENT_SHORT_CODE_WINDOW_CLOSED with CPB_SHORT_CODE_CLOSED_EARLY (format 8.6). With no window open it gives CPB_STATUS_SHORT_CODE_WINDOW_CLOSED. |
| `cpb_core_enter_short_code` | The CPB logical device | one | Host: takes the digits of a short bootstrapping code that a person entered, directly or through a group member that conveys it, for one bootstrapping and a limited time, and answers the next ShortCodeAnnouncement with them. It closes the code after CPB_MAX_SHORT_CODE_FAILURES failed checks, and in suite 0x0005 also after CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW in a row, until a person types it again (format 8.6). |
| `cpb_core_revoke_bootstrapping_code` | The CPB logical device | one | Host: closes an open bootstrapping code at once, as when its time passes; a bootstrapping begun with it and not yet ended ends as failed. The core reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_REVOKED (format 8.1, 8.6). The place of the code is then free for a new one, unless a code that closed earlier in it is still to be reported. CPB_STATUS_INVALID_ARGUMENT for a number of no open code, also of one that has closed already; CPB_STATUS_GROUP_CLOSED on the host after the group closure. |
| `cpb_core_set_code_note` | The CPB logical device | one | Host: keeps a note with an open bootstrapping code of any kind, in place of the one kept with it before, such as who brought the code. When a new device is bootstrapped with the code, the note is part of the record of its admission request from the first write on, and cpb_core_get_admission_request gives it back, also after a restart (format 8.5). The core does not read the note and sends it to no device; the record is not secret, so the note holds no secret. The application calls this right after the issue, accept or enter function that gave the number, before it gives the core another message: no new device can have used the code by then. The note is erased with the code, and with the admission request. CPB_STATUS_INVALID_ARGUMENT, with nothing changed, for a number of no open code, also of one that was used or has closed, and for a longer note than CPB_MAX_CODE_NOTE_LENGTH; CPB_STATUS_GROUP_CLOSED on the host after the group closure. |
| `cpb_core_create_group` | The CPB logical device | one | Creates a group on a new device, which will be its first host (format 11.2). The core makes the Group of epoch 0 and asks the recovery key for the recovery key proof of that Group. Once that signature is given and the records are confirmed, the core is a host without a group state: the group owner begins a draft, adds this device and approves the first group state. A recovery key that is the confirming key of epoch 0 gives CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_RECOVERY_KEY in the log record, and asks for no signature (format 6.5). CPB_STATUS_WRONG_STATE on a core that holds a group. |
| `cpb_core_take_group_copy` | The CPB logical device | one | Gives a device that is to become the host one part of a group copy, parts in order (format 11.5, 11.6). The core takes the copy only if the public recovery key given with it signed the recovery key proof of the copy; the group owner then updates the owner key on this device and approves a group state on it. A new device is from the copy on a host without a group state; a group member and a bootstrapped device keep their role until the owner key is updated. A copy that fails a check gives CPB_STATUS_DISCARDED and changes nothing; the log record names the check. A copy whose later group state has no line of a group member is not taken: the group owner has removed it. The host, a host without a group state, a core that holds something approved and not yet taken, one that still deletes what it held as the host, and one whose records of an earlier copy are not all confirmed take no copy: CPB_STATUS_WRONG_STATE. A core whose limits cannot hold the full group state of the copy, or that cannot hold a tail of a later minor version in a message of the copy (format 3.3), gives CPB_STATUS_CAPACITY and takes nothing; the copy itself is not at fault. |
| `cpb_core_get_admission_request` | The CPB logical device | one | Host: gives one of the admission requests the core holds, by its position in the order of bootstrapping, or CPB_STATUS_EMPTY past the last (format 8.5). |
| `cpb_core_drop_admission_request` | The CPB logical device | one | Host: the group owner refuses a new device; the core deletes its admission request (format 8.5) and, if the draft has a line for the device, first removes that line as cpb_core_draft_remove_member does. The request is given no more from this call on; its code number stays taken until the deletion of its record is confirmed (api.md 7.2). CPB_STATUS_INVALID_ARGUMENT if the core holds no request with this code number. CPB_STATUS_WRONG_STATE, with nothing changed, for a device named by a group state that the group owner approved and the core has not yet taken. |
| `cpb_core_draft_begin` | The CPB logical device | one | Host: begins a draft of the next group state from the one the core hosts, or, on a host without a group state, from the one of the group copy it took: the same lines, permissions, display names, session lifetime and application data hash. The host of the draft is this device (format 11.3). A draft begun before is dropped. On a device that created the group the draft begins empty: the application adds this device and sets the maximum session lifetime and the display name of the group; the application data hash is Nh zero bytes until it sets one. CPB_STATUS_WRONG_STATE while something the group owner approved is not yet taken, and after a group copy until the owner key is updated (format 11.6). |
| `cpb_core_draft_add_member` | The CPB logical device | one | Adds a line for a device, with its display name, after the last line: a new device whose admission request the core holds, or, on a host without a group state, this device itself. Devices added one after another stand in adjacent lines, so a role is a range of lines. CPB_STATUS_INVALID_ARGUMENT if the core holds no such request or the draft has a line for the device; CPB_STATUS_CAPACITY if the draft has as many lines as the limits of the core allow, since this device hosts it. A display name that is not UTF-8 gives CPB_STATUS_INVALID_ARGUMENT. |
| `cpb_core_draft_remove_member` | The CPB logical device | one | Removes the line of a device, with every permission to it and from it. The lines after it move up by one. CPB_STATUS_INVALID_ARGUMENT for this device itself, which is the host of the draft. |
| `cpb_core_get_group_state` | The CPB logical device | one | Gives the epoch, the number, the application data hash, the display name and the number of lines of the group state the application chooses, and changes nothing. CPB_STATUS_WRONG_STATE if the core does not hold that group state, as a group member does not, which holds only its own line and the line of the host (format 6.4), and as no core does after a start before it has taken the group from its records (api.md 5.3). |
| `cpb_core_get_group_state_line` | The CPB logical device | one | Gives one line of the group state the application chooses, by its line index, or CPB_STATUS_EMPTY past the last, and changes nothing. CPB_STATUS_WRONG_STATE as for cpb_core_get_group_state. |
| `cpb_core_get_permissions` | The CPB logical device | one | Tells whether a group member may send transfers to a line of the group state the application chooses, and how many lines from that one on have the same answer, and changes nothing. The line after the run is the first receiver of the next call, up to line_count of cpb_group_state. With the line of the host as the sender every answer is false, since the host sends to every group member without a permission (format 6.2). CPB_STATUS_EMPTY for a line past the last; CPB_STATUS_WRONG_STATE as for cpb_core_get_group_state. |
| `cpb_core_draft_find_member` | The CPB logical device | one | Gives the line index of a device in the draft, and changes nothing. CPB_STATUS_INVALID_ARGUMENT if the draft has no line of the device. |
| `cpb_core_draft_set_permissions` | The CPB logical device | one | Allows or forbids one sender to send transfers to a range of receivers, given by the first line and the number of lines (goal 7). The format writes each set in its shortest form. |
| `cpb_core_draft_set_session_lifetime` | The CPB logical device | one | Sets the maximum session lifetime of the group (goal 8). |
| `cpb_core_draft_set_group_name` | The CPB logical device | one | Sets the display name of the group (goal 2). One that is not UTF-8 gives CPB_STATUS_INVALID_ARGUMENT. |
| `cpb_core_draft_set_application_data_hash` | The CPB logical device | one | Sets the application data hash of the group state (format 5, 6.1). The core takes any value; Nh zero bytes mean that there is no such data. CPB_STATUS_INVALID_ARGUMENT for a length other than Nh of the cipher suite of the group. |
| `cpb_core_approve_draft` | The CPB logical device | one | The group owner approves the draft (format 11.3). The core gives the group state its number (format 6.1). In the first approval of an epoch it asks the confirming key for the signature of the owner key confirmation (format 6.10); it then asks the owner key for the signature of the group state. Then it asks to store CPB_RECORD_APPROVED_CHANGE and, once that is confirmed, the group copy, CPB_RECORD_GROUP_COPY; and once the copy is confirmed it takes the group state as its host, with the first group state certificate at once. It sends nothing of the group state before that. CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_OWNER_KEY in the log record, for an owner key that format 11.3 excludes. CPB_STATUS_WRONG_STATE without a draft that holds a line of this device, a session lifetime and the display name of the group. |
| `cpb_core_update_owner_key` | The CPB logical device | one | The group owner moves the group to the next epoch, in which the first approval confirms a new owner key (goal 10, format 6.5, 11.3, 11.4). The core asks for two signatures: of the recovery key, for the owner key update that reveals it, and of the new recovery key, for its recovery key proof. Then it asks to store CPB_RECORD_APPROVED_CHANGE and the group copy as cpb_core_approve_draft does, takes the update once the copy is confirmed (CPB_EVENT_EPOCH_CHANGED) and, on the host, sends it to all devices and closes the bootstrapping codes that this host issued (CPB_CODE_OWNER_KEY_UPDATED). A group member or a bootstrapped device that took a group copy then ends its session, sends nothing and becomes a host without a group state (format 11.6); without such a copy it gives CPB_STATUS_NOT_HOST. CPB_STATUS_NUMBER_EXHAUSTED in the last epoch, CPB_MAX_EPOCH. The update changes neither the group members nor the permissions. A recovery key that is not the one the Group names, or a new recovery key that is that same key, gives CPB_STATUS_INVALID_ARGUMENT, with CPB_CHECK_RECOVERY_KEY in the log record, and asks for no signature. CPB_STATUS_CAPACITY, and nothing changes, when the group copy made with the update would leave a device of the same limits no room for the update that a change of the host needs (format 11.6, 13.3): on the host, when the update would be the last or beyond the last of those the device keeps after the group state it holds in full (kept_owner_key_updates); on a device that took a group copy and has made no update on it yet, when it would be one more than the device keeps. The group owner first approves a group state of the current epoch. CPB_STATUS_WRONG_STATE on a device that created the group, before its first group state, and while something the group owner approved is not yet taken. |
| `cpb_core_sign_group_closure` | The CPB logical device | one | Makes the group closure of the current epoch, to close the group or in advance (goal 10, format 6.6). The core asks the recovery key for the signature and gives the finished message with cpb_core_poll_transmit to CPB_DESTINATION_APPLICATION; it does not keep it and does not take it. The group closes when the application gives the message to the host or to any group member, as a message from the transport. A group member or a bootstrapped device makes it only after it took a group copy (format 11.6), and gives CPB_STATUS_NOT_HOST otherwise. A recovery key that is not the one the Group names gives CPB_STATUS_INVALID_ARGUMENT; CPB_STATUS_WRONG_STATE while something the group owner approved is not yet taken. |

### A.2. Events of the Core

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_EVENT_SESSION_STARTED` | 0 | A new session began and was announced. It comes after CPB_EVENT_TRANSFER_ENDED of every transfer of the session before. |
| `CPB_EVENT_READY` | 1 | The core now holds a group state certificate of the group state it holds, taken in this session, and may open transfers (goal 9), a group member also to other devices than the host. A new session or a later group state ends this, and the event comes again with the next such certificate; when one packet brings both, it comes after CPB_EVENT_GROUP_STATE_ACCEPTED. The host holds the last one it issued, also in the new session after an owner key update made on it (format C.1); until it holds a group state of the new epoch, it opens none to a group member of that epoch (CPB_STATUS_NOT_READY, format 9.5). |
| `CPB_EVENT_GROUP_STATE_ACCEPTED` | 2 | The core accepted a newer group state: number, epoch, role, own display name, the group's display name and the application data hash. A HostLine carries no names (format 7.4): after one, both are empty, and CPB_EVENT_GROUP_DISPLAY_NAMES gives them later. |
| `CPB_EVENT_GROUP_DISPLAY_NAMES` | 25 | The display names of the group and of the device in the group state the core holds, checked against the hashes in it (goal 2, format 6.3). The core reports them once after every start, when its first session has taken a group state with its names from the records, and to a group member once when the host has given them for a group state whose CPB_EVENT_GROUP_STATE_ACCEPTED gave none. |
| `CPB_EVENT_EPOCH_CHANGED` | 3 | The core moved to the next epoch by an owner key update that came on its own or in a group copy, once for each update (goal 10). A core that reaches a later epoch with a HostLine or a group state update packet reports only CPB_EVENT_GROUP_STATE_ACCEPTED, which gives the epoch. |
| `CPB_EVENT_CONFLICTING_GROUP_STATE` | 24 | The core discarded a group state with the epoch, the number and the owner key of the one it holds, and with a valid owner signature, that is another group state: the owner key of the epoch is stolen or the group owner has made an error. The core keeps the group state it holds and goes on. Given at most once for each group state the core holds, until a restart (goal 2, format 7.4, 9.7). |
| `CPB_EVENT_PEER_SESSION_STARTED` | 4 | A session of a device linked by a permission, or of the host, is now held; transfers with it can begin. |
| `CPB_EVENT_PEER_DISPLAY_NAME` | 5 | The display name of a device the core exchanges packets with, checked against the hash in its line. It is for people: no function waits for it, and transfers with the device can come before it (format 9.15). |
| `CPB_EVENT_TRANSFER_OPENED` | 6 | A setup packet was accepted: sender, transfer number, length and application protocol (goal 3). |
| `CPB_EVENT_PACKET_ACCEPTED` | 7 | A data packet was accepted: packet number, end-of-transfer flag and payload (goal 3). |
| `CPB_EVENT_TRANSFER_ENDED` | 8 | A transfer ended before its last packet; the application starts it again (goal 3). It comes before another transfer gets the number and before CPB_EVENT_STOPPED. |
| `CPB_EVENT_SUSPENSION_CHANGED` | 9 | A group state certificate suspended or released a group member, this device included (goal 9). A later group state ends every suspension; only CPB_EVENT_GROUP_STATE_ACCEPTED reports that. |
| `CPB_EVENT_COPIED_KEY_EVIDENCE` | 10 | The core took and checked evidence that the key of its host or of a device it exchanges packets with is copied, passed it to the host and keeps only a reference: it deals with that device no more (goal 8, format 7.3). |
| `CPB_EVENT_STOPPED` | 11 | The core takes no further step in this group; the reason says why, among them that the group owner removed it (goals 2, 8 and 10). It is the last event of the core; the ends of the transfers that were not finished come before it. |
| `CPB_EVENT_UPDATE_UNAVAILABLE` | 23 | Group member: the host reported that it cannot bring the device to the current epoch, and the core waits for the missing owner key updates, from anyone. It goes on otherwise; cpb_core_state shows that it waits. Reported once until the core moves to a later epoch, takes a later group state or restarts (goal 10, format 9.8). |
| `CPB_EVENT_KEY_DROPPED` | 12 | A packet key reached its limit of failed packets and was dropped (format 9.10). |
| `CPB_EVENT_BOOTSTRAPPED` | 13 | New device: bootstrapping succeeded; the device knows the group and waits for a group state that names it (goal 2). |
| `CPB_EVENT_ADMISSION_REQUEST_HELD` | 14 | Host: a new device was bootstrapped and its admission request waits for the decision of the group owner (format 8.5). After each start it comes again for every request the host holds. |
| `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` | 15 | Host: a bootstrapping code closed; the detail names the code and says why: used, its time passed, a short code failed its checks, the application revoked it or the host took the group closure, or the owner key was updated on the host that issued it (format 6.6, 8.1, 8.6). |
| `CPB_EVENT_KEY_REVOCATION_CHANGED` | 18 | A group state certificate revoked the key of another device or no longer revokes it: while it is revoked, the core deals with that device as with a suspended one (goal 8, format 6.7). |
| `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` | 19 | New device: an attempt with its short bootstrapping code failed, also one in progress when the window closed; the detail gives the counts (format 8.6). |
| `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` | 20 | New device: the window for its short bootstrapping code closed; the detail says why (format 8.6). |
| `CPB_EVENT_HOST_LOST` | 21 | Former host: the core took an owner key update that was not made on it, or a HostLine whose group state names another host (format 6.5, 7.4, 11.6), and stopped being the host at once, as D-Bus tells a connection with NameLost. It bootstraps no device and issues no group state certificate. The core goes on as a group member; if a group state it took does not name the device, CPB_EVENT_STOPPED follows with CPB_STOP_REMOVED. |
| `CPB_EVENT_GROUP_CLOSED` | 22 | Host: the core took the group closure of the group state it hosts. It does not stop: from then on, also after a restart, it only brings group members that fell behind to the epoch of the group closure and gives them the group closure; it takes no group state, HostLine or packet, and every function that would send a transfer, bootstrap a device or issue a group state certificate returns CPB_STATUS_GROUP_CLOSED (goal 10, format 6.6). The core deletes the admission requests it held and closes every bootstrapping code that was open: CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED of each code comes before this event. |
| `CPB_EVENT_TRANSFER_WRITABLE` | 17 | The core can take more data packets of an outgoing transfer: after it was opened, and after CPB_STATUS_BLOCKED once the queue has room (flow control as in QUIC). |

### A.3. Records

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_RECORD_DEVICE_KEY` | 1 | The private and public key of the device (assumption 3). |
| `CPB_RECORD_BOOT_COUNT_AND_SEED` | 2 | The boot count and the random seed, the state of the generator from which each startup seeds its own (assumptions 4, 5 and 10, format 7.3 and 15). Secret. Written with the next boot count before the session is announced, and with the same boot count when the core needs a random value earlier in a startup. |
| `CPB_RECORD_GROUP` | 3 | The cipher suite and the Group (confirming key, epoch and recovery key hash) the device holds (format 13.3). |
| `CPB_RECORD_GROUP_STATE` | 4 | The signed group state last accepted, with the owner key of its epoch (assumptions 5 and 6, format 6.1). The index is 0 or 1: a new group state is stored beside the one it replaces, and the application gives back what it holds under both. |
| `CPB_RECORD_OWN_LINE` | 5 | The device's own line of that group state, with its display name and salt; the index is that of the group state. |
| `CPB_RECORD_HOST_LINE` | 6 | The line of the host of that group state; the index is that of the group state. |
| `CPB_RECORD_CERTIFICATE_NUMBER` | 7 | The host number and the hash of the last group state certificate accepted (assumption 5, format 6.7). |
| `CPB_RECORD_SHOWN_GROUP_STATE` | 8 | The number of the group state the device was shown in bootstrapping (goal 2). |
| `CPB_RECORD_COPIED_KEY_EVIDENCE` | 9 | Copied key evidence about one device, held until it is passed to the host; the host keeps it while the device is in the group (goal 8). The index is the slot. |
| `CPB_RECORD_COPIED_KEY_REFERENCE` | 10 | The key reference of a device whose key is copied, kept after the evidence is passed to the host (goal 8). The index is the slot. For evidence that came from the host, the core reports CPB_EVENT_COPIED_KEY_EVIDENCE once this record is confirmed; after a failed write it keeps nothing until the evidence comes again. |
| `CPB_RECORD_REMOVED` | 26 | That the group owner removed the device (assumption 5: that it has stopped; format 7.4, 9.7). |
| `CPB_RECORD_SHORT_CODE_REGISTRATION` | 27 | New device: the registration of its short bootstrapping code, the salt and iterations and w0 and L, or Q_PW with SESPAKE; not the code. Deleted once the device is bootstrapped with any code, creates a group or takes a group copy, and, with SESPAKE, once the code is spent (format 8.6). |
| `CPB_RECORD_SHORT_CODE_FAILURES` | 28 | New device: its counts of failed attempts with the short bootstrapping code, written before each attempt. Deleted once the device is bootstrapped with any code, creates a group or takes a group copy; those of a spent code stay until the device issues a new one (format 8.6). |
| `CPB_RECORD_GROUP_CLOSURE` | 12 | The group closure the device took. A group member has stopped; the host brings group members that fell behind to its epoch and gives it to them (assumption 5, goal 10, format 6.6). |
| `CPB_RECORD_FULL_GROUP_STATE` | 13 | Host: the full group state it hosts. On a device that took a group copy, the one of the copy, from which it begins its draft; it does not make the device the host (format 6.4, 11.5). |
| `CPB_RECORD_GROUP_STATE_CERTIFICATE` | 15 | Host: the last group state certificate it issued, with its suspensions and key revocations, written before it is sent (assumption 5). |
| `CPB_RECORD_OWNER_KEY_UPDATE` | 16 | Host, and a device that took a group copy: one owner key update it keeps, made on it or taken in a group copy; the index is the epoch it leaves (format 13.3). |
| `CPB_RECORD_OLDEST_KEPT_EPOCH` | 17 | Host: the epoch of the oldest owner key update it keeps (assumption 5, format 13.3). Until it is confirmed and the updates no longer kept are deleted, the next change of the group on this device and a group copy wait. |
| `CPB_RECORD_HOSTED_GROUP` | 18 | Host: the Group of an epoch in which it is or has been the host; the index is the epoch (format 13.3). The core is the host after a restart only with this record of the epoch it is in: a device that stops being the host deletes these records, and a group copy writes none. Until it is confirmed, the next change of the group on this device waits. |
| `CPB_RECORD_ADMISSION_REQUEST` | 19 | Host: an admission request it holds until the group owner decides on it; the index is the slot (format 8.5). Until it is confirmed, the core does not show the request, reports no event of it and does not announce its session to the new device; after a failed write it asks again as for any record (api.md 5.2). |
| `CPB_RECORD_RECOVERY_KEY_PROOF` | 31 | Host, and a device that took a group copy: the recovery key proof of the Group it holds, which it puts into each group copy (format 6.9, 11.5). |
| `CPB_RECORD_APPROVED_CHANGE` | 32 | Host, and a device that took a group copy: what the group owner approved and the device has not yet taken, a group state with its number, or an owner key update with its recovery key proof. Written before the group copy (format 11.3, 11.4). |
| `CPB_RECORD_GROUP_COPY` | 33 | Host, and a device that took a group copy: the group copy with the last approved group state or owner key update, which the application saves outside this device. The bytes are the GroupCopy message itself, from its message header on, with nothing before it (format 11.5). It holds every display name and no private key. cpb_core_take_group_copy takes these bytes as they are on the device that is to become the host; cpb_core_load_record refuses it with CPB_STATUS_INVALID_ARGUMENT. |

### A.4. Status Codes

| Name | Value | Class | Meaning |
| --- | --- | --- | --- |
| `CPB_STATUS_OK` | 0 | `CPB_ERROR_CLASS_NONE` | Done. |
| `CPB_STATUS_EMPTY` | 1 | `CPB_ERROR_CLASS_NONE` | A poll function has nothing to give now. Not an error. |
| `CPB_STATUS_DISCARDED` | 2 | `CPB_ERROR_CLASS_EXPECTED` | The core discarded the message it was given (format 3.5) and sends nothing in answer, except as api.md 4.1 says. Not an error of the caller: the log record names the check that failed. |
| `CPB_STATUS_INVALID_ARGUMENT` | 3 | `CPB_ERROR_CLASS_UNRECOVERABLE` | An argument is out of its range, a pointer that must not be NULL is NULL, a struct_size is smaller than the structure of the first minor version (api.md 2.3), or an output of the call overlaps another pointer of it or a buffer of the call lies in the memory of its object (api.md 2.2). |
| `CPB_STATUS_BUFFER_TOO_SMALL` | 4 | `CPB_ERROR_CLASS_UNRECOVERABLE` | An output buffer is too small; the length it needs is returned. |
| `CPB_STATUS_MEMORY_TOO_SMALL` | 5 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The memory given to init is smaller than the size the memory_size function returned for the same configuration. |
| `CPB_STATUS_MISALIGNED_MEMORY` | 6 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The memory given to init is not aligned to CPB_MEMORY_ALIGNMENT. |
| `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` | 7 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The cipher suite is not one the library or the configuration supports (format 4.11). |
| `CPB_STATUS_NEEDS_ENTROPY` | 8 | `CPB_ERROR_CLASS_RETRY_LATER` | The core holds no random seed and has fewer than CPB_MIN_ENTROPY_LENGTH bytes from a random source, so it makes no key or random value (format 15). |
| `CPB_STATUS_WRONG_STATE` | 9 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The call does not fit the state of the object, for example a record loaded after the session started, or a draft while something the group owner approved is not yet taken, or any call after cpb_core_wipe. |
| `CPB_STATUS_NOT_PERMITTED` | 10 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The group state the core holds gives no permission for this action (goal 7). |
| `CPB_STATUS_SUSPENDED` | 11 | `CPB_ERROR_CLASS_RETRY_LATER` | The host has suspended the outgoing transfers of this device (goal 9). |
| `CPB_STATUS_NOT_READY` | 12 | `CPB_ERROR_CLASS_RETRY_LATER` | The device holds no group state certificate in this session yet, or, on the host, no group state of the epoch of the receiver yet, and sends no transfer (goal 9, format 9.5). |
| `CPB_STATUS_NO_PEER_SESSION` | 13 | `CPB_ERROR_CLASS_RETRY_LATER` | The core holds no session of the named device. |
| `CPB_STATUS_TRANSFER_LIMIT` | 14 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The packet number is beyond the declared transfer length, or the application already gave the last packet of the transfer (goal 4). |
| `CPB_STATUS_UNKNOWN_TRANSFER` | 15 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The core holds no such transfer: it never opened it, the transfer ended (goal 3), or the application cancelled it (cpb_core_cancel_transfer). |
| `CPB_STATUS_NUMBER_EXHAUSTED` | 16 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A number reached its largest value and does not wrap (format 13.2). |
| `CPB_STATUS_CAPACITY` | 17 | `CPB_ERROR_CLASS_RETRY_LATER` | A table of the core is full: the limits given to memory_size are reached. Also when a bootstrapping code or a message in a group copy has a tail longer than the format allows (format 3.3). |
| `CPB_STATUS_STOPPED` | 18 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The device has stopped in this group: its own key is copied, the group owner removed it, it took the group closure as a group member or as a device that has been bootstrapped, or its boot count can grow no more (format 13.2). It returns only by bootstrapping with a new device key (goals 2, 8 and 10). |
| `CPB_STATUS_NOT_HOST` | 19 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The call is for the host, and this device is not the host. |
| `CPB_STATUS_STORAGE_FAILED` | 20 | `CPB_ERROR_CLASS_RETRY_LATER` | The application reported that it could not write a record; the core sends nothing that depends on it. |
| `CPB_STATUS_INVALID_RECORD` | 21 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A record given to load_record is malformed or does not agree with the records loaded before it, or the records given back do not fit together when the core takes them at the start (api.md 3.1). |
| `CPB_STATUS_INTERNAL` | 22 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A defect of the library. The log record holds the details; please report it. |
| `CPB_STATUS_NOT_BUILT` | 23 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The library was built without the part this function belongs to, for example a build for devices that never host (cpb_build_features). |
| `CPB_STATUS_SIGNATURE_CANCELLED` | 24 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The application cancelled a signature request; the message that waited for it is not sent. |
| `CPB_STATUS_NOT_IN_SUITE` | 27 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The cipher suite does not define what the call needs, such as a short bootstrapping code in suite 0x0006 (format 4.2, 8.6). |
| `CPB_STATUS_RECORD_TOO_NEW` | 28 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A record given to load_record has a newer form than this library reads: a newer library is needed. The library never writes an older form back (api.md 5.2). |
| `CPB_STATUS_PEER_KEY_REVOKED` | 29 | `CPB_ERROR_CLASS_RETRY_LATER` | The group state certificate the core holds revokes the other device's key; the core deals with it again once a later group state certificate no longer revokes it (goal 8, format 6.7). |
| `CPB_STATUS_PEER_KEY_COPIED` | 30 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The core has checked evidence that the other device's key is copied and deals with it no more (goal 8). |
| `CPB_STATUS_SHORT_CODE_WINDOW_CLOSED` | 31 | `CPB_ERROR_CLASS_NEEDS_PERSON` | No window for the short bootstrapping code is open, or its code is spent; a person opens a window, or the device issues a new code (format 8.6). |
| `CPB_STATUS_GROUP_CLOSED` | 33 | `CPB_ERROR_CLASS_UNRECOVERABLE` | Host after the group closure: the core only brings group members that fell behind to the epoch of the group closure; it sends no transfer, bootstraps no device and issues no group state certificate (goal 10, format 6.6). |
| `CPB_STATUS_SEED_NOT_STORED` | 34 | `CPB_ERROR_CLASS_RETRY_LATER` | The core has queued the new random seed of this startup as a record and makes no key or random value until the application confirms it (format 15); call again after the confirmation. |
| `CPB_STATUS_BLOCKED` | 25 | `CPB_ERROR_CLASS_RETRY_LATER` | The queue of outgoing packets is full; send again after CPB_EVENT_TRANSFER_WRITABLE. Not an error of the transfer. |

### A.5. Checks

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_CHECK_NONE` | 0 | No rule that has a value here; see the status. Also for a message the core discards only because its state does not take it (format C.3), where no other value names that. |
| `CPB_CHECK_MAJOR_VERSION` | 1 | The major version differs from the core's own (format 3.2, 3.6). |
| `CPB_CHECK_UNKNOWN_KIND` | 2 | A message kind or packet kind the core does not know, or one that the cipher suite of the group does not define (format 3.5, 4.2). |
| `CPB_CHECK_CIPHER_SUITE` | 3 | A cipher suite the core does not implement or the group does not use (format 3.5, 4.1). |
| `CPB_CHECK_LENGTH` | 4 | The length field disagrees with the bytes delivered (format 3.5, 12). |
| `CPB_CHECK_MALFORMED` | 5 | A malformed list, a value outside its field, bytes beyond the last field, a display name that does not have the hash in its line, or a packet without content or, in suite 0x0005, longer than the longest packet of the suite (format 2.2, 3.3, 3.5, 9.1, 9.10, 9.15). |
| `CPB_CHECK_SIGNATURE` | 6 | A signature does not verify (format 3.4). |
| `CPB_CHECK_DECAPSULATION` | 7 | Decap rejected an encapsulation (format 4.9). |
| `CPB_CHECK_PACKET_KEY` | 8 | No key of the core opens the packet, or a packet longer than those that a device other than the host sends has the key pointer of no key of the host (format 9.3). |
| `CPB_CHECK_PACKET_KIND_FOR_KEY` | 9 | The packet kind does not belong to the exchange or direction of its key (format 9.4). |
| `CPB_CHECK_FAILED_AUTHENTICATION_LIMIT` | 10 | A key reached Nfail and was dropped (format 9.10). |
| `CPB_CHECK_ADDRESSEE` | 11 | An addressed message names another session or device (format 7.2, 8.3). |
| `CPB_CHECK_PERMISSION` | 12 | The group state gives the sender no permission (goal 7). |
| `CPB_CHECK_SUSPENSION` | 13 | The sender is suspended (goal 9). |
| `CPB_CHECK_CERTIFICATE_FIRST` | 14 | No group state certificate yet in this session, and the sender is not the host (goal 9). |
| `CPB_CHECK_SESSION` | 15 | The packet is for another session of the receiver, or from a session of the sender older than the one held or than the last one taken (goal 7, format 7.5). |
| `CPB_CHECK_GROUP_STATE_NUMBER` | 16 | The packet was made under another group state, a group state is older than the one held, or a group state certificate is for another group state or does not come after the one held (goals 2, 9; format 6.7, 9.6). |
| `CPB_CHECK_CONFLICTING_GROUP_STATE` | 17 | A group state differs from one accepted under the same number (goal 2, format 7.4, 9.7). If its owner signature verifies with the owner key the core holds for that epoch, the core also gives CPB_EVENT_CONFLICTING_GROUP_STATE. |
| `CPB_CHECK_EPOCH` | 18 | A message of another epoch than the one the core can take, or of another Group under the same epoch (goal 10, format 6.5). |
| `CPB_CHECK_THRESHOLD` | 19 | A transfer or packet number at or below a threshold of the receiver (goal 4). |
| `CPB_CHECK_TRANSFER_LENGTH` | 20 | A packet beyond the transfer length, the receiver's limit or the packet marked last (goal 4). |
| `CPB_CHECK_ONCE` | 21 | A packet taken before (goal 7, format 9.12), or a bootstrapping whose admission request would have the code number of one the host holds already (format 8.5). |
| `CPB_CHECK_COPIED_KEY` | 22 | The device holds evidence or a reference that the sender's key is copied (goal 8). |
| `CPB_CHECK_GROUP_CLOSED` | 23 | The core holds the group closure: a group member takes nothing further, and the host takes no group state, HostLine or packet (goal 10, format 6.6). |
| `CPB_CHECK_STOPPED` | 24 | The core takes no step in its group (goals 2, 8 and 10; format 6.6, 7.3, 7.6). |
| `CPB_CHECK_INCLUSION_PROOF` | 25 | A line does not lead to the signed root (format 6.2). |
| `CPB_CHECK_LINE_NOT_HELD` | 26 | A message about a device whose line the core does not hold (format 7.1, 7.3). |
| `CPB_CHECK_BOOTSTRAPPING_CODE` | 27 | A wrong binder, an unknown or closed bootstrapping code, or a key the code does not name (format 8.2, 8.3). |
| `CPB_CHECK_HOST` | 28 | A message that only the host of the group state may make came from another device (format 9.6, 9.8). |
| `CPB_CHECK_KEY_REVOKED` | 31 | The group state certificate the core holds revokes the sender's key (goal 8, format 6.7). |
| `CPB_CHECK_SHORT_CODE` | 32 | A key confirmation of a short bootstrapping code did not verify, or its window is closed (format 8.6). |
| `CPB_CHECK_ABSENCE_PROOF` | 33 | A proof of absence in a HostLine or a group state update packet does not verify (format 6.8, 7.4, 9.7). |
| `CPB_CHECK_RECOVERY_KEY` | 34 | The recovery key that an owner key update or a group closure reveals, or that the application gives, does not have the recovery key hash of the Group, or a Group names its own confirming key as its recovery key (format 6.5, 6.6, 6.9, 11.1). |
| `CPB_CHECK_OTHER_HOST_IN_EPOCH` | 35 | A group state names another host than the group state of the same epoch that the device holds (format 6.1, 7.4, 9.7). |
| `CPB_CHECK_OWNER_KEY` | 36 | The owner key of a group state, or the one that the application gives with an approval, is not the owner key that the device holds for the epoch; or, in the first approval of an epoch, it is a key that the group owner already uses for something else (format 6.1, 7.4, 9.7, 11.3). |
| `CPB_CHECK_CAPACITY` | 30 | A table of the core is full (outside the bus: goals, Outside the Bus), the message is longer than the memory the core has for it, or an owner key update came while the core still records an earlier change of its group (format 3.3, 6.5). For a session announcement: no room for the session or the boot count of one more device, after which the core may begin a new session (format 7.5). |

### A.6. Constants

| Name | Value | Format | Meaning |
| --- | --- | --- | --- |
| `CPB_API_VERSION_MAJOR` | 0 | interface | Major version of this interface. A change of the major version may break source and binary compatibility. |
| `CPB_API_VERSION_MINOR` | 1 | interface | Minor version of this interface. From major version 1 on, a later minor version only adds functions, enumeration values and structure fields at the end. |
| `CPB_API_VERSION_PATCH` | 0 | interface | Patch number of this interface. It changes no declaration. |
| `CPB_API_VERSION_MAJOR_SHIFT` | 16 | interface | Bit position of the major version in the value cpb_api_version returns. |
| `CPB_API_VERSION_MINOR_SHIFT` | 8 | interface | Bit position of the minor version in the value cpb_api_version returns; the patch number is in the bits below it. |
| `CPB_SPECIFICATION_MAJOR_VERSION` | 1 | `major` | The major specification version that the core speaks (format 3.2). |
| `CPB_SPECIFICATION_MINOR_VERSION` | 0 | `minor` | The minor specification version that the core speaks (format 3.2). |
| `CPB_SALT_LENGTH` | 32 | `Nsalt` | Length in bytes of the salt of display names (format 2.4, Nsalt). |
| `CPB_CODE_SECRET_LENGTH` | 32 | `Ncode` | Length in bytes of the secret of a bootstrapping code (format 2.4, Ncode). |
| `CPB_KEY_POINTER_LENGTH` | 8 | `Nkp` | Length in bytes of a key pointer (format 2.4, Nkp). |
| `CPB_MAX_MEMBERS` | 65535 | `max_members` | The most lines of a group state, and so the most group members (format 2.4). |
| `CPB_MAX_EPOCH` | 65535 | `max_epoch` | The greatest epoch number (format 2.4). |
| `CPB_FIRST_GROUP_STATE_NUMBER` | 1 | `first_group_state_number` | The group state number of the first group state of each epoch (format 2.4). |
| `CPB_CLOSURE_STATE_NUMBER` | 4294967295 | `closure_state_number` | The group state number of a group closure (format 2.4). |
| `CPB_MAX_LINE_LIST_ENTRIES` | 4096 | `max_line_list_entries` | The most line indexes in the list form of a line set (format 2.4). |
| `CPB_MAX_PATH_HASHES` | 16 | `max_path_hashes` | The most hashes in the path of an inclusion proof (format 2.4). |
| `CPB_MAX_DISPLAY_NAME_LENGTH` | 255 | `max_display_name_length` | The longest display name in bytes (format 2.4). |
| `CPB_MAX_PAYLOAD_LENGTH` | 1024 | `max_payload_length` | The longest payload of a data packet in bytes (format 2.4). |
| `CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES` | 255 | `default_kept_owner_key_updates` | The default number of owner key updates a host keeps (format 13.3). |
| `CPB_MAX_LINE_RUNS` | 2047 | `max_line_runs` | The most runs a set of line indexes holds in the form of runs (format 5). |
| `CPB_MIN_SESSION_LIFETIME` | 1 | `min_session_lifetime` | The shortest session lifetime, in seconds, a group state may give (format 6.1). |
| `CPB_MIN_PBKDF_ITERATIONS` | 1000 | `min_pbkdf_iterations` | The fewest iterations of PBKDF2 for the registration of a short bootstrapping code (format 8.6). |
| `CPB_MAX_PBKDF_ITERATIONS` | 100000 | `max_pbkdf_iterations` | The most iterations of PBKDF2 for the registration of a short bootstrapping code (format 8.6). |
| `CPB_MAX_SHORT_CODE_FAILURES` | 20 | `max_short_code_failures` | Failed attempts after which a new device takes no more attempts with its short bootstrapping code, and the host closes it (format 8.6). |
| `CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW` | 5 | `max_short_code_failures_in_a_row` | Failed attempts in a row after which the window of a short bootstrapping code closes in the suite with SESPAKE (format 8.6). |
| `CPB_MAX_SHORT_CODE_WINDOW_SECONDS` | 900 | `max_short_code_window` | The longest time, in seconds, a window for a short bootstrapping code stays open (format 8.6). |
| `CPB_MAX_SHORT_CODE_DIGITS` | 11 | interface | The longest short bootstrapping code of any cipher suite, in decimal digits: a ceiling of the interface for the buffer of the code. short_code_digits of cpb_get_suite_lengths gives the digits of a suite (format 8.6). |
| `CPB_MAX_HASH_LENGTH` | 64 | `Nh <=` | The longest hash output the interface can carry, as long as that of SHA-512: the length of a key reference, a session reference and a code number. A ceiling of the interface, not a length of a suite: Nh of every cipher suite is at most this (format 4.2), and a new cipher suite does not change it. |
| `CPB_MAX_TRANSPORT_ADDRESS_LENGTH` | 64 | interface | The longest transport address the core keeps, in bytes. The core does not read it; it hands it back with the messages it sends. |
| `CPB_MAX_CODE_NOTE_LENGTH` | 80 | interface | The longest note the application of a host keeps with an open bootstrapping code, in bytes (cpb_core_set_code_note). The core does not read it; it hands it back with the admission request made with the code. |
| `CPB_MIN_ENTROPY_LENGTH` | 48 | interface | Bytes from a random source the core needs to make its first random seed, when it holds none, and cpb_make_owner_key_pair to make a key pair: 3s/2 for the security strength s of 256 bits of HMAC_DRBG with SHA-256 (NIST SP 800-90C, 2.6 item 11 and 4.3.1 item 7; NIST SP 800-90A Rev. 1, 8.6.7). |
| `CPB_MEMORY_ALIGNMENT` | 16 | interface | Alignment in bytes of the memory the application gives to a core. |
| `CPB_MILLISECONDS_PER_SECOND` | 1000 | interface | Milliseconds in one second, to compare a time of the interface with a lifetime of the format. |
| `CPB_ENUM_MAX_VALUE` | 2147483647 | interface | The largest value of every enumeration, so that every enumeration is 32 bits wide in every C compiler. |

### A.7. Traceability

| Rows | Count | Source |
| --- | --- | --- |
| `[[bus_step]]` | 40 | steps of the honest parties of models/bus/bus.pyv |
| `[[bus_step_outside]]` | 17 | steps of the attacker of models/bus/bus.pyv |
| `[[keys_rule]]` | 49 | rules of the honest parties of models/keys/keys.spthy |
| `[[keys_rule_outside]]` | 15 | rules of the attacker of models/keys/keys.spthy |
| `[[message_kind]]` | 28 | message kinds, format 16.1 |
| `[[packet_kind]]` | 11 | packet kinds, format 16.2 |
| `[[message_route]]` | 13 | rows of the table of format 1.3 |
| `[[packet_route]]` | 9 | senders and receivers of the packets, format.toml |
| `[[goal]]` | 37 | sentences of goals.md |
| `[[format_rule]]` | 17 | rules of format-rules.toml |
| `[[interface_rule]]` | 17 | rules of the C interface, api.md |

<!-- END REFERENCE -->
