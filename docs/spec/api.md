<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: C Interface

## Abstract

This document defines the C interface of the Ciphered Private Bus (CPB): the functions with which an
application drives one CPB logical device, called the core, and the group owner's tool. The core
performs no input or output of its own. The application gives it the messages that the transport
delivered, the time and random bytes; the core gives back messages to send, records to keep in
nonvolatile memory, events for the application and signatures it needs. The interface is one C
header, `include/cpb.h`, built from one machine-readable description, `docs/spec/api.toml`.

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
- 8\. The Group Owner's Tool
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
- **Tool.** The group owner's tool for one group, as an object of the interface (`cpb_tool`).
- **Application.** The program that owns a core or a tool, calls its functions and performs the
  input and output for it. A platform layer that the application uses for this is part of the
  application here.
- **Record.** Bytes that the core or the tool asks the application to keep in nonvolatile memory and
  to give back at the next start.
- **Poll function.** A function whose name begins with `cpb_core_poll_` or `cpb_tool_poll_`: it
  gives the next output of one kind, or `CPB_STATUS_EMPTY`.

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

Functions of the core begin with `cpb_core_`, functions of the tool with `cpb_tool_`. A function of
the same name in both does the same thing for its object.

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
full gives `CPB_STATUS_CAPACITY`. When the application no longer uses the object, it wipes it
with `cpb_core_wipe` or `cpb_tool_wipe` and then frees the memory (Section 3.4); there is no other
memory to free. BearSSL works the same way: it
"does not perform any dynamic allocation; the calling application is supposed to perform necessary
allocations" [BEARSSL].

A structure that the application passes to the library stays the application's; the library copies
what it keeps before the function returns.

### 2.3. Versions and Structure Sizes

`CPB_API_VERSION_MAJOR`, `CPB_API_VERSION_MINOR` and `CPB_API_VERSION_PATCH` give the version of
the header; `cpb_api_version` returns the version the library was built with. An application MUST
compare the major version of the library with `CPB_API_VERSION_MAJOR` at start and MUST NOT use a
library of another major version. Within one major version, a minor version only adds: functions,
enumeration values, and fields at the end of structures.

Every structure that the library fills or reads and that may grow has `struct_size` as its first
field. The caller sets it to `sizeof` the structure of its header. The library reads and writes
only that many bytes, so an application built with an older header works with a newer library.
A `struct_size` smaller than the structure of the first minor version gives
`CPB_STATUS_INVALID_ARGUMENT`.

Every enumeration has a last value `..._MAX_ENUM` equal to `CPB_ENUM_MAX_VALUE`, which no function
uses. It makes every enumeration 32 bits wide in every C compiler, and the compilation test
checks it.

A new cipher suite changes no structure of the interface. The lengths of a cipher suite (Nkd,
Nsd, Nko, Nso, Nh; [FORMAT], Section 4.2) are not part of the interface: `cpb_get_suite_lengths`
gives them for a suite the library supports, and an application MUST NOT write them in its code.
Keys and signatures never sit in a structure as arrays: the library lends them as `cpb_bytes`, and
the application gives them, or a buffer for them, as a pointer and a length; a buffer that is too
small gives `CPB_STATUS_BUFFER_TOO_SMALL` and the length needed. A hash is the one value of a suite
that a structure holds, in a key reference, with its length: its array is `CPB_MAX_HASH_LENGTH`
bytes, a ceiling of the interface as long as the output of SHA-512, and `check_api.py` checks that
Nh of every registered suite is at most this ceiling. A suite that needs a longer hash needs a new
major version of the interface. Values of a fixed length that do not depend on the suite, such as a
salt or a code secret, keep their constants.

### 2.4. Threads

A core or a tool is not thread-safe. An application MUST NOT call functions of one object from two
threads at the same time; it MAY call them from different threads one after another, and it MAY
use any number of objects in parallel, each in one thread at a time. The library has no global
state, no locks and no atomic operations, so it needs no 64-bit atomic operations on any platform.
BearSSL states the same property: connections "can run without impacting each other, even in
different threads, as long as they use distinct context structures and buffers" [BEARSSL].

Every function states in the header which of the two it is. The functions that take no object
(`cpb_api_version`, `cpb_build_features`, `cpb_get_suite_lengths`, `cpb_status_class`,
`cpb_status_text`, `cpb_describe_log_record`) are thread-safe.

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
`CPB_STATUS_SEED_NOT_STORED`. If the power fails before the confirmation, nothing has left the core,
so the next startup repeats no value that anyone has seen. The new random seed does not give back
the one before it or the values made from it, since every HMAC_DRBG of SP 800-90A provides
backtracking resistance: "The prior internal state values themselves ... cannot be recovered"
([SP800-90A], Section 8.8). `cpb_core_start_session` writes the record once, with the next boot
count and the new random seed, so a startup costs one write; a startup that needed a random value
before its session, such as that of a new device that makes its device key, writes it twice. The
record is secret: the application seals it and erases its earlier copy (Section 5.2).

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

The tool does the same with `cpb_tool_add_entropy` and its own record, `CPB_RECORD_TOOL_RANDOM_SEED`,
which holds only the random seed, since the tool has no boot count; it writes the record once in a
startup, the first time it needs a random value.

BearSSL takes its randomness as an input too, with `br_ssl_engine_inject_entropy`, which injects
"initial entropy" into the context [BEARSSL-API]. The interface has no callback for randomness for
two reasons: a callback would be the only call from the library into the application, and with the
random seed and the bytes as inputs a test that gives the same records, the same bytes and the same
time gets the same outputs, so a failed run can be repeated from its seed (Section 11.3).

### 2.6. Lent Bytes

A poll function that gives bytes (a message, a record, an event payload, content to sign) lends
them in a `cpb_bytes`. The bytes stay valid until the next call into the same object. An
application that needs them longer copies them. Nothing that the library lends is freed by the
application.

A message or record longer than `max_message_part` is lent in parts, each with the offset of its
first byte and the length of the whole; the parts come in order. In the other direction, the
application may give a long message or record in parts in order. So neither side ever needs a
large message whole in memory: a HostLine or a group state update packet that carries owner key
updates ([FORMAT], Sections 7.4 and 13.3) passes through a small device as a stream.

### 2.7. Builds and Platforms

The library is written in Rust without the standard library (`no_std`) and without allocation, and
the C interface is one static library with one header. A build MAY leave out parts that a device
does not need: hosting a group, the tool, and private keys held in the library.
`cpb_build_features` returns the parts the build has as a set of `cpb_build_feature` bits; a
function of a part left out returns `CPB_STATUS_NOT_BUILT`. A build for a microcontroller that never
hosts contains only the group member, bootstrapping as a new device, and the external signer.

No panic or other failure of the library crosses the interface: a defect of the library gives
`CPB_STATUS_INTERNAL` with a log record. The interface uses only fixed-width integers, `size_t`,
`bool` and pointers.

The deepest stack that any call of the library uses is a requirement on the implementation: it is a
parameter of the build, stated for every build target, and CI measures it for every target and
fails when a call exceeds it. A device whose stack is small chooses the build accordingly.

## 3. Life of a Core

### 3.1. Start

1. The application computes the size, allocates the memory and calls `cpb_core_init`
   (Section 2.2).
2. It gives random bytes with `cpb_core_add_entropy` if the platform has a random source; a core
   that holds no random seed needs them for its first one (Section 2.5). Optionally, it chooses the
   diagnostics mode (Section 9.3).
3. It gives back every record it holds with `cpb_core_load_record`, in any order of records and in
   order of the parts of each (Section 5.2). A device that holds no records is new: it makes its
   device key with `cpb_core_generate_device_key`, or names a key held outside with
   `cpb_core_set_external_device_key`.
4. It calls `cpb_core_start_session`. The core raises the boot count, makes a new random seed and
   asks to store both in one record; once the application confirms the record, the core announces
   the session ([FORMAT], Section 7.1).

### 3.2. The Loop

After every input, the application calls the poll functions until each gives
`CPB_STATUS_EMPTY`, in this order: `cpb_core_poll_store`, `cpb_core_poll_transmit`,
`cpb_core_poll_event`, `cpb_core_poll_signature_request`, `cpb_core_poll_log`, and last
`cpb_core_poll_deadline`. A message whose sending depends on a record is not given by
`cpb_core_poll_transmit` before the application confirms the record, so the order of polling never
breaks the rule that a record is stored before what depends on it is sent (Section 5.2).

### 3.3. Stop

A core stops taking steps in its group when it holds evidence that its own key is copied, when the
host reports that it cannot bring the device to the current epoch, when the group owner has removed
it (Section 7.4), when it takes the group closure as a group member, or when its boot count can grow
no more ([GOALS], goals 2, 8 and 10; [FORMAT], Sections 9.8 and 13.2).
It then reports `CPB_EVENT_STOPPED` with the reason, every command gives `CPB_STATUS_STOPPED`, and
the role in the state snapshot is `CPB_ROLE_STOPPED`. To take part in a group again the device is
bootstrapped as a new device with a new device key, in a new core.

The host of the group state does not stop when it takes the group closure: from then on it only
brings group members that fell behind (Section 7.1).

### 3.4. End of a Core

Before it frees the memory of a core or a tool, the application calls `cpb_core_wipe` or
`cpb_tool_wipe`. The call overwrites with zeros everything the object holds in that memory: its
keys, its secrets, its sessions and the state of its random generator, with writes the compiler may
not remove, as the `zeroize` crate does [ZEROIZE]. It leaves only a mark, by which every later call
on the object returns `CPB_STATUS_WRONG_STATE`; a new object is made with `cpb_core_init` or
`cpb_tool_init`. Freed memory that was not wiped still holds the keys of the device until it is
written over.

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
gives it to `cpb_core_receive` with the transport address it came from, as bytes the core keeps
and compares but does not read. A message the core does not accept is discarded without an answer
([FORMAT], Section 3.5): the function returns `CPB_STATUS_DISCARDED`, which is not an error of the
application, and queues a log record that names the check.

A device is named by its key reference, never by an address. The core accepts messages of one
device from any number of transport addresses and keeps one session of it; it remembers up to
`max_addresses_per_peer` addresses per device, most recent first (Section 11.1). A message from
one device that the core discards changes nothing for any other device.

### 4.2. Time

The application gives the time as milliseconds of a monotonic clock of its choice with every input
that can depend on it. `cpb_core_poll_deadline` gives the next time at which the core needs to be
told the time; the application then calls `cpb_core_handle_timeout`. The core reads no clock. A
test that gives the same times gets the same outputs.

### 4.3. Commands of the Application

| Command | Functions |
| --- | --- |
| Session | `cpb_core_start_session`, `cpb_core_set_session_lifetime` |
| Transfers | `cpb_core_open_transfer`, `cpb_core_send_data`, `cpb_core_cancel_transfer`, `cpb_core_set_receive_limit`, `cpb_core_forget_transfers`, `cpb_core_forget_packets` (Section 6) |
| Host | `cpb_core_suspend_member`, `cpb_core_cancel_suspension`, `cpb_core_certify_group_state` (Section 7.1) |
| Bootstrapping | `cpb_core_issue_bootstrapping_code`, `cpb_core_accept_bootstrapping_code`, `cpb_core_revoke_bootstrapping_code`, `cpb_core_issue_device_bootstrapping_code`, `cpb_core_start_bootstrapping` (Section 7.2) |
| Short bootstrapping code | `cpb_core_issue_short_code`, `cpb_core_open_short_code_window`, `cpb_core_close_short_code_window`, `cpb_core_enter_short_code` (Section 7.3) |
| End | `cpb_core_wipe` (Section 3.4) |
| Group creation | `cpb_core_get_device_key`, `cpb_core_bind_group` (Section 8) |
| Reading | `cpb_core_get_state`, `cpb_core_get_peer`, `cpb_core_get_peer_address` (Section 5.3) |

A command that the group state does not permit gives `CPB_STATUS_NOT_PERMITTED`; one that the
device may not make before it holds the group state certificate in this session gives
`CPB_STATUS_NOT_READY`; one while the host suspends the device gives `CPB_STATUS_SUSPENDED`
([GOALS], goals 7 and 9).

## 5. Outputs

### 5.1. Messages to Send

`cpb_core_poll_transmit` gives the next part of a message to send and its destination: every
device the transport can reach for the group (`CPB_DESTINATION_ALL_DEVICES`), one device by its key
reference (`CPB_DESTINATION_DEVICE`), or the transport address of the message being answered
(`CPB_DESTINATION_REPLY`), for a device whose key the core does not know yet. For one device the
destination also carries the address its last message came from; the application chooses the path
(Section 11.1). The bus treats the transport as under the control of the attacker ([FORMAT],
Section 12), so the application may send a message on any path, several times or not at all.

### 5.2. Records and Their Confirmation

The core keeps nothing in nonvolatile memory itself. `cpb_core_poll_store` gives a record to write
or to delete: its kind, its index, its length and its bytes in parts. The application writes the
record whole and atomically, replacing the record of the same kind and index, and then calls
`cpb_core_confirm_store` with its `store_id`. A write that failed is confirmed with
`CPB_STATUS_STORAGE_FAILED` and the code of the platform.

The core sends nothing that depends on a record before the application confirms it ([GOALS],
assumptions 4 to 6). The boot count and the random seed are stored before the session is
announced, and the random seed before any key or random value is made (Section 2.5); a group state, a
group state certificate, the evidence of a copied key, the report that an update is unavailable,
the removal of the device and the group closure are stored before the core acts on them or passes
them on, and the count of failed
attempts with a short bootstrapping code before each attempt (Section 7.3). After a failed write, or a restart before the
confirmation, the application gives back the record it holds, old or new; both are whole, and the
core continues from either without sending anything twice under one number. A failed write of the
boot count and the random seed leaves the session unannounced and the core without random values.

A record with `secret` set holds a private key or a random seed. The application SHOULD seal it with a key of the
platform that never leaves it, and MAY seal every record. The core does not encrypt records itself.
Records are small and change only at a startup, which writes the boot count and the random seed,
or when the group state, the epoch or a held piece of evidence changes, so a device writes few
times; a device with flash memory can keep each record
in two slots and write them in turn. When a record with `secret` set is replaced or deleted, the
application MUST erase the earlier copy, in every slot and cache that holds it, once the new one is
confirmed: the tool replaces the owner key of an epoch that has ended in this way, and the format
asks that key to be erased (Section 8).

Every record of the core and the tool belongs to the device that wrote it. The application MUST keep
the records out of every backup and every copy to another device: for example as a keychain item
that is accessible on this device only, or as files left out of the backups of the platform. A
device that starts again from an older copy of its records announces boot counts it has used
before; the other devices then hold evidence that its key is copied ([FORMAT], Section 7.3), and it
stops ([GOALS], goal 8). This is the intended result, not a failure to work around. A group member
moves to a new device only by bootstrapping that device, with its own device key. The `secret` flag
says which records the application seals (above); it does not mark which records stay on the device,
since all do.

Each record begins with its kind and the version of its form, which `cpb_store` also gives as
`record_version`. A library reads the current version of each form and every earlier one, and writes
only the current one: a record of an earlier form stays as it is until the core writes that record
again, and is then written in the current form. A library never writes an earlier form back. A
record of a later form than the library reads makes `cpb_core_load_record` or `cpb_tool_load_record`
return `CPB_STATUS_RECORD_TOO_NEW`, whose class is unrecoverable: the device needs a newer library,
and there is no way back to an older one once a newer one has written a record.

The records of the core are listed in Appendix A.4. A group member keeps its own group state line,
the line of the host and the signed group state, not the lines of other devices; it holds those only
while it holds the session of the device.

### 5.3. Events and the State Snapshot

`cpb_core_get_state` gives one snapshot of what the core holds: its role, the epoch, the group state
number, the host number, the boot count, whether it is ready and whether it is suspended, and the
number of devices whose sessions it holds. `cpb_core_get_peer` gives each of those devices: whether
it is the host, which way the group state permits transfers, whether it is suspended, its display
name once checked, its boot count, and when the core last accepted a message from it.

The snapshot has a version, `state_version`, that grows by one with every event that changes it,
and every event carries the `state_version` after it. An application that shows the state reads
the snapshot once, then applies the events; an event with a version above the one it holds plus one
means it missed one, and it reads the snapshot again. The events are listed in Appendix A.2.

Two things keep a group member away from another device ([GOALS], goal 8). The group state
certificate may revoke the key of the device (`key_revoked` of `cpb_peer_state`): while it does, the
core neither sends to that device nor takes from it, ends its transfers with
`CPB_TRANSFER_END_PEER_KEY_REVOKED` and returns `CPB_STATUS_PEER_KEY_REVOKED`, and this lasts only
as long as the host keeps the key revocation, as a suspension does;
`CPB_EVENT_KEY_REVOCATION_CHANGED` reports each change. Evidence that the core has received and
checked itself, about the key of a device whose line it holds, refuses that device for good (`key_copied`, `CPB_STATUS_PEER_KEY_COPIED`). The core
takes evidence only about a key whose line it holds, from the device itself or in an evidence packet
of the host, reports it with `CPB_EVENT_COPIED_KEY_EVIDENCE`, passes it to the host and from then on
keeps only a reference to the key ([FORMAT], Sections 7.3 and 9.14).

### 5.4. Signature Requests

A private key may be held outside the library: a device key in a secure element, a TPM or a
security key, or an owner key the same way (`CPB_KEY_EXTERNAL`). The library then never sees the
private key. When it needs a signature, it queues a signature request with the content to sign,
the cipher suite, the message kind the signature is for, and a short English text of the purpose,
from which the application can write the text of a system dialog in the language of the person.
The application answers it later, from any input of the loop, with `cpb_core_supply_signature`, or
with `cpb_core_cancel_signature_request` if the signature will not come, for example because the
person cancelled the dialog. The core goes on with everything else meanwhile; only the message that
waits for the signature waits.

A device signs its session announcements, its addressed session announcements and the
announcements of bootstrapping ([FORMAT], Section 1.3); a new session needs at least one signature,
and every device it exchanges packets with needs one addressed announcement. A device key that asks
a person for every signature would ask at every session and every peer, so a device key SHOULD be
usable without a person present while the device is unlocked. The owner key signs only what the
group owner approves, and MAY ask a person every time.

A request names the key that is to sign, `signing_key`, and its public key, so that an application
that holds several keys outside the library finds the right one: the device key, the owner key of
the current epoch, or the next owner key. The group owner keeps the next owner key apart from the
owner key ([GOALS], System Components). The tool asks it for two signatures only: when the key is
made, for the group closure of the epoch whose next owner key it is, approved in advance, and at the
owner key update that reveals it ([FORMAT], Sections 6.5 and 6.6). From that update on it is the
owner key of the new epoch, and the owner key of the epoch that has ended is erased (Section 8).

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
that it can send a lost packet again; the core refuses a number beyond the declared length and
anything after the packet marked last.

The core holds at most `max_queued_packets` outgoing data packets that the application has not
polled. When the queue is full, `cpb_core_send_data` gives `CPB_STATUS_BLOCKED`. The core reports
`CPB_EVENT_TRANSFER_WRITABLE` when a transfer is opened and whenever the queue has room again after
`CPB_STATUS_BLOCKED`, with the number of packets it takes now and the lowest packet number not yet
sent. So the application gives data only as fast as the transport takes it, as a QUIC sender is
limited by the flow control of its peer [RFC9000], and never holds more than the queue in memory.

A transfer ends before its last packet when the group state changes or either side restarts; the
core reports `CPB_EVENT_TRANSFER_ENDED` with the reason, and the application starts the transfer
again ([GOALS], goal 3).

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

The layer is a Rust library over the core, with the same form in C; it is not part of this version
of the interface.

## 7. Host and Bootstrapping

### 7.1. The Host

A core is the host when the group state it holds names its device as host; the same core then also
issues group state certificates, suspends group members, revokes copied keys, serves owner key
updates and holds admission requests ([FORMAT], Sections 6.7, 8.5, 9.6 and 13.3). The host functions are
`cpb_core_suspend_member`, `cpb_core_cancel_suspension` and `cpb_core_certify_group_state`; on
another core they give `CPB_STATUS_NOT_HOST`. A device that a group state names as host takes that
group state only from the tool, as a full group state, and discards a HostLine that names it as
host ([FORMAT], Section 7.4); it issues the first group state certificate of it at once, before it
answers any session announcement or state request ([FORMAT], Section 6.7). This is also how the
device that an alternate group state names as host becomes the host, once the group owner releases
it (Section 8). A core whose limits cannot hold the group it is named
to host reports `CPB_EVENT_HOST_NEEDS_MEMORY` and issues no group state certificate for that group
state. A group member that takes that group state begins an exchange with devices other than the
host only once it holds the group state certificate from the host ([GOALS], goal 9), so the group
waits, as while a host is unavailable ([GOALS], goal 5).

When the group owner names another host, the tool sends the new group state to the former host too
([FORMAT], Section 11). The core takes it as a group member takes a newer group state, and stops
being the host at once, as D-Bus tells a connection with `NameLost` that it no longer owns a name: it
reports `CPB_EVENT_HOST_LOST`, deletes its host records, bootstraps no device, issues no group state
certificate, and answers every later request of the tool with an empty list. If the group state
names the device, it goes on as a group member, in the epoch it reached; if not, it stops as a
removed device (Section 7.4). A host that takes a HostLine whose group state names another host
stops being the host in the same way ([FORMAT], Section 7.4).

When the host takes the group closure of the group state it hosts, it does not stop ([GOALS],
goal 10; [FORMAT], Section 6.6). It stores `CPB_RECORD_GROUP_CLOSURE`, reports
`CPB_EVENT_GROUP_CLOSED`, and its role in the state snapshot becomes `CPB_ROLE_HOST_AFTER_CLOSURE`.
From then on, also after a restart, it only brings group members that fell behind to the epoch of
the group closure and gives them the group closure. It takes no group state, HostLine or packet
(`CPB_CHECK_GROUP_CLOSED`), and a function that would send a transfer, bootstrap a device or issue a
group state certificate returns `CPB_STATUS_GROUP_CLOSED`. It stops only as any device does, when it
holds evidence that its own key is copied (Section 3.3).

The host answers an owner request only in the epoch it held when it opened the request: an
authorization that does not verify with the owner key of that epoch is discarded with
`CPB_CHECK_OWNER_REQUEST`, so a stolen owner key of an epoch that has ended gets no admission
request from a host that has moved on ([FORMAT], Section 11.3).

### 7.2. Bootstrapping

A bootstrapping code is made by the host or by the new device and is carried to the other side
outside the bus ([FORMAT], Section 8.1). The functions give and take the code as the bytes of its
message; the application shows them as it likes, for example as a QR code or as text to type.

- The host issues a code with `cpb_core_issue_bootstrapping_code`, optionally naming the key of the
  new device, or accepts the code a new device issued with
  `cpb_core_accept_bootstrapping_code`.
- A new device issues its own code with `cpb_core_issue_device_bootstrapping_code` and begins with
  either code and a proposed display name with `cpb_core_start_bootstrapping`.

The new device reports `CPB_EVENT_BOOTSTRAPPED` and waits for a group state that names it; the host
reports `CPB_EVENT_ADMISSION_REQUEST_HELD` and `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED`. The tool takes
the admission requests (Section 8).

The issue, accept and enter functions of the host give each code a number, `code_id`. The host
closes a code when its time passes or its bootstrapping succeeds ([FORMAT], Section 8.1); the
application can close it at once with `cpb_core_revoke_bootstrapping_code`, as when its time passes,
and a bootstrapping begun with it and not yet ended ends as failed. The time a host gives a code is
an upper bound: the code carries no expiry time, so closing it earlier changes nothing for the new
device but the end of its attempt. `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` names the code and the
reason: used, its time passed, a short code failed its checks, or revoked.

### 7.3. Short Bootstrapping Code

A short bootstrapping code is a number that a person reads off a new device, or off its label, and
types on the host ([FORMAT], Section 8.6). `short_code_digits` of `cpb_suite_lengths` gives its
number of digits in a cipher suite; a suite without short codes gives zero, and the functions below
return `CPB_STATUS_NOT_IN_SUITE` there.

- The new device makes the code with `cpb_core_issue_short_code`. The core keeps only the
  registration made from it, as a record, and writes the digits once for the application to show; a
  device whose code is printed gets that record at manufacture.
- A person opens a window on the new device with `cpb_core_open_short_code_window`, for at most
  `CPB_MAX_SHORT_CODE_WINDOW_SECONDS`. The core takes one attempt at a time and, before each, raises
  its count of failed attempts in a record and waits for its confirmation (Section 5.2), so that a
  restart gives no attempt back. Each failure gives `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` with the
  counts. The window closes at its deadline, which comes through the time input (Section 4.2), after
  `CPB_MAX_SHORT_CODE_FAILURES` failed attempts, after `CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW` in a row
  where the suite counts them, on success, at once with `cpb_core_close_short_code_window`, since
  the window lasts at most its time, or at a restart of the device, after which the core starts with
  no window open ([FORMAT], Section 8.6); `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` gives
  the reason. Closing the window early sets back no count of failed attempts.
  A code that the suite spends after its failed attempts (`CPB_SHORT_CODE_SPENT`) is not taken again:
  a device that shows its code issues a new one, and a device whose code is printed is bootstrapped
  with a code of Section 7.2.
- The host takes the digits a person typed with `cpb_core_enter_short_code`, for one bootstrapping
  and a limited time, and closes the code after the failed checks the format allows.

The bootstrapping then goes on as with any code, with the same events (Section 7.2).

### 7.4. Removal from the Group

A device that the group owner has removed learns it from the host of the group: the host answers its
session announcement, the device shows its line of the group state it holds, and the host gives it a
HostLine whose later group state does not name its key, with the proof that its key is absent
([FORMAT], Sections 7.4 and 7.6). The core makes and takes these messages itself, with
`CPB_DESTINATION_REPLY` on the host's side, since the host holds no session of that device. The
HostLine has no signature of its own, so the device takes it whoever delivers it. A group member also learns its removal from a group state update
packet whose group state does not name it and that carries the proof that its key is absent
([FORMAT], Section 9.7), and a former host from the group state the tool sends it (Section 7.1).
After a removal that it has checked in any of these ways, the core stores
`CPB_RECORD_REMOVED`, reports `CPB_EVENT_STOPPED` with the reason `CPB_STOP_REMOVED`, and takes no
further step in the group, also after a restart; every function that would act in the group returns
`CPB_STATUS_STOPPED` ([GOALS], goal 2). The device comes back only by bootstrapping with a new
device key.

## 8. The Group Owner's Tool

The tool is a separate object, `cpb_tool`, in the same header and library; a build MAY leave it out
(Section 2.7). It works as the core does: memory from the application (Section 2.2), records with
confirmation (Section 5.2), messages to send and to receive, events and log records, and an owner
key held in the library or outside it (Section 5.4).

| Task | Functions |
| --- | --- |
| Create the group | `cpb_tool_create_group`; the cipher suite and the Group cross outside the bus to the device that hosts the first group state, which takes them with `cpb_core_bind_group` ([GOALS], assumption 9) |
| Change the group state | `cpb_tool_draft_begin`, `cpb_tool_draft_add_member`, `cpb_tool_draft_remove_member`, `cpb_tool_draft_find_member`, `cpb_tool_draft_set_permissions`, `cpb_tool_draft_set_host`, `cpb_tool_draft_set_session_lifetime`, `cpb_tool_draft_set_group_name`, `cpb_tool_approve_draft` |
| Hold the owner keys outside the library | `cpb_tool_set_external_owner_keys` before the group is created, `cpb_tool_set_external_next_owner_key` before each owner key update (Section 5.4) |
| Change the owner key | `cpb_tool_update_owner_key` ([GOALS], goal 10) |
| Erase the owner key of an epoch that has ended, when it is held outside the library | `cpb_tool_poll_key_erasure`, `cpb_tool_confirm_key_erasure` ([FORMAT], Section 11) |
| Release the alternate group state when the host is lost | `cpb_tool_release_alternate_group_state`, with the alternate group state approved in advance ([GOALS], goal 10; [FORMAT], Section 6.1) |
| Close the group | `cpb_tool_close_group`, with the group closure approved in advance ([GOALS], goal 10) |
| Give back the owner key updates the tool asks for | `cpb_tool_give_owner_key_update`, after `CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED` ([FORMAT], Section 11) |
| Exchange with the host | `cpb_tool_request_admission_requests`, `cpb_tool_receive`, `cpb_tool_poll_transmit` ([FORMAT], Section 11) |

Once an owner key update is confirmed, the tool erases the owner key of the epoch that has ended in
every copy the bus holds ([GOALS], goal 10; [FORMAT], Section 11). A key held in the library is
erased at once: the tool replaces `CPB_RECORD_OWNER_KEY` with the key the update revealed, and the
application erases the earlier copy (Section 5.2). For a key held outside the library the tool queues
a key erasure request; the application deletes the key with the command of its key store and
answers with `cpb_tool_confirm_key_erasure`. A store that cannot delete a key is answered with
`CPB_STATUS_KEY_NOT_ERASED`: the tool then reports `CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED`, whose
status has the class "a person has to act", so that the group owner deletes the key there or keeps
the store safe. Copies the group owner keeps outside the bus are not the bus's to erase.

Any group member can be made the host ([GOALS], goal 10). When the group state names a host other
than the host before it, `cpb_tool_approve_draft` also seals it, with the owner key updates from the
former host's epoch on, to the session of the former host (Section 7.1); it asks the application
for those updates with `CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED`. When the application gives
`cpb_tool_draft_set_host` the limit of the device and the draft has more group members, the draft is
still changed and the function returns `CPB_STATUS_HOST_MAY_LACK_MEMORY`, whose class is "a person
has to act", so that a person confirms or names another host (Section 7.1).

An alternate group state names another host and is approved in advance, as the group closure is
([GOALS], Group Life Cycle, step 1; [FORMAT], Section 6.1). `cpb_tool_draft_begin` with
`CPB_DRAFT_ALTERNATE` begins it from the current group state N, and `cpb_tool_approve_draft` signs it
under N + 1 and keeps it as `CPB_RECORD_TOOL_GROUP_STATE` with index 1; the tool sends it to no
device. When the host is lost, the group owner releases it with
`cpb_tool_release_alternate_group_state`: the tool makes it its current group state and seals it to
the device it names as host and to the former host, as for any group state that names another
host, and that device takes it at once and becomes the host (Section 7.1). The next group state
takes the number N + 2, whether or not an alternate group state was approved; once it is approved,
and once an owner key update begins a new epoch, the tool deletes the alternate group state it kept,
which no device would take any more. The tool keeps one alternate group state at a time and signs
no second one under the same number. Since records are written one by one, the tool writes the
released group state with index 0 before it deletes the record with index 1; an alternate group
state it loads that is not later than its current one, it deletes.

The owner key update follows pre-rotation: each Group names the hash of the next owner key, and
`cpb_tool_update_owner_key` makes a new next owner key, has the next owner key sign the update that
reveals it and names the hash of the new one, and signs with the new next owner key the group
closure of the new epoch in advance ([FORMAT], Sections 6.5 and 6.6). `cpb_tool_create_group` does
the same for epoch 0. A group closure is therefore always approved in advance, and the tool only sends it
when the group owner closes the group; the owner key of an epoch signs neither an update nor a
closure, so a stolen owner key of the current epoch cannot end the group or move it.
`cpb_tool_close_group` queues the group closure for the host and for all devices, with the owner key
updates from epoch 0, so that group members of earlier epochs pass the epochs they missed; anyone may
deliver them ([FORMAT], Section 6.6).

A draft sets permissions for a range of receiver lines at once; the tool writes each set of line
numbers in the shortest of its forms. The tool keeps every owner key update from epoch 0 as a record
and checks them, when the application gives them back (`cpb_tool_give_owner_key_update`) to send
them to a former host or with the group closure, against a hash it keeps; it does not load them at
start.

The bootstrapping code is made by the host or the new device, not by the tool: its code secret is
known only to those two ([FORMAT], Section 8.1).

## 9. Errors and Diagnostics

### 9.1. Status Codes and Their Classes

Every function that can fail returns a `cpb_status`. The codes are listed in Appendix A.5; their
values never change within a major version. `cpb_status_class` gives what the application can do
about a status; Appendix A.5 gives the class of every status:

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
record, and `cpb_core_last_error` gives the record of the last call that failed. A log record holds
the status, the check of the specification involved (Appendix A.6) and the section of the document
that states it, the message kind and packet kind, the device, the transfer and packet numbers, the
code of the platform underneath, the time, the diagnostics mode, and the place in the source of
the library that made it (`source_location`). It holds no key, no payload and
no display name. An unexpected failure is never reported as a bare general error: its record always
names the cause.

### 9.3. Debug and Release

`cpb_describe_log_record` writes a description of a log record for people.

- **Release mode.** The description is the short message of the status. The cause is only in the
  log record, which the application writes to its log.
- **Debug mode.** The description shows the message and under it the cause: the status by name and
  number, the check, the section, the numbers involved and the code underneath. The core also queues
  a log record for each step, at level `CPB_LOG_DEBUG`.

The mode follows the build of the library by default (`CPB_DIAGNOSTICS_FOLLOW_BUILD`): debug in a
debug build, release in a release build. `cpb_core_set_diagnostics_mode` and
`cpb_tool_set_diagnostics_mode` are the one way to override it, at any time, so that a release build
can show the cause when an error needs to be understood. An application SHOULD connect them to one
obvious setting of its own, such as an environment variable or a hidden option.

## 10. Limits

The limits of the message format are constants of the header, derived from the message format and
checked against it ([FORMAT], Section 13; Appendix A.7). The limits of an object are fields of its
configuration, `cpb_core_limits` and `cpb_tool_config`: how many devices' sessions, open transfers
(sent and received together, Section 6.1), queued outputs and log records it holds, how many packet numbers it remembers per transfer, and for
a host how many group members, earlier epochs, owner key updates and admission requests. The memory
of the object follows from them (Section 2.2). `CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES` is the number of
owner key updates a host keeps unless the build chooses otherwise ([FORMAT], Section 13.3).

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
recovery of the group owner's keys, and a device leaving the group by its own choice. The group
owner's tool is where an application changes who is in the group and who may send to whom.

## 12. Security Considerations

The interface keeps the guarantees of the bus only if the application gives the core what it asks
for and does what the core says; this section lists where an application can break them.

- **Records.** A record that is confirmed but not written, or written but lost, can make a device
  accept an older group state or reuse a boot count ([GOALS], assumptions 4 to 6). An application
  MUST confirm a record only after it is in nonvolatile memory, and MUST give back at start exactly
  the records it holds.
- **Time.** The time controls session lifetimes and the life of bootstrapping codes. A clock that
  goes back lets a session live longer. An application MUST give a monotonic time.
- **Randomness.** Every key and random value comes from the random seed (Section 2.5), so the
  application answers only for the first one: it MUST give the bytes for it from a random source
  suited for keys, MUST NOT give two devices the same random seed, and MUST NOT keep a copy of one
  outside the device ([GOALS], assumption 10). An application with a random source on the device
  SHOULD give its bytes at each startup; in a startup in which it gives none, the device is, for
  that startup, a device without a random number generator of its own. Such a device
  pays the cost the goals state: "An attacker that has once copied the nonvolatile memory of a
  device without a random number generator of its own computes every key and random value that
  the device makes from its next startup on, and so reads the device's exchanges without sending
  anything; the detection of copied keys does not see this" ([GOALS], Attacker and Assumptions).
- **Lent bytes.** A pointer kept past the next call into the object reads bytes that the library
  has replaced (Section 2.6).
- **End of a core.** Memory of a core or a tool that is freed without `cpb_core_wipe` or
  `cpb_tool_wipe` still holds the keys of the device until it is written over (Section 3.4).
- **Secret records.** A record with `secret` set holds a private key or a random seed in the clear
  (Section 5.2).
- **Backups.** A record copied to another device or restored from a backup makes the device's key
  look copied, and the device stops (Section 5.2). An application MUST keep records on the device.
- **Next owner key.** A stolen next owner key gives the attacker control of the whole group
  ([GOALS], assumption 1). The application SHOULD keep it where the owner key of the current epoch is
  not, for example in another key store.
- **Owner keys of ended epochs.** A stolen owner key of an epoch the group has left gives the
  attacker the group members still in that epoch ([GOALS], Attacker and Assumptions). The tool
  erases it in every copy the bus holds (Section 8). Copies the group owner keeps outside the bus
  carry this risk; the bus does not erase them.
- **Alternate group state.** Whoever obtains the alternate group state the tool keeps (Section 8)
  can deliver it to the group members before the group owner releases it; the group then waits
  until the group owner releases it or approves the next group state ([FORMAT], Section 15).
- **External keys.** A key store that signs any content without the application asking lets anyone
  who reaches it act as the device. The adapter MUST sign only content from a signature request.
- **Log records.** Log records hold no keys or payloads, but they show which devices talk and when;
  an application SHOULD treat its log as personal data.
- **Transport.** The transport and every path are under the control of the attacker ([FORMAT],
  Section 12); nothing in the interface trusts a transport address.

## 13. Traceability

The table `docs/spec/api-trace.toml` connects the interface to the documents and models of the bus.
It has a row for every step of the honest parties of the bus model, every rule of the honest
parties of the key model, every message kind and packet kind, every row of the tables of format
Sections 1.3 and 9.4, every sentence of the Goals that names the application or a report, some rules
of the message format, and every rule of this document that the interface itself adds. Each row
names the elements of the interface by which an application drives or observes its item; steps and
rules of the attacker are listed with a reason. `check_api.py` checks that every source has its
rows, that every element a row names exists, and that every function, event, record and destination
of the interface is named by a row. Appendix A.8 gives the number of rows.

## 14. References

### 14.1. Normative References

- [FORMAT] "Ciphered Private Bus: Message Format", [format.md](format.md).
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.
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
| `cpb_status_class` | Common definitions | any | What the application can do about a status. The class of a status never changes within a major version of the interface. |
| `cpb_status_text` | Common definitions | any | A short polite message for a status, as static English text, for people. |
| `cpb_describe_log_record` | Common definitions | any | Writes a description of a log record for people, NUL-terminated. In release mode it is the short message of the status; in debug mode the cause follows under it: status, check, section and underlying code. |
| `cpb_core_memory_size` | The CPB logical device | one | Computes the memory a core with this configuration needs. The application allocates it, aligned to CPB_MEMORY_ALIGNMENT, and keeps it for the life of the core. |
| `cpb_core_init` | The CPB logical device | one | Makes a core in the given memory. The core holds nothing of a group yet; the application loads its records and starts a session. |
| `cpb_core_wipe` | The CPB logical device | one | Overwrites with zeros everything the core holds in the memory given to cpb_core_init: keys, secrets, sessions and the state of its random generator, with writes the compiler may not remove. It leaves only a mark, by which every later call on the core returns CPB_STATUS_WRONG_STATE; the application may then free or reuse the memory. The records in nonvolatile memory are the application's, which deletes them itself. |
| `cpb_core_set_diagnostics_mode` | The CPB logical device | one | Chooses how much of the cause an error description shows. The default follows the build of the library; this call is the one way to override it, at any time. |
| `cpb_core_add_entropy` | The CPB logical device | one | Gives the core random bytes from the platform's random source. The core takes them as additional input to its generators (HMAC_DRBG, NIST SP 800-90A): they only add to its random seed, and a core that holds none makes its first one from CPB_MIN_ENTROPY_LENGTH of them. May be called at any time to add more (format 15). |
| `cpb_core_load_record` | The CPB logical device | one | Gives back one part of a record the core asked to store before. Called after init and before cpb_core_start_session, once for every record the application holds, parts in order. A record of an earlier form is read as it is; one of a later form than the library reads gives CPB_STATUS_RECORD_TOO_NEW (api.md 5.2). |
| `cpb_core_generate_device_key` | The CPB logical device | one | Makes the key pair of the device for a cipher suite and queues it as a record. For a device whose key is in the core and that has none yet. |
| `cpb_core_set_external_device_key` | The CPB logical device | one | Gives the public key of a device key held outside the core (CPB_KEY_EXTERNAL). |
| `cpb_core_get_device_key` | The CPB logical device | one | Copies the public key of the device, for the group owner at the creation of a group (format 11.1). |
| `cpb_core_bind_group` | The CPB logical device | one | Takes the cipher suite and the Group that the group owner gives, outside the bus, to the device that hosts the first group state (assumption 9). The core keeps them as CPB_RECORD_GROUP and waits for the full group state from the tool, also after a restart, when the tool seals it to the new session (format 11.1). |
| `cpb_core_start_session` | The CPB logical device | one | Ends the current session, if any, and begins a new one: raises the boot count and, if this startup has not yet done so, makes a new random seed, queues both as one record, and announces the session once the application confirms the record (format 15). Called at every start, and when the application ends a session early. |
| `cpb_core_set_session_lifetime` | The CPB logical device | one | Shortens the session lifetime below the maximum of the group state (goal 8). The lower of the two holds. |
| `cpb_core_receive` | The CPB logical device | one | Gives the core one part of a bus message that the transport delivered whole (format 12). A message the application holds whole is one part with offset 0. A long one, such as a full group state or a HostLine, may come in parts in order; the core reads it as a stream (format 13.3). |
| `cpb_core_handle_timeout` | The CPB logical device | one | Tells the core the time, when the deadline it gave has come: a session lifetime ends, a bootstrapping code closes. |
| `cpb_core_poll_deadline` | The CPB logical device | one | Gives the time at which the application calls cpb_core_handle_timeout, or CPB_STATUS_EMPTY if there is none. |
| `cpb_core_poll_transmit` | The CPB logical device | one | Gives the next part of a message to send, or CPB_STATUS_EMPTY. A message that waits for a record to be confirmed is not given before the confirmation. |
| `cpb_core_poll_store` | The CPB logical device | one | Gives the next part of a record to write, or a record to delete, or CPB_STATUS_EMPTY. |
| `cpb_core_confirm_store` | The CPB logical device | one | Tells the core that a record is in nonvolatile memory, or that writing it failed. Only then does the core send what depends on it (assumptions 4, 5 and 6). |
| `cpb_core_poll_event` | The CPB logical device | one | Gives the next event for the application, or CPB_STATUS_EMPTY. |
| `cpb_core_poll_log` | The CPB logical device | one | Gives the next log record, or CPB_STATUS_EMPTY. |
| `cpb_core_last_error` | The CPB logical device | one | Copies the log record of the last call that failed, for the application to show with cpb_describe_log_record; CPB_STATUS_EMPTY if none failed. |
| `cpb_core_poll_signature_request` | The CPB logical device | one | Gives the next content to sign with a device key held outside the core, or CPB_STATUS_EMPTY. |
| `cpb_core_supply_signature` | The CPB logical device | one | Gives the signature for a request; the message that waits for it is then queued. |
| `cpb_core_cancel_signature_request` | The CPB logical device | one | Tells the core that the signature for a request will not come, for example because the person cancelled the dialog of the platform. The core drops the message that waited for it and queues a log record with CPB_STATUS_SIGNATURE_CANCELLED; a session that waited for its announcement stays unannounced until cpb_core_start_session. |
| `cpb_core_get_state` | The CPB logical device | one | Copies the snapshot of what the core holds: role, epoch, numbers, readiness, and its state_version, the number of the last event it includes. |
| `cpb_core_get_peer` | The CPB logical device | one | Copies what the core holds about one device whose session it holds, by position from 0 to peer_count - 1 of cpb_core_state. |
| `cpb_core_get_peer_address` | The CPB logical device | one | Copies one transport address from which the core accepted a message of a device, most recent first, and when. A device keeps one session over every address; the application chooses which to send on. |
| `cpb_core_open_transfer` | The CPB logical device | one | Begins a transfer to a receiver with a setup packet that states its length and application protocol (goals 3 and 4). Allowed only to a receiver the group state permits, while the device is ready and not suspended. The transfer takes a place among max_open_transfers until it ends, its last packet is sent, or the application cancels it (cpb_core_cancel_transfer); with no place free it returns CPB_STATUS_CAPACITY. |
| `cpb_core_send_data` | The CPB logical device | one | Sends one data packet of a transfer the core opened. The application chooses the packet number, so it can send a lost packet again; the core refuses a number beyond the declared length and anything after the packet marked last. When its queue is full it returns CPB_STATUS_BLOCKED and later reports CPB_EVENT_TRANSFER_WRITABLE. |
| `cpb_core_cancel_transfer` | The CPB logical device | one | Sender: forgets a transfer it opened and has not ended, with its queued data packets, and frees its place among the open transfers. Nothing is sent: the receiver keeps the transfer until it forgets it (goal 4) or the transfer ends (goal 3). Later calls of cpb_core_send_data for it return CPB_STATUS_UNKNOWN_TRANSFER. |
| `cpb_core_set_receive_limit` | The CPB logical device | one | Sets how many data packets the core accepts in a transfer of one application protocol (goal 4). The limit of a transfer is fixed when its setup packet is accepted. |
| `cpb_core_forget_transfers` | The CPB logical device | one | Raises the threshold of transfer numbers of one sender and drops its transfers at or below it (goal 4). |
| `cpb_core_forget_packets` | The CPB logical device | one | Raises the threshold of packet numbers of one received transfer and drops what it remembers at or below it (goal 4). |
| `cpb_core_suspend_member` | The CPB logical device | one | Host: suspends another group member's outgoing transfers, issues a new group state certificate and sends it (goal 9). |
| `cpb_core_cancel_suspension` | The CPB logical device | one | Host: cancels a suspension, issues a new group state certificate and sends it (goal 9). |
| `cpb_core_certify_group_state` | The CPB logical device | one | Host: issues a group state certificate again for the group state it holds, with the suspensions and key revocations in force, under the next host number, and sends it to the sessions it holds (format 6.7, 9.6). |
| `cpb_core_issue_bootstrapping_code` | The CPB logical device | one | Host: makes a bootstrapping code for one new device, optionally naming its key, valid for a limited time, and writes it for the application to carry to the new device outside the bus (format 8.1). |
| `cpb_core_accept_bootstrapping_code` | The CPB logical device | one | Host: takes a bootstrapping code that a new device issued and that reached the host outside the bus, and keeps it open for a limited time (format 8.1). |
| `cpb_core_issue_device_bootstrapping_code` | The CPB logical device | one | New device: makes a bootstrapping code that names this device, for the application to carry to the host outside the bus (format 8.1). |
| `cpb_core_start_bootstrapping` | The CPB logical device | one | New device: begins bootstrapping with a bootstrapping code, either one the host issued or the one this device issued, and sends the new device announcement (format 8.2). The proposed display name goes to the host in the bootstrap acknowledgement. |
| `cpb_core_issue_short_code` | The CPB logical device | one | New device: makes a short bootstrapping code at random, keeps only its registration as a record, and writes the digits for the application to show once; the core does not keep them (format 8.6). A device whose code is printed instead gets its registration record at manufacture. CPB_STATUS_NOT_IN_SUITE in a suite without short codes. |
| `cpb_core_open_short_code_window` | The CPB logical device | one | New device: a person opens a window for the short bootstrapping code, for at most CPB_MAX_SHORT_CODE_WINDOW_SECONDS; the core announces itself with ShortCodeAnnouncement and takes one attempt at a time. Before each attempt it raises its count of failed attempts in a record and waits for the confirmation. The window closes by its deadline (cpb_core_poll_deadline), by the limits of failed attempts, on success, by cpb_core_close_short_code_window, or at a restart, after which the core starts with no window open; opening it sets back the count the format lets a person set back (format 8.6). |
| `cpb_core_close_short_code_window` | The CPB logical device | one | New device: closes the open window for the short bootstrapping code at once, as at its deadline; an attempt in progress ends as failed. The counts of failed attempts stay as they are. The core reports CPB_EVENT_SHORT_CODE_WINDOW_CLOSED with CPB_SHORT_CODE_CLOSED_EARLY (format 8.6). |
| `cpb_core_enter_short_code` | The CPB logical device | one | Host: takes the digits of a short bootstrapping code that a person typed, for one bootstrapping and a limited time, and answers the next ShortCodeAnnouncement with them. It closes the code after CPB_MAX_SHORT_CODE_FAILURES failed checks, and in suite 0x0005 also after CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW in a row, until a person types it again (format 8.6). |
| `cpb_core_revoke_bootstrapping_code` | The CPB logical device | one | Host: closes an open bootstrapping code at once, as when its time passes; a bootstrapping begun with it and not yet ended ends as failed. The core reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_REVOKED (format 8.1, 8.6). |
| `cpb_tool_memory_size` | The group owner's tool | one | Computes the memory a tool with this configuration needs. |
| `cpb_tool_init` | The group owner's tool | one | Makes a tool in the given memory. |
| `cpb_tool_wipe` | The group owner's tool | one | As cpb_core_wipe, for the tool: overwrites the owner keys held in the library, its drafts and the state of its random generator, and leaves a mark by which every later call returns CPB_STATUS_WRONG_STATE. |
| `cpb_tool_set_diagnostics_mode` | The group owner's tool | one | As cpb_core_set_diagnostics_mode, for the tool. |
| `cpb_tool_add_entropy` | The group owner's tool | one | As cpb_core_add_entropy, for the tool. |
| `cpb_tool_load_record` | The group owner's tool | one | As cpb_core_load_record, for the tool. Owner key updates (CPB_RECORD_TOOL_OWNER_KEY_UPDATE) are not loaded at start; the application gives them only when the tool asks (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED). |
| `cpb_tool_set_external_owner_keys` | The group owner's tool | one | For owner keys held outside the library (CPB_KEY_EXTERNAL), before cpb_tool_create_group: gives the public owner key of epoch 0 and the public next owner key, which the application keeps apart from it (format 6.5). |
| `cpb_tool_set_external_next_owner_key` | The group owner's tool | one | For owner keys held outside the library, before cpb_tool_update_owner_key: gives the public key of the new next owner key, the one after the key the update reveals (format 6.5). |
| `cpb_tool_poll_signature_request` | The group owner's tool | one | As cpb_core_poll_signature_request, for an owner key held outside the library. |
| `cpb_tool_supply_signature` | The group owner's tool | one | As cpb_core_supply_signature, for the tool. |
| `cpb_tool_cancel_signature_request` | The group owner's tool | one | As cpb_core_cancel_signature_request, for the tool: the approval or update that waited for the signature is not made. |
| `cpb_tool_poll_key_erasure` | The group owner's tool | one | Gives the next request to delete an owner key held outside the library from its key store, after the owner key update that ended its epoch is confirmed (format 11). Copies kept outside the bus are not the library's to ask for. |
| `cpb_tool_confirm_key_erasure` | The group owner's tool | one | Answers a key erasure request. With CPB_STATUS_KEY_NOT_ERASED the tool queues CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED and a log record, so that the group owner learns which key is still there; it asks no more for that key. |
| `cpb_tool_create_group` | The group owner's tool | one | Creates the group: makes the owner key of epoch 0 and the next owner key, or takes the external ones, signs with the next owner key the group closure of epoch 0 in advance and keeps it as a record, and takes the public key of the device that will host the first group state, which reached the group owner outside the bus (assumption 9). The first group state is then a draft that names that device as host. |
| `cpb_tool_get_group` | The group owner's tool | one | Copies the cipher suite and the Group, for the application to carry to the first host outside the bus (cpb_core_bind_group). |
| `cpb_tool_draft_begin` | The group owner's tool | one | Begins a draft of a group state from the current one: the same lines, host, permissions, display names and session lifetime. |
| `cpb_tool_draft_add_member` | The group owner's tool | one | Adds a line for a device, with its display name, after the last line. Devices added one after another stand in adjacent lines, so a role is a range of lines. |
| `cpb_tool_draft_remove_member` | The group owner's tool | one | Removes the line of a device, with every permission to it and from it. The lines after it move up by one. |
| `cpb_tool_draft_find_member` | The group owner's tool | one | Gives the line index of a device in the draft. |
| `cpb_tool_draft_set_permissions` | The group owner's tool | one | Allows or forbids one sender to send transfers to a range of receivers, given by the first line and the number of lines (goal 7). The format writes each set in its shortest form. |
| `cpb_tool_draft_set_host` | The group owner's tool | one | Names the host of the draft (goal 10: any group member can be made the host). If the application gives the device's limit and the draft has more group members, the draft is still changed and the function returns CPB_STATUS_HOST_MAY_LACK_MEMORY, so that a person decides. |
| `cpb_tool_draft_set_session_lifetime` | The group owner's tool | one | Sets the maximum session lifetime of the group (goal 8). |
| `cpb_tool_draft_set_group_name` | The group owner's tool | one | Sets the display name of the group (goal 2). |
| `cpb_tool_approve_draft` | The group owner's tool | one | Approves the draft and signs it: a next group state under the number two above the current one, and an alternate group state, which must name another host, under the number next above it (format 6.1). The tool queues it as a record. Once the record is confirmed it seals a next group state to the session of its host and deletes the alternate group state it kept, which no device would take any more; an alternate group state it only keeps, and sends when the group owner releases it (cpb_tool_release_alternate_group_state). An alternate group state while one is kept under the same number, or one that names the current host, gives CPB_STATUS_WRONG_STATE. When a group state the tool sends names a host other than the host of the group state before it, the tool also seals it, with the owner key updates from the former host's epoch on, to the session of the former host; it asks the application for those updates (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED) (format 11). |
| `cpb_tool_update_owner_key` | The group owner's tool | one | Moves the group to the next owner key by pre-rotation: makes a new next owner key, or takes the external one, has the next owner key sign the owner key update that reveals it and names the hash of the new next owner key, signs with the new next owner key the group closure of the new epoch in advance, and sends the update to the host. The old owner key takes no part. Once the update is confirmed, the tool erases the owner key of the epoch that has ended: in the library at once, by rewriting CPB_RECORD_OWNER_KEY with the key the update revealed; held outside, by a key erasure request (cpb_tool_poll_key_erasure). The update changes neither the host, nor the group members, nor the permissions (goal 10, format 6.5, 6.6). |
| `cpb_tool_close_group` | The group owner's tool | one | Closes the group: queues the group closure of the current epoch, approved in advance with the next owner key, for the host and for all devices; anyone may deliver it (goal 10, format 6.6). The tool also asks for the owner key updates from epoch 0 (CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED) and queues them for all devices with it, so that group members of earlier epochs can pass the epochs they missed. |
| `cpb_tool_release_alternate_group_state` | The group owner's tool | one | Releases the alternate group state the tool keeps, when the host is lost (goal 10, format 6.1). It needs no signature: the group owner signed it when approving it. The tool makes it its current group state, by writing it as CPB_RECORD_TOOL_GROUP_STATE with index 0 and then deleting the record with index 1, and once the record is confirmed seals it to the session of the device it names as host and, with the owner key updates from the former host's epoch on, to the session of the former host, as for any group state that names another host (format 11). The next group state then takes the number two above it. Without an alternate group state kept, or after cpb_tool_close_group, it returns CPB_STATUS_WRONG_STATE. |
| `cpb_tool_give_owner_key_update` | The group owner's tool | one | Gives back one owner key update the tool asked for, as the record it asked to store, in the order of the epochs. The tool checks it against its own hash of the list and queues it for the former host or with the group closure (format 11). |
| `cpb_tool_request_admission_requests` | The group owner's tool | one | Asks the host for the admission requests it holds, with an owner request authorization bound to the request (format 11.3). |
| `cpb_tool_receive` | The group owner's tool | one | Gives the tool a message: a session announcement of the host, to which it seals its requests (format 11.1), or a host response (format 11.4). |
| `cpb_tool_poll_transmit` | The group owner's tool | one | As cpb_core_poll_transmit, for the tool. |
| `cpb_tool_poll_store` | The group owner's tool | one | As cpb_core_poll_store, for the tool. |
| `cpb_tool_confirm_store` | The group owner's tool | one | As cpb_core_confirm_store, for the tool. The tool sends nothing it approved before the record of its number is confirmed (assumption 1: the group owner does not forget the last group state number). |
| `cpb_tool_poll_event` | The group owner's tool | one | Gives the next event of the tool, or CPB_STATUS_EMPTY. |
| `cpb_tool_poll_log` | The group owner's tool | one | As cpb_core_poll_log, for the tool. |
| `cpb_tool_last_error` | The group owner's tool | one | As cpb_core_last_error, for the tool. |

### A.2. Events of the Core

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_EVENT_SESSION_STARTED` | 0 | A new session began and was announced; transfers of the previous session ended. |
| `CPB_EVENT_READY` | 1 | The core holds a group state certificate in this session and may send transfers (goal 9). |
| `CPB_EVENT_GROUP_STATE_ACCEPTED` | 2 | The core accepted a newer group state: number, epoch, role, own display name and the group's display name. |
| `CPB_EVENT_EPOCH_CHANGED` | 3 | The core moved to the next epoch by an owner key update (goal 10). |
| `CPB_EVENT_PEER_SESSION_STARTED` | 4 | A session of a device linked by a permission, or of the host, is now held; transfers with it can begin. |
| `CPB_EVENT_PEER_DISPLAY_NAME` | 5 | The display name of a device the core exchanges packets with, checked against the hash in its line. |
| `CPB_EVENT_TRANSFER_OPENED` | 6 | A setup packet was accepted: sender, transfer number, length and application protocol (goal 3). |
| `CPB_EVENT_PACKET_ACCEPTED` | 7 | A data packet was accepted: packet number, end-of-transfer flag and payload (goal 3). |
| `CPB_EVENT_TRANSFER_ENDED` | 8 | A transfer ended before its last packet; the application starts it again (goal 3). |
| `CPB_EVENT_SUSPENSION_CHANGED` | 9 | A group state certificate suspended or released a group member, this device included (goal 9). |
| `CPB_EVENT_COPIED_KEY_EVIDENCE` | 10 | The core took and checked evidence that the key of its host or of a device it exchanges packets with is copied, passed it to the host and keeps only a reference: it deals with that device no more (goal 8, format 7.3). |
| `CPB_EVENT_STOPPED` | 11 | The core takes no further step in this group; the reason says why, among them that the group owner removed it (goals 2, 8 and 10). |
| `CPB_EVENT_KEY_DROPPED` | 12 | A packet key reached its limit of failed packets and was dropped (format 9.10). |
| `CPB_EVENT_BOOTSTRAPPED` | 13 | New device: bootstrapping succeeded; the device knows the group and waits for a group state that names it (goal 2). |
| `CPB_EVENT_ADMISSION_REQUEST_HELD` | 14 | Host: a new device was bootstrapped and its admission request waits for the tool (format 8.5). |
| `CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED` | 15 | Host: a bootstrapping code closed; the detail names the code and says why: used, its time passed, a short code failed its checks, or the application revoked it (format 8.1, 8.6). |
| `CPB_EVENT_HOST_NEEDS_MEMORY` | 16 | A group state names this device as host, and its limits cannot hold the group. The core does not certify that group state, so no group member accepts it (goal 2) and the group stays on the earlier one, as while a host is unavailable (goal 5). |
| `CPB_EVENT_KEY_REVOCATION_CHANGED` | 18 | A group state certificate revoked the key of another device or no longer revokes it: while it is revoked, the core deals with that device as with a suspended one (goal 8, format 6.7). |
| `CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED` | 19 | New device: an attempt with its short bootstrapping code failed; the detail gives the counts (format 8.6). |
| `CPB_EVENT_SHORT_CODE_WINDOW_CLOSED` | 20 | New device: the window for its short bootstrapping code closed; the detail says why (format 8.6). |
| `CPB_EVENT_HOST_LOST` | 21 | Former host: the tool sent a newer group state that names another host, or the core took a HostLine whose group state names another host (format 7.4), and the core stopped being the host at once, as D-Bus tells a connection with NameLost. It bootstraps no device, issues no group state certificate, and answers the tool with an empty list. If the group state names the device, the core goes on as a group member; if not, CPB_EVENT_STOPPED follows with CPB_STOP_REMOVED (format 11). |
| `CPB_EVENT_GROUP_CLOSED` | 22 | Host: the core took the group closure of the group state it hosts. It does not stop: from then on, also after a restart, it only brings group members that fell behind to the epoch of the group closure and gives them the group closure; it takes no group state, HostLine or packet, and every function that would send a transfer, bootstrap a device or issue a group state certificate returns CPB_STATUS_GROUP_CLOSED (goal 10, format 6.6). |
| `CPB_EVENT_TRANSFER_WRITABLE` | 17 | The core can take more data packets of an outgoing transfer: after it was opened, and after CPB_STATUS_BLOCKED once the queue has room (flow control as in QUIC). |

### A.3. Events of the Tool

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_TOOL_EVENT_GROUP_STATE_APPROVED` | 0 | The draft was approved and signed; its owner request waits for the host's session, or, for an alternate group state, for its release. |
| `CPB_TOOL_EVENT_EPOCH_STARTED` | 1 | An owner key update was approved and confirmed; a new epoch began. |
| `CPB_TOOL_EVENT_REQUEST_ANSWERED` | 2 | The host answered an owner request (format 11.4). |
| `CPB_TOOL_EVENT_ADMISSION_REQUEST` | 3 | The host gave the tool a device it bootstrapped (format 8.5). |
| `CPB_TOOL_EVENT_GROUP_CLOSURE_READY` | 4 | The group closure approved in advance is queued for the host and for all devices. |
| `CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED` | 6 | The tool needs the owner key updates from the epoch in the event up to the current one, to send them to a former host or with the group closure: the application gives them back with cpb_tool_give_owner_key_update, in order (format 11). |
| `CPB_TOOL_EVENT_OWNER_KEY_NOT_ERASED` | 5 | The owner key of the epoch in the event, which has ended, could not be erased from its external store (CPB_STATUS_KEY_NOT_ERASED). The application tells the group owner (format 11). |

### A.4. Records

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_RECORD_DEVICE_KEY` | 1 | The private and public key of the device (assumption 3). |
| `CPB_RECORD_BOOT_COUNT_AND_SEED` | 2 | The boot count and the random seed, the state of the generator from which each startup seeds its own (assumptions 4, 5 and 10, format 7.3 and 15). Secret. Written with the next boot count before the session is announced, and with the same boot count when the core needs a random value earlier in a startup. |
| `CPB_RECORD_GROUP` | 3 | The cipher suite and the Group (owner key and epoch) the device holds (format 13.3). |
| `CPB_RECORD_GROUP_STATE` | 4 | The signed group state last accepted (assumptions 5 and 6). |
| `CPB_RECORD_OWN_LINE` | 5 | The device's own line of that group state, with its display name and salt. |
| `CPB_RECORD_HOST_LINE` | 6 | The line of the host of that group state. |
| `CPB_RECORD_CERTIFICATE_NUMBER` | 7 | The host number and the hash of the last group state certificate accepted (assumption 5, format 6.7). |
| `CPB_RECORD_SHOWN_GROUP_STATE` | 8 | The number of the group state the device was shown in bootstrapping (goal 2). |
| `CPB_RECORD_COPIED_KEY_EVIDENCE` | 9 | Copied key evidence about one device, held until it is passed to the host; the host keeps it while the device is in the group (goal 8). The index is the slot. |
| `CPB_RECORD_COPIED_KEY_REFERENCE` | 10 | The key reference of a device whose key is copied, kept after the evidence is passed to the host (goal 8). The index is the slot. |
| `CPB_RECORD_UPDATE_UNAVAILABLE` | 11 | That the device took an update unavailable packet (assumption 5, format 9.8). |
| `CPB_RECORD_REMOVED` | 26 | That the group owner removed the device (assumption 5: that it has stopped; format 7.4, 9.7). |
| `CPB_RECORD_SHORT_CODE_REGISTRATION` | 27 | New device: the registration of its short bootstrapping code, the salt and iterations and w0 and L, or Q_PW with SESPAKE; not the code (format 8.6). |
| `CPB_RECORD_SHORT_CODE_FAILURES` | 28 | New device: its counts of failed attempts with the short bootstrapping code, written before each attempt (format 8.6). |
| `CPB_RECORD_NEXT_OWNER_KEY` | 29 | Tool: the private next owner key, which the application keeps apart from the current one (format 6.5). |
| `CPB_RECORD_GROUP_CLOSURE` | 12 | The group closure the device took. A group member has stopped; the host brings group members that fell behind to its epoch and gives it to them (assumption 5, goal 10, format 6.6). |
| `CPB_RECORD_FULL_GROUP_STATE` | 13 | Host: the full group state it hosts (format 6.4). |
| `CPB_RECORD_GROUP_STATE_CERTIFICATE` | 15 | Host: the last group state certificate it issued, with its suspensions and key revocations, written before it is sent (assumption 5). |
| `CPB_RECORD_OWNER_KEY_UPDATE` | 16 | Host: one owner key update it keeps; the index is the epoch it leaves (format 13.3). |
| `CPB_RECORD_OLDEST_KEPT_EPOCH` | 17 | Host: the epoch of the oldest owner key update it keeps (assumption 5, format 13.3). |
| `CPB_RECORD_HOSTED_GROUP` | 18 | Host: the Group of an epoch in which it has been the host; the index is the epoch (format 13.3). |
| `CPB_RECORD_ADMISSION_REQUEST` | 19 | Host: an admission request it holds for the tool; the index is the slot (format 8.5). |
| `CPB_RECORD_OWNER_KEY` | 20 | Tool: the private owner key of the current epoch (goals, System Components). |
| `CPB_RECORD_TOOL_GROUP` | 21 | Tool: the cipher suite, the Group and the last group state number it approved (assumption 1). |
| `CPB_RECORD_TOOL_GROUP_STATE` | 22 | Tool: with index 0, its current group state, the one it last approved or released; with index 1, the alternate group state it keeps until the group owner releases it (format 6.1). |
| `CPB_RECORD_TOOL_OWNER_KEY_UPDATE` | 23 | Tool: one owner key update; the index is the epoch it leaves. The tool keeps every one from epoch 0, to send them to a former host and with the group closure, checked by its own hash (format 11). |
| `CPB_RECORD_TOOL_OWNER_KEY_UPDATES_HASH` | 24 | Tool: the hash with which it checks the owner key updates it gets back from the application. |
| `CPB_RECORD_TOOL_RANDOM_SEED` | 30 | Tool: its random seed, written at each startup before the tool makes any key or random value (format 15). Secret. |
| `CPB_RECORD_TOOL_GROUP_CLOSURE` | 25 | Tool: the group closure of the current epoch, approved in advance with the next owner key when that key was made (format 6.6). |

### A.5. Status Codes

| Name | Value | Class | Meaning |
| --- | --- | --- | --- |
| `CPB_STATUS_OK` | 0 | `CPB_ERROR_CLASS_NONE` | Done. |
| `CPB_STATUS_EMPTY` | 1 | `CPB_ERROR_CLASS_NONE` | A poll function has nothing to give now. Not an error. |
| `CPB_STATUS_DISCARDED` | 2 | `CPB_ERROR_CLASS_EXPECTED` | The core discarded the message it was given (format 3.5) and sends nothing in answer. Not an error of the caller: the log record names the check that failed. |
| `CPB_STATUS_INVALID_ARGUMENT` | 3 | `CPB_ERROR_CLASS_UNRECOVERABLE` | An argument is out of its range, a pointer that must not be NULL is NULL, or a struct_size is smaller than the structure of this interface version. |
| `CPB_STATUS_BUFFER_TOO_SMALL` | 4 | `CPB_ERROR_CLASS_UNRECOVERABLE` | An output buffer is too small; the length it needs is returned. |
| `CPB_STATUS_MEMORY_TOO_SMALL` | 5 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The memory given to init is smaller than the size the memory_size function returned for the same configuration. |
| `CPB_STATUS_MISALIGNED_MEMORY` | 6 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The memory given to init is not aligned to CPB_MEMORY_ALIGNMENT. |
| `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` | 7 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The cipher suite is not one the library or the configuration supports (format 4.11). |
| `CPB_STATUS_NEEDS_ENTROPY` | 8 | `CPB_ERROR_CLASS_RETRY_LATER` | The core holds no random seed and has fewer than CPB_MIN_ENTROPY_LENGTH bytes from a random source, so it makes no key or random value (format 15). |
| `CPB_STATUS_WRONG_STATE` | 9 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The call does not fit the state of the object, for example a record loaded after the session started, or any call after cpb_core_wipe or cpb_tool_wipe. |
| `CPB_STATUS_NOT_PERMITTED` | 10 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The group state the core holds gives no permission for this action (goal 7). |
| `CPB_STATUS_SUSPENDED` | 11 | `CPB_ERROR_CLASS_RETRY_LATER` | The host has suspended the outgoing transfers of this device (goal 9). |
| `CPB_STATUS_NOT_READY` | 12 | `CPB_ERROR_CLASS_RETRY_LATER` | The device holds no group state certificate in this session yet and sends no transfer (goal 9). |
| `CPB_STATUS_NO_PEER_SESSION` | 13 | `CPB_ERROR_CLASS_RETRY_LATER` | The core holds no session of the named device. |
| `CPB_STATUS_TRANSFER_LIMIT` | 14 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The packet number is beyond the declared transfer length, or the transfer already sent its last packet (goal 4). |
| `CPB_STATUS_UNKNOWN_TRANSFER` | 15 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The core holds no such transfer: it never opened it, the transfer ended (goal 3), or the application cancelled it (cpb_core_cancel_transfer). |
| `CPB_STATUS_NUMBER_EXHAUSTED` | 16 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A number reached its largest value and does not wrap (format 13.2). |
| `CPB_STATUS_CAPACITY` | 17 | `CPB_ERROR_CLASS_RETRY_LATER` | A table of the core is full: the limits given to memory_size are reached. |
| `CPB_STATUS_STOPPED` | 18 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The device has stopped in this group: its own key is copied, the host could not bring it to the current epoch, the group owner removed it, or it took the group closure as a group member. It returns only by bootstrapping with a new device key (goals 2, 8 and 10). |
| `CPB_STATUS_NOT_HOST` | 19 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The call is for the host, and this device is not the host of the group state it holds. |
| `CPB_STATUS_STORAGE_FAILED` | 20 | `CPB_ERROR_CLASS_RETRY_LATER` | The application reported that it could not write a record; the core sends nothing that depends on it. |
| `CPB_STATUS_INVALID_RECORD` | 21 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A record given to load_record is malformed or does not agree with the records loaded before it. |
| `CPB_STATUS_INTERNAL` | 22 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A defect of the library. The log record holds the details; please report it. |
| `CPB_STATUS_NOT_BUILT` | 23 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The library was built without the part this function belongs to, for example a build for devices that never host (cpb_build_features). |
| `CPB_STATUS_SIGNATURE_CANCELLED` | 24 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The application cancelled a signature request; the message that waited for it is not sent. |
| `CPB_STATUS_HOST_MAY_LACK_MEMORY` | 26 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The draft names a host whose limits, as the application gave them, hold fewer group members than the draft has. The draft is changed; a person confirms or names another host. Such a host does not certify the group state, so no group member accepts it (goal 2) and the group stays on the earlier one, as while a host is unavailable (goal 5). |
| `CPB_STATUS_NOT_IN_SUITE` | 27 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The cipher suite does not define what the call needs, such as a short bootstrapping code in suite 0x0006 (format 4.2, 8.6). |
| `CPB_STATUS_RECORD_TOO_NEW` | 28 | `CPB_ERROR_CLASS_UNRECOVERABLE` | A record given to load_record has a newer form than this library reads: a newer library is needed. The library never writes an older form back (api.md 5.2). |
| `CPB_STATUS_PEER_KEY_REVOKED` | 29 | `CPB_ERROR_CLASS_RETRY_LATER` | The group state certificate the core holds revokes the other device's key; the core deals with it again once a later group state certificate no longer revokes it (goal 8, format 6.7). |
| `CPB_STATUS_PEER_KEY_COPIED` | 30 | `CPB_ERROR_CLASS_UNRECOVERABLE` | The core has checked evidence that the other device's key is copied and deals with it no more (goal 8). |
| `CPB_STATUS_SHORT_CODE_WINDOW_CLOSED` | 31 | `CPB_ERROR_CLASS_NEEDS_PERSON` | No window for the short bootstrapping code is open, or its code is spent; a person opens a window, or the device issues a new code (format 8.6). |
| `CPB_STATUS_KEY_NOT_ERASED` | 32 | `CPB_ERROR_CLASS_NEEDS_PERSON` | The external key store could not delete the owner key of an epoch that has ended. The group owner has to delete it there or keep that store safe: a stolen owner key of an ended epoch gives the attacker the group members still in that epoch (format 11). |
| `CPB_STATUS_GROUP_CLOSED` | 33 | `CPB_ERROR_CLASS_UNRECOVERABLE` | Host after the group closure: the core only brings group members that fell behind to the epoch of the group closure; it sends no transfer, bootstraps no device and issues no group state certificate (goal 10, format 6.6). |
| `CPB_STATUS_SEED_NOT_STORED` | 34 | `CPB_ERROR_CLASS_RETRY_LATER` | The core or the tool has queued the new random seed of this startup as a record and makes no key or random value until the application confirms it (format 15); call again after the confirmation. |
| `CPB_STATUS_BLOCKED` | 25 | `CPB_ERROR_CLASS_RETRY_LATER` | The queue of outgoing packets is full; send again after CPB_EVENT_TRANSFER_WRITABLE. Not an error of the transfer. |

### A.6. Checks

| Name | Value | Meaning |
| --- | --- | --- |
| `CPB_CHECK_NONE` | 0 | No rule of the specification; see the status. |
| `CPB_CHECK_MAJOR_VERSION` | 1 | The major version differs from the core's own (format 3.2, 3.6). |
| `CPB_CHECK_UNKNOWN_KIND` | 2 | A message kind or packet kind the core does not know (format 3.5). |
| `CPB_CHECK_CIPHER_SUITE` | 3 | A cipher suite the core does not implement or the group does not use (format 3.5, 4.1). |
| `CPB_CHECK_LENGTH` | 4 | The length field disagrees with the bytes delivered (format 3.5, 12). |
| `CPB_CHECK_MALFORMED` | 5 | A malformed list, a value outside its field, or bytes beyond the last field (format 2.2, 3.3, 3.5). |
| `CPB_CHECK_SIGNATURE` | 6 | A signature does not verify (format 3.4). |
| `CPB_CHECK_DECAPSULATION` | 7 | Decap rejected an encapsulation (format 4.9). |
| `CPB_CHECK_PACKET_KEY` | 8 | No key of the core opens the packet (format 9.3). |
| `CPB_CHECK_PACKET_KIND_FOR_KEY` | 9 | The packet kind does not belong to the exchange or direction of its key (format 9.4). |
| `CPB_CHECK_FAILED_AUTHENTICATION_LIMIT` | 10 | A key reached Nfail and was dropped (format 9.10). |
| `CPB_CHECK_ADDRESSEE` | 11 | An addressed message names another session or device (format 7.2, 8.3). |
| `CPB_CHECK_PERMISSION` | 12 | The group state gives the sender no permission (goal 7). |
| `CPB_CHECK_SUSPENSION` | 13 | The sender is suspended (goal 9). |
| `CPB_CHECK_CERTIFICATE_FIRST` | 14 | No group state certificate yet in this session, and the sender is not the host (goal 9). |
| `CPB_CHECK_SESSION` | 15 | The packet is for another session of the receiver, or from a session of the sender older than the one held (goal 7). |
| `CPB_CHECK_GROUP_STATE_NUMBER` | 16 | The packet was made under another group state, or a group state or group state certificate is older than the one held (goals 2, 9; format 6.7). |
| `CPB_CHECK_CONFLICTING_GROUP_STATE` | 17 | A group state differs from one accepted under the same number (goal 2). |
| `CPB_CHECK_EPOCH` | 18 | A message of another epoch than the one the core can take (goal 10, format 6.5). |
| `CPB_CHECK_THRESHOLD` | 19 | A transfer or packet number at or below a threshold of the receiver (goal 4). |
| `CPB_CHECK_TRANSFER_LENGTH` | 20 | A packet beyond the transfer length or the receiver's limit (goal 4). |
| `CPB_CHECK_ONCE` | 21 | A packet taken before (goal 7, format 9.12). |
| `CPB_CHECK_COPIED_KEY` | 22 | The device holds evidence or a reference that the sender's key is copied (goal 8). |
| `CPB_CHECK_GROUP_CLOSED` | 23 | The core holds the group closure: a group member takes nothing further, and the host takes no group state, HostLine or packet (goal 10, format 6.6). |
| `CPB_CHECK_STOPPED` | 24 | The core takes no step in its group (goals 8, 10; format 9.8). |
| `CPB_CHECK_INCLUSION_PROOF` | 25 | A line does not lead to the signed root (format 6.2). |
| `CPB_CHECK_LINE_NOT_HELD` | 26 | A message about a device whose line the core does not hold (format 7.1, 7.3). |
| `CPB_CHECK_BOOTSTRAPPING_CODE` | 27 | A wrong binder, an unknown or closed bootstrapping code, or a key the code does not name (format 8.2, 8.3). |
| `CPB_CHECK_HOST` | 28 | A message that only the host of the group state may make came from another device (format 9.6, 9.8). |
| `CPB_CHECK_OWNER_REQUEST` | 29 | An owner request that fails to open, is malformed, or carries an authorization that does not verify with the owner key of the epoch the core held when it opened the request (format 11.3). A core that is no longer the host answers with an empty list (format 11.4). |
| `CPB_CHECK_KEY_REVOKED` | 31 | The group state certificate the core holds revokes the sender's key (goal 8, format 6.7). |
| `CPB_CHECK_SHORT_CODE` | 32 | A key confirmation of a short bootstrapping code did not verify, or its window is closed (format 8.6). |
| `CPB_CHECK_ABSENCE_PROOF` | 33 | A proof of absence in a HostLine or a group state update packet does not verify (format 6.8, 7.4, 9.7). |
| `CPB_CHECK_NEXT_OWNER_KEY` | 34 | An owner key update or group closure reveals a key whose hash is not the next owner key hash of the Group (format 6.5, 6.6). |
| `CPB_CHECK_CAPACITY` | 30 | A table of the core is full (outside the bus: goals, Outside the Bus). |

### A.7. Constants

| Name | Value | Format | Meaning |
| --- | --- | --- | --- |
| `CPB_API_VERSION_MAJOR` | 0 | interface | Major version of this interface. A change of the major version may break source and binary compatibility. |
| `CPB_API_VERSION_MINOR` | 1 | interface | Minor version of this interface. A later minor version only adds functions, enumeration values and structure fields at the end. |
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
| `CPB_MIN_ENTROPY_LENGTH` | 48 | interface | Bytes from a random source the core or the tool needs to make its first random seed, when it holds none: 3s/2 for the security strength s of 256 bits of HMAC_DRBG with SHA-256 (NIST SP 800-90C, 2.6 item 11 and 4.3.1 item 7; NIST SP 800-90A Rev. 1, 8.6.7). |
| `CPB_MEMORY_ALIGNMENT` | 16 | interface | Alignment in bytes of the memory the application gives to a core or a tool. |
| `CPB_MILLISECONDS_PER_SECOND` | 1000 | interface | Milliseconds in one second, to compare a time of the interface with a lifetime of the format. |
| `CPB_ENUM_MAX_VALUE` | 2147483647 | interface | The largest value of every enumeration, so that every enumeration is 32 bits wide in every C compiler. |

### A.8. Traceability

| Rows | Count | Source |
| --- | --- | --- |
| `[[bus_step]]` | 30 | steps of the honest parties of models/bus/bus.pyv |
| `[[bus_step_outside]]` | 14 | steps of the attacker of models/bus/bus.pyv |
| `[[keys_rule]]` | 49 | rules of the honest parties of models/keys/keys.spthy |
| `[[keys_rule_outside]]` | 13 | rules of the attacker of models/keys/keys.spthy |
| `[[message_kind]]` | 29 | message kinds, format 16.1 |
| `[[packet_kind]]` | 10 | packet kinds, format 16.2 |
| `[[message_route]]` | 15 | rows of the table of format 1.3 |
| `[[packet_route]]` | 8 | rows of the table of format 9.4 |
| `[[goal]]` | 36 | sentences of goals.md |
| `[[format_rule]]` | 16 | rules of format.md |
| `[[interface_rule]]` | 14 | rules of the C interface, api.md |

<!-- END REFERENCE -->
