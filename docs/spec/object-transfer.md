<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Object Transfer

## Abstract

This document defines Object Transfer, an application protocol for the Ciphered Private Bus (CPB)
that carries files and other data of any length between two group members. The recipient reads an
object in ranges of its own choice, can go on after a new session or a new group state, and checks
the whole by its hash before it uses it. The document also defines the application data that the
group owner approves by the application data hash of the group state, and how a group member obtains
them with this protocol.

## Status of This Document

This document accompanies specification version 1.0.0 of the Ciphered Private Bus ([GLOSSARY],
Specification version). Application protocols run above the bus: a CPB logical device conforms to
the specification of the bus without implementing anything defined here. Sections 1 to 11 and
Appendix A are normative; Appendix B is informative.

## Contents

- 1\. Introduction
  - 1.1. Requirements Language
  - 1.2. Terminology
  - 1.3. Overview
  - 1.4. Relation to Other Protocols
- 2\. Conventions
  - 2.1. Notation
  - 2.2. Named Numbers
  - 2.3. Object Hash
- 3\. Messages
  - 3.1. Offer
  - 3.2. Read
  - 3.3. Result
  - 3.4. Errors
- 4\. Source
- 5\. Recipient
  - 5.1. Choosing Ranges
  - 5.2. Interruption
  - 5.3. Checking the Object
- 6\. Application Data
  - 6.1. Structure
  - 6.2. Approval
  - 6.3. Obtaining
  - 6.4. Use
- 7\. Limits
  - 7.1. Widths and Their Reasons
  - 7.2. Sizes
  - 7.3. Limits That a Device Chooses
- 8\. Extensibility
- 9\. Security Considerations
  - 9.1. False Content
  - 9.2. Names, Types and Harmful Content
  - 9.3. Exhaustion of Resources and Amplification
  - 9.4. What Another Device Learns
  - 9.5. Application Data
  - 9.6. What a Network Observer Learns
  - 9.7. What the Protocol Does Not Provide
- 10\. Registries
  - 10.1. Object Operations
  - 10.2. Offer Answers
  - 10.3. Object Results
  - 10.4. Error Codes
- 11\. References
  - 11.1. Normative References
  - 11.2. Informative References
- Appendix A. Examples (normative)
- Appendix B. Behavior under Failures (informative)

## 1. Introduction

One transfer of the bus can carry a file ([GOALS], Application Space), but a transfer ends with the
session of either device and with the group state in which it was opened, and nothing is sent in it
again ([FORMAT], Section 9.5). An application that carries a large file must then begin anew. Object
Transfer divides the file into ranges, each carried by an exchange of its own, and names the file by
the hash of its content, which no session and no group state changes.

The same exchange serves data that are small and concern the whole group: the group owner approves a
hash of application data with the group state ([GLOSSARY], Application data hash), and a group
member reads the data themselves from another group member.

No device is required to implement this protocol. A device that implements it implements all of its
rules, except that Section 6 is needed only on a device whose applications use application data.

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus are used as the Glossary [GLOSSARY] defines them, and exchange, requester,
responder, copy of a request, idempotent and outcome as [APPLICATION-PROTOCOLS], Section 1.2, does.
This document adds the following terms.

- **Object.** A sequence of bytes that does not change. Changed content is another object.
- **Object hash.** The hash of the content of an object, which names it (Section 2.3).
- **Source.** The device that holds an object and answers the reads of it.
- **Recipient.** The device that reads an object.
- **Range.** Consecutive bytes of an object, given by the offset of the first and their number.
- **Application data.** The object whose object hash is the application data hash of a group state
  (Section 6).

A device can be the source of one object and the recipient of another at the same time.

### 1.3. Overview

Object Transfer has the application protocol number 0x0004 and uses Request and Response,
version 1 ([APPLICATION-PROTOCOLS], Section 3). It has three requests.

| Request | From | To | What it does |
| --- | --- | --- | --- |
| `offer` (Section 3.1) | source | recipient | says that the source holds an object |
| `read` (Section 3.2) | recipient | source | asks for a range of an object |
| `result` (Section 3.3) | recipient | source | says how the transfer of an offered object ended |

```text
source                                                 recipient
    |                                                      |
    |  offer: hash, length, name, media type               |
    |----------------------------------------------------->|
    |                                               noted  |
    |<-----------------------------------------------------|
    |                                                      |  decides to take it
    |                             read: hash, offset 0     |
    |<-----------------------------------------------------|
    |  length of the object, first bytes                   |
    |----------------------------------------------------->|
    |                             read: hash, next offset  |
    |<-----------------------------------------------------|
    |  length of the object, the bytes that follow         |
    |----------------------------------------------------->|
    |                                                      |  checks the hash
    |                              result: hash, stored    |
    |<-----------------------------------------------------|
    |  empty response                                      |
    |----------------------------------------------------->|
```

Each arrow is a whole transfer. The recipient leads: it decides whether, when and in which ranges it
reads, and the source remembers nothing between two reads. A recipient that knows an object hash
from elsewhere, such as from the group state, reads without an offer.

All three requests are idempotent ([APPLICATION-PROTOCOLS], Section 3.4). Requests go from the
recipient to the source and objects come back, so the group state has to permit transfers in both
directions. Where it permits only one, an application can still carry a file in one ordinary
transfer, without what this protocol adds.

### 1.4. Relation to Other Protocols

HTTP reads a part of a representation with a range request ([RFC9110], Section 14) and can give the
digest of the whole beside a part [RFC9530]; [RFC6920] names an object by its hash. The Object
Transfer Service of Bluetooth [OTS] reads an object by offset and length and goes on from the last
byte received. There the whole is checked with a checksum, CRC-32, that detects errors but not an
intended change; here it is checked with the hash of the cipher suite.

Transfer Receipt ([APPLICATION-PROTOCOLS], Section 6) is not needed beside this protocol: a response
shows that a read was carried out, and `result` says more than a receipt does, namely that the whole
was checked and stored.

## 2. Conventions

### 2.1. Notation

Messages are written in the presentation language of [FORMAT], Section 2, with its byte order, field
kinds and rules for malformed lists. `opaque name[...]` is a byte string that runs to the end of the
message. The structures of this document are the bodies of the messages of
[APPLICATION-PROTOCOLS], Section 3.1. `Hash` and Nh are those of the cipher suite of the group
([FORMAT], Sections 4.2 and 4.9).

Text is UTF-8 [RFC3629] and is not terminated.

### 2.2. Named Numbers

`max_payload_length` and `Nsalt` are defined in [FORMAT], Section 2.4. This document adds the
following.

| Name | Value | Meaning |
| --- | --- | --- |
| `read_response_header_length` | 17 | bytes of the response to a `read` before `data`: `exchange_header_length` ([APPLICATION-PROTOCOLS], Section 2.2) and `object_length` |
| `max_application_data_length` | 65 569 | the longest ApplicationData, in bytes (Section 6.1) |

### 2.3. Object Hash

```
opaque ObjectHash[Nh];               /* Hash(content of the object) */
```

The object hash is `Hash` over the bytes of the content alone, without a label and without the name,
the type or the length of the object. All group members use one cipher suite, so an object has one
object hash in a group.

An object hash is compared only with the hash of content that was received, with another object hash
and with an application data hash. It MUST NOT be used as a key reference, a session reference, the
number of a bootstrapping code or any other hash of the bus: those are computed with labels
([FORMAT], Section 16.5), and this one has none.

## 3. Messages

The first byte of the body of every request is its operation.

```
enum : uint8 {
    offer(0x01),
    read(0x02),
    result(0x03)
} ObjectOperation;                   /* Section 10.1 */
```

A responder answers a request whose operation it does not know with the error `not_supported`, and
one whose body is empty or does not follow this section with `malformed_request`. A later version of
this document may add fields at the end of the bodies of the requests and of the response to an
`offer` (Section 8). A device MUST read the fields it knows and skip the bytes after them, and MUST
NOT send bytes after the fields this document defines.

### 3.1. Offer

The source sends `offer` to tell the recipient that it holds an object.

```
struct {
    ObjectOperation operation;       /* offer */
    ObjectHash object;
    uint64 object_length;            /* bytes */
    opaque name<0..2^8-1>;           /* UTF-8, for people */
    opaque media_type<0..2^8-1>;     /* ASCII, type and subtype */
} OfferRequestBody;

enum : uint8 {
    noted(0x01),
    stored_already(0x02),
    declined(0x03),
    too_long(0x04)
} OfferAnswer;                       /* Section 10.2 */

struct {
    OfferAnswer answer;
} OfferResponseBody;
```

- `name` is a name to show to a person, such as that of a file. It MAY be empty.
- `media_type` is a media type without parameters, such as "text/plain" ([RFC6838], Section 4.2). It
  is empty if the source does not state it.
- An offer whose `name` is not UTF-8, or whose `media_type` has a byte that is not ASCII, does not
  follow this section.

| Answer | What it means |
| --- | --- |
| `noted` | the recipient has taken note of the offer; it may read the object later, or not at all |
| `stored_already` | the recipient holds an object with this object hash and needs no transfer |
| `declined` | the recipient does not take the object |
| `too_long` | `object_length` is above what the recipient takes |

The recipient answers at once. It MUST NOT keep the source waiting for the decision of a person: it
answers `noted`, and the reads or the `result` that follow show the decision. A source that takes an
answer it does not know reads it as `noted`, which promises nothing.

An offer does not oblige the source to keep the object. A source that no longer has it answers the
next read with `object_not_available`.

### 3.2. Read

The recipient sends `read` to ask for a range.

```
struct {
    ObjectOperation operation;       /* read */
    ObjectHash object;
    uint64 offset;                   /* of the first byte asked for */
    uint32 length;                   /* bytes, at least one */
} ReadRequestBody;

struct {
    uint64 object_length;            /* bytes of the whole object */
    opaque data[...];                /* from offset on, at most length bytes */
} ReadResponseBody;
```

- The range MAY reach beyond the end of the object; the source returns the bytes there are.
- The source MAY return fewer bytes than were asked for, as a server of HTTP may ([RFC9110], Section
  15.3.7). The recipient asks for the rest with a new request. If `offset` is below `object_length`,
  the source MUST return at least one byte, so that every read makes progress.
- If `offset` equals `object_length`, `data` is empty. If it is greater, the error is
  `range_not_satisfiable`. An object of no bytes can thus be read.
- `offset` + `length` can exceed 2^64 - 1. The end of the range is found by comparing `length` with
  `object_length` - `offset`, which cannot overflow once `offset` is known to be in the object.
- `object_length` stands in every response, so a recipient that knows nothing but the object hash
  learns the length with the first range, and needs no separate request for it.
- A response whose `data` is longer than `length`, or reaches beyond `object_length`, has the
  outcome "response not understood" ([APPLICATION-PROTOCOLS], Section 3.5).
- So has every other response that does not follow this section: one whose `object_length` is below
  the `offset` of the request, for which the source has the error `range_not_satisfiable`, and one
  whose `data` is empty although `offset` is below `object_length`. Such a response states nothing:
  the recipient does not compare its `object_length` with the lengths it has (Section 5.3).

### 3.3. Result

The recipient sends `result` when the transfer of an object that was offered to it has ended. The
body of the response is empty.

```
enum : uint8 {
    stored(0x01),
    mismatch(0x02),
    abandoned(0x03)
} ObjectResult;                      /* Section 10.3 */

struct {
    ObjectOperation operation;       /* result */
    ObjectHash object;
    ObjectResult result;
} ResultRequestBody;
```

| Result | What it means |
| --- | --- |
| `stored` | the recipient has the whole object, its hash and length are right, and it is stored |
| `mismatch` | the content that arrived does not have this hash or length, and the recipient has discarded it |
| `abandoned` | the recipient answered the offer with `noted` and will not take the object, or not the rest of it |

A recipient that answered an offer with `noted` SHOULD send one of these results once it knows it. A
recipient MUST NOT send a result for an object that the source did not offer to it. A source that
takes a result for an object it does not remember to have offered sends the empty response and does
nothing else. A source that takes a result it does not know reads it as `abandoned`. A response to
`result` that has a body has the outcome "response not understood".

### 3.4. Errors

The errors of the form are used as [APPLICATION-PROTOCOLS], Section 3.9, defines them. The protocol
has two of its own.

| Code | Value | Meaning | Was the request executed? |
| --- | --- | --- | --- |
| `object_not_available` | 0x8001 | the source does not hold the object, or does not give it to this device | no |
| `range_not_satisfiable` | 0x8002 | `offset` is above the length of the object | no |

The protocol has no notifications.

## 4. Source

The source takes the first line of the table whose condition holds for a `read`. The table is for a
request that the source has taken as the form says ([APPLICATION-PROTOCOLS], Section 3.6): a source
that has no room to take a request answers `busy` there, without looking at its body.

| Line | Condition | Action |
| --- | --- | --- |
| 1 | The body does not follow Section 3.2, or `length` is 0. | The error `malformed_request`. |
| 2 | The source has no room to answer another read now. | The error `busy`. |
| 3 | The source does not hold the object, or its application does not give it to this recipient. | The error `object_not_available`. |
| 4 | `offset` is above the length of the object. | The error `range_not_satisfiable`. |
| 5 | None of the above. | Sends the response. |

- The application of the source decides which objects it gives to which device. The source MUST send
  the same error, with an empty diagnostic, for an object it does not hold and for one it does not
  give, so that a device cannot find out by asking what the source holds. It writes the cause to its
  own log.
- `data` is at most as long as fits in the `max_response_length` of the request, that is,
  `max_response_length` × `max_payload_length` less `read_response_header_length`. A source that has
  less room returns less.
- The source sends only bytes of the content that has the object hash asked for. If the file it
  reads them from has changed, the file is no longer that object, and the source answers
  `object_not_available`. The source need not compute the hash for each read: a change that it does
  not notice is found by the recipient (Section 5.3).
- A source that takes the result `mismatch` SHOULD compare the content it holds with the object hash
  before it answers another read of the object.
- A source needs no record of its recipients. It MAY keep the results it takes to tell the
  application.

## 5. Recipient

### 5.1. Choosing Ranges

The recipient MAY ask for ranges in any order, MAY have several reads open at once, and MAY read
ranges of one object from several sources. One read at a time is always enough.

It sets `max_response_length` to the number of data packets that carry the range: the sum of `length`
and `read_response_header_length`, divided by `max_payload_length` and rounded up. A range that
fills n data packets has n × 1024 - 17 bytes.

A response is taken only when it is whole ([APPLICATION-PROTOCOLS], Section 3.2), so the loss of one
packet costs the whole range, while a short range costs more packets for the same data. The table
counts every packet of the exchange with its header ([FORMAT], Section 9.5); its last column is the
chance that at least one of them is lost if the network loses each with a chance of 1 %.

| Data packets of the response | Bytes of the range | Bytes sent for each byte of the range | Chance that the read has to be repeated |
| --- | --- | --- | --- |
| 1 | 1007 | 1.28 | 4 % |
| 4 | 4079 | 1.10 | 7 % |
| 16 | 16 367 | 1.06 | 17 % |
| 64 | 65 519 | 1.05 | 49 % |

Ranges of 4 to 16 data packets suit most networks. A recipient that often gets no response SHOULD
ask for shorter ranges, and over a transport that loses nothing it can ask for longer ones.

A device with little memory reads the object from its beginning in ranges of one data packet, writes
each to nonvolatile memory and computes the hash as they arrive. It needs memory for one data packet
and for the state of the hash.

A recipient that gets the error `busy` or no response lengthens the interval before it asks again
([APPLICATION-PROTOCOLS], Section 3.5).

### 5.2. Interruption

A new session of either device, a new group state or a restart ends the transfers that are open, but
neither the object nor what the recipient has of it. The recipient asks for the ranges it lacks with
the same object hash. It needs no agreement with the source for this, since a request names neither
a session nor a group state.

A recipient that is to go on after a restart keeps the object hash, the length and the ranges it has
in nonvolatile memory. It MAY go on with another source that holds the object.

### 5.3. Checking the Object

- The recipient takes the length of the object from the offer or, without one, from the first
  response. It MUST compare the length with the greatest it takes before it reserves memory for the
  object.
- If two of the lengths that the offer and the responses state for one object differ, the content is
  a mismatch.
- When it has every range, the recipient computes `Hash` over the whole content as it has stored it
  and compares it with the object hash. It can compute the hash as the ranges arrive only if they
  arrive in order and do not overlap.
- The recipient MUST NOT give the application any part of the content as the object before the hash
  is found equal. It MAY tell the application how much has arrived.
- On a mismatch, the recipient MUST discard all content it has of the object and MUST NOT begin
  again by itself, except as Section 6.3 says for application data. The application decides whether
  to begin again, and with which source. A source that sends false bytes could otherwise make a
  recipient read without end.
- A recipient sends the result `stored` only after the check, and after the content is in
  nonvolatile memory if the application keeps it there.

## 6. Application Data

The group state holds an application data hash, `application_data_hash` ([FORMAT], Section 6.1): Nh
bytes that the group owner approves with the group state and that the bus neither computes nor
interprets. This section defines what they are the hash of. The data can be, for example, settings
of an application that only the group owner is to decide, such as the roles of the group members in
it.

### 6.1. Structure

```
struct {
    opaque name<1..2^8-1>;                     /* of the application */
    opaque value<0..2^16-1>;                   /* defined by the application */
} ApplicationDataEntry;

struct {
    opaque salt[Nsalt];
    ApplicationDataEntry entries<0..2^16-1>;   /* in increasing order of name */
} ApplicationData;
```

`application_data_hash` is `Hash(ApplicationData)`, the object hash of the encoded structure. Nh
zero bytes mean that there are no application data.

- One group state has one hash, and several applications can share a group, so the data are a list
  with an entry for each application. The application data dictionary of MLS has the same purpose
  ([MLS-EXTENSIONS], Section 4.6).
- `name` consists of ASCII letters, digits, hyphens and periods, and begins with the reversed domain
  name of the designer of the application, as `private_name` does ([APPLICATION-PROTOCOLS], Section
  5.1). An example is `com.example.lamp`. ApplicationData with a name that has any other byte is
  malformed. A device that reads the data checks no more of a name than its bytes.
- Entries are in increasing order of `name`, compared byte for byte, a name before every longer one
  that begins with it. ApplicationData whose entries are in another order, or that has two entries
  of one name, is malformed, as is one with bytes after `entries`.
- `salt` is random. The hash is in the clear wherever a group state is, and without a salt anybody
  who sees it could find the data by trying candidates ([FORMAT], Section 15).
- An application whose data are longer than an entry can hold, or that few devices need, makes them
  an object of their own and puts the object hash and the length into its entry. Every device that
  uses application data has to read all of ApplicationData to check it, so it is kept short.

### 6.2. Approval

The application of the host makes ApplicationData, and the group owner approves its hash with a
group state on the host ([API], Section 8.3).

- Whenever an entry changes, the application MUST choose a new salt of Nsalt random bytes that
  nobody can predict. If no entry changes, it leaves the application data hash as it is, and no
  device has to read the data again.
- An application that changes its own entry MUST leave the others unchanged.
- The group owner approves a hash, which says nothing to a person. The application SHOULD show the
  group owner what the data say and what changes in them before the approval.
- The application of the host MUST have the ApplicationData in nonvolatile memory before the group
  owner approves the group state with their hash. Otherwise a loss of power could leave the group
  with a hash whose data nobody has.
- A group copy does not hold the application data ([FORMAT], Section 11.5). The application keeps
  them beside the group copy, so that a new host has them.

### 6.3. Obtaining

A device learns the application data hash with each group state it takes and at any time from the
state of its CPB logical device ([API], Section 5.3). No offer and no result are sent for
application data.

- If the hash is Nh zero bytes, there are no data and nothing to ask for.
- If the hash equals that of ApplicationData the device holds, they are the data of the new group
  state too.
- Otherwise the device sends `read` with the application data hash as `object` to a group member
  with which the group state permits transfers in both directions. It SHOULD ask the host first,
  since the data come from there. After `object_not_available`, a mismatch or no response it can ask
  another group member. It MUST NOT ask a group member whose data were a mismatch for the same hash
  again unless the application decides so. Whoever sends the data, the hash shows whether they are
  those that the group owner approved.
- The device MUST treat an `object_length` above `max_application_data_length` as a mismatch.
- A device that holds the ApplicationData of its group state and answers reads SHOULD give them to
  every group member that asks. Transfers are taken only between devices that hold the same group
  state ([FORMAT], Section 9.5), so both have the same application data hash.

After a change of the group state many devices read the data at the same time. A device that gets no
response or `busy` waits a random time before it asks again.

### 6.4. Use

The implementation tells the application which of three cases holds for the group state of the
device.

| Case | When |
| --- | --- |
| no data | the application data hash is Nh zero bytes |
| not received | the application data hash is another, and the device does not hold data with that hash |
| received | the device holds ApplicationData with that hash |

- In the case "not received" the implementation MUST NOT present the data of an earlier group state
  as those of the present one. The group owner may have withdrawn in the new data what the earlier
  ones allowed. What the application does until the data arrive is its own decision. If it wants the
  earlier data, the implementation MAY give them, marked as earlier ones.
- ApplicationData whose hash is right and that is malformed was made so on the host. The device does
  not read it from another group member. The implementation reports the malformed data to the
  application, writes the cause to its log and gives no entry of them.
- An application uses the entry with its own name and ignores the others. If there is none, the
  group owner has approved nothing for this application.
- A device with little memory can read the list as it arrives and keep only the entry it needs. It
  MUST NOT use the entry before the hash of the whole is found equal.

The bus does not check that an application has compared its data with the hash, and does not know
whether a device has received them.

## 7. Limits

### 7.1. Widths and Their Reasons

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `operation`, `answer`, `result` | uint8 | 3, 4 and 3 values used | as `kind` of a message of the form ([APPLICATION-PROTOCOLS], Section 7.1) |
| `object`, `application_data_hash` | Nh bytes | | the hash of the cipher suite |
| `object_length`, `offset` | uint64 | 0..2^64 - 1 | 32 bits end at 4 GiB, and a film or a disk image can be longer |
| `length` | uint32 | 1..2^32 - 1 | a range is one response, and a recipient has no reason to lose more than 4 GiB with one packet |
| `name` of an object | 0..255 bytes | | as the longest display name ([FORMAT], Section 13.1) |
| `media_type` | 0..255 bytes | | a type and a subtype of at most 127 characters each and the slash between them ([RFC6838], Section 4.2) |
| `salt` | Nsalt bytes | | as the salt of a display name ([FORMAT], Section 13.1) |
| `name` of an entry | 1..255 bytes | | as `private_name` ([APPLICATION-PROTOCOLS], Section 7.1) |
| `value` | 0..65 535 bytes | | the width of its length; `entries` leaves at most 65 531 for it |
| `entries` | 0..65 535 bytes | | the width of its length; data that every device reads are kept short (Section 6.1) |

### 7.2. Sizes

Sizes in bytes, with the header of the form, for a hash of 32 bytes; with a hash of 48 bytes, as in
suite 0x0004, the three requests are 16 bytes longer.

| Message | Size | Data packets |
| --- | --- | --- |
| `offer`, request | 60 + name + media type, at most 570 | 1 |
| `offer`, response | 10 | 1 |
| `read`, request | 62 | 1 |
| `read`, response | 17 + data | 1 to `max_response_length` |
| `result`, request | 51 | 1 |
| `result`, response | 9 | 1 |

ApplicationData is 34 bytes and its entries, each of 3 bytes and its name and value, and at most
65 569 bytes, which one response carries in 65 data packets.

### 7.3. Limits That a Device Chooses

Every device that takes part sets these limits itself, since only it knows its memory.

| Limit | Who chooses it | At least | What happens above it |
| --- | --- | --- | --- |
| the length of an object | recipient | none | the answer `too_long`; without an offer, the recipient stops after the first response |
| offers noted at once | recipient | one | the error `busy` |
| reads answered at once | source | one | the error `busy` |
| bytes of one response | source | one | a shorter response (Section 3.2) |

The bus has one receive limit for each application protocol number ([API], Section 6.2). Requests of
this protocol are one data packet long, and a recipient takes responses of the largest
`max_response_length` it sends, so a recipient sets the limit to that number and a device that is
only a source to one.

## 8. Extensibility

| What changes | How |
| --- | --- |
| Operations | A later version of this document may add an operation. A device that does not know it answers `not_supported`. |
| Bodies of the requests and of the response to an `offer` | A later version of this document may add fields at the end only (Section 3). |
| Body of the response to a `read` | It is not extended: it ends with the data. |
| Values of OfferAnswer and ObjectResult | A later version of this document may add values; a device reads one it does not know as Sections 3.1 and 3.3 say. |
| ApplicationData | It is not extended. An application changes the form of its own `value`. |

A change with which earlier implementations cannot work gets a new application protocol number
([APPLICATION-PROTOCOLS], Section 8).

## 9. Security Considerations

The attacker is that of the Goals [GOALS], Attacker and Assumptions: it controls the network and may
have compromised some devices of the group. Confidentiality, integrity on the way and the identity
of the sender come from the bus. This section adds to that of [APPLICATION-PROTOCOLS], Section 9,
and follows [RFC3552].

### 9.1. False Content

A compromised source can send any bytes and state any length. It cannot make a recipient accept them
as the object: the hash of the whole would have to be equal, and no two contents with one hash can
be found as long as the hash of the cipher suite is secure ([GOALS], Assumptions, 2). The recipient
learns this only at the end, since a range cannot be checked by itself, so a source can waste as
many bytes as the recipient takes for the object. If ranges came from several sources, a mismatch
does not show which of them sent false bytes; the recipient can then read the whole from one source
at a time.

The hash shows that the content is the object that was named. Who named it matters as much: an offer
is the word of the source, and an application data hash is the word of the group owner.

All requests are idempotent, so a copy of a request does no harm that the first did not.

### 9.2. Names, Types and Harmful Content

- `name` comes from another device. A recipient MUST NOT use it as a path, and an application that
  makes a file name of it MUST remove what the file system would read as another directory or as a
  special file ([RFC6266], Section 4.3).
- `media_type` is what the source says. A recipient MUST NOT decide by it alone that the content is
  safe to open.
- A right hash does not make the content harmless. Firmware and programs need the approval of
  whoever answers for them, such as a signature of their maker, before a device runs them.

### 9.3. Exhaustion of Resources and Amplification

- A source can offer many or very long objects. The recipient takes no more than its own limits
  (Section 7.3), and reserves no memory on the word of the source alone.
- A recipient can ask much and often. In suite 0x0001 a `read` is 161 bytes with its setup packet,
  and a response of 16 data packets is 17 218, about 107 times as much. Only a device to which the
  group state gives a permission can ask, and each copy is taken once. The source chooses how long
  its responses are and how many it sends at once, and is always allowed to answer `busy` or to stay
  silent. Many small or overlapping ranges are a known way to load a server ([RFC9110], Section
  17.15). The host can suspend a device that does this ([GOALS], goal 9).
- The address to which a response goes is subject to what [APPLICATION-PROTOCOLS], Section 9.3, says
  of redirected responses.

### 9.4. What Another Device Learns

- An offer tells the recipient the hash, the length, the name and the type of the object. The hash
  alone lets it recognize content it knows or can guess.
- A read with a hash that the requester guessed tells it nothing: `object_not_available` does not
  say whether the source holds the object. The time a source takes to answer may still differ
  between the two cases.
- `stored_already` tells the source that the recipient holds an object with this hash. A recipient
  that does not want to tell it answers `noted` or `declined`.
- A device that has read an object can pass it on. The protocol does not limit what a recipient does
  with the content.

### 9.5. Application Data

- **What a group member can do.** A compromised group member, the host included, can withhold the
  data or send false ones. It cannot replace them, since their hash is under the owner signature.
  The device then stays in the case "not received" and can ask others.
- **What a host can do at the approval.** The group owner approves on the host. A host that is
  compromised at that moment can show one thing and have the hash of another approved. As for
  every approval, the bus assumes that it is not ([GOALS], Assumptions, 9).
- **Who can read the data.** Every group member can. Data that some group members must not know do
  not belong there, not even in the entry of another application.
- **Guessing.** The salt hides the data from whoever sees only the hash, as long as the salt is
  unknown to them. A device that has left the group knows the salts and data of the group states it
  was in, which is why every change takes a new salt.

### 9.6. What a Network Observer Learns

The bus seals the hash, the name, the type and the content, but not the length and the time of a
packet ([FORMAT], Section 15). An observer sees that much data goes from one device to another,
about how much, and when. It can compare the amount with the length of a file it knows. After a new
group state, the reads of application data show about how long they are.

### 9.7. What the Protocol Does Not Provide

The protocol does not promise:

- that a source has or keeps an object it offered;
- that an object arrives, or when;
- that a recipient that says `stored` has the object: this is its own word;
- that content is what its name or type says, or that it is harmless;
- that a device has the application data of its group state, or uses them;
- that the content is hidden from the source or from any device it was given to.

## 10. Registries

The registries of this section are kept by this document; there is no IANA registration. The words
"reserved" and "unassigned" have the meaning of [RFC8126], Section 6. Unassigned values are assigned
only by a later version of this document (Section 8). The number of the protocol is in the registry
of [FORMAT], Section 16.4 and Appendix A.4.

### 10.1. Object Operations

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `offer` | Section 3.1 |
| 0x02 | `read` | Section 3.2 |
| 0x03 | `result` | Section 3.3 |
| 0x04-0xFF | unassigned | |

### 10.2. Offer Answers

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `noted` | Section 3.1 |
| 0x02 | `stored_already` | Section 3.1 |
| 0x03 | `declined` | Section 3.1 |
| 0x04 | `too_long` | Section 3.1 |
| 0x05-0xFF | unassigned | |

### 10.3. Object Results

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `stored` | Section 3.3 |
| 0x02 | `mismatch` | Section 3.3 |
| 0x03 | `abandoned` | Section 3.3 |
| 0x04-0xFF | unassigned | |

### 10.4. Error Codes

These are the protocol-specific codes of [APPLICATION-PROTOCOLS], Section 10.2, in this protocol.

| Value | Name | Defined in |
| --- | --- | --- |
| 0x8000 | reserved | |
| 0x8001 | `object_not_available` | Section 3.4 |
| 0x8002 | `range_not_satisfiable` | Section 3.4 |
| 0x8003-0xFFFF | unassigned | |

## 11. References

### 11.1. Normative References

- [API] "Ciphered Private Bus: C Interface", [api.md](api.md).
- [APPLICATION-PROTOCOLS] "Ciphered Private Bus: Application Protocols",
  [application-protocols.md](application-protocols.md).
- [FORMAT] "Ciphered Private Bus: Message Format", [format.md](format.md).
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC3629] Yergeau, F., "UTF-8, a transformation format of ISO 10646", STD 63, RFC 3629,
  DOI 10.17487/RFC3629, November 2003.
- [RFC6838] Freed, N., Klensin, J., and T. Hansen, "Media Type Specifications and Registration
  Procedures", BCP 13, RFC 6838, DOI 10.17487/RFC6838, January 2013.
- [RFC8126] Cotton, M., Leiba, B., and T. Narten, "Guidelines for Writing an IANA Considerations
  Section in RFCs", BCP 26, RFC 8126, DOI 10.17487/RFC8126, June 2017.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.

### 11.2. Informative References

- [MLS-EXTENSIONS] Robert, R., "The Messaging Layer Security (MLS) Extensions", Work in Progress,
  Internet-Draft, draft-ietf-mls-extensions-11, 2 November 2026.
- [OTS] Bluetooth SIG, "Object Transfer Service", Version 1.0,
  <https://www.bluetooth.com/specifications/specs/object-transfer-service-1-0/>.
- [RFC3552] Rescorla, E. and B. Korver, "Guidelines for Writing RFC Text on Security
  Considerations", BCP 72, RFC 3552, DOI 10.17487/RFC3552, July 2003.
- [RFC6266] Reschke, J., "Use of the Content-Disposition Header Field in the Hypertext Transfer
  Protocol (HTTP)", RFC 6266, DOI 10.17487/RFC6266, June 2011.
- [RFC6920] Farrell, S., Kutscher, D., Dannewitz, C., Ohlman, B., Keranen, A., and P. Hallam-Baker,
  "Naming Things with Hashes", RFC 6920, DOI 10.17487/RFC6920, April 2013.
- [RFC9110] Fielding, R., Ed., Nottingham, M., Ed., and J. Reschke, Ed., "HTTP Semantics", STD 97,
  RFC 9110, DOI 10.17487/RFC9110, June 2022.
- [RFC9530] Polli, R. and L. Pardue, "Digest Fields", RFC 9530, DOI 10.17487/RFC9530,
  February 2024.

## Appendix A. Examples (normative)

Each example gives a whole message, that is, the payload of data packet 1, in hexadecimal; spaces
and line breaks separate the fields. In all of them the boot count of the requester is 7 and that of
the responder is 3, and the cipher suite of the group has the hash SHA-256.

The object is the 21 bytes "Hello from the lamp." with a line feed (0x0a) at the end:

```text
content:      48656c6c6f2066726f6d20746865206c616d702e0a
object hash:  9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
```

### A.1. Offer

Exchange number 50. The source offers the object under the name "hello.txt" with the type
"text/plain"; the request is 79 bytes. The recipient has taken note of it; the response is 10 bytes.

```text
request:   01 00000007 00000032 00000003 00000001
           01 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
           0000000000000015
           09 68656c6c6f2e747874
           0a 746578742f706c61696e
response:  02 00000007 00000032 01
```

### A.2. Read

Exchange number 51. The recipient has the first 6 bytes and asks for 1007 bytes from offset 6, as
many as fit in one data packet; the request is 62 bytes. The source sends the 15 bytes there are;
the response is 32 bytes.

```text
request:   01 00000007 00000033 00000003 00000001
           02 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
           0000000000000006 000003ef
response:  02 00000007 00000033
           0000000000000015
           66726f6d20746865206c616d702e0a
```

### A.3. Result

Exchange number 52. The recipient has checked and stored the object. The request is 51 bytes and the
response 9.

```text
request:   01 00000007 00000034 00000003 00000001
           03 9227e4c9171831615900196facee47a30d0416e3d046d40200807b52b2378cde
           01
response:  02 00000007 00000034
```

### A.4. Error

Exchange number 53, a `read`. The source does not hold the object or does not give it; the error is
11 bytes.

```text
error:     03 00000007 00000035 8001
```

### A.5. Application Data

ApplicationData of 75 bytes with two entries: `com.example.lamp` with the value 0x02, and
`org.example.chat` with the value "en". The salt is made of consecutive numbers here so that it can
be recognized; a real one is random.

```text
salt:      000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
entries:   0029
           10 636f6d2e6578616d706c652e6c616d70 0001 02
           10 6f72672e6578616d706c652e63686174 0002 656e

application_data_hash:
           f1b3fc62d9ab9338309820615ba6782fa3bc7b633389bcf33ef8733e06c5852c
```

## Appendix B. Behavior under Failures (informative)

| Event | What happens |
| --- | --- |
| An offer or its response is lost. | The source can send another copy; a second offer of the same object changes nothing. |
| A packet of a range is lost. | The response is not whole; the recipient asks for the range again. |
| Responses arrive in another order than they were asked for. | Each belongs to its request by the exchange identifier, and its bytes go to the offset of that request. |
| Either device begins a new session, or the group state changes. | Open transfers end; the recipient asks for the ranges it lacks. |
| The recipient restarts. | It goes on with the ranges it has in nonvolatile memory, or begins anew. |
| The source restarts. | It goes on answering reads if it still has the object. |
| The content changes at the source. | The source answers `object_not_available`; if it does not notice, the recipient finds a mismatch. |
| The source deletes the object. | `object_not_available`; the recipient can go on with another source. |
| The storage of either device is damaged. | The recipient finds a mismatch. |
| The result is lost. | The recipient has the object; the source does not know it until another copy arrives. |
| The group state no longer permits transfers in both directions. | No read is answered; what the recipient has stays, and it goes on if a later group state permits it again. |
| The host is not reachable while a device lacks application data. | The device reads them from another group member that holds them. |
| Nobody holds the application data. | The case "not received" lasts until the group owner approves a group state with other data or a device with the data returns. |
