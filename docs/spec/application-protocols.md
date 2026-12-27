<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Application Protocols

## Abstract

This document defines three application protocols for the Ciphered Private Bus (CPB) and the form
they share. The form, Request and Response, ties a response to its request and lets a device refuse
to execute one request twice. The protocols are Echo, which shows that the application of another
device answers; Device Description, which says what a device is and which application protocols it
takes; and Transfer Receipt, which tells the sender of a transfer whether it arrived whole. A
protocol of another designer can use the same form, and Object Transfer, defined in a document of its
own, uses it. All of it is carried in the payload of ordinary transfers.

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
  - 1.4. What the Bus Provides
- 2\. Conventions
  - 2.1. Notation
  - 2.2. Named Numbers
  - 2.3. Added Fields
- 3\. Request and Response
  - 3.1. Messages
  - 3.2. Messages in Transfers
  - 3.3. Exchange Identifier
  - 3.4. Modes of a Request
  - 3.5. Requester
  - 3.6. Responder
  - 3.7. Memory of the Responder
  - 3.8. Notifications
  - 3.9. Errors
  - 3.10. Protocols That Use the Form
- 4\. Echo
- 5\. Device Description
  - 5.1. Messages
  - 5.2. Rules
- 6\. Transfer Receipt
  - 6.1. Messages
  - 6.2. Rules
- 7\. Limits
  - 7.1. Widths and Their Reasons
  - 7.2. Sizes
  - 7.3. Receive Limits and Open Transfers
- 8\. Extensibility
- 9\. Security Considerations
  - 9.1. Replay and Repeated Execution
  - 9.2. Forged Responses
  - 9.3. Amplification and Redirected Responses
  - 9.4. Exhaustion of Resources
  - 9.5. Parsing
  - 9.6. What Another Device Learns
  - 9.7. What a Network Observer Learns
  - 9.8. What the Protocols Do Not Provide
- 10\. Registries
  - 10.1. Exchange Message Kinds
  - 10.2. Exchange Error Codes
- 11\. References
  - 11.1. Normative References
  - 11.2. Informative References
- Appendix A. Examples (normative)
- Appendix B. Behavior under Failures (informative)

## 1. Introduction

The bus carries transfers and names, in the setup packet of each, the application protocol by which
the receiver reads its payload; it does not interpret the number ([FORMAT], Section 5). It gives the
sender no acknowledgement of delivery and no response ([GOALS], Outside the Bus). This document
defines what most applications need above that: a way to ask and be answered, a check that another
device answers, a description of a device, and a receipt for a transfer.

No protocol of this document is required of a device. The bus cannot tell whether an application
follows one. A device that implements a protocol of this document implements all the rules given for
it.

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus (application, application protocol, boot count, device, display name,
end-of-transfer flag, epoch, group, group state, key revocation, packet, payload, permission,
receiver, sender, session, setup packet, suspension, transfer) are used as the Glossary [GLOSSARY]
defines them. This document adds the following terms.

- **Exchange.** One request and the response or error to it, tied together by an exchange
  identifier.
- **Requester, responder.** The device that sends the request of an exchange, and the device the
  request is sent to.
- **Copy of a request.** One transfer that carries the request. Every copy of one request has the
  same bytes.
- **Notification.** A message to which there is no response.
- **Idempotent.** Said of a request whose repeated execution has the same intended effect as a
  single one, as [RFC9110], Section 9.2.2, defines it for the methods of HTTP.
- **Outcome.** What the application of the requester learns about an exchange (Section 3.5).

Where this document says that a device sends, takes or executes a message, it means the
implementation of the protocol on that device, above the CPB logical device.

### 1.3. Overview

| Protocol | Number | What it does | Transfers of an exchange |
| --- | --- | --- | --- |
| Echo (Section 4) | 0x0001 | shows that the application of another device answers, and how long an exchange takes | 2 |
| Device Description (Section 5) | 0x0002 | says what a device is and which application protocols it takes | 2, or 1 as a notification |
| Transfer Receipt (Section 6) | 0x0003 | tells the sender of a transfer whether it arrived whole | 2 |

Request and Response (Section 3) is a form and has no number of its own. A number tells the
application how to read a payload, and a request whose body is not defined cannot be read, so each
protocol that uses the form has its own number. Two more protocols that use it are defined in
documents of their own: Object Transfer (0x0004), which carries files and other large data
([OBJECT-TRANSFER]), and Membership Request (0x0005), with which a group member asks the host for
what only the group owner decides ([MEMBERSHIP-REQUEST]).

```text
requester                                              responder
    |                                                      |
    |  transfer: request, exchange (7, 42)                 |
    |----------------------------------------------------->|
    |                                                      |  executes
    |                transfer: response, exchange (7, 42)  |
    |<-----------------------------------------------------|
```

Each arrow is a whole transfer, a setup packet and the data packets after it. Both transfers have
the same application protocol number.

### 1.4. What the Bus Provides

The protocols rest on the following properties of the bus.

| Property | Where defined | Use in this document |
| --- | --- | --- |
| The receiver knows the sender of a packet, and only the receiver reads its payload. | [GOALS], goal 7 | An exchange identifier need not be unpredictable (Section 9.2). |
| A packet is taken at most once, and no packet of an ended pipe is taken. | [FORMAT], Sections 7.2 and 9.5 | One transfer is one copy of a message (Section 9.1). |
| The boot count of a device grows with each of its sessions, and the devices it exchanges packets with know it. | [FORMAT], Section 7.1; [API], Section 5.3 | It makes the exchange identifier unique and tells one session of the responder from another. |
| A receiver takes a packet of a transfer only while both sides hold the same group state. | [FORMAT], Section 9.5 | The requester can tell beforehand whether the responder may answer. |

The bus does not provide the following, and the protocols allow for it.

| Not provided | Where stated | Consequence in this document |
| --- | --- | --- |
| Delivery, responses and their timing. | [GOALS], Outside the Bus | The response is a transfer of its own, and the application decides how long to wait for it. |
| Repetition in an ended transfer: nothing follows the packet with the end-of-transfer flag. | [FORMAT], Section 9.5 | A message is repeated in a new transfer. |
| Taking a data packet that arrives before its setup packet. | [FORMAT], Section 9.5 | A message whose first two packets change places is lost. |
| Telling the sender that a packet is beyond the limit of the receiver. | [FORMAT], Section 9.5 | A request states how long a response the requester takes. |
| Permission to answer: a permission is one-way. | [GOALS], Bus Properties, 4 | An exchange needs a permission in each direction. |
| Continuing a transfer after a change of the group state or a new session. | [GOALS], goal 3 | The exchange identifier outlives the transfer and the session. |

## 2. Conventions

### 2.1. Notation

Messages are written in the presentation language of [FORMAT], Section 2, with its byte order, field
kinds and rules for malformed lists. `opaque name[...]` is a byte string that runs to the end of the
message. `ApplicationProtocol` is the enumeration of [FORMAT], Section 5, and takes every value.

Text is UTF-8 [RFC3629] and is not terminated.

### 2.2. Named Numbers

`max_payload_length` is defined in [FORMAT], Section 2.4. This document adds the following.

| Name | Value | Meaning |
| --- | --- | --- |
| `exchange_header_length` | 9 | bytes of `kind` and `exchange`, with which every message begins (Section 3.1) |
| `request_header_length` | 17 | bytes of a RequestMessage before `body` (Section 3.1) |
| `max_exchange_number` | 2^32 - 1 | the greatest exchange number of a session (Section 3.3) |
| `max_diagnostic_length` | 255 | the longest `diagnostic` of an ErrorMessage, in bytes (Section 3.9) |
| `max_echo_data_length` | 1007 | the longest data of an EchoBody, in bytes: `max_payload_length` less `request_header_length` (Section 4) |
| `max_description_text_length` | 128 | the longest `manufacturer`, `model` and `software_version`, in bytes (Section 5.1) |
| `max_asked_protocols` | 127 | the most numbers in a DescriptionRequestBody (Section 5.1) |
| `transfer_length_not_stated` | 0 | the `max_transfer_length` of a ProtocolEntry that states no limit (Section 5.1) |
| `appearance_not_stated` | 0 | the `appearance` of a device that does not state its kind (Section 5.1) |
| `max_os_name_length` | 32 | the longest `os_name`, in bytes (Section 5.1) |
| `max_os_version_length` | 32 | the longest `os_version`, in bytes (Section 5.1) |

### 2.3. Added Fields

A later version of this document may add fields at the end of the bodies of Device Description and
Transfer Receipt (Section 8). A device that takes such a body MUST read the fields it knows and skip
the bytes after them, as a CPB logical device does with a message of a later minor version
([FORMAT], Section 3.3) and a USB host with a descriptor longer than defined ([USB2], Section 9.5).
A device MUST NOT send bytes after the fields this document defines.

## 3. Request and Response

This section defines version 1 of the form.

### 3.1. Messages

```
enum : uint8 {
    request(0x01),
    response(0x02),
    error(0x03),
    notification(0x04)
} ExchangeMessageKind;               /* Section 10.1 */

struct {
    uint32 boot_count;               /* of the requester, at the first copy */
    uint32 exchange_number;          /* 0 .. max_exchange_number */
} ExchangeId;

struct {
    ExchangeMessageKind kind;        /* request */
    ExchangeId exchange;
    uint32 responder_boot_count;     /* of the responder, at the first copy */
    uint32 max_response_length;      /* data packets, at least one */
    opaque body[...];
} RequestMessage;

struct {
    ExchangeMessageKind kind;        /* response */
    ExchangeId exchange;             /* of the request */
    opaque body[...];
} ResponseMessage;

struct {
    ExchangeMessageKind kind;        /* error */
    ExchangeId exchange;             /* of the request */
    ExchangeErrorCode code;          /* Section 3.9 */
    opaque diagnostic[...];          /* at most max_diagnostic_length bytes, UTF-8 */
} ErrorMessage;

struct {
    ExchangeMessageKind kind;        /* notification */
    ExchangeId exchange;             /* chosen by the sender of the notification */
    opaque body[...];
} NotificationMessage;
```

- `exchange` identifies the exchange (Section 3.3). A response and an error carry that of the
  request unchanged.
- `responder_boot_count` is the boot count of the session of the responder to which the requester
  sent the first copy of the request (Section 3.4).
- `max_response_length` is the largest number of data packets the requester takes in the transfer of
  the response. The bus does not take the packets beyond the limit of a receiver and does not tell
  the sender ([FORMAT], Section 9.5), so without this field a response that is too long could not be
  told from a lost one. The `wLength` field of a USB request serves the same purpose ([USB2],
  Section 9.4.3).
- `body` is defined by the protocol that uses the form, and may be empty.

### 3.2. Messages in Transfers

One transfer carries one message, and all transfers of an exchange carry the application protocol
number of the protocol.

- The message is the concatenation of the payloads of the data packets of the transfer, in the order
  of their packet numbers. It begins in packet 1.
- Every data packet but the last MUST carry exactly `max_payload_length` bytes. The place of the
  payload of a packet in the message is thus known without the other packets. The last packet MAY
  carry fewer bytes or, after another data packet, none.
- The part of a RequestMessage before `body`, and the whole of an ErrorMessage, lie in packet 1.
- `max_transfer_length` of the setup packet is the number of data packets of the message or, when
  the sender does not know that number yet, an upper bound of it.
- The message is whole when the receiver has taken every packet from 1 to the one with the
  end-of-transfer flag. A receiver MUST NOT treat a message as whole before that, and discards what
  it holds of a message when the transfer ends before.
- A device MUST discard, without an answer, a message whose packet 1 is shorter than
  `exchange_header_length` or whose `kind` is not one that Section 10.1 assigns, and SHOULD log it.

### 3.3. Exchange Identifier

An ExchangeId is compared as a pair, `boot_count` first and `exchange_number` second.

- For a new exchange and for a new notification, the device takes the boot count of its current
  session as `boot_count` and an `exchange_number` above every one it has used in that session.
  Every ExchangeId that a device makes is thus greater than all it made before. One counter serves
  all other devices and all protocols.
- A device that has used `max_exchange_number` MUST begin a new session before its next new
  exchange, as it does when it needs more transfer numbers ([FORMAT], Section 13.1).
- Every copy of a request carries the ExchangeId of the first copy, also when the requester has
  begun a new session since.

A device increases its boot count with every session and never lowers it ([GOALS], Assumptions, 4),
so an ExchangeId is unique for the key of the requester without a random number. A device that
enters the group again after a stop has a new key and is another device to the rest of the group. A
responder compares ExchangeIds and MUST NOT draw any other conclusion from their fields.

### 3.4. Modes of a Request

The specification of a protocol gives each of its requests one of two modes.

- **Idempotent.** Executing the request again changes nothing. The responder answers every copy and
  need not remember any. The requests of Sections 4 to 6 are idempotent.
- **At most once.** The request has an effect that must not be repeated, such as opening a lock. The
  responder remembers the exchange identifiers it has executed or refused (Section 3.7) and
  executes no copy of a request after the first.

The guarantee of the second mode is this: **a request, however many copies of it are sent, is
executed at most once, provided that every copy has the same bytes.** The responder alone enforces
it. A pipe joins two current sessions, so the first copy carries the current boot count of the
responder; a copy with another `responder_boot_count` is one that belongs to an earlier session of
the responder, of which the responder may have forgotten the exchange identifiers, and the responder
does not execute it (Section 3.6).

A message with other bytes is another request, and the guarantee does not join the two. In
particular, a requester that writes the present boot count of the responder into a repeated request
makes a new request, and a responder that has begun a new session since the first one executes it.

Message deduplication in CoAP is relaxed in the same way for idempotent requests ([RFC7252],
Section 4.5).

### 3.5. Requester

Before it sends a request, the requester checks that the group state permits transfers in both
directions, that neither device is suspended, and that the key of the responder is neither revoked
nor known to be copied ([API], Section 5.3). If one of these fails, it MUST NOT send the request,
and it tells the application the reason.

The requester:

1. MUST be ready to take a response of `max_response_length` data packets in a transfer of this
   protocol (Section 7.3);
2. MUST set `responder_boot_count` to the boot count of the session of the responder that it holds
   when it opens the transfer of the first copy;
3. remembers the ExchangeId, the responder and the protocol of the exchange until the exchange has
   an outcome;
4. MUST make every further copy of the request a new transfer with the same bytes as the first,
   `responder_boot_count` included, and MUST NOT send two different requests with one ExchangeId;
5. sends a further copy only when the application decides so. This document sets no time to wait and
   no number of copies. An application that repeats requests SHOULD take the lack of a response for
   congestion and lengthen the interval between copies ([RFC8085], Section 3.1.1).

The first whole ResponseMessage or ErrorMessage that comes from the responder, in the protocol of
the request and with the ExchangeId of an exchange that has no outcome yet, decides the exchange.
The requester MUST discard every other response and error, and SHOULD log it.

| Outcome | When |
| --- | --- |
| response | a ResponseMessage arrived and its body follows the specification of the protocol |
| error | an ErrorMessage arrived; its code says whether the request was executed (Section 3.9) |
| response not understood | a response or error with the ExchangeId arrived, but it is malformed, its transfer has a `max_transfer_length` above `max_response_length`, or its body does not follow the specification of the protocol; the request may have been executed |
| unknown | the application stopped waiting; the request may have been executed |

The implementation SHOULD give the application, together with the outcome, the cause that the CPB
logical device has reported, if there is one, such as the end of a transfer, a new session of the
other device or a key revocation.

In the mode at most once, a copy sent after the responder has begun a new session is not executed.
It can still bring the response that the responder has kept.

A device MUST NOT send any message in answer to a response, an error or a notification.

### 3.6. Responder

The responder takes the first line of the table whose condition holds. Lines 3 to 6 apply only to
requests of the mode at most once; for an idempotent request the responder ignores
`responder_boot_count`. "Its error" is an ErrorMessage with the code named (Section 3.9).

| Line | Condition | Action |
| --- | --- | --- |
| 1 | The payload of packet 1 is shorter than `request_header_length`, or `max_response_length` is 0. | Discards the message without an answer; SHOULD log it. |
| 2 | The responder cannot send to the requester: the group state gives it no permission to, or it is suspended. | Discards the message without an answer and does not execute it. |
| 3 | The request with this ExchangeId is being executed. | Discards the copy; the response follows when the execution ends. |
| 4 | The ExchangeId is remembered as executed or refused, and the response or error is kept. | Sends the same response or error again. |
| 5 | The ExchangeId is remembered as executed, and the response is not kept. | Its error is `response_not_kept`. |
| 6 | The ExchangeId is not remembered, and it is not above the threshold (Section 3.7) or `responder_boot_count` is not the boot count of the current session of the responder. | Its error is `outcome_unknown`. |
| 7 | `max_transfer_length` of the setup packet is above the longest request the responder takes. | Its error is `request_too_long`. |
| 8 | The responder has no room to execute the request now. | Its error is `busy`. |
| 9 | A packet other than the last is shorter than `max_payload_length`, or the body does not follow the specification of the protocol. | Its error is `malformed_request`. |
| 10 | None of the above. | Remembers the ExchangeId in the mode at most once, executes the request, and sends the response or an error. |

A message of the kind response or error is dealt with as Section 3.5 says, and a notification as
Section 3.8 says.

- The responder executes a request only when the message is whole (Section 3.2). It MAY act on lines
  1 to 8 as soon as it has taken packet 1; it then ignores the packets that follow.
- The responder MUST remember the ExchangeId before it begins to execute a request of the mode at
  most once.
- The transfer of a response MUST NOT have a `max_transfer_length` above `max_response_length` of
  the request. If the response is longer, the responder sends the error `response_too_long` instead.
- An ErrorMessage always fits in one data packet.
- A responder MAY discard any request without an answer. The requester cannot tell this from a loss.
- A device that does not implement a protocol sends nothing in answer to its messages: an answer in
  a form that the protocol does not define would itself break the protocol. Device Description
  (Section 5) tells beforehand which protocols a device takes.

### 3.7. Memory of the Responder

For the mode at most once, the responder keeps, for each pair of a requester and an application
protocol, a set of records and a threshold. A record holds an ExchangeId, whether its request is
being executed, and the response or error, if the responder keeps it. The threshold is the greatest
ExchangeId of the pair whose record the responder has forgotten; a pair without a forgotten record
has no threshold, and every ExchangeId is above it. The record of a refused request keeps at least
the code of the error. The bus keeps a threshold of transfer numbers for the same purpose ([GOALS],
goal 4).

- A responder that forgets a record MUST raise the threshold to its ExchangeId, unless the threshold
  is already above it. It MUST NOT forget the record of a request that is being executed. One record
  and the threshold are enough.
- The responder MUST keep the thresholds until its session ends. It MAY then forget all records and
  thresholds, except the records of requests that are being executed, since line 6 refuses every
  copy that belongs to an earlier session. It finishes the requests that are being executed and
  sends their responses in the new session.
- A responder MUST NOT execute a request that it has refused, whichever copy arrives later. When the
  responder refuses a request of the mode at most once with an error of lines 7 to 9, it MUST record
  the ExchangeId as refused or raise the threshold to it. Otherwise a copy that arrives late could
  be executed after the requester has learned of the refusal.
- A responder that has no room even for a threshold of a new requester MUST discard the request
  without an answer and MUST NOT execute it.

The records need not be written to nonvolatile memory.

### 3.8. Notifications

A notification needs only the permission from its sender to its receiver, and its sender does not
learn whether it arrived. A sender that sends one notification again sends the same bytes in a new
transfer. A receiver MUST discard a notification whose `exchange` it has already taken from that
sender in that protocol where the specification of the protocol asks for it. A receiver discards a
notification in a protocol that defines none, and SHOULD log it.

### 3.9. Errors

```
enum : uint16 {
    malformed_request(0x0001),
    not_supported(0x0002),
    not_allowed(0x0003),
    request_too_long(0x0004),
    busy(0x0005),
    response_too_long(0x0006),
    execution_failed(0x0007),
    response_not_kept(0x0008),
    outcome_unknown(0x0009),
    protocol_specific_first(0x8000),
    protocol_specific_last(0xFFFF)
} ExchangeErrorCode;                 /* Section 10.2 */
```

| Code | Meaning | Was the request executed? |
| --- | --- | --- |
| `malformed_request` | the message or its body does not follow the specification of the protocol | no |
| `not_supported` | the responder implements the protocol but not this request | no |
| `not_allowed` | the application of the responder does not allow this request to this requester | no |
| `request_too_long` | the request is longer than the responder takes | no |
| `busy` | the responder has no room to execute the request now | no |
| `response_too_long` | the response does not fit in `max_response_length` | possibly |
| `execution_failed` | the responder began to execute the request and could not finish | possibly |
| `response_not_kept` | the request was executed earlier and its response is no longer kept | yes |
| `outcome_unknown` | the exchange identifier is old, or the request belongs to an earlier session of the responder, which does not know whether it executed it | unknown; no, if the requester sent only one copy |
| any other value below `protocol_specific_first` | not assigned by this version of the form | possibly |
| `protocol_specific_first` to `protocol_specific_last` | assigned by the specification of the protocol | as that specification says; possibly, if the requester does not know the code |

The application decides by `code`. `diagnostic` is text for a log and MUST NOT be used to decide
anything. A responder leaves it empty when its diagnostics are in release mode and MAY put the cause
of the error there in debug mode ([API], Section 9.3); in both modes it SHOULD write the cause to
its own log. A requester that takes an ErrorMessage whose `diagnostic` is longer than
`max_diagnostic_length` or is not valid UTF-8 uses the code and ignores the diagnostic.

### 3.10. Protocols That Use the Form

The specification of a protocol that uses the form MUST state:

- its application protocol number and the version of the form, written "Request and Response,
  version 1";
- the mode of each request (Section 3.4). If it has requests of both modes, the responder MUST be
  able to tell the mode from the part of the body in packet 1. A responder that cannot tell it sends
  the error `malformed_request` and does not execute the request;
- the bodies of its requests and responses;
- the greatest length of a request and of a response, in data packets;
- its own error codes, if it has any, each with whether the request was executed;
- its notifications, if it has any, with their bodies and whether the receiver discards one it has
  already taken.

A response with an empty body tells the requester that its request was executed. A protocol that
uses the form needs no other receipt.

The form sets no order between exchanges. A requester whose second request depends on the first
waits for the outcome of the first.

The form has no provisional response and no way to cancel a request. A protocol whose requests take
long to execute defines two requests, one that starts the work and one that asks for its state.

Packet 1 has room for the first 1007 bytes of the body of a request (`max_payload_length` less
`request_header_length`) and for the first 1015 bytes of the body of a response or a notification
(`max_payload_length` less `exchange_header_length`).

## 4. Echo

Echo has the application protocol number 0x0001 and uses version 1 of Request and Response. The
responder returns the bytes of the request, as the echo message of ICMP does [RFC792]. A response
shows that the application of the responder was working after the request was sent.

```
struct {
    opaque data[...];                /* 0 .. max_echo_data_length bytes */
} EchoBody;
```

EchoBody is the body of the request and of the response.

- The request is idempotent. Its length and that of the response are one data packet, and the
  requester sets `max_response_length` to one.
- The responder MUST return `data` unchanged. If the data of the response differ from those of the
  request, the outcome is "response not understood".
- `data` has no length field of its own. The Heartbeat extension of TLS carries one ([RFC6520],
  Section 4), and an implementation that trusted it without a check sent out other parts of its
  memory [CVE-2014-0160].
- Each new probe is a new exchange. If an exchange had several copies, the requester cannot tell
  which of them was answered, and MUST NOT measure the time of the exchange by it ([RFC8085],
  Section 3.1.1).
- The CPB logical device reports when it last accepted a message from a device ([API], Section 5.3).
  An application SHOULD look at that time before it sends a probe. The time also moves with a packet
  that the network has delayed, whereas a response to a probe was sent after the probe.
- The lack of a response has the outcome "unknown"; it does not show that the responder has stopped
  working.
- The protocol has no notifications and no error codes of its own.

## 5. Device Description

Device Description has the application protocol number 0x0002 and uses version 1 of Request and
Response. A device says what it is and which application protocols it takes from the device that
asks. Since a device sends nothing in answer to a protocol it does not implement (Section 3.6), this
is how another device learns beforehand which protocols it can use.

### 5.1. Messages

```
struct {
    ApplicationProtocol asked<0..2^8-1>;       /* at most max_asked_protocols numbers */
} DescriptionRequestBody;

struct {
    ApplicationProtocol number;
    uint32 max_transfer_length;                /* data packets, or transfer_length_not_stated */
    opaque private_name<0..2^8-1>;             /* empty unless number is for private use */
} ProtocolEntry;

struct {
    opaque manufacturer<0..2^8-1>;             /* UTF-8, at most max_description_text_length */
    opaque model<0..2^8-1>;                    /* UTF-8, at most max_description_text_length */
    opaque software_version<0..2^8-1>;         /* UTF-8, at most max_description_text_length */
    ProtocolEntry protocols<0..2^16-1>;        /* in increasing order of number */
    uint16 appearance;                         /* the kind of device, or appearance_not_stated */
    opaque os_name<0..2^8-1>;                  /* at most max_os_name_length */
    opaque os_version<0..2^8-1>;               /* UTF-8, at most max_os_version_length */
} DeviceDescription;
```

DescriptionRequestBody is the body of the request. DeviceDescription is the body of the response and
of the notification.

- `asked` names the protocols the requester asks about, in any order; a number that is repeated
  counts once. An empty list asks about all.
- `manufacturer`, `model` and `software_version` are for people. Each MAY be empty, and an empty one
  means that the device does not state it.
- `protocols` has at most one entry for each number. A description whose entries are not in
  increasing order of `number`, or repeat one, is malformed.
- `max_transfer_length` is the largest number of data packets that the device takes in one transfer
  of the protocol. In a protocol that uses the form, it is the length of the longest request or
  notification that the device takes; the length of a response is limited by `max_response_length` of
  its request. The bus does not tell a sender the limit of the receiver ([FORMAT], Section 9.5);
  stating it here is a choice of the application, and an application that does not state it writes
  `transfer_length_not_stated`.
- `private_name` tells apart two private protocols whose designers chose the same number. For a
  number between `private_use_first` and `private_use_last` it MUST NOT be empty, and for any other
  number it MUST be empty; a description that breaks this is malformed. The name consists of ASCII
  letters, digits, hyphens and periods, begins with the reversed domain name of the designer of the
  protocol, as an interface name of D-Bus does ([DBUS], Valid Names: Interface names), and is
  compared byte for byte. An example is `com.example.lamp`.
- `appearance` is the kind of device, for people: a value of the registry Appearance Values of
  Bluetooth ([BLUETOOTH], Section 2.6). Its ten high bits are a category and its six low bits a
  subcategory. For example, 0x0040 is a phone, 0x0080 a computer, 0x0083 a laptop, 0x00C0 a watch and
  0x0540 a sensor. A device whose kind is not in the registry, or that does not state it, writes
  `appearance_not_stated`, which the registry calls Unknown. An application that does not know the
  subcategory shows the category, and one that does not know the category takes the kind as not
  stated; a value it does not know does not make the description malformed.
- `os_name` is the name of the operating system without its version, written as `ID` in the file
  os-release [OS-RELEASE]: lowercase ASCII letters, digits, periods, underscores and hyphens. A
  description whose `os_name` has any other character is malformed. `os_version` is the version of
  the operating system, for people. An empty `os_name` or `os_version` means that the device does not
  state it.
- A description that ends before `os_version` does is malformed: the last three fields are present
  also when they state nothing.

### 5.2. Rules

- The request is idempotent and is one data packet long.
- The device lists only the protocols it takes from the device it answers. If the requester asks
  about a number that the device does not take from it, the description has no entry for that
  number.
- The device MAY send its description as a notification, for example when it may not receive from
  the other device, or when its list has changed.
- A description with one entry always fits in one data packet (Section 7.2). A requester that takes
  one data packet asks about one number. A requester that gets the error `response_too_long` asks
  about fewer numbers.
- An entry with `transfer_length_not_stated` means only that the device does not state its limit. A
  sender that exceeds a stated limit loses the packets above it. In a protocol that does not use
  the form, nothing else tells the sender of this.
- The description has no display name, which the bus carries and checks itself ([FORMAT], Section
  9.13), and no serial number, since the key of a device identifies it.
- A description is what the device says of itself. An application that shows it to a person SHOULD
  show it as such, and MUST NOT grant anything on the strength of it.
- A description can become out of date. A requester SHOULD ask again when the other device begins a
  new session.
- The protocol has no error codes of its own.

## 6. Transfer Receipt

Transfer Receipt has the application protocol number 0x0003 and uses version 1 of Request and
Response. The sender of a transfer asks its receiver whether the transfer has arrived whole. It
serves protocols that have no response, such as those that carry streams or a file in one long
transfer, and notifications. Object Transfer has no need of it ([OBJECT-TRANSFER], Section 1.4).

### 6.1. Messages

```
struct {
    uint32 boot_count;               /* of the sender of the transfer, when it opened it */
    uint32 group_state_number;       /* of the group state in which it opened it */
    uint32 transfer_number;
} TransferName;

struct {
    TransferName transfer;           /* from the requester to the responder */
} ReceiptRequestBody;

enum : uint8 {
    complete(0x01),
    incomplete(0x02),
    unknown(0x03)
} TransferReceipt;

struct {
    TransferReceipt receipt;
} ReceiptResponseBody;
```

Transfer numbers begin again in each session and each group state ([FORMAT], Section 9.5), so all
three fields are needed to name a transfer. The epoch is not needed: a session does not outlast its
epoch ([FORMAT], Section 7.1), so the boot count belongs to one epoch only.

| Receipt | What it means | What it does not mean |
| --- | --- | --- |
| `complete` | the application of the responder has taken every packet of the transfer from 1 to the one with the end-of-transfer flag | that the data are stored, processed or correct |
| `incomplete` | the transfer is open at the responder, and packets of it are missing | that the missing packets are lost: they may be on their way |
| `unknown` | the responder knows nothing of the transfer: it did not arrive, it was cut short, or the responder has forgotten it or has begun a new session | that the transfer did not arrive |

The value 0x00 is reserved. A requester that takes any value other than those defined reads it as
`unknown`.

### 6.2. Rules

- The request is idempotent. It and the response are one data packet long, and the requester sets
  `max_response_length` to one.
- The requester MAY ask at any time, also before it has sent the last packet. The answer changes
  with time, so each new question MUST be a new exchange.
- The responder answers only about transfers that the requester sent to it. The transfer that a
  request names is therefore always one of the requester, and a request cannot name that of another
  device.
- The responder makes the name of a transfer when its CPB logical device reports that the transfer
  has opened. It takes the boot count of the sender and the number of its own group state from the
  state of the CPB logical device before it gives that device any further input ([API], Section
  3.2), so that they are those with which the transfer was opened.
- How many ended transfers a responder remembers is a choice of its application. `unknown` is always
  allowed.
- A requester MUST NOT take `unknown` as proof that the transfer did not arrive. Where a second
  execution would do harm, the protocol uses requests of the mode at most once (Section 3.4) in
  place of a receipt.
- A device does not send a receipt that was not asked for: the protocol has no notifications. It has
  no error codes of its own.

## 7. Limits

### 7.1. Widths and Their Reasons

| Field | Width | Range | Reason |
| --- | --- | --- | --- |
| `kind` of a message | uint8 | 4 values used | as `kind` of a bus message ([FORMAT], Section 13.1) |
| `boot_count`, `responder_boot_count` | uint32 | | as the boot count of the bus ([FORMAT], Section 13.1) |
| `exchange_number` | uint32 | 0..2^32 - 1 | as `transfer_number` ([FORMAT], Section 13.1): each exchange has at least one transfer, so transfer numbers do not last longer within one group state |
| `max_response_length`, `max_transfer_length` | uint32 | 1..2^32 - 1; 0 in a ProtocolEntry is `transfer_length_not_stated` | as `max_transfer_length` of a setup packet ([FORMAT], Section 9.5) |
| `code` | uint16 | Section 10.2 | half of the values are left to the protocols that use the form |
| `diagnostic` | 0..255 bytes | | as the longest display name ([FORMAT], Section 13.1); an error then always fits in one data packet |
| `data` of an EchoBody | 0..1007 bytes | | the request fits in one data packet |
| `manufacturer`, `model`, `software_version` | 0..128 bytes each | | with three such texts, a description with one entry for a private protocol is at most 728 bytes and fits in one data packet; with 255 bytes each it could be 1109 |
| `appearance` | uint16 | 0 is `appearance_not_stated` | the width of the registry it is from [BLUETOOTH] |
| `os_name` | 0..32 bytes | | room for a name of several words joined by hyphens, and a description with one entry still fits in one data packet |
| `os_version` | 0..32 bytes | | the version of a system, not of a program, which is in `software_version` |
| `private_name` | 0..255 bytes | | as the names of D-Bus, which have at most 255 bytes [DBUS] |
| `asked` | 0..127 numbers | | the 2-byte numbers that fit in a list of at most 255 bytes |
| `protocols` | up to 65 535 bytes | | the width of the list; the entries for all protocols of a device are expected to be far fewer |

### 7.2. Sizes

Sizes in bytes. A data packet is 49 bytes and its payload, and a setup packet 50 bytes ([FORMAT],
Section 9.5).

| Message | Size |
| --- | --- |
| Echo request, response | 17 + data, 9 + data |
| Device Description request | 18 + 2 per number asked about, at most 272 |
| Device Description response or notification with one entry | at most 728 |
| Device Description response or notification, the largest | 66 001, in 65 data packets |
| Transfer Receipt request, response | 29, 10 |
| Error | 11 + diagnostic, at most 266 |

An entry for a number that is not for private use is 7 bytes. Beside the longest texts, 79 such
entries fit in one data packet.

### 7.3. Receive Limits and Open Transfers

The bus has one receive limit for each application protocol number ([API], Section 6.2). It does not
tell requests from responses, so a device that both sends requests and answers them in one protocol
MUST set the limit to the greater of the longest request it takes and the largest
`max_response_length` it sends. It then applies the smaller of the two itself: a request that is too
long gets the error `request_too_long` (Section 3.6), and a response that is longer than the
`max_response_length` of its request has the outcome "response not understood".

A receiver holds a transfer until it forgets it ([API], Section 6.1), and the number of transfers it
can hold at once is limited. The implementation of the form, rather than the application above it,
SHOULD forget the transfer of a message as soon as it has taken the message whole or discarded it.
Forgetting raises the threshold of the sender and drops every transfer at or below it ([GOALS], goal
4), so the implementation MUST put this off while an earlier transfer of the same sender is still
wanted, in whatever protocol.

## 8. Extensibility

No message carries a version. A change to a protocol with which earlier implementations cannot work
gets a new application protocol number, and Device Description shows which numbers a device takes.

| What changes | How |
| --- | --- |
| Bodies of Device Description and Transfer Receipt | A later version of this document may add fields at the end only (Section 2.3). |
| Body of Echo | It is not extended: the whole body is data. |
| Values of TransferReceipt | A later version of this document may add values; a requester reads one it does not know as `unknown`. |
| Kinds of messages and error codes of the form | Only a new version of the form adds them. A device discards a message of a kind it does not know (Section 3.2) and takes an error code it does not know to mean that the request was possibly executed (Section 3.9). |
| The form, incompatibly | The form gets a new version number. A protocol moves to it only under a new application protocol number. |

A private protocol uses the form by taking a number for private use ([FORMAT], Section 16.4),
stating "Request and Response, version 1" in its specification and giving what Section 3.10 asks
for. It needs no registration. Its devices give its `private_name` in their descriptions.

Files and other large data are carried by Object Transfer [OBJECT-TRANSFER], which uses the form.

## 9. Security Considerations

The attacker is that of the Goals [GOALS], Attacker and Assumptions: it controls the network and may
have compromised some devices of the group. Confidentiality, integrity and the identity of the
sender come from the bus. The protocols add one protection of their own, against repeated execution.
This section follows [RFC3552].

### 9.1. Replay and Repeated Execution

An attacker on the network can deliver a recorded packet again. The bus takes a packet at most once
and opens no packet of an ended pipe ([FORMAT], Section 15), so no copy of a request comes into
being without the requester.

The requester itself can send a request again, and the first copy may have been executed. In the
mode at most once, the records and the threshold (Section 3.7) stop a copy within one session of the
responder, and `responder_boot_count` stops a copy that belongs to an earlier one. This holds for
copies with the same bytes. A request with a new exchange identifier or another
`responder_boot_count` is a new request (Section 3.4). If the same action asked for in two different
requests must not be carried out twice, the protocol needs a rule of its own for it.

### 9.2. Forged Responses

Exchange identifiers are predictable. The bus authenticates the sender of every packet, and the
requester takes a response only from the device it asked, in the protocol it asked in and for an
open exchange (Section 3.5), so another device cannot answer in its place. In CoAP without transport
security this protection rests on a random token ([RFC7252], Section 5.3.1).

A compromised responder can answer anything, also before it has taken the request, since it can
guess the identifier. A response shows what the responder says and not what it has done.

### 9.3. Amplification and Redirected Responses

A response can be longer than its request ([RFC7252], Section 11.3). A request for a description of
all protocols is 117 bytes with its setup packet. The response is at most 1123 bytes in one data
packet, about 10 times as much, and at most 69 236 bytes in 65 data packets, about 592 times as
much. Only a device to which the group state gives a permission can ask, each copy is taken once,
and `max_response_length` limits the response. A responder MAY set a lower limit of its own and send
the error `response_too_long`.

The transport is outside the bus, and the bus does not authenticate transport addresses. An attacker
on the path can forward a genuine request from another address, and a responder that sends its
response to the address of the last message sends it there ([RFC7252], Section 11.4). The
application chooses the path ([API], Section 11.1), and SHOULD NOT move to a new address because of
a single message.

### 9.4. Exhaustion of Resources

A compromised device with a permission can use up the memory, the capacity of the network and the
battery of a responder. A responder is always allowed to stay silent and has the error `busy`; the
receive limit bounds each request; and the host can suspend the device ([GOALS], goal 9). Transfers
of all senders share the places for open transfers ([API], Section 6.1), so an implementation SHOULD
limit how many it holds for one sender.

The records of Section 3.7 are kept for each requester. A responder that runs out of room for them
refuses new requests; it MUST NOT make room by dropping a threshold.

### 9.5. Parsing

A list with a length field can state more bytes than the message has. An implementation MUST compare
each length with the bytes that remain before it reads or copies the content. Echo has no length
field for this reason (Section 4).

### 9.6. What Another Device Learns

- **Device Description** gives the manufacturer, the model, the software version, the kind of
  device, the operating system with its version, and the protocols that the device takes. The version
  of the software or of the operating system helps to choose a known vulnerability, as [RFC9110],
  Section 10.2.4, warns about the product information of a server. A device may leave each of these
  not stated, and may state to one device what it does not state to another.
- **Echo and Transfer Receipt** show that the application works, and when. A receipt tells a device
  only about transfers of its own.
- **Errors** give a code. The cause is in `diagnostic` only while the diagnostics of the responder
  are in debug mode, and every device that may send it requests can then read it.
- **Silence** to a protocol that is not implemented tells as little as a loss. A device with a
  permission can still find out, by trying, which protocols a device answers.

### 9.7. What a Network Observer Learns

The bus seals the messages and the application protocol number, but not the length or the time of a
packet ([FORMAT], Section 15). The data packets of the short exchanges have fixed lengths:

| Exchange | Data packet of the request, bytes | Data packet of the response, bytes |
| --- | --- | --- |
| Echo without data | 66 | 58 |
| Transfer Receipt | 78 | 59 |
| Device Description, all protocols | 67 | 67 or more |

From these an observer can guess the protocol, from the delay of a response how busy a device is or
whether it sleeps, and from regular intervals that a device is being polled. Neither the bus nor
these protocols pad messages or hide their timing.

### 9.8. What the Protocols Do Not Provide

The protocols do not promise:

- that a request or a response arrives, or when;
- that a device that stays silent has stopped working, or that one that has answered still works;
- that the data of a transfer with the receipt `complete` are stored or processed;
- that a description is true: the bus vouches only for the key that sent it;
- that a request is executed: the mode at most once does not mean exactly once;
- that an action is carried out only once when it is asked for in requests with different bytes, a
  changed `responder_boot_count` included;
- that the outcome of a request becomes known when the responder restarts while it executes it.

## 10. Registries

The registries of this section are kept by this document; there is no IANA registration. The words
"reserved" and "unassigned" have the meaning of [RFC8126], Section 6. The numbers of the protocols
themselves are in the registry of [FORMAT], Section 16.4 and Appendix A.4.

### 10.1. Exchange Message Kinds

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `request` | Section 3.1 |
| 0x02 | `response` | Section 3.1 |
| 0x03 | `error` | Section 3.1 |
| 0x04 | `notification` | Section 3.1 |
| 0x05-0xFF | unassigned | |

A kind is assigned only by a new version of the form (Section 8).

### 10.2. Exchange Error Codes

| Value | Name | Defined in |
| --- | --- | --- |
| 0x0000 | reserved | |
| 0x0001 | `malformed_request` | Section 3.9 |
| 0x0002 | `not_supported` | Section 3.9 |
| 0x0003 | `not_allowed` | Section 3.9 |
| 0x0004 | `request_too_long` | Section 3.9 |
| 0x0005 | `busy` | Section 3.9 |
| 0x0006 | `response_too_long` | Section 3.9 |
| 0x0007 | `execution_failed` | Section 3.9 |
| 0x0008 | `response_not_kept` | Section 3.9 |
| 0x0009 | `outcome_unknown` | Section 3.9 |
| 0x000A-0x7FFF | unassigned | |
| 0x8000-0xFFFF | protocol-specific | the specification of each protocol |

A code below 0x8000 is assigned only by a new version of the form (Section 8). A code from 0x8000 on
is assigned by the specification of the protocol that uses it and has a meaning only in that
protocol.

## 11. References

### 11.1. Normative References

- [API] "Ciphered Private Bus: C Interface", [api.md](api.md).
- [BLUETOOTH] Bluetooth SIG, "Assigned Numbers", 9 December 2026,
  <https://www.bluetooth.com/specifications/assigned-numbers/>.
- [FORMAT] "Ciphered Private Bus: Message Format", [format.md](format.md).
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC3629] Yergeau, F., "UTF-8, a transformation format of ISO 10646", STD 63, RFC 3629,
  DOI 10.17487/RFC3629, November 2003.
- [RFC8126] Cotton, M., Leiba, B., and T. Narten, "Guidelines for Writing an IANA Considerations
  Section in RFCs", BCP 26, RFC 8126, DOI 10.17487/RFC8126, June 2017.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.

### 11.2. Informative References

- [CVE-2014-0160] OpenSSL Project, "TLS heartbeat read overrun (CVE-2014-0160)", OpenSSL Security
  Advisory, 7 April 2014, <https://openssl-library.org/news/secadv/20140407.txt>.
- [DBUS] "D-Bus Specification", version 0.43, section Message Protocol: Valid Names,
  <https://dbus.freedesktop.org/doc/dbus-specification.html>.
- [MEMBERSHIP-REQUEST] "Ciphered Private Bus: Membership Request",
  [membership-request.md](membership-request.md).
- [OBJECT-TRANSFER] "Ciphered Private Bus: Object Transfer",
  [object-transfer.md](object-transfer.md).
- [OS-RELEASE] systemd, "os-release: Operating system identification",
  <https://www.freedesktop.org/software/systemd/man/latest/os-release.html>.
- [USB2] USB Implementers Forum, "Universal Serial Bus Specification", Revision 2.0,
  27 April 2000.
- [RFC792] Postel, J., "Internet Control Message Protocol", STD 5, RFC 792,
  DOI 10.17487/RFC0792, September 1981.
- [RFC3552] Rescorla, E. and B. Korver, "Guidelines for Writing RFC Text on Security
  Considerations", BCP 72, RFC 3552, DOI 10.17487/RFC3552, July 2003.
- [RFC6520] Seggelmann, R., Tuexen, M., and M. Williams, "Transport Layer Security (TLS) and
  Datagram Transport Layer Security (DTLS) Heartbeat Extension", RFC 6520, DOI 10.17487/RFC6520,
  February 2012.
- [RFC7252] Shelby, Z., Hartke, K., and C. Bormann, "The Constrained Application Protocol (CoAP)",
  RFC 7252, DOI 10.17487/RFC7252, June 2014.
- [RFC8085] Eggert, L., Fairhurst, G., and G. Shepherd, "UDP Usage Guidelines", BCP 145, RFC 8085,
  DOI 10.17487/RFC8085, March 2017.
- [RFC9110] Fielding, R., Ed., Nottingham, M., Ed., and J. Reschke, Ed., "HTTP Semantics", STD 97,
  RFC 9110, DOI 10.17487/RFC9110, June 2022.

## Appendix A. Examples (normative)

Each example gives a whole message, that is, the payload of data packet 1, in hexadecimal; spaces
and line breaks separate the fields. In all of them the boot count of the requester is 7 and that of
the responder is 3.

### A.1. Echo

Exchange number 42, data `cafe`. The request is 19 bytes and the response 11.

```text
request:   01 00000007 0000002a 00000003 00000001 cafe
response:  02 00000007 0000002a cafe
```

### A.2. Device Description

Exchange number 44. The requester asks about all protocols; the request is 18 bytes. The response is
77 bytes: the manufacturer is "Example", the model is "Lamp 2", the software version is not stated,
and the list of 37 bytes has Echo, Device Description and the private protocol 0xF001 named
`com.example.lamp`, which takes four data packets in one transfer. The device is a desk light, 0x0585,
and its operating system is "linux" of version "6.12".

```text
request:   01 00000007 0000002c 00000003 00000001 00
response:  02 00000007 0000002c
           07 4578616d706c65
           06 4c616d702032
           00
           0025
           0001 00000001 00
           0002 00000001 00
           f001 00000004 10 636f6d2e6578616d706c652e6c616d70
           0585
           05 6c696e7578
           04 362e3132
```

### A.3. Transfer Receipt

Exchange number 43. The requester asks about its transfer 5, which it opened in the session with
boot count 7 under group state 12; the transfer has arrived whole. The request is 29 bytes and the
response 10.

```text
request:   01 00000007 0000002b 00000003 00000001 00000007 0000000c 00000005
response:  02 00000007 0000002b 01
```

### A.4. Error

Exchange number 46 of any protocol that uses the form. The responder has no room to execute the
request and gives no diagnostic; the error is 11 bytes.

```text
error:     03 00000007 0000002e 0005
```

## Appendix B. Behavior under Failures (informative)

| Event | Idempotent request | Request of the mode at most once |
| --- | --- | --- |
| The request or part of it is lost. | No response; the requester can send another copy. | No response; another copy is executed, once. |
| The response is lost. | Another copy is answered again; the new response may be more recent. | Another copy brings the response that is kept, or `response_not_kept`. |
| The network delivers a packet twice. | The bus discards the second. | The same. |
| Two copies of the request arrive. | Two responses; the requester takes the first. | One execution. |
| A data packet arrives before the setup packet. | As a loss. | As a loss. |
| Data packets arrive in another order after the setup packet. | The message is put together by packet number. | The same. |
| Requests arrive in another order than they were sent. | No effect. | A request with a lower identifier may be at or below the threshold: `outcome_unknown`, not executed. |
| The requester restarts. | It has forgotten its open exchanges and discards their responses. | The same. A requester that has stored the whole request in nonvolatile memory can send another copy. |
| The responder restarts. | The requester can ask again; a receipt is then `unknown`. | Another copy is not executed; the error is `outcome_unknown`. |
| The group state changes. | An unfinished transfer ends; the requester sends another copy in the new group state. | The same; the exchange identifier and the records remain. |
| The requester begins a new session without a restart. | As a change of the group state. | As a change of the group state. |
| The responder begins a new session without a restart. | As a change of the group state. | As a restart, except that the responder may still have the response and send it. |
| Only one direction is permitted. | No exchange; a notification is possible where the protocol defines one. | The same. |
| A permission is withdrawn during the exchange. | No response; the outcome is unknown. | The same; the request may have been executed. |
| One of the two devices is suspended. | No exchange: a suspended device can neither ask nor answer. | The same. |

In every case the application learns either the outcome or that it is unknown.
