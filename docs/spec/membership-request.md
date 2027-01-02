<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Ciphered Private Bus: Membership Request

## Abstract

This document defines Membership Request, an application protocol for the Ciphered Private Bus (CPB)
with which a group member asks the host for what only the group owner decides. A group member can
convey the bootstrapping code of a new device to the host, obtain a bootstrapping code that the host
issues, ask what has become of such a code, and tell the host that it is leaving the group. The
protocol changes no group membership: only a group state that the group owner approves does.

## Status of This Document

This document accompanies specification version 1.0.0 of the Ciphered Private Bus ([GLOSSARY],
Specification version). Application protocols run above the bus: a CPB logical device conforms to
the specification of the bus without implementing anything defined here. Sections 1 to 10 and
Appendix A are normative; Appendix B is informative.

## Contents

- 1\. Introduction
  - 1.1. Requirements Language
  - 1.2. Terminology
  - 1.3. Overview
- 2\. Conventions
- 3\. Messages
  - 3.1. Convey Code
  - 3.2. Issue Code
  - 3.3. Code State
  - 3.4. Leave
  - 3.5. Errors
- 4\. Codes
  - 4.1. Who May Ask
  - 4.2. One Undecided Code
  - 4.3. Showing the Requester to the Group Owner
  - 4.4. Short Bootstrapping Codes
- 5\. Leaving the Group
  - 5.1. The Leaving Device
  - 5.2. The Host
- 6\. Limits
  - 6.1. Widths and Their Reasons
  - 6.2. Sizes
- 7\. Extensibility
- 8\. Security Considerations
  - 8.1. What a Compromised Requester Can Do
  - 8.2. Guessing a Short Code
  - 8.3. False Requests to Leave
  - 8.4. What a Compromised Host Can Do
  - 8.5. Exhaustion of Resources
  - 8.6. What Other Devices and an Observer Learn
  - 8.7. What the Protocol Does Not Provide
- 9\. Registries
  - 9.1. Membership Operations
  - 9.2. Conveyed Code Forms
  - 9.3. Code States
- 10\. References
  - 10.1. Normative References
  - 10.2. Informative References
- Appendix A. Examples (normative)
- Appendix B. Behavior under Failures (informative)

## 1. Introduction

The group owner manages the group on the host ([GOALS], System Components). A bootstrapping code of
a new device has to reach the host, and a code of the host has to reach the new device, outside the
bus ([FORMAT], Section 8.1). That is easy while a person stands at the host with the new device in
hand. A host may instead have no screen, or stand elsewhere, while the person at the new device
holds another group member, such as a phone. That group member can then be the means of conveying:
it takes the code from the person and passes it to the host in a transfer.

A device that is given away or no longer used should also leave the group. It cannot remove itself,
since only the group owner changes the group, but it can tell the host.

Both are requests of a group member about membership that the group owner decides on. In MLS any
member can propose to add or remove a member, and a separate message commits to it ([RFC9420],
Section 12.1; [MLS-EXTENSIONS], Section 6.3, for a member that removes itself). D-Bus gives the
requests to the bus itself the form of ordinary method calls ([DBUS], Message Bus Interface).

No device is required to implement this protocol. A device that implements it as a requester or as
the host implements all the rules for that role; a host MAY leave out requests that it never allows
and answers them with `not_supported`.

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

### 1.2. Terminology

The terms of the bus are used as the Glossary [GLOSSARY] defines them, bootstrapping code, short
bootstrapping code, code number and admission request as [FORMAT], Section 1.2, does, and exchange,
exchange identifier, requester, responder, copy of a request, idempotent and outcome as
[APPLICATION-PROTOCOLS], Section 1.2, does. This document adds the following term.

- **Conveyed code.** A bootstrapping code of either kind that reaches the host with this protocol,
  or that the host issues in answer to it.

A membership request is a message from a group member to the host. An admission request is what the
host holds about a new device after its bootstrapping ([FORMAT], Section 8.5); it is no message.

### 1.3. Overview

Membership Request has the application protocol number 0x0005 and uses Request and Response,
version 1 ([APPLICATION-PROTOCOLS], Section 3). The requester is a group member other than the host,
and the responder is the host. The protocol has four requests.

| Request | Mode | What it does |
| --- | --- | --- |
| `convey_code` (Section 3.1) | at most once | gives the host a bootstrapping code that a new device issued |
| `issue_code` (Section 3.2) | at most once | has the host issue a bootstrapping code for a new device |
| `code_state` (Section 3.3) | idempotent | asks what has become of a conveyed code |
| `leave` (Section 3.4) | idempotent | tells the host that the requester is leaving the group |

```text
new device        group member                    host          group owner
    |                  |                            |                |
    |  shows its code  |                            |                |
    |- - - - - - - - ->|                            |                |
    |                  |  convey_code: the code     |                |
    |                  |--------------------------->|  opens the code
    |                  |  empty response            |                |
    |                  |<---------------------------|                |
    |                                               |                |
    |  bootstrapping ([FORMAT], Section 8)          |                |
    |<--------------------------------------------->|                |
    |                                               |  admission     |
    |                  |                            |  request       |
    |                  |                            |--------------->|
    |                  |                            |  approves a    |
    |                  |                            |  group state   |
    |                  |                            |<---------------|
    |                  |  code_state                |                |
    |                  |--------------------------->|                |
    |                  |  admitted                  |                |
    |                  |<---------------------------|                |
```

The group member carries only the code. The bootstrapping itself runs between the new device and the
host as with any other bootstrapping code, so the two have to reach each other. The dashed arrow is
outside the bus.

An exchange needs a permission in each direction. The host may send to every group member, so what
matters is whether the group state permits the requester to send to the host. A group member without
that permission, or a suspended one, cannot use the protocol, not even to say that it is leaving.

## 2. Conventions

Messages are written in the presentation language of [FORMAT], Section 2, with its byte order, field
kinds and rules for malformed lists. `opaque name[...]` is a byte string that runs to the end of the
message. The structures of this document are the bodies of the messages of
[APPLICATION-PROTOCOLS], Section 3.1, and `ExchangeId` is defined there.

This document adds no named numbers. `max_short_code_failures` is defined in [FORMAT], Section 2.4.

## 3. Messages

The first byte of the body of every request is its operation, which also tells the mode of the
request.

```
enum : uint8 {
    convey_code(0x01),
    issue_code(0x02),
    code_state(0x03),
    leave(0x04)
} MembershipOperation;               /* Section 9.1 */
```

The host takes a request whose operation it does not know for one of the mode at most once and
answers it with the error `not_supported`. A device that is not the host of the group state it holds
answers every request of this protocol so.

A later version of this document may add fields at the end of the bodies of `issue_code`,
`code_state` and `leave` and of the response to `code_state` (Section 7). A device MUST read the
fields it knows and skip the bytes after them, and MUST NOT send bytes after the fields this
document defines.

### 3.1. Convey Code

```
enum : uint8 {
    device_code(0x01),
    short_code(0x02)
} ConveyedCodeForm;                  /* Section 9.2 */

struct {
    MembershipOperation operation;   /* convey_code */
    ConveyedCodeForm form;
    opaque code[...];
} ConveyCodeRequestBody;
```

- With `device_code`, `code` is a whole BootstrappingCodeFromDevice ([FORMAT], Section 8.1).
- With `short_code`, `code` is the digits of a short bootstrapping code in ASCII, as many as the
  cipher suite of the group has ([FORMAT], Section 8.6).

The host opens the code as if it had been entered on the host itself: for one bootstrapping and for
a limited time that the host sets. The response has an empty body, and means that the code is open.
A code that the host cannot read, another number of digits or a number that is no short
bootstrapping code gives the error `malformed_request`, and a short code in a cipher suite without
short codes, or a form the host does not know, the error `not_supported`.

### 3.2. Issue Code

```
struct {
    MembershipOperation operation;   /* issue_code */
} IssueCodeRequestBody;

struct {
    opaque code[...];                /* a whole BootstrappingCode */
} IssueCodeResponseBody;
```

The host issues a bootstrapping code, opens it for a limited time that it sets, and answers with the
BootstrappingCode ([FORMAT], Section 8.1). The code names no new device: a group member that holds a
new device in its hand seldom knows its key. The requester shows the code to the new device outside
the bus.

The code is a secret until it is used. The requester MUST NOT show it to anybody but the person who
asked for it, and MUST erase it once the code is no longer open. A requester that has lost the
response asks for a new code.

### 3.3. Code State

```
struct {
    MembershipOperation operation;   /* code_state */
    ExchangeId code;                 /* of the exchange that conveyed or issued the code */
} CodeStateRequestBody;

enum : uint8 {
    open(0x01),
    awaiting_decision(0x02),
    admitted(0x03),
    refused(0x04),
    expired(0x05),
    checks_failed(0x06),
    revoked(0x07),
    unknown(0x08)
} CodeState;                         /* Section 9.3 */

struct {
    CodeState state;
} CodeStateResponseBody;
```

A code is named by the exchange identifier of the `convey_code` or `issue_code` that brought it. The
requester knows that name also when the response was lost, and the host never gives it to another
code. The host keeps codes by the pair of requester and exchange identifier, and answers a requester
only about its own.

| State | What it means |
| --- | --- |
| `open` | the host waits for a new device with this code, or is bootstrapping one |
| `awaiting_decision` | a new device was bootstrapped with the code, and the host holds its admission request |
| `admitted` | the host has taken a group state that names the new device |
| `refused` | the group owner refused the new device |
| `expired` | the time of the code passed |
| `checks_failed` | the host closed the short code after failed checks ([FORMAT], Section 8.6) |
| `revoked` | the code was closed before its time: by the host or a person on it, by an owner key update if the host issued it ([FORMAT], Section 8.1), or by a later code of the same requester (Section 4.2) |
| `unknown` | the host knows nothing of the code: the request did not arrive or was refused, or the host has restarted, is another device than before or has forgotten the code |

`unknown` is always allowed. A host keeps its open codes in volatile memory only ([FORMAT], Sections
8.1 and 8.6), so after a restart it holds none, and a code that was open is `unknown`. How long the
host remembers the state of a code that is no longer open is its own choice; one that is
`awaiting_decision` it knows as long as it holds the admission request (Section 4.3). A requester
that takes a value it does not know reads it as `unknown`. That `unknown` is always allowed is said
for the requester, which has to be ready for it at any time: a host that holds the admission request
and knows its code answers `awaiting_decision`, also after a restart.

A bootstrapping takes as long as people take, and the form has no provisional response
([APPLICATION-PROTOCOLS], Section 3.10), so the requester asks again when it wants to know more.
Each question is a new exchange. The requester lengthens the interval between questions as it does
between copies ([APPLICATION-PROTOCOLS], Section 3.5).

### 3.4. Leave

```
struct {
    MembershipOperation operation;   /* leave */
} LeaveRequestBody;
```

The requester tells the host that it is leaving the group. The response has an empty body, and means
that the host has recorded it in nonvolatile memory (Section 5). The request is idempotent: a second
one about the same device changes nothing, and a copy that arrives after a restart of the host is
answered like the first.

### 3.5. Errors

The protocol has no error codes of its own and uses those of the form as
[APPLICATION-PROTOCOLS], Section 3.9, defines them.

| Error | When the host sends it |
| --- | --- |
| `not_supported` | the operation or the form of the code is unknown or left out, the cipher suite has no short codes, or this device is not the host |
| `not_allowed` | the application of the host does not allow this request to this group member (Section 4.1) |
| `malformed_request` | the body or the code in it does not follow Section 3 |
| `busy` | an earlier code of this requester awaits the decision of the group owner, the same code is open from elsewhere, or the host has no room for one more code or admission request |

The host first takes the request as the form says ([APPLICATION-PROTOCOLS], Section 3.6). Its `busy`
there means that the host has no room to take the request, and it answers so without looking at the
body. Of the errors of this section the host then sends the first that holds, in this order:

1. `not_supported`;
2. `malformed_request` for a body that does not follow Section 3 by what the body itself shows, such
   as another number of digits, a number that is no short bootstrapping code ([FORMAT], Section
   8.6), or a `code_state` without a whole exchange identifier;
3. `not_allowed`;
4. `busy`;
5. `malformed_request` for a code that the host finds it cannot read only when it opens it.

A device that is not the host sends `not_supported` without reading the body.

The protocol has no notifications.

## 4. Codes

### 4.1. Who May Ask

The application of the host decides which group members may convey codes and which may obtain them.
Until it has allowed a group member to, the host MUST NOT execute `convey_code` and `issue_code` of
that group member, and its error is `not_allowed`. The group state does not say it: a permission to
send to the host is not a permission to bring new devices.

`code_state` and `leave` need no such permission, since they concern only the requester.

### 4.2. One Undecided Code

The host holds at most one code of a requester that is open or awaits a decision, conveyed and
issued codes counted together. Otherwise one group member could take all the places the host has.

- If an earlier code of the requester is open, a new one takes its place: the host opens the new
  code and closes the earlier one, whose state becomes `revoked`. A person who mistyped a code can
  thus enter it again at once.
- If an earlier code of the requester awaits the decision of the group owner, the error is `busy`.
- A code that is open already because it was entered on the host or conveyed by another group member
  stays as it is, and the error is `busy`.

A host that suspends a group member, or takes a group state that no longer names it, SHOULD close
the open code of that group member.

### 4.3. Showing the Requester to the Group Owner

The group owner decides on a new device knowing who brought its code.

- When the application of the host shows an admission request that came of a conveyed code, it MUST
  show with it which group member conveyed the code or obtained it.
- The host MUST know this for as long as it holds the admission request, also after a restart. It
  holds an admission request in nonvolatile memory ([FORMAT], Section 8.5), and the requester has to
  last as long. A host of this bus keeps the requester as a note with the open code, which the core
  writes in the record of the admission request itself ([API], Section 7.2), so that no loss of power
  leaves the one without the other.
- If the host holds an admission request and does not know how its code came to it, the application
  MUST show that it does not know. It MUST NOT show such a device as one whose code was entered on
  the host.

The proposed display name of the new device and the name of the group member say who they are by
different right: the first is the word of the new device, and the second was approved by the group
owner.

### 4.4. Short Bootstrapping Codes

A short bootstrapping code can be guessed, and is safe only because every attempt with it is counted
and a person has to act after the last one ([FORMAT], Section 8.6). Conveying the code changes
neither count: the new device counts the attempts of its window, and the host those with the code it
holds.

The requester does not take the place of the person. It MUST NOT write the digits to nonvolatile
memory, MUST erase them once the exchange of `convey_code` has an outcome, and MUST NOT convey them
in a new request unless a person has entered them again. A copy of the same request is no new
request: the host executes it at most once, and after a restart of the host not at all.

## 5. Leaving the Group

### 5.1. The Leaving Device

The device sends `leave` when a person decides on it that it is to leave the group. Once it has the
response, it MUST erase the records of its CPB logical device and its device key, and it is then a
device outside the group. It comes back only by bootstrapping with a new device key. Until it has
erased them it is a group member and the host can still suspend it.

If no response comes, the host may be off or out of reach, and the application asks the person: the
device can send another copy, or erase its records and its key without a response. In the second
case the group owner does not learn from the bus that the device has left, and removes it by hand.

The host cannot leave with this request, since it has no transfers to itself. The group owner first
makes another device the host ([FORMAT], Section 11.6).

### 5.2. The Host

- The host MUST write in nonvolatile memory that the device is leaving before it sends the response,
  and MUST keep it for as long as its group state names the key of the device.
- The application of the host MUST show the group owner that the device has asked to leave. Only a
  group state without the device removes it.
- The host MAY suspend the device until then ([GOALS], goal 9). A new group state begins without
  suspensions, so if it still names the device, the host suspends it anew.
- If the device begins a session after the host has recorded that it is leaving, it has kept its
  key. The host leaves it suspended if it was, and the application SHOULD show the group owner that
  the device is still there.
- If the group owner decides that the device stays, the host forgets the request and cancels the
  suspension it made because of it.

The host sends nothing about this to other group members. They hold the device for a group member
until a group state without it reaches them, and a transfer to it brings no response. A suspension
stops only transfers from the device, not transfers to it.

A group copy does not hold the requests to leave ([FORMAT], Section 11.5). A new host does not know
of them unless the application carries them to it.

## 6. Limits

### 6.1. Widths and Their Reasons

| Field or number | Limit | Reason |
| --- | --- | --- |
| `operation`, `form`, `state` | uint8; 4, 2 and 8 values used | as `kind` of a message of the form ([APPLICATION-PROTOCOLS], Section 7.1) |
| `code` of a request with a device code | the length of a BootstrappingCodeFromDevice | the message is carried whole, as it is shown outside the bus |
| `code` of a request with a short code | the digits of the cipher suite: 8, and 11 in suite 0x0005 | [FORMAT], Section 8.6 |
| `code` of a code state | 8 bytes | an ExchangeId ([APPLICATION-PROTOCOLS], Section 3.1) |
| undecided codes of one requester | 1 | Section 4.2 |
| undecided codes of all requesters | chosen by the host | the host has room for a limited number of open codes and admission requests ([FORMAT], Section 8.5) |
| time a code stays open | chosen by the host | as for a code entered on the host |

### 6.2. Sizes

Sizes in bytes, with the header of the form. A length that depends on the cipher suite is given for
suites 0x0001 to 0x0006 in this order, or once if it is the same.

| Message | Size | Data packets |
| --- | --- | --- |
| `convey_code` with a device code, request | 90, 90, 90, 106, 90, 90 | 1 |
| `convey_code` with a short code, request | 27, 27, 27, 27, 30; none in suite 0x0006 | 1 |
| `convey_code`, response | 9 | 1 |
| `issue_code`, request | 18 | 1 |
| `issue_code`, response | 181, 164, 2708, 2740, 244, 181 | 1, 1, 3, 3, 1, 1 |
| `code_state`, request | 26 | 1 |
| `code_state`, response | 10 | 1 |
| `leave`, request | 18 | 1 |
| `leave`, response | 9 | 1 |

The host sets its receive limit for this protocol to one data packet, and a requester that asks for
codes in suite 0x0003 or 0x0004 sets it to three ([APPLICATION-PROTOCOLS], Section 7.3).

## 7. Extensibility

| What changes | How |
| --- | --- |
| Operations and forms of codes | A later version of this document may add them. A host that does not know one answers `not_supported`. |
| Values of CodeState | A later version of this document may add values; a requester reads one it does not know as `unknown`. |
| Bodies of `issue_code`, `code_state` and `leave`, and of the response to `code_state` | A later version of this document may add fields at the end only (Section 3). |
| Body of `convey_code` and of the response to `issue_code` | They are not extended: they end with the code. |

A change with which earlier implementations cannot work gets a new application protocol number
([APPLICATION-PROTOCOLS], Section 8).

## 8. Security Considerations

The attacker is that of the Goals [GOALS], Attacker and Assumptions: it controls the network and may
have compromised some devices of the group. This section adds to that of [APPLICATION-PROTOCOLS],
Section 9, and follows [RFC3552].

The protocol gives nobody a power over the group that the bus does not give. Every new device waits
for a group state that the group owner approves, and every removal too.

A bootstrapping code is to be known only to the host, the new device and the means that carries it
between them ([GOALS], Assumptions, 8, and System Components). With this protocol the group member
is that means. What the bus promises about bootstrapping therefore holds as long as the group member
that conveys the code is not compromised. The following says what is lost if it is.

### 8.1. What a Compromised Requester Can Do

- **Bring a device of its own.** It can convey the code of its own device in place of the one the
  person holds, or use a code the host issued for its own device first. The device can propose any
  display name. The group owner sees which group member brought the code (Section 4.3), and nothing
  else tells the two devices apart but their keys.
- **Lead the new device astray.** Whoever knows a code that the new device issued can play the host
  to it and bring it into a group of their own: such a code names no group, and a short one names no
  device either. The display name of the group on the new device does not show this, since the other
  group can bear the same one. The sign is on the host: no admission request of the new device
  appears there. Only when the host shows the new device can a person take it for one that is
  entering this group.
- **Convey nothing.** It can drop the code and say that it was conveyed. The new device then waits
  in vain.

A code entered on the host itself, or read there by the new device, has none of these risks. An
application SHOULD allow the conveying of codes only to group members that the group owner has
chosen for it.

### 8.2. Guessing a Short Code

A group member could convey guesses, so that the host tries them on a new device. The new device
counts these attempts like all others and takes no more than `max_short_code_failures` until a
person opens a new window, so the group member gains nothing over playing the host itself. It can
use up the attempts of a new device, as anybody on the network can who answers the new device with a
wrong code.

### 8.3. False Requests to Leave

The bus authenticates the sender, so a device can say only of itself that it is leaving. A
compromised device can say it and stay. It then keeps what the group state gives it until the group
owner removes it, unless the host suspends it, and the group owner sees it either way. A device that
was stolen will not say it; the group owner removes it without a request.

### 8.4. What a Compromised Host Can Do

A compromised host can give a false state, hide which group member conveyed a code, say nothing of a
request to leave, or hand out a code of another group. It holds all codes and runs every
bootstrapping without this protocol too, and it cannot change the membership without the signature
of the group owner. What it shows the group owner at an approval is subject to [GOALS], Assumptions,
9.

### 8.5. Exhaustion of Resources

A group member can hold one undecided code at a time, so the places it can take on the host are
bounded by the number of group members that the host allows to convey codes. Bringing one device
after another costs the group owner a decision each time; the application can withdraw what it
allowed, and the host can suspend the group member.

### 8.6. What Other Devices and an Observer Learn

A requester learns from `code_state` only about codes of its own. Other group members learn of a new
device or of a removal from the group state, as always.

The bus seals the messages but not their lengths ([FORMAT], Section 15), and the lengths of Section
6.2 differ. An observer can tell that a group member conveys a code or asks for one, and can expect
a bootstrapping soon after. A request to leave has the length of one for a code; the response tells
them apart.

### 8.7. What the Protocol Does Not Provide

The protocol does not promise:

- that the new device whose code was conveyed becomes a group member, or when it is decided;
- that the host is reachable for the new device;
- that a device that asked to leave has erased its key;
- that other group members learn that a device is leaving;
- that a device that has left has forgotten what it received in the group.

## 9. Registries

The registries of this section are kept by this document; there is no IANA registration. The words
"reserved" and "unassigned" have the meaning of [RFC8126], Section 6. Unassigned values are assigned
only by a later version of this document (Section 7). The number of the protocol is in the registry
of [FORMAT], Section 16.4 and Appendix A.4.

### 9.1. Membership Operations

| Value | Name | Mode | Defined in |
| --- | --- | --- | --- |
| 0x00 | reserved | | |
| 0x01 | `convey_code` | at most once | Section 3.1 |
| 0x02 | `issue_code` | at most once | Section 3.2 |
| 0x03 | `code_state` | idempotent | Section 3.3 |
| 0x04 | `leave` | idempotent | Section 3.4 |
| 0x05-0xFF | unassigned | | |

### 9.2. Conveyed Code Forms

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `device_code` | Section 3.1 |
| 0x02 | `short_code` | Section 3.1 |
| 0x03-0xFF | unassigned | |

### 9.3. Code States

| Value | Name | Defined in |
| --- | --- | --- |
| 0x00 | reserved | |
| 0x01 | `open` | Section 3.3 |
| 0x02 | `awaiting_decision` | Section 3.3 |
| 0x03 | `admitted` | Section 3.3 |
| 0x04 | `refused` | Section 3.3 |
| 0x05 | `expired` | Section 3.3 |
| 0x06 | `checks_failed` | Section 3.3 |
| 0x07 | `revoked` | Section 3.3 |
| 0x08 | `unknown` | Section 3.3 |
| 0x09-0xFF | unassigned | |

## 10. References

### 10.1. Normative References

- [APPLICATION-PROTOCOLS] "Ciphered Private Bus: Application Protocols",
  [application-protocols.md](application-protocols.md).
- [FORMAT] "Ciphered Private Bus: Message Format", [format.md](format.md).
- [GLOSSARY] "Ciphered Private Bus: Glossary", [glossary.md](glossary.md).
- [GOALS] "Ciphered Private Bus: Goals", [goals.md](goals.md).
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, DOI 10.17487/RFC2119, March 1997.
- [RFC8126] Cotton, M., Leiba, B., and T. Narten, "Guidelines for Writing an IANA Considerations
  Section in RFCs", BCP 26, RFC 8126, DOI 10.17487/RFC8126, June 2017.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, DOI 10.17487/RFC8174, May 2017.

### 10.2. Informative References

- [API] "Ciphered Private Bus: C Interface", [api.md](api.md).
- [DBUS] "D-Bus Specification", version 0.43, section Message Bus Specification, Message Bus
  Interface: org.freedesktop.DBus, <https://dbus.freedesktop.org/doc/dbus-specification.html>.
- [MLS-EXTENSIONS] Robert, R., "The Messaging Layer Security (MLS) Extensions", Work in Progress,
  Internet-Draft, draft-ietf-mls-extensions-11, 2 November 2026.
- [RFC3552] Rescorla, E. and B. Korver, "Guidelines for Writing RFC Text on Security
  Considerations", BCP 72, RFC 3552, DOI 10.17487/RFC3552, July 2003.
- [RFC9420] Barnes, R., Beurdouche, B., Robert, R., Millican, J., Omara, E., and K. Cohn-Gordon,
  "The Messaging Layer Security (MLS) Protocol", RFC 9420, DOI 10.17487/RFC9420, July 2023.

## Appendix A. Examples (normative)

Each example gives a whole message, that is, the payload of data packet 1, in hexadecimal; spaces
and line breaks separate the fields. In all of them the boot count of the requester is 7 and that of
the host is 3, and the cipher suite of the group is 0x0001.

### A.1. Convey Code: a Code of the New Device

Exchange number 60. The code is a BootstrappingCodeFromDevice of 71 bytes. Its secret and its key
reference are made of consecutive numbers here so that they can be recognized; real ones are not.
The request is 90 bytes and the response 9.

```text
request:   01 00000007 0000003c 00000003 00000001
           01 01
           01 00 0d 00000040
           000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
           a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
response:  02 00000007 0000003c
```

### A.2. Convey Code: a Short Code

Exchange number 61. The short code is 31415926; the request is 27 bytes. The code of exchange 60
awaits the decision of the group owner, so the host answers with the error `busy`, 11 bytes.

```text
request:   01 00000007 0000003d 00000003 00000001
           01 02 3331343135393236
error:     03 00000007 0000003d 0005
```

### A.3. Code State

Exchange number 62. The requester asks about the code of exchange 60, and a new device awaits the
decision of the group owner. The request is 26 bytes and the response 10.

```text
request:   01 00000007 0000003e 00000003 00000001
           03 00000007 0000003c
response:  02 00000007 0000003e 02
```

### A.4. Leave

Exchange number 64. The host has recorded that the requester is leaving. The request is 18 bytes and
the response 9.

```text
request:   01 00000007 00000040 00000003 00000001 04
response:  02 00000007 00000040
```

## Appendix B. Behavior under Failures (informative)

| Event | What happens |
| --- | --- |
| `convey_code` or its response is lost. | Another copy is executed at most once; `code_state` with the identifier of the exchange tells whether the code is open. |
| The response to `issue_code` is lost. | Another copy brings it if the host has kept it; otherwise the requester asks for a new code, which closes the lost one. |
| The host restarts while a code is open. | The code is closed and its state is `unknown`. A person enters the code again, or the requester obtains a new one. |
| The host restarts while an admission request is held. | The host holds the request and still knows who brought the code; the state is `awaiting_decision`. |
| The requester restarts. | It can ask with `code_state` if it has kept the exchange identifier. |
| The owner key is updated while a code is open. | The host closes a code that it issued ([FORMAT], Section 8.1), and its state is `revoked`; one that a new device issued stays open. |
| Another device becomes the host. | It knows none of the codes and none of the requests to leave. |
| The response to `leave` is lost. | Another copy is answered in the same way, also after a restart of the host. |
| The device erases its key without a response. | The group owner sees a device that is silent, and removes it. |
| The permission to send to the host is withdrawn. | The group member can no longer convey codes, ask about them or say that it is leaving. |
