# cpb-application-protocols

Implementation of the standard application protocols of **Ciphered Private Bus** (CPB), as
specified in
[`docs/spec/application-protocols.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/application-protocols.md).
It has the form Request and Response, with which an application defines protocols of its own, and
the protocols Echo, Device Description, Transfer Receipt, Object Transfer and Membership Request. It
also reads and writes the application data of a group. The C interface is in the crate
`cpb-application-protocols-ffi`.

The crate stands between the core of the bus, the crate `cpb`, and an application. It is a state
machine without input or output, without a clock, written without the standard library and without
allocation, and it uses the core only through its public interface.

On crates.io the package is `ciphered-private-bus-protocols`; in the code of a program the crate
is `cpb_application_protocols`.

## Example

[`examples/two_devices.rs`](examples/two_devices.rs) is a whole application in one file. A phone joins
the group of a camera, sends it a command, and gets a picture as an object. Both devices run in one
process, with memory in the place of the disk and the network, so the file shows what an application
does for the bus and nothing else. Its first lines say how to use it in a project of your own.

```sh
cargo run --example two_devices
```

It prints each step and, from the command on, each message that anybody on the way sees:

```text
1. The owner makes a group, whose host is the camera.
   camera: has the approved state of the group
   messages sent: camera 1 (174 bytes), phone 0 (0 bytes)
2. The camera issues a code, which reaches the phone outside the bus, for example as a QR code.
   messages sent: camera 0 (0 bytes), phone 0 (0 bytes)
3. The phone asks to join with the code of 172 bytes.
   camera: a new device waits for the owner
   camera: the session with the other device has begun
   phone: the session with the other device has begun
   messages sent: camera 5 (1591 bytes), phone 4 (950 bytes)
4. The owner approves the phone.
   camera: has the approved state of the group
   phone: has the approved state of the group
   messages sent: camera 5 (1571 bytes), phone 5 (851 bytes)
5. The phone sends the command "take a picture".
   phone  -> camera   50 bytes, encrypted: ..[e8, bb, 73, c8, 70, 32, 05, fc, eb, 08, 5e, 43]
   phone  -> camera   80 bytes, encrypted: ..[ca, 95, 6b, 33, 42, f3, 8e, 39, f7, 7c, b9, 29]
   camera: got the command "take a picture"
   camera -> phone    50 bytes, encrypted: ..[76, 3d, 0d, aa, 29, cb, ee, ca, c1, 50, 99, db]
   camera -> phone    50 bytes, encrypted: ..[a0, a5, 22, d4, 83, 24, e4, 5d, 59, ce, c5, 44]
   camera -> phone    71 bytes, encrypted: ..[0a, 7a, 3f, 6a, fb, a0, cf, bd, a7, 5b, 3d, 6f]
   camera -> phone   131 bytes, encrypted: ..[6c, 55, 35, 88, 20, c8, 7d, ad, d1, 77, 1e, 70]
   phone: the answer is "picture taken"
   phone: is offered "picture.raw" of 3000 bytes
   phone  -> camera   50 bytes, encrypted: ..[6c, f1, b1, d2, 0d, 96, e9, 84, c3, 9b, d8, 3e]
   phone  -> camera   50 bytes, encrypted: ..[e0, f6, 33, 75, c6, 1c, 14, 84, 07, 1f, 86, c7]
   phone  -> camera   59 bytes, encrypted: ..[73, ec, c2, da, 22, 61, a8, da, 16, 97, 17, 46]
   phone  -> camera  111 bytes, encrypted: ..[e2, a8, 58, 5d, cc, b9, 67, 47, 21, 3c, 3a, ce]
   camera -> phone    50 bytes, encrypted: ..[ab, d2, e6, 41, 69, 2d, 35, d1, 4c, cd, 43, 66]
   camera -> phone  1073 bytes, encrypted: ..[e6, 09, fa, 19, db, 32, fd, 80, 1a, f0, 09, 82]
   phone  -> camera   50 bytes, encrypted: ..[47, 7d, 75, aa, af, ad, 96, e4, 82, 1f, b3, 7f]
   phone  -> camera  111 bytes, encrypted: ..[5e, 70, b3, 0e, 97, 5d, b4, 2d, 30, 8a, 08, e0]
   camera -> phone    50 bytes, encrypted: ..[f2, 50, 12, e5, cf, 56, 01, 63, 7d, 48, 40, bc]
   camera -> phone  1073 bytes, encrypted: ..[ac, 2c, 29, 57, 51, 76, 3a, 20, a3, 79, 35, 7e]
   phone  -> camera   50 bytes, encrypted: ..[86, a8, 10, 70, a3, f9, 2e, f0, 2f, b3, 82, 02]
   phone  -> camera  111 bytes, encrypted: ..[f5, fd, 1c, e0, 6b, 3a, 1d, 85, 6e, 33, b1, 5f]
   camera -> phone    50 bytes, encrypted: ..[f6, 22, 57, f6, f8, 5f, 50, 01, d6, ac, fc, fa]
   camera -> phone  1052 bytes, encrypted: ..[ff, 18, 98, f8, e3, 97, 26, 1f, 47, 76, 5d, a3]
   phone: has the whole picture of 3000 bytes
   phone  -> camera   50 bytes, encrypted: ..[23, 24, af, 2b, a8, 7a, e8, 5c, 96, fb, 98, 27]
   phone  -> camera  100 bytes, encrypted: ..[53, dc, dd, 8a, ad, 4b, 10, 3f, 81, f1, d4, 65]
   camera: the phone says of the picture: Stored
   camera -> phone    50 bytes, encrypted: ..[72, f4, c5, 36, 19, da, 87, 69, aa, f4, c7, 27]
   camera -> phone    58 bytes, encrypted: ..[37, 97, 57, 58, 31, 6a, 8d, 8e, f9, fc, 47, 19]
   messages sent: camera 12 (3758 bytes), phone 12 (872 bytes)
No message on the way held the command, its answer or a piece of the picture in clear.
```

## Use

An `ApplicationProtocols` serves one core. The application sizes its memory with `Limits`, makes it
before it starts the first session of the core, and defines the protocols the device takes part in.
From then on it

1. passes each event it polls from the core to `handle_event`, which tells whether the event is for
   the application itself. The core lends the bytes of an event, such as the payload of a data packet,
   until its next call, and `handle_event` calls it: an application that needs these bytes copies them
   before it calls `handle_event`;
2. polls what happened with `poll_event`: a request to execute, a notification, the outcome of an
   exchange;
3. polls what was discarded or refused, with the reason, with `poll_log`;
4. polls what the core has to send, as after every call of the core;
5. calls `advance` once the core has given everything it had to send. The core then has room for the
   packets of a long message that did not fit before, and no event says so. If `advance` gave it more,
   the application goes on with step 4.

The crate sets no time to wait and sends no copy of a message by itself. The application calls
`repeat_request` when it thinks that a message was lost, and `stop_waiting` when it no longer waits.

The crate answers Echo, Device Description and Transfer Receipt itself. A description lists the
defined protocols, without those that `set_taken_from` excepts for the device that asks, and the
texts of `set_description_texts`. It states the kind of device and its operating system if the
application gives them to `set_device_kind`. For a protocol of the form Request and Response its
`max_transfer_length` is that of the longest request or notification the device takes; the
length of a response is limited by each request.

A protocol that does not use the form stays with the application: `handle_event` passes its events
on. The crate counts the packets of its transfers all the same, to answer a question about one.
`open_transfer` begins such a transfer and gives the name for `request_receipt`, and
`discard_transfer` says that the application does not want one.

A question about a transfer is answered `complete` when the application took every packet of it.
The answer about a message that the crate discarded, such as a copy of a notification taken before,
is `unknown`.

The text that goes with an error to the other device names the reason only in the diagnostics mode
`Debug`. In the mode `Release` the reason stays in the log of the device that has it. An error that is
kept for another copy of its request loses the reason when the mode becomes `Release`.

## Objects

`ProtocolDefinition::object_transfer` defines Object Transfer. The crate keeps no object: it reads and
writes the messages, and the application holds the bytes.

The device that has an object hashes it with `ObjectHasher` and offers it with `send_object_offer`.
The requests it gets afterwards come from `poll_event` like those of any protocol, and
`object_request` reads them: it answers a read with `send_object_range`, or with the error
`OBJECT_NOT_AVAILABLE`, and takes the result of the other device with `take_object_result`.

The device that gets an offer answers it with `answer_object_offer`. An offer that the application
polled and did not answer before its next call of `advance` is declined. An application that first asks
a person therefore answers `Noted` at once, and reads the object or sends the result `Abandoned`
later. It reads the object with an `ObjectReading`, which asks for one range after another, from any
device that has the object, and hashes what comes. It gives the bytes of each range to the application,
which may use none of them before the step `Whole`: only then is the object the one that was asked for.

- **Whether the other device may have the object** is for the application to decide at each read. The
  error `OBJECT_NOT_AVAILABLE` is the same for an object that the device does not hold and for one that
  the other device may not have, and the crate sends no text with it.
- **A reading that must outlive a restart.** The application stores the object hash, the length and the
  bytes that came. After the restart it makes a new `ObjectReading` and gives it these bytes with
  `take_stored`, because the state of a hash function is not stored.
- **The cipher suite** of the group fixes the hash function. A build takes only the suites of its cargo
  features, and `ObjectHasher::new` refuses another suite with `SuiteNotBuilt`.

## Application data

The application data of a group are an object whose hash the group owner approves in the group state.
`ApplicationData` reads them, `change_application_data` writes them with another entry of one
application, and `application_data_state` tells whether the data that the application has stored are
those of the group state in force. If they are not, `ObjectReading::of_application_data` reads them
from any member that has them.

## Bringing and removing devices

`ProtocolDefinition::membership_request` defines Membership Request. Nothing in it changes who is in the
group: the host prepares, and only the group owner decides, as without the protocol.

A group member asks the host. `send_device_code` conveys the bootstrapping code that a new device
issued, `send_short_code` the digits of its short code, and `request_code` obtains a code that the host
issues, for the new device to take. `request_code_state` asks later what became of the code, which
`CodeState::read` reads from the response. `send_leave` tells the host that the device leaves the
group; after the response the application deletes the records it stored for the core and the device
key, because the device is then outside the group.

The host answers with a `MembershipHost`, in memory of its own beside the `ApplicationProtocols`. The
application

1. says with `allow` which group members may convey codes and which may obtain them: at first nobody
   may;
2. passes the events of the core that `handle_event` leaves to it to `MembershipHost::handle_event`
   too, and each request of the protocol to `take_request`;
3. stores the records of `poll_record` and says so with `record_stored`. Only then is the request
   answered. After a restart it gives the records back with `load_record`;
4. shows the group owner, for each device that waits for a decision, the group member that brought it
   (`origin_of`), and the notices of `poll_notice`: who is leaving, and who said so and is there again.

- **Whom the group owner sees.** When `origin_of` knows nothing of a code, the application shows that the
  origin is not known. It may show that a code was entered at the host only if it has itself kept the
  number of that code. The bus gives the number of a short code only once the new device has come, so the
  origin of such a code is lost if the host loses power between the two records.
- **One code at a time.** A group member has one code open. Another one closes it, and the host refuses
  another one with `busy` while a device that came with the first waits for the decision.
  The host keeps no digits of a short code: if a member with an open short code conveys one that is open
  from elsewhere, its own is closed, and the answer is `busy`.
- **A member that is leaving** is suspended at once if the settings say so. `keep_member` lifts this when
  the group owner decides that the device stays.

## What the crate leaves to the application

- **A new session.** The exchange numbers of a session can be used up. `send_request` then refuses
  with `Refusal::ExchangeNumbersUsed`, and the application starts a new session of the core, because
  that ends every pipe of the device.
- **What was sent before the crate was made.** The crate does not know which exchange numbers were
  used and which requests were executed in a session that began before it was made. Until the next
  session it sends no request or notification and discards requests of the mode at most once.
- **A request that must outlive a restart.** The application stores the bytes of `request_message`
  before it lets the device lose power, and goes on with `resume_request`. Its exchange identifier is
  of an earlier session, so this is possible also in a session that began before the crate was made.
- **Packets it gives up itself.** The crate counts which packets of a transfer can still come as the
  core does, with the same receive window. It does not see a call of `forget_packets` of the core. An
  application that makes one calls `discard_transfer` as well if it wants no more of the transfer;
  otherwise a question about the transfer can be answered `incomplete` although it is over.

## Where the crate does not follow a recommendation

Section 7.3 of the specification recommends that a receiver forget the transfer of a message once it
no longer needs it. For a message it has taken whole, the crate leaves this to the core, which uses
the place of a whole transfer again when it needs one. When a transfer is forgotten, the core
discards every earlier transfer of the same sender too, so a message that the network delayed would
be lost although nothing was wrong with it. The crate forgets only a transfer whose message it
discarded before its end, whose place would otherwise stay taken, and only once no earlier transfer
of that sender is still in use.

## A device without any permission

The core forgets a device, with its session, when the group state permits transfers with it in
neither direction. Nothing in the interface of the core then tells it from a device whose session
has not begun yet. A request or notification to it is refused with `NoPeerSession`
(`CPB_PROTOCOLS_STATUS_NO_PEER_SESSION`), as the core itself refuses a transfer to it. So this
answer can also mean that there is no permission.

## What a receiver remembers

What the crate remembers of requests and notifications lies in the memory given to it and is lost
with it. When there is no room for one more record, the earliest record of the sender that has the most
of them goes, of the sender of the new message if no other has more. From then on everything of the
sender whose record went, up to its exchange number, counts as taken before:

- a request of the mode at most once is answered with the error `outcome_unknown`, never executed;
- a notification of a protocol that takes each one once is discarded, also when it arrives for the
  first time, late.

A notification names no session of its receiver. A copy that arrives after the receiver lost its
memory is therefore taken as a new one.
