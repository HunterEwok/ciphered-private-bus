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
   phone  -> camera   50 bytes, encrypted: ..9a290ccc892f9f0ea64ec05e
   phone  -> camera   80 bytes, encrypted: ..a9da6884d67929e1d8fc1879
   camera: got the command "take a picture"
   camera -> phone    50 bytes, encrypted: ..08b2aa48ed5eef867256b0d3
   camera -> phone    50 bytes, encrypted: ..86f02022432eb2b6b2e1dd1a
   camera -> phone    71 bytes, encrypted: ..f77e77f5bd29ff12f634dc56
   camera -> phone   131 bytes, encrypted: ..61680fedf13fbe57f690d0dd
   phone: the answer is "picture taken"
   phone: is offered "picture.raw" of 3000 bytes
   phone  -> camera   50 bytes, encrypted: ..7614409eebffe7e31b6d4919
   phone  -> camera   50 bytes, encrypted: ..f52de07efe8bc4f0dd1c37a7
   phone  -> camera   59 bytes, encrypted: ..4456c740b65383c1ed89c524
   phone  -> camera  111 bytes, encrypted: ..0a0ecf24d0782dfcbca20677
   camera -> phone    50 bytes, encrypted: ..a0542e53eabb339867d64ed3
   camera -> phone  1073 bytes, encrypted: ..0b313f098d23be4e99c2f757
   phone  -> camera   50 bytes, encrypted: ..dd491dd982520b46ef5e8e9b
   phone  -> camera  111 bytes, encrypted: ..4716e71aa2057f4f0436be27
   camera -> phone    50 bytes, encrypted: ..4cb8d534b1e40ec8f87fb769
   camera -> phone  1073 bytes, encrypted: ..e913388f7c8bb5168ccf5706
   phone  -> camera   50 bytes, encrypted: ..af9770deb3a5837580367453
   phone  -> camera  111 bytes, encrypted: ..69cda3dc5c5be2fbb8eaa01e
   camera -> phone    50 bytes, encrypted: ..5491e38ab54031e3be609097
   camera -> phone  1052 bytes, encrypted: ..b84559356a61581988f680ce
   phone: has the whole picture of 3000 bytes
   phone  -> camera   50 bytes, encrypted: ..12298e124fe658e10f10ca53
   phone  -> camera  100 bytes, encrypted: ..2cd90acdf2acc676d7fc4dbd
   camera: the phone says that it stored the picture
   camera -> phone    50 bytes, encrypted: ..f142951642849b0425191af2
   camera -> phone    58 bytes, encrypted: ..2cf39253f30fac0f30ec61dc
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
3. stores the records of `poll_record`, which say who is leaving the group, and says so with
   `record_stored`. Only then is the request to leave answered. After a restart it gives the records
   back with `load_record`;
4. shows the group owner, for each device that waits for a decision, the group member that brought it,
   which `CodeNote::read` reads from `code_note` of the admission request, and the notices of
   `poll_notice`: who is leaving, and who said so and is there again.

- **Whom the group owner sees.** The `MembershipHost` keeps a note of who brought a code with the code in
  the core, which stores it in one record with the new device. The origin is therefore known for as long
  as the device waits, also after a loss of power. `CodeNote::read` gives `None` for a code that no group
  member brought: the application then shows that the origin is not known, unless it has kept a note of
  its own with a code that it entered or issued at the host (`Core::set_code_note`).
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
