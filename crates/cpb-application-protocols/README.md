# cpb-application-protocols

Implementation of the standard application protocols of **Ciphered Private Bus** (CPB), as
specified in
[`docs/spec/application-protocols.md`](https://github.com/HunterEwok/ciphered-private-bus/blob/main/docs/spec/application-protocols.md).
It has the form Request and Response, with which an application defines protocols of its own, and
the protocols Echo, Device Description and Transfer Receipt. The C interface is in the crate
`cpb-application-protocols-ffi`.

The crate stands between the core of the bus, the crate `cpb`, and an application. It is a state
machine without input or output, without a clock, written without the standard library and without
allocation, and it uses the core only through its public interface.

On crates.io the package is `ciphered-private-bus-application-protocols`; in the code of a program the crate
is `cpb_application_protocols`.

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
