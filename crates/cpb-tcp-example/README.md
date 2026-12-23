# cpb-tcp-example

An example application of **Ciphered Private Bus** (CPB): a command-line program for macOS and
Linux with which the devices of one group exchange messages over TCP. It shows how an application
uses the crates `cpb` and `cpb-application-protocols`: where it keeps the records, what it does
with every output of the core, and how a new device joins.

The program is not a part of the bus. The bus does not say how its messages travel, how a device
finds another one or where an application keeps its files; what this program does there is its own
choice, and another application may choose differently.

## Try it

Build the program, on both computers if there are two, with
`cargo build --release -p cpb-tcp-example`. Cargo puts the program `cpb-tcp-example` into the
directory `release` of its target directory. In the commands below `192.0.2.1` stands for the
address of the first computer and `47700` for any free port on it. On one computer, use `127.0.0.1`
for both devices.

1. On the first computer, make a group. The device becomes its host.

   ```sh
   cpb-tcp-example init-host --data server --owner owner --name Server
   ```

2. On the first computer, ask for a code for one new device. The program waits for the device.

   ```sh
   cpb-tcp-example issue-code --data server --owner owner --listen 0.0.0.0:47700
   ```

3. On the second computer, join. The program asks for the code; the first computer then shows the
   new device and asks whether to add it.

   ```sh
   cpb-tcp-example join --data laptop --name Laptop --peer 192.0.2.1:47700
   ```

4. Connect the devices, first the one that listens.

   ```sh
   cpb-tcp-example run --data server --listen 0.0.0.0:47700
   cpb-tcp-example run --data laptop --peer 192.0.2.1:47700
   ```

While `run` is running, the person types commands:

| Command | What it does | Application protocol |
| --- | --- | --- |
| `echo` | Asks the other device to send some bytes back | Echo |
| `describe` | Asks it what it is | Device Description |
| `request TEXT` | Asks it to show a note, at most once; it answers with the number of notes it has shown | one of the program, in the form Request and Response |
| `send TEXT` | Sends it a text without an answer | one of the program, a transfer |
| `receipt` | Asks whether the last text arrived | Transfer Receipt |
| `peers`, `use NUMBER` | Lists the connected devices, chooses one | |
| `quit` | Ends the session | |

Either `run` can be stopped at any time, also with Ctrl-C or by a loss of power, and started
again: the other one connects again by itself. A code that `issue-code` printed ends with that
program. A new device that has used it waits for the decision all the same: started again,
`issue-code` asks about that device, and `join` goes on without a code.

## Files

- The directory of `--data` holds the state of one device: a file for each record of the core, and
  the log `log.txt`. The records hold the private key of the device in the clear. Only the user who
  runs the program can open the directory, and the program refuses one that is open to others.
- The directory of `--owner` holds the keys of the group owner and the group copy, from which the
  group owner can make another device the host. Whoever has it decides who is in the group, so it
  belongs on a medium of its own, not beside the state of a device.

A record is written to a new file, which is forced to the disk and then takes the name of the
earlier one; the directory is forced to the disk too. Only then does the program confirm the record
to the core. After that it writes zeros over an earlier record that held a secret. A file system
that writes to a new place each time, and the controller of a flash disk, may keep the old bytes
all the same; an encrypted disk is the remedy.

The directory of `--data` must not be copied to another computer or come back from a backup: two
devices with one key look like a copied key to the bus, and both stop. Backup programs have to
leave it out. On macOS, `tmutil addexclusion server` does that for Time Machine.

## Errors

Under every error stands its cause, with its type, its code and its text, if the program is a debug
build. A release build shows only a short phrase, and the option `--error-details` shows the cause
there too. In every build each error that is shown goes into the log with its cause. If there is no
log yet, or it cannot be written, the cause is shown.

The same setting chooses the diagnostics mode of the core and of the application protocols: a
release build does not tell the other device why it refused a request.

## Choices of the example

- **TCP and the length before a message.** Before each message of the bus stand 4 bytes with its
  length, the most significant byte first. A message has at most 65,536 bytes; a connection that
  announces a longer one is closed.
- **Addresses** are given on the command line. The device that dials goes on dialing; when it has
  connected, each side sends the announcement of its session again, since a device that was not
  connected before has not got it.
- **At most 8 connections.** Anyone who reaches the port can connect, and the bus answers a stranger
  only as the format says. One connection more takes the place of the one that was silent the
  longest.
- **Repeats.** A request without a response is sent again after 2, 4, 8 and 16 seconds. After
  another 32 seconds the program stops waiting, says that the outcome is unknown, and closes the
  connection, because TCP may notice only much later that nobody is at the other end.
- **The code** that a new device needs is printed as hexadecimal digits. Whoever sees it within 10
  minutes can ask to join, so it has to reach the other computer in a way that others cannot read.
  The program that joins reads it from its input, since other users can see a command line.
- **One cipher suite,** 0x0001, a group of at most 8 devices, and permission for each of them to
  send to every other. The program has no command to remove a device, to change the owner key or to
  make another device the host.

## Systems

The program runs on macOS and Linux. On other systems it is built, says that it does not run there,
and ends: it needs the random source `/dev/urandom` and the way of Unix to force the names of a
directory to the disk.
