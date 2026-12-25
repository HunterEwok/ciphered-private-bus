# Fuzz Targets

Three targets for [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) give the crate `cpb` bytes as it
reads them before anything vouches for them. libFuzzer keeps the inputs that reach new code and changes
them further.

| Target | What it reads | What has to hold |
| --- | --- | --- |
| `messages` | a message from the network, in any cipher suite | nothing panics; a message that is read is written again as it was |
| `packet_contents` | the plaintext of an opened packet, in any cipher suite | nothing panics; a content that is read is written again as it was |
| `records` | a record that the store of the application gives back | nothing panics |

In `messages` and `packet_contents` the first byte of an input names the cipher suite by its place among
the registered ones, and the rest are the bytes the receiver is given. An input of `records` is the record.

The conformance suite has fuzzers too (`tests/README.md`): they give the messages, records and codes of
a whole group to a core through the C interface, and are slower. `tools/run_suite_fuzzers.py` runs those.

## Running them

They need the nightly toolchain and cargo-fuzz 0.13.2. From the root of the repository, five minutes of
each target, side by side:

```sh
python3 tools/run_fuzzers.py 300 target/fuzz
```

The run begins with the inputs made of `vectors/format/` and of the records in
`crates/cpb-ffi/testdata/group-of-four.bin`, and goes on from those in the folder `corpus` of the folder
named, where it keeps the inputs that reach new code. An input at which a target failed goes to the
folder `findings` beside it. CI runs the targets every night (`.github/workflows/nightly.yml`) and carries
the corpus from one night to the next.

## When a target fails

The summary of the job names the input, which is in the artifact `fuzz-findings` of the run. To repeat it:

```sh
cargo +nightly fuzz run --fuzz-dir tools/fuzz messages crash-0123
```

The change that corrects the fault keeps the input as a unit test of the crate, or as a vector when
the format says what a receiver does with it, so every pull request checks it from then on.
