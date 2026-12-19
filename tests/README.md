# Conformance Suite

The conformance suite checks an implementation of the bus against the specification. It drives an
implementation only through the C interface, `include/cpb.h`, and builds nothing from its sources:
it links a static library of the implementation and calls the functions of the header
([C interface](../docs/spec/api.md), Section 11.3). It is written apart from the implementation, and
no change touches both: `.github/scripts/check_change_scope.py` checks every commit and every pull
request.

## Layout

| Path | What | Language |
| --- | --- | --- |
| `tests/requirements.toml` | every requirement of the message format and the interface, and the tests that check it | TOML |
| `tests/` | the group simulator, the tests from the text, the checks from the models, the fuzzers | Rust, a Cargo workspace of its own |
| `tools/cpb_format/` | a second reader and writer of the message format, read from `docs/spec/format-schema.json` | Python |
| `tools/make_vectors.py` | the generator of the message vectors | Python |
| `vectors/format/` | message vectors, one file for each cipher suite | JSON, `vectors/schema.json` |

## Requirements

`tests/requirements.toml` has one row for each requirement:

- every sentence of the [message format](../docs/spec/format.md) and the
  [interface](../docs/spec/api.md) with a key word of BCP 14;
- every sentence of Sections 3 to 13 of the format that says what a device discards or takes only
  under a condition, and every item of a list of such checks;
- every row of the table of transitions of the format, Appendix C.3.

Each row has a permanent identifier, the place of the requirement and the tests that check it, or
says why no test can check it through the interface. A test names the rows it checks with a comment
`Requirement: <identifier>`. `.github/scripts/check_requirements.py` checks that every requirement
of the texts has its row, that every row names a place that is in the text, and that every row
names a test that exists; `check_requirements.py --missing` prints a row for each requirement that
has none.

## Message Vectors

Each file of `vectors/format/` holds the vectors of one cipher suite. A vector is bytes, how a
receiver comes to read them (from the transport, as the plaintext of a packet, or as a structure
the implementation builds itself), and what the receiver does: it takes them, with the value it
reads, or discards them, with the check of the [interface](../docs/spec/api.md), Appendix A.6, that
the format names, or `null` where the format says that the bytes are discarded without naming a
check. Every vector names the section of the format that says so and the rows of
`tests/requirements.toml` it shows.

The expected outcome of each vector is written by hand in `tools/make_vectors.py` from the text, and
the reader of `tools/cpb_format/` must agree with it before the file is written. The bytes that stand
in for keys, hashes and signatures do not verify: they come from SHAKE256 of a label, so the files
are the same on every run. `python3 tools/make_vectors.py --check` fails if a file differs from what
the generator writes, and the sizes the writer gives the messages of a fixed size are those of the
format, Section 13.4.

The cases that do not depend on the cipher suite, such as a value outside its range or a line set
in another form, are in the file of suite 0x0001; every file has a well-formed instance of every
structure the suite defines and the cases whose bytes the suite changes.
