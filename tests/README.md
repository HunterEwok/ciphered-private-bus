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
| tools/ | a second implementation of the message format, read from `docs/spec/format-schema.json`, and the generator of the test vectors | Python |
| vectors/ | test vectors of every message, packet and cipher suite, with their schema | JSON |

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
