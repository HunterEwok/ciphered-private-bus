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
| `tests/cpb-sys/` | the declarations of `include/cpb.h` and a check, at build time, that each structure has the layout the C compiler gives it | Rust, written by `tools/make_ffi.py` from `docs/spec/api.toml` |
| `tests/simulator/` | the group simulator | Rust |
| `tests/conformance/` | the tests of the bus from the text | Rust |
| `tests/stub/` | a library of the header that does nothing on the bus | C, written by `tools/make_ffi.py` |
| `tools/build_stub.sh`, `tools/build_core_library.sh`, `tools/wrap_library.sh` | the builds of the library the tests link | shell |
| `tools/run_conformance.sh`, `tools/write_results.py` | a run against one commit of the implementation, and its results file | shell, Python |
| `tools/cpb_format/` | a second reader and writer of the message format, read from `docs/spec/format-schema.json` | Python |
| `tools/make_vectors.py` | the generator of the message vectors | Python |
| `vectors/format/` | message vectors, one file for each cipher suite | JSON, `vectors/schema.json` |
| `tools/cpb_crypto/` | the algorithms of the cipher suites | Python, on the libraries of `tools/requirements.txt` |
| `tools/crypto_tests/` | the check of each algorithm against the vectors of its source | Python |
| `tools/extract_source_vectors.py`, `vectors/sources/` | the vectors that the defining texts print, copied from those texts by a program | Python, JSON |
| `tools/fetch_vector_sources.py` | the vectors of Project Wycheproof and the NIST ACVP server, each file pinned by commit and SHA-256 | Python |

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

## Algorithms of the Cipher Suites

`tools/cpb_crypto/` gives every algorithm of the cipher suites of the
[message format](../docs/spec/format.md), Section 4, to the tools that write vectors. Each one is
taken from a library pinned by hash in `tools/requirements.txt` or written in `tools/cpb_crypto/`
from the text that defines it, apart from the implementation under test. Keys come from
seeds, and every signature and encapsulation is deterministic, so that a vector is the same every
time it is written: ML-DSA and ML-KEM are made by pure Python libraries and checked again by OpenSSL,
whose own signatures and encapsulations are randomized. The GOST and SM2 signatures take their
nonce from an HMAC of the message under the private key, by a rule of these tools, and every one is
checked by a second implementation.

Before any algorithm writes a vector of the bus, `tools/crypto_tests/` checks it, and the library
under it, against the vectors of its source:

| Source | Where | Algorithms |
| --- | --- | --- |
| the text that defines the algorithm | `vectors/sources/`, written from the text by `tools/extract_source_vectors.py` | SHA-256, SHA-384 (RFC 6234), HMAC (RFC 4231), HKDF (RFC 5869), ChaCha20-Poly1305 (RFC 8439), SM4-GCM (RFC 8998), DHKEM(P-256) (RFC 9180), ECDSA P-256 (RFC 6979), X-Wing (its draft, revision 11), SM3 and SM2 (the examples of GB/T 32905 and GB/T 32918.2 in their drafts), GOST R 34.11-2012 (RFC 6986), Kuznyechik (RFC 7801), MGM (RFC 9058), HMAC, the key derivation and the parameter sets of GOST (RFC 7836), GOST R 34.10-2012 (RFC 7091), and HKDF, TLSTREE, Kuznyechik-MGM records, ECDHE and signatures as TLS 1.3 uses them (RFC 9367, Example 1) |
| Project Wycheproof | fetched by `tools/fetch_vector_sources.py` | HMAC, HKDF, ChaCha20-Poly1305, AES-GCM, SM4-GCM, ECDSA P-256, ECDH P-256, X25519, ML-DSA, ML-KEM |
| NIST ACVP server | fetched by `tools/fetch_vector_sources.py` | ML-DSA, ML-KEM, SLH-DSA-SHA2-192s |

```sh
python3 tools/fetch_vector_sources.py
python3 -m venv /tmp/cpb-crypto
/tmp/cpb-crypto/bin/pip install --require-hashes --no-deps --only-binary :all: -r tools/requirements.txt
/tmp/cpb-crypto/bin/python -m unittest discover -s tools/crypto_tests
```

The fetched files are kept in `target/vector-sources/`, outside the repository. A file that cannot
be fetched skips its test with "source unavailable"; a file that is not the one pinned fails.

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

## Simulator

`tests/simulator/` runs many cores and tools of one library in one program, as the
[interface](../docs/spec/api.md), Section 11.3, describes, each only through the header. Everything
around them comes from one seed: the network, which delivers, delays, repeats, reorders, drops,
changes or adds messages; the time; the random bytes of the platform; the key store outside the
library; and the nonvolatile memory. A store request waits for its confirmation as long as a test
wants, and the power can fail at any point between the two: the memory then gives back the old
record or the new one, whole, as Section 5.2 of the interface says, and a write can also fail. Each
call, output and fault goes into the history of the run, which a failed test prints with its seed;
the same seed repeats the run.

The simulator reads every output the library gives and checks the rules of the interface on it,
such as the order of the parts of a message (Section 2.6); a library that breaks one fails the test
that met it.

## Tests of the Bus

A test in `tests/conformance/` names its requirement rows and section, says what the text expects
at the interface and what the library did, and fails on a missed MUST; a missed SHOULD is a
deviation, listed apart. Each check appends one line to the file named by `CPB_RESULTS_LOG`.

A test that needs a library that works on the bus is marked
`#[ignore = "needs an implementation of include/cpb.h"]`. Every test is built on every change, and
those that any library passes run on the stub:

```sh
sh tools/build_stub.sh /tmp/cpb-stub
cd tests && CPB_LIBRARY_DIR=/tmp/cpb-stub cargo test --workspace
```

## A Run against an Implementation

```sh
sh tools/run_conformance.sh COMMIT RESULTS_FILE
```

builds the library of one commit of the implementation with `tools/build_core_library.sh`, checks
that it exports every function of the header, runs every test, the marked ones included, and writes
the results file with `tools/write_results.py`: for each check the test, the requirement rows and
the section, what the text expects, what the library did, and the seed; the tests that stopped
without a result; the deviations from a SHOULD; and the requirements on the implementation that no
test can check through the interface.

The build fetches the commit into a temporary folder, builds the package `cpb-ffi` there with
`cargo rustc --release --locked`, keeps only the static library and deletes the folder. It shows
nothing of the build's output, since the warnings and errors of a compiler quote the sources; a
failed build gives its exit status, and the build of that commit shows the rest. The tests link a
shared library made of the static one, in which only the functions of the header are visible
(`tools/wrap_library.sh`), so that the runtime of the library never meets that of the tests in one
link.
