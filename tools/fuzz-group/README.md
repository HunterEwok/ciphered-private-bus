# Guided Search among the Lives of a Group

A search that plays lives of a group of core devices, in the simulator of the conformance suite and through
`include/cpb.h`, and goes on from the lives that reached new code of the library. libFuzzer chooses the lives and keeps
them. A random life forgets a sequence of steps that led somewhere new; this search changes it further.

A life is the script of [`tests/README.md`](../../tests/README.md#lives-that-are-written-down): the header and up to
64 steps, eight bytes each. The search changes, repeats, moves and takes out whole steps and joins the beginning of one
life to the end of another, so that the steps it leaves alone stay as they were
(`tests/conformance/src/scripts/changes.rs`). All devices are cores; none is captured.

## Running It

It needs a C++ compiler for libFuzzer, and a library whose code counts which of its branches run:

```sh
CPB_LIBRARY_BUILD=instrumented sh tools/build_core_library.sh COMMIT target/instrumented
CPB_LIBRARY_DIR=target/instrumented python3 tools/run_guided_group.py 600 --corpus target/lives --findings target/found
```

Only the packages of this repository count; the cryptography they use does not, but for generic code that the compiler
makes in a package that uses it. `python3 tools/run_guided_group.py --help` says what the other options do. Run it
with `--merge` from time to time, and after a change of the library: it leaves in the corpus only the lives that reach
something the others do not, and puts them to the full load.

A life takes several times as long in some cipher suites as in others, and most of the library is the same in all of
them. So each suite has a share of the time: 35 % each for `0x0001` and `0x0006`, 10 % each for `0x0003` and `0x0004`,
and 5 % each for `0x0002` and `0x0005`. The steps of a life do not depend on the suite: a process in one suite also
tries the lives that were kept in the others, one in four of those it makes, until it has tried them all.

At its end the search says for each suite how many lives it played, how many of them it read from files (those of the
corpus at the beginning, and later those that the other processes of the suite kept), and how long the parts of a life
took on average: the devices start from their records, the steps, the end, and what is judged at the end.

### Does It Help?

`--random-lives` plays random lives in place of changed ones, in the same program and with the same count of what they
reach. Give both the same time, processors, suites and library, and a corpus of its own to each, and compare the places
that they reached:

```sh
python3 tools/run_guided_group.py 600 --jobs 4 --suites 0x0001 --corpus target/lives --findings target/found &
python3 tools/run_guided_group.py 600 --jobs 4 --suites 0x0001 --corpus target/random --findings target/found-random \
    --random-lives
```

Whatever the devices do is judged as in every test of the suite: each call by the rules of the interface and the
properties of the bus, and at the end of a life the group has to work again, or to be closed, with its records at rest
as the text says.

## When a Life Goes Wrong

The search goes on, and the folder of the findings has a folder for each kind of finding: what was observed, the steps
of the life, and the command that plays it again. That command takes an ordinary library, built without
`CPB_LIBRARY_BUILD`, and the path of the file of the life:

```sh
CPB_LIBRARY_DIR=target/library python3 tools/play_life.py target/found/kind-1/case-1/0123456789abcdef.txt
```

Its exit status is 0 if the life now comes to its end as the text says, 1 if it goes wrong again, also if the library
ends the program, and 2 if it was not played. It also shows what the library printed, which the search leaves out. If
the program itself ended, the name of the finding begins with `program_ended_by`.

The change that corrects the fault keeps the life in `tests/conformance/kept-lives`, where every run of the suite plays
it. `--shorten NEW_FILE` first takes out the steps that it does not need to go wrong in the same way; a comment at the
beginning of the file says what happens in the life and which section of the text it shows.

## In CI

Each pull request builds the search and runs it for some seconds on the stub library, which plays no life
(`--without-a-group`): that shows only that the parts work together.
