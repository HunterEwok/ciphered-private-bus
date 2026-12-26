# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Reads what AddressSanitizer, LeakSanitizer and Valgrind report, and tells whose code each report names:
that of the library, or that of the tests, their simulator and the libraries of the system."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

LIBRARY_FILE = "libcpb.so"
IN_THE_LIBRARY = "IN THE LIBRARY"
CALLED_BY_THE_LIBRARY = "in what the library called"
OUTSIDE = "outside the library"

# How the sanitizers are to write a frame: its number, its address, the file it is in, its function and place.
FRAME_FORMAT = "    #%n %p (%m) %f %S"
FRAME = re.compile(r"^ +#\d+ 0x[0-9a-f]+ \((?P<module>[^)]*)\) (?P<function>.*) (?P<place>\S+)$", re.MULTILINE)
ERROR = re.compile(
    r"^==\d+==ERROR: (?:AddressSanitizer|LeakSanitizer): (?P<what>[^\n]*)\n(?P<rest>.*?)(?:\n\n|\Z)",
    re.DOTALL | re.MULTILINE,
)
LEAK = re.compile(r"^Direct (?P<what>leak of [^\n]*)\n(?P<rest>.*?)(?:\n\n|\Z)", re.DOTALL | re.MULTILINE)
LEAKS_FOUND = "detected memory leaks"
# What an error line says after its kind: addresses, which differ in every run.
ADDRESSES = re.compile(r" on (?:unknown )?address .*| \(pc .*")
VALGRIND_ERROR = re.compile(r"<(?P<kind>error|fatal_signal)>.*?</(?P=kind)>", re.DOTALL)
# How Valgrind begins to say where a value came from.
ORIGIN = "Uninitialised value was created"
# The signals that end a program whose code found something wrong itself.
WORDS_FOR_SIGNALS = {
    "ILL": "a failed check of undefined behaviour (illegal instruction)",
    "ABRT": "a panic or another stop by the program itself (abort)",
}
# The functions of the checkers, which stand for those of the C library, and the C library.
OF_THE_CHECKER = re.compile(
    r"_*interceptor_.*|__asan_.*|malloc|calloc|realloc|free|reallocarray|posix_memalign|aligned_alloc|memalign"
    r"|memcpy|memmove|memset|memcmp|bcmp|str\w+"
)
OF_THE_SYSTEM = re.compile(r"libc\.so|libc-|ld-linux|vgpreload_")
# The places of the standard library of Rust, which is built into the code that uses it.
OF_THE_STANDARD_LIBRARY = "/rustc/"
NO_LINE = "<null>"
# What differs from build to build in the place of a file of the repository: the folder it was built in.
BEFORE_THE_REPOSITORY = re.compile(r"^.*?/(?=(?:crates|tests)/)")


@dataclass(frozen=True)
class Frame:
    """One call of a stack: the file of the program or library it is in, its function and its place."""

    module: str
    function: str
    place: str

    @property
    def is_of_the_library(self) -> bool:
        return Path(self.module).name == LIBRARY_FILE

    @property
    def is_of_the_checker_or_system(self) -> bool:
        return bool(OF_THE_CHECKER.fullmatch(self.function) or OF_THE_SYSTEM.match(Path(self.module).name))

    @property
    def has_a_place_of_its_own(self) -> bool:
        return self.place != NO_LINE and not self.place.startswith(OF_THE_STANDARD_LIBRARY)


@dataclass(frozen=True)
class Report:
    """One error or leak: what it is, whose code it names and where."""

    what: str
    owner: str
    place: str

    def __str__(self) -> str:
        return f"{self.owner}: {self.what}, at {self.place}"


def report(what: str, frames: Sequence[Frame]) -> Report:
    """The report with this stack. Its owner is the first code in the stack that is neither the checker nor
    the C library: who made the call that failed, or who asked for the memory that was lost."""
    own = [frame for frame in frames if not frame.is_of_the_checker_or_system]
    if not own:
        return Report(what, OUTSIDE, "no place known")
    owner = OUTSIDE
    if own[0].is_of_the_library:
        owner = IN_THE_LIBRARY
    elif any(frame.is_of_the_library for frame in own):
        owner = CALLED_BY_THE_LIBRARY
    # In the code of the owner, the first place that is not in the standard library of Rust says the most.
    of_the_owner = [frame for frame in own if frame.module == own[0].module]
    named = next((frame for frame in of_the_owner if frame.has_a_place_of_its_own), own[0])
    return Report(what, owner, f"{named.function} {BEFORE_THE_REPOSITORY.sub('', named.place)}")


def of_sanitizers(text: str) -> list[Report]:
    """The reports in what the sanitizers wrote. The first stack of an error is that of the error; those of
    where its memory came from follow after an empty line."""
    found = []
    for error in ERROR.finditer(text):
        if LEAKS_FOUND not in error["what"]:
            frames = [Frame(**frame.groupdict()) for frame in FRAME.finditer(error["rest"])]
            what = ADDRESSES.sub("", error["what"])
            found.append(report(WORDS_FOR_SIGNALS.get(what, what), frames))
    for leak in LEAK.finditer(text):
        frames = [Frame(**frame.groupdict()) for frame in FRAME.finditer(leak["rest"])]
        found.append(report(leak["what"].removesuffix(" allocated from:"), frames))
    return found


def of_valgrind(text: str) -> list[Report]:
    """The reports in the XML that Valgrind wrote. A process that was ended leaves it without its end, so each
    error is read by itself."""
    return [valgrind_report(ElementTree.fromstring(error[0])) for error in VALGRIND_ERROR.finditer(text)]


def origins_of_valgrind(text: str) -> list[str]:
    """Where each value that nobody had written was created, as Valgrind says with --track-origins=yes."""
    found = []
    for error in VALGRIND_ERROR.finditer(text):
        element = ElementTree.fromstring(error[0])
        created, stacks = element.findtext("auxwhat") or "", element.findall("stack")
        if created.startswith(ORIGIN) and len(stacks) > 1:
            origin = report(created, list(valgrind_frames(stacks[1])))
            found.append(f"{valgrind_report(element)}\n  {origin}")
    return found


def valgrind_report(error: ElementTree.Element) -> Report:
    signal = (error.findtext("signame") or "").removeprefix("SIG")
    what = error.findtext("what") or error.findtext("xwhat/text") or WORDS_FOR_SIGNALS.get(signal, f"signal {signal}")
    stack = error.find("stack")
    # The place of a leak in the list of leaks differs from test to test.
    return report(what.partition(" in loss record ")[0], list(valgrind_frames(stack)) if stack is not None else [])


def valgrind_frames(stack: ElementTree.Element) -> Iterator[Frame]:
    for frame in stack.iterfind("frame"):
        place = [frame.findtext(name) for name in ("dir", "file")]
        where = "/".join(part for part in place if part) + f":{frame.findtext('line')}"
        yield Frame(frame.findtext("obj") or "", frame.findtext("fn") or "?", where if place[1] else NO_LINE)
