#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Measures the static library of the C interface: the deepest stack of every call of
include/cpb.h, and the size of its code and static memory on a microcontroller.

  measure_library.py stack TARGET BUILD            measure and print
  measure_library.py stack TARGET BUILD --check    also fail if a call exceeds the limit, or if there is
                                                   none and the build is not listed as one without, or if
                                                   the work of a call may use more than is erased after it
  measure_library.py stacks TARGET [--summary FILE]
                                                   the same check of every build, one after the other; a line
                                                   for each at the end, added to FILE as well
  measure_library.py size TARGET BUILD             size of the code and of the static memory; fails if the
                                                   build has a limit of flash there and exceeds it
  measure_library.py list                          the targets and builds, one pair on a line

Targets, builds and limits are in .github/measurements.toml. A build is of the profile `release` of
Cargo.toml, or of the profile it names.

Stack. The method is static analysis of the call graph with the frame sizes that the compiler
itself reports (-Z emit-stack-sizes), as in the tool cargo-call-stack; that tool reads only whole
programs, and this is a library. The stack of a call is the largest sum of frames along a path of
the graph from the function of the interface. The graph comes from the optimized intermediate
representation of every crate (llvm_call_graph.py), so it holds paths that no test takes. A call
through a pointer may reach the functions of its types whose address is taken by a function or a
constant that the interface leads to; what only unused code holds is no such function. A pointer read
from a known place of a known constant leads to the function there alone. The
standard library's `core` is built with the library, because the precompiled one carries no frame
sizes; the compiler is the one of rust-toolchain.toml, with its unstable options allowed. The library
allocates nothing, so `alloc` is not built. A build that holds a library in C has that library compiled
by Clang, which writes the same representation and the same frame sizes; both programs must be on PATH.
A profile that optimizes the whole library at once writes the library as one module, and the stack is
measured on that module, with the functions as they stand in the library; the modules of the crates,
written before, are left out.

The result is a bound from above, with these exceptions:

  * Assembly inside a function, and functions written in assembly, are not counted; the output
    names every function on a path that holds assembly.
  * Functions of the platform's C library (`outside_functions`) are not counted; the output names
    them.
  * The compiler inserts calls of its runtime (copying memory, long division) that the graph does
    not show. The deepest function of the runtime is added once below every other function.
  * Functions that may call each other in a circle, as the graph sees it, have no longest path.
    Such a circle is counted as the sum of its frames times the activations that measurements.toml
    gives for a function of the circle, the largest number if it names several. The numbers come
    from reading the code, not from the graph. The output names every circle; a circle without a
    number is counted once and does not pass the check.
  * The way into the panic handler is not counted: it does not return to the application.
  * Interrupts use the stack of the call they interrupt on some devices; that is the device's
    part.

A call that leads to no known function, a frame of no known size and a circle without a number leave
the result open: the output names them all, each with a way to it from the interface, and the
measurement fails.

Size. The library is linked into one image with every function of the interface kept and every
section that nothing refers to dropped, as a firmware would be. The memory of a core is not static:
the application gives it (cpb_core_memory_size).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import elf_object
import llvm_call_graph as ir

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".github" / "measurements.toml"
INTERFACE = ROOT / "docs" / "spec" / "api.toml"
PROFILES = ROOT / "Cargo.toml"
OUTPUT = ROOT / "target" / "measurements"
LIBRARY_CRATE = "cpb-ffi"
LIBRARY_FILE = "libcpb_ffi.a"
LIBRARY_MODULE_PREFIX = "cpb_ffi-"
# The profile of a build that names none, and the values of `lto` in a profile that optimize the
# whole library at once.
RELEASE_PROFILE = "release"
WHOLE_LIBRARY_AT_ONCE = (True, "fat")
# Where Cargo puts the modules that the compiler of Rust writes, one for every crate.
CRATE_MODULES_FOLDER = "deps"
# The compiler and the archiver of a library in C. The archiver of the system may read only objects of
# its own processor, but it can take a member of any kind out of a library.
C_COMPILER = "clang"
C_ARCHIVER = "llvm-ar"
SYSTEM_ARCHIVER = "ar"

# The crate of the functions that the compiler calls by itself, and how their names begin.
RUNTIME_MODULE_PREFIX = "compiler_builtins-"
RUNTIME_NAME_PREFIX = "__"
RUNTIME_MEMORY_FUNCTIONS = {"bcmp", "memcmp", "memcpy", "memmove", "memset", "strlen"}
# Calls of these names are instructions or calls of the runtime, never functions of a module.
INTRINSIC_PREFIX = "llvm."
# The compiler of Rust names its tables of methods so.
TABLE_NAME_PREFIX = "vtable."
# The function that does the work of a call, and the one that erases the stack the work used: both begin
# at the same place of the stack (crates/cpb/src/stack.rs).
WORK_FUNCTION = "stack::apart"
ERASING_FUNCTION = "zeroize_stack"
# Between the parts of the path of a function.
PATH_SEPARATOR = "::"
# Tables for unwinding the stack: the library never unwinds, and a firmware drops them.
UNWINDING_SECTIONS = (".ARM.exidx", ".ARM.extab", ".eh_frame")

EXIT_PASSED = 0
EXIT_FAILED = 1


class MeasureError(Exception):
    """The measurement cannot be made, and why."""


@dataclass(frozen=True)
class Target:
    """A build target of measurements.toml."""

    name: str
    triple: str
    pointer_bytes: int
    return_address_bytes: int
    outside_functions: frozenset[str]
    board: str | None
    # Whether every build needs a limit that is not in stack_without_limit.
    has_stack_limits: bool = True
    # What the compiler of C is told beside its own flags, from the folder of the library in C.
    c_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Build:
    """A build of the library: what Cargo is told, the flags of the compiler of Rust, the profile of
    Cargo.toml, and whether that profile optimizes the whole library at once."""

    cargo_arguments: list[str]
    rustflags: list[str]
    profile: str = RELEASE_PROFILE
    is_whole_at_once: bool = False


@dataclass(frozen=True)
class Config:
    """The contents of measurements.toml."""

    targets: dict[str, Target]
    builds: dict[str, Build]
    # At most how many activations of a function that calls itself are on the stack at once.
    activations: dict[str, int]
    limits: dict[str, dict[str, int]]
    # The builds that are measured on every target without a limit.
    without_limit: frozenset[str]
    # The flash that a build may take on a microcontroller; a build without a limit is only measured.
    flash_limits: dict[str, dict[str, int]]

    def limit(self, target: str, build: str) -> int | None:
        """The deepest stack allowed for a build of a target, None if it is not set."""
        return self.limits.get(target, {}).get(build)

    def flash_limit(self, target: str, build: str) -> int | None:
        """The flash allowed for a build on a target, None if it is not set."""
        return self.flash_limits.get(target, {}).get(build)


def read_config(text: str, profiles: str | None = None) -> Config:
    """Reads the text of measurements.toml; `profiles` is the text of Cargo.toml, read if not given."""
    data = tomllib.loads(text)
    known = tomllib.loads(PROFILES.read_text(encoding="utf-8") if profiles is None else profiles)["profile"]
    targets = {
        name: Target(
            name,
            table["triple"],
            table["pointer_bytes"],
            table["return_address_bytes"],
            frozenset(table["outside_functions"]),
            table.get("board"),
            table.get("has_stack_limits", True),
            tuple(table.get("c_flags", [])),
        )
        for name, table in data["target"].items()
    }
    builds = {}
    for name, table in data["build"].items():
        profile = table.get("profile", RELEASE_PROFILE)
        if profile not in known:
            raise MeasureError(f"the build {name} names a profile that Cargo.toml has not: {profile}")
        is_whole_at_once = known[profile].get("lto", False) in WHOLE_LIBRARY_AT_ONCE
        builds[name] = Build(table["cargo_arguments"], table.get("rustflags", []), profile, is_whole_at_once)
    activations = data["activations_in_a_circle"]
    for function, count in activations.items():
        if not isinstance(count, int) or count < 1:
            raise MeasureError(f"the activations of {function} are no whole number from 1")
    limits = data["deepest_stack_limit_bytes"]
    for target, by_build in limits.items():
        if target not in targets or not set(by_build) <= set(builds):
            raise MeasureError(f"a stack limit names no target or no build: {target}: {', '.join(by_build)}")
        if not targets[target].has_stack_limits:
            raise MeasureError(f"a stack limit names a target without stack limits: {target}")
    without_limit = frozenset(data["stack_without_limit"]["builds"])
    if not without_limit <= set(builds):
        raise MeasureError(f"stack_without_limit names no build: {', '.join(sorted(without_limit - set(builds)))}")
    for target, by_build in limits.items():
        if without_limit & set(by_build):
            both = ", ".join(sorted(without_limit & set(by_build)))
            raise MeasureError(f"builds with a stack limit on {target} are in stack_without_limit too: {both}")
    return Config(targets, builds, activations, limits, without_limit, read_flash_limits(data, targets, builds))


def read_flash_limits(
    data: dict[str, dict[str, dict[str, int]]], targets: dict[str, Target], builds: dict[str, Build]
) -> dict[str, dict[str, int]]:
    """The limits of flash in `data`, each of a build on a microcontroller."""
    limits = data["flash_limit_bytes"]
    boards = {name for name, target in targets.items() if target.board is not None}
    for target, by_build in limits.items():
        if target not in boards or not set(by_build) <= set(builds):
            names = ", ".join(by_build)
            raise MeasureError(f"a limit of flash names no microcontroller or no build: {target}: {names}")
    return limits


def interface_functions() -> list[str]:
    """The names of all functions of include/cpb.h, from the description it is built from."""
    with INTERFACE.open("rb") as file:
        return [function["name"] for function in tomllib.load(file)["function"]]


def run(command: list[str], environment: dict[str, str] | None = None) -> str:
    """Runs a program and returns what it prints; its messages go to the terminal."""
    print("+", " ".join(command), file=sys.stderr, flush=True)
    done = subprocess.run(
        command, cwd=ROOT, env=os.environ | (environment or {}), stdout=subprocess.PIPE, text=True, check=False
    )
    if done.returncode != 0:
        raise MeasureError(f"{command[0]} ended with code {done.returncode}")
    return done.stdout


def build_library(
    target: Target, build: Build, arguments: list[str], folder: Path, environment: dict[str, str]
) -> Path:
    """Builds the static library into the empty `folder` and returns the folder of its files."""
    if folder.exists():
        shutil.rmtree(folder)
    # Cargo optimizes a whole library at once only when it is asked for the static library alone,
    # without the library for Rust that the crate makes beside it.
    asked = ["rustc", "--crate-type", "staticlib"] if build.is_whole_at_once else ["build"]
    command = ["cargo", *asked, "--package", LIBRARY_CRATE, "--profile", build.profile, "--locked"]
    run([*command, "--target", target.triple, "--target-dir", str(folder), *arguments], environment)
    return folder / target.triple / build.profile


# A function in the graph: the name of its module and its own name.
Node = tuple[str, str]


@dataclass(frozen=True)
class CompiledModule:
    """One module of the library: its calls, and the frames of its functions."""

    name: str
    code: ir.Module
    frames: dict[str, int]

    def is_runtime(self) -> bool:
        """Whether the module holds functions that the compiler calls by itself."""
        return self.name.startswith(RUNTIME_MODULE_PREFIX)

    def frame_of(self, name: str) -> int | None:
        """The frame of a function, None if the object file has none. A private function has no name
        in the object file: where the compiler made one body of several functions, it stands there
        only under their names, which are its aliases."""
        aliases = (alias for alias in self.code.aliases if self.code.meaning(alias) == name)
        frames = (self.frames.get(known) for known in (name, *aliases))
        return next((frame for frame in frames if frame is not None), None)


@dataclass
class Depth:
    """The deepest stack below and with one function, and the next function on that path."""

    total: int
    next_node: Node | None


@dataclass(frozen=True)
class Place:
    """Where the address of a function stands: the offset in a constant, None where it is not known,
    and whether the constant is a table of methods."""

    offset: int | None
    is_in_table: bool

    def may_be_at(self, offset: int, is_from_table: bool) -> bool:
        """Whether a pointer read at `offset` may be this address. Rust has no way to take a method
        out of a table and keep it elsewhere, so an address in a table is met only at its offset, also
        by a read that nothing marks as one from a table."""
        return self.offset in {None, offset} or not (self.is_in_table or is_from_table)


@dataclass
class CallGraph:
    """The functions of all modules and the calls between them."""

    modules: dict[str, CompiledModule]
    target: Target
    by_name: dict[str, list[Node]] = field(default_factory=dict)
    # The functions a pointer may lead to, by their types, and the places their addresses stand at:
    # empty until `follow_addresses` finds them.
    by_signature: dict[ir.Signature, list[Node]] = field(default_factory=dict)
    places: dict[Node, set[Place]] = field(default_factory=dict)
    # The functions the way begins with, and the calls of every function by its name: found with them.
    roots: set[Node] = field(default_factory=set)
    callers: dict[Node, list[tuple[Node, ir.Call]]] = field(default_factory=dict)
    never_return: set[str] = field(default_factory=set)
    edges: dict[Node, set[Node]] = field(default_factory=dict)
    outside: set[str] = field(default_factory=set)
    # What the graph does not know: each with the function it is about.
    gaps: dict[str, Node] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for module_name, module in self.modules.items():
            for name in module.code.functions:
                self.by_name.setdefault(name, []).append((module_name, name))
            for function in [*module.code.functions.values(), *module.code.declarations.values()]:
                if module.code.never_returns(function.attributes):
                    self.never_return.add(function.name)

    def follow_addresses(self, roots: Iterable[Node]) -> None:
        """Finds the functions that a pointer may lead to: those whose address is taken by a function
        or a constant that `roots` lead to, through calls and through other addresses."""
        waiting = list(roots)
        self.roots.update(waiting)
        met = set(waiting)
        while waiting:
            holder = waiting.pop()
            is_table = holder[1].startswith(TABLE_NAME_PREFIX)
            for name, place in self.addresses(holder):
                nodes = self.named(holder[0], name)
                for node in nodes:
                    if node not in self.places:
                        self.places[node] = set()
                        self.by_signature.setdefault(self.function(node).signature, []).append(node)
                    self.places[node].add(Place(place, is_table))
                found = nodes or self.constants(holder[0], name)
                waiting.extend(node for node in found if node not in met and node[1] not in self.never_return)
                met.update(found)
            for node, call in self.direct_calls(holder):
                self.callers.setdefault(node, []).append((holder, call))
                if node not in met:
                    met.add(node)
                    waiting.append(node)

    def addresses(self, holder: Node) -> set[tuple[str, int | None]]:
        """The addresses that a function or constant holds, without those it gives to a call that
        never returns."""
        module, name = holder
        code = self.modules[module].code
        taken = set(code.taken.get(name, set()))
        for call in self.counted_calls(holder):
            taken.update((given, None) for given in call.given)
        return taken

    def counted_calls(self, holder: Node) -> list[ir.Call]:
        """The calls of a function without those that never return; a constant has none."""
        module, name = holder
        code = self.modules[module].code
        if name not in code.functions:
            return []
        return [
            call
            for call in code.functions[name].calls
            if not code.never_returns(call.attributes) and call.callee not in self.never_return
        ]

    def direct_calls(self, holder: Node) -> list[tuple[Node, ir.Call]]:
        """The calls of a function by a name, each with the function called."""
        return [
            (node, call)
            for call in self.counted_calls(holder)
            if call.callee is not None
            for node in self.named(holder[0], call.callee)
            if node[1] not in self.never_return
        ]

    def constants(self, module: str, name: str) -> list[Node]:
        """The constants that `name` means in `module`: its own one, or those of other modules."""
        name = self.modules[module].code.meaning(name)
        if name in self.modules[module].code.taken:
            return [(module, name)]
        return [(other.name, name) for other in self.modules.values() if name in other.code.taken]

    def function(self, node: Node) -> ir.Function:
        """The function of a node."""
        module, name = node
        return self.modules[module].code.functions[name]

    def named(self, module: str, name: str) -> list[Node]:
        """The functions that `name` means in `module`: its own one, or one of another module."""
        name = self.modules[module].code.meaning(name)
        if name in self.modules[module].code.functions:
            return [(module, name)]
        if name in self.by_name:
            return self.by_name[name]
        for other in self.modules.values():
            if name in other.code.aliases:
                return self.named(other.name, name)
        return []

    def pointed(self, node: Node, call: ir.Call) -> list[Node]:
        """The functions that a call of `node` through a pointer may reach: those its callers pass
        where the pointer is an argument of `node`, the one that a constant holds where the pointer
        was read, or else every one of the same types."""
        if call.pointer.parameter is not None:
            passed = self.passed_to(node, call.pointer.parameter, call.signature)
            if passed:
                return passed
        return self.led_to(node[0], call.pointer, call.signature) or self.by_signature.get(call.signature, [])

    def led_to(self, module: str, pointer: ir.Pointer, signature: ir.Signature) -> list[Node]:
        """The functions with the types `signature` that `pointer` in `module` may lead to; none if
        nothing but the types is known of it."""
        if pointer.name is not None:
            return self.named(module, pointer.name)
        held = [] if pointer.source is None else self.held_at(module, *pointer.source)
        if held or pointer.offset is None:
            return held
        return [
            node
            for node in self.by_signature.get(signature, [])
            if any(place.may_be_at(pointer.offset, pointer.is_from_table) for place in self.places[node])
        ]

    def passed_to(self, node: Node, parameter: int, signature: ir.Signature) -> list[Node]:
        """The functions that the callers of `node` pass as its argument number `parameter`, also those
        they were passed themselves; none if one of the callers or of the values is not known."""
        found: set[Node] = set()
        waiting = [(node, parameter)]
        met = set(waiting)
        while waiting:
            called, number = waiting.pop()
            if called in self.roots or called in self.places:
                return []
            for caller, call in self.callers.get(called, []):
                value = call.passed[number] if number < len(call.passed) else ir.UNKNOWN
                if value.parameter is not None:
                    further = (caller, value.parameter)
                    if further not in met:
                        met.add(further)
                        waiting.append(further)
                    continue
                functions = self.led_to(caller[0], value, signature)
                if not functions:
                    return []
                found.update(functions)
        return sorted(found)

    def held_at(self, module: str, name: str, offset: int) -> list[Node]:
        """The function whose address the constant that `name` means in `module` holds at `offset`;
        none if it is no constant or that place is not known."""
        return [
            node
            for holder, constant in self.constants(module, name)
            if constant in self.modules[holder].code.constants
            for held, place in self.modules[holder].code.taken[constant]
            if place == offset
            for node in self.named(holder, held)
        ]

    def callees(self, node: Node) -> set[Node]:
        """The functions that a function may call, without those that never return."""
        known = self.edges.get(node)
        if known is not None:
            return known
        found: set[Node] = set()
        for call in self.counted_calls(node):
            found.update(self.reached(node, call))
        self.edges[node] = found
        return found

    def reached(self, node: Node, call: ir.Call) -> list[Node]:
        """The functions that one call of `node` may reach."""
        if call.callee is None:
            reached = self.pointed(node, call)
            if not reached:
                self.gaps[f"{node[1]} calls through a pointer that leads to no known function"] = node
        elif call.callee.startswith(INTRINSIC_PREFIX):
            return []
        else:
            reached = self.named(node[0], call.callee)
            if not reached and call.callee in self.target.outside_functions:
                self.outside.add(call.callee)
            elif not reached:
                self.gaps[f"{node[1]} calls {call.callee}, which no module holds"] = node
        return [found for found in reached if found[1] not in self.never_return]

    def frame(self, node: Node) -> int:
        """The stack that one activation of a function takes, without a frame of no known size."""
        module, name = node
        size = self.modules[module].frame_of(name)
        if size is None:
            self.gaps[f"the frame of {name} in {module} is not known: its size changes at run time"] = node
            size = 0
        return size + self.target.return_address_bytes

    def way_to(self, roots: Iterable[Node], node: Node) -> list[Node]:
        """A shortest way from one of `roots` to `node` along the calls looked at so far."""
        callers: dict[Node, Node | None] = dict.fromkeys(roots)
        waiting = deque(callers)
        while waiting and node not in callers:
            caller = waiting.popleft()
            for callee in sorted(self.edges.get(caller, set()) - callers.keys()):
                callers[callee] = caller
                waiting.append(callee)
        way = []
        place: Node | None = node
        while place is not None:
            way.append(place)
            place = callers.get(place)
        return way[::-1]


def circles_first(graph: CallGraph, roots: Iterable[Node]) -> Iterator[list[Node]]:
    """The functions reachable from `roots` in groups that call each other in a circle, each group
    after all groups it calls (Tarjan, "Depth-first search and linear graph algorithms", 1972)."""
    order: dict[Node, int] = {}
    lowest: dict[Node, int] = {}
    open_nodes: list[Node] = []
    is_open: set[Node] = set()
    for root in roots:
        if root in order:
            continue
        path = [(root, iter(sorted(graph.callees(root))))]
        order[root] = lowest[root] = len(order)
        open_nodes.append(root)
        is_open.add(root)
        while path:
            node, rest = path[-1]
            callee = next(rest, None)
            if callee is None:
                path.pop()
                if path:
                    caller = path[-1][0]
                    lowest[caller] = min(lowest[caller], lowest[node])
                if lowest[node] == order[node]:
                    start = open_nodes.index(node)
                    group = open_nodes[start:]
                    del open_nodes[start:]
                    is_open.difference_update(group)
                    yield group
            elif callee not in order:
                order[callee] = lowest[callee] = len(order)
                open_nodes.append(callee)
                is_open.add(callee)
                path.append((callee, iter(sorted(graph.callees(callee)))))
            elif callee in is_open:
                lowest[node] = min(lowest[node], order[callee])


def has_name(symbol: str, function: str) -> bool:
    """Whether `symbol` is the function named `function`, or a method of the type of that name. The
    name stands with as much of its path as tells it from others, and for all types the function is
    made for. Both manglings of Rust write every part of a path after its length, so a name is whole
    if the number before it is."""
    parts = "".join(f"{len(part)}{part}" for part in function.split(PATH_SEPARATOR))
    return re.search(rf"(?<!\d){re.escape(parts)}", symbol) is not None


@dataclass(frozen=True)
class Circle:
    """Functions that may call each other in a circle, and how often they can be active at once."""

    nodes: list[Node]
    # None if measurements.toml names no function of the circle.
    activations: int | None

    def times(self) -> int:
        """How many times the frames of the circle are counted."""
        return 1 if self.activations is None else self.activations


@dataclass
class Depths:
    """The depth of every function reachable from the interface, and the circles on the way."""

    by_node: dict[Node, Depth] = field(default_factory=dict)
    circles: list[Circle] = field(default_factory=list)


def circle_of(group: list[Node], activations: dict[str, int]) -> Circle:
    """The circle of the functions of `group`, with the largest number of those it is named by."""
    counts = (count for name, count in activations.items() if any(has_name(node[1], name) for node in group))
    return Circle(sorted(group), max(counts, default=None))


def measure_depths(graph: CallGraph, roots: Iterable[Node], runtime_bytes: int, activations: dict[str, int]) -> Depths:
    """The deepest stack of every function reachable from `roots`."""
    depths = Depths()
    for group in circles_first(graph, roots):
        members = set(group)
        below = set().union(*(graph.callees(node) for node in group)) - members
        # A stable choice among equal depths, so that two runs print the same path.
        deepest = max(sorted(below), key=lambda node: depths.by_node[node].total, default=None)
        base = runtime_bytes if deepest is None else depths.by_node[deepest].total
        frames = sum(graph.frame(node) for node in group)
        is_circle = len(group) > 1 or group[0] in graph.callees(group[0])
        if is_circle:
            circle = circle_of(group, activations)
            depths.circles.append(circle)
            frames *= circle.times()
        depths.by_node.update({node: Depth(base + frames, deepest) for node in group})
    return depths


def runtime_functions(graph: CallGraph) -> list[Node]:
    """The functions of the compiler's runtime that a call may be inserted to."""
    found = {
        node: None
        for module in graph.modules.values()
        if module.is_runtime()
        for name in [*module.code.functions, *module.code.aliases]
        if name.startswith(RUNTIME_NAME_PREFIX) or name in RUNTIME_MEMORY_FUNCTIONS
        for node in graph.named(module.name, name)
        if node[1] not in graph.never_return
    }
    return list(found)


def is_in_whole_library(path: Path) -> bool:
    """Whether a module stands in a library that was optimized at once: of the modules of the crates
    only the library's own, which then holds every crate, and the runtime, which is never joined."""
    return path.parent.name != CRATE_MODULES_FOLDER or path.name.startswith(
        (LIBRARY_MODULE_PREFIX, RUNTIME_MODULE_PREFIX)
    )


def object_of(path: Path) -> elf_object.ElfObject:
    """The object of the module at `path`. Of a crate that is compiled in several pieces the compiler leaves
    the objects only in the library of the crate."""
    compiled = path.with_suffix(".o")
    if compiled.exists():
        return elf_object.ElfObject.read(compiled)
    crate, _, _unit = path.name.partition(".")
    library = path.with_name(f"lib{crate}.rlib")
    archiver = shutil.which(C_ARCHIVER) or shutil.which(SYSTEM_ARCHIVER)
    if not library.exists() or not archiver:
        raise MeasureError(f"{path.name} has no object file beside it")
    member = subprocess.run([archiver, "p", str(library), compiled.name], capture_output=True, check=False)
    if member.returncode or not member.stdout:
        raise MeasureError(f"{library.name} has no member {compiled.name}")
    return elf_object.ElfObject(member.stdout, compiled.name)


def read_modules(folder: Path, target: Target, is_whole_at_once: bool = False) -> dict[str, CompiledModule]:
    """Every module that the compiler wrote below `folder`: its representation and its object. Of a
    library that was optimized at once, only the modules that stand in it."""
    modules = {}
    for path in sorted(folder.rglob("*.ll")):
        if is_whole_at_once and not is_in_whole_library(path):
            continue
        code = ir.read_module(path.read_text(encoding="utf-8"), target.pointer_bytes)
        modules[path.stem] = CompiledModule(path.stem, code, object_of(path).stack_frames())
    if not any(module.is_runtime() for module in modules.values()):
        raise MeasureError(f"the build wrote no module of the compiler's runtime below {folder}")
    return modules


def path_of(depths: Depths, node: Node) -> list[Node]:
    """The functions of the deepest path from `node`; of a circle, only the one it is entered by."""
    path = []
    step: Node | None = node
    while step is not None:
        path.append(step)
        step = depths.by_node[step].next_node
    return path


@dataclass(frozen=True)
class Erasing:
    """What a function erases of the stack, and the most that the work before it uses there."""

    caller: str
    used: int
    erased: int


@dataclass(frozen=True)
class StackResult:
    """The deepest stack of every function of the interface."""

    depth_by_function: dict[str, int]
    deepest: str
    lines: list[str]
    # What leaves the result open: gaps of the graph, and circles that measurements.toml gives no
    # number for.
    not_counted: list[str] = field(default_factory=list)
    erased: list[Erasing] = field(default_factory=list)


def describe_gaps(graph: CallGraph, roots: list[Node], circles: list[Circle]) -> list[str]:
    """What is not counted, each with a way to it from one of `roots`."""
    gaps = dict(graph.gaps)
    for circle in circles:
        if circle.activations is None:
            names = ", ".join(node[1] for node in circle.nodes)
            gaps[f"activations_in_a_circle names no function of the circle {names}"] = circle.nodes[0]
    return [f"{gap}; way: {' > '.join(name for _, name in graph.way_to(roots, node))}" for gap, node in gaps.items()]


def erasings(graph: CallGraph, depths: Depths) -> list[Erasing]:
    """Every function that erases the stack after work, those that use the most first."""
    found = []
    for node in depths.by_node:
        called = graph.callees(node)
        used = [depths.by_node[callee].total for callee in called if has_name(callee[1], WORK_FUNCTION)]
        erased = [graph.frame(callee) for callee in called if has_name(callee[1], ERASING_FUNCTION)]
        if used and erased:
            found.append(Erasing(node[1], max(used), max(erased)))
    return sorted(found, key=lambda erasing: (-erasing.used, erasing.caller))


def measure_stack(graph: CallGraph, functions: list[str], activations: dict[str, int]) -> StackResult:
    """Measures every function of `functions` and describes the result."""
    roots = {}
    for name in functions:
        nodes = graph.by_name.get(name, []) or [node for module in graph.modules for node in graph.named(module, name)]
        if not nodes:
            raise MeasureError(f"the library has no function {name}")
        roots[name] = nodes[0]
    runtime = runtime_functions(graph)
    graph.follow_addresses([*roots.values(), *runtime])
    runtime_depths = measure_depths(graph, runtime, 0, activations)
    runtime_bytes = max((runtime_depths.by_node[node].total for node in runtime), default=0)
    depths = measure_depths(graph, roots.values(), runtime_bytes, activations)
    by_function = {name: depths.by_node[node].total for name, node in roots.items()}
    ordered = sorted(by_function, key=lambda name: (-by_function[name], name))
    path = path_of(depths, roots[ordered[0]])
    lines = [f"  {by_function[name]:>9}  {name}" for name in ordered]
    lines.append(f"The deepest path, {ordered[0]}, with the frame of each function:")
    lines.extend(f"  {graph.frame(node):>9}  {node[1]}" for node in path)
    lines.append(f"  {runtime_bytes:>9}  the deepest function of the compiler's runtime")
    circles = [*runtime_depths.circles, *depths.circles]
    for circle in circles:
        frames = sum(graph.frame(node) for node in circle.nodes)
        source = "" if circle.activations is not None else ", its activations are not set"
        lines.append(f"A circle of {len(circle.nodes)}, {frames} bytes, counted times {circle.times()}{source}:")
        lines.extend(f"  {graph.frame(node):>9}  {node[1]}" for node in circle.nodes)
    erased = erasings(graph, depths)
    lines.append("Stack erased after the work of a function, and what the work uses:")
    lines.extend(f"  {one.erased:>9}  {one.used:>9}  {one.caller}" for one in erased)
    assembly = sorted({node[1] for node in depths.by_node if graph.function(node).has_assembly})
    lines.append(f"Assembly, not counted, in: {', '.join(assembly) or 'no function'}")
    lines.append(f"Functions of the C library, not counted: {', '.join(sorted(graph.outside)) or 'none'}")
    not_counted = describe_gaps(graph, [*roots.values(), *runtime], circles)
    return StackResult(by_function, ordered[0], lines, not_counted, erased)


def judge(
    result: StackResult, target: str, build: str, limit: int | None, *, needs_limit: bool = True
) -> tuple[bool, list[str]]:
    """Whether the deepest call is within the limit, or the build needs none, and what to say of it."""
    name = f"deepest_stack_limit_bytes.{target}.{build}"
    deepest = result.depth_by_function[result.deepest]
    if result.not_counted:
        head = f"The deepest call takes {deepest} bytes ({result.deepest}) or more. Not counted:"
        return False, [head, *(f"  {gap}" for gap in result.not_counted)]
    left = [one for one in result.erased if one.used > one.erased]
    if left:
        head = "The work of these functions may use more stack than they erase (crates/cpb/src/stack.rs):"
        return False, [head, *(f"  {one.caller}: {one.used} bytes, erased {one.erased}" for one in left)]
    if limit is None and not needs_limit:
        return True, [f"The deepest call takes {deepest} bytes ({result.deepest}); build {build} has no limit."]
    if limit is None:
        return False, [f"The deepest call takes {deepest} bytes ({result.deepest}); the limit {name} is not set."]
    over = [function for function, depth in result.depth_by_function.items() if depth > limit]
    if not over:
        return True, [f"The deepest call takes {deepest} bytes ({result.deepest}), within {name} = {limit}."]
    lines = [f"The deepest call takes {deepest} bytes ({result.deepest}), over {name} = {limit}. Over the limit:"]
    lines.extend(f"  {result.depth_by_function[function]:>9}  {function}" for function in sorted(over))
    return False, lines


def stack_of(config: Config, target: Target, build: str) -> tuple[StackResult, bool]:
    """Builds the library with the frame sizes, measures it and prints the result; gives it, and whether the
    limits allow it."""
    environment = {
        # Allows the unstable options below in the compiler of rust-toolchain.toml.
        "RUSTC_BOOTSTRAP": "1",
        "RUSTFLAGS": " ".join(["-Z emit-stack-sizes --emit=llvm-ir,obj", *config.builds[build].rustflags]),
        # The same from Clang, for a library in C (crates/cpb-mldsa-native/build.rs).
        "CC": C_COMPILER,
        "AR": C_ARCHIVER,
        "CFLAGS": " ".join(["-fstack-size-section", *target.c_flags]),
        "CPB_EMIT_LLVM_IR": "1",
    }
    built = config.builds[build]
    arguments = ["-Z", "build-std=core", *built.cargo_arguments]
    folder = build_library(target, built, arguments, OUTPUT / f"stack-{target.name}-{build}", environment)
    graph = CallGraph(read_modules(folder, target, built.is_whole_at_once), target)
    result = measure_stack(graph, interface_functions(), config.activations)
    limit = config.limit(target.name, build)
    needs_limit = target.has_stack_limits and build not in config.without_limit
    passed, verdict = judge(result, target.name, build, limit, needs_limit=needs_limit)
    print(f"Deepest stack in bytes, target {target.name} ({target.triple}), build {build}:")
    print("\n".join([*result.lines, *verdict]))
    if result.not_counted:
        raise MeasureError(
            f"the deepest stack is not known, gaps: {len(result.not_counted)}, the first: {result.not_counted[0]}"
        )
    return result, passed


def stack_command(config: Config, target: Target, build: str, check: bool) -> int:
    """Measures the stack of one build."""
    _, passed = stack_of(config, target, build)
    return EXIT_PASSED if passed or not check else EXIT_FAILED


def stacks_command(config: Config, target: Target, summary: Path | None) -> int:
    """Checks the stack of every build. One that fails does not keep the others from being measured."""
    rows, failed = [], []
    for build in config.builds:
        limit = config.limit(target.name, build) or "none"
        try:
            result, passed = stack_of(config, target, build)
        except (MeasureError, ir.IrError, elf_object.ElfError) as error:
            print(f"measure_library: {build}: {error}", file=sys.stderr)
            rows.append(f"| {build} | not measured | {limit} | **failed** |")
            failed.append(build)
            continue
        deepest = result.depth_by_function[result.deepest]
        rows.append(f"| {build} | {deepest} | {limit} | {'passed' if passed else '**failed**'} |")
        if not passed:
            failed.append(build)
        sys.stdout.flush()
    head = ["| Build | Deepest stack in bytes | Limit | Result |", "| --- | ---: | ---: | --- |"]
    table = "\n".join([f"Target {target.name} ({target.triple}):", "", *head, *rows, ""])
    print(table)
    if summary:
        with summary.open("a", encoding="utf-8") as file:
            file.write(table)
    if failed:
        print(f"measure_library: failed: {', '.join(failed)}", file=sys.stderr)
    return EXIT_FAILED if failed else EXIT_PASSED


@dataclass
class Size:
    """The size of an image in bytes, by what it needs the memory for."""

    code: int = 0
    constants: int = 0
    initialized_data: int = 0
    zeroed_data: int = 0
    unwinding_tables: int = 0

    def flash(self) -> int:
        """What stands in flash memory: the initial values of data are copied from there."""
        return self.code + self.constants + self.initialized_data

    def static_memory(self) -> int:
        """What takes RAM all the time."""
        return self.initialized_data + self.zeroed_data


def size_of_image(image: elf_object.ElfObject) -> Size:
    """The size of the sections of `image` that are loaded."""
    size = Size()
    for section in image.sections:
        if not section.is_loaded():
            continue
        if section.name.startswith(UNWINDING_SECTIONS):
            size.unwinding_tables += section.size
        elif section.kind == elf_object.SECTION_WITHOUT_BYTES:
            size.zeroed_data += section.size
        elif section.flags & elf_object.FLAG_EXECUTABLE:
            size.code += section.size
        elif section.flags & elf_object.FLAG_WRITABLE:
            size.initialized_data += section.size
        else:
            size.constants += section.size
    return size


def linker() -> Path:
    """The linker that comes with the Rust toolchain."""
    lines = run(["rustc", "--version", "--verbose"]).splitlines()
    host = next(line.removeprefix("host: ") for line in lines if line.startswith("host: "))
    sysroot = Path(run(["rustc", "--print", "sysroot"]).strip())
    return sysroot / "lib" / "rustlib" / host / "bin" / "rust-lld"


def judge_flash(flash: int, target: str, build: str, limit: int | None) -> tuple[bool, str]:
    """Whether a library that takes `flash` bytes is within its limit, or has none, and what to say of it."""
    name = f"flash_limit_bytes.{target}.{build}"
    if limit is None:
        return True, f"The library takes {flash} bytes of flash; {name} is not set."
    if flash <= limit:
        return True, f"The library takes {flash} bytes of flash, within {name} = {limit}."
    return False, f"The library takes {flash} bytes of flash, over {name} = {limit}."


def size_command(config: Config, target: Target, build: str) -> int:
    """Builds and links the library as it is shipped, prints its size and compares it with the limit."""
    if target.board is None:
        raise MeasureError(f"the target {target.name} is no microcontroller")
    built = config.builds[build]
    environment = {"RUSTFLAGS": " ".join(built.rustflags), "CC": C_COMPILER, "AR": C_ARCHIVER}
    folder = build_library(target, built, built.cargo_arguments, OUTPUT / f"size-{target.name}-{build}", environment)
    image = folder / "image.elf"
    kept = [f"--undefined={name}" for name in interface_functions()]
    options = ["-flavor", "gnu", "--gc-sections", "--entry=0", *kept]
    run([str(linker()), *options, str(folder / LIBRARY_FILE), "-o", str(image)])
    size = size_of_image(elf_object.ElfObject.read(image))
    print(f"Size in bytes, target {target.name} ({target.triple}; {target.board}), build {build}:")
    print(f"  {size.flash():>9}  flash: {size.code} code, {size.constants} constants, {size.initialized_data} data")
    print(f"  {size.static_memory():>9}  static memory: {size.initialized_data} data, {size.zeroed_data} zeroed")
    print(f"  {size.unwinding_tables:>9}  tables for unwinding, not counted: a firmware drops them")
    passed, verdict = judge_flash(size.flash(), target.name, build, config.flash_limit(target.name, build))
    print(verdict)
    return EXIT_PASSED if passed else EXIT_FAILED


def list_command(config: Config) -> int:
    """Prints every target with every build, and whether it is a microcontroller."""
    for target in config.targets.values():
        for build in config.builds:
            print(target.name, build, "microcontroller" if target.board else "computer")
    return EXIT_PASSED


def main(arguments: list[str]) -> int:
    """Runs the command line."""
    config = read_config(CONFIG.read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description="Measures the static library of the C interface.")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("stack", "size"):
        subparser = commands.add_parser(command)
        subparser.add_argument("target", choices=config.targets)
        subparser.add_argument("build", choices=config.builds)
        if command == "stack":
            subparser.add_argument(
                "--check",
                action="store_true",
                help="fail if a call exceeds the limit, or a build that needs one has none",
            )
    stacks = commands.add_parser("stacks")
    stacks.add_argument("target", choices=config.targets)
    stacks.add_argument("--summary", type=Path)
    commands.add_parser("list")
    options = parser.parse_args(arguments)
    if options.command == "list":
        return list_command(config)
    target = config.targets[options.target]
    if options.command == "stacks":
        return stacks_command(config, target, options.summary)
    if options.command == "size":
        return size_command(config, target, options.build)
    return stack_command(config, target, options.build, options.check)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (MeasureError, ir.IrError, elf_object.ElfError) as error:
        print(f"measure_library: {error}", file=sys.stderr)
        sys.exit(EXIT_FAILED)
