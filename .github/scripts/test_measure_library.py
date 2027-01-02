# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for measure_library.py: the depth of small call graphs whose answer is plain, the
judgment against a limit, the size of an image, the modules that are read, and measurements.toml
itself.

Run: python3 -m unittest discover -s .github/scripts -p 'test_measure_library.py'
"""

import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import elf_object
import llvm_call_graph as ir
import measure_library as m
import test_elf_object

# A function that calls itself, as both manglings of Rust write its name, and its activations.
LEGACY_NAME = "_ZN4core4sort9quicksort17h0123456789abcdefE"
NAME = "_RNvNtCs1234_4core4sort9quicksort"
WRITER = "_RNvXs_Cs1234_3cpbNtB4_7ForwardNtB4_4Sink3put"
ACTIVATIONS = {"quicksort": 7, "put": 3}

RUNTIME = m.RUNTIME_MODULE_PREFIX + "0"

# A build with a profile of its own, the build it repeats, and its profile.
PROFILE_BUILD = "without-host-suite-0x0001-microcontroller"
RELEASE_BUILD = "without-host-suite-0x0001"
PROFILE = "microcontroller"
# The modules of a build: the library's own, a crate it is built from, the runtime, and a unit in C.
LIBRARY = m.LIBRARY_MODULE_PREFIX + "0"
CRATE = "cpb-0"
C_UNIT = "unit"
PIECES = ["first", "second"]
ARM = 40


def target(return_address=0, outside=()):
    return m.Target("small", "triple", 4, return_address, frozenset(outside), None)


def graph(modules, on=None):
    """A graph from a text and the frames of each module."""
    compiled = {
        name: m.CompiledModule(name, ir.read_module(text, 4), frames) for name, (text, frames) in modules.items()
    }
    return m.CallGraph(compiled, on or target())


def function(name, *lines, head="void"):
    body = "\n".join(f"  {line}" for line in lines)
    return f"define {head} @{name}(ptr %a, ptr %t) {{\n{body}\n}}\n"


def unknown_place(text):
    """`text` with a pointer that is read from a place chosen at run time."""
    return text.replace("i8, ptr %t, i32 12", "ptr, ptr %t, i32 %n")


def call(name):
    return f"call void @{name}(ptr %a, ptr %t)"


class Stack(unittest.TestCase):
    def depth(self, modules, on=None):
        return self.measure(modules, on).depth_by_function["cpb_f"]

    def measure(self, modules, on=None):
        return m.measure_stack(graph(modules, on), ["cpb_f"], ACTIVATIONS)

    def test_the_deepest_branch_counts(self):
        text = function("cpb_f", call("a"), call("b")) + function("a", call("b")) + function("b") + function("c")
        self.assertEqual(self.depth({"m": (text, {"cpb_f": 10, "a": 5, "b": 7, "c": 900})}), 22)

    def test_return_addresses_count_where_the_target_has_them(self):
        text = function("cpb_f", call("a")) + function("a")
        self.assertEqual(self.depth({"m": (text, {"cpb_f": 10, "a": 5})}, target(return_address=8)), 31)

    def test_a_function_of_another_module(self):
        modules = {
            "m": (function("cpb_f", call("a")) + "declare void @a(ptr, ptr)\n", {"cpb_f": 1}),
            "n": (function("a"), {"a": 2}),
        }
        self.assertEqual(self.depth(modules), 3)

    def test_an_alias_is_followed(self):
        text = function("cpb_f", call("other")) + function("a") + "@other = alias void (ptr, ptr), ptr @a\n"
        self.assertEqual(self.depth({"m": (text, {"cpb_f": 1, "a": 2})}), 3)

    def test_a_private_function_has_the_frame_of_its_alias(self):
        text = function("cpb_f", call("memcmp"))
        body = function("anon.1") + "@memcmp = alias void (ptr, ptr), ptr @anon.1\n"
        modules = {"m": (text, {"cpb_f": 1}), "n": (body, {"memcmp": 6})}
        result = self.measure(modules)
        self.assertEqual((result.depth_by_function["cpb_f"], result.not_counted), (7, []))

    def test_the_runtime_holds_what_its_aliases_name(self):
        body = function("anon.1") + "@__compare = alias void (ptr, ptr), ptr @anon.1\n"
        modules = {"m": (function("cpb_f"), {"cpb_f": 1}), RUNTIME: (body, {"__compare": 6})}
        self.assertEqual(self.depth(modules), 7)

    def test_the_runtime_is_below_every_function(self):
        modules = {
            "m": (function("cpb_f"), {"cpb_f": 1}),
            RUNTIME: (
                function("__divide", call("helper")) + function("helper") + function("sine"),
                {"__divide": 4, "helper": 8, "sine": 500},
            ),
        }
        self.assertEqual(self.depth(modules), 13)

    def test_a_call_that_never_returns_does_not_count(self):
        text = function("cpb_f", call("stop") + " #1") + function("stop") + "attributes #1 = { noreturn }\n"
        self.assertEqual(self.depth({"m": (text, {"cpb_f": 1, "stop": 100})}), 1)

    def circle(self, first, second):
        """A function of the interface, a circle of two functions, and one function below them."""
        text = function("cpb_f", call(first)) + function(first, call(second)) + function("c")
        text += function(second, call(first), call("c"))
        return self.measure({"m": (text, {"cpb_f": 1, first: 10, second: 20, "c": 5})})

    def test_a_circle_counts_by_the_function_it_is_named_by(self):
        for name in (LEGACY_NAME, NAME):
            with self.subTest(name=name):
                result = self.circle("a", name)
                self.assertEqual(result.depth_by_function["cpb_f"], 1 + ACTIVATIONS["quicksort"] * 30 + 5)
                self.assertEqual(result.not_counted, [])

    def test_the_largest_number_of_a_circle_counts(self):
        result = self.circle(WRITER, NAME)
        self.assertEqual(result.depth_by_function["cpb_f"], 1 + ACTIVATIONS["quicksort"] * 30 + 5)

    def test_a_function_that_calls_itself_is_a_circle(self):
        text = function("cpb_f", call(NAME)) + function(NAME, call(NAME))
        modules = {"m": (text, {"cpb_f": 1, NAME: 10})}
        self.assertEqual(self.depth(modules), 1 + ACTIVATIONS["quicksort"] * 10)

    def test_a_circle_without_a_number_does_not_pass(self):
        result = self.circle("a", "_RNvNtCs1234_4core4sort14quicksort_more")
        name = "_RNvNtCs1234_4core4sort14quicksort_more"
        gap = f"activations_in_a_circle names no function of the circle {name}, a; way: cpb_f > a > {name}"
        self.assertEqual(result.not_counted, [gap])
        passed, lines = m.judge(result, "t", "b", 1000)
        self.assertFalse(passed)
        self.assertIn("or more. Not counted:", lines[0])
        self.assertEqual([line.strip() for line in lines[1:]], result.not_counted)

    def test_a_name_is_whole(self):
        self.assertTrue(m.has_name(WRITER, "put"))
        for symbol in ("_RNvCs1234_3cpb7put_u16", "_RNvCs1234_3cpb6output", "_RNvCs1234_3cpb13put_all_bytes", "put"):
            with self.subTest(symbol=symbol):
                self.assertFalse(m.has_name(symbol, "put"))

    def test_a_name_stands_for_every_type_the_function_is_made_for(self):
        symbol = "_RINvNtNtCs1234_4core4sort5pivot11median3_recjNCINvCs1234_3cpb4sort0EB2_"
        self.assertTrue(m.has_name(symbol, "median3_rec"))

    def test_a_name_with_its_path(self):
        self.assertTrue(m.has_name("_RNvNtCs1234_4core3fmt5write", "core::fmt::write"))
        self.assertFalse(m.has_name("_RNvNtCs1234_4core3ptr5write", "core::fmt::write"))
        self.assertFalse(m.has_name("_RNvNtCs1234_4core3fmt9write_fmt", "core::fmt::write"))

    def test_a_type_stands_for_its_methods(self):
        self.assertTrue(m.has_name(WRITER, "Forward"))

    def test_an_address_that_only_unused_code_holds_leads_nowhere(self):
        text = function(
            "cpb_f", "call void @a(ptr @b, ptr @table)", "%1 = load ptr, ptr %t", "call void %1(ptr %a, ptr %t)"
        )
        text += function("a") + function("b") + function("c") + function("d")
        text += "@table = constant [1 x ptr] [ptr @c]\n"
        text += function("unused", "store ptr @d, ptr %a")
        frames = {"cpb_f": 1, "a": 2, "b": 10, "c": 20, "d": 900}
        self.assertEqual(self.depth({"m": (text, frames)}), 21)

    def test_an_address_given_to_a_call_that_never_returns_leads_nowhere(self):
        text = function("cpb_f", "call void @stop(ptr @b, ptr %t)", "call void %t(ptr %a, ptr %t)")
        text += "declare void @stop(ptr, ptr) #1\nattributes #1 = { noreturn }\n" + function("b")
        result = self.measure({"m": (text, {"cpb_f": 1, "b": 10})})
        self.assertEqual(result.depth_by_function["cpb_f"], 1)
        self.assertIn("leads to no known function", result.not_counted[0])

    def test_a_constant_of_another_module_is_followed(self):
        modules = {
            "m": (
                function("cpb_f", "store ptr @table, ptr %a", "call void %t(ptr %a, ptr %t)")
                + "@table = external constant [1 x ptr]\n",
                {"cpb_f": 1},
            ),
            "n": ("@table = constant [1 x ptr] [ptr @b]\n" + function("b"), {"b": 10}),
        }
        self.assertEqual(self.depth(modules), 11)

    def test_a_method_is_found_by_its_types_and_place(self):
        table = "@vtable.0 = constant <{ [12 x i8], ptr, ptr }> <{ [12 x i8] zeroinitializer, ptr @a, ptr @b }>\n"
        text = function(
            "cpb_f",
            "store ptr @vtable.0, ptr %a",
            "%1 = getelementptr inbounds i8, ptr %t, i32 12",
            "%2 = load ptr, ptr %1, align 4, !invariant.load !1",
            "call void %2(ptr %a, ptr %t)",
        )
        frames = {"cpb_f": 1, "a": 10, "b": 100}
        self.assertEqual(self.depth({"m": (table + text + function("a") + function("b"), frames)}), 11)
        # A method is met only at its place, also by a read without the mark of a table.
        unmarked = text.replace(", !invariant.load !1", "")
        self.assertEqual(self.depth({"m": (table + unmarked + function("a") + function("b"), frames)}), 11)
        # What stands in no table may be anywhere, and a pointer from a place that is not known may
        # lead to any function with these types.
        for other in (
            table.replace("vtable", "list") + unmarked.replace("vtable", "list"),
            table + unknown_place(text),
        ):
            with self.subTest(other=other):
                self.assertEqual(self.depth({"m": (other + function("a") + function("b"), frames)}), 101)

    def test_a_method_of_a_known_table_is_found_alone(self):
        value = "<{ [12 x i8], ptr, ptr }> <{ [12 x i8] zeroinitializer, ptr @a, ptr @b }>\n"
        frames = {"cpb_f": 1, "a": 10, "b": 100, "c": 1000}
        functions = function("a") + function("b") + function("c")
        text = function(
            "cpb_f",
            "store ptr @c, ptr %a",
            "%1 = load ptr, ptr getelementptr inbounds nuw (i8, ptr @table, i32 12), align 4",
            "call void %1(ptr %a, ptr %t)",
        )
        self.assertEqual(self.depth({"m": (f"@table = constant {value}" + text + functions, frames)}), 11)
        elsewhere = "@table = external constant [20 x i8]\n" + text
        modules = {"m": (elsewhere, {"cpb_f": 1}), "n": (f"@table = constant {value}" + functions, frames)}
        self.assertEqual(self.depth(modules), 11)
        # What is no constant, or holds no function there, leads to every function with these types.
        for table in (f"@table = global {value}", f"@table = constant {value}".replace("12 x i8", "16 x i8")):
            with self.subTest(table=table):
                self.assertEqual(self.depth({"m": (table + text + functions, frames)}), 1001)

    def passed(self, *callers, module="", frames=None):
        """The depth where `through` calls its first argument, and every one of `callers`, the lines of
        a function, passes it one. The table holds `a` at 12 and `b` at 16."""
        text = (
            "@vtable.0 = constant <{ [12 x i8], ptr, ptr }> <{ [12 x i8] zeroinitializer, ptr @a, ptr @b }>\n"
            + function("cpb_f", "store ptr @vtable.0, ptr %a", *(call(f"f{number}") for number in range(len(callers))))
            + "".join(function(f"f{number}", *lines) for number, lines in enumerate(callers))
            + function("through", "call void %a(ptr %t, ptr %t)")
            + function("a")
            + function("b")
            + module
        )
        return self.depth({"m": (text, {"cpb_f": 1, "through": 1, "a": 10, "b": 100, **(frames or {})})})

    def test_a_passed_pointer_leads_to_what_the_callers_pass(self):
        frames = {f"f{number}": 0 for number in range(2)}
        by_name = ["call void @through(ptr nonnull @a, ptr %t)"]
        from_table = [
            "%1 = getelementptr i8, ptr %t, i32 12",
            "%2 = load ptr, ptr %1, align 4",
            "call void @through(ptr %2, ptr %t)",
        ]
        self.assertEqual(self.passed(by_name, from_table, frames=frames), 12)
        # Through a function that passes its own argument on, also in a circle.
        passing = function("g", "call void @through(ptr %a, ptr %t)", call("h")) + function("h", call("g"))
        frames |= {"g": 0, "h": 0}
        circle = [line.replace("@through", "@g") for line in by_name]
        self.assertEqual(self.passed(circle, module=passing, frames=frames), 12)
        # The other method of the table.
        other = [line.replace("i32 12", "i32 16") for line in from_table]
        self.assertEqual(self.passed(by_name, other, frames=frames), 102)

    def test_an_unknown_passed_pointer_leads_to_all_of_its_types(self):
        frames = {f"f{number}": 0 for number in range(2)}
        by_name = ["call void @through(ptr @a, ptr %t)"]
        self.assertEqual(self.passed(by_name, ["call void @through(ptr %x, ptr %t)"], frames=frames), 102)
        self.assertEqual(self.passed(by_name, ["call void @through()"], frames=frames), 102)
        # Who else calls a function whose address is taken is not known.
        self.assertEqual(self.passed([*by_name, "store ptr @through, ptr %t"], frames=frames), 102)

    def test_what_the_program_passes_to_the_interface_is_not_known(self):
        text = (
            "@vtable.0 = constant <{ [12 x i8], ptr }> <{ [12 x i8] zeroinitializer, ptr @a }>\n"
            + function("cpb_f", "store ptr @vtable.0, ptr %a", "call void %a(ptr %t, ptr %t)", call("f0"))
            + function("f0", "call void @cpb_f(ptr @b, ptr %t)")
            + function("a")
            + function("b")
        )
        result = graph({"m": (text, {"cpb_f": 1, "f0": 0, "a": 10, "b": 100})})
        result.follow_addresses([("m", "cpb_f")])
        self.assertEqual(result.callees(("m", "cpb_f")), {("m", "a"), ("m", "b"), ("m", "f0")})

    def test_everything_that_is_not_known_is_named_with_a_way_to_it(self):
        text = function("cpb_f", call("a"), call("b")) + function("a", "call void %t(ptr %a)")
        text += function("b", call("gone"), call("c")) + function("c")
        result = self.measure({"m": (text, {"cpb_f": 1, "a": 10, "b": 20})})
        gaps = [
            "a calls through a pointer that leads to no known function; way: cpb_f > a",
            "b calls gone, which no module holds; way: cpb_f > b",
            "the frame of c in m is not known: its size changes at run time; way: cpb_f > b > c",
        ]
        self.assertEqual(sorted(result.not_counted), gaps)
        self.assertEqual(result.depth_by_function["cpb_f"], 21)
        self.assertFalse(m.judge(result, "t", "b", 1000)[0])

    def test_a_missing_function_of_the_interface_is_refused(self):
        with self.assertRaisesRegex(m.MeasureError, "has no function cpb_f"):
            self.depth({"m": (function("other"), {"other": 1})})

    def test_functions_of_the_platform_are_named_and_not_counted(self):
        measured = graph({"m": (function("cpb_f", call("memcpy")), {"cpb_f": 1})}, target(outside=["memcpy"]))
        result = m.measure_stack(measured, ["cpb_f"], ACTIVATIONS)
        self.assertEqual(result.depth_by_function, {"cpb_f": 1})
        self.assertIn("Functions of the C library, not counted: memcpy", result.lines)

    def test_what_is_erased_is_compared_with_what_the_work_uses(self):
        work, erasing = "_RN3cpb5stack5apart", "_RN7zeroize13zeroize_stack"
        text = function("cpb_f", call(work), call(erasing)) + function(work, call("a")) + function(erasing)
        modules = {"m": (text + function("a"), {"cpb_f": 1, work: 10, erasing: 100, "a": 95})}
        result = self.measure(modules)
        self.assertEqual(result.erased, [m.Erasing("cpb_f", 105, 100)])
        passed, lines = m.judge(result, "t", "b", 1000)
        self.assertFalse(passed)
        self.assertIn("  cpb_f: 105 bytes, erased 100", lines)
        modules["m"][1]["a"] = 90
        self.assertTrue(m.judge(self.measure(modules), "t", "b", 1000)[0])


class Limit(unittest.TestCase):
    RESULT = m.StackResult({"cpb_a": 100, "cpb_b": 50}, "cpb_a", [])

    def test_within_the_limit(self):
        self.assertTrue(m.judge(self.RESULT, "t", "b", 100)[0])

    def test_over_the_limit_names_each_function(self):
        passed, lines = m.judge(self.RESULT, "t", "b", 49)
        self.assertFalse(passed)
        self.assertIn("takes 100 bytes (cpb_a), over deepest_stack_limit_bytes.t.b = 49", lines[0])
        self.assertEqual([line.split() for line in lines[1:]], [["100", "cpb_a"], ["50", "cpb_b"]])

    def test_no_limit_does_not_pass(self):
        passed, lines = m.judge(self.RESULT, "t", "b", None)
        self.assertFalse(passed)
        self.assertIn("is not set", lines[0])

    def test_a_build_that_needs_no_limit_passes_and_its_number_is_said(self):
        passed, lines = m.judge(self.RESULT, "t", "b", None, needs_limit=False)
        self.assertTrue(passed)
        self.assertEqual(lines, ["The deepest call takes 100 bytes (cpb_a); build b has no limit."])

    def test_a_build_that_needs_no_limit_does_not_pass_with_a_gap(self):
        result = m.StackResult({"cpb_a": 100}, "cpb_a", [], ["the frame of a is not known"])
        self.assertFalse(m.judge(result, "t", "b", None, needs_limit=False)[0])


class EveryBuild(unittest.TestCase):
    """One job measures every build of a target, whatever the builds before gave."""

    BUILDS = ("small", "broken", "large", "last")

    def run_builds(self, *ended):
        """The status and the table of a run in which the builds end as `ended` says."""
        builds = {name: m.Build([], []) for name in self.BUILDS}
        config = m.Config({}, builds, {}, {"small": {"small": 100, "large": 100}}, frozenset({"broken", "last"}), {})
        result = m.StackResult({"cpb_a": 60}, "cpb_a", [])
        ends = [m.MeasureError("no frame") if passed is None else (result, passed) for passed in ended]
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(m, "stack_of", side_effect=ends),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            summary = Path(folder) / "summary.md"
            status = m.stacks_command(config, target(), summary)
            return status, summary.read_text(encoding="utf-8").splitlines()

    def test_each_build_has_a_line_with_its_number_and_limit(self):
        status, table = self.run_builds(True, True, True, True)
        self.assertEqual(status, m.EXIT_PASSED)
        self.assertEqual(
            table[-len(self.BUILDS) :],
            [
                "| small | 60 | 100 | passed |",
                "| broken | 60 | none | passed |",
                "| large | 60 | 100 | passed |",
                "| last | 60 | none | passed |",
            ],
        )

    def test_a_build_that_fails_does_not_keep_the_others_back(self):
        status, table = self.run_builds(True, None, False, True)
        self.assertEqual(status, m.EXIT_FAILED)
        self.assertEqual(
            table[-len(self.BUILDS) :],
            [
                "| small | 60 | 100 | passed |",
                "| broken | not measured | none | **failed** |",
                "| large | 60 | 100 | **failed** |",
                "| last | 60 | none | passed |",
            ],
        )


class Image(unittest.TestCase):
    def test_sections_by_their_use(self):
        loaded, writable = elf_object.FLAG_LOADED, elf_object.FLAG_WRITABLE
        rows = (
            (".text", 1, loaded | elf_object.FLAG_EXECUTABLE, 1000),
            (".rodata", 1, loaded, 200),
            (".data", 1, loaded | writable, 30),
            (".bss", elf_object.SECTION_WITHOUT_BYTES, loaded | writable, 4),
            (".ARM.exidx", 1, loaded, 7),
            (".debug_info", 1, 0, 9999),
        )
        sections = [elf_object.Section(name, kind, flags, 0, size, 0, 0) for name, kind, flags, size in rows]
        size = m.size_of_image(types.SimpleNamespace(sections=sections))
        self.assertEqual((size.flash(), size.static_memory(), size.unwinding_tables), (1230, 34, 7))


class Flash(unittest.TestCase):
    def test_a_library_as_large_as_its_limit_passes(self):
        self.assertTrue(m.judge_flash(100, "t", "b", 100)[0])

    def test_a_library_over_its_limit_fails(self):
        passed, line = m.judge_flash(101, "t", "b", 100)
        self.assertFalse(passed)
        self.assertIn("over flash_limit_bytes.t.b = 100", line)

    def test_a_library_without_a_limit_is_only_measured(self):
        passed, line = m.judge_flash(101, "t", "b", None)
        self.assertTrue(passed)
        self.assertIn("flash_limit_bytes.t.b is not set", line)


class Modules(unittest.TestCase):
    def read(self, is_whole_at_once):
        """The names of the modules read from a folder as Cargo lays it out."""
        with tempfile.TemporaryDirectory() as temporary:
            crates = Path(temporary) / m.CRATE_MODULES_FOLDER
            c_library = Path(temporary) / "build" / "out"
            for folder, name in ((crates, LIBRARY), (crates, CRATE), (crates, RUNTIME), (c_library, C_UNIT)):
                folder.mkdir(parents=True, exist_ok=True)
                (folder / f"{name}.ll").write_text(function("f"), encoding="utf-8")
                (folder / f"{name}.o").write_bytes(test_elf_object.object_file(False, [("f", 0)], [], ARM))
            return set(m.read_modules(Path(temporary), target(), is_whole_at_once))

    def test_every_module_of_a_library_of_many(self):
        self.assertEqual(self.read(False), {LIBRARY, CRATE, RUNTIME, C_UNIT})

    def test_a_library_optimized_at_once_is_its_own_module(self):
        self.assertEqual(self.read(True), {LIBRARY, RUNTIME, C_UNIT})

    def read_crate_of_two_pieces(self, in_library):
        """The frames of the pieces of a crate whose objects stand only in its library."""
        with tempfile.TemporaryDirectory() as temporary:
            crates = Path(temporary) / m.CRATE_MODULES_FOLDER
            crates.mkdir()
            pieces = {name: crates / f"{CRATE}.{name}.rcgu" for name in PIECES}
            for name, path in {**pieces, RUNTIME: crates / RUNTIME}.items():
                path.with_name(f"{path.name}.ll").write_text(function(name), encoding="utf-8")
                compiled = test_elf_object.object_file(False, [(name, 0)], [], ARM)
                path.with_name(f"{path.name}.o").write_bytes(compiled)
            archiver = shutil.which(m.C_ARCHIVER) or shutil.which(m.SYSTEM_ARCHIVER)
            archived = [f"{pieces[name].name}.o" for name in in_library]
            subprocess.run([archiver, "rcS", f"lib{CRATE}.rlib", *archived], cwd=crates, check=True)
            for path in pieces.values():
                path.with_name(f"{path.name}.o").unlink()
            return set(m.read_modules(Path(temporary), target()))

    def test_the_objects_of_a_crate_in_pieces_are_read_from_its_library(self):
        pieces = {f"{CRATE}.{name}.rcgu" for name in PIECES}
        self.assertEqual(self.read_crate_of_two_pieces(PIECES), {*pieces, RUNTIME})

    def test_a_piece_without_an_object_is_an_error(self):
        with self.assertRaisesRegex(m.MeasureError, "has no member"):
            self.read_crate_of_two_pieces(PIECES[:1])


class Configuration(unittest.TestCase):
    def test_the_file_of_the_repository(self):
        config = m.read_config(m.CONFIG.read_text(encoding="utf-8"))
        self.assertGreaterEqual(sum(target.board is not None for target in config.targets.values()), 2)
        self.assertTrue({"full", "without-host"} <= set(config.builds))

    def test_every_build_has_a_limit_or_is_listed_as_one_without(self):
        config = m.read_config(m.CONFIG.read_text(encoding="utf-8"))
        for target_name, target_of_name in config.targets.items():
            for build in config.builds:
                with self.subTest(target=target_name, build=build):
                    has_limit = config.limit(target_name, build) is not None
                    needs_none = not target_of_name.has_stack_limits or build in config.without_limit
                    self.assertNotEqual(has_limit, needs_none)

    def test_a_build_may_give_flags_to_the_compiler_of_rust(self):
        builds = m.read_config(m.CONFIG.read_text(encoding="utf-8")).builds
        self.assertEqual(builds["full"].rustflags, [])
        for name, build in builds.items():
            if name.endswith("-mldsa-native"):
                with self.subTest(build=name):
                    without_flags = builds[name.removesuffix("-mldsa-native")]
                    self.assertEqual(build.cargo_arguments, without_flags.cargo_arguments)
                    self.assertEqual(build.rustflags, ['--cfg cpb_mldsa_backend="mldsa_native"'])

    def test_a_build_may_name_its_profile(self):
        builds = m.read_config(m.CONFIG.read_text(encoding="utf-8")).builds
        self.assertEqual((builds["full"].profile, builds["full"].is_whole_at_once), (m.RELEASE_PROFILE, False))
        self.assertEqual((builds[PROFILE_BUILD].profile, builds[PROFILE_BUILD].is_whole_at_once), (PROFILE, True))
        self.assertEqual(builds[PROFILE_BUILD].cargo_arguments, builds[RELEASE_BUILD].cargo_arguments)

    def test_whole_at_once_is_what_the_profile_says(self):
        text = m.CONFIG.read_text(encoding="utf-8")
        for setting, is_whole_at_once in (
            ("lto = true", True),
            ('lto = "fat"', True),
            ('lto = "thin"', False),
            ("", False),
        ):
            with self.subTest(setting=setting):
                profiles = f"[profile.{m.RELEASE_PROFILE}]\n[profile.{PROFILE}]\n{setting}\n"
                builds = m.read_config(text, profiles).builds
                self.assertEqual(builds[PROFILE_BUILD].is_whole_at_once, is_whole_at_once)
                self.assertFalse(builds[RELEASE_BUILD].is_whole_at_once)

    def test_a_profile_that_cargo_has_not_is_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8")
        with self.assertRaisesRegex(m.MeasureError, f"{PROFILE_BUILD} names a profile that Cargo.toml has not"):
            m.read_config(text, f"[profile.{m.RELEASE_PROFILE}]\n")

    def test_a_wrong_list_of_builds_without_a_limit_is_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8")
        for name, message in (("missing", "names no build: missing"), ("without-host-suite-0x0001", "too: without")):
            with self.subTest(name=name), self.assertRaisesRegex(m.MeasureError, message):
                m.read_config(text.replace('builds = [\n  "full",', f'builds = [\n  "full",\n  "{name}",'))

    def test_a_limit_of_no_build_is_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8") + "\n[deepest_stack_limit_bytes.missing]\nfull = 1\n"
        with self.assertRaisesRegex(m.MeasureError, "names no target or no build"):
            m.read_config(text)

    def test_a_limit_on_a_target_without_stack_limits_is_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8") + "\n[deepest_stack_limit_bytes.aarch64]\nfull = 1\n"
        with self.assertRaisesRegex(m.MeasureError, "names a target without stack limits: aarch64"):
            m.read_config(text)

    def test_a_target_may_give_flags_to_the_compiler_of_c(self):
        targets = m.read_config(m.CONFIG.read_text(encoding="utf-8")).targets
        self.assertEqual(targets["x86_64"].c_flags, ())
        self.assertIn("-nostdlibinc", targets["aarch64"].c_flags)

    def test_a_limit_of_flash_on_no_microcontroller_is_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8")
        for table in ("missing]\nfull = 1", "x86_64]\nfull = 1", "other]\nmissing = 1"):
            with self.subTest(table=table), self.assertRaisesRegex(m.MeasureError, "names no microcontroller or no"):
                m.read_config(f"{text}\n[flash_limit_bytes.{table}\n")

    def test_the_builds_for_little_flash_have_a_limit_of_flash(self):
        config = m.read_config(m.CONFIG.read_text(encoding="utf-8"))
        boards = [name for name, board in config.targets.items() if board.board is not None]
        for name in (name for name, build in config.builds.items() if build.profile == PROFILE):
            for board in boards:
                with self.subTest(target=board, build=name):
                    self.assertIsNotNone(config.flash_limit(board, name))
                    self.assertIsNotNone(config.flash_limit(board, name.removesuffix(f"-{PROFILE}")))

    def test_activations_below_one_are_refused(self):
        text = m.CONFIG.read_text(encoding="utf-8").replace("quicksort = 31", "quicksort = 0")
        with self.assertRaisesRegex(m.MeasureError, "activations of quicksort"):
            m.read_config(text)

    def test_the_interface_has_functions(self):
        self.assertIn("cpb_core_receive", m.interface_functions())


if __name__ == "__main__":
    unittest.main()
