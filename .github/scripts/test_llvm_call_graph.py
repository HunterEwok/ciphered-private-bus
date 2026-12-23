# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for llvm_call_graph.py: the forms of calls, tables of methods and attributes that rustc
writes, and lines it refuses.

Run: python3 -m unittest discover -s .github/scripts -p 'test_llvm_call_graph.py'
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import llvm_call_graph as ir

MODULE = r"""; ModuleID = 'sample'
target triple = "thumbv7em-none-unknown-eabihf"

@vtable.0 = private constant <{ [12 x i8], ptr, ptr }> <{ [12 x i8] c",}\22\00", ptr @first_method, ptr @"odd$LT$" }>
@table = internal constant [2 x ptr] [ptr @by_table, ptr null], align 4
@elsewhere = external global [4 x i8], align 4
@same = unnamed_addr alias void (ptr), ptr @first_method

; Function Attrs: nounwind
define internal noundef zeroext i1 @caller(ptr align 4 %self, ptr %table, { i32, i32 } %0) #0 personality ptr @p {
start:
  %5 = getelementptr inbounds nuw i8, ptr %table, i32 16
  %1 = load ptr, ptr %5, align 4, !invariant.load !3, !nonnull !3
  %2 = tail call noundef range(i32 0, 3) i32 %1(ptr noundef nonnull %self, i32 noundef 7) #2, !dbg !9
  store ptr @stored, ptr %self, align 4
  %3 = load ptr, ptr %self, align 4
  call void %3(ptr sret([8 x i8]) align 4 %self)
  call void @direct(ptr nonnull @callback, i32 3)
  tail call void asm sideeffect "nop", "~{memory}"() #1
  call void @stop(ptr @message) #2
  call void @llvm.memcpy.p0.p0.i32(ptr align 4 %self, ptr align 4 %table, i32 8, i1 false)
  ret i1 true
}

define void @first_method(ptr %self) #0 {
  ret void
}

define available_externally void @copied() #0 {
  ret void
}

declare void @direct(ptr, i32) #0
declare void @stop(ptr) #2

attributes #0 = { nounwind "target-cpu"="generic" }
attributes #1 = { nounwind }
attributes #2 = { cold noreturn nounwind }
"""


class Reading(unittest.TestCase):
    def setUp(self):
        self.module = ir.read_module(MODULE, 4)
        self.calls = self.module.functions["caller"].calls

    def test_functions_and_declarations(self):
        self.assertEqual(set(self.module.functions), {"caller", "first_method"})
        self.assertEqual(set(self.module.declarations), {"direct", "stop", "copied"})
        self.assertEqual(self.module.functions["caller"].signature, ir.Signature("i1", ("ptr", "ptr", "{ i32, i32 }")))

    def test_direct_calls(self):
        self.assertEqual(
            [call.callee for call in self.calls if call.callee],
            ["direct", "stop", "llvm.memcpy.p0.p0.i32"],
        )

    def test_a_call_of_a_method_knows_its_place(self):
        method, pointer = (call for call in self.calls if call.callee is None)
        self.assertEqual(method.signature, ir.Signature("i32", ("ptr", "i32")))
        self.assertEqual(method.pointer, ir.Pointer(offset=16, is_from_table=True))
        self.assertEqual((pointer.signature, pointer.pointer), (ir.Signature("void", ("ptr",)), ir.UNKNOWN))

    def pointer_of_a_call(self, *steps):
        """The pointer of a call through %1, which `steps` make."""
        lines = "\n".join(["define void @f() {", *steps, "call void %1(ptr null)", "ret void", "}"])
        (made,) = ir.read_module(f"{lines}\n", 4).functions["f"].calls
        return made.pointer

    def test_a_call_of_a_method_of_a_known_table(self):
        mark = "align 4, !invariant.load !3"
        in_one = f'%1 = load ptr, ptr getelementptr inbounds nuw (i8, ptr @"a.b", i32 44), {mark}'
        self.assertEqual(self.pointer_of_a_call(in_one), ir.Pointer(None, None, 44, True, ("a.b", 44)))
        in_two = ("%2 = getelementptr inbounds i8, ptr @table, i32 16", f"%1 = load ptr, ptr %2, {mark}")
        self.assertEqual(self.pointer_of_a_call(*in_two), ir.Pointer(None, None, 16, True, ("table", 16)))
        at_the_start = f"%1 = load ptr, ptr @table, {mark}"
        self.assertEqual(self.pointer_of_a_call(at_the_start), ir.Pointer(None, None, 0, True, ("table", 0)))
        # Without the mark only the table can say that its value does not change.
        unmarked = "%1 = load ptr, ptr getelementptr (i8, ptr @table, i32 8), align 4"
        self.assertEqual(self.pointer_of_a_call(unmarked), ir.Pointer(None, None, 8, False, ("table", 8)))

    def test_a_call_from_a_place_that_is_not_known(self):
        mark = "align 4, !invariant.load !3"
        for step in (
            f"%1 = load ptr, ptr getelementptr (i8, ptr @table, i32 %n), {mark}",
            f"%1 = load ptr, ptr %t, {mark}",
            "%1 = phi ptr [ %2, %a ], [ %3, %b ]",
        ):
            with self.subTest(step=step):
                self.assertEqual(self.pointer_of_a_call(step), ir.UNKNOWN)

    def test_where_the_arguments_of_a_call_come_from(self):
        text = """define void @f(i32 noundef range(i32 0, 9) %0, ptr nonnull %method.44.val) {
%1 = getelementptr i8, ptr %t, i32 44
%2 = load ptr, ptr %1, align 4
call void %method.44.val(ptr nonnull @"a b", i32 %0, ptr %2, ptr %3, i32 7, ptr getelementptr (i8, ptr @c, i32 4))
ret void
}
"""
        (made,) = ir.read_module(text, 4).functions["f"].calls
        self.assertEqual(made.pointer, ir.Pointer(parameter=1))
        known = (ir.Pointer(name="a b"), ir.Pointer(parameter=0), ir.Pointer(offset=44))
        self.assertEqual(made.passed, (*known, ir.UNKNOWN, ir.UNKNOWN, ir.UNKNOWN))

    def test_constants_are_told_from_variables(self):
        module = ir.read_module("@c = constant [1 x ptr] [ptr @a]\n@v = global [1 x ptr] [ptr @a]\n", 4)
        self.assertEqual(module.constants, {"c"})

    def test_assembly_is_noted_and_is_no_call(self):
        self.assertTrue(self.module.functions["caller"].has_assembly)
        self.assertFalse(self.module.functions["first_method"].has_assembly)
        self.assertEqual(len(self.calls), 5)

    def test_addresses_by_what_holds_them(self):
        taken = {
            "vtable.0": {("first_method", 12), ("odd$LT$", 16)},
            "table": {("by_table", None)},
            "caller": {("stored", None)},
        }
        self.assertEqual(self.module.taken, taken)

    def test_a_call_names_the_addresses_it_is_given(self):
        given = {call.callee: call.given for call in self.calls if call.callee}
        self.assertEqual(given["direct"], {"callback"})
        self.assertEqual(given["stop"], {"message"})
        self.assertEqual(given["llvm.memcpy.p0.p0.i32"], frozenset())

    def test_aliases(self):
        self.assertEqual(self.module.aliases, {"same": "first_method"})

    def test_attributes_through_groups(self):
        by_name = {call.callee: call for call in self.calls}
        self.assertTrue(self.module.never_returns(by_name["stop"].attributes))
        self.assertFalse(self.module.never_returns(by_name["direct"].attributes))
        self.assertTrue(self.module.never_returns(self.module.declarations["stop"].attributes))


class Refusing(unittest.TestCase):
    def test_lines_it_cannot_read(self):
        for body in ("  call void", "  callbr void @f() to label %a [label %b]", "  call void @f(ptr"):
            with self.subTest(body=body), self.assertRaises(ir.IrError):
                ir.read_module(f"define void @f() {{\n{body}\n}}\n", 8)

    def test_a_function_without_an_end(self):
        with self.assertRaises(ir.IrError):
            ir.read_module("define void @f() {\n  ret void\n", 8)


class Names(unittest.TestCase):
    def test_quotes_and_escapes(self):
        self.assertEqual(ir.plain_name("@plain.1"), "plain.1")
        self.assertEqual(ir.plain_name(r'@"a\22b"'), 'a"b')
        self.assertEqual(ir.plain_name(r'@"\01_name"'), "_name")


if __name__ == "__main__":
    unittest.main()
