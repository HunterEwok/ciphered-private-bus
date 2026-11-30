// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the membership model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator and TLC, `small` is the size of the
// inductive proof, `thief` and `thief_small` add the thief of the root key
// of generation 1 (safety, A8, P8, P5; not A10). Each `probe_*` holds one
// deliberate defect and must violate `safety` (R-VER-2).

module tiny {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 2, MAX_NO = 3, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = false, STOLEN_RC = false, MUTANT = "none", TRACK = true).* from "./membership"
}
module small {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = false, STOLEN_RC = true, MUTANT = "none", TRACK = true).* from "./membership"
}
module thief {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 2, MAX_NO = 3, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = true, STOLEN_RC = false, MUTANT = "none", TRACK = true).* from "./membership"
}
module thief_small {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "none", TRACK = true).* from "./membership"
}
module probe_ignore_ver { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "ignore_ver", TRACK = true).* from "./membership" }
module probe_no_halt { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "no_halt", TRACK = true).* from "./membership" }
module probe_skip_impossible { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "skip_impossible", TRACK = true).* from "./membership" }
module probe_no_prune { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "no_prune", TRACK = true).* from "./membership" }
module probe_lower_moves { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "lower_moves", TRACK = true).* from "./membership" }
module probe_halted_accepts { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "halted_accepts", TRACK = true).* from "./membership" }
module probe_accept_lower { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "accept_lower", TRACK = true).* from "./membership" }
module probe_restart_rollback { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "restart_rollback", TRACK = true).* from "./membership" }
module probe_root_revive { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "root_revive", TRACK = true).* from "./membership" }
module probe_root_adopts { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, MUTANT = "root_adopts", TRACK = true).* from "./membership" }
