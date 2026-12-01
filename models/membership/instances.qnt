// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the membership model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator and TLC, `small` is the size of the
// inductive proof, `thief` adds the thief of the root key of generation 1
// and `thief_small` the thief of the root key of generation 2 (safety, A8,
// P8, P5; not A10). Each `probe_*` holds one deliberate defect and must
// violate `safety` (R-VER-2).

module tiny {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 2, MAX_NO = 3, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = false, STOLEN_RC = false, THIEF_GEN = 1, MUTANT = "none", TRACK = true).* from "./membership"
}
module small {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"),
                    MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = false, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "none", TRACK = true).* from "./membership"
}
module thief {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"),
                    MAX_GEN = 2, MAX_NO = 3, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = true, STOLEN_RC = false, THIEF_GEN = 1, MUTANT = "none", TRACK = true).* from "./membership"
}
module thief_small {
  import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"),
                    MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3,
                    TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 2, MUTANT = "none", TRACK = true).* from "./membership"
}
module probe_ignore_ver { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "ignore_ver", TRACK = true).* from "./membership" }
module probe_no_halt { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "no_halt", TRACK = true).* from "./membership" }
module probe_skip_impossible { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "skip_impossible", TRACK = true).* from "./membership" }
module probe_no_prune { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "no_prune", TRACK = true).* from "./membership" }
module probe_lower_moves { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "lower_moves", TRACK = true).* from "./membership" }
module probe_halted_accepts { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "halted_accepts", TRACK = true).* from "./membership" }
module probe_accept_lower { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "accept_lower", TRACK = true).* from "./membership" }
module probe_restart_rollback { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "restart_rollback", TRACK = true).* from "./membership" }
module probe_root_revive { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "root_revive", TRACK = true).* from "./membership" }
module probe_root_adopts { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "root_adopts", TRACK = true).* from "./membership" }
module probe_rc_halt_keeps { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "rc_halt_keeps", TRACK = true).* from "./membership" }
module probe_rc_no_gen_check { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "rc_no_gen_check", TRACK = true).* from "./membership" }
module probe_root_no_passport { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "root_no_passport", TRACK = true).* from "./membership" }
module probe_admit_twice { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "admit_twice", TRACK = true).* from "./membership" }
module probe_restart_keeps_cache { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "restart_keeps_cache", TRACK = true).* from "./membership" }
module probe_keep_cache_on_gen { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "keep_cache_on_gen", TRACK = true).* from "./membership" }
module probe_no_lower_check { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "no_lower_check", TRACK = true).* from "./membership" }
module probe_unhalt { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "unhalt", TRACK = true).* from "./membership" }
module probe_sign_same_no { import membership(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), MAX_GEN = 3, MAX_NO = 4, SLOTS = 4, PAGE = 2, MAX_VER = 3, TK = 2, THIEF = true, STOLEN_RC = true, THIEF_GEN = 1, MUTANT = "sign_same_no", TRACK = true).* from "./membership" }
