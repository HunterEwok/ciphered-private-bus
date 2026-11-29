// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the core model. The sizes are argued by roles in README.md.
// Each instance names the obtaining variant (OBT "link": one obtaining per
// link; "rr": one obtaining, round robin over the links) and whether the
// adversary holds the root key of generation 1 (THIEF, for P8). `tiny_*`
// and `small_*` are checked by the simulator with the processed records
// kept (TRACK), so `convergence` (A7) is checked with the rest of `safety`;
// `*_tlc` are the exhaustive TLC instances without them. Each `probe_*`
// instance holds one deliberate defect and must violate `safety` (R-VER-2).

module tiny_link {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "link", THIEF = false, MUTANT = "none", TRACK = true).* from "./core"
}

module thief_link {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "link", THIEF = true, MUTANT = "none", TRACK = true).* from "./core"
}

module small_link {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2,
              CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "link", THIEF = true, MUTANT = "none", TRACK = true).* from "./core"
}

module tiny_link_tlc {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "link", THIEF = false, MUTANT = "none", TRACK = false).* from "./core"
}

module tiny_rr {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "rr", THIEF = false, MUTANT = "none", TRACK = true).* from "./core"
}

module thief_rr {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "rr", THIEF = true, MUTANT = "none", TRACK = true).* from "./core"
}

module small_rr {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2,
              CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "rr", THIEF = true, MUTANT = "none", TRACK = true).* from "./core"
}

module tiny_rr_tlc {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(), ORDER = ["r", "a", "b", "x"],
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2),
              STAGE = 3, OBT = "rr", THIEF = false, MUTANT = "none", TRACK = false).* from "./core"
}

module probe_hello_loop { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "hello_loop", TRACK = true).* from "./core" }
module probe_no_halt { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_halt", TRACK = true).* from "./core" }
module probe_accept_lower { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "accept_lower", TRACK = true).* from "./core" }
module probe_ignore_ver { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "ignore_ver", TRACK = true).* from "./core" }
module probe_no_fingerprint { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_fingerprint", TRACK = true).* from "./core" }
module probe_any_suite { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "any_suite", TRACK = true).* from "./core" }
module probe_no_stop { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_stop", TRACK = true).* from "./core" }
module probe_no_mark { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_mark", TRACK = true).* from "./core" }
module probe_no_window { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_window", TRACK = true).* from "./core" }
module probe_accept_revoked { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "accept_revoked", TRACK = true).* from "./core" }
module probe_no_nonce { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_nonce", TRACK = true).* from "./core" }
module probe_keep_slot { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "keep_slot", TRACK = true).* from "./core" }
module probe_no_right { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_right", TRACK = true).* from "./core" }
module probe_retry_conf { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "retry_conf", TRACK = true).* from "./core" }
module probe_serve_partial { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "serve_partial", TRACK = true).* from "./core" }
module probe_skip_ok { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "skip_ok", TRACK = true).* from "./core" }
module probe_no_credit { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_credit", TRACK = true).* from "./core" }
module probe_no_count { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "no_count", TRACK = true).* from "./core" }
module probe_keep_stale { import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"), ORDER = ["r", "a", "b", "x"], MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2, CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), STAGE = 3, OBT = "link", THIEF = true, MUTANT = "keep_stale", TRACK = true).* from "./core" }
