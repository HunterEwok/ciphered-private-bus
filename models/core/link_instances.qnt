// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the links of the core model to the small models, at the
// sizes of the core's own instances (instances.qnt). Each `_v2` instance
// takes the second root change record of a generation as the honest line.

module link_tiny {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 2,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 1, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2")).* from "./link_membership"
}

module link_thief {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = true, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 4,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 1, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2")).* from "./link_membership"
}

module link_small {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "b"), L_COPIED = Set("a"), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 6, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 4, L_MAX_IK = 2, L_CHSRC = Set("a", "x"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = true, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 4,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 1, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2", "b1", "b2")).* from "./link_membership"
}

module link_tiny_v2 {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = false, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 2,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 2, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2")).* from "./link_membership"
}

module link_thief_v2 {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a"), L_COPIED = Set(), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 2, L_MAX_PP = 4, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 3, L_MAX_IK = 2, L_CHSRC = Set("a"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = true, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 4,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 2, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2")).* from "./link_membership"
}

module link_small_v2 {
  import lmem(L_DEVICES = Set("r", "a", "b"), L_ADV = "x", L_ROOT1 = "r", L_ROOTS = Set("a", "b"), L_COPIED = Set("a"), L_ORDER = ["r", "a", "b", "x"],
              L_MAX_GEN = 3, L_MAX_PP = 6, L_MAX_CP = 3, L_PAGE = 2, L_MAX_INC = 2, L_MAX_EP = 3, L_KEEP_EP = 2,
              L_CACHE = 4, L_MAX_IK = 2, L_CHSRC = Set("a", "x"), L_MAX_KG = 2, L_MAX_NO = 3, L_MAX_DEPTH = 2, L_CALLT = Set("a"), L_CMDRS = Set("b"), L_MAX_N = 3, L_QM = 2, L_QB = 3, L_MAX_CH = 2, L_SUITES = Set(1, 2),
              L_STAGE = 3, L_THIEF = true, L_MUTANT = "none", M_MAX_VER = 4, M_TK = 4,
              L_NAME = Map(("r", 1) -> "r1", ("r", 2) -> "r2", ("a", 1) -> "a1", ("a", 2) -> "a2", ("b", 1) -> "b1", ("b", 2) -> "b2"),
              L_INST = Map("r1" -> ("r", 1), "r2" -> ("r", 2), "a1" -> ("a", 1), "a2" -> ("a", 2), "b1" -> ("b", 1), "b2" -> ("b", 2)),
              L_MDEVS = Set("r1", "r2", "a1", "a2", "b1", "b2"), L_HONV = 2, L_MROOT1 = "r1", L_MROOTS = Set("a1", "a2", "b1", "b2")).* from "./link_membership"
}
