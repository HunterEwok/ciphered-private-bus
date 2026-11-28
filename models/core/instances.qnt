// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the core model. The sizes are argued by roles in README.md.

module tiny {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a"), COPIED = Set(),
              MAX_GEN = 2, MAX_PP = 4, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 2, KEEP_EP = 1,
              CACHE = 3, MAX_IK = 2, CHSRC = Set("a"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), MUTANT = "none").* from "./core"
}

module small {
  import core(DEVICES = Set("r", "a", "b"), ADV = "x", ROOT1 = "r", ROOTS = Set("a", "b"), COPIED = Set("a"),
              MAX_GEN = 3, MAX_PP = 6, MAX_CP = 3, PAGE = 2, MAX_INC = 2, MAX_EP = 3, KEEP_EP = 2,
              CACHE = 4, MAX_IK = 2, CHSRC = Set("a", "x"), MAX_KG = 2, MAX_NO = 3, MAX_DEPTH = 2, CALLT = Set("a"), CMDRS = Set("b"), MAX_N = 3, QM = 2, QB = 3, MAX_CH = 2, SUITES = Set(1, 2), MUTANT = "none").* from "./core"
}
