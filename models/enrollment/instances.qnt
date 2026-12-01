// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the enrollment model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator and TLC, `small` is the size of the
// inductive proof. Each `probe_*` holds one deliberate defect and must
// violate `safety` (R-VER-2).

module tiny {
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 3, MAX_GEN = 2, MAX_EP = 2, QJ = 1,
                    MUTANT = "none").* from "./enrollment"
}
module small {
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2,
                    MUTANT = "none").* from "./enrollment"
}
module probe_no_fingerprint_compare { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "no_fingerprint_compare").* from "./enrollment" }
module probe_sig_key_only { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "sig_key_only").* from "./enrollment" }
module probe_keep_invite { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "keep_invite").* from "./enrollment" }
module probe_old_invite { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "old_invite").* from "./enrollment" }
module probe_no_member_drop { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "no_member_drop").* from "./enrollment" }
module probe_evict_any { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "evict_any").* from "./enrollment" }
module probe_close_on_abort { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "close_on_abort").* from "./enrollment" }
module probe_acceptor_issues { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 2, QJ = 2, MUTANT = "acceptor_issues").* from "./enrollment" }
