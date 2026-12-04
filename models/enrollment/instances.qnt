// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the enrollment model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator and TLC, `small` is the size of the
// inductive proof. Each `probe_*` holds one deliberate defect and must
// violate `safety` (R-VER-2).

module tiny {
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 3, MAX_GEN = 2, MAX_EP = 3, KEEP_EP = 2, QJ = 1,
                    MUTANT = "none").* from "./enrollment"
}
module small {
  import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2,
                    MUTANT = "none").* from "./enrollment"
}
module probe_no_fingerprint_compare { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "no_fingerprint_compare").* from "./enrollment" }
module probe_sig_key_only { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "sig_key_only").* from "./enrollment" }
module probe_keep_invite { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "keep_invite").* from "./enrollment" }
module probe_withdraw_keeps { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "withdraw_keeps").* from "./enrollment" }
module probe_old_invite { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "old_invite").* from "./enrollment" }
module probe_no_member_drop { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "no_member_drop").* from "./enrollment" }
module probe_evict_any { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "evict_any").* from "./enrollment" }
module probe_close_on_abort { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "close_on_abort").* from "./enrollment" }
module probe_acceptor_issues { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "acceptor_issues").* from "./enrollment" }
module probe_acc_unchecked { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "acc_unchecked").* from "./enrollment" }
module probe_rc_keeps_code { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "rc_keeps_code").* from "./enrollment" }
module probe_code_after_member { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "code_after_member").* from "./enrollment" }
module probe_no_intro_sig { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "no_intro_sig").* from "./enrollment" }
module probe_hello_no_auth { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "hello_no_auth").* from "./enrollment" }
module probe_close_any_gen { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "close_any_gen").* from "./enrollment" }
module probe_old_epoch { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "old_epoch").* from "./enrollment" }
module probe_claim_any_gen { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "claim_any_gen").* from "./enrollment" }
module probe_reboot_drops_invite { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "reboot_drops_invite").* from "./enrollment" }
module probe_restart_keeps_ep { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "restart_keeps_ep").* from "./enrollment" }
module probe_pp_any { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "pp_any").* from "./enrollment" }
module probe_no_bound { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "no_bound").* from "./enrollment" }
module probe_admit_keeps_others { import enrollment(JOINERS = Set("j", "k"), PRESENCE = Set("k"), MAX_IK = 4, MAX_GEN = 3, MAX_EP = 3, KEEP_EP = 2, QJ = 2, MUTANT = "admit_keeps_others").* from "./enrollment" }
