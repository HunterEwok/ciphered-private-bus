// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the calls model. The sizes are argued by roles in README.md.
// `tiny` is for the simulator and TLC, `small` is the size of the inductive
// proof. Each `probe_*` holds one deliberate defect and must violate
// `safety` (R-VER-2).

module tiny {
  import calls(MAX_NONCE = 5, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 1, MAX_HEV = 2, MAX_PP = 2, MUTANT = "none").* from "./calls"
}
module small {
  import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "none").* from "./calls"
}
module probe_no_erase { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "no_erase").* from "./calls" }
module probe_mismatch_changes { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "mismatch_changes").* from "./calls" }
module probe_slot_for_anyone { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "slot_for_anyone").* from "./calls" }
module probe_no_right_check { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "no_right_check").* from "./calls" }
module probe_presence_not_required { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "presence_not_required").* from "./calls" }
module probe_revoked_calls { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "revoked_calls").* from "./calls" }
module probe_retry_on_mismatch { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "retry_on_mismatch").* from "./calls" }
module probe_retry_confirmation { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "retry_confirmation").* from "./calls" }
module probe_retry_confirmation_mismatch { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "retry_confirmation_mismatch").* from "./calls" }
module probe_retry_twice { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "retry_twice").* from "./calls" }
module probe_accept_any_epoch { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "accept_any_epoch").* from "./calls" }
module probe_reset_keeps_slots { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reset_keeps_slots").* from "./calls" }
module probe_reboot_keeps_slots { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reboot_keeps_slots").* from "./calls" }
module probe_keep_revoked_slot { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "keep_revoked_slot").* from "./calls" }
module probe_root_device_all_rights { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "root_device_all_rights").* from "./calls" }
module probe_consume_before_sig { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "consume_before_sig").* from "./calls" }
module probe_reply_stale_next { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reply_stale_next").* from "./calls" }
module probe_reply_to_revoked { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reply_to_revoked").* from "./calls" }
module probe_root_key_first { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "root_key_first").* from "./calls" }
module probe_keep_in_flight { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "keep_in_flight").* from "./calls" }
module probe_accept_after_gone { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "accept_after_gone").* from "./calls" }
module probe_strict_epoch { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "strict_epoch").* from "./calls" }
module probe_epoch_first { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "epoch_first").* from "./calls" }
module probe_epoch_exact { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "epoch_exact").* from "./calls" }
module probe_reboot_keeps_replies { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reboot_keeps_replies").* from "./calls" }
module probe_learn_idle { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "learn_idle").* from "./calls" }
module probe_reset_keeps_nonce { import calls(MAX_NONCE = 7, MAX_EP = 3, RETAIN = 2, MAX_CALLS = 2, MAX_RESETS = 2, MAX_HEV = 2, MAX_PP = 2, MUTANT = "reset_keeps_nonce").* from "./calls" }
