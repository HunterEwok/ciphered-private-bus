// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the channels model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator and TLC, `small` is the size of the
// inductive proof. Each `probe_*` holds one deliberate defect and must
// violate `safety` (R-VER-2). The channel is configured or open by the
// initial state, so every instance covers both.

module tiny {
  import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 2, MAX_NO = 4, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 1, MUTANT = "none").* from "./channels"
}
module small {
  import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "none").* from "./channels"
}
module probe_no_rotate_on_remove { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "no_rotate_on_remove").* from "./channels" }
module probe_mark_not_persisted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "mark_not_persisted").* from "./channels" }
module probe_grant_removed { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "grant_removed").* from "./channels" }
module probe_grant_no_read { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "grant_no_read").* from "./channels" }
module probe_no_block_skip { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "no_block_skip").* from "./channels" }
module probe_gen_not_persisted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "gen_not_persisted").* from "./channels" }
module probe_accept_old_grant { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "accept_old_grant").* from "./channels" }
module probe_accept_without_key { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "accept_without_key").* from "./channels" }
module probe_refill_moves_high { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "refill_moves_high").* from "./channels" }
module probe_high_not_persisted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "high_not_persisted").* from "./channels" }
module probe_no_trim { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "no_trim").* from "./channels" }
module probe_grant_marked { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "grant_marked").* from "./channels" }
module probe_floor_stays { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "floor_stays").* from "./channels" }
module probe_publish_before_grant { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "publish_before_grant").* from "./channels" }
module probe_grant_list_not_persisted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "grant_list_not_persisted").* from "./channels" }
module probe_add_no_rotate { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "add_no_rotate").* from "./channels" }
module probe_src_gone_keeps { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "src_gone_keeps").* from "./channels" }
module probe_any_answer { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "any_answer").* from "./channels" }
module probe_late_depth0 { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "late_depth0").* from "./channels" }
module probe_need_cleared_any { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "need_cleared_any").* from "./channels" }
module probe_read_unchecked { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "read_unchecked").* from "./channels" }
module probe_unsub_keeps { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "unsub_keeps").* from "./channels" }
module probe_publish_marked { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "publish_marked").* from "./channels" }
module probe_clear_keeps_lower { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "clear_keeps_lower").* from "./channels" }
module probe_reboot_keeps_pend { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "reboot_keeps_pend").* from "./channels" }
module probe_sub_unchecked { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "sub_unchecked").* from "./channels" }
module probe_grant_keeps_old_window { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "grant_keeps_old_window").* from "./channels" }
module probe_key_not_persisted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "key_not_persisted").* from "./channels" }
module probe_open_unprompted { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "open_unprompted").* from "./channels" }
module probe_read_lost_keeps { import channels(DEVICES = Set("a", "b", "n"), NO_READ = Set("n"), MAX_RCH = 2, LATE = Set("b"), MAX_KID = 3, MAX_NO = 5, MAX_DEPTH = 2, BLOCK = 2, MAX_REQ = 2, MUTANT = "read_lost_keeps").* from "./channels" }
