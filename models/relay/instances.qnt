// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the relay model. The sizes are argued by roles in README.md.
// `tiny` is for the simulator and TLC, `small` is the size of the inductive
// proof. Each `probe_*` holds one deliberate defect and must violate
// `safety` (R-VER-2).

module tiny {
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 8, MAX_EV = 2, STEP_MONITORS = true, MUTANT = "none").* from "./relay"
}
module small {
  import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "none").* from "./relay"
}
module probe_no_verify { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "no_verify").* from "./relay" }
module probe_any_link { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "any_link").* from "./relay" }
module probe_accept_revoked { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "accept_revoked").* from "./relay" }
module probe_keep_revoked { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "keep_revoked").* from "./relay" }
module probe_keep_unserved { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "keep_unserved").* from "./relay" }
module probe_store_depth0 { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "store_depth0").* from "./relay" }
module probe_serve_ungranted { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "serve_ungranted").* from "./relay" }
module probe_evict_other { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "evict_other").* from "./relay" }
module probe_evict_newest { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "evict_newest").* from "./relay" }
module probe_join_evicts_any { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "join_evicts_any").* from "./relay" }
module probe_unfair { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "unfair").* from "./relay" }
module probe_refuse_after_evict { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "refuse_after_evict").* from "./relay" }
module probe_grant_downgrade { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "grant_downgrade").* from "./relay" }
module probe_late_grant { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "late_grant").* from "./relay" }
module probe_no_commit_check { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "no_commit_check").* from "./relay" }
module probe_keep_old_gen { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "keep_old_gen").* from "./relay" }
module probe_floor_no_purge { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "floor_no_purge").* from "./relay" }
module probe_retain_all { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "retain_all").* from "./relay" }
module probe_req_kept { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "req_kept").* from "./relay" }
module probe_chunk_no_streams { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "chunk_no_streams").* from "./relay" }
module probe_chunk_any_link { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "chunk_any_link").* from "./relay" }
module probe_relay_no_floor { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "relay_no_floor").* from "./relay" }
module probe_relay_old_gen { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "relay_old_gen").* from "./relay" }
module probe_evict_by_arrival { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "evict_by_arrival").* from "./relay" }
module probe_join_bus_any { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "join_bus_any").* from "./relay" }
module probe_accept_stopped { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "accept_stopped").* from "./relay" }
module probe_keep_stopped { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "keep_stopped").* from "./relay" }
module probe_live_ungranted { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "live_ungranted").* from "./relay" }
module probe_unsigned_any_link { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "unsigned_any_link").* from "./relay" }
module probe_tie_larger { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "tie_larger").* from "./relay" }
module probe_evict_lowest_any { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "evict_lowest_any").* from "./relay" }
module probe_late_evicts { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "late_evicts").* from "./relay" }
module probe_over_bus { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "over_bus").* from "./relay" }
module probe_replace_late { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "replace_late").* from "./relay" }
module probe_grant_keeps_pubs { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "grant_keeps_pubs").* from "./relay" }
module probe_arr_reuse { import relay(MAX_NO = 3, MAX_GEN = 2, MEMBER_BYTES = 3, BUS_BYTES = 4, MAX_ARR = 12, MAX_EV = 3, STEP_MONITORS = true, MUTANT = "arr_reuse").* from "./relay" }
