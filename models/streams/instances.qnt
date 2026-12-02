// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok
//
// Instances of the streams model. The sizes are argued by roles in
// README.md. `tiny` is for the simulator, `small` is the size of the
// inductive proof. Each `probe_*` holds one deliberate defect and must
// violate `safety` (R-VER-2).

module tiny {
  import streams(MAX_ST = 1, MAX_CALLS = 2, MAX_NO = 3, MAX_CR = 2, MAX_EV = 2, CNT = 2, WIN = 1, MUTANT = "none").* from "./streams"
}
module small {
  import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "none").* from "./streams"
}
module probe_no_reserve { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "no_reserve").* from "./streams" }
module probe_evict { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "evict").* from "./streams" }
module probe_reuse_sid { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "reuse_sid").* from "./streams" }
module probe_overrun { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "overrun").* from "./streams" }
module probe_id_only { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "id_only").* from "./streams" }
module probe_lossy_any { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "lossy_any").* from "./streams" }
module probe_no_credit_check { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "no_credit_check").* from "./streams" }
module probe_ordered_any { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "ordered_any").* from "./streams" }
module probe_keep_on_break { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "keep_on_break").* from "./streams" }
module probe_ordered_replace { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "ordered_replace").* from "./streams" }
module probe_reset_keeps_idle { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "reset_keeps_idle").* from "./streams" }
module probe_reset_closes_busy { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "reset_closes_busy").* from "./streams" }
module probe_halt_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "halt_keeps").* from "./streams" }
module probe_no_end_on_mark { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "no_end_on_mark").* from "./streams" }
module probe_live_no_verify { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "live_no_verify").* from "./streams" }
module probe_live_any_source { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "live_any_source").* from "./streams" }
module probe_accept_depth0 { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "accept_depth0").* from "./streams" }
module probe_open_depth0 { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "open_depth0").* from "./streams" }
module probe_take_unretained { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "take_unretained").* from "./streams" }
module probe_relay_unrequested { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "relay_unrequested").* from "./streams" }
module probe_relay_no_verify { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "relay_no_verify").* from "./streams" }
module probe_serve_incomplete { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "serve_incomplete").* from "./streams" }
module probe_keep_chunks { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "keep_chunks").* from "./streams" }
module probe_no_window { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "no_window").* from "./streams" }
module probe_accept_unrequested { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "accept_unrequested").* from "./streams" }
module probe_fetch_no_verify { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "fetch_no_verify").* from "./streams" }
module probe_invalid_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "invalid_keeps").* from "./streams" }
module probe_reuse_no { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "reuse_no").* from "./streams" }
module probe_no_dir { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "no_dir").* from "./streams" }
module probe_end_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "end_keeps").* from "./streams" }
module probe_open_without_streams { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "open_without_streams").* from "./streams" }
module probe_linkdown_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "linkdown_keeps").* from "./streams" }
module probe_rc_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "rc_keeps").* from "./streams" }
module probe_live_stale { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "live_stale").* from "./streams" }
module probe_store_without_streams { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "store_without_streams").* from "./streams" }
module probe_deliver_any { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "deliver_any").* from "./streams" }
module probe_notfound_ends { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "notfound_ends").* from "./streams" }
module probe_open_on_reply { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "open_on_reply").* from "./streams" }
module probe_lossy_credit { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "lossy_credit").* from "./streams" }
module probe_live_end_keeps { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "live_end_keeps").* from "./streams" }
module probe_reopen_live { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "reopen_live").* from "./streams" }
module probe_close_keeps_high { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "close_keeps_high").* from "./streams" }
module probe_send_without_streams { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "send_without_streams").* from "./streams" }
module probe_answer_unchecked { import streams(MAX_ST = 2, MAX_CALLS = 3, MAX_NO = 4, MAX_CR = 2, MAX_EV = 3, CNT = 3, WIN = 2, MUTANT = "answer_unchecked").* from "./streams" }
