//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use super::session_fixture::ScriptedSession;
use super::*;
use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
use crate::report_reasons::{
    DISCOVERY_TRANSPORT_UNAVAILABLE, DISCOVERY_UNAVAILABLE, HANDOFF_REASON_STEP_TRACE,
    LEARNED_CAP_REASON, LEARNED_FIRST_RUN_REASON, LEARNED_PROOF_BUDGET_REASON,
    LEARNED_PROOF_PAST_RETENTION_REASON, LEARNED_PROOF_REFUSED_REASON,
    LEARNED_PROOF_SCATTERED_REASON, LEARNED_PROOF_WITNESS_REASON, LEARNED_REPLACED_DELETED_REASON,
    LEARNED_TABLE_CAP_REASON, LEARNED_TABLE_UNBOUND_REASON, LOADER_CONTEXT_CAPACITY_EXHAUSTED,
    LOADER_CONTEXT_REASON, MID_FLIGHT_REASON, PREARM_OBJECT_UNAVAILABLE, SCAN_BUDGET_REASON,
    STATIC_GAP_INCOMPLETE, STATIC_GAP_RECOVERED, TABLE_UNAVAILABLE,
};
use std::os::unix::ffi::OsStrExt as _;
#[path = "engine_tests/scenes.rs"]
mod scenes;
use crate::cli::ScopeArg;
use scenes::*;
include!("engine_tests/part_001.rs");
#[path = "async_global_tests.rs"]
mod async_global;
#[path = "cold_view_tests.rs"]
mod cold_view;
include!("engine_tests/part_002.rs");

#[path = "engine_tests/attach_debt_targets.rs"]
mod attach_debt_targets;
#[path = "engine_cancellation_tests.rs"]
mod cancellation;
#[path = "carried_fix3_tests.rs"]
mod carried_fix3;
#[path = "engine_tests/distinct_capture_facts.rs"]
mod distinct_capture_facts;
#[path = "engine_tests/exe_generation_tail.rs"]
mod exe_generation_tail;
#[path = "exit_proof_tests.rs"]
mod exit_proof;
#[path = "inventory_claims_tests.rs"]
mod inventory_claims;
#[path = "life_work_tests.rs"]
mod life_work;
#[path = "member_stop_charge_tests.rs"]
pub(super) mod member_stop_charge;
#[path = "o2c_deferral_tests.rs"]
mod o2c_deferral;
#[path = "engine_tests/order_ledger.rs"]
mod order_ledger;
#[path = "quantum_prefault_tests.rs"]
mod quantum_prefault;
#[path = "resume_arm_tests.rs"]
mod resume_arm;
#[path = "reuse_fence_tests.rs"]
mod reuse_fence;
#[path = "engine_tests/same_path_gaps.rs"]
mod same_path_gaps;
#[path = "tabled_readiness_tests.rs"]
mod tabled_readiness;
include!("engine_tests/part_003.rs");
include!("engine_tests/part_004.rs");
include!("engine_tests/part_005.rs");
include!("engine_tests/part_006.rs");
include!("engine_tests/part_007.rs");
include!("engine_tests/part_008.rs");
include!("engine_tests/part_009.rs");
include!("engine_tests/part_010.rs");
include!("engine_tests/part_011.rs");
include!("engine_tests/part_012.rs");
include!("engine_tests/part_013.rs");
include!("engine_tests/part_014.rs");
include!("engine_tests/part_015.rs");
include!("engine_tests/part_016.rs");
include!("engine_tests/part_017.rs");
include!("engine_tests/part_018.rs");
include!("engine_tests/part_019.rs");
include!("engine_tests/part_020.rs");
include!("engine_tests/part_021.rs");
include!("engine_tests/part_022.rs");
include!("engine_tests/part_023.rs");
include!("engine_tests/part_024.rs");
include!("engine_tests/part_025.rs");
include!("engine_tests/part_026.rs");
include!("engine_tests/part_027.rs");
include!("engine_tests/part_028.rs");
include!("engine_tests/part_029.rs");
include!("engine_tests/part_030.rs");
include!("engine_tests/part_031.rs");
include!("engine_tests/part_032.rs");
include!("engine_tests/part_033.rs");
include!("engine_tests/part_034.rs");
include!("engine_tests/part_035.rs");
include!("engine_tests/part_036.rs");
include!("engine_tests/part_037.rs");
include!("engine_tests/part_038.rs");
include!("engine_tests/part_039.rs");
include!("engine_tests/part_040.rs");
include!("engine_tests/part_041.rs");
include!("engine_tests/part_042.rs");
include!("engine_tests/part_043.rs");
include!("engine_tests/part_044.rs");
include!("engine_tests/part_045.rs");
include!("engine_tests/part_046.rs");
include!("engine_tests/part_047.rs");
include!("engine_tests/part_048.rs");
include!("engine_tests/part_049.rs");
include!("engine_tests/part_050.rs");
include!("engine_tests/part_051.rs");
include!("engine_tests/part_052.rs");
include!("engine_tests/part_053.rs");
include!("engine_tests/part_054.rs");
include!("engine_tests/part_055.rs");
include!("engine_tests/part_056.rs");
include!("engine_tests/part_057.rs");
include!("engine_tests/part_058.rs");
include!("engine_tests/part_059.rs");
include!("engine_tests/part_060.rs");
include!("engine_tests/part_061.rs");
include!("engine_tests/part_062.rs");
include!("engine_tests/part_063.rs");
include!("engine_tests/part_064.rs");
include!("engine_tests/part_065.rs");
include!("engine_tests/part_066.rs");
include!("engine_tests/part_067.rs");
include!("engine_tests/part_068.rs");
include!("engine_tests/part_069.rs");
include!("engine_tests/part_070.rs");
include!("engine_tests/part_071.rs");
include!("engine_tests/part_072.rs");
include!("engine_tests/part_073.rs");
include!("engine_tests/part_074.rs");
include!("engine_tests/part_075.rs");
include!("engine_tests/part_076.rs");
include!("engine_tests/part_077.rs");
include!("engine_tests/part_078.rs");
include!("engine_tests/part_079.rs");
include!("engine_tests/part_080.rs");

pub(crate) mod detailed_proof_driver {
    include!("engine_tests/part_081.rs");
    include!("engine_tests/part_082.rs");
    include!("engine_tests/part_083.rs");
}
include!("engine_tests/part_084.rs");
include!("engine_tests/part_180.rs");
include!("engine_tests/part_181.rs");
include!("engine_tests/part_085.rs");
include!("engine_tests/part_086.rs");
include!("engine_tests/part_087.rs");
include!("engine_tests/part_088.rs");
include!("engine_tests/part_089.rs");
include!("engine_tests/part_090.rs");
include!("engine_tests/part_091.rs");
include!("engine_tests/part_092.rs");
include!("engine_tests/part_093.rs");
include!("engine_tests/part_094.rs");
include!("engine_tests/part_095.rs");
include!("engine_tests/part_096.rs");
include!("engine_tests/part_097.rs");
include!("engine_tests/part_098.rs");
include!("engine_tests/part_099.rs");
include!("engine_tests/part_100.rs");
include!("engine_tests/part_101.rs");
include!("engine_tests/part_102.rs");
include!("engine_tests/part_103.rs");
include!("engine_tests/part_104.rs");
include!("engine_tests/part_105.rs");
include!("engine_tests/part_106.rs");
include!("engine_tests/part_107.rs");
include!("engine_tests/part_108.rs");
include!("engine_tests/part_109.rs");
include!("engine_tests/part_110.rs");
include!("engine_tests/part_111.rs");
include!("engine_tests/part_112.rs");
include!("engine_tests/part_113.rs");
include!("engine_tests/part_114.rs");
include!("engine_tests/part_115.rs");
include!("engine_tests/part_116.rs");
include!("engine_tests/part_117.rs");
include!("engine_tests/part_118.rs");
include!("engine_tests/part_119.rs");
include!("engine_tests/part_120.rs");
include!("engine_tests/part_121.rs");
include!("engine_tests/part_122.rs");
include!("engine_tests/part_123.rs");
include!("engine_tests/part_124.rs");
include!("engine_tests/part_125.rs");
include!("engine_tests/part_126.rs");
include!("engine_tests/part_127.rs");
include!("engine_tests/part_128.rs");
include!("engine_tests/part_129.rs");
include!("engine_tests/part_159.rs");
include!("engine_tests/part_160.rs");
include!("engine_tests/part_161.rs");
include!("engine_tests/part_162.rs");
include!("engine_tests/part_163.rs");
include!("engine_tests/part_165.rs");
include!("engine_tests/part_169.rs");
include!("engine_tests/part_174.rs");
include!("engine_tests/part_173.rs");
include!("engine_tests/part_175.rs");
include!("engine_tests/learned_selection.rs");
include!("engine_tests/learned_stamp.rs");
include!("engine_tests/part_134.rs");
include!("engine_tests/part_135.rs");
include!("engine_tests/part_136.rs");
include!("engine_tests/part_137.rs");
include!("engine_tests/part_138.rs");
include!("engine_tests/part_139.rs");
include!("engine_tests/part_176.rs");
include!("engine_tests/part_140.rs");
include!("engine_tests/part_141.rs");
include!("engine_tests/part_142.rs");
include!("engine_tests/part_143.rs");
include!("engine_tests/part_144.rs");
include!("engine_tests/part_145.rs");
include!("engine_tests/part_146.rs");
include!("engine_tests/part_147.rs");
include!("engine_tests/part_148.rs");
include!("engine_tests/part_149.rs");
include!("engine_tests/part_150.rs");
include!("engine_tests/part_151.rs");
include!("engine_tests/part_152.rs");
include!("engine_tests/part_153.rs");
include!("engine_tests/part_154.rs");
include!("engine_tests/part_166.rs");
include!("engine_tests/part_167.rs");
include!("engine_tests/part_168.rs");
include!("engine_tests/mapped_at_start.rs");
include!("engine_tests/part_171.rs");
include!("engine_tests/part_170.rs");
include!("engine_tests/part_172.rs");
include!("engine_tests/part_177.rs");
include!("engine_tests/part_179.rs");
include!("engine_tests/second_container.rs");

#[path = "engine_tests/changed_copy.rs"]
mod changed_copy;
#[path = "engine_tests/file_read_tables.rs"]
mod file_read_tables;

#[path = "engine_tests/half_loaded_children.rs"]
mod half_loaded_children;
#[path = "engine_tests/held_end.rs"]
mod held_end;
#[path = "engine_tests/learned_allowance.rs"]
mod learned_allowance;
#[path = "engine_tests/settled_members.rs"]
mod settled_members;
#[path = "engine_tests/touched_while_loading.rs"]
mod touched_while_loading;
#[path = "engine_tests/waiting_copies.rs"]
mod waiting_copies;

#[path = "engine_tests/unread_programs.rs"]
mod unread_programs;

#[path = "engine_tests/first_programs.rs"]
mod first_programs;

#[path = "engine_tests/returned_tables.rs"]
mod returned_tables;

#[path = "engine_tests/foreign_functions.rs"]
mod foreign_functions;
#[path = "engine_tests/nss_getters.rs"]
mod nss_getters;
#[path = "engine_tests/unseen_answers.rs"]
pub(crate) mod unseen_answers;

#[path = "engine_tests/prearm_health.rs"]
mod prearm_health;

#[path = "closed_skip_debt_tests.rs"]
mod closed_skip_debt;
include!("engine_tests/part_178.rs");
include!("engine_tests/second_look.rs");
#[path = "engine_tests/last_look.rs"]
mod last_look;
