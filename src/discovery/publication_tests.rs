//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Task 1.5: publication-driven admission — heap wrappers + backend
//! forwarding (option A). Nine cases asserting exact target sets +
//! workload counts against the owned multi-wrapper fixture (plus the
//! legacy-static fixture for case 9):
//!
//! 1. `no_active_wrappers_admits_only_templates_and_published_legacy`
//! 2. `holes_admit_index_17_despite_free_0_to_3`
//! 3. `five_active_wrappers_admit_all_closure_sets`
//! 4. `two_processes_union_indices_of_one_inode`
//! 5. `direct_backend_forwarding_admits_cross_object_targets`
//! 6. `reuse_during_capture_retains_history_and_costs_exactly`
//! 7. `pre_capture_publication_stays_unresolved`
//! 8. `unknown_build_admits_by_publication_without_layout`
//! 9. `legacy_static_table_scan_manifest_and_live`
//!
//! Each case drives real factory calls in a live child (the `stage` REPL
//! or `lshold`), builds the discovery records a probe would capture from
//! the child's own printed bytes, feeds them through a real scan +
//! scripted live drain, and asserts the exact admitted slot set, table
//! inventory with provenance, budget cardinality, and oracle workload
//! coverage. Cases 7 and 9 are guards that also pass pre-fix (honest
//! refusal must survive the fix); the rest fail until heap-wrapper
//! lowering lands.
//!
//! Task 1.6 appends the broad-admission experiment cases, reusing the same
//! stage driver and oracles:
//!
//! 10. `broad_fixed_pool_admits_all_validated_templates`
//! 11. `broad_stripped_build_adds_nothing_beyond_selected`
//! 12. `broad_refuses_whole_when_validated_set_exceeds_budget`
//!
//! Package F (SYSPLAN generalizing passive publication) appends the
//! `C_GetInterface` equivalence matrix, reusing the same stage driver with
//! three new commands (`G` drives `C_GetInterface`, `V` rewrites a live
//! wrapper's version word, `M` rewrites one live entry):
//!
//! 13. `f_e08_named_gi_heap_matches_list_element` (+ stripped leg)
//! 14. `f_e08_forwarded_gi_keeps_distinct_endpoint_owners`
//! 15. `f_e08_null_default_and_failure_request_matrix`
//! 16. `f_e08_version_shape_matrix`
//! 17. `f_e13_first_call_gap_and_precapture_boundary`
//! 18. `f_e15_partial_tables_retain_valid_targets`
//! 19. `f_e15_forged_exact_name_stays_count_only`
//! 20. `f_e21_gi_public_output_carries_no_raw_pointers`
//!
//! Equivalent factory forms retain the same observed count-only endpoint set.
//! Partial reads and unusable entries disclose the coverage actually obtained. Selection authority guards stay intact: the
//! `C_GetInterface` tuple/claim path is unchanged, and publication lowers
//! through the shared bounded ownership-validation path.
use super::session_fixture::ScriptedSession;
use super::*;
use crate::discovery::identity::{ManifestStaleReason, pin_manifest_objects_deferred};
use crate::fixture_guard::DieWithParent as _;
include!("publication_tests/part_001.rs");
include!("publication_tests/part_002.rs");
include!("publication_tests/part_003.rs");
include!("publication_tests/part_004.rs");
include!("publication_tests/part_005.rs");
include!("publication_tests/part_006.rs");
