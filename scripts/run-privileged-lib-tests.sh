#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Reproducible runner for the privileged (ignored) p11scope lib tests.
#
# Usage:
#   scripts/run-privileged-lib-tests.sh LIB_TEST_BINARY OUTDIR [GROUP-FLAG...] [--exact-selectors] [SELECTOR...]
#   scripts/run-privileged-lib-tests.sh --list LIB_TEST_BINARY
#   scripts/run-privileged-lib-tests.sh --list-integration TEST_BINARY_DIR
#
# Group flags (each runs its group plus the default campaign, narrowed by
# any SELECTORs): --include-long, --include-btrfs, --include-overlay,
# --include-expected-failures.
#
# --quick leaves out the cells measured at over 60 s (MEASURED_CELLS) and ends
# with the number of slow cells NOT run.
#
# Each cell runs under a limit (see MEASURED_CELLS); one that reaches it is killed
# and reported as FAIL with "timed out after N s". Before that, scripts/run_limited_cell.py
# writes into the cell's log where each thread of the cell and of its children waits
# (lines starting "hung-cell:").
#
# Run mode executes each selected ignored test once, one at a time, from the
# repo root, as:
#   <binary> --exact <full-path> --ignored --test-threads=1 --nocapture
# with TMPDIR pointed at a private dir under OUTDIR, `ulimit -n 65536`, and a
# fresh per-test evidence dir plus case index. It must run as root (exit 64
# otherwise) because the campaign loads BPF. --list mode prints the curated
# lists without running anything and works unprivileged.
#
# Nothing may read the tests' temp folders beside a cell (a log collector, a
# recursive grep, a file watcher): each open adds to what the file-learning
# cells count, and on 2026-12-24 such readers made a cell red that is green
# without them.
#
# Per-test environment (from every std::env::var/var_os read in the files
# that define ignored tests):
#   P11SCOPE_TASK4_EVIDENCE_DIR + P11SCOPE_TASK4_CASE_INDEX: required by the
#     15 Task 4 / T7 tests (Task4Evidence::new_control, task4_fixture_receipt
#     and the identity-seal receipts in attach/inventory/activation tests).
#     The script provides a fresh OUTDIR/evidence/<seq>-<name>/ dir per test
#     and the run-order index 0..N (index < 100 is enforced by the tests; the
#     gates write offsets-<index>.json into the dir themselves, so a fresh
#     dir plus any index is sufficient). Set for every test; readers other
#     than the Task 4 gates do not exist, so it is inert elsewhere.
#   P11SCOPE_TASK4_SYNTHETIC_EVIDENCE_DIR / _DETAILED_: read only by
#     non-ignored synthetic replay tests, optional with a tempdir default;
#     the runner never executes those tests and does not set these.
#   P11SCOPE_I3A_RETIREMENT_* (retirement churn test), P11SCOPE_TEST_DISCOVERY_*
#     (manifest helper; set by its own fixture), P11SCOPE_TEST_PIDFD_DENIAL_*
#     (pidfd-denial helper; set by its parent test), P11SCOPE_ALIAS_COLLISION_*
#     (cross-device scan test), P11SCOPE_ROOT_RUNTIME_STAGE (root fence): each
#     belongs to a test on the static SKIP list below, which the script cannot
#     provide a fixture for, so they are never set here.
#   P11SCOPE_T3A_RELOADS (reload race, default 100): an optional sizing knob;
#     the runner leaves it unset.
#   P11SCOPE_COUNTER_BANK_FIXTURE_PROVIDER / _WORKLOAD and
#     P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER / _WORKLOAD: the runner
#     builds tests/fixtures/counter-banks.c and counter-bank-growth.c
#     with cc (scripts/ci/build-counter-fixtures.sh) and points these at
#     the provider/driver pairs for the counter-bank default cells.
#     Without cc those cells SKIP with a reason instead of failing.
#   P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR: the runner builds the 97
#     prebuilt32-object inputs (scripts/ci/build-wrap-fixtures.sh) and
#     points this at them for the diagnostics-wrap long cells. An
#     already-set directory (a controller-delivered verified prebuilt)
#     is used as is and nothing is rebuilt. Without cc or python3
#     those cells SKIP with a reason instead of failing.
#   P11SCOPE_E2E_RELEASE_OBSERVER: the p11scope of `cargo build --release`,
#     passed through sudo env by the caller; the short-proxy pause cell drives
#     it, since the unoptimised program can miss a pause's half second. The
#     cell fails naming the variable when it is unset.
#   P11SCOPE_GETTER_STATIC_APP: an already-set path (a
#     controller-delivered prebuilt `cc -static` build of the static
#     getter fixture for hosts without libc.a) is forwarded to exactly
#     the GETTER_STATIC_TESTS cells and recorded as an opt-in; when it
#     names no file the run refuses before executing. Unset, those cells
#     build the fixture in-test as before, so hosts with libc.a are
#     unaffected. This variable never skips a cell: without both the
#     prebuilt and libc.a the cell fails naming the prerequisite.
#   CARGO_TARGET_TMPDIR: the runner points this at an
#     owned-child-writable dir under OUTDIR for exactly the
#     OWNED_CHILD_TMP_TESTS cells (their dropped children must read staged
#     files or write their own list of calls); every other cell inherits
#     the ambient value.
#   RLIMIT_NOFILE: the Task 4 gates sample soft/hard nofile per phase, the
#     T7 boundary cell pref lights live FD occupancy against it, and
#     Session::start may raise soft to hard at attach; wide cells attach
#     thousands of links, hence `ulimit -n 65536` before the campaign.
#
# Pass criterion: a test PASSES only if the harness exited 0 and its log
# holds exactly one libtest summary, as the last nonblank line, reading as a
# full line
#   "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; N filtered out; finished in S.SSs"
# (exactly one test ran). An exit code alone is not accepted, and "0 passed"
# (renamed/missing test) or a malformed summary is a FAIL. FULL_MATRIX_TESTS
# cells are judged by scripts/ci/joint_stop_verdict.py instead.
#
# Dual-outcome cells print one `P11SCOPE_CELL_BRANCH=<name>` line for the
# arm they took; the runner appends ` branch=<name>` to that cell's
# results.txt line (after the test-result text). Judges match the branch
# against a per-host expectation table. The last branch line wins; a
# malformed value is recorded as `branch=INVALID`.
#
# Gate-run step (not a curated cell): doctor::tests::
# no_bpf_program_link_or_map_survives_a_doctor_probe is a non-ignored test,
# so it cannot be listed below without a product edit adding #[ignore];
# unprivileged it passes without loading anything. Its success path (doctor
# loads the Inventory object and releases it with no program, link, or map
# surviving) is exercised by running it once as root in a v6.6+ guest with
# the qualification libtest binary, e.g.:
#   <libtest> doctor::tests::lanes::no_bpf_program_link_or_map_survives_a_doctor_probe \
#     --exact --nocapture --test-threads=1
# Expect "test result: ok. 1 passed" and exit 0.
#
# DISCOVERY loss: cells that assert health under system scope require zero
# lifecycle-ring loss by default, a quiet-host property (vng guests, idle
# hosts). On a loaded host, P11SCOPE_PRIV_LIFECYCLE_LOSS=report (pass it
# through sudo, e.g. `sudo env P11SCOPE_PRIV_LIFECYCLE_LOSS=report ...`)
# tolerates ring loss only where the health read reports it (all other
# counters zero) and the capture's production consumer, fed that read,
# marks lifecycle loss; a missing owned lifecycle record is accepted on any
# reported ring loss. Each such read prints LIFECYCLE_LOSS_REPORTED. Never
# set it for a guest or qualification run. A set opt-in is recorded as an
# `# opt-in:` line in results.txt and echoed to stderr.
#
# Btrfs group (--include-btrfs): the 20 cells that run with TMPDIR on
# btrfs. The runner loop-mounts one btrfs image for the group
# (scripts/ci/prepare-btrfs-tmpdir.sh), runs those cells with TMPDIR
# pointed at the mount, and unmounts it afterwards. The two-subvolume
# pair cell additionally reads its staged ELFs from the mount (the
# runner creates the subvolumes). Without mkfs.btrfs (or loop/btrfs
# support) the cells SKIP with a reason. The same mount is also
# provided to btrfs-needing expected-failure cells, when there are any, so
# their XFAIL reflects the named failure.
#
# Expected-failure group (--include-expected-failures): known-failing
# reproducers. A failing cell records XFAIL (counts as passed); a passing
# cell records XPASS and fails the run, so a silent fix gets noticed and
# the cell can be promoted to the runnable campaign.
#
# Curation: default tests run normally, the btrfs/long/
# expected-failure groups only with their --include-* flag, and static
# skips require their documented external prerequisites, with a reason.
# The feature-alternative load gates contribute exactly one member
# per binary (default vs stub-object-attributes builds). Both modes verify
# the curation against the binary's own `--list --ignored` output and refuse
# on drift, so a new ignored test can never be silently dropped and a
# renamed one can never silently pass. The wide-Detailed campaign below is
# empty since v0.7.0 (its cells run in the default campaign); the
# --wide-detailed-2112 flag stays accepted as a no-op alias for one release.
# The integration curation below that names the ignored integration tests
# as file:path selectors; --list-integration verifies each selector
# against built test binaries (exactly one binary, exactly one test) and
# never executes them.
set -uo pipefail

PROG=${0##*/}
root_arg=${BASH_SOURCE[0]:-$0}
case $root_arg in */*) root_arg=${root_arg%/*} ;; *) root_arg=. ;; esac
REPO_ROOT=$(cd "$root_arg/.." && pwd) || { echo "$PROG: refused: cannot resolve repository root" >&2; exit 2; }
JOINT_VERDICT=$REPO_ROOT/scripts/ci/joint_stop_verdict.py
VERDICT_MOD=$REPO_ROOT/scripts/privileged_verdict.py
CELL_RUNNER=$REPO_ROOT/scripts/run_limited_cell.py

# Per-run artifact nonce: every record is stamped with it, and the
# judge refuses records stamped for another run. The mktemp name is
# unique per run; the file itself is removed immediately.
RUN_NONCE_FILE=$(mktemp) || { echo "$PROG: refused: cannot mint a run nonce" >&2; exit 2; }
export PRIVILEGED_VERDICT_NONCE=${RUN_NONCE_FILE##*/}
rm -f "$RUN_NONCE_FILE"

# Record-then-judge: bash runs a tool and writes its raw stdout, stderr
# and status to files, then scripts/privileged_verdict.py judges those
# files and decides. Bash never inspects a record's contents: relaying
# the module's typed decision (mod_rc, mod_decision, mod_reason) is the
# only verdict-adjacent branching allowed here.
record_tool() {
    local out=$1 err=$2 status_path=$3 tool_rc=0
    shift 3
    "$@" >"$out" 2>"$err" || tool_rc=$?
    printf '%s\n' "$tool_rc" >"$status_path" || {
        echo "$PROG: refused: cannot record a tool status" >&2; exit 2; }
    printf '%s' "$PRIVILEGED_VERDICT_NONCE" >"$status_path.nonce" || {
        echo "$PROG: refused: cannot stamp a tool record" >&2; exit 2; }
}

# Merged-output variant for tools whose stderr belongs in the log
# (a cell binary): stdout and stderr share one file, as before.
record_tool_merged() {
    local log=$1 status_path=$2 tool_rc=0
    shift 2
    "$@" >"$log" 2>&1 || tool_rc=$?
    printf '%s\n' "$tool_rc" >"$status_path" || {
        echo "$PROG: refused: cannot record a tool status" >&2; exit 2; }
    printf '%s' "$PRIVILEGED_VERDICT_NONCE" >"$status_path.nonce" || {
        echo "$PROG: refused: cannot stamp a tool record" >&2; exit 2; }
}

# Read the judge's reason file into mod_reason. An unreadable or empty
# reason refuses: callers treat an empty reason as "no skip", which
# must never come from a failed read.
read_mod_reason() {
    mod_reason=$(cat "$mod_reason_file") || {
        echo "$PROG: refused: cannot read verdict reason" >&2; exit 2; }
    [ -n "$mod_reason" ] || {
        echo "$PROG: refused: empty verdict reason" >&2; exit 2; }
}

# Render one runtime SKIP through the judge: prints the line, records
# the typed verdict and counts it. Exits with the judge's code when
# the render itself fails.
skip_cell() {
    local mod_rc=0
    python3 -I "$VERDICT_MOD" render-cell-skip \
        --name "$1" --reason "$2" \
        --counters "$verdict_counters" --verdicts "$TYPED_VERDICTS" \
        --tee "$results" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi
}

# Serialize the curated arrays for one module judgment, verbatim: an
# empty or whitespace-only member must reach the judge, never vanish
# in shell formatting (an empty array writes an empty file).
write_verdict_arrays() {
    local dir=$1
    print_array_or_nothing DEFAULT_TESTS >"$dir/DEFAULT_TESTS.txt" || return 1
    print_array_or_nothing ALTERNATIVE_TESTS >"$dir/ALTERNATIVE_TESTS.txt" || return 1
    print_array_or_nothing LONG_TESTS >"$dir/LONG_TESTS.txt" || return 1
    print_array_or_nothing BTRFS_TESTS >"$dir/BTRFS_TESTS.txt" || return 1
    print_array_or_nothing OVERLAY_TESTS >"$dir/OVERLAY_TESTS.txt" || return 1
    print_array_or_nothing EXPECTED_FAILURE_TESTS >"$dir/EXPECTED_FAILURE_TESTS.txt" || return 1
    print_array_or_nothing KNOWN_FAILING_TYPED_TESTS >"$dir/KNOWN_FAILING_TYPED_TESTS.txt" || return 1
    print_array_or_nothing SKIP_TESTS >"$dir/SKIP_TESTS.txt" || return 1
    print_array_or_nothing WIDE_ONLY_TESTS >"$dir/WIDE_ONLY_TESTS.txt" || return 1
    print_array_or_nothing WIDE_DETAILED_2112_TESTS >"$dir/WIDE_DETAILED_2112_TESTS.txt" || return 1
}

# Fail closed by construction when executed: any unexpected command
# failure prints one typed refusal line and exits 2. Exit taxonomy:
# 0 pass, 1 verification failure, 2 tool/refusal error, 64
# usage/preflight. Every command whose nonzero exit is an expected
# answer is written explicitly (an `if` or `|| rc=$?` plus a case over
# the allowed codes); anything else refuses. Handled failures
# (conditions, ||-lists) never reach this trap. Sourcing this file
# (unit-test harnesses do, to reach one function) must not inherit -e
# or the trap, so both install only for direct execution.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -eE
    trap 'echo "$PROG: refused: unexpected command failure at line $LINENO: $BASH_COMMAND" >&2; exit 2' ERR
fi

# Default campaign: every ignored test except the long cells and the static
# skips. Order is the binary's --list order; each runs in its own process.
DEFAULT_TESTS=(
# Async control value flags: an owned 3.2 stub provider driven through a
# real Session per ABI; an OK C_AsyncGetID with a NULL output sets the
# unreadable-value flag, a readable GetID/Join id carries no flag.
attach::async_value_flags_tests::privileged_async_getid_null_output_sets_value_unreadable_ia32
attach::async_value_flags_tests::privileged_async_getid_null_output_sets_value_unreadable_lp64
attach::async_value_flags_tests::privileged_async_getid_valid_output_reads_id_ia32
attach::async_value_flags_tests::privileged_async_getid_valid_output_reads_id_lp64
attach::async_value_flags_tests::privileged_async_join_reads_id_and_completes_ia32
attach::async_value_flags_tests::privileged_async_join_reads_id_and_completes_lp64
# W3-2 kernel-identity gates: WRONLY EPERM, the section 6.5 functional
# probe (hardlink-match vs copy-NONE plus the stale-generation phase),
# its nested-pidns twin (kind observers run nested), the TID-scoped
# nonleader anchor run, the whole-system shape cell, and the
# anchor-handle validator.
attach::identity_iter::tests::anchor_maps_validate_real_handles
attach::identity_iter::tests::functional_probe_proves_hardlink_match_and_copy_none
attach::identity_iter::tests::functional_probe_passes_in_nested_pid_namespace
attach::identity_iter::tests::privileged_identity_nonleader_anchor_installs_nothing
attach::identity_iter::tests::whole_system_run_covers_all_children
attach::identity_iter::tests::wronly_anchor_fds_refuse_reads_with_eperm
# 5.15 identity-denial cell: real BTF named-fix refusal through the
# production sink with zero bpf() syscalls; dual-outcome by running
# kernel (denied on 5.15, eligible elsewhere), lane-classified.
inspect_system::privileged_tests::privileged_identity_515_denial_is_disclosed
inspect_system::tests::probe_dir_created_dir_exec_maps
inspect_system::tests::probe_dir_falls_back_when_temp_is_noexec
attach::instance_tests::privileged_full_image_native_multi_query_and_scan_ia32
attach::instance_tests::privileged_full_image_native_multi_query_and_scan_lp64
attach::instance_tests::privileged_semantic_capture_multi_reload_and_rebound_successor
attach::instance_tests::privileged_instance_attach_during_reload_loop_has_zero_false_joins
attach::instance_tests::privileged_instance_exec_renews_the_instance
attach::instance_tests::privileged_instance_fork_without_exec_stays_consistent
attach::instance_tests::privileged_instance_hooks_attach_for_profile_but_not_metrics
# B17 live twins: global-only sharer churn taints the router end to end
# (marker counters) and discloses the tainted identity exactly once
# through the capture report (drain). Same owned gcc fixtures and Singles
# Session as the neighboring instance cells.
attach::instance_tests::privileged_instance_b17_counters_observe_sharer_churn
attach::instance_tests::privileged_instance_b17_drain_yields_identity_once_live
attach::instance_tests::privileged_instance_mapping_controls_never_join_old_state
attach::instance_tests::privileged_instance_mremap_dontunmap_keeps_both_and_renews
attach::instance_tests::privileged_instance_nonleader_exec_detaches_without_misrouting
attach::instance_tests::privileged_instance_overflow_at_ninth_file_is_unknown
attach::instance_tests::privileged_instance_pre_attachment_sharer_globalizes
attach::instance_tests::privileged_instance_reload_race_has_zero_false_joins
attach::instance_tests::privileged_instance_routing_separates_reload_sibling_and_mutation
attach::instance_tests::privileged_instance_sharer_forked_without_storage_is_refused_by_name
attach::instance_tests::privileged_instance_vfork_unmap_globalizes
attach::instance_tests::privileged_instance_zombie_leader_sharer_globalizes
attach::instance_tests::privileged_object_continuity_refusal_preserves_s1_base
# Birth-marker cells: live READY/DIRTY behavior on marker-enabled builds;
# on markerless builds each cell asserts the marker absence instead.
attach::instance_tests::privileged_journal_marker_abandoned_call_at_thread_exit_dirties
attach::instance_tests::privileged_journal_marker_cgroup_gap_sticks_across_reentry_and_exec
attach::instance_tests::privileged_journal_marker_cgroup_outsider_call_creates_dirty_row
attach::instance_tests::privileged_journal_marker_dirty_nonleader_exec_publishes_fresh_ready
attach::instance_tests::privileged_journal_marker_exec_after_closure_publishes_ready
attach::instance_tests::privileged_journal_marker_fork_without_exec_has_no_ready
attach::instance_tests::privileged_journal_marker_nonleader_exec_creates_fresh_ready_row
attach::instance_tests::privileged_journal_marker_ordinary_capture_mints_no_birth
attach::instance_tests::privileged_journal_marker_pid_outsider_stays_unobserved
attach::instance_tests::privileged_journal_marker_pid_reuse_exec_creates_no_row
attach::instance_tests::privileged_journal_marker_return_outside_scope_dirties
# Journal READY cell: post-closure exec publishes READY in a journal-object
# session; on builds that omit the journal it asserts the finite refusal.
attach::instance_tests::privileged_journal_ready_exec_after_closure_publishes_ready
# H6 observer mapping interactions: owned idle target and genuine external
# mutation control; distinguish ordinary scans from System identity anchors.
attach::instance_tests::privileged_inventory_worker_scan_preserves_watched_instance
attach::instance_tests::privileged_system_identity_anchor_preserves_watched_instance
attach::instance_tests::privileged_observer_mapping_on_overlayfs_keeps_calls_in_flight
attach::instance_tests::privileged_foreign_or_shared_writable_mapping_moves_the_epoch
# DR-CLASSIC-PID0: classic --pid sessions (auto, singles, forced multi)
# keep a foreign process and a PID reuser out at the kernel boundary (BPF
# run statistics flat while they call) and in counts and call events; they
# print CLASSIC_PID_SCOPE with the non-target ns per call before and during
# the session. Needs ns_last_pid (CONFIG_CHECKPOINT_RESTORE).
attach::inventory::activation::privileged_tests::privileged_classic_pid_scope_auto_excludes_foreign_and_reused_pid_lp64
attach::inventory::activation::privileged_tests::privileged_classic_pid_scope_forced_multi_names_the_target_or_refuses_lp64
attach::inventory::activation::privileged_tests::privileged_classic_pid_scope_singles_excludes_foreign_and_reused_pid_lp64
attach::inventory::activation::privileged_tests::privileged_detailed_auto_backend_same_cpu_preemption_keeps_frames
attach::inventory::activation::privileged_tests::privileged_detailed_multithread_owner_accounting_exact
attach::inventory::activation::privileged_tests::privileged_detailed_multithread_same_slot_allowlisted_exact
attach::inventory::activation::privileged_tests::privileged_detailed_owner_poison_is_disclosed
attach::inventory::activation::privileged_tests::privileged_detailed_same_cpu_preemption_keeps_frames
attach::inventory::activation::privileged_tests::privileged_inventory_activation_cgroup_separates_owned_callers
attach::inventory::activation::privileged_tests::privileged_inventory_activation_failure_preserves_usage_and_releases_resources
attach::inventory::activation::privileged_tests::privileged_inventory_activation_stop_with_owned_calls_in_progress
attach::inventory::activation::privileged_tests::privileged_inventory_activation_system_ia32
attach::inventory::activation::privileged_tests::privileged_inventory_activation_system_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_caller_cgroup_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_caller_partial_activation_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_caller_system_ia32
attach::inventory::activation::privileged_tests::privileged_inventory_caller_system_lp64
attach::inventory::activation::privileged_tests::privileged_stop_gate_freezes_capture_state_after_quiescence
attach::inventory::activation::privileged_tests::privileged_stop_gate_keeps_calls_in_flight_as_residual
# Wide-Detailed load proof, promoted to the default campaign with the
# 2,112-slot release profile (this cell plus the task4 cells below in
# byte order; n512 was already here under both profiles).
attach::inventory::activation::privileged_tests::privileged_detailed_2112_stop_publishes_before_cleanup
attach::inventory::activation::privileged_tests::privileged_t7_detailed_hot_slot_third_rv_lp64
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n1024_lp64
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n576_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_2112_lp64
attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_nonleader_exec
attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_worker_exit
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2048_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2049_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n511_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n512_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n513_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_physical_identity_controls
attach::inventory::activation::privileged_tests::privileged_task4_inventory_2112_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2049_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n511_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n512_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n513_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_physical_identity_controls
# Task 6 C3 capture facade cells (each a few seconds, owned fixtures only):
# late-provider extend, PID scope vs foreign and reused-PID callers (writes
# /proc/sys/kernel/ns_last_pid to reuse the target's PID), pidfd cookie
# query across a nonleader exec, stop with a held call, and the leader-exit
# probe (leader pthread_exit while a worker keeps calling). C5.11: the
# foreign/reused-PID cell again with a PID-named uprobe-multi group (kernel
# pid filter plus the in-BPF guard); where the pid-filter probe fails (5.15)
# it asserts the PID-scoped Multi refusal instead; the leader-exit probe
# again under uprobe-multi (or the same refusal).
attach::inventory::capture::privileged_tests::privileged_inventory_capture_active_spawn_exec_ticket_without_provider_call_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_degraded_info_lane_keeps_usage_with_named_gap
attach::inventory::capture::privileged_tests::privileged_inventory_capture_extend_late_provider_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_leader_exec_ticket_and_delayed_drain_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_multi_active_spawn_exec_ticket_without_provider_call_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_multi_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_multi_leader_exec_ticket_and_delayed_drain_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_multi_pid_scope_excludes_foreign_and_reused_pid_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_multi_pid_scope_leader_exit_probe_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_pid_scope_excludes_foreign_and_reused_pid_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_pid_scope_leader_exit_probe_lp64
attach::inventory::capture::privileged_tests::privileged_inventory_capture_stop_with_held_call_reports_unsettled_lp64
# Task 6 C5.2: a PID capture stopped before activation keeps its pin, and
# its retiring and retired reads re-poll custody (held, then lost).
attach::inventory::capture::privileged_tests::privileged_inventory_capture_stop_before_activation_repolls_custody_lp64
# DR37 native Ready positive: the live selected loop (resolver, worker
# preparation, native CAS, install, wind-down, completion mint, retire)
# over a real capture. Root BPF lane, serial, about 7-8 s.
attach::inventory::capture::privileged_tests::privileged_dr37_selected_promotion_full_loop
attach::inventory::privileged_tests::privileged_inventory_caller_preparation_faults_release_exact_resources
attach::inventory::privileged_tests::privileged_inventory_caller_preparation_freezes_native_maps_and_publishes_binding
attach::inventory::privileged_tests::privileged_inventory_preparation_failure_releases_owned_resources
attach::inventory::privileged_tests::privileged_inventory_preparation_freezes_all_nine_protected_maps
attach::inventory::privileged_tests::privileged_inventory_preparation_loads_multi_without_links
attach::inventory::privileged_tests::privileged_inventory_preparation_loads_runtime_capacity_and_zero_links
attach::inventory::privileged_tests::privileged_inventory_preparation_without_provider_info_loads_only_usage_programs
attach::inventory::privileged_tests::privileged_inventory_preparation_info_load_failure_degrades_only_the_info_lane
attach::lifecycle_tests::exec_tests::privileged_detailed_failed_nonleader_exec_preserves_start_and_image
attach::lifecycle_tests::exec_tests::privileged_detailed_nonleader_exec_cleans_old_tid_before_same_session_rebind
attach::lifecycle_tests::privileged_detailed_nonleader_exit_preserves_same_slot_sibling_start
attach::lifecycle_tests::privileged_detailed_nonleader_exit_reclaims_start_and_preserves_leader
# Object-stop scrub cells over actual native OBJECT_START/STOP_GATE map
# definitions (owned maps only, each well under a second): scrub after
# quiescence, refusal without proven Q, no false success on a frozen map,
# and the EVIDENCE_START stash scrub after quiescence.
attach::object_stop::tests::object_stop_scrubs_real_retained_map_after_q
attach::object_stop::tests::object_stop_refuses_real_unproven_q_without_mutation
attach::object_stop::tests::object_stop_reports_real_scrub_failure
attach::object_stop::tests::evidence_stop_scrubs_real_stash_after_q
# Keymeta Task 7 teardown scrub: the stop phase zero-verify-removes every
# INFO_START row on the loaded Inventory object and leaves the map empty.
attach::inventory::activation::privileged_tests::info_stop_scrubs_real_info_start_and_leaves_the_map_empty
# INFO live-slot scrub twin: the stop phase zero-verify-removes every
# INFO_LIVE row on the loaded Inventory object and leaves the map empty.
attach::inventory::activation::privileged_tests::info_stop_scrubs_real_info_live_and_leaves_the_map_empty
# INFO exit-drain cell: a helper thread exits with planted INFO_START rows
# and its INFO_LIVE set, and the real BPF exit root drains every row the
# thread owns while a control thread's rows survive.
attach::inventory::activation::privileged_tests::info_exit_drains_real_thread_rows_and_leaves_no_thread_state
# R1 native-retirement cells over a real Detailed Session with an owned
# provider child (each well under a minute): Multi close at Q then mint,
# Singles deferral to the terminal detach, and the partial-group guards.
attach::tests::collected_partial_group_real_session_guards_refuse_until_terminal_lp64
attach::tests::collected_retirement_singles_session_defers_close_to_terminal_detach_lp64
attach::tests::collected_retirement_stopped_session_q_closes_original_lp64
attach::tests::revival_probe_clears_a_live_detached_slot_lp64
attach::tests::revival_probe_never_clears_a_singles_slot_lp64
attach::tests::revival_probe_skips_a_quarantined_slot_after_a_failed_detach_lp64
attach::tests::stopped_session_rebuilds_no_group_lp64
attach::tests::stopped_session_lets_a_whole_group_go_and_replaces_nothing_lp64
# A stop while the programs load: no program after it, no hook, and
# signals that arrive all the time break no load off.
attach::tests::a_stopped_load_gives_a_session_without_programs
attach::tests::a_stop_in_any_loading_step_attaches_nothing
attach::tests::stop_signals_do_not_break_a_program_load_off
# Nesting-cell lifecycle (v0.8.2): the attach funnel publishes the
# slot's provider object, a live detach clears the cell to unknown,
# and a same-index recycle republishes; stale middle or disagreeing
# reads fail red. Same owned fixture Session shape as the revival
# cells above.
attach::tests::nest_slot_object_cells::retire_clears_the_slot_object_cell_on_a_live_session
# In-place downgrade (A′): fifty semantic→count-only downgrades on one
# live slot with a gated call in flight each round; entered == returned
# == ground truth, links unchanged, no gap row.
attach::tests::downgrade_in_place_tight_loop_keeps_exact_counts_lp64
# In-place downgrade (A′) object straddle: a semantic object-required
# entry flips mid-call and returns with exact object rows, zero
# EVIDENCE faults and no physical gap; the reattach control shows
# today's fallback faulting instead; the journal twins gap an
# affecting call without evidence, skip an irrelevant call silently,
# and keep the Gap (with evidence) for a planned descriptor 0.
attach::instance_tests::privileged_downgrade_in_place_object_straddle_keeps_exact_rows_lp64
attach::instance_tests::privileged_reattach_mid_object_call_faults_instead_of_straddling_lp64
attach::instance_tests::privileged_downgrade_in_place_journal_skips_begin_lp64
attach::instance_tests::privileged_downgrade_in_place_journal_irrelevant_skips_silently_lp64
attach::instance_tests::privileged_planned_count_only_journal_call_gaps_with_evidence_lp64
# In-place downgrade (A′) attach guard: a semantic attach over a set
# switch refuses by name while a count-only attach stays admitted.
attach::tests::attach_over_a_set_switch_refuses_semantic_admits_count_only_lp64
# In-place downgrade (A′) refused commit: a set switch under an
# unchanged semantic retained entry disputes attested revalidation.
attach::tests::refused_downgrade_commit_disputes_identical_slot_revalidation_lp64
# In-place downgrade (A′) stale-switch recovery: downgrade, detach,
# then replace with the semantic descriptor; the replacement clears
# the cell before the new link goes live, so calls capture again.
attach::tests::downgrade_detach_replace_to_semantic_captures_arguments_lp64
# Count-only arming: an unarmed session refuses in-place downgrade
# before any map write, keeping links, retained descriptors and a
# cleared cell.
attach::tests::unarmed_session_refuses_in_place_downgrade_lp64
# In-place downgrade (A′) rebuild guard: a semantic survivor over a
# set switch refuses reattach by name during a partial multi-group
# rebuild instead of running silently count-only.
attach::tests::rebuild_refuses_semantic_survivor_over_a_set_switch_lp64
# Installed linked control: a real Session sealed over the loaded journal
# pair drains linked through the live wiring (behavioral seal-to-drain
# linkage, 6.06). Same owned fixture Session shape as the retirement
# cells above.
attach::tests::sealed_session_drain_linkage_is_behavioral
# Loader-gate activation: a live self-preflight session binds the gate and
# bank cells (gate-1 reads the published select word; gate-0 binds none).
attach::tests::gate_session_binds_live_gate_and_bank_cells
# C1 live twin: the doctor counter preflight loads every counter object
# through Session preparation (gate-1 must accept gate-free objects).
attach::counter_banks::tests::counter_object_preflight_loads_all_modes
# Capable-host cell: read_effective pinned to host truth around a real
# drop_to_keep (kills the all-zero-host survivors of both).
caps::tests::privileged_cap_read_and_drop_match_host_truth
discovery::confirm_shards::tests::privileged_sharded_confirmation_equals_the_serial_production_probe
# Admission on the first call: a live caller with the provider mapped gets
# its edge through the real maps proof (needs map_files caps).
discovery::engine::inventory_coordinator::admission::demand_tests::demand_t1a_mapped_provider_admits_with_edge
discovery::engine::inventory_coordinator::admission::demand_tests::privileged_first_call_in_a_second_container_joins_the_hooked_library
discovery::identity::below_overlay::tests::privileged_the_file_of_a_real_overlay_is_found_in_its_layer_or_not_at_all
discovery::identity::covered_layers::tests::privileged_the_mounts_of_the_system_stay_when_overlays_are_taken_off_in_a_copy
discovery::identity::covered_layers::tests::privileged_a_folder_that_is_gone_in_the_copy_keeps_the_other_layers
discovery::engine::inventory_coordinator::tests::privileged_a_manifest_is_not_refused_for_another_file_at_its_path_elsewhere
inventory::manifest_e2e_tests::privileged_inventory_cgroup_shows_a_shared_library_once
inventory::manifest_e2e_tests::privileged_inventory_cgroup_judges_a_library_only_the_second_container_calls
inventory::manifest_e2e_tests::privileged_inventory_cgroup_judges_a_library_after_the_first_container_ended
inventory::manifest_e2e_tests::privileged_inventory_cgroup_key_operations_of_two_signers_among_42_programs
semantic_capture::tests::custody_chain_tests::semantic_validation::owner_admission::privileged_owner_admission_cgroup_binds_at_the_first_recorded_call
semantic_capture::tests::custody_chain_tests::semantic_validation::owner_admission::privileged_owner_admission_cgroup_call_from_before_a_known_leave_binds_nobody
semantic_capture::tests::custody_chain_tests::semantic_validation::owner_admission::privileged_owner_admission_cgroup_member_matched_by_its_maps_keeps_its_history
# Stamped-legacy surface cell: a legacy-only fixture whose 68-slot list is
# stamped 3.0/3.1/3.2 (the Fedora SoftHSM 2.7 shape) decodes to a complete
# surface with no surface gap. BPF-free; scan, pin, reconcile, plan, verdict.
discovery::engine::tests::stamped_legacy_fixture_reports_no_surface_gap
# Prefault seam cells: real map_files custody and /proc/pid/mem fault-in
# (positive proof, per-phase frame/budget-deadline gates, spent window).
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_faults_real_file_pages
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_frame_gate_stops_the_second_chunk
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_frame_gate_stops_custody_at_the_second_range
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_budget_deadline_stops_the_second_chunk
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_budget_deadline_stops_custody_at_the_second_range
discovery::engine::tests::quantum_prefault::gate_seam::prefault_seam_spent_window_stops_the_pass
# 6.14A exit-mapping split: live BPF kind-7 split over owned short-lived
# children with a default kind-6 twin (cgroup scope, ~25 s).
discovery::engine::tests::exit_mappings_live_cgroup_split_and_default_twin
# Flood-admission (v0.7.2 MUST-fix): a short --system profile floods
# SIGKILL children (256 MiB mappers with a per-minute K signature,
# SIGKILLed near scan time) plus a zero-call dlopen churn loop
# against an isolated provider copy, with a zero-call anchor mapped
# pre-capture and held to the end (~120 s). Every driven call must
# count exactly with no spurious calls, no event loss, no ambiguity
# rows, and every slot active; the K signature attributes any stall
# to its minute. Pre-fix code retires the proven slots mid-capture
# and late windows go missing.
discovery::engine::flood_admission_tests::privileged_profile_system_flood_shortlived_exact_per_window
# T8 twin fullness control: the identical phase-1 arming with an empty
# request map admits the same head with zero loss, proving the twin's
# refusal pins the full blocked map rather than the head. Expected
# green on the fixed lane-A runtime (the pre-twin shape converges to
# admitted-head under any working fix).
discovery::engine::pressure_native_tests::pressure_live256_unparked_head_control_admits
# T8 live256 episodes, re-run green by hand at the fixed tip (waiter-
# driven eviction converges the settle): the genuine 257-EXEC episode
# admits its late head, and the all-blocked twin refuses exactly once.
# Both are cgroup-scoped (the 257 cell's pattern), so unrelated host
# EXECs never enter the burst batch; the ambient gates stay as
# scope-leak detectors, not quiet-window lotteries.
discovery::engine::pressure_native_tests::pressure_live256_genuine_episode_admits_late_then_head
discovery::engine::pressure_native_tests::pressure_live256_all_blocked_twin_refuses_once
# T8 scope-sensitivity probe: out-of-scope EXECs never enter a
# cgroup-scoped batch while an in-scope non-owned EXEC is still
# flagged by the ambient gate (fast sleeper stimulus; pins the
# scope-leak detector's sensitivity for the cgroup-scoped episodes).
discovery::engine::pressure_native_tests::cgroup_scope_probe_flags_in_scope_ambient_only
# T8 FIRST live control: quiet window arms nothing, then a 3-child owned
# probe spends exactly tickets 1..=3 with zero loss (short; needs root,
# host vmlinux BTF, gcc-built fixtures, and a quiet window — any ambient
# EXEC refuses the cell, so run it on a controlled host).
discovery::engine::pressure_native_tests::pressure_live_ticket_spend_control_refuses_ambient
# Busy machine: hooks skipped while additions were closed are attached later,
# exits past the exit ledger's bound and a storm of unrelated short-lived
# processes leave no gap.
discovery::engine::pressure_native_tests::busy_host_load_during_closed_additions_is_hooked_later
discovery::engine::pressure_native_tests::busy_host_exits_past_the_ledger_bound_leave_no_gap
discovery::engine::pressure_native_tests::busy_host_storm_of_unrelated_processes_leaves_no_gap
discovery::engine::pressure_native_tests::busy_host_provider_process_that_dies_mid_scan_is_never_silent
# life-1 (OD34 cell 3.6, loader half): 257 genuine provider loads in an
# owned cgroup overflow the 256 view slots, so the 257th strands at the
# view gate (views gate loader arms one to one and the loader refusal
# cannot fire here); the cell asserts the named view-capacity gap, nothing
# silently dropped, and no loader refusal. Cgroup-scoped so no ambient
# shares the slots (the boundary is forced, not host luck). Expected
# ~2-4 min (bounded ~7 min on a loaded host), 257 sleeping children,
# needs a writable cgroup v2 hierarchy.
discovery::engine::pressure_native_tests::pressure_257_provider_loads_name_the_view_capacity_gap
discovery::engine::publication_tests::broad_p11kit_admission_arithmetic
discovery::inventory_workload::tests::privileged_inventory_attach_projection_n4097
discovery::inventory_workload::tests::privileged_inventory_attach_projection_n6530
discovery::inventory_workload::tests::privileged_inventory_attach_projection_n8192
# Pause exec-wrapper cells: run --pause auto/never through env, sh -c exec,
# a forking sh wrapper and a preload-then-exec wrapper with a SoftHSM
# workload (root, BPF, SoftHSM, pkcs11-tool); each wrapper run compares
# against the direct run's exact call count or neutral lattice. The
# default-flags cell pins the omitted --pause default end to end on a
# fast child, with a never twin. The SIGINT-during-hold cell stops a
# default preload-and-sleep run mid-hold: the run still writes its report.
discovery::pause::tests::privileged_pause_auto_env_wrapper_matches_direct_count_lp64
discovery::pause::tests::privileged_pause_auto_preloaded_exec_matches_direct_count_lp64
discovery::pause::tests::privileged_pause_auto_shexec_wrapper_matches_direct_count_lp64
discovery::pause::tests::privileged_pause_auto_shfork_wrapper_reports_honest_gap_lp64
discovery::pause::tests::privileged_pause_never_env_wrapper_publishes_neutral_lattice_lp64
discovery::pause::tests::privileged_pause_default_flags_count_fast_child_exact_lp64
discovery::pause::tests::privileged_pause_hook_wins_inside_a_rearm_lp64
discovery::pause::tests::privileged_pause_hook_wins_inside_a_removal_lp64
discovery::pause::tests::privileged_pause_late_first_cycle_still_shows_a_later_provider_lp64
discovery::pause::tests::privileged_pause_late_stop_is_released_lp64
discovery::pause::tests::privileged_pause_lost_key_still_shows_a_later_provider_lp64
discovery::pause::tests::privileged_pause_provider_loaded_before_the_hook_returns_is_shown_lp64
discovery::pause::tests::privileged_pause_short_proxy_calls_are_all_counted_lp64
discovery::pause::tests::privileged_pause_sigint_during_hold_still_writes_report_lp64
# Short-lived naming cell: one pkcs11-tool run under inventory --system
# must NAME the tool (its EXEC-joined pair resolved to the exact path,
# not just its pid) in modules[].unbound_use.executables and on the
# concise unidentified line (root, BPF, SoftHSM, pkcs11-tool; a holder
# keeps the module mapped; about 1-4 min with retries).
discovery::unbound_exe::tests::privileged_shortlived_tool_run_names_its_executable
# The executable index under a bind mount and a copied-up overlay file (root
# for a private mount namespace, no BPF).
discovery::unbound_exe::tests::privileged_index_holds_the_inode_that_runs_under_mounts_and_overlays
# A hard link broken by overlay copy-up takes no other file's name (root
# for a private mount namespace, no BPF).
discovery::unbound_exe::tests::privileged_broken_overlay_hard_link_takes_no_other_name
# Kernel file-open learning live cells: the fanotify drain reports a
# provider a child process opens, also across a fresh mount namespace;
# a stop under open churn decides the queued tail without loss; a
# backlog past the user-space cap is shed as the named overflow; ignore
# marks filter negatives until the periodic flush; the stop tail decides
# a queued snapshot with the provider last; a stalled arming pass times
# out with no marks left; marks count once per period with a race
# re-check (root, CAP_SYS_ADMIN; seconds).
fanotify::tests::live::learn_live_drain_reports_opened_provider
fanotify::tests::live::learn_live_drain_reports_opened_provider_across_mount_ns
fanotify::tests::live::learn_live_stop_under_open_churn_drains_without_loss
fanotify::tests::live::learn_live_stop_under_rewrite_churn_decides_queued_tail
fanotify::tests::live::learn_live_backlog_past_cap_is_shed_as_named_overflow
fanotify::tests::live::learn_live_ignore_mark_filters_until_flush
fanotify::tests::live::learn_live_final_tail_decides_queued_snapshot
fanotify::tests::drain::learn_live_arming_timeout_flushes_marks_and_closes_dup
fanotify::tests::live::learn_live_ignore_mark_counts_once_and_rechecks_the_race
# D4 file-identity qualifying cells: ext4 inode-reuse confirmation
# parity (own loop ext4 per row) and overlay xino backend parity (own
# loop layers per mode). The copy-up no-re-edge positive runs in the
# overlay campaign below (lane B only), never in the default campaign.
discovery::sweep_attribution::tests::d4_ext4_cells::privileged_d4_ext4_inode_reuse_confirmation_parity
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_d4_overlay_xino_backend_parity
# K1 sweep-side witness cell (own loop overlay per mode, capture watching
# the held provider): fresh-upper joins via the production witness,
# stale-lower keeps the named loss, the no-witness RED run keeps the loss,
# and the only-excluded-anchor install failure takes the same witness
# route (fresh joins, stale and no-witness runs keep the loss).
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_sweep_witness_fresh_joins_stale_refuses
# K1 witness campaign siblings (own loop overlays per mode): the
# budget-exhaustion refusal, the same-key-twice proof, and the K2
# sweep-side no-fallback cell.
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_witness_budget_exhaustion_refuses
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_same_key_twice_proves
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k2_sweep_overlay_no_fallback
# R1 no-route collect cell (own loop overlays per mode, SoftHSM
# provider): collect_system_with_identity twice (Auto, scripted
# no-kernel checks) plus one single-shot collect; fresh-upper joins,
# stale-lower refuses, the shared witness window advances by spent.
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_no_route_collect_system_witness
# A program from before a change of its file and one from after it, over two
# passes with the share of a cgroup pass (own loop overlay mounts).
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_a_pass_over_a_cgroup_tells_a_copy_from_the_file_below
discovery::sweep_attribution::tests::privileged_a_data_only_mapper_of_an_identity_key_is_never_attributed_on_ext4
discovery::sweep_attribution::tests::privileged_an_unmapped_file_whose_inode_is_reused_is_never_attributed_on_ext4
# Tmpfs inode-number uniqueness: the cell mounts its own inode32/inode64
# tmpfs pair, so it needs only root (no btrfs TMPDIR provisioning).
discovery::sweep_attribution::tests::privileged_tmpfs_inode32_refuses_while_inode64_merges
events::runtime_tests::real_retained_consumer_keeps_one_cursor_across_all_drains
events::runtime_tests::real_retained_discovery_consumer_owns_one_exact_map
events::runtime_tests::real_uretprobe_hazard_self_probe_reaches_a_verdict
# Post-setup shed authority: the stored return-probe approval must be
# re-keyed to the post-shed context, so the next attach reuses it
# without re-running the self-probe (whose forked child would count a
# descendant gap). Needs a real shed, so root only.
uretprobe_hazard::tests::privileged_post_setup_shed_rekeys_the_retained_approval_as_root
# Task 6 C5.1 native inventory lane cells (production classic loop over owned
# inventory-ledger workloads; need gcc, softhsm2-util and SoftHSM2 at
# /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; about 5-20 s each): --pid
# stamps + witnessed edge + no foreign caller, --system late dlopen, stop with
# a held call, SIGINT during activation, --system under 100 and 1,000 execs/s
# exec churn (C5.7; about 1-2 min). The churn cell is load-sensitive: its
# zero-loss check at 100 execs/s retries once, and is skipped with a printed
# reason only when both attempts started at load1 above 4 and lost at most 1%
# of the lifecycle records.
inventory::privileged_tests::privileged_native_lane_pid_lp64
inventory::privileged_tests::privileged_native_lane_sigint_during_extend_lp64
inventory::privileged_tests::privileged_native_lane_stop_held_call_unsettled_lp64
inventory::privileged_tests::privileged_native_lane_system_exec_churn_lp64
inventory::privileged_tests::privileged_native_lane_system_late_dlopen_lp64
# Gate-4 provider-info lane: the run's flag threads through the real open
# path into program loads (12 default, 15 requested; about 5 s).
inventory::privileged_tests::privileged_open_native_lane_threads_provider_info_to_program_loads
# Pre-arm live cell (pid scope): the declared proved set attaches through
# the activating extend and the watch reaches armed live (~4 s).
inventory::privileged_tests::privileged_prearm_reaches_armed_pid
# Task 6 C5.1 cell 4: A-then-B — a late second provider instance for a cached
# caller publishes exactly one first count, holds it across idle passes,
# then grows; ledger-exact finals. Prints C51_AB (about 20 s).
inventory::privileged_tests::privileged_native_lane_system_ab_first_count_lp64
# Owned provider retirement: A -> shared A/B -> A unload -> B recovery;
# independent phased call ledger and production diagnostic decisions.
inventory::privileged_tests::privileged_native_lane_pid_provider_retirement_diagnostics_lp64
# Task 6 C5.11: --system over 544 endpoints (8 mapped copies of SoftHSM2)
# retires closed under uprobe-multi (per-offset links may read unsettled);
# under auto on a kernel whose functional probe links uprobe-multi it must
# take it. Prints C511_SCALE (about 10-30 s).
inventory::privileged_tests::privileged_native_lane_system_many_endpoints_lp64
# Task 6 C5.3: the native lane under the interactive dashboard on a pty never
# read for 20 s (same workload needs; about 30 s). A loaded host may declare
# P11SCOPE_TEST_TIME_SCALE (default 1, at most 4, pass it through sudo
# env): it scales only this cell's 100 ms tick-gap bound and its pass
# floor. The runner refuses a value outside 1..4 and records a set one.
inventory::privileged_tests::privileged_native_lane_dashboard_slow_pty_lp64
# R1.4 live joint-finish cell: a real semantic lane over a SoftHSM2 ledger
# target drives the T14 finish driver from begin to Published to WoundDown
# (the M1/M3 arms unit tests cannot build a live machine for). Prints
# JOINT_LIVE lines.
inventory::privileged_tests::privileged_joint_driver_live_finish_begin_poll_wound_down_lp64
# Live re-arm wrapper cell: the running re-arm wrapper takes the live
# machine out of its lane and re-seats it (unit tests cannot build a
# live lane). A fresh machine round-trips with no re-arm, still
# seated, staging no re-arm gap. Prints JOINT_LIVE lines.
inventory::privileged_tests::privileged_joint_rearm_wrapper_roundtrips_live_machine
# R1.6 live Joint root cells: the production classic Session with Joint on
# over the owned live-joint provider workload (needs gcc, softhsm2-util and
# SoftHSM2; each runs its own System-scope capture, a few minutes). First
# birth through a held q1 to q2 and stop; absence and S1Only siblings
# beside a post-attach exec; promotion retiring A before B is admitted.
# Print JOINT_R16 lines.
inventory::privileged_tests::privileged_joint_first_birth_q2_and_stop_lp64
inventory::privileged_tests::privileged_joint_absence_and_s1only_siblings_lp64
# A birth inside the publish transaction moves the pin by one receipt.
inventory::privileged_tests::privileged_joint_publish_pin_tolerates_birth
inventory::privileged_tests::privileged_joint_promotion_a_to_b_lp64
# WP-7 linked stop coverage: the full prep/offset matrix over a linked
# journal session (~3 min, gcc + SoftHSM2); the S3 suite also rows it
# through scripts/ci/stop-races.sh. A live last waiter before stop is
# unreachable (collected ticks resolve waiters same tick); the invariant
# lives in the machine twins named in tests/ignored-tests.json. The
# runner unsets WP7_STOP_PREPS / WP7_STOP_OFFSETS for this cell and
# requires its verdict record to show all 12 cases completed for a pass
# (FULL_MATRIX_TESTS).
inventory::joint_stop_races_privileged_tests::privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64
# Joint init linkage latch: a linked lane latches its producers'
# linkage at init and reads bootstrap before any traffic, an
# unlinked lane stays unlatched and reads journal_unavailable, and
# neither stages a gap. Two short System-scope attaches (about a
# minute); on builds that omit the journal the linked half asserts
# the refusal instead. Prints KEY_OPS_LATCH lines.
inventory::privileged_tests::privileged_joint_init_latches_producer_linkage
# Gated guard-expiry cell: a Finish gates the lane, then a stalled
# waiter set still expires through guard expiry and the finish
# publishes, with the expired waiter staged as a typed unobserved
# outcome. One System-scope capture over the owned live-joint
# workload with the journal pair (about a minute or two). Root BPF
# lane, serial. Prints KEY_OPS_GATEDEXP lines.
inventory::privileged_tests::privileged_joint_gated_guard_expiry_expires_and_publishes
# Linked key-operations cells: the live linked lane pumps discovery, a
# malformed discovery record faults the pump without latching while the
# next audited batch carries the coverage failure (its healthy linked
# control routes normally without one), and the seal generation
# publishes only with the journal pair. Each runs its own
# System-scope capture (about half a minute); on builds that omit the
# journal the linked cells assert the refusal instead. Print KEY_OPS
# lines.
inventory::privileged_tests::privileged_key_operations_linked_lane_pumps_live_discovery
inventory::privileged_tests::privileged_key_operations_live_discovery_fault_refuses_without_latching
inventory::privileged_tests::privileged_key_operations_seal_generation_gated_by_flag
# Sizes lane: on a FULL build the lane seals with key_sizes (the length
# pair loads on this kernel); on a build without the length programs
# the sizes request refuses loudly. One System-scope capture (about
# half a minute); on builds that omit the journal the cell reports
# inapplicable. Prints KEY_SIZES_JOURNAL lines.
inventory::privileged_tests::privileged_key_sizes_journal_seals_with_length_pair
inventory::privileged_tests::privileged_key_operations_linked_fault_fails_coverage_without_latching
inventory::privileged_tests::privileged_key_operations_linked_healthy_routes_without_coverage_failed
# v0.5.0 headline end to end: inventory --system --manifest over a live
# SoftHSM2 ledger workload (gates its dlopen on the observer's pass 0
# publish, strictly post-attach) exits 0 with a populated S1 edge
# (mechanisms and API results) for that workload, plus the
# journal_unavailable S1 marker. Spawns a real observer binary:
# P11SCOPE_E2E_OBSERVER, else the p11scope sibling of the test
# binary. Prints MAN1_E2E lines (about a minute).
inventory::manifest_e2e_tests::privileged_inventory_system_manifest_e2e_softhsm_edges_lp64
# Inventory scale with --manifest: the same headline command over 4,097+
# admitted endpoints (distinct SoftHSM2 copies held mapped plus the
# gated ledger caller) stops finitely with a populated S1 edge for the
# long-running caller and the journal_unavailable marker. Strict on
# edges (no route-loss fallback). P11SCOPE_SCALE2_TARGET raises the
# target up to 8192 for the full-scale run. Prints SCALE2_E2E lines
# (a few minutes).
inventory::manifest_e2e_tests::privileged_inventory_system_manifest_scale4097_softsm_edges_lp64
# Inventory scale twin without --prearm-module: the same 4,097+
# fixture, so the late ledger provider faces churn un-prearmed
# (KI-17). Accepts an attached S1 edge or a named late-attach gap
# and refuses silence. Prints SCALE2_E2E lines (a few minutes).
inventory::manifest_e2e_tests::privileged_inventory_system_manifest_scale4097_lateprovider_lp64
# MT per-key accounting: inventory --pid --capture native
# --key-operations --manifest over 8 threads x 50 C_Sign calls in
# one process attributes every sign to a key row or to a named MT
# race bucket (key_join_lost, unbound): rows plus unknown equal
# the LEDGER exactly. A build without the journal pins the
# journal_unavailable refusal. Prints MTKEY lines (about a minute).
inventory::manifest_e2e_tests::privileged_inventory_pid_key_operations_mt_sign_rows_exact
# Key-sizes live positive plus its off twin: inventory --pid
# --capture native --key-operations [--key-sizes] --manifest over
# 1 thread x 3 RSA-2048 mt_sign signs. Real journal BPF (no
# hand-built wire records) through to inferred_size RSA-2048 from
# sign_output evidence; the twin reports the same rows with no
# sizes. Prints KEYSIZE / KEYSIZE_OFF lines (about a minute each).
inventory::manifest_e2e_tests::privileged_inventory_pid_key_sizes_live_sign_reports_size
inventory::manifest_e2e_tests::privileged_inventory_pid_key_sizes_off_live_sign_reports_no_size
# Attach-after-start key rows without a manifest from a mount namespace
# with no kernel config of its own (the release-image layout): the host
# config is read through the init task's root. A SoftHSM mt_sign
# workload starts first; RSA-2048 sign rows must populate. Prints
# KEYOPS_NOCONFIG lines (about two minutes: the gate opens after the seal).
inventory::manifest_e2e_tests::privileged_inventory_pid_key_operations_attach_after_start_without_own_kernel_config
# Owner's busy desktop: --system key operations without a manifest while
# short-lived loaders keep fresh provider copies arriving and leaving; the
# stayed provider must seat the seal and the stable workload's rows must
# populate. Prints KEYOPS_CHURN lines (about two minutes).
inventory::manifest_e2e_tests::privileged_inventory_system_key_operations_seat_through_provider_churn
# Three libraries in use; one is rewritten and one deleted while key tracking
# loads. The rewritten one is named, the others are tracked in full. Prints a
# KEYOPS_REWRITTEN line (about two minutes).
inventory::manifest_e2e_tests::privileged_inventory_key_tracking_starts_without_a_library_rewritten_meanwhile
# A signer that runs all the time and forty short tools beside it: the tools end
# before they can be followed, and every signature of the signer stays in its one
# key row. Prints SHORT_TOOLS lines (about a minute).
inventory::manifest_e2e_tests::privileged_inventory_system_short_tools_leave_the_signers_key_row_whole
# Key-sizes Task 4 privacy canary: the same live shape over a
# sentinel-guarded sign+verify workload (64-byte K3YS1Z3CANARY! guards
# beside the S length cell and the V buffers). The marker must appear
# in none of the JSON report, the event log or the observer log, while
# both RSA-2048 sizes publish. Prints KEYCANARY lines (about a minute).
inventory::manifest_e2e_tests::privileged_inventory_pid_key_sizes_canary_no_payload_leak
# v0.7.1 admission/counting regression cells: each spawns the real
# observer (P11SCOPE_E2E_OBSERVER, else the p11scope sibling), drives a
# deterministic workload with exact expected counts, and asserts counted
# == driver with zero unnamed loss (about 3-5 min each): (a) 2-way
# 1 GiB kill bursts plus an exact poll control, (b) a 2-way newcomer flood
# with loader churn, (c) a 1/s inventory short-lived stream, (d) flood
# children alternating two views of one provider file on a private ext4
# loop mount. Prints R071A/B/C/D lines.
regress071_privileged_tests::privileged_profile_system_bigchild_kills_exact_lp64
regress071_privileged_tests::privileged_profile_system_newcomer_flood_exact_lp64
regress071_privileged_tests::privileged_inventory_system_shortlived_stream_exact_lp64
regress071_privileged_tests::privileged_profile_system_bind_mount_two_view_exact_lp64
# Reload-disclosure cells: installed inventory captures over the owned
# fixture pair. The churn run publishes the disclosure naming the
# churned identity with exact counts; the clean control omits the key
# while both instance rows stay live. Each runs its own capture
# (about a minute); prints B17_LEG2 lines.
inventory_present::reload_disclosure_privileged_tests::privileged_inventory_reload_disclosure_lists_churned_identity
inventory_present::reload_disclosure_privileged_tests::privileged_inventory_reload_disclosure_omits_key_without_churn
# Faults forced on a running capture, judged against what really happened
# (src/forced_cells.rs). Under a minute each.
forced_cells::moving_mapping::privileged_forced_moving_mapping_is_hooked_soon_after_it_stops
forced_cells::file_change::privileged_forced_file_change_keeps_the_program_named
forced_cells::file_change::privileged_forced_stop_after_a_file_change_counts_every_call
forced_cells::file_change::privileged_forced_rewrite_in_an_idle_trace_takes_the_hooks_off
forced_cells::burst_at_end::privileged_forced_burst_at_the_end_is_counted_in_the_programs_row
# Typed counter readers: real anonymous native maps, with no program load,
# attach, external workload or opt-in object build required.
metrics::counter_reader::tests::counter_reader_native_maps_match_all_modes
metrics::counter_reader::tests::counter_reader_requires_exact_maps_and_health
metrics::counter_reader::tests::loss_tests::counter_native_health_loss_matrix_keeps_rows_through_acquire
# Revived fixture-free skips: the punch-hole renewal cell (needs a
# punch-hole-capable runner TMPDIR), the bank-mode object load cell
# (embedded counter objects, no fixture), and the owned-child
# counter run cell (the runner provides CARGO_TARGET_TMPDIR).
attach::instance_tests::privileged_instance_cross_process_punch_hole_renews
attach::counter_banks::tests::counter_bank_mode_objects_load_lp64
metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64
# Revived counter-bank cells: the runner builds
# tests/fixtures/counter-banks.c and counter-bank-growth.c with cc
# and points P11SCOPE_COUNTER_BANK/GROWTH_FIXTURE_PROVIDER/WORKLOAD
# at them. Session append legs, 511/512 boundary and 8192
# population cells (Singles and Multi), RV loss cells,
# engine-driven growth, the nofile twins, live/terminal collection,
# stop estimates, CLI-shaped captures and selected-detail controls.
metrics::counter_reader::tests::counter_bank_session_old_return_survives_append_lp64
metrics::counter_reader::tests::counter_bank_session_timing_old_return_survives_append_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_timestamps_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_latency_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_timestamps_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_latency_growth_multi_lp64
metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_lp64
metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64
metrics::counter_reader::tests::counter_engine_stages_first_512_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_over_ceiling_refuses_atomically_lp64
metrics::counter_reader::tests::counter_engine_growth_cgroup_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_system_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_timestamps_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_latency_multi_lp64
metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64
metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64
metrics::counter_reader::tests::counter_collection_reads_live_and_terminal_lp64
metrics::counter_reader::tests::counter_singles_stop_prints_detach_estimate_lp64
metrics::counter_reader::tests::counter_multi_stop_prints_no_detach_estimate_lp64
metrics::counter_reader::tests::counter_singles_stop_second_signal_abandons_lp64
metrics::counter_reader::tests::counter_cli_profile_counts_matches_workload_ledger_lp64
metrics::counter_reader::tests::counter_cli_profile_timestamps_matches_workload_ledger_lp64
metrics::counter_reader::tests::counter_cli_profile_latency_matches_workload_ledger_lp64
metrics::counter_reader::tests::selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64
# Counter CLI and K0 selected-detail live cells over owned cc-built
# growth fixtures: the counts CLI cell (exact workload-ledger numbers,
# no selection), the K0 CLI cell (live-plan resolution plus the exact
# aggregate), and the six SoftHSM ledger cells (exact C_Sign detail,
# the exec-in-window negative, the owned-run positive, the two
# exit-in-window cells: owned run without --hold and a --pid target
# that ends before the duration, and the gate-less short owned run
# whose detail must match the main report). Root on a
# Multi-capable kernel; the ledger cells also need gcc, softhsm2-util,
# SoftHSM2 and an observer binary (P11SCOPE_E2E_OBSERVER or the
# p11scope sibling).
metrics::k0_live_cells::k0_live_detail_matches_ledger_counts_lp64
metrics::k0_live_cells::k0_live_exec_voids_detail_counts_lp64
metrics::k0_live_cells::k0_live_run_detail_matches_ledger_counts_lp64
metrics::k0_live_cells::k0_live_run_exit_in_window_counts_lp64
metrics::k0_live_cells::k0_live_pid_exit_in_window_counts_lp64
metrics::k0_live_cells::k0_live_run_gateless_exit_matches_main_counts_lp64
metrics::counter_reader::tests::selected_detail_system_scope_refuses_live_plan_lp64
# Pre-arm witness cells (P2-7 behavior cells plus the object/start/finalize
# live cells): each loads the short-lived witness on a Multi-capable
# kernel as root and needs no provider install. Seconds each.
attach::prearm_witness::prearm_witness_tests::privileged_map_and_call_after_finalize_is_clean
attach::prearm_witness::prearm_witness_tests::privileged_observer_self_map_during_startup_is_clean
attach::prearm_witness::prearm_witness_tests::privileged_readonly_mapped_before_start_is_found
attach::prearm_witness::prearm_witness_tests::privileged_mprotect_dance_before_finalize_is_found
attach::prearm_witness::prearm_witness_tests::privileged_map_unmap_inside_window_is_latched
attach::prearm_witness::prearm_witness_tests::privileged_zombie_leader_holding_file_is_found
attach::prearm_witness::prearm_witness_tests::privileged_held_teardown_is_pending
attach::prearm_witness::prearm_witness_tests::privileged_exec_departure_under_holder_is_pending
attach::prearm_witness::prearm_witness_tests::privileged_cgroup_member_migrated_out_is_migration
attach::prearm_witness::prearm_witness_tests::privileged_nested_pidns_observer_is_unavailable
attach::prearm_witness::prearm_witness_tests::privileged_walk_scale_completes
attach::prearm_witness::tests::privileged_prearm_witness_loads_and_attaches
attach::prearm_witness::tests::privileged_cgroup_id_matches_kernfs_id
attach::prearm_witness::tests::privileged_start_activates_on_host
attach::prearm_witness::tests::privileged_finalize_clears_clean_start
attach::prearm_witness::tests::privileged_finalize_settles_under_churn
attach::member_stop::tests::privileged_an_open_file_stays_the_same_for_the_kernel_after_a_touch
attach::member_stop::tests::privileged_member_stop_stops_members_at_first_exec_map
# Getter-only manifests: a fully static program (no dynamic PKCS#11
# export) embeds a provider; scripts/p11scope-manifest.py names only its
# getters, and profile --pid --manifest counts every table call exactly,
# named, including a call reached through both getters' tables (counted
# once); calls made right after the getter returns must name the attach
# window instead of reading exact. Builds the fixture with `cc -static`
# (libc.a: libc6-dev on Debian/Ubuntu, glibc-static on Fedora; a host
# without it gets a prebuilt copy via P11SCOPE_GETTER_STATIC_APP, else the
# cell fails naming libc.a); spawns the observer (P11SCOPE_E2E_OBSERVER,
# else the test binary's p11scope sibling). One cell takes the helper's
# default output (all three getters); one builds the program dynamically
# (still exporting nothing) and captures it with profile --cgroup in a
# scratch cgroup v2 leaf, where its loader arms for the getters. One
# starts the program's table fetch before the capture (the memory scan of
# the program object must count it exactly), and one has a `run` child
# dlopen the provider as a shared object after the capture started.
manifest_getter_privileged_tests::privileged_default_getter_manifest_counts_static_program_exactly
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_dynamic_program_under_cgroup_exactly
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_later_dlopen_in_a_run_child
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_later_dlopen_under_a_named_pid
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_program_that_fetched_before_the_capture
manifest_getter_privileged_tests::privileged_getter_only_manifest_both_getters_counts_static_program_exactly
manifest_getter_privileged_tests::privileged_getter_only_manifest_calls_inside_the_attach_window_are_disclosed
manifest_getter_privileged_tests::privileged_getter_only_manifest_function_list_counts_static_program_exactly
# Default-run table learning: sequential short-lived workers over a
# getter-only provider (hidden table functions, the kryoptic shape)
# must have their table calls counted without a manifest.
run_learned_tables_privileged_tests::privileged_run_default_learns_tables_for_a_getter_only_provider
run_learned_tables_privileged_tests::privileged_run_counts_the_first_process_that_loads_a_provider
# sudo -o ownership: reports created in an invoker-owned directory are
# handed to SUDO_UID:SUDO_GID (0600); elsewhere they stay root-owned.
output::tests::privileged_sudo_output_reports_are_owned_by_the_invoker
# Owned-child home restoration: a sudo-shaped drop to nobody carries the
# passwd HOME/USER into the exec'd environment (needs only root and the
# nobody account, no BPF).
run::tests::privileged_spawned_child_home_matches_the_target_passwd_row
# Startup-stop seam: with SIGINT inherited ignored, a stop landing in
# the host probe is recorded and refused after discovery with the
# typed startup interrupt, leaving no orphan temp; needs BPF for the
# return-probe admission self-probe.
run::tests::startup_stop_in_host_window_refuses_and_leaves_no_temp
# Run-owned cgroup placement: creating a subgroup, moving a child into it
# and proving the landing (needs only root and a cgroup v2 mount, no BPF).
scope::tests::privileged_run_cgroup_place_moves_a_real_child
# Run-owned cgroup nesting: the subgroup is created under the observer's
# own cgroup, never at the filesystem root (same prerequisites, no BPF).
scope::tests::privileged_run_cgroup_create_under_observer_stays_nested
# Chrooted-target scans: a self-chrooting child keeps host-absolute maps
# paths (the avahi-daemon shape); same-namespace mappings resolve via the
# gated host-root fallback, while a foreign mount namespace refuses that
# fallback and examines via the proven map_files join instead (needs only
# root, no BPF).
discovery::scan::tests::privileged_chrooted_process_scan_resolves_host_mappings
discovery::scan::tests::privileged_foreign_mount_namespace_scan_collapses_unopenable_objects
# Jailed-view pin: the same chroot-plus-fresh-namespace shape at the pin
# stage — a view that cannot open its root reopens the VMA's own map_files
# link and merges with its proven sibling instead of rejecting the whole
# raw-key group (needs only root, no BPF).
discovery::identity::tests::privileged_jailed_view_pins_through_map_files_without_poisoning_its_group
# Clone-mount tmpfs uniqueness: a file opened through a mount-namespace
# clone mount keeps unique inodes through the shared superblock's
# observer row, so its pin matches itself and merges; a genuinely
# foreign superblock still fails closed (needs only root, no BPF).
discovery::identity::tests::privileged_clone_mount_tmpfs_file_keeps_unique_inodes
# Joint seal cells across stop: a seal take held pending while the
# capture stops falls back with named loss (pending), and the shed
# twin publishes with named loss (needs root, a linked journal
# session and the live-joint fixtures).
inventory::joint_stop_races_privileged_tests::privileged_joint_seal_pending_across_stop_falls_back_live_lp64
inventory::joint_stop_races_privileged_tests::privileged_joint_seal_shed_across_stop_falls_back_live_lp64
)

# Counter-fixture membership: the DEFAULT_TESTS members that need the
# runner-built P11SCOPE_COUNTER_*_FIXTURE_* inputs (not a campaign list:
# every member also runs as a default cell). The runner builds the
# fixtures when any member is selected, points the variables at them for
# exactly these cells, and SKIPs them (with a reason) when cc is missing.
COUNTER_FIXTURE_TESTS=(
metrics::counter_reader::tests::counter_bank_session_old_return_survives_append_lp64
metrics::counter_reader::tests::counter_bank_session_timing_old_return_survives_append_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_timestamps_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_latency_growth_lp64
metrics::counter_reader::tests::counter_bank_session_boundary_511_512_counts_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_timestamps_growth_multi_lp64
metrics::counter_reader::tests::counter_bank_session_useful_8192_latency_growth_multi_lp64
metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_lp64
metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64
metrics::counter_reader::tests::counter_engine_stages_first_512_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_over_ceiling_refuses_atomically_lp64
metrics::counter_reader::tests::counter_engine_growth_cgroup_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_system_counts_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_timestamps_multi_lp64
metrics::counter_reader::tests::counter_engine_growth_latency_multi_lp64
metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64
metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64
metrics::counter_reader::tests::counter_collection_reads_live_and_terminal_lp64
metrics::counter_reader::tests::counter_singles_stop_prints_detach_estimate_lp64
metrics::counter_reader::tests::counter_multi_stop_prints_no_detach_estimate_lp64
metrics::counter_reader::tests::counter_singles_stop_second_signal_abandons_lp64
metrics::counter_reader::tests::counter_cli_profile_counts_matches_workload_ledger_lp64
metrics::counter_reader::tests::counter_cli_profile_timestamps_matches_workload_ledger_lp64
metrics::counter_reader::tests::counter_cli_profile_latency_matches_workload_ledger_lp64
metrics::counter_reader::tests::selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64
metrics::counter_reader::tests::selected_detail_system_scope_refuses_live_plan_lp64
)

# Wrap-fixture membership: the LONG_TESTS members that need the
# runner-built P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR inputs (not a
# campaign list: every member also runs as a long cell). The runner
# builds the fixtures when any member is selected and no directory is
# already set, points the variable at them for exactly these cells,
# and SKIPs them (with a reason) when cc or python3 is missing.
WRAP_FIXTURE_TESTS=(
inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_pid_diagnostics_wrap_and_primary_parity_lp64
inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_system_diagnostics_wrap_and_primary_parity_lp64
)

# Owned-child-tmpdir membership: cells whose privilege-dropped `run`
# child must read or write files the test stages (the runner points
# CARGO_TARGET_TMPDIR at an invoker-owned dir under OUTDIR for exactly
# these cells). Not a campaign list: every member also runs as a
# default cell.
OWNED_CHILD_TMP_TESTS=(
metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_later_dlopen_in_a_run_child
discovery::pause::tests::privileged_pause_late_first_cycle_still_shows_a_later_provider_lp64
discovery::pause::tests::privileged_pause_lost_key_still_shows_a_later_provider_lp64
discovery::pause::tests::privileged_pause_provider_loaded_before_the_hook_returns_is_shown_lp64
)

# Static-getter membership: the getter cells that link the fixture with
# `cc -static` (libc.a). The runner forwards an already-set
# P11SCOPE_GETTER_STATIC_APP (a controller-delivered prebuilt for hosts
# without libc.a) to exactly these cells and refuses when it names no
# file; unset, the cells build the fixture in-test as before. Not a
# campaign list: every member also runs as a default cell.
GETTER_STATIC_TESTS=(
manifest_getter_privileged_tests::privileged_default_getter_manifest_counts_static_program_exactly
manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_program_that_fetched_before_the_capture
manifest_getter_privileged_tests::privileged_getter_only_manifest_both_getters_counts_static_program_exactly
manifest_getter_privileged_tests::privileged_getter_only_manifest_calls_inside_the_attach_window_are_disclosed
manifest_getter_privileged_tests::privileged_getter_only_manifest_function_list_counts_static_program_exactly
)

# Full-matrix membership: the cells whose qualification requires every
# matrix case (not a campaign list: every member also runs as a
# default cell). The runner unsets the cell's narrowing
# selectors for exactly these cells and judges their logs with the
# shared fail-closed validator scripts/ci/joint_stop_verdict.py (exit
# status, strict terminal summary and the cell's one verdict record:
# all 12 cases of the full selection completed), so inherited
# WP7_STOP_PREPS / WP7_STOP_OFFSETS narrowing, a malformed summary or a
# contradictory record can never qualify as the full matrix. Direct libtest runs keep narrowing for
# exploration.
FULL_MATRIX_TESTS=(
inventory::joint_stop_races_privileged_tests::privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64
)

# Feature-alternative load gates: exactly one exists per binary. Default
# builds carry the FULL refusal classifier; stub-object-attributes builds
# carry the stubbed load pin. The drift check tolerates a curated-but-absent
# member only when its complement is present in the binary; run mode
# executes whichever member the binary has, as a default-campaign cell.
ALTERNATIVE_TESTS=(
attach::tests::full_root_load_refusal_is_classified
attach::tests::stubbed_roots_load
)

# Long campaign cells: run only with --include-long.
LONG_TESTS=(
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n8192_boundary_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_multi_n8192_prefix_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_multi_n20480_default_lp64
attach::inventory::activation::privileged_tests::privileged_inventory_multi_n8193_refuses_lp64
# G21 default-ring wrap needs 266 changing observed rounds per leg (532 per
# two-leg cell; 260 counted + 4 shared + fence + proof per leg, 264 without
# fence/proof; ~12 min pid / ~27 min system per cell at declared 250ms pid /
# 50ms system cadence) and the
# controller-verified prebuilt32-body fixture. Required acceptance is
# scheduled explicitly, outside the default short lane.
inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_pid_diagnostics_wrap_and_primary_parity_lp64
# G21 cell 3: the same paired schedule under unfiltered system capture
# (same fixture/seam, owned-caller validators, strict off/on parity).
inventory::privileged_tests::operator_diagnostics_wrap::privileged_native_lane_system_diagnostics_wrap_and_primary_parity_lp64
# life-1 (OD34 cell 3.6, image half): 262,145 genuine process births spend
# the 262,144 image tickets; births past the budget are counted identity
# refusals. Expected ~2-6 min, live 8 children, bounded 10 min, quiet host.
discovery::engine::pressure_native_tests::image_quota_262145_births_are_counted_identity_refusals
)

# Seconds the longer cells of the default campaign took on 2026-12-24 (Linux 7.3.4, 5 CPUs), as
# "seconds name": every cell over 45 s. --quick leaves out those over 60 s and says on the last
# line how many were NOT run; without it nothing is left out. The same numbers set the limit of
# each cell: four times the measured time and at least 3 minutes. A default cell not listed here
# took 45 s or less, so its limit is 3 minutes. A cell outside the default campaign was not
# measured and gets one hour.
MEASURED_CELLS=(
    "548 metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_timestamps_lp64"
    "546 regress071_privileged_tests::privileged_profile_system_bind_mount_two_view_exact_lp64"
    "519 metrics::counter_reader::tests::loss_tests::counter_bank_session_rv_exhaustion_keeps_counting_lp64"
    "501 metrics::counter_reader::tests::counter_bank_session_useful_8192_counts_growth_lp64"
    "458 metrics::counter_reader::tests::counter_singles_stop_prints_detach_estimate_lp64"
    "275 regress071_privileged_tests::privileged_profile_system_bigchild_kills_exact_lp64"
    "275 regress071_privileged_tests::privileged_profile_system_newcomer_flood_exact_lp64"
    "235 regress071_privileged_tests::privileged_inventory_system_shortlived_stream_exact_lp64"
    "184 metrics::counter_reader::tests::counter_singles_stop_second_signal_abandons_lp64"
    "155 metrics::k0_live_cells::k0_live_exec_voids_detail_counts_lp64"
    "152 attach::inventory::activation::privileged_tests::privileged_detailed_2112_stop_publishes_before_cleanup"
    "149 attach::inventory::activation::privileged_tests::privileged_task4_detailed_2112_lp64"
    "147 attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2049_lp64"
    "146 attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2048_lp64"
    "140 attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_nonleader_exec"
    "135 discovery::engine::pressure_native_tests::pressure_live256_genuine_episode_admits_late_then_head"
    "128 inventory::joint_stop_races_privileged_tests::privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64"
    "127 attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_worker_exit"
    "127 discovery::engine::flood_admission_tests::privileged_profile_system_flood_shortlived_exact_per_window"
    "126 manifest_getter_privileged_tests::privileged_getter_manifest_counts_a_dynamic_program_under_cgroup_exactly"
    "121 inventory::manifest_e2e_tests::privileged_inventory_pid_key_operations_attach_after_start_without_own_kernel_config"
    "112 attach::inventory::activation::privileged_tests::privileged_task4_inventory_2112_lp64"
    "109 attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64"
    "109 attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2049_lp64"
    "109 discovery::engine::pressure_native_tests::pressure_live256_unparked_head_control_admits"
    "94 discovery::engine::pressure_native_tests::pressure_live256_all_blocked_twin_refuses_once"
    "93 inventory::manifest_e2e_tests::privileged_inventory_system_short_tools_leave_the_signers_key_row_whole"
    "92 inventory::manifest_e2e_tests::privileged_inventory_system_key_operations_seat_through_provider_churn"
    "92 inventory::manifest_e2e_tests::privileged_inventory_key_tracking_starts_without_a_library_rewritten_meanwhile"
    "64 metrics::k0_live_cells::k0_live_detail_matches_ledger_counts_lp64"
    "64 metrics::k0_live_cells::k0_live_run_detail_matches_ledger_counts_lp64"
    "61 inventory::manifest_e2e_tests::privileged_inventory_pid_key_sizes_canary_no_payload_leak"
    "60 discovery::unbound_exe::tests::privileged_shortlived_tool_run_names_its_executable"
    "53 attach::inventory::activation::privileged_tests::privileged_t7_inventory_n1024_lp64"
    "47 inventory::privileged_tests::privileged_native_lane_system_exec_churn_lp64"
)
CELL_LIMIT_MIN=180
CELL_LIMIT_UNMEASURED=3600

# Static skips: external prerequisites or explicitly deferred build cells.
SKIP_TESTS=(
attach::instance_tests::privileged_instance_small_state_lru_eviction_never_joins
attach::inventory::activation::privileged_tests::privileged_inventory_retirement_controlled_churn
discovery::engine::tests::lifecycle_manifest_helper_entrypoint
discovery::identity::tests::count_manifest_actual_full_copy_and_tail_fit_the_cached_read_allowance
discovery::identity::file_proof::tests::time_from_a_change_to_the_answer
discovery::identity::tests::map_files_name_timing_per_thousand
discovery::scan::tests::maps_reuse_timing_per_thousand_reads
discovery::scan::tests::privileged_cross_device_same_inode_alias_is_refused_on_scan_path
process::tests::pidfd_denial::pidfd_denial_helper
run::root_fence_runtime::actual_original_exit_delayed_first_admission_retires_pending
discovery::sweep_attribution::tests::d4_thread_mapping_helper
discovery::sweep_attribution::tests::d4_clone_without_files_mapping_helper
discovery::sweep_attribution::tests::d4_zombie_single_survivor_mapping_helper
attach::prearm_witness::prearm_witness_tests::witness_fixture_entrypoint
attach::tests::bpf_loop_probe_reports_helper_presence_on_live_kernel
# Historical/private opt-in counter refusals; never current host positives.
attach::counter_banks::tests::counter_preparation_refuses_without_bpf_loop_on_old_kernels
metrics::counter_reader::tests::counter_bank_session_verifier_complexity_refuses_clean_lp64
# Unprivileged system-population graph sizing: memory, drain and release
# are hard gates, the stop time is measured and disclosed (R-40).
discovery::engine::tests::collected_graph_peak_fits_pool_at_system_scale
# Unprivileged searches for calls given to the wrong run of a library: they
# take minutes, a short form of the first is in every ordinary run.
s2s3_tests::many_random_courses_give_no_call_to_another_run
s2s3_tests::no_order_of_two_ends_and_two_starts_gives_a_call_to_another_run
# The kernel skips a hook only when a program start interrupts one in
# progress, so these two need a kernel booted with full preemption.
forced_cells::skipped_hook::privileged_forced_skipped_program_change_hook_does_not_end_the_recording
forced_cells::skipped_hook::privileged_forced_skipped_program_change_hook_leaves_a_clean_stop
# Known fault, red until `inventory` counts only the outermost call.
inventory::privileged_tests::privileged_a_call_through_two_places_counts_once
# Known fault R69, red today: a second device number costs rows until one
# watched file keeps one module key (unprivileged world test).
inventory::world::tests::second_device_number_courses
# Known fault R69, red today: one file under two overlay numbers shares its
# endpoints between two admitted modules (unprivileged unit test).
discovery::inventory_attach_set::tests::one_file_under_two_overlay_numbers_keeps_one_module_per_endpoint
)
SKIP_REASONS=(
"needs a P11SCOPE_SMALL_STATE_MAPS=1 libtest build (the default binary fails its build gate by design); run by hand as root from that build with the variable set"
"needs an external barrier controller: P11SCOPE_I3A_RETIREMENT_MODE=worker|synchronous plus a root-owned 0700 CONTROL_DIR, a NONCE, and an external party to write the release file; no in-repo controller exists, so run once per mode by hand (synchronous mode needs lifecycle churn during the hold so the negative control sees isolated ring loss)"
"private helper re-executed by DiscoveryLifecycleFixture with P11SCOPE_TEST_DISCOVERY_PROVIDER/MANIFEST; its own docs say it is not a separate passing test"
"private count-manifest cache helper invoked only by count_manifest_full_and_tail_share_the_scan_inspection_cache with P11SCOPE_COUNT_MANIFEST_FULL/P11SCOPE_COUNT_MANIFEST_TAIL; the ordinary parent builds and validates its inputs, not an independent live cell"
"unprivileged measurement of a 2 MB and a 200 MB file (prints the time, no limit); run by hand with --exact <path> --ignored --nocapture"
"unprivileged C7 A2 timing loop (indicative wall time, no pass/fail bar); not a campaign cell: run by hand with --exact <path> --ignored --test-threads=1 --nocapture, ideally from a --release build"
"unprivileged C7 A2 timing loop (indicative wall time, no pass/fail bar); not a campaign cell: run by hand with --exact <path> --ignored --test-threads=1 --nocapture, ideally from a --release build"
"needs a live root-owned target with two private cross-device mounts (same inode, distinct dev; an overlay lower/merged pair works) plus P11SCOPE_ALIAS_COLLISION_PID/HINT/TARGET/HARDLINK"
"private seccomp helper re-executed by real_pidfd_denial_preserves_proc_identity_without_signal_authority with P11SCOPE_TEST_PIDFD_DENIAL_*; that unprivileged test is its only passing form"
"needs a separately reviewed native stage via P11SCOPE_ROOT_RUNTIME_STAGE (provider.so, driver, provider.json); the test documents no runtime skip"
"private entrypoint re-executed only by the owned live-thread/private-files parity fixture; missing owned configuration fails and this helper never qualifies independently"
"private re-exec entrypoint for the owned literal-clone parity fixture; missing owned configuration fails and this helper never qualifies independently"
"private re-exec entrypoint for the owned single-survivor zombie fixture; missing owning socket/source fails and this helper never qualifies independently"
"private re-exec entrypoint for the P2-7 witness fixture children (P11SCOPE_PW_CHILD modes); missing fixture configuration fails and this helper never qualifies independently"
"live-kernel BPF lane: reports bpf_loop helper presence without asserting it; run exact --ignored as root in an authorized BPF lane"
"pre-5.17 kernel lane: proves preparation refuses cleanly without the bpf_loop helper (passes vacuously on newer hosts); run exact --ignored as root on that kernel lane"
"6.1 E2BIG lane: proves the verifier-budget refusal maps before lifecycle without activating; run exact --ignored as root on the 6.1 verifier-budget host"
"unprivileged system-population graph sizing (4096 pin files plus 16384 native links; memory, drain and release asserts gate, the stop time is measured, not gated); not a campaign cell: run by hand with --exact <path> --ignored --test-threads=1 --nocapture on a host whose hard RLIMIT_NOFILE fits the population"
"unprivileged search over random courses of several threads (minutes); not a campaign cell: run by hand with --exact <path> --ignored"
"unprivileged search over all 420,420 orders of two ends and two starts (minutes); not a campaign cell: run by hand with --exact <path> --ignored"
"needs a kernel booted with preempt=full (hosted runner 2026-12-28: the fault did not come in 8 tries); the CI group of the privileged library tests runs it in a guest with v6.12.111+preempt=full"
"needs a kernel booted with preempt=full (hosted runner 2026-12-28: the fault did not come in 8 tries); the CI group of the privileged library tests runs it in a guest with v6.12.111+preempt=full"
"known fault, red today: inventory counts a call that goes through two places of one function twice, until it counts only the outermost call of a library; run by hand as root"
"known fault R69, red today: a second device number costs rows until one watched file keeps one module key; unprivileged world test, run by hand exact --ignored"
"known fault R69, red today: one file under two overlay numbers shares its endpoints between two admitted modules, so inventory rows lose every call on kernels 6.8+; unprivileged unit test, run by hand exact --ignored"
)

# Btrfs campaign cells: run only with --include-btrfs. Each needs
# TMPDIR on btrfs; the runner loop-mounts one image for the group
# (scripts/ci/prepare-btrfs-tmpdir.sh) and unmounts it afterwards.
BTRFS_TESTS=(
attach::instance_tests::privileged_instance_routing_on_btrfs_tmpdir
discovery::sweep_attribution::tests::privileged_a_btrfs_collision_on_a_data_range_keeps_the_exec_proven_edge
discovery::sweep_attribution::tests::privileged_a_file_swapped_behind_an_identical_line_is_proved_as_the_new_file
discovery::sweep_attribution::tests::privileged_d4_btrfs_subvolume_collision_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_same_line_remap_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_deleted_mapping_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_hardlink_alias_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_bind_alias_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_live_thread_private_files_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_clone_without_files_backend_parity
discovery::sweep_attribution::tests::privileged_d4_btrfs_zombie_leader_single_survivor_backend_parity
discovery::sweep_attribution::tests::d4_zombie_cells::privileged_d4_btrfs_zombie_leader_collision_and_dataonly_twins
discovery::sweep_attribution::tests::d4_zombie_cells::privileged_d4_btrfs_zombie_cold_admission_backend_parity
discovery::sweep_attribution::tests::d4_population_cells::privileged_d4_kernel_positive_population_excludes_anchors
discovery::sweep_attribution::tests::privileged_btrfs_equal_pin_twins_use_their_own_inspections
discovery::sweep_attribution::tests::privileged_btrfs_snapshot_twins_do_not_merge
discovery::unbound_exe::tests::privileged_btrfs_subvolume_collision_resolves_ambiguous
discovery::identity::tests::btrfs_live_two_subvolumes_merge_per_file
inventory::privileged_tests::privileged_identity_kernel_sweep_cell_lp64
inventory::privileged_tests::privileged_identity_kernel_multipass_reuse_lp64
)

# Cells reading the staged two-subvolume pair: the runner creates two
# subvolumes on the btrfs loop mount, copies one ELF seed into each,
# and exports their paths as P11SCOPE_TEST_BTRFS_FILES for these cells
# only. Every member must also be curated in BTRFS_TESTS above, so the
# mount exists and a missing mount SKIPs the cell with a reason.
BTRFS_PAIR_TESTS=(
discovery::identity::tests::btrfs_live_two_subvolumes_merge_per_file
)

# Btrfs TMPDIR provisioning also covers the expected-failure cells listed here,
# so their recorded XFAIL reflects the named gate failure rather than
# a missing-btrfs setup failure. Every member must also be curated in
# EXPECTED_FAILURE_TESTS.
BTRFS_TMPDIR_XFAIL_TESTS=(
)

# Overlay campaign cells: run only with --include-overlay on a lane-B
# host (kernel 6.8+, where the overlay inode is stable). Each mounts
# its own loop ext4 layers plus overlay merges and fails loud off
# lane B, so the runner provisions nothing for them. The xino
# backend-parity cell already runs in the default campaign; the K1
# deep-scan twins and the copy-up no-re-edge positive are curated
# here.
OVERLAY_TESTS=(
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_deep_scan_fresh_upper_joins
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_deep_scan_stale_lower_refuses
discovery::sweep_attribution::tests::d4_overlay_cells::overlay_copy_up_userspace_edge_absent
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_lower_anchor_proves_stale_mapping
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_lower_anchor_refuses_fresh_mapping
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_stale_mapper_joins_proven_lower_file
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_metacopy_stale_mapper_joins_lower
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_second_lower_candidate_wins
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_upper_rewrite_keeps_stale_on_lower
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_copyup_candidate_opens_in_observer_namespace
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_witness_calibration_accepts_xino_overlay_files
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_witness_copyup_between_start_and_pin_refuses_proof
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_witness_pin_without_copyup_keeps_proof
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_witness_calibration_accepts_metacopy_upper
discovery::sweep_attribution::tests::d4_overlay_cells::privileged_a_library_touched_in_a_container_is_one_file_with_the_shared_one
)

# Expected-failure campaign cells: run only with
# --include-expected-failures. A cell records XFAIL (counts as passed)
# only when it fails WITH its signature in the log; any other failure
# records FAIL, so a backend refusal, fixture failure or missing tool
# can never masquerade as the named failure. A cell that passes
# records XPASS and fails the run, so a silent fix or change gets
# noticed. Reasons name the expected failure, signatures are the fixed
# log strings that prove it, and owners name the source file that owns
# the pin; all three stay index-aligned with the tests.
EXPECTED_FAILURE_TESTS=(
discovery::engine::tests::exit_loader_balanced_benign_transaction_needs_no_terminal_truncation
)
XFAIL_REASONS=(
"expected failure: R57 future positive, RED until a provider-free settlement receipt lands (unprivileged, no BPF or root); an unexpected pass un-ignores the cell"
)
XFAIL_SIGNATURES=(
"R57: balanced benign exit-time work needs a strong settlement receipt"
)
XFAIL_OWNERS=(
"src/discovery/engine_tests.rs"
)

# Typed known-failing rows (tests/known-failing.json). They are not part of
# the legacy fixed-string XFAIL group: a failing row is excused only when its
# test writes the exact typed signature sidecar pinned by the ledger. The
# array is empty until the first owner-approved row lands.
KNOWN_FAILING_TYPED_TESTS=(
)

# Wide-Detailed campaign: empty since v0.7.0 made 2,112 slots the default
# profile — the nine load-proof cells run in the default campaign now.
# Kept (with the --wide-detailed-2112 no-op alias) for one release.
WIDE_DETAILED_2112_TESTS=(
# no members: promoted to DEFAULT_TESTS above
)

# Wide-only curation (checker-sized, never executed by itself): the
# DEFAULT_TESTS and LONG_TESTS members that exist only in a
# wide-detailed-2112 binary (cfg wide, no FULL twin). A FULL-512 binary
# (--no-default-features, the journal flavor) must lack exactly these;
# --list and run modes with --full-512 verify that instead of the
# default exact cover. Pinned against the cfg gates by
# tests/python/test_ignored_tests.py; a gate change must update this
# list (17 default + 1 long member, in campaign order).
# shellcheck disable=SC2034  # read by scripts/check-ignored-tests.py, by design
WIDE_ONLY_TESTS=(
attach::inventory::activation::privileged_tests::privileged_detailed_2112_stop_publishes_before_cleanup
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n1024_lp64
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n576_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_2112_lp64
attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_nonleader_exec
attach::inventory::activation::privileged_tests::privileged_task4_highslot_2048_worker_exit
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2048_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n2049_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n511_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_n513_lp64
attach::inventory::activation::privileged_tests::privileged_task4_detailed_physical_identity_controls
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2048_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n2049_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n511_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n512_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_n513_lp64
attach::inventory::activation::privileged_tests::privileged_task4_inventory_physical_identity_controls
attach::inventory::activation::privileged_tests::privileged_t7_inventory_n8192_boundary_lp64
)

# Counter-build curation (checker-enforced, never executed by this
# script): the ignored integration tests that exist only in dedicated
# counter builds. COUNTER_ARTIFACTS_TESTS members run with
# P11SCOPE_COUNTER_ARTIFACTS=1 in their own build with --ignored --exact
# (static object analysis). Selectors are `file:path` like
# INTEGRATION_TESTS. COUNTER_BANK_PROOF_TESTS is empty: the counter bank
# objects are built and embedded by default, its route and mutation cells
# run in the ordinary suite and the BTF/map/program-load cell is curated
# in INTEGRATION_TESTS.
# shellcheck disable=SC2034  # read by scripts/check-ignored-tests.py, by design
COUNTER_BANK_PROOF_TESTS=(
# (none: no ignored test needs a separate counter bank build)
)
# shellcheck disable=SC2034  # read by scripts/check-ignored-tests.py, by design
COUNTER_ARTIFACTS_TESTS=(
tests/object_producer_activation.rs:counter_artifact_modes_have_exact_maps_and_root_work
tests/object_producer_activation.rs:counter_artifact_mutations_are_causally_rejected
)

# Discover btrfs-subvolume curation (checker-enforced, never executed
# by this script): the ignored discover cli twin that needs scratch on
# btrfs. The privileged-btrfs job runs the equivalent
# scripts/ci/discover-btrfs-subvol.sh cell (loop-mounted btrfs, run as
# the runner user because the fence refuses root); the ignored test
# itself runs by hand with --exact --ignored on btrfs scratch.
# shellcheck disable=SC2034  # read by scripts/check-ignored-tests.py, by design
DISCOVER_BTRFS_SUBVOL_TESTS=(
crates/discover/tests/cli.rs:isolation_btrfs_subvolume_outside_the_output_is_denied
)

# Integration-test curation: `tests/<target>.rs:<exact test path>` entries
# for the ignored integration tests (each target builds one binary named
# after the file stem). Verified, never executed, by --list-integration
# against a directory of built test binaries: every entry must resolve to
# exactly one binary and select exactly one ignored test there.
INTEGRATION_TESTS=(
tests/bpf_load_feasibility.rs:per_program_load_times
tests/bpf_load_feasibility.rs:parallel_load_measures_kernel_overlap
tests/bpf_load_feasibility.rs:parallel_load_partial_failure_retains_cleanup_owner
tests/bpf_load_feasibility.rs:resident_service_cost_parts
tests/entry_object_paired.rs:paired_default_and_unsafe_objects_satisfy_the_entry_contract
tests/exec_task_continuity.rs:exec_task_core_shapes_kernel_load_without_attachment
tests/identity_iter_standalone.rs:identity_loader_strict_gate_requires_btf_and_both_programs
tests/identity_iter_standalone.rs:none_btf_load_never_verifies_programs
tests/inventory_identity.rs:d4_btrfs_scan_backends_match_exact_fixture_population
tests/inventory_identity.rs:kernel_identity_positive_cell_rejects_refusal
tests/object_producer_activation.rs:counter_bank_btf_maps_and_programs_load
tests/run_abandon_report.rs:second_sigint_during_teardown_publishes_truthful_report_and_exits_130
tests/prearm_witness_cli.rs:privileged_profile_pid_prearm_clean_exact_counts
tests/prearm_witness_cli.rs:privileged_profile_cgroup_prearm_clean_exact_counts
tests/prearm_witness_cli.rs:privileged_profile_system_prearm_clean_exact_counts
tests/prearm_witness_cli.rs:privileged_profile_system_learned_provider_second_round_catches_oneshots
tests/prearm_witness_cli.rs:privileged_profile_metrics_system_prearm_clean_exact_counts
tests/prearm_witness_cli.rs:privileged_profile_pid_prearm_twin_exact_window
tests/prearm_witness_cli.rs:privileged_trace_system_prearm_clean_exact_counts
tests/prearm_witness_cli.rs:privileged_trace_system_prearm_shared_provider_honest_accounting
tests/prearm_witness_cli.rs:privileged_profile_system_learned_provider_private_mount_is_learned_and_counted
tests/module_only_cli.rs:privileged_profile_pid_module_only_exact_counts
tests/module_only_cli.rs:privileged_profile_pid_module_only_target_exit_ends_capture
tests/module_only_cli.rs:privileged_profile_system_module_only_exact_counts
tests/module_only_cli.rs:privileged_profile_system_module_only_unlisted_zero_records
tests/module_only_cli.rs:privileged_run_module_only_exact_counts
tests/module_only_cli.rs:privileged_every_call_only_getfunctionlist_module_only
tests/module_only_cli.rs:privileged_every_call_only_getfunctionlist_module
tests/module_only_cli.rs:privileged_every_call_only_getfunctionlist_module_prearm
tests/module_only_cli.rs:privileged_every_call_only_getinterface_module_only
tests/module_only_cli.rs:privileged_every_call_only_getinterface_module
tests/module_only_cli.rs:privileged_every_call_only_getinterface_module_prearm
tests/module_only_cli.rs:privileged_every_call_only_getinterfacelist_module_only
tests/module_only_cli.rs:privileged_every_call_only_getinterfacelist_module
tests/module_only_cli.rs:privileged_every_call_only_getinterfacelist_module_prearm
tests/module_only_cli.rs:privileged_every_call_only_nss_names_module_only
tests/module_only_cli.rs:privileged_every_call_only_nss_names_module
tests/module_only_cli.rs:privileged_every_call_only_nss_names_module_prearm
tests/module_only_cli.rs:privileged_every_call_exports_all_module_only
tests/module_only_cli.rs:privileged_every_call_exports_all_module
tests/module_only_cli.rs:privileged_every_call_exports_all_module_prearm
tests/module_only_cli.rs:privileged_every_call_heap_table_module_only
tests/module_only_cli.rs:privileged_every_call_heap_table_module
tests/module_only_cli.rs:privileged_every_call_heap_table_module_prearm
tests/module_only_cli.rs:privileged_every_call_table_into_unlisted_module_only
tests/module_only_cli.rs:privileged_every_call_table_into_unlisted_module
tests/module_only_cli.rs:privileged_every_call_table_into_unlisted_module_prearm
tests/module_only_cli.rs:privileged_every_call_softhsm_module_only
tests/module_only_cli.rs:privileged_every_call_softhsm_module
tests/module_only_cli.rs:privileged_every_call_softhsm_module_prearm
tests/module_only_cli.rs:privileged_every_call_nss_softokn_module_only
tests/module_only_cli.rs:privileged_every_call_nss_softokn_module
tests/module_only_cli.rs:privileged_every_call_nss_softokn_module_prearm
tests/module_only_cli.rs:privileged_every_call_opensc_module_only
tests/module_only_cli.rs:privileged_every_call_opensc_module
tests/module_only_cli.rs:privileged_every_call_opensc_module_prearm
tests/module_only_cli.rs:privileged_every_call_p11_kit_proxy_module_only
tests/module_only_cli.rs:privileged_every_call_p11_kit_proxy_module
tests/module_only_cli.rs:privileged_every_call_p11_kit_proxy_module_prearm
tests/module_only_cli.rs:privileged_every_call_kryoptic_module_only
tests/module_only_cli.rs:privileged_every_call_kryoptic_module
tests/module_only_cli.rs:privileged_every_call_kryoptic_module_prearm
tests/run_tree.rs:privileged_run_tree_shell_wrapper_shows_grandchild_calls
tests/run_tree.rs:privileged_run_tree_double_fork_shows_reparented_calls
tests/run_tree.rs:privileged_run_tree_outliving_child_is_disclosed
tests/run_tree.rs:privileged_run_tree_many_children_land_exact
tests/run_tree.rs:privileged_run_tree_unprearmed_shortlived_descendants_reach_high_coverage
tests/run_tree.rs:privileged_run_tree_unprearmed_shortlived_never_pause_still_learns
tests/run_tree.rs:privileged_run_tree_unprearmed_shortlived_auto_pause_holds_first_mappers
tests/run_tree.rs:privileged_run_tree_unprearmed_shortlived_parallel_never_pause_covers_waves
tests/run_tree.rs:privileged_run_tree_arming_exhaustion_still_stages_and_counts
tests/run_tree.rs:privileged_run_tree_non_member_provider_is_never_staged
tests/run_tree.rs:privileged_run_tree_pause_never_stops_no_child_or_grandchild
tests/run_tree.rs:privileged_run_tree_children_show_mechanisms_and_sessions
tests/run_tree.rs:privileged_run_tree_library_touched_in_a_container_is_counted_on
tests/run_tree.rs:privileged_run_tree_a_list_that_only_a_forked_child_got_is_told
tests/trace_pid_target.rs:privileged_trace_pid_names_target_on_stderr
tests/stop_while_loading.rs:privileged_profile_stopped_while_loading_ends_cleanly
tests/stop_while_loading.rs:privileged_profile_counters_stopped_while_loading_ends_cleanly
tests/stop_while_loading.rs:privileged_run_stopped_while_loading_never_starts_the_command
)

usage() {
    cat <<EOF
usage: $PROG LIB_TEST_BINARY OUTDIR [--include-long] [--include-btrfs]
           [--include-overlay] [--include-expected-failures] [--full-512]
           [--quick]
           [--exact-selectors] [SELECTOR...]
       $PROG LIB_TEST_BINARY OUTDIR --wide-detailed-2112 [SELECTOR...]
       $PROG --list LIB_TEST_BINARY
       $PROG --list --wide-detailed-2112 LIB_TEST_BINARY
       $PROG --list --full-512 LIB_TEST_BINARY
       $PROG --list-integration TEST_BINARY_DIR
       $PROG --help

Run the curated privileged (ignored) p11scope lib tests, one at a time.
SELECTORs are literal substrings matched against full test paths; a test
runs when any SELECTOR matches (no SELECTOR runs the whole campaign).
With --exact-selectors each SELECTOR must equal a full test path: a
prefix selector never runs an unlisted sibling, so sharded runs that
pass curated full names cannot double-run a cell.
--include-long additionally runs the long campaign cells.
--include-btrfs additionally runs the btrfs campaign cells (the runner
loop-mounts a btrfs image for them).
--include-overlay additionally runs the overlay campaign cells (the
K1 deep-scan twins, which mount their own loop overlays; lane B only).
--include-expected-failures additionally runs the known-failing
reproducers with inverted judging (failures record XFAIL, passes fail
the run as XPASS).
--quick leaves out the slow cells (measured at over 60 s each) and ends with
their number as NOT run; nothing else changes.
--wide-detailed-2112 is accepted as a no-op alias: 2,112 slots are the
default profile since v0.7.0, so the wide-Detailed cells run in the
default campaign. Kept for one release.
--full-512 verifies a FULL-512 binary (--no-default-features, the
journal flavor): the wide-only cells must be absent, every other
curated cell present, and no uncurated ignored test may exist. A
binary that contains a wide-only cell is refused, never graded.
--list prints the curated default, long, skipped-with-reason, btrfs,
overlay, and expected-failure lists and verifies them against
the binary, without running anything. With --full-512 it prints and
verifies only the FULL-512 curation (wide-only members dropped).
--list-integration prints the curated integration-test selectors and
verifies each against the built test binaries in TEST_BINARY_DIR
(exactly one binary and exactly one selected test per entry), without
running anything.
EOF
}

# Typed membership probe over the binary's ignored set: 0 when the
# exact full path is present, 1 when proven absent, 2 when the listing
# itself failed. Records one fresh listing and relays the judge.
binary_has_ignored() {
    local mod_records mod_rc=0
    mod_records=$(mktemp -d) || {
        echo "$PROG: membership probe failed for $2: cannot create temp file" >&2
        return 2
    }
    record_tool "$mod_records/hash.stdout" "$mod_records/hash.stderr" \
        "$mod_records/hash.status" sha256sum "$1"
    record_tool "$mod_records/terse.stdout" "$mod_records/terse.stderr" \
        "$mod_records/terse.status" "$1" --list --ignored --format terse
    python3 -I "$VERDICT_MOD" probe-membership \
        --terse-stdout "$mod_records/terse.stdout" \
        --terse-stderr "$mod_records/terse.stderr" \
        --terse-rc "$mod_records/terse.status" \
        --hash-stdout "$mod_records/hash.stdout" \
        --hash-stderr "$mod_records/hash.stderr" \
        --hash-rc "$mod_records/hash.status" \
        --tool "$1" --member "$2" || mod_rc=$?
    rm -rf "$mod_records"
    return "$mod_rc"
}

# Branch recording: a dual-outcome cell prints one
# `P11SCOPE_CELL_BRANCH=<name>` line for the arm it took, and the run
# loop appends ` branch=<name>` to that cell's results.txt line, after
# the test-result text so downstream `PASS ...` parsers keep matching.
# Prints the suffix for a cell log, or nothing when the cell printed no
# branch line. The last branch line wins; a value outside the token
# charset is recorded as INVALID, never silently dropped.
cell_branch_suffix() {
    local mod_rc=0
    python3 -I "$VERDICT_MOD" cell-suffix --log "$1" || mod_rc=$?
    return "$mod_rc"
}

# Expected-failure gate: true when the cell log contains the cell's
# named-failure signature (fixed string). An empty signature never
# matches, so an empty pin cannot make the XFAIL vacuous.
xfail_log_matches() {
    local mod_rc=0
    python3 -I "$VERDICT_MOD" match-xfail --log "$2" --sig "$1" || mod_rc=$?
    return "$mod_rc"
}

# De-duplicate a selection array in place, keeping the first curated
# position of each cell. Two groups may curate one cell (a revive can
# overlap another lane's add); without this the cell runs twice.
dedup_preserving_order() {
    local -n _arr=$1
    local _name
    local -a _out=()
    local -A _seen=()
    for _name in ${_arr[@]+"${_arr[@]}"}; do
        if [ -z "${_seen[$_name]+present}" ]; then
            _seen[$_name]=1
            _out+=("$_name")
        fi
    done
    _arr=(${_out[@]+"${_out[@]}"})
}

# Static skips pair each test with its reason by index, and so do the
# expected-failure cells (reason, signature and owner each). A length
# mismatch would print wrong reasons and, under `set -u` inside a
# `| tee` pipeline, fail only the forked subshell while the loop
# reports phantoms and exits 0. Refuse loudly before any print or
# selection touches the arrays.
check_pair_alignment() {
    local -n _tests=$1 _reasons=$2
    if [ "${#_tests[@]}" -ne "${#_reasons[@]}" ]; then
        echo "$PROG: $1 (${#_tests[@]}) and $2 (${#_reasons[@]}) differ in length" >&2
        return 1
    fi
}
check_skip_alignment() {
    check_pair_alignment SKIP_TESTS SKIP_REASONS \
        && check_pair_alignment EXPECTED_FAILURE_TESTS XFAIL_REASONS \
        && check_pair_alignment EXPECTED_FAILURE_TESTS XFAIL_SIGNATURES \
        && check_pair_alignment EXPECTED_FAILURE_TESTS XFAIL_OWNERS \
        || return 1
}

# Print each element of the named array, one per line. An empty array
# prints nothing: a bare `printf '%s\n'` with no arguments would emit
# one phantom empty line, poisoning the exact-cover comparison below.
print_array_or_nothing() {
    local -n _names=$1
    if [ "${#_names[@]}" -gt 0 ]; then
        printf '%s\n' "${_names[@]}"
    fi
}

# Compare curation against the binary. Records one listing plus the
# serialized curated arrays and relays the judge; prints drift details
# and returns 1 on any mismatch, so new tests cannot be silently
# dropped. $2 selects the binary profile ("default" or "full512");
# $3 selects the verify label the judge prints on success.
check_curation() {
    check_skip_alignment || return 1
    local bin=$1 flavor=${2:-default} verify=${3:-none} workdir mod_rc=0
    workdir=$(mktemp -d) || { echo "$PROG: cannot create temp dir" >&2; return 1; }
    record_tool "$workdir/hash.stdout" "$workdir/hash.stderr" \
        "$workdir/hash.status" sha256sum "$bin"
    record_tool "$workdir/terse.stdout" "$workdir/terse.stderr" \
        "$workdir/terse.status" "$bin" --list --ignored --format terse
    write_verdict_arrays "$workdir" || {
        echo "$PROG: curation comparison refused: cannot serialize the curated list" >&2
        rm -rf "$workdir"
        return 2
    }
    python3 -I "$VERDICT_MOD" verify-curation \
        --terse-stdout "$workdir/terse.stdout" \
        --terse-stderr "$workdir/terse.stderr" \
        --terse-rc "$workdir/terse.status" \
        --hash-stdout "$workdir/hash.stdout" \
        --hash-stderr "$workdir/hash.stderr" \
        --hash-rc "$workdir/hash.status" \
        --verify-label "$verify" \
        --tool "$bin" --flavor "$flavor" \
        --array DEFAULT_TESTS="$workdir/DEFAULT_TESTS.txt" \
        --array ALTERNATIVE_TESTS="$workdir/ALTERNATIVE_TESTS.txt" \
        --array LONG_TESTS="$workdir/LONG_TESTS.txt" \
        --array BTRFS_TESTS="$workdir/BTRFS_TESTS.txt" \
        --array OVERLAY_TESTS="$workdir/OVERLAY_TESTS.txt" \
        --array EXPECTED_FAILURE_TESTS="$workdir/EXPECTED_FAILURE_TESTS.txt" \
        --array KNOWN_FAILING_TYPED_TESTS="$workdir/KNOWN_FAILING_TYPED_TESTS.txt" \
        --array SKIP_TESTS="$workdir/SKIP_TESTS.txt" \
        --wide-only "$workdir/WIDE_ONLY_TESTS.txt" || mod_rc=$?
    rm -rf "$workdir"
    return "$mod_rc"
}

# Compare the wide-Detailed curation against the binary. Records one
# listing and relays the judge; every member must select exactly one
# ignored test, counted over the raw listing so duplicated listings
# cannot hide. A default binary (or any binary missing a member) is
# refused with the missing names, never run empty.
check_wide_curation() {
    local bin=$1 verify=${2:-none} workdir mod_rc=0
    workdir=$(mktemp -d) || { echo "$PROG: cannot create temp dir" >&2; return 1; }
    record_tool "$workdir/hash.stdout" "$workdir/hash.stderr" \
        "$workdir/hash.status" sha256sum "$bin"
    record_tool "$workdir/terse.stdout" "$workdir/terse.stderr" \
        "$workdir/terse.status" "$bin" --list --ignored --format terse
    write_verdict_arrays "$workdir" || {
        echo "$PROG: curation comparison refused: cannot serialize the curated list" >&2
        rm -rf "$workdir"
        return 2
    }
    python3 -I "$VERDICT_MOD" verify-wide-curation \
        --terse-stdout "$workdir/terse.stdout" \
        --terse-stderr "$workdir/terse.stderr" \
        --terse-rc "$workdir/terse.status" \
        --hash-stdout "$workdir/hash.stdout" \
        --hash-stderr "$workdir/hash.stderr" \
        --hash-rc "$workdir/hash.status" \
        --tool "$bin" \
        --members "$workdir/WIDE_DETAILED_2112_TESTS.txt" \
        --total "${#WIDE_DETAILED_2112_TESTS[@]}" \
        --verify-label "$verify" || mod_rc=$?
    rm -rf "$workdir"
    return "$mod_rc"
}

# --list mode: curated lists plus a verification footer. Unprivileged-safe.
list_mode() {
    local bin name i wide=0 full512=0 mod_rc=0
    if [ "${1:-}" = "--wide-detailed-2112" ]; then
        echo "$PROG: note: wide-detailed-2112 is the default profile since v0.7.0; the flag is ignored" >&2
        shift
    fi
    if [ "${1:-}" = "--full-512" ]; then
        full512=1
        shift
    fi
    [ $# -eq 1 ] || { usage >&2; return 2; }
    bin=$1
    [ -x "$bin" ] || { echo "$PROG: not an executable test binary: $bin" >&2; return 1; }
    check_skip_alignment || return 1
    if [ "$wide" -eq 1 ]; then
        echo "wide-detailed-2112 (${#WIDE_DETAILED_2112_TESTS[@]})"
        printf '%s\n' "${WIDE_DETAILED_2112_TESTS[@]}"
        mod_rc=0
        check_wide_curation "$bin" wide || mod_rc=$?
        return "$mod_rc"
    fi
    local -A wide_only=()
    for name in "${WIDE_ONLY_TESTS[@]}"; do wide_only["$name"]=1; done
    # The receipt stays per-binary exact: resolve the feature-alternative
    # load gate against this binary and list the present member (if any) as
    # a default-campaign cell. The drift check below still refuses a binary
    # with zero or two members. A FULL-512 listing drops the wide-only
    # members from the default and long sections (they cannot exist in
    # that binary), with truthful counts; every other section is shared.
    default_all=()
    for name in "${DEFAULT_TESTS[@]}"; do
        if [ "$full512" -eq 1 ] && [ -n "${wide_only[$name]+present}" ]; then
            continue
        fi
        default_all+=("$name")
    done
    for name in "${ALTERNATIVE_TESTS[@]}"; do
        mod_rc=0
        binary_has_ignored "$bin" "$name" || mod_rc=$?
        case $mod_rc in
            0) default_all+=("$name") ;;
            1) ;; # proven absent: not listed
            *) echo "$PROG: --list refused: membership probe failed for $name" >&2
                return 1 ;;
        esac
    done
    for name in "${KNOWN_FAILING_TYPED_TESTS[@]}"; do
        default_all+=("$name")
    done
    echo "default (${#default_all[@]})"
    for name in "${default_all[@]}"; do
        case $name in
            *_ia32) echo "$name :: preflight: host cc must compile -m32" ;;
            *broad_p11kit_admission_arithmetic)
                echo "$name :: preflight: host python3 must load libp11-kit.so.0" ;;
            *_never_attributed_on_ext4)
                echo "$name :: preflight: host must mkfs.ext4 and loop-mount an ext4 image" ;;
            *d4_ext4_cells::privileged_d4_ext4_inode_reuse_confirmation_parity)
                echo "$name :: preflight: host must mkfs.ext4 and loop-mount an ext4 image" ;;
            *) echo "$name" ;;
        esac
    done
    long_all=()
    for name in "${LONG_TESTS[@]}"; do
        if [ "$full512" -eq 1 ] && [ -n "${wide_only[$name]+present}" ]; then
            continue
        fi
        long_all+=("$name")
    done
    echo "long (${#long_all[@]}, --include-long only)"
    printf '%s\n' "${long_all[@]}"
    echo "skipped (${#SKIP_TESTS[@]})"
    for i in "${!SKIP_TESTS[@]}"; do
        echo "${SKIP_TESTS[$i]} :: ${SKIP_REASONS[$i]}"
    done
    echo "btrfs (${#BTRFS_TESTS[@]}, --include-btrfs only)"
    printf '%s\n' "${BTRFS_TESTS[@]}"
    echo "overlay (${#OVERLAY_TESTS[@]}, --include-overlay only)"
    printf '%s\n' "${OVERLAY_TESTS[@]}"
    echo "expected-failures (${#EXPECTED_FAILURE_TESTS[@]}, --include-expected-failures only)"
    for i in "${!EXPECTED_FAILURE_TESTS[@]}"; do
        echo "${EXPECTED_FAILURE_TESTS[$i]} :: ${XFAIL_REASONS[$i]} [sig: ${XFAIL_SIGNATURES[$i]}] [owner: ${XFAIL_OWNERS[$i]}]"
    done
    if [ "$full512" -eq 1 ]; then
        mod_rc=0
        check_curation "$bin" full512 full512 || mod_rc=$?
        return "$mod_rc"
    fi
    mod_rc=0
    check_curation "$bin" default default || mod_rc=$?
    return "$mod_rc"
}

# --list-integration mode: print the curated integration selectors and
# verify each against the built test binaries in the directory. Every
# entry must resolve to exactly one binary (no missing or ambiguous
# stem) and select exactly one ignored test there; anything else is
# refused. Unprivileged-safe; verifies only, never executes.
list_integration_mode() {
    local depsdir entry file path stem bin entry_index=0
    local mod_rc=0 mod_decision mod_reason_file
    local int_tmp
    [ $# -eq 1 ] || { usage >&2; return 2; }
    depsdir=$1
    [ -d "$depsdir" ] || { echo "$PROG: not a directory: $depsdir" >&2; return 1; }
    int_tmp=$(mktemp -d) || { echo "$PROG: refused: cannot create integration temp dir" >&2; return 2; }
    mod_reason_file=$int_tmp/reason
    : >"$int_tmp/failures" || {
        echo "$PROG: refused: cannot create integration failures file" >&2
        rm -rf "$int_tmp"
        return 2
    }
    for entry in "${INTEGRATION_TESTS[@]}"; do
        file=${entry%%:*}
        path=${entry#*:}
        stem=${file##*/}
        stem=${stem%.rs}
        entry_index=$((entry_index + 1))
        # Per-entry artifact paths: a later entry can never read an
        # earlier entry's store, even if a tool silently stops writing.
        record_tool "$int_tmp/candidates-$entry_index.raw" "$int_tmp/candidates-$entry_index.raw.err" \
            "$int_tmp/candidates-$entry_index.raw.status" \
            find "$depsdir" -maxdepth 1 -type f -executable -name "$stem-*" ! -name "*.*" -print0
        record_tool "$int_tmp/candidates-$entry_index.sort.stdout" \
            "$int_tmp/candidates-$entry_index.sorted.err" "$int_tmp/candidates-$entry_index.sort.status" \
            env LC_ALL=C sort -z -o "$int_tmp/candidates-$entry_index.sorted" \
            "$int_tmp/candidates-$entry_index.raw"
        mod_rc=0
        python3 -I "$VERDICT_MOD" resolve-integration-binary \
            --stem "$stem" --entry "$entry" --depsdir "$depsdir" \
            --raw-stdout "$int_tmp/candidates-$entry_index.raw" \
            --raw-stderr "$int_tmp/candidates-$entry_index.raw.err" \
            --raw-rc "$int_tmp/candidates-$entry_index.raw.status" \
            --sorted-stdout "$int_tmp/candidates-$entry_index.sort.stdout" \
            --sorted-stderr "$int_tmp/candidates-$entry_index.sorted.err" \
            --sorted-rc "$int_tmp/candidates-$entry_index.sort.status" \
            --sorted-path "$int_tmp/candidates-$entry_index.sorted" \
            --decision "$int_tmp/decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            rm -rf "$int_tmp"
            return "$mod_rc"
        fi
        IFS= read -r mod_decision <"$int_tmp/decision" || {
            echo "$PROG: refused: cannot read integration decision" >&2
            rm -rf "$int_tmp"
            return 2
        }
        case $mod_decision in
            one) bin=$(cat "$mod_reason_file") ;;
            none|many)
                cat "$mod_reason_file" >>"$int_tmp/failures" || {
                    echo "$PROG: refused: cannot record integration failure" >&2
                    rm -rf "$int_tmp"
                    return 2
                }
                continue ;;
            *)
                echo "$PROG: refused: bad integration decision: $mod_decision" >&2
                rm -rf "$int_tmp"
                return 2 ;;
        esac
        record_tool "$int_tmp/terse-$entry_index.hash.stdout" "$int_tmp/terse-$entry_index.hash.stderr" \
            "$int_tmp/terse-$entry_index.hash.status" sha256sum "$bin"
        record_tool "$int_tmp/terse-$entry_index.stdout" "$int_tmp/terse-$entry_index.stderr" \
            "$int_tmp/terse-$entry_index.status" \
            "$bin" --list --ignored --format terse
        mod_rc=0
        python3 -I "$VERDICT_MOD" count-integration-selects \
            --terse-stdout "$int_tmp/terse-$entry_index.stdout" \
            --terse-stderr "$int_tmp/terse-$entry_index.stderr" \
            --terse-rc "$int_tmp/terse-$entry_index.status" \
            --hash-stdout "$int_tmp/terse-$entry_index.hash.stdout" \
            --hash-stderr "$int_tmp/terse-$entry_index.hash.stderr" \
            --hash-rc "$int_tmp/terse-$entry_index.hash.status" \
            --tool "$bin" --entry "$entry" --path "$path" \
            --decision "$int_tmp/decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            rm -rf "$int_tmp"
            return "$mod_rc"
        fi
        IFS= read -r mod_decision <"$int_tmp/decision" || {
            echo "$PROG: refused: cannot read integration decision" >&2
            rm -rf "$int_tmp"
            return 2
        }
        case $mod_decision in
            ok) ;;
            failed)
                cat "$mod_reason_file" >>"$int_tmp/failures" || {
                    echo "$PROG: refused: cannot record integration failure" >&2
                    rm -rf "$int_tmp"
                    return 2
                }
                continue ;;
            *)
                echo "$PROG: refused: bad integration decision: $mod_decision" >&2
                rm -rf "$int_tmp"
                return 2 ;;
        esac
    done
    echo "integration (${#INTEGRATION_TESTS[@]})"
    printf '%s\n' "${INTEGRATION_TESTS[@]}"
    mod_rc=0
    python3 -I "$VERDICT_MOD" judge-integration \
        --failures "$int_tmp/failures" \
        --total "${#INTEGRATION_TESTS[@]}" \
        --depsdir "$depsdir" || mod_rc=$?
    rm -rf "$int_tmp"
    return "$mod_rc"
}

# SELECTORS is the global selector list. selected() returns 0 when $1
# matches any selector (literal substring, or exact full path with
# --exact-selectors), or when there are no selectors.
SELECTORS=()
EXACT_SELECTORS=0
selector_matches() {
    if [ "$EXACT_SELECTORS" -eq 1 ]; then
        if [ "$1" = "$2" ]; then return 0; else return 1; fi
    else
        case $1 in
            *"$2"*) return 0 ;;
            *) return 1 ;;
        esac
    fi
}
selected() {
    local name=$1 sel
    if [ "${#SELECTORS[@]}" -eq 0 ]; then
        return 0
    fi
    for sel in "${SELECTORS[@]}"; do
        if selector_matches "$name" "$sel"; then
            return 0
        fi
    done
    return 1
}

# Btrfs mount teardown: globals, because a trap handler runs after
# main()'s locals are gone. Set only by the btrfs setup in main(), for
# paths the runner itself constructed under OUTDIR.
BTRFS_TEARDOWN_IMG=
BTRFS_TEARDOWN_MNT=
cleanup_btrfs_mount() {
    [ -n "$BTRFS_TEARDOWN_MNT" ] || return 0
    if ! "$REPO_ROOT/scripts/ci/prepare-btrfs-tmpdir.sh" --teardown \
        "$BTRFS_TEARDOWN_IMG" "$BTRFS_TEARDOWN_MNT" 2>/dev/null; then
        echo "$PROG: warning: btrfs teardown failed for $BTRFS_TEARDOWN_MNT" >&2
    fi
    BTRFS_TEARDOWN_IMG=
    BTRFS_TEARDOWN_MNT=
}

record_typed_verdict() {
    # Closed runner token only; never copy a log line or free-text reason here.
    if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
        echo "$PROG: typed verdict needs a name, a verdict and at most one sidecar path" >&2
        exit 1
    fi
    local line
    printf -v line '%s\t%s' "$1" "$2" || {
        echo "$PROG: cannot format typed verdict for $1" >&2
        exit 1
    }
    if [ "$#" -eq 3 ]; then
        printf -v line '%s\t%s' "$line" "$3" || {
            echo "$PROG: cannot format typed verdict sidecar for $1" >&2
            exit 1
        }
    fi
    printf '%s\n' "$line" >>"$TYPED_VERDICTS" || {
        echo "$PROG: cannot append typed verdict for $1" >&2
        exit 1
    }
}

# The --list modes read exactly the verdict judge: refuse a stage
# without it before any setup, like the run-mode preflight.
check_list_inputs() {
    [ -f "$REPO_ROOT/scripts/runner_inputs.py" ] && [ -r "$REPO_ROOT/scripts/runner_inputs.py" ] || {
        echo "$PROG: required input missing: $REPO_ROOT/scripts/runner_inputs.py" >&2; exit 64; }
    python3 -I "$REPO_ROOT/scripts/runner_inputs.py" check "$REPO_ROOT" scripts/run-privileged-lib-tests.sh list \
        || exit 64
}

main() {
    local bin outdir include_long=0 include_btrfs=0 include_overlay=0 include_xfail=0 wide=0 full512=0 quick=0 slow_left=0
    local selected_runnable=() selected_skipped=()
    local arg name i skipped=0 seq=0 rc
    local tmpdir logdir eviddir results log evdir short
    local mod_rc=0 mod_decision mod_reason mod_reason_file mod_bin_rc
    local -a mod_cell_args=()
    local -a mod_ledger_args=()
    local -a print_rc=()
    local m32_ok=0 p11kit_ok=0 need_m32=0 need_p11kit=0
    local need_ext4loop=0 ext4loop_skip=
    local need_counter=0 counter_skip=
    local need_wrap=0 wrap_skip=
    local need_btrfs_run=0 btrfs_mnt='' btrfs_skip=''
    local need_btrfs_pair=0 btrfs_pair_files=''
    local need_target_tmp=0 target_tmpdir=
    local need_getter_static=0
    local cell_tmpdir verdict_counters
    local resolve_records bin_dir bin_base
    local -A counter_fixture_set=() wrap_fixture_set=() btrfs_set=() xfail_reason=() xfail_sig=() typed_known_set=()
    local -A owned_child_tmp_set=() getter_static_set=() btrfs_pair_set=()
    local -A full_matrix_set=() cell_limit=() default_set=()
    local limit
    local -a cell_env=() matrix_env=()

    if [ $# -eq 0 ]; then
        usage >&2
        exit 2
    fi
    case $1 in
        --list) check_list_inputs; shift; rc=0; list_mode "$@" || rc=$?; exit "$rc" ;;
        --list-integration) check_list_inputs; shift; rc=0; list_integration_mode "$@" || rc=$?; exit "$rc" ;;
        -h|--help) usage; return 0 ;;
    esac
    if [ $# -lt 2 ]; then
        usage >&2
        exit 2
    fi
    bin=$1
    outdir=$2
    shift 2
    for arg in "$@"; do
        case $arg in
            --include-long) include_long=1 ;;
            --include-btrfs) include_btrfs=1 ;;
            --include-overlay) include_overlay=1 ;;
            --include-expected-failures) include_xfail=1 ;;
            --wide-detailed-2112) echo "$PROG: note: wide-detailed-2112 is the default profile since v0.7.0; the flag is ignored" >&2 ;;
            --exact-selectors) EXACT_SELECTORS=1 ;;
            --full-512) full512=1 ;;
            --quick) quick=1 ;;
            --*) echo "$PROG: unknown option: $arg" >&2; usage >&2; exit 2 ;;
            *) SELECTORS+=("$arg") ;;
        esac
    done
    if [ "$wide" -eq 1 ] && { [ "$include_long" -eq 1 ] || [ "$include_btrfs" -eq 1 ] \
        || [ "$include_overlay" -eq 1 ] \
        || [ "$include_xfail" -eq 1 ]; }; then
        echo "$PROG: --wide-detailed-2112 selects only the wide campaign; --include-* flags do not apply" >&2
        exit 2
    fi

    # Every input of a campaign run (the fixture helpers and their sources)
    # is declared once in runner_inputs.py, the declaration the release
    # stage is built from: refuse by name before any setup. The --list
    # modes preflight their one declared input (the verdict judge) at
    # dispatch, before any setup.
    [ -f "$REPO_ROOT/scripts/runner_inputs.py" ] && [ -r "$REPO_ROOT/scripts/runner_inputs.py" ] || {
        echo "$PROG: required input missing: $REPO_ROOT/scripts/runner_inputs.py" >&2; exit 64; }
    python3 -I "$REPO_ROOT/scripts/runner_inputs.py" check "$REPO_ROOT" scripts/run-privileged-lib-tests.sh run \
        || exit 64
    resolve_records=$(mktemp -d) || { echo "$PROG: refused: cannot create temp dir" >&2; exit 2; }
    record_tool "$resolve_records/id.stdout" "$resolve_records/id.stderr" "$resolve_records/id.status" id -u
    mod_rc=0
    python3 -I "$VERDICT_MOD" judge-uid \
        --id-stdout "$resolve_records/id.stdout" --id-stderr "$resolve_records/id.stderr" \
        --id-rc "$resolve_records/id.status" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        rm -rf "$resolve_records"
        exit "$mod_rc"
    fi
    [ -x "$bin" ] || { echo "$PROG: not an executable test binary: $bin" >&2; exit 1; }

    # Resolve before cd-ing to the repo root so relative paths keep working.
    bin_dir=${bin%/*}
    if [ "$bin_dir" = "$bin" ]; then bin_dir=.; fi
    bin_base=${bin##*/}
    bin=$(CDPATH='' cd "$bin_dir" && pwd)/"$bin_base"
    mod_rc=0
    python3 -I "$VERDICT_MOD" refuse-input-overlap --outdir "$outdir" \
        --input "$bin" --input "${P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR:-}" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        rm -rf "$resolve_records"
        exit "$mod_rc"
    fi
    mod_rc=0
    python3 -I "$VERDICT_MOD" ensure-fresh-outdir --path "$outdir" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        rm -rf "$resolve_records"
        exit "$mod_rc"
    fi
    outdir=$(CDPATH='' cd "$outdir" && pwd) || exit 1
    rm -rf "$resolve_records"
    # The fresh-outdir judge secures OUTDIR 0700. Owned children run as
    # the sudo invoker and must traverse OUTDIR to reach their handed-over
    # dirs (target-tmp, cell TMPDIRs); a root-only OUTDIR denies them and
    # breaks every dropped-child cell. Hand the leaf to the invoker (root
    # still writes through); without sudo there is no invoker to hand to.
    if [ -n "${SUDO_UID:-}" ]; then
        chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$outdir" || exit 1
    fi

    # Fail fast when the curation no longer covers the binary exactly.
    # A FULL-512 run verifies the FULL-512 curation and never selects a
    # wide-only cell (it cannot exist in that binary).
    local -A wide_only_run=()
    for name in "${WIDE_ONLY_TESTS[@]}"; do wide_only_run["$name"]=1; done
    mod_rc=0
    if [ "$wide" -eq 1 ]; then
        check_wide_curation "$bin" || mod_rc=$?
    elif [ "$full512" -eq 1 ]; then
        check_curation "$bin" full512 || mod_rc=$?
    else
        check_curation "$bin" || mod_rc=$?
    fi
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi

    # Narrow the campaign, preserving curated order and de-duplicating.
    if [ "$wide" -eq 1 ]; then
        for name in "${WIDE_DETAILED_2112_TESTS[@]}"; do
            if selected "$name"; then
                selected_runnable+=("$name")
            fi
        done
    else
        for name in "${DEFAULT_TESTS[@]}"; do
            if [ "$full512" -eq 1 ] && [ -n "${wide_only_run[$name]+present}" ]; then
                continue
            fi
            if selected "$name"; then
                selected_runnable+=("$name")
            fi
        done
        for name in "${KNOWN_FAILING_TYPED_TESTS[@]}"; do
            if selected "$name"; then
                selected_runnable+=("$name")
            fi
        done
        # Feature-alternative load gate: run whichever member this binary has.
        for name in "${ALTERNATIVE_TESTS[@]}"; do
            mod_rc=0
            binary_has_ignored "$bin" "$name" || mod_rc=$?
            case $mod_rc in
                0) if selected "$name"; then selected_runnable+=("$name"); fi ;;
                1) ;; # proven absent: not selected
                *) echo "$PROG: selection refused: membership probe failed for $name" >&2
                    exit 1 ;;
            esac
        done
        if [ "$include_long" -eq 1 ]; then
            for name in "${LONG_TESTS[@]}"; do
                if [ "$full512" -eq 1 ] && [ -n "${wide_only_run[$name]+present}" ]; then
                    continue
                fi
                if selected "$name"; then
                    selected_runnable+=("$name")
                fi
            done
        fi
        if [ "$include_btrfs" -eq 1 ]; then
            for name in "${BTRFS_TESTS[@]}"; do
                if selected "$name"; then
                    selected_runnable+=("$name")
                fi
            done
        fi
        if [ "$include_overlay" -eq 1 ]; then
            for name in "${OVERLAY_TESTS[@]}"; do
                if selected "$name"; then
                    selected_runnable+=("$name")
                fi
            done
        fi
        if [ "$include_xfail" -eq 1 ]; then
            for name in "${EXPECTED_FAILURE_TESTS[@]}"; do
                if selected "$name"; then
                    selected_runnable+=("$name")
                fi
            done
        fi
        for i in "${!SKIP_TESTS[@]}"; do
            if selected "${SKIP_TESTS[$i]}"; then
                selected_skipped+=("$i")
            fi
        done
    fi
    dedup_preserving_order selected_runnable
    for name in "${DEFAULT_TESTS[@]}"; do
        default_set[$name]=1
    done
    for arg in "${MEASURED_CELLS[@]}"; do
        limit=$((4 * ${arg%% *}))
        if [ "$limit" -lt "$CELL_LIMIT_MIN" ]; then
            limit=$CELL_LIMIT_MIN
        fi
        cell_limit[${arg#* }]=$limit
    done
    if [ "$quick" -eq 1 ]; then
        local -A slow_set=()
        local -a kept=()
        for arg in "${MEASURED_CELLS[@]}"; do
            if [ "${arg%% *}" -gt 60 ]; then
                slow_set[${arg#* }]=1
            fi
        done
        for name in ${selected_runnable[@]+"${selected_runnable[@]}"}; do
            if [ -n "${slow_set[$name]+present}" ]; then
                slow_left=$((slow_left + 1))
            else
                kept+=("$name")
            fi
        done
        selected_runnable=(${kept[@]+"${kept[@]}"})
    fi
    TYPED_SELECTION=$outdir/known-failing-selection.txt
    TYPED_VERDICTS=$outdir/known-failing-verdicts.tsv
    {
        printf '%s\n' ${selected_runnable[@]+"${selected_runnable[@]}"}
        for i in ${selected_skipped[@]+"${selected_skipped[@]}"}; do
            printf '%s\n' "${SKIP_TESTS[$i]}"
        done
    } >"$TYPED_SELECTION" || exit 1
    : >"$TYPED_VERDICTS" || exit 1
    # Every SELECTOR must match at least one curated test.
    for arg in ${SELECTORS[@]+"${SELECTORS[@]}"}; do
        local matched=0 candidate
        if [ "$wide" -eq 1 ]; then
            for candidate in "${WIDE_DETAILED_2112_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then matched=1; break; fi
            done
        else
            for candidate in "${DEFAULT_TESTS[@]}" "${ALTERNATIVE_TESTS[@]}" "${LONG_TESTS[@]}" \
                "${BTRFS_TESTS[@]}" "${OVERLAY_TESTS[@]}" \
                "${EXPECTED_FAILURE_TESTS[@]}" "${SKIP_TESTS[@]}" "${KNOWN_FAILING_TYPED_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then matched=1; break; fi
            done
        fi
        if [ "$matched" -eq 0 ]; then
            echo "$PROG: selector matches no curated test: $arg" >&2
            exit 1
        fi
        if [ "$wide" -eq 0 ] && [ "$include_long" -eq 0 ]; then
            for candidate in "${LONG_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then
                    echo "$PROG: note: '$arg' matches --include-long tests, skipped without the flag" >&2
                    break
                fi
            done
        fi
        if [ "$wide" -eq 0 ] && [ "$include_btrfs" -eq 0 ]; then
            for candidate in "${BTRFS_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then
                    echo "$PROG: note: '$arg' matches --include-btrfs tests, skipped without the flag" >&2
                    break
                fi
            done
        fi
        if [ "$wide" -eq 0 ] && [ "$include_overlay" -eq 0 ]; then
            for candidate in "${OVERLAY_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then
                    echo "$PROG: note: '$arg' matches --include-overlay tests, skipped without the flag" >&2
                    break
                fi
            done
        fi
        if [ "$wide" -eq 0 ] && [ "$include_xfail" -eq 0 ]; then
            for candidate in "${EXPECTED_FAILURE_TESTS[@]}"; do
                if selector_matches "$candidate" "$arg"; then
                    echo "$PROG: note: '$arg' matches --include-expected-failures tests, skipped without the flag" >&2
                    break
                fi
            done
        fi
    done
    # test-anchor: selector-validation-block-end (parsed by
    # selector_validation_block; keep attached to the loop above).

    # A run that starts no test has checked nothing and must not say "passed".
    if [ "${#selected_runnable[@]}" -eq 0 ]; then
        echo "$PROG: nothing left to run, the selection is empty: the named tests are skipped by name, need an --include flag, are left out by --quick, or are not in this binary" >&2
        exit 1
    fi

    logdir=$outdir/logs
    eviddir=$outdir/evidence
    results=$outdir/results.txt
    verdict_counters=$outdir/verdict-counters.json
    mod_reason_file=$outdir/verdict-reason
    mkdir -p "$logdir" "$eviddir" || exit 1
    tmpdir=$(mktemp -d "$outdir/tmp.XXXXXXXX") || exit 1
    chmod 0700 "$tmpdir" || exit 1
    export TMPDIR=$tmpdir

    record_tool "$tmpdir/nofile-set.stdout" "$tmpdir/nofile-set.stderr" \
        "$tmpdir/nofile-set.status" ulimit -n 65536
    record_tool "$tmpdir/nofile-get.stdout" "$tmpdir/nofile-get.stderr" \
        "$tmpdir/nofile-get.status" ulimit -n
    mod_rc=0
    python3 -I "$VERDICT_MOD" judge-nofile \
        --set-stdout "$tmpdir/nofile-set.stdout" --set-stderr "$tmpdir/nofile-set.stderr" \
        --set-rc "$tmpdir/nofile-set.status" --get-stdout "$tmpdir/nofile-get.stdout" \
        --get-stderr "$tmpdir/nofile-get.stderr" --get-rc "$tmpdir/nofile-get.status" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi

    # Runtime preflights for external driver and host dependencies. A failed
    # probe records SKIP with a reason instead of a false FAIL.
    for name in ${selected_runnable[@]+"${selected_runnable[@]}"}; do
        case $name in
            *_ia32) need_m32=1 ;;
            *broad_p11kit_admission_arithmetic) need_p11kit=1 ;;
            *_never_attributed_on_ext4) need_ext4loop=1 ;;
            *d4_ext4_cells::privileged_d4_ext4_inode_reuse_confirmation_parity) need_ext4loop=1 ;;
        esac
    done
    if [ "$need_m32" -eq 1 ]; then
        printf 'int main(void){return 0;}\n' >"$tmpdir/m32-probe.c" || exit 1
        record_tool "$tmpdir/m32.stdout" "$tmpdir/m32.stderr" "$tmpdir/m32.status" \
            cc -m32 "$tmpdir/m32-probe.c" -o "$tmpdir/m32-probe"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-preflight --kind m32 \
            --probe-rc "$tmpdir/m32.status" \
            --decision "$tmpdir/m32.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/m32.decision" || {
            echo "$PROG: refused: cannot read preflight decision" >&2
            exit 2
        }
        if [ "$mod_decision" = "ok" ]; then
            m32_ok=1
        fi
    fi
    if [ "$need_p11kit" -eq 1 ]; then
        record_tool "$tmpdir/p11kit-have.stdout" "$tmpdir/p11kit-have.stderr" \
            "$tmpdir/p11kit-have.status" command -v python3
        record_tool "$tmpdir/p11kit-load.stdout" "$tmpdir/p11kit-load.stderr" \
            "$tmpdir/p11kit-load.status" python3 -c "import ctypes; ctypes.CDLL('libp11-kit.so.0')"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-preflight --kind p11kit \
            --have_python-rc "$tmpdir/p11kit-have.status" --load-rc "$tmpdir/p11kit-load.status" \
            --decision "$tmpdir/p11kit.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/p11kit.decision" || {
            echo "$PROG: refused: cannot read preflight decision" >&2
            exit 2
        }
        if [ "$mod_decision" = "ok" ]; then
            p11kit_ok=1
        fi
    fi

    # The ext4 inode-reuse cell needs mkfs.ext4 and a loop-mounted ext4.
    # Probe exactly that (make, loop-mount and unmount a small image); the
    # reason names the missing piece. A host that can do it runs the test,
    # which then fails only on a real regression.
    if [ "$need_ext4loop" -eq 1 ]; then
        local probe_img=$tmpdir/ext4-probe.img probe_mnt=$tmpdir/ext4-probe.mnt
        record_tool "$tmpdir/ext4-have.stdout" "$tmpdir/ext4-have.stderr" \
            "$tmpdir/ext4-have.status" command -v mkfs.ext4
        record_tool "$tmpdir/ext4-truncate.stdout" "$tmpdir/ext4-truncate.stderr" \
            "$tmpdir/ext4-truncate.status" truncate -s 8M "$probe_img"
        record_tool "$tmpdir/ext4-mkfs.stdout" "$tmpdir/ext4-mkfs.stderr" \
            "$tmpdir/ext4-mkfs.status" mkfs.ext4 -q -F "$probe_img"
        record_tool "$tmpdir/ext4-mkdir.stdout" "$tmpdir/ext4-mkdir.stderr" \
            "$tmpdir/ext4-mkdir.status" mkdir -p "$probe_mnt"
        record_tool "$tmpdir/ext4-mount.stdout" "$tmpdir/ext4-mount.stderr" \
            "$tmpdir/ext4-mount.status" mount -o loop "$probe_img" "$probe_mnt"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-preflight --kind ext4loop \
            --have_mkfs-rc "$tmpdir/ext4-have.status" --truncate-rc "$tmpdir/ext4-truncate.status" \
            --mkfs-rc "$tmpdir/ext4-mkfs.status" --mkdir-rc "$tmpdir/ext4-mkdir.status" \
            --mount-rc "$tmpdir/ext4-mount.status" \
            --decision "$tmpdir/ext4.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            rm -rf "$probe_img" "$probe_mnt"
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/ext4.decision" || {
            echo "$PROG: refused: cannot read preflight decision" >&2
            rm -rf "$probe_img" "$probe_mnt"
            exit 2
        }
        case $mod_decision in
            ok)
                umount "$probe_mnt" 2>/dev/null || umount -l "$probe_mnt" 2>/dev/null
                ;;
            unavailable)
                read_mod_reason
                ext4loop_skip=$mod_reason
                ;;
            *)
                echo "$PROG: refused: bad preflight decision: $mod_decision" >&2
                rm -rf "$probe_img" "$probe_mnt"
                exit 2
                ;;
        esac
        rm -rf "$probe_img" "$probe_mnt"
    fi

    # Counter fixtures, the owned-child marker dir, and the btrfs mount:
    # prepared only when a selected cell needs them. A missing tool (cc,
    # mkfs.btrfs) SKIPs the affected cells with a reason; a failure with
    # the tools present fails the run loudly.
    for name in "${COUNTER_FIXTURE_TESTS[@]}"; do counter_fixture_set[$name]=1; done
    for name in "${WRAP_FIXTURE_TESTS[@]}"; do wrap_fixture_set[$name]=1; done
    for name in "${BTRFS_TESTS[@]}" "${BTRFS_TMPDIR_XFAIL_TESTS[@]}"; do btrfs_set[$name]=1; done
    for name in "${BTRFS_PAIR_TESTS[@]}"; do btrfs_pair_set[$name]=1; done
    for name in "${OWNED_CHILD_TMP_TESTS[@]}"; do owned_child_tmp_set[$name]=1; done
    for name in "${GETTER_STATIC_TESTS[@]}"; do getter_static_set[$name]=1; done
    for name in "${FULL_MATRIX_TESTS[@]}"; do full_matrix_set[$name]=1; done
    for i in "${!EXPECTED_FAILURE_TESTS[@]}"; do
        xfail_reason[${EXPECTED_FAILURE_TESTS[$i]}]=${XFAIL_REASONS[$i]}
        xfail_sig[${EXPECTED_FAILURE_TESTS[$i]}]=${XFAIL_SIGNATURES[$i]}
    done
    for name in "${KNOWN_FAILING_TYPED_TESTS[@]}"; do typed_known_set[$name]=1; done
    for name in ${selected_runnable[@]+"${selected_runnable[@]}"}; do
        if [ -n "${counter_fixture_set[$name]+present}" ]; then need_counter=1; fi
        if [ -n "${wrap_fixture_set[$name]+present}" ]; then need_wrap=1; fi
        if [ -n "${btrfs_set[$name]+present}" ]; then need_btrfs_run=1; fi
        if [ -n "${btrfs_pair_set[$name]+present}" ]; then need_btrfs_pair=1; fi
        if [ -n "${owned_child_tmp_set[$name]+present}" ]; then need_target_tmp=1; fi
        if [ -n "${getter_static_set[$name]+present}" ]; then need_getter_static=1; fi
    done
    if [ "$need_counter" -eq 1 ]; then
        record_tool_merged "$tmpdir/counter-fixtures.log" "$tmpdir/counter-fixtures.status" \
            "$REPO_ROOT/scripts/ci/build-counter-fixtures.sh" "$outdir/counter-fixtures"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-helper --helper counter \
            --log-stdout "$tmpdir/counter-fixtures.log" --log-stderr /dev/null \
            --log-rc "$tmpdir/counter-fixtures.status" --outdir "$outdir" \
            --decision "$tmpdir/counter.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/counter.decision" || {
            echo "$PROG: refused: cannot read helper decision" >&2
            exit 2
        }
        case $mod_decision in
            ok) ;;
            skip)
                read_mod_reason
                counter_skip=$mod_reason
                ;;
            *)
                echo "$PROG: refused: bad helper decision: $mod_decision" >&2
                exit 2
                ;;
        esac
    fi
    if [ "$need_wrap" -eq 1 ] && [ -z "${P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR:-}" ]; then
        record_tool_merged "$tmpdir/wrap-fixtures.log" "$tmpdir/wrap-fixtures.status" \
            "$REPO_ROOT/scripts/ci/build-wrap-fixtures.sh" "$outdir/wrap-fixtures"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-helper --helper wrap \
            --log-stdout "$tmpdir/wrap-fixtures.log" --log-stderr /dev/null \
            --log-rc "$tmpdir/wrap-fixtures.status" --outdir "$outdir" \
            --decision "$tmpdir/wrap.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/wrap.decision" || {
            echo "$PROG: refused: cannot read helper decision" >&2
            exit 2
        }
        case $mod_decision in
            ok) ;;
            skip)
                read_mod_reason
                wrap_skip=$mod_reason
                ;;
            *)
                echo "$PROG: refused: bad helper decision: $mod_decision" >&2
                exit 2
                ;;
        esac
    fi
    if [ "$need_target_tmp" -eq 1 ]; then
        target_tmpdir=$outdir/target-tmp
        mkdir -p "$target_tmpdir" || exit 1
        if [ -n "${SUDO_UID:-}" ]; then
            chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$target_tmpdir" || exit 1
        fi
        chmod 0700 "$target_tmpdir" || exit 1
    fi
    if [ "$need_getter_static" -eq 1 ] && [ -n "${P11SCOPE_GETTER_STATIC_APP:-}" ]; then
        if [ ! -f "$P11SCOPE_GETTER_STATIC_APP" ]; then
            echo "$PROG: P11SCOPE_GETTER_STATIC_APP=$P11SCOPE_GETTER_STATIC_APP names no file (deliver a prebuilt static getter fixture, or unset it to build in-test with cc -static)" >&2
            exit 1
        fi
    fi
    if [ "$need_btrfs_run" -eq 1 ]; then
        record_tool "$tmpdir/btrfs-mnt.path" "$tmpdir/btrfs.err" "$tmpdir/btrfs.status" \
            "$REPO_ROOT/scripts/ci/prepare-btrfs-tmpdir.sh" "$outdir/btrfs.img" "$outdir/btrfs-mnt"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-helper --helper btrfs \
            --log-stdout "$tmpdir/btrfs-mnt.path" --log-stderr "$tmpdir/btrfs.err" \
            --log-rc "$tmpdir/btrfs.status" --outdir "$outdir" \
            --expected-path "$outdir/btrfs-mnt" \
            --decision "$tmpdir/btrfs.decision" --reason-file "$mod_reason_file" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/btrfs.decision" || {
            echo "$PROG: refused: cannot read helper decision" >&2
            exit 2
        }
        case $mod_decision in
            ok)
                btrfs_mnt=$outdir/btrfs-mnt
                BTRFS_TEARDOWN_IMG=$outdir/btrfs.img
                BTRFS_TEARDOWN_MNT=$outdir/btrfs-mnt
                trap cleanup_btrfs_mount EXIT
                ;;
            skip)
                read_mod_reason
                btrfs_skip=$mod_reason
                ;;
            *)
                echo "$PROG: refused: bad helper decision: $mod_decision" >&2
                exit 2
                ;;
        esac
    fi
    if [ "$need_btrfs_pair" -eq 1 ] && [ -z "$btrfs_skip" ]; then
        # One ELF seed on each of two subvolumes for the pair cells.
        # The tools are present here (the mount succeeded), so a
        # staging failure fails the run loudly instead of skipping:
        # the pair cell fails closed on a missing variable, and a
        # silent single-subvolume fallback would fail its
        # distinct-subvolume assertion anyway.
        btrfs_pair_source=
        for candidate in /bin/true /usr/bin/true /bin/sh; do
            if [ -f "$candidate" ]; then btrfs_pair_source=$candidate; break; fi
        done
        if [ -z "$btrfs_pair_source" ]; then
            echo "$PROG: cannot stage the btrfs pair: no ELF seed among /bin/true /usr/bin/true /bin/sh" >&2
            exit 1
        fi
        record_tool "$tmpdir/pair-subvol-a.stdout" "$tmpdir/pair-subvol-a.stderr" \
            "$tmpdir/pair-subvol-a.status" btrfs subvolume create "$btrfs_mnt/subvol-a"
        record_tool "$tmpdir/pair-subvol-b.stdout" "$tmpdir/pair-subvol-b.stderr" \
            "$tmpdir/pair-subvol-b.status" btrfs subvolume create "$btrfs_mnt/subvol-b"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-staging --mnt "$btrfs_mnt" --stage subvol \
            --a-stdout "$tmpdir/pair-subvol-a.stdout" --a-stderr "$tmpdir/pair-subvol-a.stderr" \
            --a-rc "$tmpdir/pair-subvol-a.status" --b-stdout "$tmpdir/pair-subvol-b.stdout" \
            --b-stderr "$tmpdir/pair-subvol-b.stderr" --b-rc "$tmpdir/pair-subvol-b.status" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        record_tool "$tmpdir/pair-cp-a.stdout" "$tmpdir/pair-cp-a.stderr" \
            "$tmpdir/pair-cp-a.status" cp "$btrfs_pair_source" "$btrfs_mnt/subvol-a/probe-a"
        record_tool "$tmpdir/pair-cp-b.stdout" "$tmpdir/pair-cp-b.stderr" \
            "$tmpdir/pair-cp-b.status" cp "$btrfs_pair_source" "$btrfs_mnt/subvol-b/probe-b"
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-staging --mnt "$btrfs_mnt" --stage cp \
            --a-stdout "$tmpdir/pair-cp-a.stdout" --a-stderr "$tmpdir/pair-cp-a.stderr" \
            --a-rc "$tmpdir/pair-cp-a.status" --b-stdout "$tmpdir/pair-cp-b.stdout" \
            --b-stderr "$tmpdir/pair-cp-b.stderr" --b-rc "$tmpdir/pair-cp-b.status" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        btrfs_pair_files=$btrfs_mnt/subvol-a/probe-a:$btrfs_mnt/subvol-b/probe-b
    fi

    # Opt-in tolerances are declared in the results, never applied silently.
    mod_rc=0
    python3 -I "$VERDICT_MOD" judge-timescale --value "${P11SCOPE_TEST_TIME_SCALE:-}" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi
    record_tool "$tmpdir/header-date.stdout" "$tmpdir/header-date.stderr" \
        "$tmpdir/header-date.status" date -u +%Y-%m-%dT%H:%M:%SZ
    mod_rc=0
    python3 -I "$VERDICT_MOD" render-header \
        --date-stdout "$tmpdir/header-date.stdout" --date-stderr "$tmpdir/header-date.stderr" \
        --date-rc "$tmpdir/header-date.status" \
        --binary "$bin" --include-long "$include_long" --include-btrfs "$include_btrfs" \
        --include-overlay "$include_overlay" --include-xfail "$include_xfail" \
        --wide "$wide" --exact "$EXACT_SELECTORS" --selectors "${SELECTORS[*]:-<none>}" \
        --out "$results" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi

    cd "$REPO_ROOT" || exit 1

    # Static skips among the selection are recorded, never silently dropped.
    # The `| tee` pipeline forks the expansion into a subshell where `set -u`
    # cannot stop the loop, so a failed print must fail loudly here instead
    # of counting phantoms toward a lying SUMMARY. Both pipeline elements
    # are captured before the verdict call, which resets PIPESTATUS (a
    # second [ ] test would only see the first one's status); echo's
    # status alone cannot see a failed tee.
    # -e is off inside this loop: the pinned skip-print order below reads
    # PIPESTATUS after the pipeline, which set -e would preempt. The
    # explicit status check is the guard; see the self-check allowlist.
    set +e # allowlist: pinned skip-print PIPESTATUS order (pre-existing sweep)
    for i in ${selected_skipped[@]+"${selected_skipped[@]}"}; do
        echo "SKIP ${SKIP_TESTS[$i]} :: ${SKIP_REASONS[$i]}" | tee -a "$results"
        print_rc=("${PIPESTATUS[@]}")
        if [ "${print_rc[0]}" -ne 0 ] || [ "${print_rc[1]}" -ne 0 ]; then
            echo "$PROG: static skip print failed for index $i" >&2
            return 1
        fi
        record_typed_verdict "${SKIP_TESTS[$i]}" SKIP
        skipped=$((skipped + 1))
    done
    set -e # allowlist: re-enable after pinned skip-print loop

    for name in ${selected_runnable[@]+"${selected_runnable[@]}"}; do
        case $name in
            *_ia32)
                if [ "$m32_ok" -eq 0 ]; then
                    skip_cell "$name" "host cc -m32 probe failed (ia32 multilib unavailable)"
                    continue
                fi
                ;;
            *broad_p11kit_admission_arithmetic)
                if [ "$p11kit_ok" -eq 0 ]; then
                    skip_cell "$name" "host python3 cannot load libp11-kit.so.0"
                    continue
                fi
                ;;
            *_never_attributed_on_ext4)
                if [ -n "$ext4loop_skip" ]; then
                    skip_cell "$name" "$ext4loop_skip"
                    continue
                fi
                ;;
        esac
        cell_env=()
        cell_tmpdir=$TMPDIR
        if [ -n "${counter_fixture_set[$name]+present}" ]; then
            if [ -n "$counter_skip" ]; then
                skip_cell "$name" "$counter_skip"
                continue
            fi
            cell_env+=(P11SCOPE_COUNTER_BANK_FIXTURE_PROVIDER="$outdir/counter-fixtures/counter-bank-provider.so"
                P11SCOPE_COUNTER_BANK_FIXTURE_WORKLOAD="$outdir/counter-fixtures/counter-bank-driver"
                P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER="$outdir/counter-fixtures/counter-bank-growth-provider.so"
                P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD="$outdir/counter-fixtures/counter-bank-growth-driver")
        fi
        if [ -n "${wrap_fixture_set[$name]+present}" ]; then
            if [ -n "$wrap_skip" ]; then
                skip_cell "$name" "$wrap_skip"
                continue
            fi
            if [ -z "${P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR:-}" ]; then
                cell_env+=(P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR="$outdir/wrap-fixtures")
            fi
        fi
        if [ -n "${btrfs_set[$name]+present}" ]; then
            if [ -n "$btrfs_skip" ]; then
                skip_cell "$name" "$btrfs_skip"
                continue
            fi
            cell_tmpdir=$btrfs_mnt
        fi
        if [ -n "${btrfs_pair_set[$name]+present}" ]; then
            if [ -z "$btrfs_pair_files" ]; then
                echo "$PROG: btrfs pair staging is missing for $name" >&2
                exit 1
            fi
            cell_env+=(P11SCOPE_TEST_BTRFS_FILES="$btrfs_pair_files")
        fi
        if [ -n "${owned_child_tmp_set[$name]+present}" ]; then
            cell_env+=(CARGO_TARGET_TMPDIR="$target_tmpdir")
        fi
        if [ -n "${getter_static_set[$name]+present}" ] \
            && [ -n "${P11SCOPE_GETTER_STATIC_APP:-}" ]; then
            cell_env+=(P11SCOPE_GETTER_STATIC_APP="$P11SCOPE_GETTER_STATIC_APP")
        fi
        short=${name##*::}
        log=$logdir/$short.log
        evdir=$eviddir/$seq-$short
        mkdir -p "$evdir" || { echo "$PROG: cannot create $evdir" >&2; exit 1; }
        echo "RUN $name [case_index=$seq]"
        record_tool "$tmpdir/cell-start.stdout" "$tmpdir/cell-start.stderr" \
            "$tmpdir/cell-start.status" date +%s
        matrix_env=()
        if [ -n "${full_matrix_set[$name]+present}" ]; then
            matrix_env=(-u WP7_STOP_PREPS -u WP7_STOP_OFFSETS)
        fi
        limit=${cell_limit[$name]-}
        if [ -z "$limit" ]; then
            if [ -n "${default_set[$name]+present}" ]; then
                limit=$CELL_LIMIT_MIN
            else
                limit=$CELL_LIMIT_UNMEASURED
            fi
        fi
        record_tool_merged "$log" "$log.status" \
            env ${matrix_env[@]+"${matrix_env[@]}"} P11SCOPE_TASK4_EVIDENCE_DIR="$evdir" \
            P11SCOPE_TASK4_CASE_INDEX="$seq" TMPDIR="$cell_tmpdir" \
            P11SCOPE_TYPED_FAILURE_PATH="$evdir/typed-failure.json" \
            ${cell_env[@]+"${cell_env[@]}"} \
            python3 -I "$CELL_RUNNER" "$limit" "$bin" --exact "$name" --ignored --test-threads=1 --nocapture
        record_tool "$tmpdir/cell-end.stdout" "$tmpdir/cell-end.stderr" \
            "$tmpdir/cell-end.status" date +%s
        seq=$((seq + 1))
        mod_cell_args=()
        if [ -n "${full_matrix_set[$name]+present}" ]; then
            IFS= read -r mod_bin_rc <"$log.status" || {
                echo "$PROG: refused: cannot read cell status" >&2
                exit 2
            }
            record_tool "$log.verdict" "$log.verdict.err" "$log.verdict.status" \
                python3 -I "$JOINT_VERDICT" --cell "$name" --status "$mod_bin_rc" \
                --format lines "$log"
            mod_cell_args+=(--joint-stdout "$log.verdict" --joint-rc "$log.verdict.status")
        fi
        if [ -n "${xfail_reason[$name]+present}" ]; then
            mod_cell_args+=(--xfail-sig "${xfail_sig[$name]}" --xfail-reason "${xfail_reason[$name]}")
        fi
        if [ -n "${typed_known_set[$name]+present}" ]; then
            mod_cell_args+=(--typed-known)
        fi
        mod_rc=0
        python3 -I "$VERDICT_MOD" judge-cell \
            --name "$name" --log "$log" --log-rc "$log.status" \
            --start-stdout "$tmpdir/cell-start.stdout" --start-rc "$tmpdir/cell-start.status" \
            --end-stdout "$tmpdir/cell-end.stdout" --end-rc "$tmpdir/cell-end.status" \
            --sidecar "$evdir/typed-failure.json" --limit "$limit" \
            --counters "$verdict_counters" --verdicts "$TYPED_VERDICTS" \
            --tee "$results" \
            ${mod_cell_args[@]+"${mod_cell_args[@]}"} || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
    done

    mod_rc=0
    python3 -I "$VERDICT_MOD" render-summary \
        --counters "$verdict_counters" --static-skipped "$skipped" \
        --tee "$results" || mod_rc=$?
    if [ "$mod_rc" -ne 0 ]; then
        exit "$mod_rc"
    fi
    mod_ledger_args=(--converter-stdout /dev/null --converter-stderr /dev/null \
        --converter-rc /dev/null --checker-skipped)
    if [ -n "${P11SCOPE_KNOWN_FAILING_RESULTS:-}" ] && [ -n "${P11SCOPE_KNOWN_FAILING_HOST:-}" ]; then
        record_tool "$tmpdir/ledger-converter.stdout" "$tmpdir/ledger-converter.stderr" \
            "$tmpdir/ledger-converter.status" \
            python3 -I "$REPO_ROOT/scripts/ci/privileged-lib-results.py" \
            "$TYPED_SELECTION" "$TYPED_VERDICTS" "$P11SCOPE_KNOWN_FAILING_RESULTS" "$P11SCOPE_KNOWN_FAILING_HOST"
        mod_rc=0
        python3 -I "$VERDICT_MOD" gate-step --step converter \
            --step-rc "$tmpdir/ledger-converter.status" --decision "$tmpdir/ledger-gate.decision" || mod_rc=$?
        if [ "$mod_rc" -ne 0 ]; then
            exit "$mod_rc"
        fi
        IFS= read -r mod_decision <"$tmpdir/ledger-gate.decision" || {
            echo "$PROG: refused: cannot read ledger gate decision" >&2
            exit 2
        }
        if [ "$mod_decision" = "proceed" ]; then
            record_tool "$tmpdir/ledger-checker.stdout" "$tmpdir/ledger-checker.stderr" \
                "$tmpdir/ledger-checker.status" \
                python3 -I "$REPO_ROOT/scripts/check-known-failing.py" --results "$P11SCOPE_KNOWN_FAILING_RESULTS"
            mod_ledger_args=(--converter-stdout "$tmpdir/ledger-converter.stdout" \
                --converter-stderr "$tmpdir/ledger-converter.stderr" \
                --converter-rc "$tmpdir/ledger-converter.status" \
                --checker-stdout "$tmpdir/ledger-checker.stdout" \
                --checker-stderr "$tmpdir/ledger-checker.stderr" \
                --checker-rc "$tmpdir/ledger-checker.status")
        else
            mod_ledger_args=(--converter-stdout "$tmpdir/ledger-converter.stdout" \
                --converter-stderr "$tmpdir/ledger-converter.stderr" \
                --converter-rc "$tmpdir/ledger-converter.status" \
                --checker-skipped)
        fi
    fi
    mod_rc=0
    python3 -I "$VERDICT_MOD" judge-campaign \
        --counters "$verdict_counters" \
        "${mod_ledger_args[@]+"${mod_ledger_args[@]}"}" || mod_rc=$?
    if [ "$quick" -eq 1 ]; then
        echo "$slow_left slow cells NOT run (--quick); a run without --quick runs them" | tee -a "$results"
    fi
    exit "$mod_rc"
}

main "$@"
