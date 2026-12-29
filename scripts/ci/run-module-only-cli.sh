#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# run-module-only-cli.sh TESTBIN OUTDIR
# run-module-only-cli.sh --self-test | --list-cells
#
# Runs the module-only CLI cells (tests/module_only_cli.rs) as root. The
# module-only CI job calls this on the host leg directly and inside vng
# guests via scripts/ci/module-only-cli-vng.sh.
# Judging, result rows and exit codes: cli-cells.sh.
#
# TESTBIN is the built module_only_cli test executable (cargo test
# --test module_only_cli --no-run); the observer it drives is its
# build-time CARGO_BIN_EXE_p11scope sibling. OUTDIR receives
# results.jsonl, summary.txt and one <test>.log per cell.
#
# The privileged_every_call_* cells ask one thing of each library and way of
# naming it: are all its calls counted. The red ones are KI-68 rows in
# tests/known-failing.json.
#
# Apt prerequisites on ubuntu-26.04: gcc (the cells compile their runtime
# workloads), softhsm2 (provider plus token tooling), libnss3, opensc and
# p11-kit-modules (the other real libraries), beyond the base image (bash,
# coreutils, python3).
set -u
umask 022

CELL_RUNNER=run-module-only-cli
# Traversal (never listing) for the run cell's demoted owned child, which
# reaches its workload and ledger as the invoking user while the test
# stages them as root (cf. OWNED_CHILD_TMP_TESTS in
# run-privileged-lib-tests.sh). Without o+x the run cell hangs on its
# GO/ledger paths under sudo and times out.
SCRATCH_MODE=711
CELLS=(
privileged_profile_pid_module_only_exact_counts
privileged_profile_pid_module_only_target_exit_ends_capture
privileged_profile_system_module_only_exact_counts
privileged_profile_system_module_only_unlisted_zero_records
privileged_run_module_only_exact_counts
privileged_every_call_only_getfunctionlist_module_only
privileged_every_call_only_getfunctionlist_module
privileged_every_call_only_getfunctionlist_module_prearm
privileged_every_call_only_getinterface_module_only
privileged_every_call_only_getinterface_module
privileged_every_call_only_getinterface_module_prearm
privileged_every_call_only_getinterfacelist_module_only
privileged_every_call_only_getinterfacelist_module
privileged_every_call_only_getinterfacelist_module_prearm
privileged_every_call_only_nss_names_module_only
privileged_every_call_only_nss_names_module
privileged_every_call_only_nss_names_module_prearm
privileged_every_call_exports_all_module_only
privileged_every_call_exports_all_module
privileged_every_call_exports_all_module_prearm
privileged_every_call_heap_table_module_only
privileged_every_call_heap_table_module
privileged_every_call_heap_table_module_prearm
privileged_every_call_table_into_unlisted_module_only
privileged_every_call_table_into_unlisted_module
privileged_every_call_table_into_unlisted_module_prearm
privileged_every_call_softhsm_module_only
privileged_every_call_softhsm_module
privileged_every_call_softhsm_module_prearm
privileged_every_call_nss_softokn_module_only
privileged_every_call_nss_softokn_module
privileged_every_call_nss_softokn_module_prearm
privileged_every_call_opensc_module_only
privileged_every_call_opensc_module
privileged_every_call_opensc_module_prearm
privileged_every_call_p11_kit_proxy_module_only
privileged_every_call_p11_kit_proxy_module
privileged_every_call_p11_kit_proxy_module_prearm
)

# shellcheck source=scripts/ci/cli-cells.sh
. "${0%"${0##*/}"}./cli-cells.sh" || exit 2
cli_cells_main "$@"
