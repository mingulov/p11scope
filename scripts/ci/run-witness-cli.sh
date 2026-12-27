#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# run-witness-cli.sh TESTBIN OUTDIR
# run-witness-cli.sh --self-test | --list-cells
#
# Runs the pre-arm witness and learned-provider CLI cells
# (tests/prearm_witness_cli.rs) as root. The witness-cli CI job calls this
# on the host leg directly and inside vng guests via
# scripts/ci/witness-cli-vng.sh.
# Judging, result rows and exit codes: cli-cells.sh.
#
# TESTBIN is the built prearm_witness_cli test executable (cargo test
# --test prearm_witness_cli --no-run); the observer it drives is its
# build-time CARGO_BIN_EXE_p11scope sibling. OUTDIR receives
# results.jsonl, summary.txt and one <test>.log per cell.
#
# Apt prerequisites on ubuntu-26.04: gcc (the cells compile their runtime
# SoftHSM workload) and softhsm2 (provider plus token tooling), beyond
# the base image (bash, coreutils, python3).
set -u
umask 022

CELL_RUNNER=run-witness-cli
SCRATCH_MODE=700
CELLS=(
privileged_profile_pid_prearm_clean_exact_counts
privileged_profile_cgroup_prearm_clean_exact_counts
privileged_profile_system_prearm_clean_exact_counts
privileged_profile_system_learned_provider_second_round_catches_oneshots
privileged_profile_metrics_system_prearm_clean_exact_counts
privileged_profile_pid_prearm_twin_exact_window
privileged_trace_system_prearm_clean_exact_counts
privileged_trace_system_prearm_shared_provider_honest_accounting
privileged_profile_system_learned_provider_private_mount_is_learned_and_counted
)

# shellcheck source=scripts/ci/cli-cells.sh
. "${0%"${0##*/}"}./cli-cells.sh" || exit 2
cli_cells_main "$@"
