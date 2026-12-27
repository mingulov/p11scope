#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# witness-cli-vng.sh TESTBIN OUTDIR KERNEL — run the pre-arm witness CLI
# cells as root inside one virtme-ng guest booted on KERNEL (a mainline
# tag such as v6.6.157, or a release candidate such as v7.4-rc1) via
# scripts/ci/run-witness-cli.sh, and judge the rows exactly like the host
# leg. Guest layout, outputs and exit codes: cli-cells-vng.sh.
#
# WITNESS_VNG_CACHE overrides the vng cache root for tests.
#
# Apt prerequisites on a GitHub ubuntu-26.04 runner (installed by the
# calling workflow, not here): busybox-static qemu-system-x86 qemu-utils
# seabios ipxe-qemu gcc (the cells compile their runtime workload in the
# guest) softhsm2 (the guest shares the runner rootfs, so the provider
# cells see the runner's SoftHSM install) opensc (pkcs11-tool
# for the learned-provider cell). virtme-ng comes from
# pipx at the workflow's pinned CI_VNG_VERSION.
set -u

VNG_NAME=witness-cli-vng.sh
RUNNER_NAME=run-witness-cli.sh
TEST_HOOK=${WITNESS_CLI_VNG_TEST:-0}
VNG_CACHE="${WITNESS_VNG_CACHE:-$HOME/.cache/virtme-ng}"
GUEST_WORK=/tmp/witness-work
DROP_TARGET=0
INTERMITTENT=(privileged_profile_pid_prearm_clean_exact_counts)

# The library exits itself; the last word covers a missing file.
# shellcheck source=scripts/ci/cli-cells-vng.sh disable=SC2317
. "${0%"${0##*/}"}./cli-cells-vng.sh" || exit 2
