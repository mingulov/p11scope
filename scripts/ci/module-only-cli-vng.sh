#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# module-only-cli-vng.sh TESTBIN OUTDIR KERNEL — run the module-only CLI
# cells as root inside one virtme-ng guest booted on KERNEL (a mainline
# tag such as v6.6.157, or a release candidate such as v7.4-rc1) via
# scripts/ci/run-module-only-cli.sh, and judge the rows exactly like the host
# leg. Guest layout, outputs and exit codes: cli-cells-vng.sh.
#
# MODULE_ONLY_VNG_CACHE overrides the vng cache root for tests.
#
# Apt prerequisites on a GitHub ubuntu-26.04 runner (installed by the
# calling workflow, not here): busybox-static qemu-system-x86 qemu-utils
# seabios ipxe-qemu gcc (the cells compile their runtime workload in the
# guest) softhsm2 (the guest shares the runner rootfs, so the provider
# cells see the runner's SoftHSM install). virtme-ng comes from
# pipx at the workflow's pinned CI_VNG_VERSION.
set -u

VNG_NAME=module-only-cli-vng.sh
RUNNER_NAME=run-module-only-cli.sh
TEST_HOOK=${MODULE_ONLY_CLI_VNG_TEST:-0}
VNG_CACHE="${MODULE_ONLY_VNG_CACHE:-${WITNESS_VNG_CACHE:-$HOME/.cache/virtme-ng}}"
GUEST_WORK=/tmp/module-only-work
DROP_TARGET=1
# The KI-68 rows of the known-failing list, as in the workflow's gate.
INTERMITTENT=(
    privileged_every_call_heap_table_module_only
    privileged_every_call_heap_table_module
    privileged_every_call_heap_table_module_prearm
    privileged_every_call_p11_kit_proxy_module_only
    privileged_every_call_p11_kit_proxy_module
    privileged_every_call_p11_kit_proxy_module_prearm
)

# The library exits itself; the last word covers a missing file.
# shellcheck source=scripts/ci/cli-cells-vng.sh disable=SC2317
. "${0%"${0##*/}"}./cli-cells-vng.sh" || exit 2
