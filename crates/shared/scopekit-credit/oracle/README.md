<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Oracle shim sources (scratch application kit)

The `src/.../oracle_*.rs` files beside this note are the exact
test-only harness sources the `../tests/corpus/oracle.txt` capture ran
under. That capture ran at `85a4fb307`; the kit was carried forward to
`656260c35` by item-identity comparison (see `../ORACLE.md`), not by a
fresh capture at the new base. Every `src/...` path in the table below
exists under `oracle/` and copies to the same relative path in scratch.
The shims compile only as in-module shims (they use `super::` for
private items); to re-apply:

1. `git archive 656260c35 | tar -x -C <scratch>`; copy
   `tests/corpus/*.txt` to `<scratch>/oracle_inputs/`.
2. Copy each file below to the same relative path in scratch and append
   its declaration line to the target file (all scratch-only, never
   committed to product source):

The stride and certification shims still import the original FoldStride and
cert_unit from the pinned base, not from the current product. The table links
their current owner or caller; no shim, input or captured outcome changed.

| File | Declare in | Declaration line | Current anchors for the shim inputs |
|---|---|---|---|
| `src/oracle_common.rs` | `src/lib.rs` | `#[cfg(test)]` + `mod oracle_common;` | — (std only; the other shims import from here) |
| `src/semantics_objects/oracle_slices.rs` | `src/semantics_objects.rs` | `#[cfg(test)]` + `#[path = "semantics_objects/oracle_slices.rs"] mod oracle_slices;` | `src/semantics_objects/credit.rs::struct Credit` |
| `src/attach/inventory/oracle_capture.rs` | `src/attach/inventory/capture.rs` | `#[cfg(test)]` + `#[path = "oracle_capture.rs"] mod oracle_capture;` | `src/attach/inventory/capture.rs::struct InfoRetryBudget`, `src/attach/inventory/capture.rs::const INFO_RETURN_RETRY_PER_EXTEND` |
| `src/attach/inventory/oracle_activation.rs` | `src/attach/inventory/activation.rs` | `#[cfg(all(test, not(feature = "stub-object-attributes")))]` + `#[path = "oracle_activation.rs"] mod oracle_activation;` | `src/attach/inventory/activation.rs::struct ScrubBudget`, `src/attach/inventory/activation.rs::const INFO_SCRUB_OPS_PER_POLL` |
| `src/process/oracle_leader_exit.rs` | `src/process/leader_exit.rs` | `#[cfg(test)]` + `#[path = "oracle_leader_exit.rs"] mod oracle_leader_exit;` | `src/process/leader_exit.rs::struct LeaderExitReadBudget` |
| `src/discovery/oracle_count_eligibility.rs` | `src/discovery/inventory_count_eligibility.rs` | `#[cfg(test)]` + `#[path = "oracle_count_eligibility.rs"] mod oracle_count_eligibility;` | `src/discovery/inventory_count_eligibility.rs::struct RecoveryWorkBudget` |
| `src/discovery/oracle_coordinator.rs` | `src/discovery/inventory_coordinator.rs` | `#[cfg(test)]` + `#[path = "oracle_coordinator.rs"] mod oracle_coordinator;` | `crates/shared/scopekit-credit/src/stride.rs::struct Stride`, `src/discovery/inventory_coordinator.rs::struct HolderScanBudget`, `src/discovery/inventory_coordinator.rs::const FOLD_PLAN_STRIDE`, `src/discovery/native_binding.rs::const HOLDER_SCAN_UNITS_PER_VISIT`, `src/discovery/native_binding.rs::const RESIGHT_VISITS_PER_PASS` |
| `src/inventory/semantics/joint/oracle_machine.rs` | `src/inventory/semantics/joint/machine.rs` | `#[cfg(test)]` + `#[path = "oracle_machine.rs"] mod oracle_machine;` | `src/inventory/semantics/joint/machine.rs::struct JointWorkBudget` |
| `src/scope/oracle_cgroup.rs` | `src/scope/inventory_cgroup.rs` | `#[cfg(test)]` + `#[path = "oracle_cgroup.rs"] mod oracle_cgroup;` | `src/scope/inventory_cgroup.rs::fn charge`, `src/scope/inventory_cgroup.rs::struct CgroupWalkLimits` |
| `src/discovery/oracle_scan_pass.rs` | `src/discovery/scan_pass.rs` | `#[cfg(test)]` + `#[path = "oracle_scan_pass.rs"] mod oracle_scan_pass;` | `src/discovery/scan_pass.rs::enum ChargeOutcome`, `src/discovery/scan_pass.rs::struct ScanPassOwner`, `src/discovery/scan.rs::struct ScanLimits`, `src/discovery/scan/budget.rs::const DEFAULT_WORK_CEILING` |
| `src/inventory/oracle_provider_info.rs` | `src/inventory/provider_info.rs` | `#[cfg(test)]` + `#[path = "oracle_provider_info.rs"] mod oracle_provider_info;` | `src/inventory/provider_info.rs::struct InfoJoin`, `src/inventory/provider_info.rs::struct MechanismRow`, `src/inventory/provider_info.rs::struct TokenRow`, `src/inventory/provider_info.rs::const INFO_FOLD_ROWS_PER_CALL`, `src/discovery/caller_registry/caller_identity.rs::struct CallerId`, `src/discovery/caller_registry/caller_identity.rs::struct ModuleId` |
| `src/process/oracle_metered_io.rs` | `src/process/metered_io.rs` | `#[cfg(test)]` + `#[path = "oracle_metered_io.rs"] mod oracle_metered_io;` | `src/process/metered_io.rs::fn find_line`, `src/process/metered_io.rs::const CHUNK_BYTES`, `src/process/metered_io.rs::const MAX_ROW_BYTES` |
| `src/inventory/diff/oracle_input.rs` | `src/inventory/diff/input.rs` | `#[cfg(test)]` + `#[path = "oracle_input.rs"] mod oracle_input;` | `src/inventory/diff/input.rs::struct InputLimits`, `src/inventory/diff/input.rs::struct ParseBudget` |
| `src/run/oracle_run_ready.rs` | `src/run/account_tick.rs` | `#[cfg(test)]` + `#[path = "oracle_run_ready.rs"] mod oracle_run_ready;` | `src/run/account_tick.rs::struct ReadyBudget`, `src/run/account_display.rs::const DRAIN_TICK_MAX_RECORDS`, `src/run/account_display.rs::const DRAIN_TICK_WALL` |
| `src/inventory/oracle_cert.rs` | `src/inventory/mod.rs` | `#[cfg(test)]` + `#[path = "oracle_cert.rs"] mod oracle_cert;` | `src/inventory/dashboard_run.rs::fn retire_rendered_callers_with_stop` |

3. `cargo test -p p11scope --lib oracle_ -- --nocapture`, three times;
   the sorted `ORACLE|` lines must be byte-identical; that sorted file
   is the committed `tests/corpus/oracle.txt`.
4. `scripts/merge_oracle.py --check tests/corpus/oracle.txt` (must be
   clean; the join is keyed so order never matters) then
   `scripts/merge_oracle.py --write tests/corpus/oracle.txt`.
