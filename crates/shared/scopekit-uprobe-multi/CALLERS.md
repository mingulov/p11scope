<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->

# scopekit-uprobe-multi live ownership

The crate owns group attachment, bisection and typed stop classification.
Inventory and Detailed own scope selection, link custody, and their retry or fallback policy.
The canonical source is unchanged at the B1 ownership cut; the old crate and live mirrors are retired.
`scripts/check-callers.py` requires one locked normal owner, rejects revived wiring, and closes
both inventories below. The fixed differential corpora remain the owner behavior oracle.

## Owned declarations

| site | canonical item | disposition |
|------|----------------|-------------|
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:52` `BPF_LINK_CREATE` | `scopekit_uprobe_multi::BPF_LINK_CREATE` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:53` `BPF_PROG_LOAD` | `scopekit_uprobe_multi::BPF_PROG_LOAD` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:54` `BPF_PROG_TYPE_KPROBE` | `scopekit_uprobe_multi::BPF_PROG_TYPE_KPROBE` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:55` `BPF_TRACE_UPROBE_MULTI` | `scopekit_uprobe_multi::BPF_TRACE_UPROBE_MULTI` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:59` `BPF_F_UPROBE_MULTI_RETURN` | `scopekit_uprobe_multi::BPF_F_UPROBE_MULTI_RETURN` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:63` `multi_link_flags` | `scopekit_uprobe_multi::multi_link_flags` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:70` `LinkAttr` | `scopekit_uprobe_multi::LinkAttr` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:89` `bpf` | `scopekit_uprobe_multi::bpf` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:99` `zeroed` | `scopekit_uprobe_multi::zeroed` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:111` `ProgAttr` | `scopekit_uprobe_multi::ProgAttr` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:147` `SCRATCH_INSNS` | `scopekit_uprobe_multi::SCRATCH_INSNS` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:157` `SCRATCH_PROG_NAME` | `scopekit_uprobe_multi::SCRATCH_PROG_NAME` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:173` `prog_load_scratch_multi` | `scopekit_uprobe_multi::prog_load_scratch_multi` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:194` `link_create_uprobe_multi` | `scopekit_uprobe_multi::link_create_uprobe_multi` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:206` `link_create_uretprobe_multi` | `scopekit_uprobe_multi::link_create_uretprobe_multi` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:223` `link_create_multi` | `scopekit_uprobe_multi::link_create_multi` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:269` `attach_group` | `scopekit_uprobe_multi::attach_group` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:288` `is_permission_err` | `scopekit_uprobe_multi::is_permission_err` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:297` `is_exhaustion_err` | `scopekit_uprobe_multi::is_exhaustion_err` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:311` `is_unsupported_kernel_errno` | `scopekit_uprobe_multi::is_unsupported_kernel_errno` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:319` `GroupHalt` | `scopekit_uprobe_multi::GroupHalt` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:327` `GroupHalt::fmt` | `scopekit_uprobe_multi::GroupHalt::fmt` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:336` `GroupHalt::source` | `scopekit_uprobe_multi::GroupHalt::source` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:349` `BisectHalt` | `scopekit_uprobe_multi::BisectHalt` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:356` `BisectHalt::fmt` | `scopekit_uprobe_multi::BisectHalt::fmt` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:373` `RefusedSite` | `scopekit_uprobe_multi::RefusedSite` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:382` `split_error` | `scopekit_uprobe_multi::split_error` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:401` `TryAttach` | `scopekit_uprobe_multi::TryAttach` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:403` `bisect_attach` | `scopekit_uprobe_multi::bisect_attach` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:413` `bisect_attach_counted` | `scopekit_uprobe_multi::bisect_attach_counted` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:474` `BPF_MAP_CREATE` | `scopekit_uprobe_multi::BPF_MAP_CREATE` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:475` `BPF_MAP_LOOKUP_ELEM` | `scopekit_uprobe_multi::BPF_MAP_LOOKUP_ELEM` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:476` `BPF_MAP_TYPE_ARRAY` | `scopekit_uprobe_multi::BPF_MAP_TYPE_ARRAY` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:481` `MapCreateAttr` | `scopekit_uprobe_multi::MapCreateAttr` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:491` `MapElemAttr` | `scopekit_uprobe_multi::MapElemAttr` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:503` `insn` | `scopekit_uprobe_multi::insn` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:520` `counting_insns` | `scopekit_uprobe_multi::counting_insns` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:540` `p11scope_multi_pid_filter_probe_target` | `scopekit_uprobe_multi::p11scope_multi_pid_filter_probe_target` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:547` `split_maps_line` | `scopekit_uprobe_multi::split_maps_line` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:566` `own_function_offset` | `scopekit_uprobe_multi::own_function_offset` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:599` `PidFilterHits` | `scopekit_uprobe_multi::PidFilterHits` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:607` `PidFilterHits::proves_pid_scope` | `scopekit_uprobe_multi::PidFilterHits::proves_pid_scope` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:628` `probe_pid_filter_hits` | `scopekit_uprobe_multi::probe_pid_filter_hits` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:634` `probe_pid_filter_with` | `scopekit_uprobe_multi::probe_pid_filter_with` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:756` `cloexec_pipe` | `scopekit_uprobe_multi::cloexec_pipe` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:767` `read_handshake` | `scopekit_uprobe_multi::read_handshake` | OWNED |
| `crates/shared/scopekit-uprobe-multi/src/lib.rs:787` `tests` | `scopekit_uprobe_multi::tests` | OWNED |

## External callers and references

| site | enclosing symbol | kind | disposition | notes |
|------|------------------|------|-------------|-------|
| `Cargo.lock:614` | `<top>` | `lock` | LIST | Canonical package and observer lock dependency |
| `Cargo.lock:939` | `<top>` | `lock` | LIST | Canonical package and observer lock dependency |
| `Cargo.toml:43` | `<top>` | `manifest` | LIST | Canonical normal dependency or workspace member |
| `Cargo.toml:72` | `<top>` | `manifest` | LIST | Canonical normal dependency or workspace member |
| `architecture/crates.toml:77` | `<top>` | `list` | LIST | Canonical architecture path, owner, or normal edge |
| `architecture/crates.toml:78` | `<top>` | `list` | LIST | Canonical architecture path, owner, or normal edge |
| `architecture/crates.toml:96` | `<top>` | `list` | LIST | Canonical architecture path, owner, or normal edge |
| `architecture/size-exceptions.d/m2-v081-m2-a5-uprobe-multi.toml:9` | `<top>` | `list` | LIST | Unchanged size cap for the retained source |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:122` | `<top>` | `list` | LIST | Switched-crate scope entry keeps the canonical implementation scanned |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:656` | `<top>` | `list` | LIST | Test-seed root pin names the canonical package |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:687` | `<top>` | `list` | LIST | Explicit target-root pin names the canonical lib |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:690` | `<top>` | `list` | LIST | Production-root pin names the canonical lib |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:760` | `<top>` | `list` | LIST | Skip-rule canary pins the canonical package unskipped |
| `crates/shared/scopekit-hostenv/CALLERS.md:127` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:128` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:129` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:130` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:131` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:132` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:133` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:134` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:135` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:136` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:137` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:138` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/CALLERS.md:139` | `<top>` | `prose` | PROSE | Sibling battery row cites the canonical implementation |
| `crates/shared/scopekit-hostenv/scripts/callers_scan.py:674` | `<top>` | `list` | LIST | Switched-crate scope entry keeps the canonical implementation scanned |
| `crates/shared/scopekit-identity/scripts/check-callers.py:449` | `<top>` | `list` | LIST | Retained canonical source scope row |
| `crates/shared/scopekit-procfs/CALLERS.md:1739` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1740` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1741` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1742` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1732` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1733` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1734` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1735` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1736` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1737` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/CALLERS.md:1738` | `<top>` | `prose` | PROSE | Canonical sibling source citation |
| `crates/shared/scopekit-procfs/scripts/mutation-sweep.py:757` | `<top>` | `list` | LIST | Existing planted test-context query follows the retained canonical declaration |
| `crates/shared/scopekit-procfs/scripts/mutation-sweep.py:882` | `<top>` | `list` | LIST | Planted wrapper-guard marker names the retained canonical reader |
| `scripts/ci/split-proof.sh:34` | `<top>` | `script` | SCRIPT | Includes the canonical crate in source proof and selects it for scoped cleaning |
| `scripts/ci/split-proof.sh:45` | `<top>` | `script` | SCRIPT | Includes the canonical crate in source proof and selects it for scoped cleaning |
| `scripts/dev/enumerate-test-paths.py:31` | `<top>` | `list` | LIST | Includes the canonical crate in the test-source scope |
| `scripts/dev/regenerate-reader-inventory.py:64` | `<top>` | `list` | LIST | Canonical source exception in the inventory scope |
| `scripts/dev/split-targets.txt:6` | `<top>` | `prose` | PROSE | Canonical split exception path |
| `scripts/measure-verifier-headroom.py:53` | `<top>` | `prose` | PROSE | Provenance comment cites the canonical counting_insns source |
| `scripts/qualify-release-matrix.sh:545` | `<top>` | `script` | SCRIPT | Builds the canonical host target; keeps the established p11scope-bpfmulti artifact basename |
| `scripts/release-notices.py:243` | `<top>` | `list` | LIST | Canonical Cargo package in project license inputs |
| `src/attach.rs:34` | `<top>` | `use` | SERVED | imports BPF_PROG_LOAD, BPF_PROG_TYPE_KPROBE, GroupHalt, attach_group, bisect_attach |
| `src/attach/counter_banks/budgets.rs:752` | `counter_multi_requirements` | `path` | SERVED | RefusedSite in a turbofish |
| `src/attach/image_bank_proof.rs:1721` | `attach_direct_entry` | `path` | SERVED | calls attach_group |
| `src/attach/image_bank_proof.rs:1742` | `attach_direct_entry` | `path` | SERVED | calls attach_group |
| `src/attach/image_bank_proof.rs:1786` | `attach_entry` | `comment` | PROSE | doc names the canonical crate |
| `src/attach/image_bank_proof.rs:1787` | `attach_entry` | `comment` | PROSE | doc cites crates/shared/scopekit-uprobe-multi/src/lib.rs:248 |
| `src/attach/image_bank_proof.rs:1810` | `attach_entry` | `path` | SERVED | calls attach_group |
| `src/attach/image_bank_proof.rs:1831` | `attach_entry` | `path` | SERVED | calls attach_group |
| `src/attach/image_bank_proof.rs:1894` | `attach_ref` | `path` | SERVED | calls attach_group |
| `src/attach/inventory/activation.rs:21` | `<top>` | `use` | SERVED | Imports the canonical BisectHalt type |
| `src/attach/inventory/activation.rs:316` | `InventoryLinkIo::attach_entry_group` | `path` | SERVED | Constructs typed default Unsupported |
| `src/attach/inventory/activation.rs:330` | `InventoryLinkIo::attach_return_group` | `path` | SERVED | Constructs typed default Unsupported |
| `src/attach/inventory/activation.rs:1303` | `AyaInventoryLinkIo::attach_entry_group` | `path` | SERVED | Uses canonical counted bisection |
| `src/attach/inventory/activation.rs:1306` | `AyaInventoryLinkIo::attach_entry_group` | `path` | SERVED | Provides the entry attach operation |
| `src/attach/inventory/activation.rs:1359` | `AyaInventoryLinkIo::attach_return_group` | `path` | SERVED | Uses canonical counted bisection |
| `src/attach/inventory/activation.rs:1362` | `AyaInventoryLinkIo::attach_return_group` | `path` | SERVED | Provides the return attach operation |
| `src/attach/inventory/callers.rs:452` | `bpf_map_batch_syscall` | `comment` | PROSE | doc cites the crates/shared/scopekit-uprobe-multi style |
| `src/attach/inventory/capture.rs:2356` | `retry_info_returns` | `path` | SERVED | matches BisectHalt |
| `src/attach/inventory/capture.rs:2357` | `retry_info_returns` | `path` | SERVED | matches GroupHalt::Exhausted |
| `src/attach/inventory/capture.rs:2375` | `retry_info_returns` | `path` | SERVED | matches BisectHalt |
| `src/attach/inventory/capture.rs:2376` | `retry_info_returns` | `path` | SERVED | matches GroupHalt::Unsupported |
| `src/attach/inventory/capture.rs:3007` | `attach_info_return_group` | `path` | SERVED | builds BisectHalt |
| `src/attach/inventory/capture.rs:3008` | `attach_info_return_group` | `path` | SERVED | builds GroupHalt::Exhausted |
| `src/attach/inventory/capture.rs:3031` | `attach_info_return_group` | `path` | SERVED | builds BisectHalt |
| `src/attach/inventory/capture.rs:3032` | `attach_info_return_group` | `path` | SERVED | builds GroupHalt::Unsupported |
| `src/attach/inventory/capture.rs:3256` | `extend_groups_with` | `path` | SERVED | matches BisectHalt |
| `src/attach/inventory/capture.rs:3257` | `extend_groups_with` | `path` | SERVED | matches GroupHalt::Exhausted |
| `src/attach/inventory/capture.rs:3269` | `extend_groups_with` | `path` | SERVED | matches BisectHalt |
| `src/attach/inventory/capture.rs:3270` | `extend_groups_with` | `path` | SERVED | matches GroupHalt::Unsupported |
| `src/attach/inventory/capture/tests.rs:305` | `attach_entry_group` | `path` | SERVED | test double returns BisectHalt |
| `src/attach/inventory/capture/tests.rs:333` | `attach_entry_group` | `path` | SERVED | test double builds BisectHalt |
| `src/attach/inventory/capture/tests.rs:334` | `attach_entry_group` | `path` | SERVED | test double builds GroupHalt::Unsupported |
| `src/attach/inventory/capture/tests.rs:342` | `attach_entry_group` | `path` | SERVED | test double builds BisectHalt |
| `src/attach/inventory/capture/tests.rs:343` | `attach_entry_group` | `path` | SERVED | test double builds GroupHalt::Exhausted |
| `src/attach/inventory/capture/tests.rs:384` | `attach_return_group` | `path` | SERVED | test double returns BisectHalt |
| `src/attach/inventory/capture/tests.rs:392` | `attach_return_group` | `path` | SERVED | test double builds BisectHalt |
| `src/attach/inventory/capture/tests.rs:393` | `attach_return_group` | `path` | SERVED | test double builds GroupHalt::Unsupported |
| `src/attach/inventory/capture/tests.rs:400` | `attach_return_group` | `path` | SERVED | test double builds BisectHalt |
| `src/attach/inventory/capture/tests.rs:401` | `attach_return_group` | `path` | SERVED | test double builds GroupHalt::Exhausted |
| `src/attach/load.rs:913` | `kernel_multi_pid_filter` | `comment` | PROSE | doc names probe_pid_filter_hits |
| `src/attach/load.rs:927` | `kernel_multi_pid_filter` | `path` | SERVED | calls probe_pid_filter_hits |
| `src/attach/multi_host.rs:285` | `require_multi_capable_host` | `path` | SERVED | passes prog_load_scratch_multi as a fn item |
| `src/attach/multi_host.rs:287` | `require_multi_capable_host` | `path` | SERVED | calls attach_group |
| `src/attach/selected_detailed/multi.rs:14` | `tests` | `use` | SERVED | imports GroupHalt, bisect_attach inside mod tests |
| `src/uretprobe_hazard.rs:884` | `probe_parent` | `path` | SERVED | calls attach_group for the self-probe |
| `tests/artifact_contracts.rs:35056` | `LICENSE_MANIFESTS` | `list` | LIST | Manifest license assertion uses the canonical path |
| `tests/release_compiler_contracts.rs:291` | `rust_version_declarations_track_the_release_compiler` | `list` | LIST | Rust-version assertion uses the canonical path |
| `tests/workspace_contracts/twins_scope.rs:74` | `twin_scope_bpf_multi_covered` | `list` | LIST | Synthetic large-file scope still reaches the transferred library |
| `tests/workspace_contracts/twins_scope.rs:83` | `twin_scope_bpf_multi_covered` | `list` | LIST | Synthetic large-file scope still reaches the transferred library |
| `third-party/README.md:20` | `<top>` | `prose` | PROSE | License and origin of the canonical crate |
