<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-uprobe-multi`

Base: `66ca0b36a` (= v0.8.0). Line numbers are
machine-checked at the lane HEAD (this commit): the old file is
byte-identical to base (no diff for `crates/bpf-multi/`), so PORTED
markers match base too, while registry rows (`Cargo.lock` etc.) are
inherently HEAD-pinned.

## Method

Machine-checked, strict both ways. `scripts/check-callers.py` (run by
`tests/callers_closure.rs`, with committed negative controls in
`tests/callers_negatives.rs`) walks the worktree with an explicit
recursive scan — an unreadable directory or file is a typed refusal,
never a skip — excluding only `.git`, `target` build trees, generated
`third-party/src`, and this lane's own crate directory (an exact
allowlist entry resolved from `--crate-dir` or cargo's
`$CARGO_MANIFEST_DIR`; sibling shared crates are scanned). It checks
the old-crate pattern `bpf[-_]multi` and asserts:

1. every matching line is cited by exactly one section 2 row, every
   section 2 row cites a real matching line (set equality on
   `(path, line)`, nonzero), and every section 2 row naming a symbol on
   a `.rs` line requires the file to hold that item with the cited line
   inside its span (preceding doc/attribute block through the closing
   brace or `;`; `<top>` and non-Rust rows are exempt);
2. every section 1 PORTED row names exactly one sibling `MIRRORS.toml`
   item, every mirror row has exactly one PORTED row, and each PORTED
   marker sits on its item's declaration line in the old file;
3. every mirrored row is a copy row against the verbatim `src/lib.rs`,
   whose bytes equal the old file's (interim whole-file gate until the
   extractor compares per-item tokens; even comment-only drift fails);
4. row grammar: PORTED rows have exactly 3 cells (the shape the mirror
   check reads as a ported definition); section 2 rows have exactly
   5 cells with a backticked `path:line` site, a backticked symbol, a
   backticked kind, a disposition and notes. No duplicate markers.

Tests decide on the script's `@@@` machine block (verdict, exact
counts, stable failure codes), never on prose.

Dispositions: **PORTED** (a replaced old item; section 1 only);
**SERVED** (code that names the old crate and is renamed to the new
crate at the owner swap); **LIST** (a registry row that is updated at
the swap); **SCRIPT** (a tool invocation that is repointed at the
swap); **PROSE** (a comment or doc mention that is reworded at the
swap). Kinds: `use` (a `use` of the old crate), `path` (a qualified
`p11scope_bpf_multi::` use), `comment` (an in-code comment or doc
mention), `manifest` (a `Cargo.toml` line), `lock` (a `Cargo.lock`
line), `list` (a registry row), `script` (a tool invocation),
`prose` (a prose mention). The kind follows from the hit line, and
the disposition follows from the kind.

The port is a verbatim copy of `crates/bpf-multi` under the new name:
no helper was added, so no helper scope was taken from another
`scopekit-*` crate and no second copy exists. The private
`split_maps_line` / `own_function_offset` readers stay inside the
crate as copied; unifying them with `scopekit-procfs` is a later
reconcile decision, not this lane.

## 1. Ported items (mirror definitions)

Each marker sits on its item's declaration line in the old file.

| site | new item | disposition |
|------|----------|-------------|
| `crates/bpf-multi/src/lib.rs:52` `BPF_LINK_CREATE` | `scopekit_uprobe_multi::BPF_LINK_CREATE` | PORTED |
| `crates/bpf-multi/src/lib.rs:53` `BPF_PROG_LOAD` | `scopekit_uprobe_multi::BPF_PROG_LOAD` | PORTED |
| `crates/bpf-multi/src/lib.rs:54` `BPF_PROG_TYPE_KPROBE` | `scopekit_uprobe_multi::BPF_PROG_TYPE_KPROBE` | PORTED |
| `crates/bpf-multi/src/lib.rs:55` `BPF_TRACE_UPROBE_MULTI` | `scopekit_uprobe_multi::BPF_TRACE_UPROBE_MULTI` | PORTED |
| `crates/bpf-multi/src/lib.rs:59` `BPF_F_UPROBE_MULTI_RETURN` | `scopekit_uprobe_multi::BPF_F_UPROBE_MULTI_RETURN` | PORTED |
| `crates/bpf-multi/src/lib.rs:63` `multi_link_flags` | `scopekit_uprobe_multi::multi_link_flags` | PORTED |
| `crates/bpf-multi/src/lib.rs:70` `LinkAttr` | `scopekit_uprobe_multi::LinkAttr` | PORTED |
| `crates/bpf-multi/src/lib.rs:89` `bpf` | `scopekit_uprobe_multi::bpf` | PORTED |
| `crates/bpf-multi/src/lib.rs:99` `zeroed` | `scopekit_uprobe_multi::zeroed` | PORTED |
| `crates/bpf-multi/src/lib.rs:111` `ProgAttr` | `scopekit_uprobe_multi::ProgAttr` | PORTED |
| `crates/bpf-multi/src/lib.rs:147` `SCRATCH_INSNS` | `scopekit_uprobe_multi::SCRATCH_INSNS` | PORTED |
| `crates/bpf-multi/src/lib.rs:157` `SCRATCH_PROG_NAME` | `scopekit_uprobe_multi::SCRATCH_PROG_NAME` | PORTED |
| `crates/bpf-multi/src/lib.rs:173` `prog_load_scratch_multi` | `scopekit_uprobe_multi::prog_load_scratch_multi` | PORTED |
| `crates/bpf-multi/src/lib.rs:194` `link_create_uprobe_multi` | `scopekit_uprobe_multi::link_create_uprobe_multi` | PORTED |
| `crates/bpf-multi/src/lib.rs:206` `link_create_uretprobe_multi` | `scopekit_uprobe_multi::link_create_uretprobe_multi` | PORTED |
| `crates/bpf-multi/src/lib.rs:223` `link_create_multi` | `scopekit_uprobe_multi::link_create_multi` | PORTED |
| `crates/bpf-multi/src/lib.rs:269` `attach_group` | `scopekit_uprobe_multi::attach_group` | PORTED |
| `crates/bpf-multi/src/lib.rs:288` `is_permission_err` | `scopekit_uprobe_multi::is_permission_err` | PORTED |
| `crates/bpf-multi/src/lib.rs:297` `is_exhaustion_err` | `scopekit_uprobe_multi::is_exhaustion_err` | PORTED |
| `crates/bpf-multi/src/lib.rs:311` `is_unsupported_kernel_errno` | `scopekit_uprobe_multi::is_unsupported_kernel_errno` | PORTED |
| `crates/bpf-multi/src/lib.rs:319` `GroupHalt` | `scopekit_uprobe_multi::GroupHalt` | PORTED |
| `crates/bpf-multi/src/lib.rs:327` `GroupHalt::fmt` | `scopekit_uprobe_multi::GroupHalt::fmt` | PORTED |
| `crates/bpf-multi/src/lib.rs:336` `GroupHalt::source` | `scopekit_uprobe_multi::GroupHalt::source` | PORTED |
| `crates/bpf-multi/src/lib.rs:349` `BisectHalt` | `scopekit_uprobe_multi::BisectHalt` | PORTED |
| `crates/bpf-multi/src/lib.rs:356` `BisectHalt::fmt` | `scopekit_uprobe_multi::BisectHalt::fmt` | PORTED |
| `crates/bpf-multi/src/lib.rs:373` `RefusedSite` | `scopekit_uprobe_multi::RefusedSite` | PORTED |
| `crates/bpf-multi/src/lib.rs:382` `split_error` | `scopekit_uprobe_multi::split_error` | PORTED |
| `crates/bpf-multi/src/lib.rs:401` `TryAttach` | `scopekit_uprobe_multi::TryAttach` | PORTED |
| `crates/bpf-multi/src/lib.rs:403` `bisect_attach` | `scopekit_uprobe_multi::bisect_attach` | PORTED |
| `crates/bpf-multi/src/lib.rs:413` `bisect_attach_counted` | `scopekit_uprobe_multi::bisect_attach_counted` | PORTED |
| `crates/bpf-multi/src/lib.rs:474` `BPF_MAP_CREATE` | `scopekit_uprobe_multi::BPF_MAP_CREATE` | PORTED |
| `crates/bpf-multi/src/lib.rs:475` `BPF_MAP_LOOKUP_ELEM` | `scopekit_uprobe_multi::BPF_MAP_LOOKUP_ELEM` | PORTED |
| `crates/bpf-multi/src/lib.rs:476` `BPF_MAP_TYPE_ARRAY` | `scopekit_uprobe_multi::BPF_MAP_TYPE_ARRAY` | PORTED |
| `crates/bpf-multi/src/lib.rs:481` `MapCreateAttr` | `scopekit_uprobe_multi::MapCreateAttr` | PORTED |
| `crates/bpf-multi/src/lib.rs:491` `MapElemAttr` | `scopekit_uprobe_multi::MapElemAttr` | PORTED |
| `crates/bpf-multi/src/lib.rs:503` `insn` | `scopekit_uprobe_multi::insn` | PORTED |
| `crates/bpf-multi/src/lib.rs:520` `counting_insns` | `scopekit_uprobe_multi::counting_insns` | PORTED |
| `crates/bpf-multi/src/lib.rs:540` `p11scope_multi_pid_filter_probe_target` | `scopekit_uprobe_multi::p11scope_multi_pid_filter_probe_target` | PORTED |
| `crates/bpf-multi/src/lib.rs:547` `split_maps_line` | `scopekit_uprobe_multi::split_maps_line` | PORTED |
| `crates/bpf-multi/src/lib.rs:566` `own_function_offset` | `scopekit_uprobe_multi::own_function_offset` | PORTED |
| `crates/bpf-multi/src/lib.rs:599` `PidFilterHits` | `scopekit_uprobe_multi::PidFilterHits` | PORTED |
| `crates/bpf-multi/src/lib.rs:607` `PidFilterHits::proves_pid_scope` | `scopekit_uprobe_multi::PidFilterHits::proves_pid_scope` | PORTED |
| `crates/bpf-multi/src/lib.rs:628` `probe_pid_filter_hits` | `scopekit_uprobe_multi::probe_pid_filter_hits` | PORTED |
| `crates/bpf-multi/src/lib.rs:634` `probe_pid_filter_with` | `scopekit_uprobe_multi::probe_pid_filter_with` | PORTED |
| `crates/bpf-multi/src/lib.rs:756` `cloexec_pipe` | `scopekit_uprobe_multi::cloexec_pipe` | PORTED |
| `crates/bpf-multi/src/lib.rs:767` `read_handshake` | `scopekit_uprobe_multi::read_handshake` | PORTED |
| `crates/bpf-multi/src/lib.rs:787` `tests` | `scopekit_uprobe_multi::tests` | PORTED |

## 2. Callers (switch list)

Every line outside this lane's own crate directory that names the
old crate (sibling shared crates are scanned, never excluded). At
the owner swap each SERVED line is renamed to `scopekit_uprobe_multi`,
each LIST row is updated, the SCRIPT invocation is repointed, and
each PROSE or comment line is reworded.

### 2.1 Attach code (the nine files)

| site | symbol | kind | disposition | notes |
|------|--------|------|-------------|-------|
| `src/attach.rs:19` | `<top>` | `use` | SERVED | imports BPF_PROG_LOAD, BPF_PROG_TYPE_KPROBE, GroupHalt, attach_group, bisect_attach; rename the crate path |
| `src/attach/counter_banks/budgets.rs:752` | `counter_multi_requirements` | `path` | SERVED | RefusedSite in a turbofish; rename |
| `src/attach/image_bank_proof.rs:1721` | `attach_direct_entry` | `path` | SERVED | calls attach_group; rename |
| `src/attach/image_bank_proof.rs:1742` | `attach_direct_entry` | `path` | SERVED | calls attach_group; rename |
| `src/attach/image_bank_proof.rs:1786` | `attach_entry` | `comment` | PROSE | doc names the old crate; reword |
| `src/attach/image_bank_proof.rs:1787` | `attach_entry` | `comment` | PROSE | doc cites crates/bpf-multi/src/lib.rs:248; reword |
| `src/attach/image_bank_proof.rs:1810` | `attach_entry` | `path` | SERVED | calls attach_group; rename |
| `src/attach/image_bank_proof.rs:1831` | `attach_entry` | `path` | SERVED | calls attach_group; rename |
| `src/attach/image_bank_proof.rs:1894` | `attach_ref` | `path` | SERVED | calls attach_group; rename |
| `src/attach/inventory/activation.rs:314` | `InventoryLinkIo::attach_entry_group` | `path` | SERVED | default trait method returns BisectHalt; rename |
| `src/attach/inventory/activation.rs:315` | `InventoryLinkIo::attach_entry_group` | `path` | SERVED | builds BisectHalt; rename |
| `src/attach/inventory/activation.rs:316` | `InventoryLinkIo::attach_entry_group` | `path` | SERVED | builds GroupHalt::Unsupported; rename |
| `src/attach/inventory/activation.rs:328` | `InventoryLinkIo::attach_return_group` | `path` | SERVED | default trait method returns BisectHalt; rename |
| `src/attach/inventory/activation.rs:329` | `InventoryLinkIo::attach_return_group` | `path` | SERVED | builds BisectHalt; rename |
| `src/attach/inventory/activation.rs:330` | `InventoryLinkIo::attach_return_group` | `path` | SERVED | builds GroupHalt::Unsupported; rename |
| `src/attach/inventory/activation.rs:1263` | `AyaInventoryLinkIo::attach_entry_group` | `path` | SERVED | override returns BisectHalt; rename |
| `src/attach/inventory/activation.rs:1303` | `AyaInventoryLinkIo::attach_entry_group` | `path` | SERVED | calls bisect_attach_counted; rename |
| `src/attach/inventory/activation.rs:1306` | `AyaInventoryLinkIo::attach_entry_group` | `path` | SERVED | calls attach_group; rename |
| `src/attach/inventory/activation.rs:1325` | `AyaInventoryLinkIo::attach_return_group` | `path` | SERVED | override returns BisectHalt; rename |
| `src/attach/inventory/activation.rs:1359` | `AyaInventoryLinkIo::attach_return_group` | `path` | SERVED | calls bisect_attach_counted; rename |
| `src/attach/inventory/activation.rs:1362` | `AyaInventoryLinkIo::attach_return_group` | `path` | SERVED | calls attach_group; rename |
| `src/attach/inventory/capture.rs:2356` | `retry_info_returns` | `path` | SERVED | matches BisectHalt; rename |
| `src/attach/inventory/capture.rs:2357` | `retry_info_returns` | `path` | SERVED | matches GroupHalt::Exhausted; rename |
| `src/attach/inventory/capture.rs:2375` | `retry_info_returns` | `path` | SERVED | matches BisectHalt; rename |
| `src/attach/inventory/capture.rs:2376` | `retry_info_returns` | `path` | SERVED | matches GroupHalt::Unsupported; rename |
| `src/attach/inventory/capture.rs:3007` | `attach_info_return_group` | `path` | SERVED | builds BisectHalt; rename |
| `src/attach/inventory/capture.rs:3008` | `attach_info_return_group` | `path` | SERVED | builds GroupHalt::Exhausted; rename |
| `src/attach/inventory/capture.rs:3031` | `attach_info_return_group` | `path` | SERVED | builds BisectHalt; rename |
| `src/attach/inventory/capture.rs:3032` | `attach_info_return_group` | `path` | SERVED | builds GroupHalt::Unsupported; rename |
| `src/attach/inventory/capture.rs:3256` | `extend_groups_with` | `path` | SERVED | matches BisectHalt; rename |
| `src/attach/inventory/capture.rs:3257` | `extend_groups_with` | `path` | SERVED | matches GroupHalt::Exhausted; rename |
| `src/attach/inventory/capture.rs:3269` | `extend_groups_with` | `path` | SERVED | matches BisectHalt; rename |
| `src/attach/inventory/capture.rs:3270` | `extend_groups_with` | `path` | SERVED | matches GroupHalt::Unsupported; rename |
| `src/attach/inventory/capture/tests.rs:305` | `attach_entry_group` | `path` | SERVED | test double returns BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:333` | `attach_entry_group` | `path` | SERVED | test double builds BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:334` | `attach_entry_group` | `path` | SERVED | test double builds GroupHalt::Unsupported; rename |
| `src/attach/inventory/capture/tests.rs:342` | `attach_entry_group` | `path` | SERVED | test double builds BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:343` | `attach_entry_group` | `path` | SERVED | test double builds GroupHalt::Exhausted; rename |
| `src/attach/inventory/capture/tests.rs:384` | `attach_return_group` | `path` | SERVED | test double returns BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:392` | `attach_return_group` | `path` | SERVED | test double builds BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:393` | `attach_return_group` | `path` | SERVED | test double builds GroupHalt::Unsupported; rename |
| `src/attach/inventory/capture/tests.rs:400` | `attach_return_group` | `path` | SERVED | test double builds BisectHalt; rename |
| `src/attach/inventory/capture/tests.rs:401` | `attach_return_group` | `path` | SERVED | test double builds GroupHalt::Exhausted; rename |
| `src/attach/load.rs:913` | `kernel_multi_pid_filter` | `comment` | PROSE | doc names probe_pid_filter_hits; reword the path |
| `src/attach/load.rs:927` | `kernel_multi_pid_filter` | `path` | SERVED | calls probe_pid_filter_hits; rename |
| `src/attach/multi_host.rs:285` | `require_multi_capable_host` | `path` | SERVED | passes prog_load_scratch_multi as a fn item; rename |
| `src/attach/multi_host.rs:287` | `require_multi_capable_host` | `path` | SERVED | calls attach_group; rename |
| `src/attach/selected_detailed/multi.rs:14` | `tests` | `use` | SERVED | imports GroupHalt, bisect_attach inside mod tests; rename the crate path |

### 2.2 Other code (two files)

| site | symbol | kind | disposition | notes |
|------|--------|------|-------------|-------|
| `src/uretprobe_hazard.rs:884` | `probe_parent` | `path` | SERVED | calls attach_group for the self-probe; rename |
| `crates/shared/scopekit-hostenv/src/fd.rs:48` | `is_handle_exhaustion_error` | `comment` | PROSE | doc names the old crate as a served site; reword the path |

### 2.3 Lists (the twelve)

| site | symbol | kind | disposition | notes |
|------|--------|------|-------------|-------|
| `Cargo.toml:43` | `<top>` | `manifest` | LIST | dependency edge on p11scope-bpf-multi; repoint to the new crate name and path |
| `Cargo.toml:70` | `<top>` | `manifest` | LIST | workspace members entry crates/bpf-multi; swap for the new member |
| `Cargo.lock:605` | `<top>` | `lock` | LIST | p11scope dependency listing; regenerated by cargo at the swap |
| `Cargo.lock:625` | `<top>` | `lock` | LIST | p11scope-bpf-multi package entry; regenerated by cargo at the swap |
| `tests/artifact_contracts.rs:35053` | `LICENSE_MANIFESTS` | `list` | LIST | license row for crates/bpf-multi/Cargo.toml; swap the manifest path |
| `tests/release_compiler_contracts.rs:291` | `rust_version_declarations_track_the_release_compiler` | `list` | LIST | manifest list entry; swap the manifest path |
| `scripts/release-notices.py:243` | `make_config` | `list` | LIST | project package set; swap the package name |
| `architecture/crates.toml:41` | `<top>` | `list` | LIST | crate registry name row; swap the package name |
| `architecture/crates.toml:42` | `<top>` | `list` | LIST | crate registry path row; swap the manifest path |
| `architecture/crates.toml:102` | `<top>` | `list` | LIST | dependency edge row; repoint to the new crate name |
| `architecture/size-exceptions.d/b0-bpf-multi-lib.toml:10` | `<top>` | `list` | LIST | size-exception path row; moved with the lib at the swap |
| `architecture/size-exceptions.d/m2-v081-m2-a5-uprobe-multi.toml:11` | `<top>` | `list` | LIST | own size-exception reason names the old file; reword at the swap |
| `architecture/size-exceptions.d/m2-v081-m2-a5-uprobe-multi.toml:12` | `<top>` | `list` | LIST | own size-exception fix names the old file; reword at the swap |
| `scripts/dev/enumerate-test-paths.py:31` | `<top>` | `list` | LIST | scope tuple entry; swap the directory |
| `scripts/dev/regenerate-reader-inventory.py:64` | `<top>` | `list` | LIST | exceptions set entry; swap the file path |
| `tests/workspace_contracts/checks_size.rs:17` | `SCOPE_DIRS` | `list` | LIST | scope dirs entry; swap the directory |
| `tests/workspace_contracts/twins_scope.rs:71` | `twin_scope_bpf_multi_covered` | `list` | LIST | twin-scope test name; rename with the swapped path |
| `tests/workspace_contracts/twins_scope.rs:74` | `twin_scope_bpf_multi_covered` | `list` | LIST | twin-scope fixture path; swap the directory |
| `tests/workspace_contracts/twins_scope.rs:83` | `twin_scope_bpf_multi_covered` | `list` | LIST | twin-scope expected path; swap the directory |

### 2.4 Other mentions

| site | symbol | kind | disposition | notes |
|------|--------|------|-------------|-------|
| `crates/bpf-multi/Cargo.toml:4` | `<top>` | `manifest` | LIST | the old crate's own manifest; the whole directory is deleted at the swap |
| `scripts/qualify-release-matrix.sh:545` | `build_bins` | `script` | SCRIPT | builds the old crate's lib test binary with -p; repoint to -p scopekit-uprobe-multi |
| `scripts/ci/split-proof.sh:34` | `cmd_source_set` | `script` | SCRIPT | source-scope grep names the old directory; swap the directory |
| `scripts/ci/split-proof.sh:45` | `cmd_source_set` | `script` | SCRIPT | clean line names the old package with -p; repoint to -p scopekit-uprobe-multi |
| `scripts/measure-verifier-headroom.py:53` | `<top>` | `prose` | PROSE | comment cites crates/bpf-multi counting_insns; reword |
| `scripts/dev/split-targets.txt:6` | `<top>` | `prose` | PROSE | exceptions comment names the old file; reword |
| `third-party/README.md:20` | `<top>` | `prose` | PROSE | provenance prose names p11scope-bpf-multi; reword |
| `architecture/reports/curated-clippy-counts.md:31` | `<top>` | `prose` | PROSE | report table names the old crate column; reword |
| `architecture/reports/tail-list.md:12` | `<top>` | `prose` | PROSE | report prose names the old file; reword |
| `architecture/reports/tail-list.md:65` | `<top>` | `prose` | PROSE | report table names the old file; reword |
| `architecture/reports/unused-dependencies-machete.md:23` | `<top>` | `prose` | PROSE | report prose names the old package; reword |
| `src/attach/inventory/callers.rs:452` | `bpf_map_batch_syscall` | `comment` | PROSE | doc cites the crates/bpf-multi style; reword |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:636` | `<top>` | `list` | LIST | heldfile seed-roots pin names the old crate dir; swap the directory |
| `crates/shared/scopekit-heldfile/tests/scan_safe_open.py:673` | `<top>` | `list` | LIST | heldfile production-roots pin names the old lib path; swap the path |
| `crates/shared/scopekit-hostenv/CALLERS.md:77` | `<top>` | `prose` | PROSE | sibling serving-shape prose names (sink, bpf-multi); reword |
| `crates/shared/scopekit-hostenv/CALLERS.md:93` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-hostenv/CALLERS.md:94` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-hostenv/CALLERS.md:95` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-hostenv/CALLERS.md:90` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-hostenv/CALLERS.md:91` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-hostenv/CALLERS.md:92` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-identity/scripts/check-callers.py:306` | `<top>` | `list` | LIST | identity checker pin table names the old lib path; swap the path |
| `crates/shared/scopekit-procfs/CALLERS.md:706` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:707` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:697` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:698` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:699` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:700` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:701` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:702` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:703` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:704` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:705` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:1752` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a crates/bpf-multi line; reword at the swap |
| `crates/shared/scopekit-procfs/CALLERS.md:1753` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a scopekit-uprobe-multi line; reworded at the partial swap |
| `crates/shared/scopekit-procfs/CALLERS.md:1754` | `<top>` | `prose` | PROSE | sibling generated inventory row cites a scopekit-uprobe-multi line; reworded at the partial swap |
| `crates/shared/scopekit-procfs/scripts/mutation-sweep.py:757` | `<top>` | `list` | LIST | sweep fixture names the old lib line; swap the path |
| `crates/shared/scopekit-procfs/scripts/mutation-sweep.py:882` | `<top>` | `list` | LIST | sweep fixture names the old lib; swap the path |

## 3. Switch-over notes

The swap renames the module path at every SERVED site (46 lines in 10
code files: the nine attach files of section 2.1 plus
`src/uretprobe_hazard.rs`), updates the twenty registry lines (nineteen
in the twelve lists of section 2.3 plus the old manifest row in section
2.4), repoints the three SCRIPT rows in two
files, rewords the fourteen PROSE and comment lines, and deletes
`crates/bpf-multi/`. The new crate's API is identical to the old
one, so no call site changes shape; the two `use` lines
(`src/attach.rs:19`, `src/attach/selected_detailed/multi.rs:14`)
rename the crate segment only. At the swap the `MIRRORS.toml` rows
flip from copy+`mirrored` to live+`switched` (closed history; the
copy is the surviving product and cannot be deleted), and the golden
corpus in `tests/data/` stays as the recorded behavioral contract
(re-record plus review on any behavior change). The swap also
retires or reshapes this inventory script for the post-switch tree.
`scripts/release-notices.py` must treat the new package as
project-owned from the commit that switches the dependency.
