<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-heldfile`

Base: `85a4fb307` (v0.7.2 code). "This job" is the section 6.2 row:
opening a regular file safely (rooted, no symlink surprises), bounded
positional reads from a held descriptor, content hash of held bytes —
ported from `crates/manifest/src/identity.rs`
(`open_object`, `open_regular` + `_errno` twins, the whole-file read
core, `ProbeBudget`, `hex`) and from the rooted/host opens in
`src/process/view_filesystem.rs` (`open_rooted_detailed`,
`open_rooted_object_detailed`, `pin_rooted_regular_detailed`,
`open_pinned_regular`, `open_host_regular`, `open_host_object`, the
fallback gate, the precondition, the transient retry) plus the shared
retry bound/predicate in `src/process.rs`.

This inventory is MECHANICAL, not hand-written:
`tests/scan_safe_open.py` greps every line using the safe-open family
in `src/`, `crates/` (except `crates/shared/`) and `tests/`, and the
`inventory` test fails unless the block below lists exactly that set
(strict equality both directions, stable byte sort), each row carrying
one disposition token. Regenerate after an intentional tree change with
`python3 tests/scan_safe_open.py --print-block` (bare lines), then add
tokens for new rows; the switchover legitimately adds migrated-caller
rows, and the check fails until they are listed and classified.

Conventions: `P` = production, `T` = test. Line numbers are base
`85a4fb307`. "Shape" is what the switchover needs: `same` (drop-in call
against the new API), `typed` (mechanical `String` → `HeldError`
adaptation, same control flow), `different` (composition changes; see
the row).

## The `_errno` and `_object` collapses

In-tree `open_object`/`open_regular` return `Result<File, String>` and
their `_errno` twins return `OpenObjectError { reason, errno }`, because
a `String` cannot carry an errno. `HeldError` always carries it
(`reason()` is byte-identical to the old `String`, `errno()` to the old
`Option<i32>`), so the twins collapse: every `open_object` and
`open_object_errno` site becomes `scopekit_heldfile::open_object`, every
`open_regular` and `open_regular_errno` site
`scopekit_heldfile::open_regular`. The single `OpenObjectError`
consumer (`for_open_object_error`) keeps its logic on
`error.errno()` + `error.reason()`.

Likewise the `_object` twins collapse: `open_rooted_object_detailed`
delegates to `open_rooted_detailed` and `open_host_object` to
`open_host_regular` (identical since the object size cap retired), so
the crate offers one `open_rooted` and one `open_host_regular`; the app
keeps its distinguishable entry names and both bodies call the same
mechanism at the switchover.

## Disposition legend

Each machine-block row carries one token:

- `port-caller` (P): calls ported API; mechanical typed-error move.
- `different-shape` (P): `inspect_file*` composition (bytes+digest from
  here, ELF classification from `scopekit-elf`, composed in manifest).
- `adopt` (P): import-path-only adoption (trait impls, `dyn` params,
  `UnboundedProbeBudget` constructions, census predicate uses).
- `no-change`: calls a staying app fn (`open_mapped*`, `open_rooted*`
  entries); signature unchanged, no action.
- `import`: `use` lines (path updates ride with their call rows).
- `comment`: prose mention, no action.
- `test-name`: family word in a test fn name (none at this base; the
  token exists for regeneration).
- `test-caller` (T): test calling ported API (rewires with it).
- `test-only` (T): test code not calling ported API (fixtures, asserts,
  census, strings); no action.
- `donor-def`: ported donor implementation (manifest identity, viewfs
  opens/gate/retry, process retry items).
- `donor-test`: the donors' own tests.
- `procfs`: `/proc` opening/reading staying for the procfs lane
  (census, maps/mem/exe/mountinfo, task dirs, retained opens, metered
  primitives, doctor diagnostics).
- `identity`: mount/file/exe identity reads (fdinfo mount ids, exe
  observation, self-mapping helpers' inputs).
- `output`: output-writer domain (confined dir opens, journal probes,
  sink/terminal writes).
- `scope-cgroup`: scope/cgroup confinement (RESOLVE_*/BENEATH opens,
  cgroup.procs reads).
- `fanotify`: fanotify-mark domain (reviewer-declined lane).
- `hostenv`: observer-environment counting/probing (fd census,
  exec-map/identity probes).
- `attach`: attach-iterator fds.
- `attach-path`: `/proc/self/fd` strings rendered/parsed for attach.
- `fd-custody`: held-fd addressing across engine/run (reopens,
  readlinks, launch handoff).
- `discovery`: discovery-tier stays (retained witnesses, unbound exe
  probe, member-stop fallback, same-root/prearm path building).
- `orchestration-stays`: `open_mapped`/`open_mapped_fallback` bodies
  (adopt heldfile mechanisms internally at the switchover).
- `local-scan-fn`: scan's own `open_object_with_map_files_fallback`
  (never the manifest fn).
- `receipt-fixture`: generated-evidence corpus strings (incl. the local
  `fn hex` helper and embedded python).
- `string-ref`: production reason/error text mentioning a pattern.
- `discover-sandbox`: the helper binary's own sandbox + leak checks.

## Machine-checked inventory (exact set)

```inventory
crates/discover/src/discover.rs:10 [import]
crates/discover/src/discover.rs:11 [import]
crates/discover/src/discover.rs:1874 [adopt]
crates/discover/src/discover.rs:1894 [adopt]
crates/discover/src/discover.rs:1898 [port-caller]
crates/discover/src/discover.rs:2145 [port-caller]
crates/discover/src/discover.rs:2162 [port-caller]
crates/discover/src/discover.rs:2342 [port-caller]
crates/discover/src/discover.rs:280 [port-caller]
crates/discover/src/discover.rs:2897 [test-caller]
crates/discover/src/discover.rs:2921 [test-caller]
crates/discover/src/discover.rs:2957 [test-caller]
crates/discover/src/discover.rs:2960 [test-caller]
crates/discover/src/discover.rs:2991 [test-caller]
crates/discover/src/discover.rs:3008 [test-caller]
crates/discover/src/discover.rs:3012 [test-caller]
crates/discover/src/discover.rs:3030 [test-caller]
crates/discover/src/discover.rs:3109 [test-caller]
crates/discover/src/discover.rs:3310 [test-caller]
crates/discover/src/discover.rs:3367 [test-caller]
crates/discover/src/discover.rs:3391 [test-caller]
crates/discover/src/discover.rs:3429 [test-caller]
crates/discover/src/discover.rs:3431 [test-caller]
crates/discover/src/discover.rs:3483 [test-caller]
crates/discover/src/discover.rs:3495 [test-caller]
crates/discover/src/discover.rs:3543 [test-caller]
crates/discover/src/discover.rs:3687 [test-caller]
crates/discover/src/discover.rs:3781 [test-caller]
crates/discover/src/discover.rs:3782 [test-caller]
crates/discover/src/discover.rs:3831 [test-caller]
crates/discover/src/discover.rs:3858 [test-caller]
crates/discover/src/discover.rs:3884 [test-caller]
crates/discover/src/discover.rs:3910 [test-caller]
crates/discover/src/discover.rs:3938 [test-caller]
crates/discover/src/discover.rs:3958 [test-caller]
crates/discover/src/discover.rs:3961 [test-caller]
crates/discover/src/discover.rs:3981 [test-caller]
crates/discover/src/discover.rs:3983 [test-caller]
crates/discover/src/discover.rs:4004 [test-caller]
crates/discover/src/discover.rs:4010 [test-caller]
crates/discover/src/discover.rs:4029 [test-caller]
crates/discover/src/discover.rs:4053 [test-caller]
crates/discover/src/discover.rs:4079 [test-caller]
crates/discover/src/discover.rs:4086 [test-caller]
crates/discover/src/discover.rs:4087 [test-caller]
crates/discover/src/discover.rs:476 [port-caller]
crates/discover/src/discover.rs:482 [port-caller]
crates/discover/src/discover.rs:501 [port-caller]
crates/discover/src/discover.rs:597 [adopt]
crates/discover/src/discover.rs:618 [adopt]
crates/discover/src/discover.rs:682 [adopt]
crates/discover/src/discover.rs:696 [adopt]
crates/discover/src/discover.rs:699 [port-caller]
crates/discover/src/discover.rs:708 [port-caller]
crates/discover/src/discover.rs:721 [adopt]
crates/discover/src/discover.rs:781 [adopt]
crates/discover/src/discover.rs:802 [adopt]
crates/discover/src/discover.rs:817 [different-shape]
crates/discover/src/isolation.rs:593 [discover-sandbox]
crates/discover/src/isolation.rs:635 [discover-sandbox]
crates/discover/src/isolation.rs:668 [discover-sandbox]
crates/discover/src/main.rs:1337 [test-only]
crates/discover/src/main.rs:264 [discover-sandbox]
crates/discover/src/main.rs:456 [discover-sandbox]
crates/discover/src/main.rs:560 [discover-sandbox]
crates/discover/src/main.rs:566 [discover-sandbox]
crates/discover/tests/cli.rs:1364 [test-only]
crates/discover/tests/cli.rs:1401 [test-only]
crates/discover/tests/isolation_live.rs:85 [test-only]
crates/discover/tests/lazy_dependency.rs:53 [test-only]
crates/discover/tests/softhsm.rs:15 [test-only]
crates/discover/tests/softhsm.rs:9 [comment]
crates/discover/tests/softhsm.rs:96 [test-caller]
crates/manifest/src/elf.rs:10 [import]
crates/manifest/src/elf.rs:924 [port-caller]
crates/manifest/src/elf.rs:932 [port-caller]
crates/manifest/src/identity.rs:1001 [donor-test]
crates/manifest/src/identity.rs:1050 [donor-test]
crates/manifest/src/identity.rs:1071 [donor-test]
crates/manifest/src/identity.rs:1091 [donor-test]
crates/manifest/src/identity.rs:1107 [donor-test]
crates/manifest/src/identity.rs:1122 [donor-test]
crates/manifest/src/identity.rs:1136 [donor-test]
crates/manifest/src/identity.rs:1152 [donor-test]
crates/manifest/src/identity.rs:1173 [donor-test]
crates/manifest/src/identity.rs:1188 [donor-test]
crates/manifest/src/identity.rs:1198 [donor-test]
crates/manifest/src/identity.rs:1221 [donor-test]
crates/manifest/src/identity.rs:125 [donor-def]
crates/manifest/src/identity.rs:1257 [donor-test]
crates/manifest/src/identity.rs:131 [donor-def]
crates/manifest/src/identity.rs:132 [donor-def]
crates/manifest/src/identity.rs:138 [donor-def]
crates/manifest/src/identity.rs:139 [donor-def]
crates/manifest/src/identity.rs:140 [donor-def]
crates/manifest/src/identity.rs:1416 [donor-test]
crates/manifest/src/identity.rs:1426 [comment]
crates/manifest/src/identity.rs:1430 [donor-test]
crates/manifest/src/identity.rs:1433 [donor-test]
crates/manifest/src/identity.rs:1481 [donor-test]
crates/manifest/src/identity.rs:166 [donor-def]
crates/manifest/src/identity.rs:230 [donor-def]
crates/manifest/src/identity.rs:231 [donor-def]
crates/manifest/src/identity.rs:237 [donor-def]
crates/manifest/src/identity.rs:240 [donor-def]
crates/manifest/src/identity.rs:242 [donor-def]
crates/manifest/src/identity.rs:246 [donor-def]
crates/manifest/src/identity.rs:251 [donor-def]
crates/manifest/src/identity.rs:259 [donor-def]
crates/manifest/src/identity.rs:260 [donor-def]
crates/manifest/src/identity.rs:267 [donor-def]
crates/manifest/src/identity.rs:268 [donor-def]
crates/manifest/src/identity.rs:273 [donor-def]
crates/manifest/src/identity.rs:277 [donor-def]
crates/manifest/src/identity.rs:283 [donor-def]
crates/manifest/src/identity.rs:297 [donor-def]
crates/manifest/src/identity.rs:349 [donor-def]
crates/manifest/src/identity.rs:351 [donor-def]
crates/manifest/src/identity.rs:359 [donor-def]
crates/manifest/src/identity.rs:408 [donor-def]
crates/manifest/src/identity.rs:449 [donor-def]
crates/manifest/src/identity.rs:465 [donor-def]
crates/manifest/src/identity.rs:468 [donor-def]
crates/manifest/src/identity.rs:500 [donor-def]
crates/manifest/src/identity.rs:521 [donor-def]
crates/manifest/src/identity.rs:576 [donor-def]
crates/manifest/src/identity.rs:625 [donor-def]
crates/manifest/src/identity.rs:637 [donor-def]
crates/manifest/src/identity.rs:695 [donor-def]
crates/manifest/src/identity.rs:72 [donor-def]
crates/manifest/src/identity.rs:73 [donor-def]
crates/manifest/src/identity.rs:738 [donor-def]
crates/manifest/src/identity.rs:761 [donor-def]
crates/manifest/src/identity.rs:845 [donor-test]
crates/manifest/src/identity.rs:846 [donor-test]
crates/manifest/src/identity.rs:850 [donor-test]
crates/manifest/src/identity.rs:853 [donor-test]
crates/manifest/src/identity.rs:858 [donor-test]
crates/manifest/src/identity.rs:892 [donor-test]
crates/manifest/src/identity.rs:908 [donor-test]
crates/manifest/src/identity.rs:929 [donor-test]
crates/manifest/src/identity.rs:932 [donor-test]
crates/manifest/tests/elf.rs:1022 [donor-test]
crates/manifest/tests/elf.rs:1076 [donor-test]
crates/manifest/tests/elf.rs:1131 [donor-test]
crates/manifest/tests/elf.rs:117 [donor-test]
crates/manifest/tests/elf.rs:1217 [donor-test]
crates/manifest/tests/elf.rs:1309 [donor-test]
crates/manifest/tests/elf.rs:1328 [donor-test]
crates/manifest/tests/elf.rs:1371 [donor-test]
crates/manifest/tests/elf.rs:1385 [donor-test]
crates/manifest/tests/elf.rs:1398 [donor-test]
crates/manifest/tests/elf.rs:140 [donor-test]
crates/manifest/tests/elf.rs:1414 [donor-test]
crates/manifest/tests/elf.rs:1463 [donor-test]
crates/manifest/tests/elf.rs:1469 [donor-test]
crates/manifest/tests/elf.rs:150 [donor-test]
crates/manifest/tests/elf.rs:160 [donor-test]
crates/manifest/tests/elf.rs:175 [donor-test]
crates/manifest/tests/elf.rs:198 [donor-test]
crates/manifest/tests/elf.rs:214 [donor-test]
crates/manifest/tests/elf.rs:2217 [donor-test]
crates/manifest/tests/elf.rs:223 [donor-test]
crates/manifest/tests/elf.rs:2260 [import]
crates/manifest/tests/elf.rs:2281 [donor-test]
crates/manifest/tests/elf.rs:232 [donor-test]
crates/manifest/tests/elf.rs:2323 [donor-test]
crates/manifest/tests/elf.rs:2357 [import]
crates/manifest/tests/elf.rs:2457 [donor-test]
crates/manifest/tests/elf.rs:249 [donor-test]
crates/manifest/tests/elf.rs:257 [donor-test]
crates/manifest/tests/elf.rs:280 [donor-test]
crates/manifest/tests/elf.rs:291 [donor-test]
crates/manifest/tests/elf.rs:303 [donor-test]
crates/manifest/tests/elf.rs:311 [donor-test]
crates/manifest/tests/elf.rs:343 [donor-test]
crates/manifest/tests/elf.rs:358 [donor-test]
crates/manifest/tests/elf.rs:366 [donor-test]
crates/manifest/tests/elf.rs:380 [donor-test]
crates/manifest/tests/elf.rs:436 [donor-test]
crates/manifest/tests/elf.rs:461 [donor-test]
crates/manifest/tests/elf.rs:491 [donor-test]
crates/manifest/tests/elf.rs:501 [donor-test]
crates/manifest/tests/elf.rs:525 [donor-test]
crates/manifest/tests/elf.rs:536 [donor-test]
crates/manifest/tests/elf.rs:547 [donor-test]
crates/manifest/tests/elf.rs:752 [donor-test]
crates/manifest/tests/elf.rs:873 [donor-test]
crates/manifest/tests/elf.rs:906 [donor-test]
crates/manifest/tests/elf.rs:945 [donor-test]
crates/manifest/tests/elf.rs:963 [donor-test]
crates/manifest/tests/identity.rs:102 [donor-test]
crates/manifest/tests/identity.rs:103 [donor-test]
crates/manifest/tests/identity.rs:106 [donor-test]
crates/manifest/tests/identity.rs:107 [donor-test]
crates/manifest/tests/identity.rs:113 [donor-test]
crates/manifest/tests/identity.rs:123 [donor-test]
crates/manifest/tests/identity.rs:135 [donor-test]
crates/manifest/tests/identity.rs:145 [donor-test]
crates/manifest/tests/identity.rs:230 [donor-test]
crates/manifest/tests/identity.rs:235 [donor-test]
crates/manifest/tests/identity.rs:236 [donor-test]
crates/manifest/tests/identity.rs:250 [donor-test]
crates/manifest/tests/identity.rs:251 [donor-test]
crates/manifest/tests/identity.rs:262 [donor-test]
crates/manifest/tests/identity.rs:264 [donor-test]
crates/manifest/tests/identity.rs:265 [donor-test]
crates/manifest/tests/identity.rs:322 [donor-test]
crates/manifest/tests/identity.rs:337 [donor-test]
crates/manifest/tests/identity.rs:338 [donor-test]
crates/manifest/tests/identity.rs:353 [donor-test]
crates/manifest/tests/identity.rs:357 [donor-test]
crates/manifest/tests/identity.rs:420 [donor-test]
crates/manifest/tests/identity.rs:425 [donor-test]
crates/manifest/tests/identity.rs:468 [donor-test]
crates/manifest/tests/identity.rs:469 [donor-test]
crates/manifest/tests/identity.rs:6 [import]
crates/manifest/tests/identity.rs:7 [import]
src/attach.rs:19589 [test-only]
src/attach.rs:19982 [test-only]
src/attach.rs:19992 [test-only]
src/attach.rs:20005 [test-only]
src/attach.rs:22481 [test-only]
src/attach.rs:24880 [import]
src/attach.rs:24886 [test-caller]
src/attach.rs:24954 [import]
src/attach.rs:24955 [test-caller]
src/attach.rs:25537 [import]
src/attach.rs:25543 [test-caller]
src/attach.rs:25622 [import]
src/attach.rs:25623 [test-caller]
src/attach.rs:27138 [import]
src/attach.rs:27143 [test-caller]
src/attach.rs:27144 [test-caller]
src/attach.rs:4667 [attach-path]
src/attach.rs:4673 [attach-path]
src/attach/async_value_flags_tests.rs:168 [test-caller]
src/attach/async_value_flags_tests.rs:23 [import]
src/attach/counter_banks.rs:1116 [hostenv]
src/attach/counter_banks.rs:8317 [test-caller]
src/attach/identity_iter.rs:1909 [attach]
src/attach/identity_iter.rs:1911 [attach]
src/attach/identity_iter.rs:1938 [attach]
src/attach/identity_iter.rs:1946 [attach]
src/attach/identity_iter.rs:1949 [attach]
src/attach/identity_iter.rs:2130 [attach]
src/attach/image_bank_proof.rs:336 [test-only]
src/attach/image_bank_proof.rs:391 [test-caller]
src/attach/image_bank_proof.rs:457 [test-caller]
src/attach/instance_tests.rs:195 [test-caller]
src/attach/instance_tests.rs:2442 [test-caller]
src/attach/instance_tests.rs:26 [import]
src/attach/inventory/activation/privileged_tests.rs:11192 [test-only]
src/attach/inventory/activation/privileged_tests.rs:11208 [test-only]
src/attach/inventory/activation/privileged_tests.rs:1915 [test-only]
src/attach/inventory/activation/privileged_tests.rs:31 [import]
src/attach/inventory/activation/privileged_tests.rs:467 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:477 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:514 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:532 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:6060 [test-only]
src/attach/inventory/activation/privileged_tests.rs:6155 [test-only]
src/attach/inventory/activation/privileged_tests.rs:707 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:723 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:81 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:9755 [test-only]
src/attach/inventory/activation/tests.rs:15 [import]
src/attach/inventory/activation/tests.rs:44 [test-caller]
src/attach/inventory/activation/tests.rs:46 [test-caller]
src/attach/inventory/capture.rs:274 [hostenv]
src/attach/inventory/capture/privileged_tests.rs:1008 [import]
src/attach/inventory/capture/privileged_tests.rs:1068 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:1079 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:115 [test-only]
src/attach/inventory/capture/privileged_tests.rs:1325 [import]
src/attach/inventory/capture/privileged_tests.rs:1327 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:1328 [test-caller]
src/attach/inventory/privileged_tests.rs:130 [test-only]
src/attach/lifecycle_tests.rs:140 [test-caller]
src/attach/lifecycle_tests.rs:20 [import]
src/attach/lifecycle_tests.rs:637 [test-only]
src/attach/native_retirement.rs:1159 [attach-path]
src/attach/native_retirement_fixture.rs:1028 [test-caller]
src/cli.rs:1302 [port-caller]
src/discovery/d4_ext4_cells.rs:333 [test-caller]
src/discovery/d4_overlay_cells.rs:3988 [test-caller]
src/discovery/d4_overlay_cells.rs:4266 [test-caller]
src/discovery/d4_overlay_cells.rs:5709 [test-only]
src/discovery/d4_overlay_cells.rs:6050 [test-caller]
src/discovery/d4_overlay_cells.rs:6157 [test-caller]
src/discovery/d4_overlay_cells.rs:622 [test-caller]
src/discovery/d4_population_cells.rs:108 [test-caller]
src/discovery/d4_population_cells.rs:110 [test-caller]
src/discovery/d4_zombie_cells.rs:1371 [test-caller]
src/discovery/d4_zombie_cells.rs:2334 [test-caller]
src/discovery/d4_zombie_cells.rs:380 [test-only]
src/discovery/elf_needed.rs:23 [import]
src/discovery/elf_needed.rs:535 [comment]
src/discovery/elf_needed.rs:538 [port-caller]
src/discovery/elf_needed.rs:630 [port-caller]
src/discovery/elf_needed.rs:778 [port-caller]
src/discovery/engine.rs:28467 [fd-custody]
src/discovery/engine.rs:28533 [fd-custody]
src/discovery/engine.rs:8362 [fd-custody]
src/discovery/engine_tests.rs:14107 [test-only]
src/discovery/engine_tests.rs:14408 [test-only]
src/discovery/engine_tests.rs:14457 [test-only]
src/discovery/engine_tests.rs:19803 [test-only]
src/discovery/engine_tests.rs:19978 [test-only]
src/discovery/engine_tests.rs:20051 [test-only]
src/discovery/engine_tests.rs:48702 [test-caller]
src/discovery/engine_tests.rs:48929 [test-caller]
src/discovery/engine_tests.rs:48931 [test-caller]
src/discovery/engine_tests.rs:49132 [test-caller]
src/discovery/engine_tests.rs:49133 [test-caller]
src/discovery/engine_tests.rs:49893 [test-only]
src/discovery/engine_tests.rs:50072 [test-only]
src/discovery/engine_tests.rs:50484 [test-caller]
src/discovery/engine_tests.rs:51268 [test-caller]
src/discovery/engine_tests.rs:51270 [test-caller]
src/discovery/engine_tests.rs:52158 [test-caller]
src/discovery/engine_tests.rs:52229 [test-caller]
src/discovery/engine_tests.rs:52231 [test-caller]
src/discovery/engine_tests.rs:52643 [test-only]
src/discovery/engine_tests.rs:58686 [test-only]
src/discovery/engine_tests.rs:62919 [test-only]
src/discovery/identity.rs:10180 [port-caller]
src/discovery/identity.rs:10196 [no-change]
src/discovery/identity.rs:1026 [attach-path]
src/discovery/identity.rs:10403 [adopt]
src/discovery/identity.rs:10590 [string-ref]
src/discovery/identity.rs:10661 [port-caller]
src/discovery/identity.rs:11137 [different-shape]
src/discovery/identity.rs:11305 [different-shape]
src/discovery/identity.rs:11750 [discovery]
src/discovery/identity.rs:11847 [different-shape]
src/discovery/identity.rs:12311 [comment]
src/discovery/identity.rs:12636 [port-caller]
src/discovery/identity.rs:1350 [identity]
src/discovery/identity.rs:14047 [port-caller]
src/discovery/identity.rs:14055 [no-change]
src/discovery/identity.rs:14161 [different-shape]
src/discovery/identity.rs:14446 [test-caller]
src/discovery/identity.rs:14992 [test-caller]
src/discovery/identity.rs:15042 [test-only]
src/discovery/identity.rs:15046 [test-only]
src/discovery/identity.rs:15235 [test-caller]
src/discovery/identity.rs:15236 [test-caller]
src/discovery/identity.rs:15293 [test-caller]
src/discovery/identity.rs:15386 [test-caller]
src/discovery/identity.rs:15529 [test-caller]
src/discovery/identity.rs:15532 [test-caller]
src/discovery/identity.rs:15577 [test-caller]
src/discovery/identity.rs:15624 [test-caller]
src/discovery/identity.rs:15635 [test-caller]
src/discovery/identity.rs:15712 [test-caller]
src/discovery/identity.rs:15759 [test-caller]
src/discovery/identity.rs:18100 [comment]
src/discovery/identity.rs:18104 [test-only]
src/discovery/identity.rs:18194 [test-caller]
src/discovery/identity.rs:18207 [test-caller]
src/discovery/identity.rs:18284 [test-caller]
src/discovery/identity.rs:18316 [test-caller]
src/discovery/identity.rs:18343 [test-caller]
src/discovery/identity.rs:18370 [test-caller]
src/discovery/identity.rs:18401 [test-caller]
src/discovery/identity.rs:18447 [test-caller]
src/discovery/identity.rs:18476 [test-caller]
src/discovery/identity.rs:18487 [test-caller]
src/discovery/identity.rs:18510 [test-caller]
src/discovery/identity.rs:18544 [test-caller]
src/discovery/identity.rs:18593 [test-caller]
src/discovery/identity.rs:18633 [test-caller]
src/discovery/identity.rs:18662 [test-caller]
src/discovery/identity.rs:18706 [test-caller]
src/discovery/identity.rs:18732 [test-caller]
src/discovery/identity.rs:18755 [test-caller]
src/discovery/identity.rs:18776 [test-caller]
src/discovery/identity.rs:18791 [test-caller]
src/discovery/identity.rs:18823 [test-caller]
src/discovery/identity.rs:18853 [test-caller]
src/discovery/identity.rs:18875 [test-caller]
src/discovery/identity.rs:18906 [test-caller]
src/discovery/identity.rs:18939 [test-caller]
src/discovery/identity.rs:18978 [test-caller]
src/discovery/identity.rs:19016 [test-caller]
src/discovery/identity.rs:19041 [test-caller]
src/discovery/identity.rs:19079 [test-caller]
src/discovery/identity.rs:19122 [test-caller]
src/discovery/identity.rs:19157 [test-caller]
src/discovery/identity.rs:19193 [test-caller]
src/discovery/identity.rs:19214 [test-caller]
src/discovery/identity.rs:19231 [test-caller]
src/discovery/identity.rs:19248 [test-caller]
src/discovery/identity.rs:19270 [test-caller]
src/discovery/identity.rs:19292 [test-caller]
src/discovery/identity.rs:19314 [test-caller]
src/discovery/identity.rs:19346 [test-caller]
src/discovery/identity.rs:19407 [test-caller]
src/discovery/identity.rs:19471 [test-caller]
src/discovery/identity.rs:19552 [test-caller]
src/discovery/identity.rs:19589 [test-caller]
src/discovery/identity.rs:19601 [test-caller]
src/discovery/identity.rs:19743 [test-caller]
src/discovery/identity.rs:20052 [test-caller]
src/discovery/identity.rs:20190 [test-caller]
src/discovery/identity.rs:22291 [test-caller]
src/discovery/identity.rs:25 [import]
src/discovery/identity.rs:25350 [test-only]
src/discovery/identity.rs:25484 [test-only]
src/discovery/identity.rs:25510 [test-only]
src/discovery/identity.rs:26 [import]
src/discovery/identity.rs:26388 [test-caller]
src/discovery/identity.rs:27 [import]
src/discovery/identity.rs:27609 [test-only]
src/discovery/identity.rs:28514 [test-only]
src/discovery/identity.rs:28527 [test-only]
src/discovery/identity.rs:28531 [test-only]
src/discovery/identity.rs:28581 [test-only]
src/discovery/identity.rs:2925 [attach-path]
src/discovery/identity.rs:3097 [test-caller]
src/discovery/identity.rs:3099 [test-caller]
src/discovery/identity.rs:32950 [test-caller]
src/discovery/identity.rs:33006 [test-caller]
src/discovery/identity.rs:33014 [test-caller]
src/discovery/identity.rs:33113 [test-only]
src/discovery/identity.rs:33633 [test-only]
src/discovery/identity.rs:33757 [test-only]
src/discovery/identity.rs:33838 [test-only]
src/discovery/identity.rs:33912 [test-only]
src/discovery/identity.rs:34428 [import]
src/discovery/identity.rs:34432 [test-caller]
src/discovery/identity.rs:34433 [test-caller]
src/discovery/identity.rs:34978 [test-caller]
src/discovery/identity.rs:361 [comment]
src/discovery/identity.rs:367 [test-caller]
src/discovery/identity.rs:373 [test-caller]
src/discovery/identity.rs:383 [test-caller]
src/discovery/identity.rs:447 [test-caller]
src/discovery/inventory_coordinator.rs:19043 [test-only]
src/discovery/inventory_coordinator.rs:19085 [test-only]
src/discovery/inventory_coordinator.rs:20313 [test-only]
src/discovery/inventory_coordinator.rs:27142 [test-only]
src/discovery/inventory_coordinator.rs:27230 [test-only]
src/discovery/inventory_coordinator.rs:27272 [test-only]
src/discovery/inventory_coordinator/semantics.rs:10289 [import]
src/discovery/inventory_coordinator/semantics.rs:10291 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:10292 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5158 [import]
src/discovery/inventory_coordinator/semantics.rs:5172 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5173 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5272 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5273 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5282 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:9580 [import]
src/discovery/inventory_coordinator/semantics.rs:9585 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:9586 [test-caller]
src/discovery/inventory_workload.rs:424 [hostenv]
src/discovery/inventory_workload.rs:455 [hostenv]
src/discovery/inventory_workload.rs:468 [identity]
src/discovery/inventory_workload.rs:521 [hostenv]
src/discovery/inventory_workload.rs:567 [hostenv]
src/discovery/inventory_workload.rs:579 [identity]
src/discovery/inventory_workload_tests.rs:187 [test-only]
src/discovery/kernel_identity_tests.rs:6533 [test-only]
src/discovery/member_stop.rs:561 [discovery]
src/discovery/noise.rs:358 [test-only]
src/discovery/noise.rs:485 [test-only]
src/discovery/pressure_native_tests.rs:783 [test-only]
src/discovery/pressure_native_tests.rs:795 [test-only]
src/discovery/retained_member.rs:509 [procfs]
src/discovery/retained_member.rs:511 [procfs]
src/discovery/retained_member.rs:528 [procfs]
src/discovery/retained_member.rs:533 [procfs]
src/discovery/retained_member.rs:541 [comment]
src/discovery/retained_member.rs:550 [procfs]
src/discovery/retained_member.rs:563 [comment]
src/discovery/retained_member_tests.rs:33 [test-only]
src/discovery/scan.rs:10492 [no-change]
src/discovery/scan.rs:10495 [local-scan-fn]
src/discovery/scan.rs:1694 [discovery]
src/discovery/scan.rs:1695 [discovery]
src/discovery/scan.rs:17419 [test-caller]
src/discovery/scan.rs:18217 [import]
src/discovery/scan.rs:18445 [test-caller]
src/discovery/scan.rs:18446 [test-caller]
src/discovery/scan.rs:19106 [test-caller]
src/discovery/scan.rs:19141 [test-caller]
src/discovery/scan.rs:19163 [test-caller]
src/discovery/scan.rs:19191 [test-caller]
src/discovery/scan.rs:19504 [test-only]
src/discovery/scan.rs:19582 [no-change]
src/discovery/scan.rs:19708 [test-only]
src/discovery/scan.rs:19719 [no-change]
src/discovery/scan.rs:19727 [no-change]
src/discovery/scan.rs:19866 [test-caller]
src/discovery/scan.rs:19876 [test-caller]
src/discovery/scan.rs:24948 [test-caller]
src/discovery/scan.rs:24990 [test-caller]
src/discovery/scan.rs:25105 [test-caller]
src/discovery/scan.rs:25163 [test-caller]
src/discovery/scan.rs:26085 [test-caller]
src/discovery/scan.rs:28960 [test-only]
src/discovery/scan.rs:30698 [test-only]
src/discovery/scan.rs:35699 [no-change]
src/discovery/scan.rs:35711 [no-change]
src/discovery/scan.rs:36 [import]
src/discovery/scan.rs:36756 [test-only]
src/discovery/scan.rs:36787 [test-only]
src/discovery/scan.rs:6737 [local-scan-fn]
src/discovery/scan.rs:6771 [port-caller]
src/discovery/scan.rs:6830 [port-caller]
src/discovery/scan.rs:8973 [no-change]
src/discovery/scan.rs:8980 [no-change]
src/discovery/scan.rs:9435 [port-caller]
src/discovery/scan/tests/resume_matrix.rs:929 [test-only]
src/discovery/sweep_attribution.rs:1293 [hostenv]
src/discovery/sweep_attribution.rs:1348 [hostenv]
src/discovery/sweep_attribution_tests.rs:1563 [test-only]
src/discovery/sweep_attribution_tests.rs:1731 [test-only]
src/discovery/sweep_attribution_tests.rs:1733 [test-only]
src/discovery/sweep_attribution_tests.rs:1774 [test-only]
src/discovery/sweep_attribution_tests.rs:2096 [import]
src/discovery/sweep_attribution_tests.rs:2161 [test-caller]
src/discovery/sweep_attribution_tests.rs:2162 [test-caller]
src/discovery/sweep_attribution_tests.rs:2290 [import]
src/discovery/sweep_attribution_tests.rs:2354 [test-caller]
src/discovery/sweep_attribution_tests.rs:2355 [test-caller]
src/discovery/sweep_attribution_tests.rs:3909 [test-caller]
src/discovery/sweep_attribution_tests.rs:4143 [test-caller]
src/discovery/sweep_attribution_tests.rs:4359 [test-caller]
src/discovery/sweep_attribution_tests.rs:4655 [test-caller]
src/discovery/sweep_attribution_tests.rs:4930 [test-caller]
src/discovery/sweep_attribution_tests.rs:5573 [test-caller]
src/discovery/sweep_attribution_tests.rs:6554 [test-caller]
src/discovery/sweep_attribution_tests.rs:7010 [test-only]
src/discovery/sweep_attribution_tests.rs:7013 [test-only]
src/discovery/sweep_attribution_tests.rs:7049 [test-only]
src/discovery/sweep_attribution_tests.rs:7081 [test-only]
src/discovery/sweep_attribution_tests.rs:7138 [test-only]
src/discovery/sweep_attribution_tests.rs:7718 [test-caller]
src/discovery/unbound_exe.rs:506 [comment]
src/discovery/unbound_exe.rs:98 [discovery]
src/doctor.rs:1544 [procfs]
src/doctor.rs:4795 [test-only]
src/fanotify.rs:1635 [fanotify]
src/fanotify.rs:1666 [comment]
src/fanotify.rs:1675 [fanotify]
src/fanotify.rs:1677 [fanotify]
src/fanotify.rs:1748 [fanotify]
src/fanotify.rs:1750 [fanotify]
src/fanotify.rs:1776 [fanotify]
src/fanotify.rs:1780 [fanotify]
src/fanotify.rs:2232 [fanotify]
src/fanotify.rs:2848 [fanotify]
src/fanotify.rs:300 [different-shape]
src/fanotify.rs:3623 [test-only]
src/fanotify.rs:4207 [test-only]
src/fanotify.rs:4210 [test-only]
src/fanotify.rs:4212 [test-only]
src/fanotify.rs:4219 [test-only]
src/fanotify.rs:4240 [comment]
src/fanotify.rs:489 [fanotify]
src/fanotify.rs:6650 [test-only]
src/fanotify.rs:6656 [test-only]
src/fanotify.rs:6723 [test-only]
src/fanotify.rs:6725 [test-only]
src/fanotify.rs:6736 [comment]
src/fanotify.rs:7082 [test-only]
src/fanotify.rs:7148 [test-only]
src/fd_budget.rs:251 [hostenv]
src/fd_budget.rs:645 [test-only]
src/fd_budget.rs:687 [test-only]
src/inspect_system.rs:11369 [test-only]
src/inspect_system.rs:11377 [test-only]
src/inspect_system.rs:11456 [test-only]
src/inspect_system.rs:11497 [test-only]
src/inspect_system.rs:13462 [test-caller]
src/inspect_system.rs:13465 [test-caller]
src/inspect_system.rs:13867 [test-caller]
src/inspect_system.rs:13904 [test-caller]
src/inspect_system.rs:2255 [port-caller]
src/inspect_system.rs:2283 [comment]
src/inspect_system.rs:2287 [port-caller]
src/inspect_system.rs:4876 [hostenv]
src/inspect_system.rs:4879 [hostenv]
src/inspect_system.rs:4938 [hostenv]
src/inspect_system.rs:4940 [hostenv]
src/inspect_system.rs:6324 [test-caller]
src/inspect_system.rs:8918 [test-caller]
src/inspect_system.rs:8920 [test-caller]
src/inventory/dashboard.rs:2124 [output]
src/inventory/joint_stop_races_privileged_tests.rs:275 [import]
src/inventory/joint_stop_races_privileged_tests.rs:282 [test-caller]
src/inventory/joint_stop_races_privileged_tests.rs:283 [test-caller]
src/inventory/manifest_e2e_tests.rs:1160 [import]
src/inventory/manifest_e2e_tests.rs:1163 [test-caller]
src/inventory/manifest_e2e_tests.rs:1164 [test-caller]
src/inventory/manifest_e2e_tests.rs:666 [import]
src/inventory/manifest_e2e_tests.rs:669 [test-caller]
src/inventory/manifest_e2e_tests.rs:670 [test-caller]
src/inventory/mod.rs:13148 [test-caller]
src/inventory/mod.rs:13355 [test-caller]
src/inventory/mod.rs:13503 [test-caller]
src/inventory/mod.rs:19658 [import]
src/inventory/mod.rs:19663 [test-caller]
src/inventory/mod.rs:19664 [test-caller]
src/inventory/mod.rs:31893 [import]
src/inventory/mod.rs:31913 [test-caller]
src/inventory/mod.rs:31914 [test-caller]
src/inventory/output_tests.rs:865 [test-only]
src/inventory/present/reload_disclosure_privileged_tests.rs:207 [import]
src/inventory/present/reload_disclosure_privileged_tests.rs:209 [test-caller]
src/inventory/present/reload_disclosure_privileged_tests.rs:210 [test-caller]
src/inventory/present_key_ops_tests.rs:2726 [test-only]
src/inventory/privileged_tests.rs:4264 [import]
src/inventory/privileged_tests.rs:4268 [test-caller]
src/inventory/privileged_tests.rs:4269 [test-caller]
src/inventory/privileged_tests.rs:4783 [import]
src/inventory/privileged_tests.rs:4790 [test-caller]
src/inventory/privileged_tests.rs:4791 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1424 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1439 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1534 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1539 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:6990 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:6998 [test-caller]
src/inventory/semantics_tests.rs:16 [import]
src/inventory/semantics_tests.rs:218 [test-caller]
src/inventory/semantics_tests.rs:219 [test-caller]
src/inventory/semantics_tests.rs:34 [test-caller]
src/inventory/semantics_tests.rs:35 [test-caller]
src/manifest_input.rs:26 [port-caller]
src/manifest_input.rs:8 [import]
src/metrics.rs:1006 [test-only]
src/metrics.rs:1026 [test-only]
src/metrics.rs:988 [test-only]
src/metrics/counter_reader.rs:3555 [test-caller]
src/metrics/counter_reader.rs:4307 [test-caller]
src/metrics/counter_reader.rs:5083 [test-caller]
src/output.rs:1125 [output]
src/output.rs:1128 [output]
src/output.rs:1133 [output]
src/output.rs:1162 [output]
src/output.rs:1170 [output]
src/output.rs:1173 [output]
src/output.rs:1194 [output]
src/output.rs:1196 [output]
src/output.rs:1222 [output]
src/output.rs:1609 [output]
src/output.rs:1612 [output]
src/output.rs:1636 [output]
src/output.rs:1661 [output]
src/output.rs:1677 [output]
src/output.rs:1746 [output]
src/output.rs:1749 [output]
src/output.rs:2003 [comment]
src/output.rs:2005 [output]
src/output.rs:2008 [output]
src/output.rs:2018 [comment]
src/output.rs:2157 [output]
src/output.rs:2159 [output]
src/output.rs:2271 [comment]
src/output.rs:2274 [output]
src/output.rs:2277 [output]
src/output.rs:2287 [comment]
src/output.rs:2535 [output]
src/output.rs:2538 [output]
src/output.rs:2545 [comment]
src/output.rs:2555 [output]
src/output.rs:2556 [output]
src/output.rs:4426 [test-only]
src/output.rs:4867 [test-only]
src/output.rs:5088 [test-only]
src/output.rs:5235 [test-only]
src/output.rs:5239 [test-only]
src/output.rs:5240 [test-only]
src/output.rs:5251 [test-only]
src/output.rs:6392 [comment]
src/output.rs:6396 [test-only]
src/output.rs:6397 [test-only]
src/output.rs:6402 [test-only]
src/output.rs:7457 [test-only]
src/output.rs:7458 [test-only]
src/output.rs:957 [comment]
src/plan.rs:13845 [test-caller]
src/plan.rs:13847 [test-caller]
src/plan.rs:15823 [test-only]
src/plan.rs:15950 [test-only]
src/plan.rs:16616 [test-only]
src/plan.rs:17261 [test-only]
src/plan.rs:17273 [test-only]
src/plan.rs:17363 [test-only]
src/plan.rs:17372 [test-only]
src/plan.rs:17426 [test-only]
src/plan.rs:17439 [test-only]
src/plan.rs:17520 [test-only]
src/plan.rs:17532 [test-only]
src/plan.rs:17556 [test-only]
src/plan.rs:17648 [test-only]
src/plan.rs:17660 [test-only]
src/plan.rs:17669 [test-only]
src/plan.rs:17678 [test-only]
src/plan.rs:17761 [test-only]
src/plan.rs:17773 [test-only]
src/plan.rs:17783 [test-only]
src/plan.rs:17866 [test-only]
src/plan.rs:17878 [test-only]
src/plan.rs:17888 [test-only]
src/plan.rs:17975 [test-only]
src/plan.rs:17987 [test-only]
src/plan.rs:18003 [test-only]
src/plan.rs:18097 [test-only]
src/plan.rs:18109 [test-only]
src/plan.rs:18121 [test-only]
src/plan.rs:18209 [test-only]
src/plan.rs:18221 [test-only]
src/plan.rs:18233 [test-only]
src/plan.rs:18280 [test-only]
src/plan.rs:18284 [test-only]
src/plan.rs:18333 [test-only]
src/plan.rs:18394 [test-only]
src/plan.rs:18413 [test-only]
src/plan.rs:18469 [test-only]
src/plan.rs:18608 [test-only]
src/plan.rs:18616 [test-only]
src/plan.rs:18624 [test-only]
src/plan.rs:18630 [test-only]
src/plan.rs:18638 [test-only]
src/plan.rs:18768 [test-only]
src/plan.rs:18818 [test-only]
src/plan.rs:18870 [test-only]
src/plan.rs:27512 [test-only]
src/plan.rs:27516 [test-only]
src/plan_selection_recovery_tests.rs:351 [test-caller]
src/plan_selection_recovery_tests.rs:352 [test-caller]
src/prearm_module.rs:1058 [test-only]
src/process.rs:1539 [procfs]
src/process.rs:1542 [procfs]
src/process.rs:1551 [comment]
src/process.rs:1568 [procfs]
src/process.rs:1570 [procfs]
src/process.rs:1714 [comment]
src/process.rs:1716 [procfs]
src/process.rs:1728 [comment]
src/process.rs:2278 [donor-def]
src/process.rs:2283 [donor-def]
src/process.rs:2311 [adopt]
src/process.rs:2312 [adopt]
src/process.rs:2338 [adopt]
src/process.rs:2339 [adopt]
src/process.rs:3304 [donor-test]
src/process.rs:3316 [donor-test]
src/process.rs:3352 [donor-test]
src/process/cold_view_tests.rs:311 [no-change]
src/process/leader_exit.rs:236 [procfs]
src/process/leader_exit.rs:525 [procfs]
src/process/leader_exit.rs:528 [procfs]
src/process/leader_exit.rs:534 [comment]
src/process/leader_exit.rs:548 [procfs]
src/process/leader_exit.rs:551 [procfs]
src/process/leader_exit.rs:561 [comment]
src/process/metered_io.rs:189 [procfs]
src/process/metered_io.rs:210 [procfs]
src/process/view_filesystem.rs:1001 [orchestration-stays]
src/process/view_filesystem.rs:1005 [orchestration-stays]
src/process/view_filesystem.rs:1020 [orchestration-stays]
src/process/view_filesystem.rs:1029 [orchestration-stays]
src/process/view_filesystem.rs:1031 [orchestration-stays]
src/process/view_filesystem.rs:1048 [donor-def]
src/process/view_filesystem.rs:1049 [donor-def]
src/process/view_filesystem.rs:1057 [donor-def]
src/process/view_filesystem.rs:1061 [donor-def]
src/process/view_filesystem.rs:1067 [donor-def]
src/process/view_filesystem.rs:1077 [comment]
src/process/view_filesystem.rs:1089 [donor-def]
src/process/view_filesystem.rs:1093 [comment]
src/process/view_filesystem.rs:1096 [donor-def]
src/process/view_filesystem.rs:1097 [donor-def]
src/process/view_filesystem.rs:1109 [donor-def]
src/process/view_filesystem.rs:1120 [donor-def]
src/process/view_filesystem.rs:1126 [donor-def]
src/process/view_filesystem.rs:1127 [donor-def]
src/process/view_filesystem.rs:1146 [donor-def]
src/process/view_filesystem.rs:1147 [donor-def]
src/process/view_filesystem.rs:1165 [donor-def]
src/process/view_filesystem.rs:1169 [donor-def]
src/process/view_filesystem.rs:1176 [donor-def]
src/process/view_filesystem.rs:1179 [donor-def]
src/process/view_filesystem.rs:1197 [comment]
src/process/view_filesystem.rs:1217 [donor-def]
src/process/view_filesystem.rs:1218 [comment]
src/process/view_filesystem.rs:1225 [donor-def]
src/process/view_filesystem.rs:1293 [donor-test]
src/process/view_filesystem.rs:1302 [donor-test]
src/process/view_filesystem.rs:1309 [donor-test]
src/process/view_filesystem.rs:1319 [donor-test]
src/process/view_filesystem.rs:1326 [donor-test]
src/process/view_filesystem.rs:1333 [donor-test]
src/process/view_filesystem.rs:1340 [donor-test]
src/process/view_filesystem.rs:1347 [donor-test]
src/process/view_filesystem.rs:159 [donor-def]
src/process/view_filesystem.rs:160 [donor-def]
src/process/view_filesystem.rs:1620 [donor-test]
src/process/view_filesystem.rs:1860 [donor-test]
src/process/view_filesystem.rs:1869 [donor-test]
src/process/view_filesystem.rs:1894 [donor-test]
src/process/view_filesystem.rs:1900 [donor-test]
src/process/view_filesystem.rs:1907 [donor-test]
src/process/view_filesystem.rs:1915 [donor-test]
src/process/view_filesystem.rs:1943 [donor-test]
src/process/view_filesystem.rs:1944 [donor-test]
src/process/view_filesystem.rs:2003 [donor-test]
src/process/view_filesystem.rs:2111 [donor-test]
src/process/view_filesystem.rs:2132 [donor-test]
src/process/view_filesystem.rs:2149 [donor-test]
src/process/view_filesystem.rs:2155 [donor-test]
src/process/view_filesystem.rs:2169 [donor-test]
src/process/view_filesystem.rs:2185 [donor-test]
src/process/view_filesystem.rs:2197 [donor-test]
src/process/view_filesystem.rs:2211 [donor-test]
src/process/view_filesystem.rs:2212 [donor-test]
src/process/view_filesystem.rs:2218 [donor-test]
src/process/view_filesystem.rs:2222 [donor-test]
src/process/view_filesystem.rs:2225 [donor-test]
src/process/view_filesystem.rs:2226 [donor-test]
src/process/view_filesystem.rs:2241 [donor-test]
src/process/view_filesystem.rs:2254 [donor-test]
src/process/view_filesystem.rs:2296 [donor-test]
src/process/view_filesystem.rs:2300 [donor-test]
src/process/view_filesystem.rs:2324 [donor-test]
src/process/view_filesystem.rs:2328 [donor-test]
src/process/view_filesystem.rs:2331 [donor-test]
src/process/view_filesystem.rs:2334 [donor-test]
src/process/view_filesystem.rs:2336 [donor-test]
src/process/view_filesystem.rs:393 [donor-def]
src/process/view_filesystem.rs:429 [donor-def]
src/process/view_filesystem.rs:464 [donor-def]
src/process/view_filesystem.rs:473 [donor-def]
src/process/view_filesystem.rs:474 [donor-def]
src/process/view_filesystem.rs:478 [donor-def]
src/process/view_filesystem.rs:562 [donor-def]
src/process/view_filesystem.rs:569 [donor-def]
src/process/view_filesystem.rs:596 [donor-def]
src/process/view_filesystem.rs:605 [donor-def]
src/process/view_filesystem.rs:719 [donor-def]
src/process/view_filesystem.rs:727 [donor-def]
src/process/view_filesystem.rs:728 [donor-def]
src/process/view_filesystem.rs:888 [donor-def]
src/process/view_filesystem.rs:944 [donor-def]
src/process/view_filesystem.rs:947 [donor-def]
src/process/view_filesystem.rs:955 [donor-def]
src/process/view_filesystem.rs:959 [donor-def]
src/process/view_filesystem.rs:960 [donor-def]
src/process/view_filesystem.rs:971 [donor-def]
src/process/view_filesystem.rs:975 [donor-def]
src/process/view_filesystem.rs:989 [orchestration-stays]
src/process/view_filesystem.rs:990 [orchestration-stays]
src/process/view_filesystem.rs:992 [orchestration-stays]
src/process/view_filesystem.rs:996 [comment]
src/process/view_filesystem.rs:998 [orchestration-stays]
src/process/view_filesystem.rs:999 [orchestration-stays]
src/regress071_privileged_tests.rs:135 [test-caller]
src/render.rs:10652 [test-only]
src/render.rs:15191 [test-only]
src/run.rs:1693 [comment]
src/run.rs:1698 [hostenv]
src/run.rs:1740 [hostenv]
src/run.rs:18830 [test-only]
src/run.rs:19172 [test-only]
src/run.rs:20398 [test-only]
src/run.rs:20404 [test-only]
src/run.rs:2264 [fd-custody]
src/run.rs:9163 [identity]
src/run.rs:9179 [identity]
src/scope.rs:284 [scope-cgroup]
src/scope.rs:385 [comment]
src/scope.rs:386 [comment]
src/scope.rs:390 [scope-cgroup]
src/scope.rs:407 [scope-cgroup]
src/scope.rs:416 [scope-cgroup]
src/scope.rs:419 [scope-cgroup]
src/scope.rs:441 [scope-cgroup]
src/scope.rs:443 [scope-cgroup]
src/scope.rs:463 [scope-cgroup]
src/scope/inventory_cgroup.rs:1355 [test-only]
src/scope/inventory_cgroup.rs:1363 [test-only]
src/scope/inventory_cgroup.rs:1559 [test-only]
src/scope/inventory_cgroup.rs:1740 [test-only]
src/scope/inventory_cgroup.rs:1770 [test-only]
src/scope/inventory_cgroup.rs:1832 [test-only]
src/scope/inventory_cgroup.rs:613 [scope-cgroup]
src/scope/inventory_cgroup.rs:618 [scope-cgroup]
src/scope/inventory_cgroup.rs:629 [comment]
src/scope/inventory_cgroup.rs:691 [scope-cgroup]
src/scope/inventory_cgroup.rs:695 [scope-cgroup]
src/scope/inventory_cgroup.rs:706 [comment]
src/semantic_capture/tests.rs:11300 [import]
src/semantic_capture/tests.rs:11304 [test-caller]
src/semantic_capture/tests.rs:11305 [test-caller]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:13 [import]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:134 [test-caller]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:135 [test-caller]
src/semantics_objects/journal.rs:16670 [import]
src/semantics_objects/journal.rs:16679 [test-caller]
src/semantics_objects/journal.rs:16680 [test-caller]
src/sink.rs:462 [output]
src/sink.rs:508 [output]
tests/artifact_contracts.rs:10162 [test-only]
tests/artifact_contracts.rs:1259 [test-only]
tests/artifact_contracts.rs:3612 [test-only]
tests/artifact_contracts.rs:3613 [test-only]
tests/artifact_contracts.rs:3614 [test-only]
tests/artifact_contracts.rs:3618 [test-only]
tests/artifact_contracts.rs:3620 [test-only]
tests/bpf_load_feasibility.rs:56 [test-only]
tests/discovery_scan.rs:279 [test-caller]
tests/discovery_scan.rs:615 [test-caller]
tests/hostile_inputs_elf.rs:13 [import]
tests/hostile_inputs_elf.rs:514 [test-caller]
tests/hostile_inputs_manifest.rs:46 [test-caller]
tests/hostile_inputs_manifest.rs:53 [test-caller]
tests/identity_guards.rs:27 [import]
tests/identity_guards.rs:829 [test-caller]
tests/manifest_pinning.rs:1064 [test-caller]
tests/manifest_pinning.rs:1076 [test-caller]
tests/manifest_pinning.rs:1077 [test-caller]
tests/manifest_pinning.rs:1084 [test-caller]
tests/manifest_pinning.rs:1085 [test-caller]
tests/manifest_pinning.rs:1167 [test-only]
tests/manifest_pinning.rs:1427 [test-only]
tests/manifest_pinning.rs:1453 [test-only]
tests/manifest_pinning.rs:1469 [test-only]
tests/manifest_pinning.rs:1475 [test-only]
tests/manifest_pinning.rs:1476 [test-only]
tests/manifest_pinning.rs:1477 [test-only]
tests/manifest_pinning.rs:1478 [test-only]
tests/manifest_pinning.rs:1480 [test-only]
tests/manifest_pinning.rs:1481 [test-only]
tests/manifest_pinning.rs:1482 [test-only]
tests/manifest_pinning.rs:1483 [test-only]
tests/manifest_pinning.rs:1484 [test-only]
tests/manifest_pinning.rs:1499 [test-only]
tests/manifest_pinning.rs:1510 [test-only]
tests/manifest_pinning.rs:1517 [test-only]
tests/manifest_pinning.rs:1527 [test-only]
tests/manifest_pinning.rs:1528 [test-only]
tests/manifest_pinning.rs:1529 [test-only]
tests/manifest_pinning.rs:1530 [test-only]
tests/manifest_pinning.rs:1539 [test-only]
tests/manifest_pinning.rs:1556 [test-only]
tests/manifest_pinning.rs:1587 [test-only]
tests/manifest_pinning.rs:1650 [test-only]
tests/manifest_pinning.rs:2043 [test-caller]
tests/manifest_pinning.rs:2044 [test-caller]
tests/manifest_pinning.rs:2164 [test-only]
tests/manifest_pinning.rs:2336 [test-only]
tests/manifest_pinning.rs:2413 [test-only]
tests/manifest_pinning.rs:455 [test-caller]
tests/manifest_pinning.rs:462 [test-caller]
tests/output_recovery_process.rs:117 [test-only]
tests/prearm_watch_intervals.rs:129 [test-caller]
tests/prearm_watch_intervals.rs:611 [test-only]
tests/prearm_watch_intervals.rs:758 [test-only]
tests/prearm_watch_intervals.rs:779 [test-only]
tests/prearm_watch_intervals.rs:888 [test-caller]
tests/pressure_late_provider.rs:193 [test-only]
tests/proc_access.rs:136 [test-only]
tests/proc_access.rs:137 [test-caller]
tests/proc_access.rs:138 [test-only]
tests/proc_access.rs:147 [test-only]
tests/receipt_build_subjects.rs:1386 [receipt-fixture]
tests/receipt_build_subjects.rs:1530 [receipt-fixture]
tests/receipt_build_subjects.rs:1619 [receipt-fixture]
tests/receipt_build_subjects.rs:1748 [receipt-fixture]
tests/receipt_build_subjects.rs:1813 [receipt-fixture]
tests/receipt_build_subjects.rs:1858 [receipt-fixture]
tests/receipt_build_subjects.rs:1911 [receipt-fixture]
tests/receipt_build_subjects.rs:1934 [receipt-fixture]
tests/receipt_build_subjects.rs:1935 [receipt-fixture]
tests/receipt_build_subjects.rs:1943 [receipt-fixture]
tests/receipt_build_subjects.rs:1947 [receipt-fixture]
tests/receipt_build_subjects.rs:1954 [receipt-fixture]
tests/receipt_build_subjects.rs:1955 [receipt-fixture]
tests/receipt_build_subjects.rs:1961 [receipt-fixture]
tests/receipt_build_subjects.rs:1974 [receipt-fixture]
tests/receipt_build_subjects.rs:1977 [receipt-fixture]
tests/receipt_build_subjects.rs:1979 [receipt-fixture]
tests/receipt_build_subjects.rs:1985 [receipt-fixture]
tests/receipt_build_subjects.rs:1994 [receipt-fixture]
tests/receipt_build_subjects.rs:2013 [receipt-fixture]
tests/receipt_build_subjects.rs:2028 [receipt-fixture]
tests/receipt_build_subjects.rs:2031 [receipt-fixture]
tests/receipt_build_subjects.rs:2038 [receipt-fixture]
tests/receipt_build_subjects.rs:2068 [receipt-fixture]
tests/receipt_build_subjects.rs:2519 [receipt-fixture]
tests/receipt_build_subjects.rs:2629 [receipt-fixture]
tests/receipt_build_subjects.rs:2678 [receipt-fixture]
tests/receipt_build_subjects.rs:2826 [receipt-fixture]
tests/receipt_build_subjects.rs:2951 [receipt-fixture]
tests/receipt_build_subjects.rs:2974 [receipt-fixture]
tests/receipt_build_subjects.rs:2978 [receipt-fixture]
tests/receipt_build_subjects.rs:2998 [receipt-fixture]
tests/receipt_build_subjects.rs:3001 [receipt-fixture]
tests/receipt_build_subjects.rs:3005 [receipt-fixture]
tests/receipt_build_subjects.rs:3011 [receipt-fixture]
tests/receipt_build_subjects.rs:3014 [receipt-fixture]
tests/receipt_build_subjects.rs:3020 [receipt-fixture]
tests/receipt_build_subjects.rs:3024 [receipt-fixture]
tests/receipt_build_subjects.rs:3038 [receipt-fixture]
tests/receipt_build_subjects.rs:3055 [receipt-fixture]
tests/receipt_build_subjects.rs:3067 [receipt-fixture]
tests/receipt_build_subjects.rs:3091 [receipt-fixture]
tests/receipt_build_subjects.rs:3116 [receipt-fixture]
tests/receipt_build_subjects.rs:3139 [receipt-fixture]
tests/receipt_build_subjects.rs:3142 [receipt-fixture]
tests/receipt_build_subjects.rs:3251 [receipt-fixture]
tests/receipt_build_subjects.rs:3252 [receipt-fixture]
tests/receipt_build_subjects.rs:3254 [receipt-fixture]
tests/receipt_build_subjects.rs:3255 [receipt-fixture]
tests/receipt_build_subjects.rs:3257 [receipt-fixture]
tests/receipt_build_subjects.rs:3258 [receipt-fixture]
tests/receipt_build_subjects.rs:3435 [receipt-fixture]
tests/receipt_build_subjects.rs:3445 [receipt-fixture]
tests/receipt_build_subjects.rs:3448 [receipt-fixture]
tests/receipt_build_subjects.rs:3493 [receipt-fixture]
tests/receipt_build_subjects.rs:3497 [receipt-fixture]
tests/receipt_build_subjects.rs:352 [receipt-fixture]
tests/receipt_build_subjects.rs:3538 [receipt-fixture]
tests/receipt_build_subjects.rs:355 [receipt-fixture]
tests/receipt_build_subjects.rs:356 [receipt-fixture]
tests/receipt_build_subjects.rs:3578 [receipt-fixture]
tests/receipt_build_subjects.rs:3580 [receipt-fixture]
tests/receipt_build_subjects.rs:3589 [receipt-fixture]
tests/receipt_build_subjects.rs:3591 [receipt-fixture]
tests/receipt_build_subjects.rs:360 [receipt-fixture]
tests/receipt_build_subjects.rs:3600 [receipt-fixture]
tests/receipt_build_subjects.rs:3602 [receipt-fixture]
tests/receipt_build_subjects.rs:3610 [receipt-fixture]
tests/receipt_build_subjects.rs:3613 [receipt-fixture]
tests/receipt_build_subjects.rs:362 [receipt-fixture]
tests/receipt_build_subjects.rs:368 [receipt-fixture]
tests/receipt_build_subjects.rs:3700 [receipt-fixture]
tests/receipt_build_subjects.rs:371 [receipt-fixture]
tests/receipt_build_subjects.rs:3712 [receipt-fixture]
tests/receipt_build_subjects.rs:3715 [receipt-fixture]
tests/receipt_build_subjects.rs:3716 [receipt-fixture]
tests/receipt_build_subjects.rs:3719 [receipt-fixture]
tests/receipt_build_subjects.rs:374 [receipt-fixture]
tests/receipt_build_subjects.rs:3744 [receipt-fixture]
tests/receipt_build_subjects.rs:3747 [receipt-fixture]
tests/receipt_build_subjects.rs:377 [receipt-fixture]
tests/receipt_build_subjects.rs:3795 [receipt-fixture]
tests/receipt_build_subjects.rs:383 [receipt-fixture]
tests/receipt_build_subjects.rs:3845 [receipt-fixture]
tests/receipt_build_subjects.rs:3892 [receipt-fixture]
tests/receipt_build_subjects.rs:3937 [receipt-fixture]
tests/receipt_build_subjects.rs:4005 [receipt-fixture]
tests/receipt_build_subjects.rs:4008 [receipt-fixture]
tests/receipt_build_subjects.rs:4059 [receipt-fixture]
tests/receipt_build_subjects.rs:4132 [receipt-fixture]
tests/receipt_build_subjects.rs:4231 [receipt-fixture]
tests/receipt_build_subjects.rs:4323 [receipt-fixture]
tests/receipt_build_subjects.rs:4489 [receipt-fixture]
tests/receipt_build_subjects.rs:4491 [receipt-fixture]
tests/receipt_build_subjects.rs:4554 [receipt-fixture]
tests/receipt_build_subjects.rs:4616 [receipt-fixture]
tests/receipt_build_subjects.rs:4648 [receipt-fixture]
tests/receipt_build_subjects.rs:4651 [receipt-fixture]
tests/receipt_build_subjects.rs:4775 [receipt-fixture]
tests/receipt_build_subjects.rs:4830 [receipt-fixture]
tests/receipt_build_subjects.rs:4982 [receipt-fixture]
tests/receipt_build_subjects.rs:5131 [receipt-fixture]
tests/receipt_build_subjects.rs:5158 [receipt-fixture]
tests/receipt_build_subjects.rs:5179 [receipt-fixture]
tests/receipt_build_subjects.rs:5180 [receipt-fixture]
tests/receipt_build_subjects.rs:5184 [receipt-fixture]
tests/receipt_build_subjects.rs:5226 [receipt-fixture]
tests/receipt_build_subjects.rs:5228 [receipt-fixture]
tests/receipt_build_subjects.rs:5277 [receipt-fixture]
tests/receipt_build_subjects.rs:5662 [receipt-fixture]
tests/receipt_build_subjects.rs:672 [receipt-fixture]
tests/receipt_build_subjects.rs:678 [receipt-fixture]
tests/receipt_build_subjects.rs:681 [receipt-fixture]
tests/receipt_build_subjects.rs:7388 [receipt-fixture]
tests/receipt_build_subjects.rs:7389 [receipt-fixture]
tests/receipt_build_subjects.rs:7557 [receipt-fixture]
tests/receipt_build_subjects.rs:967 [receipt-fixture]
tests/receipt_build_subjects.rs:971 [receipt-fixture]
tests/support/object_owner_fixture.rs:119 [test-only]
```

## Production callers (switchover guide)

### `open_object` (→ `scopekit_heldfile::open_object`, shape `typed`)

| Site | Enclosing function | What it needs |
|---|---|---|
| `src/discovery/identity.rs:10661` | `open_manifest_locator` | Open-or-classify: `Stale` on missing, `Opened(file)` on success, `Fatal` message otherwise |
| `src/discovery/identity.rs:14047` | `pin_scanned_object_inner` | `open_object_errno` + `PinOutcome::for_open_object_error` (errno → handle-exhaustion wait; dead view → gone) |
| `src/discovery/scan.rs:6771` | `hint_identity` | `.ok()?` then `(ino, len)` of a `--module` hint |
| `src/discovery/scan.rs:6830` | `hint_gate` | Open + `map_err` context for the inode-alias gate |
| `src/discovery/scan.rs:9435` | `ProcScanIo::open_lower_candidate` | Return the open directly as `Result<File, String>` |
| `crates/discover/src/discover.rs:280` | module reuse open | Open + `map_err` ("cannot open … for reuse") |
| `crates/discover/src/discover.rs:501` | executable provenance open | Same `map_err` shape |
| `crates/discover/src/discover.rs:699` | `validated_identity_with_probe` | Open, then budgeted validation of the held fd |
| `crates/discover/src/discover.rs:708` | `identity_and_key` | Open, then key + identity of the held fd |
| `crates/discover/src/discover.rs:1898` | provenance-loop revalidation | Open + `map_err(\|_\| ())` (boolean outcome) |

### `open_regular` (→ `scopekit_heldfile::open_regular`, shape `typed`)

| Site | Enclosing function | What it needs |
|---|---|---|
| `src/cli.rs:1302` | `manifest_attested_paths` | `let Ok(file) else return Vec::new()` (fail-closed conflict check) |
| `src/manifest_input.rs:26` | `read_manifest` | Open, then `fstat` length + `read_bounded` + UTF-8 |
| `src/inspect_system.rs:2255` | `read_count_manifest_file` | Open + budgeted manifest read |
| `src/inspect_system.rs:2287` | `count_manifest_objects_for_reservation` | `let Ok(file) else return 0` (advisory count) |
| `src/discovery/elf_needed.rs:538` | `analyze_executable` | FIFO-safe open + `identity_of` (dev, ino) check |
| `src/discovery/elf_needed.rs:630` | learned-path check | Same open + identity check, boolean outcome |
| `src/discovery/elf_needed.rs:778` | object analysis loop | Same, with `proof.clean = false` on refusal |
| `src/discovery/identity.rs:10180` | `open_view_object_cached` | As the open closure `\|_\| open_regular(path)` inside the cached view open |

### `read_object_bytes[_with]` (→ `scopekit_heldfile::read_object_bytes[_with]`, shape `typed`)

The in-tree pair is `pub(crate)` in `crates/manifest/src/identity.rs`;
its only consumers are the ELF readers in the same crate:

| Site | Enclosing function | What it needs |
|---|---|---|
| `crates/manifest/src/elf.rs:924` | `ElfSnapshot::read` | Whole bytes of a held fd |
| `crates/manifest/src/elf.rs:932` | `ElfSnapshot::read_with_reader` | `(bytes, digest)` through the caller's charging reader |

The new functions are public with the identical reader seam
(`FnMut(&File, &mut [u8], u64) -> io::Result<usize>`), so every
existing reader closure (the `read_hash_chunk_with_resume` adapters at
`src/discovery/identity.rs:11137/11305/11847/14161`, the
`batch_byte_allowance` closures, `budgeted_reader_for` in
`crates/discover/src/discover.rs`, `read_elf_snapshot_with` in
`src/discovery/scan.rs:271`, the fanotify pass-through) moves
unchanged. (`scopekit-elf` will own `ElfSnapshot` and call this seam.)

### `hex` (→ `scopekit_heldfile::hex`, shape `same`)

Production sites, all verbatim `hex(&bytes)` calls:

| Site | What it renders |
|---|---|
| `crates/discover/src/discover.rs:476,482` | Raw mapped-path bytes in unusable-mapping errors |
| `crates/discover/src/discover.rs:2145,2162` | Raw interface/vendor names (`raw_name_hex` evidence) |
| `crates/discover/src/discover.rs:2342` | Raw path bytes (`path_hex` evidence) |

### `ProbeBudget` / `UnboundedProbeBudget` (same names, shape `same`)

| Site | What it needs |
|---|---|
| `src/discovery/identity.rs:10403` | `impl ProbeBudget for BudgetAdapter` (1:1 `CaptureWorkBudget` adapter) |
| `crates/discover/src/discover.rs:597,1874` | `UnboundedProbeBudget` for the helper's probe calls |
| `crates/discover/src/discover.rs:618,682,696,721,781,802,1894` | `&mut dyn ProbeBudget` parameters threaded to the probe readers |

The probe readers consuming the trait (`opened_file_matches_maps`,
`kernel_maps_key_for`, `read_self_maps_key_for_reader`,
`self_mapped_fallback_*`) move to the identity/procfs lanes and keep
taking `&mut dyn ProbeBudget` from here.

### `OpenObjectError` (→ `HeldError`/`OpenError`, shape `typed`)

| Site | What it needs |
|---|---|
| `src/discovery/identity.rs:12636` | `PinOutcome::for_open_object_error(view, error)`: `error.errno` for the exhaustion check, `error.reason` as the carried message |

### Rooted opens (→ `scopekit_heldfile::open_rooted` / `pin_rooted_regular` / `reopen_pinned_regular`, shape `typed`)

Donors in `src/process/view_filesystem.rs`: `open_rooted_detailed`
`:955-965`, `open_rooted_object_detailed` `:971-976` (delegating twin),
`pin_rooted_regular_detailed` `:1126-1215` (precondition, `openat2`
`RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` with transient retry, regular
check), `open_pinned_regular` `:1217-1227` (`/proc/self/fd` reopen).
The crate takes an already-held root fd (the cold path's retained root
or a fresh `O_PATH` open of `/proc/<pid>/root` stay with the caller);
`RootedOpenError::root_handle` shapes that opener's failure at the
switchover. No production caller uses the rooted entries directly —
all go through `open_mapped[_object]` below — but the pin/reopen split
is public because the pin-then-replace proof needs it.

| Site | What it needs |
|---|---|
| `src/discovery/identity.rs:10196` | `open_view_rooted_object_cached`: `filesystem.open_mapped(path)` (target→host fallback, plain) |
| `src/discovery/identity.rs:14055` | `pin_scanned_object_inner`: `filesystem.open_mapped_object(...)` (target→host fallback, object) |
| `src/discovery/scan.rs:8980` | `ProcScanIo::open_mapped_object`: `filesystem.open_mapped_object(...)` (production `ScanIo`) |
| `src/discovery/scan.rs:10492` | Scan pass via the `ScanIo` trait (dispatches to the above) |

The `open_mapped`/`open_mapped_fallback` orchestration
(`view_filesystem.rs:989-1041`), `MappedOpenError` + its
render-parsed `gap_reason` (`:502-539`), and the root/namespace
identity reads (`:619-631`, `:1100-1124`) stay in the app (view-bound
and render-coupled); their bodies adopt `open_rooted`,
`open_host_regular` and `fallback_allowed` at the switchover, keeping
every reason byte-identical.

### Host opens (→ `scopekit_heldfile::open_host_regular`, shape `typed`)

Donor: `open_host_regular` `:1048-1091` + delegating
`open_host_object` `:1096-1098` (precondition, `openat2` from the
observer root with `RESOLVE_NO_MAGICLINKS`, regular check, reopen; no
transient retry, reason-only errors — a host failure never retries
further). Reached only through the fallback above.

### Fallback gate + retry (same names, shape `same`)

Pure logic ported verbatim (namespaces as `NamespaceId`, distinct
from root `(device, inode)` pairs so transposition does not compile;
the later identity lane may retype it):

| Donor | Consumers today |
|---|---|
| `path_needs_absolute_no_traversal` (`:605-610`) | Both rooted/host opens (in-crate) |
| `is_resolution_errno` (`:596-601`) | `fallback_allowed` (in-crate) |
| `host_fallback_allowed` (`:547-554`), `fallback_allowed` (`:562-576`) | `open_mapped_fallback` `:1020` (stays in app; calls this predicate at the switchover) |
| `retry_transient_open` (`:719-736`) | Rooted pin `:1176` (in-crate) |
| `TRANSIENT_PROBE_RETRIES`, `is_transient_probe_error` (`src/process.rs:2278-2289`) | Rooted retry (in-crate) and the process census pidfd poll (`src/process.rs:2311,2338`; adopts this owner at the switchover) |

## `inspect_file*`: different shape (served via composition, not a port)

`inspect_file`, `inspect_file_with_reader` and
`inspect_file_with_reader_exporting` compose this crate's bytes-plus-digest
with ELF classification (`classified_validated_object`, build-id,
exports, `function_starts`), which the crate map assigns to
`scopekit-elf` (and `InspectedObject`/`ObjectIdentity` stay manifest
domain). A whole-`inspect` port would need the forbidden `object`
dependency, so the switchover reimplements the composition in
`p11scope-manifest` over `scopekit-heldfile` + `scopekit-elf`. The reader
closures at these sites move unchanged (same seam); only the callee and
the error type change. Production sites:

| Site | Call | What it needs beyond bytes+digest |
|---|---|---|
| `src/fanotify.rs:300` | `inspect_file_with_reader_exporting(file, read_at, standard_function_names())` | `exports` for the entry-point proof |
| `src/discovery/identity.rs:11137` | `inspect_file_with_reader_exporting` + resume reader | identity, exports, ranges, `function_starts` |
| `src/discovery/identity.rs:11305` | same + batch-allowance reader | same |
| `src/discovery/identity.rs:11847` | same + batch-allowance reader (phase 2) | same |
| `src/discovery/identity.rs:14161` | same + resume reader | same |
| `crates/discover/src/discover.rs:817` | `inspect_file_with_reader_exporting(file, reader, &[])` | `.identity` only |

## Everything else (machine-classified)

Every other scanned line carries its disposition inline in the block
above; the token legend defines each. Highlights:

- Test callers (`test-caller`, 259 rows): every test use of ported API
  rewires with it at the switchover; `test-only` rows (218) need no
  change. `donor-test` rows (141) are the donors' own suites.
- `no-change` rows (11) call staying app fns (`open_mapped*`,
  `open_rooted*`) whose signatures survive the switchover.
- `orchestration-stays` rows (10) are the `open_mapped` bodies that
  adopt heldfile mechanisms internally.
- `local-scan-fn` rows (2) are scan's own fallback helper (never the
  manifest fn). The same-name process-tracker `identify` (e.g.
  `src/process.rs:931`) is out of family by design (not scanned).
- Stay-out lanes own their rows: `procfs` (18), `identity` (5),
  `output` (29), `scope-cgroup` (12), `fanotify` (10),
  `hostenv` (15), `attach`/`attach-path` (11), `fd-custody` (4),
  `discovery` (5), `discover-sandbox` (7).
- `import` (49) and `comment` (35) rows need no action;
  `receipt-fixture` (118) is generated-evidence corpus;
  `string-ref` (1) is a production reason string.
- `test-name` has no rows at this base; the token exists so a future
  bare test-name match fails loudly instead of hiding.

## Safe-open landscape (what the scan covers and what it does not)

The scan covers all three ported implementations plus every raw
open-family site:

- Plain `O_PATH` pin + same-inode `/proc/self/fd` reopen:
  `crates/manifest/src/identity.rs:230-264` (+ `:131-145` twin).
- Rooted `openat2` (`RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`) pin +
  same-inode reopen: `src/process/view_filesystem.rs:1126-1227`
  (entries `:955-976`).
- Host `openat2` (`RESOLVE_NO_MAGICLINKS`) pin + same-inode reopen:
  `src/process/view_filesystem.rs:1048-1098`.
- The crate's single shared reopen mechanics (`open::reopen_pinned`)
  ends all three paths; each keeps its own reason text.

Surveyed and staying out (see dispositions): `open_mapped`
orchestration, `MappedOpenError::gap_reason`, root/namespace identity
reads (`view_filesystem.rs:502-539,619-631,989-1041,1100-1124`);
`mapped_file_metadata` (`:913-953`) and `open_maps`/`open_memory`/
`open_executable`/`open_mountinfo` (`:893-911`) (identity/procfs
lanes); cold-root pin `filesystem_at` (`:458-498`); the fanotify mark
opens (`src/fanotify.rs:1739-1794`, reviewer-declined); output
directory confinement (`src/output.rs:1128-1180` + `O_NOFOLLOW` walk);
scope/census opens (`src/scope.rs:385-416`,
`src/scope/inventory_cgroup.rs:613,691`); one-shot `O_NOFOLLOW` opens
(`src/attach/identity_iter.rs:1911,1949`,
`src/discovery/retained_member.rs:511,528`,
`src/discovery/unbound_exe.rs:98`, `src/fanotify.rs:1677`);
`mapping_file_key`/`fd_mount_id`/`MappingFileKey` (identity lane);
`opened_file_matches_maps`/`kernel_maps_key_for`/
`read_self_maps_key_for[_reader]`/`self_mapped_fallback_*`/
`SelfMappingProbe`/`KernelSelfMappingProbe`/`SelfMappedFallback`/
`fd_is_on_overlayfs/btrfs`/`has_mappable_bytes`/`OVERLAYFS`/
`BTRFS_SUPER_MAGIC`/maps-line parser (identity::file + procfs);
`identify`/`ObjectIdentity`/`IdentityKind`/`InspectedObject`/
`ElfSnapshot` (manifest/elf composition over this crate's
bytes-plus-digest); per-site `read_at` ELF span reads and app charging
policies (`read_bounded`, `read_hash_chunk_with_resume`,
`batch_byte_allowance`, `budgeted_reader_for`, `read_elf_snapshot_with`
at `src/discovery/scan.rs:271`).

Deliberately not scanned: `crates/shared/**` (sibling shared crates
carry their own inventories), non-Rust files, orchestration types
(`MappedOpenError`/`RootedOpenFailure`), plain `File::open`/`read`
call sites (not safe-opens; a future clippy lane owns those), and the
same-name process-tracker `identify`.
