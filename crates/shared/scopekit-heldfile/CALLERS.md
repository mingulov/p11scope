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

Conventions: `P` = production, `T` = test. Line numbers are base
`85a4fb307`. "Shape" is what the switchover needs: `same` (drop-in call
against the new API), `typed` (mechanical `String` → `HeldError`
adaptation, same control flow), `different` (composition changes; see
the row).

## The `_errno` collapse (applies to every open row)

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

## Production callers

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

Pure logic ported verbatim (namespace ids as `(device, inode)` pairs
for the gate; the later identity lane may retype them):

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

## Test callers (complete)

Every site below keeps working against the in-tree code until the
switchover rewires it to the same-typed calls above. `open_object`
includes the `open_object_errno` site at
`src/discovery/identity.rs:14047` (production, listed above) and the
name-collision non-calls noted at the end.

- `open_object` — `src/attach.rs:24886,24955,25543,25623,27143`;
  `src/attach/async_value_flags_tests.rs:168`;
  `src/attach/instance_tests.rs:195,2442`;
  `src/attach/inventory/activation/privileged_tests.rs:81,467,514,532,707`;
  `src/attach/inventory/activation/tests.rs:44`;
  `src/attach/inventory/capture/privileged_tests.rs:1068,1327`;
  `src/attach/lifecycle_tests.rs:140`;
  `src/discovery/engine_tests.rs:48702,48929,49132,50484,51268,52158,52229`;
  `src/discovery/identity.rs:3097,14446,15235,15386,15529,15577,15624,15712,15759,19346,19407,19471,19552,19589,19601,20190,22291,34428,34432,34983,34992,35000`;
  `src/discovery/inventory_coordinator/semantics.rs:5158,5172,5272,5282,9580,9585,10289,10291`;
  `src/discovery/scan.rs:17419,18217,18445,19106,19141,19163,19191,19866,19876`;
  `src/inspect_system.rs:13462,13867`;
  `src/inventory/joint_stop_races_privileged_tests.rs:275,282`;
  `src/inventory/manifest_e2e_tests.rs:1160,1163,666,669`;
  `src/inventory/mod.rs:13355,13503,19663,31893,31913`;
  `src/inventory/present/reload_disclosure_privileged_tests.rs:209`;
  `src/inventory/privileged_tests.rs:4268,4790`;
  `src/inventory/semantics_tests.rs:34,218`;
  `src/plan.rs:13845`;
  `src/plan_selection_recovery_tests.rs:351`;
  `src/semantic_capture/tests.rs:11304`;
  `src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:134`;
  `src/semantics_objects/journal.rs:16679`;
  `crates/discover/src/discover.rs:2897,2921,2957,2991,3008,3012,3030,3109,3310,3367,3391,3429,3431,3483,3543,3781,3958,3981,4004,4079`;
  `crates/manifest/tests/elf.rs:117,140,150,160,175,198,214,223,232,249,280,303,311,343,358,366,380,436,461,491,501,525,536,547,752,873,906,945,963,1022,1076,1131,1217,1309,1371,1385,1414,1463,1469`;
  `crates/manifest/tests/identity.rs:102,106,230,235,250,262,264,315,322,337,353,420,468`;
  `tests/discovery_scan.rs:279,615`;
  `tests/hostile_inputs_manifest.rs:46`;
  `tests/manifest_pinning.rs:455,1064,1076,1084,2044`;
  `tests/prearm_watch_intervals.rs:129`; `tests/proc_access.rs:137`.
- `open_regular` (test) — `src/discovery/identity.rs:10180` is
  production (above); test sites:
  `18194,18207,18284,18316,18343,18370,18401,18447,18476,18487,18510,18544,18593,18633,18662,18706,18732,18755,18776,18791,18823,18853,18875,18906,18939,18978,19016,19041,19079,19122,19157,19193,19214,19231,19248,19270,19292,19314,26388`
  (all in `mod tests`).
- `inspect_file*` (test) —
  `src/attach.rs:27144`;
  `src/attach/inventory/activation/privileged_tests.rs:477,723`;
  `src/attach/inventory/activation/tests.rs:46`;
  `src/attach/inventory/capture/privileged_tests.rs:1079,1328`;
  `src/attach/native_retirement_fixture.rs:1028` (test-only fixture module);
  `src/discovery/engine_tests.rs:48931,49133,51270,52231`;
  `src/discovery/identity.rs:3099,15236,15293,19743,20052,32950,33006,33014,34428,34433`;
  `src/discovery/inventory_coordinator/semantics.rs:5173,5273,9586,10292`;
  `src/discovery/scan.rs:18217,18446,24948,24990,25105,25163,26085`;
  `src/discovery/sweep_attribution_tests.rs:2096,2161,2162,2290,2354,2355`;
  `src/inspect_system.rs:6324,8920,13465,13904`;
  `src/inventory/joint_stop_races_privileged_tests.rs:283`;
  `src/inventory/manifest_e2e_tests.rs:1164,670`;
  `src/inventory/mod.rs:19664,31914`;
  `src/inventory/present/reload_disclosure_privileged_tests.rs:210`;
  `src/inventory/privileged_tests.rs:4269,4791`;
  `src/inventory/semantics_tests.rs:35,219`;
  `src/plan.rs:13847`;
  `src/plan_selection_recovery_tests.rs:352`;
  `src/semantic_capture/tests.rs:11305`;
  `src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:135`;
  `src/semantics_objects/journal.rs:16680`;
  `crates/discover/src/discover.rs:3782`;
  `crates/manifest/tests/elf.rs:257,291,1328,1398,2217,2260,2281,2323,2357,2457`;
  `crates/manifest/tests/identity.rs:103,107,236,251,265,338,357,425,469`;
  `tests/hostile_inputs_elf.rs:514`; `tests/hostile_inputs_manifest.rs:53`;
  `tests/manifest_pinning.rs:462,1077,1085,2043`.
- `hex` (test) — `src/attach/counter_banks.rs:8317`;
  `src/attach/image_bank_proof.rs:391,457` (cfg-gated proof module);
  `src/discovery/d4_ext4_cells.rs:333`;
  `src/discovery/d4_overlay_cells.rs:622,3988,4266,6050,6157`;
  `src/discovery/d4_population_cells.rs:108,110`;
  `src/discovery/d4_zombie_cells.rs:1371,2334`;
  `src/discovery/sweep_attribution_tests.rs:3909,4143,4359,4655,4930,5573,6554,7718`;
  `src/inventory/mod.rs:13148`;
  `src/metrics/counter_reader.rs:3555,4307,5083`;
  `src/regress071_privileged_tests.rs:135`;
  `tests/prearm_watch_intervals.rs:888`.
- `ProbeBudget` (test) —
  `src/discovery/identity.rs:361-476` (`RecordingProbeBudget`,
  `#[cfg(test)]`), `14992,15532,15635`;
  `src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1424,1439,1534,1539,6990,6998`;
  `crates/discover/src/discover.rs:2960,3495,3687,3831,3858,3884,3910,3938,3961,3983,4010,4029,4053`;
  `tests/identity_guards.rs:27,829`.
- `OpenObjectError` (test) — `src/discovery/identity.rs:34978`
  (pin-failure audit row).
- `identify` — no production callers; only
  `crates/manifest/tests/identity.rs:113,123,135,145`. It stays in
  `p11scope-manifest` (manifest-reuse composition, not this job).
- Rooted/mapped opens (test) — direct `open_rooted_detailed` uses:
  `src/discovery/scan.rs:19582,19719`,
  `src/process/cold_view_tests.rs:311`; mapped-object test doubles:
  `src/discovery/scan.rs:19727,35699,35711`. The `view_filesystem.rs`
  unit tests (`:1236-1354` gate/predicate tables, `:1835-1950` rooted
  pin/replace/size, `:2103-2177` traversal + retry, `:2182-2355`
  fallback/magic-link) are the port's behavior corpus, not callers.

Name-collision non-calls (no action): `src/discovery/scan.rs:6737`
defines the local `open_object_with_map_files_fallback` (which opens via
`ScanIo`/`map_files_open_proven`, never the manifest function);
`src/discovery/scan.rs:10495` calls that local function;
`src/discovery/identity.rs:838` and `src/discovery/scan.rs:1495` mention
`inspect_file` in comments; `src/process.rs:931` `identify(&pin)` is the
unrelated process-tracker method;
`src/discovery/inventory_coordinator.rs:10937,11025`
`retained_fallback_allowed` is an unrelated witness gate.

## Safe-open landscape (corrected: three ported implementations)

An earlier revision of this file wrongly claimed a single safe-open
implementation. The full survey (`openat2`/`RESOLVE_*`, `O_NOFOLLOW`
chains, `/proc/<pid>/root` opens) finds three implementations of this
job, all now ported — plus domain-specific opens that stay out:

Ported (this crate serves them, reasons byte-identical):

- Plain `O_PATH` pin + same-inode `/proc/self/fd` reopen:
  `crates/manifest/src/identity.rs:230-264` (+ `:131-145` twin).
- Rooted `openat2` (`RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`) pin +
  same-inode reopen: `src/process/view_filesystem.rs:1126-1227`
  (entries `:955-976`).
- Host `openat2` (`RESOLVE_NO_MAGICLINKS`) pin + same-inode reopen:
  `src/process/view_filesystem.rs:1048-1098`.
- The crate's single shared reopen mechanics (`open::reopen_pinned`)
  ends all three paths; each keeps its own reason text.

Stay out (surveyed, not this job):

- `open_mapped`/`open_mapped_fallback` orchestration,
  `MappedOpenError::gap_reason`, root/namespace identity reads
  (`view_filesystem.rs:502-539,619-631,989-1041,1100-1124`): view-bound
  and render-coupled; adopt this crate's mechanisms at the switchover.
- `mapped_file_metadata` (`:913-953`, `O_DIRECTORY|O_NOFOLLOW`
  `/proc/<tid>` + `map_files`) → identity/procfs lanes.
- `open_maps`/`open_memory`/`open_executable`/`open_mountinfo`
  (`:893-911`), cold-root pin `filesystem_at` (`:458-498`) → procfs
  lane / view establishment.
- `open_file_for_mark_impl` (`src/fanotify.rs:1739-1794`, `O_PATH`
  probe + fd reopen with mark-specific flags): reviewer-declined,
  stays in the app (design Q8 file-open watcher).
- `openat2_directory` (`src/output.rs:1128-1180`,
  `RESOLVE_NO_SYMLINKS` directory open + `O_NOFOLLOW` walk fallback):
  output-writer domain, stays.
- Scope/census opens (`src/scope.rs:385-416`,
  `src/scope/inventory_cgroup.rs:613,691`, `RESOLVE_NO_SYMLINKS` /
  `RESOLVE_BENEATH` directory confinement): scope/cgroup lanes, stay.
- One-shot `O_NOFOLLOW` opens (`src/attach/identity_iter.rs:1911,1949`
  iterator fds, `src/discovery/retained_member.rs:511,528`,
  `src/discovery/unbound_exe.rs:98`, `src/fanotify.rs:1677` mark dir):
  each serves its own domain mechanism, stay.
- `engine.rs:28533` `/proc/self/fd/N` reopen of an already-held fd:
  fd custody, not a pathname open.
- `mapping_file_key`, `fd_mount_id`,
  `mapping_file_key_in_mountinfo`, `is_missing_mount_id_error`,
  `MappingFileKey` → `scopekit-identity` (mount/file identity).
- `opened_file_matches_maps`, `kernel_maps_key_for`,
  `read_self_maps_key_for[_reader]`, `self_mapped_fallback_*`,
  `SelfMappingProbe`, `KernelSelfMappingProbe`,
  `SelfMappedFallback`, `fd_is_on_overlayfs/btrfs`,
  `has_mappable_bytes`, `OVERLAYFS/BTRFS_SUPER_MAGIC`, the maps-line
  parser → `scopekit-identity::file` (+ the maps reader to
  `scopekit-procfs`). They consume `ProbeBudget` from this crate.
- `identify`, `ObjectIdentity`, `IdentityKind`, `InspectedObject`,
  `ElfSnapshot` → stay in `p11scope-manifest` / move to `scopekit-elf`;
  at the switchover they compose this crate's bytes-plus-digest.
- Per-site `read_at` ELF span reads (`elf_needed.rs`, scan caches,
  `engine.rs:14697/30037/30102/30215`, …) and app charging policies
  (`read_bounded`, `read_hash_chunk_with_resume`,
  `batch_byte_allowance`, `budgeted_reader_for`) stay with their
  owners; they plug into this crate's reader seam unchanged.
- No other whole-file streaming read exists: the survey found exactly
  one implementation, the ported `read_object_bytes_with` core.
