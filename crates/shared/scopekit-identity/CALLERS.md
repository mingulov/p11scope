<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# CALLERS.md — scopekit-identity, module `dev`

The `dev` job: cross-domain device conversion. Linux shows a file's
device in three encodings that are not interchangeable — the kernel's
`dev_t` word (BPF records), the userspace `st_dev` word (fstat), and
the rendered `major:minor` pair (maps/mountinfo text) — and on btrfs
and overlayfs they also name different things. This module owns the
three domain types ([`KernelDev`](../src/dev.rs),
[`StatDev`](../src/dev.rs), [`MapsDev`](../src/dev.rs), no equality
across them) and the four named conversions between words and pairs.

Checked by `scripts/check-callers.py` (run it, or
`cargo test -p scopekit-identity --test callers_closure`): every
production line matching the conversion patterns has exactly one site
row below; every site row matches a live line (path, symbol, kind);
test-span lines are blanket-covered by file glob and never rowed. Any
drift fails. The script's record list is the inventory; this file is
its reviewed meaning.

## Boundary (what is NOT in this universe)

The patterns match conversion operations only: `from_kdev`,
`to_kdev`, `kernel_dev`, `stat_dev_pair`, `libc::major`,
`libc::minor`, `libc::makedev`, and the two hand-rolled kernel shift
spellings. Deliberately outside, with their owners:

- `Device { ... }` literals and `.major`/`.minor` reads: pair-domain
  assembly and consumption. File keys go to module `file`; the maps
  row shape stays with the parser (`scopekit-procfs::maps`).
- `split_once(':')` and hex/decimal device parses: `/proc` text
  parsing, owned by `scopekit-procfs` (plan 2.6). The pair the parse
  feeds into the encode is this module's; the parse itself is not.
- `st_dev`/`metadata.dev()` carriers, `FileIdentity`, `ExeIdentity`,
  `(dev, ino)` comparisons: modules `file` and `exe`.
- `mountinfo` device resolution and `MountIdentity`: module `mount`
  (the `fanotify.rs:1654` stat decode below is still served here).
- Sibling `crates/shared/<crate>` trees ARE scanned (only this
  crate's own directory is excluded from self-inventory); a
  duplicate conversion there is a record, never a blind spot.
  `scopekit-hostenv` is scanned and holds zero conversion records,
  so no sibling rows exist; when a sibling with conversion hits
  joins, the integrator rows it (OUT with a step-0-reconcile reason)
  at join, and the checker reds until then.
  Boundaries are exact `pathlib` Path equality, never string
  prefixes (a same-prefix sibling cannot hide), and every scanned
  sibling tree must exactly equal a workspace member enumerated from
  the root `Cargo.toml` members list (anything else is the typed
  unlisted-tree refusal).
- `src/discovery/kernel_identity.rs`: carries `dev` fields but holds
  no device encoding (plan 2.10 named it; nothing to port).

## API and deliberate shape notes

- Widths follow the call sites, not the design sketch's `u32`: the
  kernel word is `u64` (every BPF/exe carrier is `u64`), the pair is
  `(u64, u64) `(`parse_hex` accepts the full range, and
  `key_is_identity`'s `u32::try_from` proves wider pairs reach the
  bridge). Narrowing is therefore fallible, exactly once, in
  `MapsDev::to_stat`.
- The `makedev` direction takes `(u32, u32)` and refuses wider pairs
  with [`DevError`](../src/error.rs) (major checked first), porting
  the `key_is_identity` arms. The refusal maps to the bridge's
  "not this file" at the switch.
- `elf_needed.rs:706` masks the minor to 20 bits; `to_kdev` does not.
  The crate ports `to_kdev` exactly; the masked spelling is a SHAPE
  row awaiting a switch-time ruling (differential test
  `masked_minor_spelling_diverges_only_past_20_bits` pins the exact
  agree/diverge rule: divergence iff the minor's above-20 bits escape
  the major's shifted bits).
- Overlap: `scopekit-procfs::maps::Device::{from_kdev,to_kdev}` is a
  verbatim port of the same two items (procfs CALLERS marks
  `elf_needed.rs:136` and the inventory sites SERVED). Design 6.5
  assigns `Device` to `scopekit-identity::{dev, file}`. Wave 3 step 0
  must reconcile: the proposal is that the conversion arithmetic gets
  its single owner here while procfs keeps the lexical parse shape
  (`MapEntry`/`Device` without the conversion methods). See the lane
  report.
- The `makedev` arms have no named in-tree item, so they are mirrored
  as a typed source span (`MIRRORS.fragments.toml`, enforced by the
  checker; the differential test pins the frozen text). At the
  switch the bridge becomes a tiny named function in module `file`
  (a thin wrapper over `MapsDev::to_stat`, gate visibly separate),
  and the fragment row closes because whole-item mirroring takes over.
- `libc` conversions are found through the file's own imports, not
  by spelling alone, and unknown shapes are records or refusals,
  never silent except for the documented residuals below: single,
  grouped, nested and multi-line `use` trees, item renames (`as`)
  and module renames are expanded per file (glob spellings are
  never parsed — see the allowlist below). Bare calls record as
  `exact:bare-<name>`, module-alias calls as `exact:alias-<name>`;
  any other `X::major|minor|makedev` occurrence (call or value
  use) records as `exact:suspect-<name>` for review (it may be a
  re-export); a bare call with no binding is suspect unless the
  file defines that name (positive local proof: an import cannot
  bind the same name or the file would not compile, and no glob
  can smuggle a binding past it); a bound local in value position
  records as `exact:value-<name>`; and every import binding a
  conversion name records on its own line as `exact:import-<name>`
  (`exact:suspect-<name>` for module-relative or unknown
  targets), the backstop for re-exports and value escapes no
  call shape names. The star rule is lexical: any `*` in
  use-tree text with no quote character is a typed refusal
  (`unresolved glob import`) — no tokenizer, so Unicode and
  `$crate` spellings refuse like any other — unless the file is
  on GLOB_ALLOWLIST (in `scripts/check-callers.py`) with a
  one-line reason plus the exact vetted use-statement texts as
  pins: any unpinned star refuses as a stale allowlist, and a
  star tree naming a conversion refuses absolutely, even pinned.
  NOBARE entries hold no bare conversion token and are
  re-verified at every scan (a violation refuses as stale);
  VETTED entries were vetted by hand, and the vetting — not the
  checker — covers whatever a skipped glob binds. Any
  code-position raw identifier spelling a tracked conversion
  name refuses. Canonical `libc::name` paths match as token
  sequences (whitespace/comments around `::` are insignificant; a
  `::` break across one line break still resolves). A
  `libc`-rooted import the parser cannot fully resolve — and any
  unparseable import mentioning a conversion name — is a typed
  refusal, never a silent skip. Bindings are file-wide and
  shadowing is not modeled by design (a fn-local import applies
  file-wide and a rebinding still records: over-approximation
  toward a vetted row, never a miss); same-crate-relative imports
  (`self`/`super`/`crate`) of a target name bind conservatively
  for the same reason. Residuals (the only silence the design
  admits): macro-generated conversions; callee shapes broken
  across more than one line break; `r##`-style raw-string
  contents, which the blanker cannot see; and bare conversion
  names in pure value position with no import binding
  (uncompilable as a conversion unless a macro or a glob provides
  it — macros are the residual above, and globs refuse unless
  vetted).

## Site inventory

| site | symbol | kind | target | disposition | notes |
|---|---|---|---|---|---|
| `crates/manifest/src/maps.rs:25` | `from_kdev` | `exact:from_kdev` | `dev::KernelDev` | PORTED kernel decode | definition; frozen copy in tests/differential_dev.rs; switch: callers use KernelDev::from_word(w).decode() |
| `crates/manifest/src/maps.rs:27` | `from_kdev` | `exact:kdev-decode-arith` | `dev::KernelDev` | PORTED arithmetic | the masked shift itself, ported verbatim |
| `crates/manifest/src/maps.rs:35` | `to_kdev` | `exact:to_kdev` | `dev::MapsDev` | PORTED kernel encode | definition; frozen copy in tests/differential_dev.rs; switch: callers use MapsDev{..}.to_kernel().word() |
| `crates/manifest/src/maps.rs:36` | `to_kdev` | `exact:kdev-encode-arith` | `dev::MapsDev` | PORTED arithmetic | the unmasked shift itself, ported verbatim |
| `crates/shared/scopekit-procfs/src/maps.rs:30` | `from_kdev` | `exact:from_kdev` | - | OUT verbatim duplicate | procfs Device::from_kdev duplicates the manifest decode; conversion arithmetic single-owner moves to scopekit-identity::{dev, file} at wave-3 step 0, procfs keeps the lexical parse shape |
| `crates/shared/scopekit-procfs/src/maps.rs:32` | `from_kdev` | `exact:kdev-decode-arith` | - | OUT verbatim duplicate | the masked shift itself, duplicated here; retire with the step-0 reconcile above |
| `crates/shared/scopekit-procfs/src/maps.rs:40` | `to_kdev` | `exact:to_kdev` | - | OUT verbatim duplicate | procfs Device::to_kdev duplicates the manifest encode; reconcile at wave-3 step 0 as above |
| `crates/shared/scopekit-procfs/src/maps.rs:41` | `to_kdev` | `exact:kdev-encode-arith` | - | OUT verbatim duplicate | the unmasked shift itself, duplicated here; retire with the step-0 reconcile above |
| `src/attach/instance.rs:1576` | `maps_keys_for_watch` | `exact:kdev-decode-arith` | `dev::KernelDev` | SHAPE hand-rolled from_kdev | switch: replace with KernelDev::decode (identical; minor mask on :1577) |
| `src/discovery/elf_needed.rs:136` | `kdev_key` | `exact:from_kdev` | `dev::KernelDev` | SERVED | switch: KernelDev::from_word(dev).decode() (also claimed by scopekit-procfs; step-0 reconcile) |
| `src/discovery/elf_needed.rs:171` | `cache_key_of_metadata` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::from_word(meta.dev()).decode() |
| `src/discovery/elf_needed.rs:172` | `cache_key_of_metadata` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::from_word(meta.dev()).decode() |
| `src/discovery/elf_needed.rs:265` | `identity_of` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode, then to_kernel for the recorded pair |
| `src/discovery/elf_needed.rs:266` | `identity_of` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode, then to_kernel for the recorded pair |
| `src/discovery/elf_needed.rs:268` | `identity_of` | `exact:to_kdev` | `dev::MapsDev` | SERVED | switch: MapsDev{..}.to_kernel().word() |
| `src/discovery/elf_needed.rs:706` | `candidates_for` | `exact:kdev-encode-arith` | `dev::MapsDev` | SHAPE masked-minor encode | differs from to_kernel iff the minor's above-20 bits escape the shifted major; needs a ruling: unify to to_kernel or keep a named variant |
| `src/discovery/identity/file_proofs_identity.rs:91` | `stat_dev_pair` | `exact:stat_dev_pair` | `dev::StatDev` | PORTED stat decode | definition (private); frozen copy in tests/differential_dev.rs; switch: callers use StatDev::from_word(w).decode() |
| `src/discovery/identity/file_proofs_identity.rs:93` | `stat_dev_pair` | `exact:libc-major` | `dev::StatDev` | PORTED arithmetic | the glibc decode itself, ported verbatim |
| `src/discovery/identity/file_proofs_identity.rs:94` | `stat_dev_pair` | `exact:libc-minor` | `dev::StatDev` | PORTED arithmetic | the glibc decode itself, ported verbatim |
| `src/discovery/identity/file_proofs_identity.rs:167` | `filesystem_without_unique_inodes_metered` | `exact:stat_dev_pair` | `dev::StatDev` | SERVED | switch: StatDev::from_word(st_dev).decode() |
| `src/discovery/identity/file_proofs_keys.rs:174` | `key_is_identity` | `exact:libc-makedev` | `dev::MapsDev` | SERVED fallible pair-to-word | switch: MapsDev::to_stat (Err maps to false); module file owns the bridge and the filesystem gate; the arms are fragment-mirrored (MIRRORS.fragments.toml) and retire to a named file-module seam at the switch |
| `src/discovery/identity/file_proofs_open.rs:225` | `learned_retry_maps_key` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode (derived fstat key) |
| `src/discovery/identity/file_proofs_open.rs:226` | `learned_retry_maps_key` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode (derived fstat key) |
| `src/discovery/identity/file_proofs_keys.rs:811` | `pin_map_files_fallback` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode (fd_key) |
| `src/discovery/identity/file_proofs_keys.rs:812` | `pin_map_files_fallback` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode (fd_key) |
| `src/discovery/member_stop.rs:319` | `mount_types` | `exact:kernel_dev` | `dev::MapsDev` | SERVED | switch: to_kernel on the decimal pair (mountinfo parse stays parser-side) |
| `src/discovery/member_stop.rs:407` | `kernel_dev` | `exact:kernel_dev` | `dev::MapsDev` | PORTED kernel encode, second spelling | definition; provably identical to to_kdev; frozen copy in tests/differential_dev.rs |
| `src/discovery/member_stop.rs:408` | `kernel_dev` | `exact:kdev-encode-arith` | `dev::MapsDev` | PORTED arithmetic | the unmasked shift itself, ported verbatim |
| `src/discovery/member_stop.rs:469` | `exec_rows` | `exact:kernel_dev` | `dev::MapsDev` | SERVED | switch: to_kernel on the parsed hex pair (maps parse stays parser-side) |
| `src/discovery/member_stop.rs:473` | `exec_rows` | `exact:kernel_dev` | `dev::MapsDev` | SERVED | switch: to_kernel on the parsed hex pair |
| `src/discovery/scan/witness.rs:781` | `opened_file_identity_guard` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode (module file owns the guard) |
| `src/discovery/scan/witness.rs:782` | `opened_file_identity_guard` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode (module file owns the guard) |
| `src/discovery/scan/acquire.rs:1291` | `restated_fd_key` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode |
| `src/discovery/scan/acquire.rs:1292` | `restated_fd_key` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode |
| `src/discovery/unbound_exe.rs:224` | `maps_identity_at` | `exact:to_kdev` | `dev::MapsDev` | SERVED | switch: MapsDev{..}.to_kernel().word() (hex parse stays parser-side) |
| `src/fanotify.rs:2038` | `mount_identity_of_fd` | `exact:libc-major` | `dev::StatDev` | SERVED | switch: StatDev::decode (module mount owns MountIdentity) |
| `src/fanotify.rs:2039` | `mount_identity_of_fd` | `exact:libc-minor` | `dev::StatDev` | SERVED | switch: StatDev::decode (module mount owns MountIdentity) |
| `src/inventory/diff/input.rs:1245` | `parse_module` | `exact:to_kdev` | `dev::MapsDev` | SERVED | switch: to_kernel on the structured pair |
| `src/inventory/dashboard_run.rs:1896` | `module_json` | `exact:from_kdev` | `dev::KernelDev` | SERVED | switch: KernelDev::from_word(dev).decode() (also claimed by scopekit-procfs; step-0 reconcile) |
| `src/inventory/present/rows.rs:441` | `unknown_exe_label` | `exact:from_kdev` | `dev::KernelDev` | SERVED | switch: KernelDev::from_word(dev).decode() (also claimed by scopekit-procfs; step-0 reconcile) |
| `src/inventory/present/rows.rs:1645` | `render_snapshot_inner` | `exact:from_kdev` | `dev::KernelDev` | SERVED | switch: KernelDev::from_word(dev).decode() (also claimed by scopekit-procfs; step-0 reconcile) |

## Test blankets

Test-span conversion lines (fixtures, twins, guard pins) are covered
by file, never rowed. A blanket covering no test record fails, as
does a test record no blanket covers.

| glob | disposition | notes |
|---|---|---|
| `crates/manifest/src/maps.rs` | TEST twin table and round-trip asserts | kdev_word_round_trips_on_every_device_family |
| `crates/shared/scopekit-procfs/src/maps.rs` | TEST twin table and round-trip asserts | verbatim-duplicate twins of the step-0 OUT rows |
| `src/attach/image_query/scan_tests.rs` | TEST fixture assert | |
| `src/attach/instance.rs` | TEST calibration twins | also has production rows above; blankets never excuse them |
| `src/attach/member_stop.rs` | TEST exec-map twin | |
| `src/attach/native_retirement_fixture.rs` | TEST cfg(test) fixture module | |
| `src/discovery/d4_ext4_cells.rs` | TEST ext4 cells | |
| `src/discovery/d4_overlay_cells.rs` | TEST overlay cells | |
| `src/discovery/engine_tests.rs` | TEST engine fixtures | |
| `src/discovery/handle_table.rs` | TEST fixture helpers | |
| `src/discovery/identity.rs` | TEST twins and fixtures in mod tests | stat_dev_pair guards, bridge twins, preopen fixtures |
| `src/discovery/identity/retained.rs` | TEST for_test fixture helper | |
| `src/discovery/inventory_attach_set.rs` | TEST module_key fixture | |
| `src/discovery/inventory_coordinator.rs` | TEST inventory twins | |
| `src/discovery/inventory_owner_tests.rs` | TEST fixtures | |
| `src/discovery/kernel_identity_tests.rs` | TEST fixtures | |
| `src/discovery/member_stop.rs` | TEST mount/rows twins | |
| `src/discovery/quantum_prefault_tests.rs` | TEST prefault custody fixture devices | libc::makedev words for ext4/btrfs/stranger twins |
| `src/discovery/scan/tests.rs` | TEST guard and fallback twins | |
| `src/discovery/sweep_attribution_tests.rs` | TEST sweep twins | |
| `src/discovery/unbound_exe.rs` | TEST parser twins and cells | |
| `src/inspect_system.rs` | TEST census twins | |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs` | TEST diagnostics twin | |
| `src/render.rs` | TEST forwarding twins | |
| `src/semantic_capture/tests/custody_chain_tests/joint_audit_fanout.rs` | TEST audit twin | |
| `tests/identity_guards.rs` | TEST device_domains pins | the contract this crate ports |
| `tests/system_scope.rs` | TEST stat_identity helper | |

## File boundary (what is NOT in that universe)

The file job: the typed `(device, inode)` identities, the `(ino,
size, ctime)` change detector, the filesystem allowlist on which a
maps key is one file, the `map_files` bridge, the per-range proof
verdicts, and the self-mapping probe. The patterns match the ported
nouns (structs, enums, traits, the allowlist const) and verbs (each
`fn` definition plus every `name(` call) listed by
`scripts/check-callers.py --emit-records --universe file`.
Deliberately outside, with their owners:

- `ObjectKey`/`Device` uses (maps rows) and `MapEntry`: the parser
  shapes stay with `scopekit-procfs::maps`; the typed-key conversion
  of every `(u64, u64)` use is lanes K1/K2 (0.8.3). This universe rows
  the proof operations, not every key carrier.
- `MappingFileKey` (mount-resolved: `mount_id` plus the pair): module
  `mount` (X3) owns the resolution; the file-key half is
  `file::keys::MapsFileKey`. Rowed OUT with that note.
- `MemberFileKey`/`InstanceFileKey`: `repr(C)` BPF layouts in
  `ebpf-common` (BPF ABI, never moved); the host proof type is
  `file::keys::KernelFileId`, built at the record boundary. Rowed OUT.
- `MapEntry`/`RawObjectInstance` snapshot selection
  (`pin_proof_ranges`, `pin_fallback_ranges`): the scan driver's
  snapshot queries; this module proves the selected group. Rowed OUT.
- Open-and-prove drivers (`map_files_open_proven`,
  `open_object_with_map_files_fallback`, `pin_map_files_fallback`,
  `opened_file_identity_guard`, the `ScanIo` view proofs): they
  orchestrate views, mount caches and budgets and move at the switch
  (Y1) onto the cores rowed here. Rowed OUT with the Y1 pointer.
- Entry-merge verdicts (`same_kernel_file`, `ordinary_identity_equal`,
  `same_open_file`, `overlay_identity_equal`): app verdicts over the
  proofs, not proofs. Rowed OUT.
- Inode-uniqueness classification (`file_inodes_are_unique`,
  `filesystem_without_unique_inodes`, `mount_super_options`): reads
  mount tables; module `mount` (X3). Rowed OUT.
- `is_caller_range`/`is_provider_mapping`: parser-side range policy;
  the crate takes the `is_caller` bit. No pattern (boundary).
- `BudgetAdapter` (the observer's `CaptureWorkBudget` adapter),
  `CaptureWorkBudget`: app types; the crate's budget surface is the
  domain-free `file::probe::ProbeBudget` trait. No pattern.
- `InspectedFileKey` (scan inspection cache),
  `OpenedHintIdentity`/hint gates (scan-local pre-checks):
  app-side composites over the ported keys. Rowed OUT.
- `ExaminedObject::key_is_identity` bool field inits and reads: data,
  not the `MappedFile::key_is_identity` proof (the verb pattern
  requires `fn`/call parens, so inits never record). No pattern.
- `Ext4Stat::of` (`d4_ext4_cells.rs`, test-only BRSV witness with
  `mtime`, not `ctime`): test scaffolding, never ported. No pattern.
- `fn of` copies on other types (14 drips: `RunCgroup::of`,
  `UnboundExe::of`, …): unrelated constructors sharing a name. The
  unscoped `file-of-def` pattern rows them OUT so the universe stays
  closed without path guessing.
- `check_opened_key`/`check_unresolved_key` bodies are 4-line seams
  over the mirrored probe plus the mirrored mismatch text: rowed
  SERVED (not PORTED) because a verbatim copy would need the app's
  `CaptureWorkBudget` type; the FakeProbe differential tests pin both
  arms and the exact refusal. Same for the seven trait-impl methods
  (`UnboundedProbeBudget` × 4, `KernelSelfMappingProbe` × 3):
  one-line delegations whose `impl Trait for X` shape defeats
  whole-item resolution; rowed SERVED, pinned by the probe tests.
- `restated_fd_key` has two definitions (trait default plus a scripted
  override), so whole-item mirroring cannot pin it; rowed SERVED,
  pinned by the differential test against the transcribed body.
- The `Drop` guards (`SelfMapping`, `MappedProbe`) merge into one
  `ProbeMapping`; `Drop` impls defeat whole-item resolution, so no
  mirror row — pinned by the no-lingering-mapping tests instead.
- `REPLACED_PROVIDER_REASON` arrives as a caller parameter (gap
  vocabulary stays with the app's records); the orphan-side message
  texts are pinned via the `pin_proof_outcome` oracle, which shares
  both templates verbatim.
- `caps::note_lacking` runs via a caller-supplied `note_caps`
  callback; at the switch the caller passes the capability note
  (each SERVED row says so).
- Movecheck's `pin_of` (a `TokenStream` helper in
  `crates/devtools/movecheck`): same name, unrelated domain. Rowed
  OUT so the broad verb pattern stays closed.
- The `fd_is_on_overlayfs_checked`/`fd_is_on_btrfs_checked` probe
  methods (v0.8.1 `2dd604d02`, fail pre-exec keys closed on `fstatfs`
  errors) are part of the crate trait and its kernel probe: the trait,
  the kernel impl and their fixture copies are whole-item rows in
  MIRRORS.toml, so a missing method reds the checker. Their definitions
  and the pre-exec use sites are rowed here (SERVED).

## File API and deliberate shape notes

Every copy found, each difference, and the documented choice.
In-app homes below are the v0.8.1 locations (the 0.8.1 splits moved
most items out of the old `identity.rs`/`scan.rs` monoliths into
`identity/*`, `scan/*` and `run/*`).

- Three `FileIdentity` copies: `identity/file_proofs_keys.rs`
  (`dev`/`ino`, `of`), `output.rs` (`device`/`inode`,
  `from_metadata`), `run/launch_exec.rs`
  (`device`/`inode`/`size`/`ctime`/`ctime_ns`, `of`). The first two
  differ only in field names; the third fuses the change stamp.
  Choice: `file::keys::StatFileId` (`StatDev` + `ino`) ports the
  shared shape; `run/launch_exec.rs` becomes a `(StatFileId, Pin)`
  pair at the switch (differential test
  `run_copy_size_ctime_is_the_pin`).
- `Pin` (`identity/pins_table.rs`) carries no device (per-fd stamp;
  the device lives beside it). Choice: port exactly
  (`file::change::Pin`, opaque); the additive `from_parts`/`parts`
  serve recorded corpora only.
- `scan.rs` `OpenedHintIdentity` reads `size` but gates on
  `(device, inode)` alone. Choice: the size is message-only, not
  identity; not ported.
- `MapFilesRefusal` (scan, 2 variants) vs `PinMapFilesRefusal`
  (identity, 3 with `Wait`): the only delta is pin-side handle
  exhaustion. Choice: one `file::map_files::MapFilesRefusal` with
  three variants; the scan open maps every failure to `Unproven`
  (`Wait` unreachable from it).
- The two fallback triggers are token-identical: one
  `file::map_files::map_files_fallback_triggered` over the
  extracted `(errno, foreign)` pair.
- `write_map_files_name` (no-alloc) vs `format!` at the two other
  call sites: same bytes. Choice: port the renderer; the
  differential test proves byte equality; call sites converge at
  the switch.
- Refusal messages: the guard stranger and the pin stranger arms
  share one template; the opened-VMA refusal shares another.
  Choice: port each template once per function (verbatim); the
  absolute text is pinned via the `pin_proof_outcome` oracle, and
  the guard's own stranger text is pinned by its own prefix assertion
  (`guard_outcomes_cover_none_stranger_and_witness`), not tied to the
  pin oracle's template.
- `kernel_maps_key_for` (maps-parse proof) vs `self_mapped_file`
  (`map_files`-stat proof): different proofs sharing one mmap
  guard shape. Choice: port both; merge the three guards
  (`SelfMapping` in `identity/file_proofs_keys.rs`, `MappedProbe`
  in `crates/manifest/src/identity/mapping.rs`, and the test-only
  `PaddedProbeMapping` in `src/discovery/identity.rs`) into one
  `ProbeMapping`.
- `original_file_witness_required` duplicates
  `is_overlay_or_unproven`'s first conjunct plus identity
  equality (always true at its `range_proof_verdict` call site).
  Choice: port the predicate as its own item and keep the call.
- `KEY_IS_IDENTITY_FILESYSTEMS` is `pub(crate)`: unreachable from
  integration tests. Choice: transcribe into the oracle (length +
  bridge-matrix pinned); the overlay/btrfs magics consolidate
  from the manifest into `file::allowlist` and pin against the
  live manifest constants.
- `allowlist` also gains `TMPFS_SUPER_MAGIC` (additive): the
  corpus names tmpfs as the canonical refusal, and no in-tree
  const exists to transcribe.
- `MapsFileKey::from_stat` (additive constructor) serves both
  fstat-derived uses (`restated_fd_key` in `scan/acquire.rs`, the
  `learned_retry` derived leg in `identity/file_proofs_open.rs`).
- `range_proof_verdict` takes `is_caller: bool` (not `&MapEntry`)
  and the proving functions take `note_caps: &mut dyn FnMut()`
  (not `caps::note_lacking`): the two documented extractions.
  Callers compute the bit and supply the note; each row says so.
- `pin_proof_assembly` is generic over the entry type (only
  pointer identity and order matter); `pin_proof_outcome` takes
  extracted `PinProofRange`/`PinRaw` rows.
- Y1 switch checklist (driver duties the crate cannot enforce, because
  it takes pre-read inputs): (1) the short-batch refusal of the app
  guard (`scan/witness.rs` `mapped_file_guard`: refuse when the
  identity batch and the range list differ in length, "joining fewer
  ranges than the group holds would skip proof") stays in the driver
  and must be carried verbatim; (2) the `PinProofRange.deleted_marker`
  / `is_caller` / `PinRaw.path_deleted` bits must be computed in one
  place with the exported byte predicates
  (`path_is_deleted_marker`, `range_path_is_deleted_marker`), never
  passed as literals; a wrong bool turns a replaced-file refusal into
  a proof. (3) `on_overlayfs` (`identity/file_proofs_identity.rs`,
  entry construction, reports an `fstatfs` error as `Err`) stays
  app-side; its crate counterpart for "could not ask" is
  `fd_fstatfs_type` / the checked probe methods.
- Errors stay `String`/`bool`/`Option`-shaped (no new error
  enums): the typed `IdentityUnknown` arrives at the switch (Y1),
  not in the beside port.
- `MapFilesDir::directory_metadata` and `self_mapped_identity`
  are `#[cfg(test)]` in-tree; the crate exposes them
  unconditionally (additive visibility) because the switch needs
  them for its tests. Test-span means blanket-covered, never
  rowed, so they have no mirror rows; their verbatim oracle
  copies stay differential-tested.
- `StatFileId`, `KernelFileId` and `MapsFileKey` derive `Hash`;
  the in-tree shapes do not. Choice: additive derive for
  map-keyed switch callers; behavior-neutral, no in-tree
  counterpart to transcribe.
- v0.8.1 probe follow-ups (the port tracks them, no new
  divergence): the manifest probe factored the `fstatfs` read
  into `fd_fstatfs_type` (ported, with a mirror row) and added
  its private `fstatfs_failed` status helper (ported, targeting
  the enclosing decision per the private-helper convention);
  `read_self_maps_key_for_reader` bounds consecutive `EINTR` at
  the manifest loop bound (ported as
  `MAX_CONSECUTIVE_INTERRUPTED_READS`, pinned equal to the live
  manifest const by the probe suite) and clamps hostile
  over-reports; `self_mapped_fallback_detailed` fails closed on
  stat failure (ported, with a dedicated inconclusive test).
- The crate checker's canonical token stream never spans a
  newline inside a char literal: a `'` opening a lifetime
  (`&'a`) stays two tokens, so a reindented generic item
  (`pin_proof_assembly<'a>`) compares equal to itself across
  the old and new trees. A real char literal never contains a
  newline, so no legitimate token changes.

## File site inventory

The file universe rows every production file-identity line: 43 ported definitions the crate reproduces (each with a `MIRRORS.toml` row against its frozen copy), 544 served uses the switch rewires onto the crate, 425 out-of-universe lines with their owner or reason. Re-anchored by item identity (path, enclosing symbol, pattern kind) to the v0.8.1 homes, never by line number: the 0.8.1 splits moved most items out of the old `identity.rs`/`scan.rs` monoliths. Dropped rows name deleted or rewritten code; the report lists each one.

| site | symbol | kind | target | disposition | notes |
|---|---|---|---|---|---|
| `crates/devtools/movecheck/src/collect.rs:715` | `push` | `exact:pin_of` | - | OUT movecheck's own token helper, not the file pin | boundary |
| `crates/devtools/movecheck/src/collect.rs:1784` | `pin_of` | `exact:pin_of` | - | OUT movecheck's own token helper, not the file pin | boundary |
| `crates/discover/src/discover.rs:593` | `loaded_module_key` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:600` | `loaded_module_key` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:613` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/discover/src/discover.rs:614` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:637` | `loaded_module_key_with_probe` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `crates/discover/src/discover.rs:678` | `validated_identity` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:682` | `validated_identity` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:691` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/discover/src/discover.rs:692` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:717` | `validated_file_identity` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:722` | `validated_file_identity` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:805` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/discover/src/discover.rs:806` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:826` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/discover/src/discover.rs:827` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:834` | `validated_file_identity_with_probe_and_reader` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `crates/discover/src/discover.rs:1899` | `stable_selection_maps` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:1907` | `stable_selection_maps` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:1918` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/discover/src/discover.rs:1919` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/discover/src/discover.rs:1946` | `stable_selection_maps_with_probe` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | SERVED | switch: call the crate item |
| `crates/ebpf-common/src/lib.rs:984` | `<top>` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `crates/ebpf-common/src/lib.rs:1005` | `classify_exec_task` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `crates/ebpf-common/src/lib.rs:1433` | `<top>` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `crates/ebpf-common/src/lib.rs:2072` | `<top>` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `crates/ebpf-common/src/lib.rs:2117` | `<top>` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `crates/manifest/src/identity.rs:58` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/manifest/src/identity.rs:188` | `mapping_file_key` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/manifest/src/identity.rs:219` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/manifest/src/identity.rs:241` | `mapping_file_key_in_mountinfo` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/manifest/src/identity.rs:1203` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity.rs:1205` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1207` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1209` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1211` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1219` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity.rs:1222` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity.rs:1222` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity.rs:1223` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1227` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1231` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1235` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1239` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity.rs:1241` | `fd_is_on_overlayfs` | `exact:fd_is_on_overlayfs` | - | OUT trait method declaration, not ported logic | the crate carries its own probe trait; the free fn below is PORTED |
| `crates/manifest/src/identity.rs:1246` | `fd_is_on_btrfs` | `exact:fd_is_on_btrfs` | - | OUT trait method declaration, not ported logic | the crate carries its own probe trait; the free fn below is PORTED |
| `crates/manifest/src/identity.rs:1251` | `fd_is_on_overlayfs_checked` | `exact:fd_is_on_overlayfs_checked` | `file::probe::SelfMappingProbe` | SERVED | trait default method (checked answer); crate trait carries it, row `trait SelfMappingProbe` in MIRRORS.toml |
| `crates/manifest/src/identity.rs:1255` | `fd_is_on_btrfs_checked` | `exact:fd_is_on_btrfs_checked` | `file::probe::SelfMappingProbe` | SERVED | trait default method (checked answer); crate trait carries it, row `trait SelfMappingProbe` in MIRRORS.toml |
| `crates/manifest/src/identity.rs:1252` | `fd_is_on_overlayfs_checked` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | SERVED | checked-method body consults the ported predicate; switch: call the crate item |
| `crates/manifest/src/identity.rs:1256` | `fd_is_on_btrfs_checked` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | SERVED | checked-method body consults the ported predicate; switch: call the crate item |
| `crates/manifest/src/identity.rs:1262` | `kernel_maps_key` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1265` | `hex` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity.rs:1271` | `<top>` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity.rs:1274` | `<top>` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity.rs:1274` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity.rs:1275` | `fd_is_on_overlayfs` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | SERVED | one-line impl forward; switch: call the crate free fn |
| `crates/manifest/src/identity.rs:1276` | `fd_is_on_overlayfs` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity.rs:1279` | `fd_is_on_btrfs` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | SERVED | one-line impl forward; switch: call the crate free fn |
| `crates/manifest/src/identity.rs:1280` | `fd_is_on_btrfs` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity.rs:1283` | `fd_is_on_overlayfs_checked` | `exact:fd_is_on_overlayfs_checked` | `file::probe::SelfMappingProbe` | SERVED | kernel override (fstatfs magic, `Err` kept); crate kernel probe carries it, row `impl SelfMappingProbe for KernelSelfMappingProbe` |
| `crates/manifest/src/identity.rs:1287` | `fd_is_on_btrfs_checked` | `exact:fd_is_on_btrfs_checked` | `file::probe::SelfMappingProbe` | SERVED | kernel override (fstatfs magic, `Err` kept); crate kernel probe carries it, row `impl SelfMappingProbe for KernelSelfMappingProbe` |
| `crates/manifest/src/identity.rs:1284` | `fd_is_on_overlayfs_checked` | `exact:fd_fstatfs_type` | `file::probe::fd_fstatfs_type` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity.rs:1288` | `fd_is_on_btrfs_checked` | `exact:fd_fstatfs_type` | `file::probe::fd_fstatfs_type` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity.rs:1291` | `kernel_maps_key` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity.rs:1294` | `hex` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity.rs:1296` | `kernel_maps_key` | `exact:kernel_maps_key_for` | `file::probe::kernel_maps_key_for` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:23` | `fd_fstatfs_type` | `exact:fd_fstatfs_type` | `file::probe::fd_fstatfs_type` | PORTED definition | definition; frozen copy in tests/differential_file_probe.rs |
| `crates/manifest/src/identity/mapping.rs:44` | `fd_is_on_overlayfs` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:45` | `fd_is_on_overlayfs` | `exact:fd_fstatfs_type` | `file::probe::fd_fstatfs_type` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:52` | `fd_is_on_btrfs` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:53` | `fd_is_on_btrfs` | `exact:fd_fstatfs_type` | `file::probe::fd_fstatfs_type` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:57` | `has_mappable_bytes` | `exact:has_mappable_bytes` | `file::probe::has_mappable_bytes` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:66` | `kernel_maps_key_for` | `exact:kernel_maps_key_for` | `file::probe::kernel_maps_key_for` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:68` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:70` | `kernel_maps_key_for` | `exact:has_mappable_bytes` | `file::probe::has_mappable_bytes` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:90` | `kernel_maps_key_for` | `exact:mapped-probe` | `file::probe::kernel_maps_key_for` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:91` | `kernel_maps_key_for` | `exact:read_self_maps_key_for` | `file::probe::read_self_maps_key_for` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:97` | `<top>` | `exact:mapped-probe` | `file::probe::kernel_maps_key_for` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity/mapping.rs:103` | `<top>` | `exact:mapped-probe` | `file::probe::kernel_maps_key_for` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:117` | `read_self_maps_key_for` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:117` | `read_self_maps_key_for` | `exact:read_self_maps_key_for` | `file::probe::read_self_maps_key_for` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:119` | `read_self_maps_key_for` | `exact:read_self_maps_key_for_reader` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:127` | `read_self_maps_key_for_reader` | `exact:read_self_maps_key_for_reader` | `file::probe::read_self_maps_key_for_reader` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:129` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:137` | `read_self_maps_key_for_reader` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:140` | `read_self_maps_key_for_reader` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:144` | `read_self_maps_key_for_reader` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:165` | `read_self_maps_key_for_reader` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:171` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:176` | `read_self_maps_key_for_reader` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:179` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:197` | `opened_file_matches_maps` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:201` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:202` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:207` | `opened_file_matches_maps` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:207` | `opened_file_matches_maps` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:210` | `opened_file_matches_maps` | `exact:has_mappable_bytes` | `file::probe::has_mappable_bytes` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:214` | `opened_file_matches_maps` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:225` | `<top>` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | definition; switch: use the crate shape |
| `crates/manifest/src/identity/mapping.rs:242` | `fstatfs_failed` | `exact:fstatfs_failed` | `file::probe::self_mapped_fallback_detailed` | PORTED definition | definition (private helper); covered transitively by the fallback tests |
| `crates/manifest/src/identity/mapping.rs:256` | `self_mapped_fallback_detailed` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:259` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:260` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:261` | `<top>` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:262` | `self_mapped_fallback_detailed` | `exact:fstatfs_failed` | `file::probe::self_mapped_fallback_detailed` | SERVED | private-helper call inside the ported decision; pinned by differential tests (no whole-item mirror) |
| `crates/manifest/src/identity/mapping.rs:263` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | stat-fail-closed arm; switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:265` | `self_mapped_fallback_detailed` | `exact:fd_is_on_btrfs` | `file::probe::fd_is_on_btrfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:265` | `self_mapped_fallback_detailed` | `exact:fd_is_on_overlayfs` | `file::probe::fd_is_on_overlayfs` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:266` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:268` | `self_mapped_fallback_detailed` | `exact:has_mappable_bytes` | `file::probe::has_mappable_bytes` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:269` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:271` | `self_mapped_fallback_detailed` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:272` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:273` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:274` | `self_mapped_fallback_detailed` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:282` | `self_mapped_fallback_key` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `crates/manifest/src/identity/mapping.rs:285` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:286` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:288` | `self_mapped_fallback_key` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:289` | `self_mapped_fallback_key` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:290` | `self_mapped_fallback_key` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `crates/manifest/src/identity/mapping.rs:295` | `split_field` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | PORTED definition | definition (private helper); covered transitively by the reader tests |
| `crates/manifest/src/identity/mapping.rs:301` | `parse_hex_field` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | PORTED definition | definition (private helper); covered transitively by the reader tests |
| `crates/manifest/src/identity/mapping.rs:311` | `parse_decimal_field` | `exact:parse_decimal_field` | `file::probe::read_self_maps_key_for_reader` | PORTED definition | definition (private helper); covered transitively by the reader tests |
| `crates/manifest/src/identity/mapping.rs:327` | `parse_probed_maps_line` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | PORTED definition | definition (private helper); covered transitively by the reader tests |
| `crates/manifest/src/identity/mapping.rs:337` | `parse_probed_maps_line` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:338` | `parse_probed_maps_line` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:339` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:340` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:344` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:345` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/identity/mapping.rs:346` | `parse_probed_maps_line` | `exact:parse_decimal_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | switch: call the crate item |
| `crates/manifest/src/maps.rs:61` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `crates/manifest/src/maps.rs:95` | `executable_file_keys` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/manifest/src/maps.rs:99` | `executable_file_keys` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:35` | `from_metadata` | `exact:from_metadata` | - | OUT cgroup content stamp, not the file-identity constructor | boundary |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:120` | `peek` | `exact:from_metadata` | - | OUT cgroup content stamp, not the file-identity constructor | boundary |
| `crates/shared/scopekit-cgroup/src/walk/stream.rs:312` | `open_members` | `exact:from_metadata` | - | OUT cgroup content stamp, not the file-identity constructor | boundary |
| `crates/shared/scopekit-credit/src/probe.rs:18` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:20` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:22` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:24` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:26` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:33` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:35` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:35` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:36` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:40` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:44` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-credit/src/probe.rs:48` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:25` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:27` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:29` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:31` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:33` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:39` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:41` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:41` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:42` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:46` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:50` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-heldfile/src/budget.rs:54` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps.rs:63` | `of` | `exact:file-of-def` | - | OUT procfs Device constructor, not a ported file-identity of | boundary |
| `crates/shared/scopekit-procfs/src/maps_read.rs:366` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:368` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:370` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:372` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:374` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:382` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:384` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:384` | `<top>` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:385` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:389` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:393` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:397` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:403` | `read_self_maps_key_for` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:403` | `read_self_maps_key_for` | `exact:read_self_maps_key_for` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:405` | `read_self_maps_key_for` | `exact:read_self_maps_key_for_reader` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:412` | `read_self_maps_key_for_reader` | `exact:read_self_maps_key_for_reader` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:414` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:422` | `read_self_maps_key_for_reader` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:425` | `read_self_maps_key_for_reader` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:429` | `read_self_maps_key_for_reader` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:450` | `read_self_maps_key_for_reader` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:456` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:461` | `read_self_maps_key_for_reader` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED | budget seam; switch: use the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:464` | `read_self_maps_key_for_reader` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:483` | `parse_probed_maps_line` | `exact:parse_probed_maps_line` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:493` | `parse_probed_maps_line` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:494` | `parse_probed_maps_line` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:495` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:496` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:500` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:501` | `parse_probed_maps_line` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:502` | `parse_probed_maps_line` | `exact:parse_decimal_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:513` | `split_field` | `exact:split_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:518` | `parse_hex_field` | `exact:parse_hex_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `crates/shared/scopekit-procfs/src/maps_read.rs:527` | `parse_decimal_field` | `exact:parse_decimal_field` | `file::probe::read_self_maps_key_for_reader` | SERVED | procfs-lane twin of the ported reader; switch consolidates onto the crate item |
| `src/attach/global_retirement.rs:184` | `held_inodes_unique` | `exact:file_inodes_are_unique` | - | OUT admission helper call, not a ported item | boundary |
| `src/attach/instance.rs:354` | `apply_prepare_refusal` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:392` | `apply_prepare_refusal` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:1072` | `watch` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:1490` | `calibrate` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:1506` | `calibrate` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:1540` | `calibrate` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/instance.rs:1569` | `<top>` | `exact:bpf-instance-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/member_stop.rs:58` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/attach/member_stop.rs:296` | `clear` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/member_stop.rs:297` | `clear` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/attach/prearm_witness.rs:514` | `gate_startup` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/attach/prearm_witness.rs:549` | `finalize` | `exact:pin_of_fd` | `file::change::pin_of_fd` | SERVED | switch: call the crate item |
| `src/attach/prearm_witness.rs:782` | `start_with` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/attach/prearm_witness.rs:793` | `start_with` | `exact:pin_from_metadata` | `file::change::pin_from_metadata` | SERVED | switch: call the crate item |
| `src/attach/prearm_witness.rs:817` | `start_with` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/attach/prearm_witness.rs:1347` | `witness_prog_misses` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/caller_registry/adapter_types.rs:7` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:8` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:9` | `deref` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:14` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:15` | `new` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:16` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:21` | `new` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:37` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:39` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:55` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:97` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:99` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/adapter_types.rs:104` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:12` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:19` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:65` | `memory_lens` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:155` | `live_pin` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:163` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:288` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:352` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_admit.rs:485` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_lifecycle.rs:204` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_lifecycle.rs:230` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/caller_adapter_lifecycle.rs:247` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/cold_admission.rs:217` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/cold_admission.rs:218` | `cold_admit_member_with_relist` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:52` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:53` | `open` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:54` | `still_the_same` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:73` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:134` | `leader_proven_live` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:141` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:154` | `cold_zombie_exe` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:159` | `shared_semantic_custody` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:162` | `install_shared_custody_charge` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:165` | `semantic_custody_ref` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/process_identity.rs:491` | `capture_launcher_chain` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/caller_registry/unbound_records.rs:112` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/confirm_shards.rs:188` | `witness_overlay_refused` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/confirm_shards.rs:226` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:255` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:401` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/confirm_shards.rs:513` | `read` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:538` | `read` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:780` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1002` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1354` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1401` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1448` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1496` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1553` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/confirm_shards.rs:1592` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/engine/carried.rs:769` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/engine/getter/prefault.rs:150` | `prefault_manifest_getter_data_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/getter/prefault.rs:177` | `prefault_manifest_getter_data_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/getter/prefault.rs:189` | `prefault_manifest_getter_data_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/getter/prefault.rs:259` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/getter/prefault.rs:263` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/initial_plan.rs:650` | `discover_plan` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/initial_plan.rs:1118` | `rebuild_discovered` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/initial_plan.rs:1815` | `scan_and_pin_with_proof` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/learn.rs:1773` | `stage_learned_candidate` | `exact:learned_retry_maps_key` | - | OUT X3 mount driver (derived leg served by file::keys::MapsFileKey::from_stat) | boundary: see File boundary |
| `src/discovery/engine/loader.rs:237` | `loader_locator` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader.rs:245` | `loader_locator` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader.rs:261` | `loader_locator` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader.rs:269` | `loader_locator` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader.rs:1627` | `loader_elf_facts` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader.rs:1633` | `loader_elf_facts` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader.rs:1645` | `loader_elf_facts` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader.rs:1712` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/engine/loader.rs:1716` | `executable_snapshot_for_fd` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader.rs:1732` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/engine/loader.rs:1736` | `loader_snapshot_for_fd` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader_arm.rs:488` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:490` | `loader_pin_matches_locator` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader_arm.rs:510` | `resolve_probe_split` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:512` | `resolve_probe_split` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:513` | `resolve_probe_split` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:514` | `resolve_probe_split` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:1342` | `loader_arm_scan_authority` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1370` | `loader_arm_scan_authority` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1388` | `loader_arm_scan_authority` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1433` | `loader_arm_scan_authority` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1450` | `loader_arm_scan_authority` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/engine/loader_arm.rs:1454` | `loader_arm_scan_authority` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/loader_arm.rs:1463` | `loader_arm_scan_authority` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1957` | `process_validated_loader_scan` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:1972` | `process_validated_loader_scan` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:2069` | `process_validated_loader_scan` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:2084` | `process_validated_loader_scan` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:2310` | `arm_loader_for_view` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:2699` | `arm_owned_loader_before_release` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/loader_arm.rs:3492` | `active_loader_hook_count` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/engine/records.rs:2249` | `apply_unowned_publication` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/resume_arm.rs:92` | `arm_refreshed_views_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/resume_arm.rs:105` | `arm_refreshed_views_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/resume_arm.rs:122` | `live_exe_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/resume_arm.rs:126` | `live_exe_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/engine/selection.rs:700` | `pin_lowered_module` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/selection.rs:733` | `apply_lowered_module` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/engine/telemetry.rs:1329` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/engine/telemetry.rs:1690` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/handle_table.rs:28` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/handle_table.rs:29` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/handle_table.rs:44` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/handle_table.rs:45` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/handle_table.rs:53` | `reusable_mapped` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/handle_table.rs:57` | `reusable_mapped` | `exact:may_retain` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/handle_table.rs:58` | `reusable_mapped` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/handle_table.rs:118` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/handle_table.rs:507` | `lendable_row_under` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/handle_table.rs:518` | `derive_key` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/handle_table.rs:536` | `derive_key` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/handle_table.rs:555` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/handle_table.rs:562` | `lookup_share` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/identity.rs:130` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/file_proofs_identity.rs:12` | `on_overlayfs` | `exact:on_overlayfs` | - | OUT app entry classification (reports `fstatfs` errors as `Err`) | boundary: see File boundary; the crate's `fd_fstatfs_type` and checked probe methods answer the same question |
| `src/discovery/identity/retained.rs:143` | `prove` | `exact:on_overlayfs` | - | OUT app entry classification use | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:98` | `filesystem_without_unique_inodes` | `exact:filesystem_without_unique_inodes` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:202` | `file_inodes_are_unique` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:203` | `file_inodes_are_unique` | `exact:filesystem_without_unique_inodes` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:229` | `ordinary_identity_equal` | `exact:ordinary_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:239` | `ordinary_identity_equal` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:240` | `ordinary_identity_equal` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:244` | `ordinary_identity_equal` | `exact:same_open_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:255` | `same_open_file` | `exact:same_open_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:260` | `same_open_file` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:263` | `same_kernel_file` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:274` | `same_kernel_file` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:275` | `same_kernel_file` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:281` | `overlay_identity_equal` | `exact:overlay_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:308` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_identity.rs:320` | `<top>` | `exact:probe-budget` | `file::probe::ProbeBudget` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:321` | `probe_expired` | `exact:probe_expired` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/identity/file_proofs_identity.rs:325` | `probe_allowed_io` | `exact:probe_allowed_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/identity/file_proofs_identity.rs:329` | `probe_spend` | `exact:probe_spend` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/identity/file_proofs_identity.rs:333` | `probe_record_io` | `exact:probe_record_io` | `file::probe::ProbeBudget` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/identity/file_proofs_identity.rs:349` | `unresolved_fd_matches_maps` | `exact:unresolved_fd_matches_maps` | `file::probe::unresolved_fd_matches_maps` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_identity.rs:358` | `unresolved_fd_matches_maps` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:359` | `unresolved_fd_matches_maps` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_identity.rs:366` | `opened_file_matches_maps` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED seam over the port | wrapper (BudgetAdapter); switch: call the crate item with the crate budget |
| `src/discovery/identity/file_proofs_identity.rs:371` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:373` | `opened_file_matches_maps` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_identity.rs:385` | `self_mapped_fallback_key` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | SERVED seam over the port | wrapper (BudgetAdapter); switch: call the crate item with the crate budget |
| `src/discovery/identity/file_proofs_identity.rs:389` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:391` | `self_mapped_fallback_key` | `exact:self_mapped_fallback_key` | `file::probe::self_mapped_fallback_key` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_identity.rs:402` | `self_mapped_fallback_detailed` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED seam over the port | wrapper (BudgetAdapter); switch: call the crate item with the crate budget |
| `src/discovery/identity/file_proofs_identity.rs:406` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:407` | `<top>` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_identity.rs:408` | `self_mapped_fallback_detailed` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:54` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | definition; switch: use the crate shape |
| `src/discovery/identity/file_proofs_keys.rs:59` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:60` | `of` | `exact:file-of-def` | `file::keys::StatFileId` | PORTED definition | definition; frozen copy in tests/differential_file_keys.rs |
| `src/discovery/identity/file_proofs_keys.rs:75` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:122` | `<top>` | `exact:allowlist` | `file::allowlist::KEY_IS_IDENTITY_FILESYSTEMS` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:132` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | definition; switch: use the crate shape |
| `src/discovery/identity/file_proofs_keys.rs:133` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:137` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:143` | `may_retain` | `exact:may_retain` | `file::mapped::MappedFile` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:146` | `may_retain` | `exact:allowlist` | `file::allowlist::KEY_IS_IDENTITY_FILESYSTEMS` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:157` | `is_overlay_or_unproven` | `exact:is_overlay_or_unproven` | `file::mapped::MappedFile` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:167` | `key_is_identity` | `exact:key_is_identity` | `file::mapped::MappedFile` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:176` | `key_is_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:181` | `key_is_identity` | `exact:allowlist` | `file::allowlist::KEY_IS_IDENTITY_FILESYSTEMS` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:190` | `map_files_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:190` | `map_files_identity` | `exact:map_files_identity` | `file::map_files::map_files_identity` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:191` | `map_files_identity` | `exact:map_files_entry_identity` | `file::map_files::map_files_entry_identity` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:200` | `<top>` | `exact:map-files-dir` | `file::map_files::MapFilesDir` | SERVED | definition; switch: use the crate shape |
| `src/discovery/identity/file_proofs_keys.rs:204` | `<top>` | `exact:map-files-dir` | `file::map_files::MapFilesDir` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:205` | `open` | `exact:map-files-open-def` | `file::map_files::MapFilesDir` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:223` | `identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:223` | `identity` | `exact:map-files-identity-def` | `file::map_files::MapFilesDir` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:225` | `identity` | `exact:write_map_files_name` | `file::map_files::write_map_files_name` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:244` | `identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:257` | `write_map_files_name` | `exact:write_map_files_name` | `file::map_files::write_map_files_name` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:287` | `map_files_entry_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:287` | `map_files_entry_identity` | `exact:map_files_entry_identity` | `file::map_files::map_files_entry_identity` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:289` | `map_files_entry_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/identity/file_proofs_keys.rs:297` | `map_files_entry_file` | `exact:map_files_entry_file` | `file::map_files::map_files_entry_file` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:297` | `map_files_entry_file` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:298` | `map_files_entry_file` | `exact:map_files_entry_identity` | `file::map_files::map_files_entry_identity` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:310` | `map_files_entry_file` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:318` | `self_mapped_file` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:318` | `self_mapped_file` | `exact:self_mapped_file` | `file::map_files::self_mapped_file` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:343` | `self_mapped_file` | `exact:self-mapping` | `file::map_files::self_mapped_file` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:346` | `self_mapped_file` | `exact:map_files_entry_file` | `file::map_files::map_files_entry_file` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:362` | `self_mapped_file` | `exact:map_files_entry_file` | `file::map_files::map_files_entry_file` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:382` | `check_same_scanned_file` | `exact:check_same_scanned_file` | `file::mapped::check_same_scanned_file` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:383` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:384` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:397` | `<top>` | `exact:self-mapping` | `file::map_files::self_mapped_file` | SERVED | definition; switch: use the crate shape |
| `src/discovery/identity/file_proofs_keys.rs:402` | `<top>` | `exact:self-mapping` | `file::map_files::self_mapped_file` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:413` | `reusable_mapped_file` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:417` | `reusable_mapped_file` | `exact:may_retain` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:418` | `reusable_mapped_file` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:461` | `pin_map_files_fallback_triggered` | `exact:pin_map_files_fallback_triggered` | `file::map_files::map_files_fallback_triggered` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:476` | `<top>` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | definition; switch: use the crate shape |
| `src/discovery/identity/file_proofs_keys.rs:488` | `path_is_deleted_marker` | `exact:path_is_deleted_marker` | `file::guard::path_is_deleted_marker` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:493` | `entry_is_deleted_marker` | `exact:entry_is_deleted_marker` | `file::guard::range_path_is_deleted_marker` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:510` | `pin_fallback_ranges` | `exact:pin_fallback_ranges` | - | OUT snapshot selection stays with the driver | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:514` | `pin_fallback_ranges` | `exact:path_is_deleted_marker` | `file::guard::path_is_deleted_marker` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:522` | `pin_fallback_ranges` | `exact:entry_is_deleted_marker` | `file::guard::range_path_is_deleted_marker` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:534` | `pin_proof_ranges` | `exact:pin_proof_ranges` | - | OUT snapshot selection stays with the driver | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:553` | `pin_proof_outcome` | `exact:pin_proof_outcome` | `file::guard::pin_proof_outcome` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/file_proofs_keys.rs:554` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:555` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:558` | `<top>` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:565` | `pin_proof_outcome` | `exact:path_is_deleted_marker` | `file::guard::path_is_deleted_marker` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:568` | `pin_proof_outcome` | `exact:entry_is_deleted_marker` | `file::guard::range_path_is_deleted_marker` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:600` | `pin_proof_outcome` | `exact:range_proof_verdict` | `file::guard::range_proof_verdict` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:601` | `pin_proof_outcome` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:602` | `pin_proof_outcome` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:608` | `pin_proof_outcome` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:630` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:641` | `pin_proof_assembly` | `exact:pin_proof_assembly` | `file::guard::pin_proof_assembly` | PORTED definition | definition; frozen copy in tests/differential_file_bridge.rs |
| `src/discovery/identity/file_proofs_keys.rs:645` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:685` | `pin_map_files_fallback` | `exact:pin_map_files_fallback` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:691` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:691` | `<top>` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:696` | `pin_map_files_fallback` | `exact:path_is_deleted_marker` | `file::guard::path_is_deleted_marker` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:708` | `pin_map_files_fallback` | `exact:pin_fallback_ranges` | - | OUT snapshot selection stays with the driver | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:722` | `pin_map_files_fallback` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_keys.rs:749` | `pin_map_files_fallback` | `exact:map_files_identity` | `file::map_files::map_files_identity` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:766` | `pin_map_files_fallback` | `exact:pin_proof_ranges` | - | OUT snapshot selection stays with the driver | boundary: see File boundary |
| `src/discovery/identity/file_proofs_keys.rs:776` | `pin_map_files_fallback` | `exact:map_files_identity` | `file::map_files::map_files_identity` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:780` | `pin_map_files_fallback` | `exact:pin_proof_assembly` | `file::guard::pin_proof_assembly` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:783` | `pin_map_files_fallback` | `exact:pin_proof_outcome` | `file::guard::pin_proof_outcome` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:816` | `pin_map_files_fallback` | `exact:unresolved_fd_matches_maps` | `file::probe::unresolved_fd_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_keys.rs:834` | `pin_map_files_fallback` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_mounts.rs:204` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_mounts.rs:239` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_mounts.rs:259` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_mounts.rs:263` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_open.rs:103` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_open.rs:106` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_open.rs:162` | `preexec_object_key` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/file_proofs_open.rs:169` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/file_proofs_open.rs:175` | `preexec_object_key_with` | `exact:fd_is_on_overlayfs_checked` | `file::probe::SelfMappingProbe` | SERVED | fail-closed pre-exec use (`Ok(false)` from both authorizes the plain key); switch: call the crate trait method |
| `src/discovery/identity/file_proofs_open.rs:176` | `preexec_object_key_with` | `exact:fd_is_on_btrfs_checked` | `file::probe::SelfMappingProbe` | SERVED | fail-closed pre-exec use; switch: call the crate trait method |
| `src/discovery/identity/file_proofs_open.rs:181` | `preexec_object_key_with` | `exact:kernel_maps_key` | `file::probe::SelfMappingProbe` | SERVED | switch: call the crate item |
| `src/discovery/identity/file_proofs_open.rs:199` | `object_key` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/file_proofs_open.rs:217` | `learned_retry_maps_key` | `exact:learned_retry_maps_key` | - | OUT X3 mount driver (derived leg served by file::keys::MapsFileKey::from_stat) | boundary: see File boundary |
| `src/discovery/identity/manifest_pin.rs:182` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/manifest_pin.rs:225` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/manifest_pin.rs:237` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/manifest_pin.rs:265` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/manifest_pin.rs:356` | `pin_manifest_objects_deferred_in_views_with_budget` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin.rs:374` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/manifest_pin.rs:404` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/manifest_pin.rs:433` | `pin_manifest_objects_deferred_in_views_with_budget_and_filing` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin.rs:454` | `pin_manifest_objects_deferred_in_views_with_prior_and_filing` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:43` | `pin_count_manifest_objects_in_views_with_prior_and_table` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:64` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/identity/manifest_pin_read.rs:118` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/manifest_pin_read.rs:119` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/manifest_pin_read.rs:125` | `inspect_count_manifest_file` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/identity/manifest_pin_read.rs:128` | `inspect_count_manifest_file` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/manifest_pin_read.rs:130` | `inspect_count_manifest_file` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/manifest_pin_read.rs:156` | `inspect_count_manifest_file` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/manifest_pin_read.rs:170` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | impl block; switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:276` | `pin_manifest_objects_with_read_policy` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/manifest_pin_read.rs:337` | `pin_manifest_objects_with_read_policy` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/manifest_pin_read.rs:481` | `pin_manifest_objects_with_read_policy` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:483` | `pin_manifest_objects_with_read_policy` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/identity/manifest_pin_read.rs:485` | `pin_manifest_objects_with_read_policy` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:488` | `pin_manifest_objects_with_read_policy` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/manifest_pin_read.rs:489` | `pin_manifest_objects_with_read_policy` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/pins_aliases.rs:418` | `<top>` | `exact:probe-trait` | `file::probe::SelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/pins_aliases.rs:458` | `refile_split_manifest_alias` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_basics.rs:413` | `fresh_pins_contradict_module` | `exact:ordinary_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_mutations.rs:44` | `check_unchanged` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_mutations.rs:101` | `check_object_unchanged` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_mutations.rs:162` | `insert_entry_with_aliases` | `exact:ordinary_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_mutations.rs:207` | `insert_entry_with_aliases` | `exact:ordinary_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_mutations.rs:298` | `insert_entry_with_aliases` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_mutations.rs:335` | `insert_entry_with_aliases` | `exact:overlay_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_mutations.rs:503` | `rotate_same_file_generation` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_resolve.rs:251` | `exactly_matches` | `exact:ordinary_identity_equal` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/pins_retire.rs:125` | `object_unchanged` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_retire.rs:143` | `nonunique_inode_filesystem` | `exact:filesystem_without_unique_inodes` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/pins_retire.rs:227` | `object_mapped_identity` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/pins_retire.rs:234` | `object_mapped_identity` | `exact:self_mapped_file` | `file::map_files::self_mapped_file` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_table.rs:8` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | definition (opaque); switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:14` | `pin_of` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:14` | `pin_of` | `exact:pin_of` | `file::change::pin_of` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/pins_table.rs:20` | `pin_of` | `exact:pin_from_metadata` | `file::change::pin_from_metadata` | SERVED | switch: call the crate item |
| `src/discovery/identity/pins_table.rs:26` | `pin_of_fd` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:26` | `pin_of_fd` | `exact:pin_of_fd` | `file::change::pin_of_fd` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/pins_table.rs:35` | `pin_of_fd` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:44` | `pin_from_stat` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:44` | `pin_from_stat` | `exact:pin_from_stat` | `file::change::pin_from_stat` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/pins_table.rs:45` | `pin_from_stat` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:52` | `pin_from_metadata` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:52` | `pin_from_metadata` | `exact:pin_from_metadata` | `file::change::pin_from_metadata` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/identity/pins_table.rs:53` | `pin_from_metadata` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:168` | `retained_entry_copy_allocation_charge` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_table.rs:177` | `retained_entry_copy_allocation_charge` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/pins_table.rs:179` | `retained_entry_copy_allocation_charge` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/pins_views.rs:65` | `pin_for` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/prearm_pin.rs:365` | `prove_prearm_requests_in_views` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/prearm_pin.rs:417` | `prove_prearm_requests_in_views` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/prearm_pin.rs:487` | `prove_prearm_requests_in_views` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/identity/prearm_pin.rs:494` | `prove_prearm_requests_in_views` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/prearm_pin.rs:494` | `prove_prearm_requests_in_views` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/identity/prearm_pin.rs:499` | `prove_prearm_requests_in_views` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/prearm_pin.rs:499` | `prove_prearm_requests_in_views` | `exact:self_mapped_fallback_detailed` | `file::probe::self_mapped_fallback_detailed` | SERVED | switch: call the crate item |
| `src/discovery/identity/prearm_pin.rs:501` | `prove_prearm_requests_in_views` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/prearm_pin.rs:504` | `prove_prearm_requests_in_views` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/prearm_pin.rs:505` | `prove_prearm_requests_in_views` | `exact:fallback-enum` | `file::probe::SelfMappedFallback` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:10` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/retained.rs:17` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/retained.rs:31` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:90` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/retained.rs:92` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/retained.rs:93` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:128` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/retained.rs:132` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/retained.rs:133` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:142` | `prove` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/retained.rs:267` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:273` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/retained.rs:274` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:295` | `from_targets` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/discovery/identity/retained.rs:305` | `identity_for` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/retained.rs:307` | `identity_for` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/discovery/identity/retained.rs:311` | `identity_for` | `exact:pin_from_metadata` | `file::change::pin_from_metadata` | SERVED | switch: call the crate item |
| `src/discovery/identity/retained.rs:312` | `identity_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/retained.rs:357` | `check_unchanged` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/retained.rs:405` | `same_object_as` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/retained.rs:417` | `same_kernel_file_as` | `exact:same_kernel_file` | - | OUT app merge verdict, not a proof | boundary: see File boundary |
| `src/discovery/identity/retained.rs:532` | `<top>` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/retained.rs:532` | `<top>` | `exact:mapping-key` | - | OUT X3 mount resolution; file-key half is file::keys::MapsFileKey | boundary: see File boundary |
| `src/discovery/identity/scanned_bind.rs:98` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:123` | `pin_scanned_view_objects_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:563` | `for_map_files_refusal` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:565` | `for_map_files_refusal` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:569` | `for_map_files_refusal` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:575` | `for_map_files_refusal` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind.rs:579` | `for_map_files_refusal` | `exact:pin-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:119` | `canonicalize_scanned_overlays` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/identity/scanned_bind_modules.rs:635` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:726` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:788` | `pin_scanned_object_inner` | `exact:pin_map_files_fallback_triggered` | `file::map_files::map_files_fallback_triggered` | SERVED | switch: call the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:789` | `pin_scanned_object_inner` | `exact:pin_map_files_fallback` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/identity/scanned_bind_modules.rs:811` | `pin_scanned_object_inner` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:816` | `pin_scanned_object_inner` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:825` | `pin_scanned_object_inner` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:836` | `pin_scanned_object_inner` | `exact:check_same_scanned_file` | `file::mapped::check_same_scanned_file` | SERVED | switch: call the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:854` | `pin_scanned_object_inner` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/identity/scanned_bind_modules.rs:858` | `pin_scanned_object_inner` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/identity/scanned_bind_modules.rs:864` | `pin_scanned_object_inner` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/identity/scanned_bind_modules.rs:902` | `pin_scanned_object_inner` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/instances.rs:665` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/inventory_coordinator.rs:506` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:510` | `admitted_without_joins_reason` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:515` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:554` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:558` | `admitted_without_joins_reason` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:1187` | `retain_current_tasks` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:1206` | `retain_current_tasks` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:2163` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:2164` | `live_caller` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator.rs:4205` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/inventory_coordinator/catalog.rs:310` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/counts.rs:1231` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/exec_stash.rs:422` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/exec_stash.rs:643` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/exec_stash.rs:682` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/leader_exit.rs:10` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/leader_exit.rs:14` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/leader_exit.rs:36` | `defer_leader_exit` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/native_owner.rs:1223` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/native_owner.rs:1452` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/semantics.rs:2322` | `consume_current_admission` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/semantics.rs:2436` | `consume_current_admission` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/window.rs:918` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/inventory_coordinator/window.rs:1530` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/kernel_identity.rs:38` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/kernel_identity.rs:54` | `from_targets` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/kernel_identity.rs:71` | `excludes` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/loader_outcome.rs:21` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/loader_outcome.rs:45` | `for_unproven` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/discovery/member_stop.rs:21` | `<top>` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:32` | `clear` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:100` | `<top>` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:111` | `<top>` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:292` | `member_stop_coverage` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:468` | `exec_rows` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:1026` | `opened_row_file` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/member_stop.rs:1139` | `clear_member_file` | `exact:bpf-member-key` | - | OUT BPF ABI; host proof type is file::keys::KernelFileId | boundary: see File boundary |
| `src/discovery/native_binding.rs:173` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:180` | `query_cookie` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:186` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:191` | `query_cookie` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:262` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:265` | `foreign_domain` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:303` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:304` | `live_caller` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:355` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:356` | `live_caller` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1691` | `absorb_witnesses_with_validator` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1694` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1695` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1908` | `resight_pass` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1911` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:1912` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2218` | `expected_owner_image` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2223` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2263` | `sight_current_binding` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2266` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2267` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2278` | `sight_current_binding_at` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2281` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/native_binding.rs:2282` | `stamp` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/overlay_witness.rs:72` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:122` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:191` | `original_file_witness_required` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/overlay_witness.rs:191` | `original_file_witness_required` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:191` | `original_file_witness_required` | `exact:original_file_witness_required` | `file::guard::original_file_witness_required` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/overlay_witness.rs:670` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:686` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:717` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/overlay_witness.rs:766` | `prove_original_file_inner` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/proof_stats.rs:42` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/retained_member.rs:120` | `stat` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/retained_member.rs:138` | `stat` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/retained_member.rs:410` | `stat_map_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/retained_member.rs:422` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/retained_member.rs:438` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan.rs:408` | `read_export_facts_budgeted` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan.rs:409` | `read_export_facts_budgeted` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan.rs:413` | `read_export_facts_budgeted` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan.rs:433` | `read_export_facts_budgeted` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan.rs:441` | `read_export_facts_budgeted` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan.rs:665` | `read_export_facts_budgeted` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/scan/acquire.rs:1240` | `held_identity` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/acquire.rs:1241` | `held_identity` | `exact:self_mapped_file` | `file::map_files::self_mapped_file` | SERVED | switch: call the crate item |
| `src/discovery/scan/acquire.rs:1250` | `mountinfo_read_is_empty` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1252` | `range_identity` | `exact:map_files_identity` | `file::map_files::map_files_identity` | SERVED | switch: call the crate item |
| `src/discovery/scan/acquire.rs:1264` | `mountinfo_read_is_empty` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1288` | `restated_fd_key` | `exact:restated_fd_key` | `file::map_files::restated_fd_key` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/scan/acquire.rs:1319` | `mountinfo_read_is_empty` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/acquire.rs:1335` | `mountinfo_read_is_empty` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/acquire.rs:1488` | `mountinfo_read_is_empty` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1503` | `range_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1516` | `mountinfo_read_is_empty` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1539` | `range_identities` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/acquire.rs:1553` | `mountinfo_read_is_empty` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/acquire.rs:1566` | `mountinfo_read_is_empty` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/bracket.rs:380` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/bracket.rs:387` | `offer_examined_file` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/scan/bracket.rs:1129` | `scan_view_examined_mode` | `exact:map_files_open_proven` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/bracket.rs:1137` | `scan_view_examined_mode` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/bracket.rs:1145` | `scan_view_examined_mode` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/bracket.rs:1212` | `scan_view_examined_mode` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/scan/bracket.rs:1227` | `scan_view_examined_mode` | `exact:open_object_with_map_files_fallback` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/bracket.rs:1279` | `scan_view_examined_mode` | `exact:mapped_file_guard` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/bracket.rs:1389` | `scan_view_examined_mode` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/bracket.rs:1526` | `scan_view_examined_mode` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/scan/budget.rs:287` | `debit_window_io` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/budget.rs:659` | `inspected_file` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/budget.rs:669` | `debit_window_io` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/budget.rs:756` | `debit_window_io` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/budget.rs:765` | `table_cap_refusal_for` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/budget.rs:779` | `note_table_cap_refusal` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/budget.rs:813` | `debit_window_io` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:158` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:161` | `read_raw_scan_facts_budgeted` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/scan/cache.rs:165` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:172` | `of_stat` | `exact:pin_from_stat` | `file::change::pin_from_stat` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:184` | `read_raw_scan_facts_budgeted` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/scan/cache.rs:253` | `preopen_entry_fresh` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/scan/cache.rs:269` | `for_target` | `exact:pin_from_metadata` | `file::change::pin_from_metadata` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:409` | `<top>` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/cache.rs:413` | `preopen_should_store` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/cache.rs:429` | `preopen_should_store` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/cache.rs:488` | `preopen_consult` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/cache.rs:489` | `preopen_consult` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/scan/cache.rs:529` | `preopen_consult` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/scan/cache.rs:560` | `inspected_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:593` | `table_refusal_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:602` | `export_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:678` | `preopen_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:679` | `preopen_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:680` | `preopen_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:693` | `preopen_cache_bytes` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:702` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:703` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:704` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:1446` | `<top>` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:1460` | `cursor_file_key_for` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:1646` | `provider_facts_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:1650` | `provider_facts_for` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan/cache.rs:1654` | `provider_facts_for` | `exact:file_inodes_are_unique` | - | OUT X3 mount classification | boundary: see File boundary |
| `src/discovery/scan/cache.rs:1660` | `provider_facts_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:1669` | `provider_facts_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:1686` | `provider_facts_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/scan/cache.rs:1694` | `provider_facts_for` | `exact:pin_of` | `file::change::pin_of` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:474` | `map_files_fallback_triggered` | `exact:map_files_fallback_triggered` | `file::map_files::map_files_fallback_triggered` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/scan/witness.rs:486` | `<top>` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | definition; switch: use the crate shape |
| `src/discovery/scan/witness.rs:498` | `map_files_open_proven` | `exact:map_files_open_proven` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/witness.rs:505` | `<top>` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:507` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:515` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:521` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:525` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:561` | `map_files_open_proven` | `exact:restated_fd_key` | `file::map_files::restated_fd_key` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:564` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:569` | `map_files_open_proven` | `exact:check_unresolved_key` | `file::guard::check_unresolved_key` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:570` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:578` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:590` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:593` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:596` | `map_files_open_proven` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:619` | `open_object_with_map_files_fallback` | `exact:open_object_with_map_files_fallback` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/witness.rs:628` | `open_object_with_map_files_fallback` | `exact:map_files_fallback_triggered` | `file::map_files::map_files_fallback_triggered` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:634` | `open_object_with_map_files_fallback` | `exact:map_files_open_proven` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/witness.rs:636` | `open_object_with_map_files_fallback` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:641` | `open_object_with_map_files_fallback` | `exact:map-refusal` | `file::map_files::MapFilesRefusal` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:669` | `<top>` | `exact:hint-identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:675` | `opened_hint_identity` | `exact:hint-identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:675` | `opened_hint_identity` | `exact:opened_hint_identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:679` | `opened_hint_identity` | `exact:hint-identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:687` | `<top>` | `exact:hint-identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:688` | `<top>` | `exact:hint-identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:719` | `hint_gate` | `exact:opened_hint_identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:720` | `hint_gate` | `exact:opened_hint_identity` | - | OUT scan hint gate | boundary: see File boundary |
| `src/discovery/scan/witness.rs:769` | `opened_file_identity_guard` | `exact:check_opened_key` | `file::guard::check_opened_key` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:786` | `opened_file_identity_guard` | `exact:check_unresolved_key` | `file::guard::check_unresolved_key` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:795` | `check_opened_key` | `exact:check_opened_key` | `file::guard::check_opened_key` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/scan/witness.rs:804` | `check_opened_key` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:809` | `check_opened_key` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:813` | `check_opened_key` | `exact:opened_key_mismatch` | `file::guard::opened_key_mismatch` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:820` | `check_unresolved_key` | `exact:check_unresolved_key` | `file::guard::check_unresolved_key` | SERVED seam | thin seam; pinned by differential tests (no whole-item mirror) |
| `src/discovery/scan/witness.rs:826` | `check_unresolved_key` | `exact:unresolved_fd_matches_maps` | `file::probe::unresolved_fd_matches_maps` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:829` | `check_unresolved_key` | `exact:opened_key_mismatch` | `file::guard::opened_key_mismatch` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:832` | `opened_key_mismatch` | `exact:opened_key_mismatch` | `file::guard::opened_key_mismatch` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/scan/witness.rs:850` | `<top>` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | definition; switch: use the crate shape |
| `src/discovery/scan/witness.rs:857` | `opened_key_mismatch` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:870` | `range_proof_verdict` | `exact:range_proof_verdict` | `file::guard::range_proof_verdict` | PORTED definition | definition; frozen copy in tests/differential_file_*.rs |
| `src/discovery/scan/witness.rs:871` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:873` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:874` | `<top>` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:877` | `range_proof_verdict` | `exact:original_file_witness_required` | `file::guard::original_file_witness_required` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:878` | `range_proof_verdict` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:880` | `range_proof_verdict` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:883` | `range_proof_verdict` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:886` | `range_proof_verdict` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:888` | `range_proof_verdict` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:912` | `mapped_file_guard` | `exact:mapped_file_guard` | - | OUT Y1 driver onto the ported cores | boundary: see File boundary |
| `src/discovery/scan/witness.rs:915` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:919` | `<top>` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:921` | `mapped_file_guard` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:943` | `mapped_file_guard` | `exact:range_proof_verdict` | `file::guard::range_proof_verdict` | SERVED | switch: call the crate item |
| `src/discovery/scan/witness.rs:944` | `mapped_file_guard` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:945` | `mapped_file_guard` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:950` | `mapped_file_guard` | `exact:range-verdict` | `file::guard::RangeProofVerdict` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:968` | `mapped_file_guard` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:969` | `mapped_file_guard` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:978` | `<top>` | `exact:guard-outcome` | `file::guard::GuardOutcome` | SERVED | definition; switch: use the crate shape |
| `src/discovery/scan/witness.rs:1203` | `upper_rooted_candidate_from_mountinfo` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:1376` | `<top>` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/scan/witness.rs:1580` | `check_pin_after_read` | `exact:file-pin` | `file::change::Pin` | SERVED | switch: use file::change::Pin |
| `src/discovery/scan_pass.rs:135` | `scan_in_progress_reason` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan_pass.rs:206` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/discovery/scan_pass.rs:1239` | `scan_resume_history_full_reason` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan_pass.rs:2042` | `hash_resume_offset` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan_pass.rs:2051` | `note_hash_resume` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/scan_pass.rs:2076` | `drop_hash_resume` | `exact:inspected-key` | - | OUT app inspection cache key | boundary: see File boundary |
| `src/discovery/sweep_attribution.rs:179` | `mapped_identity` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:191` | `mapped_identity` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:204` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:208` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:273` | `build` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:276` | `build` | `exact:is_overlay_or_unproven` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:356` | `key_is_identity` | `exact:key_is_identity` | - | OUT attribution-table lookup, not the proof | sweep set-membership; the proof is MappedFile::key_is_identity |
| `src/discovery/sweep_attribution.rs:372` | `match_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:378` | `match_pin` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:382` | `examined_identities` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:404` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:421` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | impl block; switch: use the crate item |
| `src/discovery/sweep_attribution.rs:422` | `from` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:578` | `pending_ranges` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:596` | `settle_examined` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:660` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:968` | `attribute_one` | `exact:key_is_identity` | `file::mapped::MappedFile` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:1692` | `census_allowance` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1695` | `borrowed_pidfd` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1700` | `mapped_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:1707` | `census_allowance` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:1718` | `census_allowance` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:1723` | `open` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1724` | `start_time` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1725` | `still_the_same` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1741` | `census_allowance` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1895` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:1966` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2218` | `lone_survivor_tid` | `exact:map-files-dir` | `file::map_files::MapFilesDir` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:2240` | `stat` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:2255` | `stat` | `exact:map-files-identity-call` | `file::map_files::MapFilesDir` | SERVED | switch: call the crate item |
| `src/discovery/sweep_attribution.rs:2264` | `held` | `exact:map-files-dir` | `file::map_files::MapFilesDir` | SERVED | switch: use the crate item |
| `src/discovery/sweep_attribution.rs:2356` | `lone_survivor_tid` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2358` | `mapped_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:2386` | `lone_survivor_tid` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:2395` | `lone_survivor_tid` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:2417` | `open` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2421` | `borrowed_pidfd` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2425` | `start_time` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2429` | `still_the_same` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2463` | `lone_survivor_tid` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2561` | `lone_survivor_tid` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2563` | `borrowed_pidfd` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2567` | `mapped_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/discovery/sweep_attribution.rs:2571` | `open` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2575` | `start_time` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2579` | `still_the_same` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/discovery/sweep_attribution.rs:2598` | `lone_survivor_tid` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/doctor.rs:1643` | `assess_target_readability` | `exact:opened_file_matches_maps` | `file::probe::opened_file_matches_maps` | SERVED | switch: call the crate item |
| `src/doctor.rs:1648` | `assess_target_readability` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/inspect_system/assemble.rs:633` | `prepare_count_manifests` | `exact:kernel-probe` | `file::probe::KernelSelfMappingProbe` | SERVED | switch: use the crate item |
| `src/inspect_system/identity.rs:1572` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inspect_system/inventory_cgroup.rs:896` | `original_matches` | `exact:mapped-file` | `file::mapped::MappedFile` | SERVED | switch: use the crate item |
| `src/inventory/capture.rs:462` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:553` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:593` | `prepare_scoped_on_backend` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:629` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:677` | `prepare_scoped_on_backend` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1110` | `start` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1117` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1118` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1181` | `identity` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1183` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1193` | `after_pass` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1195` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1196` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1210` | `after_pass_stopped` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1212` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1213` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1224` | `before_cgroup_commit` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1226` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1227` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1236` | `after_cgroup_commit` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1238` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1239` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1246` | `extend_targets` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1248` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1249` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1286` | `cache_backlog_targets` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1288` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1289` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1322` | `flush_tick_progress` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1324` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1325` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1359` | `note_stop_backlog` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1361` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1362` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1381` | `tick_extend_backlog` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1383` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1398` | `tick_extend_cached` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1400` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1427` | `tick_extend_inner` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1436` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1476` | `stage_pass_evidence` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1478` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1479` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1519` | `drain_info` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1521` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1550` | `tick` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1552` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1553` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1586` | `collecting_tick` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1588` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1636` | `stage_held` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1638` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1639` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1653` | `drain_one` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1655` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1661` | `drain_within` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1663` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1674` | `read` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1676` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1704` | `service` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1706` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1707` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1725` | `retirement_load` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1727` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1739` | `finite_stop_admissible` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1745` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1766` | `into_finite_stop` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1772` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1785` | `stop` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1787` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1788` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1798` | `stop_cancelled_scoped_startup` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1804` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1805` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1819` | `stop_cancelled_unscoped_startup` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1821` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1822` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1834` | `stop_after_error` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1836` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:1837` | `tick_receipt_forwards` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:2023` | `retire_refused` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:2295` | `step` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:2303` | `terminal_refresh_step` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:2304` | `terminal_refresh_step` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3193` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3194` | `collect_cgroup_off_thread` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3206` | `collect_cgroup_off_thread` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3260` | `on_native_service` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3792` | `select_native_stop_disposition` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3799` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3828` | `resolve_retained_block` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3835` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:3836` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4031` | `hold_native_quantum` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4033` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4053` | `poll_retained_classic` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4062` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4063` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4118` | `poll_retained_classic` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4353` | `poll_retained_classic` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4362` | `poll_retained_classic` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4532` | `lane_acquisition` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4541` | `retained_acquisition` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4555` | `wait_for_publication` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4564` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4565` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4595` | `wait_for_publication` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4608` | `run_classic_finalizing` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4616` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4617` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:4755` | `run_classic_finalizing` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture.rs:5190` | `run_classic_finalizing` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture_terminal_sweep.rs:21` | `sweep_terminal_lifecycle` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture_terminal_sweep.rs:26` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/capture_terminal_sweep.rs:27` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/events.rs:1377` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs:204` | `check_mapping` | `exact:self_mapped_identity` | `file::map_files::self_mapped_identity` | SERVED | switch: call the crate item |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs:217` | `check_mapping` | `exact:map_files_identity` | `file::map_files::map_files_identity` | SERVED | switch: call the crate item |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1439` | `native_target_files` | `exact:kernel_maps_key_for` | `file::probe::kernel_maps_key_for` | SERVED | switch: call the crate item |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1439` | `native_target_files` | `exact:unbounded-budget` | `file::probe::UnboundedProbeBudget` | SERVED | switch: use the crate item |
| `src/inventory/setup.rs:1497` | `draining_lifecycle` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/setup.rs:1504` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/setup.rs:1530` | `drop` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/inventory/setup.rs:1534` | `drop` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/output.rs:14` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | definition; switch: use the crate shape |
| `src/output.rs:22` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/output.rs:31` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | impl block; switch: use the crate item |
| `src/output.rs:32` | `from_metadata` | `exact:from_metadata` | `file::keys::StatFileId` | PORTED definition | definition; frozen copy in tests/differential_file_keys.rs |
| `src/output.rs:74` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/output.rs:224` | `create` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:224` | `create` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:677` | `verify_temp_identity` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:677` | `verify_temp_identity` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:821` | `save_report_file_to_recovery` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/output.rs:1051` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/output.rs:1090` | `check_stream_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1090` | `check_stream_file` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1138` | `open_output_directory_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1138` | `open_output_directory_with` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1142` | `open_output_directory_with` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1142` | `open_output_directory_with` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1690` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/output.rs:1702` | `check_link_source` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1702` | `check_link_source` | `exact:from_metadata` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/output.rs:1777` | `metadata_at` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/pidns.rs:460` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/plan/plan_state.rs:86` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/prearm_module/health.rs:40` | `of` | `exact:file-of-def` | - | OUT classifies a held-fd recheck result | IdentityRecheck maps an existing Result to watch health; it does not construct a file identity |
| `src/process.rs:1454` | `requested_bytes` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/process.rs:1455` | `requested_bytes` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/process.rs:1461` | `reserve` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/process.rs:1465` | `reserve` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/run/account_metrics.rs:799` | `stage_ms_of` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/run/account_metrics.rs:817` | `stage_invocations_of` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/run/child.rs:109` | `spawn_prepared` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/run/child.rs:543` | `revalidate_after_exec` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:11` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/run/launch_exec.rs:14` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/run/launch_exec.rs:19` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | definition; switch: use the crate shape |
| `src/run/launch_exec.rs:27` | `<top>` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | impl block; switch: use the crate item |
| `src/run/launch_exec.rs:28` | `of` | `exact:file-of-def` | `file::keys::StatFileId` | PORTED definition | definition; frozen copy in tests/differential_file_keys.rs |
| `src/run/launch_exec.rs:89` | `resolve` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:92` | `resolve` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:121` | `unchanged` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:122` | `unchanged` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:123` | `unchanged` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:125` | `unchanged` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:219` | `classify_launch_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/run/launch_exec.rs:227` | `classify_launch_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_metadata |
| `src/run/launch_exec.rs:231` | `classify_launch_file` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: use the crate item |
| `src/run/launch_exec.rs:274` | `launch_path_check` | `exact:file-identity` | `file::keys::StatFileId` | SERVED | switch: StatFileId::from_word |
| `src/scope/inventory_cgroup.rs:333` | `from_metadata` | `exact:from_metadata` | - | OUT other type's from_metadata | not a FileIdentity copy (in from_metadata) |
| `src/scope/inventory_cgroup.rs:410` | `peek` | `exact:from_metadata` | - | OUT other type's from_metadata | not a FileIdentity copy |
| `src/scope/inventory_cgroup.rs:644` | `open_members` | `exact:from_metadata` | - | OUT other type's from_metadata | not a FileIdentity copy |
| `src/semantics_objects/journal/ingest.rs:2370` | `note_bootstrap_arm` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/semantics_objects/journal/seal.rs:242` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/semantics_objects/journal/seal.rs:1617` | `seal_domain_inner` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/semantics_objects/journal/seal_inputs.rs:93` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/semantics_objects/state.rs:403` | `of` | `exact:file-of-def` | - | OUT unrelated constructor sharing the name | not a FileIdentity copy (in of) |
| `src/timing.rs:43` | `<top>` | `exact:file-pin` | - | OUT process pin or generic param, not the file pin | boundary |
| `src/timing.rs:61` | `<top>` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/timing.rs:75` | `as_str` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |
| `src/timing.rs:89` | `index` | `exact:file-pin` | - | OUT loader/timing step enum, not the file pin | boundary |

## File test blankets

Test-span file lines are covered by file, never rowed. A blanket
covering no test record fails, as does a test record no blanket covers.

| glob | disposition | notes |
|---|---|---|
| `crates/discover/src/discover.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `crates/ebpf-common/src/lib.rs` | TEST wire-layout asserts; also has production rows above, blankets never excuse them | |
| `crates/manifest/src/identity/tests.rs` | TEST fake probes and budgets; also has production rows above, blankets never excuse them | |
| `crates/manifest/tests/identity.rs` | TEST fixtures | |
| `crates/shared/scopekit-credit/oracle/src/oracle_common.rs` | TEST oracle fixtures | |
| `crates/shared/scopekit-credit/src/probe.rs` | TEST budget twins; also has production rows above, blankets never excuse them | |
| `crates/shared/scopekit-heldfile/src/budget.rs` | TEST budget twins; also has production rows above, blankets never excuse them | |
| `crates/shared/scopekit-heldfile/tests/differential.rs` | TEST budget fixtures | |
| `crates/shared/scopekit-procfs/src/maps_read.rs` | TEST reader and budget twins; also has production rows above, blankets never excuse them | |
| `crates/shared/scopekit-procfs/tests/differential_maps.rs` | TEST reader fixtures | |
| `src/attach/image_query/absence_tests.rs` | TEST fixtures | |
| `src/attach/image_query/scan_tests.rs` | TEST fixtures | |
| `src/attach/instance.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/attach/instance_tests.rs` | TEST fixtures | |
| `src/attach/member_stop.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/attach/prearm_witness.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/caller_registry/tests/support_scripted.rs` | TEST fixtures | |
| `src/discovery/carried_fix3_tests.rs` | TEST fixtures | |
| `src/discovery/confirm_shards.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/confirm_shards_tests.rs` | TEST fixtures | |
| `src/discovery/d4_ext4_cells.rs` | TEST cells | |
| `src/discovery/d4_overlay_cells.rs` | TEST cells | |
| `src/discovery/d4_population_cells.rs` | TEST cells | |
| `src/discovery/d4_zombie_cells.rs` | TEST cells | |
| `src/discovery/engine_tests.rs` | TEST fixtures | |
| `src/discovery/handle_table.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/identity.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/identity/conservative_copy.rs` | TEST fixtures | |
| `src/discovery/identity/file_proofs_keys.rs` | TEST fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/identity/retained.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/inventory_coordinator.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/inventory_workload.rs` | TEST twins and fixtures in mod tests | |
| `src/discovery/kernel_identity_tests.rs` | TEST fixtures | |
| `src/discovery/loader_outcome.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/member_stop.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/member_stop_charge_tests.rs` | TEST fixtures | |
| `src/discovery/native_binding.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/native_binding_tests.rs` | TEST fixtures | |
| `src/discovery/overlay_witness.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/prearm_witness_tests.rs` | TEST fixtures | |
| `src/discovery/prefault_gate_seam_tests.rs` | TEST fixtures | |
| `src/discovery/proof_stats.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/quantum_prefault_tests.rs` | TEST fixtures | |
| `src/discovery/resume_arm_tests.rs` | TEST fixtures | |
| `src/discovery/retained_member.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/scan.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/scan/cache.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/scan/tests.rs` | TEST reader and budget twins | |
| `src/discovery/scan/tests/resume_matrix.rs` | TEST fixtures | |
| `src/discovery/scan_pass.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/discovery/sweep_attribution_tests.rs` | TEST fixtures | |
| `src/inspect_system.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/inspect_system/inventory_cgroup.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/inventory/capture.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/inventory/capture_tests.rs` | TEST fixtures | |
| `src/inventory/cgroup_runtime_tests.rs` | TEST fixtures | |
| `src/inventory/present_tests.rs` | TEST fixtures | |
| `src/inventory/privileged_tests.rs` | TEST fixtures | |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs` | TEST privileged fixtures; also has production rows above, blankets never excuse them | |
| `src/output.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `src/run/tests.rs` | TEST fixtures | |
| `src/timing.rs` | TEST twins and fixtures in mod tests; also has production rows above, blankets never excuse them | |
| `tests/bpf_atomic_scrub_contracts/confine.rs` | TEST fixtures | |
| `tests/bpf_atomic_scrub_contracts/counted_bodies.rs` | TEST fixtures | |
| `tests/coverage_env_closure.rs` | TEST coverage-env guard pins | source-closure scan over workspace Rust files |
| `tests/identity_guards.rs` | TEST twins and fixtures in mod tests | |
