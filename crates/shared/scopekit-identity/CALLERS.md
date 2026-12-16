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
