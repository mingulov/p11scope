<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-heldfile`

Base: `66ca0b36a` (v0.8.0 code). "This job" is the section 6.2 row:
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
in `src/`, `crates/` and `tests/`, excluding `crates/shared/` except
this crate itself, and the `inventory` test fails unless the block
below lists exactly that set (strict equality both directions, stable
byte sort), each row carrying one disposition token. Regenerate after
an intentional tree change with
`python3 tests/scan_safe_open.py --print-block` (bare lines), then add
tokens for new rows; the switchover legitimately adds migrated-caller
rows, and the check fails until they are listed and classified. The
switched crate's own implementation rows carry `crate-def` (production
rows whose enclosing item must be a crate implementation item, checked
against `CRATE_DEF_ITEMS`) or the test tokens below.

Conventions: `P` = production, `T` = test. Line numbers in the
narrative survey below are base `66ca0b36a`; the machine inventory
block always uses current-tree lines (strict-equality scanning
forces it). "Shape" is what the switchover needs: `same` (drop-in call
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
  here, ELF classification from `scopekit-elf`, composed in manifest),
  including the capped bounded-read composition that stays in manifest.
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
  opens/gate/retry, process retry items). In every donor file —
  including the mixed manifest donor, modelled per item — the scanner
  requires the row's enclosing item to be a ported donor item (see
  `PORTED_DONOR_ITEMS` in `tests/scan_safe_open.py`); an unresolvable
  enclosing item refuses. Staying mechanisms (fd_path, filesystem_at,
  target-root helpers, `identify`, the `inspect_file*` composition,
  self-mapping helpers) carry their real-owner token instead.
  Production-only tokens (`port-caller`, `different-shape`, `adopt`,
  `donor-def`, `crate-def`, `compound-gated`) in test context and
  test-only tokens (`test-caller`, `test-only`, `donor-test`,
  `test-name`) in production context are likewise red: dispositions
  are anchored by enclosing item, never by line text alone.
- `crate-def` (P): this crate's own implementation (the canonical
  post-swap home of the family). Like `donor-def`, the scanner
  requires the row's enclosing item to be a listed implementation
  item for its file (see `CRATE_DEF_ITEMS`); `use` lines, test items
  and doc prose carry `import`, the test tokens or `comment`
  instead. Production-only.
- `donor-test`: the donors' own tests.
- `compound-gated` (P): test-shaped code whose only gate is a
  compound cfg requiring `test` (e.g. `#[cfg(all(test, ...))]`), which
  the scanner's closed allowlist refuses, so the classifier context
  is production. The token is production-only and mechanically
  checked: the row must sit in production context and name a proven
  refusal — an enclosing item whose cfg stack carries a compound
  cfg requiring `test` (`all(test, ...)`), or a compound-gated
  inclusion edge reaching the file — or the check is red. On the
  inclusion path every inclusion edge reaching the file must be
  effectively test-requiring (an exact `#[cfg(test)]`/fixed edge, a
  compound edge, an edge from a file itself only so reachable, or
  from a test seed); any production-capable inclusion (ungated,
  feature-only, `not(test)`-gated, `cfg_attr`, ...) strikes the
  proof. A production crate root (lib, bin or build-script
  target) is a production inclusion source in its own right, so
  production reachability forward from such a root — the root
  itself included, and a test seed a production file also
  includes included — strikes the proof too. `any(test, ...)`
  never proves the token (it is true in
  production when another disjunct holds), and neither does a plain
  `#[cfg(test)]` gate. No switchover action is taken on its word
  alone; retoken to a `test-*` token only when the gate becomes an
  exact allowlist shape.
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
  and the target-root identity/display helpers (adopt heldfile
  mechanisms internally at the switchover).
- `local-scan-fn`: scan's own `open_object_with_map_files_fallback`
  (never the manifest fn).
- `receipt-fixture`: generated-evidence corpus strings (incl. the local
  `fn hex` helper and embedded python).
- `string-ref`: production reason/error text mentioning a pattern.
- `discover-sandbox`: the helper binary's own sandbox + leak checks.

## Machine-checked inventory (exact set)

```inventory
crates/devtools/call-extract/tests/extract.rs:129 [test-only]
crates/devtools/call-extract/tests/extract.rs:287 [test-only]
crates/discover/src/discover.rs:10 [import]
crates/discover/src/discover.rs:11 [import]
crates/discover/src/discover.rs:1899 [adopt]
crates/discover/src/discover.rs:1919 [adopt]
crates/discover/src/discover.rs:1923 [port-caller]
crates/discover/src/discover.rs:2170 [port-caller]
crates/discover/src/discover.rs:2187 [port-caller]
crates/discover/src/discover.rs:2367 [port-caller]
crates/discover/src/discover.rs:276 [port-caller]
crates/discover/src/discover.rs:2922 [test-caller]
crates/discover/src/discover.rs:2962 [test-caller]
crates/discover/src/discover.rs:2998 [test-caller]
crates/discover/src/discover.rs:3001 [test-caller]
crates/discover/src/discover.rs:3032 [test-caller]
crates/discover/src/discover.rs:3103 [test-caller]
crates/discover/src/discover.rs:3107 [test-caller]
crates/discover/src/discover.rs:3125 [test-caller]
crates/discover/src/discover.rs:3204 [test-caller]
crates/discover/src/discover.rs:3405 [test-caller]
crates/discover/src/discover.rs:3462 [test-caller]
crates/discover/src/discover.rs:3486 [test-caller]
crates/discover/src/discover.rs:3524 [test-caller]
crates/discover/src/discover.rs:3526 [test-caller]
crates/discover/src/discover.rs:3578 [test-caller]
crates/discover/src/discover.rs:3590 [test-caller]
crates/discover/src/discover.rs:3638 [test-caller]
crates/discover/src/discover.rs:3782 [test-caller]
crates/discover/src/discover.rs:3876 [test-caller]
crates/discover/src/discover.rs:3877 [test-caller]
crates/discover/src/discover.rs:3926 [test-caller]
crates/discover/src/discover.rs:3953 [test-caller]
crates/discover/src/discover.rs:3979 [test-caller]
crates/discover/src/discover.rs:4005 [test-caller]
crates/discover/src/discover.rs:4033 [test-caller]
crates/discover/src/discover.rs:4053 [test-caller]
crates/discover/src/discover.rs:4056 [test-caller]
crates/discover/src/discover.rs:4076 [test-caller]
crates/discover/src/discover.rs:4078 [test-caller]
crates/discover/src/discover.rs:4099 [test-caller]
crates/discover/src/discover.rs:4105 [test-caller]
crates/discover/src/discover.rs:4124 [test-caller]
crates/discover/src/discover.rs:4148 [test-caller]
crates/discover/src/discover.rs:4174 [test-caller]
crates/discover/src/discover.rs:4181 [test-caller]
crates/discover/src/discover.rs:4182 [test-caller]
crates/discover/src/discover.rs:472 [port-caller]
crates/discover/src/discover.rs:478 [port-caller]
crates/discover/src/discover.rs:497 [port-caller]
crates/discover/src/discover.rs:593 [adopt]
crates/discover/src/discover.rs:614 [adopt]
crates/discover/src/discover.rs:678 [adopt]
crates/discover/src/discover.rs:692 [adopt]
crates/discover/src/discover.rs:695 [port-caller]
crates/discover/src/discover.rs:704 [port-caller]
crates/discover/src/discover.rs:717 [adopt]
crates/discover/src/discover.rs:761 [port-caller]
crates/discover/src/discover.rs:806 [adopt]
crates/discover/src/discover.rs:827 [adopt]
crates/discover/src/discover.rs:842 [different-shape]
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
crates/discover/tests/cli.rs:1435 [comment]
crates/discover/tests/isolation_live.rs:85 [test-only]
crates/discover/tests/lazy_dependency.rs:53 [test-only]
crates/discover/tests/softhsm.rs:15 [test-only]
crates/discover/tests/softhsm.rs:9 [comment]
crates/discover/tests/softhsm.rs:96 [test-caller]
crates/manifest/src/elf_exports.rs:537 [different-shape]
crates/manifest/src/elf_needed.rs:39 [different-shape]
crates/manifest/src/elf_rawscan.rs:660 [different-shape]
crates/manifest/src/elf_snapshot.rs:20 [import]
crates/manifest/src/elf_snapshot.rs:222 [port-caller]
crates/manifest/src/elf_snapshot.rs:230 [port-caller]
crates/manifest/src/elf_snapshot.rs:255 [different-shape]
crates/manifest/src/elf_snapshot.rs:358 [different-shape]
crates/manifest/src/identity.rs:100 [different-shape]
crates/manifest/src/identity.rs:101 [different-shape]
crates/manifest/src/identity.rs:1013 [donor-def]
crates/manifest/src/identity.rs:1014 [donor-def]
crates/manifest/src/identity.rs:1042 [donor-def]
crates/manifest/src/identity.rs:1046 [donor-def]
crates/manifest/src/identity.rs:1056 [donor-def]
crates/manifest/src/identity.rs:1060 [donor-def]
crates/manifest/src/identity.rs:1077 [donor-def]
crates/manifest/src/identity.rs:1078 [donor-def]
crates/manifest/src/identity.rs:1120 [import]
crates/manifest/src/identity.rs:1149 [identity]
crates/manifest/src/identity.rs:1178 [identity]
crates/manifest/src/identity.rs:160 [donor-def]
crates/manifest/src/identity.rs:170 [donor-def]
crates/manifest/src/identity.rs:171 [donor-def]
crates/manifest/src/identity.rs:178 [donor-def]
crates/manifest/src/identity.rs:179 [donor-def]
crates/manifest/src/identity.rs:204 [identity]
crates/manifest/src/identity.rs:269 [donor-def]
crates/manifest/src/identity.rs:270 [donor-def]
crates/manifest/src/identity.rs:277 [donor-def]
crates/manifest/src/identity.rs:278 [donor-def]
crates/manifest/src/identity.rs:285 [different-shape]
crates/manifest/src/identity.rs:286 [different-shape]
crates/manifest/src/identity.rs:291 [different-shape]
crates/manifest/src/identity.rs:295 [different-shape]
crates/manifest/src/identity.rs:319 [different-shape]
crates/manifest/src/identity.rs:344 [different-shape]
crates/manifest/src/identity.rs:358 [different-shape]
crates/manifest/src/identity.rs:362 [different-shape]
crates/manifest/src/identity.rs:584 [different-shape]
crates/manifest/src/identity.rs:634 [different-shape]
crates/manifest/src/identity.rs:818 [donor-def]
crates/manifest/src/identity.rs:819 [donor-def]
crates/manifest/src/identity.rs:853 [comment]
crates/manifest/src/identity.rs:860 [different-shape]
crates/manifest/src/identity.rs:865 [different-shape]
crates/manifest/src/identity.rs:873 [different-shape]
crates/manifest/src/identity.rs:878 [different-shape]
crates/manifest/src/identity.rs:925 [different-shape]
crates/manifest/src/identity/mapping.rs:117 [identity]
crates/manifest/src/identity/mapping.rs:129 [identity]
crates/manifest/src/identity/mapping.rs:201 [identity]
crates/manifest/src/identity/mapping.rs:259 [identity]
crates/manifest/src/identity/mapping.rs:285 [identity]
crates/manifest/src/identity/mapping.rs:68 [identity]
crates/manifest/src/identity/mapping.rs:9 [identity]
crates/manifest/src/identity/proof_gaps.rs:35 [identity]
crates/manifest/src/identity/tests.rs:121 [donor-test]
crates/manifest/src/identity/tests.rs:122 [donor-test]
crates/manifest/src/identity/tests.rs:123 [donor-test]
crates/manifest/src/identity/tests.rs:124 [donor-test]
crates/manifest/src/identity/tests.rs:125 [donor-test]
crates/manifest/src/identity/tests.rs:134 [donor-test]
crates/manifest/src/identity/tests.rs:136 [donor-test]
crates/manifest/src/identity/tests.rs:15 [donor-test]
crates/manifest/src/identity/tests.rs:16 [donor-test]
crates/manifest/src/identity/tests.rs:20 [donor-test]
crates/manifest/src/identity/tests.rs:204 [compound-gated]
crates/manifest/src/identity/tests.rs:23 [donor-test]
crates/manifest/src/identity/tests.rs:269 [donor-test]
crates/manifest/src/identity/tests.rs:292 [donor-test]
crates/manifest/src/identity/tests.rs:301 [donor-test]
crates/manifest/src/identity/tests.rs:323 [compound-gated]
crates/manifest/src/identity/tests.rs:344 [compound-gated]
crates/manifest/src/identity/tests.rs:35 [donor-test]
crates/manifest/src/identity/tests.rs:36 [donor-test]
crates/manifest/src/identity/tests.rs:364 [donor-test]
crates/manifest/src/identity/tests.rs:380 [donor-test]
crates/manifest/src/identity/tests.rs:395 [donor-test]
crates/manifest/src/identity/tests.rs:40 [donor-test]
crates/manifest/src/identity/tests.rs:409 [donor-test]
crates/manifest/src/identity/tests.rs:425 [donor-test]
crates/manifest/src/identity/tests.rs:43 [donor-test]
crates/manifest/src/identity/tests.rs:446 [donor-test]
crates/manifest/src/identity/tests.rs:461 [donor-test]
crates/manifest/src/identity/tests.rs:471 [donor-test]
crates/manifest/src/identity/tests.rs:48 [donor-test]
crates/manifest/src/identity/tests.rs:494 [donor-test]
crates/manifest/src/identity/tests.rs:530 [donor-test]
crates/manifest/src/identity/tests.rs:691 [donor-test]
crates/manifest/src/identity/tests.rs:703 [comment]
crates/manifest/src/identity/tests.rs:707 [donor-test]
crates/manifest/src/identity/tests.rs:710 [donor-test]
crates/manifest/src/identity/tests.rs:758 [donor-test]
crates/manifest/src/identity/tests.rs:82 [donor-test]
crates/manifest/src/identity/tests.rs:840 [donor-test]
crates/manifest/src/identity/tests.rs:882 [donor-test]
crates/manifest/src/identity/tests.rs:933 [donor-test]
crates/manifest/src/identity/tests.rs:937 [donor-test]
crates/manifest/src/identity/tests.rs:938 [donor-test]
crates/manifest/src/identity/tests.rs:943 [donor-test]
crates/manifest/src/identity/tests.rs:974 [donor-test]
crates/manifest/src/identity/tests.rs:975 [donor-test]
crates/manifest/src/identity/tests.rs:977 [donor-test]
crates/manifest/src/identity/tests.rs:978 [donor-test]
crates/manifest/src/identity/tests.rs:98 [donor-test]
crates/manifest/tests/elf.rs:1005 [donor-test]
crates/manifest/tests/elf.rs:1065 [donor-test]
crates/manifest/tests/elf.rs:1122 [donor-test]
crates/manifest/tests/elf.rs:1178 [donor-test]
crates/manifest/tests/elf.rs:1269 [donor-test]
crates/manifest/tests/elf.rs:133 [donor-test]
crates/manifest/tests/elf.rs:1376 [donor-test]
crates/manifest/tests/elf.rs:1405 [donor-test]
crates/manifest/tests/elf.rs:1459 [donor-test]
crates/manifest/tests/elf.rs:1470 [donor-test]
crates/manifest/tests/elf.rs:1480 [donor-test]
crates/manifest/tests/elf.rs:1496 [donor-test]
crates/manifest/tests/elf.rs:1542 [donor-test]
crates/manifest/tests/elf.rs:1548 [donor-test]
crates/manifest/tests/elf.rs:156 [donor-test]
crates/manifest/tests/elf.rs:1573 [import]
crates/manifest/tests/elf.rs:1594 [donor-test]
crates/manifest/tests/elf.rs:1636 [donor-test]
crates/manifest/tests/elf.rs:166 [donor-test]
crates/manifest/tests/elf.rs:1670 [import]
crates/manifest/tests/elf.rs:176 [donor-test]
crates/manifest/tests/elf.rs:1770 [donor-test]
crates/manifest/tests/elf.rs:191 [donor-test]
crates/manifest/tests/elf.rs:2073 [donor-test]
crates/manifest/tests/elf.rs:2083 [donor-test]
crates/manifest/tests/elf.rs:2128 [donor-test]
crates/manifest/tests/elf.rs:214 [donor-test]
crates/manifest/tests/elf.rs:2179 [donor-test]
crates/manifest/tests/elf.rs:2218 [donor-test]
crates/manifest/tests/elf.rs:2224 [donor-test]
crates/manifest/tests/elf.rs:230 [donor-test]
crates/manifest/tests/elf.rs:2313 [donor-test]
crates/manifest/tests/elf.rs:2318 [donor-test]
crates/manifest/tests/elf.rs:2324 [donor-test]
crates/manifest/tests/elf.rs:239 [donor-test]
crates/manifest/tests/elf.rs:2402 [donor-test]
crates/manifest/tests/elf.rs:248 [donor-test]
crates/manifest/tests/elf.rs:265 [donor-test]
crates/manifest/tests/elf.rs:273 [donor-test]
crates/manifest/tests/elf.rs:296 [donor-test]
crates/manifest/tests/elf.rs:307 [donor-test]
crates/manifest/tests/elf.rs:319 [donor-test]
crates/manifest/tests/elf.rs:327 [donor-test]
crates/manifest/tests/elf.rs:359 [donor-test]
crates/manifest/tests/elf.rs:374 [donor-test]
crates/manifest/tests/elf.rs:382 [donor-test]
crates/manifest/tests/elf.rs:396 [donor-test]
crates/manifest/tests/elf.rs:452 [donor-test]
crates/manifest/tests/elf.rs:477 [donor-test]
crates/manifest/tests/elf.rs:507 [donor-test]
crates/manifest/tests/elf.rs:517 [donor-test]
crates/manifest/tests/elf.rs:541 [donor-test]
crates/manifest/tests/elf.rs:552 [donor-test]
crates/manifest/tests/elf.rs:563 [donor-test]
crates/manifest/tests/elf.rs:768 [donor-test]
crates/manifest/tests/elf.rs:863 [donor-test]
crates/manifest/tests/elf.rs:912 [donor-test]
crates/manifest/tests/elf.rs:945 [donor-test]
crates/manifest/tests/elf.rs:985 [donor-test]
crates/manifest/tests/elf/bounded.rs:329 [import]
crates/manifest/tests/elf/bounded.rs:409 [donor-test]
crates/manifest/tests/elf/bounded.rs:417 [import]
crates/manifest/tests/elf/bounded.rs:476 [donor-test]
crates/manifest/tests/elf/bounded.rs:489 [import]
crates/manifest/tests/elf/bounded.rs:539 [donor-test]
crates/manifest/tests/elf/hash_proof.rs:106 [donor-test]
crates/manifest/tests/elf/tables.rs:745 [donor-test]
crates/manifest/tests/flood_consumers.rs:12 [import]
crates/manifest/tests/flood_consumers.rs:13 [import]
crates/manifest/tests/flood_consumers.rs:151 [donor-test]
crates/manifest/tests/flood_consumers.rs:172 [donor-test]
crates/manifest/tests/flood_consumers.rs:184 [donor-test]
crates/manifest/tests/flood_consumers.rs:214 [donor-test]
crates/manifest/tests/flood_consumers.rs:243 [donor-test]
crates/manifest/tests/flood_consumers.rs:261 [donor-test]
crates/manifest/tests/flood_consumers.rs:274 [donor-test]
crates/manifest/tests/flood_consumers.rs:276 [donor-test]
crates/manifest/tests/identity.rs:112 [donor-test]
crates/manifest/tests/identity.rs:113 [donor-test]
crates/manifest/tests/identity.rs:116 [donor-test]
crates/manifest/tests/identity.rs:117 [donor-test]
crates/manifest/tests/identity.rs:123 [donor-test]
crates/manifest/tests/identity.rs:133 [donor-test]
crates/manifest/tests/identity.rs:145 [donor-test]
crates/manifest/tests/identity.rs:155 [donor-test]
crates/manifest/tests/identity.rs:240 [donor-test]
crates/manifest/tests/identity.rs:245 [donor-test]
crates/manifest/tests/identity.rs:246 [donor-test]
crates/manifest/tests/identity.rs:260 [donor-test]
crates/manifest/tests/identity.rs:261 [donor-test]
crates/manifest/tests/identity.rs:272 [donor-test]
crates/manifest/tests/identity.rs:274 [donor-test]
crates/manifest/tests/identity.rs:275 [donor-test]
crates/manifest/tests/identity.rs:332 [donor-test]
crates/manifest/tests/identity.rs:347 [donor-test]
crates/manifest/tests/identity.rs:348 [donor-test]
crates/manifest/tests/identity.rs:363 [donor-test]
crates/manifest/tests/identity.rs:367 [donor-test]
crates/manifest/tests/identity.rs:430 [donor-test]
crates/manifest/tests/identity.rs:435 [donor-test]
crates/manifest/tests/identity.rs:478 [donor-test]
crates/manifest/tests/identity.rs:479 [donor-test]
crates/manifest/tests/identity.rs:526 [test-only]
crates/manifest/tests/identity.rs:571 [test-only]
crates/manifest/tests/identity.rs:6 [import]
crates/manifest/tests/identity.rs:602 [donor-test]
crates/manifest/tests/identity.rs:7 [import]
crates/manifest/tests/identity.rs:8 [import]
crates/manifest/tests/identity.rs:800 [donor-test]
crates/manifest/tests/identity.rs:801 [donor-test]
crates/manifest/tests/identity.rs:839 [donor-test]
crates/manifest/tests/identity.rs:840 [donor-test]
crates/manifest/tests/scattered.rs:11 [import]
crates/manifest/tests/scattered.rs:254 [donor-test]
crates/manifest/tests/scattered.rs:307 [donor-test]
crates/manifest/tests/scattered.rs:351 [donor-test]
crates/manifest/tests/scattered.rs:374 [donor-test]
crates/manifest/tests/scattered.rs:477 [donor-test]
crates/manifest/tests/scattered.rs:511 [donor-test]
crates/manifest/tests/scattered.rs:531 [donor-test]
crates/manifest/tests/scattered.rs:542 [donor-test]
crates/manifest/tests/scattered.rs:549 [donor-test]
crates/manifest/tests/scattered.rs:561 [donor-test]
crates/manifest/tests/scattered.rs:722 [test-only]
crates/manifest/tests/scattered.rs:729 [donor-test]
crates/manifest/tests/scattered.rs:772 [donor-test]
crates/manifest/tests/scattered.rs:789 [test-only]
crates/manifest/tests/scattered.rs:801 [donor-test]
crates/manifest/tests/scattered.rs:828 [donor-test]
crates/manifest/tests/scattered.rs:850 [donor-test]
crates/manifest/tests/scattered.rs:861 [test-only]
crates/manifest/tests/scattered.rs:867 [donor-test]
crates/shared/scopekit-heldfile/src/budget.rs:17 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:30 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:42 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:43 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:45 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:46 [test-only]
crates/shared/scopekit-heldfile/src/budget.rs:9 [import]
crates/shared/scopekit-heldfile/src/hash.rs:18 [test-caller]
crates/shared/scopekit-heldfile/src/hash.rs:19 [test-caller]
crates/shared/scopekit-heldfile/src/hash.rs:20 [test-caller]
crates/shared/scopekit-heldfile/src/hash.rs:21 [test-caller]
crates/shared/scopekit-heldfile/src/hash.rs:27 [test-caller]
crates/shared/scopekit-heldfile/src/hash.rs:7 [comment]
crates/shared/scopekit-heldfile/src/hash.rs:8 [crate-def]
crates/shared/scopekit-heldfile/src/lib.rs:55 [import]
crates/shared/scopekit-heldfile/src/lib.rs:57 [import]
crates/shared/scopekit-heldfile/src/lib.rs:60 [import]
crates/shared/scopekit-heldfile/src/lib.rs:63 [import]
crates/shared/scopekit-heldfile/src/lib.rs:64 [import]
crates/shared/scopekit-heldfile/src/lib.rs:65 [import]
crates/shared/scopekit-heldfile/src/lib.rs:66 [import]
crates/shared/scopekit-heldfile/src/open.rs:102 [crate-def]
crates/shared/scopekit-heldfile/src/open.rs:130 [crate-def]
crates/shared/scopekit-heldfile/src/open.rs:137 [crate-def]
crates/shared/scopekit-heldfile/src/open.rs:138 [crate-def]
crates/shared/scopekit-heldfile/src/open.rs:172 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:178 [test-only]
crates/shared/scopekit-heldfile/src/open.rs:197 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:198 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:219 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:242 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:255 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:265 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:289 [comment]
crates/shared/scopekit-heldfile/src/open.rs:292 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:350 [test-caller]
crates/shared/scopekit-heldfile/src/open.rs:99 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:106 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:116 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:119 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:142 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:146 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:154 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:158 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:169 [crate-def]
crates/shared/scopekit-heldfile/src/read.rs:252 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:264 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:269 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:273 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:280 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:303 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:326 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:341 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:356 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:382 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:402 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:421 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:439 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:458 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:480 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:511 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:524 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:541 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:542 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:543 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:544 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:564 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:584 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:586 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:602 [test-caller]
crates/shared/scopekit-heldfile/src/read.rs:612 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:158 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:169 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:187 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:202 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:209 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:212 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:221 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:226 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:243 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:250 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:284 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:311 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:315 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:322 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:325 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:346 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:388 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:389 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:407 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:411 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:417 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:434 [crate-def]
crates/shared/scopekit-heldfile/src/rooted.rs:492 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:509 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:515 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:525 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:526 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:621 [comment]
crates/shared/scopekit-heldfile/src/rooted.rs:703 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:704 [comment]
crates/shared/scopekit-heldfile/src/rooted.rs:708 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:710 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:752 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:759 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:769 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:789 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:801 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:813 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:814 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:815 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:816 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:849 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:856 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:863 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:870 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:877 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:884 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:891 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:898 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:919 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:931 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:935 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:948 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:963 [test-caller]
crates/shared/scopekit-heldfile/src/rooted.rs:969 [test-only]
crates/shared/scopekit-heldfile/src/rooted.rs:981 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:302 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:327 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:346 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:417 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:428 [import]
crates/shared/scopekit-heldfile/tests/differential.rs:432 [test-only]
crates/shared/scopekit-heldfile/tests/differential.rs:649 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:669 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:733 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:736 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:793 [test-caller]
crates/shared/scopekit-heldfile/tests/differential.rs:798 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:190 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:199 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:216 [comment]
crates/shared/scopekit-heldfile/tests/rooted.rs:239 [comment]
crates/shared/scopekit-heldfile/tests/rooted.rs:248 [test-only]
crates/shared/scopekit-heldfile/tests/rooted.rs:251 [test-only]
crates/shared/scopekit-heldfile/tests/rooted.rs:285 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:292 [test-only]
crates/shared/scopekit-heldfile/tests/rooted.rs:293 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:301 [test-only]
crates/shared/scopekit-heldfile/tests/rooted.rs:336 [test-only]
crates/shared/scopekit-heldfile/tests/rooted.rs:364 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:418 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:424 [test-caller]
crates/shared/scopekit-heldfile/tests/rooted.rs:59 [test-only]
src/attach/async_value_flags_tests.rs:183 [test-caller]
src/attach/async_value_flags_tests.rs:23 [import]
src/attach/counter_banks/budgets.rs:530 [hostenv]
src/attach/counter_banks/tests.rs:3050 [test-caller]
src/attach/identity_iter/probe.rs:260 [attach]
src/attach/identity_iter/probe.rs:39 [attach]
src/attach/identity_iter/probe.rs:41 [attach]
src/attach/identity_iter/probe.rs:68 [attach]
src/attach/identity_iter/probe.rs:76 [attach]
src/attach/identity_iter/probe.rs:79 [attach]
src/attach/identity_iter/tests.rs:1799 [test-only]
src/attach/identity_iter/tests.rs:1805 [test-only]
src/attach/image_bank_proof.rs:336 [compound-gated]
src/attach/image_bank_proof.rs:391 [compound-gated]
src/attach/image_bank_proof.rs:457 [compound-gated]
src/attach/image_bank_proof.rs:5353 [test-only]
src/attach/image_bank_proof.rs:5680 [test-only]
src/attach/instance.rs:680 [procfs]
src/attach/instance_tests.rs:195 [test-caller]
src/attach/instance_tests.rs:2442 [test-caller]
src/attach/instance_tests.rs:26 [import]
src/attach/inventory/activation/privileged_tests.rs:10873 [test-only]
src/attach/inventory/activation/privileged_tests.rs:10889 [test-only]
src/attach/inventory/activation/privileged_tests.rs:1588 [test-only]
src/attach/inventory/activation/privileged_tests.rs:36 [import]
src/attach/inventory/activation/privileged_tests.rs:464 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:474 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:511 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:529 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:5733 [test-only]
src/attach/inventory/activation/privileged_tests.rs:5828 [test-only]
src/attach/inventory/activation/privileged_tests.rs:704 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:720 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:78 [test-caller]
src/attach/inventory/activation/privileged_tests.rs:9434 [test-only]
src/attach/inventory/activation/tests.rs:19 [import]
src/attach/inventory/activation/tests.rs:48 [test-caller]
src/attach/inventory/activation/tests.rs:50 [test-caller]
src/attach/inventory/capture.rs:274 [hostenv]
src/attach/inventory/capture/privileged_tests.rs:1008 [import]
src/attach/inventory/capture/privileged_tests.rs:1068 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:1079 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:115 [test-only]
src/attach/inventory/capture/privileged_tests.rs:1325 [import]
src/attach/inventory/capture/privileged_tests.rs:1327 [test-caller]
src/attach/inventory/capture/privileged_tests.rs:1328 [test-caller]
src/attach/inventory/privileged_tests.rs:130 [test-only]
src/attach/lifecycle_tests.rs:144 [test-caller]
src/attach/lifecycle_tests.rs:20 [import]
src/attach/lifecycle_tests.rs:641 [test-only]
src/attach/native_retirement.rs:1159 [attach-path]
src/attach/native_retirement_fixture.rs:1028 [test-caller]
src/attach/probes_multi.rs:265 [attach-path]
src/attach/probes_multi.rs:272 [attach-path]
src/attach/tests.rs:11801 [import]
src/attach/tests.rs:11805 [test-caller]
src/attach/tests.rs:11872 [import]
src/attach/tests.rs:11873 [test-caller]
src/attach/tests.rs:12453 [import]
src/attach/tests.rs:12457 [test-caller]
src/attach/tests.rs:12534 [import]
src/attach/tests.rs:12535 [test-caller]
src/attach/tests.rs:14040 [import]
src/attach/tests.rs:14045 [test-caller]
src/attach/tests.rs:14046 [test-caller]
src/attach/tests.rs:6853 [test-only]
src/attach/tests.rs:6863 [test-only]
src/attach/tests.rs:6876 [test-only]
src/attach/tests.rs:9344 [test-only]
src/attach/tests/slot_fixtures.rs:12 [test-only]
src/cli_validation.rs:211 [port-caller]
src/discovery/d4_ext4_cells.rs:333 [test-caller]
src/discovery/d4_overlay_cells.rs:3973 [test-caller]
src/discovery/d4_overlay_cells.rs:4244 [test-caller]
src/discovery/d4_overlay_cells.rs:5680 [test-only]
src/discovery/d4_overlay_cells.rs:6021 [test-caller]
src/discovery/d4_overlay_cells.rs:6128 [test-caller]
src/discovery/d4_overlay_cells.rs:622 [test-caller]
src/discovery/d4_population_cells.rs:108 [test-caller]
src/discovery/d4_population_cells.rs:110 [test-caller]
src/discovery/d4_zombie_cells.rs:1368 [test-caller]
src/discovery/d4_zombie_cells.rs:2331 [test-caller]
src/discovery/d4_zombie_cells.rs:380 [test-only]
src/discovery/elf_needed.rs:23 [import]
src/discovery/elf_needed.rs:535 [comment]
src/discovery/elf_needed.rs:538 [port-caller]
src/discovery/elf_needed.rs:630 [port-caller]
src/discovery/elf_needed.rs:778 [port-caller]
src/discovery/engine.rs:3788 [fd-custody]
src/discovery/engine/learn.rs:1582 [fd-custody]
src/discovery/engine/learn.rs:1648 [fd-custody]
src/discovery/engine_tests.rs:13808 [test-only]
src/discovery/engine_tests.rs:14109 [test-only]
src/discovery/engine_tests.rs:14158 [test-only]
src/discovery/engine_tests.rs:19519 [test-only]
src/discovery/engine_tests.rs:19694 [test-only]
src/discovery/engine_tests.rs:19767 [test-only]
src/discovery/engine_tests.rs:49443 [test-caller]
src/discovery/engine_tests.rs:49670 [test-caller]
src/discovery/engine_tests.rs:49672 [test-caller]
src/discovery/engine_tests.rs:49873 [test-caller]
src/discovery/engine_tests.rs:49874 [test-caller]
src/discovery/engine_tests.rs:50632 [test-only]
src/discovery/engine_tests.rs:50813 [test-only]
src/discovery/engine_tests.rs:51227 [test-caller]
src/discovery/engine_tests.rs:52049 [test-caller]
src/discovery/engine_tests.rs:52051 [test-caller]
src/discovery/engine_tests.rs:53229 [test-caller]
src/discovery/engine_tests.rs:53300 [test-caller]
src/discovery/engine_tests.rs:53302 [test-caller]
src/discovery/engine_tests.rs:53714 [test-only]
src/discovery/engine_tests.rs:59850 [test-only]
src/discovery/engine_tests.rs:65971 [test-only]
src/discovery/identity.rs:12356 [test-only]
src/discovery/identity.rs:12490 [test-only]
src/discovery/identity.rs:12516 [test-only]
src/discovery/identity.rs:1306 [test-caller]
src/discovery/identity.rs:13394 [test-caller]
src/discovery/identity.rs:14615 [test-only]
src/discovery/identity.rs:15520 [test-only]
src/discovery/identity.rs:15533 [test-only]
src/discovery/identity.rs:15537 [test-only]
src/discovery/identity.rs:15587 [test-only]
src/discovery/identity.rs:1881 [test-caller]
src/discovery/identity.rs:1931 [test-only]
src/discovery/identity.rs:1935 [test-only]
src/discovery/identity.rs:19956 [test-caller]
src/discovery/identity.rs:20012 [test-caller]
src/discovery/identity.rs:20020 [test-caller]
src/discovery/identity.rs:20119 [test-only]
src/discovery/identity.rs:20639 [test-only]
src/discovery/identity.rs:20763 [test-only]
src/discovery/identity.rs:20844 [test-only]
src/discovery/identity.rs:20918 [test-only]
src/discovery/identity.rs:2124 [test-caller]
src/discovery/identity.rs:2125 [test-caller]
src/discovery/identity.rs:21434 [import]
src/discovery/identity.rs:21438 [test-caller]
src/discovery/identity.rs:21439 [test-caller]
src/discovery/identity.rs:2182 [test-caller]
src/discovery/identity.rs:21984 [test-caller]
src/discovery/identity.rs:2275 [test-caller]
src/discovery/identity.rs:2418 [test-caller]
src/discovery/identity.rs:2421 [test-caller]
src/discovery/identity.rs:2466 [test-caller]
src/discovery/identity.rs:25 [import]
src/discovery/identity.rs:2513 [test-caller]
src/discovery/identity.rs:2524 [test-caller]
src/discovery/identity.rs:26 [import]
src/discovery/identity.rs:2601 [test-caller]
src/discovery/identity.rs:2648 [test-caller]
src/discovery/identity.rs:27 [import]
src/discovery/identity.rs:340 [comment]
src/discovery/identity.rs:346 [test-caller]
src/discovery/identity.rs:352 [test-caller]
src/discovery/identity.rs:362 [test-caller]
src/discovery/identity.rs:426 [test-caller]
src/discovery/identity.rs:5106 [comment]
src/discovery/identity.rs:5110 [test-only]
src/discovery/identity.rs:5200 [test-caller]
src/discovery/identity.rs:5213 [test-caller]
src/discovery/identity.rs:5290 [test-caller]
src/discovery/identity.rs:5322 [test-caller]
src/discovery/identity.rs:5349 [test-caller]
src/discovery/identity.rs:5376 [test-caller]
src/discovery/identity.rs:5407 [test-caller]
src/discovery/identity.rs:5453 [test-caller]
src/discovery/identity.rs:5482 [test-caller]
src/discovery/identity.rs:5493 [test-caller]
src/discovery/identity.rs:5516 [test-caller]
src/discovery/identity.rs:5550 [test-caller]
src/discovery/identity.rs:5599 [test-caller]
src/discovery/identity.rs:5639 [test-caller]
src/discovery/identity.rs:5668 [test-caller]
src/discovery/identity.rs:5712 [test-caller]
src/discovery/identity.rs:5738 [test-caller]
src/discovery/identity.rs:5761 [test-caller]
src/discovery/identity.rs:5782 [test-caller]
src/discovery/identity.rs:5797 [test-caller]
src/discovery/identity.rs:5829 [test-caller]
src/discovery/identity.rs:5859 [test-caller]
src/discovery/identity.rs:5881 [test-caller]
src/discovery/identity.rs:5912 [test-caller]
src/discovery/identity.rs:5945 [test-caller]
src/discovery/identity.rs:5984 [test-caller]
src/discovery/identity.rs:6022 [test-caller]
src/discovery/identity.rs:6047 [test-caller]
src/discovery/identity.rs:6085 [test-caller]
src/discovery/identity.rs:6128 [test-caller]
src/discovery/identity.rs:6163 [test-caller]
src/discovery/identity.rs:6199 [test-caller]
src/discovery/identity.rs:6220 [test-caller]
src/discovery/identity.rs:6237 [test-caller]
src/discovery/identity.rs:6254 [test-caller]
src/discovery/identity.rs:6276 [test-caller]
src/discovery/identity.rs:6298 [test-caller]
src/discovery/identity.rs:6320 [test-caller]
src/discovery/identity.rs:6352 [test-caller]
src/discovery/identity.rs:6413 [test-caller]
src/discovery/identity.rs:6477 [test-caller]
src/discovery/identity.rs:652 [test-caller]
src/discovery/identity.rs:654 [test-caller]
src/discovery/identity.rs:6558 [test-caller]
src/discovery/identity.rs:6595 [test-caller]
src/discovery/identity.rs:6607 [test-caller]
src/discovery/identity.rs:6749 [test-caller]
src/discovery/identity.rs:7058 [test-caller]
src/discovery/identity.rs:7196 [test-caller]
src/discovery/identity.rs:9297 [test-caller]
src/discovery/identity/file_proofs_identity.rs:131 [identity]
src/discovery/identity/file_proofs_identity.rs:320 [adopt]
src/discovery/identity/file_proofs_open.rs:30 [port-caller]
src/discovery/identity/file_proofs_open.rs:46 [no-change]
src/discovery/identity/manifest_pin.rs:169 [port-caller]
src/discovery/identity/manifest_pin.rs:98 [string-ref]
src/discovery/identity/manifest_pin_read.rs:141 [different-shape]
src/discovery/identity/manifest_pin_read.rs:309 [different-shape]
src/discovery/identity/pins_views.rs:52 [attach-path]
src/discovery/identity/prearm_pin.rs:285 [discovery]
src/discovery/identity/prearm_pin.rs:382 [different-shape]
src/discovery/identity/retained.rs:348 [attach-path]
src/discovery/identity/scanned_bind.rs:198 [comment]
src/discovery/identity/scanned_bind.rs:523 [port-caller]
src/discovery/identity/scanned_bind_modules.rs:768 [port-caller]
src/discovery/identity/scanned_bind_modules.rs:776 [no-change]
src/discovery/identity/scanned_bind_modules.rs:882 [different-shape]
src/discovery/inventory_coordinator.rs:14586 [test-only]
src/discovery/inventory_coordinator.rs:14674 [test-only]
src/discovery/inventory_coordinator.rs:14716 [test-only]
src/discovery/inventory_coordinator.rs:6325 [test-only]
src/discovery/inventory_coordinator.rs:6367 [test-only]
src/discovery/inventory_coordinator.rs:7595 [test-only]
src/discovery/inventory_coordinator/semantics.rs:10618 [import]
src/discovery/inventory_coordinator/semantics.rs:10620 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:10621 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5478 [import]
src/discovery/inventory_coordinator/semantics.rs:5492 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5493 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5592 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5593 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:5602 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:9909 [import]
src/discovery/inventory_coordinator/semantics.rs:9914 [test-caller]
src/discovery/inventory_coordinator/semantics.rs:9915 [test-caller]
src/discovery/inventory_workload.rs:424 [hostenv]
src/discovery/inventory_workload.rs:455 [hostenv]
src/discovery/inventory_workload.rs:468 [identity]
src/discovery/inventory_workload.rs:521 [hostenv]
src/discovery/inventory_workload.rs:567 [hostenv]
src/discovery/inventory_workload.rs:579 [identity]
src/discovery/inventory_workload_tests.rs:189 [test-only]
src/discovery/kernel_identity_tests.rs:6645 [test-only]
src/discovery/member_stop.rs:550 [discovery]
src/discovery/noise.rs:358 [test-only]
src/discovery/noise.rs:485 [test-only]
src/discovery/pressure_native_tests.rs:780 [test-only]
src/discovery/pressure_native_tests.rs:792 [test-only]
src/discovery/retained_member.rs:509 [procfs]
src/discovery/retained_member.rs:511 [procfs]
src/discovery/retained_member.rs:528 [procfs]
src/discovery/retained_member.rs:533 [procfs]
src/discovery/retained_member.rs:541 [comment]
src/discovery/retained_member.rs:550 [procfs]
src/discovery/retained_member.rs:563 [comment]
src/discovery/retained_member_tests.rs:33 [test-only]
src/discovery/scan.rs:36 [import]
src/discovery/scan/acquire.rs:1171 [no-change]
src/discovery/scan/acquire.rs:1178 [no-change]
src/discovery/scan/acquire.rs:1633 [port-caller]
src/discovery/scan/bracket.rs:1224 [no-change]
src/discovery/scan/bracket.rs:1227 [local-scan-fn]
src/discovery/scan/cache.rs:346 [discovery]
src/discovery/scan/cache.rs:347 [discovery]
src/discovery/scan/cache.rs:49 [port-caller]
src/discovery/scan/tests.rs:13239 [test-caller]
src/discovery/scan/tests.rs:13275 [test-caller]
src/discovery/scan/tests.rs:13378 [test-caller]
src/discovery/scan/tests.rs:13430 [test-caller]
src/discovery/scan/tests.rs:14324 [test-caller]
src/discovery/scan/tests.rs:17125 [test-only]
src/discovery/scan/tests.rs:18908 [test-only]
src/discovery/scan/tests.rs:23875 [no-change]
src/discovery/scan/tests.rs:23887 [no-change]
src/discovery/scan/tests.rs:24933 [test-only]
src/discovery/scan/tests.rs:24964 [test-only]
src/discovery/scan/tests.rs:5710 [test-caller]
src/discovery/scan/tests.rs:6506 [import]
src/discovery/scan/tests.rs:6734 [test-caller]
src/discovery/scan/tests.rs:6735 [test-caller]
src/discovery/scan/tests.rs:7436 [test-caller]
src/discovery/scan/tests.rs:7471 [test-caller]
src/discovery/scan/tests.rs:7493 [test-caller]
src/discovery/scan/tests.rs:7521 [test-caller]
src/discovery/scan/tests.rs:7833 [test-only]
src/discovery/scan/tests.rs:7909 [no-change]
src/discovery/scan/tests.rs:8034 [test-only]
src/discovery/scan/tests.rs:8045 [no-change]
src/discovery/scan/tests.rs:8053 [no-change]
src/discovery/scan/tests.rs:8190 [test-caller]
src/discovery/scan/tests.rs:8199 [test-caller]
src/discovery/scan/tests/resume_matrix.rs:929 [test-only]
src/discovery/scan/witness.rs:619 [local-scan-fn]
src/discovery/scan/witness.rs:653 [port-caller]
src/discovery/scan/witness.rs:712 [port-caller]
src/discovery/sweep_attribution.rs:1340 [hostenv]
src/discovery/sweep_attribution.rs:1405 [hostenv]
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
src/discovery/sweep_attribution_tests.rs:3906 [test-caller]
src/discovery/sweep_attribution_tests.rs:4140 [test-caller]
src/discovery/sweep_attribution_tests.rs:4356 [test-caller]
src/discovery/sweep_attribution_tests.rs:4649 [test-caller]
src/discovery/sweep_attribution_tests.rs:4924 [test-caller]
src/discovery/sweep_attribution_tests.rs:5567 [test-caller]
src/discovery/sweep_attribution_tests.rs:6130 [test-only]
src/discovery/sweep_attribution_tests.rs:6548 [test-caller]
src/discovery/sweep_attribution_tests.rs:7004 [test-only]
src/discovery/sweep_attribution_tests.rs:7007 [test-only]
src/discovery/sweep_attribution_tests.rs:7043 [test-only]
src/discovery/sweep_attribution_tests.rs:7075 [test-only]
src/discovery/sweep_attribution_tests.rs:7132 [test-only]
src/discovery/sweep_attribution_tests.rs:7480 [test-only]
src/discovery/sweep_attribution_tests.rs:7712 [test-caller]
src/discovery/unbound_exe.rs:506 [comment]
src/discovery/unbound_exe.rs:98 [discovery]
src/doctor.rs:1584 [procfs]
src/doctor/tests/lanes.rs:127 [test-only]
src/fanotify.rs:2019 [fanotify]
src/fanotify.rs:2050 [comment]
src/fanotify.rs:2059 [fanotify]
src/fanotify.rs:2061 [fanotify]
src/fanotify.rs:2132 [fanotify]
src/fanotify.rs:2134 [fanotify]
src/fanotify.rs:2160 [fanotify]
src/fanotify.rs:2164 [fanotify]
src/fanotify.rs:2616 [fanotify]
src/fanotify.rs:3321 [fanotify]
src/fanotify.rs:803 [fanotify]
src/fanotify/tests.rs:200 [test-only]
src/fanotify/tests/drain.rs:163 [test-only]
src/fanotify/tests/drain.rs:169 [test-only]
src/fanotify/tests/drain.rs:235 [test-only]
src/fanotify/tests/drain.rs:237 [test-only]
src/fanotify/tests/drain.rs:248 [comment]
src/fanotify/tests/drain.rs:601 [test-only]
src/fanotify/tests/events.rs:130 [test-only]
src/fanotify/tests/proofs.rs:423 [test-only]
src/fanotify/tests/proofs.rs:426 [test-only]
src/fanotify/tests/proofs.rs:428 [test-only]
src/fanotify/tests/proofs.rs:435 [test-only]
src/fanotify/tests/proofs.rs:456 [comment]
src/fd_budget.rs:251 [hostenv]
src/fd_budget.rs:645 [test-only]
src/fd_budget.rs:687 [test-only]
src/inspect_system.rs:3243 [test-caller]
src/inspect_system.rs:3245 [test-caller]
src/inspect_system.rs:5712 [test-only]
src/inspect_system.rs:5720 [test-only]
src/inspect_system.rs:5799 [test-only]
src/inspect_system.rs:5840 [test-only]
src/inspect_system.rs:614 [test-caller]
src/inspect_system.rs:8184 [test-caller]
src/inspect_system.rs:8187 [test-caller]
src/inspect_system.rs:8589 [test-caller]
src/inspect_system.rs:8626 [test-caller]
src/inspect_system/assemble.rs:373 [port-caller]
src/inspect_system/assemble.rs:404 [comment]
src/inspect_system/assemble.rs:408 [port-caller]
src/inspect_system/identity.rs:486 [hostenv]
src/inspect_system/identity.rs:489 [hostenv]
src/inspect_system/identity.rs:548 [hostenv]
src/inspect_system/identity.rs:550 [hostenv]
src/inventory/dashboard.rs:2124 [output]
src/inventory/joint_stop_races_privileged_tests.rs:275 [import]
src/inventory/joint_stop_races_privileged_tests.rs:282 [test-caller]
src/inventory/joint_stop_races_privileged_tests.rs:283 [test-caller]
src/inventory/manifest_e2e_tests.rs:1359 [import]
src/inventory/manifest_e2e_tests.rs:1362 [test-caller]
src/inventory/manifest_e2e_tests.rs:1363 [test-caller]
src/inventory/manifest_e2e_tests.rs:4327 [test-only]
src/inventory/manifest_e2e_tests.rs:4328 [test-only]
src/inventory/manifest_e2e_tests.rs:4330 [test-only]
src/inventory/manifest_e2e_tests.rs:5136 [comment]
src/inventory/manifest_e2e_tests.rs:695 [import]
src/inventory/manifest_e2e_tests.rs:698 [test-caller]
src/inventory/manifest_e2e_tests.rs:699 [test-caller]
src/inventory/output_tests.rs:865 [test-only]
src/inventory/present/reload_disclosure_privileged_tests.rs:207 [import]
src/inventory/present/reload_disclosure_privileged_tests.rs:209 [test-caller]
src/inventory/present/reload_disclosure_privileged_tests.rs:210 [test-caller]
src/inventory/present_key_ops_tests.rs:2786 [test-only]
src/inventory/privileged_tests.rs:4258 [import]
src/inventory/privileged_tests.rs:4262 [test-caller]
src/inventory/privileged_tests.rs:4263 [test-caller]
src/inventory/privileged_tests.rs:4774 [import]
src/inventory/privileged_tests.rs:4781 [test-caller]
src/inventory/privileged_tests.rs:4782 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1424 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1439 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1534 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:1539 [test-caller]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:6990 [import]
src/inventory/privileged_tests/operator_diagnostics_wrap.rs:6998 [test-caller]
src/inventory/promotion_driver_tests.rs:5637 [import]
src/inventory/promotion_driver_tests.rs:5657 [test-caller]
src/inventory/promotion_driver_tests.rs:5658 [test-caller]
src/inventory/semantics_tests.rs:16 [import]
src/inventory/semantics_tests.rs:218 [test-caller]
src/inventory/semantics_tests.rs:219 [test-caller]
src/inventory/semantics_tests.rs:34 [test-caller]
src/inventory/semantics_tests.rs:35 [test-caller]
src/inventory/tests.rs:1127 [test-caller]
src/inventory/tests.rs:7371 [import]
src/inventory/tests.rs:7375 [test-caller]
src/inventory/tests.rs:7376 [test-caller]
src/inventory/tests.rs:772 [test-caller]
src/inventory/tests.rs:979 [test-caller]
src/manifest_input.rs:26 [port-caller]
src/manifest_input.rs:8 [import]
src/metrics.rs:866 [test-only]
src/metrics.rs:884 [test-only]
src/metrics.rs:904 [test-only]
src/metrics/counter_reader.rs:3600 [test-caller]
src/metrics/counter_reader.rs:4313 [test-caller]
src/metrics/counter_reader.rs:5089 [test-caller]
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
src/output.rs:4425 [test-only]
src/output.rs:4866 [test-only]
src/output.rs:5087 [test-only]
src/output.rs:5234 [test-only]
src/output.rs:5238 [test-only]
src/output.rs:5239 [test-only]
src/output.rs:5250 [test-only]
src/output.rs:6383 [comment]
src/output.rs:6387 [test-only]
src/output.rs:6388 [test-only]
src/output.rs:6393 [test-only]
src/output.rs:7448 [test-only]
src/output.rs:7449 [test-only]
src/output.rs:957 [comment]
src/plan/tests.rs:16520 [test-only]
src/plan/tests.rs:16524 [test-only]
src/plan/tests.rs:2737 [test-caller]
src/plan/tests.rs:2739 [test-caller]
src/plan/tests.rs:4714 [test-only]
src/plan/tests.rs:4839 [test-only]
src/plan/tests.rs:5508 [test-only]
src/plan/tests.rs:6150 [test-only]
src/plan/tests.rs:6162 [test-only]
src/plan/tests.rs:6251 [test-only]
src/plan/tests.rs:6260 [test-only]
src/plan/tests.rs:6314 [test-only]
src/plan/tests.rs:6327 [test-only]
src/plan/tests.rs:6408 [test-only]
src/plan/tests.rs:6420 [test-only]
src/plan/tests.rs:6444 [test-only]
src/plan/tests.rs:6535 [test-only]
src/plan/tests.rs:6547 [test-only]
src/plan/tests.rs:6556 [test-only]
src/plan/tests.rs:6564 [test-only]
src/plan/tests.rs:6647 [test-only]
src/plan/tests.rs:6659 [test-only]
src/plan/tests.rs:6669 [test-only]
src/plan/tests.rs:6751 [test-only]
src/plan/tests.rs:6763 [test-only]
src/plan/tests.rs:6773 [test-only]
src/plan/tests.rs:6859 [test-only]
src/plan/tests.rs:6871 [test-only]
src/plan/tests.rs:6887 [test-only]
src/plan/tests.rs:6980 [test-only]
src/plan/tests.rs:6992 [test-only]
src/plan/tests.rs:7004 [test-only]
src/plan/tests.rs:7092 [test-only]
src/plan/tests.rs:7104 [test-only]
src/plan/tests.rs:7116 [test-only]
src/plan/tests.rs:7163 [test-only]
src/plan/tests.rs:7167 [test-only]
src/plan/tests.rs:7216 [test-only]
src/plan/tests.rs:7277 [test-only]
src/plan/tests.rs:7296 [test-only]
src/plan/tests.rs:7352 [test-only]
src/plan/tests.rs:7491 [test-only]
src/plan/tests.rs:7499 [test-only]
src/plan/tests.rs:7507 [test-only]
src/plan/tests.rs:7513 [test-only]
src/plan/tests.rs:7521 [test-only]
src/plan/tests.rs:7651 [test-only]
src/plan/tests.rs:7701 [test-only]
src/plan/tests.rs:7753 [test-only]
src/plan_selection_recovery_tests.rs:351 [test-caller]
src/plan_selection_recovery_tests.rs:352 [test-caller]
src/prearm_module.rs:1004 [test-only]
src/process.rs:1559 [procfs]
src/process.rs:1562 [procfs]
src/process.rs:1571 [comment]
src/process.rs:1588 [procfs]
src/process.rs:1590 [procfs]
src/process.rs:1734 [comment]
src/process.rs:1736 [procfs]
src/process.rs:1748 [comment]
src/process.rs:2298 [donor-def]
src/process.rs:2303 [donor-def]
src/process.rs:2331 [adopt]
src/process.rs:2332 [adopt]
src/process.rs:2358 [adopt]
src/process.rs:2359 [adopt]
src/process.rs:3367 [donor-test]
src/process.rs:3379 [donor-test]
src/process.rs:3415 [donor-test]
src/process/cold_view_tests.rs:311 [no-change]
src/process/leader_exit.rs:236 [procfs]
src/process/leader_exit.rs:525 [procfs]
src/process/leader_exit.rs:528 [procfs]
src/process/leader_exit.rs:534 [comment]
src/process/leader_exit.rs:548 [procfs]
src/process/leader_exit.rs:551 [procfs]
src/process/leader_exit.rs:561 [comment]
src/process/metered_io.rs:222 [procfs]
src/process/metered_io.rs:243 [procfs]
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
src/process/view_filesystem.rs:1109 [orchestration-stays]
src/process/view_filesystem.rs:1120 [orchestration-stays]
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
src/process/view_filesystem.rs:1247 [test-caller]
src/process/view_filesystem.rs:1248 [test-caller]
src/process/view_filesystem.rs:1249 [test-caller]
src/process/view_filesystem.rs:1250 [test-caller]
src/process/view_filesystem.rs:1255 [test-caller]
src/process/view_filesystem.rs:1293 [donor-test]
src/process/view_filesystem.rs:1302 [donor-test]
src/process/view_filesystem.rs:1309 [donor-test]
src/process/view_filesystem.rs:1319 [donor-test]
src/process/view_filesystem.rs:1326 [donor-test]
src/process/view_filesystem.rs:1333 [donor-test]
src/process/view_filesystem.rs:1340 [donor-test]
src/process/view_filesystem.rs:1347 [donor-test]
src/process/view_filesystem.rs:159 [procfs]
src/process/view_filesystem.rs:160 [procfs]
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
src/process/view_filesystem.rs:393 [procfs]
src/process/view_filesystem.rs:429 [procfs]
src/process/view_filesystem.rs:464 [identity]
src/process/view_filesystem.rs:473 [identity]
src/process/view_filesystem.rs:474 [identity]
src/process/view_filesystem.rs:478 [identity]
src/process/view_filesystem.rs:547 [donor-def]
src/process/view_filesystem.rs:562 [donor-def]
src/process/view_filesystem.rs:569 [donor-def]
src/process/view_filesystem.rs:572 [donor-def]
src/process/view_filesystem.rs:596 [donor-def]
src/process/view_filesystem.rs:605 [donor-def]
src/process/view_filesystem.rs:719 [donor-def]
src/process/view_filesystem.rs:727 [donor-def]
src/process/view_filesystem.rs:728 [donor-def]
src/process/view_filesystem.rs:888 [procfs]
src/process/view_filesystem.rs:944 [identity]
src/process/view_filesystem.rs:947 [identity]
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
src/records/deferral.rs:553 [test-only]
src/records/deferral.rs:557 [test-only]
src/regress071_privileged_tests/hash.rs:9 [test-caller]
src/render.rs:4423 [test-only]
src/render.rs:8990 [test-only]
src/run/account_metrics.rs:389 [identity]
src/run/account_metrics.rs:405 [identity]
src/run/child.rs:154 [fd-custody]
src/run/launch_env.rs:780 [comment]
src/run/launch_env.rs:785 [hostenv]
src/run/launch_env.rs:827 [hostenv]
src/run/tests.rs:3382 [test-only]
src/run/tests.rs:3723 [test-only]
src/run/tests.rs:4972 [test-only]
src/run/tests.rs:4978 [test-only]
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
src/scope/inventory_cgroup.rs:1301 [test-only]
src/scope/inventory_cgroup.rs:1309 [test-only]
src/scope/inventory_cgroup.rs:1505 [test-only]
src/scope/inventory_cgroup.rs:1686 [test-only]
src/scope/inventory_cgroup.rs:1716 [test-only]
src/scope/inventory_cgroup.rs:1778 [test-only]
src/scope/inventory_cgroup.rs:541 [scope-cgroup]
src/scope/inventory_cgroup.rs:546 [scope-cgroup]
src/scope/inventory_cgroup.rs:557 [comment]
src/scope/inventory_cgroup.rs:619 [scope-cgroup]
src/scope/inventory_cgroup.rs:623 [scope-cgroup]
src/scope/inventory_cgroup.rs:634 [comment]
src/semantic_capture/tests.rs:11529 [import]
src/semantic_capture/tests.rs:11533 [test-caller]
src/semantic_capture/tests.rs:11534 [test-caller]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:13 [import]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:134 [test-caller]
src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs:135 [test-caller]
src/semantics_objects/journal/tests.rs:1925 [import]
src/semantics_objects/journal/tests.rs:1934 [test-caller]
src/semantics_objects/journal/tests.rs:1935 [test-caller]
src/sink.rs:462 [output]
src/sink.rs:508 [output]
tests/artifact_contracts.rs:11328 [test-only]
tests/artifact_contracts.rs:2649 [test-only]
tests/artifact_contracts.rs:4712 [test-only]
tests/artifact_contracts.rs:4713 [test-only]
tests/artifact_contracts.rs:4714 [test-only]
tests/artifact_contracts.rs:4718 [test-only]
tests/artifact_contracts.rs:4720 [test-only]
tests/bpf_load_feasibility.rs:56 [test-only]
tests/discovery_scan.rs:279 [test-caller]
tests/discovery_scan.rs:615 [test-caller]
tests/e16_execution_surfaces.rs:274 [test-only]
tests/e16_execution_surfaces.rs:275 [test-only]
tests/hostile_inputs_elf.rs:14 [import]
tests/hostile_inputs_elf.rs:526 [test-caller]
tests/hostile_inputs_manifest.rs:46 [test-caller]
tests/hostile_inputs_manifest.rs:53 [test-caller]
tests/identity_guards.rs:23 [import]
tests/identity_guards.rs:414 [test-caller]
tests/manifest_pinning.rs:1067 [test-caller]
tests/manifest_pinning.rs:1079 [test-caller]
tests/manifest_pinning.rs:1080 [test-caller]
tests/manifest_pinning.rs:1087 [test-caller]
tests/manifest_pinning.rs:1088 [test-caller]
tests/manifest_pinning.rs:1170 [test-only]
tests/manifest_pinning.rs:1430 [test-only]
tests/manifest_pinning.rs:1456 [test-only]
tests/manifest_pinning.rs:1472 [test-only]
tests/manifest_pinning.rs:1478 [test-only]
tests/manifest_pinning.rs:1479 [test-only]
tests/manifest_pinning.rs:1480 [test-only]
tests/manifest_pinning.rs:1481 [test-only]
tests/manifest_pinning.rs:1483 [test-only]
tests/manifest_pinning.rs:1484 [test-only]
tests/manifest_pinning.rs:1485 [test-only]
tests/manifest_pinning.rs:1486 [test-only]
tests/manifest_pinning.rs:1487 [test-only]
tests/manifest_pinning.rs:1502 [test-only]
tests/manifest_pinning.rs:1513 [test-only]
tests/manifest_pinning.rs:1520 [test-only]
tests/manifest_pinning.rs:1530 [test-only]
tests/manifest_pinning.rs:1531 [test-only]
tests/manifest_pinning.rs:1532 [test-only]
tests/manifest_pinning.rs:1533 [test-only]
tests/manifest_pinning.rs:1542 [test-only]
tests/manifest_pinning.rs:1559 [test-only]
tests/manifest_pinning.rs:1590 [test-only]
tests/manifest_pinning.rs:1653 [test-only]
tests/manifest_pinning.rs:2046 [test-caller]
tests/manifest_pinning.rs:2047 [test-caller]
tests/manifest_pinning.rs:2167 [test-only]
tests/manifest_pinning.rs:2339 [test-only]
tests/manifest_pinning.rs:2416 [test-only]
tests/manifest_pinning.rs:458 [test-caller]
tests/manifest_pinning.rs:465 [test-caller]
tests/output_recovery_process.rs:117 [test-only]
tests/prearm_watch_harness/mod.rs:104 [test-caller]
tests/prearm_watch_intervals.rs:317 [test-only]
tests/prearm_watch_intervals.rs:464 [test-only]
tests/prearm_watch_intervals.rs:485 [test-only]
tests/prearm_watch_intervals.rs:594 [test-caller]
tests/pressure_late_provider.rs:195 [test-only]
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
tests/receipt_build_subjects.rs:5960 [receipt-fixture]
tests/receipt_build_subjects.rs:6332 [receipt-fixture]
tests/receipt_build_subjects.rs:672 [receipt-fixture]
tests/receipt_build_subjects.rs:678 [receipt-fixture]
tests/receipt_build_subjects.rs:681 [receipt-fixture]
tests/receipt_build_subjects.rs:6980 [receipt-fixture]
tests/receipt_build_subjects.rs:6983 [receipt-fixture]
tests/receipt_build_subjects.rs:6985 [receipt-fixture]
tests/receipt_build_subjects.rs:7042 [receipt-fixture]
tests/receipt_build_subjects.rs:7045 [receipt-fixture]
tests/receipt_build_subjects.rs:7047 [receipt-fixture]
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
| `src/discovery/identity/manifest_pin.rs:155` | `open_manifest_locator` | Open-or-classify: `Stale` on missing, `Opened(file)` on success, `Fatal` message otherwise |
| `src/discovery/identity/scanned_bind_modules.rs:723` | `pin_scanned_object_inner` | `open_object_errno` + `PinOutcome::for_open_object_error` (errno → handle-exhaustion wait; dead view → gone) |
| `src/discovery/scan/witness.rs:652` | `hint_identity` | `.ok()?` then `(ino, len)` of a `--module` hint |
| `src/discovery/scan/witness.rs:708` | `hint_gate` | Open + `map_err` context for the inode-alias gate |
| `src/discovery/scan/acquire.rs:1589` | `ProcScanIo::open_lower_candidate` | Return the open directly as `Result<File, String>` |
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
| `src/inspect_system/assemble.rs:368` | `read_count_manifest_file` | Open + budgeted manifest read |
| `src/inspect_system/assemble.rs:403` | `count_manifest_objects_for_reservation` | `let Ok(file) else return 0` (advisory count) |
| `src/discovery/elf_needed.rs:538` | `analyze_executable` | FIFO-safe open + `identity_of` (dev, ino) check |
| `src/discovery/elf_needed.rs:630` | learned-path check | Same open + identity check, boolean outcome |
| `src/discovery/elf_needed.rs:778` | object analysis loop | Same, with `proof.clean = false` on refusal |
| `src/discovery/identity/file_proofs_open.rs:22` | `open_view_object_cached` | As the open closure `\|_\| open_regular(path)` inside the cached view open |

### `read_object_bytes[_with]` (→ `scopekit_heldfile::read_object_bytes[_with]`, shape `typed`)

The in-tree trio is `pub(crate)` in `crates/manifest/src/identity.rs`
(`read_object_bytes`, `read_object_bytes_with` returning only the
bytes, and `read_object_bytes_with_digest`); its whole-read consumers
are the ELF readers in the same crate:

| Site | Enclosing function | What it needs |
|---|---|---|
| `crates/manifest/src/elf_snapshot.rs:222` | `ElfSnapshot::read` | Whole bytes of a held fd |
| `crates/manifest/src/elf_snapshot.rs:230` | `ElfSnapshot::read_with_reader` | Bytes through the caller's charging reader |

Mirror/delta rows for the read core (the bounded-read contract):

| In-tree clause | Here | Delta |
|---|---|---|
| `fstat` regular-file check (`metadata failed: …`, `not a regular file`) | `ReadKind::Metadata` / `NotRegular`, same texts | none |
| fstat length bounds the read; zero read before it refuses `short read` | no length from stat (check only); a zero read is EOF and ends the read with the covered prefix | `ReadKind::ShortRead` retired: it no longer exists in-tree |
| `usize` length conversion refuses `object length does not fit usize` | no conversion (retention is byte-counted) | `ReadKind::LengthOverflow` retired, same reason |
| retention unbounded past the fstat length | refuses past `MAX_RETAINED_OBJECT_BYTES` (1 GiB) at `cap + 1` with `read failed: object past the … retained bound: …` (`ReadKind::Read`) | new refusal, byte-identical text |
| over-reporting reader panics indexing the offer | clamped to the offered chunk (`read.min(want)`) | panic retired, same clamp in-tree |
| interrupted reader error bubbles immediately | retries to `MAX_CONSECUTIVE_INTERRUPTED_READS` (100) consecutive, then `read failed: …` (`ReadKind::Read`); resets on progress | new cap, same refusal text past it |
| `read_object_bytes_with_digest` (bytes + streamed SHA-256) | same name and signature for both entries: bytes-only `read_object_bytes_with`, digesting `read_object_bytes_with_digest` | none |
| `eof_at` EOF probe for bounding readers | `eof_at`, same one-byte probe | none |
| `read_object_bytes_capped*` + pin/torn logic (`CappedRead`, `file changed during read; …`) | not ported: the capped read is bounded-inspection composition staying in manifest (its pin discipline is the caller's proof, not a held-read seam); inventory rows for its defs/calls are `different-shape` | deliberate non-port, rows above |

The new functions are public with the identical reader seam
(`FnMut(&File, &mut [u8], u64) -> io::Result<usize>`), so every
existing reader closure (the `read_hash_chunk_with_resume` adapters at
`src/discovery/identity/manifest_pin_read.rs:141/309`,
`src/discovery/identity/prearm_pin.rs:382`,
`src/discovery/identity/scanned_bind_modules.rs:882`; the
`batch_byte_allowance` closures, `budgeted_reader_for` in
`crates/discover/src/discover.rs`, `read_elf_snapshot_with` in
`src/discovery/scan/cache.rs:26`, the fanotify pass-through) moves
unchanged. (`scopekit-elf` will own `ElfSnapshot` and call this seam.)

### `hex` (→ `scopekit_heldfile::hex`, shape `same`)

Production sites, all verbatim hex calls (qualified in discover,
bare donor-local in manifest):

| Site | What it renders |
|---|---|
| `crates/discover/src/discover.rs:476,482` | Raw mapped-path bytes in unusable-mapping errors |
| `crates/discover/src/discover.rs:2145,2162` | Raw interface/vendor names (`raw_name_hex` evidence) |
| `crates/discover/src/discover.rs:2342` | Raw path bytes (`path_hex` evidence) |
| `crates/manifest/src/identity.rs:301` | SHA-256 digest of the inspected bytes (donor-local call inside the `inspect_file*` composition) |
| `crates/manifest/src/identity.rs:308` | GNU build-id bytes, same composition |

### `ProbeBudget` / `UnboundedProbeBudget` (same names, shape `same`)

| Site | What it needs |
|---|---|
| `src/discovery/identity/file_proofs_identity.rs:320` | `impl ProbeBudget for BudgetAdapter` (1:1 `CaptureWorkBudget` adapter) |
| `crates/discover/src/discover.rs:597,1874` | `UnboundedProbeBudget` for the helper's probe calls |
| `crates/discover/src/discover.rs:618,682,696,721,781,802,1894` | `&mut dyn ProbeBudget` parameters threaded to the probe readers |

The probe readers consuming the trait (`opened_file_matches_maps`,
`kernel_maps_key_for`, `read_self_maps_key_for_reader`,
`self_mapped_fallback_*`) move to the identity/procfs lanes and keep
taking `&mut dyn ProbeBudget` from here.

### `OpenObjectError` (→ `HeldError`/`OpenError`, shape `typed`)

| Site | What it needs |
|---|---|
| `src/discovery/identity/scanned_bind.rs:523` | `PinOutcome::for_open_object_error(view, error)`: `error.errno` for the exhaustion check, `error.reason` as the carried message |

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
| `src/discovery/identity/file_proofs_open.rs:36` | `open_view_rooted_object_cached`: `filesystem.open_mapped(path)` (target→host fallback, plain) |
| `src/discovery/identity/scanned_bind_modules.rs:723` | `pin_scanned_object_inner`: `filesystem.open_mapped_object(...)` (target→host fallback, object) |
| `src/discovery/scan/acquire.rs:1138` | `ProcScanIo::open_mapped_object`: `filesystem.open_mapped_object(...)` (production `ScanIo`) |
| `src/discovery/scan/bracket.rs:1239` | Scan pass via the `ScanIo` trait (dispatches to the above) |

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
| `TRANSIENT_PROBE_RETRIES`, `is_transient_probe_error` (`src/process.rs:2298-2308`) | Rooted retry (in-crate) and the process census pidfd poll (`src/process.rs:2331,2358`; adopts this owner at the switchover) |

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
| `src/discovery/identity/manifest_pin_read.rs:141` | `inspect_file_with_reader_exporting` + resume reader | identity, exports, ranges, `function_starts` |
| `src/discovery/identity/manifest_pin_read.rs:309` | same + batch-allowance reader | same |
| `src/discovery/identity/prearm_pin.rs:382` | same + batch-allowance reader (phase 2) | same |
| `src/discovery/identity/scanned_bind_modules.rs:882` | same + resume reader | same |
| `crates/discover/src/discover.rs:817` | `inspect_file_with_reader_exporting(file, reader, &[])` | `.identity` only |

## Everything else (machine-classified)

Every other scanned line carries its disposition inline in the block
above; the token legend defines each. Highlights:

- Test callers (`test-caller`, 345 rows): every test use of ported API
  rewires with it at the switchover; `test-only` rows (257) need no
  change. `donor-test` rows (204) are the donors' own suites.
- `no-change` rows (11) call staying app fns (`open_mapped*`,
  `open_rooted*`) whose signatures survive the switchover.
- `orchestration-stays` rows (12) are the `open_mapped` bodies and the
  target-root identity/display helpers that adopt heldfile mechanisms
  internally.
- `local-scan-fn` rows (2) are scan's own fallback helper (never the
  manifest fn). The same-name process-tracker `identify` (defined at
  `src/process.rs:256`) is out of family by design (not scanned).
- Stay-out lanes own their rows: `procfs` (24), `identity` (22),
  `output` (29), `scope-cgroup` (12), `fanotify` (10),
  `hostenv` (15), `attach`/`attach-path` (11), `fd-custody` (4),
  `discovery` (5), `discover-sandbox` (7).
- `import` (66) and `comment` (44) rows need no action;
  `receipt-fixture` (126) is generated-evidence corpus;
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
`src/scope/inventory_cgroup.rs:493,571`); one-shot `O_NOFOLLOW` opens
(`src/attach/identity_iter/probe.rs:41,79`,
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
at `src/discovery/scan/cache.rs:26`).

Deliberately not scanned: sibling shared crates under
`crates/shared/**` other than this crate (they carry their own
inventories), non-Rust files, orchestration types
(`MappedOpenError`/`RootedOpenFailure`), plain `File::open`/`read`
call sites (not safe-opens; a future clippy lane owns those), and the
same-name process-tracker `identify`.
