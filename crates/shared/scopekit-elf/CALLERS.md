<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-elf`

Base: `85a4fb307` (v0.7.2 code). "This job" is the section 6.2 row:
ELF facts from a bounded reader — class, kind, interpreter, exported
symbols, file offsets, build-id, needed libraries, loader symbol —
ported from `crates/manifest/src/elf.rs` (the whole module) plus the
in-`src/` ELF parsers: `read_elf_needed` (`src/discovery/elf_needed.rs`),
`read_bounded_interpreter` and `loader_state_address`
(`src/discovery/engine.rs`), `elf_may_export_entry_points`
(`src/fanotify.rs`), and `is_elf_launch` (`src/run.rs`).

Conventions: `P` = production, `T` = test. Line numbers are base
`85a4fb307`. "Shape" is what the switch-over needs:

- `same`: import swap only; identical call, identical outcomes.
- `typed`: mechanical `String` → `ElfError`/`NeededError` adaptation
  (`reason()` is byte-identical to the old `String`); same control flow.
- `composed`: the whole-file read moves to the byte owner
  (`scopekit-heldfile`) and the parse stays here
  (`ElfSnapshot::from_vec` + query); two calls, same behavior.
- `different`: signature change noted in the row (caller-supplied
  presence names, injected limits, typed predicates).

All `P` rows are served by exactly one API item each; §6 maps every
public item back to its callers, and §7 lists what the later
switch-over changes per call site.

## 0. Method

Inventory greps (every hit below classified; noise documented in §5):

```sh
grep -rn "ElfSnapshot\|ElfAbi\|read_export_facts\|needed_libraries\|table_bounds\|classified_object\|symbol_file_offset\|entry_file_offset\|read_table_bounds\|is_table_cap_reason\|is_format_refusal_reason\|is_gate_refusal_reason\|RawScanElfFacts\|read_raw_scan_facts\|SymbolFact\|MAX_PROGRAM_TABLE_BYTES\|MAX_SECTION_TABLE_BYTES\|table_bounds_from_header\|exports_matching\|function_starts\|loader_elf_facts\|read_bounded_interpreter" src/ crates/ --include="*.rs"
grep -rn "loader_elf_facts\|read_bounded_interpreter\|function_starts_in_object\|needed_libraries_in_object\|defined_symbol\|is_executable_offset\|raw_scan_facts\|read_with_reader\|ExportWalk\|ElfTableBounds\|elf_needed\|ElfNeeded\|read_elf_needed" src/ crates/ --include="*.rs"
grep -rn "\.interpreter()\|build_id()\|check_elf_provider\|elf_may_export\|fixture_symbol_file_offset\|is_elf_launch\|function_starts_for" src/ crates/ --include="*.rs"
grep -rn 'x7fELF\|e_phoff\|e_shoff\|sh_addr\|st_value\|p_vaddr\|PT_LOAD\|PT_DYNAMIC\|SHT_DYNSYM\|DT_SONAME\|DT_STRTAB\|DT_STRSZ\|DT_NEEDED\|PT_INTERP\|ET_DYN\|EI_CLASS' src/ crates/ --include="*.rs"
```

## 1. Production callers of the manifest ELF API

Each row names the in-tree item and the ported item that serves it.

### `ElfSnapshot::read` → `ElfSnapshot::from_vec` (shape `composed`)

The whole-file read moves to the byte owner; the parse stays here.

| Site | Enclosing function | What it needs |
|---|---|---|
| `src/run.rs:351` | `PreparedExecutable::resolve` | Snapshot of the launch binary; any error declines preparation (`Ok(None)`) |
| `src/run.rs:367` | `PreparedExecutable::resolve` | Snapshot of the interpreter file; same decline |
| `src/run.rs:528` | `classify_launch_file` | `Ok(_) → LaunchKind::Elf`; `Err(error)` text feeds the refusal message |
| `src/doctor.rs:1370` | `loader_sample_at` | Snapshot of `exe`; any error yields `None` (no loader to assess) |
| `src/doctor.rs:1380` | `loader_sample_at` | Snapshot of the bound loader; any error yields the unbound triple |

### `ElfSnapshot::read_with_reader` → `from_vec` (shape `composed`)

| Site | Enclosing function | What it needs |
|---|---|---|
| `src/discovery/scan.rs:283` | `read_elf_snapshot_with` | Budget-checked chunked reads (deadline, `allowed_io`, `record_window_io`) through the reader closure; the adapter stays in scan, the bytes feed `from_vec` |

### Snapshot queries (shapes `same`/`typed`)

| Site | Item | Enclosing function | What it needs | Shape |
|---|---|---|---|---|
| `src/discovery/scan.rs:327` | `abi`, `exports_matching` | `read_retained_export_facts_budgeted` (cfg test) | `(abi, exports)` off the retained snapshot | `same`/`typed` |
| `src/discovery/scan.rs:382` | `table_bounds().table_entries()` | `read_raw_scan_facts_budgeted` | Pre-parse entry charge before the raw-scan parse | `same` |
| `src/discovery/scan.rs:386` | `raw_scan_facts` | `read_raw_scan_facts_budgeted` | Retained-path raw-scan facts | `different` (gains `presence`) |
| `src/run.rs:355` | `interpreter` | `PreparedExecutable::resolve` | `None` → decline; bytes → absolute-path check | `same` |
| `src/run.rs:375` | `abi` | `PreparedExecutable::resolve` | Interpreter ABI must equal executable ABI | `same` |
| `src/doctor.rs:1373` | `interpreter` | `loader_sample_at` | `None` → no loader; bytes → loader open path | `same` |
| `src/doctor.rs:1384` | `defined_symbol`, `is_executable_offset` | `loader_sample_at` | Executable `_dl_debug_state` hook bit | `typed` |
| `src/doctor.rs:1389` | `abi` | `loader_sample_at` | `Lp64 → 28`, `Ilp32 → 16` state bytes | `same` |
| `src/doctor.rs:1393` | `defined_symbol_virtual_address` | `loader_sample_at` | `_r_debug` state bit (maps to `loader_state_address`) | `different` (folds into one call) |
| `src/discovery/engine.rs:9209` | `defined_symbol_virtual_address` | broad fixed-family sweep | `p11scope_fixed` pool address or silence | `typed` |
| `src/discovery/engine.rs:14848` | `defined_symbol`, `is_executable_offset` | `loader_elf_facts` | Executable `_dl_debug_state` hook kept in `LoaderElfFacts` | `typed` |
| `src/discovery/engine.rs:30368` | `defined_symbol`, `is_executable_offset` | seed collection | `C_GetFunctionList` seed hook or `PARTIAL` | `typed` |
| `src/discovery/engine.rs:30398` | `defined_symbol`, `is_executable_offset` | actionable exports | Per-name hook or `PARTIAL` | `typed` |
| `src/discovery/engine.rs:31927` | `defined_symbol`, `is_executable_offset` | owned loader prearm | Executable `_dl_debug_state` or `Unavailable` | `typed` |

### Demand-paged and file queries

| Site | Item | Enclosing function | What it needs | Shape |
|---|---|---|---|---|
| `src/discovery/scan.rs:412` | `read_table_bounds` | `read_raw_scan_facts_budgeted` | Header probe + probe-byte charge before any mapping | `typed` |
| `src/discovery/scan.rs:424` | `span_refusal` | `read_raw_scan_facts_budgeted` | Whole-window span refusal against the policy window | `typed` (`Option<ElfError>`) |
| `src/discovery/scan.rs:437` | `read_raw_scan_facts_bounded` | `read_raw_scan_facts_budgeted` | Demand-paged facts under `u64::MAX` | `different` (gains `presence`) |
| `src/discovery/scan.rs:8050` | `is_gate_refusal_reason` | export-facts cache | Cacheable-per-identity test on the refusal | `different` (typed `is_gate_refusal`) |
| `crates/discover/src/discover.rs:116` | `needed_libraries` | `preload_sibling_dependencies` | `let Ok(needed) … else continue` per candidate file | `same` (works with any error type) |
| `src/doctor.rs:1499` | `symbol_file_offset` | `self_probe_anchor` | `getpid` offset in own libc | `composed` |
| `src/doctor.rs:1612` | `exports_matching` (free) | executable-identity provider count | Non-empty exports check | `composed` |

### Frozen public API with no production caller (kept for contract parity)

| Item | In-tree users | Served by |
|---|---|---|
| `read_export_facts` | cfg(test) wrapper `scan.rs:338`, `engine_tests.rs:51168`, manifest tests | `same` signature, `typed` error |
| `read_export_facts_bounded` | manifest tests only | `same` signature, `typed` error |
| `entry_file_offset` | manifest tests only | `composed` (`from_vec` + `entry_file_offset`) |
| `table_bounds_from_header` | manifest tests + in-crate gate use | `same` position, `typed` error |
| `is_table_cap_reason` | manifest tests only | `different` (`ElfError::is_table_cap`) |
| `is_format_refusal_reason` | no callers (via `is_gate_refusal_reason`) | `different` (`ElfError::is_format_refusal`) |
| `classified_object` | in-crate use only | private; public entry is `ValidatedObject::parse` |
| `MAX_PROGRAM_TABLE_BYTES`, `MAX_SECTION_TABLE_BYTES` | no external callers | `same` values, still `pub` |

### Manifest-internal consumers (served at the manifest switch-over)

| Site | Items | What it needs | Shape |
|---|---|---|---|
| `crates/manifest/src/identity.rs:300` | `classified_validated_object` | The shared validated parse behind inspection | `different` (`ValidatedObject::parse`) |
| `crates/manifest/src/identity.rs:305` | `object.build_id()` | GNU build-id (notes and program headers alike) | `different` (`ValidatedObject::build_id`) |
| `crates/manifest/src/identity.rs:332` | `ExportWalk::default`, `exports_matching_in_object` | Walks skipped when `wanted` is empty | `different` (`export_walk(wanted, presence)`) |
| `crates/manifest/src/identity.rs:336` | `function_starts_in_object` | Sorted deduped function-start offsets | `different` (`function_starts()`) |
| `crates/manifest/src/elf.rs:1704` | `needed_libraries_in_object` | In-crate use behind `needed_libraries` | stays in-crate |

## 2. Production `src/` ELF parsers ported here

| Site | In-tree item | What it needs | Served by | Shape |
|---|---|---|---|---|
| `src/discovery/elf_needed.rs:408,799,867` | `read_elf_needed(file, charge, capture_base)` + `ElfNeeded` + `ElfReadFailure` | Bounded `DT_NEEDED`/`DT_SONAME` spans charged to analysis + capture budgets; `Malformed`/`OverBudget`/`NameTooLong` | `read_needed(file, charge, capture_base, limits)` + `NeededFacts` + `NeededError` + `NeededLimits` | `different` (limits injected; `HINT_*` policy consts stay in the app) |
| `src/discovery/engine.rs:19519` | `read_bounded_interpreter(&executable, size)` | `(Option<PathBuf>, ElfAbi)` under the retained-executable rules (canonical layout, absolute path) | `read_bounded_interpreter` | `typed` |
| `src/discovery/engine.rs:14851,31936` | `loader_state_address(&snapshot)` | `_r_debug` + ABI offset, overflow-checked | `ElfSnapshot::loader_state_address` | `same` behavior, method shape |
| `src/fanotify.rs:296` | `elf_may_export_entry_points(file)` | Certain-negative strtab prefilter; doubts fall through | `may_export_names(file, names)` | `different` (names injected; the entry-point vocabulary stays in the app) |
| `src/run.rs:520` | `is_elf_launch(file)` | 20-byte structural sniff past the launch cap | `is_conventional_elf` | `same` |

## 3. Production type threaders (import swap at the switch-over)

These sites store, pass or compare `ElfAbi`/`SymbolFact`/facts without
parsing bytes. No logic changes; the `use` lines move.

| File | Sites | What it threads |
|---|---|---|
| `src/attach.rs:36,3156-11195` | `target_abi` params, `BTreeMap<u32, (PathBuf, ElfAbi)>` targets, `abi_for` closures, `Lp64` gates (`:3167,:4706,:5688`) | Attach-target ABIs end to end |
| `src/attach/counter_banks.rs:1565,1595,1651,2179` | `abi_for(..) != Some(Lp64)` gates | Counter attach restricted to Lp64 |
| `src/attach/global_retirement.rs:176` | `abi_for(..) == Some(retired.target.abi)` | Retirement ABI match |
| `src/attach/inventory/activation.rs:20,47,128,501-504` | `abi` field, `object_abi`, `p11_*_entry_{lp64,ia32}` selection | Per-object ABI + entry program |
| `src/attach/inventory/capture.rs:2879-2898` | `entry_program`, `info_entry_program`, `entry_program_for` | ABI → BPF entry program name |
| `src/discovery/identity.rs:23,685-748,778,859-908,1021` | Pin `abi`/`function_starts`/`exports` fields, `abi()`, executable-offset filtering | Pinned-object ELF facts |
| `src/discovery/loader.rs:8,110` | `hook: SymbolFact` field | Loader hook record |
| `src/discovery/loader_lifetime.rs:25,153-154` | `hook: SymbolFact`, `abi: ElfAbi` fields | Loader context record |
| `src/discovery/inventory_attach_set.rs:51,164` | `abi: ElfAbi` field | Attach-set verdict record |
| `src/discovery/scan.rs:35,253-258,1876-1898` | `target_layout`, `LoaderFactsKey`, `LoaderElfFacts { abi, hook, state_address }`, `ElfExportFacts` | Scan-side ELF records |
| `src/discovery/engine.rs:89,14805,14829,31558` | `loader_state_address`, `loader_elf_facts` key/cache, ABI equality gates | Loader facts plumbing |
| `src/run.rs:308` | `PreparedExecutable.abi` | Launch ABI record |
| `src/discovery/elf_needed.rs:983-995` | `ElfNeeded`, `ElfReadFailure` (ported, §2) | Needed-facts records |

## 4. Test-only users (import swap; behavior already covered here)

`ElfSnapshot::read`, `defined_symbol`, `is_executable_offset`,
`exports_matching`, `ElfAbi`/`SymbolFact` literals in:
`src/attach.rs` (tests mod `:24889,:24957,:25546,:25625` + `ElfAbi`
literals `:13624-13739`),
`src/attach/async_value_flags_tests.rs`,
`src/attach/instance_tests.rs`,
`src/attach/lifecycle_tests.rs` (+`exec_tests.rs`),
`src/attach/inventory/activation/tests.rs` +
`privileged_tests.rs` (`inspect_file` + snapshot + `defined_symbol`
alias pairs),
`src/attach/inventory/capture/tests.rs` + `privileged_tests.rs`,
`src/attach/native_retirement_fixture.rs` (cfg(test) module:
`inspect_file` + `exports_matching` assertions),
`src/attach/image_bank_proof.rs` (cfg(test) module:
`fixture_symbol_file_offset`, a readelf-shaped symtab helper used at
`:1706,:1797,:1881,:5652,5693`),
`src/discovery/engine_tests.rs`, `engine_counter_tests.rs`,
`export_linkage_tests.rs` (`exports_matching` ×5),
`publication_tests.rs`, `pressure_native_tests.rs`,
`carried_fix3_tests.rs`, `async_global_tests.rs`,
`src/discovery/scan.rs` tests, `src/discovery/elf_needed.rs` tests
(30 `elf_needed_*` cases over `read_elf_needed`),
`src/discovery/identity.rs` tests (`for_test`, `:3099,:11847`),
`src/fanotify.rs` tests (`prove_with_loader` `:2704`,
`check_elf_provider` `:3545-3642`),
`src/run.rs` tests (`classify_launch_file` `:22752`,
`is_elf_launch` sniff vectors),
`src/doctor.rs` tests (static-ELF fixture `:4892-4931`,
`interpreter() == None` `:4941`),
`src/metrics/counter_reader.rs` tests (`:2857,:4274,:5053`),
`src/metrics/counter_projection.rs`, `src/metrics.rs`,
`src/inspect.rs`, `src/plan.rs`, `src/render.rs`,
`src/inventory/*tests*.rs` + `present/reload_disclosure_*` tests
(`decoder_abi`/`abi` literals),
`crates/manifest/tests/elf.rs` (~50 cases, mirrored in §8),
`crates/manifest/tests/identity.rs` (`:272-284` export oracle).

## 5. Out of scope (grep hits that are not this job)

| Hit | Why it stays out |
|---|---|
| `crates/ebpf/src/image_bank_proof.rs`, `crates/ebpf/src/main.rs` (`bp_vaddr`) | BPF/kernel side, separate workspace; `bp_vaddr` is a probe address, not ELF parsing |
| `crates/ebpf-common/src/lib.rs` (image-identity words) | Wire layouts, not parsing |
| `crates/manifest/src/validate.rs:46` (`invalid GNU build-id`) | Manifest schema text validation (P tier), not byte parsing |
| `build_id` fields (`caller_registry.rs`, `identity.rs`, `engine.rs` rows) | `Option<String>` payload threading + rendering, not parsing |
| `src/discovery/caller_registry.rs:445` `read_exe_identity` | `/proc/<pid>/exe` metadata + link text (identity job), no ELF bytes |
| `run.rs:22623`, `engine.rs:31880` `prepared_executable.interpreter()` | `PreparedExecutable` field accessor (app type), not the ELF parse |
| `src/fanotify.rs:254` `check_elf_provider` | cfg(test) wrapper over `prove_with_loader`; served via §2 |
| `src/fanotify.rs:312` `exports_entry_point` | PKCS#11 entry-point predicate (names stay in the app); orchestration stays |
| `src/fanotify.rs:270` `prove_with_loader` body | Metadata/type gate, `O_NONBLOCK` fcntl, 64-byte magic pread: drain policy, stays; calls §2 + manifest inspect |
| `crates/discover/src/discover.rs:42-110` sibling policy | `is_bare_library_name`, `sibling_is_usable`, fixpoint preload loop: loader policy, stays; calls §1 |
| `src/discovery/elf_needed.rs` analysis | `ExtensiveState`, `StaticHint`, `WalkProof`, resolution, verdicts: hint policy, stays; calls §2 |
| `src/discovery/engine.rs:14825` `loader_elf_facts` body | Pin-keyed cache + `CaptureWorkBudget` + pin discipline: policy, stays; calls §1–§2 |
| `src/discovery/scan.rs:272` budget adapter | Deadline/`allowed_io`/window charging adapter: policy, stays; feeds §1 |
| `src/discovery/scan.rs:8042` facts cache | Pin-bracketed facts/refusal cache: policy, stays; uses §1 predicates |
| `crates/manifest/src/identity.rs` inspect policy | Digest streaming, `ObjectIdentity` kinds, notes, `hex`, opens: manifest/heldfile jobs; calls §1 at its switch-over |
| `is_script_launch`, `LaunchKind`, `FileIdentity` (`run.rs`) | Shebang sniff + launch policy, not ELF |
| `read_object_bytes(_with)` (`manifest/src/identity.rs`) | Whole-file read core: `scopekit-heldfile` owns it (sibling lane) |
| `hex` (`manifest/src/identity.rs`) | Heldfile's `hex` (sibling lane) |
| `e_type`/`REL`/`CORE` comments, `ET_DYN` mentions in docs | Comments only |
| `native_retirement_fixture.rs:971`, `doctor.rs:4906`, `inventory_coordinator.rs:25566`, `run.rs:19263-32389` byte builders | Test fixture ELF *writers*, not parsers |

## 6. API coverage (every public item has a caller)

| Public item | Serves |
|---|---|
| `ElfSnapshot::from_vec` | §1 `read`/`read_with_reader` sites via `composed`; §4 tests |
| `ElfSnapshot::{abi, table_bounds, interpreter, defined_symbol, defined_symbol_virtual_address, is_executable_offset, exports_matching}` | §1 query table, 1:1 |
| `ElfSnapshot::raw_scan_facts` | `scan.rs:386` + `scan.rs:437` path |
| `ElfSnapshot::loader_state_address` | `engine.rs:14851,31936`, `doctor.rs:1393` |
| `read_table_bounds(_with)` | `scan.rs:412` (+ probe-byte charging) |
| `table_bounds_from_header` | Gate core + manifest tests; `ElfTableBounds::{table_bytes, table_entries, span_refusal}` → `scan.rs:382,424,428-434` |
| `MAX_PROGRAM_TABLE_BYTES`, `MAX_SECTION_TABLE_BYTES` | Contract bounds (no external caller; pinned by tests) |
| `read_export_facts(_bounded)` | Frozen API (§1); demand-paged path |
| `read_raw_scan_facts_bounded` | `scan.rs:437` |
| `needed_libraries` | `discover.rs:116` |
| `ValidatedObject::{parse, abi, executable_ranges, export_walk, function_starts, needed_libraries, build_id}` | Manifest inspect (`identity.rs:300-336`) |
| `ExportWalk`, `RawScanElfFacts`, `ElfAbi`, `SymbolFact`, `ElfTableBounds` | §1 + §3 record types |
| `ElfError::{reason, is_table_cap, is_format_refusal, is_gate_refusal}` | `scan.rs:8050` + every `typed` site |
| `read_needed`, `NeededFacts`, `NeededError`, `NeededLimits` | `elf_needed.rs:408,799,867` |
| `read_bounded_interpreter` | `engine.rs:19519` |
| `may_export_names` | `fanotify.rs:296` |
| `is_conventional_elf` | `run.rs:520` |

## 7. What the later switch-over needs per call site

- §1 `composed` rows: replace `ElfSnapshot::read(file)` with
  `ElfSnapshot::from_vec(scopekit_heldfile::read_object_bytes(file)?)`;
  replace the `scan.rs:283` reader closure with the same budget adapter
  over heldfile's `read_object_bytes_with` (identical closure shape),
  then `from_vec`. `symbol_file_offset`/`entry_file_offset`/
  free-`exports_matching` become `from_vec` + the same-named query.
- §1 `different` rows: pass the observer's presence names
  (`C_GetInterface`, `C_GetInterfaceList`) to `raw_scan_facts` /
  `read_raw_scan_facts_bounded` / `export_walk`; replace
  `is_gate_refusal_reason(&reason)` with `error.is_gate_refusal()`
  (the budget wrapper returns `ElfError` there); replace the
  doctor `:1393` composition with `loader_state_address()`.
- §2 rows: `read_elf_needed` → `read_needed` with
  `NeededLimits { max_analysis_bytes: HINT_MAX_BYTES_PER_ANALYSIS,
  max_capture_bytes: HINT_MAX_BYTES_PER_CAPTURE, max_name_bytes:
  HINT_MAX_NEEDED_NAME_BYTES }` (consts stay in `elf_needed.rs`);
  `elf_may_export_entry_points(file)` →
  `may_export_names(file, &[b"C_GetFunctionList", b"C_GetInterface",
  b"C_GetInterfaceList"])`.
- §3 rows: import swap `p11scope_manifest::elf::…` →
  `scopekit_elf::…`; `LoaderElfFacts.hook/state_address` become
  `Result<_, ElfError>`.
- Manifest `identity.rs:300-336`: one `ValidatedObject::parse(&data)`
  replaces `classified_validated_object`; `build_id()` replaces
  `object.build_id()` (prefix `build-id read failed: ` on `Err`);
  `export_walk(wanted, PRESENCE)` replaces the walk (keeping the
  `wanted.is_empty()` skip at the call site); `function_starts()`
  replaces the proof walk. No behavior change: same parse, same walks.
- No caller needs a second copy: every `P` row maps to exactly one
  item above, and every public item maps back to at least one row.

## 8. Bounds, flags and refusals (mutation-kill index)

Every bound below has a killing test in `MUTATION.md` (name in
parentheses); the differential suites replay the in-tree edge corpus
(`crates/manifest/tests/elf.rs`, `elf_needed.rs` tests, fanotify/engine
sniff tests) against both implementations.

- `MAX_PROGRAM_TABLE_BYTES` = 64 KiB, `MAX_SECTION_TABLE_BYTES` = 1 MiB
  (at-cap parses, one-entry-over refuses, 32/64-bit, extended counts).
- Dynamic spans sized, never refused in-crate; `span_refusal` order
  (dynsym → dynstr → dynamic → total) against the caller window.
- `MAX_INTERPRETER_BYTES` = 4096 (snapshot) and the retained
  `2..=4096` length window (empty/relative/embedded-NUL/unterminated).
- `is_conventional_elf`: 20-byte short-read refusal, class/endianness/
  machine gates.
- `may_export_names`: REL/CORE negatives, `MAX_PHNUM`/`MAX_DYNAMIC`/
  `MAX_STRTAB` fall-throughs, delimiter rule (`NUL`/`@`/end).
- `NeededLimits`: analysis/capture/name caps, `phnum == 0` honest-empty,
  `PN_XNUM` malformed, strtab translation checks.
- Retained interpreter: class/machine/canonical-layout gates,
  `count == 0/0xffff`, 64 KiB table cap, out-of-bounds spans.
- `loader_state_address`: 24/12 offsets, `+4` size, `u64` overflow.
- Getter/presence bit: ifunc/absolute presence without definition;
  `witness_fault` on unreadable names and untranslatable definitions.
- `is_gate_refusal`: every reason re-classified by the in-tree
  predicates over the full refusal corpus (both directions agree).

