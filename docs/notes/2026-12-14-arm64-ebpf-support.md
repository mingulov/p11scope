<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# ARM64 (aarch64) eBPF support

Investigation and design note for native aarch64 host support. The host
used for this work is Oracle Linux 10.2 on kernel 6.12 aarch64 (4 KiB
pages, kernel BTF present, `CONFIG_BPF_JIT_ALWAYS_ON=y`).

## Findings

The BPF target choice in `build.rs` is already endianness-derived
(`bpfel-unknown-none` for little-endian hosts), so the object format is
correct for aarch64. `aya-ebpf` 0.2.1 already implements per-architecture
`pt_regs` layouts (`regs[0..7]` on aarch64) keyed on its
`bpf_target_arch` cfg, which its build script derives from the build
host. The blockers were all in p11scope code around that machinery:

- BPF programs read x86 `pt_regs` fields directly (`cs` for layout
  detection, `rsp`/`rip` in seven places) and encode the SysV
  register/stack argument split (arg 6 on the stack, arg 7 result
  pointer at `SP+16`). On aarch64 these fields do not exist and the
  AAPCS64 split differs (args 0-7 in registers, stack from arg 8 at
  `SP+0`). The KEM adapter's arg-7 stack-cell read has the same flaw.
- `bpf_target_arch` was never passed to p11scope's own BPF crates, so
  cross-builds (x86 host, aarch64 target) would have bound x86
  register layouts under an aarch64 kernel.
- Userspace ELF admission refused `EM_AARCH64` (183) in four places:
  manifest classification, `eh_frame_hdr` address width, discovery
  process-table layout, and the retained-executable reader.
- `src/semantics_edge/resources.rs` refused every non-x86_64 target at
  compile time.
- The uretprobe hazard self-probe knew only the x86-64 audit token, so
  every live capture failed closed with `KernelVerdict::Unknown` on
  aarch64. (`__NR_uretprobe` is 335 on x86-64 only; there is no
  uretprobe syscall on aarch64 — asm-generic reserves 295-402
  unassigned and the arm64 trampoline is breakpoint-based — so the
  aarch64 filter names an intentionally unallocated sentinel and
  the `Clean` verdict rests on the absent mechanism.)
- The discover helper's seccomp fence used literal x86-64 syscall
  numbers and refused other architectures outright.
- The identity-iterator arena hard-coded a 4 KiB page granule on both
  the userspace and BPF sides; 16 KiB/64 KiB kernels break slot
  mapping. Other identity proofs already query `sysconf(_SC_PAGESIZE)`.

Intentional and unchanged: the terminal drain proof stays unproven on
arm64 (owner ruling B in `src/render/verdict.rs`); captures report
`settlement: unproven` honestly there.

## Design

Preserve x86_64 behavior byte-for-byte where possible; add aarch64 as a
second cfg branch at each seam:

1. `build.rs` derives the BPF architecture from
   `CARGO_CFG_TARGET_ARCH` (the observer target, not the build host).
   Only an aarch64 observer target gets `--cfg bpf_target_arch="aarch64"`
   plus `AYA_BPF_TARGET_ARCH` (cross-builds from an x86 host therefore
   bind aarch64 register layouts explicitly); an x86-64 target keeps
   the exact base invocation, so its fingerprints and code are
   unchanged.
2. BPF programs: `probe_layout` returns LP64 unconditionally on
   aarch64 (no 32-bit compat lane is admitted there; ia32 entry
   programs refuse through the existing declared-layout check).
   `arg_u64` keeps explicit cases 0..=6 on both architectures
   (privacy allowlist v1): registers 0..=5 common, arg 6 register
   on aarch64 / stack on SysV, arguments 8+ refused (no modeled
   descriptor). The arg-7 result value comes from `x7` through a
   dedicated retention helper (`arg7_register_value`, never an
   `arg_u64` case) and the KEM adapter input, instead of a
   stack-cell read. The x86 bodies are whole-function cfg splits
   with base-verbatim text so x86 codegen is unchanged.
3. Userspace: admit `EM_AARCH64` as LP64 alongside `EM_X86_64`; derive
   the `eh_frame` address width from the ELF class. Widen the
   `resources.rs` target guard to aarch64 (its layout asserts are
   LP64 facts revalidated by compilation). Give the uretprobe probe
   and the isolation seccomp fence per-architecture audit tokens and
   syscall tables (aarch64 numbers verified against the host's
   asm-generic headers; syscalls with no aarch64 existence are denied
   by an unreachable number and documented).
4. Arena pages: userspace derives the granule from
   `sysconf(_SC_PAGESIZE)` with stride `2 * granule`, resolved in
   the parent before any fork that maps pages. On aarch64 only,
   `validate_arena_config` refuses any shape other than exactly
   `arena_len == slots * anchor_stride()`, so the aarch64 BPF
   derivation (`arena_len / slots`) cannot mis-attribute a roomy
   reservation; the x86-64 validator accepts roomy shapes exactly
   as at base (its BPF object keeps the compile-time 8192/4096
   constants, build define gate in `build_identity_object`, and
   every production config is exact-fit by construction). No wire
   layout changes.
5. Tests and tooling: widen x86-only test gates that are
   architecture-parameterizable (pidfd denial), add aarch64 SoftHSM
   probe paths, teach the live-evidence checker `EM_AARCH64`, and add
   aarch64 triples to the cargo-deny graphs.

## Site table (review fix round)

Each repeated architecture class, its guard, and the test that fails
if the guard is removed. Mutation sweeps: the derived-geometry
harness kills each guard disjunct individually (divisibility,
power-of-two, odd stride, page floor; the zero-slots mutant aborts
in division), and the per-body argument pin kills single-body
register mutations on either architecture plus a flipped aarch64
layout arm. The earlier fix-round sweep (validator exactness,
header stride pin, constant page geometry, aarch64 KEM retention,
uretprobe number pin, pre-fork granule pin) stands. The fix3 sweep
adds one killed mutant per newly sliced body (ret-probe layout,
`pc` read, `entry_ip`, arg-7 dispatch, loader fallback, early
wildcard, arg-8 arm, arg-7 `None` return, swapped reader index,
calibration literal length) plus the two object-level
evidence-atomic removals — each shown red against its named test.

| Class | Site | Guard | Killing test |
|---|---|---|---|
| Register/stack args | `arg_u64` x86/aarch64 bodies (`crates/ebpf/src/main.rs`) | Whole-function cfg split; cases 0..=6 only; aarch64 cases call per-register fixed-offset noinline subprograms (`p11_aarch64_arg_registerN`), never an inlined `ctx.arg` switch (its merged tail dereferences a modified ctx pointer and the verifier refuses the detailed object) | `tests::bpf_arg_mapping_matches_allowlist_cases` (ebpf-common; exact ordered arm sequence per body — duplicate/early-wildcard/arg-8 mutants killed — plus the per-register invocation matrix); ARM-host doctor/run load |
| Register/stack args | `arg7_register_value` + KEM adapter `Some` arm (`crates/ebpf/src/main.rs`, `object_flow.rs`) | x7 retention, no target read | `kem_entry_retains_arg7_register_without_target_read` (aarch64-cfg host build; the shared crate's build script names the cfg for aarch64 hosts) plus the default-gate source pins `tests::bpf_layout_and_arg7_helpers_pinned_per_arch` and the exact-body assert in `tests::bpf_arg_mapping_matches_allowlist_cases` |
| Register/stack args | `object_entry_results` arg-7 branch | SysV stack cell / aarch64 x7 split | `tests::bpf_layout_and_arg7_helpers_pinned_per_arch` (dispatch arms sliced: aarch64 delegates to `result_arg7_value`, SysV keeps the stack-cell read; constant-0 substitution killed); x86 object code-section identity (below) |
| Register/stack args | `probe_layout` / `ret_probe_layout` | LP64-only aarch64 arm; ia32 refuses via declared-layout check | `tests::bpf_layout_and_arg7_helpers_pinned_per_arch` (both aarch64 `Some(Lp64)` bodies and both SysV `cs` reads sliced independently); manifest admission tests |
| Register/stack args | `regs_stack_pointer` / `regs_instruction_pointer`, `loader_runtime_ip`, `entry_ip` (`crates/ebpf/src/main.rs`) | aarch64 reads `sp`/`pc`; SysV reads `rsp`/`rip` directly (base text) at the same sites | `tests::bpf_layout_and_arg7_helpers_pinned_per_arch` (each body/arm sliced; `.pc`→`.sp`, constant-0 `entry_ip`, and rip-in-aarch64-arm mutants killed) |
| ABI refusal evidence | `bump_evidence(EVIDENCE_ABI_REFUSALS)` on declared-layout refusal (`crates/ebpf/src/inventory.rs`) | The refusal is visible in the EVIDENCE map, not silent | `test_inventory_caller_object.py` (aarch64 ia32 case asserts `EVIDENCE[8] == 1` behaviorally; atomic-removal object mutant red) and `test_inventory_object.py` (single EVIDENCE atomic on the refusing root); detailed/journal entry-object roots remain under the loud-failing entry-object non-goal below |
| Syscall numbers | `NR_URETPROBE` (`src/uretprobe_hazard.rs`) | 335 x86 sentinel; unallocated on aarch64, documented absent mechanism | `the_uretprobe_deny_number_is_pinned_per_arch` |
| Syscall numbers | Discover seccomp tables (`crates/discover/src/isolation.rs`) | Per-arch constants; absent syscalls deny by unreachable number | Filter-evaluation tests vs libc constants |
| Syscall numbers | Audit tokens (`AUDIT_ARCH_NATIVE` sites) | Per-arch token constants | Seccomp structure tests; uretprobe tokens pinned in `the_uretprobe_deny_number_is_pinned_per_arch` |
| Struct layouts | ELF admission (`crates/manifest/src/elf.rs`), `eh_frame` width | (64, X86_64\|Aarch64) LP64 only; class-derived width | Synthetic EM_AARCH64 + foreign-arch refusal tests |
| Native launch admission | `src/run/launch_exec.rs` (`classify_launch_file`, `is_elf_launch`) | Host-native machine set only (x86-64: EM_386+EM_X86_64; aarch64: EM_AARCH64); foreign ELF refused typed in both paths | `foreign_arch_launch_refuses_typed_both_paths` (both directions across builds; widening mutant killed) |
| Syscall numbers | pidfd denial filter (`src/process.rs`, test helper) | Native audit token per arch | `pidfd_denial` behavioral tests (both arches) |
| Register/stack args | Image-bank observed IP (`crates/ebpf/src/image_bank_proof.rs`) | SysV direct `rip` read (base text); aarch64 `pc` via helper | `tests::bpf_layout_and_arg7_helpers_pinned_per_arch` (bank ip arms); aarch64 BPF compile on the ARM host |
| Struct layouts | `IdentityConfig` / record ABI (`vma_identity.h` ↔ `records.rs`) | Size/offset pins, header decimal pins (8192/4096) | `c_header_records_match` |
| Page size | Arena validator (`validate_arena_config`) | Exact `slots * anchor_stride()` for slots > 0 on aarch64 only (derived BPF geometry); roomy validates on x86-64 (base behavior, compile-time geometry) | `validate_arena_config_rejects_nonsense` (per-arch roomy/doubled expectations) |
| Page size | Identity BPF derivation (`vma_identity.c`, aarch64 define) | Divisibility, page floor, power-of-two and odd-stride guards → BAD_SHAPE, each isolated by its own scenario shape | Derived harness scenarios (`anchor_host_harness_derived_stride_behavior`; mutation sweep kills each disjunct) |
| Page size | Identity BPF constants (x86) | Compile-time 8192/4096; no runtime division | Harness constant scenarios + x86 object identity |
| Page size | Probe child mapping (`probe.rs`) | Granule resolved pre-fork, passed as a plain local and used as the child mmap length | `probe_child_uses_prefork_granule` |
| Page size | Instance/prearm calibration, unbound-exe mapping | Shared `sysconf` granule rule (≥4096, power of two) | `calibration_sites_use_kernel_granule_not_literal` (source pin); calibration cells (live) |
| HashMap geometry | `HASHMAP_CONTROL_GROUP_WIDTH` (`src/semantics_edge/resources.rs:147`), consumed in `promotion/capacity.rs:32` and `joint_grant_storage.rs:127` | Mirrors std hashbrown group selection per target (SSE2 16 on x86-64; NEON/generic-64 8 on aarch64); identical value on x86-64 | `promotion_capacity_actual_initial_map_layouts`, `promotion_capacity_actual_supported_history_map_layout`, `promotion_capacity_actual_admission_types_reserve_before_allocating`, `joint_grant_table_envelope_covers_actual_capacity_transitions` (exact-byte allocator probes; wrong width killed on either arch) |
| HeldIo fixture ranges | Scripted scan prefix range, single- and double-mapped arms (`semantic_validation.rs:431,437`) | Non-executable prefix emitted only when the executable segment starts past file offset 0; x86 ranges byte-identical | `joint_machine_absence_before_appearance_publishes_first_joint` and the joint-machine one-original-incarnation asserts (empty-range mutant mints 2 partitions on aarch64 offset-0 layouts) |
| Seed-table lookup | Four helper copies (`engine_tests.rs:29611, 96895, 97232, 97420`) | Address resolves only through a readable mapping (`permissions[0] == b'r'`), matching production; x86 resolves to the same mapping | `complete_initial_arming_closed_universe_admits_no_foreign_slot` (+2 siblings), `exhausted_selection_authority_keeps_a_readable_opaque_table_count_only` (guard-VMA-first mutant unreadable → 0 slots) |
| Custody line pins | `sleep_spawns_hold_a_guard_or_exemption` tables (`engine_tests.rs` custody/audit section, 75 pinned rows) | Exact `splits`/`transfer_defs` (file, line, column, token) pins; `SPLIT_GUARDS` rows are window searches (guard within N lines) whose exactness comes from the companion `splits` pin; a row shifted beyond its window fails loudly and blesses nothing | The custody test itself (off-by-one line/column/token mutants killed; `transfer_defs` exact-pin +1 killed, `SPLIT_GUARDS` window kills beyond the window; see fix-round report) |
| BPF reader admission | Map-definitions checker `inspect` arch allowance (`scripts/check-bpf-map-defs.py`) | `AARCH64_ARG_REGISTER_HELPERS` admitted only when `bpf_target_arch(elf) == "aarch64"`; an x86 object carrying an aarch64 reader is refused | `MapDefsTests.test_aarch64_reader_refused_in_x86_object`, driven by `tests/bpf_map_contracts.rs` (14-case pin); unconditional-admission mutant killed |
| RX-resident data gap | `rx_segment_proof` and `rx_data_ranges` (`crates/manifest/src/elf.rs`), carried on `ElfExportFacts` (retained bytes charged) and `ScannedModule` through merge/copy/restore; ranges examined by `rx_range_coverage` + `examine_rx_data_ranges`, the result staged as `rx_examined` on the decode cursor (whose fingerprint includes the RX mappings) and consumed at every scan row site, the replay and the render backstop (`src/discovery/scan/bracket.rs`, `src/discovery/scan/cache.rs`, `src/discovery/engine/scan_orch.rs`) | Data section or data header (incl. RELRO) inside executable file bytes is examined per byte range with the mapping reader; any byte not examined (unmapped, short, stopped, poisoned or unevaluated beside it) files the named not-scanned gap (`RX_RESIDENT_DATA_MARKER`) whatever tables decoded; sectionless or unevaluated RX fails closed to a second named gap (`RX_UNPROVEN_SEGMENT_MARKER`); only proven code-only or fully examined RX verifies absent, on any architecture | `executable_segment_holding_rodata_is_detected` (nine layouts incl. RELRO twins and unknown shapes) + `executable_segment_detector_agrees_with_a_toolchain_layout`, `rx_resident_rodata_files_a_coverage_gap_not_verified_absence` + `separate_rodata_keeps_verified_absence` + `rx_resident_rodata_with_decoded_table_still_files_the_gap` + backstop/merge twins; 8-mutant sweep killed (see fix-round report) |

x86 parity proof (same-path sequential builds at `66ca0b36a` and
`9a0e0bb4f`; section comparison excluding debug/BTF/
relocation/symbol sections): all ten objects' code sections
byte-identical — counts/latency/timestamps bank-growth-v2, journal-v1,
detailed, identity, inventory, inventory-callers, member-stop,
prearm-witness. The measured comparison at `9a0e0bb4f` covers every
edit through that commit. Shared-crate BPF-object inputs touched
afterward are `crates/ebpf-common/src/lib.rs` and
`crates/ebpf-common/src/object_flow.rs` plus the new
`crates/ebpf-common/build.rs`: every later edit to the two source
files is confined to `#[cfg(test)]` modules (`lib.rs:2240`,
`object_flow.rs:2038`), and `build.rs` emits no cfg on x86-64 or
`bpfel`, so none of them compiles into the x86-64/`bpfel` objects.
The later reader commits (`3cbd55251`, `a6f84ef1c`, `2ddbf559f`)
add only `#[cfg(bpf_target_arch = "aarch64")]` items and a macro
definition whose invocations expand to such cfg'd items, so the
cfg-stripped x86-64 code items are unchanged; parity at the fix3
tip therefore follows by cfg construction, backed by the tip
four-kernel load matrix within the checked-in verifier budgets.
Cross-path builds are not used for this proof: the journal object's
block placement is crate-fingerprint sensitive, and identical
sources at different paths legitimately differ there.

## Non-goals and follow-ups

- Release artifacts (tarballs/RPM, `scripts/build-release.sh` matrix)
  stay x86_64-only; native source builds are the supported ARM64 lane.
- 32-bit ARM compat (`EM_ARM`) admission: refused, as before for
  foreign architectures. Needs its own compat argument convention.
- 16 KiB/64 KiB page kernels: the arena geometry and the
  instance/prearm calibration mappings derive the granule instead of
  assuming 4 KiB, and the host harness exercises a simulated 16 KiB
  derived shape; only 4 KiB is live-verified on a real kernel.
- aarch64 `.rodata`-in-RX sweep coverage (preview limitation): the
  default aarch64 link places `.rodata` in the executable LOAD
  segment, and the discovery sweep scans only readable non-executable
  mappings (`src/discovery/scan/bracket.rs`, sweep filter on
  `permissions[2] != b'x'`). A provider whose function table is a
  `const` object in `.rodata` is therefore swept on x86-64 (separate
  read-only LOAD) and not swept on aarch64. Typical PKCS#11 pointer
  tables in `.data.rel.ro` (RELRO) are readable and non-executable on
  both architectures and are swept on aarch64 as on x86-64; the
  affected shape is specifically a const table merged into the RX
  LOAD. A second, related visibility difference comes from segment
  alignment: under the aarch64 64 KiB segment alignment more of a
  BSS-reserved table's tail can sit in file-backed pages than under
  x86-64 4 KiB alignment, so some tables are swept on aarch64 that
  x86-64 leaves in the anonymous tail (a superset, never a wrong
  attribution). For the `.rodata` subset the scan examines the
  described data: each section or data-header range inside an
  executable segment is read at its mapped addresses with the same
  bounded reader as other data mappings and decoded the same way
  (`src/discovery/scan/bracket.rs`), so a const table there is found.
  Only bytes it cannot examine keep the named not-scanned coverage
  gap (`RX_RESIDENT_DATA_MARKER`: "file-backed data inside an
  executable segment was not scanned",
  `src/discovery/scan/decode.rs`), whatever tables decoded, and the
  scan withholds its completed-scan status there: a described byte
  no readable executable mapping covers, a short read, a decode
  stop, an unreadable RX-overlapping claim beside the readable ones,
  or a file whose other executable bytes no section evaluated. A
  module whose executable bytes cannot be proven code-only and
  describe no readable data (sectionless or otherwise unevaluated
  contents) files a second named gap (`RX_UNPROVEN_SEGMENT_MARKER`)
  instead. Nothing is misattributed and no wrong table data is
  emitted. Verified absence covers only bytes proven code-only,
  described data actually examined, or bytes accepted by
  structural trust (controller ruling 12-16): a table placed inside
  an executable section or in linker padding is trusted as code and
  is not scanned — a truthful `.text` section can contain both code
  and data without lying about its flags, and undescribed padding is
  trusted as linker fill.
- Coarse-timestamp change detection (preview limitation, all
  architectures): identity pins judge `(ino, size, ctime)`
  (`src/discovery/identity.rs`) and the `elf_needed` verdict cache
  revalidates `(size, mtime, ctime)` snapshots
  (`src/discovery/elf_needed.rs`). On a filesystem whose timestamp
  quantum is coarse (measured ≈4 ms quanta on the ARM verification
  host's `$HOME` filesystem, where 20/20 immediate utime steps left
  ctime unchanged), a change that lands inside one quantum — content
  rewrite at the same size, or a metadata touch — is invisible to
  both mechanisms: a stale pin can read unchanged and a stale cached
  verdict can serve. This is pre-existing best-effort behavior
  (identity pins are explicitly not a security boundary), not
  aarch64-specific logic; it makes the four `discovery::identity`
  change-detection tests and the phase-dependent `elf_needed` /
  watched-file / learned-pin tests fail on premise on such hosts
  while the product judges exactly as documented.
- aarch64 naked-clone fixture workers in the sweep-attribution tests:
  the x86-64 workers stay x86-64-only and refuse honestly elsewhere.
- CI aarch64 jobs: the shared crate's build script now names
  `bpf_target_arch="aarch64"` for aarch64 host builds, so a native
  aarch64 test build compiles the aarch64 arms by default; adding
  runners is separate operational work.

## Verification

Development host: Oracle Linux 10.2, kernel
6.12.0-207.111.5.1.el10uek.aarch64 (4 KiB pages,
`CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y`), base commit
`66ca0b36a`. Commands run via `./scripts/cargo.sh` with a private
`TMPDIR` on disk (`mise` is not installed on this host; the wrapper
needs nothing from it).

Passed:

- `cargo +1.99.1 fmt --all`, `check --locked --workspace
  --all-targets`, and `clippy --locked --workspace --all-targets --
  -D warnings`, including the embedded BPF object built for
  `bpfel-unknown-none` with `bpf_target_arch="aarch64"`.
- `cargo test -p p11scope-manifest --features identify` (96 tests),
  including a synthetic `EM_AARCH64` classification case.
- `cargo test -p p11scope-discover`: library unit tests (85) pass,
  including the per-architecture seccomp filter evaluation against
  host-verified aarch64 syscall numbers.
- `python3 -I scripts/run-python-suites.py --check` (258 suites
  registered) and `test_bpf_noninterference.py` (104 tests) after
  teaching its fake-tool fixture the host triple.
- Live capture under `sudo`: `p11scope doctor` reports `capture
  available`; `p11scope run --pause auto -- pkcs11-tool --module
  /usr/lib64/pkcs11/libsofthsm2.so -L` loads the BPF programs on the
  arm64 JIT and records `C_GetFunctionList`, `C_Initialize`, and
  `C_Finalize` with returns, latencies, and error reasons (the
  workload itself exits 1 because SoftHSM initialized as root fails
  with `CKR_GENERAL_ERROR`; the observer recorded all three calls
  complete, matching `pkcs11-tool`'s own output).

Fix-round verification (x86-64 host, base `66ca0b36a`):

- Host harness: `anchor_host_harness_replay_and_arena_behavior`,
  `member_run_host_harness_target_gate_behavior`, and the new
  `anchor_host_harness_derived_stride_behavior` all pass in both
  geometries (`harness all` → `ALL PASS`).
- x86 BPF parity: same-path sequential builds; every object's code
  sections byte-identical to base (see the site-table section).
- aarch64-cfg host build of `p11scope-ebpf-common` tests
  (native aarch64 build via the crate's build-script cfg, or an
  explicit `RUSTFLAGS='--cfg bpf_target_arch="aarch64"'` on other
  hosts): the register retention test passes; SysV stack-path
  tests are cfg-gated out (the flavor gate keeps its P0 arm).

Not green, honestly:

- Full lib suite on the ARM host at the fix5 tip (`7b19ee1f7`):
  14,620 passed, 49 failed, 372 ignored. For scale, the pre-fix-round
  snapshot (owner patch + fix1) was 14,320 passed / 345 failed /
  372 ignored, with the failures clustered in live semantic-capture
  and discovery-engine cells (236 + 89); that cluster is cleared —
  the remaining 49 are: 30 host-environment (x86-only fixture C and
  `gcc -m32` ia32 cells, no busybox, bash-as-`/bin/sh` count
  differences, a soft-`RLIMIT_NOFILE` default, no-`.git` archive
  cells, and the coarse-timestamp premise group above: the four
  `discovery::identity` ctime tests plus phase-dependent
  `elf_needed` / watched-file / learned-pin tests), 3 timing/host
  cells, and 16 x86-ELF-layout-pinned fixture expectations (pool
  offset and segment-alignment differences; every signature is a
  count/subset/work-total difference — no wrong decoded version,
  address or attribution was found in any of the 16). One of the
  three timing cells, `demotion_fixture_records_phased_calls`, is
  reclassified since the fix5 tip: it was the strict
  `CLOCK_MONOTONIC` ordering assumption in the test-side ledgers
  (equal adjacent stamps cancelled the workload, reported as an ack
  timeout), not host slowness; after tolerating equality it passes
  10/10 isolated on this host. The full ARM suite was not re-run at
  the later tip; the counts above are the fix5-tip baseline. None of
  the 49 is blanket-skipped: each passes on x86_64. (Correction: the
  earlier revision claimed ARM failures never come from shared
  observer logic; the fix8 evidence refutes that for one cell —
  `auto_kernel_custody_holds_anchors_to_cap` races its held-anchor
  count 447→512 against a stable cap 432 with no fixture builders in
  the test, a pre-existing product race in shared pin-accounting
  logic. It is tracked as its own open item below, not as a flapper.)
- Full lib suite shards at `a39df7729` (fix8 tip `737a3140f` adds
  fmt-whitespace/pin re-anchoring only, so the counts stand; same
  ARM host and x86-64 um790): x86_64 is 14,685 passed / 0 failed /
  375 ignored (15,060); ARM is 14,634 passed / 47 failed / 373
  ignored (15,054; six tests are `cfg(target_arch = "x86_64")`).
  46 of the 47 ARM failures are the same tests failing in the fix7
  evidence (host environment, ia32/`-m32`, x86-ELF-layout-pinned
  expectations, and timing cells; the custody race's held count
  moved 447→512 between rounds, the rest match by message); the
  47th,
  `inventory_io_stop_in_the_check_keeps_decoded_modules`, is a
  pre-scan fixture-text flake (passes isolated). The fix8 round
  itself closed 114 ARM regressions from the fail-closed RX gap:
  host-default ARM links merge `.rodata` into the RX LOAD, so
  clean-scene fixtures are now pinned to `-z separate-code`
  (gap-world twins keep explicit merged links). Per-test classes for
  the 47 (short names; every signature below is quoted from the
  fix8 ARM shard logs, so the next reviewer can verify without
  them):
  - x86-only fixture cells, 4: the two `detailed_*thread/sibling*exit`
    and two `detailed_*exec*` lifecycle cells — fixture C carries
    `#error "…qualifies LP64 x86-64 only"` (`SYS_poll` undeclared
    on aarch64).
  - ia32/`-m32` toolchain, 2: `owned_inventory_fixture_ia32_*` and
    `acquired_ia32_sparse_table_*` — `cc: error: unrecognized
    command-line option '-m32'` (no ia32 multilib on the ARM host).
  - static-build toolchain, 8: `e06_*static*` ×2, `opus_r4_b4_*`
    ×2, `opus_static_sleeper_fallback_*`, `reconcile_marked_waiter_*`
    (all "no busybox … and the gcc static fallback failed"),
    `arming_a_static_executable_*` (missing static fixture file),
    `selected_dependency_abi_mismatch_*` (gcc opposite-arch build
    fails).
  - x86-ELF-layout-pinned expectations, 18: `elf_needed_*` ×2
    (`left: 1, right: 2` closure counts), `publication_tests::*`
    ×10 (`scan-only baseline` / sweep-count differences, e.g.
    `left: 1, right: 27`), `test_late_provider_*` ("late.so must
    be a discovered module"), `inventory_partial_third_provider_*`
    (`left: 0, right: 1`), `learned_pin_operator_lines_*`
    (unexpected structured row at Quiet),
    `owned_tree_watch_repeat_*` ×2 (4-vs-3 mapping hits;
    6650 second-run bytes), `fedora_softhsm_copy_*` (the host
    `libsofthsm2.so` is aarch64, the test asserts x86-64).
  - host environment, 12: `global_retirement_session_bound_*`
    (`TooManyOpenFiles` under shard load), the fd-identity family
    ×5 (`watched_file_*`, `check_unchanged_*` ×3,
    `retain_inventory_target_*`), `inventory_coordinator::*` ×3
    (cgroup/walk setup-progress pins),
    `cgroup_runtime_snapshot_*` (1M-pass budget),
    `headline_workload_holds_*` (the ledger's SoftHSM aborts,
    `SecureAllocator` vector assertion), `inventory_dependent_*`
    (`cargo metadata` exit 101 on the snapshot tree).
  - timing cell, 1: `teardown_shared_budget_*` (a 5 ms remainder
    ignored after a wait).
  - pre-scan flake, 1: `inventory_io_stop_in_the_check_*`
    (fails in-shard and solo intermittently, passes solo
    majority; pre-scan assert untouched by the lane).
  - shared-logic product race (open item), 1:
    `auto_kernel_custody_holds_anchors_to_cap` ("full custody
    held 465 of 432", racing 447→512 fix7→fix8). Not a flapper
    label: the held-anchor count races against a stable cap with
    no fixture builders in the test, so a real pin-accounting
    bug is still on the table; it needs its own triage round.
- `p11scope-discover` integration tests (19): this kernel boots
  without Landlock in its active LSM list (`/sys/kernel/security/lsm`
  lacks `landlock`), so the fence correctly refuses with
  `Landlock unavailable` (EOPNOTSUPP). Environmental and
  arch-independent; needs a kernel booted with
  `lsm=...,landlock,...`.
- 16 KiB/64 KiB page kernels: the arena geometry is derived from
  `sysconf` and from the installed config on the BPF side, but this
  host has 4 KiB pages, so only the 4 KiB path is live-verified.
- Entry-object Python proof model (`scripts/check-entry-object.py`
  callee/clobber tables): pinned to x86-64 codegen shapes
  (standalone `arg_u64` body, per-helper register/clobber tables).
  Aarch64 codegen inlines and schedules differently (first failure:
  scalar-read callee inventory on the aarch64 detailed and
  journal-v1 objects), so the entry-object contract is an explicit
  ARM non-goal until re-derived per architecture; the
  map-definitions checker above is arch-aware and passes on both,
  and the switch-proof model suite itself passes on aarch64. The
  receipt ptrace fixture (clone creation, portable parking, native
  audit token) and the ia32-reader checker expectation are fixed
  for aarch64.

The ia32 lane on x86_64 builds is unchanged: CS-based layout
detection, SysV stack arguments, and `EM_386` admission compile and
run exactly as before. On aarch64 builds, native launch refuses
foreign-architecture ELF (host-bound machine set) and the kernel
cannot execute i386 code; at the BPF layer, `probe_layout` is LP64
by construction and the dedicated ia32 entry programs
(`p11_entry_ia32` in the unsafe-metadata object, inventory
`usage_entry`) refuse an Ilp32 declared layout with the ABI-refusal
evidence write. The default Detailed mixed entry performs no
declared-layout check of its own. (The manifest layer still
classifies an `EM_386` ELF as Ilp32 on any host — structural
classification is arch-symmetric.)
