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
  aarch64. (`__NR_uretprobe` is 335 on both x86-64 and asm-generic.)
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
   `CARGO_CFG_TARGET_ARCH` (the observer target, not the build host)
   and passes `--cfg bpf_target_arch="…"` plus `AYA_BPF_TARGET_ARCH` to
   every BPF crate. Cross-builds from an x86 host for an aarch64 target
   therefore bind aarch64 register layouts explicitly.
2. BPF programs: `probe_layout` returns LP64 unconditionally on
   aarch64 (no 32-bit compat lane is admitted there; ia32 entry
   programs refuse through the existing declared-layout check).
   `stack_pointer`/`instruction_pointer` helpers hide the field names.
   `arg_u64` uses registers 0-7 and stack slots from arg 8 on aarch64.
   The arg-7 result value comes from `x7` through a new explicit
   adapter input instead of a stack-cell read.
3. Userspace: admit `EM_AARCH64` as LP64 alongside `EM_X86_64`; derive
   the `eh_frame` address width from the ELF class. Widen the
   `resources.rs` target guard to aarch64 (its layout asserts are
   LP64 facts revalidated by compilation). Give the uretprobe probe
   and the isolation seccomp fence per-architecture audit tokens and
   syscall tables (aarch64 numbers verified against the host's
   asm-generic headers; syscalls with no aarch64 existence are denied
   by an unreachable number and documented).
4. Arena pages: userspace derives the granule from
   `sysconf(_SC_PAGESIZE)` with stride `2 * granule`. The BPF side
   derives stride and page from the installed config
   (`arena_len / slots`), failing closed on shapes it cannot prove,
   so no wire layout changes.
5. Tests and tooling: widen x86-only test gates that are
   architecture-parameterizable (pidfd denial), add aarch64 SoftHSM
   probe paths, teach the live-evidence checker `EM_AARCH64`, and add
   aarch64 triples to the cargo-deny graphs.

## Non-goals and follow-ups

- Release artifacts (tarballs/RPM, `scripts/build-release.sh` matrix)
  stay x86_64-only; native source builds are the supported ARM64 lane.
- 32-bit ARM compat (`EM_ARM`) admission: refused, as before for
  foreign architectures. Needs its own compat argument convention.
- 16 KiB/64 KiB page kernels: made correct by construction (item 4)
  but only 4 KiB is live-verified on the development host.
- aarch64 naked-clone fixture workers in the sweep-attribution tests:
  the x86-64 workers stay x86-64-only and refuse honestly elsewhere.
- CI aarch64 jobs: the cfg mechanism enables them; adding runners is
  separate operational work.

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

Not green, honestly:

- Full `cargo test --locked --workspace --all-targets`: 14,320
  passed, 345 failed, 372 ignored. The failures cluster in live
  semantic-capture and discovery-engine cells (236 + 89) that drive
  real fixture processes: several compile x86-only fixture C
  (`#error ... LP64 x86-64 only`, `gcc -m32` ia32 fixtures,
  `SYS_poll` in aarch64 headers) and the rest show aarch64 behavioral
  differences in the custody/sighting machinery (verified
  deterministic in isolation for a sampled cell). These cells are
  newly reachable once aarch64 admission exists; qualifying them is
  per-cell follow-up work, not settled by this patch. They are not
  blanket-skipped: on x86_64 they are unaffected.
- `p11scope-discover` integration tests (19): this kernel boots
  without Landlock in its active LSM list (`/sys/kernel/security/lsm`
  lacks `landlock`), so the fence correctly refuses with
  `Landlock unavailable` (EOPNOTSUPP). Environmental and
  arch-independent; needs a kernel booted with
  `lsm=...,landlock,...`.
- 16 KiB/64 KiB page kernels: the arena geometry is derived from
  `sysconf` and from the installed config on the BPF side, but this
  host has 4 KiB pages, so only the 4 KiB path is live-verified.

The ia32 lane on x86_64 builds is unchanged: CS-based layout
detection, SysV stack arguments, and `EM_386` admission compile and
run exactly as before. On aarch64 builds the ia32 entry programs
refuse through the existing declared-layout check, because an ARM64
kernel cannot run i386 binaries and the manifest gate admits no
32-bit compat objects there.
