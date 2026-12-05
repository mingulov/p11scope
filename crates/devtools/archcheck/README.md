<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# p11scope-archcheck

Development-only architecture checks for the v0.7.3 modularization:
the move-only verifier (`moves`), upward layer edges (`layers`), the
field census (`census`), the public API listing (`api`), and call-site
listings (`sites`). This crate is a detached workspace (own
`Cargo.toml`/`Cargo.lock`) and is not part of the product build; the
integrator joins it at integration time.

## rust-analyzer as the resolver

Module and item resolution runs on rust-analyzer as a library, so
modules, `#[path]`, `include!`, `cfg`/`cfg_attr`, raw identifiers,
glob and nested re-exports, and macro-generated items resolve exactly
as the compiler resolves them. The checks themselves are unchanged:
`moves` still compares canonical token streams, `layers` still scans
`use` items and paths, `census` and `sites` still walk files with
`syn`; only the module tree underneath is now compiler-exact.

Pinned release: every `ra_ap_*` dependency is pinned to exactly
`0.0.369`, the latest stable rust-analyzer release on crates.io at the
time of writing (2026-12-03; `rust-version 1.98`, compatible with the
release compiler 1.99.1). One version across the whole `ra_ap_*`
closure — the RA crates depend on each other with exact requirements,
so a single pin keeps the graph consistent by construction. Direct
dependencies: `ra_ap_base_db`, `ra_ap_cfg`, `ra_ap_hir`,
`ra_ap_hir_ty` (only for `attach_db` around diagnostics collection:
type inference interns through a thread-local database handle, and
without the attachment any struct-literal body panics), `ra_ap_ide_db`,
`ra_ap_intern`, `ra_ap_paths`, `ra_ap_project_model`, `ra_ap_span`,
`ra_ap_syntax` (all `=0.0.369`), plus `triomphe =0.1.17`
(the same version RA uses, for crate-graph construction).

Two of those crates carry local rustc-fidelity corrections via the
tool workspace's own `[patch.crates-io]` (reconstructed by
`scripts/prepare-dependencies.py` from `third-party/sources.json`;
the product workspaces do not resolve these packages): `ra_ap_cfg`
unescapes the `r#` marker on cfg predicate names, keys, and
`all`/`any`/`not` combinators before interning or matching, and
`ra_ap_parser` recognizes the raw `r#cfg`/`r#cfg_attr` attribute
spellings that rustc honors. Without them rust-analyzer 0.0.369
evaluates `#[cfg(r#unix)]` as an unknown (false) flag and ignores
`#[r#cfg]` attributes entirely, so raw-identifier cfg would silently
disagree with the compiler. The compiler oracle
(`tests/rustc_oracle.rs`, `ox_rawcfg_*`/`ox_rawfeature`/`ox_raw_attr_cfg`)
pins the corrected behavior; drop the patches when an upstream
release evaluates raw cfg identifiers correctly.

Two published-set gaps shaped the loader (both are deliberate,
documented designs, not workarounds):

- `ra_ap_load_cargo` is not published on crates.io, so workspace
  loading is `ra_ap_project_model` (`ProjectWorkspace::load`,
  `to_crate_graph`) plus a small local file walk that feeds
  `ra_ap_base_db::change::FileChange` directly. No VFS event loop is
  needed: the walk assigns `FileId`s, builds one `FileSet`/`SourceRoot`
  per load, and applies the change once.
- There is intentionally no sysroot and no dependency source loading
  (see below); external names stay unresolved by design.

Every load also links a stub `core` crate (`ra_tree::STUB_CORE_SOURCE`,
mirroring rust-analyzer's own minicore regions). rust-analyzer
resolves builtin macros through the prelude, so without any `core`
`include!` stays an unresolved macro call and its content stays
invisible; the stub declares the eager builtins (`include!` and
friends) and re-exports them through every edition prelude, restoring
exactly the names resolution needs — no types, no derives, no
configuration. The stub is never walked for items.

## Configuration contract

rust-analyzer evaluates `cfg` while resolving, so every load states
its configuration exactly:

- Cargo loads (`api --crate` / `layers --src` on a manifested tree):
  default cargo features, no dependencies (`cargo metadata --no-deps`;
  workspace members resolve without edges), an empty sysroot,
  production (`test` off) configuration, and the default-build
  build-script cfgs (`p11scope_journal`, `p11scope_birth_marker`,
  `p11scope_counter_objects` on; the proof/small/image cfgs off —
  derived from `build.rs` with no `P11SCOPE_*` overrides, see
  `ra_cfg::build_script_diff`). Build scripts never run inside the
  checker (running them would build the BPF objects with a nightly
  toolchain), and proc-macro expansion is disabled (the product uses
  only `serde` derives, which generate trait impls only — no modules,
  no items the checks consume).
- Fixture loads (manifest-less directories): the pinned Linux x86-64
  target atoms (`ra_cfg::PINNED_TARGET_ATOMS`, asserted as a subset of
  the release compiler's own `rustc --print cfg`), `test` off, and the
  union of the `feature = "..."` names the texts mention.
- Move excerpts: per-side union (`test` on, so the sanctioned
  `#[cfg(test)]` extraction proves out, plus every feature the side
  mentions). Files unreachable after `cfg` evaluation contribute no
  items: they are not compiled.

## Re-export and macro policy

- Named, grouped and renamed `pub use` leaves list in declared form
  (unchanged behavior, including `pub use` of external names such as
  `std::collections::HashMap`, which resolve nowhere without a
  sysroot).
- Glob re-exports expand through rust-analyzer to the actual exported
  names, transitively. A glob whose target does not resolve (missing
  module, or any external glob without a sysroot) is a typed
  `Unsupported` refusal — fail closed, never a `path::*` pseudo-item.
- Macro-generated items list with the outermost macro call-site
  position. Macro-generated `use` items alias their target
  (signature and position of the denoted item).
- `extern crate` declarations, trait aliases and `#[macro_export]`
  macros are textual side passes, exactly as before.

## Known deltas and open questions (for the controller)

- `moves` keeps the recipe-file inner-doc exemption from fix3
  (one-sided files drop `doc` inner attributes). Devin fix3-5 calls
  this an unauthorized widening of the allowlist; changing it is a
  one-line allowlist decision plus a corpus case, deliberately left to
  the controller.
- `moves` evaluates one configuration per side (see above).
  Multi-configuration verification (union over `check-configs.toml`)
  is future work; items inactive in the evaluated configuration are
  invisible on both sides.
- Extraction of an inline module that carries inner attributes to a
  file top is a difference (positional comparison; Devin fix2
  escalation). Accepting that handoff needs a recipe-allowlist ruling.
- `api` omits `cfg`-inactive items and files (the old inventory was
  `cfg`-blind). `layers` keeps attributing unreachable files by file
  layout, so test-only edges still count as before; only files whose
  resolved module differs from their layout move.
- Preserved quirks, byte for byte: `api` lists every associated type
  (no visibility check) but only functions of traits; `use` leaves
  keep their `use`-text signatures; `mod` entries keep the
  synthesized `pub mod name` signature.

## Licenses

`cargo deny --manifest-path crates/devtools/archcheck/Cargo.toml
--config deny.toml check licenses` (cargo-deny 0.20.2, the CI-pinned
version) passes except one finding: `rustc_apfloat 0.2.3` carries
`Apache-2.0 WITH LLVM-exception` (via `ra_ap_hir_ty`), which the
shared `deny.toml` allow list does not name. Everything else in the
162-crate lock is MIT/Apache-2.0 (or `Zlib`/`Unicode-3.0`/Unlicense
OR-connected to them). CI `deny` does not cover this detached lock
today (it checks the root and `crates/ebpf` graphs only); the
integrator confirms the exception allowance when joining the crate.
