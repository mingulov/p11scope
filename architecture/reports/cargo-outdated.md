<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Outdated dependencies (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `cargo-outdated 0.20.0` (user-local
`cargo install --locked`, this lane). The existing `cargo audit`
and `cargo deny` gates are unchanged; this report only sizes
dependency-freshness follow-ups.

Method: `cargo outdated --workspace` on the root workspace plus
`cargo outdated --manifest-path crates/ebpf/Cargo.toml` on the BPF
workspace. Both exited 0. No upgrades in this lane. (`--locked` is
not an outdated flag; the runs resolve against the committed
lockfiles by default.)

## Root workspace (deduplicated; per-platform rows merged)

| Dependency | Locked | Latest | Note |
|---|---|---|---|
| anyhow | 1.0.104 | 1.0.105 | patch |
| fancy-regex | 0.19.2 | 0.20.2 | minor |
| jsonschema (+ jsonschema-regex, jsonschema-value, referencing) | 0.60.2 | 0.61.2 | minor, dev + normal |
| libc | 0.2.189 | 0.2.191 | patch |
| libloading | 0.9.0 | 0.9.1 | patch (deny also notes the 0.8.9/0.9.0 duplicate) |
| memmap2 | 0.9.11 | 0.9.12 | patch |
| object | 0.39.1 | 0.41.0 | minor |
| serde_json | 1.0.151 | 1.0.154 | patch |
| sha2 | 0.11.0 | 0.11.3 | patch, but `=0.11.0` pinned in `Cargo.toml` |
| signal-hook | 0.4.4 | 0.4.6 | patch |
| unicode-width | 0.2.2 | 0.2.3 | patch, but `=0.2.2` pinned in `Cargo.toml` |

The `p11scope-manifest` section additionally lists `allocator-api2`,
`cfg-if`, `crc32fast`, `equivalent`, `foldhash`, `hashbrown` and
`indexmap` with Latest `Removed`: transitive hashbrown/indexmap
family, absent from the newest compatible resolution.

## BPF workspace (`crates/ebpf`, verbatim)

```
Name                                      Project  Compat   Latest   Kind    Platform
aya-build->anyhow                         1.0.104  1.0.105  1.0.105  Normal  ---
aya-build->which                          8.0.6    8.0.7    8.0.7    Normal  ---
aya-ebpf                                  0.2.1    ---      0.3.0    Normal  ---
aya-ebpf->aya-build                       0.2.0    0.2.1    0.2.1    Build   ---
aya-ebpf->aya-ebpf-bindings               0.2.0    ---      0.3.0    Normal  ---
aya-ebpf->aya-ebpf-cty                    0.3.0    ---      0.4.0    Normal  ---
aya-ebpf->aya-ebpf-macros                 0.2.0    ---      0.4.0    Normal  ---
aya-ebpf-bindings->aya-build              0.2.0    0.2.1    0.2.1    Build   ---
aya-ebpf-bindings->aya-ebpf-cty           0.3.0    ---      0.4.0    Normal  ---
aya-ebpf-cty->aya-build                   0.2.0    0.2.1    0.2.1    Build   ---
aya-ebpf-macros->proc-macro2-diagnostics  0.10.1   ---      Removed  Normal  ---
aya-ebpf-macros->syn                      2.0.119  ---      3.0.10   Normal  ---
cargo_metadata->camino                    1.2.5    1.2.6    1.2.6    Normal  ---
cargo_metadata->serde_json                1.0.151  1.0.154  1.0.154  Normal  ---
cargo_metadata->thiserror                 2.0.20   2.0.21   2.0.21   Normal  ---
proc-macro2->unicode-ident                1.0.24   1.0.27   1.0.27   Normal  ---
serde_derive->syn                         3.0.5    3.0.10   3.0.10   Normal  ---
serde_json->itoa                          1.0.18   1.0.19   1.0.19   Normal  ---
syn->unicode-ident                        1.0.24   1.0.27   1.0.27   Normal  ---
thiserror->thiserror-impl                 2.0.20   2.0.21   2.0.21   Normal  ---
thiserror-impl->syn                       3.0.5    3.0.10   3.0.10   Normal  ---
which->libc                               0.2.189  0.2.191  0.2.191  Normal  cfg(any(unix, ...))
```

(Rows whose Latest is `Removed` for already-removed transitive
edges are omitted here; the full output is 34 lines.)
