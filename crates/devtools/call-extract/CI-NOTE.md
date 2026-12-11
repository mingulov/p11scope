<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# CI wiring for `call-extract` (note for the integrator's workflow commit)

Do NOT edit `.github/` on the lane branch; the integrator applies the
lines below in the J1 workflow commit. They mirror the `movecheck`
precedent on `dev` (detached tool crate with its own lock, tested
explicitly because the workspace gate never selects it).

## Why

`crates/shared/scopekit-procfs/tests/callers_closure.rs` runs
`scripts/check-callers.py`, which needs the `call-extract` binary. The
script builds it on demand (`cargo build --locked --offline
--target-dir crates/devtools/call-extract/target`, bounded, with no
inherited `CARGO_TARGET_DIR`), or uses `P11_CALL_EXTRACT` when set (a
set but unusable path is a loud refusal). CI stays offline after the
fetch steps, so the tool's dependencies must already be primed: this
crate's `Cargo.lock` pins every shared package to the ROOT lock
version (`cargo update -p <crate>@<v> --precise <root v>` after any
`cargo update` here), so a plain root `cargo fetch` primes the tool
too. Re-check that alignment after any lock update on either side.

## Lines (release compiler, next to the existing fetch/test steps)

Fetch (beside the root and BPF fetch lines, in every job that runs
the workspace tests or the closure):

```yaml
- run: cargo +"$(cat .release-rust-version)" fetch --locked --manifest-path crates/devtools/call-extract/Cargo.toml
```

Test the tool explicitly (the detached crate is not a workspace
member, so the workspace gate below never selects its tests; this
also builds `crates/devtools/call-extract/target/debug/call-extract`):

```yaml
- run: cargo +"$(cat .release-rust-version)" test --locked --offline --manifest-path crates/devtools/call-extract/Cargo.toml
```

Then point the closure at the prebuilt binary for the workspace test
steps that run `callers_closure` (same job, so the `target/` above
is still present):

```yaml
- run: python3 -I scripts/ci-test-partition.py run --partition rest -- cargo +"$(cat .release-rust-version)" test --locked --offline --workspace --all-targets --no-fail-fast
  env:
    P11_CALL_EXTRACT: ${{ github.workspace }}/crates/devtools/call-extract/target/debug/call-extract
```

(If the partition runner already wraps several steps, export
`P11_CALL_EXTRACT` once per job instead; the value must be the
absolute path of the binary the tool-test step just built. Without
it the closure still passes through its nested build: with the
aligned locks the root fetch alone primes it, and the fetch line
above keeps it primed even if the locks drift.)

## Killing check (empty cache)

```sh
export CARGO_HOME="$(mktemp -d -p /var/tmp/p11scope-ws-tmp)"
cargo +"$(cat .release-rust-version)" fetch --locked --manifest-path Cargo.toml
cargo +"$(cat .release-rust-version)" test --locked --offline -p scopekit-procfs --test callers_closure
```

passes: the root fetch alone primes the nested tool build. (The lane
report records one such run.)
