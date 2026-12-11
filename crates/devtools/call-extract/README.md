<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# call-extract

Syn-based call inventory for `scopekit-procfs/scripts/check-callers.py`.
Parses each Rust file and reports resolved calls: path calls with
`use`-alias expansion (including block-level imports), method calls by
receiver-agnostic name, per-argument source text with referenced
identifiers, per-function binding facts, function definitions, and
unparsed macro bodies carrying interesting idents.

## Usage

```sh
cargo build --locked --offline \
  --manifest-path crates/devtools/call-extract/Cargo.toml
./crates/devtools/call-extract/target/debug/call-extract \
  --calls read,read_to_string,open \
  --methods open \
  src/foo.rs crates/bar/src/lib.rs
```

Prints one JSON document to stdout:

```json
{"schema": 1, "files": [
  {"path": "src/foo.rs", "defs": [...], "fns": [...],
   "calls": [...], "macros": [...], "error": null}
]}
```

Exit 0 always (per-file failures are typed `error` objects the caller
must refuse on); exit 2 on usage errors.

## Resolution rules

- `--calls` names match path calls by FINAL segment; `--methods`
  names match method calls by method name. Anything else is skipped.
  Either list accepts `*` to report every call of that form (single-run
  whole-graph surveys: the checker passes `*`/`*` and filters itself).
- Method calls carry `receiver_text`/`receiver_idents`: the operand that
  selects the target for `Path::canonicalize`-shaped calls.
- Transparent macros are re-parsed: argument idents flow through
  `format!`/`vec!`/`matches!`, including inline format captures
  (`{pid}`), and `write!`/`writeln!` model their buffer as an
  assignment. Opaque macros contribute every ident token (fail-closed);
  `stringify!` contributes nothing.
- Roots resolve through `use` aliases (nested groups, renames,
  block-level imports — items hoist, so order never matters),
  `std`/`core`/`alloc`/`libc` extern roots, and `crate`/`self`/
  `super`/`Self`/local-module roots (kept as written).
- Single-segment callees shadowed by an in-scope binding (params,
  `let`/`for`/assign, match arms, closures) before the call resolve
  as `shadowed`; with a matching import as well, `ambiguous`.
- Unmatched roots and bare names with no import, item, or glob
  resolve as `unresolved`. All three non-`resolved` outcomes are
  reported (never dropped) so the checker fails closed.
- Macro bodies re-parse as expressions, comma-separated expressions,
  statement lists, then item lists; `matches!` splits into scrutinee
  plus guard; `stringify!` is inert and skipped. Anything else is
  reported opaque with its idents.
- `mod foo;` files are parsed independently (single-file scope, like
  `mirror-extract`); calls inside type annotations are not walked
  (const-evaluated positions cannot perform reads).

## Building

Detached workspace: own `Cargo.toml`/`Cargo.lock`, no root manifest
changes. Direct dependencies pin the exact versions already in the
root lock, so a plain root `cargo fetch` primes an offline build.
Re-check that alignment after any `cargo update` of this lockfile.
