<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Provenance: scopebase imports in lane X1

Source repository: `https://github.com/mingulov/scopebase`
Pinned commit: `06989968b3574186718eadccee51fb2f970e8033`
Source license: Apache-2.0 ([upstream license file at the pinned
commit](https://api.github.com/repos/mingulov/scopebase/git/blobs/d645695673349e3947e8e5ae42332d0ac3164cd7);
reuse inside GPL-3.0-or-later is allowed).

## What is imported

Byte-verbatim fixtures, embedded as Rust byte strings in
`../imported_procfs_fixtures.rs` (no binary files land in the repo,
so no `REUSE.toml` change is needed):

| upstream path | bytes | sha256 |
|---|---|---|
| `crates/scopebase-linux/tests/fixtures/procfs/maps_valid.bin` | 207 | `083ec1dda44fde90cf9010a82b6eb167e959fac7c66f0c0716565b2ede8b0545` |
| `crates/scopebase-linux/tests/fixtures/procfs/maps_invalid.bin` | 161 | `ab26045574b515d93ae833bb66b5537f8fcaa697e46d54a4a7b99aa10be3b9e1` |
| `crates/scopebase-linux/tests/fixtures/procfs/maps_a3_valid.bin` | 135 | `2204cb049147e49afd9220c5ba29b67fdcc028e7de0010d446d2325119d8c033` |
| `crates/scopebase-linux/tests/fixtures/procfs/maps_a3_invalid.bin` | 142 | `06801f1e80080b20e0fa965ef3ccb87d3926862920066c998e041c27f24c5eb2` |

The expected keys are transcribed from upstream
`crates/scopebase-linux/tests/fixtures/procfs/expected.json`
(sha256 `42c0b0f49d5915e32ddecd046ccd4bf5f445e013e0c1770f071105d2f242f80b`);
the `mountinfo` sections belong to lane X3 and are not consumed.
The byte literals were generated mechanically from the fetched
files (see the lane evidence log) and the hashes above verify the
embedding.

## What is adapted

`../imported_identity_vectors.rs` replays scopebase scenarios
against this crate's API (same scenario, this crate's functions —
never transcribed code):

- `crates/scopebase-linux/tests/mapping_contract.rs`
  (`wrong_file_range_is_key_mismatch`,
  `stale_proof_after_metadata_change_refuses`,
  `retained_proof_reuse_follows_filesystem_eligibility`,
  `empty_file_is_inconclusive_without_mapping`,
  `map_files_observation_holds_its_object_descriptor`).
- `crates/scopebase-testkit/tests/filesystem_cells.rs` FS01 (alias,
  rename, delete legs) and FS02 (stat-vs-maps split trigger).
- H06 (bounded reads): the N/N+1 budget-boundary shape.

Each test names its donor. Deliberate non-adoptions: path bytes are
never octal-decoded (the ported behavior keys on `(dev, ino)` only);
snapshot-level refusals arrive as query-level `None`. Unknown
filesystems refuse reuse exactly like scopebase (the ported
`is_some_and` predicate); the fail-closed-toward-proof shape lives
one layer up in the overlay witness predicate.

## Family mapping

`../imported_scopebase_families.rs` maps every H01-H33 family and
every FS01-FS10 recipe to its covering test or its
non-applicability reason, with a completeness test. The central
`architecture/scopebase-families.toml` stays integrator-owned.
