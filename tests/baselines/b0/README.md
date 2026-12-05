<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# B0 baselines (v0.7.3-b0)

Base: tag `v0.7.2` (`01aff5baf`) plus the 15 rolling commits on
`dev/v0.7.3` at `ae32af4b1`
(`test: prove the twin gap-accept path on a report-shaped fixture`).
Seven of the 15 picks are content-empty (convergent with v0.7.2);
see the lane report for the per-pick proofs.

Provenance: every number below comes from a cited log. Lane evidence
lives outside the repo; the cited GH run ids are re-fetchable.

## Full-run failure list

`failures.txt` (this directory): empty. Local full workspace suite
`test --locked --workspace --all-targets` at the tip: **16187 passed,
0 failed, 405 ignored** across 128 `test result: ok` summaries
(`workspace-test.log`).

Fedora privileged campaign (default 297 cells, floor 297): **297 pass,
0 fail** (`fedora-campaign.log`). Container-image cell SKIP (no tarball
delivered). Fedora-sm1 `--system` subset (24 selectors): **24 pass**
(chunk logs in the lane report).

Hosted tier on the push: ci, bpf-kernels, upgrade-cells green on
first attempt; privileged-tests green after reruns (shard-5 cgroup
cell flaked once with an extra timing cause, then passed;
`pkcs11-check-smoke` failed twice with an extra `pause_partial`
cause, then passed; both proven environmental — v0.7.2 fails the
smoke identically on fedora. See CI times and the lane report).

## Library test-binary size

`417969440` bytes (`p11scope-23bd62a8670ea59e` debug lib test binary
built at the tip; `ls -la` 2026-12-05 14:24).

Release binaries (um790, same flags both): B0 `p11scope`
`39892688` bytes sha256
`36825f87…f2b`; v0.7.2 `p11scope` `39928136` bytes sha256
`4d416bbd…7d7`.

## Peak build memory and build time

Peaks are p11-remote build-scope peaks (systemd scope MemoryMax
accounting on um790), not per-rustc RSS.

- Lib test build, cold-ish (first build of the integrated tree):
  peak `13312 MiB`, 327 s remote (`lib-norun.stderr`).
- Lib test build at the final tip (incremental): peak `11363 MiB`,
  74 s (`lib-norun-final.stderr`).
- Release B0 build 1: peak `5171 MiB`, cargo 3m12s, 210 s remote.
- Release B0 build 2 (same remote target dir after
  `clean --release -p p11scope`): peak `4945 MiB`, cargo 2m44s,
  182 s remote.
- Release v0.7.2 (cold deps): peak `5138 MiB`, 622 s remote.

## Release determinism (nm calibration)

Two B0 release builds in one remote target dir are byte-identical
(same sha256 `36825f87…f2b`) and `nm --defined-only -S` outputs are
identical: `47023` defined symbols each (`nm-a.txt`, `nm-b.txt`).
The C1 symbol-table check is viable.

## CI job times

`ci-times.txt` (this directory), filled when the tier is green.
