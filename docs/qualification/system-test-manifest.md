<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# System acceptance manifest v1

`tests/fixtures/system-qualification/system-test-manifest.json` is the
checked-in acceptance fixture, not a claim that its
tests have run. Initially all 214 cells are `NOT_RUN`: 147 closure findings,
43 deferred-work groups,
10 client requirements through public commands, seven private T7 cells,
four installed kernel/profile combinations and three actual-duration soaks.
The ten optional ledger findings, parked feature registry U-23 and cleanup
group G-09 do not gate the product claim. Source-fixed
or refuted findings retain their disposition in the limitation field; the
final audit still needs a named check and an execution receipt at its pin.

The policy inputs are `closure-ledger.json` and `system-deferred-gates.json`
under `tests/fixtures/system-qualification/`, interpreted by `catalog()` in
`scripts/verify-system-test-manifest.py`. The historical IDs and owner labels
are stable fixture data. Changes to required cells, levels,
profiles or claims must be reviewed there; a submitted manifest cannot
drop a row, remove its claim membership, or relabel its evidence level.
Unknown cells are refused so newly required lanes cannot be silently ignored.
The fixed 147-row assertion makes changes to the ledger inventory explicit.

```sh
python3 -I tests/python/test_system_test_manifest.py -v
python3 -I scripts/verify-system-test-manifest.py \
  --manifest tests/fixtures/system-qualification/system-test-manifest.json \
  --evidence-root . --check-structure
```

Structure validation permits open work and returns `qualification: false`.
The normal invocation requires every selected claim's required cell to be
`PASS`. `FAIL`, `INVALID`, `NOT_RUN`, `UNSUPPORTED` and `BLOCKED` never pass
that gate. An expected negative has `PASS` plus an explicit matching
`expected_behavior`; the 8192-endpoint FD refusal therefore proves refusal,
not capture. Use `--claim t7-static` for only the seven static cells;
the default `--claim system-product` includes all 202 nonoptional cells.

## Execution copies and receipts

Create an execution copy outside the tracked source tree. Set `subject` to
the final source revision and tree (40-character Git IDs), and fill each
executed row's exact `test_ids`, argv `command`, `artifact_hashes`,
`evidence_paths`, outcome, receipt path and SHA256. Evidence paths are
relative to a durable evidence root; escaping paths and symlinks are refused.
Every evidence file must also appear in `artifact_hashes`, whose entries
have `path` and `sha256`. The verifier reads files and never executes argv.

Receipt schema `p11scope/test-execution/v1` carries `cell_id`, `subject`,
`evidence_level`, `entrypoint`, `kernel_profile`, `test_ids`,
`executed_test_ids`, `command`, `exit_code`, `outcome`, `artifact_hashes`,
`evidence_paths` and `observed_behavior`. These must agree with the row.
Execution IDs must exactly equal the nonempty, duplicate-free declared IDs.
Entrypoints are `unit-test`, `artifact-check`, `private-live-test`,
`public-cli` and `installed-cli` for their corresponding levels; a soak
also requires the installed command. Installed/soak receipts identify the
`installed` artifact's digest. Soaks require actual monotonic start/end
timestamps covering 1800, 14400 or 86400 seconds respectively.

`final-supported-matrix` is deliberately an unqualifiable placeholder.
Before qualification, expand those entries into concrete kernel/profile
cells and register exact test bodies in the policy. An aggregate label
cannot substitute for missing kernel tests. The seven static selectors
and the three soak selectors (`soak.{1800,14400,86400}s`,
`::continuous-owned-workload`, run by `scripts/system-scope-soak.sh`
against the installed artifact — see
`docs/testing/system-scope-soak.md`) are filled in the initial fixture;
the remaining rows are not executable qualification until their
concrete tests are registered.

This checks receipt consistency and artifact custody. It does not make an
invented receipt true, validate every product oracle, or replace review of
the owned runner and its logs. Exact workload denominators, physical joins,
scope, loss, terminal output and cleanup belong to each registered test.
Failure logs remain preserved when a successor run is made.
