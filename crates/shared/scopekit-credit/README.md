<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-credit

The work credit, the 64-unit stride counter, and metered tables: the
single owner of bounded-work counting for paced Linux observers. See
`CALLERS.md` for the per-site map from the in-tree code.

Layout: `src/credit.rs` (`Credit`, `IoPermit`, `Exhausted`),
`src/clock.rs` (`Clock`, `Monotonic`, `ManualClock`), `src/sites.rs`
(`PostDebitSite`, `UnpacedReason`, `DebtSite`), `src/stride.rs`
(`STRIDE`, `Stride`), `src/metered.rs` (`Metered`, `Table`, `Step`,
`Walk`, `Cursor`, `IndexCursor`, `MemoryOnly`) with its private
`src/metered/inner.rs` trusted core (the raw containers, the `Visits`
driver, and the paid loops; visible to the rest of the crate only
through the paid entry points) and `src/metered/probe.rs` (the
compile-fail privacy probes, enabled only by `tests/privacy_wall.rs`;
their cfgs are declared in `build.rs`), `src/probe.rs`
(`ProbeBudget`, `UnboundedProbeBudget`, the reconcile seed),
`src/test_hook.rs`
(the `test-hook` feature's visit hook, fired per unit by
`Stride::unit` and per visit by every `Metered` scan).
`tests/differential.rs` with
`tests/support/` holds the differential tests and their
transcriptions; `tests/corpus/` holds the recorded vectors (backed by
the independent oracle, see `ORACLE.md`; re-record with
`SCOPEKIT_RECORD=1` only for input changes, then re-run the oracle);
`tests/api_guards.rs` holds structural guards; `MUTATION.md` maps
every guard to its killing test and records the executed sweep.

No dependencies, no PKCS#11 names, no `serde`/`aya`/`anyhow`;
GPL-3.0-or-later, `publish = false`.
