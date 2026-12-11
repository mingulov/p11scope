<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-credit

The work credit, the 64-unit stride counter, and metered tables: the
single owner of bounded-work counting for paced Linux observers. See
`CALLERS.md` for the per-site map from the in-tree code.

Layout: `src/credit.rs` (`Credit`, `IoPermit`, `Exhausted`),
`src/clock.rs` (`Clock`, `Monotonic`, `ManualClock`), `src/stride.rs`
(`STRIDE`, `Stride`), `src/metered.rs` (`Metered`, `Table`, `Step`,
`Walk`, `Cursor`, `MemoryOnly`), `src/hook.rs` (the `test-hook`
feature's visit hook). `tests/differential.rs` with `tests/support/`
holds the differential tests and their transcriptions; `tests/corpus/`
holds the recorded vectors (re-record with `SCOPEKIT_RECORD=1`, then
review the diff against the cited in-tree lines).

No dependencies, no PKCS#11 names, no `serde`/`aya`/`anyhow`;
GPL-3.0-or-later, `publish = false`.
