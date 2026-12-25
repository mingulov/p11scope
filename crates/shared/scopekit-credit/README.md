<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# scopekit-credit

The 64-unit stride counter of the paced Linux observer, the probe budget and
the test-only hooks.

Layout: `src/stride.rs` (`STRIDE`, `Stride`), `src/probe.rs` (`ProbeBudget`,
`UnboundedProbeBudget`), `src/test_hook.rs` (the `test-hook` feature's visit
hook, fired per unit by `Stride::unit`) with
`src/admitted_fd_test_support.rs` (the hook for admitted metadata reads).

No dependencies, no PKCS#11 names, no `serde`/`aya`/`anyhow`;
GPL-3.0-or-later, `publish = false`.
