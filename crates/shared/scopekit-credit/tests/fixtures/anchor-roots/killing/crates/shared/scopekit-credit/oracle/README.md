<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Fixture oracle kit: one shim importing the Widget struct.
| File | Declare in | Declaration line | In-tree items the shim imports |
|---|---|---|---|
| `src/demo/oracle_demo.rs` | `src/a.rs` | `#[cfg(test)] mod` | `src/a.rs::struct Widget` |
