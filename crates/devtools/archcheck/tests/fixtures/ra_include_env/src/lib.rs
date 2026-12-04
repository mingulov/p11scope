// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Computed include path needing build-script values: `OUT_DIR` is
//! never set (build scripts do not run), so expansion fails and the
//! inventory refuses instead of guessing.

pub mod holder {
    include!(concat!(env!("OUT_DIR"), "/gen.rs"));
}
