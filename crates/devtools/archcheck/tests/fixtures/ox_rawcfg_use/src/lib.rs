// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw cfg identifiers evaluate like their plain spelling
//! (Devin fix2 #1).

pub fn target() -> u32 {
    1
}

#[cfg(r#unix)]
pub use target as raw_alias;

#[cfg(unix)]
pub use target as plain_alias;
