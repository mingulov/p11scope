// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Plain include of a missing file: the path resolves (prelude) but
//! expansion fails, so the inventory refuses.

pub mod holder {
    include!("nope.rs");
}
