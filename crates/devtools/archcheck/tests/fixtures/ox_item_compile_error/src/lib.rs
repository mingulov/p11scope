// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `compile_error!` at item position refuses: rustc rejects the
//! crate, so there is no inventory to list.

compile_error!("boom");

pub fn good() -> u32 {
    1
}
