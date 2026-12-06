// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Member re-exports list in declared form: dependency edges stay
//! unloaded, but membership is proven by the workspace. The
//! private member import stays out.

pub use memberlib::Item;
use memberlib::helper;

pub fn good() -> u32 {
    helper() + 1
}
