// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A textual `::{self}` import binds the path's last segment: `inner`
//! lists as a re-export of the nested module.

pub mod outer {
    pub mod inner {
        pub fn deep() -> u32 {
            1
        }
    }
}

pub use crate::outer::inner::{self};
