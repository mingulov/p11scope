// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unresolvable named re-exports refuse (SG fix2 F1; rustc E0432).

pub mod inner {
    pub fn present() -> u32 {
        1
    }
}

pub use missing::x;
pub use inner::missing;
pub use inner::{present, missing2};
