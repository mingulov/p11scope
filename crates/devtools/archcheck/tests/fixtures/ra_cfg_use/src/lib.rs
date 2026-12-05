// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-gated API inventory: only the active branch lists. Named
//! uses, glob uses, ordinary items and associated items each carry
//! an inactive twin that must stay out.

pub fn target() -> u32 {
    1
}

#[cfg(any())]
pub use target as inactive_alias;

#[cfg(unix)]
pub use target as active_alias;

pub mod inner {
    pub fn deep() -> u32 {
        2
    }
}

#[cfg(any())]
pub use inner::*;

#[cfg(unix)]
pub use inner as inner_active;

use target as priv_alias;

#[cfg(any())]
pub fn dead() -> u32 {
    0
}

pub struct S;

impl S {
    #[cfg(any())]
    pub fn dead_method() -> u32 {
        0
    }

    #[cfg(unix)]
    pub fn live_method() -> u32 {
        1
    }
}

#[cfg(any())]
impl S {
    pub fn dead_impl_method() -> u32 {
        0
    }
}
