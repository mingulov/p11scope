// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A private dead twin never shadows the live twin (GLM fix2 #1).

pub fn y() -> u32 {
    1
}

#[cfg(unix)]
pub mod imp {
    pub use crate::y as alias;
}

#[cfg(windows)]
mod imp {
    pub use crate::y as alias;
}
