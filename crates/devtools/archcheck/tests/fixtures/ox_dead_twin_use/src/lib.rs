// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! cfg-dead inline twin modules must not inventory (GLM fix2 #1).

pub fn y() -> u32 {
    1
}

#[cfg(unix)]
pub mod imp {
    pub use crate::y as unix_alias;
}

#[cfg(windows)]
pub mod imp {
    pub use crate::y as win_alias;
}
