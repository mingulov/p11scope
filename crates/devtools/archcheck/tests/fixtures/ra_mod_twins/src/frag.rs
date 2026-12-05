// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[cfg(any())]
pub mod m {
    pub fn f() -> u32 {
        0
    }
}
#[cfg(unix)]
pub mod m {
    pub fn f() -> u32 {
        1
    }
}
