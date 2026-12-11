//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the genuine `fstat(` occurrence beside an `fstatfs` decoy.
pub struct Meter {
    handle: u32,
}

impl Meter {
    pub fn read(&self) -> u32 {
        let fd = fstat(self.handle);
        let _ = fstatfs(self.handle);
        fd
    }
}
