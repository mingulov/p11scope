//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the superstring-only twin (`fstatfs`, no `fstat(` call).
pub struct Meter {
    handle: u32,
}

impl Meter {
    pub fn read(&self) -> u32 {
        let fd = fstatfs(self.handle);
        fd
    }
}
