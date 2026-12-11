//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture: the tree drifted under the frozen pins -- the genuine
//! `fstat(` call is gone (inlined to the bare handle); only the
//! `fstatfs` decoy remains. The clean table must fail `1.2` here.
pub struct Meter {
    handle: u32,
}

impl Meter {
    pub fn read(&self) -> u32 {
        let fd = self.handle;
        let _ = fstatfs(self.handle);
        fd
    }
}
