// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub struct S;
#[cfg(any())]
impl S {
    pub fn same() -> u32 {
        0
    }
}
#[cfg(unix)]
impl S {
    pub fn same() -> u32 {
        1
    }
}
#[cfg(any())]
pub fn twinf() -> u32 {
    0
}
#[cfg(unix)]
pub fn twinf() -> u32 {
    1
}
pub trait T {
    #[cfg(any())]
    fn tmethod(&self) -> u32;
    #[cfg(unix)]
    fn tmethod(&self) -> u32;
}
