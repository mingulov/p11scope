// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Every invalid path shape the resolver must skip: an escaping
//! `super` chain, a nested keyword, a `self` path that stays under
//! this module, an escaping path in a body, and a leading-colon path.

use super::super::ghost::Thing;
use crate::other::super::Widget;
use self::sub::Thing;
use crate::sub::Thing;

pub fn run() -> u32 {
    let _ = super::super::ghost::f();
    let _ = ::crate::ghost2::g();
    0
}
