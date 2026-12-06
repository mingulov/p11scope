// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-generated imports of every target kind attribute: modules
//! alias the module row, variants and macros fall back to the
//! generating call (their targets have no item text of their own).

pub mod inner {
    pub fn deep() -> u32 {
        1
    }
}

pub enum Choice {
    Left,
    Right,
}

#[macro_export]
macro_rules! helper {
    () => {};
}

macro_rules! import_kinds {
    () => {
        pub use crate::inner as mod_alias;
        pub use crate::Choice::Left as picked;
        pub use crate::helper as macro_alias;
    };
}

import_kinds!();
