// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same leaf in two namespaces is valid (Devin fix2 #5).

pub mod types {
    pub struct Foo {
        pub x: u32,
    }
}

#[allow(non_snake_case)]
pub mod vals {
    pub fn Foo() -> u32 {
        1
    }
}

macro_rules! make_imports {
    () => {
        pub use crate::types::Foo;
        use crate::vals::Foo;
    };
}

make_imports!();
