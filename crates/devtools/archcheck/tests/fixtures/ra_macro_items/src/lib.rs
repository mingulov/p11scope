// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a macro-generated item: `generated` lists
//! with the macro call-site file and line.

macro_rules! make_api {
    ($name:ident) => {
        pub fn $name() -> u32 {
            6
        }
    };
}

make_api!(generated);

pub fn direct() -> u32 {
    7
}
