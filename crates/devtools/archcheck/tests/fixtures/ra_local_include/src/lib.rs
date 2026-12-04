// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A user macro named `include` resolves locally and expands: no
//! refusal (the refusal is about builtins rust-analyzer cannot
//! prove, not about the spelling alone).

macro_rules! include {
    () => {
        pub fn via_local() -> u32 {
            1
        }
    };
}

pub mod holder {
    include!();
}
