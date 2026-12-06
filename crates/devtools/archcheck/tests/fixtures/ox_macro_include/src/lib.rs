// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `include!` inside a macro expansion refuses outright: the
//! fragment has no textual home (file fragments attribute through
//! their includers, but expansions are not files), so its uses
//! would attribute nowhere. Valid Rust, pinned as a fail-closed
//! boundary (see `ra_macro_include_refuses`).

pub fn target() -> u32 {
    1
}

macro_rules! inc {
    () => {
        include!("frag.rs");
    };
}

inc!();
