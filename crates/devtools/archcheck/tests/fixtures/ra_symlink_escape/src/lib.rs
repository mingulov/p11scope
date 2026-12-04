// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Modules behind a symlinked directory: the file walk never enters
//! symlinks, so only the escape fixpoint loads them.

#[path = "../link/mod_a.rs"]
pub mod a;

#[cfg_attr(unix, path = "../link/mod_b.rs")]
pub mod b;

pub mod holder {
    include!("../link/frag.rs");
}
