// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! PINNED LENIENCY: private imports of unresolvable targets skip
//! instead of refusing. The loader cannot tell an unloaded
//! dependency from a genuinely broken path, and private imports
//! cannot be public API; see notes.md.

use crate::no_such_module::Thing;

pub fn good() -> u32 {
    1
}
