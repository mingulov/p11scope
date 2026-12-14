//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Exact-capacity string helper for the learn path.
/// Exact-capacity string clone: capacity always equals length.
pub(crate) fn exact_owned_string(source: &str) -> String {
    let mut owned = String::with_capacity(source.len());
    owned.push_str(source);
    owned
}
