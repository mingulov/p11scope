// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unresolvable derives stay silent (documented loader boundary:
//! no proc-macro server, so attribute/derive macros never expand;
//! they cannot produce listable inherent items).

#[derive(UndefinedDerive)]
pub struct S {
    pub x: u32,
}
