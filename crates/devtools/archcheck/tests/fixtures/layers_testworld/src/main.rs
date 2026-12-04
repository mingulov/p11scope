// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture binary root with no module declarations: root selection
//! prefers `lib.rs`, so this file never becomes the attribution
//! root (its layout top keeps it out of unknown-module errors).

fn main() {}
