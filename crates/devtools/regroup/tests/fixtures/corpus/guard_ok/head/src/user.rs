//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn probe(text: &str) -> bool {
    text.contains("engine.trace.ta")
}
pub fn kept(text: &str) -> bool {
    text.contains("other.literal")
}
