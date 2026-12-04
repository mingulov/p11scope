//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn probe(text: &str) -> bool {
    /* done */ text.contains("engine.trace.ta")
}
