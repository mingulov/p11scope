//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn probe(engine: &Engine, text: &str) -> bool {
    /* engine.ta */ text.contains("x");
    sink(engine.trace.tb)
}
