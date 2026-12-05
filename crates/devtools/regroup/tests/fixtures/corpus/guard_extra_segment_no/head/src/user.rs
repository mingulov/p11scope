//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
pub fn probe(text: &str) -> bool {
    text.contains("engine.trace.trace.ta")
}
pub fn use_it(engine: &Engine) -> u32 {
    engine.trace.ta + engine.trace.tb
}
