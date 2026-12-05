//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
pub fn run(engine: &Engine) -> u32 {
    let s = "a
engine.trace.ta
b";
    engine.ta + engine.tb
}
