//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
pub fn probe(engine: &Engine) -> u32 {
    let doc = "first engine.trace.ta
second engine.trace.tb
third";
    engine.trace.ta + engine.trace.tb
}
