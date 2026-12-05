//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
pub fn probe(engine: &Engine) -> u32 {
    let doc = "first engine.ta
second engine.tb
third";
    engine.ta + engine.tb
}
