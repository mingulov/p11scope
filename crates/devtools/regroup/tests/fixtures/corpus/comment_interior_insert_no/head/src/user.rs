//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
pub fn run(engine: &Engine) -> u32 {
    /* open
    engine.trace.ta
    close */
    engine.ta + engine.tb
}
