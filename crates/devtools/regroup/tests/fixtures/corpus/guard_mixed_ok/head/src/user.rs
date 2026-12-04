//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
pub fn probe(engine: &Engine, text: &str) -> bool {
    sink(engine.trace.ta, "engine.trace.tb")
}
