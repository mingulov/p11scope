//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use crate::engine::Engine;
// A whole added line outside every region.
pub fn run(engine: &Engine) -> u32 {
    engine.trace.ta + engine.trace.tb
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() {
        let engine = Engine::empty();
        assert_eq!(engine.trace.ta + engine.trace.tb, 3);
    }
}
