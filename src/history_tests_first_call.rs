//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/history_tests.rs
//!
//! First-call history lifecycle test. Lives outside the parent
//! ratchet row; included via `mod`.

use super::{capture, ev, feed, key, setup, vector};

#[test]
fn history_first_call_exec_zero_finalize_reinitialize_and_empty_watermark() {
    let (mut s, mut t, _) = setup(16);
    feed(&mut s, &mut t, [ev(100, 90, 0, 0)]);
    assert_eq!(vector(&s), (1, 0, 0, 1, 1, 0));
    let mut init = ev(100, 90, 0, 1);
    init.capture = capture::MECHANISM_VALUE;
    init.mechanism = 1;
    feed(&mut s, &mut t, [init, ev(100, 90, 0, 2)]);
    assert_eq!(s.mechanisms()[&1].calls, 2);
    feed(&mut s, &mut t, [ev(100, 90, 0, 3)]);
    assert!(!s.has_process_state(key(90, 0)));
    feed(&mut s, &mut t, [ev(100, 90, 1, 7), ev(100, 90, 0, 0)]);
    assert_eq!(vector(&s), (1, 0, 1, 0, 1, 0));
    assert_eq!(s.semantic_evidence().semantic_history_drops, 1);
    feed(
        &mut s,
        &mut t,
        [ev(100, 90, 1, 0), ev(100, 90, 1, 3), ev(100, 90, 1, 0)],
    );
    assert_eq!(vector(&s), (3, 0, 2, 1, 1, 0));
}
