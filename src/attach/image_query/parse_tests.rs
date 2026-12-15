//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs
//! Batch-parsing tests: complete-stream requirements and the
//! exact END/READY visit-sequence boundaries.
use super::scan_tests::{domain, row, valid_stream};
use super::*;

#[test]
fn image_query_requires_complete_end_and_no_partial_bytes() {
    let valid = valid_stream();
    for bytes in [&valid[..ROW_LEN], &valid[..valid.len() - 1]] {
        assert!(parse_batch(domain(), 3, &[7], bytes).is_err());
    }
    let bad_end = [row(3, 7, 0, 2, 0, 1), row(3, 0, 1, 1, 1, 3)].concat();
    assert!(parse_batch(domain(), 3, &[7], &bad_end).is_err());
}

/// The END row's visit sequence is bounded exactly: a sequence
/// at the visit limit still answers, one past it refuses, and a
/// READY row with a zero sequence refuses. Deleting or widening
/// either bound accepts a stream the kernel walk cannot have
/// produced.
#[test]
fn parse_batch_end_row_visit_boundaries_are_exact() {
    let owner = domain();
    let at_limit = [row(3, 7, 0, 2, 0, 1), row(3, 0, 1, VISIT_LIMIT, 1, 3)].concat();
    assert_eq!(
        parse_batch(owner, 3, &[7], &at_limit),
        Ok(ImageQueryBatch {
            domain: owner,
            images: BTreeMap::from([(
                7,
                ImageIdentity {
                    task_cookie: 7,
                    exec_id: 0,
                },
            )]),
        }),
        "an END sequence at the visit limit answers exactly"
    );
    let over_limit = [row(3, 7, 0, 2, 0, 1), row(3, 0, 1, VISIT_LIMIT + 1, 1, 3)].concat();
    assert_eq!(
        parse_batch(owner, 3, &[7], &over_limit),
        Err(ImageQueryRefusal::Stream),
        "an END sequence past the visit limit refuses"
    );
    let zero_ready = [row(3, 7, 0, 0, 0, 1), row(3, 0, 1, 2, 1, 3)].concat();
    assert_eq!(
        parse_batch(owner, 3, &[7], &zero_ready),
        Err(ImageQueryRefusal::Stream),
        "a READY row with a zero sequence refuses"
    );
}
