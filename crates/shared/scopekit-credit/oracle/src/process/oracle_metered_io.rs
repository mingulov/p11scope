//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D16): real find_line end to end. Applied to a scratch copy of base 85a4fb307 only;
//! never to product source. See oracle/README.md.

use super::{find_line, CHUNK_BYTES, MAX_ROW_BYTES};
use crate::oracle_common::{emit, fields, load};

/// Fixture rows are exactly this long (newline included) so rows never
/// straddle chunk boundaries: 256 rows per 4 KiB chunk.
const ROW_LEN: usize = 16;

#[test]
fn oracle_rows() {
    assert_eq!(CHUNK_BYTES, 4096, "chunk size the model assumes");
    assert_eq!(MAX_ROW_BYTES, 64 * 1024, "row cap the model assumes");
    assert_eq!(ROW_LEN, 16);
    for (input, _) in load("rows64") {
        let f = fields(&input);
        let budget: usize = f["budget"].parse().unwrap();
        let total: u64 = f["rows"].parse().unwrap();
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("table.txt");
        let mut bytes = Vec::new();
        for row in 0..total {
            let line = format!("r{row:014}\n");
            assert_eq!(line.len(), ROW_LEN);
            bytes.extend_from_slice(line.as_bytes());
        }
        std::fs::write(&path, &bytes).expect("fixture written");
        let mut left = budget;
        let mut admitted = 0u64;
        let mut examined = 0u64;
        let mut admit = || {
            if left == 0 {
                false
            } else {
                left -= 1;
                admitted += 1;
                true
            }
        };
        let found = find_line(path.to_str().unwrap(), &mut admit, |_row: &str| {
            examined += 1;
            None::<()>
        });
        let done = matches!(found, Some(Ok(_)));
        // Reconstruct the internal rows counter from the observable find
        // calls. The real loop counts a row, then gates, then calls find,
        // so exactly one counted row can go unfound: the row whose gate
        // refused. Proof by refusal site (chunk-aligned fixture, all rows
        // valid, find never matches): done or final-read refusal (every
        // row found) leaves rows == examined; open/read refusals happen
        // at chunk starts with examined a multiple of 256; only a gate
        // refusal (gates at multiples of 64) leaves examined == 63 mod 64
        // below the total.
        let rows = if done || examined == total {
            examined
        } else if examined % 64 == 63 {
            examined + 1
        } else {
            examined
        };
        emit(
            "rows64",
            &input,
            format!(
                "done={} rows={rows} adm={admitted} left={left}",
                u8::from(done)
            ),
        );
    }
}
