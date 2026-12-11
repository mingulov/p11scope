//! SCRATCH-ONLY oracle (D2): real recovery-slice credit. Never committed.

use super::credit::Credit;
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_slice() {
    assert_eq!(
        super::journal::SCOPED_RECOVERY_SLICE, 64,
        "slice-cap constant the corpus assumes"
    );
    for (input, _) in load("slice") {
        let f = fields(&input);
        let (cap, budget, pays): (usize, usize, usize) =
            (f["cap"].parse().unwrap(), f["budget"].parse().unwrap(), f["pays"].parse().unwrap());
        let mut service = budget;
        let mut credit = Credit::slice(cap, &mut service);
        let mut verdicts = Vec::new();
        for _ in 0..pays {
            verdicts.push(credit.pay().is_some());
        }
        emit(
            "slice",
            &input,
            format!(
                "v={} l={} b={service} s={}",
                bits(&verdicts),
                credit.left(),
                credit.spent()
            ),
        );
    }
}
