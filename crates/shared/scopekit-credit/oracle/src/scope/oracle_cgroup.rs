//! SCRATCH-ONLY oracle (D12): real cgroup charge. Never committed.

use super::{charge, CgroupWalkLimits};
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_cgroup() {
    assert_eq!(
        CgroupWalkLimits::default().work_units, 1 << 20,
        "work-units limit the corpus assumes"
    );
    for (input, _) in load("cgroup") {
        let f = fields(&input);
        let limit: usize = f["limit"].parse().unwrap();
        let mut used: usize = f["used0"].parse().unwrap();
        // CgroupIncomplete reason is policy, not mechanics: the oracle
        // only needs the verdict. Any reason value typechecks the call.
        let mut verdicts = Vec::new();
        for amount in f["amounts"].split(',') {
            let amount: usize = amount.parse().unwrap();
            verdicts.push(charge(&mut used, amount, limit, super::CgroupIncomplete::WorkLimit).is_ok());
        }
        emit(
            "cgroup",
            &input,
            format!("v={} used={used}", bits(&verdicts)),
        );
    }
}
