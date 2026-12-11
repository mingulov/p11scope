//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D14): real Detailed counter core. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::{ChargeOutcome, ScanPassOwner};
use crate::discovery::scan::{ScanLimits, DEFAULT_WORK_CEILING};
use crate::oracle_common::{bits, emit, fields, load};

#[test]
fn oracle_scanpass() {
    assert_eq!(
        DEFAULT_WORK_CEILING,
        16 * 1024 * 1024,
        "work ceiling the corpus assumes"
    );
    for (input, _) in load("scanpass") {
        let f = fields(&input);
        let ceiling: u64 = f["ceil"].parse().unwrap();
        let mut owner = ScanPassOwner::from_limits(ScanLimits {
            per_object_bytes: 1 << 20,
            total_bytes: 1 << 20,
        });
        owner.set_work_ceiling_for_test(ceiling);
        let mut verdicts = Vec::new();
        for charge in f["charges"].split(',') {
            let charge: u64 = charge.parse().unwrap();
            verdicts.push(matches!(
                owner.charge_work(charge),
                ChargeOutcome::Admitted
            ));
        }
        emit(
            "scanpass",
            &input,
            format!(
                "v={} w={} s={}",
                bits(&verdicts),
                owner.work_units,
                u8::from(owner.scan_stop_reason.is_some())
            ),
        );
    }
}
