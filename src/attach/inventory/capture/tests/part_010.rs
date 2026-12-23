// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::super::callers::CallerRowFault;

/// Every reason a witness integrity row can carry reaches the report, and
/// no witness gap may name a process by its kernel tgid.
#[test]
fn no_witness_integrity_reason_carries_a_process_number() {
    const TGID: u32 = 918_273;
    const SCOPE: u32 = 564_738;
    // SAFETY: both are plain integer records.
    let (key, mut value): (CallerObjectKey, CallerObjectUse) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    value.host_tgid = TGID;
    value.witness_endpoint = 3;
    let outside = witness_rejection(&BTreeMap::new(), Some(SCOPE), &value).unwrap();
    let failed = BTreeMap::from([(3, "attach refused".to_string())]);
    let failed = witness_rejection(&failed, Some(SCOPE), &value).unwrap();
    let faults = [
        CallerRowFault::InvalidKey,
        CallerRowFault::InvalidValue,
        CallerRowFault::Vanished,
        CallerRowFault::UnpublishedEndpoint,
        CallerRowFault::BindingMismatch { published: 7 },
        CallerRowFault::Rejected(outside),
        CallerRowFault::Rejected(failed),
        CallerRowFault::CountDecrease {
            before: 9,
            after: 4,
        },
    ];
    for fault in faults {
        // A new variant must join the list above.
        match &fault {
            CallerRowFault::InvalidKey
            | CallerRowFault::InvalidValue
            | CallerRowFault::Vanished
            | CallerRowFault::UnpublishedEndpoint
            | CallerRowFault::BindingMismatch { .. }
            | CallerRowFault::Rejected(_)
            | CallerRowFault::CountDecrease { .. } => {}
        }
        let reason = row_fault_reason(&key, fault);
        assert!(
            !reason.contains(&TGID.to_string()) && !reason.contains(&SCOPE.to_string()),
            "{reason}"
        );
    }
}
