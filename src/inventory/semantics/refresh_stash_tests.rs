//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs
use super::*;
use crate::attach::image_query::CompleteEpochs;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::identity::RetainedInventoryTarget;
use crate::discovery::identity::test_fixture;

fn stashed_receipt(
    domain: NativeDomainId,
    cookie: u64,
    watched: &RetainedInventoryTarget,
) -> CurrentPartitionReceipt {
    CurrentPartitionReceipt::scripted(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        Arc::new(PidPin::test_proc_only(4321)),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched.share(),
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        Instant::now() + Duration::from_secs(60),
        Vec::new(),
    )
}

#[test]
fn refresh_stash_bounds_sheds_oldest_and_drains_in_order() {
    let domain = NativeDomainId::mint();
    let pins = test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    let mut stash = RefreshReceiptStash::new();
    assert!(stash.take().is_empty());
    let receipts: Vec<_> = (0..MAX_STASHED_REFRESH_RECEIPTS as u64 + 2)
        .map(|cookie| stashed_receipt(domain, cookie, &watched))
        .collect();
    assert_eq!(stash.push_all(receipts, Vec::new()), 2);
    assert_eq!(stash.shed(), 2);
    let drained = stash.take();
    assert_eq!(drained.len(), MAX_STASHED_REFRESH_RECEIPTS);
    assert_eq!(
        drained[0].image().task_cookie,
        2,
        "beyond the cap the oldest receipts shed"
    );
    assert!(stash.take().is_empty(), "take drains the stash");
}
