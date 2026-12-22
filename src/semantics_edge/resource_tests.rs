//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Resource accounting of the production reducer, and the allocator and RSS
//! snapshot the resource-pool tests label their stages with.

use super::*;

fn call(name: &str, session: u64) -> SemanticCall {
    SemanticCall {
        function: name.into(),
        session,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        mechanism: 0x1087,
        ..SemanticCall::default()
    }
}

#[test]
fn native_semantic_resource_usage_counts_owned_live_and_history() {
    let mut edge = EdgeSemantics::default();
    assert_eq!(edge.resource_usage(), S1Occupancy::default());
    edge.observe(&call("C_OpenSession", 1));
    edge.observe(&call("C_SignInit", 1));
    edge.observe(&call("C_EncryptInit", 1));
    let pending = SemanticCall {
        rv: CkRv::PENDING.0,
        ..call("C_SignEncryptUpdate", 1)
    };
    edge.observe(&pending);
    edge.observe(&call("C_OpenSession", 2));
    edge.observe(&call("C_SignInit", 2));
    edge.observe(&SemanticCall {
        rv: CkRv::PENDING.0,
        ..call("C_Sign", 2)
    });
    edge.observe(&SemanticCall {
        target_function: crate::kinds::function_id("C_Sign").unwrap(),
        async_value: 91,
        ..call("C_AsyncGetID", 2)
    });
    let usage = edge.resource_usage();
    assert_eq!(usage.open_bindings, 2);
    assert_eq!(usage.active_machines, 3);
    assert_eq!((usage.pending_calls, usage.detached_calls), (1, 1));
    assert_eq!(usage.mechanisms, 1);
    assert_eq!(usage.operation_categories, 2);
    assert_eq!(usage.provenance_functions, 2);
    assert_eq!(usage.provenance_returns, 1);
    assert_eq!(
        usage.provenance_function_bytes,
        "C_SignInitC_EncryptInit".len()
    );
    assert_eq!(
        usage.async_function_bytes,
        "C_SignEncryptUpdateC_Sign".len()
    );
    assert_eq!(usage.origin_vectors, 2);
    assert_eq!(usage.origin_elements, 3);
    assert!(usage.origin_capacity_elements >= 3);
    assert!(usage.provenance_function_capacity_bytes >= usage.provenance_function_bytes);
    assert!(usage.async_function_capacity_bytes >= usage.async_function_bytes);
    // A read-only accounting pass neither allocates nor changes semantic facts.
    let (again, allocations, bytes) =
        crate::test_alloc::count_allocs_during(|| edge.resource_usage());
    assert_eq!(again, usage);
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!((edge.started(), edge.completed()), (3, 0));
}

#[test]
fn native_semantic_resource_usage_loss_releases_live_not_history() {
    let mut edge = EdgeSemantics::default();
    edge.observe(&call("C_OpenSession", 1));
    edge.observe(&call("C_SignInit", 1));
    edge.observe(&SemanticCall {
        rv: CkRv::PENDING.0,
        ..call("C_Sign", 1)
    });
    let before = edge.resource_usage();
    assert_eq!(
        (
            before.open_bindings,
            before.active_machines,
            before.pending_calls
        ),
        (1, 1, 1)
    );
    edge.invalidate();
    let after = edge.resource_usage();
    assert_eq!(
        (
            after.open_bindings,
            after.active_machines,
            after.pending_calls,
            after.detached_calls
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (
            after.origin_vectors,
            after.origin_elements,
            after.origin_capacity_elements
        ),
        (0, 0, 0)
    );
    assert_eq!(
        (
            after.async_function_bytes,
            after.async_function_capacity_bytes
        ),
        (0, 0)
    );
    assert_eq!(after.mechanisms, 1);
    assert_eq!(after.provenance_functions, 1);
    assert_eq!(after.provenance_returns, 1);
    assert_eq!(
        after.provenance_function_capacity_bytes,
        before.provenance_function_capacity_bytes
    );
    assert_eq!(edge.unknown(), 1);
}

#[derive(Clone, Copy)]
pub(crate) struct Memory {
    heap_used: usize,
    heap_free: usize,
    mmap_reserved: usize,
    peak_rss: u64,
}

impl Memory {
    pub(crate) fn read() -> Self {
        // SAFETY: mallinfo2 takes no pointers and returns a copied allocator
        // snapshot; getrusage writes only the initialized local output.
        let heap = unsafe { libc::mallinfo2() };
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
            0
        );
        let usage = unsafe { usage.assume_init() };
        Self {
            heap_used: heap.uordblks,
            heap_free: heap.fordblks,
            mmap_reserved: heap.hblkhd,
            peak_rss: u64::try_from(usage.ru_maxrss)
                .unwrap()
                .checked_mul(1024)
                .unwrap(),
        }
    }

    pub(crate) fn json(self) -> serde_json::Value {
        serde_json::json!({
            "glibc_heap_used_bytes": self.heap_used,
            "glibc_heap_free_bytes": self.heap_free,
            "glibc_mmap_reserved_bytes": self.mmap_reserved,
            "process_peak_rss_bytes": self.peak_rss,
        })
    }
}
