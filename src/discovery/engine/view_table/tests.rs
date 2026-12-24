//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! How the engine feeds the view-number allocator: the allocator's own
//! rules are tested in `p11scope_model`; these pin which committed rows
//! the engine shows it at a release.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::*;
use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
use crate::discovery::scan::ScannedModule;
use crate::process::{MountNamespaceId, ProcessViewId};
use scopekit_procfs::maps::{Device, ObjectKey};

/// One committed row naming `view`, every other field inert.
fn row(view: u32) -> ReconciledModule {
    ReconciledModule {
        scanned: ScannedModule {
            mapped_identity: None,
            key_is_identity: false,
            view: ProcessViewId::for_test(view),
            mount_namespace: MountNamespaceId {
                device: 0,
                inode: 0,
            },
            key: ObjectKey {
                device: Device { major: 0, minor: 0 },
                inode: 0,
            },
            double_loaded: false,
            module_hint: None,
            same_file_loads: 1,
            pre_copy_up: None,
            path: format!("view-table-row-{view}"),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            table_decode_attempted: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        },
        object: PinnedObjectId(view),
        entry_objects: Vec::new(),
        forward_verified: Vec::new(),
        exports: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
    }
}

/// The refusal texts name this ceiling.
#[test]
fn scan_ceiling_is_the_pinned_one() {
    assert_eq!(MAX_SCAN_PIDS, 1024);
}

/// Rows assigned with no commit refresh: the first release rebuilds the
/// named set, so the named ID is held and the rowless one recycles.
#[test]
fn first_release_rebuilds_the_named_views() {
    let mut engine = Engine::empty();
    engine.publish.modules = vec![row(90)];
    engine.release_view_id(ProcessViewId::for_test(90));
    assert_eq!(*engine.view_table.ids.named(), BTreeSet::from([90]));
    assert_eq!(*engine.view_table.ids.held(), BTreeSet::from([90]));
    engine.release_view_id(ProcessViewId::for_test(5));
    assert_eq!(engine.view_table.ids.retired(), [90, 5]);
    assert_eq!(
        engine.allocate_view_id().unwrap(),
        ProcessViewId::for_test(5)
    );
}

/// With no committed rows nothing is held, even by a stale named entry;
/// once a row names the ID again, releasing it again holds it.
#[test]
fn rowless_release_ignores_a_stale_named_view() {
    let mut engine = Engine::empty();
    engine.publish.modules = vec![row(7)];
    engine.refresh_held_view_ids();
    engine.publish.modules = Vec::new();
    engine.release_view_id(ProcessViewId::for_test(7));
    assert!(engine.view_table.ids.held().is_empty());
    engine.publish.modules = vec![row(7)];
    engine.release_view_id(ProcessViewId::for_test(7));
    assert_eq!(*engine.view_table.ids.held(), BTreeSet::from([7]));
    assert_eq!(engine.view_table.ids.retired(), [7]);
}
